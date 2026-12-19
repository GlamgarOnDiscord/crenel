import { test } from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { Scope } from "../core/scope.js";
import { COLLECTOR_HITS_PATH, COLLECTOR_KEY_HEADER, remoteCallback, startCollector } from "./ssrf.js";
import { validateClaim, type Claim, type ValidatorEnv } from "./validators.js";

const KEY = "collector-key-0123456789";

test("the collector records what calls it and serves the hits to the key holder only", async () => {
  await assert.rejects(startCollector("127.0.0.1", 0, "short"));
  const c = await startCollector("127.0.0.1", 0, KEY);
  const base = `http://127.0.0.1:${c.port}`;
  try {
    await fetch(`${base}/a/nonce-one?t=nonce-two`);
    assert.equal((await fetch(base + COLLECTOR_HITS_PATH)).status, 403);
    assert.equal((await fetch(base + COLLECTOR_HITS_PATH, { headers: { [COLLECTOR_KEY_HEADER]: "collector-key-wrong-000" } })).status, 403);
    const cb = remoteCallback("127.0.0.1", c.port, async () => (await fetch(base + COLLECTOR_HITS_PATH, { headers: { [COLLECTOR_KEY_HEADER]: KEY } })).text());
    const hits = await cb.hits();
    assert.ok(hits.includes("nonce-one") && hits.includes("nonce-two"));
    assert.ok(!hits.includes("__crenel"), "reading the hits is not itself a hit");
    assert.equal(cb.url("n1"), `http://127.0.0.1:${c.port}/n1`);
    assert.deepEqual(await remoteCallback("h", 1, async () => "not json").hits(), []);
  } finally { await c.close(); }
});

// A target with one route that fetches the URL it is given (vulnerable) and one that only stores it.
function target() {
  return createServer((req, res) => {
    const u = new URL(req.url!, "http://x");
    const link = u.searchParams.get("link") ?? "";
    if (u.pathname === "/preview" && /^http:\/\/127\.0\.0\.1:/.test(link)) { void fetch(link).catch(() => {}).then(() => { res.writeHead(200); res.end("fetched"); }); return; }
    res.writeHead(200); res.end("stored");
  });
}

test("explore.ssrf through a collector: a server-side fetch is proven, a stored link is not, a bad setup sends nothing", async () => {
  const c = await startCollector("127.0.0.1", 0, KEY);
  const t = target();
  await new Promise<void>((r) => t.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${(t.address() as AddressInfo).port}`;
  const env = (explore: Record<string, unknown>): ValidatorEnv => ({ scope: new Scope({ allowedHosts: ["127.0.0.1"], allowPrivate: true, allowActiveTesting: true, stagingUrl: base }), projectDir: process.cwd(), stagingUrl: base, checks: [], options: { explore } });
  const claim = (path: string): Claim => ({ id: "claim:t", class: "explore.ssrf", source: "llm", detail: { url: path, param: "link" } });
  const ok = { ssrfCallbackHost: "127.0.0.1", ssrfCallbackPort: c.port, ssrfCollectorUrl: `http://127.0.0.1:${c.port}` };
  process.env.CRENEL_COLLECTOR_KEY = KEY;
  try {
    const v = await validateClaim(claim("/preview"), env(ok));
    assert.equal(v.state, "proven", v.reason);
    const safe = await validateClaim(claim("/bookmark"), env(ok));
    assert.equal(safe.state, "unproven");
    assert.match((await validateClaim(claim("/preview"), env({ ssrfCollectorUrl: ok.ssrfCollectorUrl }))).reason, /needs ssrfCallbackHost and ssrfCallbackPort/);
    process.env.CRENEL_COLLECTOR_KEY = "another-key-0123456789";
    assert.match((await validateClaim(claim("/preview"), env(ok))).reason, /refused the key/);
    delete process.env.CRENEL_COLLECTOR_KEY;
    assert.match((await validateClaim(claim("/preview"), env(ok))).reason, /CRENEL_COLLECTOR_KEY/);
  } finally { delete process.env.CRENEL_COLLECTOR_KEY; t.close(); await c.close(); }
});
