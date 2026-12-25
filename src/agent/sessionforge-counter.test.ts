// explore.session-forge on an application that numbers its accounts in a cookie of their own, next to a session the
// client cannot write: the config says nothing of those numbers, the two accounts' own cookies do.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Scope } from "../core/scope.js";
import { counterCookies } from "./sessionforge.js";
import { validateClaim, type Claim, type ValidatorEnv } from "./validators.js";

test("counterCookies: a small number for each account under one name, and not the same", () => {
  assert.deepEqual(counterCookies("sess=k9f2a7; member=1; lang=fr; visits=7", "member=2; sess=p0d4c1; lang=fr; visits=7"), [{ name: "member", from: "1", to: "2" }]);
  assert.deepEqual(counterCookies("sid=48151623421234567", "sid=48151623429999999"), [], "a long number is an identifier, not a counter");
  assert.deepEqual(counterCookies("member=1", "account=2"), [], "another name is another cookie");
  assert.deepEqual(counterCookies("member=u1", "member=u2"), []);
  assert.deepEqual(counterCookies("", "member=2"), []);
  // A value sent in quotes is read without them, and two cookies of one name are both read.
  assert.deepEqual(counterCookies('sess=k9; member="1"', 'member="2"; sess=p0'), [{ name: "member", from: "1", to: "2" }]);
  assert.deepEqual(counterCookies("member=1; member=7", "member=2"), [{ name: "member", from: "1", to: "2" }, { name: "member", from: "7", to: "2" }]);
});

test("session-forge: an account number in a cookie of its own is proven when the server follows it, and not when the session decides", async () => {
  const notes: Record<string, string> = { "1": "note-of-ana-3k", "2": "note-of-bob-7f" }, sess: Record<string, string> = { "s-a-91c2d07e44": "1", "s-b-44e7a19c03": "2" };
  const srv = createServer((req, res) => {
    const u = new URL(req.url!, "http://x");
    const jar = Object.fromEntries((req.headers.cookie ?? "").split(";").map((c) => c.trim()).filter(Boolean).map((c) => { const i = c.indexOf("="); return [c.slice(0, i), c.slice(i + 1)]; })) as Record<string, string>;
    const html = (b: string) => { res.writeHead(200, { "content-type": "text/html" }); res.end(`<!doctype html><html><body>${b}</body></html>`); };
    const who = sess[jar.sess ?? ""];
    if (!who) { res.writeHead(303, { location: "/login" }); return res.end(); }
    // The session only opens the door: whose page it is comes from the number the client sends.
    if (u.pathname === "/num/me") return notes[jar.member ?? ""] ? html(`<h1>Profile</h1><p>${notes[jar.member!]}</p>`) : html("<h1>Profile</h1><p>nothing here</p>");
    // The session decides, whatever the number says.
    if (u.pathname === "/bound/me") return html(`<h1>Profile</h1><p>${notes[who]}</p>`);
    res.writeHead(404); res.end("nope");
  });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`;
  const dir = mkdtempSync(join(tmpdir(), "crenel-forge-counter-"));
  try {
    // No id and no marker in the config: only the two sessions.
    const env: ValidatorEnv = { scope: new Scope({ allowedHosts: ["127.0.0.1"], allowPrivate: true, stagingUrl: base }), projectDir: dir, stagingUrl: base, checks: [],
      options: { "authz-matrix": { accounts: { a: { cookie: "sess=s-a-91c2d07e44; member=1; lang=fr; visits=3" }, b: { cookie: "sess=s-b-44e7a19c03; member=2; lang=fr; visits=5" } } } } };
    const forge = (url: string, e = env): Promise<Awaited<ReturnType<typeof validateClaim>>> => validateClaim({ id: "c1", class: "explore.session-forge", source: "llm", detail: { url, as: "a", victim: "b" } } as Claim, e);
    const num = await forge("/num/me");
    assert.equal(num.state, "proven", num.reason);
    assert.match(num.reason, /The cookie "member" names its account where the client can rewrite it \(as it is\)/);
    assert.match(num.evidence?.control ?? "", /a name that cannot exist -> HTTP 200/);
    const bound = await forge("/bound/me");
    assert.equal(bound.state, "unproven", bound.reason);
    assert.match(bound.reason, /still served the attacker's own page/);
    // The same number for both names nobody: nothing to rewrite.
    const same: ValidatorEnv = { ...env, options: { "authz-matrix": { accounts: { a: { cookie: "sess=s-a-91c2d07e44; member=1" }, b: { cookie: "sess=s-b-44e7a19c03; member=1" } } } } };
    assert.match((await forge("/num/me", same)).reason, /there is nothing to rewrite/);
  } finally { srv.close(); rmSync(dir, { recursive: true, force: true }); }
});
