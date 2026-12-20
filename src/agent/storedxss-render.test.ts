import { test } from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { Scope } from "../core/scope.js";
import { validateClaim, type Claim, type ValidatorEnv } from "./validators.js";

// A JSON API that stores notes, and two pages that show them: one writes them with innerHTML, one with
// textContent. The API alone cannot tell them apart: only a browser can.
function app() {
  const notes: string[] = [];
  const page = (sink: string) => `<!doctype html><ul id="l"></ul><script>fetch("/notes").then(r=>r.json()).then(d=>{for(const n of d.notes){const li=document.createElement("li");li.${sink}=n;document.getElementById("l").appendChild(li)}})</script>`;
  return createServer((req, res) => {
    const u = new URL(req.url!, "http://x");
    let raw = "";
    req.on("data", (c) => { raw += c; });
    req.on("end", () => {
      if (u.pathname === "/notes" && req.method === "POST") { notes.push(new URLSearchParams(raw).get("text") ?? ""); res.writeHead(201, { "content-type": "application/json" }); res.end("{}"); return; }
      if (u.pathname === "/notes") { res.writeHead(200, { "content-type": "application/json" }); res.end(JSON.stringify({ notes })); return; }
      if (u.pathname === "/board" || u.pathname === "/safe-board") { res.writeHead(200, { "content-type": "text/html" }); res.end(page(u.pathname === "/board" ? "innerHTML" : "textContent")); return; }
      res.writeHead(404); res.end();
    });
  });
}

const PW = process.env.CRENEL_PLAYWRIGHT, CHR = process.env.CRENEL_BROWSER;

async function withApp(fn: (env: (explore?: Record<string, unknown>) => ValidatorEnv) => Promise<void>) {
  const srv = app();
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`;
  try {
    await fn((explore = {}) => ({ scope: new Scope({ allowedHosts: ["127.0.0.1"], allowPrivate: true, allowActiveTesting: true, stagingUrl: base }), projectDir: process.cwd(), stagingUrl: base, checks: [], options: { explore } }));
  } finally { srv.close(); }
}
const claim = (renderUrl?: string): Claim => ({ id: "claim:t", class: "explore.stored-xss", source: "llm", detail: { storeUrl: "/notes", storeParam: "text", retrieveUrl: "/notes", ...(renderUrl ? { renderUrl } : {}) } });

test("stored-xss: markup served back inside JSON is a lead without a page, and without a browser", async () => {
  await withApp(async (env) => {
    const bare = await validateClaim(claim(), env());
    assert.equal(bare.state, "unproven");
    assert.match(bare.reason, /needs a browser/);
    const noBrowser = await validateClaim(claim("/board"), env({ domXssPlaywright: "/nonexistent/playwright.mjs" }));
    assert.equal(noBrowser.state, "unproven");
    assert.match(noBrowser.reason, /no browser/);
    assert.equal((await validateClaim(claim("http://203.0.113.7/board"), env())).state, "unproven");
  });
});

test("stored-xss: a page that renders the stored value as HTML is proven in a real browser, one that writes text is not", async (t) => {
  if (!PW || !CHR) { t.skip("set CRENEL_PLAYWRIGHT and CRENEL_BROWSER to run the stored-XSS browser test"); return; }
  await withApp(async (env) => {
    const opts = { domXssPlaywright: PW, domXssBrowser: CHR };
    const vuln = await validateClaim(claim("/board"), env(opts));
    if (/no browser|browser error/.test(vuln.reason)) { t.skip(`browser unavailable: ${vuln.reason}`); return; }
    assert.equal(vuln.state, "proven", vuln.reason);
    assert.match(vuln.reason, /stay in the records/);
    const safe = await validateClaim(claim("/safe-board"), env(opts));
    assert.equal(safe.state, "unproven", safe.reason);
  });
});
