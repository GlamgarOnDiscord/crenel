import { test } from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { Scope } from "../core/scope.js";
import { validateClaim, INJECTION_KIND_COST, INJECTION_READ_COST, type Claim, type ValidatorEnv } from "./validators.js";
import { claimUrls, claimWriteMethod } from "./explore.js";

/* A profile whose "about" field is stored by one request and shown by other pages. /profile shows it as text;
 * /posts/1 hands it to a template engine ({{a*b}} is computed); /safe/1 shows it as text; /thumb hands the stored
 * file name to a shell (the arithmetic after "; echo" is computed). The write answers with a redirect and shows nothing. */
async function withApp(fn: (env: ValidatorEnv, hits: { n: number }) => Promise<void>, active = true): Promise<void> {
  const store = { about: "hello", file: "a.png", formula: "1+1" };
  const hits = { n: 0 };
  const esc = (s: string) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
  const engine = (s: string) => s.replace(/\{\{\s*(\d+)\s*\*\s*(\d+)\s*\}\}/g, (_m, a: string, b: string) => String(Number(a) * Number(b)));
  const shell = (s: string) => { const m = /(?:;|&&|\|)\s*echo\s+(\S*?)\$\(\((\d+)\*(\d+)\)\)/.exec(s); return m ? `${m[1]}${Number(m[2]) * Number(m[3])}` : ""; };
  const srv = createServer((req, res) => {
    hits.n++;
    const u = new URL(req.url!, "http://x");
    const send = (st: number, b: string, h: Record<string, string> = {}) => { res.writeHead(st, { "content-type": "text/html", ...h }); res.end(b); };
    let raw = "";
    req.on("data", (c) => (raw += c)).on("end", () => {
      const f = new URLSearchParams(raw);
      if (u.pathname === "/profile" && req.method === "POST") { store.about = f.get("about") ?? ""; return send(302, "", { location: "/profile" }); }
      if (u.pathname === "/file" && req.method === "POST") { store.file = f.get("name") ?? ""; return send(302, "", { location: "/profile" }); }
      if (u.pathname === "/profile") return send(200, `<h1>Profile</h1><p>${esc(store.about)}</p>`);
      if (u.pathname === "/posts/1") return send(200, `<article><p>A post</p><footer>${esc(engine(store.about))}</footer></article>`);
      if (u.pathname === "/safe/1") return send(200, `<article><p>A post</p><footer>${esc(store.about)}</footer></article>`);
      if (u.pathname === "/thumb") return send(200, `<pre>resized ${esc(shell(store.file))}</pre>`);
      // A write that redirects to the page that evaluates the value; a GET that stores; a stored value handed to eval.
      if (u.pathname === "/bio" && req.method === "POST") { store.about = f.get("about") ?? ""; return send(302, "", { location: "/posts/1" }); }
      if (u.pathname === "/set") { store.about = u.searchParams.get("about") ?? ""; return send(200, "saved"); }
      if (u.pathname === "/formula" && req.method === "POST") { store.formula = f.get("f") ?? ""; return send(302, "", { location: "/profile" }); }
      if (u.pathname === "/report") { const m = /popen\('echo (\S*?)\$\(\((\d+)\*(\d+)\)\)'\)/.exec(store.formula); return send(200, `<pre>${m ? esc(`${m[1]}${Number(m[2]) * Number(m[3])}`) : "0"}</pre>`); }
      send(404, "nope");
    });
  });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`;
  try { await fn({ scope: new Scope({ allowedHosts: ["127.0.0.1"], allowPrivate: true, stagingUrl: base, allowActiveTesting: active }), projectDir: ".", stagingUrl: base, checks: [], options: {} }, hits); }
  finally { srv.close(); }
}
const claim = (detail: Record<string, unknown>): Claim => ({ id: "c1", class: "explore.injection", source: "llm", detail });
const about = (extra: Record<string, unknown>) => ({ url: "/profile", param: "about", where: "body", method: "POST", ...extra });

test("stored template injection: written by one request, evaluated on another page", async () => {
  await withApp(async (env, hits) => {
    // First order alone: the write shows nothing and the profile page shows the value as text.
    const first = await validateClaim(claim(about({ kind: "template" })), env);
    assert.equal(first.state, "unproven");
    hits.n = 0;
    const v = await validateClaim(claim(about({ kind: "template", readUrl: "/posts/1" })), env);
    assert.equal(v.state, "proven", v.reason);
    assert.match(v.reason, /^Stored template\/expression injection in about: written at \/profile, evaluated on \/posts\/1 \(\{\{N\}\}\)/);
    assert.match(v.reason, /the probe values stored were left in place/);
    assert.equal(v.ceiling, "high");
    assert.ok(hits.n <= INJECTION_KIND_COST.template + INJECTION_READ_COST.template!, `${hits.n} requests`);
  });
});

test("stored template injection: a page that shows the stored value as text is not proven", async () => {
  await withApp(async (env) => {
    const v = await validateClaim(claim(about({ kind: "template", readUrl: "/safe/1" })), env);
    assert.equal(v.state, "unproven");
    assert.doesNotMatch(v.reason, /Stored template/);
  });
});

test("stored command injection: a stored file name a later page hands to a shell", async () => {
  await withApp(async (env) => {
    const v = await validateClaim(claim({ url: "/file", param: "name", where: "body", method: "POST", value: "a.png", kind: "command", readUrl: "/thumb" }), env);
    assert.equal(v.state, "proven", v.reason);
    assert.match(v.reason, /^Stored OS command injection in name: written at \/file, evaluated on \/thumb/);
    assert.match(v.reason, /the probe values stored were left in place/);
    assert.equal(v.ceiling, "critical");
  });
});

test("stored injection: the guards (family named, same origin, active mode) and the address check", async () => {
  await withApp(async (env) => {
    assert.match((await validateClaim(claim(about({ readUrl: "/posts/1" })), env)).reason, /detail\.readUrl needs detail\.kind "template" or "command"/);
    assert.match((await validateClaim(claim(about({ kind: "sql", readUrl: "/posts/1" })), env)).reason, /detail\.readUrl needs detail\.kind/);
    assert.match((await validateClaim(claim(about({ kind: "template", readUrl: "http://127.0.0.2/posts/1" })), env)).reason, /read only on the declared stagingUrl's origin/);
    assert.deepEqual(claimUrls("injection", about({ kind: "template", readUrl: "/posts/1" }), env.stagingUrl), [`${env.stagingUrl}/profile`, `${env.stagingUrl}/posts/1`]);
  });
  await withApp(async (env) => {
    assert.match((await validateClaim(claim(about({ kind: "template", readUrl: "/posts/1" })), env)).reason, /needs allowActiveTesting/);
  }, false);
});

test("stored injection: a write that redirects to the evaluating page, a GET that stores, a stored value handed to eval", async () => {
  await withApp(async (env) => {
    // The answer to the write is already the page that evaluates: proven, and the residue is still said.
    const redirected = await validateClaim(claim({ url: "/bio", param: "about", where: "body", method: "POST", kind: "template", readUrl: "/posts/1" }), env);
    assert.equal(redirected.state, "proven", redirected.reason);
    assert.match(redirected.reason, /the probe values stored were left in place/);
    // A GET that stores is a write for the gate.
    assert.equal(claimWriteMethod("injection", { url: "/set", param: "about", kind: "template", readUrl: "/posts/1" }), "GET");
    assert.equal(claimWriteMethod("injection", { url: "/set", param: "about", kind: "template" }), null);
    const byGet = await validateClaim(claim({ url: "/set", param: "about", kind: "template", readUrl: "/posts/1" }), env);
    assert.equal(byGet.state, "proven", byGet.reason);
    // The code-evaluation probes of the command family are read on the second page too.
    const code = await validateClaim(claim({ url: "/formula", param: "f", where: "body", method: "POST", kind: "command", readUrl: "/report" }), env);
    assert.equal(code.state, "proven", code.reason);
    assert.match(code.reason, /^Stored code injection in f: written at \/formula, evaluated on \/report: the value is evaluated as Python code/);
    // The write itself stays on the staging origin.
    assert.match((await validateClaim(claim({ url: "http://127.0.0.2/profile", param: "about", where: "body", method: "POST", kind: "template", readUrl: "/posts/1" }), env)).reason, /written only to the declared stagingUrl's origin|not on a declared host|off-scope/);
  });
});
