import { test } from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Scope } from "../core/scope.js";
import { validateClaim, type Claim, type ValidatorEnv } from "./validators.js";
import { cookiePairs, domXssPayloads, leavesOrigin, spellInAddress } from "./domxss.js";

// Portable: read the Playwright entry and the Chromium binary from the env vars
// domxss.ts honours (CRENEL_PLAYWRIGHT / CRENEL_BROWSER); unset on CI -> skipped.
const PW = process.env.CRENEL_PLAYWRIGHT;
const CHR = process.env.CRENEL_BROWSER;

test("explore.dom-xss proves DOM XSS when the page reflects a param into a DOM sink", async (t) => {
  if (!PW || !CHR) { t.skip("set CRENEL_PLAYWRIGHT and CRENEL_BROWSER to run the DOM-XSS browser test"); return; }
  const srv = createServer((req, res) => {
    const u = new URL(req.url!, "http://x");
    const q = u.searchParams.get("q") ?? "";
    const safe = u.pathname === "/safe" || u.pathname === "/strict/safe";
    // A server that reads the value too and fails on a quote: its error page carries no script.
    if (u.pathname.startsWith("/strict") && /['"]/.test(q)) { res.writeHead(500, { "content-type": "text/html" }); return res.end("<html><body>syntax error</body></html>"); }
    res.writeHead(200, { "content-type": "text/html" });
    // DOM sink: the page's own JS writes q into innerHTML (vulnerable) or textContent (safe).
    res.end(`<!doctype html><html><body><div id=o></div><script>
      var q=new URLSearchParams(location.search).get('q')||'';
      document.getElementById('o').${safe?'textContent':'innerHTML'}=q;
    </script></body></html>`);
  });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`;
  const dir = mkdtempSync(join(tmpdir(), "crenel-dx-"));
  try {
    const env: ValidatorEnv = { scope: new Scope({ allowedHosts: ["127.0.0.1"], allowPrivate: true, stagingUrl: base }), projectDir: dir, stagingUrl: base, checks: [], options: { explore: { domXssPlaywright: PW, domXssBrowser: CHR } } };
    const mk = (path: string): Claim => ({ id: "d", class: "explore.dom-xss", source: "llm", detail: { url: path, param: "q" } });
    const vuln = await validateClaim(mk("/"), env);
    if (vuln.validator && /no browser|browser error/.test(vuln.reason)) { t.skip(`browser unavailable: ${vuln.reason}`); return; }
    assert.equal(vuln.state, "proven", vuln.reason);
    const safe = await validateClaim(mk("/safe"), env);
    assert.equal(safe.state, "unproven", "a textContent sink must not be proven");
    // The page is rendered only for a value without a quote: the quote-free payload reaches the sink.
    const strict = await validateClaim(mk("/strict"), env);
    assert.equal(strict.state, "proven", strict.reason);
    assert.match(strict.evidence?.request ?? "", /source/, "proven by the payload that carries no quote");
    assert.doesNotMatch(decodeURIComponent(strict.evidence?.request ?? ""), /['"]/);
    assert.equal((await validateClaim(mk("/strict/safe"), env)).state, "unproven", "the same page with a textContent sink is not proven");
  } finally { srv.close(); rmSync(dir, { recursive: true, force: true }); }
});

test("cookiePairs, domXssPayloads: the cookies of a header, and one payload per place a sink writes to", () => {
  assert.deepEqual(cookiePairs("sid=abc; theme=dark;  jwt=a.b=c ; ; novalue"), [["sid", "abc"], ["theme", "dark"], ["jwt", "a.b=c"]]);
  assert.deepEqual(cookiePairs(""), []);
  const p = domXssPayloads("n1");
  assert.equal(p.length, 4);
  assert.ok(p.every((x) => x.includes("alert('n1')") || x.includes("alert(/n1/.source)")));
  assert.match(p[1]!, /^<\/option><\/select><\/textarea><\/title><img\//);
  assert.ok(p.every((x) => !/\s/.test(x)), "no payload carries a space: a query string would turn it into a plus sign");
  assert.equal(p[2], "<img/src/onerror=alert(/n1/.source)>", "one payload carries no quote of either kind");
  assert.match(p[3]!, /^javascript:/);
  // A nonce that is not letters and digits has no spelling as a regular expression: the quote-free payload is left out.
  assert.equal(domXssPayloads("a/b").length, 3);
  assert.ok(domXssPayloads("a/b").every((x) => x.includes("alert('a/b')")));
  // As a component every reserved character is encoded; as typed, only what would end the value or the address.
  assert.equal(spellInAddress(`<a/b="c">&d#e+f`, "component"), "%3Ca%2Fb%3D%22c%22%3E%26d%23e%2Bf");
  assert.equal(spellInAddress(`<a/b="c">&d#e+f`, "typed"), "%3Ca/b=%22c%22%3E%26d%23e%2Bf");
  assert.equal(decodeURI(spellInAddress(p[1]!, "typed")), p[1]);
  // A cookie is held for a host, not for a port: the same host on another port or scheme would receive it.
  assert.equal(leavesOrigin("http://app.test:8080/x", "http://app.test:8080"), false);
  assert.equal(leavesOrigin("http://app.test:9090/x", "http://app.test:8080"), true);
  assert.equal(leavesOrigin("https://app.test:8080/x", "http://app.test:8080"), true);
  assert.equal(leavesOrigin("http://cdn.test/x", "http://app.test:8080"), false, "another host never receives the cookie: the allowlist decides");
  assert.equal(leavesOrigin("not an address", "http://app.test:8080"), true);
});

test("explore.dom-xss loads a page behind a session as the account, and reaches a sink inside a select", async (t) => {
  if (!PW || !CHR) { t.skip("set CRENEL_PLAYWRIGHT and CRENEL_BROWSER to run the DOM-XSS browser test"); return; }
  const foreign: string[] = [];
  const other = createServer((q, res) => { foreign.push(`${q.url} ${q.headers.cookie ? "with" : "without"} a cookie`); res.end("x"); });
  await new Promise<void>((r) => other.listen(0, "127.0.0.1", r));
  const op = (other.address() as AddressInfo).port;
  // Every signed-in page asks two other places: the target's host on another port, where a browser would send the
  // session cookie, and a host outside the allowlist.
  const asks = `<img src="http://127.0.0.1:${op}/same-host"><img src="http://localhost:${op}/other-host">`;
  const srv = createServer((req, res) => {
    const u = new URL(req.url!, "http://x"), signedIn = /(?:^|;\s*)sid=s-ana(?:;|$)/.test(req.headers.cookie ?? "");
    if (u.pathname === "/session" && req.method === "POST") { res.writeHead(302, { location: "/home", "set-cookie": "sid=s-ana; Path=/; HttpOnly" }); return res.end(); }
    res.writeHead(200, { "content-type": "text/html" });
    // Behind the session, the page's own script writes the parameter into a select: an element alone does not run there.
    if (!signedIn) return res.end("<!doctype html><html><body><form method=post action=/session><input name=username><input name=password type=password></form></body></html>");
    // /whole reads its address decoded as a whole: a slash or an equals sign encoded as a component stays encoded there.
    if (u.pathname === "/whole") return res.end(`<!doctype html><html><body>${asks}<script>var h=location.href,v=decodeURI(h.substring(h.indexOf('lang=')+5));document.write('<select><option>'+v+'</option></select>');</script></body></html>`);
    if (u.pathname === "/hash") return res.end(`<!doctype html><html><body><div id=o></div><script>var v=decodeURIComponent((location.hash.match(/lang=([^&]*)/)||[])[1]||'');document.getElementById('o').innerHTML=v;</script></body></html>`);
    const sink = u.pathname === "/safe" ? "var o=document.createElement('option');o.textContent=v;document.getElementById('s').appendChild(o);" : "document.write('<select><option>'+v+'</option></select>');";
    res.end(`<!doctype html><html><body>${asks}<select id=s></select><script>var v=decodeURIComponent((location.search.match(/lang=([^&]*)/)||[])[1]||'');${sink}</script></body></html>`);
  });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`;
  const dir = mkdtempSync(join(tmpdir(), "crenel-dx-"));
  process.env.CRENEL_TEST_DX_PW = "pw-ana";
  try {
    const env: ValidatorEnv = { scope: new Scope({ allowedHosts: ["127.0.0.1"], allowPrivate: true, allowActiveTesting: true, stagingUrl: base }), projectDir: dir, stagingUrl: base, checks: [],
      options: { explore: { domXssPlaywright: PW, domXssBrowser: CHR }, "authz-matrix": { accounts: { a: { login: { url: "/session", username: "ana", passwordEnv: "CRENEL_TEST_DX_PW", format: "form" } } } } } };
    const mk = (path: string, as?: string): Claim => ({ id: "d", class: "explore.dom-xss", source: "llm", detail: { url: path, param: "lang", ...(as ? { as } : {}) } });
    const vuln = await validateClaim(mk("/page?lang=en", "a"), env);
    if (vuln.validator && /no browser|browser error/.test(vuln.reason)) { t.skip(`browser unavailable: ${vuln.reason}`); return; }
    assert.equal(vuln.state, "proven", vuln.reason);
    assert.match(vuln.reason, /loaded as account A/);
    // Without the account, the browser gets the login wall: the sink is never reached.
    const wall = await validateClaim(mk("/page?lang=en"), env);
    assert.equal(wall.state, "unproven", wall.reason);
    // A sink that writes text is not proven, whoever loads it.
    const safe = await validateClaim(mk("/safe?lang=en", "a"), env);
    assert.equal(safe.state, "unproven", safe.reason);
    assert.match(safe.reason, /loaded as account A, with 4 payloads/);
    const whole = await validateClaim(mk("/whole?lang=en", "a"), env);
    assert.equal(whole.state, "proven", whole.reason);
    // Proven by the spelling typed in the address bar: the slash and the equals sign went as they are.
    assert.match(String(whole.evidence?.request), /img\/src=/);
    // A hash route: the payload is in the fragment, and the recorded request keeps it.
    const hash = await validateClaim({ id: "d", class: "explore.dom-xss", source: "llm", detail: { url: "/hash#/view?lang=en", param: "lang", as: "a" } }, env);
    assert.equal(hash.state, "proven", hash.reason);
    assert.match(String(hash.evidence?.request), /^GET \/hash#\/view\?lang=.*alert/);
    assert.deepEqual(foreign, [], "neither the other port of the target's host nor the host outside the allowlist was reached");
  } finally { srv.close(); other.close(); rmSync(dir, { recursive: true, force: true }); delete process.env.CRENEL_TEST_DX_PW; }
});
