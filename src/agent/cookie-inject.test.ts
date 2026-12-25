// explore.injection with the probe in a cookie the client sets itself: the cookie is written into the account's own
// jar, the session beside it is kept, and a value only the client's own browser sends is never a reflected XSS.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Scope } from "../core/scope.js";
import { injectParam, validateClaim, withCookies, type Claim, type ValidatorEnv } from "./validators.js";

test("withCookies: a named cookie replaces its namesake where it stands, a new one goes last, and nothing ends the cookie early", () => {
  assert.equal(withCookies("sess=abc; member=1; lang=fr", { member: "2" }), "sess=abc; member=2; lang=fr");
  assert.equal(withCookies("sess=abc", { member: "1 OR 1=1" }), "sess=abc; member=1 OR 1=1");
  assert.equal(withCookies(undefined, { member: "7" }), "member=7");
  assert.equal(withCookies("sess=abc", { member: "1; drop\n\u00e9\u4e2d" }), "sess=abc; member=1%3B drop%0A\u00e9%E4%B8%AD");
  assert.equal(withCookies("sess=abc", { "bad name": "x", "a=b": "x" }), "sess=abc", "a name that is not a cookie name is not written");
  // A character outside the basic plane is one character, and half of one never throws.
  assert.equal(withCookies("", { v: "a\u{1F600}b" }), "v=a%F0%9F%98%80b");
  assert.equal(withCookies("", { v: "a\ud83db" }), "v=a%EF%BF%BDb");
  assert.deepEqual(injectParam({ url: "/p", cookies: { theme: "dark" } }, "member", "9", "cookie"), { url: "/p", method: "GET", cookies: { theme: "dark", member: "9" } });
});

test("injection in a cookie: a number the page trusts from the client's cookie is proven with the session kept, an ignored cookie and a reflected one are not", async () => {
  const rows = ["<li>1 ana</li>", "<li>2 bob</li>", "<li>3 cyd</li>"], seen: string[] = [];
  const srv = createServer((req, res) => {
    const u = new URL(req.url!, "http://x");
    const jar = Object.fromEntries((req.headers.cookie ?? "").split(";").map((c) => c.trim()).filter(Boolean).map((c) => { const i = c.indexOf("="); return [c.slice(0, i), c.slice(i + 1)]; })) as Record<string, string>;
    const send = (b: string) => { res.writeHead(200, { "content-type": "text/html" }); res.end(`<h1>Profile</h1>${b}`); };
    if (jar.sess !== "s-a-91c2d07e44") { res.writeHead(303, { location: "/login" }); return res.end(); }
    const v = jar.member ?? "";
    seen.push(`${u.pathname} ${v}`);
    // The cookie is pasted, unquoted, at the end of a query "where id = <cookie>": the condition it brings is evaluated.
    if (u.pathname === "/profile") {
      const m = /^(\d+)(?:\s+(AND|OR)\s+(\d+)\s*=\s*(\d+))?\s*(?:--.*|#.*)?$/i.exec(v);
      if (!m) { res.writeHead(500); return res.end("query error"); }
      const own = rows[Number(m[1]) - 1] ?? "", holds = m[3] === m[4];
      return send(`<ul>${!m[2] ? own : m[2].toUpperCase() === "AND" ? (holds ? own : "") : holds ? rows.join("") : own}</ul>`);
    }
    // The session decides; the cookie is not read.
    if (u.pathname === "/bound") return send(`<ul>${rows[0]}</ul>`);
    // The cookie comes back in the page as it was sent.
    if (u.pathname === "/echo") return send(`<p>theme: ${jar.theme ?? ""}</p>`);
    res.writeHead(404); res.end();
  });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`;
  const dir = mkdtempSync(join(tmpdir(), "crenel-cookie-inj-"));
  try {
    const env: ValidatorEnv = { scope: new Scope({ allowedHosts: ["127.0.0.1"], allowPrivate: true, stagingUrl: base }), projectDir: dir, stagingUrl: base, checks: [], options: { "authz-matrix": { accounts: { a: { cookie: "sess=s-a-91c2d07e44; member=2; theme=dark" } } } } };
    const mk = (detail: Record<string, unknown>): Claim => ({ id: "c", class: "explore.injection", source: "llm", detail });
    const sqli = await validateClaim(mk({ url: "/profile", param: "member", where: "cookie", as: "a" }), env);
    assert.equal(sqli.state, "proven", sqli.reason);
    assert.match(sqli.reason, /SQL injection/);
    assert.equal(seen[0], "/profile 2", "with no value given, the reference is the cookie the account holds");
    assert.ok(seen.length > 2 && seen.every((s) => s.startsWith("/profile ")), "every probe went with the session beside it");
    const bound = await validateClaim(mk({ url: "/bound", param: "member", where: "cookie", as: "a" }), env);
    assert.equal(bound.state, "unproven", bound.reason);
    // Markup in a cookie of the client's own runs in its own browser only: no reflection probe is sent there.
    seen.length = 0;
    const echo = await validateClaim(mk({ url: "/echo", param: "theme", where: "cookie", as: "a", kind: "xss" }), env);
    assert.equal(echo.state, "unproven", echo.reason);
    assert.deepEqual(seen, [], "no probe sent");
    const every = await validateClaim(mk({ url: "/echo", param: "theme", where: "cookie", as: "a" }), env);
    assert.equal(every.state, "unproven", every.reason);
    assert.doesNotMatch(every.reason, /Reflected XSS/);
    // An empty cookie the account holds is the reference: the first request sends it as the account does.
    seen.length = 0;
    await validateClaim(mk({ url: "/profile", param: "member", where: "cookie", as: "a", kind: "sql" }), { ...env, options: { "authz-matrix": { accounts: { a: { cookie: "sess=s-a-91c2d07e44; member=" } } } } });
    assert.equal(seen[0], "/profile ");
  } finally { srv.close(); rmSync(dir, { recursive: true, force: true }); }
});
