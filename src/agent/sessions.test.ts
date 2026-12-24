import { test } from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { Scope } from "../core/scope.js";
import { ensureSessions, forgetSession, jwtExpiry, needsLogin, sessionCookie, sessionCredential, sessionToken } from "./sessions.js";

const jwt = (payload: object) => `${Buffer.from('{"alg":"HS256"}').toString("base64url")}.${Buffer.from(JSON.stringify(payload)).toString("base64url")}.sig`;

test("jwtExpiry reads exp in milliseconds, and nothing from an opaque token", () => {
  assert.equal(jwtExpiry(jwt({ exp: 1700000000 })), 1700000000000);
  assert.equal(jwtExpiry(jwt({ sub: "x" })), undefined);
  assert.equal(jwtExpiry("opaque-token-value"), undefined);
});

test("a token is renewed when missing or about to expire, kept otherwise", () => {
  const now = 1_000_000;
  assert.equal(needsLogin(undefined, now), true);
  assert.equal(needsLogin({ exp: now + 5_000 }, now), true);
  assert.equal(needsLogin({ exp: now + 60_000 }, now), false);
  assert.equal(needsLogin({}, now), false);
});

test("a declared token wins; an account with only a login has no token until one is obtained", () => {
  assert.equal(sessionToken({ token: "declared" }), "declared");
  assert.equal(sessionToken({ login: { url: "/login", username: "u", passwordEnv: "PW" } }), undefined);
  assert.equal(sessionToken(undefined), undefined);
});

test("the held session is renewed on expiry, on a changed password and for another origin, and kept otherwise", async () => {
  let logins = 0, ttl = 3600;
  const mk = () => createServer((req, res) => {
    let raw = ""; req.on("data", (c) => { raw += c; });
    req.on("end", () => {
      logins++;
      const token = `${Buffer.from('{"alg":"HS256"}').toString("base64url")}.${Buffer.from(JSON.stringify({ sub: "u", n: logins, exp: Math.floor(Date.now() / 1000) + ttl })).toString("base64url")}.signature`;
      res.writeHead(200, { "content-type": "application/json" }); res.end(JSON.stringify({ token }));
    });
  });
  const s1 = mk(), s2 = mk();
  await Promise.all([s1, s2].map((s) => new Promise<void>((r) => s.listen(0, "127.0.0.1", r))));
  const url = (s: typeof s1) => `http://127.0.0.1:${(s.address() as AddressInfo).port}`;
  const scope = (base: string, active = true) => new Scope({ allowedHosts: ["127.0.0.1"], allowPrivate: true, allowActiveTesting: active, stagingUrl: base });
  const acc = { login: { url: "/login", username: "u", passwordEnv: "CRENEL_SESSION_TEST_PW" } };
  const env = { CRENEL_SESSION_TEST_PW: "first-Passw0rd" } as NodeJS.ProcessEnv;
  try {
    await ensureSessions({ a: acc }, scope(url(s1), false), url(s1), env);
    assert.equal(logins, 0, "no login without active mode");
    await ensureSessions({ a: acc }, scope(url(s1)), url(s1), env);
    const first = sessionToken(acc);
    assert.ok(first);
    await ensureSessions({ a: acc }, scope(url(s1)), url(s1), env);
    assert.equal(logins, 1, "a fresh token is kept");
    await ensureSessions({ a: acc }, scope(url(s1)), url(s1), { CRENEL_SESSION_TEST_PW: "second-Passw0rd" } as NodeJS.ProcessEnv);
    assert.equal(logins, 2, "a changed password logs in again");
    await ensureSessions({ a: acc }, scope(url(s2)), url(s2), { CRENEL_SESSION_TEST_PW: "second-Passw0rd" } as NodeJS.ProcessEnv);
    assert.equal(logins, 3, "another origin never reuses the token");
    assert.notEqual(sessionToken(acc), first);
    // An expired token is not returned, and the next call replaces it.
    assert.equal(sessionToken(acc, Date.now() + 2 * 3600_000), undefined);
    await ensureSessions({ a: acc }, scope(url(s2)), url(s2), { CRENEL_SESSION_TEST_PW: "second-Passw0rd" } as NodeJS.ProcessEnv, Date.now() + 2 * 3600_000);
    assert.equal(logins, 4);
    // Another declaration of the same login holds nothing.
    assert.equal(sessionToken({ login: { ...acc.login } }), undefined);
    forgetSession(acc.login);
    assert.equal(sessionToken(acc), undefined);
  } finally { s1.close(); s2.close(); }
});

test("a cookie-only login is carried: both accounts act through their cookie, and a private object read across accounts is proven", async () => {
  const { validateClaim } = await import("./validators.js");
  const { mkdtempSync, rmSync } = await import("node:fs");
  const { tmpdir } = await import("node:os");
  const { join } = await import("node:path");
  const users: Record<string, string> = { ana: "pw-ana", bob: "pw-bob" };
  const who = (c?: string) => /sid=s-(\w+)/.exec(c ?? "")?.[1];
  const seen: string[] = [];
  const srv = createServer((req, res) => {
    let c = ""; req.on("data", (d) => (c += d)); req.on("end", () => {
      const J = (st: number, b: unknown, h: Record<string, string> = {}) => { res.writeHead(st, { "content-type": "application/json", ...h }); res.end(JSON.stringify(b)); };
      if (req.url === "/signin" && req.method === "POST") { const b = JSON.parse(c || "{}") as { username?: string; password?: string }; return b.username && users[b.username] === b.password ? J(200, { ok: true }, { "set-cookie": `sid=s-${b.username}; Path=/; HttpOnly` }) : J(401, { error: "bad" }); }
      const me = who(req.headers.cookie);
      const m = /^\/notes\/(\w+)$/.exec(req.url ?? "");
      if (m) seen.push(`${me ?? "anon"}:${m[1]}`);
      const owners: Record<string, string> = { "1": "ana", "2": "bob" };
      if (m) { if (!me) return J(401, {}); const o = owners[m[1]!]; return o ? J(200, { id: Number(m[1]), owner: o, text: `private note of ${o}` }) : J(404, {}); } // any signed-in account reads any note
      return J(404, {});
    });
  });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`;
  const dir = mkdtempSync(join(tmpdir(), "crenel-cookie-"));
  process.env.CK_PW_A = "pw-ana"; process.env.CK_PW_B = "pw-bob";
  try {
    const accounts = { a: { marker: "ana", login: { url: "/signin", username: "ana", passwordEnv: "CK_PW_A", format: "json" as const } }, b: { marker: "bob", login: { url: "/signin", username: "bob", passwordEnv: "CK_PW_B", format: "json" as const } } };
    const scope = new Scope({ allowedHosts: ["127.0.0.1"], allowPrivate: true, stagingUrl: base, allowActiveTesting: true });
    const lines = await ensureSessions(accounts, scope, base);
    assert.deepEqual(lines, ["account a logged in", "account b logged in"]);
    assert.equal(sessionToken(accounts.a), undefined);
    assert.match(sessionCredential(accounts.a)!, /^cookie sid=s-ana$/);
    // The cookie goes back to the origin that set it, never to another declared host.
    assert.equal(sessionCookie(accounts.a, Date.now(), `${base}/notes/1`), "sid=s-ana");
    assert.equal(sessionCookie(accounts.a, Date.now(), "https://other.example/notes/1"), undefined);
    const env = { scope, projectDir: dir, stagingUrl: base, checks: [], options: { "authz-matrix": { accounts } } };
    const v = await validateClaim({ id: "c1", class: "explore.cross-actor", detail: { url: "/notes/2", owner: "b", attacker: "a" } } as never, env as never);
    assert.equal(v.state, "proven", v.reason);
    // Each account went through its own cookie: the owner and the attacker both read note 2, nobody else did.
    assert.ok(seen.includes("bob:2") && seen.includes("ana:2"), seen.join(","));
    assert.ok(seen.every((s) => /^(ana|bob|anon):/.test(s)), seen.join(","));
  } finally { srv.close(); rmSync(dir, { recursive: true, force: true }); delete process.env.CK_PW_A; delete process.env.CK_PW_B; }
});

test("a session cookie the config declares stands for the account, on the staging origin only", async () => {
  const seen: string[] = [];
  const srv = createServer((req, res) => { seen.push(`${req.url} ${req.headers.cookie ?? "-"}`); res.writeHead(req.headers.cookie === "sid=by-hand; level=low" ? 200 : 302, req.headers.cookie ? {} : { location: "/signin" }); res.end("ok"); });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`;
  try {
    const accounts = { a: { cookie: "sid=by-hand; level=low" }, b: { token: "tok-b", cookie: "sid=unused" } };
    assert.equal(sessionCredential(accounts.a), "cookie sid=by-hand; level=low");
    assert.equal(sessionCookie(accounts.a, Date.now(), `${base}/x`, base), "sid=by-hand; level=low");
    assert.equal(sessionCookie(accounts.a, Date.now(), "https://other.example/x", base), undefined, "another declared host never receives it");
    assert.equal(sessionCookie(accounts.a, Date.now(), `${base}/x`), undefined, "no staging origin to bind it to: not sent");
    assert.equal(sessionCookie(accounts.b, Date.now(), `${base}/x`, base), undefined, "a declared token wins");
    const env = { scope: new Scope({ allowedHosts: ["127.0.0.1"], allowPrivate: true, stagingUrl: base }), stagingUrl: base, options: { "authz-matrix": { accounts } } };
    const { sendAs } = await import("./validators.js");
    assert.equal((await sendAs({ url: "/private" }, "a", env as never)).status, 200);
    assert.ok(seen.includes("/private sid=by-hand; level=low"), seen.join(","));
  } finally { srv.close(); }
});

test("a cookie a login set belongs to the login's own origin, when that is another declared host than the staging URL", async () => {
  const auth = createServer((req, res) => { req.resume(); res.writeHead(200, { "content-type": "application/json", "set-cookie": "sid=from-auth; Path=/" }); res.end("{}"); });
  const app = createServer((_req, res) => { res.writeHead(200); res.end("ok"); });
  await new Promise<void>((r) => auth.listen(0, "127.0.0.1", r));
  await new Promise<void>((r) => app.listen(0, "127.0.0.1", r));
  const authBase = `http://127.0.0.1:${(auth.address() as AddressInfo).port}`, base = `http://127.0.0.1:${(app.address() as AddressInfo).port}`;
  process.env.CK_PW_O = "pw";
  try {
    const accounts = { a: { login: { url: `${authBase}/signin`, username: "ana", passwordEnv: "CK_PW_O", format: "json" as const } } };
    const scope = new Scope({ allowedHosts: ["127.0.0.1"], allowPrivate: true, stagingUrl: base, allowActiveTesting: true });
    assert.deepEqual(await ensureSessions(accounts, scope, base), ["account a logged in"]);
    assert.equal(sessionCookie(accounts.a, Date.now(), `${authBase}/me`, base), "sid=from-auth");
    assert.equal(sessionCookie(accounts.a, Date.now(), `${base}/me`, base), undefined, "the staging origin did not set it");
  } finally { auth.close(); app.close(); delete process.env.CK_PW_O; }
});
