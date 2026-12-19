import { test } from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { Scope } from "../core/scope.js";
import { ensureSessions, forgetSession, jwtExpiry, needsLogin, sessionToken } from "./sessions.js";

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
