import { test } from "node:test";
import assert from "node:assert/strict";
import { jwtExpiry, needsLogin, sessionToken } from "./sessions.js";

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
