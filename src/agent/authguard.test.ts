import { test } from "node:test";
import assert from "node:assert/strict";
import { BURST, GUESSES, guessList, guessOracle, maskPassword, throttleOracle, type Attempt } from "./authguard.js";

const refused: Attempt = { status: 401, opened: false, retryAfter: false };
const opened: Attempt = { status: 200, opened: true, retryAfter: false };
const burst = (n = BURST) => Array.from({ length: n }, () => ({ ...refused }));

test("throttleOracle proves only a full identical burst followed by a working login", () => {
  assert.equal(throttleOracle({ wrong: burst(), realAfter: opened }).verdict, "proven");
  assert.equal(throttleOracle({ wrong: burst(BURST - 1), realAfter: opened }).verdict, "lead");
  assert.equal(throttleOracle({ wrong: burst(), realAfter: null }).verdict, "lead");
  assert.equal(throttleOracle({ wrong: burst(), realAfter: refused }).verdict, "refuted");
});

test("throttleOracle reads a 429, a Retry-After, a status change or a server error as not proven", () => {
  const with_ = (a: Attempt) => { const w = burst(); w[7] = a; return throttleOracle({ wrong: w, realAfter: opened }); };
  assert.equal(with_({ status: 429, opened: false, retryAfter: false }).verdict, "refuted");
  assert.equal(with_({ status: 401, opened: false, retryAfter: true }).verdict, "refuted");
  assert.equal(with_({ status: 403, opened: false, retryAfter: false }).verdict, "refuted");
  assert.equal(throttleOracle({ wrong: burst().map(() => ({ status: 500, opened: false, retryAfter: false })), realAfter: opened }).verdict, "lead");
  assert.equal(throttleOracle({ wrong: burst().map(() => opened), realAfter: opened }).verdict, "lead");
});

test("guessOracle needs a refused control and one opened guess", () => {
  assert.equal(guessOracle({ control: refused, hit: { index: 3, attempt: opened }, tried: 4 }).verdict, "proven");
  assert.equal(guessOracle({ control: refused, hit: null, tried: GUESSES }).verdict, "refuted");
  assert.equal(guessOracle({ control: opened, hit: { index: 0, attempt: opened }, tried: 1 }).verdict, "lead");
  assert.equal(guessOracle({ control: null, hit: null, tried: 0 }).verdict, "lead");
});

test("guessList is bounded, starts with the account's own name, and holds no duplicate", () => {
  const l = guessList("kim@example.test");
  assert.equal(l[0], "kim");
  assert.ok(l.length <= GUESSES);
  assert.equal(new Set(l).size, l.length);
  assert.ok(guessList("ab").every((p) => p.length >= 3));
});

test("maskPassword never returns the password", () => {
  assert.equal(maskPassword("changeme"), "c••••••e (8 characters)");
  assert.equal(maskPassword("ab"), "••");
});
