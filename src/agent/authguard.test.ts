import { test } from "node:test";
import assert from "node:assert/strict";
import { BURST, GUESSES, guessList, guessOracle, maskPassword, throttleOracle, loginTells, answeredAsAccepted, answeredAsRefused, type Attempt } from "./authguard.js";

const refused: Attempt = { status: 401, opened: false, retryAfter: false };
const opened: Attempt = { status: 200, opened: true, retryAfter: false };
const burst = (n = BURST) => Array.from({ length: n }, () => ({ ...refused }));

test("throttleOracle proves only a full identical burst followed by a working login", () => {
  assert.equal(throttleOracle({ realBefore: opened, wrong: burst(), realAfter: opened }).verdict, "proven");
  assert.equal(throttleOracle({ realBefore: opened, wrong: burst(BURST - 1), realAfter: opened }).verdict, "lead");
  assert.equal(throttleOracle({ realBefore: opened, wrong: burst(), realAfter: null }).verdict, "lead");
  assert.equal(throttleOracle({ realBefore: opened, wrong: burst(), realAfter: refused }).verdict, "refuted");
});

test("throttleOracle reads a 429, a Retry-After, a status change or a server error as not proven", () => {
  const with_ = (a: Attempt) => { const w = burst(); w[7] = a; return throttleOracle({ realBefore: opened, wrong: w, realAfter: opened }); };
  assert.equal(with_({ status: 429, opened: false, retryAfter: false }).verdict, "refuted");
  assert.equal(with_({ status: 401, opened: false, retryAfter: true }).verdict, "refuted");
  assert.equal(with_({ status: 403, opened: false, retryAfter: false }).verdict, "refuted");
  assert.equal(throttleOracle({ realBefore: opened, wrong: burst().map(() => ({ status: 500, opened: false, retryAfter: false })), realAfter: opened }).verdict, "lead");
  assert.equal(throttleOracle({ realBefore: opened, wrong: burst().map(() => opened), realAfter: opened }).verdict, "lead");
});

test("throttleOracle needs a login that worked before the burst, and reads growing delays as a throttle", () => {
  assert.equal(throttleOracle({ realBefore: refused, wrong: burst(), realAfter: refused }).verdict, "lead");
  assert.equal(throttleOracle({ realBefore: null, wrong: burst(), realAfter: opened }).verdict, "lead");
  const slow = burst().map((a, i) => ({ ...a, ms: i < 10 ? 40 : 2500 }));
  assert.equal(throttleOracle({ realBefore: opened, wrong: slow, realAfter: opened }).verdict, "refuted");
  assert.equal(throttleOracle({ realBefore: opened, wrong: burst().map((a) => ({ ...a, ms: 60 })), realAfter: opened }).verdict, "proven");
});

test("guessOracle needs a refused control and one opened guess", () => {
  assert.equal(guessOracle({ control: refused, hit: { index: 3, attempt: refused }, tried: 4 }).verdict, "refuted");
  assert.equal(guessOracle({ control: { status: 429, opened: false, retryAfter: false }, hit: null, tried: 0 }).verdict, "lead");
  assert.equal(guessOracle({ control: { status: 503, opened: false, retryAfter: false }, hit: null, tried: 0 }).verdict, "lead");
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
  assert.ok(l.includes("default") && guessList("a-very-long-account-name@example.test").includes("default"), "the whole common list is tried for every account");
});

test("maskPassword never returns the password", () => {
  assert.equal(maskPassword("changeme"), "c••••••• (8 characters)");
  assert.equal(maskPassword("root"), "•••• (4 characters)");
});

test("loginTells keeps the words only an accepted answer carries, without the accounts' names or what changes each time", () => {
  const ok = (who: string, tok: string) => `<nav>Signed in as ${who} <a href="/logout">Log out</a></nav><input name="csrf" value="${tok}">`;
  const ko = (who: string, tok: string) => `<form><p>Invalid username or password for ${who}</p><input name="csrf" value="${tok}"></form>`;
  const t = loginTells({ accepted: [ok("ana", "k1f9"), ok("ben", "p07q")], refused: [ko("ops", "zz81"), ko("ops", "m3n4")], names: ["ops", "ana", "ben"] })!;
  assert.ok(t.accepted.includes("signed") && t.accepted.includes("logout"));
  assert.ok(t.refused.includes("invalid"));
  for (const w of ["ana", "ben", "ops", "k1f9", "zz81", "csrf", "input"]) assert.ok(!t.accepted.includes(w) && !t.refused.includes(w), w);
  assert.equal(answeredAsAccepted(ok("ops", "q8w2"), t), true, "another account's accepted page");
  assert.equal(answeredAsAccepted(ko("ops", "q8w2"), t), false);
  assert.equal(answeredAsAccepted(`<form><p>Eight characters or more</p></form>`, t), false, "a third page is not a session");
  assert.equal(answeredAsAccepted(`${ok("ops", "a1")}<p>Invalid token</p>`, t), false, "a refusal word on the page");
  assert.equal(answeredAsRefused(ko("vault", "b2"), t), true);
  assert.equal(answeredAsRefused(ok("ops", "b2"), t), false);
  assert.equal(answeredAsRefused(`<form><p>Eight characters or more</p></form>`, t), false, "a third page is not the refusal either");
});

test("answeredAsAccepted lets a few words be the declared accounts' own, never more than one in ten", () => {
  const menu = Array.from({ length: 22 }, (_, i) => `entry${String.fromCharCode(97 + i)}`).join(" ");
  const ok = (who: string) => `<nav>${menu} ${who} qa-team</nav>`, ko = `<form>Invalid login</form>`;
  const t = loginTells({ accepted: [ok("ana"), ok("ben")], refused: [ko, ko], names: ["ana", "ben", "ops"] })!;
  assert.ok(t.accepted.includes("qa") && t.accepted.length >= 20);
  assert.equal(answeredAsAccepted(`<nav>${menu} ops</nav>`, t), true, "the team both test accounts are in is not on another account's page");
  assert.equal(answeredAsAccepted(`<nav>${menu.split(" ").slice(0, 15).join(" ")} ops</nav>`, t), false, "a third of the page missing");
  const few = loginTells({ accepted: ["Signed in qa", "Signed in qa"], refused: [ko, ko], names: [] })!;
  assert.equal(answeredAsAccepted("Signed in", few), false, "with a handful of words, all of them are needed");
});

test("loginTells is null without two answers of each kind, or when no word is the accepted answer's own", () => {
  const form = `<form><input name="username"><input name="password"></form>`;
  assert.equal(loginTells({ accepted: [form], refused: [form, form], names: [] }), null);
  assert.equal(loginTells({ accepted: [form, form], refused: [form, form], names: [] }), null);
  // The accepted page is the refused one without its error: a missing message is not a session.
  assert.equal(loginTells({ accepted: [form, form], refused: [`${form}<p>Invalid</p>`, `${form}<p>Invalid</p>`], names: [] }), null);
  // What the accepted page adds is the account's own name: it tells nothing about another account.
  assert.equal(loginTells({ accepted: [`${form} ana`, `${form} ana`], refused: [form, form], names: ["ana"] }), null);
  // A number alone (a counter, a clock) is not a word.
  assert.equal(loginTells({ accepted: [`${form} 2026`, `${form} 2026`], refused: [form, form], names: [] }), null);
  assert.equal(loginTells({ accepted: [`${form} ٢٠٢٦`, `${form} ٢٠٢٦`], refused: [form, form], names: [] }), null, "in any script");
});
