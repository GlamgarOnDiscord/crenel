import { test } from "node:test";
import assert from "node:assert/strict";
import { crossSiteCookies, forgedFields, csrfOracle, type Read } from "./csrf.js";

const clean: Read = { status: 200, control: false, forged: false };
const base = { method: "POST", contentType: "application/x-www-form-urlencoded", cookie: "sid=abc", unset: [], withheld: [], before: clean, afterControl: clean, after: { ...clean, forged: true }, forgedStatus: 200 };

test("crossSiteCookies sends what a browser sends from another site, by SameSite and method", () => {
  const set = ["sid=s1; Path=/; HttpOnly", "pref=dark; SameSite=None; Secure", "lax=l1; SameSite=Lax", "strict=x1; SameSite=Strict", "gone=; Max-Age=0"];
  const post = crossSiteCookies(set, "POST");
  assert.equal(post.cookie, "sid=s1; pref=dark");
  assert.deepEqual(post.unset, ["sid"]);
  assert.deepEqual(post.withheld, ["lax", "strict"]);
  const get = crossSiteCookies(set, "GET");
  assert.equal(get.cookie, "sid=s1; pref=dark; lax=l1");
  assert.deepEqual(get.withheld, ["strict"]);
  assert.equal(crossSiteCookies(["sid=s1; SameSite=Strict"], "GET").cookie, "");
  // The last header for a name wins, as in a browser.
  assert.equal(crossSiteCookies(["sid=old", "sid=new; SameSite=Lax"], "POST").cookie, "");
});

test("forgedFields writes the unique value and replaces what reads as a token", () => {
  const r = forgedFields([["name", "cr__UNIQUE__"], ["_csrf", "9f8a7b6c5d4e3f2a1b0c"], ["city", "Nantes"], ["zip", "44000"], ["note", "aaaaaaaaaaaaaaaaaaaaaaaa"]], "u1", (n) => "0".repeat(n));
  assert.deepEqual(r.fields, [["name", "cru1"], ["_csrf", "0".repeat(20)], ["city", "Nantes"], ["zip", "44000"], ["note", "aaaaaaaaaaaaaaaaaaaaaaaa"]]);
  assert.deepEqual(r.replaced, ["_csrf"]);
});

test("csrfOracle proves only a write the cookie alone carries, with the cookieless control left out", () => {
  assert.equal(csrfOracle(base).verdict, "proven");
  assert.match(csrfOracle({ ...base, unset: ["sid"] }).reason, /no SameSite attribute/);
  // The same write with no cookie already lands: open to anyone, never called a forgery.
  assert.equal(csrfOracle({ ...base, afterControl: { ...clean, control: true } }).verdict, "open");
  // Nothing landed and the server said no: a negative result. Answered 200 with nothing to see: not judged.
  assert.equal(csrfOracle({ ...base, after: clean, forgedStatus: 403 }).verdict, "refuted");
  assert.equal(csrfOracle({ ...base, after: clean, forgedStatus: 200 }).verdict, "lead");
});

test("csrfOracle refuses what a foreign page cannot send, and a browser that keeps the cookie back", () => {
  assert.equal(csrfOracle({ ...base, method: "PUT" }).verdict, "lead");
  assert.equal(csrfOracle({ ...base, contentType: "application/json" }).verdict, "lead");
  assert.equal(csrfOracle({ ...base, contentType: "text/plain; charset=utf-8" }).verdict, "proven");
  assert.equal(csrfOracle({ ...base, method: "GET", contentType: undefined }).verdict, "proven");
  const kept = csrfOracle({ ...base, cookie: "", withheld: ["sid"] });
  assert.equal(kept.verdict, "refuted");
  assert.match(kept.reason, /SameSite keeps sid back/);
});

test("csrfOracle needs a read that works and does not already hold the values", () => {
  assert.equal(csrfOracle({ ...base, before: { ...clean, status: 302 } }).verdict, "lead");
  assert.equal(csrfOracle({ ...base, before: { ...clean, forged: true } }).verdict, "lead");
  assert.equal(csrfOracle({ ...base, after: { status: 500, control: false, forged: false } }).verdict, "lead");
});
