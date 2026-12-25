import { test } from "node:test";
import assert from "node:assert/strict";
import { crossSiteCookies, forgedFields, forgedText, forgedUrl, csrfOracle, type Read } from "./csrf.js";

const clean: Read = { status: 200, control: false, forged: false };
const base = { method: "POST", contentType: "application/x-www-form-urlencoded", cookie: "sid=abc", unset: [], withheld: [], unsure: [], before: clean, afterControl: clean, after: { ...clean, forged: true }, forgedStatus: 200 };

const LOGIN = "https://app.test/login", WRITE = "https://app.test/notes";

test("crossSiteCookies sends what a browser sends from another site, by SameSite and method", () => {
  const set = ["sid=s1; Path=/; HttpOnly", "pref=dark; SameSite=None; Secure", "lax=l1; SameSite=Lax", "strict=x1; SameSite=Strict", "gone=; Max-Age=0"];
  const post = crossSiteCookies(set, "POST", LOGIN, WRITE);
  assert.equal(post.cookie, "sid=s1; pref=dark");
  assert.deepEqual(post.unset, ["sid"]);
  assert.deepEqual(post.withheld, ["lax (SameSite=Lax)", "strict (SameSite=Strict)"]);
  const get = crossSiteCookies(set, "GET", LOGIN, WRITE);
  assert.equal(get.cookie, "sid=s1; pref=dark; lax=l1");
  assert.deepEqual(get.withheld, ["strict (SameSite=Strict)"]);
  assert.equal(crossSiteCookies(["sid=s1; SameSite=Strict"], "GET", LOGIN, WRITE).cookie, "");
  // A SameSite value no browser knows is read as Lax, never as an absent attribute.
  assert.deepEqual(crossSiteCookies(["sid=s1; SameSite=garbage"], "POST", LOGIN, WRITE), { cookie: "", unset: [], withheld: ["sid (SameSite=Lax)"], unsure: [] });
  assert.deepEqual(crossSiteCookies(["sid=s1; SameSite=garbage"], "GET", LOGIN, WRITE).unset, []);
  // The last header for a name wins, as in a browser.
  assert.equal(crossSiteCookies(["sid=old", "sid=new; SameSite=Lax"], "POST", LOGIN, WRITE).cookie, "");
});

test("crossSiteCookies sends a cookie only where it applies: its host, its path, https when it is Secure", () => {
  const one = (sc: string, from = LOGIN, to = WRITE) => crossSiteCookies([sc], "POST", from, to);
  // Secure: https, or a loopback host a browser trusts alike; never plain http elsewhere.
  assert.equal(one("sid=s1; Secure").cookie, "sid=s1");
  assert.equal(one("sid=s1; Secure", "http://127.0.0.1:8080/login", "http://127.0.0.1:8080/notes").cookie, "sid=s1");
  assert.deepEqual(one("sid=s1; Secure", "http://staging.test/login", "http://staging.test/notes"), { cookie: "", unset: [], withheld: ["sid (Secure, over plain http)"], unsure: [] });
  // SameSite=None without Secure: dropped by some browsers, sent by others. Not sent, and said.
  assert.deepEqual(one("sid=s1; SameSite=None"), { cookie: "", unset: [], withheld: [], unsure: ["sid"] });
  // Path: the cookie's own, else the directory of the login.
  assert.equal(one("sid=s1; Path=/notes").cookie, "sid=s1");
  assert.equal(one("sid=s1; Path=/not").cookie, "");
  assert.deepEqual(one("sid=s1; Path=/admin").withheld, ["sid (not for this path)"]);
  assert.equal(one("sid=s1", "https://app.test/auth/login", "https://app.test/auth/notes").cookie, "sid=s1");
  assert.equal(one("sid=s1", "https://app.test/auth/login", WRITE).cookie, "");
  // Host: without a Domain, the login's host alone; with one, the hosts under it; a Domain the login is not under is dropped.
  assert.deepEqual(one("sid=s1", "https://auth.app.test/login", WRITE).withheld, ["sid (not for this host)"]);
  assert.equal(one("sid=s1; Path=/; Domain=.app.test", "https://auth.app.test/login", WRITE).cookie, "sid=s1");
  assert.deepEqual(one("sid=s1; Domain=other.test"), { cookie: "", unset: [], withheld: [], unsure: [] });
});

test("forgedFields writes the unique value and replaces what a foreign page cannot know", () => {
  const r = forgedFields([["name", "cr__UNIQUE__"], ["_csrf", "9f8a7b6c5d4e3f2a1b0c"], ["city", "Nantes"], ["zip", "44000"], ["note", "aaaaaaaaaaaaaaaaaaaaaaaa"], ["authenticity_token", "abc"], ["ref", "QWxhZGRpbjpvcGVuU2VzYW1l"], ["card", "4111111111111111"], ["xsrf", ""]], "u1", (n) => "0".repeat(n));
  assert.deepEqual(r.fields, [["name", "cru1"], ["_csrf", "0".repeat(20)], ["city", "Nantes"], ["zip", "44000"], ["note", "aaaaaaaaaaaaaaaaaaaaaaaa"], ["authenticity_token", "000"], ["ref", "0".repeat(24)], ["card", "0".repeat(16)], ["xsrf", ""]]);
  assert.deepEqual(r.replaced, ["_csrf", "authenticity_token", "ref", "card"]);
});

test("forgedUrl replaces a token in the query or the path and leaves the host alone", () => {
  const zero = (n: number) => "0".repeat(n);
  assert.deepEqual(forgedUrl("/notes/add?text=n__UNIQUE__&csrf_token=ab12&page=2", "u1", zero), { url: "/notes/add?text=nu1&csrf_token=0000&page=2", replaced: ["csrf_token"] });
  assert.deepEqual(forgedUrl("https://staging-host-01.test:8443/do/9f8a7b6c5d4e3f2a1b0c/save?v=__UNIQUE__", "u1", zero), { url: `https://staging-host-01.test:8443/do/${zero(20)}/save?v=u1`, replaced: ["a segment of the path"] });
  assert.deepEqual(forgedUrl("/users/8.json", "u1", zero), { url: "/users/8.json", replaced: [] });
  // A segment of the path made of words is the application's own name, the same for everybody: it is no token.
  assert.deepEqual(forgedUrl("/CustomerPortalApp/account/UpdateEmailAddress.aspx?email=__UNIQUE__", "u1", zero), { url: "/CustomerPortalApp/account/UpdateEmailAddress.aspx?email=u1", replaced: [] });
  assert.deepEqual(forgedUrl("/CustomerPortalApp/UpdateEmailAddress.ASPX?email=__UNIQUE__", "u1", zero), { url: "/CustomerPortalApp/UpdateEmailAddress.ASPX?email=u1", replaced: [] });
  assert.deepEqual(forgedUrl("/account/update-email-address-form/save?v=__UNIQUE__", "u1", zero), { url: "/account/update-email-address-form/save?v=u1", replaced: [] });
  // The same shape as a value is still replaced: in a query, a form or a text a token may stand under any name.
  assert.deepEqual(forgedUrl("/save?v=__UNIQUE__&state=AbcdefghijklLmnop", "u1", zero), { url: `/save?v=u1&state=${zero(17)}`, replaced: ["state"] });
  assert.deepEqual(forgedFields([["v", "__UNIQUE__"], ["state", "AbcdefghijklLmnop"]], "u1", zero), { fields: [["v", "u1"], ["state", zero(17)]], replaced: ["state"] });
  // Letters alone are still a token when they do not read as words: two capitals in a row, a capital last, a digit.
  for (const seg of ["QWxhZGRpbjpvcGVuU2VzYW1l", "aBcDeFgHiJkLmNoPqRsT", "KJHGfdsaQWERtyuiZXCV", "CustomerPortalApp2", "UpdateEmailAddressX"]) assert.deepEqual(forgedUrl(`/do/${seg}/save?v=__UNIQUE__`, "u1", zero), { url: `/do/${zero(seg.length)}/save?v=u1`, replaced: ["a segment of the path"] }, seg);
  assert.deepEqual(forgedUrl("/go?sid=QWxhZGRpbjpvcGVuU2VzYW1l", "u1", zero), { url: `/go?sid=${zero(24)}`, replaced: ["sid"] });
});

test("forgedText replaces through a JSON document, and in any other text", () => {
  const zero = (n: number) => "0".repeat(n);
  const doc = forgedText(JSON.stringify({ note: { text: "n__UNIQUE__", meta: { csrf: "ab12", ids: ["9f8a7b6c5d4e3f2a1b0c", "x"] } }, nonce: 4821, n: 3 }), "u1", zero);
  assert.deepEqual(JSON.parse(doc.text), { note: { text: "nu1", meta: { csrf: "0000", ids: [zero(20), "x"] } }, nonce: 0, n: 3 });
  assert.deepEqual(doc.replaced, ["csrf", "ids", "nonce"]);
  const lines = forgedText("text=n__UNIQUE__\r\n_csrf=ab12\r\nref=9f8a7b6c5d4e3f2a1b0c\r\ncity=Nantes", "u1", zero);
  assert.equal(lines.text, `text=nu1\r\n_csrf=0000\r\nref=${zero(20)}\r\ncity=Nantes`);
  assert.deepEqual(lines.replaced, ["_csrf", "a value of the text"]);
});

test("csrfOracle proves only a write the cookie alone carries, with the cookieless control left out", () => {
  assert.equal(csrfOracle(base).verdict, "proven");
  assert.match(csrfOracle({ ...base, unset: ["sid"] }).reason, /no SameSite attribute/);
  // The same write with no cookie already lands: open to anyone, never called a forgery.
  assert.equal(csrfOracle({ ...base, afterControl: { ...clean, control: true } }).verdict, "open");
  // The same when the cookieless write only shows in the last read, beside the forged one.
  assert.equal(csrfOracle({ ...base, after: { status: 200, control: true, forged: true } }).verdict, "open");
  // Nothing landed and the server said no: a negative result. Answered 200 with nothing to see: not judged.
  assert.equal(csrfOracle({ ...base, after: clean, forgedStatus: 403 }).verdict, "refuted");
  assert.equal(csrfOracle({ ...base, after: clean, forgedStatus: 200 }).verdict, "lead");
});

test("csrfOracle refuses what a foreign page cannot send, and a browser that keeps the cookie back", () => {
  assert.equal(csrfOracle({ ...base, method: "PUT" }).verdict, "lead");
  assert.equal(csrfOracle({ ...base, contentType: "application/json" }).verdict, "lead");
  assert.equal(csrfOracle({ ...base, contentType: "text/plain; charset=utf-8" }).verdict, "proven");
  assert.equal(csrfOracle({ ...base, method: "GET", contentType: undefined }).verdict, "proven");
  const kept = csrfOracle({ ...base, cookie: "", withheld: ["sid (SameSite=Strict)"] });
  assert.equal(kept.verdict, "refuted");
  assert.match(kept.reason, /keeps back sid \(SameSite=Strict\)/);
  // A SameSite=None cookie without Secure is not sent, and nothing is concluded from its absence.
  assert.equal(csrfOracle({ ...base, cookie: "", unsure: ["sid"] }).verdict, "lead");
  assert.equal(csrfOracle({ ...base, cookie: "lang=fr", unsure: ["sid"], after: clean, forgedStatus: 403 }).verdict, "lead");
});

test("csrfOracle needs a read that works and does not already hold the values", () => {
  assert.equal(csrfOracle({ ...base, before: { ...clean, status: 302 } }).verdict, "lead");
  assert.equal(csrfOracle({ ...base, before: { ...clean, forged: true } }).verdict, "lead");
  assert.equal(csrfOracle({ ...base, after: { status: 500, control: false, forged: false } }).verdict, "lead");
});
