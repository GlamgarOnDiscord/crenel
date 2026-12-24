import { test } from "node:test";
import assert from "node:assert/strict";
import { cookieHeader, fixationOracle, heldCookies, readerOf, type Page } from "./fixation.js";

const page = (status: number, body = "", location?: string): Page => ({ status, body, location });

test("readerOf tells the account from a visitor by status and redirect, else by the words of the page", () => {
  const byStatus = readerOf([page(200, "profile"), page(200, "profile")], [page(302, "", "/login"), page(302, "", "/login")], [])!;
  assert.equal(byStatus(page(200, "anything")), "account");
  assert.equal(byStatus(page(302, "", "/login")), "visitor");
  assert.equal(byStatus(page(302, "", "/expired")), "neither");
  const mine = (tok: string) => `<nav>Signed in <a href="/logout">Log out</a></nav><i>${tok}</i>`, theirs = (tok: string) => `<form>Please sign up or come back</form><i>${tok}</i>`;
  const byWords = readerOf([page(200, mine("a1b2")), page(200, mine("c3d4"))], [page(200, theirs("e5f6")), page(200, theirs("g7h8"))], [])!;
  assert.equal(byWords(page(200, mine("zz99"))), "account");
  assert.equal(byWords(page(200, theirs("zz99"))), "visitor");
  assert.equal(byWords(page(200, "<p>maintenance</p>")), "neither");
  assert.equal(byWords(page(500, mine("zz99"))), "neither");
});

test("readerOf is null when the page does not tell a session", () => {
  const same = page(200, "<h1>welcome</h1>");
  assert.equal(readerOf([same, same], [same, same], []), null);
  assert.equal(readerOf([page(200, "x")], [page(302, "", "/login"), page(302, "", "/login")], []), null, "two reads of each kind");
  assert.equal(readerOf([page(200, "x"), page(500, "x")], [page(302, "", "/login"), page(302, "", "/login")], []), null, "the account's reads disagree");
});

test("fixationOracle proves only a visitor's cookie that the login turned into the account's, with its controls", () => {
  const ok = { before: "visitor", victim: "account", attacker: "account", other: "visitor" } as const;
  assert.equal(fixationOracle(ok).verdict, "proven");
  assert.equal(fixationOracle({ ...ok, attacker: "visitor" }).verdict, "refuted");
  assert.equal(fixationOracle({ ...ok, attacker: "neither" }).verdict, "lead");
  assert.equal(fixationOracle({ ...ok, before: "account" }).verdict, "lead");
  assert.equal(fixationOracle({ ...ok, victim: "visitor" }).verdict, "lead");
  assert.equal(fixationOracle({ ...ok, other: "account" }).verdict, "lead");
});

test("readerOf asks for the account's own name when its page shows it and a visitor's does not", () => {
  const mine = `<nav>dashboard</nav><b>solveig5b</b>`, theirs = `<p>visitor</p>`;
  const byWords = readerOf([page(200, mine), page(200, mine)], [page(200, theirs), page(200, theirs)], ["solveig5b"])!;
  assert.equal(byWords(page(200, mine)), "account");
  // A public page with the account page's words and no name on it was not served to the account.
  assert.equal(byWords(page(200, `<nav>dashboard</nav>`)), "neither");
  const byStatus = readerOf([page(200, mine), page(200, mine)], [page(302, "", "/login"), page(302, "", "/login")], ["solveig5b"])!;
  assert.equal(byStatus(page(200, `<h1>welcome</h1>`)), "neither");
  assert.equal(byStatus(page(200, mine)), "account");
});

test("heldCookies keeps what a browser brings to the login and to the page alike", () => {
  const at = "https://app.test/auth/login", to = [at, "https://app.test/account"];
  assert.equal(cookieHeader(heldCookies(["sid=v1; Path=/", "form=f1; Path=/auth", "x=1; Domain=other.test"], at, to)), "sid=v1");
  // No Path: the cookie is scoped to the directory of the page that set it.
  assert.equal(cookieHeader(heldCookies(["sid=v1"], at, to)), "");
  assert.equal(cookieHeader(heldCookies(["sid=v1"], "https://app.test/", to)), "sid=v1");
  // A later answer replaces a value and deletes a cookie.
  const jar = heldCookies(["sid=v1; Path=/", "csrf=c1; Path=/"], at, to);
  assert.equal(cookieHeader(heldCookies(["sid=v2; Path=/", "csrf=; Max-Age=0; Path=/"], at, to, jar)), "sid=v2");
});

test("heldCookies: a deletion removes the cookie of its own path only, and follows the expiry rules", () => {
  const at = "https://app.test/auth/login", to = [at, "https://app.test/account"], now = Date.parse("2026-06-01T00:00:00Z");
  // The same name deleted under another path leaves the one the proof follows.
  const jar = heldCookies(["sid=v1; Path=/"], at, to, new Map(), now);
  assert.equal(cookieHeader(heldCookies(["sid=; Max-Age=0; Path=/auth"], at, to, jar, now)), "sid=v1");
  assert.equal(cookieHeader(heldCookies(["sid=; Max-Age=0; Path=/"], at, to, jar, now)), "");
  // A host-only cookie and a Domain cookie of one name are two cookies.
  const two = heldCookies(["sid=host; Path=/", "sid=wide; Path=/; Domain=app.test"], at, to, new Map(), now);
  assert.equal(two.size, 2);
  assert.equal(cookieHeader(heldCookies(["sid=x; Path=/; Domain=app.test; Max-Age=0"], at, to, two, now)), "sid=host");
  // Any past date deletes, a future one does not; a positive Max-Age wins over a past Expires; an empty value is a value.
  const held = (sc: string) => cookieHeader(heldCookies([sc], "https://app.test/", to, new Map(), now));
  assert.equal(held("sid=v; Path=/; Expires=Wed, 01 Jan 2020 00:00:00 GMT"), "");
  assert.equal(held("sid=v; Path=/; Expires=Fri, 01 Jan 2100 00:00:00 GMT"), "sid=v");
  assert.equal(held("sid=v; Path=/; Max-Age=3600; Expires=Thu, 01 Jan 1970 00:00:00 GMT"), "sid=v");
  assert.equal(held("sid=v; Path=/; Max-Age=-1; Expires=Fri, 01 Jan 2100 00:00:00 GMT"), "");
  assert.equal(held("sid=v; Path=/; Expires=not a date"), "sid=v");
  assert.equal(held("flag=; Path=/"), "flag=");
  // A replaced cookie keeps its place among cookies of the same path length.
  const order = heldCookies(["sid=host; Path=/", "sid=wide; Path=/; Domain=app.test"], at, to, new Map(), now);
  assert.equal(cookieHeader(heldCookies(["sid=host2; Path=/"], at, to, order, now)), "sid=host2; sid=wide");
  // Two cookies of one name both go, the longer path first.
  assert.equal(cookieHeader(heldCookies(["sid=root; Path=/", "sid=deep; Path=/account"], "https://app.test/", ["https://app.test/account"], new Map(), now)), "sid=deep; sid=root");
});

test("readerOf: names given and none shown to the account alone, the page does not tell the account", () => {
  const page = (status: number, body: string, location?: string): Page => ({ status, body, location });
  // By status alone the page would tell, but it names nobody: with names given, that is not enough.
  assert.equal(readerOf([page(200, "settings"), page(200, "settings")], [page(302, "", "/login"), page(302, "", "/login")], ["solveig5b"]), null);
  // A name a visitor's read shows too is no name of the account's own.
  assert.equal(readerOf([page(200, "hello solveig5b"), page(200, "hello solveig5b")], [page(403, "no, solveig5b"), page(403, "no, solveig5b")], ["solveig5b"]), null);
  assert.ok(readerOf([page(200, "settings"), page(200, "settings")], [page(302, "", "/login"), page(302, "", "/login")], ["", ""]));
});
