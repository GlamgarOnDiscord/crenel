import { test } from "node:test";
import assert from "node:assert/strict";
import { fixationOracle, heldCookies, readerOf, type Page } from "./fixation.js";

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
  assert.deepEqual([...heldCookies(["sid=v1; Path=/", "form=f1; Path=/auth", "x=1; Domain=other.test"], at, to)], [["sid", "v1"]]);
  // The directory of the page that set it, when the cookie names no path.
  assert.deepEqual([...heldCookies(["sid=v1"], at, to)], []);
  assert.deepEqual([...heldCookies(["sid=v1"], "https://app.test/", to)], [["sid", "v1"]]);
  // A later answer replaces a value and deletes a cookie it expires.
  const jar = heldCookies(["sid=v1; Path=/", "csrf=c1; Path=/"], at, to);
  assert.deepEqual([...heldCookies(["sid=v2; Path=/", "csrf=; Max-Age=0; Path=/"], at, to, jar)], [["sid", "v2"]]);
});
