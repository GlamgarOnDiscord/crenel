import { test } from "node:test";
import assert from "node:assert/strict";
import { crossWriteOracle, stoodAt, shows } from "./xwrite.js";

const r = (status: number, o: unknown = {}) => ({ status, body: JSON.stringify(o) });

test("cross-write DELETE: gone only after the attacker's delete -> written; kept -> denied; gone after anonymous -> anon-written", () => {
  assert.equal(crossWriteOracle({ method: "DELETE", before: r(200), afterAnon: r(200), attacker: r(204), after: r(404) }).verdict, "written");
  assert.equal(crossWriteOracle({ method: "DELETE", before: r(200), afterAnon: r(200), attacker: r(403), after: r(200) }).verdict, "denied");
  assert.equal(crossWriteOracle({ method: "DELETE", before: r(200), afterAnon: r(404), attacker: r(204), after: r(404) }).verdict, "anon-written");
  assert.equal(crossWriteOracle({ method: "DELETE", before: r(404), afterAnon: r(404), attacker: r(204), after: r(404) }).verdict, "lead", "the owner never read it");
});

test("cross-write PUT: the field takes the attacker's value only after the attacker's write -> written", () => {
  const b = (q: number) => r(200, { data: { id: 1, quantity: q } });
  assert.equal(crossWriteOracle({ method: "PUT", field: "quantity", value: 9, before: b(1), afterAnon: b(1), attacker: r(200), after: b(9) }).verdict, "written");
  assert.equal(crossWriteOracle({ method: "PUT", field: "quantity", value: 9, before: b(1), afterAnon: b(1), attacker: r(403), after: b(1) }).verdict, "denied");
  assert.equal(crossWriteOracle({ method: "PUT", field: "quantity", value: 1, before: b(1), afterAnon: b(1), attacker: r(200), after: b(1) }).verdict, "lead", "no change possible to see");
  assert.equal(crossWriteOracle({ method: "PATCH", field: "quantity", value: 9, before: b(1), afterAnon: b(9), attacker: r(200), after: b(9) }).verdict, "anon-written");
});

test("cross-write DELETE on an application that answers 200 with its shell for a missing object: the owner's unique value decides", () => {
  const obj = r(200, { content: "cru123" }), shell = { status: 200, body: "<!DOCTYPE html><div id=root></div>" };
  assert.equal(crossWriteOracle({ method: "DELETE", before: obj, afterAnon: obj, attacker: r(200, true), after: shell, unique: "cru123" }).verdict, "written");
  assert.equal(crossWriteOracle({ method: "DELETE", before: obj, afterAnon: obj, attacker: r(200, true), after: obj, unique: "cru123" }).verdict, "denied", "still served");
  assert.equal(crossWriteOracle({ method: "DELETE", before: obj, afterAnon: obj, attacker: r(403), after: shell, unique: "cru123" }).verdict, "denied", "the attacker's DELETE was refused");
  assert.equal(crossWriteOracle({ method: "DELETE", before: obj, afterAnon: obj, attacker: r(200, true), after: shell }).verdict, "denied", "no unique value to follow");
  assert.equal(crossWriteOracle({ method: "DELETE", before: obj, afterAnon: obj, attacker: r(200, true), after: { status: 500, body: "error" }, unique: "cru123" }).verdict, "denied", "a failed read is not an absence");
});

test("cross-write: a value shown in the owner's page and not in its empty control is written only when the attacker's write alone brings it", () => {
  const page = (city: string) => ({ status: 200, body: `<li>City: ${city}</li><form><input name="newCity" value=""></form>` });
  const o = (after: string, anon = "Lyon") => crossWriteOracle({ method: "POST", field: "newCity", value: "w-3f9a11c2", before: page("Lyon"), afterAnon: page(anon), attacker: { status: 302, body: "" }, after: page(after) });
  assert.equal(o("w-3f9a11c2").verdict, "written");
  assert.match(o("w-3f9a11c2").reason, /leaves the control "newCity" empty/);
  assert.equal(o("Lyon").verdict, "denied");
  assert.notEqual(o("w-3f9a11c2", "w-3f9a11c2").verdict, "written", "the anonymous write brought it too: not the attacker's doing");
  // A value too short to be told from the page's own text is not looked for.
  assert.equal(crossWriteOracle({ method: "POST", field: "newCity", value: "zq", before: page("Paris"), afterAnon: page("Paris"), attacker: { status: 302, body: "" }, after: page("zq") }).verdict, "denied");
  // A value the page escapes for HTML is the same value.
  const amp = crossWriteOracle({ method: "POST", field: "newCity", value: "A&B <w-77c1>", before: page("Paris"), afterAnon: page("Paris"), attacker: { status: 302, body: "" }, after: page("A&amp;B &lt;w-77c1&gt;") });
  assert.equal(amp.verdict, "written", amp.reason);
});

test("stoodAt: what the page showed where the written value now shows, or nothing when it cannot be told", () => {
  const page = (email: string, extra = "") => `<h1>My account</h1><ul><li>Email: ${email}</li><li>City: Lyon</li></ul>${extra}`;
  assert.equal(stoodAt(page("ben@x.io"), page("probe@example.org"), "probe@example.org"), "ben@x.io");
  assert.equal(stoodAt(page("ben@x.io"), page("ben@x.io"), "probe@example.org"), undefined, "the value is not shown");
  // Shown at two places that held two different texts: nothing is taken.
  assert.equal(stoodAt(page("ben@x.io", "<p>Reply to: other@x.io</p>"), page("probe@example.org", "<p>Reply to: probe@example.org</p>"), "probe@example.org"), undefined);
  // The same text at both places is one answer.
  assert.equal(stoodAt(page("ben@x.io", "<p>Reply to: ben@x.io</p>"), page("probe@example.org", "<p>Reply to: probe@example.org</p>"), "probe@example.org"), "ben@x.io");
  // What stood there must not cross a tag.
  assert.equal(stoodAt("<ul><li>Email: </li><li>ben</li><li>City: Lyon</li></ul>", "<ul><li>Email: probe@example.org</li><li>City: Lyon</li></ul>", "probe@example.org"), undefined);
  assert.equal(stoodAt("x", "y", ""), undefined);
  // Found where the page escapes the value, and returned as a browser shows it: it goes back in a form.
  assert.equal(stoodAt(page("Tom &amp; Co &lt;sales&gt;"), page("it&#039;s-probe"), "it's-probe"), "Tom & Co <sales>");
  assert.equal(shows("<li>it&#x27;s</li>", "it's"), true);
  assert.equal(shows("<li>its</li>", "it's"), false);
  // Only the text a page renders shows a value: not an attribute, a script, a style or a comment.
  for (const hidden of [`<a title="w-probe-1">x</a>`, `<script>var last = "w-probe-1";</script><p>x</p>`, `<!-- w-probe-1 > --><p>x</p>`, `<style>.a::after{content:"w-probe-1"}</style>`]) assert.equal(shows(hidden, "w-probe-1"), false, hidden);
  assert.equal(shows(`<script>var a = 1;</script><p>w-probe-1</p><!-- c -->`, "w-probe-1"), true);
  const own = { status: 200, body: `<li>City: Paris</li><form><input name="newCity" value=""></form>` };
  const hid = crossWriteOracle({ method: "POST", field: "newCity", value: "w-probe-77c1", before: own, afterAnon: own, attacker: { status: 302, body: "" }, after: { status: 200, body: `${own.body}<script>var lastTried = "w-probe-77c1";</script>` } });
  assert.notEqual(hid.verdict, "written", hid.reason);
});
