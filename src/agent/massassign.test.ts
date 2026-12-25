import { test } from "node:test";
import assert from "node:assert/strict";
import { massAssignOracle, fieldValue, labelledValue, typedLike, canonical, buildBody } from "./massassign.js";

test("fieldValue reads a value a page prints after its label, when no form control holds it", () => {
  const page = `<html><body><ul><li><a href="/mail">Email</a></li></ul><h2>Profile</h2>UserName : ana<br>Email : a&amp;b@example.test<br/>About :<br>
    <table><tr><th>Phone</th><td>0102</td></tr><tr><td><b>City:</b></td><td> Nantes&nbsp;</td></tr></table><script>var s = "Plan : gold";</script></body></html>`;
  assert.equal(fieldValue(page, "username"), "ana", "the label is read whatever its case");
  assert.equal(fieldValue(page, "phone"), "0102", "a cell that holds the label alone is followed by its value");
  assert.equal(fieldValue(page, "city"), "Nantes");
  assert.equal(fieldValue(page, "plan"), undefined, "a script is not what the page shows");
  assert.equal(fieldValue(page, "missing"), undefined);
  assert.equal(fieldValue(page, "email"), undefined, "a menu entry and a line read the same label with two values: which is the object's cannot be told");
  assert.equal(labelledValue("<p>Email : a@example.test</p><p>Email: a@example.test</p>", "email"), "a@example.test");
  assert.equal(labelledValue("Email : a@example.test", "email"), undefined, "plain text is not a page");
  assert.equal(fieldValue(`<p>phone : 0102</p><form><input name="phone" value="0304"></form>`, "phone"), "0304", "a form control comes first");
  assert.equal(fieldValue(`<p>q : c</p><input name="q" value="a"><input name="q" value="b">`, "q"), undefined, "two controls that disagree are not settled by a label");
  // A separator in a run of its own is stepped over, and a run that ends on one is another label.
  assert.equal(labelledValue("<p><span>Email</span>: ana@example.test</p>", "email"), "ana@example.test");
  assert.equal(labelledValue("<p><b>Email</b> : <i>ana@example.test</i></p>", "email"), "ana@example.test");
  assert.equal(labelledValue("<dl><dt>Email</dt><dt>Phone:</dt><dd>0102</dd></dl>", "email"), undefined);
  assert.equal(labelledValue("<p>Email :</p><p>Phone :</p><p>0102</p>", "email"), undefined);
});

test("typedLike: a value read from a page is put back as the kind the write gave", () => {
  assert.equal(typedLike("100", 5), 100);
  assert.equal(typedLike("True", false), true);
  assert.equal(typedLike("100", "x"), "100");
  assert.equal(typedLike("abc", 5), "abc", "text that is no number stays text");
  assert.equal(typedLike("", 5), "");
  assert.equal(typedLike(7, "x"), 7, "a value read from JSON keeps its type");
  assert.equal(typedLike(null, 5), null);
});

test("fieldValue reads a server-rendered form: the control named like the field", () => {
  const page = `<html><form method="post"><input type="hidden" name="id" value="7"><input name='email' type="text" value="a&amp;b@example.test">
    <input type="password" name="password" value="x"><textarea name="bio">\nline &lt;1&gt;</textarea>
    <select name="plan"><option value="free">Free</option><option value="pro" selected>Pro</option></select>
    <input type="radio" name="tier" value="1"><input type="radio" name="tier" value="2" checked></form></html>`;
  assert.equal(fieldValue(page, "email"), "a&b@example.test");
  assert.equal(fieldValue(page, "id"), "7");
  assert.equal(fieldValue(page, "bio"), "line <1>");
  assert.equal(fieldValue(page, "plan"), "pro");
  assert.equal(fieldValue(page, "tier"), "2");
  assert.equal(fieldValue(page, "password"), undefined, "a password box is never the object's value");
  assert.equal(fieldValue(page, "missing"), undefined);
  assert.equal(fieldValue(`<input name="q" value="a"><input name="q" value="b">`, "q"), undefined, "two controls, two values: which is the object's cannot be told");
  assert.equal(fieldValue("email: a@example.test", "email"), undefined, "plain text is not a form");
  assert.equal(fieldValue(`<select name="lang"><option value="fr">Français</option><option value="en">English</option></select>`, "lang"), "fr", "no option marked: the first one is shown");
  assert.equal(fieldValue(`<input name="x" value="a&#x110000;b&#65;">`, "x"), "a&#x110000;bA", "a reference to no character is left as it is");
});

test("fieldValue reads scalars at any depth", () => {
  assert.equal(fieldValue('{"role":"user"}', "role"), "user");
  assert.equal(fieldValue('{"user":{"isAdmin":false}}', "isAdmin"), "false");
  assert.equal(fieldValue('{"data":[{"credits":10}]}', "credits"), "10");
  assert.equal(fieldValue('{"a":1}', "role"), undefined);
  assert.equal(fieldValue("not json", "role"), undefined);
  assert.equal(fieldValue('{"role":{"x":1}}', "role"), undefined); // object value is not scalar
});

test("canonical normalizes types to what fieldValue returns", () => {
  assert.equal(canonical(true), "true");
  assert.equal(canonical(42), "42");
  assert.equal(canonical("admin"), "admin");
  assert.equal(canonical(null), "null");
});

const read = (field: string, v: unknown) => ({ status: 200, body: JSON.stringify({ [field]: v }) });

test("mass-assignment: field takes the injected value, control stays -> set", () => {
  const r = massAssignOracle({ field: "role", injected: "admin", baseline: read("role", "user"), control: read("role", "user"), injectedRead: read("role", "admin") });
  assert.equal(r.verdict, "set");
});

test("mass-assignment: boolean escalation proven", () => {
  const r = massAssignOracle({ field: "isAdmin", injected: true, baseline: read("isAdmin", false), control: read("isAdmin", false), injectedRead: read("isAdmin", true) });
  assert.equal(r.verdict, "set");
});

test("mass-assignment: field ignored (unchanged) -> lead, not proven", () => {
  const r = massAssignOracle({ field: "role", injected: "admin", baseline: read("role", "user"), control: read("role", "user"), injectedRead: read("role", "user") });
  assert.equal(r.verdict, "lead");
});

test("mass-assignment: control moved the field -> not isolated, lead", () => {
  const r = massAssignOracle({ field: "role", injected: "admin", baseline: read("role", "user"), control: read("role", "editor"), injectedRead: read("role", "admin") });
  assert.equal(r.verdict, "lead");
});

test("mass-assignment: injected equals current value -> lead", () => {
  const r = massAssignOracle({ field: "role", injected: "user", baseline: read("role", "user"), control: read("role", "user"), injectedRead: read("role", "user") });
  assert.equal(r.verdict, "lead");
});

test("mass-assignment: field absent from baseline -> cannot prove", () => {
  const r = massAssignOracle({ field: "role", injected: "admin", baseline: { status: 200, body: '{"name":"x"}' }, control: { status: 200, body: '{"name":"x"}' }, injectedRead: { status: 200, body: '{"name":"x","role":"admin"}' } });
  assert.equal(r.verdict, "lead");
});

test("mass-assignment: baseline not readable -> denied", () => {
  const r = massAssignOracle({ field: "role", injected: "admin", baseline: { status: 403, body: "" }, control: read("role", "user"), injectedRead: read("role", "admin") });
  assert.equal(r.verdict, "denied");
});

test("buildBody: json and form, with and without extra", () => {
  const j = buildBody({ name: "x" }, { role: "admin" }, "json");
  assert.equal(j.contentType, "application/json");
  assert.deepEqual(JSON.parse(j.body), { name: "x", role: "admin" });
  const f = buildBody({ name: "x" }, null, "form");
  assert.equal(f.contentType, "application/x-www-form-urlencoded");
  assert.equal(new URLSearchParams(f.body).get("name"), "x");
  assert.equal(new URLSearchParams(f.body).get("role"), null);
});

test("create mode: the injected value read back where the control has the default is proven; a default equal to it is not", async () => {
  const { createAssignOracle, createdId } = await import("./massassign.js");
  const read = (role: string) => ({ status: 200, body: JSON.stringify({ data: { id: 9, role } }) });
  assert.equal(createAssignOracle({ field: "role", injected: "admin", controlRead: read("customer"), injectedRead: read("admin") }).verdict, "set");
  assert.equal(createAssignOracle({ field: "role", injected: "admin", controlRead: read("admin"), injectedRead: read("admin") }).verdict, "lead");
  assert.equal(createAssignOracle({ field: "role", injected: "admin", controlRead: read("customer"), injectedRead: read("customer") }).verdict, "denied");
  assert.equal(createdId('{"status":"success","data":{"id":28,"role":"admin"}}'), "28");
  assert.equal(createdId('{"_id":"abc"}'), "abc");
  assert.equal(createdId("[]"), undefined);
});
