import { test } from "node:test";
import assert from "node:assert/strict";
import { signupControls, signupPrivOracle } from "./signup.js";

const G = "http://x/admin";
const to = (location: string) => ({ status: 302, body: "", location });
const s = (status: number, body = "") => ({ status, body });
const inn = { session: true, shape: "302 /dashboard" }, wrong = { shape: "302 /login" };
const base = { gateUrl: G, anon: to("/login"), member: s(403), plainLogin: inn, wrongLogin: wrong, plain1: s(403), plain2: s(403), raisedLogin: inn };

test("signup-privilege: the gate opens only for the account signed up with the field", () => {
  const r = signupPrivOracle({ ...base, raised: s(200, "console") });
  assert.equal(r.verdict, "escalated");
  assert.match(r.reason, /answers the account signed up with the field \(HTTP 200\)/);
  // An application that refuses by sending everyone to the same page: the shapes still agree.
  assert.equal(signupPrivOracle({ ...base, member: to("/home"), plain1: to("/home"), plain2: to("http://x/home/"), raised: s(200) }).verdict, "escalated");
});

test("signup-privilege: the field changes nothing, and that is a result", () => {
  const r = signupPrivOracle({ ...base, raised: s(403) });
  assert.equal(r.verdict, "denied");
  assert.equal(r.held, true);
  // An error is not a denial: the test did not show the boundary holding.
  assert.equal(signupPrivOracle({ ...base, raised: s(500) }).held, undefined);
});

test("signup-privilege: no proof without its controls", () => {
  // The gate answers everyone: not a boundary.
  assert.match(signupPrivOracle({ ...base, anon: s(200), raised: s(200) }).reason, /does not refuse a caller with no session/);
  // An ordinary account passes it: a session is all it asks.
  assert.match(signupPrivOracle({ ...base, member: s(200), raised: s(200) }).reason, /does not refuse the declared account/);
  // A new account passes it without the field: the field is not what opens it.
  const open = signupPrivOracle({ ...base, plain1: s(200), plain2: s(200), raised: s(200) });
  assert.equal(open.verdict, "denied");
  assert.match(open.reason, /without the field reaches the gate/);
  // The control account never got a session, or its login is answered as a wrong password is: it is a visitor,
  // and a visitor's denial says nothing of an account.
  assert.match(signupPrivOracle({ ...base, plainLogin: { session: false, shape: "302 /login" }, raised: s(200) }).reason, /did not get a session/);
  const out = signupPrivOracle({ ...base, plainLogin: { session: true, shape: "302 /login" }, raised: s(200) });
  assert.equal(out.verdict, "lead");
  assert.match(out.reason, /not shown to be signed in/);
  // The two accounts must have logged in the same way, or they are not two of a kind.
  assert.match(signupPrivOracle({ ...base, raisedLogin: { session: true, shape: "302 /verify" }, raised: s(200) }).reason, /does not log in as the other did/);
  assert.equal(signupPrivOracle({ ...base, raisedLogin: { session: false, shape: "302 /dashboard" }, raised: s(200) }).verdict, "lead");
  // A denial that changes between two reads is no baseline.
  assert.equal(signupPrivOracle({ ...base, plain1: s(403), plain2: s(404), raised: s(200) }).verdict, "lead");
  // A redirect to the gate's own path is not a denial.
  assert.equal(signupPrivOracle({ ...base, anon: to("/admin/"), raised: s(200) }).verdict, "lead");
});

test("signupControls: before any account exists, only the boundary is judged", () => {
  assert.equal(signupControls({ gateUrl: G, anon: to("/login"), member: s(403) }), null);
  assert.equal(signupControls({ gateUrl: G, anon: s(200), member: s(403) })?.verdict, "lead");
  assert.equal(signupControls({ gateUrl: G, anon: s(401), member: s(200) })?.verdict, "lead");
});
