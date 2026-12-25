import { test } from "node:test";
import assert from "node:assert/strict";
import { gateDenied, privEscOracle } from "./privesc.js";
const o = (s: number) => ({ status: s, body: "" });

test("priv-esc: denied twice then allowed after the write -> escalated", () => {
  assert.equal(privEscOracle({ gateBefore1: o(403), gateBefore2: o(403), gateAfter: o(200), gateAnon: o(401) }).verdict, "escalated");
});
test("priv-esc: still denied after -> denied", () => {
  assert.equal(privEscOracle({ gateBefore1: o(403), gateBefore2: o(403), gateAfter: o(403), gateAnon: o(401) }).verdict, "denied");
});
test("priv-esc: reachable before the write -> denied (no boundary crossed)", () => {
  assert.equal(privEscOracle({ gateBefore1: o(200), gateBefore2: o(200), gateAfter: o(200), gateAnon: o(401) }).verdict, "denied");
});
test("priv-esc: a gate that anon can reach is not a boundary -> lead", () => {
  assert.equal(privEscOracle({ gateBefore1: o(403), gateBefore2: o(403), gateAfter: o(200), gateAnon: o(200) }).verdict, "lead");
});
test("priv-esc: unstable denial before -> lead", () => {
  assert.equal(privEscOracle({ gateBefore1: o(403), gateBefore2: o(404), gateAfter: o(200), gateAnon: o(401) }).verdict, "lead");
});

const r = (location: string) => ({ status: 302, body: "", location });
const gateUrl = "http://h/admin/8/dashboard";
test("priv-esc: a gate that sends the account elsewhere, then answers it after the write -> escalated", () => {
  const v = privEscOracle({ gateBefore1: r("/dashboard/home"), gateBefore2: r("/dashboard/home"), gateAfter: o(200), gateAnon: r("http://h/login"), gateUrl });
  assert.equal(v.verdict, "escalated");
  assert.match(v.reason, /HTTP 302 to \/dashboard\/home, twice/);
});
test("priv-esc: a gate that still redirects away after the write -> denied, and the boundary held", () => {
  const v = privEscOracle({ gateBefore1: r("/login"), gateBefore2: r("/login"), gateAfter: r("/login"), gateAnon: r("/login"), gateUrl });
  assert.equal(v.verdict, "denied");
  assert.equal(v.held, true);
});
test("priv-esc: a redirect to the gate's own path is not a denial", () => {
  assert.equal(gateDenied(r("/admin/8/dashboard/"), gateUrl), false);
  assert.equal(gateDenied(r("https://h/admin/8/dashboard"), gateUrl), false);
  assert.equal(gateDenied(r("/Admin/8/dashboard"), gateUrl), true, "a path differing by case is another place on a case-sensitive route");
  assert.equal(gateDenied(r("/login"), gateUrl), true);
  assert.equal(gateDenied(r("/login")), false, "without the gate's URL a redirect is not judged");
  assert.equal(gateDenied({ status: 302, body: "" }, gateUrl), false, "a redirect without a Location is not judged");
  assert.equal(privEscOracle({ gateBefore1: r("/admin/8/dashboard/"), gateBefore2: r("/admin/8/dashboard/"), gateAfter: o(200), gateAnon: o(401), gateUrl }).verdict, "denied");
});
test("priv-esc: two different redirects before the write -> lead", () => {
  assert.equal(privEscOracle({ gateBefore1: r("/login"), gateBefore2: r("/home"), gateAfter: o(200), gateAnon: o(401), gateUrl }).verdict, "lead");
});
test("priv-esc: the same denial written two ways is stable; an anonymous caller sent back to the gate is not refused", () => {
  assert.equal(privEscOracle({ gateBefore1: r("/login"), gateBefore2: r("http://h/login/"), gateAfter: o(200), gateAnon: r("/login"), gateUrl }).verdict, "escalated");
  const v = privEscOracle({ gateBefore1: r("/login"), gateBefore2: r("/login"), gateAfter: o(200), gateAnon: r("/admin/8/dashboard/"), gateUrl });
  assert.equal(v.verdict, "lead");
  assert.match(v.reason, /does not refuse an anonymous caller/);
});
test("priv-esc: refused after the write as before it is a boundary that held; refused another way is not shown to hold", () => {
  const f = { status: 403, body: "" };
  const same = privEscOracle({ gateBefore1: f, gateBefore2: f, gateAfter: f, gateAnon: r("/login"), gateUrl });
  assert.equal(same.verdict, "denied"); assert.equal(same.held, true);
  // 403 before, sent to the login page after: the session ended with the write.
  const other = privEscOracle({ gateBefore1: f, gateBefore2: f, gateAfter: r("/login"), gateAnon: r("/login"), gateUrl });
  assert.equal(other.verdict, "denied"); assert.equal(other.held, undefined);
  assert.match(other.reason, /not as it did before it \(HTTP 403\): the session may have ended with the write/);
  const moved = privEscOracle({ gateBefore1: r("/home"), gateBefore2: r("/home"), gateAfter: r("/login"), gateAnon: r("/login"), gateUrl });
  assert.equal(moved.held, undefined);
  assert.equal(privEscOracle({ gateBefore1: r("/home"), gateBefore2: r("/home"), gateAfter: r("http://h/home/"), gateAnon: r("/login"), gateUrl }).held, true);
  // A Location on a 403 leads nowhere: it does not make two refusals differ.
  assert.equal(privEscOracle({ gateBefore1: f, gateBefore2: f, gateAfter: { status: 403, body: "", location: "/somewhere" }, gateAnon: r("/login"), gateUrl }).held, true);
});
