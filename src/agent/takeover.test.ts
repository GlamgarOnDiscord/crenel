import { test } from "node:test";
import assert from "node:assert/strict";
import { takeoverOracle, routeId, type TakeoverObservation } from "./takeover.js";

const base: TakeoverObservation = { oldWorkedBefore: true, newWorkedBefore: false, controlStatus: 404, writeStatus: 204, newWorksAfter: true, oldWorksAfter: false };

test("the victim's login flipping to the attacker's value is a takeover", () => {
  assert.equal(takeoverOracle(base).verdict, "proven");
});

test("a refused write is denied", () => {
  assert.equal(takeoverOracle({ ...base, writeStatus: 403, newWorksAfter: false, oldWorksAfter: true }).verdict, "denied");
});

test("no baseline, an accept-all write, a login that accepts anything or both passwords: never proven", () => {
  assert.equal(takeoverOracle({ ...base, oldWorkedBefore: false }).verdict, "lead");
  assert.equal(takeoverOracle({ ...base, controlStatus: 200 }).verdict, "lead");
  // A site that answers 200 to every form: the control is then the victim's login after the write that names nobody.
  assert.equal(takeoverOracle({ ...base, controlStatus: 200, newWorksAfterControl: false }).verdict, "proven");
  assert.equal(takeoverOracle({ ...base, controlStatus: 200, newWorksAfterControl: true }).verdict, "lead");
  assert.match(takeoverOracle({ ...base, controlStatus: 200, newWorksAfterControl: true }).reason, /does not go to the account it names/);
  assert.equal(takeoverOracle({ ...base, newWorkedBefore: true }).verdict, "lead");
  assert.equal(takeoverOracle({ ...base, oldWorksAfter: true }).verdict, "lead");
});

test("routeId: the one id a page puts in the route, in a link or a form's action", () => {
  const page = `<a href="/account/avatar/4">avatar</a><form action="/account/password/4" method="post"></form><a href="/admin/account/password/9">x</a>`;
  assert.equal(routeId(page, "/account/password/:victimId"), "4");
  assert.equal(routeId(page, "http://h/account/password/:victimId?x=1"), "4");
  assert.equal(routeId(`<form action="/users/ben-7/password"></form>`, "/users/:victimId/password"), "ben-7");
  // A list of accounts names nobody.
  assert.equal(routeId(`<a href="/account/password/4">a</a><a href="/account/password/5">b</a>`, "/account/password/:victimId"), undefined);
  assert.equal(routeId(page, "/elsewhere/:victimId"), undefined);
  // A longer id is not cut to fit, and a route that is nothing but the id matches nothing.
  assert.equal(routeId(`<a href="/account/password/41">a</a>`, "/account/password/:victimId"), "41");
  assert.equal(routeId(page, "/:victimId"), undefined);
  assert.equal(routeId(page, "/account/:victimId/x/:victimId"), undefined);
});
