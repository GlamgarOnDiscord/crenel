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
  const at = "http://app.test/me";
  const page = `<a href="/account/avatar/4">avatar</a><form action="/account/password/4" method="post"></form><a href="/admin/account/password/9">x</a>`;
  assert.equal(routeId(page, "/account/password/:victimId", at), "4");
  assert.equal(routeId(page, "http://app.test/account/password/:victimId?x=1", at), "4");
  assert.equal(routeId(`<form action="/users/ben-7/password"></form>`, "/users/:victimId/password", at), "ben-7");
  // An absolute address of the same origin, a relative one, and an id the page encodes: decoded once.
  assert.equal(routeId(`<a href="http://app.test/account/password/4/">a</a>`, "/account/password/:victimId", at), "4");
  assert.equal(routeId(`<a href="password/4">a</a>`, "/account/password/:victimId", "http://app.test/account/me"), "4");
  assert.equal(routeId(`<a href="/account/password/ben%40x.io">a</a>`, "/account/password/:victimId", at), "ben@x.io");
  assert.equal(routeId(`<a href="http://other.test/account/password/4">a</a>`, "/account/password/:victimId", at), undefined, "another origin");
  // The route written in the page's text or in a script is not a link of the page.
  assert.equal(routeId(`<p>see /account/password/4</p><script>var u = "/account/password/4";</script>`, "/account/password/:victimId", at), undefined);
  // A list of accounts names nobody.
  assert.equal(routeId(`<a href="/account/password/4">a</a><a href="/account/password/5">b</a>`, "/account/password/:victimId", at), undefined);
  assert.equal(routeId(page, "/elsewhere/:victimId", at), undefined);
  assert.equal(routeId(`<a href="/account/password/41">a</a>`, "/account/password/:victimId", at), "41", "a longer id is not cut to fit");
  // The id as the value of a query parameter.
  assert.equal(routeId(`<form action="/account/password?user=4&amp;tab=x" method="post"></form>`, "/account/password?user=:victimId", at), "4");
  assert.equal(routeId(`<form action="/other?user=4"></form>`, "/account/password?user=:victimId", at), undefined);
  // A short route is a route; one that is nothing but the id, or that names the id twice, is not.
  assert.equal(routeId(`<a href="/u/4">a</a>`, "/u/:victimId", at), "4");
  assert.equal(routeId(`<a href="/4/x">a</a>`, "/:victimId/x", at), "4");
  assert.equal(routeId(page, "/:victimId", at), undefined);
  assert.equal(routeId(page, "/account/:victimId/x/:victimId", at), undefined);
});
