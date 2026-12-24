import { test } from "node:test";
import assert from "node:assert/strict";
import { takeoverOracle, type TakeoverObservation } from "./takeover.js";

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
