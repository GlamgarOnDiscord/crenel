import { test } from "node:test";
import assert from "node:assert/strict";
import { bypassOracle, throttled } from "./throttle.js";

const no = { status: 429, retryAfter: false }, yes = { status: 200, retryAfter: false };

test("throttled: 429, or a 503 that names a delay", () => {
  assert.ok(throttled(no));
  assert.ok(throttled({ status: 503, retryAfter: true }));
  assert.ok(!throttled({ status: 503, retryAfter: false }));
  assert.ok(!throttled({ status: 403, retryAfter: false }));
});

test("bypassOracle: proven only by the whole sandwich", () => {
  const base = { before: no, inert: no, spoofed: yes, after: no, header: "X-Forwarded-For" };
  assert.equal(bypassOracle(base).verdict, "proven");
  for (const [bad, why] of [[{ before: yes }, /not refused by a rate limit/], [{ inert: yes }, /unrelated header/], [{ spoofed: no }, /does not trust it/], [{ spoofed: { status: 500, retryAfter: false } }, /an error/], [{ after: yes }, /window expired/]] as const) {
    const v = bypassOracle({ ...base, ...bad });
    assert.equal(v.verdict, "denied", String(why));
    assert.match(v.reason, why);
  }
});
