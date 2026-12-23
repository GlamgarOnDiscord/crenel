import { test } from "node:test";
import assert from "node:assert/strict";
import { bypassOracle, throttled } from "./throttle.js";

const no = { status: 429, retryAfter: true }, yes = { status: 200, retryAfter: false };

test("throttled: 429, or a 503 that names a delay", () => {
  assert.ok(throttled(no));
  assert.ok(throttled({ status: 503, retryAfter: true }));
  assert.ok(!throttled({ status: 503, retryAfter: false }));
  assert.ok(!throttled({ status: 403, retryAfter: false }));
});

test("bypassOracle: proven only by the whole sandwich", () => {
  const base = { before: no, inert: no, spoofed: yes, after: no, header: "X-Forwarded-For" };
  assert.equal(bypassOracle(base).verdict, "proven");
  assert.match(bypassOracle({ ...base, before: yes }).reason, /not refused by a rate limit/);
  assert.match(bypassOracle({ ...base, inert: yes }).reason, /unrelated header/);
  assert.match(bypassOracle({ ...base, spoofed: no }).reason, /does not trust it/);
  assert.match(bypassOracle({ ...base, spoofed: { status: 500, retryAfter: false } }).reason, /an error/);
  assert.match(bypassOracle({ ...base, after: yes }).reason, /window expired/);
});
