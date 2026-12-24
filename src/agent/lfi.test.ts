import { test } from "node:test";
import assert from "node:assert/strict";
import { traversalPayloads, lfiOracle, fileCopies } from "./lfi.js";

const unix = traversalPayloads()[0]!.marker;
const passwd = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n";

test("lfi: a file served inside a JSON string is read through its escapes", () => {
  const json = JSON.stringify([{ id: 1, body: passwd }]);
  assert.equal(lfiOracle({ body: json, marker: unix, baseline: "[]" }).verdict, "proven");
  assert.equal(lfiOracle({ body: JSON.stringify({ out: passwd }).replace(/\//g, "\\/"), marker: unix }).verdict, "proven", "slashes escaped too");
  assert.equal(lfiOracle({ body: JSON.stringify({ note: "the root:x:0:0 entry of /etc/passwd" }), marker: unix }).verdict, "lead", "prose that mentions the file is not its content");
});

test("lfi: in a record the application keeps, the request must add a copy", () => {
  const one = JSON.stringify([{ body: passwd }]), two = JSON.stringify([{ body: passwd }, { body: passwd }]);
  assert.equal(fileCopies(two, unix), 2);
  assert.equal(lfiOracle({ body: two, marker: unix, baseline: one, stored: true }).verdict, "proven");
  assert.equal(lfiOracle({ body: one, marker: unix, baseline: one, stored: true }).verdict, "lead");
  assert.equal(lfiOracle({ body: two, marker: unix, baseline: one }).verdict, "lead", "a direct answer that already carried the file proves nothing");
});
