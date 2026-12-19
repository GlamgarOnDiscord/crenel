import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { credentialForms, credentialLeak, MIN_PASSWORD } from "./credleak.js";

const pw = "Zq7-fixture-pass";
const md5 = createHash("md5").update(pw).digest("hex");

test("a password shorter than the minimum is never an oracle", () => {
  assert.equal(credentialForms("x".repeat(MIN_PASSWORD - 1)).length, 0);
  assert.equal(credentialLeak({ body: "short77 short77", sent: "", password: "short77" }), null);
});

test("the plaintext password in a response is a leak", () => {
  assert.equal(credentialLeak({ body: `{"users":[{"name":"b","password":"${pw}"}]}`, sent: "GET /debug", password: pw }), "plaintext");
});

test("an unsalted digest is a leak, in either case", () => {
  assert.equal(credentialLeak({ body: `{"password":"${md5}"}`, sent: "", password: pw }), "md5");
  assert.equal(credentialLeak({ body: `{"password":"${md5.toUpperCase()}"}`, sent: "", password: pw }), "md5");
  assert.equal(credentialLeak({ body: createHash("sha256").update(pw).digest("hex"), sent: "", password: pw }), "sha256");
});

test("a value the request carries is an echo, not a leak", () => {
  assert.equal(credentialLeak({ body: `you sent ${pw}`, sent: `POST /login {"password":"${pw}"}`, password: pw }), null);
  assert.equal(credentialLeak({ body: md5, sent: `GET /x?h=${md5}`, password: pw }), null);
});

test("a response without the credential is not a leak", () => {
  assert.equal(credentialLeak({ body: `{"users":[{"name":"b","password":"another-value-1"}]}`, sent: "", password: pw }), null);
});
