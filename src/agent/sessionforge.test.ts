import { test } from "node:test";
import assert from "node:assert/strict";
import { forgeCookie, forgeOracle, readings, swapName } from "./sessionforge.js";

const b64 = (s: string) => Buffer.from(s, "utf8").toString("base64");

test("readings: a value is read by the codings that write it back unchanged", () => {
  const json = JSON.stringify({ username: "ana" });
  assert.deepEqual(readings("user=ana").map((r) => r.coding), ["plain"]);
  assert.deepEqual(readings(b64(json)).map((r) => [r.coding, r.text]), [["plain", b64(json)], ["base64", json]]);
  assert.equal(readings(b64(json)).at(-1)!.write(JSON.stringify({ username: "bob" })), b64(JSON.stringify({ username: "bob" })));
  // URL-encoded around base64, as a cookie that keeps its padding is often sent.
  const enc = encodeURIComponent(b64(json + "!"));
  assert.ok(enc.includes("%3D"));
  const r = readings(enc).find((x) => x.coding === "URL-encoded, base64")!;
  assert.equal(r.text, json + "!");
  assert.equal(r.write(json + "!"), enc);
  // A random identifier is not text in any coding.
  assert.deepEqual(readings("9f8a7c6b5d4e3f2a1b0c9d8e7f6a5b4c").map((x) => x.coding), ["plain"]);
});

test("swapName: only a whole name is replaced", () => {
  assert.equal(swapName('{"username": "ana"}', "ana", "bob"), '{"username": "bob"}');
  assert.equal(swapName("banana=ana;ana2", "ana", "bob"), "banana=bob;ana2");
  assert.equal(swapName("uid=8&n=18&x=8", "8", "9"), "uid=9&n=18&x=9");
  assert.equal(swapName("a.b", "a.b", "$&"), "$&", "the new name is written as it is");
});

test("forgeCookie: the one cookie that carries the name is rewritten, the others are sent as they were", () => {
  const sess = b64(JSON.stringify({ username: "ana" }));
  const f = forgeCookie(`theme=dark; sid=9f8a7c6b5d4e3f2a; vs=${sess}`, "ana", "bob");
  assert.deepEqual(f, { header: `theme=dark; sid=9f8a7c6b5d4e3f2a; vs=${b64(JSON.stringify({ username: "bob" }))}`, cookie: "vs", coding: "base64" });
  assert.deepEqual(forgeCookie("uid=8; sid=abc", "8", "9"), { header: "uid=9; sid=abc", cookie: "uid", coding: "plain" });
  assert.equal(forgeCookie("sid=9f8a7c6b5d4e3f2a", "ana", "bob"), null);
});

test("forgeOracle: proven only when the forged cookie is served the victim's page and the controls are not", () => {
  const base = { attacker: "page of ana", victim: "page of bob", victimAgain: "page of bob", visitor: "please sign in", forged: "page of bob", nobody: "please sign in", written: "bob" };
  assert.equal(forgeOracle(base).verdict, "proven");
  assert.equal(forgeOracle({ ...base, forged: "page of ana" }).verdict, "refuted");
  assert.equal(forgeOracle({ ...base, forged: "please sign in" }).verdict, "refuted");
  assert.equal(forgeOracle({ ...base, victim: "page of ana", victimAgain: "page of ana" }).verdict, "lead");
  assert.equal(forgeOracle({ ...base, visitor: "page of bob" }).verdict, "lead");
  assert.equal(forgeOracle({ ...base, nobody: "page of bob" }).verdict, "lead");
  // A page that changes between two reads is judged by the victim's marker, if it is not the name itself.
  const moving = { ...base, victim: "t=1 note-of-bob-7f", victimAgain: "t=2 note-of-bob-7f", forged: "t=3 note-of-bob-7f" };
  assert.equal(forgeOracle(moving).verdict, "refuted");
  assert.equal(forgeOracle({ ...moving, marker: "note-of-bob-7f" }).verdict, "proven");
  assert.equal(forgeOracle({ ...moving, marker: "note-of-bob-7f", nobody: "t=4 note-of-bob-7f" }).verdict, "refuted");
  // A page that only prints the name the cookie gives proves nothing: the marker is what was written.
  const echo = { ...base, victim: "t=1 hello bob", victimAgain: "t=2 hello bob", forged: "t=3 hello bob", nobody: "t=4 hello zz" };
  assert.equal(forgeOracle({ ...echo, marker: "bob" }).verdict, "refuted");
});
