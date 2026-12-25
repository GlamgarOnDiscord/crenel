import { test } from "node:test";
import assert from "node:assert/strict";
import { byPlace, forgeCookie, forgeCookies, forgeOracle, readings, swapName } from "./sessionforge.js";

const b64 = (s: string) => Buffer.from(s, "utf8").toString("base64");

test("readings: a value is read by the codings that write it back unchanged", () => {
  const json = JSON.stringify({ username: "ana" });
  assert.deepEqual(readings("user=ana").map((r) => r.coding), ["plain"]);
  // A value both alphabets read is given in both: they write a new text differently.
  assert.deepEqual(readings(b64(json)).map((r) => [r.coding, r.text]), [["plain", b64(json)], ["base64", json], ["base64url", json]]);
  assert.equal(readings(b64(json))[1]!.write(JSON.stringify({ username: "bob" })), b64(JSON.stringify({ username: "bob" })));
  // A value only the URL-safe alphabet reads, and what it writes for a text whose base64 has "+" or "/".
  const safe = Buffer.from("u=<ana>>?", "utf8").toString("base64url");
  assert.match(safe, /[-_]/);
  const u = readings(safe).filter((x) => x.coding !== "plain");
  assert.deepEqual(u.map((x) => [x.coding, x.text]), [["base64url", "u=<ana>>?"]]);
  assert.equal(u[0]!.write("u=<bob>>?"), "dT08Ym9iPj4_");
  // A short name, and escapes in lowercase.
  assert.deepEqual(readings("YW5h").map((x) => [x.coding, x.text]), [["plain", "YW5h"], ["base64", "ana"], ["base64url", "ana"]]);
  assert.deepEqual(readings("%7b%22u%22%3a%22ana%22%7d").find((x) => x.coding === "URL-encoded")?.text, '{"u":"ana"}');
  // URL-encoded around base64, as a cookie that keeps its padding is often sent.
  const enc = encodeURIComponent(b64(json + "!"));
  assert.ok(enc.includes("%3D"));
  const r = readings(enc).find((x) => x.coding === "URL-encoded, base64")!;
  assert.equal(r.text, json + "!");
  assert.equal(r.write(json + "!"), enc);
  // A value of several fields: a field that is base64 on its own is read alone and written back among the others.
  const multi = readings(`${b64("ana@example.org")}&5f2c9a1e&0`).filter((x) => x.coding !== "plain");
  assert.deepEqual(multi.map((x) => [x.coding, x.text]), [['field 1 of 3 split on "&", base64', "ana@example.org"], ['field 1 of 3 split on "&", base64url', "ana@example.org"]]);
  assert.equal(multi[0]!.write("bob@example.org"), `${b64("bob@example.org")}&5f2c9a1e&0`);
  const wrapped = readings(encodeURIComponent(`7|${b64("ana!")}`)).find((x) => x.coding === 'URL-encoded, field 2 of 2 split on "|", base64')!;
  assert.equal(wrapped.text, "ana!");
  assert.equal(wrapped.write("bob!"), encodeURIComponent(`7|${b64("bob!")}`));
  // A short name without its padding is read too; a short field that is not the base64 of a text is not.
  assert.deepEqual(readings("7&YWI").filter((x) => x.coding !== "plain").map((x) => [x.coding, x.text]), [['field 2 of 2 split on "&", base64', "ab"], ['field 2 of 2 split on "&", base64url', "ab"]]);
  assert.deepEqual(readings("ab&10&x9").map((x) => x.coding), ["plain"]);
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
  assert.deepEqual(f, { header: `theme=dark; sid=9f8a7c6b5d4e3f2a; vs=${b64(JSON.stringify({ username: "bob" }))}`, cookie: "vs", coding: "base64", index: 2 });
  assert.deepEqual(forgeCookie("uid=8; sid=abc", "8", "9"), { header: "uid=9; sid=abc", cookie: "uid", coding: "plain", index: 0 });
  assert.equal(forgeCookie("sid=9f8a7c6b5d4e3f2a", "ana", "bob"), null);
  // Two cookies of one name: only the one that is rewritten changes, by its place.
  assert.deepEqual(forgeCookies("u=ana; u=ana", "ana", "bob").map((x) => x.header), ["u=bob; u=ana", "u=ana; u=bob"]);
  // The name in one field of several: that field alone changes.
  assert.deepEqual(forgeCookies("fs=YW5h&9f8a7c6b5d4e3f2a&0; theme=dark", "ana", "bob").map((x) => [x.coding, x.header]), [['field 1 of 3 split on "&", base64', "fs=Ym9i&9f8a7c6b5d4e3f2a&0; theme=dark"]]);
  // A quoted value is read without its quotes and written back with them.
  assert.equal(forgeCookie('u="YW5h"', "ana", "bob")?.header, 'u="Ym9i"');
  // Both alphabets are offered when they would write differently, once when they write the same.
  assert.equal(forgeCookies("u=YW5h", "ana", "bob").length, 1);
  assert.deepEqual(forgeCookies("u=YW5h", "ana", "b?>").map((x) => [x.coding, x.header]), [["base64", "u=Yj8+"], ["base64url", "u=Yj8-"]]);
});

test("byPlace: every place is tried once before a second way to write one of them", () => {
  // Two names of the account, each found in three places: the ways come name by name, the turns place by place.
  const header = "a=ana; b=7&YW5h&x; c=YW5hPz4";
  const ways = [...forgeCookies(header, "ana", "b?>").map((forged) => ({ forged, to: "b?>" })), ...forgeCookies(header, "ana", "bob").map((forged) => ({ forged, to: "bob" }))];
  assert.deepEqual(ways.slice(0, 4).map((w) => w.forged.cookie), ["a", "b", "b", "c"], "as found, the two alphabets of one field come before the third cookie");
  const turns = byPlace(ways);
  assert.deepEqual(turns.slice(0, 3).map((w) => [w.forged.cookie, w.to]), [["a", "b?>"], ["b", "b?>"], ["c", "b?>"]]);
  assert.equal(turns.length, ways.length);
});

test("forgeOracle: proven only when the forged cookie is served the victim's page and the controls are not", () => {
  const base = { attacker: "ana (you): invoice 31", victim: "bob (you): invoice 78", victimAgain: "bob (you): invoice 78", visitor: "please sign in", forged: "bob (you): invoice 78", nobody: "please sign in", written: "bob", replaced: "ana" };
  assert.equal(forgeOracle(base).verdict, "proven");
  // Two pages that differ only by the name: a page that prints the cookie's name would match the victim's too.
  const printed = { ...base, attacker: "hello ana", victim: "hello bob", victimAgain: "hello bob", forged: "hello bob" };
  assert.equal(forgeOracle(printed).verdict, "lead");
  assert.match(forgeOracle(printed).reason, /differ only by the name the cookie carries/);
  assert.equal(forgeOracle({ ...base, forged: base.attacker }).verdict, "refuted");
  assert.equal(forgeOracle({ ...base, forged: "please sign in" }).verdict, "refuted");
  assert.equal(forgeOracle({ ...base, victim: base.attacker, victimAgain: base.attacker }).verdict, "lead");
  assert.equal(forgeOracle({ ...base, visitor: base.victim }).verdict, "lead");
  assert.equal(forgeOracle({ ...base, nobody: base.victim }).verdict, "lead");
  // A page that changes between two reads is judged by the victim's marker, if it is not the name itself.
  const moving = { ...base, victim: "t=1 note-of-bob-7f", victimAgain: "t=2 note-of-bob-7f", forged: "t=3 note-of-bob-7f" };
  assert.equal(forgeOracle(moving).verdict, "refuted");
  assert.equal(forgeOracle({ ...moving, marker: "note-of-bob-7f" }).verdict, "proven");
  assert.equal(forgeOracle({ ...moving, marker: "note-of-bob-7f", nobody: "t=4 note-of-bob-7f" }).verdict, "refuted");
  // A page that only prints the name the cookie gives proves nothing: the marker is what was written.
  const echo = { ...base, victim: "t=1 hello bob", victimAgain: "t=2 hello bob", forged: "t=3 hello bob", nobody: "t=4 hello zz" };
  assert.equal(forgeOracle({ ...echo, marker: "bob" }).verdict, "refuted");
});
