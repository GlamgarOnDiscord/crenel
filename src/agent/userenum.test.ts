import { test } from "node:test";
import assert from "node:assert/strict";
import { userEnumOracle, wholeValues } from "./userenum.js";

const o = (status: number, body: string) => ({ status, body });

test("user-enum: existing differs by status, two absent match -> enum", () => {
  const r = userEnumOracle({ existingName: "alice", absentName1: "zzx1", absentName2: "qqy2",
    existing: o(401, '{"error":"wrong password"}'), absent1: o(404, '{"error":"no such user"}'), absent2: o(404, '{"error":"no such user"}') });
  assert.equal(r.verdict, "enum");
});

test("user-enum: existing differs by body phrase -> enum", () => {
  const r = userEnumOracle({ existingName: "alice", absentName1: "zzx1", absentName2: "qqy2",
    existing: o(200, '{"message":"invalid password"}'), absent1: o(200, '{"message":"account not found"}'), absent2: o(200, '{"message":"account not found"}') });
  assert.equal(r.verdict, "enum");
});

test("user-enum: an endpoint that only echoes the username is not a leak", () => {
  const r = userEnumOracle({ existingName: "alice", absentName1: "zzx1", absentName2: "qqy2",
    existing: o(401, '{"user":"alice","error":"login failed"}'), absent1: o(401, '{"user":"zzx1","error":"login failed"}'), absent2: o(401, '{"user":"qqy2","error":"login failed"}') });
  assert.equal(r.verdict, "denied");
});

test("user-enum: two absent answers differing -> lead (noisy)", () => {
  const r = userEnumOracle({ existingName: "alice", absentName1: "zzx1", absentName2: "qqy2",
    existing: o(401, "x"), absent1: o(404, "a"), absent2: o(500, "b") });
  assert.equal(r.verdict, "lead");
});

test("user-enum: a form token issued at every response does not make the endpoint noisy, and hides no difference", () => {
  const page = (tok: string, msg: string) => `<form method="post"><input type="hidden" name="_tok" value="${tok}"><input name="user"></form><p class="msg">${msg}</p>`;
  const r = userEnumOracle({ existingName: "alice", absentName1: "zzx1", absentName2: "qqy2",
    existing: o(200, page("t9f3a1", "wrong password")), absent1: o(200, page("k2b7c4", "no such user")), absent2: o(200, page("m5d8e6", "no such user")) });
  assert.equal(r.verdict, "enum", r.reason);
  const same = userEnumOracle({ existingName: "alice", absentName1: "zzx1", absentName2: "qqy2",
    existing: o(200, page("t9f3a1", "invalid credentials")), absent1: o(200, page("k2b7c4", "invalid credentials")), absent2: o(200, page("m5d8e6", "invalid credentials")) });
  assert.equal(same.verdict, "denied", same.reason);
  // Two absent answers built with other markup are noise, whatever the existing one says.
  const markup = userEnumOracle({ existingName: "alice", absentName1: "zzx1", absentName2: "qqy2",
    existing: o(200, '<section class="result"><div>wrong password</div></section>'), absent1: o(200, '<section class="result"><div>no such user</div></section>'), absent2: o(200, '<section class="result"><span>no such user</span></section>') });
  assert.equal(markup.verdict, "lead", markup.reason);
  // Two absent answers of another shape are still noise.
  const noisy = userEnumOracle({ existingName: "alice", absentName1: "zzx1", absentName2: "qqy2",
    existing: o(200, page("t9f3a1", "wrong password")), absent1: o(200, page("k2b7c4", "no such user")), absent2: o(200, page("m5d8e6", "no such user, try again later")) });
  assert.equal(noisy.verdict, "lead", noisy.reason);
});

test("user-enum: same answer for existing and absent -> denied", () => {
  const r = userEnumOracle({ existingName: "alice", absentName1: "zzx1", absentName2: "qqy2",
    existing: o(401, "wrong credentials"), absent1: o(401, "wrong credentials"), absent2: o(401, "wrong credentials") });
  assert.equal(r.verdict, "denied");
});

test("user-enum: a read that returns the account it is asked for is a lookup, not a side channel", () => {
  const found = { status: 200, body: '{"data":[{"login":"alice","id":7}],"ok":true}' }, none = { status: 200, body: '{"data":[],"ok":true}' };
  const search = { existingName: "alice", absentName1: "zz1", absentName2: "zz2", existing: found, absent1: none, absent2: none };
  assert.equal(userEnumOracle({ ...search, read: true }).verdict, "lead");
  assert.match(userEnumOracle({ ...search, read: true }).reason, /lookup or a search/);
  // The same answers to a POST (a reset that says where the mail went) stay an enumeration.
  assert.equal(userEnumOracle(search).verdict, "enum");
  // A read that says only whether the name is taken returns no account: still an enumeration.
  assert.equal(userEnumOracle({ ...search, read: true, existing: { status: 200, body: '{"available":false}' }, absent1: { status: 200, body: '{"available":true}' }, absent2: { status: 200, body: '{"available":true}' } }).verdict, "enum");
  // A sentence that contains the name is not the account's record: an availability check stays an enumeration.
  assert.equal(userEnumOracle({ ...search, read: true, existing: { status: 200, body: '{"message":"alice is already taken"}' }, absent1: { status: 200, body: '{"message":"available"}' }, absent2: { status: 200, body: '{"message":"available"}' } }).verdict, "enum");
  // A search page that echoes the query in its field: the echo counts for every name, the result row only for the real one.
  const page = (q: string, rows: string) => ({ status: 200, body: `<input name="q" value="${q}"><table>${rows}</table>` });
  assert.equal(userEnumOracle({ ...search, read: true, existing: page("alice", "<tr><td>alice</td><td>7</td></tr>"), absent1: page("zz1", ""), absent2: page("zz2", "") }).verdict, "lead");
  // The same page with no row for anybody and another sentence for a known name: the echo alone is not a record.
  assert.equal(userEnumOracle({ ...search, read: true, existing: page("alice", "<tr><td>This account is private</td></tr>"), absent1: page("zz1", ""), absent2: page("zz2", "") }).verdict, "enum");
});

test("wholeValues counts a name that stands alone, not one inside a sentence or a longer word", () => {
  assert.equal(wholeValues('{"login":"alice","note":"alice is here","mail":"alice@example.test"}', "alice"), 1);
  assert.equal(wholeValues("<td> alice </td><td>malice</td><a title='alice'>x</a>", "alice"), 2);
  assert.equal(wholeValues("anything", ""), 0);
  assert.equal(wholeValues('"a.b"', "a.b"), 1, "the name is text, not a pattern");
  assert.equal(wholeValues('"axb"', "a.b"), 0);
});

test("user-enum: a rate limiter that answers the controls is not an enumeration", () => {
  const r = userEnumOracle({ existingName: "alice", absentName1: "zzx1", absentName2: "qqy2",
    existing: o(401, '{"error":"wrong password"}'), absent1: o(429, "Too Many Requests"), absent2: o(429, "Too Many Requests") });
  assert.equal(r.verdict, "lead");
});
