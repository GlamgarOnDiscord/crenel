import { test } from "node:test";
import assert from "node:assert/strict";
import { formTokens, withFormTokens, sendWithFormTokens } from "./formtoken.js";

const TOK = "kJ8s2LmQ9xVbN4tR7wYz1AcE";
const page = (tok: string) => `<form method="post"><input type="hidden" name="_tok" value="${tok}"><input type='hidden' name='blog' value='blog1.txt'><input name="q" value="abcdefghijklmnopqrstuvwx1"></form>`;

test("formTokens: a hidden field holding a long opaque value, not a preset or a visible field", () => {
  assert.deepEqual(formTokens(page(TOK)), { fields: { _tok: TOK } });
  assert.deepEqual(formTokens(`<meta name="csrf-token" content="${TOK}"><p>no form</p>`), { fields: {}, meta: TOK });
  assert.deepEqual(formTokens('<input type="hidden" name="next" value="/accounts/profile/settings/">'), { fields: {} });
});

test("withFormTokens: adds what the body lacks, to a form or a multipart body, and leaves another kind alone", () => {
  assert.equal(withFormTokens("a=1", "application/x-www-form-urlencoded", { _tok: TOK }), `a=1&_tok=${TOK}`);
  assert.equal(withFormTokens(undefined, undefined, { _tok: TOK }), `_tok=${TOK}`);
  assert.equal(withFormTokens(`a=1&_tok=mine`, "application/x-www-form-urlencoded", { _tok: TOK }), null, "a field the request sets is kept");
  assert.equal(withFormTokens('{"a":1}', "application/json", { _tok: TOK }), null);
  const mp = '--b1\r\nContent-Disposition: form-data; name="file"; filename="t"\r\n\r\nx\r\n--b1--\r\n';
  assert.equal(withFormTokens(mp, "multipart/form-data; boundary=b1", { _tok: TOK }), `--b1\r\nContent-Disposition: form-data; name="file"; filename="t"\r\n\r\nx\r\n--b1\r\nContent-Disposition: form-data; name="_tok"\r\n\r\n${TOK}\r\n--b1--\r\n`);
});

// A server that wants the page's token back with a write, and how many requests it took.
function server(o: { rotates?: boolean; alwaysRefuses?: boolean; noForm?: boolean }) {
  let issued = TOK, n = 0, sends = 0, reads = 0;
  return {
    counts: () => ({ sends, reads }),
    send: async (body: string | undefined) => {
      sends++;
      if (o.alwaysRefuses) return { status: 403, body: "forbidden" };
      const got = new URLSearchParams(body ?? "").get("_tok");
      if (got !== issued) return { status: 403, body: "forgery" };
      // A token good for one write: the next page carries another.
      if (o.rotates) issued = `${TOK}${++n}`;
      return { status: 200, body: `ok ${new URLSearchParams(body ?? "").get("a")}` };
    },
    page: async () => { reads++; return { status: 200, body: o.noForm ? "<p>hello</p>" : page(issued) }; },
  };
}
const call = (s: ReturnType<typeof server>, run: object, a = "1") => sendWithFormTokens({ run, key: "a|/w", url: "http://x/w", body: `a=${a}`, contentType: "application/x-www-form-urlencoded", send: (b) => s.send(b), page: () => s.page() });

test("a refused write is sent again with its form's token, then the token goes with every write", async () => {
  const s = server({}), run = {};
  assert.equal((await call(s, run)).body, "ok 1");
  assert.deepEqual(s.counts(), { sends: 2, reads: 1 });
  assert.equal((await call(s, run, "2")).body, "ok 2");
  assert.deepEqual(s.counts(), { sends: 3, reads: 1 }, "the second write costs one request");
});

test("a route that refuses for its own reasons is asked once, then left alone", async () => {
  for (const o of [{ alwaysRefuses: true }, { noForm: true }]) {
    const s = server(o), run = {};
    assert.equal((await call(s, run)).status, 403);
    assert.equal((await call(s, run)).status, 403);
    assert.equal((await call(s, run)).status, 403);
    assert.equal(s.counts().reads, 1, JSON.stringify(o));
    assert.ok(s.counts().sends <= 4, JSON.stringify(o));
  }
});

test("a token good for one write is read before each write, once that is known", async () => {
  const s = server({ rotates: true }), run = {};
  assert.equal((await call(s, run)).body, "ok 1");
  assert.equal((await call(s, run, "2")).body, "ok 2");
  assert.equal((await call(s, run, "3")).body, "ok 3");
  assert.deepEqual(s.counts(), { sends: 5, reads: 3 }, "refused twice while learning, then one read and one write each");
});
