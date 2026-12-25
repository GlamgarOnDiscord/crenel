import { test } from "node:test";
import assert from "node:assert/strict";
import { formTokens, formPlaces, withFormTokens, sendWithFormTokens, writeLikeBrowser } from "./formtoken.js";

const TOK = "kJ8s2LmQ9xVbN4tR7wYz1AcE";
const page = (tok: string) => `<form method="post"><input type="hidden" name="_tok" value="${tok}"><input type='hidden' name='blog' value='blog1.txt'><input name="q" value="abcdefghijklmnopqrstuvwx1"></form>`;

test("formTokens: a hidden field holding a long opaque value, not a preset or a visible field", () => {
  assert.deepEqual(formTokens(page(TOK)), { fields: { _tok: TOK } });
  assert.deepEqual(formTokens(`<meta name="csrf-token" content="${TOK}"><p>no form</p>`), { fields: {}, meta: TOK, header: "x-csrf-token" });
  assert.deepEqual(formTokens('<input type="hidden" name="next" value="/accounts/profile/settings/">'), { fields: {} });
});

test("formTokens: with the URL the write goes to, the fields of the form that posts there, not another form's", () => {
  const OTHER = "Zq7pL0mNw3XeR8tYu2IoB5vC";
  const html = `<form method="post" action="/search"><input type="hidden" name="_flow" value="${OTHER}"></form><form method="post" action="/w"><input type="hidden" name="_tok" value="${TOK}"></form><form action="/w"><input type="hidden" name="_get" value="${OTHER}"></form>`;
  assert.deepEqual(formTokens(html, { page: "http://x/page", to: "http://x/w?id=1" }), { fields: { _tok: TOK } });
  assert.deepEqual(formTokens(html, { page: "http://x/page", to: "http://x/elsewhere" }).fields, { _flow: OTHER, _tok: TOK, _get: OTHER }, "no form posts there: every token of the page");
  assert.deepEqual(formTokens(page(TOK), { page: "http://x/w", to: "http://x/w" }), { fields: { _tok: TOK } }, "a form without an action posts to its own page");
  assert.deepEqual(formTokens(`<meta name="xsrf-token" content="${TOK}">`), { fields: {}, meta: TOK, header: "x-xsrf-token" });
});

test("withFormTokens: adds what the body lacks, to a form or a multipart body, and leaves another kind alone", () => {
  assert.equal(withFormTokens("a=1", "application/x-www-form-urlencoded", { _tok: TOK }), `a=1&_tok=${TOK}`);
  assert.equal(withFormTokens(undefined, undefined, { _tok: TOK }), `_tok=${TOK}`);
  assert.equal(withFormTokens(undefined, undefined, { _tok: TOK }, "DELETE"), null, "a bare DELETE is not an empty form");
  assert.equal(withFormTokens("", "application/x-www-form-urlencoded", { _tok: TOK }, "PATCH"), `_tok=${TOK}`, "a body declared as a form is one");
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

test("writeLikeBrowser: the page is read as the same client, its meta token goes in its header, and a cookie it sets again replaces the old one", async () => {
  const seen: Array<{ method: string; url: string; headers: Record<string, string>; body: string | undefined }> = [];
  const fetchIt = async (method: string, url: string, headers: Record<string, string>, body: string | undefined) => {
    seen.push({ method, url, headers, body });
    if (method === "GET") {
      if (headers["x-api-key"] !== "k1") return { status: 401, body: "no key", headers: new Headers() };
      const h = new Headers(); h.append("set-cookie", "csrf=fresh; Path=/"); h.append("set-cookie", "seen=1; Path=/");
      return { status: 200, body: `<meta name="xsrf-token" content="${TOK}"><form method="post" action="/w"><input type="hidden" name="_tok" value="${TOK}"></form>`, headers: h };
    }
    const cookies = Object.fromEntries((headers.cookie ?? "").split("; ").map((c) => c.split("=") as [string, string]));
    const ok = headers["x-xsrf-token"] === TOK && cookies.csrf === "fresh" && new URLSearchParams(body ?? "").get("_tok") === TOK;
    return { status: ok ? 200 : 403, body: ok ? "done" : "forgery", headers: new Headers() };
  };
  const res = await writeLikeBrowser({ run: {}, who: "a", url: "http://x/w", method: "POST", headers: { cookie: "sid=s1; csrf=stale", "x-api-key": "k1", "content-type": "application/x-www-form-urlencoded" }, body: "a=1", fetchIt });
  assert.equal(res.body, "done");
  assert.deepEqual(seen.map((r) => r.method), ["POST", "GET", "POST"]);
  assert.equal(seen[1]!.headers["x-api-key"], "k1", "the page read carries the client's own headers");
  assert.equal(seen[1]!.headers["content-type"], undefined);
  assert.equal(seen[2]!.headers.cookie, "sid=s1; csrf=fresh; seen=1", "one value per cookie name, the page's own last");
  assert.equal(seen[2]!.headers["x-csrf-token"], undefined, "the header is the one the page's meta names");
  // A read goes as it is, and a bare DELETE that is refused gets no form body.
  seen.length = 0;
  await writeLikeBrowser({ run: {}, who: "a", url: "http://x/w", method: "GET", headers: {}, body: undefined, fetchIt });
  assert.equal(seen.length, 1);
  seen.length = 0;
  await writeLikeBrowser({ run: {}, who: "a", url: "http://x/w", method: "DELETE", headers: { "x-api-key": "k1" }, body: undefined, fetchIt });
  assert.equal(seen.at(-1)!.body, undefined);
});

test("formPlaces: where the token-carrying forms of a page post, resolved against the page", () => {
  const html = `<form method="post" action="/sessions/"><input type="hidden" name="_tok" value="${TOK}"></form>
    <form method="post"><input type="hidden" name="_tok" value="${TOK}"></form>
    <form action="/search"><input type="hidden" name="_tok" value="${TOK}"></form>
    <form method="post" action="/plain"><input name="q"></form>`;
  assert.deepEqual(formPlaces(html, "http://x/login/"), ["http://x/sessions", "http://x/login"]);
});

// A site whose form is served on one page and posted to another, which has no page of its own.
function elsewhere(o: { entry: "redirects" | "links" | "nothing"; otherForm?: boolean }) {
  const seen: string[] = [];
  let n = 0;
  const form = (action: string, t: string) => `<form method="post" action="${action}"><input type="hidden" name="_tok" value="${t}"><input name="email"></form>`;
  const fetchIt = async (method: string, url: string, headers: Record<string, string>, body: string | undefined) => {
    const u = new URL(url), cookie = Object.entries(headers).find(([k]) => k.toLowerCase() === "cookie")?.[1] ?? "";
    seen.push(`${method} ${u.pathname}`);
    const page = (b: string, status = 200, h: Record<string, string> = {}) => ({ status, body: b, url, headers: new Headers({ "content-type": "text/html", ...h }) });
    if (method === "GET" && u.pathname === "/") return o.entry === "redirects" ? page("", 302, { location: "/login/" }) : o.entry === "links" ? page(`<a href="/about">About</a><a href="https://elsewhere.example/x">Out</a><a href="/login/">Sign in</a>`) : page("<p>welcome</p>");
    if (method === "GET" && u.pathname === "/about") return page(o.otherForm ? form("/newsletter", `${TOK}zz`) : "<p>about</p>");
    if (method === "GET" && u.pathname === "/login/") { const t = `${TOK}${++n}`; return page(form("/sessions/", t), 200, { "set-cookie": `csrf=${t}; Path=/` }); }
    if (method === "GET" && u.pathname === "/sessions/") return page("Sessions Index");
    if (method === "POST" && u.pathname === "/sessions/") { const t = new URLSearchParams(body ?? "").get("_tok"); return t && cookie.includes(`csrf=${t}`) ? page("", 302, { location: "/home" }) : page("forgery", 403); }
    if (method === "POST") return page("forbidden", 403);
    return page("not found", 404);
  };
  return { seen, fetchIt };
}
const post = (s: ReturnType<typeof elsewhere>, run: object, who = "anon", url = "http://x/sessions/", site: { who: string; entry: string } | null = { who: "anon", entry: "http://x/" }) =>
  writeLikeBrowser({ run, who, url, method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" }, body: "email=a%40b.c", fetchIt: s.fetchIt, ...(site ? { site } : {}) });

test("writeLikeBrowser: a form served on another page than the one it posts to is found from the entry page", async () => {
  // The entry page sends its reader to the form.
  const a = elsewhere({ entry: "redirects" }), runA = {};
  assert.equal((await post(a, runA)).status, 302);
  assert.deepEqual(a.seen.splice(0), ["POST /sessions/", "GET /sessions/", "GET /", "GET /login/", "GET /login/", "POST /sessions/"], "the refusal, the route's own page, the entry page to the form, the form read fresh, the form again");
  // The next form of this browser carries its token at once; another browser reads the form for itself, not the site.
  assert.equal((await post(a, runA)).status, 302);
  assert.deepEqual(a.seen.splice(0), ["POST /sessions/"]);
  assert.equal((await post(a, runA, "login bob")).status, 302);
  assert.deepEqual(a.seen.splice(0), ["POST /sessions/", "GET /sessions/", "GET /login/", "POST /sessions/"]);
  // The entry page links to it, among other pages and other sites.
  const b = elsewhere({ entry: "links" });
  assert.equal((await post(b, {})).status, 302);
  assert.deepEqual(b.seen, ["POST /sessions/", "GET /sessions/", "GET /", "GET /about", "GET /login/", "GET /login/", "POST /sessions/"]);
});

test("writeLikeBrowser: a refusal no form of the site explains is left as it is, and the site is read once", async () => {
  // Another form's token is not this write's: only the form that posts here gives its own.
  const s = elsewhere({ entry: "links", otherForm: true }), run = {};
  assert.equal((await post(s, run, "anon", "http://x/admin/delete")).status, 403);
  assert.deepEqual(s.seen.splice(0), ["POST /admin/delete", "GET /admin/delete", "GET /", "GET /about", "GET /login/"]);
  // A second refused route of the same reader costs its own page only, and the first one nothing more.
  assert.equal((await post(s, run, "anon", "http://x/admin/ban")).status, 403);
  assert.equal((await post(s, run, "anon", "http://x/admin/delete")).status, 403);
  assert.deepEqual(s.seen.splice(0), ["POST /admin/ban", "GET /admin/ban", "POST /admin/delete"]);
  // Without a site, or with an entry page of another origin, nothing more is read.
  const t = elsewhere({ entry: "redirects" });
  assert.equal((await post(t, {}, "anon", "http://x/sessions/", null)).status, 403);
  assert.equal((await post(t, {}, "anon", "http://x/sessions/", { who: "anon", entry: "http://other.example/" })).status, 403);
  assert.deepEqual(t.seen, ["POST /sessions/", "GET /sessions/", "POST /sessions/", "GET /sessions/"]);
  // An entry page with no form and no link: one read.
  const e = elsewhere({ entry: "nothing" });
  assert.equal((await post(e, {})).status, 403);
  assert.deepEqual(e.seen, ["POST /sessions/", "GET /sessions/", "GET /"]);
});
