import { test } from "node:test";
import assert from "node:assert/strict";
import { formTokens, formPlaces, cookiesTo, withFormTokens, sendWithFormTokens, writeLikeBrowser } from "./formtoken.js";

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
  assert.equal(withFormTokens("[1]", "application/json", { _tok: TOK }), null, "a JSON body that is not an object has no member to add");
  assert.equal(withFormTokens("<a/>", "application/xml", { _tok: TOK }), null);
  const mp = '--b1\r\nContent-Disposition: form-data; name="file"; filename="t"\r\n\r\nx\r\n--b1--\r\n';
  assert.equal(withFormTokens(mp, "multipart/form-data; boundary=b1", { _tok: TOK }), `--b1\r\nContent-Disposition: form-data; name="file"; filename="t"\r\n\r\nx\r\n--b1\r\nContent-Disposition: form-data; name="_tok"\r\n\r\n${TOK}\r\n--b1--\r\n`);
});

test("withFormTokens: a JSON object takes the field as a member, and what the request wrote stays as it was sent", () => {
  assert.equal(withFormTokens('{"a":1}', "application/json", { _tok: TOK }), `{"a":1,"_tok":"${TOK}"}`);
  assert.equal(withFormTokens("{}", "application/json; charset=utf-8", { _tok: TOK }), `{"_tok":"${TOK}"}`);
  // A number no JavaScript value holds, and a key written twice: neither is rewritten by adding a member.
  assert.equal(withFormTokens('{"n":12345678901234567890, "k":1, "k":2 }\n', "application/vnd.api+json", { _tok: TOK }), `{"n":12345678901234567890, "k":1, "k":2,"_tok":"${TOK}"}`);
  assert.equal(withFormTokens(`{"a":1,"_tok":"mine"}`, "application/json", { _tok: TOK }), null, "a member the request sets is kept");
  assert.equal(withFormTokens(`{"a":1,"_tok":"mine"}`, "application/json", { _tok: TOK }, "POST", true), `{"a":1,"_tok":"${TOK}"}`);
  // A stale member is replaced where it stands, and nothing else of the text moves: not the number, not the spacing,
  // not a member of an object inside, not a string that looks like the member.
  const stale = '{ "n":12345678901234567890, "_tok" : "mine" , "in":{"_tok":"inner","s":"\\"_tok\\":\\"x\\""}, "l":[1,{"_tok":2}] }';
  assert.equal(withFormTokens(stale, "application/json", { _tok: TOK }, "POST", true), stale.replace('"_tok" : "mine"', `"_tok" : "${TOK}"`));
  assert.equal(withFormTokens('{"_tok":1,"a":{"b":[1,2]},"_tok":"twice"}', "application/json", { _tok: TOK, _new: "Zq7pL0mNw3XeR8tYu2IoB5vC" }, "POST", true), `{"_tok":"${TOK}","a":{"b":[1,2]},"_tok":"${TOK}","_new":"Zq7pL0mNw3XeR8tYu2IoB5vC"}`, "a key written twice is replaced twice, and a missing one added");
  assert.equal(withFormTokens("{not json", "application/json", { _tok: TOK }), null);
});

test("withFormTokens: with replace, the page's token takes the place of the one the request carries", () => {
  const F = "application/x-www-form-urlencoded";
  assert.equal(withFormTokens("a=1&_tok=stale&b=%7e+x", F, { _tok: TOK }, "POST", true), `a=1&_tok=${TOK}&b=%7e+x`, "the other pairs stay encoded as they were sent");
  assert.equal(withFormTokens(`a=1&_tok=${TOK}`, F, { _tok: TOK }, "POST", true), null, "already the page's: nothing to change");
  assert.equal(withFormTokens("a=1", F, { _tok: TOK }, "POST", true), `a=1&_tok=${TOK}`);
  assert.equal(withFormTokens("user%5Btok%5D=stale", F, { "user[tok]": TOK }, "POST", true), `user%5Btok%5D=${TOK}`, "a name is matched as the server reads it");
  const mp = (v: string) => `--b1\r\nContent-Disposition: form-data; name="_tok"\r\n\r\n${v}\r\n--b1\r\nContent-Disposition: form-data; name="file"; filename="t"\r\n\r\nx\r\n--b1--\r\n`;
  assert.equal(withFormTokens(mp("stale$1"), "multipart/form-data; boundary=b1", { _tok: TOK }), null, "kept without replace");
  assert.equal(withFormTokens(mp("stale$1"), "multipart/form-data; boundary=b1", { _tok: TOK }, "POST", true), mp(TOK));
  // A part that declares a type after its name is the same part.
  const typed = (v: string) => `--b1\r\nContent-Disposition: form-data; name="_tok"\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n${v}\r\n--b1--\r\n`;
  assert.equal(withFormTokens(typed("stale"), "multipart/form-data; boundary=b1", { _tok: TOK }, "POST", true), typed(TOK));
  // A file whose content looks like a token part is a file: its bytes are not touched, and the token is added as missing.
  const file = `--b1\r\nContent-Disposition: form-data; name="doc"; filename="notes.txt"\r\nContent-Type: text/plain\r\n\r\nContent-Disposition: form-data; name="_tok"\r\n\r\nnot a part\r\n--b1--\r\n`;
  assert.equal(withFormTokens(file, "multipart/form-data; boundary=b1", { _tok: TOK }, "POST", true), file.replace("--b1--", `--b1\r\nContent-Disposition: form-data; name="_tok"\r\n\r\n${TOK}\r\n--b1--`));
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

test("a token the request copied from an earlier page is replaced by the page's on the refusal, and the route is not given up", async () => {
  const s = server({}), run = {};
  const stale = (a: string) => sendWithFormTokens({ run, key: "a|/w", url: "http://x/w", body: `a=${a}&_tok=copiedFromAnOlderPage1`, contentType: "application/x-www-form-urlencoded", send: (b) => s.send(b), page: () => s.page() });
  assert.equal((await stale("1")).body, "ok 1", "refused with the stale token, sent again with the page's");
  assert.deepEqual(s.counts(), { sends: 2, reads: 1 });
  // The route's token is known now: a write that carries none gets it at once.
  assert.equal((await call(s, run, "2")).body, "ok 2");
  assert.deepEqual(s.counts(), { sends: 3, reads: 1 });
  // A later write that again carries the stale one is refused once more, and repaired once more: never given up.
  assert.equal((await stale("3")).body, "ok 3");
  assert.equal((await stale("4")).body, "ok 4");
});

test("a token good for one write: a request that carries its own is sent as written, then repaired on the refusal", async () => {
  const s = server({ rotates: true }), run = {};
  assert.equal((await call(s, run)).body, "ok 1");
  assert.equal((await call(s, run, "2")).body, "ok 2", "the route is now known to give a new token at every page");
  const before = s.counts().sends, seen: string[] = [];
  const res = await sendWithFormTokens({ run, key: "a|/w", url: "http://x/w", body: "a=3&_tok=copiedFromAnOlderPage1", contentType: "application/x-www-form-urlencoded", send: (b) => { seen.push(b ?? ""); return s.send(b); }, page: () => s.page() });
  assert.equal(res.body, "ok 3");
  assert.equal(seen[0], "a=3&_tok=copiedFromAnOlderPage1", "the first attempt is the request as written");
  assert.equal(s.counts().sends - before, 2);
});

test("a refused JSON write is sent again with the form's token as a member", async () => {
  let sends = 0;
  const send = async (body: string | undefined) => { sends++; const o = JSON.parse(body ?? "{}") as { _tok?: string; a?: number }; return o._tok === TOK ? { status: 200, body: `ok ${o.a}` } : { status: 419, body: "expired" }; };
  const run = {}, json = (a: number) => sendWithFormTokens({ run, key: "a|/w", url: "http://x/w", body: JSON.stringify({ a }), contentType: "application/json", send, page: async () => ({ status: 200, body: page(TOK) }) });
  assert.equal((await json(1)).body, "ok 1");
  assert.equal(sends, 2);
  assert.equal((await json(2)).body, "ok 2");
  assert.equal(sends, 3, "then the token goes with every write");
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
  // On a page that gives scripts a token in a meta tag, a form that writes counts without a hidden field of its own.
  assert.deepEqual(formPlaces(`<meta name="csrf-token" content="${TOK}">${html}`, "http://x/login/"), ["http://x/sessions", "http://x/login", "http://x/plain"]);
  assert.deepEqual(formTokens(html, { page: "http://x/login/", to: "http://x/plain", only: true }).fields, {}, "only the form that posts there");
});

test("cookiesTo: what a browser sends to an address after what it was told on its way", () => {
  const told = [
    { line: "a=1; Path=/", from: "http://x/" },
    { line: "b=2", from: "http://x/login/form" },
    { line: "c=3; Path=/sessions", from: "http://x/login/" },
    { line: "d=4; Domain=other.example", from: "http://x/" },
    { line: "e=5; Path=/; Secure", from: "http://x/" },
    { line: "a=9; Path=/", from: "http://x/login/" },
    { line: "f=6; Path=/", from: "http://x/" },
    { line: "f=; Path=/; Max-Age=0", from: "http://x/login/" },
  ];
  // The longer path first; the last value of a name and path; no cookie of another path, of a Domain the site is
  // not under, Secure over plain http, or deleted on the way.
  assert.equal(cookiesTo(told, "http://x/sessions/"), "c=3; a=9");
  assert.equal(cookiesTo(told, "http://x/login/"), "b=2; a=9");
  assert.equal(cookiesTo(told, "https://x/sessions/"), "c=3; a=9; e=5");
  assert.equal(cookiesTo(told, "http://y/sessions/"), "");
});

// A site whose form is served on one page and posted to another, which has no page of its own.
function elsewhere(o: { entry: "redirects" | "links" | "nothing" | "far" | "loops"; otherForm?: boolean; cookieAt?: "entry"; meta?: boolean; hopCookie?: boolean; narrowCookie?: boolean; siteMeta?: "entry" | "linked" | "stale" | "hop" }) {
  const seen: string[] = [];
  let n = 0;
  const form = (action: string, t: string) => `<form method="post" action="${action}"><input type="hidden" name="_tok" value="${t}"><input name="email"></form>`;
  const fetchIt = async (method: string, url: string, headers: Record<string, string>, body: string | undefined) => {
    const u = new URL(url), h = (name: string) => Object.entries(headers).find(([k]) => k.toLowerCase() === name)?.[1] ?? "", cookie = h("cookie");
    seen.push(`${method} ${u.pathname}`);
    const page = (b: string, status = 200, hs: Record<string, string> = {}) => ({ status, body: b, url, headers: new Headers({ "content-type": "text/html", ...hs }) });
    if (method === "GET" && u.pathname === "/") {
      // The redirect itself may set a cookie the site then expects.
      if (o.entry === "redirects") return page("", 302, { location: "/login/", ...(o.hopCookie ? { "set-cookie": "way=in; Path=/" } : {}) });
      if (o.entry === "far") return page(`<a href="/about">About</a>`);
      if (o.entry === "loops") return page(Array.from({ length: 12 }, (_, i) => `<a href="/r${i}">r</a>`).join(""));
      if (o.entry === "nothing") return page("<p>welcome</p>");
      // A site that gives its scripts one token for every write, in a meta tag of its pages; its menu also links to
      // what signs the reader out and to what deletes, as a signed-in page does.
      if (o.siteMeta) {
        const t = `${TOK}s${++n}`, own = o.siteMeta === "entry" || o.siteMeta === "stale";
        const menu = `<a href="/about">About</a><a href="/users/sign_out">Sign out</a><a href="/logout">Log out</a><a href="/log_out">Log out</a><a href="/account/logoff">Log off</a><a href="/sign%5Fout">Sign out</a><a href="/items/7/delete">Delete</a><a href="/go">Leave</a>`;
        return page(`${own ? `<meta name="csrf-token" content="${t}">` : ""}${menu}`, 200, own ? { "set-cookie": `site=${t}; Path=/` } : {});
      }
      // The entry page may be the one that hands the browser its cookie.
      return page(`<a href="/about">About</a><a href="https://elsewhere.example/x">Out</a><a href="/login/">Sign in</a>`, 200, o.cookieAt === "entry" ? { "set-cookie": `csrf=${TOK}e${++n}; Path=/` } : {});
    }
    // A link that is harmless by its address and redirects to the sign-out route.
    if (method === "GET" && u.pathname === "/go" && o.siteMeta) return page("", 302, { location: "/logout" });
    // The page with the token is reached through a redirect that sets a cookie the write is checked against too.
    if (method === "GET" && u.pathname === "/about" && o.siteMeta === "hop") return page("", 302, { location: "/about/", "set-cookie": "way=in; Path=/" });
    if (method === "GET" && u.pathname === "/about/" && o.siteMeta === "hop") { const t = `${TOK}s${++n}`; return page(`<meta name="csrf-token" content="${t}"><p>about</p>`, 200, { "set-cookie": `site=${t}; Path=/` }); }
    if (method === "GET" && u.pathname === "/about" && o.siteMeta === "linked") { const t = `${TOK}s${++n}`; return page(`<meta name="csrf-token" content="${t}"><p>about</p>`, 200, { "set-cookie": `site=${t}; Path=/` }); }
    // A write of the site with no form of its own on the pages read: the token of the meta tag lifts it, in its header.
    if (method === "POST" && u.pathname === "/items/7" && o.siteMeta) { const t = h("x-csrf-token"); return o.siteMeta !== "stale" && t && cookie.includes(`site=${t}`) && (o.siteMeta !== "hop" || cookie.includes("way=in")) && !new URLSearchParams(body ?? "").has("_tok") ? page("", 302, { location: "/items/7" }) : page("forgery", 422); }
    if (method === "GET" && /^\/r\d+$/.test(u.pathname)) return page("", 302, { location: u.pathname });
    if (method === "GET" && u.pathname === "/about") return page(o.otherForm ? form("/newsletter", `${TOK}zz`) : o.entry === "far" ? `<a href="/login/">Sign in</a>` : "<p>about</p>");
    if (method === "GET" && u.pathname === "/login/") {
      // The form's token is the cookie the browser came with, when the entry page is the one that sets it.
      if (o.cookieAt === "entry") return page(form("/sessions/", /csrf=([^;]+)/.exec(cookie)?.[1] ?? `${TOK}nocookie`));
      const t = `${TOK}${++n}`;
      // A cookie with no Path belongs to the directory of the page that set it: a browser does not send it elsewhere.
      return page(o.meta ? `<meta name="csrf-token" content="${t}"><form method="post" action="/sessions/"><input name="email"></form>` : form("/sessions/", t), 200, { "set-cookie": o.narrowCookie ? `csrf=${t}` : `csrf=${t}; Path=/` });
    }
    if (method === "GET" && u.pathname === "/sessions/") return page("Sessions Index");
    if (method === "POST" && u.pathname === "/sessions/") { const t = o.meta ? h("x-csrf-token") : new URLSearchParams(body ?? "").get("_tok"); return t && cookie.includes(`csrf=${t}`) && (!o.hopCookie || cookie.includes("way=in")) ? page("", 302, { location: "/home" }) : page("forgery", 403); }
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
  assert.deepEqual(a.seen.splice(0), ["POST /sessions/", "GET /sessions/", "GET /", "GET /login/", "GET /", "GET /login/", "POST /sessions/"], "the refusal, the route's own page, the site read from its entry page, the way to the form walked afresh, the form again");
  // The next form of this browser carries its token at once.
  assert.equal((await post(a, runA)).status, 302);
  assert.deepEqual(a.seen.splice(0), ["POST /sessions/"]);
  // As a declared login does it: another browser of the same kind of reader (a visitor) walks to the form for
  // itself, and the site is not read again.
  assert.equal((await post(a, runA, "login bob")).status, 302);
  assert.deepEqual(a.seen.splice(0), ["POST /sessions/", "GET /sessions/", "GET /", "GET /login/", "POST /sessions/"]);
  // Another kind of reader (an account) reads the site for itself: it may be shown other pages.
  assert.equal((await post(a, runA, "a", "http://x/sessions/", { who: "a", entry: "http://x/" })).status, 302);
  assert.deepEqual(a.seen.splice(0), ["POST /sessions/", "GET /sessions/", "GET /", "GET /login/", "GET /", "GET /login/", "POST /sessions/"]);
  // The entry page links to it, among other pages and other sites.
  const b = elsewhere({ entry: "links" });
  assert.equal((await post(b, {})).status, 302);
  assert.deepEqual(b.seen, ["POST /sessions/", "GET /sessions/", "GET /", "GET /about", "GET /login/", "GET /", "GET /login/", "POST /sessions/"]);
  // The cookie the token is checked against is set by the entry page, and the form's page only prints the token:
  // the browser walked there with that cookie, and sends it with the form.
  const c = elsewhere({ entry: "links", cookieAt: "entry" });
  assert.equal((await post(c, {})).status, 302);
  // A page that gives scripts its token in a meta tag, over a form with no hidden field: the token goes in its header.
  const m = elsewhere({ entry: "links", meta: true });
  assert.equal((await post(m, {})).status, 302);
  // A cookie set by the redirect that leads to the form is kept: the hop is read as it is, not followed blind.
  const hc = elsewhere({ entry: "redirects", hopCookie: true });
  assert.equal((await post(hc, {})).status, 302);
  // A cookie the form's page keeps to its own directory is not sent to another address, as a browser would not.
  const nc = elsewhere({ entry: "links", narrowCookie: true });
  assert.equal((await post(nc, {})).status, 403);
});

test("writeLikeBrowser: with no form that posts to the route, the token a page gives its scripts goes in its header", async () => {
  // The entry page carries the meta token. The pages it links to are read, but not the links that act.
  const s = elsewhere({ entry: "links", siteMeta: "entry" }), run = {};
  assert.equal((await post(s, run, "a", "http://x/items/7", { who: "a", entry: "http://x/" })).status, 302);
  assert.deepEqual(s.seen.splice(0), ["POST /items/7", "GET /items/7", "GET /", "GET /about", "GET /go", "GET /", "POST /items/7"], "the refusal, the route's own page, the site read without its sign-out and delete links (the redirect to one is not followed), the entry page again for a fresh token, the write again");
  // The token then goes with every write to the route.
  assert.equal((await post(s, run, "a", "http://x/items/7", { who: "a", entry: "http://x/" })).status, 302);
  // The first page that carries one is used when the entry page has none.
  const l = elsewhere({ entry: "links", siteMeta: "linked" });
  assert.equal((await post(l, {}, "a", "http://x/items/7", { who: "a", entry: "http://x/" })).status, 302);
  assert.ok(!l.seen.some((x) => /sign.*out|log.*out|logoff|delete/i.test(x)), l.seen.join(", "));
  // The redirect that leads to the page with the token sets a cookie: it is walked again, and the cookie goes with the write.
  const hp = elsewhere({ entry: "links", siteMeta: "hop" });
  assert.equal((await post(hp, {}, "a", "http://x/items/7", { who: "a", entry: "http://x/" })).status, 302);
  assert.deepEqual(hp.seen, ["POST /items/7", "GET /items/7", "GET /", "GET /about", "GET /about/", "GET /go", "GET /", "GET /about", "GET /about/", "POST /items/7"]);
  // A route the token does not lift refuses for its own reasons: asked twice, then left alone.
  const st = elsewhere({ entry: "links", siteMeta: "stale" }), runS = {};
  assert.equal((await post(st, runS, "a", "http://x/items/7", { who: "a", entry: "http://x/" })).status, 422);
  assert.equal(st.seen.filter((x) => x === "POST /items/7").length, 2);
  st.seen.splice(0);
  assert.equal((await post(st, runS, "a", "http://x/items/7", { who: "a", entry: "http://x/" })).status, 422);
  assert.deepEqual(st.seen, ["POST /items/7"]);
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
  // A form two links away is not looked for: the pages the entry page links to are read, and none of theirs.
  const f = elsewhere({ entry: "far" });
  assert.equal((await post(f, {})).status, 403);
  assert.deepEqual(f.seen, ["POST /sessions/", "GET /sessions/", "GET /", "GET /about"]);
  // Links that redirect in a loop: sixteen reads in all, redirect hops included, and no more.
  const l = elsewhere({ entry: "loops" });
  assert.equal((await post(l, {})).status, 403);
  assert.equal(l.seen.length - 2, 16, l.seen.join(", "));
});
