import { test } from "node:test";
import assert from "node:assert/strict";
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { nested, extraFields, login, loginAttempt, cookiesAfter, extractSession, isJwt, jwtSub, listedIds, mentions, sessionHeaders, sessionReplayHeaders } from "./session.js";
import { authzMatrix } from "./authz-matrix.js";
import { Scope } from "../core/scope.js";
import type { CheckContext } from "../core/types.js";

const b64 = (o: unknown) => Buffer.from(JSON.stringify(o)).toString("base64url");
const jwt = (sub: string) => `${b64({ alg: "HS256", typ: "JWT" })}.${b64({ sub, exp: Math.floor(Date.now() / 1000) + 60 })}.c2lnbmF0dXJlLXg`;
const answer = (status: number, body: string, setCookie: string[] = []) => {
  const headers = new Headers({ "content-type": "application/json" });
  for (const c of setCookie) headers.append("set-cookie", c);
  return { status, headers, body };
};

test("isJwt: three base64url parts whose header is JSON with alg", () => {
  assert.ok(isJwt(jwt("u1")));
  assert.ok(!isJwt("aaaaaaaaaa.bbbbbbbbbb.cccc"), "a dotted string whose header is not JSON");
  assert.ok(!isJwt("not a token"));
});

test("extractSession: a JWT anywhere in the JSON, a conventional key, a declared path, the cookies set", () => {
  const t = jwt("u1");
  assert.deepEqual(extractSession(answer(200, JSON.stringify({ message: "ok", auth_token: t }))), { token: t });
  assert.deepEqual(extractSession(answer(200, JSON.stringify({ data: { session: { value: t } } }))), { token: t }, "nested, any key");
  assert.deepEqual(extractSession(answer(200, JSON.stringify({ access_token: "opaque-0123456789abcdef" }))), { token: "opaque-0123456789abcdef" });
  assert.deepEqual(extractSession(answer(200, JSON.stringify({ r: { k: "opaque-0123456789abcdef" } }), []), "r.k"), { token: "opaque-0123456789abcdef" });
  assert.deepEqual(extractSession(answer(302, "", ["sid=abc123; Path=/; HttpOnly", "old=; Max-Age=0", "x=gone; Expires=Thu, 01 Jan 1970 00:00:00 GMT"])), { cookie: "sid=abc123" });
});

test("extractSession: a failed login, or an answer with no token and no cookie, is no session", () => {
  assert.equal(extractSession(answer(401, JSON.stringify({ token: jwt("u1") }))), null, "a 401 carries no session even with a token-shaped field");
  assert.equal(extractSession(answer(200, JSON.stringify({ message: "Successfully logged in.", status: "success" }))), null);
  assert.equal(extractSession(answer(200, JSON.stringify({ token: "short" }))), null, "a short value is not a token");
  assert.equal(extractSession(answer(200, "<html>welcome</html>")), null);
});

test("session auth sends and replays bearer plus cookie together", () => {
  const session = { token: "tok", cookie: "sid=x", headers: { Authorization: "shadow-token", COOKIE: "shadow-cookie", "x-auth": "custom" } };
  assert.deepEqual(sessionHeaders(session), { "x-auth": "custom", authorization: "Bearer tok", cookie: "sid=x" }, "canonical token/cookie fields win without case-insensitive duplicates");
  const replay = sessionReplayHeaders(session, "A");
  assert.match(replay, /<A_TOKEN>/);
  assert.match(replay, /<A_COOKIE>/);
  assert.match(replay, /-H 'x-auth: <A_AUTH>'/, "a custom-auth replay preserves the header name and redacts only its value");
  assert.doesNotMatch(replay, /Bearer tok|sid=x|custom|shadow-token|shadow-cookie/);
  assert.deepEqual(sessionHeaders({ headers: { Authorization: "Custom opaque", authorization: "last wins" } }), { authorization: "last wins" }, "custom-only auth keeps one case-insensitive value");
});

// A login-gated API: JWTs from POST /login (or a cookie session from /login-form), notes owned per user.
// `safe` checks ownership; otherwise any logged-in user reads any note (BOLA). Anonymous is always refused.
function app(safe: boolean): Promise<{ base: string; srv: Server }> {
  const users: Record<string, string> = { alice: "pw-alice", bobbie: "pw-bob" };
  const notes: Record<string, { owner: string; text: string }> = { "note_a_1": { owner: "alice", text: "alice-private" }, "note_b_1": { owner: "bobbie", text: "bob-secret-canary" },
    "note_c_1": { owner: "bobbie2", text: "another tenant" }, "note_a_2": { owner: "alice", text: "shared with bobbie" } };
  const sessions: Record<string, string> = {};
  const srv = createServer((req, res) => {
    let raw = "";
    req.on("data", (d) => { raw += d; });
    req.on("end", () => {
      const send = (s: number, o: unknown, h: Record<string, string> = {}) => { res.writeHead(s, { "content-type": "application/json", ...h }); res.end(JSON.stringify(o)); };
      const u = new URL(req.url!, "http://x");
      if (req.method === "POST" && (u.pathname === "/login" || u.pathname === "/login-form")) {
        const body = u.pathname === "/login" ? JSON.parse(raw || "{}") : Object.fromEntries(new URLSearchParams(raw));
        if (users[body.username] !== body.password) return send(401, { error: "bad credentials" });
        if (u.pathname === "/login") return send(200, { message: "ok", auth_token: jwt(body.username) });
        const sid = `s-${body.username}-${Math.random().toString(36).slice(2)}`;
        sessions[sid] = body.username;
        return send(302, {}, { location: "/", "set-cookie": `sid=${sid}; Path=/; HttpOnly` });
      }
      const authed = /^Bearer /.test(req.headers.authorization ?? "") || /sid=/.test(req.headers.cookie ?? "");
      // A global listing (every tenant's ids): being listed says nothing about ownership.
      if (req.method === "GET" && u.pathname === "/api/notes") return authed ? send(200, { notes: Object.keys(notes).map((id) => ({ id, title: "note" })) }) : send(401, {});
      const m = /^\/api\/notes\/([^/]+)$/.exec(u.pathname);
      if (req.method === "GET" && m) {
        const bearer = /^Bearer (.+)$/.exec(req.headers.authorization ?? "")?.[1];
        const sid = /(?:^|; )sid=([^;]+)/.exec(req.headers.cookie ?? "")?.[1];
        const who = bearer ? JSON.parse(Buffer.from(bearer.split(".")[1]!, "base64url").toString()).sub : sid ? sessions[sid] : undefined;
        if (!who) return send(401, { error: "login required" });
        const n = notes[decodeURIComponent(m[1]!)];
        if (!n || (safe && n.owner !== who)) return send(404, { error: "not found" });
        return send(200, { id: m[1], owner: n.owner, text: n.text });
      }
      send(404, { error: "not found" });
    });
  });
  return new Promise((r) => srv.listen(0, "127.0.0.1", () => r({ base: `http://127.0.0.1:${(srv.address() as AddressInfo).port}`, srv })));
}

const env = { CRENEL_TEST_PW_A: "pw-alice", CRENEL_TEST_PW_B: "pw-bob", CRENEL_TEST_PW_BAD: "wrong" };
function options(loginPath: string, format: "json" | "form", pwA = "CRENEL_TEST_PW_A") {
  return {
    "authz-matrix": {
      resources: [{ name: "note", path: "/api/notes/:id" }],
      accounts: {
        a: { label: "A", login: { url: loginPath, username: "alice", passwordEnv: pwA, format } },
        b: { label: "B", login: { url: loginPath, username: "bobbie", passwordEnv: "CRENEL_TEST_PW_B", format }, owns: { note: ["note_b_1"] }, marker: "bob-secret-canary" },
      },
    },
  };
}
async function run(base: string, opts: Record<string, unknown>): Promise<{ id: string; state: string }[]> {
  const logs: string[] = [];
  const ctx: CheckContext = { scope: new Scope({ allowedHosts: ["127.0.0.1"], allowPrivate: true, allowActiveTesting: true }), projectDir: "/tmp/x", stagingUrl: base, options: opts, log: (m) => logs.push(m) };
  Object.assign(process.env, env);
  try { return await authzMatrix.run(ctx); } finally { for (const k of Object.keys(env)) delete process.env[k]; }
}
const proven = <F extends { state: string }>(f: F[]) => f.filter((x) => x.state === "proven");

test("authz-matrix behind a login: a fresh JWT session per account proves the BOLA", async () => {
  const { base, srv } = await app(false);
  try { assert.equal(proven(await run(base, options("/login", "json"))).length, 1); } finally { srv.close(); }
});

test("authz-matrix behind a login: a cookie session (302 + Set-Cookie, form post) proves the BOLA", async () => {
  const { base, srv } = await app(false);
  try { assert.equal(proven(await run(base, options("/login-form", "form"))).length, 1); } finally { srv.close(); }
});

test("authz-matrix behind a login: an app that checks ownership proves nothing (negative control)", async () => {
  const { base, srv } = await app(true);
  try { assert.equal(proven(await run(base, options("/login", "json"))).length, 0); } finally { srv.close(); }
});

test("authz-matrix behind a login: a failed login of A sends no probe as A and proves nothing", async () => {
  const { base, srv } = await app(false);
  try { assert.equal(proven(await run(base, options("/login", "json", "CRENEL_TEST_PW_BAD"))).length, 0); } finally { srv.close(); }
});

test("authz-matrix: a declared login needs active testing (it is a POST)", async () => {
  const ctx: CheckContext = { scope: new Scope({ allowedHosts: ["127.0.0.1"], allowPrivate: true }), projectDir: "/tmp/x", stagingUrl: "http://127.0.0.1:9", options: options("/login", "json"), log: () => {} };
  await assert.rejects(authzMatrix.run(ctx), /allowActiveTesting is off/);
});

test("listedIds, jwtSub, mentions: the pieces of listing discovery", () => {
  assert.deepEqual(listedIds(JSON.stringify({ Books: [{ book_title: "t1" }, { book_title: "t2", nested: { book_title: 3 } }, { book_title: "t1" }] }), "book_title"), ["t1", "t2", "3"]);
  assert.deepEqual(listedIds("not json", "id"), []);
  assert.equal(jwtSub(jwt("bobbie")), "bobbie");
  assert.equal(jwtSub("opaque-token"), undefined);
  assert.ok(mentions('{"owner":"bobbie"}', "bobbie"));
  assert.ok(!mentions('{"owner":"bobbie2"}', "bobbie"), "a longer name is not the account");
  assert.ok(!mentions('{"email":"x.bobbie@y"}', "bobbie"));
});

// B's objects are found from the listing B reads, with no declared owns and no marker: the identity is B's JWT sub.
function listOptions() {
  return {
    "authz-matrix": {
      resources: [{ name: "note", path: "/api/notes/:id", list: "/api/notes", idField: "id" }],
      accounts: {
        a: { label: "A", login: { url: "/login", username: "alice", passwordEnv: "CRENEL_TEST_PW_A" } },
        b: { label: "B", login: { url: "/login", username: "bobbie", passwordEnv: "CRENEL_TEST_PW_B" } },
      },
    },
  };
}

test("authz-matrix: B's objects discovered from a global listing prove the BOLA on B's object only", async () => {
  const { base, srv } = await app(false);
  try {
    const p = proven(await run(base, listOptions()));
    assert.deepEqual(p.map((f) => f.id), ["authz-matrix:note:GET:note_b_1"], "not bobbie2's note, not A's note that mentions B");
  } finally { srv.close(); }
});

test("authz-matrix: listing discovery on an app that checks ownership proves nothing (negative control)", async () => {
  const { base, srv } = await app(true);
  try { assert.equal(proven(await run(base, listOptions())).length, 0); } finally { srv.close(); }
});

// The other account-based checks log in too: each one's requests carry the session the login returned.
test("nested-authz, authz-write, mass-assignment and data-exposure send the session of a declared login", async () => {
  const { nestedAuthz } = await import("./nested-authz.js");
  const { authzWrite } = await import("./authz-write.js");
  const { massAssignment } = await import("./mass-assignment.js");
  const { dataExposure } = await import("./data-exposure.js");
  const subs: string[] = [];
  const srv = createServer((req, res) => {
    let raw = "";
    req.on("data", (d) => { raw += d; });
    req.on("end", () => {
      res.writeHead(req.url === "/login" || req.method === "GET" ? 200 : 404, { "content-type": "application/json" });
      if (req.url === "/login") { const b = JSON.parse(raw || "{}"); return res.end(JSON.stringify({ token: b.password === `pw-${b.username}` ? jwt(b.username) : "" })); }
      const t = /^Bearer (.+)$/.exec(req.headers.authorization ?? "")?.[1];
      if (t) subs.push(JSON.parse(Buffer.from(t.split(".")[1]!, "base64url").toString()).sub);
      res.end(JSON.stringify({ id: "x", name: "n" }));
    });
  });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`;
  const login = (u: string) => ({ url: "/login", username: u, passwordEnv: `CRENEL_TEST_PW_${u.toUpperCase()}` });
  Object.assign(process.env, { CRENEL_TEST_PW_ALICE: "pw-alice", CRENEL_TEST_PW_BOBBIE: "pw-bobbie" });
  const ctx = (options: Record<string, unknown>): CheckContext => ({ scope: new Scope({ allowedHosts: ["127.0.0.1"], allowPrivate: true, allowActiveTesting: true }), projectDir: "/tmp/x", stagingUrl: base, options, log: () => {} });
  try {
    const cases: [string, { run(c: CheckContext): Promise<unknown> }, Record<string, unknown>][] = [
      ["nested-authz", nestedAuthz, { "nested-authz": { accounts: { a: { login: login("alice") }, b: { login: login("bobbie"), marker: "bobbie-marker" } }, resources: [{ name: "p", path: "/orgs/:org/projects/:id", segments: { org: { b: "org-b" }, id: { b: "proj-b" } } }] } }],
      ["authz-write", authzWrite, { "authz-write": { enabled: true, accounts: { a: { login: login("alice") }, b: { login: login("bobbie") } }, targets: [{ name: "project", path: "/api/projects/:id", method: "PATCH", field: "name", victimId: "p_b", ownId: "p_a" }] } }],
      ["mass-assignment", massAssignment, { "mass-assignment": { enabled: true, accounts: { a: { login: login("alice") } }, targets: [{ name: "profile", path: "/api/me", method: "PATCH", fields: { role: "admin" } }] } }],
      ["data-exposure", dataExposure, { "data-exposure": { endpoints: ["/_debug"], as: "a" }, "authz-matrix": { accounts: { a: { login: login("alice") } } } }],
    ];
    for (const [name, check, options] of cases) {
      subs.length = 0;
      await check.run(ctx(options));
      assert.ok(subs.includes("alice"), `${name}: a request carried A's fresh session (saw ${JSON.stringify(subs)})`);
    }
  } finally { delete process.env.CRENEL_TEST_PW_ALICE; delete process.env.CRENEL_TEST_PW_BOBBIE; srv.close(); }
});

test("nested: a dotted field name nests in the login body, a plain one does not", () => {
  assert.deepEqual(nested({ username: "u", password: "p" }), { username: "u", password: "p" });
  assert.deepEqual(nested({ "user.email": "e", "user.password": "p" }), { user: { email: "e", password: "p" } });
  assert.deepEqual(nested({ "a.b.c": "1", "a.d": "2" }), { a: { b: { c: "1" }, d: "2" } });
});

test("login: fixed extra fields are sent with the credentials, a secret one is read from its env var (OAuth password grant)", async () => {
  let seen: URLSearchParams | undefined;
  const server: Server = createServer((req, res) => {
    let raw = ""; req.on("data", (c) => (raw += c)); req.on("end", () => {
      seen = new URLSearchParams(raw);
      const ok = seen.get("grant_type") === "password" && seen.get("client_id") === "web" && seen.get("client_secret") === "s3cr3t-value" && seen.get("username") === "ana" && seen.get("password") === "pw-ana";
      res.writeHead(ok ? 200 : 401, { "content-type": "application/json" }); res.end(ok ? JSON.stringify({ access_token: "opaque-token-0123456789", token_type: "Bearer" }) : "{}");
    });
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  const ctx = { scope: new Scope({ allowedHosts: ["127.0.0.1"], allowPrivate: true, allowActiveTesting: true, stagingUrl: base }), projectDir: "/tmp", stagingUrl: base, options: {}, log: () => {} } as unknown as CheckContext;
  const spec = { url: "/oauth/token/", username: "ana", passwordEnv: "T_PW", format: "form" as const, extra: { grant_type: "password", client_id: "web" }, extraEnv: { client_secret: "T_CLIENT_SECRET" } };
  try {
    const s = await login(ctx, spec, { T_PW: "pw-ana", T_CLIENT_SECRET: "s3cr3t-value" });
    assert.equal(s.token, "opaque-token-0123456789");
    await assert.rejects(login(ctx, spec, { T_PW: "pw-ana" }), /T_CLIENT_SECRET is not set/, "an unset secret is named, never guessed");
    assert.throws(() => extraFields({ extraEnv: { client_secret: "not a name" } }, {}), /NAME of an env var/);
    // The credentials win over an extra field of the same name: the server still sees the account's own.
    const s2 = await login(ctx, { ...spec, extra: { ...spec.extra, username: "someone-else", password: "another" } }, { T_PW: "pw-ana", T_CLIENT_SECRET: "s3cr3t-value" });
    assert.equal(s2.token, "opaque-token-0123456789");
    assert.equal(seen?.get("username"), "ana"); assert.equal(seen?.get("password"), "pw-ana");
  } finally { await new Promise<void>((r) => server.close(() => r())); }
});

test("cookiesAfter: what was sent, replaced, deleted and added by the answer, as a browser holding it would", () => {
  const at = "http://app.test/account/login", now = Date.parse("2026-06-01T00:00:00Z");
  assert.equal(cookiesAfter("csrf=old; sess=s1", ["csrf=new; Path=/", "sid=abc; HttpOnly"], at, now), "csrf=new; sess=s1; sid=abc");
  assert.equal(cookiesAfter("csrf=old; sess=s1", ["sess=; Max-Age=0", "csrf=gone; Expires=Thu, 01 Jan 1970 00:00:00 GMT"], at, now), undefined);
  assert.equal(cookiesAfter("a=1", [], at, now), "a=1");
  // Max-Age wins over a stale Expires, and any Expires in the past deletes, not only the epoch.
  assert.equal(cookiesAfter("sess=s1", ["sess=s2; Max-Age=3600; Expires=Thu, 01 Jan 1970 00:00:00 GMT"], at, now), "sess=s2");
  assert.equal(cookiesAfter("sess=s1", ["sess=x; Expires=Mon, 01 Jan 2024 00:00:00 GMT"], at, now), undefined);
  // An empty value is a value: only an expiry deletes a cookie.
  assert.equal(cookiesAfter("sess=s1; flag=on", ["flag=; Path=/"], at, now), "sess=s1; flag=");
  // A namesake set for another path or another host is another cookie: the one the form carried stays.
  assert.equal(cookiesAfter("sess=s1", ["sess=admin-area; Path=/admin", "sess=; Path=/admin; Max-Age=0"], at, now), "sess=s1");
  assert.equal(cookiesAfter("sess=s1", ["sess=elsewhere; Domain=other.test"], at, now), "sess=s1");
});

// Three logins. /dj: a form whose page sets a cookie and carries the same value in a hidden field; the form is refused
// without both, and a session cookie is set on success. /ex: the page opens the session and carries a token bound to
// it; the login sets no cookie of its own. /api: a JSON login that answers 403 to a wrong password and has no page.
function tokenLogins(): Promise<{ base: string; srv: Server; hits: string[] }> {
  const users: Record<string, string> = { ana: "pw-ana", bob: "pw-bob" }, sessions = new Map<string, { token: string; user?: string }>(), hits: string[] = [];
  let n = 0;
  const srv = createServer((req, res) => {
    let raw = "";
    req.on("data", (d) => { raw += d; });
    req.on("end", () => {
      const u = new URL(req.url!, "http://x"), f = Object.fromEntries(new URLSearchParams(raw)), ck = (name: string) => new RegExp(`(?:^|; )${name}=([^;]+)`).exec(req.headers.cookie ?? "")?.[1];
      const page = (h: Record<string, string | string[]>, body: string, status = 200) => { res.writeHead(status, { "content-type": "text/html", ...h }); res.end(body); };
      hits.push(`${req.method} ${u.pathname}`);
      if (u.pathname === "/dj/login" && req.method === "GET") { const t = `tok${++n}x${"0".repeat(20)}`; return page({ "set-cookie": `csrftoken=${t}; Path=/` }, `<form method="post" action="/dj/login"><input type="hidden" name="csrfmiddlewaretoken" value="${t}"><input name="username"><input name="password" type="password"></form>`); }
      if (u.pathname === "/dj/login" && req.method === "POST") {
        if (!f.csrfmiddlewaretoken || f.csrfmiddlewaretoken !== ck("csrftoken")) return page({}, "CSRF verification failed", 403);
        if (users[f.username ?? ""] !== f.password) return page({}, "<p>Login failed</p>");
        return page({ location: "/dj/home", "set-cookie": ["sessionid=dj-ana; Path=/; HttpOnly", "csrftoken=rotated000000000000000000; Path=/"] }, "", 302);
      }
      if (u.pathname === "/ex/login" && req.method === "GET") { const sid = `ex${++n}`, token = `bound${n}y${"1".repeat(20)}`; sessions.set(sid, { token }); return page({ "set-cookie": `connect.sid=${sid}; Path=/; HttpOnly` }, `<form method="post" action="/ex/login"><input type="hidden" name="_csrf" value="${token}"><input name="username"><input name="password"></form>`); }
      if (u.pathname === "/ex/login" && req.method === "POST") {
        const s = sessions.get(ck("connect.sid") ?? "");
        if (!s || f._csrf !== s.token) return page({}, "invalid csrf token", 403);
        if (users[f.username ?? ""] !== f.password) return page({ location: "/ex/login?error=1" }, "", 302);
        s.user = f.username;
        return page({ location: "/ex/home" }, "", 302);
      }
      if (u.pathname === "/ex/me") { const s = sessions.get(ck("connect.sid") ?? ""); return s?.user ? page({}, `hello ${s.user}`) : page({}, "login required", 401); }
      // A form served at one address and posted to another, which answers a read with a page that has no form.
      if (u.pathname === "/rs/login" && req.method === "GET") { const t = `rs${++n}z${"2".repeat(20)}`; return page({ "set-cookie": `rs_csrf=${t}; Path=/` }, `<form method="post" action="/rs/sessions"><input type="hidden" name="authenticity_token" value="${t}"><input name="email"><input name="password" type="password"></form>`); }
      if (u.pathname === "/rs/sessions" && req.method === "GET") return page({}, "Sessions Index");
      if (u.pathname === "/rs/sessions" && req.method === "POST") {
        if (!f.authenticity_token || f.authenticity_token !== ck("rs_csrf")) return page({}, "forbidden", 403);
        if (users[f.email ?? ""] !== f.password) return page({ location: "/rs/login" }, "", 302);
        return page({ location: "/rs/home", "set-cookie": `auth=rs-${f.email}; Path=/; HttpOnly` }, "", 302);
      }
      if (u.pathname === "/" && req.method === "GET" && u.searchParams.has("site")) return page({}, `<a href="/dj/login">Staff</a> <a href="/rs/login">Sign in</a>`);
      if (u.pathname === "/api/login" && req.method === "POST") { let j: { username?: string; password?: string } = {}; try { j = JSON.parse(raw); } catch { /* */ } return users[j.username ?? ""] === j.password ? (res.writeHead(200, { "content-type": "application/json" }), res.end(JSON.stringify({ token: jwt("ana") }))) : page({}, "forbidden", 403); }
      page({}, "not found", 404);
    });
  });
  return new Promise((r) => srv.listen(0, "127.0.0.1", () => r({ base: `http://127.0.0.1:${(srv.address() as AddressInfo).port}`, srv, hits })));
}

test("login: a form refused without the anti-forgery token of its page is sent again as a browser sends it", async () => {
  const { base, srv, hits } = await tokenLogins();
  const ctx = (): CheckContext => ({ scope: new Scope({ allowedHosts: ["127.0.0.1"], allowPrivate: true, allowActiveTesting: true, stagingUrl: base }), projectDir: "/tmp", stagingUrl: base, options: {}, log: () => {} } as unknown as CheckContext);
  const env = { T_PW: "pw-ana", T_PW_B: "pw-bob", T_BAD: "wrong" };
  try {
    // A hidden field that repeats a cookie: the session cookie of the answer and the cookies the form carried.
    const dj = await login(ctx(), { url: "/dj/login", username: "ana", passwordEnv: "T_PW", format: "form" }, env);
    assert.match(dj.cookie ?? "", /sessionid=dj-ana/);
    assert.match(dj.cookie ?? "", /csrftoken=rotated/);
    assert.deepEqual(hits.splice(0), ["POST /dj/login", "GET /dj/login", "POST /dj/login", "GET /dj/home"], "one refusal, one read of the page, one more form, then the page the login leads to");
    // A wrong password is no session: the page answers 200 with nothing but the cookie the form carried, and a
    // wrong password sent from another page is answered the same.
    const c = ctx(), bad = await loginAttempt(c, { url: "/dj/login", username: "ana", passwordEnv: "T_BAD", format: "form" }, "ana", "wrong");
    assert.equal(bad.status, 200);
    assert.equal(bad.session, null);
    assert.match(bad.pageCookie ?? "", /^csrftoken=tok/);
    await assert.rejects(login(ctx(), { url: "/dj/login", username: "ana", passwordEnv: "T_BAD", format: "form" }, env), /answered 200 as it answers a wrong password/);
    // Once the page's token is known to this run, the next form carries it at once.
    hits.splice(0);
    await loginAttempt(c, { url: "/dj/login", username: "ana", passwordEnv: "T_PW", format: "form" }, "ana", "pw-ana");
    assert.deepEqual(hits.splice(0), ["POST /dj/login"]);
    // A session the page opened and the login does not set again: the cookie the form carried is the session.
    // It counts as one because a wrong password, sent from a page of its own, is answered differently.
    const cx = ctx(), me = async (cookie: string | undefined) => (await fetch(`${base}/ex/me`, { headers: { cookie: cookie ?? "" } })).text();
    const ex = await login(cx, { url: "/ex/login", username: "ana", passwordEnv: "T_PW", format: "form" }, env);
    assert.equal(await me(ex.cookie), "hello ana");
    // A second account of the same run reads the page for itself: its session is its own, and the first is untouched.
    const exB = await login(cx, { url: "/ex/login", username: "bob", passwordEnv: "T_PW_B", format: "form" }, env);
    assert.notEqual(exB.cookie, ex.cookie);
    assert.equal(await me(exB.cookie), "hello bob");
    assert.equal(await me(ex.cookie), "hello ana");
    await assert.rejects(login(ctx(), { url: "/ex/login", username: "ana", passwordEnv: "T_BAD", format: "form" }, env), /as it answers a wrong password/);
    // A login that answers 403 to a wrong password and has no page: the same answer, and its page and the site's entry page are asked for once.
    hits.splice(0);
    const c2 = ctx(), spec = { url: "/api/login", username: "ana", passwordEnv: "T_BAD", format: "json" as const };
    await assert.rejects(login(c2, spec, env), /answered 403 with no token or session cookie/);
    await assert.rejects(login(c2, spec, env), /answered 403/);
    assert.deepEqual(hits.splice(0), ["POST /api/login", "GET /api/login", "GET /", "POST /api/login"]);
    assert.ok((await login(c2, { ...spec, passwordEnv: "T_PW" }, env)).token);
  } finally { srv.close(); }
});

test("login: a form served on another page than the address it posts to is found from the site's entry page", async () => {
  const { base, srv, hits } = await tokenLogins();
  // The staging URL is the page a visitor starts from: it links to the sign-in page.
  const entry = `${base}/?site=1`;
  const ctx = (): CheckContext => ({ scope: new Scope({ allowedHosts: ["127.0.0.1"], allowPrivate: true, allowActiveTesting: true, stagingUrl: entry }), projectDir: "/tmp", stagingUrl: entry, options: {}, log: () => {} } as unknown as CheckContext);
  const env = { T_PW: "pw-ana", T_PW_B: "pw-bob", T_BAD: "wrong" };
  const spec = { url: `${base}/rs/sessions`, usernameField: "email", passwordEnv: "T_PW", format: "form" as const };
  try {
    const c = ctx(), ana = await login(c, { ...spec, username: "ana" }, env);
    assert.match(ana.cookie ?? "", /auth=rs-ana/);
    assert.deepEqual(hits, ["POST /rs/sessions", "GET /rs/sessions", "GET /", "GET /dj/login", "GET /rs/login", "GET /", "GET /rs/login", "POST /rs/sessions", "GET /rs/home"], "the refusal, the route's own page, the site read from its entry page, the way to the form walked afresh, the form again, then the page the login leads to");
    // The second account walks to the form for itself, from the entry page, and the other pages of the site are not
    // read again. Its token and its session are its own.
    hits.splice(0);
    const bob = await login(c, { ...spec, username: "bob", passwordEnv: "T_PW_B" }, env);
    assert.match(bob.cookie ?? "", /auth=rs-bob/);
    assert.deepEqual(hits, ["POST /rs/sessions", "GET /rs/sessions", "GET /", "GET /rs/login", "POST /rs/sessions", "GET /rs/home"]);
    const csrf = (cookie: string | undefined) => /rs_csrf=(rs\d+z2+)/.exec(cookie ?? "")?.[1];
    assert.ok(csrf(ana.cookie) && csrf(bob.cookie) && csrf(ana.cookie) !== csrf(bob.cookie), "each account sent the token of its own read of the form");
    // A wrong password is still no session.
    await assert.rejects(login(ctx(), { ...spec, username: "ana", passwordEnv: "T_BAD" }, env));
  } finally { srv.close(); }
});

test("login: the cookies of the page a login leads to join the session, as in a browser", async () => {
  const gets: string[] = [], elsewhere: string[] = [];
  // Another origin the scope allows: only the origin of the login keeps the walk from going there.
  const other: Server = createServer((req, res) => { elsewhere.push(req.url ?? ""); res.writeHead(200, { "set-cookie": "foreign=1; Path=/" }); res.end("elsewhere"); });
  await new Promise<void>((r) => other.listen(0, "127.0.0.1", r));
  const otherBase = `http://127.0.0.1:${(other.address() as AddressInfo).port}`;
  const server: Server = createServer((req, res) => {
    const u = new URL(req.url!, "http://x"), cookie = req.headers.cookie ?? "";
    let raw = ""; req.on("data", (c) => (raw += c)); req.on("end", () => {
      if (req.method === "POST") {
        const f = new URLSearchParams(raw), ok = f.get("password") === "pw-ana";
        const opened = { "set-cookie": "sid=s-ana-0123456789abcdef; Path=/; HttpOnly" };
        if (u.pathname === "/login") { res.writeHead(ok ? 302 : 200, ok ? { location: "/welcome", ...opened } : {}); return res.end(ok ? "" : "wrong"); }
        if (u.pathname === "/api/login") { res.writeHead(ok ? 200 : 401, { "content-type": "application/json", ...(ok ? opened : {}) }); return res.end("{}"); }
        if (u.pathname === "/sso/login") { res.writeHead(ok ? 302 : 200, ok ? { location: `${otherBase}/landing`, ...opened } : {}); return res.end(""); }
        if (u.pathname === "/again/login") { res.writeHead(ok ? 307 : 200, ok ? { location: "/welcome", ...opened } : {}); return res.end(""); }
        if (u.pathname === "/out/login") { res.writeHead(ok ? 303 : 200, ok ? { location: "/bye", ...opened } : {}); return res.end(""); }
      }
      gets.push(`${u.pathname} ${cookie}`);
      // The page after the login sends the browser on, and each page sets something the application later expects.
      if (u.pathname === "/welcome") { res.writeHead(302, { location: "/home", "set-cookie": "seen=1; Path=/" }); return res.end(); }
      if (u.pathname === "/home") { res.writeHead(302, { location: "/third", "set-cookie": ["lang=fr; Path=/", "sid=s-ana-rotated-0123456789; Path=/", "promo=x; Max-Age=0"] }); return res.end(); }
      if (u.pathname === "/third") { res.writeHead(200, { "set-cookie": "third=1; Path=/" }); return res.end("<h1>third</h1>"); }
      // A page that ends the session it was given.
      if (u.pathname === "/bye") { res.writeHead(200, { "set-cookie": "sid=; Path=/; Max-Age=0" }); return res.end("bye"); }
      res.writeHead(404); res.end();
    });
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  const ctx = { scope: new Scope({ allowedHosts: ["127.0.0.1"], allowPrivate: true, allowActiveTesting: true, stagingUrl: base }), projectDir: "/tmp", stagingUrl: base, options: {}, log: () => {} } as unknown as CheckContext;
  const spec = (url: string) => ({ url, username: "ana", passwordEnv: "T_PW", format: "form" as const });
  try {
    const s = await login(ctx, spec("/login"), { T_PW: "pw-ana" });
    const jar = new Map((s.cookie ?? "").split("; ").map((c) => c.split("=") as [string, string]));
    assert.deepEqual([...jar.keys()].sort(), ["lang", "seen", "sid"], s.cookie);
    assert.equal(jar.get("sid"), "s-ana-rotated-0123456789", "a session the landing page renews is the one kept");
    assert.deepEqual(gets.map((g) => g.split(" ")[0]), ["/welcome", "/home"], "the redirect is followed, two pages at most, each read once: the third page is not read");
    assert.match(gets[1]!, /sid=s-ana-0123456789abcdef/); assert.match(gets[1]!, /seen=1/);
    // A login that answers without a redirect is left as it is: nothing more is read.
    gets.length = 0;
    assert.equal((await login(ctx, spec("/api/login"), { T_PW: "pw-ana" })).cookie, "sid=s-ana-0123456789abcdef");
    // A redirect to another origin is not followed, though the scope would let the request through.
    assert.equal((await login(ctx, spec("/sso/login"), { T_PW: "pw-ana" })).cookie, "sid=s-ana-0123456789abcdef");
    // A 307 would have a browser send the form again: it is not a page to land on.
    assert.equal((await login(ctx, spec("/again/login"), { T_PW: "pw-ana" })).cookie, "sid=s-ana-0123456789abcdef");
    assert.deepEqual(gets, []); assert.deepEqual(elsewhere, []);
    // A landing page that clears the session leaves none, as in a browser.
    await assert.rejects(login(ctx, spec("/out/login"), { T_PW: "pw-ana" }), /opened a session that the page it leads to cleared/);
  } finally { await new Promise<void>((r) => server.close(() => r())); await new Promise<void>((r) => other.close(() => r())); }
});
