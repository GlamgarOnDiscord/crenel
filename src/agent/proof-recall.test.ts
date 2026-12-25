import { test } from "node:test";
import { sessionToken, type SessionAccount } from "./sessions.js";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { Scope } from "../core/scope.js";
import { recordWith, validateClaim, type Claim, type ValidatorEnv } from "./validators.js";

// A neutral fixture (no bench's routes or values): a directory keyed by a path segment, two diagnostic
// reads, a signup that returns no id, carts with an owner field, and a login that issues 60 s JWTs.
const PW_A = "fixture-A-passphrase", PW_B = "fixture-B-passphrase";
const jwt = (id: number, ttl = 60) => `${Buffer.from('{"alg":"HS256","typ":"JWT"}').toString("base64url")}.${Buffer.from(JSON.stringify({ sub: String(id), exp: Math.floor(Date.now() / 1000) + ttl })).toString("base64url")}.${Buffer.from(`sig-${id}-${Math.random()}`).toString("base64url")}`;

function fixture() {
  const roster: { handle: string; staff: boolean }[] = [];
  const issued = new Map<string, number>();
  // "ops" chose a password everybody tries; "vault" did not. Neither is a declared account.
  const pw: Record<string, string> = { ana: PW_A, ben: PW_B, ops: "changeme", vault: "Zr8-quiet-harbor-44" };
  const ids: Record<string, number> = { ana: 11, ben: 22, ops: 33, vault: 44 };
  const failed: Record<string, number> = {};
  let logins = 0, flaky = false;
  const once = new Set<string>();
  // What an account wrote (0: what anyone wrote), and the token its forms carry.
  const notes: Record<number, string[]> = {};
  const formToken = (id: number) => `tk${id}a9f3c2e17b6d5048`;
  const srv = createServer((req, res) => {
    const u = new URL(req.url!, "http://x");
    let raw = "";
    req.on("data", (c) => { raw += c; });
    req.on("end", () => {
      const who = issued.get((req.headers.authorization ?? "").replace(/^Bearer /, "")) ?? issued.get(/(?:^|; )sid=([^;]+)/.exec(req.headers.cookie ?? "")?.[1] ?? "");
      const json = (s: number, b: unknown) => { res.writeHead(s, { "content-type": "application/json" }); res.end(JSON.stringify(b)); };
      const body = (() => { try { return JSON.parse(raw || "{}") as Record<string, unknown>; } catch { return {}; } })();
      // The same login behind a throttle (429 after five failures in a row) and behind a lockout (the
      // account refuses every password after five failures, with the same 401).
      if ((u.pathname === "/throttled-session" || u.pathname === "/locking-session" || u.pathname === "/open-session") && req.method === "POST") {
        const user = String(body.username ?? "");
        if (u.pathname === "/open-session") { const t = jwt(99); issued.set(t, 99); return json(200, { token: t }); }
        const n = failed[u.pathname + user] ?? 0;
        if (n >= 5) return u.pathname === "/throttled-session" ? json(429, { error: "slow down" }) : json(401, { error: "bad credentials" });
        const id = pw[user] !== undefined && body.password === pw[user] ? ids[user]! : 0;
        if (!id) { failed[u.pathname + user] = n + 1; return json(401, { error: "bad credentials" }); }
        failed[u.pathname + user] = 0;
        const t = jwt(id); issued.set(t, id);
        return json(200, { token: t });
      }
      // A form login as server-rendered sites do it: a cookie whatever the password, and a redirect. The real password
      // is sent to /home and a wrong one back to the form; /same-form-session sends both to the same page.
      if ((u.pathname === "/form-session" || u.pathname === "/same-form-session") && req.method === "POST") {
        const f = new URLSearchParams(raw), user = f.get("username") ?? "";
        const ok = pw[user] !== undefined && f.get("password") === pw[user];
        const sid = `s${Math.random().toString(36).slice(2)}`;
        if (ok) issued.set(sid, ids[user]!);
        res.writeHead(302, { location: ok && u.pathname === "/form-session" ? "/home" : u.pathname, "set-cookie": `sid=${sid}; Path=/; HttpOnly` });
        return res.end();
      }
      // The same form login when it answers 200 with a page and a cookie whatever the password: only the page says
      // which it was. /policy-page-session also answers a short password with a third page, which is no session.
      if ((u.pathname === "/page-session" || u.pathname === "/policy-page-session") && req.method === "POST") {
        const f = new URLSearchParams(raw), user = f.get("username") ?? "", given = f.get("password") ?? "";
        const ok = pw[user] !== undefined && given === pw[user];
        const sid = `s${Math.random().toString(36).slice(2)}`, field = `<input type="hidden" name="csrf" value="${Math.random().toString(36).slice(2)}">`;
        if (ok) issued.set(sid, ids[user]!);
        res.writeHead(200, { "content-type": "text/html", "set-cookie": `sid=${sid}; Path=/; HttpOnly` });
        if (ok) return res.end(`<nav>Signed in as ${user} <a href="/logout">Log out</a></nav>${field}`);
        if (u.pathname === "/policy-page-session" && given.length < 8) return res.end(`<form><p class="note">Eight characters or more</p>${field}</form>`);
        return res.end(`<form><p class="err">Invalid username or password</p>${field}</form>`);
      }
      // A visitor is given a cookie before signing in. /kept-session signs the account in under that same cookie;
      // /form-session (below) gives the session a new one. /greeting and /about answer 200 to everyone, the first
      // with another page for a signed-in account.
      const visitor = /(?:^|; )sid=([^;]+)/.exec(req.headers.cookie ?? "")?.[1];
      // /split-session: the visitor's cookie comes from the home page, on the answer that redirects to the form, and
      // the form's own page gives only a form token. The login keeps the cookie it is sent, as /kept-session does.
      if (u.pathname === "/" && req.method === "GET") { res.writeHead(302, { location: "/split-session", ...(visitor ? {} : { "set-cookie": `sid=v${Math.random().toString(36).slice(2)}; Path=/` }) }); return res.end(); }
      if (u.pathname === "/split-session" && req.method === "GET") { res.writeHead(200, { "set-cookie": `form=f${Math.random().toString(36).slice(2)}; Path=/split-session` }); return res.end("<form>sign in</form>"); }
      if (u.pathname === "/split-session" && req.method === "POST") {
        const f = new URLSearchParams(raw), user = f.get("username") ?? "", ok = pw[user] !== undefined && f.get("password") === pw[user];
        const sid = visitor ?? `s${Math.random().toString(36).slice(2)}`;
        if (ok) issued.set(sid, ids[user]!);
        res.writeHead(302, { location: ok ? "/home" : u.pathname, ...(visitor ? {} : { "set-cookie": `sid=${sid}; Path=/` }) });
        return res.end();
      }
      if ((u.pathname === "/kept-session" || u.pathname === "/form-session") && req.method === "GET") { res.writeHead(200, visitor ? {} : { "set-cookie": `sid=v${Math.random().toString(36).slice(2)}; Path=/` }); return res.end("<form>sign in</form>"); }
      if (u.pathname === "/kept-session" && req.method === "POST") {
        const f = new URLSearchParams(raw), user = f.get("username") ?? "";
        const ok = pw[user] !== undefined && f.get("password") === pw[user], sid = visitor ?? `s${Math.random().toString(36).slice(2)}`;
        if (ok) issued.set(sid, ids[user]!);
        res.writeHead(302, { location: ok ? "/home" : u.pathname, ...(visitor ? {} : { "set-cookie": `sid=${sid}; Path=/` }) });
        return res.end();
      }
      if (u.pathname === "/greeting") { res.writeHead(200, { "content-type": "text/html" }); return res.end(who ? `<nav>Signed in as ${Object.keys(ids).find((k) => ids[k] === who)} <a href="/logout">Log out</a></nav><i>${Math.random().toString(36).slice(2)}</i>` : `<form>Please sign up or come back</form><i>${Math.random().toString(36).slice(2)}</i>`); }
      if (u.pathname === "/about") { res.writeHead(200, { "content-type": "text/html" }); return res.end("<h1>About</h1>"); }
      // Form logins whose session cookie says when a browser may send it from another site.
      const ss = /^\/(strict|lax|none)-session$/.exec(u.pathname);
      if (ss && req.method === "POST") {
        const f = new URLSearchParams(raw), user = f.get("username") ?? "";
        if (pw[user] === undefined || f.get("password") !== pw[user]) { res.writeHead(302, { location: u.pathname }); return res.end(); }
        const sid = `s${Math.random().toString(36).slice(2)}`;
        issued.set(sid, ids[user]!);
        res.writeHead(302, { location: "/home", "set-cookie": `sid=${sid}; Path=/; HttpOnly; SameSite=${ss[1]![0]!.toUpperCase()}${ss[1]!.slice(1)}${ss[1] === "none" ? "; Secure" : ""}` });
        return res.end();
      }
      // Notes an account writes and reads back. /notes asks for the session and nothing else; /token-notes also for
      // the token its form carries (/text-notes the same, in a JSON document); /origin-notes for a request that comes from its own pages; /open-notes writes for
      // anyone; /get-notes writes on a GET.
      const nt = /^\/(notes|token-notes|text-notes|origin-notes|open-notes|get-notes)$/.exec(u.pathname);
      if (nt) {
        const kind = nt[1]!, list = (k: number) => (notes[k] ??= []);
        if (!(kind === "get-notes" ? u.searchParams.has("text") : req.method === "POST")) {
          if (!who && kind !== "open-notes") { res.writeHead(401); return res.end("sign in"); }
          res.writeHead(200, { "content-type": "text/html" });
          return res.end(`<ul>${list(kind === "open-notes" ? 0 : who!).map((t) => `<li>${t}</li>`).join("")}</ul><input type="hidden" name="_csrf" value="${formToken(who ?? 0)}">`);
        }
        // /text-notes takes a JSON document whatever its content type, with the token in it.
        const f = kind === "text-notes" ? new URLSearchParams(Object.entries(body).map(([k, v]) => [k, String(v)] as [string, string])) : new URLSearchParams(raw), text = kind === "get-notes" ? u.searchParams.get("text")! : f.get("text") ?? "";
        if (kind === "open-notes") { list(0).push(text); res.writeHead(200); return res.end("saved"); }
        if (!who) { res.writeHead(401); return res.end("sign in"); }
        if ((kind === "token-notes" || kind === "text-notes") && f.get("_csrf") !== formToken(who)) { res.writeHead(403); return res.end("bad token"); }
        if (kind === "origin-notes" && req.headers.origin && new URL(req.headers.origin).host !== req.headers.host) { res.writeHead(403); return res.end("foreign origin"); }
        list(who).push(text);
        res.writeHead(200);
        return res.end("saved");
      }
      // An account page and its form, as a server-rendered site has them: the account is named by an id in the body,
      // and every answer is a 200 page. /account-form takes any id, /safe-account-form only the sender's own, and
      // /all-account-form sets every account's password whatever the id.
      if (u.pathname === "/me-named") { res.writeHead(who ? 200 : 401, { "content-type": "text/html" }); return res.end(who ? `<h1>Account of ${Object.keys(ids).find((k) => ids[k] === who)}</h1>` : "sign in"); }
      if (u.pathname === "/me-form") { res.writeHead(who ? 200 : 401, { "content-type": "text/html" }); return res.end(who ? `<form><input type="hidden" name="id" value="${who}"><input type="password" name="password"></form>` : "sign in"); }
      const af = /^\/(account-form|safe-account-form|all-account-form)$/.exec(u.pathname);
      if (af && req.method === "POST") {
        const f = new URLSearchParams(raw), user = Object.keys(ids).find((k) => String(ids[k]) === f.get("id"));
        res.writeHead(200, { "content-type": "text/html" });
        if (!who) return res.end("<p>sign in</p>");
        if (af[1] === "all-account-form") { for (const k of ["ana", "ben"]) pw[k] = f.get("password") ?? ""; return res.end("<p>saved</p>"); }
        if (!user || (af[1] === "safe-account-form" && ids[user] !== who)) return res.end("<p>no such account</p>");
        pw[user] = f.get("password") ?? "";
        return res.end("<p>saved</p>");
      }
      if (u.pathname === "/session" && req.method === "POST") {
        logins++;
        const user = String(body.username ?? "");
        // After a flaky change, a login with the declared (old) password fails with a server error once.
        if (flaky && user === "ben" && body.password === PW_B && pw.ben !== PW_B) { flaky = false; return json(500, { error: "backend down" }); }
        const id = pw[user] !== undefined && body.password === pw[user] ? ids[user]! : 0;
        if (!id) return json(401, { error: "bad credentials" });
        const t = jwt(id); issued.set(t, id);
        return json(200, { token: t });
      }
      // A password change that checks no owner, and one that does.
      let pm = u.pathname.match(/^\/(people|safe-people|flaky-people|once-people)\/([^/]+)\/pass$/);
      if (pm && req.method === "PUT") {
        const user = decodeURIComponent(pm[2]!);
        if (!who) return json(401, {});
        if (pw[user] === undefined) return json(404, {});
        if (pm[1] === "safe-people" && ids[user] !== who) return json(403, {});
        // A change that works once per account, as one behind a one-time code does.
        if (pm[1] === "once-people") { if (once.has(user)) return json(403, { error: "code already used" }); once.add(user); }
        if (pm[1] === "flaky-people" && body.password !== PW_B) flaky = true;
        pw[user] = String(body.password ?? "");
        return json(204, {});
      }
      // A path segment concatenated into a string comparison: `x' AND 'n'='m` is evaluated.
      let m = u.pathname.match(/^\/people\/(.+)$/);
      if (m) {
        const seg = decodeURIComponent(m[1]!);
        const q = /^(\w+)' AND '(\d)'='(\d)$/.exec(seg);
        const name = q ? (q[2] === q[3] ? q[1] : null) : /^\w+$/.test(seg) ? seg : null;
        return name === "kim" ? json(200, { name: "kim", team: "blue" }) : json(404, { error: "no such person" });
      }
      // A parameter NAME used as a column of the statement: a quote in it breaks the statement. The safe one checks the name.
      if (u.pathname === "/board" || u.pathname === "/safe-board") {
        const key = [...u.searchParams.keys()].map((k) => /^col\[([\s\S]*)\]$/.exec(k)?.[1]).find((k) => k !== undefined) ?? "";
        const known = key === "team" || key === "name";
        if (u.pathname === "/safe-board") return known ? json(200, { rows: [{ [key]: "blue" }] }) : json(400, { error: "unknown column" });
        if (/['"]/.test(key)) return json(500, { error: 'ERROR: syntax error at or near "\'" LINE 1: SELECT' });
        return known ? json(200, { rows: [{ [key]: "blue" }] }) : json(500, { error: "ERROR: column does not exist" });
      }
      // The same lookup done safely: the segment is only ever compared whole.
      m = u.pathname.match(/^\/safe-people\/(.+)$/);
      if (m) return decodeURIComponent(m[1]!) === "kim" ? json(200, { name: "kim", team: "blue" }) : json(404, { error: "no such person" });
      if (u.pathname === "/diag/accounts") return json(200, { accounts: [{ name: "ana", password: PW_A }, { name: "ben", password: PW_B }] });
      if (u.pathname === "/diag/digests") return who ? json(200, { accounts: [{ name: "ben", pw: createHash("md5").update(PW_B).digest("hex") }] }) : json(401, {});
      if (u.pathname === "/diag/clean") return json(200, { accounts: [{ name: "ben", password: "(hidden)" }] });
      if (u.pathname === "/diag/mine") return who === 11 ? json(200, { name: "ana", password: PW_A }) : json(401, {});
      // The same create, with the flag read from a nested object of the body.
      if (u.pathname === "/signup-nested" && req.method === "POST") { roster.push({ handle: String(body.handle ?? ""), staff: (body.profile as { staff?: unknown } | undefined)?.staff === true }); return json(201, { ok: true }); }
      if ((u.pathname === "/signup" || u.pathname === "/signup-safe") && req.method === "POST") {
        roster.push({ handle: String(body.handle ?? ""), staff: u.pathname === "/signup" && body.staff === true });
        return json(200, { message: "created" });
      }
      if (u.pathname === "/roster") return json(200, { people: roster });
      // Carts carry an owner field and no account marker.
      m = u.pathname.match(/^\/(carts|safe-carts)\/(\d+)$/);
      if (m) {
        if (!who) return json(401, {});
        if (m[2] !== "7") return json(404, {});
        return m[1] === "carts" || who === 22 ? json(200, { id: 7, OwnerId: 22, lines: [{ sku: "p-1", qty: 2 }] }) : json(403, {});
      }
      json(404, {});
    });
  });
  return { srv, logins: () => logins };
}

async function withFixture(fn: (env: ValidatorEnv, logins: () => number) => Promise<void>, active = true) {
  const f = fixture();
  await new Promise<void>((r) => f.srv.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${(f.srv.address() as AddressInfo).port}`;
  process.env.CRENEL_TEST_PW_A = PW_A; process.env.CRENEL_TEST_PW_B = PW_B;
  try {
    await fn({
      scope: new Scope({ allowedHosts: ["127.0.0.1"], allowPrivate: true, allowActiveTesting: active, stagingUrl: base }), projectDir: process.cwd(), stagingUrl: base, checks: [],
      options: { "authz-matrix": { accounts: {
        a: { marker: "ana-marker-zz", login: { url: "/session", username: "ana", passwordEnv: "CRENEL_TEST_PW_A" } },
        b: { marker: "ben-marker-zz", login: { url: "/session", username: "ben", passwordEnv: "CRENEL_TEST_PW_B" } },
      } } },
    }, f.logins);
  } finally { f.srv.close(); delete process.env.CRENEL_TEST_PW_A; delete process.env.CRENEL_TEST_PW_B; }
}

const claim = (cls: string, detail: Record<string, unknown>): Claim => ({ id: "c1", class: cls, source: "llm", detail });

test("credential-exposure: another account's clear password served to anyone is proven, and the body is withheld", async () => {
  await withFixture(async (env) => {
    const v = await validateClaim(claim("explore.credential-exposure", { request: { url: "/diag/accounts", as: "anon" } }), env);
    assert.equal(v.state, "proven", v.reason);
    assert.equal(v.ceiling, "critical");
    assert.ok(!JSON.stringify(v).includes(PW_A) && !JSON.stringify(v).includes(PW_B), "no password in the verdict");
  });
});

test("credential-exposure: an unsalted digest of B's password read by A is proven (account from a login flow)", async () => {
  await withFixture(async (env, logins) => {
    const v = await validateClaim(claim("explore.credential-exposure", { request: { url: "/diag/digests", as: "a" } }), env);
    assert.equal(v.state, "proven", v.reason);
    assert.match(v.reason, /md5/);
    assert.equal(logins(), 2, "one login per declared account, however many requests the proof sends");
  });
});

test("credential-exposure: no credential, or only the requester's own, stays unproven", async () => {
  await withFixture(async (env) => {
    assert.equal((await validateClaim(claim("explore.credential-exposure", { request: { url: "/diag/clean", as: "anon" } }), env)).state, "unproven");
    assert.equal((await validateClaim(claim("explore.credential-exposure", { request: { url: "/diag/mine", as: "a" } }), env)).state, "unproven");
  });
});

test("replay: a fact whose body carries another account's password is proven by the same oracle", async () => {
  await withFixture(async (env) => {
    const v = await validateClaim(claim("explore.replay", { request: { url: "/diag/accounts", as: "anon" }, expect: { status: 200, bodyIncludes: ['"accounts"', '"name":"ben"'] } }), env);
    assert.equal(v.state, "proven", v.reason);
    assert.ok(!JSON.stringify(v).includes(PW_B));
  });
});

test("sessions: without active mode no login is sent, and the account has no token", async () => {
  await withFixture(async (env, logins) => {
    await assert.rejects(() => validateClaim(claim("explore.credential-exposure", { request: { url: "/diag/digests", as: "a" } }), env).then((v) => { if (v.state !== "proven") throw new Error(v.reason); }));
    assert.equal(logins(), 0);
  }, false);
});

test("injection: a path segment is proven by the boolean differential, a whole-segment lookup is not", async () => {
  await withFixture(async (env) => {
    const v = await validateClaim(claim("explore.injection", { url: "/people/__INJECT__", value: "kim" }), env);
    assert.equal(v.state, "proven", v.reason);
    assert.match(v.reason, /path-segment/);
    const safe = await validateClaim(claim("explore.injection", { url: "/safe-people/__INJECT__", value: "kim" }), env);
    assert.equal(safe.state, "unproven");
  });
});

test("injection: the name of a parameter, marked in the query with no parameter named, is proven by a database error", async () => {
  await withFixture(async (env) => {
    const v = await validateClaim(claim("explore.injection", { url: "/board?col[__INJECT__]=1", value: "team", kind: "sql" }), env);
    assert.equal(v.state, "proven", v.reason);
    assert.match(v.reason, /the placeholder in the query/);
    const safe = await validateClaim(claim("explore.injection", { url: "/safe-board?col[__INJECT__]=1", value: "team", kind: "sql" }), env);
    assert.equal(safe.state, "unproven", safe.reason);
    // A parameter named as well keeps its meaning: the placeholder is then not where the value goes.
    const named = await validateClaim(claim("explore.injection", { url: "/safe-board?col[team]=1", param: "col[team]", value: "1", kind: "sql" }), env);
    assert.equal(named.state, "unproven", named.reason);
    // A fragment is never sent: a marker there names no place of the request, and nothing is probed.
    const frag = await validateClaim(claim("explore.injection", { url: "/board?col[team]=1#__INJECT__", value: "team", kind: "sql" }), env);
    assert.match(frag.reason, /need detail\.param/);
  });
});

test("mass-assignment on create: a create that returns no id is read back from a listing, by the record's unique value", async () => {
  await withFixture(async (env) => {
    const d = { mode: "create", update: { handle: "__UNIQUE__" }, field: "staff", value: true, readUrl: "/roster", as: "anon" };
    const v = await validateClaim(claim("explore.mass-assignment", { ...d, url: "/signup" }), env);
    assert.equal(v.state, "proven", v.reason);
    const safe = await validateClaim(claim("explore.mass-assignment", { ...d, url: "/signup-safe" }), env);
    assert.equal(safe.state, "unproven");
    // The body the model wrote already sets the field: the control is sent without it all the same.
    const preset = await validateClaim(claim("explore.mass-assignment", { ...d, url: "/signup", update: { handle: "__UNIQUE__", staff: true } }), env);
    assert.equal(preset.state, "proven", preset.reason);
    // A field the body had inside an object goes back inside it, not next to it.
    const nested = await validateClaim(claim("explore.mass-assignment", { ...d, url: "/signup-nested", update: { handle: "__UNIQUE__", profile: { city: "x", staff: true } } }), env);
    assert.equal(nested.state, "proven", nested.reason);
    const noUnique = await validateClaim(claim("explore.mass-assignment", { ...d, url: "/signup", update: { handle: "fixed" } }), env);
    assert.equal(noUnique.state, "unproven");
    assert.match(noUnique.reason, /__UNIQUE__/);
  });
});

test("recordWith picks the smallest object holding the unique value", () => {
  assert.equal(recordWith(JSON.stringify({ people: [{ handle: "x1" }, { handle: "u-77", staff: true }] }), "u-77"), JSON.stringify({ handle: "u-77", staff: true }));
  assert.equal(recordWith(JSON.stringify({ people: [{ handle: "x1" }] }), "u-77"), undefined);
  assert.equal(recordWith("not json", "u-77"), undefined);
});

test("cross-actor: an object without the owner's marker is judged by its owner field, not refused", async () => {
  await withFixture(async (env) => {
    const v = await validateClaim(claim("explore.cross-actor", { url: "/carts/7", attacker: "a", owner: "b", id: "7" }), env);
    assert.equal(v.state, "proven", v.reason);
    const safe = await validateClaim(claim("explore.cross-actor", { url: "/safe-carts/7", attacker: "a", owner: "b", id: "7" }), env);
    assert.equal(safe.state, "unproven");
  });
});

test("account-takeover: A setting B's password is proven by B's login, then restored; an owner-checked route is not", async () => {
  await withFixture(async (env) => {
    const d = { method: "PUT", body: { password: "__PASSWORD__" }, attacker: "a", victim: "b" };
    const v = await validateClaim(claim("explore.account-takeover", { ...d, url: "/people/:victim/pass" }), env);
    assert.equal(v.state, "proven", v.reason);
    assert.match(v.reason, /restored/);
    assert.ok(!JSON.stringify(v).includes(PW_B), "no password in the verdict");
    // The declared password logs in again: the same proof can run a second time.
    assert.equal((await validateClaim(claim("explore.account-takeover", { ...d, url: "/people/:victim/pass" }), env)).state, "proven");
    const safe = await validateClaim(claim("explore.account-takeover", { ...d, url: "/safe-people/:victim/pass" }), env);
    assert.equal(safe.state, "unproven");
  });
});

test("account-takeover: a change the proof cannot undo keeps the victim's session for the rest of the run", async () => {
  await withFixture(async (env) => {
    const b = (env.options["authz-matrix"] as { accounts: { b: SessionAccount } }).accounts.b;
    const v = await validateClaim(claim("explore.account-takeover", { method: "PUT", body: { password: "__PASSWORD__" }, attacker: "a", victim: "b", url: "/once-people/:victim/pass" }), env);
    assert.equal(v.state, "proven", v.reason);
    assert.match(v.reason, /does NOT log in any more: reset it by hand \(the session the proof's value opens is kept until it expires/);
    assert.ok(!JSON.stringify(v).includes(PW_B), "no password in the verdict");
    // The declared password is dead, yet a later proof still has the account: it is not lost to the run.
    const later = await validateClaim(claim("explore.cross-actor", { url: "/safe-people/ben", attacker: "a", owner: "b" }), env);
    assert.doesNotMatch(later.reason, /no session for account B/);
    assert.ok(sessionToken(b), "B's session is still held");
  });
});

test("account-takeover: refused without active mode, a :victim placeholder or a declared login", async () => {
  await withFixture(async (env) => {
    assert.match((await validateClaim(claim("explore.account-takeover", { url: "/people/ben/pass", body: { password: "__PASSWORD__" } }), env)).reason, /:victim/);
    assert.match((await validateClaim(claim("explore.account-takeover", { url: "/people/:victim/pass", body: { password: "x" } }), env)).reason, /__PASSWORD__/);
  });
  await withFixture(async (env) => {
    assert.equal((await validateClaim(claim("explore.account-takeover", { url: "/people/:victim/pass", body: { password: "__PASSWORD__" } }), env)).state, "unproven");
  }, false);
});

test("credential-exposure: a password the requester shares with another account identifies nobody", async () => {
  await withFixture(async (env) => {
    process.env.CRENEL_TEST_PW_B = PW_A;
    assert.equal((await validateClaim(claim("explore.credential-exposure", { request: { url: "/diag/mine", as: "a" } }), env)).state, "unproven");
  });
});

test("account-takeover: a login that fails with a server error is not read as a refused password", async () => {
  await withFixture(async (env) => {
    const v = await validateClaim(claim("explore.account-takeover", { url: "/flaky-people/:victim/pass", method: "PUT", body: { password: "__PASSWORD__" }, attacker: "a", victim: "b" }), env);
    assert.equal(v.state, "unproven", v.reason);
    assert.match(v.reason, /declared password logs in/);
  });
});

const loginAt = (env: ValidatorEnv, url: string): ValidatorEnv => ({ ...env, options: { "authz-matrix": { accounts: {
  a: { login: { url, username: "ana", passwordEnv: "CRENEL_TEST_PW_A" } },
  b: { login: { url, username: "ben", passwordEnv: "CRENEL_TEST_PW_B" } },
} } } });

test("no-rate-limit: a login that answers every wrong password alike and still logs in is proven", async () => {
  await withFixture(async (env) => {
    const v = await validateClaim(claim("explore.no-rate-limit", { as: "b" }), env);
    assert.equal(v.state, "proven", v.reason);
    assert.match(v.reason, /20 wrong passwords/);
    assert.equal(v.ceiling, "medium");
  });
});

test("no-rate-limit: a throttle, a lockout, a missing account and passive mode are not findings", async () => {
  await withFixture(async (env) => {
    const throttled = await validateClaim(claim("explore.no-rate-limit", { as: "b" }), loginAt(env, "/throttled-session"));
    assert.equal(throttled.state, "unproven");
    assert.match(throttled.reason, /answered 429/);
    const locked = await validateClaim(claim("explore.no-rate-limit", { as: "a" }), loginAt(env, "/locking-session"));
    assert.equal(locked.state, "unproven");
    assert.match(locked.reason, /does NOT log in any more/);
    assert.equal((await validateClaim(claim("explore.no-rate-limit", {}), env)).state, "unproven");
    assert.equal((await validateClaim(claim("explore.no-rate-limit", { as: "c" }), env)).state, "unproven");
  });
  await withFixture(async (env) => { assert.match((await validateClaim(claim("explore.no-rate-limit", { as: "b" }), env)).reason, /allowActiveTesting/); }, false);
});

const formLoginAt = (env: ValidatorEnv, url: string): ValidatorEnv => ({ ...env, options: { "authz-matrix": { accounts: {
  a: { login: { url, username: "ana", passwordEnv: "CRENEL_TEST_PW_A", format: "form" } },
  b: { login: { url, username: "ben", passwordEnv: "CRENEL_TEST_PW_B", format: "form" } },
} } } });

test("form login that sets a cookie whatever the password: a session is told by where the login redirects", async () => {
  await withFixture(async (env) => {
    const form = formLoginAt(env, "/form-session"), same = formLoginAt(env, "/same-form-session");
    const rl = await validateClaim(claim("explore.no-rate-limit", { as: "b" }), form);
    assert.equal(rl.state, "proven", rl.reason);
    assert.match(rl.reason, /20 wrong passwords/);
    assert.match((await validateClaim(claim("explore.no-rate-limit", { as: "b" }), same)).reason, /cannot be told from a failure/);
    const weak = await validateClaim(claim("explore.weak-credential", { username: "ops" }), form);
    assert.equal(weak.state, "proven", weak.reason);
    assert.equal((await validateClaim(claim("explore.weak-credential", { username: "vault" }), form)).state, "unproven", "a strong password stays refused");
    assert.equal((await validateClaim(claim("explore.weak-credential", { username: "ops" }), same)).state, "unproven", "no way to tell: nothing is proven");
    const d = { method: "PUT", body: { password: "__PASSWORD__" }, attacker: "a", victim: "b" };
    const to = await validateClaim(claim("explore.account-takeover", { ...d, url: "/people/:victim/pass" }), form);
    assert.equal(to.state, "proven", to.reason);
    assert.match(to.reason, /restored/);
    assert.equal((await validateClaim(claim("explore.account-takeover", { ...d, url: "/safe-people/:victim/pass" }), form)).state, "unproven");
    assert.match((await validateClaim(claim("explore.account-takeover", { ...d, url: "/people/:victim/pass" }), same)).reason, /accepts anything/);
  });
});

test("form login that answers 200 with a page and a cookie whatever the password: a session is told by what the page says", async () => {
  await withFixture(async (env) => {
    const page = formLoginAt(env, "/page-session"), policy = formLoginAt(env, "/policy-page-session"), same = formLoginAt(env, "/same-form-session");
    const rl = await validateClaim(claim("explore.no-rate-limit", { as: "b" }), page);
    assert.equal(rl.state, "proven", rl.reason);
    assert.match(rl.reason, /20 wrong passwords/);
    const weak = await validateClaim(claim("explore.weak-credential", { username: "ops" }), page);
    assert.equal(weak.state, "proven", weak.reason);
    const strong = await validateClaim(claim("explore.weak-credential", { username: "vault" }), page);
    assert.equal(strong.state, "unproven", strong.reason);
    assert.equal(strong.refuted, true, "every guess was answered as a refusal: a negative result");
    // A third page (the password is too short) is neither the refusal nor a session.
    const third = await validateClaim(claim("explore.weak-credential", { username: "vault" }), policy);
    assert.equal(third.state, "unproven", third.reason);
    assert.match(third.reason, /none of \d+ common passwords.*were not judged/);
    assert.equal(third.refuted, undefined, "answers that were not read are not a negative result");
    // Where nothing tells a session, no guess was judged: unproven, and not a negative result.
    const blind = await validateClaim(claim("explore.weak-credential", { username: "ops" }), same);
    assert.equal(blind.state, "unproven");
    assert.match(blind.reason, /cannot be told/);
    assert.equal(blind.refuted, undefined);
    const d = { method: "PUT", body: { password: "__PASSWORD__" }, attacker: "a", victim: "b" };
    const to = await validateClaim(claim("explore.account-takeover", { ...d, url: "/people/:victim/pass" }), page);
    assert.equal(to.state, "proven", to.reason);
    assert.match(to.reason, /restored/);
    assert.equal((await validateClaim(claim("explore.account-takeover", { ...d, url: "/safe-people/:victim/pass" }), page)).state, "unproven");
  });
});

test("csrf: a write the session cookie alone carries from another site is proven, against a cookieless control", async () => {
  await withFixture(async (env) => {
    const form = formLoginAt(env, "/form-session");
    const note = (path: string, more: Record<string, unknown> = {}) => claim("explore.csrf", { url: path, body: { text: "note __UNIQUE__" }, readUrl: path, as: "b", ...more });
    const plain = await validateClaim(note("/notes"), form);
    assert.equal(plain.state, "proven", plain.reason);
    assert.match(plain.reason, /sid has no SameSite attribute/);
    assert.match(plain.left ?? "", /written through \/notes/);
    // The claim carries the form's real token: a foreign page does not know it, so it does not go out.
    const token = await validateClaim(note("/token-notes", { body: { text: "note __UNIQUE__", _csrf: "tk22a9f3c2e17b6d5048" } }), form);
    assert.equal(token.state, "unproven", token.reason);
    assert.equal(token.refuted, true);
    assert.match(token.reason, /answered 403.*_csrf read as a token and was replaced/);
    const origin = await validateClaim(note("/origin-notes"), form);
    assert.equal(origin.state, "unproven", origin.reason);
    assert.equal(origin.refuted, true);
    // A route that writes without any session is another finding, never a forgery.
    const anyone = await validateClaim(note("/open-notes"), form);
    assert.equal(anyone.state, "unproven", anyone.reason);
    assert.match(anyone.reason, /writes for anyone/);
    assert.equal(anyone.refuted, undefined);
    // The same through a JSON document a form sends as plain text: the token in it is replaced too.
    const asText = await validateClaim(note("/text-notes", { bodyType: "text", body: JSON.stringify({ text: "note __UNIQUE__", _csrf: "tk22a9f3c2e17b6d5048" }) }), form);
    assert.equal(asText.state, "unproven", asText.reason);
    assert.match(asText.reason, /answered 403.*_csrf read as a token and was replaced/);
    const asTextOpen = await validateClaim(note("/text-notes", { bodyType: "text", body: JSON.stringify({ text: "note __UNIQUE__", _csrf: "none" }) }), form);
    assert.equal(asTextOpen.state, "unproven", asTextOpen.reason);
    assert.match((await validateClaim(note("/notes", { method: "PUT" }), form)).reason, /cannot send a PUT/);
    assert.match((await validateClaim(note("/notes", { body: { text: "fixed" } }), form)).reason, /__UNIQUE__/);
    assert.match((await validateClaim(note("/notes", { as: "anon" }), form)).reason, /need detail\.as/);
  });
  await withFixture(async (env) => { assert.match((await validateClaim(claim("explore.csrf", { url: "/notes", body: { text: "__UNIQUE__" }, readUrl: "/notes", as: "b" }), formLoginAt(env, "/form-session"))).reason, /allowActiveTesting/); }, false);
});

test("session-fixation: a visitor's cookie that the login turns into the account's session is proven, with its controls", async () => {
  await withFixture(async (env) => {
    const kept = formLoginAt(env, "/kept-session"), renewed = formLoginAt(env, "/form-session");
    const byStatus = await validateClaim(claim("explore.session-fixation", { as: "b", url: "/me-named" }), kept);
    assert.equal(byStatus.state, "proven", byStatus.reason);
    assert.match(byStatus.reason, /keeps the identifier a visitor already had \(sid\)/);
    // The same on a page that answers 200 to everyone: its words tell the account from a visitor.
    const byWords = await validateClaim(claim("explore.session-fixation", { as: "a", url: "/greeting" }), kept);
    assert.equal(byWords.state, "proven", byWords.reason);
    // The cookie comes from the home page, set by the answer that redirects; the login page adds one that never
    // leaves its own path. The proof follows the first and leaves the second at home.
    const split = await validateClaim(claim("explore.session-fixation", { as: "b", url: "/me-named" }), formLoginAt(env, "/split-session"));
    assert.equal(split.state, "proven", split.reason);
    assert.match(split.reason, /already had \(sid\)/);
    // A login that gives the session a new identifier: a negative result.
    const safe = await validateClaim(claim("explore.session-fixation", { as: "b", url: "/me-named" }), renewed);
    assert.equal(safe.state, "unproven", safe.reason);
    assert.equal(safe.refuted, true);
    assert.match(safe.reason, /another identifier \(sid changed\)/);
    // A page the account alone reads but that names nobody: the session behind the cookie could be anyone's.
    const unnamed = await validateClaim(claim("explore.session-fixation", { as: "b", url: "/me-form" }), kept);
    assert.equal(unnamed.state, "unproven");
    assert.match(unnamed.reason, /no name of its own/);
    assert.equal(unnamed.refuted, undefined);
    // A page that says the same to everyone tells nothing.
    const blind = await validateClaim(claim("explore.session-fixation", { as: "b", url: "/about" }), kept);
    assert.match(blind.reason, /answered alike/);
    assert.equal(blind.refuted, undefined);
    // The default login returns a token: the visitor's cookie is not what the session rides on.
    const token = await validateClaim(claim("explore.session-fixation", { as: "b", url: "/me-named" }), env);
    assert.match(token.reason, /session is a token its client holds/);
    assert.equal(token.refuted, true);
    assert.match((await validateClaim(claim("explore.session-fixation", { as: "anon", url: "/me-named" }), kept)).reason, /need detail\.as/);
    assert.match((await validateClaim(claim("explore.session-fixation", { as: "b" }), kept)).reason, /need detail\.url/);
  });
  await withFixture(async (env) => { assert.match((await validateClaim(claim("explore.session-fixation", { as: "b", url: "/me-named" }), formLoginAt(env, "/kept-session"))).reason, /allowActiveTesting/); }, false);
});

test("csrf: SameSite and a bearer session decide what a browser sends from another site", async () => {
  await withFixture(async (env) => {
    const note = { url: "/notes", body: { text: "note __UNIQUE__" }, readUrl: "/notes", as: "a" };
    const byGet = { url: "/get-notes?text=note__UNIQUE__", method: "GET", readUrl: "/get-notes", as: "a" };
    const strict = await validateClaim(claim("explore.csrf", note), formLoginAt(env, "/strict-session"));
    assert.equal(strict.state, "unproven", strict.reason);
    assert.equal(strict.refuted, true);
    assert.match(strict.reason, /keeps back sid \(SameSite=Strict\)/);
    assert.equal((await validateClaim(claim("explore.csrf", byGet), formLoginAt(env, "/strict-session"))).refuted, true);
    // Lax keeps the cookie back on a POST and lets it go with a GET that writes.
    assert.equal((await validateClaim(claim("explore.csrf", note), formLoginAt(env, "/lax-session"))).refuted, true);
    const lax = await validateClaim(claim("explore.csrf", byGet), formLoginAt(env, "/lax-session"));
    assert.equal(lax.state, "proven", lax.reason);
    // A form sent by GET carries its fields in the address: the same write given as a body is the same request.
    const byGetBody = await validateClaim(claim("explore.csrf", { url: "/get-notes", method: "GET", body: { text: "note__UNIQUE__" }, readUrl: "/get-notes", as: "a" }), formLoginAt(env, "/lax-session"));
    assert.equal(byGetBody.state, "proven", byGetBody.reason);
    assert.match(byGetBody.evidence?.request ?? "", /^GET \/get-notes/);
    const none = await validateClaim(claim("explore.csrf", note), formLoginAt(env, "/none-session"));
    assert.equal(none.state, "proven", none.reason);
    assert.doesNotMatch(none.reason, /no SameSite attribute/);
    // The fixture's default login returns a bearer token: nothing a foreign page can send.
    const bearer = await validateClaim(claim("explore.csrf", note), env);
    assert.equal(bearer.state, "unproven", bearer.reason);
    assert.equal(bearer.refuted, true);
    assert.match(bearer.reason, /a page of another site cannot send it/);
  });
});

test("account-takeover on a form: the victim named by the id it reads on its own page, every answer a 200 page", async () => {
  await withFixture(async (env) => {
    const form = formLoginAt(env, "/form-session");
    const d = { method: "POST", bodyType: "form", body: { id: "__VICTIM_ID__", password: "__PASSWORD__" }, idFrom: { url: "/me-form", field: "id" }, attacker: "a", victim: "b" };
    const v = await validateClaim(claim("explore.account-takeover", { ...d, url: "/account-form" }), form);
    assert.equal(v.state, "proven", v.reason);
    assert.match(v.reason, /left the victim's login refusing that value/);
    assert.match(v.reason, /restored/);
    assert.ok(!JSON.stringify(v).includes(PW_B), "no password in the verdict");
    assert.equal((await validateClaim(claim("explore.account-takeover", { ...d, url: "/safe-account-form" }), form)).state, "unproven");
    // A write that sets the password whoever it names: the control catches it, and the password is put back.
    const all = await validateClaim(claim("explore.account-takeover", { ...d, url: "/all-account-form" }), form);
    assert.equal(all.state, "unproven");
    assert.match(all.reason, /does not go to the account it names/);
    const again = await validateClaim(claim("explore.account-takeover", { ...d, url: "/account-form" }), form);
    assert.equal(again.state, "proven", `the declared password logs in again: ${again.reason}`);
    assert.match((await validateClaim(claim("explore.account-takeover", { ...d, idFrom: undefined, url: "/account-form" }), form)).reason, /idFrom/);
    assert.match((await validateClaim(claim("explore.account-takeover", { ...d, idFrom: { url: "/me-form", field: "nope" }, url: "/account-form" }), form)).reason, /its id is not known/);
    assert.match((await validateClaim(claim("explore.account-takeover", { ...d, body: { password: "__PASSWORD__" }, url: "/account-form" }), form)).reason, /need the victim named/);
  });
});

test("weak-credential: an account seen in a response that logs in with a common password is proven, masked", async () => {
  await withFixture(async (env) => {
    const v = await validateClaim(claim("explore.weak-credential", { username: "ops" }), env);
    assert.equal(v.state, "proven", v.reason);
    assert.ok(!v.reason.includes("changeme") && !JSON.stringify(v.evidence).includes("changeme"), "the password is masked");
    assert.match(v.reason, /c•+ \(8 characters\)/);
    assert.match(v.evidence?.control ?? "", /random password → 401/);
  });
});

test("weak-credential: a strong password, a declared account, a login that accepts anything or throttles stay unproven", async () => {
  await withFixture(async (env) => {
    assert.match((await validateClaim(claim("explore.weak-credential", { username: "vault" }), env)).reason, /none of \d+ common passwords/);
    assert.match((await validateClaim(claim("explore.weak-credential", { username: "Ben" }), env)).reason, /declared test account/);
    assert.match((await validateClaim(claim("explore.weak-credential", { username: "ops" }), loginAt(env, "/open-session"))).reason, /accepts anything/);
    const t = await validateClaim(claim("explore.weak-credential", { username: "vault" }), loginAt(env, "/throttled-session"));
    assert.equal(t.state, "unproven");
    assert.match(t.reason, /throttled or failed \(429\) at attempt/);
    assert.equal((await validateClaim(claim("explore.weak-credential", {}), env)).state, "unproven");
  });
});
