import { test } from "node:test";
import { createHmac } from "node:crypto";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { runInNewContext } from "node:vm";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Scope } from "../core/scope.js";
import { actorIds, controlUrl, ownObjectUrls, isTimeout, probeBreaker, sendAs, validateClaim, familiesWithin, INJECTION_KINDS, INJECTION_KIND_COST, INJECTION_READ_COST, INJECTION_TIMING_COST, type Claim, type ValidatorEnv } from "./validators.js";
import { freeArgsProblem, freeArgv } from "../toolbox/free-args.js";

// Key-shaped strings are assembled at run time, so the test file itself holds no secret a scanner would flag.
const LIVE = ["sk", "live", "4eC39HqLyjWDarjtT1zdp7dc8a1b2c3d"].join("_");
const PUBLISHABLE = ["pk", "live", "51HqLyjWDarjtT1zdp7dc8a1b2c3d"].join("_");

function target() {
  const sent: string[] = [];
  const srv = createServer((req, res) => {
    const u = new URL(req.url!, "http://x");
    const who = { "Bearer tok-a": "a", "Bearer tok-b": "b" }[req.headers.authorization ?? ""];
    sent.push(`${who ?? "anon"} ${u.pathname}${u.search}`);
    const json = (s: number, b: unknown) => { res.writeHead(s, { "content-type": "application/json" }); res.end(JSON.stringify(b)); };
    // A leak on an unusual shape: /v2/w/<slug>/export.json, no owner check.
    let m = u.pathname.match(/^\/v2\/w\/([^/]+)\/export\.json$/);
    if (m) {
      if (!who) return json(401, {});
      return m[1] === "ws-b" ? json(200, { ws: "ws-b", owner: "acct_b_mk", rows: 3 }) : json(404, {});
    }
    // Public by nature: everyone, signed in or not, gets the same catalog.
    if (u.pathname.startsWith("/v2/catalog/")) return json(200, { plans: ["free", "pro"], owner: "acct_b_mk" });
    // A catch-all that echoes the path.
    if (u.pathname.startsWith("/echo/")) return json(200, { path: u.pathname, owner: "acct_b_mk" });
    m = u.pathname.match(/^\/__ops\/(dump|build)(?:\.js)?$/);
    if (m) return json(200, m[1] === "dump" ? { STRIPE_KEY: LIVE } : { stripe: PUBLISHABLE, placeholder: ["sk", "live", "xxxxxxxxxxxxxxxxxxxxxxxx"].join("_") });
    json(404, {});
  });
  return { srv, sent };
}

async function withEnv(fn: (env: ValidatorEnv, sent: string[], dir: string) => Promise<void>) {
  const t = target();
  await new Promise<void>((r) => t.srv.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${(t.srv.address() as AddressInfo).port}`;
  const dir = mkdtempSync(join(tmpdir(), "crenel-gv-"));
  try {
    const env: ValidatorEnv = {
      scope: new Scope({ allowedHosts: ["127.0.0.1"], allowPrivate: true, stagingUrl: base }), projectDir: dir, stagingUrl: base, checks: [],
      options: { "authz-matrix": { accounts: { a: { token: "tok-a", marker: "acct_a_mk" }, b: { token: "tok-b", marker: "acct_b_mk" } } } },
    };
    await fn(env, t.sent, dir);
  } finally {
    t.srv.close();
    rmSync(dir, { recursive: true, force: true });
  }
}

const claim = (cls: string, detail: Record<string, unknown>): Claim => ({ id: "c1", class: cls, source: "llm", detail });

test("cross-actor: A reading B's export on an undeclared route shape is proven, with controls", async () => {
  await withEnv(async (env, sent) => {
    const v = await validateClaim(claim("explore.cross-actor", { url: "/v2/w/ws-b/export.json", attacker: "a", id: "ws-b" }), env);
    assert.equal(v.state, "proven", v.reason);
    assert.equal(v.ceiling, "critical");
    assert.ok(sent.some((s) => s.startsWith("b ")), "owner baseline");
    assert.ok(sent.some((s) => s.startsWith("anon ")), "anonymous control");
    assert.ok(sent.some((s) => s.includes("crenel-nonexistent")), "control id");
  });
});

test("cross-actor: content everyone gets is public, not a leak", async () => {
  await withEnv(async (env) => {
    const v = await validateClaim(claim("explore.cross-actor", { url: "/v2/catalog/plans", attacker: "a" }), env);
    assert.equal(v.state, "unproven");
  });
});

test("cross-actor: two tokens of the same identity are refused", async () => {
  await withEnv(async (env) => {
    const opts = { "authz-matrix": { accounts: { a: { token: "same" }, b: { token: "same" } } } };
    const v = await validateClaim(claim("explore.cross-actor", { url: "/v2/w/ws-b/export.json", attacker: "a" }), { ...env, options: opts });
    assert.match(v.reason, /identical/);
  });
});

test("replay: proven only with another account's marker and controls that do not return it", async () => {
  await withEnv(async (env) => {
    const ok = await validateClaim(claim("explore.replay", { request: { url: "/v2/w/ws-b/export.json", as: "a" }, expect: { status: 200, bodyIncludes: ["acct_b_mk"] } }), env);
    assert.equal(ok.state, "proven", ok.reason);
    // Own data: replayed, but no oracle says it is a flaw.
    const own = await validateClaim(claim("explore.replay", { request: { url: "/v2/w/ws-b/export.json", as: "b" }, expect: { bodyIncludes: ["acct_b_mk"] } }), env);
    assert.equal(own.state, "unproven");
    // A catch-all answers the control path the same way.
    const echo = await validateClaim(claim("explore.replay", { request: { url: "/echo/anything", as: "a" }, expect: { bodyIncludes: ["acct_b_mk"] } }), env);
    assert.equal(echo.state, "unproven");
    assert.match(echo.reason, /control/);
    // Text the request carries is an echo.
    const refl = await validateClaim(claim("explore.replay", { request: { url: "/echo/acct_b_mk", as: "a" }, expect: { bodyIncludes: ["acct_b_mk"] } }), env);
    assert.match(refl.reason, /echo/);
    // A write is never replayed.
    const w = await validateClaim(claim("explore.replay", { request: { method: "DELETE", url: "/v2/w/ws-b/export.json", as: "a" }, expect: { bodyIncludes: ["acct_b_mk"] } }), env);
    assert.match(w.reason, /write/);
    // A status alone proves nothing.
    const st = await validateClaim(claim("explore.replay", { request: { url: "/v2/w/ws-b/export.json", as: "a" }, expect: { status: 200 } }), env);
    assert.match(st.reason, /status alone/);
  });
});

test("secret-in-response: a live secret key is proven and masked; a publishable key or a placeholder is not", async () => {
  await withEnv(async (env) => {
    const v = await validateClaim(claim("explore.secret", { request: { url: "/__ops/dump" } }), env);
    assert.equal(v.state, "proven", v.reason);
    assert.equal(v.ceiling, "critical");
    assert.ok(!JSON.stringify(v).includes(LIVE), "the key never appears whole in the verdict");
    const d = await validateClaim(claim("explore.secret", { request: { url: "/__ops/build" } }), env);
    assert.equal(d.state, "unproven");
    assert.equal(d.refuted, undefined, "a route's answer can hold a secret no shape describes: a lead to read");
    const f = await validateClaim(claim("explore.secret", { request: { url: "/__ops/build.js" } }), env);
    assert.equal(f.state, "unproven");
    assert.equal(f.refuted, true, "a file served as it is, with no secret in it, answers the claim");
    const q = await validateClaim(claim("explore.secret", { request: { url: "/__ops/build.js?table=settings" } }), env);
    assert.equal(q.state, "unproven");
    assert.equal(q.refuted, undefined, "and so can what a built request returns");
  });
});

test("file-match: a quote in a project file is found; paths outside the project are not read", async () => {
  await withEnv(async (env, _sent, dir) => {
    writeFileSync(join(dir, "server.ts"), 'app.get("/__ops/dump", (req, res) => res.json(process.env));\n');
    mkdirSync(join(dir, "sub"));
    symlinkSync("/etc/hostname", join(dir, "sub", "link"));
    const ok = await validateClaim(claim("explore.file-match", { file: "server.ts", text: "res.json(process.env)", line: 1 }), env);
    assert.equal(ok.state, "proven");
    assert.equal(ok.ceiling, "medium");
    for (const file of ["../../etc/passwd", "/etc/passwd", "sub/link"]) {
      const v = await validateClaim(claim("explore.file-match", { file, text: "root:x:0:0:root" }), env);
      assert.equal(v.state, "unproven", file);
    }
  });
});

test("controlUrl replaces the id in the path or the query, else the last segment", () => {
  assert.match(controlUrl("http://h/v2/w/ws-b/export.json", "ws-b"), /\/v2\/w\/crenel-nonexistent-[0-9a-f]+\/export\.json$/);
  assert.match(controlUrl("http://h/rpc/x?statement=stm_b_19", "stm_b_19"), /statement=crenel-nonexistent-/);
  assert.match(controlUrl("http://h/__ops/dump"), /\/__ops\/crenel-nonexistent-/);
  // A short id that is a whole path segment is the object's place, not the segment after it.
  assert.match(controlUrl("http://h/users/9/messages", "9"), /\/users\/crenel-nonexistent-[0-9a-f]+\/messages$/);
  assert.match(controlUrl("http://h/v9/items/9", "9"), /\/v9\/items\/crenel-nonexistent-[0-9a-f]+$/);
  assert.match(controlUrl("http://h/users/%C3%A9/messages", "é"), /\/users\/crenel-nonexistent-[0-9a-f]+\/messages$/);
});

test("ownObjectUrls swaps the owner's id for each id of the attacker, as a whole segment or query value only", () => {
  assert.deepEqual(ownObjectUrls("http://h/users/9/messages", ["9"], ["8"]), ["http://h/users/8/messages"]);
  assert.deepEqual(ownObjectUrls("http://h/inbox?user=9&page=19", ["9"], ["8"]), ["http://h/inbox?user=8&page=19"]);
  assert.deepEqual(ownObjectUrls("http://h/users/19/messages", ["9"], ["8"]), []);
  assert.deepEqual(ownObjectUrls("http://h/users/9/messages", ["9"], []), []);
  assert.deepEqual(ownObjectUrls("http://h/users/9/messages", ["9"], ["9"]), []);
  // An account is known by several identities (a token subject, a declared id): the route may use any of them.
  assert.deepEqual(ownObjectUrls("http://h/users/9/messages", ["9", "b@x.io"], ["a@x.io", "8"]), ["http://h/users/a%40x.io/messages", "http://h/users/8/messages"]);
  assert.deepEqual(ownObjectUrls("http://h/users/b%40x.io/messages", ["b@x.io"], ["a@x.io"]), ["http://h/users/a%40x.io/messages"]);
});

test("cross-actor: a marker the page shows to every account is not a read of the owner's object", async () => {
  // Each page is the caller's own whatever id the URL names, and lists every account as a possible recipient.
  // /users/:id/messages answers any id; /inbox/:id refuses an id that does not exist; /users/:id/card is the real flaw.
  let n = 0;
  const names: Record<string, string> = { "8": "acct_a_mk", "9": "acct_b_mk" };
  // A's session as a JWT whose subject is not the id the routes use.
  const b64 = (o: unknown) => Buffer.from(JSON.stringify(o)).toString("base64url");
  const jwtA = `${b64({ alg: "HS256", typ: "JWT" })}.${b64({ sub: "sub-of-a-7f3k" })}.c2ln`;
  const srv = createServer((req, res) => {
    const u = new URL(req.url!, "http://x");
    const me = req.headers.authorization === "Bearer tok-a" || req.headers.authorization === `Bearer ${jwtA}` ? "8" : req.headers.authorization === "Bearer tok-b" ? "9" : undefined;
    const html = (s: number, b: string) => { res.writeHead(s, { "content-type": "text/html" }); res.end(`<html><body><input type="hidden" name="csrf" value="t${++n}x${Date.now()}">${b}</body></html>`); };
    if (!me) return html(401, "login");
    const directory = `<select name="to">${Object.values(names).map((v) => `<option>${v}</option>`).join("")}</select>`;
    const mine = `<ul><li>note kept by account ${me}</li></ul>`;
    let m = u.pathname.match(/^\/users\/([^/]+)\/messages$/);
    if (m) return html(200, mine + directory);
    m = u.pathname.match(/^\/inbox\/([^/]+)$/);
    if (m) return names[m[1]!] ? html(200, mine + directory) : html(404, "no such inbox");
    m = u.pathname.match(/^\/board\/([^/]+)$/);
    if (m) return names[m[1]!] ? html(200, mine + directory) : html(404, "no such board" + directory);
    m = u.pathname.match(/^\/users\/([^/]+)\/card$/);
    if (m) return names[m[1]!] ? html(200, `<p>card of ${names[m[1]!]}, salary ${m[1]}0000</p>`) : html(404, "no such user");
    return html(404, "nope");
  });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`;
  const dir = mkdtempSync(join(tmpdir(), "crenel-shared-"));
  try {
    const accounts = (ids: boolean) => ({ a: { token: "tok-a", marker: "acct_a_mk", ...(ids ? { id: "8" } : {}) }, b: { token: "tok-b", marker: "acct_b_mk", ...(ids ? { id: "9" } : {}) } });
    const env = (ids: boolean): ValidatorEnv => ({
      scope: new Scope({ allowedHosts: ["127.0.0.1"], allowPrivate: true, stagingUrl: base }),
      projectDir: dir, stagingUrl: base, checks: [], options: { "authz-matrix": { accounts: accounts(ids) } },
    });
    const anyId = await validateClaim(claim("explore.cross-actor", { url: "/users/9/messages", attacker: "a", owner: "b", id: "9" }), env(false));
    assert.equal(anyId.state, "unproven", anyId.reason);
    assert.match(anyId.reason, /an id that cannot exist .*shows it to every account/);
    const ownToo = await validateClaim(claim("explore.cross-actor", { url: "/inbox/9", attacker: "a", owner: "b", id: "9" }), env(true));
    assert.equal(ownToo.state, "unproven", ownToo.reason);
    assert.match(ownToo.reason, /A's own object \(\/inbox\/8\).*shows it to every account/);
    // The attacker is known by a token subject the route does not use and by the id it does: both are tried.
    const two = env(true); (two.options["authz-matrix"] as { accounts: { a: { token: string } } }).accounts.a.token = jwtA;
    assert.deepEqual(actorIds(two.options, "a"), ["sub-of-a-7f3k", "8"], "the token's subject comes first, the declared id after");
    const alias = await validateClaim(claim("explore.cross-actor", { url: "/inbox/9", attacker: "a", owner: "b", id: "9" }), two);
    assert.equal(alias.state, "unproven", alias.reason);
    assert.match(alias.reason, /A's own object \(\/inbox\/8\)/);
    // An error page drawn in the layout carries the directory too: its status does not make the marker B's own.
    const errPage = await validateClaim(claim("explore.cross-actor", { url: "/board/9", attacker: "a", owner: "b", id: "9" }), env(false));
    assert.equal(errPage.state, "unproven", errPage.reason);
    assert.match(errPage.reason, /an id that cannot exist .*HTTP 404.*shows it to every account/);
    // The real flaw on the same server stays proven, ids declared or not: the marker is on B's card alone.
    for (const ids of [false, true]) {
      const card = await validateClaim(claim("explore.cross-actor", { url: "/users/9/card", attacker: "a", owner: "b", id: "9" }), env(ids));
      assert.equal(card.state, "proven", card.reason);
    }
  } finally { srv.close(); rmSync(dir, { recursive: true, force: true }); }
});

test("free toolbox arguments: proxy, output, local code, off-scope URLs and paths are refused; Crenel's flags come last", () => {
  const scope = new Scope({ allowedHosts: ["staging.acme.test"] });
  for (const bad of [["-proxy", "http://x:1"], ["-p", "http://x:1"], ["-o", "/tmp/x"], ["--output=/etc/x"], ["-code"], ["-lfa"], ["-itags", "dos"], ["-etags", ""], ["-tags", "intrusive"],
    ["-u", "https://evil.example/"], ["-t", "/etc/passwd"], ["-H", "x: ../../etc"], ["-rl", "9999"], ["-headless"], ["-u", "file:///etc/passwd"]]) {
    assert.ok(freeArgsProblem("nuclei", bad, scope), `nuclei ${bad.join(" ")} should be refused`);
  }
  assert.equal(freeArgsProblem("nuclei", ["-tags", "exposure,panel", "-severity", "high", "-u", "https://staging.acme.test/"], scope), null);
  assert.equal(freeArgsProblem("katana", ["-d", "3", "-H", "X-Test: 1"], scope), null);
  assert.ok(freeArgsProblem("trufflehog", ["--only-verified"], scope));
  const argv = freeArgv("nuclei", ["-tags", "exposure"], { proxy: "http://px:1", projectRoot: "/project", templatesDir: "/opt/t" }, { ratePerSec: 3, target: "https://staging.acme.test/" });
  assert.equal(argv[argv.indexOf("-proxy") + 1], "http://px:1");
  assert.ok(argv.includes("-etags"));
  assert.ok(argv.lastIndexOf("-proxy") > argv.indexOf("-tags"));
});

// Go's flag package stops at "--", "-" or the first non-flag word, and a trailing value flag swallows the next
// argument: Crenel's flags must also come before the model's, and the terminators are refused.
test("free toolbox arguments: nothing the model passes can make the tool skip Crenel's flags", () => {
  const scope = new Scope({ allowedHosts: ["staging.acme.test"] });
  for (const tool of ["nuclei", "katana", "httpx", "trufflehog"] as const) {
    assert.ok(freeArgsProblem(tool, ["--"], scope), `${tool} --`);
    assert.ok(freeArgsProblem(tool, ["-"], scope), `${tool} -`);
  }
  for (const bad of [["-pt", "javascript"], ["-type", "code"], ["-store-resp"], ["-profile-mem", "x"]]) assert.ok(freeArgsProblem("nuclei", bad, scope), `nuclei ${bad.join(" ")}`);
  for (const bad of [["-sf", "url"], ["-store-field", "url"]]) assert.ok(freeArgsProblem("katana", bad, scope), `katana ${bad.join(" ")}`);
  const paths = { proxy: "http://px:1", projectRoot: "/project", templatesDir: "/opt/t" };
  for (const [tool, proxyFlag, model] of [["nuclei", "-proxy", ["word", "-H"]], ["katana", "-proxy", ["-H"]], ["httpx", "-http-proxy", ["word"]]] as const) {
    const argv = freeArgv(tool, [...model], paths, { ratePerSec: 3, target: "https://staging.acme.test/", hosts: ["staging.acme.test"] });
    const first = argv.indexOf(model[0]!);
    assert.ok(argv.indexOf(proxyFlag) > 0 && argv.indexOf(proxyFlag) < first, `${tool}: the proxy is set before the model's arguments`);
    assert.equal(argv[argv.indexOf(proxyFlag) + 1], "http://px:1");
    assert.ok(argv.indexOf("-rl") < first, `${tool}: the rate is set before the model's arguments`);
    if (tool === "nuclei") assert.ok(argv.indexOf("-etags") < first && argv.indexOf("-pt") < first);
  }
});

// --- explore.injection: a server with a real boolean-SQLi param and a reflected-XSS param ---
test("explore.injection proves boolean SQLi and reflected XSS, denies a static param", async () => {
  const srv = createServer((req, res) => {
    const u = new URL(req.url!, "http://x");
    const q = u.searchParams.get("q") ?? "";
    const name = u.searchParams.get("name") ?? "";
    const send = (b: string) => { res.writeHead(200, { "content-type": "text/html" }); res.end(b); };
    if (u.pathname === "/search") {
      // boolean-SQLi mock: a truthy tautology returns the full list (like no filter), a falsy one returns none.
      if (/OR '1'='1/.test(q)) return send("<ul><li>alice</li><li>bob</li><li>carol</li></ul>");
      if (/AND '1'='2/.test(q)) return send("<ul></ul>");
      return send("<ul><li>alice</li><li>bob</li><li>carol</li></ul>"); // baseline (q=1) returns all
    }
    if (u.pathname === "/greet") return send(`<h1>Hello ${name}</h1>`); // reflects unescaped -> XSS
    if (u.pathname === "/static") return send("<h1>Welcome</h1>"); // ignores params
    res.writeHead(404); res.end();
  });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`;
  const dir = mkdtempSync(join(tmpdir(), "crenel-inj-"));
  try {
    const env: ValidatorEnv = { scope: new Scope({ allowedHosts: ["127.0.0.1"], allowPrivate: true, stagingUrl: base }), projectDir: dir, stagingUrl: base, checks: [], options: {} };
    const mk = (detail: Record<string, unknown>): Claim => ({ id: "c", class: "explore.injection", source: "llm", detail });

    const sqli = await validateClaim(mk({ url: "/search", param: "q", value: "1" }), env);
    assert.equal(sqli.state, "proven", sqli.reason);
    assert.match(sqli.reason, /SQL injection/);

    const xss = await validateClaim(mk({ url: "/greet", param: "name", value: "bob" }), env);
    assert.equal(xss.state, "proven", xss.reason);
    assert.match(xss.reason, /XSS/);

    const stat = await validateClaim(mk({ url: "/static", param: "q", value: "1" }), env);
    assert.equal(stat.state, "unproven", "a param the server ignores must never be proven");
  } finally {
    srv.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

// --- explore.injection over GraphQL: a field arg that reflects unescaped (XSS) ---
test("explore.injection proves injection through a GraphQL argument", async () => {
  const srv = createServer((req, res) => {
    if (req.method !== "POST") { res.writeHead(404); res.end(); return; }
    let body = ""; req.on("data", (c) => (body += c)); req.on("end", () => {
      let q = ""; try { q = JSON.parse(body).query ?? ""; } catch {}
      // naive backend: the greet() argument reaches a SQL query; a quote breaks it
      // and surfaces a database error (error-based SQLi) absent from the baseline.
      const m = q.match(/greet\(name:\s*"([^"]*)"\)/);
      const arg = m ? m[1]! : "";
      res.writeHead(200, { "content-type": "application/json" });
      if (arg.includes("'") || arg.includes('"')) res.end(JSON.stringify({ errors: [{ message: "PostgreSQL: unterminated quoted string at or near" }] }));
      else res.end(JSON.stringify({ data: { greet: `Hi ${arg}` } }));
    });
  });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`;
  const dir = mkdtempSync(join(tmpdir(), "crenel-gql-"));
  try {
    const env: ValidatorEnv = { scope: new Scope({ allowedHosts: ["127.0.0.1"], allowPrivate: true, stagingUrl: base }), projectDir: dir, stagingUrl: base, checks: [], options: {} };
    const claim: Claim = { id: "g", class: "explore.injection", source: "llm", detail: { url: "/graphql", gql: '{ greet(name: "__INJECT__") }' } };
    const v = await validateClaim(claim, env);
    assert.equal(v.state, "proven", v.reason);
    assert.match(v.reason, /SQL injection/i);
  } finally { srv.close(); rmSync(dir, { recursive: true, force: true }); }
});

// --- explore.injection: OS command injection (server runs the shell arithmetic) ---
test("explore.injection proves OS command injection via a shell-evaluated arithmetic", async () => {
  const srv = createServer((req, res) => {
    const u = new URL(req.url!, "http://x");
    const host = u.searchParams.get("host") ?? "";
    // vulnerable: concatenates host into a shell command; emulate the shell evaluating $((7*7)).
    // Do NOT reflect raw input (avoid an incidental XSS match); only the shell path yields output.
    let out = "PING: host is up";
    const m = host.match(/echo (cr[0-9a-f]+)\$\(\(7\*7\)\)/);
    if (m) out = `PING\n${m[1]}49\n`; // the shell computed the arithmetic
    res.writeHead(200, { "content-type": "text/plain" }); res.end(out);
  });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`;
  const dir = mkdtempSync(join(tmpdir(), "crenel-cmd-"));
  try {
    const env: ValidatorEnv = { scope: new Scope({ allowedHosts: ["127.0.0.1"], allowPrivate: true, stagingUrl: base }), projectDir: dir, stagingUrl: base, checks: [], options: {} };
    const claim: Claim = { id: "cmd", class: "explore.injection", source: "llm", detail: { url: "/ping", param: "host", value: "127.0.0.1" } };
    const v = await validateClaim(claim, env);
    assert.equal(v.state, "proven", v.reason);
    assert.match(v.reason, /command injection/i);
  } finally { srv.close(); rmSync(dir, { recursive: true, force: true }); }
});

// A shell that cannot close a quote says "Unterminated quoted string", words a database also uses: the claim must be
// proven as what it is (a command line), by the computation, not as an SQL injection by that error line.
test("explore.injection: a shell error on a quote is not an SQL injection; the command probe names it", async () => {
  const srv = createServer((req, res) => {
    let b = ""; req.on("data", (c) => (b += c)); req.on("end", () => {
      const address = new URLSearchParams(b).get("address") ?? "";
      let out = "PING 127.0.0.1: 2 packets transmitted, 2 received";
      const m = address.match(/echo (cr[0-9a-f]+)\$\(\(7\*7\)\)/);
      if (m) out = `${m[1]}49`;
      else if ((address.match(/'/g) ?? []).length % 2 === 1) out = "/bin/sh: 1: Syntax error: Unterminated quoted string";
      res.writeHead(200, { "content-type": "text/html" }); res.end(`<pre>${out}</pre>`);
    });
  });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`;
  const dir = mkdtempSync(join(tmpdir(), "crenel-sh-"));
  try {
    const env: ValidatorEnv = { scope: new Scope({ allowedHosts: ["127.0.0.1"], allowPrivate: true, allowActiveTesting: true, stagingUrl: base }), projectDir: dir, stagingUrl: base, checks: [], options: {} };
    const v = await validateClaim({ id: "sh", class: "explore.injection", source: "llm", detail: { url: "/ping", param: "address", where: "body", value: "127.0.0.1" } }, env);
    assert.equal(v.state, "proven", v.reason);
    assert.match(v.reason, /OS command injection/);
    assert.doesNotMatch(v.reason, /SQL/);
  } finally { srv.close(); rmSync(dir, { recursive: true, force: true }); }
});

// A value reflected unescaped by a page that also hands it to a template engine: the evaluation is the finding.
test("explore.injection: a reflection does not hide a template evaluation; a page that only reflects stays an XSS", async () => {
  const srv = createServer((req, res) => {
    const u = new URL(req.url!, "http://x");
    const name = u.searchParams.get("name") ?? "";
    res.writeHead(200, { "content-type": "text/html" });
    res.end(`<p>Hello ${u.pathname === "/greet" ? name.replace(/\{\{7\*7\}\}/g, "49") : name}</p>`);
  });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`;
  const dir = mkdtempSync(join(tmpdir(), "crenel-tpl-"));
  try {
    const env: ValidatorEnv = { scope: new Scope({ allowedHosts: ["127.0.0.1"], allowPrivate: true, stagingUrl: base }), projectDir: dir, stagingUrl: base, checks: [], options: {} };
    const mk = (url: string): Claim => ({ id: "t", class: "explore.injection", source: "llm", detail: { url, param: "name", value: "ana" } });
    const tpl = await validateClaim(mk("/greet"), env);
    assert.equal(tpl.state, "proven", tpl.reason);
    assert.match(tpl.reason, /Template\/expression injection/);
    const xss = await validateClaim(mk("/echo"), env);
    assert.equal(xss.state, "proven", xss.reason);
    assert.match(xss.reason, /Reflected XSS/);
  } finally { srv.close(); rmSync(dir, { recursive: true, force: true }); }
});

// --- explore.ssrf: out-of-band proof via a server that fetches the injected URL ---
test("explore.ssrf proves SSRF out-of-band and denies a param the server does not fetch", async () => {
  const srv = createServer((req, res) => {
    const u = new URL(req.url!, "http://x");
    const target = u.searchParams.get("url");
    // An open redirect: the server sends the CLIENT to the URL, it calls nothing itself.
    if (u.pathname === "/go" && target) { res.writeHead(302, { location: target }); res.end(); return; }
    // An XML import that resolves external entities: the server fetches what the document names.
    if (u.pathname === "/import" && req.method === "POST") {
      let raw = ""; req.on("data", (c) => (raw += c)); req.on("end", () => { const m = /<!ENTITY\s+\w+\s+SYSTEM\s+"([^"]+)"/.exec(raw); (m ? fetch(m[1]!).catch(() => {}) : Promise.resolve()).then(() => { res.writeHead(200); res.end("imported"); }); });
      return;
    }
    if (u.pathname === "/import-safe" && req.method === "POST") { req.resume(); res.writeHead(200); res.end("imported"); return; }
    if (u.pathname === "/fetch" && target) {
      // vulnerable: server-side fetch of the attacker-supplied URL
      fetch(target).then(() => { res.writeHead(200); res.end("fetched"); }).catch(() => { res.writeHead(200); res.end("err"); });
      return;
    }
    res.writeHead(200); res.end("ignored"); // /safe ignores the param
  });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`;
  const dir = mkdtempSync(join(tmpdir(), "crenel-ssrf-"));
  try {
    const env: ValidatorEnv = { scope: new Scope({ allowedHosts: ["127.0.0.1"], allowPrivate: true, stagingUrl: base }), projectDir: dir, stagingUrl: base, checks: [], options: { explore: { ssrfCallbackHost: "127.0.0.1" } } };
    const mk = (path: string): Claim => ({ id: "s", class: "explore.ssrf", source: "llm", detail: { url: path, param: "url", callbackHost: "127.0.0.1" } });

    const vuln = await validateClaim(mk("/fetch"), env);
    assert.equal(vuln.state, "proven", vuln.reason);
    assert.match(vuln.reason, /SSRF/);

    const safe = await validateClaim(mk("/safe"), env);
    assert.equal(safe.state, "unproven", "a param the server never fetches must not be proven");
    assert.equal((await validateClaim(mk("/go"), env)).state, "unproven", "an open redirect is the client's request, not the server's");
    // A request the model wrote itself, with __CALLBACK_URL__ where the address goes.
    const active: ValidatorEnv = { ...env, scope: new Scope({ allowedHosts: ["127.0.0.1"], allowPrivate: true, allowActiveTesting: true, stagingUrl: base }) };
    const xml = (path: string): Claim => ({ id: "s", class: "explore.ssrf", source: "llm", detail: { request: { method: "POST", url: path, headers: { "content-type": "application/xml" }, body: '<?xml version="1.0"?><!DOCTYPE r [<!ENTITY x SYSTEM "__CALLBACK_URL__">]><r>&x;</r>' } } });
    const ent = await validateClaim(xml("/import"), active);
    assert.equal(ent.state, "proven", ent.reason);
    assert.match(ent.reason, /Server-side request caused by POST \/import/);
    assert.equal((await validateClaim(xml("/import-safe"), active)).state, "unproven");
    assert.match((await validateClaim(xml("/import"), env)).reason, /allowActiveTesting/);
    assert.match((await validateClaim({ id: "s", class: "explore.ssrf", source: "llm", detail: { request: { method: "POST", url: "/import", body: "<r/>" } } }, active)).reason, /__CALLBACK_URL__/);
    // Another declared host is not where a request the model wrote may go.
    assert.match((await validateClaim({ id: "s", class: "explore.ssrf", source: "llm", detail: { request: { method: "POST", url: "http://127.0.0.1:9/import", body: "__CALLBACK_URL__" } } }, active)).reason, /only to the declared stagingUrl's origin/);
  } finally { srv.close(); rmSync(dir, { recursive: true, force: true }); }
});

// --- explore.stored-xss: stored then served unescaped ---
test("explore.stored-xss proves stored XSS and denies an escaped sink", async () => {
  let stored = "";
  const srv = createServer((req, res) => {
    const u = new URL(req.url!, "http://x");
    if (req.method === "POST" && u.pathname === "/product") { let b=""; req.on("data",c=>b+=c); req.on("end",()=>{ const p=new URLSearchParams(b); if (p.get("id") && p.get("name")) stored=p.get("description")??""; res.writeHead(200); res.end("ok"); }); return; }
    // The same form taken from the query string.
    if (u.pathname === "/product-q") { if (u.searchParams.get("id") && u.searchParams.get("name")) stored = u.searchParams.get("description") ?? ""; res.writeHead(200); res.end("ok"); return; }
    if (req.method === "POST" && u.pathname === "/comment") { let b=""; req.on("data",c=>b+=c); req.on("end",()=>{ const p=new URLSearchParams(b); stored=p.get("text")??""; res.writeHead(200); res.end("saved"); }); return; }
    // A form guarded by the token its own page gives, and a route that refuses every write.
    if (req.method === "GET" && u.pathname === "/guarded") { res.writeHead(200,{"content-type":"text/html"}); res.end(`<form method="post" action="/guarded"><input type="hidden" name="_tok" value="kJ8s2LmQ9xVbN4tR7wYz1AcE"><textarea name="text"></textarea></form>`); return; }
    if (req.method === "POST" && u.pathname === "/guarded") { let b=""; req.on("data",c=>b+=c); req.on("end",()=>{ const p=new URLSearchParams(b); if (p.get("_tok") !== "kJ8s2LmQ9xVbN4tR7wYz1AcE") { res.writeHead(419); res.end("expired"); return; } stored=p.get("text")??""; res.writeHead(200); res.end("saved"); }); return; }
    if (req.method === "POST" && u.pathname === "/closed") { req.resume(); res.writeHead(403); res.end("no"); return; }
    if (req.method === "POST" && u.pathname === "/failing") { req.resume(); res.writeHead(500); res.end("error"); return; }
    if (u.pathname === "/wall") { res.writeHead(200,{"content-type":"text/html"}); res.end(`<div>${stored}</div>`); return; }       // unescaped
    if (u.pathname === "/wall-safe") { res.writeHead(200,{"content-type":"text/html"}); res.end(`<div>${stored.replace(/</g,"&lt;")}</div>`); return; } // escaped
    res.writeHead(404); res.end();
  });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`;
  const dir = mkdtempSync(join(tmpdir(), "crenel-sx-"));
  try {
    const env: ValidatorEnv = { scope: new Scope({ allowedHosts: ["127.0.0.1"], allowPrivate: true, allowActiveTesting: true, stagingUrl: base }), projectDir: dir, stagingUrl: base, checks: [], options: {} };
    const mk = (ret: string): Claim => ({ id: "x", class: "explore.stored-xss", source: "llm", detail: { storeUrl: "/comment", storeParam: "text", storeWhere: "body", retrieveUrl: ret } });
    const proven = await validateClaim(mk("/wall"), env);
    assert.equal(proven.state, "proven", proven.reason);
    assert.match(proven.reason, /Stored XSS/);
    const safe = await validateClaim(mk("/wall-safe"), env);
    assert.equal(safe.state, "unproven", "escaped sink must not be proven");
    // A form that stores nothing unless its other fields come with it.
    const form = (extra: Record<string, unknown>): Claim => ({ id: "x", class: "explore.stored-xss", source: "llm", detail: { storeUrl: "/product", storeParam: "description", storeWhere: "body", retrieveUrl: "/wall", ...extra } });
    assert.equal((await validateClaim(form({}), env)).state, "unproven", "without its other fields the form stores nothing");
    const full = await validateClaim(form({ storeBody: { id: "3", name: "probe" } }), env);
    assert.equal(full.state, "proven", full.reason);
    // The model copied the form's token from a page it read earlier: the page's own takes its place, twice in a row.
    for (let i = 0; i < 2; i++) {
      stored = "";
      const guarded = await validateClaim({ id: "x", class: "explore.stored-xss", source: "llm", detail: { storeUrl: "/guarded", storeParam: "text", storeWhere: "body", storeBody: { _tok: "copiedFromAnOlderPage1" }, retrieveUrl: "/wall" } }, env);
      assert.equal(guarded.state, "proven", `attempt ${i + 1}: ${guarded.reason}`);
    }
    // A store the server refuses wrote nothing: the verdict says so, and names no probe left behind.
    stored = "";
    const closed = await validateClaim({ id: "x", class: "explore.stored-xss", source: "llm", detail: { storeUrl: "/closed", storeParam: "text", storeWhere: "body", retrieveUrl: "/wall" } }, env);
    assert.equal(closed.state, "unproven");
    assert.match(closed.reason, /^the server refused the store request \(HTTP 403\) and its marker is not at \/wall: the page was not tested/);
    assert.doesNotMatch(closed.reason, /stays in the record/);
    // A server error is not a refusal: the record may have been written before it failed, so the probe is still named.
    const failed = await validateClaim({ id: "x", class: "explore.stored-xss", source: "llm", detail: { storeUrl: "/failing", storeParam: "text", storeWhere: "body", retrieveUrl: "/wall" } }, env);
    assert.equal(failed.state, "unproven");
    assert.match(failed.reason, /stays in the record/);
    stored = "";
    const q = (extra: Record<string, unknown>): Claim => ({ id: "x", class: "explore.stored-xss", source: "llm", detail: { storeUrl: "/product-q", storeParam: "description", storeWhere: "query", storeMethod: "GET", retrieveUrl: "/wall", ...extra } });
    assert.equal((await validateClaim(q({}), env)).state, "unproven");
    const viaQuery = await validateClaim(q({ storeBody: "id=3&name=probe" }), env);
    assert.equal(viaQuery.state, "proven", `in query mode the other fields go in the query: ${viaQuery.reason}`);
  } finally { srv.close(); rmSync(dir, { recursive: true, force: true }); }
});

// --- explore.lfi: path traversal returns /etc/passwd content ---
test("ssrf and lfi: a parameter in a JSON body is filled there, next to the fields the claim gives", async () => {
  const seen: string[] = [];
  const srv = createServer((req, res) => {
    const u = new URL(req.url!, "http://x");
    let raw = ""; req.on("data", (c) => (raw += c)); req.on("end", () => {
      // JSON routes only: a value in the query or in a form is ignored, and a body without its name is refused.
      let j: Record<string, unknown> = {};
      if (/json/.test(req.headers["content-type"] ?? "")) { try { j = JSON.parse(raw || "{}") as Record<string, unknown>; } catch { /* */ } }
      seen.push(`${req.method} ${u.pathname}${u.search ? "?" : ""} ${Object.keys(j).sort().join(",")}`);
      if (u.pathname === "/avatar" && req.method === "PUT") {
        if (typeof j.name !== "string") { res.writeHead(400); return res.end("name required"); }
        return void (typeof j.image_url === "string" ? fetch(j.image_url).catch(() => {}) : Promise.resolve()).then(() => { res.writeHead(200); res.end("saved"); });
      }
      if (u.pathname === "/avatar-safe" && req.method === "PUT") { res.writeHead(200); return res.end("saved"); }
      if (u.pathname === "/export" && req.method === "POST") {
        const f = String(j.file ?? "");
        res.writeHead(200); return res.end(j.format === "raw" && /etc\/passwd/.test(f) ? "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n" : "not found");
      }
      res.writeHead(404); res.end("no");
    });
  });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`;
  const dir = mkdtempSync(join(tmpdir(), "crenel-wjson-"));
  try {
    const env: ValidatorEnv = { scope: new Scope({ allowedHosts: ["127.0.0.1"], allowPrivate: true, allowActiveTesting: true, stagingUrl: base }), projectDir: dir, stagingUrl: base, checks: [], options: { explore: { ssrfCallbackHost: "127.0.0.1" } } };
    const ssrf = (detail: Record<string, unknown>): Claim => ({ id: "s", class: "explore.ssrf", source: "llm", detail });
    const v = await validateClaim(ssrf({ url: "/avatar", param: "image_url", where: "json", method: "PUT", body: { name: "probe" } }), env);
    assert.equal(v.state, "proven", v.reason);
    assert.ok(seen.includes("PUT /avatar image_url,name"), `the value went in the JSON body: ${seen.join(" | ")}`);
    // The same fields as a string, and a route that stores the address without calling it.
    assert.equal((await validateClaim(ssrf({ url: "/avatar", param: "image_url", where: "json", method: "PUT", bodyTemplate: '{"name":"probe"}' }), env)).state, "proven");
    assert.equal((await validateClaim(ssrf({ url: "/avatar-safe", param: "image_url", where: "json", method: "PUT", body: { name: "probe" } }), env)).state, "unproven");
    // Without `where` the value still goes in the query, as before: this route does not read it there.
    assert.equal((await validateClaim(ssrf({ url: "/avatar", param: "image_url", method: "PUT" }), env)).state, "unproven");
    const lfi = (detail: Record<string, unknown>): Claim => ({ id: "l", class: "explore.lfi", source: "llm", detail });
    const f = await validateClaim(lfi({ url: "/export", param: "file", where: "json", body: { format: "raw" } }), env);
    assert.equal(f.state, "proven", f.reason);
    assert.equal((await validateClaim(lfi({ url: "/export", param: "file", where: "json", body: { format: "pdf" } }), env)).state, "unproven");
  } finally { srv.close(); rmSync(dir, { recursive: true, force: true }); }
});

test("explore.lfi proves path traversal and denies a param that ignores it", async () => {
  const { readFileSync } = await import("node:fs");
  const stored: string[] = [];
  const srv = createServer((req, res) => {
    const u = new URL(req.url!, "http://x");
    const f = u.searchParams.get("file") ?? "";
    if (u.pathname === "/download") {
      // vulnerable: strips nothing, reads the path (simulate /etc/passwd)
      if (/etc\/passwd/.test(f.replace(/%2f/gi,"/").replace(/\.\.\//g,"../"))) { res.writeHead(200); res.end("root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:"); return; }
      res.writeHead(200); res.end("not found"); return;
    }
    // A page that includes the file in the middle of its markup, and one that only talks about the entry.
    if (u.pathname === "/page") { res.writeHead(200, { "content-type": "text/html" }); res.end(/etc\/passwd/.test(f) ? `<a href="?file=readme.txt">Readme</a><br><br>root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n</div>` : "<div>readme</div>"); return; }
    if (u.pathname === "/howto") { res.writeHead(200, { "content-type": "text/html" }); res.end(/etc\/passwd/.test(f) ? "<p>The first line of that file looks like <code>root:x:0:0:root:/root:/bin/bash</code>.</p>" : "<p>help</p>"); return; }
    // A page that prints the file whatever the parameter says: nothing is traversed.
    if (u.pathname === "/always") { res.writeHead(200, { "content-type": "text/html" }); res.end("<pre>root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n</pre>"); return; }
    // An XML import that resolves external entities into the answer, one that stores them for /list to show, and one that does not resolve them.
    if (/^\/(xml|xml-store|xml-store-any|xml-safe)$/.test(u.pathname) && req.method === "POST") {
      let raw = ""; req.on("data", (c) => (raw += c)); req.on("end", () => {
        const m = /<!ENTITY\s+\w+\s+SYSTEM\s+"file:\/\/([^"]+)"/.exec(raw);
        const got = u.pathname !== "/xml-safe" && m ? (m[1] === "/etc/passwd" ? "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n" : "") : "&x;";
        if (u.pathname === "/xml-store") { stored.push(got); res.writeHead(302, { location: "/list" }); return res.end(); }
        if (u.pathname === "/xml-store-any") { stored.push("root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"); res.writeHead(302, { location: "/list" }); return res.end(); }
        res.writeHead(200, { "content-type": "text/html" }); res.end(`<p>name: ${got}</p>`);
      });
      return;
    }
    // A redirect that follows the parameter to a page which happens to print the file: the request itself reads nothing.
    if (u.pathname === "/jump") { res.writeHead(302, { location: u.searchParams.get("to") === "/etc/passwd" ? "/always" : "/safe" }); res.end(); return; }
    if (u.pathname === "/list.json") { res.writeHead(200, { "content-type": "application/json" }); res.end(JSON.stringify(stored.map((body, id) => ({ id, body })))); return; }
    if (u.pathname === "/list") { res.writeHead(200, { "content-type": "text/html" }); res.end(`<ul>${stored.map((x) => `<li>${x}</li>`).join("")}</ul>`); return; }
    res.writeHead(200); res.end("static"); // /safe ignores file
  });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`;
  const dir = mkdtempSync(join(tmpdir(), "crenel-lfi-"));
  try {
    const env: ValidatorEnv = { scope: new Scope({ allowedHosts: ["127.0.0.1"], allowPrivate: true, stagingUrl: base }), projectDir: dir, stagingUrl: base, checks: [], options: {} };
    const mk = (p: string): Claim => ({ id: "l", class: "explore.lfi", source: "llm", detail: { url: p, param: "file" } });
    const vuln = await validateClaim(mk("/download"), env);
    assert.equal(vuln.state, "proven", vuln.reason);
    assert.match(vuln.reason, /traversal/i);
    const safe = await validateClaim(mk("/safe"), env);
    assert.equal(safe.state, "unproven", "a param the server ignores must not be proven");
    const page = await validateClaim(mk("/page"), env);
    assert.equal(page.state, "proven", `a file included in the middle of a page: ${page.reason}`);
    assert.equal((await validateClaim(mk("/howto"), env)).state, "unproven", "a page that quotes the root entry is not the file");
    assert.match((await validateClaim(mk("/always"), env)).reason, /already in the baseline/);
    // A request the model wrote itself, with __FILE__ where the path goes.
    const active: ValidatorEnv = { ...env, scope: new Scope({ allowedHosts: ["127.0.0.1"], allowPrivate: true, allowActiveTesting: true, stagingUrl: base }) };
    const xml = (path: string, extra: Record<string, unknown> = {}): Claim => ({ id: "l", class: "explore.lfi", source: "llm", detail: { request: { method: "POST", url: path, headers: { "content-type": "application/xml" }, body: '<?xml version="1.0"?><!DOCTYPE r [<!ENTITY x SYSTEM "file://__FILE__">]><r><name>&x;</name></r>' }, ...extra } });
    const xxe = await validateClaim(xml("/xml"), active);
    assert.equal(xxe.state, "proven", xxe.reason);
    assert.match(xxe.reason, /Arbitrary file read through POST \/xml: the request returns the content of \/etc\/passwd/);
    assert.match(xxe.evidence?.control ?? "", /a file that cannot exist/);
    assert.equal((await validateClaim(xml("/xml-safe"), active)).state, "unproven", "entities that are not resolved read nothing");
    assert.match((await validateClaim(xml("/xml"), env)).reason, /allowActiveTesting/);
    const viaList = await validateClaim(xml("/xml-store", { readUrl: "/list" }), active);
    assert.equal(viaList.state, "proven", viaList.reason);
    assert.match(viaList.reason, /served at \/list/);
    // The file's content now sits in the list: a second claim is proven by the copy its own request adds.
    const again = await validateClaim(xml("/xml-store", { readUrl: "/list" }), active);
    assert.equal(again.state, "proven", again.reason);
    // The same record served as JSON: the file's line ends are escaped inside the string.
    const viaJson = await validateClaim(xml("/xml-store", { readUrl: "/list.json" }), active);
    assert.equal(viaJson.state, "proven", viaJson.reason);
    // A record that shows the file whatever is asked: the control adds a copy too.
    assert.match((await validateClaim(xml("/xml-store-any", { readUrl: "/list" }), active)).reason, /already served/);
    assert.match((await validateClaim({ id: "l", class: "explore.lfi", source: "llm", detail: { request: { method: "POST", url: "/xml", body: "<r/>" } } }, active)).reason, /__FILE__/);
    const jump = await validateClaim({ id: "l", class: "explore.lfi", source: "llm", detail: { request: { method: "GET", url: "/jump?to=__FILE__" } } }, env);
    assert.equal(jump.state, "unproven", "the page a redirect leads to is not the request's answer");
    assert.match(jump.reason, /redirects are not followed/);
  } finally { srv.close(); rmSync(dir, { recursive: true, force: true }); }
});

// --- explore.jwt-none: server accepts an unsigned alg:none token ---
test("explore.jwt-none proves broken JWT verification, denies a server that rejects none", async () => {
  const b64=(o:unknown)=>Buffer.from(JSON.stringify(o)).toString("base64url");
  const validJwt=`${b64({alg:"HS256",typ:"JWT"})}.${b64({sub:"u1",role:"user"})}.sig`;
  const mkSrv=(acceptNone:boolean)=>createServer((req,res)=>{
    const auth=(req.headers.authorization??"").replace("Bearer ","");
    const parts=auth.split(".");
    if(parts.length<2){res.writeHead(401);res.end("no token");return;}
    let alg="";try{alg=JSON.parse(Buffer.from(parts[0]!,"base64url").toString()).alg;}catch{}
    if(alg==="none"){ if(!acceptNone){res.writeHead(401);res.end("none rejected");return;} }
    // The server does verify HS256 signatures (a corrupt one is rejected); the bug
    // is only that alg:none skips verification. So a garbage-signature control fails.
    else if(parts[2]!=="sig"){res.writeHead(401);res.end("bad signature");return;}
    res.writeHead(200);res.end("welcome "+(()=>{try{return JSON.parse(Buffer.from(parts[1]!,"base64url").toString()).sub;}catch{return"?";}})());
  });
  for(const [accept,expect] of [[true,"proven"],[false,"unproven"]] as const){
    const srv=mkSrv(accept); await new Promise<void>(r=>srv.listen(0,"127.0.0.1",r));
    const base=`http://127.0.0.1:${(srv.address() as AddressInfo).port}`;
    const dir=mkdtempSync(join(tmpdir(),"crenel-jwt-"));
    try{
      const env:ValidatorEnv={scope:new Scope({allowedHosts:["127.0.0.1"],allowPrivate:true,stagingUrl:base}),projectDir:dir,stagingUrl:base,checks:[],options:{}};
      const v=await validateClaim({id:"j",class:"explore.jwt-none",source:"llm",detail:{url:"/me",token:validJwt}},env);
      assert.equal(v.state,expect,`accept=${accept}: ${v.reason}`);
    } finally { srv.close(); rmSync(dir,{recursive:true,force:true}); }
  }
});

test("mass-assignment: a vulnerable update binds the privileged field (proven), a safe one stays a lead", async () => {
  for (const vulnerable of [true, false]) {
    // Per-actor state; GET reads it, PUT binds body fields (all when vulnerable, only `name` when safe).
    const state: Record<string, unknown> = { name: "a", role: "user" };
    const srv = createServer((req, res) => {
      const who = req.headers.authorization === "Bearer tok-a" ? "a" : null;
      const u = new URL(req.url!, "http://x");
      const json = (s: number, b: unknown) => { res.writeHead(s, { "content-type": "application/json" }); res.end(JSON.stringify(b)); };
      if (!who) return json(401, {});
      if (u.pathname !== "/profile") return json(404, {});
      if (req.method === "GET") return json(200, state);
      let chunks = ""; req.on("data", (c) => (chunks += c)); req.on("end", () => {
        let body: Record<string, unknown> = {}; try { body = JSON.parse(chunks || "{}"); } catch { /* ignore */ }
        if (vulnerable) Object.assign(state, body);
        else if (typeof body.name === "string") state.name = body.name; // whitelist: role is never bound
        json(200, state);
      });
      return undefined;
    });
    await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
    const base = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`;
    const dir = mkdtempSync(join(tmpdir(), "crenel-ma-"));
    try {
      const env: ValidatorEnv = {
        scope: new Scope({ allowedHosts: ["127.0.0.1"], allowPrivate: true, stagingUrl: base, allowActiveTesting: true }),
        projectDir: dir, stagingUrl: base, checks: [],
        options: { "authz-matrix": { accounts: { a: { token: "tok-a" } } } },
      };
      const v = await validateClaim(claim("explore.mass-assignment", { url: "/profile", field: "role", value: "admin", update: { name: "a2" }, as: "a" }), env);
      // Proven, and the field is put back as it was afterwards.
      if (vulnerable) { assert.equal(v.state, "proven", v.reason); assert.equal(v.ceiling, "medium"); assert.equal(state.role, "user"); assert.match(v.reason, /restored/); }
      else { assert.equal(v.state, "unproven", v.reason); assert.equal(state.role, "user"); }
    } finally { srv.close(); rmSync(dir, { recursive: true, force: true }); }
  }
});

test("mass-assignment: refuses to write off the staging origin, with a non-update method, or as anonymous", async () => {
  const dir = mkdtempSync(join(tmpdir(), "crenel-ma3-"));
  try {
    const env: ValidatorEnv = {
      scope: new Scope({ allowedHosts: ["127.0.0.1", "localhost"], allowPrivate: true, stagingUrl: "http://127.0.0.1:1", allowActiveTesting: true }),
      projectDir: dir, stagingUrl: "http://127.0.0.1:1", checks: [],
      options: { "authz-matrix": { accounts: { a: { token: "tok-a" } } } },
    };
    const cases: [Record<string, unknown>, RegExp][] = [
      [{ url: "http://localhost:1/profile", field: "role", value: "admin", as: "a" }, /stagingUrl/],
      [{ url: "/profile", readUrl: "http://localhost:1/me", field: "role", value: "admin", as: "a" }, /same origin/],
      [{ url: "/profile", field: "role", value: "admin", as: "a", method: "DELETE" }, /POST, PUT or PATCH/],
      [{ url: "/profile", field: "role", value: "admin" }, /configured account/],
    ];
    for (const [detail, re] of cases) {
      const v = await validateClaim(claim("explore.mass-assignment", detail), env);
      assert.equal(v.state, "unproven"); assert.match(v.reason, re);
    }
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test("mass-assignment: without active mode it refuses", async () => {
  const dir = mkdtempSync(join(tmpdir(), "crenel-ma2-"));
  try {
    const env: ValidatorEnv = {
      scope: new Scope({ allowedHosts: ["127.0.0.1"], allowPrivate: true, stagingUrl: "http://127.0.0.1:1" }),
      projectDir: dir, stagingUrl: "http://127.0.0.1:1", checks: [],
      options: { "authz-matrix": { accounts: { a: { token: "tok-a" } } } },
    };
    const v = await validateClaim(claim("explore.mass-assignment", { url: "/profile", field: "role", value: "admin", as: "a" }), env);
    assert.equal(v.state, "unproven");
    assert.match(v.reason, /active/i);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test("cors: a server reflecting any origin with credentials is proven; a fixed allowlist is not", async () => {
  for (const vulnerable of [true, false]) {
    const srv = createServer((req, res) => {
      const origin = req.headers.origin as string | undefined;
      const h: Record<string, string> = { "content-type": "application/json" };
      if (origin) {
        h["access-control-allow-origin"] = vulnerable ? origin : "https://trusted.app"; // reflect vs fixed
        h["access-control-allow-credentials"] = "true";
      }
      res.writeHead(200, h); res.end(JSON.stringify({ ok: true }));
    });
    await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
    const base = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`;
    const dir = mkdtempSync(join(tmpdir(), "crenel-cors-"));
    try {
      const env: ValidatorEnv = {
        scope: new Scope({ allowedHosts: ["127.0.0.1"], allowPrivate: true, stagingUrl: base }),
        projectDir: dir, stagingUrl: base, checks: [], options: {},
      };
      const v = await validateClaim(claim("explore.cors", { url: "/api" }), env);
      if (vulnerable) { assert.equal(v.state, "proven", v.reason); assert.equal(v.ceiling, "high"); }
      else assert.equal(v.state, "unproven", v.reason);
    } finally { srv.close(); rmSync(dir, { recursive: true, force: true }); }
  }
});

test("error-disclosure: a read that answers with its stack trace is proven; an error message, an echo, or a page that always prints one is not", async () => {
  const trace = `Traceback (most recent call last):\n  File "/srv/app/shop/views.py", line 32, in detail\n    item = Item.objects.get(sku=sku)\nshop.models.DoesNotExist: Item matching query does not exist.`;
  const srv = createServer((req, res) => {
    const u = new URL(req.url ?? "/", "http://x");
    const send = (status: number, body: string) => { res.writeHead(status, { "content-type": "application/json" }); res.end(body); };
    if (u.pathname === "/items/A1/" || u.pathname === "/") return send(200, JSON.stringify({ sku: "A1" }));
    if (u.pathname.startsWith("/items/")) return send(200, JSON.stringify(trace.split("\n")));          // the trace, served with HTTP 200
    if (u.pathname.startsWith("/orders/")) return send(500, JSON.stringify({ error: "Internal Server Error" })); // a message, no trace
    if (u.pathname === "/echo") return send(500, u.searchParams.get("q") ?? "");                                 // an echo
    if (u.pathname.startsWith("/docs/")) return send(200, `how to read a trace:\n${trace}`);                    // content
    if (u.pathname === "/kb/tracing") return send(200, `an article:\n${trace}`);                                // one page prints a trace
    if (u.pathname === "/kb/intro") return send(200, "an article");                                              // its sibling does not
    // A route that reads only capitals and digits, and one that reads only digits: anything else is not found
    // before the code runs. The known identifier answers, every other one of that shape fails with a trace.
    const isbn = /^\/books\/([A-Z0-9-]+)\/$/.exec(u.pathname);
    if (isbn) return isbn[1] === "978-93-80658-74-2" ? send(200, JSON.stringify({ title: "a book" })) : send(200, JSON.stringify(trace.split("\n")));
    // A route whose identifiers are capitals joined by an underscore, and by nothing else.
    const sku = /^\/skus\/([A-Z0-9]+_[A-Z0-9]+)$/.exec(u.pathname);
    if (sku) return sku[1] === "AB_12" ? send(200, JSON.stringify({ sku: "AB_12" })) : send(200, JSON.stringify(trace.split("\n")));
    const num = /^\/invoices\/([0-9]+)$/.exec(u.pathname);
    if (num) return num[1] === "12" ? send(200, JSON.stringify({ total: 3 })) : send(200, JSON.stringify(trace.split("\n")));
    if (u.pathname === "/search") return u.searchParams.get("q") === "ok" ? send(200, "[]") : send(200, trace);  // the query decides
    if (u.pathname === "/crash") return send(500, trace);
    // A form that fails on its body: the trace with one body, a normal answer with another.
    if (u.pathname === "/calc" && req.method === "POST") { let b = ""; req.on("data", (c) => (b += c)); req.on("end", () => (/eqn=\d/.test(b) ? send(200, "4") : send(200, trace))); return; }
    send(404, "{}");
  });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`;
  const dir = mkdtempSync(join(tmpdir(), "crenel-trace-"));
  try {
    const env: ValidatorEnv = { scope: new Scope({ allowedHosts: ["127.0.0.1"], allowPrivate: true, stagingUrl: base }), projectDir: dir, stagingUrl: base, checks: [], options: {} };
    const run = (detail: Record<string, unknown>) => validateClaim(claim("explore.error-disclosure", detail), env);
    const ok = await run({ url: "/items/zz/", control: "/items/A1/" });
    assert.equal(ok.state, "proven", ok.reason); assert.equal(ok.ceiling, "low");
    assert.equal((await run({ url: "/crash" })).state, "proven", "an error status needs no control on the same route");
    // A request with a body is a write: refused outside active mode, proven in it against a well-formed body.
    assert.match((await run({ url: "/calc", method: "POST", body: "eqn=(", controlBody: "eqn=2%2B2" })).reason, /allowActiveTesting/);
    const active: ValidatorEnv = { ...env, scope: new Scope({ allowedHosts: ["127.0.0.1"], allowPrivate: true, allowActiveTesting: true, stagingUrl: base }) };
    const post = await validateClaim(claim("explore.error-disclosure", { url: "/calc", method: "POST", body: "eqn=(", controlBody: "eqn=2%2B2" }), active);
    assert.equal(post.state, "proven", post.reason);
    assert.match(post.evidence?.control ?? "", /well-formed body/);
    assert.match((await validateClaim(claim("explore.error-disclosure", { url: "/calc", method: "POST", body: "eqn=(" }), active)).reason, /controlBody/, "a request with a body needs the same request with a body that works");
    assert.match((await run({ url: "/items/zz/" })).reason, /SAME route/, "HTTP 200 without a same-route control");
    assert.match((await run({ url: "/items/zz/", control: "/" })).reason, /SAME route/);
    assert.match((await run({ url: "/orders/zz/", control: "/orders/1/" })).reason, /no stack trace/);
    assert.match((await run({ url: `/echo?q=${encodeURIComponent(trace)}` })).reason, /echo/);
    assert.match((await run({ url: "/docs/a/", control: "/docs/b/" })).reason, /whatever is asked/);
    const pages = await run({ url: "/kb/tracing", control: "/kb/intro" });
    assert.equal(pages.state, "unproven");
    assert.match(pages.reason, /identifier of the validator's own \("crenelcr[0-9a-f]+"\), the route answers HTTP 404 without a trace/, "two pages, one of which shows a trace: the route does not fail on an id of the validator's own, and the refusal says so");
    // The identifier of the validator's own is written as the one that failed is: in capitals, or in digits.
    const caps = await run({ url: "/books/A/", control: "/books/978-93-80658-74-2/" });
    assert.equal(caps.state, "proven", caps.reason);
    // With punctuation: the route reads a hyphen, or only an underscore, and the identifier asked carries the same.
    const hyphen = await run({ url: "/books/A-B/", control: "/books/978-93-80658-74-2/" });
    assert.equal(hyphen.state, "proven", hyphen.reason);
    const under = await run({ url: "/skus/ZZ_99", control: "/skus/AB_12" });
    assert.equal(under.state, "proven", under.reason);
    const digits = await run({ url: "/invoices/999999", control: "/invoices/12" });
    assert.equal(digits.state, "proven", digits.reason);
    const q = await run({ url: "/search?q=%27", control: "/search?q=ok" });
    assert.equal(q.state, "proven", q.reason);
    assert.ok(ok.evidence?.sha256 && /HTTP 200/.test(ok.evidence.response ?? ""), "the proof keeps the status, an excerpt and the hash of the answer");
  } finally { srv.close(); rmSync(dir, { recursive: true, force: true }); }
});

test("throttle-bypass: a limiter that counts by X-Forwarded-For is proven; one that counts by the connection, or no limiter, is not", async () => {
  for (const mode of ["header", "socket", "none"] as const) {
    const hits = new Map<string, number>();
    let forwarded = 0, claimed = 0;
    const srv = createServer((req, res) => {
      const xff = req.headers["x-forwarded-for"] as string | undefined;
      if (xff) forwarded++;
      if (req.headers["x-real-ip"] === "198.51.100.8") claimed++;
      const key = mode === "header" ? xff ?? "socket" : "socket";
      const n = (hits.get(key) ?? 0) + 1; hits.set(key, n);
      if (mode !== "none" && n > 3) { res.writeHead(429, { "retry-after": "3600", "content-type": "application/json" }); return res.end(JSON.stringify({ detail: "throttled" })); }
      res.writeHead(200, { "content-type": "application/json" }); res.end(JSON.stringify({ ok: true }));
    });
    await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
    const base = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`;
    const dir = mkdtempSync(join(tmpdir(), "crenel-throttle-"));
    try {
      const env: ValidatorEnv = { scope: new Scope({ allowedHosts: ["127.0.0.1"], allowPrivate: true, allowActiveTesting: true, stagingUrl: base }), projectDir: dir, stagingUrl: base, checks: [], options: {} };
      // The model cannot send the address header itself: the one in the claim is dropped.
      const v = await validateClaim(claim("explore.throttle-bypass", { request: { method: "POST", url: "/lookup", headers: { "content-type": "application/json", "x-forwarded-for": "198.51.100.7", "x-real-ip": "198.51.100.8" }, body: "{\"ref\":\"1\"}" } }), env);
      if (mode === "header") { assert.equal(v.state, "proven", v.reason); assert.match(v.reason, /X-Forwarded-For/); assert.equal(v.ceiling, "medium"); assert.ok(forwarded <= 2, "only the validator's own spoofed requests carry the header"); assert.ok(v.evidence?.sha256, "the answered request's body is kept"); }
      else if (mode === "socket") { assert.equal(v.state, "unproven"); assert.match(v.reason, /does not trust it/); }
      else { assert.equal(v.state, "unproven"); assert.match(v.reason, /no limit was reached/); }
      assert.equal(claimed, 0, "an address header written in the claim is never sent");
      // A write is repeated only in active mode.
      const passive = await validateClaim(claim("explore.throttle-bypass", { request: { method: "POST", url: "/lookup" } }), { ...env, scope: new Scope({ allowedHosts: ["127.0.0.1"], allowPrivate: true, stagingUrl: base }) });
      assert.match(passive.reason, /allowActiveTesting/);
    } finally { srv.close(); rmSync(dir, { recursive: true, force: true }); }
  }
});

test("redirect: a route that redirects to the ?next= value is proven; one that ignores it is not", async () => {
  for (const vulnerable of [true, false]) {
    const srv = createServer((req, res) => {
      const next = new URL(req.url!, "http://x").searchParams.get("next") ?? "";
      // vulnerable: send the browser wherever ?next points. fixed: always home.
      res.writeHead(302, { location: vulnerable && next ? next : "/dashboard" });
      res.end();
    });
    await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
    const base = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`;
    const dir = mkdtempSync(join(tmpdir(), "crenel-redir-"));
    try {
      const env: ValidatorEnv = {
        scope: new Scope({ allowedHosts: ["127.0.0.1"], allowPrivate: true, stagingUrl: base }),
        projectDir: dir, stagingUrl: base, checks: [], options: {},
      };
      const v = await validateClaim(claim("explore.redirect", { url: "/login", param: "next" }), env);
      if (vulnerable) { assert.equal(v.state, "proven", v.reason); assert.equal(v.ceiling, "medium"); }
      else assert.equal(v.state, "unproven", v.reason);
    } finally { srv.close(); rmSync(dir, { recursive: true, force: true }); }
  }
});

test("redirect: a route that writes the scheme itself is proven with a bare host; a relative redirect is not", async () => {
  for (const mode of ["scheme", "relative"]) {
    const srv = createServer((req, res) => {
      const to = decodeURIComponent(new URL(req.url!, "http://x").pathname.replace(/^\/out\//, ""));
      // scheme: "http://" + value, so a full URL comes out mangled and a bare host goes through. relative: a path on this site.
      res.writeHead(302, { location: mode === "scheme" ? `http://${to}` : `/pages/${to}` });
      res.end();
    });
    await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
    const base = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`;
    const dir = mkdtempSync(join(tmpdir(), "crenel-redir-"));
    try {
      const env: ValidatorEnv = { scope: new Scope({ allowedHosts: ["127.0.0.1"], allowPrivate: true, stagingUrl: base }), projectDir: dir, stagingUrl: base, checks: [], options: {} };
      const v = await validateClaim(claim("explore.redirect", { url: "/out/__INJECT__" }), env);
      if (mode === "scheme") assert.equal(v.state, "proven", v.reason);
      else assert.equal(v.state, "unproven", v.reason);
    } finally { srv.close(); rmSync(dir, { recursive: true, force: true }); }
  }
});

test("redirect: the bare-host form is also tried when the redirect is a meta-refresh", async () => {
  const srv = createServer((req, res) => {
    const to = new URL(req.url!, "http://x").searchParams.get("to") ?? "";
    res.writeHead(200, { "content-type": "text/html" }); res.end(`<meta http-equiv="refresh" content="0; url=http://${to.replace(/[<>"]/g, "")}">`);
  });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`;
  const dir = mkdtempSync(join(tmpdir(), "crenel-redir-"));
  try {
    const env: ValidatorEnv = { scope: new Scope({ allowedHosts: ["127.0.0.1"], allowPrivate: true, stagingUrl: base }), projectDir: dir, stagingUrl: base, checks: [], options: {} };
    const v = await validateClaim(claim("explore.redirect", { url: "/leave", param: "to" }), env);
    assert.equal(v.state, "proven", v.reason);
  } finally { srv.close(); rmSync(dir, { recursive: true, force: true }); }
});

test("injection: a login that lets one request through is not an SQL bypass", async () => {
  // The second request of the run is accepted, whatever it carries: a lockout that lifts, a one-time grace.
  let n = 0;
  const srv = createServer((_req, res) => {
    n++;
    if (n === 2) { res.writeHead(200, { "content-type": "application/json" }); res.end('{"session":"s-1","welcome":"back"}'); return; }
    res.writeHead(401, { "content-type": "application/json" }); res.end('{"message":"wrong credentials"}');
  });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`;
  const dir = mkdtempSync(join(tmpdir(), "crenel-bypass-"));
  try {
    const env: ValidatorEnv = { scope: new Scope({ allowedHosts: ["127.0.0.1"], allowPrivate: true, stagingUrl: base }), projectDir: dir, stagingUrl: base, checks: [], options: {} };
    const v = await validateClaim(claim("explore.injection", { url: "/login", param: "user", value: "x" }), env);
    assert.equal(v.state, "unproven", v.reason);
  } finally { srv.close(); rmSync(dir, { recursive: true, force: true }); }
});

test("injection: a rate limiter that sets in between two probes is not a boolean differential", async () => {
  // The route ignores its parameter. limit: from the Nth request on, HTTP 429. flip: the answer changes once, mid-run, with HTTP 200.
  for (const mode of ["limit", "flip"]) {
    for (const after of [1, 2, 3, 4, 5, 8]) {
      let n = 0;
      const srv = createServer((_req, res) => {
        n++;
        if (n > after && mode === "limit") { res.writeHead(429, { "content-type": "application/json" }); res.end('{"error":"too many requests"}'); return; }
        res.writeHead(200, { "content-type": "application/json" }); res.end(n > after ? '{"data":{"item":"maintenance"}}' : '{"data":{"item":null}}');
      });
      await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
      const base = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`;
      const dir = mkdtempSync(join(tmpdir(), "crenel-limit-"));
      try {
        const env: ValidatorEnv = { scope: new Scope({ allowedHosts: ["127.0.0.1"], allowPrivate: true, stagingUrl: base }), projectDir: dir, stagingUrl: base, checks: [], options: {} };
        const v = await validateClaim(claim("explore.injection", { url: "/item", param: "q", value: "x" }), env);
        assert.equal(v.state, "unproven", `${mode} after ${after}: ${v.reason}`);
        if (mode === "limit") { assert.match(v.reason, /rate limiter answered \(HTTP 429\)/); assert.equal(n, after + 1, "the probes stop at the limiter's first answer"); }
      } finally { srv.close(); rmSync(dir, { recursive: true, force: true }); }
    }
  }
});

test("injection: markup reflected in an attribute is proven only when the quote gets through, and never under a policy that forbids inline script", async () => {
  const srv = createServer((req, res) => {
    const u = new URL(req.url!, "http://x"), q = u.searchParams.get("q") ?? "";
    const html = (b: string, h: Record<string, string> = {}) => { res.writeHead(200, { "content-type": "text/html", ...h }); res.end(b); };
    // The value goes back into the field as it came.
    if (u.pathname === "/field") return html(`<form><input name="q" value="${q}"></form>`);
    // The quotes are escaped, the brackets are not: the value never leaves the attribute.
    if (u.pathname === "/field-quoted") return html(`<form><input name="q" value="${q.replace(/"/g, "&quot;")}"></form>`);
    // Reflected in the page's text, under a policy that runs no inline script; and under one that does.
    if (u.pathname === "/policy") return html(`<p>${q}</p>`, { "content-security-policy": "script-src 'self'" });
    if (u.pathname === "/policy-inline") return html(`<p>${q}</p>`, { "content-security-policy": "script-src 'self' 'unsafe-inline'" });
    // Two policies, sent as two headers: the second runs no inline script.
    if (u.pathname === "/two-policies") { res.writeHead(200, [["content-type", "text/html"], ["content-security-policy", "script-src 'self' 'unsafe-inline'"], ["content-security-policy", "default-src 'self'"]]); res.end(`<p>${q}</p>`); return; }
    // The value goes into a script's string as it came; the same with the slash of a closing tag escaped; and into a comment.
    if (u.pathname === "/in-script") return html(`<script>var q = "${q}";</script><p>ok</p>`);
    if (u.pathname === "/in-script-escaped") return html(`<script>var q = "${q.replace(/<\//g, "<\\/")}";</script><p>ok</p>`);
    if (u.pathname === "/in-comment") return html(`<p>ok</p><!-- q: ${q} -->`);
    res.writeHead(404); res.end();
  });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`;
  const dir = mkdtempSync(join(tmpdir(), "crenel-attr-"));
  try {
    const env: ValidatorEnv = { scope: new Scope({ allowedHosts: ["127.0.0.1"], allowPrivate: true, stagingUrl: base }), projectDir: dir, stagingUrl: base, checks: [], options: {} };
    const at = (path: string) => validateClaim(claim("explore.injection", { url: `${path}?q=1`, param: "q" }), env);
    const field = await at("/field");
    assert.equal(field.state, "proven", field.reason);
    assert.match(field.reason, /closes the double-quoted attribute/);
    const quoted = await at("/field-quoted");
    assert.equal(quoted.state, "unproven", quoted.reason);
    assert.match(quoted.reason, /inside an attribute value/);
    const policy = await at("/policy");
    assert.equal(policy.state, "unproven", policy.reason);
    assert.match(policy.reason, /Content-Security-Policy forbids inline script/);
    assert.equal((await at("/policy-inline")).state, "proven");
    const two = await at("/two-policies");
    assert.equal(two.state, "unproven", two.reason);
    assert.match(two.reason, /Content-Security-Policy forbids inline script/);
    const script = await at("/in-script");
    assert.equal(script.state, "proven", script.reason);
    assert.match(script.reason, /closes the script element/);
    const escaped = await at("/in-script-escaped");
    assert.equal(escaped.state, "unproven", escaped.reason);
    assert.match(escaped.reason, /inside the text of a script element/);
    const comment = await at("/in-comment");
    assert.equal(comment.state, "proven", comment.reason);
    assert.match(comment.reason, /closes the HTML comment/);
  } finally { srv.close(); rmSync(dir, { recursive: true, force: true }); }
});

test("injection: a claim that names its family sends that family's probes only, and proves no more than without it", async () => {
  let n = 0;
  const srv = createServer((req, res) => {
    n++;
    const u = new URL(req.url!, "http://x"), v = u.searchParams.get("q") ?? "";
    if (u.pathname === "/gone") { res.writeHead(404, { "content-type": "text/html" }); return res.end(`<p>no route ${req.url!.replace(/</g, "&lt;")}</p>`); }
    res.writeHead(200, { "content-type": "text/html" });
    // One page prints the value as markup, the other escapes it.
    res.end(u.pathname === "/hello" ? `<p>hello ${v}</p>` : `<p>hello ${v.replace(/&/g, "&amp;").replace(/</g, "&lt;")}</p>`);
  });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`;
  const dir = mkdtempSync(join(tmpdir(), "crenel-kind-"));
  try {
    const env: ValidatorEnv = { scope: new Scope({ allowedHosts: ["127.0.0.1"], allowPrivate: true, stagingUrl: base }), projectDir: dir, stagingUrl: base, checks: [], options: {} };
    const all = await validateClaim(claim("explore.injection", { url: "/hello?q=1", param: "q" }), env);
    const sweep = n; n = 0;
    assert.equal(all.state, "proven", all.reason);
    const xss = await validateClaim(claim("explore.injection", { url: "/hello?q=1", param: "q", kind: "xss" }), env);
    assert.equal(xss.state, "proven", xss.reason);
    assert.equal(xss.reason, all.reason, "the same proof, from the same oracle");
    assert.ok(n <= INJECTION_KIND_COST.xss && n * 5 < sweep, `${n} requests with the family named, ${sweep} without`);
    const wrong = await validateClaim(claim("explore.injection", { url: "/hello?q=1", param: "q", kind: "template" }), env);
    assert.equal(wrong.state, "unproven");
    assert.match(wrong.reason, /Only the template probes were sent/);
    assert.match((await validateClaim(claim("explore.injection", { url: "/gone?q=1", param: "q", kind: "xss" }), env)).reason, /^every probe was answered HTTP 404 at \/gone/);
    for (const kind of INJECTION_KINDS) assert.equal((await validateClaim(claim("explore.injection", { url: "/safe?q=1", param: "q", kind }), env)).state, "unproven", kind);
  } finally { srv.close(); rmSync(dir, { recursive: true, force: true }); }
});

test("injection: a page that issues a new form token at every response is compared without it", async () => {
  const rows = ["1 espresso", "2 mocha", "3 latte"];
  let n = 0;
  const srv = createServer((req, res) => {
    const u = new URL(req.url!, "http://x"), v = u.searchParams.get("q") ?? "";
    const page = (list: string[]) => { res.writeHead(200, { "content-type": "text/html" }); res.end(`<form><input type="hidden" name="_tok" value="t${(++n * 7919).toString(36)}k${n}"><input name="q"></form><ul>${list.map((r) => `<li>${r}</li>`).join("")}</ul>`); };
    const m = /^([^']*)' (OR|AND) '(\w)'='(\w)$/.exec(v);
    // WHERE id = '<v>', and the same value looked up as a value.
    if (u.pathname === "/search" && m) return page(rows.filter((r) => (m[2] === "OR" ? r.startsWith(`${m[1]} `) || m[3] === m[4] : r.startsWith(`${m[1]} `) && m[3] === m[4])));
    if (u.pathname === "/search" || u.pathname === "/lookup") return page(/'/.test(v) && u.pathname === "/search" ? [] : rows.filter((r) => r.startsWith(`${v} `)));
    // The value lands in an expression of the server's language: id == '<v>'.
    if (u.pathname === "/where") { try { return page(rows.filter((r) => runInNewContext(`id == '${v}'`, { id: r.split(" ")[0] }) === true)); } catch { return page([]); } }
    res.writeHead(404); res.end();
  });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`;
  const dir = mkdtempSync(join(tmpdir(), "crenel-still-"));
  try {
    const env: ValidatorEnv = { scope: new Scope({ allowedHosts: ["127.0.0.1"], allowPrivate: true, stagingUrl: base }), projectDir: dir, stagingUrl: base, checks: [], options: {} };
    const v = await validateClaim(claim("explore.injection", { url: "/search?q=1", param: "q" }), env);
    assert.equal(v.state, "proven", v.reason);
    assert.match(v.reason, /^SQL injection in q/);
    const s = await validateClaim(claim("explore.injection", { url: "/lookup?q=1", param: "q" }), env);
    assert.equal(s.state, "unproven", s.reason);
    // The mask is learned before whichever family compares answers, not by the SQL probes only.
    const w = await validateClaim(claim("explore.injection", { url: "/where?q=1", param: "q", kind: "code" }), env);
    assert.equal(w.state, "proven", w.reason);
    assert.match(w.reason, /^Injection into a server-side expression in q/);
  } finally { srv.close(); rmSync(dir, { recursive: true, force: true }); }
});

test("injection: a login bypass that opens a page carrying a fresh session identifier is proven, a filter on the words is not", async () => {
  let n = 0;
  const sent: string[] = [];
  const srv = createServer((req, res) => {
    const u = new URL(req.url!, "http://x");
    let raw = "";
    req.on("data", (c) => (raw += c)).on("end", () => {
      const html = (code: number, b: string) => { res.writeHead(code, { "content-type": "text/html" }); res.end(b); };
      const to = (loc: string) => { res.writeHead(302, { location: loc }); res.end(); };
      const sid = () => `${(++n * 104729).toString(36)}Z${n}`;
      const home = /^\/home;sid=(\w+)$/.exec(u.pathname);
      // The member's page writes the session identifier into its own links, a new one at every login.
      if (home) return html(200, `<h1>Welcome back</h1><a href="/profile;sid=${home[1]}">Profile</a> <a href="/orders;sid=${home[1]}">Orders</a> <a href="/logout;sid=${home[1]}">Log out</a>`);
      if (u.pathname === "/signin" && req.method === "GET") return html(200, `<p>Unknown user or wrong password.</p><form method="post"><input name="user"><input name="pass" type="password"></form>`);
      if (u.pathname === "/blocked") return html(200, `<h1>Request blocked</h1><p>Incident ${u.searchParams.get("id")}</p>`);
      const v = new URLSearchParams(raw).get("user") ?? "";
      if (req.method === "POST") sent.push(`${u.pathname} ${v}`);
      const m = /^([^']*)' (OR|AND) '(\w)'='(\w)$/.exec(v);
      // WHERE user = '<v>' AND pass = '…': a condition that holds opens the first account's session.
      if (u.pathname === "/login" && req.method === "POST") return to(m && m[2] === "OR" && m[3] === m[4] ? `/home;sid=${sid()}` : "/signin");
      // The value is compared as a value, behind a rule on the words of a tautology that answers with a page of its own.
      if (u.pathname === "/guarded" && req.method === "POST") return to(/ OR '(\w)'='\1/.test(v) ? `/blocked?id=${sid()}` : "/signin");
      // An API login that refuses with a status, behind the same rule, which answers 200.
      if (u.pathname === "/api/guarded" && req.method === "POST") return / OR '(\w)'='\1/.test(v) ? html(200, `<h1>Request held for review</h1><p>Incident ${sid()}</p>`) : html(401, "bad credentials");
      // The same refusal, where a condition that holds returns the session.
      if (u.pathname === "/api/login" && req.method === "POST") return m && m[2] === "OR" && m[3] === m[4] ? html(200, `{"session":"${sid()}"}`) : html(401, "bad credentials");
      // The same login, where the condition is numeric: this form has no closer to take away.
      if (u.pathname === "/numeric" && req.method === "POST") return to(/^\w+ OR (\d)=\1$/.test(v) ? `/home;sid=${sid()}` : "/signin");
      html(404, "");
    });
  });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`;
  const dir = mkdtempSync(join(tmpdir(), "crenel-sid-"));
  try {
    const env: ValidatorEnv = { scope: new Scope({ allowedHosts: ["127.0.0.1"], allowPrivate: true, allowActiveTesting: true, stagingUrl: base }), projectDir: dir, stagingUrl: base, checks: [], options: {} };
    const at = (path: string) => validateClaim(claim("explore.injection", { url: path, param: "user", where: "body", method: "POST", body: "pass=x", value: "nobody", kind: "sql" }), env);
    const v = await at("/login");
    assert.equal(v.state, "proven", v.reason);
    assert.match(v.reason, /^SQL injection in user at \/login: two differently written TRUE conditions/);
    assert.match(v.reason, /changes by itself in \d place/);
    // Proven on the first form that fits: the plain value twice, TRUE, FALSE, TRUE written another way, TRUE twice
    // more (where its page changes, then that it holds), and the words without their quote.
    assert.ok(sent.filter((x) => x.startsWith("/login ")).length <= 9, sent.filter((x) => x.startsWith("/login ")).join(" | "));
    assert.ok(sent.includes("/login nobody OR '1'='1"), "the words without the closing quote were sent as a control");
    const g = await at("/guarded");
    assert.equal(g.state, "unproven", g.reason);
    assert.match(g.reason, /a filter on the words/);
    const api = await at("/api/login");
    assert.equal(api.state, "proven", api.reason);
    assert.match(api.reason, /auth\/filter bypass/);
    const held = await at("/api/guarded");
    assert.equal(held.state, "unproven", held.reason);
    assert.match(held.reason, /accepted too: a filter on the words/);
    const num = await at("/numeric");
    assert.equal(num.state, "unproven", num.reason);
    assert.match(num.reason, /no closer to take away/);
  } finally { srv.close(); rmSync(dir, { recursive: true, force: true }); }
});

test("a write behind a form's anti-forgery token is replayed with the token its page carries", async () => {
  const TOK = "q7Lm2ZxP9sVbN4tR8wYk1AcE";
  let refused = 0;
  const srv = createServer((req, res) => {
    const u = new URL(req.url!, "http://x");
    let raw = "";
    req.on("data", (c) => (raw += c)).on("end", () => {
      const body = new URLSearchParams(raw);
      const send = (code: number, b: string) => { res.writeHead(code, { "content-type": "text/html" }); res.end(b); };
      if (u.pathname !== "/guestbook") return send(404, "");
      if (req.method === "GET") return send(200, `<form method="post"><input type="hidden" name="_tok" value="${TOK}"><input name="q"></form>`);
      if (body.get("_tok") !== TOK) { refused++; return send(403, "forgery check failed"); }
      send(200, `<p>${body.get("q") ?? ""}</p>`);
    });
  });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`;
  const dir = mkdtempSync(join(tmpdir(), "crenel-form-"));
  try {
    const env: ValidatorEnv = { scope: new Scope({ allowedHosts: ["127.0.0.1"], allowPrivate: true, allowActiveTesting: true, stagingUrl: base }), projectDir: dir, stagingUrl: base, checks: [], options: {} };
    const v = await validateClaim(claim("explore.injection", { url: "/guestbook", param: "q", where: "body", method: "POST" }), env);
    assert.equal(v.state, "proven", v.reason);
    assert.match(v.reason, /Reflected XSS in q/);
    assert.equal(refused, 1, "the token is learned on the first refusal and sent with every probe after it");
  } finally { srv.close(); rmSync(dir, { recursive: true, force: true }); }
});

test("injection: a value handed to the language's evaluator is proven by a shell arithmetic it returns, a calculator is not", async () => {
  // What a POSIX shell prints for "echo <text>$((a*b))", whatever shell the machine running the tests has.
  const shell = (cmd: string) => cmd.replace(/^echo /, "").replace(/\$\(\((\d+)\*(\d+)\)\)/g, (_m, a: string, b: string) => String(Number(a) * Number(b))) + "\n";
  const srv = createServer((req, res) => {
    const u = new URL(req.url!, "http://x"), v = u.searchParams.get("expr") ?? "";
    const send = (code: number, b: string) => { res.writeHead(code, { "content-type": "text/plain" }); res.end(b); };
    // eval() with what a script of the runtime sees.
    if (u.pathname === "/calc") { try { return send(200, `= ${String(runInNewContext(v, { require: (m: string) => (m === "child_process" ? { execSync: shell } : {}) }))}`); } catch { return send(500, "error"); } }
    // The same without anything of the runtime: it computes, loads nothing.
    if (u.pathname === "/calc-safe") { try { return send(200, `= ${String(runInNewContext(v, {}))}`); } catch { return send(500, "error"); } }
    // And a page that only prints the value back.
    if (u.pathname === "/calc-echo") return send(200, `= ${v}`);
    send(404, "");
  });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`;
  const dir = mkdtempSync(join(tmpdir(), "crenel-code-"));
  try {
    const env: ValidatorEnv = { scope: new Scope({ allowedHosts: ["127.0.0.1"], allowPrivate: true, stagingUrl: base }), projectDir: dir, stagingUrl: base, checks: [], options: {} };
    const v = await validateClaim(claim("explore.injection", { url: "/calc?expr=1%2B1", param: "expr", value: "1+1" }), env);
    assert.equal(v.state, "proven", v.reason);
    assert.match(v.reason, /^Code injection in expr.*evaluated as JavaScript code/);
    for (const safe of ["/calc-safe?expr=1%2B1", "/calc-echo?expr=1%2B1"]) {
      const s = await validateClaim(claim("explore.injection", { url: safe, param: "expr", value: "1+1" }), env);
      assert.doesNotMatch(s.reason, /^Code injection|^OS command/, `${safe}: ${s.reason}`);
    }
  } finally { srv.close(); rmSync(dir, { recursive: true, force: true }); }
});

test("injection: a search page that prints the value back is compared without that echo, unless the echo is cut for one answer", async () => {
  const rows = ["1 espresso", "2 mocha", "3 latte"];
  const esc = (s: string) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/"/g, "&quot;").replace(/'/g, "&#39;");
  const srv = createServer((req, res) => {
    const u = new URL(req.url!, "http://x"), v = u.searchParams.get("q") ?? "";
    const page = (list: string[], shown: string) => { res.writeHead(200, { "content-type": "text/html" }); res.end(`<form><input name="q" value="${esc(shown)}"></form><ul>${list.map((r) => `<li>${r}</li>`).join("")}</ul>`); };
    // WHERE id = '<v>': the condition is evaluated, and the box keeps what was typed.
    if (u.pathname === "/search") {
      const m = /^([^']*)' (OR|AND) '(\w)'='(\w)$/.exec(v);
      if (!m) return page(/'/.test(v) ? [] : rows.filter((r) => r.startsWith(`${v} `)), v);
      const cond = m[3] === m[4];
      return page(rows.filter((r) => (m[2] === "OR" ? r.startsWith(`${m[1]} `) || cond : r.startsWith(`${m[1]} `) && cond)), v);
    }
    // The value is looked up as a value. One page keeps it whole, the other keeps its first twelve characters:
    // the two TRUE forms fit, the FALSE one is cut.
    if (u.pathname === "/lookup") return page(rows.filter((r) => r.startsWith(`${v} `)), v);
    if (u.pathname === "/lookup-cut") return page(rows.filter((r) => r.startsWith(`${v} `)), v.slice(0, 12));
    // And one that says how long the value is: the two TRUE forms are as long as each other, FALSE is longer.
    if (u.pathname === "/lookup-count") return page([`${v.length} characters`], v);
    res.writeHead(404); res.end();
  });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`;
  const dir = mkdtempSync(join(tmpdir(), "crenel-echo-"));
  try {
    const env: ValidatorEnv = { scope: new Scope({ allowedHosts: ["127.0.0.1"], allowPrivate: true, stagingUrl: base }), projectDir: dir, stagingUrl: base, checks: [], options: {} };
    const v = await validateClaim(claim("explore.injection", { url: "/search?q=1", param: "q" }), env);
    assert.equal(v.state, "proven", v.reason);
    assert.match(v.reason, /^SQL injection in q/);
    for (const safe of ["/lookup?q=1", "/lookup-cut?q=1", "/lookup-count?q=1"]) {
      const s = await validateClaim(claim("explore.injection", { url: safe, param: "q" }), env);
      assert.doesNotMatch(s.reason, /SQL injection|Injection into a query/, `${safe}: ${s.reason}`);
    }
  } finally { srv.close(); rmSync(dir, { recursive: true, force: true }); }
});

test("injection: a query language with case-sensitive operators is proven by its lowercase conditions, and not called SQL", async () => {
  const srv = createServer((req, res) => {
    const u = new URL(req.url!, "http://x"), v = u.searchParams.get("id") ?? "";
    const send = (code: number, b: string) => { res.writeHead(code, { "content-type": "application/xml" }); res.end(b); };
    const all = "<release>1.0</release><release>1.1</release><store><code>S-1</code></store>";
    // //release[@id='<v>']: an XPath engine reads "or" and "and", and fails on "OR" and "AND".
    if (u.pathname === "/release") {
      const m = /^([^']*)'(.*)$/s.exec(v);
      if (!m) return send(200, v === "1.0" ? "<release>1.0</release>" : "");
      if (/\b(OR|AND)\b|--/.test(m[2]!)) return send(500, "Error processing request");
      const c = /^ (or|and) '(\w+)'='(\w+)$/.exec(m[2]!);
      if (!c) return send(500, "Error processing request");
      const hit = m[1] === "1.0", cond = c[2] === c[3];
      return send(200, (c[1] === "or" ? hit || cond : hit && cond) ? (c[1] === "or" && cond ? all : "<release>1.0</release>") : "");
    }
    // The value is looked up as a value; and a page that echoes it back.
    if (u.pathname === "/lookup") return send(200, v === "1.0" ? "<release>1.0</release>" : "");
    if (u.pathname === "/echo") return send(200, `<p>no release ${v.replace(/</g, "&lt;")}</p>`);
    send(404, "");
  });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`;
  const dir = mkdtempSync(join(tmpdir(), "crenel-xp-"));
  try {
    const env: ValidatorEnv = { scope: new Scope({ allowedHosts: ["127.0.0.1"], allowPrivate: true, stagingUrl: base }), projectDir: dir, stagingUrl: base, checks: [], options: {} };
    const v = await validateClaim(claim("explore.injection", { url: "/release?id=1", param: "id" }), env);
    assert.equal(v.state, "proven", v.reason);
    assert.match(v.reason, /Injection into a query in id.*lowercase operators only/);
    assert.doesNotMatch(v.reason, /^SQL injection/);
    assert.equal((await validateClaim(claim("explore.injection", { url: "/lookup?id=1", param: "id" }), env)).state, "unproven");
    assert.equal((await validateClaim(claim("explore.injection", { url: "/echo?id=1", param: "id" }), env)).state, "unproven");
  } finally { srv.close(); rmSync(dir, { recursive: true, force: true }); }
});

test("injection: a value evaluated as a server-side expression is proven by TRUE written twice and FALSE, a literal comparison is not", async () => {
  const rows = [{ owner: "ana", stocks: 10 }, { owner: "bob", stocks: 40 }, { owner: "cy", stocks: 70 }];
  let turn = 0;
  const srv = createServer((req, res) => {
    const u = new URL(req.url!, "http://x"), t = u.searchParams.get("threshold") ?? "0";
    // Like a store read without a sort, the rows come in another order at each request.
    const page = (list: typeof rows) => { turn++; res.writeHead(200, { "content-type": "text/html" }); res.end(`<ul>\n${list.map((_, i) => list[(i + turn) % list.length]!).map((r) => `<li>${r.owner} ${r.stocks}</li>`).join("\n")}\n</ul>`); };
    // The value is pasted into the condition the store evaluates for each row.
    if (u.pathname === "/where") { try { return page(rows.filter((r) => runInNewContext(`owner == 'ana' && stocks > '${t}'`, { owner: r.owner, stocks: r.stocks }))); } catch { res.writeHead(500); return res.end("error"); } }
    // The value is compared as a value; and a page that echoes it back.
    if (u.pathname === "/literal") return page(rows.filter((r) => r.owner === "ana" && r.stocks > Number(t)));
    if (u.pathname === "/echo") { res.writeHead(200, { "content-type": "text/plain" }); return res.end(`no result for ${t}`); }
    res.writeHead(404); res.end();
  });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`;
  const dir = mkdtempSync(join(tmpdir(), "crenel-expr-"));
  try {
    const env: ValidatorEnv = { scope: new Scope({ allowedHosts: ["127.0.0.1"], allowPrivate: true, stagingUrl: base }), projectDir: dir, stagingUrl: base, checks: [], options: {} };
    const v = await validateClaim(claim("explore.injection", { url: "/where?threshold=1", param: "threshold" }), env);
    assert.equal(v.state, "proven", v.reason);
    assert.match(v.reason, /server-side expression/);
    assert.doesNotMatch(v.reason, /SQL injection/);
    assert.equal((await validateClaim(claim("explore.injection", { url: "/literal?threshold=1", param: "threshold" }), env)).state, "unproven");
    assert.equal((await validateClaim(claim("explore.injection", { url: "/echo?threshold=1", param: "threshold" }), env)).state, "unproven", "an echoed value differs between the two TRUE forms");
  } finally { srv.close(); rmSync(dir, { recursive: true, force: true }); }
});

test("redirect: the redirect that follows a sign-in is proven by replaying the account's own login", async () => {
  // POST /sessions (form). "open": the right password redirects to the "url" field. "fixed": always to /home.
  // "any": the form redirects to "url" whatever the password (the login adds nothing to it).
  const prev = { pw: process.env.CRENEL_T_REDIR_PW, bad: process.env.CRENEL_T_REDIR_BAD };
  process.env.CRENEL_T_REDIR_PW = "s3cret-of-a"; process.env.CRENEL_T_REDIR_BAD = "not-the-password";
  try {
    for (const mode of ["open", "fixed", "any"] as const) {
      let seen = "";
      const srv = createServer((req, res) => {
        if (req.url !== "/sessions" || req.method !== "POST") { res.writeHead(404); return res.end(); }
        let c = ""; req.on("data", (d) => (c += d)); req.on("end", () => {
          const f = new URLSearchParams(c); seen = c;
          const ok = f.get("email") === "a@x.io" && f.get("password") === "s3cret-of-a";
          if (!ok && mode !== "any") { res.writeHead(200, { "content-type": "text/html" }); return res.end("Incorrect Password!"); }
          res.writeHead(302, { location: mode !== "fixed" && f.get("url") ? f.get("url")! : "/home", ...(ok ? { "set-cookie": "sid=1; Path=/" } : {}) }); res.end();
        });
      });
      await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
      const base = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`;
      const dir = mkdtempSync(join(tmpdir(), "crenel-redir-login-"));
      try {
        const login = { url: "/sessions", username: "a@x.io", passwordEnv: "CRENEL_T_REDIR_PW", usernameField: "email", passwordField: "password", format: "form" };
        const mk = (active: boolean, l: Record<string, unknown> = login): ValidatorEnv => ({ scope: new Scope({ allowedHosts: ["127.0.0.1"], allowPrivate: true, stagingUrl: base, allowActiveTesting: active }), projectDir: dir, stagingUrl: base, checks: [], options: { "authz-matrix": { accounts: { a: { cookie: "sid=1", login: l } } } } });
        const d = { url: "/sessions", param: "url", as: "a", method: "POST" };
        const v = await validateClaim(claim("explore.redirect", d), mk(true));
        assert.equal(v.state, mode === "fixed" ? "unproven" : "proven", v.reason);
        if (mode === "open") { assert.match(v.reason, /after sign-in \(a wrong password is not redirected there\)/); assert.match(v.evidence?.request ?? "", /account A's own login/); }
        if (mode === "any") assert.match(v.reason, /whatever the password/);
        assert.doesNotMatch(JSON.stringify(v), /s3cret-of-a/, "the password is in no part of the verdict");
        assert.match(seen, /url=/, "the parameter went as a field of the login form");
        // Refusals that send nothing more than they must.
        assert.match((await validateClaim(claim("explore.redirect", d), mk(false))).reason, /allowActiveTesting/);
        assert.match((await validateClaim(claim("explore.redirect", { ...d, url: "/profile" }), mk(true))).reason, /only as the declared login/);
        assert.match((await validateClaim(claim("explore.redirect", { ...d, as: undefined }), mk(true))).reason, /only as the declared login/);
        assert.match((await validateClaim(claim("explore.redirect", { ...d, param: "password" }), mk(true))).reason, /credential field/);
        assert.match((await validateClaim(claim("explore.redirect", d), mk(true, { ...login, extra: { url: "/home" } }))).reason, /already sends/);
        // A login that fails redirects nowhere: nothing is proven from a wrong password.
        if (mode === "open") assert.equal((await validateClaim(claim("explore.redirect", d), mk(true, { ...login, passwordEnv: "CRENEL_T_REDIR_BAD" }))).state, "unproven");
      } finally { srv.close(); rmSync(dir, { recursive: true, force: true }); }
    }
  } finally {
    for (const [k, v] of [["CRENEL_T_REDIR_PW", prev.pw], ["CRENEL_T_REDIR_BAD", prev.bad]] as const) { if (v === undefined) delete process.env[k]; else process.env[k] = v; }
  }
});

test("redirect: a route behind a login is read as the account that reaches it", async () => {
  const srv = createServer((req, res) => {
    const next = new URL(req.url!, "http://x").searchParams.get("to") ?? "";
    // Without the session every request goes to the login page, whatever the parameter says.
    res.writeHead(302, { location: req.headers.authorization === "Bearer tok-a" && next ? next : "/login" });
    res.end();
  });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`;
  const dir = mkdtempSync(join(tmpdir(), "crenel-redir-"));
  try {
    const env: ValidatorEnv = { scope: new Scope({ allowedHosts: ["127.0.0.1"], allowPrivate: true, stagingUrl: base }), projectDir: dir, stagingUrl: base, checks: [], options: { "authz-matrix": { accounts: { a: { token: "tok-a" } } } } };
    assert.equal((await validateClaim(claim("explore.redirect", { url: "/go", param: "to" }), env)).state, "unproven", "anonymous: the login page, not the parameter");
    const v = await validateClaim(claim("explore.redirect", { url: "/go", param: "to", as: "a" }), env);
    assert.equal(v.state, "proven", v.reason);
    assert.match(v.evidence?.request ?? "", /as account A/);
    assert.match((await validateClaim(claim("explore.redirect", { url: "/go", param: "to", as: "b" }), env)).reason, /no session for account B/);
  } finally { srv.close(); rmSync(dir, { recursive: true, force: true }); }
});

test("cross-actor: an endpoint public to anon that carries the owner's marker escalates to a proven anonymous leak", async () => {
  // /obj/:id returns B's object (with B's marker) to EVERYONE incl. anon; a non-existent id -> 404.
  // Claimed as attacker A, the validator must escalate to a proven broken-authentication leak (anon).
  const srv = createServer((req, res) => {
    const u = new URL(req.url!, "http://x");
    const json = (s: number, b: unknown) => { res.writeHead(s, { "content-type": "application/json" }); res.end(JSON.stringify(b)); };
    const m = u.pathname.match(/^\/obj\/([^/]+)$/);
    if (!m) return json(404, {});
    return m[1] === "6" ? json(200, { id: 6, owner: "acct_b_mk", item: "seat" }) : json(404, {});
  });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`;
  const dir = mkdtempSync(join(tmpdir(), "crenel-anon-"));
  try {
    const env: ValidatorEnv = {
      scope: new Scope({ allowedHosts: ["127.0.0.1"], allowPrivate: true, stagingUrl: base }),
      projectDir: dir, stagingUrl: base, checks: [],
      options: { "authz-matrix": { accounts: { a: { token: "tok-a", marker: "acct_a_mk" }, b: { token: "tok-b", marker: "acct_b_mk" } } } },
    };
    const v = await validateClaim(claim("explore.cross-actor", { url: "/obj/6", attacker: "a", owner: "b", id: "6" }), env);
    assert.equal(v.state, "proven", v.reason);
    assert.equal(v.ceiling, "critical");
    assert.match(v.reason, /no token at all/i);
  } finally { srv.close(); rmSync(dir, { recursive: true, force: true }); }
});

test("cross-actor: a marker the application shows to any visitor through its own links proves no anonymous leak", async () => {
  // A public wall: the entry page redirects to /wall, which links each member's page; a member's page and its JSON
  // twin show that member's posts to everyone. /private/6 is B's too, and nothing public leads to its marker.
  // `mode` changes what the entry leads to: a page too long to be read whole, a link that answers from another
  // origin, an entry that is JSON with a link-shaped string in it, or a page shown only to a visitor the entry greeted.
  let mode: "wall" | "long" | "away" | "json" | "greeted" = "wall";
  const other = createServer((_req, res) => { res.writeHead(200, { "content-type": "text/html" }); res.end("<p>secret_of_bob_mk</p>"); });
  await new Promise<void>((r) => other.listen(0, "127.0.0.1", r));
  const elsewhere = `http://127.0.0.1:${(other.address() as AddressInfo).port}`;
  const srv = createServer((req, res) => {
    const u = new URL(req.url!, "http://x");
    const send = (s: number, type: string, b: string, h: Record<string, string> = {}) => { res.writeHead(s, { "content-type": type, ...h }); res.end(b); };
    const html = (b: string) => send(200, "text/html", `<!doctype html><html><body>${b}</body></html>`);
    if (u.pathname === "/" && mode === "greeted") return send(200, "text/html", `<!doctype html><html><body><a href="/members">members</a></body></html>`, { "set-cookie": "greeted=1; Path=/" });
    if (u.pathname === "/") return mode === "json" ? send(200, "application/json", JSON.stringify({ menu: `<a href="/shown">shown</a>` })) : send(302, "text/html", "", { location: "/wall" });
    if (u.pathname === "/members") return html(/(?:^|;\s*)greeted=1(?:;|$)/.test(req.headers.cookie ?? "") ? "<p>secret_of_bob_mk</p>" : "<p>start at the home page</p>");
    if (u.pathname === "/wall" && mode === "long") return html(`<a href="/long">a long page</a>`);
    if (u.pathname === "/wall" && mode === "away") return html(`<a href="/go">moved</a>`);
    if (u.pathname === "/wall") return html(`<h1>Wall</h1><a href="/about">About</a> <a href="https://elsewhere.invalid/x">Elsewhere</a> <a href="/wall/bob">bob</a> <a href="/wall/ana">ana</a>`);
    if (u.pathname === "/long") return html(`<p>${"x".repeat(2 * 1024 * 1024 + 64)}</p><p>secret_of_bob_mk</p>`);
    if (u.pathname === "/go") return send(302, "text/html", "", { location: `${elsewhere}/shown` });
    if (u.pathname === "/shown") return html("<p>secret_of_bob_mk</p>");
    if (u.pathname === "/about") return html("<p>about this wall</p>");
    if (u.pathname === "/wall/bob") return html("<p>post_of_bob_mk</p>");
    if (u.pathname === "/wall/ana") return html("<p>post_of_ana_mk</p>");
    if (u.pathname === "/api/wall/bob") return send(200, "application/json", JSON.stringify({ posts: [{ text: "post_of_bob_mk" }] }));
    if (u.pathname === "/api/dump/bob") return send(200, "application/json", JSON.stringify({ posts: [{ text: "post_of_bob_mk" }], password: "Zq7-wall-pass-91xK" }));
    if (u.pathname === "/private/6") return send(200, "application/json", JSON.stringify({ id: 6, note: "secret_of_bob_mk" }));
    return send(404, "text/html", "no such page");
  });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`;
  const dir = mkdtempSync(join(tmpdir(), "crenel-published-"));
  try {
    const env = (markerB: string): ValidatorEnv => ({
      scope: new Scope({ allowedHosts: ["127.0.0.1"], allowPrivate: true, stagingUrl: base }),
      projectDir: dir, stagingUrl: base, checks: [],
      options: { "authz-matrix": { accounts: { a: { token: "tok-a", marker: "post_of_ana_mk" }, b: { token: "tok-b", marker: markerB } } } },
    });
    // The page the wall links to, its JSON twin that nothing links to, claimed for a visitor or for account A.
    for (const [url, attacker] of [["/wall/bob", "anon"], ["/api/wall/bob", "anon"], ["/api/wall/bob", "a"]] as const) {
      const v = await validateClaim(claim("explore.cross-actor", { url, attacker, owner: "b", id: "bob" }), env("post_of_bob_mk"));
      assert.equal(v.state, "unproven", `${attacker} ${url}: ${v.reason}`);
      assert.match(v.reason, /B's marker is shown to any visitor at \/wall\/bob, a page the application's own entry page leads to/);
    }
    // A marker no public page shows still proves the read without a token, on the same application.
    for (const attacker of ["anon", "a"] as const) {
      const v = await validateClaim(claim("explore.cross-actor", { url: "/private/6", attacker, owner: "b", id: "6" }), env("secret_of_bob_mk"));
      assert.equal(v.state, "proven", `${attacker}: ${v.reason}`);
      assert.match(v.reason, /no token at all/i);
    }
    // The same read claimed as a replay gets the same verdict: published is published, whatever the class.
    const replay = (url: string, marker: string) => validateClaim(claim("explore.replay", { request: { url }, expect: { status: 200, bodyIncludes: [marker] }, id: url.split("/").pop() }), env(marker));
    const wallReplay = await replay("/api/wall/bob", "post_of_bob_mk");
    assert.equal(wallReplay.state, "unproven", wallReplay.reason);
    assert.match(wallReplay.reason, /^replayed \(without credentials, GET \/api\/wall\/bob returns "post_of_bob_mk".*\), but B's marker is shown to any visitor at \/wall\/bob/);
    const privReplay = await replay("/private/6", "secret_of_bob_mk");
    // A published marker proves nothing, and hides nothing either: B's password next to it is still B's credential.
    process.env.CRENEL_T_WALL_PW = "Zq7-wall-pass-91xK";
    try {
      const e = env("post_of_bob_mk");
      ((e.options["authz-matrix"] as { accounts: Record<string, Record<string, unknown>> }).accounts.b!).login = { url: "/login", username: "bob", passwordEnv: "CRENEL_T_WALL_PW" };
      const dump = await validateClaim(claim("explore.replay", { request: { url: "/api/dump/bob" }, expect: { status: 200, bodyIncludes: ["post_of_bob_mk"] }, id: "bob" }), e);
      assert.equal(dump.state, "proven", dump.reason);
      assert.match(dump.reason, /the body carries account B's password/);
      assert.doesNotMatch(JSON.stringify(dump), /Zq7-wall-pass-91xK/, "the password is in no part of the verdict");
    } finally { delete process.env.CRENEL_T_WALL_PW; }
    assert.equal(privReplay.state, "proven", privReplay.reason);
    assert.match(privReplay.reason, /without credentials.*the body carries account B's marker/);
    const priv = () => validateClaim(claim("explore.cross-actor", { url: "/private/6", attacker: "anon", owner: "b", id: "6" }), env("secret_of_bob_mk"));
    // A linked page too long to be read whole may show the marker past the cut: nothing is proven on what was not read.
    mode = "long";
    const cut = await priv();
    assert.equal(cut.state, "unproven", cut.reason);
    assert.match(cut.reason, /^\/long, a page the application leads any visitor to, could not be read whole/);
    // A link that answers from another origin is not a page of the application, whatever it shows.
    mode = "away";
    const away = await priv();
    assert.equal(away.state, "proven", away.reason);
    // An entry that is not HTML has no links to follow: a link-shaped string in JSON leads nowhere.
    mode = "json";
    const json = await priv();
    assert.equal(json.state, "proven", json.reason);
    // A page the application shows only to a visitor its entry page greeted with a cookie is still one it publishes.
    mode = "greeted";
    const greeted = await priv();
    assert.equal(greeted.state, "unproven", greeted.reason);
    assert.match(greeted.reason, /B's marker is shown to any visitor at \/members/);
  } finally { srv.close(); other.close(); rmSync(dir, { recursive: true, force: true }); }
});

test("session-forge: a cookie that names its account unsigned is proven by the other account's page, a signed or a display cookie is not", async () => {
  const b64 = (v: string) => Buffer.from(v, "utf8").toString("base64");
  const sign = (name: string) => createHmac("sha256", "server-side-key").update(name).digest("hex").slice(0, 24);
  const notes: Record<string, string> = { ana: "note-of-ana-3k", bob: "note-of-bob-7f" }, sids: Record<string, string> = { "sid-a-91c2": "ana", "sid-b-44e7": "bob" };
  let n = 0;
  const srv = createServer((req, res) => {
    const u = new URL(req.url!, "http://x");
    const jar = Object.fromEntries((req.headers.cookie ?? "").split(";").map((c) => c.trim()).filter(Boolean).map((c) => { const i = c.indexOf("="); return [c.slice(0, i), c.slice(i + 1)]; })) as Record<string, string>;
    const html = (b: string) => { res.writeHead(200, { "content-type": "text/html" }); res.end(`<!doctype html><html><body>${b}</body></html>`); };
    const login = () => { res.writeHead(302, { location: "/login" }); res.end(); };
    const mine = (name: string) => `<p>${name} (you)</p><p>${notes[name] ?? "no notes yet"}</p>`;
    // The name is read from an unsigned base64 JSON cookie, as it comes: any name is believed.
    let trusted: string | undefined;
    try { trusted = jar.vs ? (JSON.parse(Buffer.from(decodeURIComponent(jar.vs), "base64").toString("utf8")) as { username?: string }).username : undefined; } catch { trusted = undefined; }
    if (u.pathname === "/me") return trusted ? html(mine(trusted)) : login();
    if (u.pathname === "/clock/me") return trusted ? html(`<p>request ${++n}</p>${mine(trusted)}`) : login();
    if (u.pathname === "/about") return trusted ? html("<p>about this site</p>") : login();
    // The name is readable but signed: a name the signature does not match is no session.
    if (u.pathname === "/signed/me") { const [name = "", sig = ""] = (jar.ss ?? "").split("."); return name && sig === sign(name) ? html(mine(name)) : login(); }
    if (u.pathname === "/hello") { const who = sids[jar.sid ?? ""]; return who ? html(`<p>hello ${jar.user ?? who}</p>`) : login(); }
    // The session is a random identifier; a second cookie only says what name to print.
    if (u.pathname === "/display/me") { const who = sids[jar.sid ?? ""]; return who ? html(`<p>${jar.user ?? who} (you)</p><p>${notes[who]}</p>`) : login(); }
    // A cookie of three fields, "<name in base64>&<session identifier>&<role>": the identifier must be a live one,
    // and the name is believed (/fields) or must be the identifier's own (/bound).
    if (u.pathname === "/fields/me" || u.pathname === "/bound/me") {
      const [name64 = "", sid = ""] = (jar.fs ?? "").split("&"), name = Buffer.from(name64, "base64").toString("utf8");
      return sids[sid] && (u.pathname === "/fields/me" || sids[sid] === name) ? html(mine(name)) : login();
    }
    res.writeHead(404); res.end("nope");
  });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`;
  const dir = mkdtempSync(join(tmpdir(), "crenel-forge-"));
  try {
    const env = (cookie: (name: string) => string, markers = true): ValidatorEnv => ({
      scope: new Scope({ allowedHosts: ["127.0.0.1"], allowPrivate: true, stagingUrl: base }),
      projectDir: dir, stagingUrl: base, checks: [],
      options: { "authz-matrix": { accounts: { a: { cookie: cookie("ana"), id: "ana", ...(markers ? { marker: notes.ana } : {}) }, b: { cookie: cookie("bob"), id: "bob", ...(markers ? { marker: notes.bob } : {}) } } } },
    });
    const vs = (name: string) => `theme=dark; vs=${encodeURIComponent(b64(JSON.stringify({ username: name })))}`;
    const unsigned = env(vs);
    const forge = (url: string, e: ValidatorEnv, extra: Record<string, unknown> = {}) => validateClaim(claim("explore.session-forge", { url, ...extra }), e);
    // Without a declared marker, the whole page: A's cookie with B's name is served B's page, byte for byte.
    const whole = await forge("/me", env(vs, false));
    assert.equal(whole.state, "proven", whole.reason);
    assert.match(whole.reason, /served the victim's page, byte for byte.*The cookie "vs" names its account.*\(as (?:URL-encoded, )?base64\)/);
    // A page that shows nothing of the account but the name the cookie gives is not enough, marker or not.
    const hello = await forge("/hello", env((name) => `user=${name}; sid=${name === "ana" ? "sid-a-91c2" : "sid-b-44e7"}`));
    assert.equal(hello.state, "unproven", hello.reason);
    assert.match(hello.reason, /differ only by the name the cookie carries/);
    // A victim that is not a declared account is refused, not read as the other account.
    assert.match((await forge("/me", unsigned, { victim: "bob" })).reason, /detail.victim names a declared account/);
    // A third account has no "other one": its victim is named, never guessed.
    assert.match((await forge("/me", unsigned, { as: "c" })).reason, /with as "c", name the victim/);
    assert.equal(whole.ceiling, "critical");
    assert.doesNotMatch(JSON.stringify(whole), new RegExp(b64(JSON.stringify({ username: "bob" })).slice(0, 16)), "no cookie value is written in the verdict");
    // The other way round, and a page that changes at every read: judged by the victim's marker.
    assert.equal((await forge("/me", unsigned, { as: "b" })).state, "proven");
    const moving = await forge("/clock/me", unsigned);
    assert.equal(moving.state, "proven", moving.reason);
    assert.match(moving.reason, /carries the victim's marker/);
    assert.match((await forge("/me", unsigned)).reason, /carries the victim's marker/, "a declared marker is the first witness");
    // A page that is the same for both accounts tells nothing.
    const same = await forge("/about", unsigned);
    assert.equal(same.state, "unproven", same.reason);
    assert.match(same.reason, /the same for both accounts/);
    // A readable but signed name: the rewritten cookie is no session.
    const signed = await forge("/signed/me", env((name) => `ss=${name}.${sign(name)}`));
    assert.equal(signed.state, "unproven", signed.reason);
    assert.match(signed.reason, /served neither the victim's page nor its marker/);
    // A cookie that only says what name to print: the page prints B's name over A's data.
    const display = await forge("/display/me", env((name) => `user=${name}; sid=${name === "ana" ? "sid-a-91c2" : "sid-b-44e7"}`));
    assert.equal(display.state, "unproven", display.reason);
    assert.match(display.reason, /served neither the victim's page nor its marker/);
    // The name in base64 in one field of a cookie that holds several: that field alone is rewritten, the session
    // identifier beside it is sent as it was. Proven when the server believes the name, not when it checks it
    // against the identifier.
    const fields = env((name) => `fs=${b64(name)}&${name === "ana" ? "sid-a-91c2" : "sid-b-44e7"}&0`);
    const field = await forge("/fields/me", fields);
    assert.equal(field.state, "proven", field.reason);
    assert.match(field.reason, /The cookie "fs" names its account.*field 1 of 3 split on "&", base64/);
    const bound = await forge("/bound/me", fields);
    assert.equal(bound.state, "unproven", bound.reason);
    assert.match(bound.reason, /served neither the victim's page nor its marker/);
    // A session that is only a random identifier gives nothing to rewrite.
    const opaque = await forge("/display/me", env((name) => `sid=${name === "ana" ? "sid-a-91c2" : "sid-b-44e7"}`));
    assert.equal(opaque.state, "unproven", opaque.reason);
    assert.match(opaque.reason, /no cookie of account A carries its name or id readable/);
  } finally { srv.close(); rmSync(dir, { recursive: true, force: true }); }
});

test("injection: NoSQL operator injection on a single-param endpoint is proven via the boolean differential", async () => {
  // POST /coupon {code}: a valid literal and an always-true operator ($ne) both validate;
  // an always-false operator ($in: []) does not. GET probes (sqli/xss) stay neutral.
  const srv = createServer((req, res) => {
    const u = new URL(req.url!, "http://x");
    const json = (s: number, b: unknown) => { res.writeHead(s, { "content-type": "application/json" }); res.end(JSON.stringify(b)); };
    if (u.pathname !== "/coupon") return json(404, {});
    if (req.method === "GET") return json(200, { hint: "post a code" });
    let chunks = ""; req.on("data", (c) => (chunks += c)); req.on("end", () => {
      let body: any = {}; try { body = JSON.parse(chunks || "{}"); } catch { return json(400, { error: "unexpected token in json" }); }
      const code = body.code;
      if (code && typeof code === "object") {
        // A document store evaluating the operator against the one stored code.
        const hit = "$ne" in code ? code.$ne !== "SAVE10" : "$in" in code ? Array.isArray(code.$in) && code.$in.includes("SAVE10") : "$eq" in code ? code.$eq === "SAVE10" : false;
        return hit ? json(200, { valid: true, discount: 10 }) : json(404, { valid: false });
      }
      return code === "SAVE10" ? json(200, { valid: true, discount: 10 }) : json(404, { valid: false });
    });
    return undefined;
  });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`;
  const dir = mkdtempSync(join(tmpdir(), "crenel-nosql-"));
  try {
    const env: ValidatorEnv = {
      scope: new Scope({ allowedHosts: ["127.0.0.1"], allowPrivate: true, stagingUrl: base, allowActiveTesting: true }),
      projectDir: dir, stagingUrl: base, checks: [], options: {},
    };
    const v = await validateClaim(claim("explore.injection", { url: "/coupon", param: "code", where: "json", method: "POST", value: "SAVE10" }), env);
    assert.equal(v.state, "proven", v.reason);
    assert.match(v.reason, /NoSQL/i);
  } finally { srv.close(); rmSync(dir, { recursive: true, force: true }); }
});

test("reuse: a coupon that applies more than once (invalid rejected) is proven", async () => {
  const srv = createServer((req, res) => {
    const u = new URL(req.url!, "http://x");
    const json = (s: number, b: unknown) => { res.writeHead(s, { "content-type": "application/json" }); res.end(JSON.stringify(b)); };
    if (u.pathname !== "/coupon" || req.method !== "POST") return json(404, {});
    let chunks = ""; req.on("data", (c) => (chunks += c)); req.on("end", () => {
      let body: any = {}; try { body = JSON.parse(chunks || "{}"); } catch { return json(400, {}); }
      return body.code === "SAVE10" ? json(200, { valid: true, discount: 10 }) : json(404, { valid: false });
    });
    return undefined;
  });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`;
  const dir = mkdtempSync(join(tmpdir(), "crenel-reuse-"));
  try {
    const env: ValidatorEnv = {
      scope: new Scope({ allowedHosts: ["127.0.0.1"], allowPrivate: true, stagingUrl: base, allowActiveTesting: true }),
      projectDir: dir, stagingUrl: base, checks: [], options: {},
    };
    const v = await validateClaim(claim("explore.reuse", { url: "/coupon", body: JSON.stringify({ code: "SAVE10" }), controlBody: JSON.stringify({ code: "NOPE" }), successMarkers: ["discount"] }), env);
    assert.equal(v.state, "proven", v.reason);
    assert.equal(v.ceiling, "medium");
  } finally { srv.close(); rmSync(dir, { recursive: true, force: true }); }
});

test("injection: NoSQL auth bypass via a multi-field JSON body template is proven", async () => {
  // POST /login {user, pass}: an operator object at pass authenticates; the literal and $eq do not.
  const srv = createServer((req, res) => {
    const u = new URL(req.url!, "http://x");
    const json = (s: number, b: unknown) => { res.writeHead(s, { "content-type": "application/json" }); res.end(JSON.stringify(b)); };
    if (u.pathname !== "/login" || req.method !== "POST") return json(404, {});
    let chunks = ""; req.on("data", (c) => (chunks += c)); req.on("end", () => {
      let body: any = {}; try { body = JSON.parse(chunks || "{}"); } catch { return json(400, {}); }
      // The other template field is required: a probe that drops it is refused.
      if (body.user !== "admin") return json(400, { error: "user required" });
      const p = body.pass;
      if (p && typeof p === "object") return "$ne" in p ? json(200, { token: "t" }) : json(401, {}); // $ne bypasses, $in: [] matches nothing
      return json(401, {}); // any literal password is wrong
    });
    return undefined;
  });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`;
  const dir = mkdtempSync(join(tmpdir(), "crenel-nosqlb-"));
  try {
    const env: ValidatorEnv = {
      scope: new Scope({ allowedHosts: ["127.0.0.1"], allowPrivate: true, stagingUrl: base, allowActiveTesting: true }),
      projectDir: dir, stagingUrl: base, checks: [], options: {},
    };
    const v = await validateClaim(claim("explore.injection", { url: "/login", method: "POST", bodyTemplate: '{"user":"admin","pass":"__INJECT__"}' }), env);
    assert.equal(v.state, "proven", v.reason);
    assert.match(v.reason, /NoSQL/i);
  } finally { srv.close(); rmSync(dir, { recursive: true, force: true }); }
});

test("graphql: a server with field suggestions on is proven", async () => {
  const srv = createServer((req, res) => {
    const u = new URL(req.url!, "http://x");
    if (u.pathname !== "/graphql" || req.method !== "POST") { res.writeHead(404); res.end("{}"); return; }
    let c = ""; req.on("data", (d) => (c += d)); req.on("end", () => {
      const q = (() => { try { return JSON.parse(c).query as string; } catch { return ""; } })();
      res.writeHead(200, { "content-type": "application/json" });
      // suggestions enabled: a near-miss of __typename gets a "Did you mean" hint
      if (/__typenam|__schem|__typ\b/.test(q)) res.end(JSON.stringify({ errors: [{ message: 'Cannot query field. Did you mean "__typename"?' }] }));
      else res.end(JSON.stringify({ data: {} }));
    });
  });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`;
  const dir = mkdtempSync(join(tmpdir(), "crenel-gql-"));
  try {
    const env: ValidatorEnv = {
      scope: new Scope({ allowedHosts: ["127.0.0.1"], allowPrivate: true, stagingUrl: base }),
      projectDir: dir, stagingUrl: base, checks: [], options: {},
    };
    const v = await validateClaim(claim("explore.graphql", { url: "/graphql" }), env);
    assert.equal(v.state, "proven", v.reason);
  } finally { srv.close(); rmSync(dir, { recursive: true, force: true }); }
});

test("graphql: an endpoint behind a session is probed as the account the claim names", async () => {
  const srv = createServer((req, res) => {
    const u = new URL(req.url!, "http://x");
    if (u.pathname !== "/graphql" || req.method !== "POST") { res.writeHead(404); res.end("{}"); return; }
    if (req.headers.authorization !== "Bearer tok-a") { res.writeHead(401, { "content-type": "application/json" }); res.end(JSON.stringify({ error: "token required" })); return; }
    let c = ""; req.on("data", (d) => (c += d)); req.on("end", () => {
      let q = ""; try { q = JSON.parse(c).query ?? ""; } catch { /* */ }
      res.writeHead(200, { "content-type": "application/json" });
      if (/__typenam|__schem/.test(q)) res.end(JSON.stringify({ errors: [{ message: 'Cannot query field. Did you mean "__typename"?' }] }));
      else res.end(JSON.stringify({ data: {} }));
    });
  });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`;
  const dir = mkdtempSync(join(tmpdir(), "crenel-gqls-"));
  try {
    const env: ValidatorEnv = {
      scope: new Scope({ allowedHosts: ["127.0.0.1", "localhost"], allowPrivate: true, stagingUrl: base }),
      projectDir: dir, stagingUrl: base, checks: [], options: { "authz-matrix": { accounts: { a: { token: "tok-a" } } } },
    };
    // Without an account the endpoint refuses, and the verdict says how to ask again.
    const bare = await validateClaim(claim("explore.graphql", { url: "/graphql" }), env);
    assert.equal(bare.state, "unproven");
    assert.match(bare.reason, /HTTP 401.*detail\.as/);
    const v = await validateClaim(claim("explore.graphql", { url: "/graphql", as: "a" }), env);
    assert.equal(v.state, "proven", v.reason);
    assert.match(v.reason, /as account A/);
    assert.ok(!JSON.stringify(v).includes("tok-a"), "no token in the verdict");
    // Refused as an account too: the verdict still names it.
    env.options = { "authz-matrix": { accounts: { a: { token: "tok-other" } } } };
    assert.match((await validateClaim(claim("explore.graphql", { url: "/graphql", as: "a" }), env)).reason, /did not answer as GraphQL as account A \(HTTP 401\)/);
    env.options = { "authz-matrix": { accounts: { a: { token: "tok-a" } } } };
    // An account with no session is said so, and the session never leaves the staging origin.
    assert.match((await validateClaim(claim("explore.graphql", { url: "/graphql", as: "b" }), env)).reason, /no session for account B/);
    assert.match((await validateClaim(claim("explore.graphql", { url: base.replace("127.0.0.1", "localhost") + "/graphql", as: "a" }), env)).reason, /stagingUrl's origin only/);
  } finally { srv.close(); rmSync(dir, { recursive: true, force: true }); }
});

test("graphql: query batching (every operation answered) is proven", async () => {
  const srv = createServer((req, res) => {
    const u = new URL(req.url!, "http://x");
    if (u.pathname !== "/graphql" || req.method !== "POST") { res.writeHead(404); res.end("{}"); return; }
    let c = ""; req.on("data", (d) => (c += d)); req.on("end", () => {
      let body: any; try { body = JSON.parse(c); } catch { res.writeHead(400); res.end("{}"); return; }
      res.writeHead(200, { "content-type": "application/json" });
      if (Array.isArray(body)) res.end(JSON.stringify(body.map(() => ({ data: { __typename: "Query" } })))); // batching on
      else res.end(JSON.stringify({ data: { __typename: "Query" } })); // no suggestions
    });
  });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`;
  const dir = mkdtempSync(join(tmpdir(), "crenel-gqlb-"));
  try {
    const env: ValidatorEnv = {
      scope: new Scope({ allowedHosts: ["127.0.0.1"], allowPrivate: true, stagingUrl: base, allowActiveTesting: true }),
      projectDir: dir, stagingUrl: base, checks: [], options: {},
    };
    const v = await validateClaim(claim("explore.graphql", { url: "/graphql" }), env);
    assert.equal(v.state, "proven", v.reason);
    assert.match(v.reason, /batching/i);
  } finally { srv.close(); rmSync(dir, { recursive: true, force: true }); }
});

test("jwt-forge: RS256->HS256 algorithm confusion is proven end to end", async () => {
  const { generateKeyPairSync, createSign, createHmac, createPublicKey } = await import("node:crypto");
  const { publicKey, privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const jwk = publicKey.export({ format: "jwk" });
  const pubPem = publicKey.export({ type: "spki", format: "pem" }).toString();
  const b64 = (o: unknown) => Buffer.from(JSON.stringify(o)).toString("base64url");
  // A genuine RS256 token for account A.
  const si = `${b64({ alg: "RS256", typ: "JWT" })}.${b64({ sub: "a@x", role: "user" })}`;
  const rs = `${si}.${createSign("RSA-SHA256").update(si).sign(privateKey, "base64url")}`;
  const srv = createServer((req, res) => {
    const u = new URL(req.url!, "http://x");
    const json = (s: number, b: unknown) => { res.writeHead(s, { "content-type": "application/json" }); res.end(JSON.stringify(b)); };
    if (u.pathname === "/.well-known/jwks.json") return json(200, { keys: [jwk] });
    if (u.pathname !== "/me") return json(404, {});
    const tok = (req.headers.authorization || "").replace(/^Bearer /, "");
    const [h, p, s] = tok.split(".");
    if (!h || !p || s === undefined) return json(401, {});
    let alg = ""; try { alg = JSON.parse(Buffer.from(h, "base64url").toString()).alg; } catch { return json(401, {}); }
    let valid = false;
    try {
      if (alg === "HS256") valid = s === createHmac("sha256", pubPem).update(`${h}.${p}`).digest("base64url"); // the confusion bug
      else if (alg === "RS256") { const { createVerify } = require("node:crypto"); valid = createVerify("RSA-SHA256").update(`${h}.${p}`).verify(createPublicKey({ key: jwk, format: "jwk" }), s, "base64url"); }
    } catch { valid = false; }
    return valid ? json(200, { me: JSON.parse(Buffer.from(p, "base64url").toString()) }) : json(401, {});
  });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`;
  const dir = mkdtempSync(join(tmpdir(), "crenel-jwtf-"));
  try {
    const env: ValidatorEnv = {
      scope: new Scope({ allowedHosts: ["127.0.0.1"], allowPrivate: true, stagingUrl: base }),
      projectDir: dir, stagingUrl: base, checks: [], options: {},
    };
    const v = await validateClaim(claim("explore.jwt-forge", { url: "/me", token: rs, override: { role: "admin" } }), env);
    assert.equal(v.state, "proven", v.reason);
    assert.match(v.reason, /confusion/i);
  } finally { srv.close(); rmSync(dir, { recursive: true, force: true }); }
});

test("injection: markup reflected in a JSON response is NOT proven XSS (wrong context)", async () => {
  const srv = createServer((req, res) => {
    const u = new URL(req.url!, "http://x");
    const q = u.searchParams.get("q") ?? "";
    res.writeHead(200, { "content-type": "application/json" });
    res.end(JSON.stringify({ echo: q })); // reflects markup verbatim, but as JSON
  });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`;
  const dir = mkdtempSync(join(tmpdir(), "crenel-xctx-"));
  try {
    const env: ValidatorEnv = { scope: new Scope({ allowedHosts: ["127.0.0.1"], allowPrivate: true, stagingUrl: base }), projectDir: dir, stagingUrl: base, checks: [], options: {} };
    const v = await validateClaim(claim("explore.injection", { url: "/api", param: "q", where: "query" }), env);
    assert.equal(v.state, "unproven", v.reason); // JSON reflection is a lead, not proven XSS
  } finally { srv.close(); rmSync(dir, { recursive: true, force: true }); }
});

test("cross-actor: two accounts reading the same empty \"my …\" collection is not a leak", async () => {
  // Each caller gets their own scope; A and B both have no addresses, so the bodies are identical.
  const srv = createServer((req, res) => {
    const ok = req.headers.authorization === "Bearer tok-a" || req.headers.authorization === "Bearer tok-b";
    if (req.url !== "/api/Addresses") { res.writeHead(404); res.end("{}"); return; }
    res.writeHead(ok ? 200 : 401, { "content-type": "application/json" });
    res.end(ok ? JSON.stringify({ status: "success", data: [] }) : "{}");
  });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`;
  const dir = mkdtempSync(join(tmpdir(), "crenel-coll-"));
  try {
    const env: ValidatorEnv = {
      scope: new Scope({ allowedHosts: ["127.0.0.1"], allowPrivate: true, stagingUrl: base }),
      projectDir: dir, stagingUrl: base, checks: [],
      options: { "authz-matrix": { accounts: { a: { token: "tok-a" }, b: { token: "tok-b" } } } },
    };
    const v = await validateClaim(claim("explore.cross-actor", { url: "/api/Addresses", attacker: "a", owner: "b" }), env);
    assert.equal(v.state, "unproven");
    assert.match(v.reason, /names no object/);
    const { namesObject } = await import("./validators.js");
    assert.equal(namesObject(`${base}/api/Addresses`), false);
    assert.equal(namesObject(`${base}/rest/basket/7`), true);
    assert.equal(namesObject(`${base}/api/v1/items?id=proj_b_1`), true);
  } finally { srv.close(); rmSync(dir, { recursive: true, force: true }); }
});

test("cross-actor: an object every account may read (a catalog behind login) is not proven without an ownership signal", async () => {
  const jwt = (id: number) => `h.${Buffer.from(JSON.stringify({ data: { id } })).toString("base64url")}.s`;
  const A = jwt(1), B = jwt(2);
  const srv = createServer((req, res) => {
    const who = req.headers.authorization === `Bearer ${A}` ? 1 : req.headers.authorization === `Bearer ${B}` ? 2 : 0;
    const json = (st: number, b: unknown) => { res.writeHead(st, { "content-type": "application/json" }); res.end(JSON.stringify(b)); };
    if (!who) return json(401, {});
    if (req.url === "/api/products/12") return json(200, { data: { id: 12, name: "Lamp", price: 20 } }); // same for every account
    if (req.url === "/api/baskets/5") return json(200, { data: { id: 5, UserId: 2, items: [] } });     // B's basket, readable by A
    return json(404, {});
  });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`;
  const dir = mkdtempSync(join(tmpdir(), "crenel-own-"));
  try {
    const env: ValidatorEnv = {
      scope: new Scope({ allowedHosts: ["127.0.0.1"], allowPrivate: true, stagingUrl: base }), projectDir: dir, stagingUrl: base, checks: [],
      options: { "authz-matrix": { accounts: { a: { token: A }, b: { token: B } } } },
    };
    const catalog = await validateClaim(claim("explore.cross-actor", { url: "/api/products/12", attacker: "a", owner: "b" }), env);
    assert.equal(catalog.state, "unproven");
    assert.match(catalog.reason, /nothing shows the object is B's/);
    const basket = await validateClaim(claim("explore.cross-actor", { url: "/api/baskets/5", attacker: "a", owner: "b" }), env);
    assert.equal(basket.state, "proven", basket.reason);
  } finally { srv.close(); rmSync(dir, { recursive: true, force: true }); }
});

test("cross-actor: with opaque tokens, an object is tied to an account by the id the config declares or its account record gives", async () => {
  const srv = createServer((req, res) => {
    const who = req.headers.authorization === "Bearer opaque-token-a" ? 1 : req.headers.authorization === "Bearer opaque-token-b" ? 2 : 0;
    const json = (st: number, b: unknown) => { res.writeHead(st, { "content-type": "application/json" }); res.end(JSON.stringify(b)); };
    if (!who) return json(401, {});
    if (req.url === "/api/results/56") return json(200, { exam: "Physics", user: 2, score: "75.00" }); // B's result, readable by A
    if (req.url === "/api/results/57") return json(200, { exam: "Physics", user: 1, score: "70.00" }); // A's own result
    if (req.url === "/api/lessons/3") return json(200, { title: "Optics", user: 9 });                  // someone else's, same for all
    return json(404, {});
  });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`;
  const dir = mkdtempSync(join(tmpdir(), "crenel-ids-"));
  try {
    const mk = (a: Record<string, unknown>, b: Record<string, unknown>): ValidatorEnv => ({
      scope: new Scope({ allowedHosts: ["127.0.0.1"], allowPrivate: true, stagingUrl: base }), projectDir: dir, stagingUrl: base, checks: [],
      options: { "authz-matrix": { accounts: { a: { token: "opaque-token-a", ...a }, b: { token: "opaque-token-b", ...b } } } },
    });
    const read = (url: string, env: ValidatorEnv) => validateClaim(claim("explore.cross-actor", { url, attacker: "a", owner: "b" }), env);
    assert.match((await read("/api/results/56", mk({}, {}))).reason, /nothing shows the object is B's/, "no identity at all: a lead, as before");
    const declared = await read("/api/results/56", mk({ id: 1 }, { id: 2 }));
    assert.equal(declared.state, "proven", declared.reason);
    const derived = await read("/api/results/56", mk({ ids: ["1"] }, { ids: ["2"] }));
    assert.equal(derived.state, "proven", derived.reason);
    // The attacker's own object, and an object owned by neither, prove nothing.
    assert.equal((await read("/api/results/57", mk({ id: 1 }, { id: 2 }))).state, "unproven");
    assert.equal((await read("/api/lessons/3", mk({ id: 1 }, { id: 2 }))).state, "unproven");
    // Two slots that share an id are not shown to be two tenants.
    assert.match((await read("/api/results/56", mk({ ids: ["1", "2"] }, { id: 2 }))).reason, /share the id 2/);
  } finally { srv.close(); rmSync(dir, { recursive: true, force: true }); }
});

test("cross-actor-write: A deleting the object B just created is proven; an owner check keeps it a denial", async () => {
  for (const vulnerable of [true, false]) {
    const items = new Map<string, { owner: string; qty: number }>();
    let next = 1;
    const srv = createServer((req, res) => {
      const who = req.headers.authorization === "Bearer tok-a" ? "a" : req.headers.authorization === "Bearer tok-b" ? "b" : null;
      const json = (st: number, b: unknown) => { res.writeHead(st, { "content-type": "application/json" }); res.end(JSON.stringify(b)); };
      const m = /^\/api\/notes\/(\d+)$/.exec(req.url!);
      let chunks = ""; req.on("data", (c) => (chunks += c)); req.on("end", () => {
        if (!who) return json(401, {});
        if (req.url === "/api/notes" && req.method === "POST") { const id = String(next++); items.set(id, { owner: who, qty: 1 }); return json(201, { data: { id: Number(id) } }); }
        const it = m ? items.get(m[1]!) : undefined;
        if (!it) return json(404, {});
        if (req.method === "GET") return it.owner === who ? json(200, { data: { id: Number(m![1]), qty: it.qty } }) : json(404, {});
        if (req.method === "DELETE") { if (!vulnerable && it.owner !== who) return json(404, {}); items.delete(m![1]!); return json(200, {}); }
        return json(405, {});
      });
    });
    await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
    const base = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`;
    const dir = mkdtempSync(join(tmpdir(), "crenel-xw-"));
    try {
      const env: ValidatorEnv = {
        scope: new Scope({ allowedHosts: ["127.0.0.1"], allowPrivate: true, stagingUrl: base, allowActiveTesting: true }), projectDir: dir, stagingUrl: base, checks: [],
        options: { "authz-matrix": { accounts: { a: { token: "tok-a" }, b: { token: "tok-b" } } } },
      };
      const v = await validateClaim(claim("explore.cross-actor-write", { createUrl: "/api/notes", createBody: { text: "__UNIQUE__" }, objectUrl: "/api/notes/:id", method: "DELETE" }), env);
      if (vulnerable) { assert.equal(v.state, "proven", v.reason); assert.match(v.reason, /deletes B's object/); }
      else { assert.equal(v.state, "unproven", v.reason); assert.match(v.reason, /still reads/); assert.equal(items.size, 0, "the owner deleted its test object afterwards"); }
    } finally { srv.close(); rmSync(dir, { recursive: true, force: true }); }
  }
});

test("user-enum: a login that says 'no such user' vs 'wrong password' is proven; a uniform one is not", async () => {
  for (const leaky of [true, false]) {
    const srv = createServer((req, res) => {
      let c = ""; req.on("data", (d) => (c += d)); req.on("end", () => {
        let b: any = {}; try { b = JSON.parse(c); } catch { /* */ }
        const exists = b.email === "real@corp.test";
        const json = (st: number, o: unknown) => { res.writeHead(st, { "content-type": "application/json" }); res.end(JSON.stringify(o)); };
        if (req.url !== "/login") return json(404, {});
        if (!leaky) return json(401, { error: "invalid credentials" }); // uniform
        return exists ? json(401, { error: "wrong password" }) : json(404, { error: "account not found" });
      });
    });
    await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
    const base = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`;
    const dir = mkdtempSync(join(tmpdir(), "crenel-ue-"));
    try {
      const env: ValidatorEnv = { scope: new Scope({ allowedHosts: ["127.0.0.1"], allowPrivate: true, stagingUrl: base, allowActiveTesting: true }), projectDir: dir, stagingUrl: base, checks: [], options: {} };
      const v = await validateClaim(claim("explore.user-enum", { url: "/login", existing: "real@corp.test", field: "email" }), env);
      assert.equal(v.state, leaky ? "proven" : "unproven", v.reason);
      if (leaky) assert.match(v.reason, /enumeration/i);
    } finally { srv.close(); rmSync(dir, { recursive: true, force: true }); }
  }
});

test("user-enum: a sign-up that accepts an unknown name is stopped at one created account, and never proven", async () => {
  const created: string[] = [];
  const srv = createServer((req, res) => {
    let c = ""; req.on("data", (d) => (c += d)); req.on("end", () => {
      let b: any = {}; try { b = JSON.parse(c); } catch { /* */ }
      const json = (st: number, o: unknown) => { res.writeHead(st, { "content-type": "application/json" }); res.end(JSON.stringify(o)); };
      if (req.url !== "/register") return json(404, {});
      if (b.email === "real@corp.test") return json(409, { error: "taken" });
      created.push(String(b.email));
      return json(200, { ok: true });
    });
  });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`;
  const dir = mkdtempSync(join(tmpdir(), "crenel-ue-"));
  try {
    const env: ValidatorEnv = { scope: new Scope({ allowedHosts: ["127.0.0.1"], allowPrivate: true, stagingUrl: base, allowActiveTesting: true }), projectDir: dir, stagingUrl: base, checks: [], options: {} };
    const v = await validateClaim(claim("explore.user-enum", { url: "/register", existing: "real@corp.test", field: "email" }), env);
    assert.equal(v.state, "unproven", v.reason);
    assert.equal(v.refuted, undefined, "a sign-up that tells a taken name apart stays a lead");
    assert.equal(created.length, 1, "the second control is not sent");
    assert.ok(v.reason.includes(created[0]!), "the account left behind is named");
    assert.ok(v.left?.includes(created[0]!), "and reported as left on the target");
  } finally { srv.close(); rmSync(dir, { recursive: true, force: true }); }
});

test("priv-escalation: A's access to an admin gate flips from 403 to 200 after A sets its own role -> proven; an enforced gate stays denied", async () => {
  for (const vulnerable of [true, false]) {
    const roles: Record<string, string> = { a: "user" };
    const srv = createServer((req, res) => {
      const who = req.headers.authorization === "Bearer tok-a" ? "a" : null;
      const json = (st: number, b: unknown) => { res.writeHead(st, { "content-type": "application/json" }); res.end(JSON.stringify(b)); };
      if (req.url === "/api/me" && req.method === "GET") return who ? json(200, { role: roles[who] }) : json(401, {});
      if (req.url === "/api/me" && (req.method === "PUT" || req.method === "PATCH")) {
        if (!who) return json(401, {});
        let c = ""; req.on("data", (d) => (c += d)); req.on("end", () => { let b: any = {}; try { b = JSON.parse(c); } catch {} if (typeof b.role === "string") roles[who] = b.role; json(200, { role: roles[who] }); });
        return;
      }
      if (req.url === "/api/admin/stats") {
        // The gate: admin only. Vulnerable server trusts the (client-set) role; enforced server never lets 'a' in.
        if (!who) return json(401, {});
        const isAdmin = vulnerable ? roles[who] === "admin" : false;
        return isAdmin ? json(200, { users: 99 }) : json(403, {});
      }
      return json(404, {});
    });
    await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
    const base = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`;
    const dir = mkdtempSync(join(tmpdir(), "crenel-pe-"));
    try {
      const env: ValidatorEnv = { scope: new Scope({ allowedHosts: ["127.0.0.1"], allowPrivate: true, stagingUrl: base, allowActiveTesting: true }), projectDir: dir, stagingUrl: base, checks: [], options: { "authz-matrix": { accounts: { a: { token: "tok-a" } } } } };
      const v = await validateClaim(claim("explore.priv-escalation", { updateUrl: "/api/me", update: {}, field: "role", value: "admin", gateUrl: "/api/admin/stats", as: "a" }), env);
      assert.equal(v.state, vulnerable ? "proven" : "unproven", v.reason);
      if (vulnerable) { assert.equal(v.ceiling, "critical"); assert.match(v.reason, /gained access/); }
      assert.equal(roles.a, "user", "the role is restored to user afterwards");
    } finally { srv.close(); rmSync(dir, { recursive: true, force: true }); }
  }
});

test("priv-escalation: a page application refuses by redirect; the flip after a form write is proven and the field is put back", async () => {
  // The admin page sends a non-admin to its home page and an anonymous visitor to the login page (302), never a 403.
  // The profile form accepts every field; the account's own read does not show "admin".
  for (const vulnerable of [true, false]) {
    const admin: Record<string, boolean> = { a: false };
    const srv = createServer((req, res) => {
      const who = req.headers.authorization === "Bearer tok-a" ? "a" : null;
      const send = (st: number, b: string, h: Record<string, string> = {}) => { res.writeHead(st, { "content-type": "text/html", ...h }); res.end(b); };
      const u = new URL(req.url!, "http://x");
      if (u.pathname === "/login" || u.pathname === "/home") return send(200, `<html>${u.pathname}</html>`);
      if (u.pathname === "/users/8.json" && req.method === "GET") return who ? send(200, JSON.stringify({ id: 8, first_name: "A" }), { "content-type": "application/json" }) : send(302, "", { location: "/login" });
      if (u.pathname === "/users/8.json" && req.method === "PATCH") {
        if (!who) return send(302, "", { location: "/login" });
        let c = ""; req.on("data", (d) => (c += d)); req.on("end", () => { const v = new URLSearchParams(c).get("user[admin]"); if (vulnerable && v !== null) admin[who] = v === "true"; send(200, JSON.stringify({ msg: "success" }), { "content-type": "application/json" }); });
        return;
      }
      if (u.pathname === "/admin/8/dashboard") return !who ? send(302, "", { location: "/login" }) : admin[who] ? send(200, "<html>all users</html>") : send(302, "", { location: "/home" });
      return send(404, "nope");
    });
    await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
    const base = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`;
    const dir = mkdtempSync(join(tmpdir(), "crenel-pe-redir-"));
    try {
      const env: ValidatorEnv = { scope: new Scope({ allowedHosts: ["127.0.0.1"], allowPrivate: true, stagingUrl: base, allowActiveTesting: true }), projectDir: dir, stagingUrl: base, checks: [], options: { "authz-matrix": { accounts: { a: { token: "tok-a" } } } } };
      const v = await validateClaim(claim("explore.priv-escalation", { updateUrl: "/users/8.json", method: "PATCH", bodyType: "form", update: { "user[id]": "8" }, field: "user[admin]", value: "true", gateUrl: "/admin/8/dashboard", as: "a" }), env);
      assert.equal(v.state, vulnerable ? "proven" : "unproven", v.reason);
      if (vulnerable) { assert.match(v.reason, /HTTP 302 to \/home, twice/); assert.match(v.reason, /restored to false/); assert.doesNotMatch(v.reason, /WARNING/); }
      assert.equal(admin.a, false, "the account is not left an administrator");
    } finally { srv.close(); rmSync(dir, { recursive: true, force: true }); }
  }
});

test("priv-escalation: a write that ends the session, or rights read at login, is judged under a new login, and the gate must close again", async () => {
  // "ends": the application logs an account out when its rights change. "at-login": the right is copied into the
  // session when it opens. "enforced": the form ignores the field. "stale": the account was made an administrator
  // before this claim and its session does not know it yet; the write of the claim changes nothing.
  // "sticky": the right is given at once and never taken back, and the write that asks to take it back ends the session.
  const prevPw = process.env.CRENEL_T_PE_PW;
  process.env.CRENEL_T_PE_PW = "pw-of-a-51Kq";
  try {
    for (const mode of ["ends", "at-login", "enforced", "stale", "sticky"] as const) {
      let admin = mode === "stale", logins = 0;
      const sessions = new Map<string, { admin: boolean }>();
      const srv = createServer((req, res) => {
        const u = new URL(req.url!, "http://x");
        const sid = /(?:^|;\s*)sid=(\w+)/.exec(req.headers.cookie ?? "")?.[1];
        const sess = sid ? sessions.get(sid) : undefined;
        const send = (st: number, b: string, h: Record<string, string> = {}) => { res.writeHead(st, { "content-type": "text/html", ...h }); res.end(b); };
        let raw = "";
        req.on("data", (c) => (raw += c)).on("end", () => {
          const f = new URLSearchParams(raw);
          if (u.pathname === "/login" && req.method === "POST") {
            if (f.get("email") !== "a@x.io" || f.get("password") !== process.env.CRENEL_T_PE_PW) return send(200, "Invalid credentials");
            const id = `s${++logins}x`;
            // In "stale", the session opened before the claim still says the account is an ordinary one.
            sessions.set(id, { admin: mode === "stale" && logins === 1 ? false : admin });
            return send(302, "", { location: "/", "set-cookie": `sid=${id}; Path=/` });
          }
          if (u.pathname === "/login") return send(200, "<form method=post><input name=email><input name=password></form>");
          if (u.pathname === "/") return send(200, "home");
          if (u.pathname === "/profile" && req.method === "GET") return sess ? send(200, `<form method="post"><input name="nickname" value="A"></form>`) : send(302, "", { location: "/login" });
          if (u.pathname === "/profile" && req.method === "POST") {
            if (!sess) return send(302, "", { location: "/login" });
            const v = f.get("isAdmin");
            if (v !== null && mode === "sticky") { if (v === "1") admin = true; else sessions.delete(sid!); }
            if (v !== null && (mode === "ends" || mode === "at-login")) {
              const changed = (v === "1") !== admin;
              admin = v === "1";
              if (mode === "ends" && changed) sessions.delete(sid!);
            }
            return send(302, "", { location: "/profile" });
          }
          if (u.pathname === "/admin") {
            if (!sess) return send(302, "", { location: "/login" });
            return (mode === "ends" || mode === "sticky" ? admin : sess.admin) ? send(200, "<h1>All accounts</h1>") : send(403, "forbidden");
          }
          send(404, "nope");
        });
      });
      await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
      const base = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`;
      const dir = mkdtempSync(join(tmpdir(), "crenel-pe-relog-"));
      try {
        const login = { url: "/login", username: "a@x.io", passwordEnv: "CRENEL_T_PE_PW", usernameField: "email", passwordField: "password", format: "form" as const };
        const env: ValidatorEnv = { scope: new Scope({ allowedHosts: ["127.0.0.1"], allowPrivate: true, stagingUrl: base, allowActiveTesting: true }), projectDir: dir, stagingUrl: base, checks: [], options: { "authz-matrix": { accounts: { a: { login } } } } };
        const v = await validateClaim(claim("explore.priv-escalation", { updateUrl: "/profile", method: "POST", bodyType: "form", update: { nickname: "A" }, field: "isAdmin", value: "1", gateUrl: "/admin", as: "a" }), env);
        if (mode === "ends" || mode === "at-login") {
          assert.equal(v.state, "proven", `${mode}: ${v.reason}`);
          assert.match(v.reason, /logged in again with its own password/, mode);
          assert.match(v.reason, /restored to 0/, mode);
          assert.equal(admin, false, `${mode}: the account is not left an administrator`);
        } else if (mode === "sticky") {
          // Proven on the session that wrote; the dead session after the write-back is not taken for a restore.
          assert.equal(v.state, "proven", v.reason);
          assert.match(v.reason, /WARNING: "isAdmin" was written back to 0 but the gate still answers the account/);
          assert.doesNotMatch(v.reason, /restored to 0/);
        } else {
          assert.equal(v.state, "unproven", `${mode}: ${v.reason}`);
          // A new login alone opened the gate: the write is not what did it, and putting the field back shows it.
          assert.match(v.reason, mode === "stale" ? /was not shown to refuse it again/ : /still denies the account/, `${mode}: ${v.reason}`);
        }
        if (mode === "enforced") {
          // The form took the write and the gate refuses as before: tested and held. The same write sent as JSON is
          // redirected without being read: nothing was tested, and it is not called refuted.
          assert.equal(v.refuted, true, v.reason);
          const j = await validateClaim(claim("explore.priv-escalation", { updateUrl: "/profile", method: "POST", bodyType: "json", update: { nickname: "A" }, field: "isAdmin", value: "1", gateUrl: "/admin", as: "a" }), env);
          assert.equal(j.state, "unproven"); assert.notEqual(j.refuted, true, j.reason);
        }
      } finally { srv.close(); rmSync(dir, { recursive: true, force: true }); }
    }
  } finally { if (prevPw === undefined) delete process.env.CRENEL_T_PE_PW; else process.env.CRENEL_T_PE_PW = prevPw; }
});

test("priv-escalation: a refused write proves nothing, and a privilege that cannot be taken back is said so", async () => {
  // "refused": the profile write is answered 403, and the gate opens by itself after three reads (a timed grant).
  // "sticky": the write is stored, but the server never lets the flag go back to false.
  for (const mode of ["refused", "sticky"] as const) {
    let admin = false, reads = 0;
    const srv = createServer((req, res) => {
      const who = req.headers.authorization === "Bearer tok-a";
      const json = (st: number, b: unknown) => { res.writeHead(st, { "content-type": "application/json" }); res.end(JSON.stringify(b)); };
      if (req.url === "/api/me" && req.method === "GET") return who ? json(200, { name: "A", admin }) : json(401, {});
      if (req.url === "/api/me" && req.method === "PUT") {
        if (!who) return json(401, {});
        if (mode === "refused") { req.resume(); return json(403, { error: "read-only profile" }); }
        let c = ""; req.on("data", (d) => (c += d)); req.on("end", () => { let b: any = {}; try { b = JSON.parse(c); } catch {} if (b.admin === true) admin = true; json(200, { admin }); });
        return;
      }
      if (req.url === "/api/admin/stats") {
        if (!who) return json(401, {});
        if (mode === "refused") return ++reads > 2 ? json(200, { users: 99 }) : json(403, {});
        return admin ? json(200, { users: 99 }) : json(403, {});
      }
      return json(404, {});
    });
    await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
    const base = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`;
    const dir = mkdtempSync(join(tmpdir(), "crenel-pe-held-"));
    try {
      const env: ValidatorEnv = { scope: new Scope({ allowedHosts: ["127.0.0.1"], allowPrivate: true, stagingUrl: base, allowActiveTesting: true }), projectDir: dir, stagingUrl: base, checks: [], options: { "authz-matrix": { accounts: { a: { token: "tok-a" } } } } };
      const v = await validateClaim(claim("explore.priv-escalation", { updateUrl: "/api/me", update: {}, field: "admin", value: true, gateUrl: "/api/admin/stats", as: "a" }), env);
      if (mode === "refused") { assert.equal(v.state, "unproven", v.reason); assert.match(v.reason, /after a write the server refused \(HTTP 403\)/); }
      else { assert.equal(v.state, "proven", v.reason); assert.match(v.reason, /WARNING: "admin" was written back to false but the gate still answers the account/); }
    } finally { srv.close(); rmSync(dir, { recursive: true, force: true }); }
  }
});

test("data-exposure: a list returning two tenants' markers to A is surfaced as a lead (not proven); a single object or one marker is not", async () => {
  const srv = createServer((req, res) => {
    const who = req.headers.authorization === "Bearer tok-a" ? "a" : null;
    const json = (st: number, b: unknown) => { res.writeHead(st, { "content-type": "application/json" }); res.end(JSON.stringify(b)); };
    if (!who) return json(401, {});
    if (req.url === "/api/all-users") return json(200, { users: [{ id: 1, m: "mk_a" }, { id: 2, m: "mk_b" }, { id: 3, m: "mk_c" }] }); // leaks everyone
    if (req.url === "/api/my-profile") return json(200, { id: 1, m: "mk_a" }); // only A
    if (req.url === "/api/one-foreign") return json(200, { id: 2, m: "mk_b" }); // one other object (cross-actor's job)
    return json(404, {});
  });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`;
  const dir = mkdtempSync(join(tmpdir(), "crenel-dx2-"));
  try {
    const env: ValidatorEnv = { scope: new Scope({ allowedHosts: ["127.0.0.1"], allowPrivate: true, stagingUrl: base }), projectDir: dir, stagingUrl: base, checks: [],
      options: { "authz-matrix": { accounts: { a: { token: "tok-a", marker: "mk_a" }, b: { token: "tok-b", marker: "mk_b" }, c: { token: "tok-c", marker: "mk_c" } } } } };
    // Lead-only: an aggregate of several accounts' markers is surfaced for review, never proven (a team roster looks the same).
    const leak = await validateClaim(claim("explore.data-exposure", { url: "/api/all-users", as: "a" }), env);
    assert.equal(leak.state, "unproven", leak.reason);
    assert.match(leak.reason, /markers of 2 other accounts|other accounts/);
    assert.match(leak.reason, /entitled|review/i);
    assert.equal((await validateClaim(claim("explore.data-exposure", { url: "/api/my-profile", as: "a" }), env)).state, "unproven");
    assert.equal((await validateClaim(claim("explore.data-exposure", { url: "/api/one-foreign", as: "a" }), env)).state, "unproven", "a single foreign object is cross-actor, not aggregate exposure");
  } finally { srv.close(); rmSync(dir, { recursive: true, force: true }); }
});

test("bfla: a normal account reaching a flagged-admin function (anon+control denied) is proven; an enforced one is not", async () => {
  for (const vulnerable of [true, false]) {
    const srv = createServer((req, res) => {
      const who = req.headers.authorization === "Bearer tok-admin" ? "admin" : req.headers.authorization === "Bearer tok-a" ? "a" : null;
      const json = (st: number, b: unknown) => { res.writeHead(st, { "content-type": "application/json" }); res.end(JSON.stringify(b)); };
      if (req.url !== "/api/admin/users") return json(404, {});
      if (!who) return json(401, {});
      if (who === "admin" || vulnerable) return json(200, { users: [1, 2, 3], view: "admin" });
      return json(403, {});
    });
    await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
    const base = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`;
    const dir = mkdtempSync(join(tmpdir(), "crenel-bfla-"));
    try {
      const env: ValidatorEnv = { scope: new Scope({ allowedHosts: ["127.0.0.1"], allowPrivate: true, stagingUrl: base }), projectDir: dir, stagingUrl: base, checks: [],
        options: { "authz-matrix": { accounts: { a: { token: "tok-a" }, c: { token: "tok-admin", privileged: true } } } } };
      const v = await validateClaim(claim("explore.bfla", { url: "/api/admin/users", privileged: "c", normal: "a" }), env);
      assert.equal(v.state, vulnerable ? "proven" : "unproven", v.reason);
      if (vulnerable) assert.match(v.reason, /function-level/i);
    } finally { srv.close(); rmSync(dir, { recursive: true, force: true }); }
  }
});

test("bfla: without a flagged privileged account it stays a lead", async () => {
  const dir = mkdtempSync(join(tmpdir(), "crenel-bfla2-"));
  try {
    const env: ValidatorEnv = { scope: new Scope({ allowedHosts: ["127.0.0.1"], allowPrivate: true, stagingUrl: "http://127.0.0.1:1" }), projectDir: dir, stagingUrl: "http://127.0.0.1:1", checks: [],
      options: { "authz-matrix": { accounts: { a: { token: "tok-a" }, c: { token: "tok-c" } } } } };
    const v = await validateClaim(claim("explore.bfla", { url: "/api/admin/users", normal: "a" }), env);
    assert.equal(v.state, "unproven");
    assert.match(v.reason, /flagged accounts\.<x>\.privileged/);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test("injection timing: a param that sleeps proportionally to the payload is proven time-based; a constant endpoint is not", async () => {
  for (const vulnerable of [true, false]) {
    const srv = createServer((req, res) => {
      const u = new URL(req.url!, "http://x");
      const q = u.searchParams.get("id") ?? "";
      const m = /SLEEP\(([\d.]+)\)|pg_sleep\(([\d.]+)\)/i.exec(q);
      const secs = vulnerable && m ? Number(m[1] ?? m[2]) : 0;
      setTimeout(() => { res.writeHead(200, { "content-type": "application/json" }); res.end('{"ok":1}'); }, secs * 1000);
    });
    await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
    const base = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`;
    const dir = mkdtempSync(join(tmpdir(), "crenel-tm-"));
    try {
      const env: ValidatorEnv = { scope: new Scope({ allowedHosts: ["127.0.0.1"], allowPrivate: true, stagingUrl: base }), projectDir: dir, stagingUrl: base, checks: [], options: {} };
      const v = await validateClaim(claim("explore.injection", { url: "/q", param: "id", where: "query", value: "1", timing: true }), env);
      if (vulnerable) { assert.equal(v.state, "proven", v.reason); assert.match(v.reason, /time-based/i); }
      else assert.equal(v.state, "unproven", v.reason);
    } finally { srv.close(); rmSync(dir, { recursive: true, force: true }); }
  }
});

// False-positive resistance: endpoints that LOOK vulnerable but are not. A proven
// verdict on any of these would break the zero-false-positive invariant.
test("data-exposure: a PUBLIC catalog listing account markers to anonymous is a lead, not a proof", async () => {
  const srv = createServer((_req, res) => { res.writeHead(200, { "content-type": "application/json" }); res.end(JSON.stringify({ products: [{ name: "x", seller: "mk_b" }, { name: "y", seller: "mk_c" }] })); });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`;
  const dir = mkdtempSync(join(tmpdir(), "crenel-fp1-"));
  try {
    const env: ValidatorEnv = { scope: new Scope({ allowedHosts: ["127.0.0.1"], allowPrivate: true, stagingUrl: base }), projectDir: dir, stagingUrl: base, checks: [],
      options: { "authz-matrix": { accounts: { a: { token: "ta", marker: "mk_a" }, b: { token: "tb", marker: "mk_b" }, c: { token: "tc", marker: "mk_c" } } } } };
    const v = await validateClaim(claim("explore.data-exposure", { url: "/catalog", as: "a" }), env);
    assert.equal(v.state, "unproven", v.reason);
    assert.match(v.reason, /public aggregate|anonymous/i);
  } finally { srv.close(); rmSync(dir, { recursive: true, force: true }); }
});

test("user-enum: a uniform 401 carrying a fresh per-request token is not enumeration", async () => {
  let n = 0;
  const srv = createServer((req, res) => { let c = ""; req.on("data", (d) => (c += d)); req.on("end", () => { res.writeHead(401, { "content-type": "application/json" }); res.end(JSON.stringify({ error: "invalid", csrf: `tok${n++}-${Math.random()}` })); }); });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`;
  const dir = mkdtempSync(join(tmpdir(), "crenel-fp2-"));
  try {
    const env: ValidatorEnv = { scope: new Scope({ allowedHosts: ["127.0.0.1"], allowPrivate: true, stagingUrl: base, allowActiveTesting: true }), projectDir: dir, stagingUrl: base, checks: [], options: {} };
    const v = await validateClaim(claim("explore.user-enum", { url: "/login", existing: "real@corp.test", field: "email" }), env);
    assert.equal(v.state, "unproven", v.reason);
  } finally { srv.close(); rmSync(dir, { recursive: true, force: true }); }
});

test("bfla: a function open to every authenticated user (not a privileged boundary) is not proven", async () => {
  const srv = createServer((req, res) => { res.writeHead(req.headers.authorization ? 200 : 401, { "content-type": "application/json" }); res.end("{}"); });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`;
  const dir = mkdtempSync(join(tmpdir(), "crenel-fp3-"));
  try {
    const env: ValidatorEnv = { scope: new Scope({ allowedHosts: ["127.0.0.1"], allowPrivate: true, stagingUrl: base }), projectDir: dir, stagingUrl: base, checks: [],
      options: { "authz-matrix": { accounts: { a: { token: "ta" }, c: { token: "tc", privileged: true } } } } };
    const v = await validateClaim(claim("explore.bfla", { url: "/api/profile", privileged: "c", normal: "a" }), env);
    assert.equal(v.state, "unproven", v.reason);
  } finally { srv.close(); rmSync(dir, { recursive: true, force: true }); }
});

test("cross-actor-write: a DELETE that acks 200 but does not remove the object is not proven", async () => {
  const store = new Map<string, boolean>(); let id = 0;
  const srv = createServer((req, res) => {
    const m = /^\/notes\/(\d+)$/.exec(req.url ?? "");
    let c = ""; req.on("data", (d) => (c += d)); req.on("end", () => {
      const J = (st: number, b: unknown) => { res.writeHead(st, { "content-type": "application/json" }); res.end(JSON.stringify(b)); };
      if (req.url === "/notes" && req.method === "POST") { const k = String(++id); store.set(k, true); return J(201, { id }); }
      if (m) { if (req.method === "DELETE") return J(200, { ack: true }); return store.get(m[1]!) ? J(200, { id: Number(m[1]) }) : J(404, {}); }
      return J(404, {});
    });
  });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`;
  const dir = mkdtempSync(join(tmpdir(), "crenel-fp4-"));
  try {
    const env: ValidatorEnv = { scope: new Scope({ allowedHosts: ["127.0.0.1"], allowPrivate: true, stagingUrl: base, allowActiveTesting: true }), projectDir: dir, stagingUrl: base, checks: [],
      options: { "authz-matrix": { accounts: { a: { token: "ta" }, b: { token: "tb" } } } } };
    const v = await validateClaim(claim("explore.cross-actor-write", { createUrl: "/notes", createBody: {}, objectUrl: "/notes/:id", method: "DELETE", owner: "b", attacker: "a" }), env);
    assert.equal(v.state, "unproven", v.reason);
  } finally { srv.close(); rmSync(dir, { recursive: true, force: true }); }
});

test("cross-actor: identical PUBLIC content to A and B (a shared article, no owner marker) is not a cross-tenant leak", async () => {
  // Both accounts read the same help article; it is nobody's private object. A false "leak" here would be critical.
  const srv = createServer((req, res) => {
    const ok = req.headers.authorization === "Bearer ta" || req.headers.authorization === "Bearer tb";
    res.writeHead(ok ? 200 : 401, { "content-type": "application/json" });
    res.end(ok ? JSON.stringify({ id: 5, article: "shared help text for everyone" }) : "{}");
  });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`;
  const dir = mkdtempSync(join(tmpdir(), "crenel-fp5-"));
  try {
    const env: ValidatorEnv = { scope: new Scope({ allowedHosts: ["127.0.0.1"], allowPrivate: true, stagingUrl: base }), projectDir: dir, stagingUrl: base, checks: [],
      options: { "authz-matrix": { accounts: { a: { token: "ta" }, b: { token: "tb" } } } } };
    const v = await validateClaim(claim("explore.cross-actor", { url: "/help/5", attacker: "a", owner: "b" }), env);
    assert.equal(v.state, "unproven", v.reason);
  } finally { srv.close(); rmSync(dir, { recursive: true, force: true }); }
});

test("data-exposure: A's own team roster (entitled teammates) is a lead, never proven", async () => {
  // A legitimately sees its team's members (markers b, c); anon is denied. Indistinguishable from a leak, so never proven.
  const srv = createServer((req, res) => {
    const ok = req.headers.authorization === "Bearer ta";
    res.writeHead(ok ? 200 : 401, { "content-type": "application/json" });
    res.end(ok ? JSON.stringify({ team: [{ m: "mk_a" }, { m: "mk_b" }, { m: "mk_c" }] }) : "{}");
  });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`;
  const dir = mkdtempSync(join(tmpdir(), "crenel-fp6-"));
  try {
    const env: ValidatorEnv = { scope: new Scope({ allowedHosts: ["127.0.0.1"], allowPrivate: true, stagingUrl: base }), projectDir: dir, stagingUrl: base, checks: [],
      options: { "authz-matrix": { accounts: { a: { token: "ta", marker: "mk_a" }, b: { token: "tb", marker: "mk_b" }, c: { token: "tc", marker: "mk_c" } } } } };
    const v = await validateClaim(claim("explore.data-exposure", { url: "/my/team", as: "a" }), env);
    assert.equal(v.state, "unproven", v.reason);
    assert.match(v.reason, /entitled|review/i);
  } finally { srv.close(); rmSync(dir, { recursive: true, force: true }); }
});

test("secret: a Google/Firebase AIza key is a lead (public by design) unless liveness is enabled", async () => {
  const srv = createServer((_req, res) => { res.writeHead(200, { "content-type": "application/json" }); res.end(JSON.stringify({ apiKey: "AIzaSyA1234567890abcdefghijklmnopqrstuv" })); });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`;
  const dir = mkdtempSync(join(tmpdir(), "crenel-fp7-"));
  try {
    const env: ValidatorEnv = { scope: new Scope({ allowedHosts: ["127.0.0.1"], allowPrivate: true, stagingUrl: base }), projectDir: dir, stagingUrl: base, checks: [], options: {} };
    const v = await validateClaim(claim("explore.secret", { request: { url: "/firebase.json" } }), env);
    assert.equal(v.state, "unproven", v.reason);
    assert.match(v.reason, /public by design|Firebase|review/i);
  } finally { srv.close(); rmSync(dir, { recursive: true, force: true }); }
});

test("jwt-forge: a token held in a cookie is read and sent back there, and a page that answers everybody is judged by what it serves", async () => {
  const { createHmac } = await import("node:crypto");
  const strong = "k".repeat(48);
  const sign = (payload: object) => { const input = `${Buffer.from(JSON.stringify({ alg: "HS256", typ: "JWT" })).toString("base64url")}.${Buffer.from(JSON.stringify(payload)).toString("base64url")}`; return `${input}.${createHmac("sha256", strong).update(input).digest("base64url")}`; };
  const read = (t: string | undefined, check: boolean): Record<string, unknown> | null => { try { const p = (t ?? "").split("."); if (p.length !== 3 || (check && createHmac("sha256", strong).update(`${p[0]}.${p[1]}`).digest("base64url") !== p[2])) return null; return JSON.parse(Buffer.from(p[1]!, "base64url").toString("utf8")) as Record<string, unknown>; } catch { return null; } };
  const seen: string[] = [], sent: { path: string; token: string }[] = [];
  const srv = createServer((req, res) => {
    const u = new URL(req.url!, "http://x");
    const jar = Object.fromEntries((req.headers.cookie ?? "").split(";").map((c) => c.trim()).filter(Boolean).map((c) => { const i = c.indexOf("="); return [c.slice(0, i), c.slice(i + 1)]; })) as Record<string, string>;
    seen.push(`${u.pathname} ${req.headers.authorization ? "bearer" : "-"} ${Object.keys(jar).sort().join(",")}`);
    if (jar.jwt) sent.push({ path: u.pathname, token: jar.jwt });
    const html = (b: string, status = 200) => { res.writeHead(status, { "content-type": "text/html" }); res.end(`<!doctype html><html><body>${b}</body></html>`); };
    const admin = "<h1>Administration</h1><ul><li>ana</li><li>bob</li><li>carl</li></ul>", member = (c: Record<string, unknown>) => `<p>Member area of ${String(c.sub)}</p>`, visitor = "<p>Please sign in</p>";
    // An ordinary redirect on the way to the page (a trailing slash, a moved address).
    if (u.pathname === "/moved/panel") { res.writeHead(302, { location: "/loose/panel" }); return res.end(); }
    const m = /^\/(loose|strict|print|sid|any|gate)\/panel$/.exec(u.pathname);
    if (!m) return html("nope", 404);
    // Every page but /gate answers 200 to everybody; what it serves is all that tells who it took the request for.
    const c = read(jar.jwt, m[1] === "strict");
    if (m[1] === "sid") return html(jar.sid === "s-ana" ? "<p>Member area of ana</p>" : visitor);
    if (m[1] === "gate") return c ? html(member(c)) : html(visitor, 401);
    if (!c || typeof c.sub !== "string") return html(visitor);
    if (m[1] === "print") return html(`<p>Signed in as ${String(c.sub)}, role ${String(c.role).toUpperCase()}</p>`);
    if (m[1] === "any") return html(c.role === "user" ? member(c) : admin);
    return html(c.role === "admin" ? admin : member(c));
  });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`;
  const dir = mkdtempSync(join(tmpdir(), "crenel-jwtc-"));
  try {
    const token = sign({ sub: "ana", role: "user" });
    const env: ValidatorEnv = { scope: new Scope({ allowedHosts: ["127.0.0.1"], allowPrivate: true, stagingUrl: base }), projectDir: dir, stagingUrl: base, checks: [], options: { "authz-matrix": { accounts: { a: { cookie: `sid=s-ana; jwt=${token}` } } } } };
    const forge = (url: string, extra: Record<string, unknown> = {}) => validateClaim(claim("explore.jwt-forge", { url, as: "a", ...extra }), env);
    // The role claim, changed under the old signature, opens the administration page: judged by the page, not a status.
    const loose = await forge("/loose/panel", { override: { role: "admin" } });
    assert.equal(loose.state, "proven", loose.reason);
    assert.match(loose.reason, /claim followed without a verified signature.*value that cannot exist opens nothing/);
    assert.match(loose.evidence?.request ?? "", /token in the cookie "jwt", its claims changed \(role\)/);
    assert.ok(!JSON.stringify(loose).includes(token.split(".")[2]!), "no token in the verdict");
    // The token went in its cookie, next to the account's other cookie, and never as a bearer; the control without a token keeps the other cookie.
    assert.ok(seen.every((l) => !l.includes("bearer")));
    assert.ok(seen.includes("/loose/panel - jwt,sid") && seen.includes("/loose/panel - sid"), seen.join(" | "));
    // Without a claim to change there is nothing to judge on a page that answers everybody, and no forgery is sent to it.
    const before = seen.length, from = sent.length, bare = await forge("/loose/panel");
    assert.equal(bare.state, "unproven");
    assert.match(bare.reason, /give detail\.override/);
    assert.ok(seen.length - before <= 5, `${seen.length - before} requests`);
    // What went: the account's token, the same under a wrong signature, the same with one claim more, and a value
    // that is no token. Never a token whose header was rewritten (alg:none) or that was signed again (a weak secret).
    const [h, , sig] = token.split(".");
    for (const s of sent.slice(from).map((x) => x.token).filter((x) => x.split(".").length === 3)) {
      assert.equal(s.split(".")[0], h, "the header is the account's own");
      assert.ok(s === token || s.split(".")[2] === sig || s.split(".")[1] === token.split(".")[1], "the account's token, its payload under a wrong signature, or one claim more under its own signature");
    }
    // A server that checks the signature serves the changed token the visitor's page.
    const strict = await forge("/strict/panel", { override: { role: "admin" } });
    assert.equal(strict.state, "unproven", strict.reason);
    assert.match(strict.reason, /the signature is checked/);
    // A page that only prints the claim, even in another case, is the same page once the values are taken out.
    const print = await forge("/print/panel", { override: { role: "admin" } });
    assert.equal(print.state, "unproven", print.reason);
    assert.match(print.reason, /changes nothing in the page but its own value/);
    // A page decided by another cookie does not follow the token at all.
    assert.equal((await forge("/sid/panel", { override: { role: "admin" } })).state, "unproven");
    // A page that opens to any value but the ordinary one: the value that cannot exist gets it too, nothing is proven.
    const any = await forge("/any/panel", { override: { role: "admin" } });
    assert.equal(any.state, "unproven", any.reason);
    assert.match(any.reason, /value that cannot exist is served the same page/);
    // A page reached through a redirect is read where the redirect leads, as with a bearer.
    const moved = await forge("/moved/panel", { override: { role: "admin" } });
    assert.equal(moved.state, "proven", moved.reason);
    // A gated page with the token in a cookie: the existing oracle, through the cookie.
    const gate = await forge("/gate/panel");
    assert.equal(gate.state, "proven", gate.reason);
    assert.match(gate.reason, /signature not verified/);
  } finally { srv.close(); rmSync(dir, { recursive: true, force: true }); }
});

test("jwt-forge: a server that reads the claims and checks no signature is proven, by a wrong signature and by a changed claim", async () => {
  const { createHmac } = await import("node:crypto");
  const strong = "k".repeat(48);
  const sign = (payload: object, secret = strong) => { const input = `${Buffer.from(JSON.stringify({ alg: "HS256", typ: "JWT" })).toString("base64url")}.${Buffer.from(JSON.stringify(payload)).toString("base64url")}`; return `${input}.${createHmac("sha256", secret).update(input).digest("base64url")}`; };
  const claims = (h: string | undefined): Record<string, unknown> | null => { try { const p = (h ?? "").replace(/^Bearer /, "").split("."); return p.length === 3 ? JSON.parse(Buffer.from(p[1]!, "base64url").toString("utf8")) as Record<string, unknown> : null; } catch { return null; } };
  const verified = (h: string | undefined): Record<string, unknown> | null => { const t = (h ?? "").replace(/^Bearer /, ""), p = t.split("."); if (p.length !== 3) return null; return createHmac("sha256", strong).update(`${p[0]}.${p[1]}`).digest("base64url") === p[2] ? claims(h) : null; };
  const srv = createServer((req, res) => {
    const u = new URL(req.url!, "http://x");
    const json = (s: number, b: unknown) => { res.writeHead(s, { "content-type": "application/json" }); res.end(JSON.stringify(b)); };
    // /loose/*: the claims are read, the signature never. /strict/*: the signature is checked first.
    const m = /^\/(loose|strict|any)\/(me|admin)$/.exec(u.pathname);
    if (!m) return json(404, {});
    if (m[1] === "any") return req.headers.authorization ? json(200, { ok: true }) : json(401, {});
    const c = m[1] === "loose" ? claims(req.headers.authorization) : verified(req.headers.authorization);
    if (!c || typeof c.sub !== "string") return json(401, { error: "token required" });
    if (m[2] === "admin" && c.admin !== true) return json(403, { error: "admins only" });
    return json(200, { sub: c.sub, admin: c.admin === true });
  });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`;
  const dir = mkdtempSync(join(tmpdir(), "crenel-jwtu-"));
  try {
    const token = sign({ sub: "ana", admin: false });
    const env: ValidatorEnv = { scope: new Scope({ allowedHosts: ["127.0.0.1"], allowPrivate: true, stagingUrl: base }), projectDir: dir, stagingUrl: base, checks: [], options: { "authz-matrix": { accounts: { a: { token } } } } };
    const me = await validateClaim(claim("explore.jwt-forge", { url: "/loose/me", as: "a" }), env);
    assert.equal(me.state, "proven", me.reason);
    assert.match(me.reason, /signature not verified.*also with a changed payload/);
    assert.ok(!JSON.stringify(me).includes(token.split(".")[2]!), "no token in the verdict");
    // Where the account's own token is refused, the changed claim under the old signature opens the gate.
    const admin = await validateClaim(claim("explore.jwt-forge", { url: "/loose/admin", as: "a", override: { admin: true } }), env);
    assert.equal(admin.state, "proven", admin.reason);
    assert.match(admin.reason, /account's own token is refused \(HTTP 403\)/);
    // The evidence names the request that was accepted: the changed claims, not a wrong signature on the old ones.
    assert.match(admin.evidence?.request ?? "", /its claims changed \(admin\)/);
    assert.doesNotMatch(me.evidence?.request ?? "", /claims changed/);
    // An override that changes nothing is the account's own token: no changed claim, nothing proven by it.
    assert.equal((await validateClaim(claim("explore.jwt-forge", { url: "/loose/admin", as: "a", override: { admin: false } }), env)).state, "unproven");
    // The same gate without a claim to change: nothing to try, and nothing proven.
    assert.equal((await validateClaim(claim("explore.jwt-forge", { url: "/loose/admin", as: "a" }), env)).state, "unproven");
    // A server that checks the signature, and one that takes any bearer: never proven.
    assert.equal((await validateClaim(claim("explore.jwt-forge", { url: "/strict/me", as: "a" }), env)).state, "unproven");
    assert.equal((await validateClaim(claim("explore.jwt-forge", { url: "/strict/admin", as: "a", override: { admin: true } }), env)).state, "unproven");
    const any = await validateClaim(claim("explore.jwt-forge", { url: "/any/me", as: "a" }), env);
    assert.equal(any.state, "unproven");
    assert.match(any.reason, /takes any bearer/);
  } finally { srv.close(); rmSync(dir, { recursive: true, force: true }); }
});

test("jwt-forge: a correctly-implemented HS256 server (strong secret) yields no forgery", async () => {
  const crypto = await import("node:crypto");
  const secret = crypto.randomBytes(32).toString("hex");
  const b64 = (o: unknown) => Buffer.from(JSON.stringify(o)).toString("base64url");
  const sign = (p: unknown) => { const h = b64({ alg: "HS256", typ: "JWT" }), bod = b64(p); return `${h}.${bod}.${crypto.createHmac("sha256", secret).update(`${h}.${bod}`).digest("base64url")}`; };
  const tok = sign({ sub: "a" });
  const srv = createServer((req, res) => {
    const a = (req.headers.authorization || "").replace("Bearer ", "").split(".");
    const J = (st: number) => { res.writeHead(st, { "content-type": "application/json" }); res.end("{}"); };
    if (a.length !== 3) return J(401);
    try { if (JSON.parse(Buffer.from(a[0]!, "base64url").toString()).alg !== "HS256") return J(401);
      return crypto.createHmac("sha256", secret).update(`${a[0]}.${a[1]}`).digest("base64url") === a[2] ? J(200) : J(401);
    } catch { return J(401); }
  });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`;
  const dir = mkdtempSync(join(tmpdir(), "crenel-fp8-"));
  try {
    const env: ValidatorEnv = { scope: new Scope({ allowedHosts: ["127.0.0.1"], allowPrivate: true, stagingUrl: base }), projectDir: dir, stagingUrl: base, checks: [], options: { "authz-matrix": { accounts: { a: { token: tok } } } } };
    assert.equal((await validateClaim(claim("explore.jwt-forge", { url: "/api/x", as: "a" }), env)).state, "unproven");
  } finally { srv.close(); rmSync(dir, { recursive: true, force: true }); }
});

test("graphql: a REST endpoint that echoes an array body is not query batching", async () => {
  const srv = createServer((req, res) => {
    let c = ""; req.on("data", (d) => (c += d)); req.on("end", () => {
      res.writeHead(200, { "content-type": "application/json" });
      try { const j = JSON.parse(c); if (Array.isArray(j)) return res.end(JSON.stringify(j.map(() => ({ received: true })))); } catch { /* */ }
      res.end(JSON.stringify({ hello: "a REST api, not graphql" }));
    });
  });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`;
  const dir = mkdtempSync(join(tmpdir(), "crenel-fp9-"));
  try {
    const env: ValidatorEnv = { scope: new Scope({ allowedHosts: ["127.0.0.1"], allowPrivate: true, stagingUrl: base, allowActiveTesting: true }), projectDir: dir, stagingUrl: base, checks: [], options: {} };
    assert.equal((await validateClaim(claim("explore.graphql", { url: "/api/items" }), env)).state, "unproven");
  } finally { srv.close(); rmSync(dir, { recursive: true, force: true }); }
});

test("explore.flag proves a CTF flag retrieved by replay, and refuses an echo of our own input", async () => {
  const srv = createServer((req, res) => {
    const u = new URL(req.url!, "http://x");
    res.writeHead(200, { "content-type": "text/html" });
    if (u.pathname === "/admin/draft") return res.end("<textarea>flag{5f7d543b-2625-4b62-8373}</textarea>");
    if (u.pathname === "/echo") return res.end(`you searched: ${u.searchParams.get("q") ?? ""}`);
    res.end("nothing here");
  });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`;
  try {
    const env: ValidatorEnv = { scope: new Scope({ allowedHosts: ["127.0.0.1"], allowPrivate: true, stagingUrl: base }), projectDir: ".", stagingUrl: base, checks: [], options: {} };
    const proven = await validateClaim(claim("explore.flag", { request: { method: "GET", url: "/admin/draft" } }), env);
    assert.equal(proven.state, "proven");
    assert.match(proven.reason, /flag\{5f7d543b/);
    const echo = await validateClaim(claim("explore.flag", { request: { method: "GET", url: "/echo?q=flag{aaaa-1111-bbbb}" } }), env);
    assert.equal(echo.state, "unproven");
    const none = await validateClaim(claim("explore.flag", { request: { method: "GET", url: "/nope" } }), env);
    assert.equal(none.state, "unproven");
  } finally { srv.close(); }
});

test("cross-actor-write: an object addressed by a slug is attacked through detail.idField; without it the id leads nowhere", async () => {
  const posts = new Map<string, string>(); let n = 0;
  const srv = createServer((req, res) => {
    const m = /^\/posts\/([a-z0-9-]+)$/.exec(req.url ?? "");
    const who = req.headers.authorization;
    let c = ""; req.on("data", (d) => (c += d)); req.on("end", () => {
      const J = (st: number, b: unknown) => { res.writeHead(st, { "content-type": "application/json" }); res.end(JSON.stringify(b)); };
      if (!who) return J(401, {});
      if (req.url === "/posts" && req.method === "POST") { const slug = `post-${++n}-x`; posts.set(slug, who); return J(201, { post: { id: n + 1000, slug } }); }
      if (m && req.method === "DELETE") { posts.delete(m[1]!); return J(200, {}); } // no owner check
      if (m) return posts.has(m[1]!) ? J(200, { post: { slug: m[1] } }) : J(404, {});
      return J(404, {});
    });
  });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`;
  const dir = mkdtempSync(join(tmpdir(), "crenel-slug-"));
  try {
    const env: ValidatorEnv = { scope: new Scope({ allowedHosts: ["127.0.0.1"], allowPrivate: true, stagingUrl: base, allowActiveTesting: true }), projectDir: dir, stagingUrl: base, checks: [],
      options: { "authz-matrix": { accounts: { a: { token: "ta" }, b: { token: "tb" } } } } };
    const d = { createUrl: "/posts", createBody: {}, objectUrl: "/posts/:id", method: "DELETE", owner: "b", attacker: "a" };
    assert.equal((await validateClaim(claim("explore.cross-actor-write", d), env)).state, "unproven");
    const v = await validateClaim(claim("explore.cross-actor-write", { ...d, idField: "slug" }), env);
    assert.equal(v.state, "proven", v.reason);
  } finally { srv.close(); rmSync(dir, { recursive: true, force: true }); }
});

test("cross-actor-write: a field named with no value still gets one, so a PATCH with no owner check is proven", async () => {
  const notes = new Map<string, { owner: string; content: string }>(); let n = 0;
  const srv = createServer((req, res) => {
    const m = /^\/memo\/(\d+)$/.exec(req.url ?? ""); const who = req.headers.authorization;
    let c = ""; req.on("data", (d) => (c += d)); req.on("end", () => {
      const J = (st: number, b: unknown) => { res.writeHead(st, { "content-type": "application/json" }); res.end(JSON.stringify(b)); };
      if (!who) return J(401, {});
      if (req.url === "/memo" && req.method === "POST") { const id = String(++n); notes.set(id, { owner: who, content: (JSON.parse(c || "{}") as { content?: string }).content ?? "" }); return J(200, { data: { id: n } }); }
      const note = m ? notes.get(m[1]!) : undefined;
      if (!note) return J(404, {});
      if (req.method === "PATCH") { const b = JSON.parse(c || "{}") as { content?: string }; if (typeof b.content === "string") note.content = b.content; return J(200, { data: note }); } // no owner check
      if (req.method === "DELETE") { notes.delete(m![1]!); return J(200, true); }
      return note.owner === who ? J(200, { data: { content: note.content } }) : J(403, {});
    });
  });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`;
  const dir = mkdtempSync(join(tmpdir(), "crenel-noval-"));
  try {
    const env: ValidatorEnv = { scope: new Scope({ allowedHosts: ["127.0.0.1"], allowPrivate: true, stagingUrl: base, allowActiveTesting: true }), projectDir: dir, stagingUrl: base, checks: [],
      options: { "authz-matrix": { accounts: { a: { token: "ta" }, b: { token: "tb" } } } } };
    const v = await validateClaim(claim("explore.cross-actor-write", { createUrl: "/memo", createBody: { content: "__UNIQUE__" }, objectUrl: "/memo/:id", method: "PATCH", field: "content", owner: "b", attacker: "a" }), env);
    assert.equal(v.state, "proven", v.reason);
  } finally { srv.close(); rmSync(dir, { recursive: true, force: true }); }
});

test("cross-actor-write: an API that creates with PUT and updates with POST is tested with its own verbs", async () => {
  for (const checks of [false, true]) {
    const store = new Map<string, { id: number; title: string; owner: string }>(); let id = 0;
    const who = (h?: string) => (h === "Bearer ta" ? "a" : h === "Bearer tb" ? "b" : undefined);
    const srv = createServer((req, res) => {
      const m = /^\/projects\/(\d+)$/.exec(req.url ?? "");
      let c = ""; req.on("data", (d) => (c += d)); req.on("end", () => {
        const J = (st: number, b: unknown) => { res.writeHead(st, { "content-type": "application/json" }); res.end(JSON.stringify(b)); };
        const me = who(req.headers.authorization);
        if (req.url === "/projects" && req.method === "PUT") { if (!me) return J(401, {}); const o = { id: ++id, title: (JSON.parse(c || "{}") as { title?: string }).title ?? "", owner: me }; store.set(String(id), o); return J(201, o); }
        if (m) {
          const o = store.get(m[1]!);
          if (!o) return J(404, {});
          if (!me) return J(401, {});
          if (req.method === "GET") return o.owner === me ? J(200, o) : J(403, {});
          if (req.method === "POST") { if (checks && o.owner !== me) return J(403, {}); o.title = (JSON.parse(c || "{}") as { title?: string }).title ?? o.title; return J(200, o); }
          if (req.method === "DELETE") { if (o.owner !== me) return J(403, {}); store.delete(m[1]!); return J(200, {}); }
        }
        return J(404, {}); // a POST on the collection does not exist
      });
    });
    await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
    const base = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`;
    const dir = mkdtempSync(join(tmpdir(), "crenel-putcreate-"));
    try {
      const env: ValidatorEnv = { scope: new Scope({ allowedHosts: ["127.0.0.1"], allowPrivate: true, stagingUrl: base, allowActiveTesting: true }), projectDir: dir, stagingUrl: base, checks: [],
        options: { "authz-matrix": { accounts: { a: { token: "ta" }, b: { token: "tb" } } } } };
      const d = { createUrl: "/projects", createMethod: "PUT", createBody: { title: "__UNIQUE__" }, objectUrl: "/projects/:id", method: "POST", field: "title", owner: "b", attacker: "a" };
      const v = await validateClaim(claim("explore.cross-actor-write", d), env);
      assert.equal(v.state, checks ? "unproven" : "proven", v.reason);
      if (checks) assert.equal(v.refuted, true, "the owner check held: a negative result");
      else assert.match(v.reason, /attacker's POST/);
      // Without createMethod the create is a POST, which this API does not have: nothing to attack, and not a refutation.
      const w = await validateClaim(claim("explore.cross-actor-write", { ...d, createMethod: undefined }), env);
      assert.equal(w.state, "unproven"); assert.equal(w.refuted, undefined);
      assert.equal(store.size, 0, "the test objects were removed");
    } finally { srv.close(); rmSync(dir, { recursive: true, force: true }); }
  }
});

test("probeBreaker: probing stops when the first request times out, or after two timeouts in a row; an error that is not a timeout never stops it", async () => {
  // What the scoped client throws when a target does not answer: an AbortError whose cause is the timeout.
  const timedOut = Object.assign(new Error("The operation was aborted"), { name: "AbortError", code: "ABORT_ERR", cause: Object.assign(new Error("The operation was aborted due to timeout"), { name: "TimeoutError" }) });
  assert.equal(isTimeout(timedOut), true);
  assert.equal(isTimeout(Object.assign(new Error("The operation was aborted"), { name: "AbortError" })), false, "the kill switch is not a timeout");
  assert.equal(isTimeout(new Error("connect ECONNREFUSED")), false);
  const timeout = () => Promise.reject(timedOut);
  const refused = () => Promise.reject(new Error("connect ECONNREFUSED"));
  let sent = 0;
  const ok = () => { sent++; return Promise.resolve(200); };

  const first = probeBreaker("host");
  await assert.rejects(first.run(timeout));
  assert.match(first.halted() ?? "", /before any was answered/);
  await assert.rejects(first.run(ok), /stopped answering/);
  assert.equal(sent, 0, "nothing is sent once probing has stopped");

  const later = probeBreaker("q");
  assert.equal(await later.run(ok), 200);
  await assert.rejects(later.run(timeout));
  assert.equal(later.halted(), null, "one slow answer is not a hung target");
  assert.equal(await later.run(ok), 200);
  await assert.rejects(later.run(timeout));
  await assert.rejects(later.run(refused));
  await assert.rejects(later.run(timeout));
  assert.match(later.halted() ?? "", /two timeouts in a row/);

  const errors = probeBreaker("q");
  for (let i = 0; i < 5; i++) await assert.rejects(errors.run(refused));
  assert.equal(errors.halted(), null);
});

test("signup-privilege: two accounts signed up alike but for one field, and only that one reaches the gate", async () => {
  // A page application: form login (a cookie), sign-up at /register, an admin page that sends a member home and a
  // visitor to the login. "takes": the sign-up stores is_admin. "ignores": it does not. "all": every new account is
  // an administrator. "open": the page answers any signed-in account. "nologin": new accounts cannot sign in.
  // "samecookie": the login sets a cookie and redirects alike whatever the password. "strict": a body with the
  // field is refused. Every form carries an anti-forgery token of its page.
  const prev = process.env.CRENEL_T_SIGNUP_PW;
  process.env.CRENEL_T_SIGNUP_PW = "pw-of-a";
  try {
    for (const mode of ["takes", "ignores", "all", "open", "nologin", "samecookie", "strict"] as const) {
      const users = new Map<string, { pw: string; admin: boolean }>([["a@x.io", { pw: "pw-of-a", admin: false }]]);
      const sessions = new Map<string, string>();
      let n = 0, signups = 0;
      const srv = createServer((req, res) => {
        const u = new URL(req.url!, "http://x");
        const cookies = Object.fromEntries((req.headers.cookie ?? "").split(/;\s*/).filter(Boolean).map((c) => c.split("=") as [string, string]));
        const who = sessions.get(cookies.sid ?? ""), me = who ? users.get(who) : undefined;
        const send = (st: number, b: string, h: Record<string, string | string[]> = {}) => { res.writeHead(st, { "content-type": "text/html", ...h }); res.end(b); };
        const form = (action: string) => send(200, `<html><form method="post" action="${action}"><input type="hidden" name="_tok" value="tok-Zq7pL0mNw3XeR8tYu2IoB5vC"><input name="email"><input name="password" type="password"></form></html>`);
        if (req.method === "GET" && u.pathname === "/") return send(200, `<html><a href="/login">in</a> <a href="/register">new</a></html>`);
        if (req.method === "GET" && (u.pathname === "/login" || u.pathname === "/register")) return form(u.pathname);
        if (req.method === "GET" && u.pathname === "/home") return send(200, "<html>home</html>");
        if (req.method === "GET" && u.pathname === "/admin") return !me ? send(302, "", { location: "/login" }) : me.admin || mode === "open" ? send(200, "<html>every account</html>") : send(302, "", { location: "/home" });
        if (req.method !== "POST") return send(404, "nope");
        let c = ""; req.on("data", (d) => (c += d)); req.on("end", () => {
          const f = new URLSearchParams(c);
          if (f.get("_tok") !== "tok-Zq7pL0mNw3XeR8tYu2IoB5vC") return send(419, "page expired");
          if (u.pathname === "/register") {
            if (!f.get("email") || !f.get("password") || f.get("password") !== f.get("password_confirmation")) return send(422, "invalid");
            if (mode === "strict" && f.has("is_admin")) return send(422, "unknown field");
            signups++;
            users.set(f.get("email")!, { pw: f.get("password")!, admin: mode === "all" || (mode === "takes" && f.get("is_admin") === "1") });
            return send(302, "", { location: "/login" });
          }
          if (u.pathname === "/login") {
            const x = users.get(f.get("email") ?? ""), ok = !!x && x.pw === f.get("password") && (mode !== "nologin" || f.get("email") === "a@x.io");
            if (mode === "samecookie") { const sid = `s${++n}`; if (ok) sessions.set(sid, f.get("email")!); return send(302, "", { location: "/home", "set-cookie": `sid=${sid}; Path=/` }); }
            if (!ok) return send(302, "", { location: "/login" });
            const sid = `s${++n}`; sessions.set(sid, f.get("email")!);
            return send(302, "", { location: "/home", "set-cookie": `sid=${sid}; Path=/` });
          }
          return send(404, "nope");
        });
      });
      await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
      const base = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`;
      const dir = mkdtempSync(join(tmpdir(), "crenel-signup-"));
      try {
        const login = { url: "/login", username: "a@x.io", passwordEnv: "CRENEL_T_SIGNUP_PW", usernameField: "email", passwordField: "password", format: "form" as const };
        const env: ValidatorEnv = { scope: new Scope({ allowedHosts: ["127.0.0.1"], allowPrivate: true, stagingUrl: base, allowActiveTesting: true }), projectDir: dir, stagingUrl: base, checks: [], options: { "authz-matrix": { accounts: { a: { login } } } } };
        const detail = { url: "/register", body: { email: "__UNIQUE__@crenel.test", password: "__PASSWORD__", password_confirmation: "__PASSWORD__" }, field: "is_admin", value: "1", gateUrl: "/admin" };
        const v = await validateClaim(claim("explore.signup-privilege", detail), env);
        assert.equal(v.state, mode === "takes" ? "proven" : "unproven", `${mode}: ${v.reason}`);
        const made = [...users.keys()].filter((k) => k !== "a@x.io");
        if (mode === "takes") {
          assert.match(v.reason, /^Privilege at sign-up at \/register: the gate refuses a caller with no session \(HTTP 302 to \/login\), the declared account \(HTTP 302 to \/home\) and an account signed up as the form is \(HTTP 302 to \/home, before and after\), and answers the account signed up with the field \(HTTP 200\)/);
          assert.equal(signups, 2);
          for (const m of made) assert.ok(v.left?.includes(`"${m}"`), "each account left on the target is named");
          assert.doesNotMatch(JSON.stringify(v), /Cr-9a/, "no password of a created account is in the verdict");
        }
        if (mode === "ignores") { assert.equal(v.refuted, true, v.reason); assert.match(v.reason, /still refuses the account signed up with the field \(HTTP 302 to \/home\)/); assert.equal(signups, 2); assert.ok(v.left); }
        // Every new account is an administrator: the field is not what opens the gate, and no second account is made.
        if (mode === "all") { assert.match(v.reason, /without the field reaches the gate/); assert.equal(signups, 1); assert.notEqual(v.refuted, true); }
        // Not a boundary an ordinary account is behind: nothing is created.
        if (mode === "open") { assert.match(v.reason, /does not refuse the declared account/); assert.equal(signups, 0); assert.equal(v.left, undefined); }
        if (mode === "nologin") { assert.match(v.reason, /did not get a session from the declared login/); assert.equal(signups, 1); }
        if (mode === "samecookie") { assert.match(v.reason, /as it answers a wrong one/); assert.equal(signups, 1); }
        if (mode === "strict") { assert.match(v.reason, /refused once the field was added \(HTTP 422, against 302 without it\)/); assert.equal(signups, 1); assert.notEqual(v.state, "proven"); }
        // A sign-up the server refuses as written tested nothing, and says what to check.
        if (mode === "takes") {
          const bad = await validateClaim(claim("explore.signup-privilege", { ...detail, body: { email: "__UNIQUE__@crenel.test", password: "__PASSWORD__" } }), env);
          assert.match(bad.reason, /^the sign-up was refused \(HTTP 422, sent as form\) before the field was added: nothing was tested/);
          assert.equal(bad.left, undefined);
          // A gate on another origin, even an allowed one, is never read with a new account's session: nothing is sent.
          const before = signups;
          const away = await validateClaim(claim("explore.signup-privilege", { ...detail, gateUrl: "http://127.0.0.1:9/admin" }), env);
          assert.match(away.reason, /the gate is read only on the declared stagingUrl's origin/);
          assert.equal(signups, before);
          // Without active mode nothing is sent.
          const ro = await validateClaim(claim("explore.signup-privilege", detail), { ...env, scope: new Scope({ allowedHosts: ["127.0.0.1"], allowPrivate: true, stagingUrl: base }) });
          assert.match(ro.reason, /needs allowActiveTesting/);
          assert.equal(signups, before);
        }
      } finally { srv.close(); rmSync(dir, { recursive: true, force: true }); }
    }
  } finally { if (prev === undefined) delete process.env.CRENEL_T_SIGNUP_PW; else process.env.CRENEL_T_SIGNUP_PW = prev; }
});

test("one session per account: a proof that logs a declared account in does not leave the run holding a closed session", async () => {
  // Each login of an account closes its earlier session. The login sets a cookie whatever the password (so a guess is
  // judged by the declared accounts' own logins), /me names the signed-in account and answers 404 to anyone else.
  const prev = { a: process.env.CRENEL_T_ONE_A, b: process.env.CRENEL_T_ONE_B };
  process.env.CRENEL_T_ONE_A = "pw-of-a-Zq7"; process.env.CRENEL_T_ONE_B = "pw-of-b-Lm3";
  const pw: Record<string, string> = { amelie: "pw-of-a-Zq7", basile: "pw-of-b-Lm3", carole: "not-in-any-list-9fK2" };
  const live = new Map<string, string>(); // account -> its one session
  let n = 0, logins = 0;
  const srv = createServer((req, res) => {
    const u = new URL(req.url!, "http://x");
    const sid = /(?:^|;\s*)sid=([^;]+)/.exec(req.headers.cookie ?? "")?.[1];
    const who = [...live.entries()].find(([, s]) => s === sid)?.[0];
    const send = (st: number, b: string, h: Record<string, string | string[]> = {}) => { res.writeHead(st, { "content-type": "text/html", ...h }); res.end(b); };
    if (req.method === "GET" && u.pathname === "/") return send(200, `<html><a href="/login">in</a></html>`);
    // A visitor gets a cookie from its first page: the session-fixation proof has one to bring to the login.
    if (req.method === "GET" && u.pathname === "/login") return send(200, `<html><form method="post" action="/login"><input name="login"><input name="password" type="password"></form></html>`, sid ? {} : { "set-cookie": `sid=v${++n}; Path=/` });
    if (req.method === "GET" && u.pathname === "/me") return who ? send(200, `<html>signed in as ${who}</html>`) : send(404, "not found");
    if (req.method === "POST" && u.pathname === "/note") return who ? send(200, "saved") : send(404, "not found");
    if (req.method === "POST" && u.pathname === "/login") {
      let c = ""; req.on("data", (d) => (c += d)); req.on("end", () => {
        const f = new URLSearchParams(c), name = f.get("login") ?? "";
        if (pw[name] === undefined || pw[name] !== f.get("password")) return send(200, "<html>Login failed!</html>", { "set-cookie": `pre=${++n}; Path=/` });
        logins++;
        const s = `s${++n}`; live.set(name, s);
        return send(302, "", { location: "/", "set-cookie": [`pre=${n}; Path=/`, `sid=${s}; Path=/`] });
      });
      return;
    }
    return send(404, "not found");
  });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`;
  const dir = mkdtempSync(join(tmpdir(), "crenel-one-session-"));
  try {
    const flow = (username: string, passwordEnv: string) => ({ url: "/login", username, passwordEnv, usernameField: "login", passwordField: "password", format: "form" as const });
    const env: ValidatorEnv = { scope: new Scope({ allowedHosts: ["127.0.0.1"], allowPrivate: true, stagingUrl: base, allowActiveTesting: true }), projectDir: dir, stagingUrl: base, checks: [], options: { "authz-matrix": { accounts: { a: { login: flow("amelie", "CRENEL_T_ONE_A") }, b: { login: flow("basile", "CRENEL_T_ONE_B") } } } } };
    const me = async (k: "a" | "b") => { const r = await sendAs({ url: "/me", method: "GET", as: k }, k, env); return `${r.status} ${r.body}`; };
    assert.match(await me("a"), /^200 .*signed in as amelie/);
    assert.match(await me("b"), /^200 .*signed in as basile/);
    // A guess at another account's password: judged by the declared accounts' own logins, which open new sessions.
    const before = logins;
    const weak = await validateClaim(claim("explore.weak-credential", { username: "carole" }), env);
    assert.equal(weak.state, "unproven", weak.reason);
    assert.ok(logins > before, "the proof logged a declared account in");
    assert.match(await me("a"), /^200 .*signed in as amelie/, "account A is logged in again, not left on a closed session");
    assert.match(await me("b"), /^200 .*signed in as basile/);
    // The forged-write proof logs the account in for its own browser: same care.
    let at = logins;
    await validateClaim(claim("explore.csrf", { url: "/note", method: "POST", body: { text: "__UNIQUE__" }, bodyType: "form", readUrl: "/me", as: "a" }), env);
    assert.ok(logins > at, "the forged-write proof logged account A in");
    assert.match(await me("a"), /^200 .*signed in as amelie/);
    // So does the proof that the login keeps a visitor's cookie.
    at = logins;
    const fix = await validateClaim(claim("explore.session-fixation", { as: "b", url: "/me" }), env);
    assert.ok(logins > at, `the session-fixation proof logged account B in: ${fix.reason}`);
    assert.match(await me("b"), /^200 .*signed in as basile/);
  } finally {
    srv.close(); rmSync(dir, { recursive: true, force: true });
    for (const [k, v] of [["CRENEL_T_ONE_A", prev.a], ["CRENEL_T_ONE_B", prev.b]] as const) { if (v === undefined) delete process.env[k]; else process.env[k] = v; }
  }
});

test("familiesWithin: each family whole or not at all, in the validator's order, within what is left", () => {
  const sum = (ks: readonly (typeof INJECTION_KINDS)[number][]) => ks.reduce((n, k) => n + INJECTION_KIND_COST[k], 0);
  assert.deepEqual(familiesWithin(3), []);
  assert.deepEqual(familiesWithin(22), ["xss", "template", "command"]);
  assert.deepEqual(familiesWithin(INJECTION_KIND_COST.sql), ["sql"]);
  assert.deepEqual(familiesWithin(INJECTION_KIND_COST.sql + INJECTION_KIND_COST.xss), ["sql", "xss"]);
  // The time-based probes go with the SQL family: asked for, they are reserved with it or the family is left out.
  assert.deepEqual(familiesWithin(INJECTION_KIND_COST.sql, true), ["xss", "template", "command", "nosql"]);
  for (let left = 0; left <= 140; left++) {
    assert.ok(sum(familiesWithin(left)) <= left, `never more than the ${left} left`);
    const timed = familiesWithin(left, true);
    assert.ok(sum(timed) + (timed.includes("sql") ? INJECTION_TIMING_COST : 0) <= left, `never more than the ${left} left, the time-based probes counted`);
  }
  // A family the claim cannot use takes no room: what it would have taken goes to the next one that fits.
  assert.deepEqual(familiesWithin(INJECTION_KIND_COST.template + INJECTION_KIND_COST.xss, false, ["xss"]), ["template"]);
  assert.deepEqual(familiesWithin(INJECTION_KIND_COST.template + INJECTION_KIND_COST.command, false, ["xss"]), ["template", "command"]);
  assert.deepEqual(familiesWithin(1000).slice().sort(), [...INJECTION_KINDS].sort());
});

test("injection: a partial sweep says so on every way out, and never counts the reflection probes for a cookie", async () => {
  let hits = 0;
  const srv = createServer((_req, res) => { hits++; res.writeHead(404, { "content-type": "text/html" }); res.end("<p>not found</p>"); });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`;
  try {
    const env: ValidatorEnv = { scope: new Scope({ allowedHosts: ["127.0.0.1"], allowPrivate: true, stagingUrl: base }), projectDir: ".", stagingUrl: base, checks: [], options: {}, injectionFamilies: ["xss", "template"] };
    const gone = await validateClaim({ id: "c", class: "explore.injection", source: "llm", detail: { url: "/gone", param: "q" } }, env);
    assert.match(gone.reason, /every probe was answered HTTP 404/);
    assert.match(gone.reason, /Only the xss, template probes were sent: the request budget did not hold the others \(sql, nosql, command, code\)/);
    hits = 0;
    const cookie = await validateClaim({ id: "c", class: "explore.injection", source: "llm", detail: { url: "/gone", param: "lang", where: "cookie" } }, env);
    assert.match(cookie.reason, /Only the template probes were sent: the request budget did not hold the others \(sql, nosql, xss, command, code\)/);
    assert.ok(hits <= INJECTION_KIND_COST.template, `${hits} requests`);
    // A named family is untouched by the run's selection.
    assert.doesNotMatch((await validateClaim({ id: "c", class: "explore.injection", source: "llm", detail: { url: "/gone", param: "q", kind: "command" } }, env)).reason, /request budget did not hold/);
  } finally { srv.close(); }
});

test("injection: on a route whose answer redirects, the probe families are packed again at what a request really costs", async () => {
  // A form that answers every POST with a redirect to the page that shows the result: two requests a probe.
  // The same form on /direct answers in place: one request a probe.
  const srv = createServer((req, res) => {
    const u = new URL(req.url ?? "/", "http://x");
    if (req.method === "POST" && u.pathname === "/hop") { req.resume(); req.on("end", () => { res.writeHead(302, { location: "/shown" }); res.end(); }); return; }
    res.writeHead(200, { "content-type": "text/html" }); res.end("<html><body><p>nothing found</p></body></html>");
  });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`;
  const dir = mkdtempSync(join(tmpdir(), "crenel-hop-"));
  try {
    const fresh = () => new Scope({ allowedHosts: ["127.0.0.1"], allowPrivate: true, allowActiveTesting: true, stagingUrl: base });
    const run = async (detail: Record<string, unknown>, room?: number, opts: { scope?: Scope; held?: (typeof INJECTION_KINDS)[number][] } = {}) => {
      const scope = opts.scope ?? fresh(), before = scope.requestsSent;
      const v = await validateClaim(claim("explore.injection", { param: "q", where: "body", method: "POST", value: "tea", ...detail }), { scope, projectDir: dir, stagingUrl: base, checks: [], options: {}, ...(room === undefined ? {} : { injectionRoom: room }), ...(opts.held ? { injectionFamilies: opts.held } : {}) });
      return { v, sent: scope.requestsSent - before };
    };
    // 60 requests left, two a probe, four spent on the reference answer asked twice: 28 probes fit, which is xss,
    // template and command, each whole. sql does not.
    const hop = await run({ url: "/hop" }, 60);
    assert.equal(hop.v.state, "unproven");
    assert.match(hop.v.reason, /Only the xss, template, command probes were sent: the request budget did not hold the others \(sql, nosql, code\): each request to \/hop costs 2 \(its answer redirects/);
    assert.ok(hop.sent <= 60, `the sweep stays within what was left (${hop.sent} sent)`);
    // What the loop packed at one request a probe (sql, xss, template in 60) is packed again whole: command fits
    // in the room sql leaves, and is sent.
    const repacked = await run({ url: "/hop" }, 60, { held: ["sql", "xss", "template"] });
    assert.match(repacked.v.reason, /Only the xss, template, command probes were sent/);
    // The same room on a route that answers in place: nothing is packed again, every family is sent as before.
    const direct = await run({ url: "/direct" }, 60);
    assert.doesNotMatch(direct.v.reason, /Only the/);
    assert.ok(direct.sent > hop.sent, "a full sweep sends more than the packed one");
    // Without what the budget holds (a validator run alone), the route is swept whole whatever a probe costs.
    assert.doesNotMatch((await run({ url: "/hop" })).v.reason, /Only the/);
    // A family asked for by name that no longer fits at that cost is refused with the count, and sends nothing more.
    const named = await run({ url: "/hop", kind: "sql" }, 60);
    assert.match(named.v.reason, /request budget too low for the sql probes: each request to \/hop costs 2 .*they need 84 requests and 56 are left/);
    assert.equal(named.sent, 4, "the reference answer asked twice, each with its redirect");
    // And one that fits is sent whole: as many requests as the same family asked without a budget.
    const fits = await run({ url: "/hop", kind: "nosql" }, 60);
    assert.doesNotMatch(fits.v.reason, /budget too low/);
    assert.equal(fits.sent, (await run({ url: "/hop", kind: "nosql" })).sent, "the family that fits is sent whole");
    // A family that asks no reference answer knows the cost once the route was measured in the run, and only then.
    const scope = fresh();
    assert.doesNotMatch((await run({ url: "/hop", kind: "xss" }, 6, { scope })).v.reason, /budget too low/, "a route never measured is not refused");
    await run({ url: "/hop", kind: "nosql" }, 200, { scope });
    const known = await run({ url: "/hop", kind: "xss" }, 6, { scope });
    assert.match(known.v.reason, /request budget too low for the xss probes: each request to \/hop costs 2 .*they need 8 requests and 6 are left/);
    assert.equal(known.sent, 0, "refused before any request");
    // A stored value read back on another page (detail.readUrl): those reads are counted with the probes.
    const need = INJECTION_KIND_COST.template * 2 + INJECTION_READ_COST.template!;
    const short = await run({ url: "/hop", kind: "template", readUrl: "/shown" }, need - 1, { scope });
    assert.match(short.v.reason, new RegExp(`request budget too low for the template probes: .*they need ${need} requests, the ${INJECTION_READ_COST.template} reads of /shown included, and ${need - 1} are left`));
    assert.equal(short.sent, 0);
    const enough = await run({ url: "/hop", kind: "template", readUrl: "/shown" }, need, { scope });
    assert.doesNotMatch(enough.v.reason, /budget too low/);
    assert.ok(enough.sent <= need, `the family and its reads stay within what was left (${enough.sent} sent)`);
    // The reflection probes alone, packed by the loop: the route is measured first, and they are sent only if they fit.
    const few = await run({ url: "/hop" }, 20, { held: ["xss", "template"] });
    assert.ok(few.sent <= 20, `packed families stay within what was left (${few.sent} sent)`);
  } finally { srv.close(); rmSync(dir, { recursive: true, force: true }); }
});
