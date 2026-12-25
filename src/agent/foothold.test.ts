import { test } from "node:test";
import { xssOracle } from "./inject.js";
import { privilegeField } from "./massassign.js";
import assert from "node:assert/strict";
import { createHmac } from "node:crypto";
import { createServer } from "node:http";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { AddressInfo } from "node:net";
import { Scope } from "../core/scope.js";
import { injectParam, templateText, validateClaim, type Claim, type ValidatorEnv } from "./validators.js";
import { buildBody, fieldRaw, setPath, withoutField } from "./massassign.js";
import { claimRequests, claimUrls, claimWriteMethod, footholdRequests } from "./explore.js";

// A small application with two doors in front of one reflected parameter:
//   GET /staff/greet?name=   reflects `name` unescaped, for a "staff" role only
//   PUT /me {role}           lets an account set its own role (the write foothold)
//   tokens                   HS256 with a long random secret, but a token whose
//                            header says alg "none" with no signature is accepted
//                            (the forge foothold); /strict/* verifies every token
//   GET/PUT /profile         PUT names the account in its body and never checks
//                            who sends it; /guarded-profile does
const SECRET = "k9-long-random-secret-not-in-any-list-71c0";
const b64 = (x: unknown) => Buffer.from(JSON.stringify(x)).toString("base64url");
const sign = (payload: Record<string, unknown>) => { const h = `${b64({ alg: "HS256", typ: "JWT" })}.${b64(payload)}`; return `${h}.${createHmac("sha256", SECRET).update(h).digest("base64url")}`; };
const far = Math.floor(Date.now() / 1000) + 3600;

function app() {
  const roles: Record<string, string> = { ana: "customer", ben: "customer" };
  const phones: Record<string, string> = { ana: "phone-of-ana", ben: "phone-of-ben" };
  const seen: string[] = [];
  const who = (auth: string | undefined, strict: boolean): { sub: string; role: string } | null => {
    const t = (auth ?? "").replace(/^Bearer /, "");
    const [h, p, sig] = t.split(".");
    if (!h || !p) return null;
    try {
      const header = JSON.parse(Buffer.from(h, "base64url").toString()) as { alg?: string };
      const payload = JSON.parse(Buffer.from(p, "base64url").toString()) as { sub?: string; role?: string };
      const unsigned = String(header.alg).toLowerCase() === "none" && !sig;
      const good = sig === createHmac("sha256", SECRET).update(`${h}.${p}`).digest("base64url");
      if (!(good || (unsigned && !strict)) || !payload.sub) return null;
      // A signed token carries no role: the role is the account's, read at each request.
      return { sub: payload.sub, role: payload.role ?? roles[payload.sub] ?? "customer" };
    } catch { return null; }
  };
  const srv = createServer((req, res) => {
    const u = new URL(req.url!, "http://x");
    seen.push(`${req.method} ${u.pathname}`);
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", () => {
      let body: Record<string, unknown> = {};
      try { body = JSON.parse(Buffer.concat(chunks).toString() || "{}") as Record<string, unknown>; } catch { /* not JSON */ }
      const json = (code: number, o: unknown) => { res.writeHead(code, { "content-type": "application/json" }); res.end(JSON.stringify(o)); };
      const strict = u.pathname.startsWith("/strict/");
      const me = who(req.headers.authorization, strict);
      const path = u.pathname.replace(/^\/strict/, "");
      if (path === "/whoami") return me ? json(200, { sub: me.sub }) : json(401, { error: "no" });
      if (path === "/staff/greet") {
        if (!me) return json(401, { error: "no" });
        if (me.role !== "staff") return json(403, { error: "staff only" });
        res.writeHead(200, { "content-type": "text/html" });
        return res.end(`<h1>Hello ${u.searchParams.get("name") ?? ""}</h1>`);
      }
      if (path === "/me" && req.method === "PUT") {
        if (!me) return json(401, { error: "no" });
        if (typeof body.role === "string") roles[me.sub] = body.role;
        return json(200, { sub: me.sub, role: roles[me.sub] });
      }
      if (path === "/locked-me" && req.method === "PUT") return json(403, { error: "roles are set by an administrator" });
      // The same object as a server-rendered site shows and takes it: a form page, a urlencoded POST, then a redirect.
      // The same object printed as text, a label and its value: no form, no JSON.
      if (path === "/profile-text" || path === "/guarded-profile-text") {
        if (!me) { res.writeHead(200, { "content-type": "text/html" }); return res.end("<p>Please sign in</p>"); }
        if (req.method === "GET") { res.writeHead(200, { "content-type": "text/html" }); return res.end(`<h1>Profile</h1>UserName : ${me.sub}<br>Phone : ${phones[me.sub]}<br>`); }
        const f = new URLSearchParams(Buffer.concat(chunks).toString()), target = f.get("username") ?? "";
        if (target in phones && !(path === "/guarded-profile-text" && target !== me.sub) && f.get("phone")) phones[target] = f.get("phone")!;
        res.writeHead(200, { "content-type": "text/html" }); return res.end("<p>Saved</p>");
      }
      if (path === "/profile-form" || path === "/guarded-profile-form") {
        if (!me) { res.writeHead(302, { location: "/signin" }); return res.end(); }
        if (req.method === "GET") { res.writeHead(200, { "content-type": "text/html" }); return res.end(`<form method="post"><input type="hidden" name="username" value="${me.sub}"><input name="phone" value="${phones[me.sub]}"><input type="password" name="password"></form>`); }
        const f = new URLSearchParams(Buffer.concat(chunks).toString()), target = f.get("username") ?? "";
        if (target in phones && !(path === "/guarded-profile-form" && target !== me.sub) && f.get("phone")) phones[target] = f.get("phone")!;
        res.writeHead(302, { location: path }); return res.end();
      }
      if (path === "/profile" || path === "/guarded-profile") {
        if (!me) return json(401, { error: "no" });
        if (req.method === "GET") return json(200, { username: me.sub, phone: phones[me.sub] });
        const target = String(body.username ?? "");
        if (!(target in phones)) return json(404, { error: "no such account" });
        if (path === "/guarded-profile" && target !== me.sub) return json(403, { error: "not yours" });
        if (typeof body.phone === "string") phones[target] = body.phone;
        return json(200, { username: target, phone: phones[target] });
      }
      return json(404, { error: "not found" });
    });
  });
  return { srv, roles, phones, seen };
}

async function withApp(fn: (env: ValidatorEnv, a: ReturnType<typeof app>) => Promise<void>, active = true) {
  const a = app();
  await new Promise<void>((r) => a.srv.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${(a.srv.address() as AddressInfo).port}`;
  try {
    await fn({
      scope: new Scope({ allowedHosts: ["127.0.0.1"], allowPrivate: true, allowActiveTesting: active, stagingUrl: base }), projectDir: process.cwd(), stagingUrl: base, checks: [],
      options: { "authz-matrix": { accounts: { a: { token: sign({ sub: "ana", exp: far }), marker: "ana" }, b: { token: sign({ sub: "ben", exp: far }), marker: "ben" } } } },
    }, a);
  } finally { a.srv.close(); }
}
const claim = (cls: string, detail: Record<string, unknown>): Claim => ({ id: "c1", class: cls, source: "llm", detail });
const greet = { url: "/staff/greet?name=x", param: "name", as: "a" };

test("foothold: an injection behind a role is unproven alone, proven through a forged token, and the account's token is left as it was", async () => {
  await withApp(async (env) => {
    const alone = await validateClaim(claim("explore.injection", greet), env);
    assert.equal(alone.state, "unproven");
    const v = await validateClaim(claim("explore.injection", { ...greet, via: { as: "a", forge: { url: "/whoami", override: { role: "staff" } } } }), env);
    assert.equal(v.state, "proven", v.reason);
    assert.match(v.reason, /reached with a token forged from account A's \(alg:none, role rewritten\)/);
    assert.match(v.evidence?.control ?? "", /foothold:/);
    const after = await validateClaim(claim("explore.injection", greet), env);
    assert.equal(after.state, "unproven");
  });
});

test("foothold: where forged tokens are refused, nothing is proven and the reason says the foothold was not taken", async () => {
  await withApp(async (env) => {
    const v = await validateClaim(claim("explore.injection", { url: "/strict/staff/greet?name=x", param: "name", as: "a", via: { as: "a", forge: { url: "/strict/whoami", override: { role: "staff" } } } }), env);
    assert.equal(v.state, "unproven");
    assert.match(v.reason, /foothold not taken: no forged token was accepted/);
  });
});

test("foothold: the account's own write opens the door, the proof runs, and the undo is sent whatever the verdict", async () => {
  await withApp(async (env, a) => {
    const via = { as: "a", write: { method: "PUT", url: "/me", headers: { "content-type": "application/json" }, body: '{"role":"staff"}' }, undo: { method: "PUT", url: "/me", headers: { "content-type": "application/json" }, body: '{"role":"customer"}' } };
    const v = await validateClaim(claim("explore.injection", { ...greet, via }), env);
    assert.equal(v.state, "proven", v.reason);
    assert.match(v.reason, /after account A's own PUT \/me, undone afterwards/);
    assert.equal(a.roles.ana, "customer");
    // A parameter that is not injectable stays unproven behind the same foothold, and the role is still put back.
    const none = await validateClaim(claim("explore.injection", { url: "/whoami?name=x", param: "name", as: "a", via }), env);
    assert.equal(none.state, "unproven");
    assert.equal(a.roles.ana, "customer");
  });
});

test("foothold: a refused write, a missing undo, passive mode and an access-control class take no foothold", async () => {
  await withApp(async (env, a) => {
    const write = { method: "PUT", url: "/locked-me", body: '{"role":"staff"}' }, undo = { method: "PUT", url: "/me", body: '{"role":"customer"}' };
    const refused = await validateClaim(claim("explore.injection", { ...greet, via: { as: "a", write, undo } }), env);
    assert.match(refused.reason, /foothold not taken: the account's own PUT \/locked-me answered HTTP 403/);
    assert.equal(a.seen.filter((s) => s === "PUT /me").length, 0, "no undo after a write that did not happen");
    const noUndo = await validateClaim(claim("explore.injection", { ...greet, via: { as: "a", write } }), env);
    assert.match(noUndo.reason, /need detail\.via\.write and detail\.via\.undo/);
    const offOrigin = await validateClaim(claim("explore.injection", { ...greet, via: { as: "a", write: { ...write, url: "http://127.0.0.1:1/me" }, undo } }), env);
    assert.match(offOrigin.reason, /only to the declared stagingUrl's origin/);
    const wrongClass = await validateClaim(claim("explore.cross-actor", { url: "/profile", attacker: "a", via: { as: "a", forge: { url: "/whoami" } } }), env);
    assert.match(wrongClass.reason, /detail\.via is only for injection, ssrf, lfi, stored-xss/);
  });
  await withApp(async (env, a) => {
    const v = await validateClaim(claim("explore.injection", { ...greet, via: { as: "a", write: { method: "PUT", url: "/me", body: '{"role":"staff"}' }, undo: { method: "PUT", url: "/me", body: '{"role":"customer"}' } } }), env);
    assert.match(v.reason, /needs allowActiveTesting/);
    assert.equal(a.roles.ana, "customer");
  }, false);
});

test("footholdRequests: the URLs, the write and the requests a foothold adds; a malformed one is refused before anything is sent", () => {
  assert.deepEqual(footholdRequests({}, "http://t"), { urls: [], requests: [], write: null, cost: 0 });
  assert.deepEqual(footholdRequests({ via: { as: "a", forge: { url: "/whoami" } } }, "http://t"), { urls: ["http://t/whoami"], requests: [{ method: "GET", url: "http://t/whoami" }], write: null, cost: 56 });
  assert.deepEqual(footholdRequests({ via: { as: "a", write: { method: "put", url: "/me" }, undo: { method: "PATCH", url: "/me2" } } }, "http://t"),
    { urls: ["http://t/me", "http://t/me2"], requests: [{ method: "PUT", url: "http://t/me" }, { method: "PATCH", url: "http://t/me2" }], write: "PUT", cost: 4 });
  assert.equal(footholdRequests({ via: { as: "a", write: { method: "GET", url: "/me" }, undo: { method: "PUT", url: "/me" } } }, "http://t"), null);
  assert.equal(footholdRequests({ via: { as: "a", write: { method: "PUT", url: "/me" }, undo: { url: "/me" } } }, "http://t"), null);
  assert.equal(footholdRequests({ via: "forge" }, "http://t"), null);
  assert.equal(footholdRequests({ via: { as: "a" } }, "http://t"), null);
});

test("cross-actor-write on an existing object: A changing B's profile is proven and put back; an owner-checked route is not", async () => {
  await withApp(async (env, a) => {
    const d = { readUrl: "/profile", objectUrl: "/profile", method: "PUT", body: { username: "ben" }, field: "phone", owner: "b", attacker: "a" };
    const v = await validateClaim(claim("explore.cross-actor-write", d), env);
    assert.equal(v.state, "proven", v.reason);
    assert.match(v.reason, /Account A changes B's existing object/);
    assert.match(v.reason, /the owner put "phone" back/);
    assert.equal(a.phones.ben, "phone-of-ben");
    assert.equal(a.phones.ana, "phone-of-ana");
    const guarded = await validateClaim(claim("explore.cross-actor-write", { ...d, readUrl: "/guarded-profile", objectUrl: "/guarded-profile" }), env);
    assert.equal(guarded.state, "unproven");
    assert.equal(a.phones.ben, "phone-of-ben");
  });
});

test("cross-actor-write on an existing object shown as a form: the owner's page is read by its form control", async () => {
  await withApp(async (env, a) => {
    const d = { readUrl: "/profile-form", objectUrl: "/profile-form", method: "POST", bodyType: "form", body: { username: "ben" }, field: "phone", owner: "b", attacker: "a" };
    const v = await validateClaim(claim("explore.cross-actor-write", d), env);
    assert.equal(v.state, "proven", v.reason);
    assert.match(v.reason, /Account A changes B's existing object/);
    assert.match(v.reason, /the owner put "phone" back/);
    assert.equal(a.phones.ben, "phone-of-ben");
    const guarded = await validateClaim(claim("explore.cross-actor-write", { ...d, readUrl: "/guarded-profile-form", objectUrl: "/guarded-profile-form" }), env);
    assert.equal(guarded.state, "unproven");
    assert.equal(a.phones.ben, "phone-of-ben");
    assert.match((await validateClaim(claim("explore.cross-actor-write", { ...d, field: "password" }), env)).reason, /"password" is not in the owner's read/);
  });
});

test("cross-actor-write on an existing object printed as text: the owner's page is read by the value after its label", async () => {
  await withApp(async (env, a) => {
    const d = { readUrl: "/profile-text", objectUrl: "/profile-text", method: "POST", bodyType: "form", body: { username: "ben" }, field: "phone", owner: "b", attacker: "a" };
    const v = await validateClaim(claim("explore.cross-actor-write", d), env);
    assert.equal(v.state, "proven", v.reason);
    assert.match(v.reason, /Account A changes B's existing object/);
    assert.match(v.reason, /the owner put "phone" back/);
    assert.equal(a.phones.ben, "phone-of-ben");
    const guarded = await validateClaim(claim("explore.cross-actor-write", { ...d, readUrl: "/guarded-profile-text", objectUrl: "/guarded-profile-text" }), env);
    assert.equal(guarded.state, "unproven", guarded.reason);
    assert.equal(a.phones.ben, "phone-of-ben");
    assert.match((await validateClaim(claim("explore.cross-actor-write", { ...d, field: "city" }), env)).reason, /"city" is not in the owner's read/);
  });
});

test("cross-actor-write on an existing object: a field the owner cannot read, a DELETE and passive mode prove nothing and write nothing", async () => {
  await withApp(async (env, a) => {
    const d = { readUrl: "/profile", objectUrl: "/profile", method: "PUT", body: { username: "ben" }, field: "phone", owner: "b", attacker: "a" };
    assert.match((await validateClaim(claim("explore.cross-actor-write", { ...d, field: "address" }), env)).reason, /"address" is not in the owner's read/);
    assert.match((await validateClaim(claim("explore.cross-actor-write", { ...d, method: "DELETE" }), env)).reason, /never deleted/);
    assert.equal(a.seen.filter((s) => s === "PUT /profile").length, 0);
  });
  await withApp(async (env, a) => {
    const v = await validateClaim(claim("explore.cross-actor-write", { readUrl: "/profile", objectUrl: "/profile", body: { username: "ben" }, field: "phone" }), env);
    assert.match(v.reason, /needs allowActiveTesting/);
    assert.equal(a.seen.length, 0);
  }, false);
});

test("wrapped JSON bodies: a dotted name nests when written, and is found when read back", () => {
  assert.deepEqual(setPath({ user: { bio: "x" } }, "user.admin", true), { user: { bio: "x", admin: true } });
  assert.deepEqual(setPath({}, "admin", true), { admin: true });
  assert.equal(buildBody({ user: { bio: "x" } }, { "user.admin": true }, "json").body, '{"user":{"bio":"x","admin":true}}');
  assert.equal(buildBody({ a: "1" }, { "user.admin": true }, "form").body, "a=1&user.admin=true");
  const base = { user: { bio: "x" } };
  buildBody(base, { "user.bio": "y" }, "json");
  assert.equal(base.user.bio, "x", "the claim's own body is not changed");
  assert.equal(fieldRaw('{"user":{"admin":false},"admin":true}', "user.admin"), false);
  assert.equal(fieldRaw('{"profile":{"admin":true}}', "user.admin"), true);
  assert.equal(JSON.parse(injectParam({ url: "/d", body: '{"body":{"keep":1}}' }, "body.command", "v", "json").body!).body.command, "v");
  assert.equal(templateText({ body: { command: "__INJECT__" } }), '{"body":{"command":"__INJECT__"}}');
  assert.equal(templateText(7), null);
  // A name that would reach the prototype chain stays a plain key.
  setPath({}, "__proto__.polluted", true);
  assert.equal(({} as Record<string, unknown>).polluted, undefined);
});

test("withoutField: a base update that already sets the field loses it, and its place is kept", () => {
  assert.deepEqual(withoutField({ user: { bio: "x", admin: true } }, "admin"), { base: { user: { bio: "x" } }, path: "user.admin" });
  assert.deepEqual(withoutField({ bio: "x" }, "admin"), { base: { bio: "x" }, path: undefined });
  assert.deepEqual(withoutField({ admin: 1, bio: "x" }, "user.admin"), { base: { bio: "x" }, path: "admin" });
});

test("claimWriteMethod: a write on an object that exists is gated with its own method", () => {
  assert.equal(claimWriteMethod("cross-actor-write", { readUrl: "/profile", objectUrl: "/profile", method: "patch" }), "PATCH");
  assert.equal(claimWriteMethod("cross-actor-write", { readUrl: "/profile", objectUrl: "/profile" }), "PUT");
  assert.equal(claimWriteMethod("cross-actor-write", { createUrl: "/notes", objectUrl: "/notes/:id" }), "POST");
});

test("signup-privilege: the gate is shown the sign-up and the login as the POSTs they are, the page as a read", () => {
  const d = { url: "/register", gateUrl: "/admin", field: "is_admin", value: "1" };
  const urls = claimUrls("signup-privilege", d, "http://t", () => "/login")!, write = claimWriteMethod("signup-privilege", d);
  assert.equal(write, "POST");
  assert.deepEqual(claimRequests("signup-privilege", urls, write, write!), [{ method: "POST", url: "http://t/register" }, { method: "GET", url: "http://t/admin" }, { method: "POST", url: "http://t/login" }]);
  // No declared login: the two addresses of the claim, and the validator says what is missing.
  assert.deepEqual(claimRequests("signup-privilege", claimUrls("signup-privilege", d, "http://t", () => undefined)!, write, write!).map((r) => r.method), ["POST", "GET"]);
  // Another class: only the first address is the write.
  assert.deepEqual(claimRequests("priv-escalation", ["http://t/me", "http://t/admin", "http://t/x"], "PUT", "PUT").map((r) => r.method), ["PUT", "GET", "GET"]);
  assert.deepEqual(claimRequests("replay", ["http://t/a"], null, "GET"), [{ method: "GET", url: "http://t/a" }]);
});

test("lfi in a path segment: encoded traversal is proven with a control; a server that serves nothing outside is not", async () => {
  const mk = (vulnerable: boolean) => createServer((req, res) => {
    const m = /^\/public\/plugins\/x\/(.*)$/.exec(req.url ?? "");
    if (!m) { res.writeHead(404); return res.end("no"); }
    const name = decodeURIComponent(m[1]!);
    if (vulnerable && /(\.\.\/){3,}etc\/passwd$/.test(name)) { res.writeHead(200, { "content-type": "text/plain" }); return res.end("root:x:0:0:root:/root:/bin/ash\nbin:x:1:1:bin:/bin:/sbin/nologin\n"); }
    res.writeHead(404); res.end("Plugin file not found");
  });
  for (const vulnerable of [true, false]) {
    const srv = mk(vulnerable);
    await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
    const base = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`;
    const dir = mkdtempSync(join(tmpdir(), "crenel-lfip-"));
    try {
      const env: ValidatorEnv = { scope: new Scope({ allowedHosts: ["127.0.0.1"], allowPrivate: true, stagingUrl: base, allowActiveTesting: true }), projectDir: dir, stagingUrl: base, checks: [], options: {} };
      const v = await validateClaim({ id: "c1", class: "explore.lfi", detail: { url: "/public/plugins/x/__INJECT__", where: "path", as: "anon" } } as never, env);
      assert.equal(v.state, vulnerable ? "proven" : "unproven", v.reason);
      if (vulnerable) assert.match(v.reason, /without credentials/);
    } finally { srv.close(); rmSync(dir, { recursive: true, force: true }); }
  }
});

test("xssOracle: a page's own inline SVG next to an escaped reflection is not our markup", () => {
  const t = "crabc123";
  const page = `<button aria-label="Menu"><svg viewBox="0 0 16 16"></svg></button><input value="&lt;svg/onload=1&gt;${t}">`;
  assert.notEqual(xssOracle({ token: t, body: page, status: 200 }).verdict, "proven");
  assert.equal(xssOracle({ token: t, body: `<p>results for <svg/onload=1>${t}</p>`, status: 200 }).verdict, "proven");
});

test("privilegeField: a right, a role, an owner or a balance, not an ordinary field", () => {
  for (const f of ["admin", "isAdmin", "is_admin", "user.admin", "role", "roles", "permissions", "verified", "email_verified", "credits", "balance", "plan", "owner", "owner_id", "userId", "tenant_id"]) assert.equal(privilegeField(f), true, f);
  for (const f of ["amount", "title", "description", "name", "bio", "quantity", "color"]) assert.equal(privilegeField(f), false, f);
});
