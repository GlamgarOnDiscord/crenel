// Writes between accounts on a page application: the value a form changes is shown as text and not in the control
// that changes it, the id of an account stands in the action of its own forms, and a changed login name ends the
// session. One server, cookie sessions, form logins. See existingObjectWrite and the takeover validator.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Scope } from "../core/scope.js";
import { validateClaim, type Claim, type ValidatorEnv } from "./validators.js";

const claim = (cls: string, detail: Record<string, unknown>): Claim => ({ id: "c1", class: cls, source: "llm", detail });
const PW = { a: "pw-a-Zk31-quay", b: "pw-b-Rm82-moss" };

interface Acct { id: number; email: string; password: string; city: string }
async function withPages(fn: (env: ValidatorEnv, app: { accts: Record<string, Acct>; seen: string[] }) => Promise<void>): Promise<void> {
  const accts: Record<string, Acct> = { a: { id: 3, email: "ana@x.io", password: PW.a, city: "Nantes" }, b: { id: 4, email: "ben@x.io", password: PW.b, city: "Lyon" } };
  const sessions = new Map<string, Acct>(), seen: string[] = [];
  let n = 0;
  const srv = createServer((req, res) => {
    const u = new URL(req.url!, "http://x");
    const sid = /(?:^|;\s*)sid=(\w+)/.exec(req.headers.cookie ?? "")?.[1];
    const me = sid ? sessions.get(sid) : undefined;
    const send = (st: number, b: string, h: Record<string, string> = {}) => { res.writeHead(st, { "content-type": "text/html", ...h }); res.end(b); };
    let raw = "";
    req.on("data", (c) => (raw += c)).on("end", () => {
      const f = new URLSearchParams(raw);
      seen.push(`${req.method} ${u.pathname}`);
      if (u.pathname === "/login" && req.method === "POST") {
        const acct = Object.values(accts).find((x) => x.email === f.get("email") && x.password === f.get("password"));
        if (!acct) return send(200, "<p>Invalid credentials</p>");
        const id = `s${++n}`; sessions.set(id, acct);
        return send(302, "", { location: "/me", "set-cookie": `sid=${id}; Path=/` });
      }
      if (u.pathname === "/login") return send(200, `<form method="post"><input name="email"><input type="password" name="password"></form>`);
      if (u.pathname === "/me") {
        if (!me) return send(302, "", { location: "/login" });
        return send(200, `<h1>My account</h1><ul><li>Email: ${me.email}</li><li>City: ${me.city}</li></ul>`
          + `<form action="/account/email/${me.id}" method="post"><input name="newEmail" value=""></form>`
          + `<form action="/account/city/${me.id}" method="post"><input name="newCity" value=""></form>`
          + `<form action="/account/password/${me.id}" method="post"><input type="password" name="newPassword" value=""><input type="password" name="confirmPassword" value=""></form>`
          + `<form action="/account/secret/${me.id}" method="post"><input name="apiSecret" value=""><input name="deployToken" value=""></form>`);
      }
      const m = /^\/(account|safe)\/(email|city|password|secret)\/(\d+)$/.exec(u.pathname);
      if (m && req.method === "POST") {
        if (!me) return send(302, "", { location: "/login" });
        const target = Object.values(accts).find((x) => x.id === Number(m[3]));
        if (!target) return send(404, "no such account");
        if (m[1] === "safe" && target !== me) return send(403, "forbidden");
        if (m[2] === "city" && f.get("newCity")) target.city = f.get("newCity")!;
        if (m[2] === "email" && f.get("newEmail")) {
          target.email = f.get("newEmail")!;
          // An account whose login name changed is logged out everywhere.
          for (const [k, v] of sessions) if (v === target) sessions.delete(k);
        }
        if (m[2] === "password" && f.get("newPassword") && f.get("newPassword") === f.get("confirmPassword")) target.password = f.get("newPassword")!;
        return send(302, "", { location: "/me" });
      }
      send(404, "nope");
    });
  });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`;
  const dir = mkdtempSync(join(tmpdir(), "crenel-pages-"));
  const prev = { a: process.env.CRENEL_T_PG_A, b: process.env.CRENEL_T_PG_B };
  process.env.CRENEL_T_PG_A = PW.a; process.env.CRENEL_T_PG_B = PW.b;
  try {
    const login = (email: string, passwordEnv: string) => ({ url: "/login", username: email, passwordEnv, usernameField: "email", passwordField: "password", format: "form" as const });
    const env: ValidatorEnv = { scope: new Scope({ allowedHosts: ["127.0.0.1"], allowPrivate: true, stagingUrl: base, allowActiveTesting: true }), projectDir: dir, stagingUrl: base, checks: [],
      options: { "authz-matrix": { accounts: { a: { login: login("ana@x.io", "CRENEL_T_PG_A") }, b: { login: login("ben@x.io", "CRENEL_T_PG_B") } } } } };
    await fn(env, { accts, seen });
  } finally {
    for (const [k, v] of [["CRENEL_T_PG_A", prev.a], ["CRENEL_T_PG_B", prev.b]] as const) { if (v === undefined) delete process.env[k]; else process.env[k] = v; }
    srv.close(); rmSync(dir, { recursive: true, force: true });
  }
}

test("cross-actor-write: a value the owner's page shows as text, changed through an empty control, is proven by the owner's read and put back", async () => {
  await withPages(async (env, app) => {
    const d = { readUrl: "/me", method: "POST", bodyType: "form", field: "newCity", owner: "b", attacker: "a" };
    const v = await validateClaim(claim("explore.cross-actor-write", { ...d, objectUrl: "/account/city/4" }), env);
    assert.equal(v.state, "proven", v.reason);
    assert.match(v.reason, /leaves the control "newCity" empty/);
    assert.match(v.reason, /the owner put back what its read showed before/);
    assert.equal(app.accts.b!.city, "Lyon");
    const safe = await validateClaim(claim("explore.cross-actor-write", { ...d, objectUrl: "/safe/city/4" }), env);
    assert.equal(safe.state, "unproven", safe.reason);
    assert.equal(app.accts.b!.city, "Lyon");
  });
});

test("cross-actor-write: a write that changes the name the owner logs in with is proven by the owner's login under it, and the name is put back", async () => {
  await withPages(async (env, app) => {
    const d = { readUrl: "/me", method: "POST", bodyType: "form", field: "newEmail", value: "probe-7c1@example.org", owner: "b", attacker: "a" };
    const v = await validateClaim(claim("explore.cross-actor-write", { ...d, objectUrl: "/account/email/4" }), env);
    assert.equal(v.state, "proven", v.reason);
    assert.match(v.reason, /changed the name it logs in with/);
    assert.doesNotMatch(v.reason, /WARNING/);
    assert.equal(app.accts.b!.email, "ben@x.io", "the owner's login name is put back");
    assert.ok(!JSON.stringify(v).includes(PW.b), "no password in the verdict");
    // The declared login works again: the same proof runs a second time.
    assert.equal((await validateClaim(claim("explore.cross-actor-write", { ...d, objectUrl: "/account/email/4" }), env)).state, "proven");
    const safe = await validateClaim(claim("explore.cross-actor-write", { ...d, objectUrl: "/safe/email/4" }), env);
    assert.equal(safe.state, "unproven", safe.reason);
    assert.equal(app.accts.b!.email, "ben@x.io");
  });
});

test("cross-actor-write: a password the owner's read does not show is never written by this proof", async () => {
  await withPages(async (env, app) => {
    const v = await validateClaim(claim("explore.cross-actor-write", { readUrl: "/me", objectUrl: "/account/password/4", method: "POST", bodyType: "form", field: "newPassword", owner: "b", attacker: "a" }), env);
    // A password control is not read at all; an empty text control named like a credential is refused by its name.
    assert.equal(v.state, "unproven");
    assert.match(v.reason, /"newPassword" is not in the owner's read/);
    const t = await validateClaim(claim("explore.cross-actor-write", { readUrl: "/me", objectUrl: "/account/secret/4", method: "POST", bodyType: "form", field: "apiSecret", owner: "b", attacker: "a" }), env);
    assert.equal(t.state, "unproven");
    assert.match(t.reason, /is a credential the owner's read does not show/);
    assert.match((await validateClaim(claim("explore.cross-actor-write", { readUrl: "/me", objectUrl: "/account/secret/4", method: "POST", bodyType: "form", field: "deployToken", owner: "b", attacker: "a" }), env)).reason, /is a credential the owner's read does not show/);
    assert.equal(app.accts.b!.password, PW.b);
    assert.equal(app.seen.filter((s) => s.startsWith("POST /account/")).length, 0, "nothing was written");
  });
});

test("account-takeover: the victim's id is the one its own page puts in the route; an id written in the claim is not taken", async () => {
  await withPages(async (env, app) => {
    const d = { method: "POST", bodyType: "form", body: { newPassword: "__PASSWORD__", confirmPassword: "__PASSWORD__" }, attacker: "a", victim: "b" };
    const v = await validateClaim(claim("explore.account-takeover", { ...d, url: "/account/password/:victimId", idFrom: { url: "/me" } }), env);
    assert.equal(v.state, "proven", v.reason);
    assert.equal(app.accts.b!.password, PW.b, "the declared password is restored");
    assert.equal(app.accts.a!.password, PW.a);
    // A field named that holds no id (a control of the form, empty) falls back on the route as well.
    assert.equal((await validateClaim(claim("explore.account-takeover", { ...d, url: "/account/password/:victimId", idFrom: { url: "/me", field: "newPassword" } }), env)).state, "proven");
    assert.equal(app.accts.b!.password, PW.b);
    const safe = await validateClaim(claim("explore.account-takeover", { ...d, url: "/safe/password/:victimId", idFrom: { url: "/me" } }), env);
    assert.equal(safe.state, "unproven", safe.reason);
    const literal = await validateClaim(claim("explore.account-takeover", { ...d, url: "/account/password/4" }), env);
    assert.match(literal.reason, /":victimId" for its id, with detail\.idFrom: an id written in the URL itself is not taken/);
    const noRoute = await validateClaim(claim("explore.account-takeover", { ...d, url: "/elsewhere/:victimId/password", idFrom: { url: "/me" } }), env);
    assert.match(noRoute.reason, /does not read this route with one id/);
    assert.equal(app.accts.b!.password, PW.b);
  });
});
