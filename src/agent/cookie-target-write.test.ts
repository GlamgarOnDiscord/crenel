// A write between accounts where the server takes the object's owner from a cookie the client sets itself (a user
// number put next to the session at login), not from the session. See targetCookies and existingObjectWrite.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { Scope } from "../core/scope.js";
import { targetCookies, validateClaim, type Claim, type ValidatorEnv } from "./validators.js";

const claim = (detail: Record<string, unknown>): Claim => ({ id: "c1", class: "explore.cross-actor-write", source: "llm", detail });
const PW = { a: "pw-a-Jt52-reed", b: "pw-b-Wq17-fern" };

interface Acct { id: number; email: string; password: string; city: string }
async function withApp(fn: (env: ValidatorEnv, app: { accts: Record<string, Acct>; writes: string[] }) => Promise<void>, opts: { ids?: boolean } = {}): Promise<void> {
  const accts: Record<string, Acct> = { a: { id: 3, email: "ana@x.io", password: PW.a, city: "Nantes" }, b: { id: 4, email: "ben@x.io", password: PW.b, city: "Lyon" } };
  const sessions = new Map<string, Acct>(), writes: string[] = [];
  let n = 100;
  const srv = createServer((req, res) => {
    const u = new URL(req.url!, "http://x");
    const jar = new Map((req.headers.cookie ?? "").split(/;\s*/).filter(Boolean).map((c) => [c.slice(0, c.indexOf("=")), c.slice(c.indexOf("=") + 1)] as const));
    const me = sessions.get(jar.get("sid") ?? "");
    const send = (st: number, b: string, h: Record<string, string | string[]> = {}) => { res.writeHead(st, { "content-type": "text/html", ...h }); res.end(b); };
    let raw = "";
    req.on("data", (c) => (raw += c)).on("end", () => {
      const f = new URLSearchParams(raw);
      if (u.pathname === "/login" && req.method === "POST") {
        const acct = Object.values(accts).find((x) => x.email === f.get("email") && x.password === f.get("password"));
        if (!acct) return send(200, "<p>Invalid credentials</p>");
        const id = String(++n); sessions.set(id, acct);
        // The session, and next to it the user's number: the cookie the profile forms trust.
        return send(302, "", { location: "/me", "set-cookie": [`sid=${id}; Path=/`, `uid=${acct.id}; Path=/`] });
      }
      if (u.pathname === "/me") return me ? send(200, `<h1>My account</h1><form action="/profile/city" method="post"><input name="city" value="${me.city}"></form>`) : send(302, "", { location: "/login" });
      const m = /^\/(profile|safe|open)\/city$/.exec(u.pathname);
      if (m && req.method === "POST") {
        if (m[1] !== "open" && !me) return send(302, "", { location: "/login" });
        const target = Object.values(accts).find((x) => String(x.id) === jar.get("uid"));
        writes.push(`${m[1]} sid=${me ? "yes" : "no"} uid=${jar.get("uid") ?? ""}`);
        if (!target) return send(404, "no such account");
        // safe: the cookie must name the session's own account.
        if (m[1] === "safe" && target !== me) return send(403, "forbidden");
        if (f.get("city")) target.city = f.get("city")!;
        return send(302, "", { location: "/me" });
      }
      send(404, "nope");
    });
  });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`;
  const prev = { a: process.env.CRENEL_T_CK_A, b: process.env.CRENEL_T_CK_B };
  process.env.CRENEL_T_CK_A = PW.a; process.env.CRENEL_T_CK_B = PW.b;
  try {
    const login = (email: string, passwordEnv: string) => ({ url: "/login", username: email, passwordEnv, usernameField: "email", passwordField: "password", format: "form" as const });
    const id = (n: number) => (opts.ids === false ? {} : { id: String(n) });
    await fn({ scope: new Scope({ allowedHosts: ["127.0.0.1"], allowPrivate: true, stagingUrl: base, allowActiveTesting: true }), projectDir: ".", stagingUrl: base, checks: [],
      options: { "authz-matrix": { accounts: { a: { ...id(3), login: login("ana@x.io", "CRENEL_T_CK_A") }, b: { ...id(4), login: login("ben@x.io", "CRENEL_T_CK_B") } } } } }, { accts, writes });
  } finally {
    for (const [k, v] of [["CRENEL_T_CK_A", prev.a], ["CRENEL_T_CK_B", prev.b]] as const) { if (v === undefined) delete process.env[k]; else process.env[k] = v; }
    srv.close();
  }
}
const d = (route: string, extra: Record<string, unknown> = {}) => ({ readUrl: "/me", objectUrl: `/${route}/city`, method: "POST", bodyType: "form", field: "city", owner: "b", attacker: "a", ...extra });

test("cross-actor-write: the owner's number in a cookie the client sets, under the attacker's session, changes the owner's object", async () => {
  await withApp(async (env, app) => {
    // Without the cookie the write goes with the attacker's own number, and changes the attacker's own account: nothing is proven.
    const plain = await validateClaim(claim(d("profile")), env);
    assert.equal(plain.state, "unproven");
    assert.equal(app.accts.b!.city, "Lyon");
    const v = await validateClaim(claim(d("profile", { cookies: { uid: "4" } })), env);
    assert.equal(v.state, "proven", v.reason);
    assert.match(v.reason, /Account A changes B's existing object/);
    assert.match(v.evidence!.request, /cookie set by the client: uid=4/);
    assert.equal(app.accts.b!.city, "Lyon", "the owner put its city back");
    // The control went with the cookie and no session; the owner's own writes went with its own number.
    assert.ok(app.writes.includes("profile sid=yes uid=4"));
    assert.ok(!app.writes.some((w) => w.startsWith("profile sid=no")), "with no session the server sends to the login: the route never saw the cookie alone");
  });
});

test("cross-actor-write: a route that checks the cookie against the session is not proven", async () => {
  await withApp(async (env, app) => {
    const v = await validateClaim(claim(d("safe", { cookies: { uid: "4" } })), env);
    assert.equal(v.state, "unproven");
    assert.equal(app.accts.b!.city, "Lyon");
  });
});

test("cross-actor-write: a route the cookie alone opens is a write with no credentials at all", async () => {
  await withApp(async (env, app) => {
    const v = await validateClaim(claim(d("open", { cookies: { uid: "4" } })), env);
    assert.equal(v.state, "proven", v.reason);
    assert.match(v.reason, /No credentials at all change B's existing object/);
    assert.equal(app.accts.b!.city, "Lyon");
  });
});

test("targetCookies: only what the attacker can know of the owner, never a credential", async () => {
  await withApp(async (env) => {
    await validateClaim(claim(d("safe", { cookies: { uid: "4" } })), env); // both accounts are now logged in
    const url = `${env.stagingUrl}/profile/city`;
    assert.deepEqual(targetCookies({ uid: "4" }, env, "b", url), { uid: "4" });
    assert.deepEqual(targetCookies({ uid: 4, who: "ben@x.io" }, env, "b", url), { uid: "4", who: "ben@x.io" });
    assert.equal(targetCookies(undefined, env, "b", url), undefined);
    assert.equal(targetCookies({}, env, "b", url), undefined);
    // The owner's session number is a number too, but it is what the owner's session holds: a credential.
    const held = (await import("./sessions.js")).sessionCookie((env.options["authz-matrix"] as { accounts: { b: object } }).accounts.b, Date.now(), url, env.stagingUrl)!;
    const sid = /sid=(\d+)/.exec(held)![1]!;
    assert.match(String(targetCookies({ sid }, env, "b", url)), /what B's own session holds under that name/);
    assert.match(String(targetCookies({ auth: "eyJhbGciOiJIUzI1NiJ9.e30.abc" }, env, "b", url)), /neither an identity of account B/);
    assert.match(String(targetCookies({ "bad name": "4" }, env, "b", url)), /not a cookie name/);
    assert.match(String(targetCookies({ uid: "4; sid=1" }, env, "b", url)), /cannot be written in a Cookie header/);
    assert.match(String(targetCookies({ a: "1", b: "2", c: "3", d: "4", e: "5" }, env, "b", url)), /four cookies at most/);
    assert.match(String(targetCookies(["uid=4"], env, "b", url)), /an object of cookie names and values/);
  });
});

test("targetCookies: the owner's number, set by its own login, is refused when the run does not know it as the owner's id", async () => {
  await withApp(async (env) => {
    const v = await validateClaim(claim(d("profile", { cookies: { uid: "4" } })), env);
    assert.equal(v.state, "unproven");
    assert.match(v.reason, /what B's own session holds under that name.*Declare accounts\.b\.id/);
  }, { ids: false });
});
