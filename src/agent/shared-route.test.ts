import { test } from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { Scope } from "../core/scope.js";
import { validateClaim, type Claim, type ValidatorEnv } from "./validators.js";

/* An application with pages. Its member directory links every account to every profile: a profile is shown to accounts
 * that do not own it, by design. Its notes are private, each account is linked to its own, and the route checks nothing.
 * Its cards: both accounts are linked to card 1, and each to its own. */
type Opts = { directory?: boolean | "cookie"; long?: boolean; /** The entry page also links a page that redirects to another site ("away"; "away-cookie": only to a browser that came through the entry page; "away-many": three such links), or one whose answer never comes ("broken"). */ extra?: "away" | "away-cookie" | "away-many" | "broken" };
function app(opts: Opts = {}) {
  const sent: string[] = [];
  const mk: Record<string, string> = { "1": "acct_a_mk", "2": "acct_b_mk" };
  const srv = createServer((req, res) => {
    const u = new URL(req.url!, "http://x");
    const who = { "Bearer tok-a": "1", "Bearer tok-b": "2" }[req.headers.authorization ?? ""];
    sent.push(`${who ?? "anon"} ${u.pathname}`);
    const html = (s: number, b: string) => { res.writeHead(s, { "content-type": "text/html" }); res.end(`<html><body>${b}</body></html>`); };
    if (!who) return html(401, "sign in");
    if (u.pathname === "/") res.setHeader("set-cookie", "menu=full; Path=/");
    if (u.pathname === "/") return html(200, `${opts.extra === "away" || opts.extra === "away-cookie" ? `<a href="/learn?url=https://elsewhere.example/course">a course</a> ` : opts.extra === "away-many" ? [1, 2, 3].map((n) => `<a href="/learn?url=https://elsewhere.example/course${n}">course ${n}</a> `).join("") : opts.extra === "broken" ? `<a href="/slow">a report</a> ` : ""}<a href="/members">members</a> <a href="/logout">sign out</a> <a href="/notes/${who}${who}">my note</a> <a href="/cards/1">the common card</a> <a href="/cards/${who}0">my card</a>`);
    // The redirect may be served only to a browser that holds the cookie of the entry page; any other gets a page that never answers.
    if (u.pathname === "/learn" && opts.extra === "away-cookie" && !/\bmenu=full\b/.test(req.headers.cookie ?? "")) return void req.socket.destroy();
    if (u.pathname === "/learn") { res.writeHead(302, { location: u.searchParams.get("url") ?? "/" }); return void res.end(); }
    if (u.pathname === "/slow") return void req.socket.destroy();
    // The directory may be shown only to a browser that came through the entry page, and may be longer than what is read.
    const listed = opts.directory === "cookie" ? /\bmenu=full\b/.test(req.headers.cookie ?? "") : opts.directory !== false;
    if (u.pathname === "/members") return html(200, (opts.long ? "<p>" + "x".repeat(600 * 1024) + "</p>" : "") + (listed ? `<a href="/profile/1">one</a> <a href="/profile/2">two</a>` : "nobody"));
    let m = u.pathname.match(/^\/profile\/(\d+)$/);
    if (m && mk[m[1]!]) return html(200, `profile ${m[1]} bio ${mk[m[1]!]}`);
    m = u.pathname.match(/^\/notes\/(\d)\1$/);
    if (m && mk[m[1]!]) return html(200, `note of ${m[1]}: ${mk[m[1]!]}`);
    m = u.pathname.match(/^\/cards\/(\d)0$/);
    if (m && mk[m[1]!]) return html(200, `card of ${m[1]}: ${mk[m[1]!]}`);
    if (u.pathname === "/cards/1") return html(200, "the card every member sees");
    html(404, "not found");
  });
  return { srv, sent };
}

async function withApp(fn: (env: ValidatorEnv, sent: string[]) => Promise<void>, opts: Opts = {}) {
  const t = app(opts);
  await new Promise<void>((r) => t.srv.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${(t.srv.address() as AddressInfo).port}`;
  try {
    await fn({
      scope: new Scope({ allowedHosts: ["127.0.0.1"], allowPrivate: true, stagingUrl: base }), projectDir: ".", stagingUrl: base, checks: [],
      options: { "authz-matrix": { accounts: { a: { token: "tok-a", marker: "acct_a_mk" }, b: { token: "tok-b", marker: "acct_b_mk" } } } },
    }, t.sent);
  } finally { t.srv.close(); }
}

const claim = (cls: string, detail: Record<string, unknown>): Claim => ({ id: "c1", class: cls, source: "llm", detail });

test("cross-actor: a profile the member directory links every account to is no broken access control", async () => {
  await withApp(async (env, sent) => {
    const v = await validateClaim(claim("explore.cross-actor", { url: `${env.stagingUrl}/profile/2` }), env);
    assert.equal(v.state, "unproven");
    assert.match(v.reason, /own page \/members links account A to this very object/);
    assert.ok(v.evidence, "the read stays as a lead, with its evidence");
    assert.ok(!sent.some((s) => s.endsWith(" /logout")), "a link that signs out is never followed");
  });
});

test("cross-actor: the same profile, when no page of the application leads to it, is a proven read", async () => {
  await withApp(async (env) => {
    const v = await validateClaim(claim("explore.cross-actor", { url: `${env.stagingUrl}/profile/2` }), env);
    assert.equal(v.state, "proven", v.reason);
  }, { directory: false });
});

test("cross-actor: the directory is asked with the cookies the entry page set, as the account's browser asks it", async () => {
  await withApp(async (env) => {
    const v = await validateClaim(claim("explore.cross-actor", { url: `${env.stagingUrl}/profile/2` }), env);
    assert.equal(v.state, "unproven");
    assert.match(v.reason, /own page \/members links account A to this very object/);
  }, { directory: "cookie" });
});

test("cross-actor: a linked page cut short may link what was not seen, so nothing is proven from its silence", async () => {
  await withApp(async (env) => {
    const v = await validateClaim(claim("explore.cross-actor", { url: `${env.stagingUrl}/notes/22` }), env);
    assert.equal(v.state, "unproven");
    assert.match(v.reason, /\/members, a page the application leads account A to, could not be read whole/);
  }, { long: true });
});

test("cross-actor: a link the application sends to another site is not one of its pages, and withholds nothing", async () => {
  await withApp(async (env) => {
    const v = await validateClaim(claim("explore.cross-actor", { url: `${env.stagingUrl}/notes/22` }), env);
    assert.equal(v.state, "proven", v.reason);
  }, { extra: "away" });
  // The same link does not hide a page that shows the object: the directory is still read, and still decides.
  await withApp(async (env) => {
    const v = await validateClaim(claim("explore.cross-actor", { url: `${env.stagingUrl}/profile/2` }), env);
    assert.equal(v.state, "unproven");
    assert.match(v.reason, /own page \/members links account A to this very object/);
  }, { extra: "away" });
});

test("cross-actor: the link that leaves is asked again with the cookies the entry page set, and only so many are", async () => {
  await withApp(async (env) => {
    const v = await validateClaim(claim("explore.cross-actor", { url: `${env.stagingUrl}/notes/22` }), env);
    assert.equal(v.state, "proven", v.reason);
  }, { extra: "away-cookie" });
  // Three links that leave: two are asked again, the third is named and the claim stays a lead.
  await withApp(async (env, sent) => {
    const v = await validateClaim(claim("explore.cross-actor", { url: `${env.stagingUrl}/notes/22` }), env);
    assert.equal(v.state, "unproven");
    assert.match(v.reason, /\/learn\?url=.*course3, a page the application leads account A to, could not be read whole/);
    assert.equal(sent.filter((x) => x === "1 /learn").length, 3 + 2, "three reads, and two asked again without following");
  }, { extra: "away-many" });
});

test("cross-actor: a linked page that could not be asked for another reason is still named, and nothing is proven", async () => {
  await withApp(async (env) => {
    const v = await validateClaim(claim("explore.cross-actor", { url: `${env.stagingUrl}/notes/22` }), env);
    assert.equal(v.state, "unproven");
    assert.match(v.reason, /\/slow, a page the application leads account A to, could not be read whole/);
  }, { extra: "broken" });
});

test("cross-actor: a private note each account is linked to alone stays proven", async () => {
  await withApp(async (env) => {
    const v = await validateClaim(claim("explore.cross-actor", { url: `${env.stagingUrl}/notes/22` }), env);
    assert.equal(v.state, "proven", v.reason);
  });
});

test("cross-actor: a route whose pages lead both accounts to a same object is not shown to be private", async () => {
  await withApp(async (env) => {
    const v = await validateClaim(claim("explore.cross-actor", { url: `${env.stagingUrl}/cards/20` }), env);
    assert.equal(v.state, "unproven");
    assert.match(v.reason, /lead accounts A and B alike to another object of this route \(\/cards\/1, linked from \/\)/);
  });
});

test("replay: the same rule, so that the claim's class does not change the verdict", async () => {
  await withApp(async (env) => {
    const shown = await validateClaim(claim("explore.replay", { request: { url: `${env.stagingUrl}/profile/2`, as: "a" }, expect: { status: 200, bodyIncludes: ["acct_b_mk"] } }), env);
    assert.equal(shown.state, "unproven");
    assert.match(shown.reason, /links account A to this very object/);
    const priv = await validateClaim(claim("explore.replay", { request: { url: `${env.stagingUrl}/notes/22`, as: "a" }, expect: { status: 200, bodyIncludes: ["acct_b_mk"] } }), env);
    assert.equal(priv.state, "proven", priv.reason);
  });
});
