import { test } from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Scope } from "../core/scope.js";
import { apiDocEndpoints, autoClaims, runAutoProbe, sourceRoutesToEndpoints } from "./autoprobe.js";
import { apiOperations } from "./apidoc.js";
import type { ValidatorEnv } from "./validators.js";

test("autoClaims: systematic set per endpoint x technique, no accounts -> no auth claims", () => {
  const none = autoClaims({ endpoints: [{ url: "/a", params: ["q"] }], accounts: [], origin: "http://x" });
  assert.ok(none.some((c) => c.class === "explore.cors"));
  assert.ok(none.some((c) => c.class === "explore.injection"));
  assert.ok(!none.some((c) => c.class === "explore.jwt-forge"), "no account -> no jwt-forge");
  assert.ok(!none.some((c) => c.class === "explore.cross-actor"), "no account B -> no cross-actor");
  const full = autoClaims({ endpoints: [{ url: "/obj/6", graphql: false }], accounts: ["a", "b"] });
  assert.ok(full.some((c) => c.class === "explore.jwt-forge"));
  assert.ok(full.some((c) => c.class === "explore.cross-actor" && c.detail.attacker === "anon"));
  assert.ok(full.some((c) => c.class === "explore.cross-actor" && c.detail.attacker === "a"));
});

test("apiDocEndpoints: a served API description gives read endpoints and the login route, never a write or a risky route", () => {
  const doc = JSON.stringify({ openapi: "3.0.0", paths: {
    "/books": { get: { parameters: [{ name: "q", in: "query" }, { name: "x-trace", in: "header" }] }, post: {} },
    "/books/{book_id}": { get: {}, delete: {} },
    "/orgs/{org}/members/{id}": { get: {} },
    "/users/login": { post: {} },
    "/account/delete": { get: {} },
    "/sessions/{id}/revoke": { get: {} },
    "/createdb": { get: {} },
    "/admin/db_init": { get: {} },
    "/jobs/run-now": { get: {} },
  } });
  const eps = apiDocEndpoints(apiOperations(doc)!, "http://h:1");
  assert.deepEqual(eps, [
    { url: "http://h:1/books", params: ["q"] },
    { url: "http://h:1/books/1", template: "/books/:id" },
    { url: "http://h:1/users/login", login: true },
  ]);
  assert.deepEqual(apiDocEndpoints(apiOperations(doc)!, "not a url"), []);
  // A description that protects some operations and leaves one without security declares that one open:
  // no cross-account claim there, the password leak check stays.
  const mixed = JSON.stringify({ openapi: "3.0.0", paths: { "/books": { get: {} }, "/books/{id}": { get: { security: [{ bearer: [] }] } }, "/users/login": { post: {} } } });
  const eps2 = apiDocEndpoints(apiOperations(mixed)!, "http://h:1");
  assert.deepEqual(eps2, [{ url: "http://h:1/books", open: true }, { url: "http://h:1/books/1", template: "/books/:id" }, { url: "http://h:1/users/login", login: true }]);
  const claims = autoClaims({ endpoints: eps2, accounts: ["a", "b"] });
  const on = (u: string, cls: string) => claims.filter((c) => c.class === cls && (c.detail.url === u || (c.detail.request as { url?: string } | undefined)?.url === u)).length;
  assert.equal(on("http://h:1/books", "explore.cross-actor"), 0);
  assert.equal(on("http://h:1/books", "explore.credential-exposure"), 1);
  assert.ok(on("http://h:1/books/1", "explore.cross-actor") >= 2);
  // The login route is a POST: it gets the login probes and no read.
  assert.equal(on("http://h:1/users/login", "explore.cross-actor") + on("http://h:1/users/login", "explore.credential-exposure") + on("http://h:1/users/login", "explore.jwt-forge"), 0);
  assert.ok(on("http://h:1/users/login", "explore.injection") >= 1);
});

test("sourceRoutesToEndpoints accepts only safe GET object routes and normalizes one id", () => {
  const hint = (method: string, path: string) => ({ method, path, file: "routes.ts", line: 1 });
  assert.deepEqual(sourceRoutesToEndpoints([
    hint("GET", "/api/projects/:projectId"),
    hint("get", "/api/projects/{projectId}"), // duplicate after normalization
    hint("POST", "/api/projects/:projectId"),
    hint("ANY", "/api/reports/:id"),
    hint("GET", "/api/orgs/:org/projects/:id"),
    hint("GET", "/api/files/:path*"),
    hint("GET", "/account/reset/:id"),
    hint("GET", "/account/password-reset/:id"),
    hint("GET", "/api/collection"),
    hint("GET", "/api/raw/${id}"),
    hint("GET", "//evil.example/:id"),
    hint("GET", "/\\evil.example/:id"), // backslash escapes to another origin (WHATWG treats \ as /)
  ], "https://staging.example.test/root").map(({ url, template }) => ({ url, template })), [
    { url: "https://staging.example.test/api/projects/1", template: "/api/projects/:id" },
  ]);
  assert.deepEqual(sourceRoutesToEndpoints([hint("GET", "/api/x/:id")], "not a URL"), []);
  assert.deepEqual(sourceRoutesToEndpoints([hint("GET", "/api/x/:id")], "file:///tmp/x"), []);
});

test("source-derived endpoints can guide autoprobe, but only validators prove the vulnerable twin", async () => {
  let postHits = 0;
  const srv = createServer((req, res) => {
    const path = new URL(req.url!, "http://x").pathname;
    const who = req.headers.authorization;
    const json = (s: number, b: unknown) => { res.writeHead(s, { "content-type": "application/json" }); res.end(JSON.stringify(b)); };
    if (req.method === "POST") { postHits++; return json(200, { changed: true }); }
    const m = /^\/internal\/(records|safe)\/([^/]+)$/.exec(path);
    if (!m || m[2] !== "1") return json(404, { error: "not found" });
    if (!who) return json(401, { error: "auth" });
    if (m[1] === "safe" && who !== "Bearer tok-b") return json(403, { error: "forbidden" });
    return json(200, { id: "1", owner: "acct_b_marker" });
  });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`;
  const dir = mkdtempSync(join(tmpdir(), "crenel-ap-source-"));
  try {
    const endpoints = sourceRoutesToEndpoints([
      { method: "GET", path: "/internal/records/:recordId", file: "api.ts", line: 1 },
      { method: "GET", path: "/internal/safe/:recordId", file: "api.ts", line: 2 },
      { method: "POST", path: "/internal/records/:recordId", file: "api.ts", line: 3 },
    ], base);
    const env: ValidatorEnv = {
      scope: new Scope({ allowedHosts: ["127.0.0.1"], allowPrivate: true, stagingUrl: base }),
      projectDir: dir, stagingUrl: base, checks: [],
      options: { "authz-matrix": { accounts: { a: { token: "tok-a", marker: "acct_a_marker" }, b: { token: "tok-b", marker: "acct_b_marker" } } } },
    };
    const result = await runAutoProbe(env, { endpoints }, { idScan: 0 });
    assert.ok(result.proven.some((v) => /\/internal\/records\/1/.test(v.reason)), result.proven.map((v) => v.reason).join(" | "));
    assert.ok(!result.proven.some((v) => /\/internal\/safe\/1/.test(v.reason)), "the owner-gated twin stays silent");
    assert.equal(postHits, 0, "a source POST never enters autoprobe");
  } finally { srv.close(); rmSync(dir, { recursive: true, force: true }); }
});

test("runAutoProbe proves a public object leak deterministically (no model)", async () => {
  // /obj/6 returns B's object (with B's marker) to everyone incl. anon; non-existent id -> 404.
  const srv = createServer((req, res) => {
    const m = new URL(req.url!, "http://x").pathname.match(/^\/obj\/([^/]+)$/);
    const json = (s: number, b: unknown) => { res.writeHead(s, { "content-type": "application/json" }); res.end(JSON.stringify(b)); };
    if (!m) return json(404, {});
    return m[1] === "6" ? json(200, { id: 6, owner: "acct_b_mk" }) : json(404, {});
  });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`;
  const dir = mkdtempSync(join(tmpdir(), "crenel-ap-"));
  try {
    const env: ValidatorEnv = {
      scope: new Scope({ allowedHosts: ["127.0.0.1"], allowPrivate: true, stagingUrl: base }),
      projectDir: dir, stagingUrl: base, checks: [],
      options: { "authz-matrix": { accounts: { a: { token: "tok-a", marker: "acct_a_mk" }, b: { token: "tok-b", marker: "acct_b_mk" } } } },
    };
    const r = await runAutoProbe(env, { endpoints: [{ url: "/obj/6" }] });
    assert.ok(r.tried > 0);
    assert.ok(r.proven.some((v) => /no token at all reads/i.test(v.reason)), `anon leak proven deterministically: ${JSON.stringify(r.proven.map((p) => p.reason))}`);
  } finally { srv.close(); rmSync(dir, { recursive: true, force: true }); }
});

test("graphqlArgClaims: every String argument of a root field becomes an injection claim; mutations only when asked", async () => {
  const { graphqlArgClaims } = await import("./autoprobe.js");
  const t = (kind: string, name: string | null, ofType: unknown = null) => ({ kind, name, ofType });
  const schema = JSON.stringify({ data: { __schema: {
    queryType: { name: "Q" }, mutationType: { name: "M" },
    types: [
      { name: "Q", kind: "OBJECT", fields: [
        { name: "items", type: t("LIST", null, t("OBJECT", "Item")), args: [{ name: "filter", type: t("SCALAR", "String") }, { name: "limit", type: t("SCALAR", "Int") }] },
        { name: "ping", type: t("SCALAR", "String"), args: [{ name: "msg", type: t("NON_NULL", null, t("SCALAR", "String")) }] },
      ] },
      { name: "M", kind: "OBJECT", fields: [{ name: "add", type: t("OBJECT", "Item"), args: [{ name: "title", type: t("SCALAR", "String") }] }] },
      { name: "Item", kind: "OBJECT", fields: [{ name: "id", type: t("SCALAR", "Int") }, { name: "owner", type: t("OBJECT", "User") }] },
    ],
  } } });
  const q = graphqlArgClaims(schema, "http://x/graphql", { mutations: false }).map((c) => c.detail.gql);
  assert.deepEqual(q, ['query { items(filter: "__INJECT__") { __typename id } }', 'query { ping(msg: "__INJECT__") }']);
  assert.equal(graphqlArgClaims(schema, "http://x/graphql", { mutations: true }).length, 3);
  assert.deepEqual(graphqlArgClaims("not json", "http://x/graphql", { mutations: true }), []);
});

test("graphqlArgClaims: a URL argument, or a host and port taken apart, becomes an out-of-band SSRF claim", async () => {
  const { graphqlArgClaims } = await import("./autoprobe.js");
  const t = (kind: string, name: string | null, ofType: unknown = null) => ({ kind, name, ofType });
  const S = t("SCALAR", "String"), I = t("SCALAR", "Int");
  const schema = JSON.stringify({ data: { __schema: { queryType: { name: "Q" }, mutationType: { name: "M" }, types: [
    { name: "Q", kind: "OBJECT", fields: [{ name: "preview", type: S, args: [{ name: "url", type: S }] }] },
    { name: "M", kind: "OBJECT", fields: [{ name: "importFrom", type: S, args: [{ name: "host", type: S }, { name: "port", type: I }, { name: "path", type: S }] }] },
  ] } } });
  const ssrf = graphqlArgClaims(schema, "http://x/graphql", { mutations: true, ssrf: true }).filter((c) => c.class === "explore.ssrf").map((c) => c.detail.gql);
  assert.deepEqual(ssrf, ['query { preview(url: "__CALLBACK_URL__") }', 'mutation { importFrom(host: "__CALLBACK_HOST__", port: __CALLBACK_PORT__, path: "/__INJECT__") }']);
  assert.equal(graphqlArgClaims(schema, "http://x/graphql", { mutations: true }).filter((c) => c.class === "explore.ssrf").length, 0);
});

test("autoClaims: an object route is also tried with the owner's own ids", () => {
  const c = autoClaims({ endpoints: [{ url: "http://x/api/users/1", template: "/api/users/:id" }], accounts: ["a", "b"], ownerIds: ["27", "bob@x.test"] });
  const urls = c.filter((x) => x.class === "explore.cross-actor").map((x) => x.detail.url);
  assert.ok(urls.includes("http://x/api/users/27"));
  assert.ok(!urls.some((u) => String(u).includes("bob")), "an e-mail is not an id segment");
});

test("runAutoProbe: finds B's own object behind an object route by its owner field, and proves A reads it", async () => {
  const jwt = (id: number) => `h.${Buffer.from(JSON.stringify({ data: { id } })).toString("base64url")}.s`;
  const A = jwt(31), B = jwt(32);
  const srv = createServer((req, res) => {
    const ok = req.headers.authorization === `Bearer ${A}` || req.headers.authorization === `Bearer ${B}`;
    const m = /^\/api\/carts\/(\d+)$/.exec(req.url ?? "");
    res.writeHead(ok && m && Number(m[1]) <= 5 ? 200 : ok ? 404 : 401, { "content-type": "application/json" });
    // Cart 4 is B's; every account can read every cart (the flaw).
    res.end(ok && m && Number(m[1]) <= 5 ? JSON.stringify({ data: { id: Number(m[1]), UserId: m[1] === "4" ? 32 : 1, items: [m[1]] } }) : "{}");
  });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`;
  const dir = mkdtempSync(join(tmpdir(), "crenel-ap-own-"));
  try {
    const env: ValidatorEnv = { scope: new Scope({ allowedHosts: ["127.0.0.1"], allowPrivate: true, stagingUrl: base }), projectDir: dir, stagingUrl: base, checks: [], options: { "authz-matrix": { accounts: { a: { token: A }, b: { token: B } } } } };
    const r = await runAutoProbe(env, { endpoints: [{ url: `${base}/api/carts/1`, template: "/api/carts/:id" }] });
    assert.ok(r.proven.some((v) => /\/api\/carts\/4/.test(v.reason)), r.proven.map((v) => v.reason).join(" | ") || "nothing proven");
    assert.ok(!r.proven.some((v) => /\/api\/carts\/1\b/.test(v.reason)), "cart 1 is not B's: never proven as B's");
  } finally { srv.close(); rmSync(dir, { recursive: true, force: true }); }
});

test("autoClaims: a login route gets a user-enum claim with a real identifier from a token", () => {
  const c = autoClaims({ endpoints: [{ url: "http://x/api/login", params: [] }], accounts: ["a"], identities: ["bob@corp.test", "42"] });
  const ue = c.filter((x) => x.class === "explore.user-enum");
  assert.equal(ue.length, 1);
  assert.equal(ue[0]!.detail.existing, "bob@corp.test");
  assert.equal(ue[0]!.detail.field, "email");
  // A non-login route gets none.
  assert.equal(autoClaims({ endpoints: [{ url: "http://x/api/items", params: [] }], accounts: ["a"], identities: ["bob@corp.test"] }).filter((x) => x.class === "explore.user-enum").length, 0);
});
