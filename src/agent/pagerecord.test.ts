import { test } from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { Scope } from "../core/scope.js";
import { createShownOracle, htmlRecord, showsWhole } from "./pagerecord.js";
import { validateClaim, type Claim, type ValidatorEnv } from "./validators.js";

test("htmlRecord: the outermost element that holds one unique value and not the other", () => {
  const page = `<html><body><h1>Potion</h1><ul class="reviews">
    <li class="r"><p>first uAAA1</p><small>by ana@x.io</small></li>
    <li class="r"><p>second uBBB2 <br> more</p><small>by ben@x.io</small><img src="/s.png"></li>
  </ul><form><input name="body" value=""></form></body></html>`;
  assert.equal(htmlRecord(page, "uAAA1", "uBBB2"), `<li class="r"><p>first uAAA1</p><small>by ana@x.io</small></li>`);
  assert.match(htmlRecord(page, "uBBB2", "uAAA1")!, /^<li class="r"><p>second uBBB2 <br> more<\/p><small>by ben@x\.io<\/small><img src="\/s\.png"><\/li>$/);
  // A table: the row, not the cell.
  const table = `<table><tr><td>uAAA1</td><td>ana</td></tr><tr><td>uBBB2</td><td>ben</td></tr></table>`;
  assert.equal(htmlRecord(table, "uBBB2", "uAAA1"), `<tr><td>uBBB2</td><td>ben</td></tr>`);
  // Elements left open (a list without closing tags) end where the next one of their kind closes them.
  assert.equal(htmlRecord(`<ul><li>uAAA1 ana<li>uBBB2 ben</ul>`, "uAAA1", "uBBB2"), undefined, "an unclosed item holds what follows it: nothing tells the two apart");
  // Both in one text, or one missing: nothing.
  assert.equal(htmlRecord(`<p>uAAA1 and uBBB2</p>`, "uAAA1", "uBBB2"), undefined);
  assert.equal(htmlRecord(`<p>uAAA1</p>`, "uAAA1", "uBBB2"), undefined);
  // A value inside a script, a comment or an attribute is no record: the one the page renders is.
  assert.equal(htmlRecord(`<div><script>var a="uAAA1";</script></div><div data-k="uAAA1"><!-- uAAA1 --></div><div><p>uAAA1</p><i>x</i></div><div>uBBB2</div>`, "uAAA1", "uBBB2"), `<div><p>uAAA1</p><i>x</i></div>`);
  assert.equal(htmlRecord(`<div><script>var a="uAAA1";</script></div><div>uBBB2</div>`, "uAAA1", "uBBB2"), undefined);
  // A ">" inside a quoted attribute does not end the tag: the record keeps what follows it.
  assert.equal(htmlRecord(`<ul><li title="a > b"><b data-x='</li>'>uAAA1</b> ana</li><li>uBBB2 ben</li></ul>`, "uAAA1", "uBBB2"), `<li title="a > b"><b data-x='</li>'>uAAA1</b> ana</li>`);
});

test("createShownOracle: set only when the injected record shows the value and the control record does not", () => {
  const rec = (who: string) => `<li><p>text</p><small>by ${who}</small></li>`;
  assert.equal(createShownOracle({ field: "author", injected: "ben@x.io", own: "ana@x.io", controlRecord: rec("ana@x.io"), injectedRecord: rec("ben@x.io") }).verdict, "set");
  assert.equal(createShownOracle({ field: "author", injected: "ben@x.io", own: "ana@x.io", controlRecord: rec("ana@x.io"), injectedRecord: rec("ana@x.io") }).verdict, "denied");
  assert.equal(createShownOracle({ field: "author", injected: "ben@x.io", controlRecord: rec("ben@x.io"), injectedRecord: rec("ben@x.io") }).verdict, "lead");
  assert.equal(createShownOracle({ field: "author", injected: "ben@x.io", controlRecord: rec("someone"), injectedRecord: rec("someone") }).verdict, "lead");
  assert.equal(createShownOracle({ field: "score", injected: "5", controlRecord: rec("3"), injectedRecord: rec("5") }).verdict, "lead");
  // A part of a longer address is another value.
  assert.equal(createShownOracle({ field: "author", injected: "ben@x.io", controlRecord: rec("ana@x.io"), injectedRecord: rec("reuben@x.io") }).verdict, "lead");
  assert.ok(showsWhole(`<p>by ben@x.io.</p>`, "ben@x.io") && showsWhole(`<p>O&#39;Neil</p>`, "O'Neil") && !showsWhole(`<p>ben@x.io2</p>`, "ben@x.io") && !showsWhole(`<p title="ben@x.io">x</p>`, "ben@x.io"));
  // Inline markup inside the value leaves it whole, as the browser renders it; a block boundary does not join two texts.
  assert.ok(showsWhole(`<p>by <b>ben</b>@x.io</p>`, "ben@x.io") && showsWhole(`<p>by ben<!-- x -->@x.io</p>`, "ben@x.io") && !showsWhole(`<div>ben</div><div>@x.io</div>`, "ben@x.io") && !showsWhole(`<p>reu<span>ben@x.io</span></p>`, "ben@x.io") && !showsWhole(`<p>be<q>n</q>@x.io</p>`, "ben@x.io"));
  assert.equal(createShownOracle({ field: "author", injected: "ben@x.io", controlRecord: `<li><small>by <b>ben</b>@x.io</small></li>`, injectedRecord: rec("ben@x.io") }).verdict, "lead", "a control that renders the value across inline markup already shows it");
  // The form's own value is compared, never written in the reason.
  assert.doesNotMatch(createShownOracle({ field: "author", injected: "ben@x.io", own: "ana@x.io", controlRecord: rec("ana@x.io"), injectedRecord: rec("ben@x.io") }).reason, /ana@x\.io/);
  // In an attribute the page does not show it.
  assert.equal(createShownOracle({ field: "author", injected: "ben@x.io", controlRecord: rec("ana"), injectedRecord: `<li data-by="ben@x.io"><p>text</p></li>` }).verdict, "lead");
});

/* A product page with its reviews. The form carries the author in a hidden input the server fills from the session.
 * /potion/1 takes the author from the body; /safe/1 takes it from the session. Forms only: a JSON body is refused. */
const PW = { a: "pw-a-Hn64-salt", b: "pw-b-Vd29-wren" };
async function withShop(fn: (env: ValidatorEnv) => Promise<void>): Promise<void> {
  const accts = [{ email: "ana@x.io", password: PW.a }, { email: "ben@x.io", password: PW.b }];
  const sessions = new Map<string, { email: string }>(), reviews: Record<string, { body: string; by: string }[]> = { potion: [], safe: [], split: [] };
  let n = 0;
  const srv = createServer((req, res) => {
    const u = new URL(req.url!, "http://x");
    const me = sessions.get(/(?:^|;\s*)sid=(\w+)/.exec(req.headers.cookie ?? "")?.[1] ?? "");
    const send = (st: number, b: string, h: Record<string, string> = {}) => { res.writeHead(st, { "content-type": "text/html", ...h }); res.end(b); };
    let raw = "";
    req.on("data", (c) => (raw += c)).on("end", () => {
      const f = new URLSearchParams(raw);
      if (u.pathname === "/login" && req.method === "POST") {
        const acct = accts.find((x) => x.email === f.get("email") && x.password === f.get("password"));
        if (!acct) return send(200, "<p>Invalid credentials</p>");
        const id = `s${++n}`; sessions.set(id, acct);
        return send(302, "", { location: "/potion/1", "set-cookie": `sid=${id}; Path=/` });
      }
      // split: the listing has no form, which is served on a page of its own.
      const form = (route: string) => `<form action="/${route}/1" method="post"><textarea name="review[body]"></textarea><input type="hidden" name="review[email]" value="${me!.email}"></form>`;
      if (u.pathname === "/split/1/new") return me ? send(200, form("split")) : send(302, "", { location: "/login" });
      const m = /^\/(potion|safe|split)\/1$/.exec(u.pathname);
      if (m && req.method === "GET") return send(200, `<h1>Potion</h1><div class="reviews">${reviews[m[1]!]!.map((r) => `<div class="review"><p>${r.body}</p><small>by ${r.by}</small></div>`).join("")}</div>`
        + (me && m[1] !== "split" ? form(m[1]!) : ""));
      if (m && req.method === "POST") {
        if (!me) return send(302, "", { location: "/login" });
        if (!(req.headers["content-type"] ?? "").includes("x-www-form-urlencoded")) return send(400, "bad request");
        const by = m[1] === "safe" ? me.email : f.get("review[email]");
        if (!f.get("review[body]") || !by || !accts.some((x) => x.email === by)) return send(400, "bad request");
        reviews[m[1]!]!.push({ body: f.get("review[body]")!, by });
        return send(302, "", { location: `/${m[1]}/1` });
      }
      send(404, "nope");
    });
  });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`;
  const prev = { a: process.env.CRENEL_T_RV_A, b: process.env.CRENEL_T_RV_B };
  process.env.CRENEL_T_RV_A = PW.a; process.env.CRENEL_T_RV_B = PW.b;
  try {
    const login = (email: string, passwordEnv: string) => ({ url: "/login", username: email, passwordEnv, usernameField: "email", passwordField: "password", format: "form" as const });
    await fn({ scope: new Scope({ allowedHosts: ["127.0.0.1"], allowPrivate: true, stagingUrl: base, allowActiveTesting: true }), projectDir: ".", stagingUrl: base, checks: [],
      options: { "authz-matrix": { accounts: { a: { login: login("ana@x.io", "CRENEL_T_RV_A") }, b: { login: login("ben@x.io", "CRENEL_T_RV_B") } } } } });
  } finally {
    for (const [k, v] of [["CRENEL_T_RV_A", prev.a], ["CRENEL_T_RV_B", prev.b]] as const) { if (v === undefined) delete process.env[k]; else process.env[k] = v; }
    srv.close();
  }
}
const claim = (detail: Record<string, unknown>): Claim => ({ id: "c1", class: "explore.mass-assignment", source: "llm", detail });
const d = (route: string, extra: Record<string, unknown> = {}) => ({ mode: "create", url: `/${route}/1`, update: { "review[body]": "__UNIQUE__" }, field: "review[email]", value: "ben@x.io", readUrl: `/${route}/1`, bodyType: "form", as: "a", ...extra });

test("mass-assignment create on a page: a review created by A under the author the form fills for B reads as B's", async () => {
  await withShop(async (env) => {
    const v = await validateClaim(claim(d("potion")), env);
    assert.equal(v.state, "proven", v.reason);
    assert.match(v.reason, /shows ben@x\.io in the listing, while the one created with the form's own value shows that value/);
    assert.doesNotMatch(v.reason + JSON.stringify(v.evidence), /ana@x\.io/, "the account's own value is not written in the verdict");
    assert.match(v.evidence!.sha256!, /^[0-9a-f]{64}$/);
    assert.match(v.reason, /the value written is the one it fills for account B: the record account A created reads as B's/);
    assert.equal(v.ceiling, "high");
    assert.match(v.evidence!.response, /by ben@x\.io/);
  });
});

test("mass-assignment create on a page: an author taken from the session is not proven", async () => {
  await withShop(async (env) => {
    const v = await validateClaim(claim(d("safe")), env);
    assert.equal(v.state, "unproven");
    assert.match(v.reason, /shows the form's own value: the field was not taken from the body/);
  });
});

test("mass-assignment create on a page: the account's own value, or a JSON body sent to a form, proves nothing", async () => {
  await withShop(async (env) => {
    const own = await validateClaim(claim(d("potion", { value: "ana@x.io" })), env);
    assert.equal(own.state, "unproven");
    assert.match(own.reason, /already carries that value of "review\[email\]" for this account/);
    const json = await validateClaim(claim(d("potion", { bodyType: undefined })), env);
    assert.equal(json.state, "unproven");
  });
});

test("mass-assignment create on a page: a form served on another page than the listing is read where the claim says", async () => {
  await withShop(async (env) => {
    // Without it the form is not found, the control goes without the field, and the application refuses it.
    assert.equal((await validateClaim(claim(d("split")), env)).state, "unproven");
    const v = await validateClaim(claim(d("split", { formUrl: "/split/1/new" })), env);
    assert.equal(v.state, "proven", v.reason);
    assert.match(v.reason, /the record account A created reads as B's/);
    assert.match((await validateClaim(claim(d("split", { formUrl: "http://127.0.0.2/x" })), env)).reason, /detail\.formUrl is read only on the declared stagingUrl's origin/);
  });
});
