// explore.user-enum and explore.stored-xss against requests the endpoint did not process as the form sends them:
// an error page that shows the request it was sent, a form whose fields are nested, a form only an account fills.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Scope } from "../core/scope.js";
import { userEnumOracle } from "./userenum.js";
import { absentName, validateClaim, type Claim, type ValidatorEnv } from "./validators.js";

async function withApp(fn: (env: ValidatorEnv, seen: string[], names: string[]) => Promise<void>): Promise<void> {
  const seen: string[] = [], notes: string[] = [], names: string[] = [];
  const srv = createServer((req, res) => {
    const u = new URL(req.url!, "http://x"), who = req.headers.cookie?.includes("sid=s-a") ? "a" : null;
    const send = (st: number, b: string, h: Record<string, string> = {}) => { res.writeHead(st, { "content-type": "text/html", ...h }); res.end(b); };
    let raw = ""; req.on("data", (c) => (raw += c)); req.on("end", () => {
      const f = new URLSearchParams(raw);
      if (req.method === "POST") { seen.push(`${u.pathname} ${[...f.keys()].sort().join(",")} ${who ?? "-"}`); if (f.has("member[login]")) names.push(f.get("member[login]")!); }
      // A login that fails on a missing field with a page showing the request it was sent, its size included, and
      // that answers a known and an unknown name alike once the form is whole.
      if (u.pathname === "/strict/login" || u.pathname === "/loose/login") {
        const pw = f.get("member[password]") ?? (u.pathname === "/loose/login" ? f.get("password") : null);
        if (pw === null) return send(500, `<h1>KeyError</h1><pre>content-length: ${req.headers["content-length"]}\nmember[login]=${f.get("member[login]")}</pre>`);
        return send(200, "<p>Invalid name or password</p>");
      }
      // A login that tells a known name from an unknown one, in a nested form.
      if (u.pathname === "/leaky/login") return send(200, f.get("member[password]") === null ? "<p>Missing field</p>" : f.get("member[login]") === "dana@shop.test" ? "<p>Wrong password</p>" : "<p>No such member</p>");
      // Notes: only an account posts and reads them, a visitor is sent to the login.
      if (u.pathname === "/notes") {
        if (!who) return send(302, "", { location: "/login" });
        if (req.method === "POST") { notes.push(f.get("text") ?? ""); return send(302, "", { location: "/notes" }); }
        return send(200, `<ul>${notes.map((n) => `<li>${n}</li>`).join("")}</ul>`);
      }
      if (u.pathname === "/login") return send(200, "<form method=post></form>");
      send(404, "nope");
    });
  });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`;
  const dir = mkdtempSync(join(tmpdir(), "crenel-echo-"));
  try {
    await fn({ scope: new Scope({ allowedHosts: ["127.0.0.1"], allowPrivate: true, stagingUrl: base, allowActiveTesting: true }), projectDir: dir, stagingUrl: base, checks: [], options: { "authz-matrix": { accounts: { a: { cookie: "sid=s-a-4410aa93be" } } } } }, seen, names);
  } finally { srv.close(); rmSync(dir, { recursive: true, force: true }); }
}

test("absentName: the known name's shape and length, what follows the @ kept, never the name itself", () => {
  for (const known of ["dana@shop.test", "Jo.Hart-42@corp.test", "x9", "USER_0007", "a"]) {
    const made = absentName(known)!, shape = (v: string) => v.replace(/[0-9]/g, "9").replace(/[A-Z]/g, "A").replace(/[a-z]/g, "a");
    assert.equal(made.length, known.length); assert.equal(shape(made), shape(known)); assert.notEqual(made, known);
    const at = known.indexOf("@"); if (at > 0) assert.equal(made.slice(at), known.slice(at));
  }
  assert.equal(absentName("___"), null, "nothing to vary");
  assert.equal(absentName("@corp.test"), null);
});

test("user-enum oracle: three server errors are three failures of the request, whatever their bodies", () => {
  const r = userEnumOracle({ existingName: "dana", absentName1: "qzk3", absentName2: "pwm8", existing: { status: 500, body: "trace A" }, absent1: { status: 500, body: "trace B" }, absent2: { status: 500, body: "trace B" } });
  assert.equal(r.verdict, "lead"); assert.match(r.reason, /every probe was answered by a server error/);
  // An existing name that alone makes the server fail is still a difference.
  assert.equal(userEnumOracle({ existingName: "dana", absentName1: "qzk3", absentName2: "pwm8", existing: { status: 500, body: "x" }, absent1: { status: 200, body: "no" }, absent2: { status: 200, body: "no" } }).verdict, "enum");
});

test("user-enum: the password goes next to a nested name, the controls keep the name's length, and an error page's echo of the request proves nothing", async () => {
  await withApp(async (env, seen, names) => {
    const claim = (url: string): Claim => ({ id: "u", class: "explore.user-enum", source: "llm", detail: { url, existing: "dana@shop.test", field: "member[login]", where: "body", method: "POST" } });
    // Sent as the form sends it, the login answers a known and an unknown name alike.
    const strict = await validateClaim(claim("/strict/login"), env);
    assert.equal(strict.state, "unproven", strict.reason);
    assert.equal(strict.refuted, true, strict.reason);
    assert.match(strict.reason, /get the same answer: no enumeration/);
    assert.ok(seen.every((s) => s.includes("member[login],member[password]")), seen.join(" | "));
    // The names sent: the known one, then two others of its length and shape, on its own domain.
    assert.equal(names.length, 3); assert.equal(names[0], "dana@shop.test");
    for (const made of names.slice(1)) { assert.match(made, /^[a-z]{4}@shop\.test$/); assert.notEqual(made, "dana@shop.test"); }
    assert.notEqual(names[1], names[2]);
    // A real difference in the same nested form is still proven.
    const leaky = await validateClaim(claim("/leaky/login"), env);
    assert.equal(leaky.state, "proven", leaky.reason);
  });
});

test("stored-xss: a claim that names no account, sent to the login with no session, is sent once more as account A and says so", async () => {
  await withApp(async (env, seen) => {
    const v = await validateClaim({ id: "s", class: "explore.stored-xss", source: "llm", detail: { storeUrl: "/notes", storeParam: "text", retrieveUrl: "/notes" } }, env);
    assert.equal(v.state, "proven", v.reason);
    assert.match(v.reason, /sent with no session the store was answered HTTP 302 and stored nothing: sent as account A/);
    assert.match(v.evidence?.request ?? "", /as A$/);
    assert.deepEqual(seen.filter((s) => s.startsWith("/notes")).map((s) => s.split(" ")[2]), ["-", "a"]);
    // With no account to fall back on, the result says the page was not tested, not that it escapes.
    // A claim that names a visitor is sent the same way.
    const visitor = await validateClaim({ id: "s", class: "explore.stored-xss", source: "llm", detail: { storeUrl: "/notes", storeParam: "text", retrieveUrl: "/notes", as: "anon" } }, env);
    assert.equal(visitor.state, "proven", visitor.reason);
    assert.match(visitor.reason, /sent as account A/);
    const alone = await validateClaim({ id: "s", class: "explore.stored-xss", source: "llm", detail: { storeUrl: "/notes", storeParam: "text", retrieveUrl: "/notes" } }, { ...env, options: {} });
    assert.equal(alone.state, "unproven", alone.reason);
    assert.match(alone.reason, /sent with no session and answered HTTP 302.*the page was not tested\. Set detail\.as/);
  });
});
