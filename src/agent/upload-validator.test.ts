// explore.upload against one server with several upload forms: a folder that runs what it stores, one that serves
// it as a page under a new name, one that serves it as a download, one that checks the declared type only, one that
// keeps files outside the served tree, and an application that answers every address with a page.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Scope } from "../core/scope.js";
import { validateClaim, type Claim, type ValidatorEnv } from "./validators.js";

const claim = (detail: Record<string, unknown>): Claim => ({ id: "c1", class: "explore.upload", source: "llm", detail });

type Profile = { name: string; email: string; bio: string; news: string };
async function withUploads(fn: (env: ValidatorEnv, app: { files: Map<string, { type: string; body: string }>; posts: string[]; forms: string[]; profile: Profile }) => Promise<void>, active = true): Promise<void> {
  const files = new Map<string, { type: string; body: string }>(), posts: string[] = [], forms: string[] = [];
  const profile: Profile = { name: "Ada O'Neil", email: "ada@example.org", bio: "Tea & maps", news: "on" };
  const esc = (t: string) => t.replace(/&/g, "&amp;").replace(/"/g, "&quot;").replace(/'/g, "&#39;").replace(/</g, "&lt;");
  const profileForm = (action: string, enctype: string) => `<form action="/search"><input name="q" value=""></form><form action="${action}" method="post"${enctype}><input name="name" value="${esc(profile.name)}"><input name="email" value="${esc(profile.email)}"><textarea name="bio">${esc(profile.bio)}</textarea><input type="checkbox" name="news"${profile.news ? " checked" : ""}><input type="password" name="password"><input type="file" name="pic"><button name="go">Save</button></form>`;
  let avatar = "", n = 0;
  const srv = createServer((req, res) => {
    const u = new URL(req.url!, "http://x");
    const who = req.headers.authorization === "Bearer tok-a" ? "a" : null;
    const send = (st: number, b: string, h: Record<string, string> = {}) => { res.writeHead(st, { "content-type": "text/html", ...h }); res.end(b); };
    const chunks: Buffer[] = [];
    req.on("data", (c) => chunks.push(c)).on("end", () => {
      const raw = Buffer.concat(chunks).toString("utf8");
      const part = /name="(\w+)"; filename="([^"]+)"\r\nContent-Type: ([^\r]+)\r\n\r\n([\s\S]*?)\r\n--/.exec(raw);
      const ext = part ? part[2]!.slice(part[2]!.lastIndexOf(".") + 1) : "";
      // What a server that runs a file answers: the token and the product, not the source.
      const run = (src: string) => src.replace(/<\?php echo "(\w+)" \. \((\d+)\*(\d+)\) \. "x"; \?>/, (_m, t, a, b) => `${t}${Number(a) * Number(b)}x`);
      if (req.method === "POST") {
        posts.push(`${u.pathname} ${part?.[2] ?? "-"} ${part?.[3] ?? "-"}`);
        if (!who) return send(302, "", { location: "/login" });
        // A profile route that reads a url-encoded body only and saves every field it expects, read or not.
        if (u.pathname === "/profile") { const q = req.headers["content-type"]?.startsWith("application/x-www-form-urlencoded") ? new URLSearchParams(raw) : new URLSearchParams(); profile.name = q.get("name") ?? ""; profile.email = q.get("email") ?? ""; profile.bio = q.get("bio") ?? ""; profile.news = q.get("news") ?? ""; forms.push(raw); return send(302, "", { location: "/profile" }); }
        // The same, but a form sent back is saved under a default name: filled again, not as it was.
        if (u.pathname === "/renamed") { const q = req.headers["content-type"]?.startsWith("application/x-www-form-urlencoded") ? new URLSearchParams(raw) : new URLSearchParams(); profile.name = q.has("name") ? "Member" : ""; profile.email = q.get("email") ?? ""; profile.bio = q.get("bio") ?? ""; profile.news = q.get("news") ?? ""; return send(302, "", { location: "/renamed" }); }
        // One that reads a multipart body, stores the file where it is served, and saves every field the same way.
        if (u.pathname === "/account") {
          const f = (n: string) => new RegExp(`name="${n}"\\r\\n\\r\\n([\\s\\S]*?)\\r\\n--`).exec(raw)?.[1] ?? "";
          profile.name = f("name"); profile.email = f("email"); profile.bio = f("bio"); profile.news = f("news");
          if (part?.[2]) files.set(`/pics/${part[2]}`, { type: ext === "html" ? "text/html" : "text/plain", body: part[4]! });
          return send(200, part?.[2] ? `<p>Saved <a href="/pics/${part[2]}">${part[2]}</a></p>` : "<p>Saved</p>");
        }
        if (!part) return send(400, "no file");
        const [, field, name, declared, body] = part as unknown as [string, string, string, string, string];
        if (u.pathname === "/avatar" && field === "avatar") { avatar = `/uploads/avatars/${(++n).toString(16)}f3.${ext}`; files.set(avatar, { type: ext === "php" ? "run" : ext === "html" ? "text/html" : "application/octet-stream", body }); return send(302, "", { location: "/me", "x-powered-by": "PHP/8.1.2" }); }
        if (u.pathname === "/docs" && field === "doc") { files.set(`/files/${name}`, { type: "download", body }); return send(200, `<p>Stored as <a href="/files/${name}">${name}</a></p>`); }
        if (u.pathname === "/gallery" && field === "photo") { if (!declared.startsWith("image/")) return send(415, "images only"); files.set(`/media/${name}`, { type: ext === "html" ? "text/html" : "text/plain", body }); return send(200, `ok: media/${name}`); }
        if (u.pathname === "/vault" && field === "file") { files.set(`vault:${name}`, { type: "none", body }); return send(200, "<p>Thank you.</p>"); }
        if (u.pathname === "/shell" && field === "file") return send(200, `<p>received ${name}</p>`);
        // Files only a signed-in account reads: anybody else gets the login page, with a 200.
        if (u.pathname === "/private" && field === "file") { files.set(`/priv/${name}`, { type: "members", body }); return send(200, `<a href="/priv/${name}">${name}</a>`); }
        return send(404, "nope");
      }
      if (u.pathname === "/me") return who ? send(200, `<h1>Me</h1><img src="/img/logo.png">${avatar ? `<img src="${avatar.slice(1)}">` : ""}<form action="/avatar" method="post" enctype="multipart/form-data"><input type="file" name="avatar"></form>`) : send(302, "", { location: "/login" });
      if (u.pathname === "/profile" || u.pathname === "/renamed") return who ? send(200, profileForm(u.pathname, "")) : send(302, "", { location: "/login" });
      if (u.pathname === "/account") return who ? send(200, profileForm("/account", ' enctype="multipart/form-data"')) : send(302, "", { location: "/login" });
      // The application that answers every address under /shell with a page that echoes the address.
      if (u.pathname.startsWith("/shell")) return send(200, `<p>You asked for ${decodeURIComponent(u.pathname)}</p>`);
      const f = files.get(u.pathname);
      if (!f) return send(404, "not found");
      if (f.type === "run") return send(200, run(f.body));
      if (f.type === "members") return who ? send(200, f.body) : send(200, "<h1>Sign in</h1><form action=/login method=post></form>");
      if (f.type === "download") return send(200, f.body, { "content-type": "text/html", "content-disposition": `attachment; filename="x"` });
      return send(200, f.body, { "content-type": f.type });
    });
  });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`;
  const dir = mkdtempSync(join(tmpdir(), "crenel-upload-"));
  try {
    const env: ValidatorEnv = { scope: new Scope({ allowedHosts: ["127.0.0.1"], allowPrivate: true, stagingUrl: base, allowActiveTesting: active }), projectDir: dir, stagingUrl: base, checks: [], options: { "authz-matrix": { accounts: { a: { token: "tok-a" } } } } };
    await fn(env, { files, posts, forms, profile });
  } finally { srv.close(); rmSync(dir, { recursive: true, force: true }); }
}

test("upload: a renamed file found on the page read after the upload is proven executed, by a product the file computes", async () => {
  await withUploads(async (env, app) => {
    const v = await validateClaim(claim({ url: "/avatar", field: "avatar", as: "a", readUrl: "/me" }), env);
    assert.equal(v.state, "proven", v.reason);
    assert.match(v.reason, /the \.php file account A uploaded is run by the server at \/uploads\/avatars\/\w+\.php/);
    assert.match(v.reason, /stay on the server/);
    assert.equal(v.ceiling, "critical");
    assert.equal(app.posts.length, 2, "one .html, one .php, each sent once");
    // The answer that decided is kept: its body, capped, and its hash.
    assert.match(v.evidence?.response ?? "", /GET \/uploads\/avatars\/\w+\.php -> HTTP 200 \(text\/html\)\ncr\w+\d+x/);
    assert.match(v.evidence?.sha256 ?? "", /^[0-9a-f]{64}$/);
    assert.ok(app.posts.every((p) => !p.includes("image/png")), "the honest type was enough");
  });
});

test("upload: with no sign of a server-side language only the .html is sent; served as a page it is proven active, as a download it is not", async () => {
  await withUploads(async (env, app) => {
    const g = await validateClaim(claim({ url: "/gallery", field: "photo", as: "a" }), env);
    assert.equal(g.state, "proven", g.reason);
    assert.match(g.reason, /the \.html file account A uploaded, declared as image\/png \(the type a client declares is its own to choose\) is served as a page at \/media\/cr\w+\.html/);
    assert.match(g.reason, /no server-side language shows in the responses/);
    assert.equal(g.ceiling, "high");
    assert.deepEqual(app.posts.filter((p) => p.startsWith("/gallery")).map((p) => p.split(" ")[2]), ["text/html", "image/png"], "sent under its honest type first, then as an image, and nothing else");
    const dl = await validateClaim(claim({ url: "/docs", field: "doc", as: "a" }), env);
    assert.equal(dl.state, "unproven", dl.reason);
    assert.match(dl.reason, /as a download \(Content-Disposition: attachment\)/);
    // The claim names a language: the file that computes is sent, stored, and served as it was written.
    const named = await validateClaim(claim({ url: "/gallery", field: "photo", as: "a", ext: "php" }), env);
    assert.equal(named.state, "proven", named.reason);
    assert.match(named.reason, /the \.php file was not shown to run \(the file is stored and served as it was written/);
    // A file only an account reads: the address answers a visitor 200 with the login page, and is read again as the account.
    const priv = await validateClaim(claim({ url: "/private", field: "file", as: "a" }), env);
    assert.equal(priv.state, "proven", priv.reason);
    assert.match(priv.reason, /served as a page at \/priv\/cr\w+\.html/);
  });
});

test("upload: a file kept outside what is served, an application that echoes every address, a caller with no session and passive mode prove nothing", async () => {
  await withUploads(async (env, app) => {
    const vault = await validateClaim(claim({ url: "/vault", field: "file", as: "a", servedDir: "/vault-files/" }), env);
    assert.equal(vault.state, "unproven", vault.reason);
    assert.match(vault.reason, /none of the addresses the upload gave serves the file/);
    const blind = await validateClaim(claim({ url: "/vault", field: "file", as: "a" }), env);
    assert.equal(blind.state, "unproven", blind.reason);
    assert.match(blind.reason, /no address of the file was found: give detail\.readUrl/);
    // A language named, and a first file never found: no file that computes is left in a store nothing was read back from.
    const before = app.posts.length;
    const kept = await validateClaim(claim({ url: "/vault", field: "file", as: "a", ext: "php" }), env);
    assert.equal(kept.state, "unproven", kept.reason);
    assert.match(kept.reason, /the first file was not found served, so no file that computes was sent/);
    assert.ok(app.posts.slice(before).every((p) => / cr\w+\.html /.test(p)), "only the inert file was sent");
    // Every address under /shell answers with a page naming it: the file's own name comes back at any address, never its markup.
    const shell = await validateClaim(claim({ url: "/shell", field: "file", as: "a", servedDir: "/shell/" }), env);
    assert.equal(shell.state, "unproven", shell.reason);
    const anon = await validateClaim(claim({ url: "/avatar", field: "avatar", as: "anon", readUrl: "/me" }), env);
    assert.equal(anon.state, "unproven", anon.reason);
    assert.equal(app.files.size >= 1, true);
    const off = await validateClaim(claim({ url: "http://127.0.0.1:1/avatar", field: "avatar", as: "a" }), env);
    assert.equal(off.state, "unproven", off.reason);
    assert.match(off.reason, /only to the declared stagingUrl's origin/);
    const bare = await validateClaim(claim({ url: "/avatar", as: "a" }), env);
    assert.equal(bare.state, "unproven", bare.reason);
    assert.match(bare.reason, /need detail\.url .* and detail\.field/);
  });
  await withUploads(async (env, app) => {
    const passive = await validateClaim(claim({ url: "/avatar", field: "avatar", as: "a", readUrl: "/me" }), env);
    assert.equal(passive.state, "unproven", passive.reason);
    assert.match(passive.reason, /needs allowActiveTesting/);
    assert.equal(app.posts.length, 0);
  }, false);
});

test("upload: a record the upload emptied is put back the way a browser sends the form, and no other file is sent", async () => {
  await withUploads(async (env, app) => {
    const was = { ...app.profile };
    // The form has no multipart enctype and the route reads a url-encoded body: the multipart upload is read as an
    // empty form and saved. The validator sees the fields empty, sends the form back, and stops.
    const v = await validateClaim(claim({ url: "/profile", field: "pic", fields: { name: was.name, email: was.email }, as: "a", readUrl: "/profile" }), env);
    assert.equal(v.state, "unproven");
    assert.match(v.reason, /the upload emptied 4 fields of the form \/profile shows around "pic" \(name, email, bio, news\): the route did not read them from a multipart body \(a browser sends that form url-encoded/);
    assert.match(v.reason, /so no other file was sent; the form was sent back as the page showed it before, and the page shows the values again/);
    assert.deepEqual(app.profile, was, "every field is back, the one the claim did not give and the escaped ones included");
    assert.deepEqual(app.posts.map((p) => p.split(" ")[1] === "-" ? "form" : "file"), ["file", "form"], "one file, then the form: the file is not sent again as an image");
    assert.doesNotMatch(v.reason, /Ada|example\.org|Tea/, "the reason names the fields, never their values");
    // What went back is what a browser sends with no file chosen: every entry, and the file field empty.
    assert.deepEqual([...new URLSearchParams(app.forms.at(-1)).keys()], ["name", "email", "bio", "news", "pic"]);
    assert.equal(new URLSearchParams(app.forms.at(-1)).get("pic"), "");
  });
  await withUploads(async (env, app) => {
    // A route that fills the name with something else when the form comes back: filled is not put back.
    const v = await validateClaim(claim({ url: "/renamed", field: "pic", as: "a", readUrl: "/renamed" }), env);
    assert.equal(v.state, "unproven");
    assert.match(v.reason, /the form was sent back as the page showed it before, but the page does not show the values it had: account A's record is left changed/);
    assert.equal(app.profile.name, "Member");
  });
  await withUploads(async (env, app) => {
    const was = { ...app.profile };
    // The route reads the multipart body and serves the file: the field the claim did not give is emptied all the
    // same. The proof stands, the record is put back, and the reason says so.
    const v = await validateClaim(claim({ url: "/account", field: "pic", fields: { name: was.name, email: was.email }, as: "a", readUrl: "/account" }), env);
    assert.equal(v.state, "proven", v.reason);
    assert.match(v.reason, /the \.html file account A uploaded is served as a page at \/pics\/cr\w+\.html/);
    assert.match(v.reason, /the upload emptied 2 fields of the form \/account shows around "pic" \(bio, news\); the form was sent back as the page showed it before, and the page shows the values again/);
    assert.deepEqual(app.profile, was);
  });
  await withUploads(async (env, app) => {
    // A claim that gives every field empties nothing: nothing is sent back.
    const v = await validateClaim(claim({ url: "/account", field: "pic", fields: { ...app.profile }, as: "a", readUrl: "/account" }), env);
    assert.equal(v.state, "proven", v.reason);
    assert.doesNotMatch(v.reason, /emptied/);
    assert.equal(app.posts.length, 1, "the file alone");
  });
});
