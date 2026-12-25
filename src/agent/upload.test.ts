import { test } from "node:test";
import assert from "node:assert/strict";
import { codeFile, markupFile, servedCandidates, serverKind, uploadOracle, type Served, fileForm, emptiedFields } from "./upload.js";

const s = (status: number, body: string, contentType = "text/html", extra: Partial<Served> = {}): Served => ({ status, body, contentType, ...extra });
const gone = s(404, "not found");

test("upload: a file the server runs is executed; served as text, echoed, or matched by any address, it is not", () => {
  const f = codeFile("php", "crtok", 1234, 5678);
  assert.equal(f.expected, "crtok7006652x");
  assert.equal(uploadOracle({ served: s(200, "crtok7006652x"), control: gone, expected: f.expected, source: f.source }).verdict, "executed");
  assert.equal(uploadOracle({ served: s(200, f.content, "text/plain"), control: gone, expected: f.expected, source: f.source }).verdict, "lead", "served as written");
  assert.equal(uploadOracle({ served: s(200, `crtok7006652x from 1234*5678`), control: gone, expected: f.expected, source: f.source }).verdict, "lead", "product and expression together");
  assert.equal(uploadOracle({ served: s(200, "crtok7006652x"), control: s(200, "crtok7006652x"), expected: f.expected, source: f.source }).verdict, "lead", "any address answers it");
  assert.equal(uploadOracle({ served: s(404, ""), control: gone, expected: f.expected, source: f.source }).verdict, "no");
  assert.equal(uploadOracle({ served: s(200, "<h1>home</h1>"), control: gone, expected: f.expected, source: f.source }).verdict, "no");
  assert.match(codeFile("jsp", "t", 2, 3).content, /<%= "t" \+ \(2\*3\) \+ "x" %>/);
});

test("upload: an .html file served as a page by the origin is active; a download, another type or a forbidding policy is not", () => {
  const f = markupFile("crtok");
  const page = (extra: Partial<Served> = {}, type = "text/html; charset=utf-8") => uploadOracle({ served: s(200, f.content, type, extra), control: gone, marker: f.marker });
  assert.equal(page().verdict, "active");
  assert.equal(page({}, "image/svg+xml").verdict, "active");
  assert.equal(page({ disposition: 'attachment; filename="x.html"' }).verdict, "lead");
  assert.equal(page({}, "application/octet-stream").verdict, "lead");
  assert.equal(page({}, "image/png").verdict, "lead");
  assert.equal(page({ csp: "default-src 'self'" }).verdict, "lead");
  assert.equal(page({ csp: "sandbox" }).verdict, "lead");
  assert.equal(page({ csp: "img-src *" }).verdict, "active", "a policy that says nothing of script forbids nothing");
  // Escaped on the way: not the file as written.
  assert.equal(uploadOracle({ served: s(200, "&lt;svg/onload=1&gt;crtok"), control: gone, marker: f.marker }).verdict, "no");
  // A catch-all that echoes the address would carry the marker at any address.
  assert.equal(uploadOracle({ served: s(200, f.content), control: s(200, f.content), marker: f.marker }).verdict, "lead");
});

test("serverKind: read from what the responses show, never guessed", () => {
  assert.equal(serverKind({ poweredBy: "PHP/8.1.2" }), "php");
  assert.equal(serverKind({ cookies: ["PHPSESSID"] }), "php");
  assert.equal(serverKind({ cookies: ["JSESSIONID"] }), "jsp");
  assert.equal(serverKind({ poweredBy: "ASP.NET" }), "aspx");
  assert.equal(serverKind({ urls: ["/app/upload.jsp?x=1"] }), "jsp");
  assert.equal(serverKind({ server: "nginx/1.25", cookies: ["sid"], urls: ["/upload", "/photos/a.png"] }), undefined);
  assert.equal(serverKind({ urls: ["/docs/php-guide", "/x.phps"] }), undefined, "a word in a path is not an extension");
});

test("servedCandidates: the address that names the file, then what the page carries anew, then the folder named", () => {
  const up = "http://t/account/avatar/3";
  // The server keeps the name and says where.
  assert.deepEqual(servedCandidates({ name: "cr1.html", uploadUrl: up, response: { body: "saved to ../../store/files/cr1.html ok" } }), ["http://t/store/files/cr1.html"]);
  assert.deepEqual(servedCandidates({ name: "cr1.html", uploadUrl: up, response: { body: `{"path":"/files/cr1.html"}` } }), ["http://t/files/cr1.html"]);
  // The server renames: the page read after the upload carries an address it did not carry before, with the extension kept.
  const before = `<img src="/img/logo.png"><a href="/account">me</a>`, after = `<img src="/img/logo.png"><a href="/account">me</a><img src="uploads/avatars/9f3c.html"><a href="/account/avatar/delete/3">Remove</a><a href="/account/avatar/3/history">History</a><img src="/thumb/77"><a href="/files/remove/cr1.html">x</a>`;
  // A new link is not followed (it is as often the action that removes the file), a new `src` is what a browser reads
  // by itself, and an address that reads as an action is never a candidate, the file's name in it or not.
  assert.deepEqual(servedCandidates({ name: "cr1.html", uploadUrl: up, response: { body: "" }, before, after, afterUrl: "http://t/account" }), ["http://t/uploads/avatars/9f3c.html", "http://t/thumb/77"]);
  assert.deepEqual(servedCandidates({ name: "cr1.html", uploadUrl: up, response: { body: "" }, before, after: `${before}<a href="/dl/41.html">file</a>`, afterUrl: "http://t/account" }), ["http://t/dl/41.html"]);
  // Nothing new and nothing named: only the folder the claim gives.
  assert.deepEqual(servedCandidates({ name: "cr1.html", uploadUrl: up, response: { body: "ok" }, before, after: before, afterUrl: "http://t/account", dir: "/uploads" }), ["http://t/uploads/cr1.html"]);
  // Another origin is never a candidate.
  assert.deepEqual(servedCandidates({ name: "cr1.html", uploadUrl: up, response: { body: `<a href="https://cdn.example/cr1.html">x</a>` } }), []);
  assert.deepEqual(servedCandidates({ name: "cr1.html", uploadUrl: up, response: { body: "", location: "/files/77.html" } }), ["http://t/files/77.html"]);
});

test("fileForm, emptiedFields: the form around the file field, how a browser sends it, and what a write emptied", () => {
  const page = (name: string, bio: string, enctype = "") => `<form action="/search"><input name="q" value="x"></form><!-- <form><input type="file" name="pic"><input name="old" value="1"></form> --><form method="post"${enctype}><input name="name" value="${name}"><textarea name="bio">${bio}</textarea><input type="password" name="password" value="s3cret"><input type=file name=pic><input type="file" name="other"><button name="go">Save</button></form>`;
  const before = fileForm(page("Ada &amp; Co", "Tea"), "pic");
  assert.deepEqual(before, { multipart: false, values: { name: "Ada & Co", bio: "Tea" } }, "the other form, the commented one, the password and the files are left out");
  assert.equal(fileForm(page("Ada", "Tea", ' enctype="multipart/form-data"'), "pic")?.multipart, true);
  assert.equal(fileForm(page("Ada", "Tea"), "avatar"), null, "no form with that file field");
  assert.equal(fileForm("<h1>Sign in</h1><form><input name=user></form>", "pic"), null);
  assert.deepEqual(emptiedFields(before!.values, fileForm(page("", "Tea"), "pic")!.values), ["name"]);
  assert.deepEqual(emptiedFields(before!.values, fileForm(page("", ""), "pic")!.values), ["name", "bio"]);
  assert.deepEqual(emptiedFields(before!.values, fileForm(page("Bob", "Coffee"), "pic")!.values), [], "a changed value is not an emptied one");
  assert.deepEqual(emptiedFields({ name: "", bio: "Tea" }, { name: "", bio: "Tea" }), [], "empty before is not emptied");
  assert.deepEqual(emptiedFields(before!.values, undefined), [], "another page answered: nothing is concluded");
  assert.deepEqual(emptiedFields(before!.values, { bio: "Tea" }), [], "a field the page no longer shows is not counted");
});
