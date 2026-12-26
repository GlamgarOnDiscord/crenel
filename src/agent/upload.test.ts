import { test } from "node:test";
import assert from "node:assert/strict";
import { codeFile, markupFile, servedCandidates, serverKind, uploadOracle, type Served, fileForm, emptiedFields, sameFields } from "./upload.js";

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

test("fileForm, emptiedFields, sameFields: the form around the file field, what a browser sends for it, and what a write emptied", () => {
  const page = (o: { name?: string; bio?: string; news?: boolean; plan?: string; tags?: string[]; enctype?: string } = {}) => `<form action="/search"><input name="q" value="x"></form><!-- <form><input type="file" name="pic"><input name="old" value="1"></form> -->`
    + `<script>var tpl = '<form><input type="file" name="pic"><input name="scripted" value="1"></form>';</script><template><form><input type="file" name="pic"><input name="templated" value="1"></form></template>`
    + `<form id="me" action="/me" method="post"${o.enctype ?? ""}><input name="name" value="${o.name ?? "Ada &amp; Co"}"><textarea name="bio">${o.bio ?? 'Tea <!-- kept --> <input name="typed" value="1">'}</textarea><input type="password" name="password" value="s3cret">`
    + `<input type="checkbox" name="news"${o.news === false ? "" : " checked"}><select name="plan"><option value="">none</option><option value="old" selected disabled>Old</option><option value="pro"${o.plan === "" ? "" : " selected"}>Pro</option></select>`
    + `<select name="tags" multiple>${["a", "b", "c"].map((t) => `<option${(o.tags ?? ["a", "c"]).includes(t) ? " selected" : ""}>${t}</option>`).join("")}</select>`
    + `<input name="frozen" value="1" disabled><fieldset disabled><input name="locked" value="1"></fieldset><input type=file name=pic><input type="file" name="other"><button name="go">Save</button></form><input name="city" value="Brest" form="me"><input name="elsewhere" value="1" form="other">`;
  const before = fileForm(page(), "pic")!;
  assert.deepEqual({ multipart: before.multipart, names: before.names, entries: before.entries }, { multipart: false, names: ["name", "bio", "news", "plan", "tags", "city"], entries: [["name", "Ada & Co"], ["bio", 'Tea <!-- kept --> <input name="typed" value="1">'], ["news", "on"], ["plan", "pro"], ["tags", "a"], ["tags", "c"], ["city", "Brest"]] },
    "left out: the other form, the commented, scripted and templated ones, the password, the files, the button, what is disabled (field, fieldset, option), another form's control. What is typed in a textarea is text. A control that names the form is its own. Each chosen option of a list is an entry");
  assert.deepEqual(before.raw[0], ["name", "Ada &amp; Co"], "and the same entries as the page wrote them");
  assert.equal(fileForm(page({ enctype: ' enctype="multipart/form-data"' }), "pic")?.multipart, true);
  assert.equal(fileForm(page(), "avatar"), null, "no form with that file field");
  assert.equal(fileForm("<h1>Sign in</h1><form><input name=user></form>", "pic"), null);
  assert.deepEqual(emptiedFields(before, fileForm(page({ name: "" }), "pic")), ["name"]);
  assert.deepEqual(emptiedFields(before, fileForm(page({ name: "", bio: "", news: false, plan: "", tags: [] }), "pic")), ["name", "bio", "news", "plan", "tags"], "a box unchecked and a choice lost are emptied fields too");
  assert.deepEqual(emptiedFields(before, fileForm(page({ name: "Bob", bio: "Coffee", tags: ["b"] }), "pic")), [], "a changed value is not an emptied one");
  assert.deepEqual(emptiedFields(fileForm(page({ name: "" }), "pic")!, fileForm(page({ name: "" }), "pic")), [], "empty before is not emptied");
  assert.deepEqual(emptiedFields(before, null), [], "another page answered: nothing is concluded");
  assert.deepEqual(emptiedFields(before, { multipart: false, names: ["bio"], entries: [["bio", "Tea"]], raw: [["bio", "Tea"]] }), [], "a field the page no longer shows is not counted");
  // Put back means the same values, not merely values.
  assert.equal(sameFields(["name", "news", "tags"], before, fileForm(page(), "pic")), true);
  assert.equal(sameFields(["name"], before, fileForm(page({ name: "Bob" }), "pic")), false, "another value is not the value it had");
  assert.equal(sameFields(["tags"], before, fileForm(page({ tags: ["a"] }), "pic")), false, "one of two choices is not both");
  assert.equal(sameFields(["name"], before, null), false);
  // An entity this reader does not decode is sent as it stands and comes back written another way: not called put back.
  const odd = fileForm(page({ name: "Caf&eacute;" }), "pic")!;
  assert.deepEqual(odd.entries[0], ["name", "Caf&eacute;"]);
  assert.equal(sameFields(["name"], odd, fileForm(page({ name: "Caf&amp;eacute;" }), "pic")), false);
  // Two forms with the same file field: the one whose action is the upload's address, else the first.
  const two = `<form action="/banner" method="post"><input name="title" value="Hello"><input type="file" name="pic"></form><form method="post"><input name="name" value="Ada"><input type="file" name="pic"></form>`;
  assert.deepEqual(fileForm(two, "pic")?.names, ["title"]);
  assert.deepEqual(fileForm(two, "pic", { upload: "http://h/profile?id=3", page: "http://h/profile?id=3&tab=1" })?.names, ["name"], "a form with no action posts to its own page");
  assert.deepEqual(fileForm(two, "pic", { upload: "http://h/banner", page: "http://h/profile" })?.names, ["title"]);
  assert.deepEqual(fileForm(two, "pic", { upload: "http://h/api/upload", page: "http://h/profile" })?.names, ["title"], "no form posts there: the first one");
});
