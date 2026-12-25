import { test } from "node:test";
import assert from "node:assert/strict";
import { xssOracle, sqliOracle, templateOracle, nosqlOracle, nonce, expressionOracle, attributeQuote, markupContext, cspForbidsInline, withoutEcho, volatileMarks, steady } from "./inject.js";

test("nonce is unique and url-safe", () => {
  const a = nonce("x"), b = nonce("x");
  assert.notEqual(a, b);
  assert.match(a, /^cr[0-9a-f]{10}$/);
});

test("xss: unescaped markup is proven", () => {
  const t = "crABC123";
  const r = xssOracle({ token: t, status: 200, body: `<div>hi <svg/onload=1>${t}</div>` });
  assert.equal(r.verdict, "proven");
});

test("xss: escaped reflection is only a lead", () => {
  const t = "crABC123";
  const r = xssOracle({ token: t, status: 200, body: `search: &lt;svg/onload=1&gt;${t}` });
  assert.equal(r.verdict, "lead");
});

test("xss: no reflection is denied", () => {
  const r = xssOracle({ token: "crZZZ", status: 200, body: "nothing here" });
  assert.equal(r.verdict, "denied");
});

test("sqli: error-based is proven", () => {
  const r = sqliOracle({
    baseline: { status: 200, body: "ok" },
    truthy: { status: 500, body: "You have an error in your SQL syntax near ''" },
    falsy: { status: 200, body: "ok" },
  });
  assert.equal(r.verdict, "proven");
  assert.equal(r.kind, "sqli-error");
});

test("sqli: the engine's own tokenizer error is error-based proof; a JSON parser's complaint is not", () => {
  const base = { status: 200, body: "[]" };
  // A shell that could not close the quote: its diagnostic uses a database's words, and is not one.
  const sh = { status: 200, body: "<pre>/bin/sh: 1: Syntax error: Unterminated quoted string</pre>" };
  assert.notEqual(sqliOracle({ baseline: base, truthy: sh, falsy: sh }).verdict, "proven");
  assert.notEqual(sqliOracle({ baseline: base, truthy: { status: 200, body: "bash: -c: line 1: unexpected EOF while looking for matching `''\nbash: -c: line 2: syntax error: unterminated quoted string" }, falsy: sh }).verdict, "proven");
  // PostgreSQL's own wording of the same thing still counts.
  const pg = { status: 500, body: 'ERROR: unterminated quoted string at or near "\'" LINE 1: SELECT * FROM t WHERE a = \'x\'\'' };
  assert.equal(sqliOracle({ baseline: base, truthy: pg, falsy: pg }).verdict, "proven");
  const sqlite = sqliOracle({ baseline: base, truthy: { status: 500, body: '{"error":"unrecognized token: \\"\' desc\\""}' }, falsy: { status: 500, body: '{"error":"unrecognized token: \\"\' desc\\""}' } });
  assert.equal(sqlite.verdict, "proven");
  assert.equal(sqlite.kind, "sqli-error");
  const json = { status: 400, body: "Unrecognized token 'name': was expecting (JSON String, Number, Array, Object or token 'null', 'true' or 'false')" };
  assert.notEqual(sqliOracle({ baseline: base, truthy: json, falsy: json }).verdict, "proven");
});

test("sqli: boolean-based is proven when TRUE==baseline and FALSE diverges", () => {
  const r = sqliOracle({
    baseline: { status: 200, body: "<h1>Welcome Alice</h1> items: 5" },
    truthy: { status: 200, body: "<h1>Welcome Alice</h1> items: 5" },
    falsy: { status: 200, body: "<h1>No results</h1>" },
  });
  assert.equal(r.verdict, "proven");
  assert.equal(r.kind, "sqli-boolean");
});

test("sqli: auth bypass is proven when TRUE succeeds where baseline and FALSE are denied", () => {
  const r = sqliOracle({
    baseline: { status: 401, body: '{"error":"invalid"}' },
    truthy: { status: 200, body: '{"token":"ey.."}' },
    falsy: { status: 401, body: '{"error":"invalid"}' },
  });
  assert.equal(r.verdict, "proven");
  assert.equal(r.kind, "sqli-bypass");
});

test("sqli: TRUE succeeds but FALSE also succeeds -> not a bypass (no control)", () => {
  const ok = { status: 200, body: "welcome" };
  const r = sqliOracle({ baseline: { status: 401, body: "no" }, truthy: ok, falsy: ok });
  assert.notEqual(r.verdict, "proven");
});

test("sqli: identical true/false is denied (no differential)", () => {
  const r = sqliOracle({
    baseline: { status: 200, body: "same" },
    truthy: { status: 200, body: "same" },
    falsy: { status: 200, body: "same" },
  });
  assert.equal(r.verdict, "denied");
});

test("sqli: a static page that ignores input is not a false positive", () => {
  // baseline, truthy, falsy all identical -> denied, never proven.
  const page = { status: 200, body: "<html>static marketing page</html>" };
  const r = sqliOracle({ baseline: page, truthy: page, falsy: page });
  assert.notEqual(r.verdict, "proven");
});

test("template: evaluated expression adjacent to nonce is proven", () => {
  const t = "crT9";
  const r = templateOracle({ token: t, product: "49", body: `result: ${t}49 done` });
  assert.equal(r.verdict, "proven");
});

test("template: nonce reflected without evaluation is a lead", () => {
  const t = "crT9";
  const r = templateOracle({ token: t, product: "49", body: `result: ${t}\${7*7}` });
  assert.equal(r.verdict, "lead");
});

test("template: nothing reflected is denied", () => {
  const r = templateOracle({ token: "crT9", product: "49", body: "error" });
  assert.equal(r.verdict, "denied");
});

test("nosql: always-true operator matches baseline, always-false diverges -> proven", () => {
  const r = nosqlOracle({ baseline: { status: 200, body: '{"ok":1}' }, truthy: { status: 200, body: '{"ok":1}' }, falsy: { status: 401, body: "denied" } });
  assert.equal(r.verdict, "proven");
});
test("nosql: parse error surfaces -> proven", () => {
  const r = nosqlOracle({ baseline: { status: 200, body: "ok" }, truthy: { status: 500, body: "MongoError: unknown operator" }, falsy: { status: 200, body: "ok" } });
  assert.equal(r.verdict, "proven");
});
test("nosql: no differential -> denied", () => {
  const r = nosqlOracle({ baseline: { status: 200, body: "x" }, truthy: { status: 200, body: "same" }, falsy: { status: 200, body: "same" } });
  assert.equal(r.verdict, "denied");
});

test("nosql: always-true succeeds where literal and always-false are denied -> proven (bypass)", () => {
  const r = nosqlOracle({ baseline: { status: 401, body: "no" }, truthy: { status: 200, body: '{"token":"x"}' }, falsy: { status: 401, body: "no" } });
  assert.equal(r.verdict, "proven");
  assert.equal(r.kind, "nosqli-bypass");
});

test("nosql: a 2xx that reads as an error is only a lead, not a bypass", () => {
  const r = nosqlOracle({ baseline: { status: 401, body: "no" }, truthy: { status: 200, body: '{"error":"invalid credentials"}' }, falsy: { status: 401, body: "no" } });
  assert.equal(r.verdict, "lead");
  assert.equal(r.kind, "nosqli-bypass");
});

test("nosql: a document-store word already on the baseline page is not proof", () => {
  const r = nosqlOracle({ baseline: { status: 200, body: "docs: BSON types" }, truthy: { status: 200, body: "docs: BSON types" }, falsy: { status: 200, body: "docs: BSON types" } });
  assert.notEqual(r.verdict, "proven");
});

test("sqli: an error string already in the baseline is not proof", () => {
  const r = sqliOracle({ baseline: { status: 200, body: "powered by postgresql" }, truthy: { status: 200, body: "powered by postgresql ok" }, falsy: { status: 200, body: "powered by postgresql ok" } });
  assert.equal(r.verdict, "denied");
});
test("sqli: a NEW error caused by the quote is proven", () => {
  const r = sqliOracle({ baseline: { status: 200, body: "home" }, truthy: { status: 500, body: "you have an error in your sql syntax" }, falsy: { status: 200, body: "home" } });
  assert.equal(r.verdict, "proven");
});

test("sqli: two TRUE spellings agree and FALSE differs -> proven, even when TRUE is not the baseline", () => {
  const all = { status: 200, body: '{"data":[1,2,3]}' };
  const r = sqliOracle({ baseline: { status: 200, body: '{"data":[1]}' }, truthy: all, truthy2: all, falsy: { status: 200, body: '{"data":[]}' } });
  assert.equal(r.verdict, "proven");
});

test("sqli: a search that reflects the term is never proven by the two TRUE spellings", () => {
  const echo = (q: string) => ({ status: 200, body: `{"q":"${q}","data":[]}` });
  const r = sqliOracle({ baseline: echo("1"), truthy: echo("1' AND '1'='1"), truthy2: echo("1' AND '2'='2"), falsy: echo("1' AND '1'='2") });
  assert.notEqual(r.verdict, "proven");
});

test("expression: TRUE written twice the same and FALSE different is proven, whatever the order of the lines", () => {
  const all = "<ul>\n<li>ana 10</li>\n<li>bob 40</li>\n</ul>", shuffled = "<ul>\n<li>bob 40</li>\n<li>ana 10</li>\n</ul>";
  const r = expressionOracle({ truthy: { status: 200, body: all }, truthy2: { status: 200, body: shuffled }, falsy: { status: 200, body: "<ul>\n</ul>" } });
  assert.equal(r.verdict, "proven"); assert.equal(r.kind, "expression-boolean");
  assert.equal(expressionOracle({ truthy: { status: 200, body: all }, truthy2: { status: 200, body: all }, falsy: { status: 500, body: "error" } }).verdict, "proven");
});

test("expression: an echoed value, an error page as TRUE, or no differential never prove", () => {
  const echo = (v: string) => ({ status: 200, body: `no result for ${v}` });
  assert.equal(expressionOracle({ truthy: echo("1' || '1'=='1"), truthy2: echo("1' || '2'=='2"), falsy: echo("1' && '1'=='2") }).verdict, "denied");
  assert.equal(expressionOracle({ truthy: { status: 200, body: "same" }, truthy2: { status: 200, body: "same" }, falsy: { status: 200, body: "same" } }).verdict, "denied");
  assert.equal(expressionOracle({ truthy: { status: 500, body: "boom" }, truthy2: { status: 500, body: "boom" }, falsy: { status: 200, body: "ok" } }).verdict, "lead");
  assert.equal(expressionOracle({ truthy: { status: 200, body: " " }, truthy2: { status: 200, body: " " }, falsy: { status: 404, body: "x" } }).verdict, "lead");
  // Another set of lines is not another order.
  assert.equal(expressionOracle({ truthy: { status: 200, body: "a\nb" }, truthy2: { status: 200, body: "a\nc" }, falsy: { status: 200, body: "" } }).verdict, "denied");
});

test("attributeQuote: a value inside a quoted attribute, and nowhere else", () => {
  const at = (b: string) => attributeQuote(b, b.indexOf("HERE"));
  assert.equal(at(`<input name="q" value="HERE">`), '"');
  assert.equal(at(`<a title='x' href='HERE'>`), "'");
  assert.equal(at(`<p>it's "HERE"</p>`), null, "quotes in text are text");
  assert.equal(at(`<input value="a"> HERE`), null);
  assert.equal(at(`<input value=HERE>`), null, "an unquoted value ends at the first bracket");
  assert.equal(at(`<script>var a = "<b"; var t = 'x';</script><p>HERE</p>`), null, "a script's text is not markup");
  assert.equal(at(`<!-- don't --><p>HERE</p>`), null, "nor is a comment");
  assert.equal(at(`<input value="&quot;>HERE">`), '"', "an escaped quote does not close the value, and a bracket inside it does not close the tag");
  assert.equal(at(`<input value="">HERE">`), null, "a real quote does");
});

test("xss: markup reflected only inside a quoted attribute is a lead that names the quote", () => {
  const t = "tok1", m = `<svg/onload=1>${t}`;
  const r = xssOracle({ token: t, body: `<form><input name="q" value="${m}"></form>`, status: 200 });
  assert.equal(r.verdict, "lead"); assert.equal(r.kind, "xss-attribute"); assert.equal(r.quote, '"');
  // One copy in the page's text is enough.
  assert.equal(xssOracle({ token: t, body: `<input value="${m}"><p>You searched ${m}</p>`, status: 200 }).verdict, "proven");
});

test("cspForbidsInline: a script policy without 'unsafe-inline', read from the directive that governs handlers", () => {
  assert.equal(cspForbidsInline("script-src 'self' https://cdn.example.test"), true);
  assert.equal(cspForbidsInline("default-src 'self'"), true);
  assert.equal(cspForbidsInline("script-src 'self' 'unsafe-inline'"), false);
  assert.equal(cspForbidsInline("default-src 'none'; script-src 'unsafe-inline'"), false);
  assert.equal(cspForbidsInline("script-src 'unsafe-inline'; script-src-attr 'none'"), true);
  assert.equal(cspForbidsInline("img-src 'self'; frame-ancestors 'none'"), false, "a policy that says nothing of scripts");
  assert.equal(cspForbidsInline(null), false); assert.equal(cspForbidsInline(""), false);
});

test("differentials: an answer from a rate limiter is never a FALSE condition", () => {
  const page = { status: 200, body: '{"rows":[1,2]}' }, none = { status: 200, body: '{"rows":[]}' };
  for (const limited of [{ status: 429, body: "Too Many Requests" }, { status: 503, body: "", retryAfter: true }]) {
    assert.equal(sqliOracle({ baseline: page, truthy: page, falsy: limited }).verdict, "lead");
    assert.equal(sqliOracle({ baseline: none, truthy: page, falsy: limited, truthy2: page }).verdict, "lead");
    assert.equal(nosqlOracle({ baseline: page, truthy: page, falsy: limited }).verdict, "lead");
    assert.equal(expressionOracle({ truthy: page, truthy2: page, falsy: limited }).verdict, "lead");
  }
  assert.equal(sqliOracle({ baseline: page, truthy: page, falsy: none }).verdict, "proven");
  // A 503 that does not say when to retry is the application failing: a FALSE condition may answer that way.
  assert.equal(sqliOracle({ baseline: page, truthy: page, falsy: { status: 503, body: "" } }).verdict, "proven");
});

test("xss: markup inside a comment or the text of a script or style element is a string until that context is closed", () => {
  const at = (b: string) => markupContext(b, b.indexOf("HERE"));
  assert.equal(at(`<script>var q = "HERE";</script>`), "script");
  assert.equal(at(`<style>.a::after { content: "HERE" }</style>`), "style");
  assert.equal(at(`<!-- searched: HERE -->`), "comment");
  assert.equal(at(`<script>var q = 1;</script><p>HERE</p>`), null);
  const t = "tok123", m = `<svg/onload=1>${t}`;
  const inScript = xssOracle({ token: t, status: 200, body: `<script>var q = "${m}";</script>` });
  assert.deepEqual([inScript.verdict, inScript.kind, inScript.close], ["lead", "xss-inert", "</script>"]);
  const inComment = xssOracle({ token: t, status: 200, body: `<p>results</p><!-- q=${m} -->` });
  assert.deepEqual([inComment.verdict, inComment.kind, inComment.close], ["lead", "xss-inert", "-->"]);
  // The value closed the element: what follows is markup of the page.
  assert.equal(xssOracle({ token: t, status: 200, body: `<script>var q = "</script>${m}";</script>` }).verdict, "proven");
  // One copy in the page's text is enough.
  assert.equal(xssOracle({ token: t, status: 200, body: `<!-- ${m} --><p>${m}</p>` }).verdict, "proven");
});

test("csp: several policies all apply, one that forbids inline script is enough", () => {
  assert.equal(cspForbidsInline("script-src 'self' 'unsafe-inline', default-src 'self'"), true);
  assert.equal(cspForbidsInline("script-src 'self' 'unsafe-inline', img-src *"), false);
});


test("withoutEcho: the value a page prints back is replaced in each form a page writes it, and counted", () => {
  const sent = "1' or '1'='1";
  assert.deepEqual(withoutEcho(`<input value="${sent}">`, sent, "1"), { body: '<input value="1">', n: 1 });
  assert.deepEqual(withoutEcho("<input value=\"1&#039; or &#039;1&#039;=&#039;1\"> q=1'%20or%20'1'%3D'1", sent, "1"), { body: '<input value="1"> q=1', n: 2 });
  assert.equal(withoutEcho("<p>nothing of it</p>", sent, "1").n, 0);
  assert.deepEqual(withoutEcho("q=1%27+or+%271%27%3D%271", sent, "1"), { body: "q=1", n: 1 }, "as a form encodes it");
  assert.deepEqual(withoutEcho('<input value="a&#39;b or &#39;1&#39;=&#39;1">', "a'b or '1'='1", "a'b"), { body: '<input value="a&#39;b">', n: 1 }, "the replacement is written as the page wrote the value");
  assert.equal(withoutEcho("a 1 b 1", "1", "x").n, 0, "a short value is left alone: it stands in pages for other reasons");
});

test("volatileMarks: what a page changes by itself is found by asking twice, and masked wherever it stands", () => {
  const page = (tok: string, rows: string) => `<form><input type="hidden" name="_tok" value="${tok}"><input name="q"></form><ul>${rows}</ul>`;
  const marks = volatileMarks(page("aaa111", "<li>x</li>"), page("bbb222", "<li>x</li>"))!;
  assert.equal(marks.length, 1);
  assert.equal(steady(page("ccc333", "<li>x</li>"), marks), steady(page("ddd444", "<li>x</li>"), marks), "two answers that differ by the token alone compare equal");
  assert.notEqual(steady(page("ccc333", "<li>x</li>"), marks), steady(page("ddd444", ""), marks), "what the request changed still differs");
  assert.deepEqual(volatileMarks("same", "same"), []);
  // One value written in every link of a page (a session identifier a server puts in its addresses) is one place,
  // however many links there are; many places that each change to a value of their own are not.
  const menu = (sid: string, extra = "") => `<nav>${Array.from({ length: 20 }, (_, i) => `<a href="/page${i}.jsp;jsessionid=${sid}">Page ${i}</a>`).join("")}</nav><p>Welcome${extra}</p>`;
  const one = volatileMarks(menu("A1B2C3"), menu("D4E5F6"))!;
  assert.equal(one.length, 1);
  assert.equal(steady(menu("A1B2C3"), one), steady(menu("0Z9Y8X"), one), "a third identifier is set aside the same way");
  assert.notEqual(steady(menu("A1B2C3"), one), steady(menu("A1B2C3", " back"), one), "the rest of the page is still compared");
  // The identifier may end the path just before the query: the first parameter's name is not what changed.
  const link = (sid: string, name = "id") => `<p>Your account</p><a href="/profile.jsp;jsessionid=${sid}?${name}=9">Profile</a>`;
  const q = volatileMarks(link("A1B2C3"), link("D4E5F6"))!;
  assert.equal(q.length, 1);
  assert.equal(steady(link("A1B2C3"), q), `<p>Your account</p><a href="/profile.jsp;jsessionid=?id=9">Profile</a>`, "the identifier is set aside, the parameter's name is not");
  assert.equal(steady(link("A1B2C3"), q), steady(link("0Z9Y8X"), q));
  assert.notEqual(steady(link("A1B2C3"), q), steady(link("0Z9Y8X", "of"), q), "another name in a later answer is still a difference");
  assert.equal(volatileMarks(link("A1B2C3", "id"), link("A1B2C3", "of")), null, "a parameter's name that changes is a change of shape");
  const each = (seed: number) => Array.from({ length: 20 }, (_, i) => `<li class="row-item-${i}" data-stamp="${(seed * (i + 3)).toString(36)}">row</li>`).join("");
  assert.equal(volatileMarks(each(7919), each(104729)), null);
  assert.equal(volatileMarks("<ul><li>a</li><li>b</li></ul>", "<ul><li>b</li></ul>"), null, "another shape is not a page that changes by itself");
  assert.equal(volatileMarks("x1 rest", "x2 rest"), null, "no text before the place to name it");
  assert.equal(volatileMarks('<p class="note"><div>found one</div></p>', '<p class="note"><span>found one</span></p>'), null, "another tag is another shape, not a value");
  assert.equal(volatileMarks('<input class="field" data-a="1">', '<input class="field" data-b="1">'), null, "another attribute name too");
  // The same markup stands before a value that changes by itself and before one the request decides: only the
  // occurrence that changed is masked, so the answer to the request is still read.
  const rows = (stamp: string, answer: string) => `<table><tr></tr><tr><td class="cell">${stamp}</td></tr><tr><td class="cell">${answer}</td></tr></table>`;
  const m2 = volatileMarks(rows("t1001", "found"), rows("t1002", "found"))!;
  assert.deepEqual(m2.map((m) => [m.at, m.of]), [[[0], 2]]);
  assert.equal(steady(rows("t1003", "found"), m2), steady(rows("t1004", "found"), m2));
  assert.notEqual(steady(rows("t1003", "found"), m2), steady(rows("t1004", "nothing"), m2), "the second cell is not masked");
  // Two values that change side by side: the second mark does not reach into the first value.
  const two = (x: string, y: string) => `<input name="first" value="${x}"><i id="n" v="${y}">`;
  const m3 = volatileMarks(two("aaaa1111", "bbbb2222"), two("cccc3333", "dddd4444"))!;
  assert.equal(steady(two("eeee5555", "ffff6666"), m3), steady(two("gggg7777", "hhhh8888"), m3));
});
