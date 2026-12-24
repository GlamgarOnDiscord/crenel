import { test } from "node:test";
import assert from "node:assert/strict";
import { formsOf, linksOf, looksHtml, PAGE_VIEW_MAX, pageMap, pageView, sentValues, inlineScripts } from "./pageview.js";

const chrome = `<!doctype html><html><head><title>App</title><style>${"a{}".repeat(400)}</style></head><body><nav>${Array.from({ length: 40 }, (_, i) => `<a href="/section-${i}?tab=1">Section ${i}</a>`).join("\n")}</nav><!-- main -->`;
const page = (inner: string): string => `${chrome}<main>${inner}</main><script src="/app.js"></script></body></html>`;

test("pageView: a page that fits, or a body that is not HTML, is shown as it is", () => {
  assert.equal(pageView("<html><body><form><input name=q></form></body></html>", { seen: new Set(), max: 3000 }), null);
  assert.equal(pageView(JSON.stringify({ rows: "x".repeat(5000) }), { seen: new Set(), max: 3000, contentType: "application/json" }), null);
  assert.equal(looksHtml("  <!DOCTYPE html><p>", null), true);
  assert.equal(looksHtml("{}", "text/html; charset=utf-8"), true);
  assert.equal(looksHtml("{}", "application/json"), false);
});

test("pageView: the form after the chrome is shown with its method, its action and its fields", () => {
  const html = page(`<h1>Lookup</h1><form method="post" action="./lookup?lang=en"><input type="hidden" name="ref" value="a&amp;b"><input name="host"><select name="mode"><option value="fast">Fast</option><option>Slow</option></select><textarea name="note">hi</textarea><button type="submit">Go</button></form>`);
  assert.ok(html.indexOf("<form") > 3000, "the form is past what a cut would keep");
  const v = pageView(html, { seen: new Set(), max: 3000, contentType: "text/html" })!;
  assert.match(v, /Formulaires:\nPOST \.\/lookup\?lang=en: ref \(hidden\)="a&b", host, mode \(select\) \[fast \| Slow\], note \(textarea\)="hi"/);
  assert.match(v, /Lookup/);
});

test("pageView: what an earlier page showed is not shown again, what was left out for want of room still is", () => {
  const seen = new Set<string>();
  const first = pageView(page("<p>Welcome home</p>"), { seen, max: 3000 })!;
  assert.match(first, /Section 0\n/);
  assert.match(first, /Liens nouveaux: \/section-0\?tab=1 /);
  const second = pageView(page(`<p>Only here</p><form method=post><input name=city></form>`), { seen, max: 3000 })!;
  assert.doesNotMatch(second, /Section 0\n/);
  assert.match(second, /Only here/);
  assert.match(second, /POST \(même adresse\): city/);
  assert.match(second, /déjà montrée\(s\) sur une page précédente/);
  // The first view had room for some links only: the rest come with the next page, none twice.
  const shown = (v: string): string[] => (/Liens nouveaux: ([^\n]*)/.exec(v)?.[1] ?? "").split(" ").filter((x) => x.startsWith("/"));
  assert.ok(shown(first).length < 40 && shown(second).length > 0);
  assert.equal(shown(first).filter((l) => shown(second).includes(l)).length, 0);
  // A long text does not mark as seen the lines it had no room for.
  const long = page(Array.from({ length: 200 }, (_, i) => `<p>Unique line number ${i} of the long page</p>`).join(""));
  const s2 = new Set<string>(), a = pageView(long, { seen: s2, max: 3000 })!, b = pageView(long, { seen: s2, max: 3000 })!;
  assert.match(a, /nouvelle\(s\) non montrée\(s\) faute de place/);
  assert.match(b, /Unique line number/);
  assert.notEqual(a, b);
});

test("pageView: a value the request sent is shown where it came back, as the server wrote it", () => {
  const html = page(`<div class="msg">No user <b>zq9probe</b> &lt;i&gt;zq9probe found</div>`);
  const v = pageView(html, { seen: new Set(), sent: ["zq9probe", "ab"], max: 3000 })!;
  assert.match(v, /Tes valeurs dans la réponse \(brut\):\n…[^\n]*No user <b>zq9probe<\/b> &lt;i&gt;zq9probe found/);
  assert.doesNotMatch(pageView(html, { seen: new Set(), sent: ["absent-value"], max: 3000 })!, /Tes valeurs/);
});

test("pageView: an inline script is shown once, a script loaded by address is not text", () => {
  const seen = new Set<string>(), html = page(`<script>var target = new URLSearchParams(location.search).get("next"); document.write(target);</script>`);
  assert.match(pageView(html, { seen, max: 3000 })!, /Scripts en ligne nouveaux:\nvar target = new URLSearchParams/);
  assert.doesNotMatch(pageView(html, { seen, max: 3000 })!, /Scripts en ligne/);
  // The script the fixture loads by address is never shown as text, on the first view either.
  assert.doesNotMatch(pageView(html, { seen: new Set(), max: 3000 })!, /app\.js/);
});

test("pageView: a value written back escaped or encoded is shown too, a long one is cut, the whole stays bounded", () => {
  const probe = `zq7"><b>x'y`, html = page(`<p>raw: ${probe}</p><p>escaped: zq7&quot;&gt;&lt;b&gt;x&#x27;y</p><a href="/next?q=${encodeURIComponent(probe)}">n</a>`);
  const v = pageView(html, { seen: new Set(), sent: [probe], max: 3000 })!;
  assert.match(v, /raw: zq7"><b>x'y/);
  assert.match(v, /escaped: zq7&quot;&gt;&lt;b&gt;x&#x27;y/);
  assert.match(v, /q=zq7%22%3E%3Cb%3Ex'y/);
  // A form writes a space as a plus sign.
  assert.match(pageView(page(`<a href="/s?q=two+words+zq5">again</a>`), { seen: new Set(), sent: ["two words zq5"], max: 3000 })!, /Tes valeurs[^\n]*\n…[^\n]*q=two\+words\+zq5/);
  const long = "L".repeat(4000), cut = pageView(page(`<p>${long}</p><form method=post action=/after><input name=kept></form>`), { seen: new Set(), sent: [long], max: 3000 })!;
  assert.match(cut, /L{120}\[…\]/);
  assert.match(cut, /POST \/after: kept/, "the form after a long echo is still shown");
  // The worst page: many long forms, lines, scripts, comments and links, and echoes of every spelling.
  const worst = page(`${Array.from({ length: 30 }, (_, i) => `<form method="post" action="/f${i}/${"p".repeat(150)}">${Array.from({ length: 40 }, (_, k) => `<input name="field_${i}_${k}_${"n".repeat(60)}" value="${"v".repeat(80)}">`).join("")}</form>`).join("")}${Array.from({ length: 80 }, (_, i) => `<p>${i} ${"t".repeat(400)}</p><script>var s${i} = "${"s".repeat(500)}";</script><!-- ${i} ${"c".repeat(200)} --><a href="/l${i}/${"k".repeat(300)}">l</a>`).join("")}<p>${probe} zq7&quot;&gt;&lt;b&gt;x&#39;y ${encodeURIComponent(probe)}</p>`);
  const big = pageView(worst, { seen: new Set(), sent: [probe, long], max: 3000 })!;
  assert.ok(big.length <= PAGE_VIEW_MAX, `${big.length} characters`);
  assert.match(big, /\(et \d+ autre\(s\) champ\(s\)\)/);
  assert.match(big, /\(et \d+ autre\(s\) formulaire\(s\) non montré\(s\)\)/);
  assert.match(big, /nouvelle\(s\) non montrée\(s\) faute de place/);
  assert.match(big, /Scripts en ligne nouveaux:[\s\S]*\(et \d+ autre\(s\), faute de place\)/);
  assert.match(big, /Liens nouveaux: [^\n]*\(et \d+ autres, faute de place\)/);
});

test("formsOf, linksOf: what a browser does not render is not a form or a link; an unquoted href is one", () => {
  const html = `<!-- <form action="/ghost"><input name="g"></form> <a href="/ghost-link">g</a> --><script>var t = '<form action="/in-script"><input name="s"></form><a href="/script-link">s</a>';</script><template><form action="/in-template"><input name="t"></form></template><form action=/real method=post><input name=r></form><a href=/plain>p</a><a class="x" href='/single#frag'>s</a><a href="#top">t</a><a href="javascript:void(0)">j</a>`;
  assert.deepEqual(formsOf(html).map((f) => [f.method, f.action, f.fields.map((x) => x.name)]), [["POST", "/real", ["r"]]]);
  assert.deepEqual(linksOf(html), ["/plain", "/single"]);
  // A type or a method as long as the target likes does not take the room of the rest.
  const wide = formsOf(`<form method="${"M".repeat(500)}" action="/a"><input name="x" type="${"T".repeat(500)}"></form>`)[0]!;
  assert.ok(wide.method.length <= 11 && wide.fields[0]!.type.length <= 21);
  // A script written inside a template or a style sheet is not shown as an inline script.
  const inert = page(`<template><script>var inTemplate = "never runs, only text of a template";</script></template><script>var live = "this one runs in the page";</script>`);
  const shown = pageView(inert, { seen: new Set(), max: 3000 })!;
  assert.match(shown, /var live = /);
  assert.doesNotMatch(shown, /inTemplate/);
  // Markup named inside a script's own string is part of that script, and a script with a source is not inline.
  assert.deepEqual(inlineScripts(`<script>var t = "<template>kept</template>"; go(t);</script><style>a{} <script>no()</script></style><script src="/x.js"></script><template><script>never()</script></template><script>last()`),
    [`var t = "<template>kept</template>"; go(t);`, "last()"]);
});

test("formsOf: fields outside any form are kept apart, an unclosed form ends at the next one", () => {
  const forms = formsOf(`<input name="loose"><form action="/a"><input name="x"><form method="POST" action="/b"><input name="y" type="password"></form>`);
  assert.deepEqual(forms.map((f) => [f.method, f.action, f.fields.map((x) => x.name)]), [["GET", "/a", ["x"]], ["POST", "/b", ["y"]], ["", "", ["loose"]]]);
});

test("pageMap: a link is a place by its path and parameter names, a form by its method, address and field names", () => {
  const m = pageMap(`<a href="./list?page=2">l</a><a href="/docs/list?page=3">same place</a><a href="/docs/list?sort=name">another parameter</a><a href="https://elsewhere.example/x">out</a><a href="mailto:a@b.c">m</a>`
    + `<form method="post" action="save?draft=1"><input name="title"><input type="hidden" name="id" value="7"></form><form method="post" action="save?draft=1"><input type="hidden" name="remove" value="7"></form>`
    + `<form method="post" action="/logout"><button>Leave</button></form><input name="loose"><!-- <a href="/commented">c</a> -->`, "http://app.test/docs/edit?id=7");
  assert.deepEqual([...m.links.values()], ["/docs/list?page=2", "/docs/list?sort=name"]);
  assert.deepEqual([...m.forms.values()], [`POST /docs/save?draft=1: title, id (hidden)="7"`, `POST /docs/save?draft=1: remove (hidden)="7"`, "POST /logout: aucun champ nommé", "(champs envoyés par script) /docs/edit?id=7: loose"]);
  // A name that holds the separator does not make two places one.
  const odd = pageMap(`<a href="/p?a%26b=1">one name</a><a href="/p?a=1&b=2">two names</a><form method="post" action="/f"><input name="a,b"></form><form method="post" action="/f"><input name="a"><input name="b"></form>`, "http://app.test/");
  assert.equal(odd.links.size, 2);
  assert.equal(odd.forms.size, 2);
  const none = pageMap("<a href='/x'>x</a>", "not a url");
  assert.equal(none.forms.size + none.links.size, 0);
});

test("sentValues: the values of the query and of a form or JSON body", () => {
  assert.deepEqual(sentValues("http://app.test/s?q=one&r=two", "a=three&b=four"), ["one", "two", "three", "four"]);
  assert.deepEqual(sentValues("/relative", JSON.stringify({ a: "five", b: [{ c: "six" }], n: 3 })), ["five", "six"]);
  assert.deepEqual(sentValues("http://app.test/", { a: "seven" }), ["seven"]);
});
