import { test } from "node:test";
import assert from "node:assert/strict";
import { formsOf, looksHtml, pageMap, pageView, sentValues } from "./pageview.js";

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
});

test("formsOf: fields outside any form are kept apart, an unclosed form ends at the next one", () => {
  const forms = formsOf(`<input name="loose"><form action="/a"><input name="x"><form method="POST" action="/b"><input name="y" type="password"></form>`);
  assert.deepEqual(forms.map((f) => [f.method, f.action, f.fields.map((x) => x.name)]), [["GET", "/a", ["x"]], ["POST", "/b", ["y"]], ["", "", ["loose"]]]);
});

test("pageMap: same-origin links by path and forms by method and path, resolved against the page", () => {
  const m = pageMap(`<a href="./list?page=2">l</a><a href="/list?page=3">again</a><a href="https://elsewhere.example/x">out</a><a href="mailto:a@b.c">m</a><form method="post" action="save?draft=1"><input name="title"><input type="hidden" name="id" value="7"></form><!-- <a href="/commented">c</a> -->`, "http://app.test/docs/edit?id=7");
  assert.deepEqual([...m], [["POST /docs/save", `POST /docs/save?draft=1: title, id (hidden)="7"`], ["/docs/list", "/docs/list?page=2"], ["/list", "/list?page=3"]]);
  assert.equal(pageMap("<a href='/x'>x</a>", "not a url").size, 0);
});

test("sentValues: the values of the query and of a form or JSON body", () => {
  assert.deepEqual(sentValues("http://app.test/s?q=one&r=two", "a=three&b=four"), ["one", "two", "three", "four"]);
  assert.deepEqual(sentValues("/relative", JSON.stringify({ a: "five", b: [{ c: "six" }], n: 3 })), ["five", "six"]);
  assert.deepEqual(sentValues("http://app.test/", { a: "seven" }), ["seven"]);
});
