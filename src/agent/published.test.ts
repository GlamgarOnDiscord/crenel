import { test } from "node:test";
import assert from "node:assert/strict";
import { linkedPages, shownOn } from "./published.js";

test("linkedPages: the same-origin pages a page links to, once each, in order, capped", () => {
  const html = `<a href="/wall/bob">bob</a> <a href="about?x=1#top">about</a> <a href="https://elsewhere.invalid/x">out</a> <a href="/wall/bob#posts">again</a> <a href="mailto:a@b.invalid">mail</a> <a href="/wall">self</a> <a href="//app.test:8080/other-port">port</a>`;
  assert.deepEqual(linkedPages(html, "http://app.test/wall"), ["http://app.test/wall/bob", "http://app.test/about?x=1"]);
  assert.deepEqual(linkedPages(html, "http://app.test/wall", 1), ["http://app.test/wall/bob"]);
  assert.deepEqual(linkedPages(html, "not an address"), []);
  assert.deepEqual(linkedPages("<p>no link</p>", "http://app.test/"), []);
});

test("shownOn: the first page whose body shows the marker, and none for an empty marker", () => {
  const pages = [{ url: "http://app.test/a", body: "nothing" }, { url: "http://app.test/b", body: "x mk_1 y" }, { url: "http://app.test/c", body: "mk_1" }];
  assert.equal(shownOn("mk_1", pages), "http://app.test/b");
  assert.equal(shownOn("mk_2", pages), undefined);
  assert.equal(shownOn("", pages), undefined);
});
