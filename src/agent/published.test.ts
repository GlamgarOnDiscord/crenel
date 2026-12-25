import { test } from "node:test";
import assert from "node:assert/strict";
import { linkedPages, shownOn } from "./published.js";

test("linkedPages: the same-origin pages a page links to, once each, in order, capped", () => {
  const html = `<a href="/wall/bob">bob</a> <a href="about?x=1#top">about</a> <a href="https://elsewhere.invalid/x">out</a> <a href="/wall/bob#posts">again</a> <a href="mailto:a@b.invalid">mail</a> <a href="/wall">self</a> <a href="//app.test:8080/other-port">port</a>`;
  assert.deepEqual(linkedPages(html, "http://app.test/wall"), ["http://app.test/wall/bob", "http://app.test/about?x=1"]);
  assert.deepEqual(linkedPages(html, "http://app.test/wall", 1), ["http://app.test/wall/bob"]);
  assert.deepEqual(linkedPages(html, "not an address"), []);
  assert.deepEqual(linkedPages("<p>no link</p>", "http://app.test/"), []);
  assert.deepEqual(linkedPages(html, "http://app.test/wall", 0), [], "a cap of none reads none");
  // A document base moves relative links, as in a browser; one that points elsewhere takes them out of the origin.
  const rel = `<a href="bob">bob</a> <a href="/about">about</a>`;
  assert.deepEqual(linkedPages(`<base href="/members/">${rel}`, "http://app.test/wall"), ["http://app.test/members/bob", "http://app.test/about"]);
  assert.deepEqual(linkedPages(`<base target="_top" href='https://cdn.invalid/'>${rel}`, "http://app.test/wall"), []);
  // A blob: address has the page's origin and is not a page; it takes no place among the pages read.
  assert.deepEqual(linkedPages(`<a href="blob:http://app.test/3f2a">file</a> <a href="/wall/bob">bob</a>`, "http://app.test/wall", 1), ["http://app.test/wall/bob"]);
});

test("shownOn: the first page whose body shows the marker, and none for an empty marker", () => {
  const pages = [{ url: "http://app.test/a", body: "nothing" }, { url: "http://app.test/b", body: "x mk_1 y" }, { url: "http://app.test/c", body: "mk_1" }];
  assert.equal(shownOn("mk_1", pages), "http://app.test/b");
  assert.equal(shownOn("mk_2", pages), undefined);
  assert.equal(shownOn("", pages), undefined);
});
