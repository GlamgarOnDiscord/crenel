import { test } from "node:test";
import assert from "node:assert/strict";
import { linkedPages, sameRouteObjects, shownByDesign, shownOn } from "./published.js";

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

test("sameRouteObjects: the other objects of the route, by the segment or the parameter that is the id", () => {
  const o = "http://app.test";
  const links = [`${o}/users/7`, `${o}/users/9`, `${o}/users/9`, `${o}/users/settings`, `${o}/users/12/edit`, `${o}/orders/9`, `http://other.test/users/3`, `${o}/users/4?tab=a`];
  assert.deepEqual(sameRouteObjects(`${o}/users/7`, links), [{ url: `${o}/users/9`, id: "9" }, { url: `${o}/users/4?tab=a`, id: "4" }]);
  // The id in the middle of the path: the rest of the path must be the same.
  assert.deepEqual(sameRouteObjects(`${o}/users/7/notes`, [`${o}/users/8/notes`, `${o}/users/8/files`, `${o}/teams/8/notes`]).map((x) => x.id), ["8"]);
  // The claim's own id, however it is shaped; a word is no object of a route of numbers.
  assert.deepEqual(sameRouteObjects(`${o}/u/alice`, [`${o}/u/bob`, `${o}/u/carol`], "alice"), []);
  assert.deepEqual(sameRouteObjects(`${o}/u/al1ce`, [`${o}/u/b0b`, `${o}/u/new`], "al1ce").map((x) => x.id), ["b0b"]);
  // A query parameter that carries the id.
  assert.deepEqual(sameRouteObjects(`${o}/view?id=7`, [`${o}/view?id=8`, `${o}/view?page=2`, `${o}/list?id=8`]).map((x) => x.id), ["8"]);
  // The claim's id is in the query: a number elsewhere in the path is not the object, and stays as it is.
  assert.deepEqual(sameRouteObjects(`${o}/users/7/orders?order=31`, [`${o}/users/8/orders?order=31`, `${o}/users/7/orders?order=32`, `${o}/users/9`], "31"), [{ url: `${o}/users/7/orders?order=32`, id: "32" }]);
  // The claim's id is the first of two segments shaped like ids: the links that change that one are the route's objects.
  assert.deepEqual(sameRouteObjects(`${o}/teams/7/files/3`, [`${o}/teams/8/files/3`, `${o}/teams/7/files/4`], "7").map((x) => x.id), ["8"]);
  // No id in the address: no route of objects.
  assert.deepEqual(sameRouteObjects(`${o}/account`, [`${o}/account`, `${o}/users/9`]), []);
});

test("shownByDesign: the reader is led to the object itself, or both accounts to a same object of its route", () => {
  const o = "http://app.test";
  // The reader's own pages link the claimed object.
  assert.deepEqual(shownByDesign(`${o}/users/9`, undefined, [{ page: `${o}/members`, links: [`${o}/users/7`, `${o}/users/9`] }], []), { how: "itself", object: "/users/9", page: `${o}/members` });
  // The object's own page linking itself says nothing.
  assert.equal(shownByDesign(`${o}/users/9`, undefined, [{ page: `${o}/users/9`, links: [`${o}/users/9`] }], []), undefined);
  // Not linked itself, but both accounts are linked to a same object of the route.
  assert.deepEqual(shownByDesign(`${o}/cards/9`, undefined, [{ page: `${o}/`, links: [`${o}/cards/1`, `${o}/cards/7`] }], [{ page: `${o}/`, links: [`${o}/cards/1`, `${o}/cards/9`] }]), { how: "route", object: `${o}/cards/1`, page: `${o}/` });
  // The same with the claim's id, the first of two segments shaped like ids.
  assert.equal(shownByDesign(`${o}/teams/9/files/3`, "9", [{ page: `${o}/`, links: [`${o}/teams/1/files/3`] }], [{ page: `${o}/`, links: [`${o}/teams/1/files/3`] }])?.how, "route");
  assert.equal(shownByDesign(`${o}/teams/9/files/3`, "9", [{ page: `${o}/`, links: [`${o}/teams/9/files/4`] }], [{ page: `${o}/`, links: [`${o}/teams/9/files/4`] }]), undefined);
  // The same object linked with another query for each account is still the same object.
  assert.equal(shownByDesign(`${o}/cards/9`, undefined, [{ page: `${o}/`, links: [`${o}/cards/1?from=a`] }], [{ page: `${o}/`, links: [`${o}/cards/1?from=b`] }])?.how, "route");
  assert.equal(shownByDesign(`${o}/users/9`, undefined, [{ page: `${o}/members`, links: [`${o}/users/9?tab=bio`] }], [])?.how, "itself");
  // Each account linked to its own object only: the route keeps accounts apart.
  assert.equal(shownByDesign(`${o}/notes/22`, undefined, [{ page: `${o}/`, links: [`${o}/notes/11`] }], [{ page: `${o}/`, links: [`${o}/notes/22`] }]), undefined);
  // A page both accounts share, on another route, says nothing about this one.
  assert.equal(shownByDesign(`${o}/notes/22`, undefined, [{ page: `${o}/`, links: [`${o}/products/3`, `${o}/notes/11`] }], [{ page: `${o}/`, links: [`${o}/products/3`, `${o}/notes/22`] }]), undefined);
});
