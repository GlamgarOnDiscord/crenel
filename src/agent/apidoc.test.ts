import { test } from "node:test";
import assert from "node:assert/strict";
import { apiOperations, describeOperations, matchesTemplate, untested } from "./apidoc.js";

const doc = JSON.stringify({
  openapi: "3.1.0",
  paths: {
    "/items": { get: { parameters: [{ name: "q", in: "query" }] }, put: { security: [{ bearer: [] }], requestBody: { content: { "application/json": { schema: { $ref: "#/components/schemas/Item" } } } } } },
    "/items/{item_id}": { parameters: [{ name: "item_id", in: "path" }], delete: { security: [{ bearer: [] }] }, get: {} },
    "x-internal": { get: {} },
  },
  components: { schemas: { Item: { allOf: [{ $ref: "#/components/schemas/Base" }, { properties: { image_url: {}, price: {} } }] }, Base: { properties: { name: {} } } } },
});

test("apiOperations reads operations, parameters, body fields through references, and which need credentials", () => {
  const ops = apiOperations(doc)!;
  assert.deepEqual(ops.map((o) => `${o.method} ${o.path}`), ["GET /items", "PUT /items", "GET /items/{item_id}", "DELETE /items/{item_id}"]);
  assert.deepEqual(ops[0]!.params, ["q?"]);
  assert.deepEqual([...ops[1]!.body].sort(), ["image_url", "name", "price"]);
  assert.equal(ops[1]!.secured, true);
  assert.equal(ops[0]!.secured, false);
  assert.deepEqual(ops[3]!.params, ["item_id"]);
  assert.match(describeOperations(ops), /PUT \/items \[auth\] · body: name, image_url, price/);
});

test("apiOperations: Swagger 2 with a base path and a body parameter; anything else is not a description", () => {
  const v2 = JSON.stringify({ swagger: "2.0", basePath: "/api", security: [{ key: [] }], definitions: { U: { properties: { email: {}, role: {} } } }, paths: { "/users": { post: { parameters: [{ in: "body", name: "body", schema: { $ref: "#/definitions/U" } }] } } } });
  assert.deepEqual(apiOperations(v2), [{ method: "POST", path: "/api/users", params: [], body: ["email", "role"], secured: true }]);
  assert.equal(apiOperations('{"paths":{"/a":{"get":{}}}}'), null);
  assert.equal(apiOperations('{"openapi":"3.0.0","paths":'), null);
  assert.equal(apiOperations("<html>paths openapi</html>"), null);
  assert.equal(apiOperations('{"openapi":"3.0.0","paths":{"/a":{"get":{"requestBody":{"$ref":"https://elsewhere/x"}}}}}')![0]!.body.length, 0);
});

test("untested: an operation counts as reached only by its own method on an instance of its path", () => {
  const ops = apiOperations(doc)!;
  const left = untested(ops, [{ method: "get", url: "http://t/items?q=1" }, { method: "GET", url: "http://t/items/42/" }, { method: "DELETE", url: "http://t/items/42/extra" }, { method: "PUT", url: "not a url" }]);
  assert.deepEqual(left.map((o) => `${o.method} ${o.path}`), ["PUT /items", "DELETE /items/{item_id}"]);
  assert.equal(matchesTemplate("/a.b/{id}", "/a.b/7"), true);
  assert.equal(matchesTemplate("/a.b/{id}", "/aXb/7"), false);
  assert.equal(matchesTemplate("/a/{id}", "/a/"), false);
});

test("apiOperations: YAML, a server prefix, an empty security alternative, and a schema that refers to itself", () => {
  const yaml = 'openapi: 3.0.0\nservers:\n  - url: https://api.example/v1\nsecurity:\n  - bearer: []\npaths:\n  /me:\n    get:\n      security:\n        - {}\n        - bearer: []\n  /things:\n    post:\n      requestBody:\n        content:\n          application/json:\n            schema:\n              $ref: "#/components/schemas/Node"\ncomponents:\n  schemas:\n    Node:\n      allOf:\n        - $ref: "#/components/schemas/Node"\n        - properties:\n            name: {}\n';
  const ops = apiOperations(yaml)!;
  assert.deepEqual(ops.map((o) => `${o.method} ${o.path} ${o.secured}`), ["GET /v1/me false", "POST /v1/things true"]);
  assert.deepEqual(ops[1]!.body, ["name"]);
});

test("untested: a path the description names exactly does not also cover the templated one", () => {
  const ops = apiOperations(JSON.stringify({ openapi: "3.0.0", paths: { "/users/me": { get: {} }, "/users/{id}": { get: {} } } }))!;
  assert.deepEqual(untested(ops, [{ method: "GET", url: "http://t/users/me" }]).map((o) => o.path), ["/users/{id}"]);
  assert.deepEqual(untested(ops, [{ method: "GET", url: "http://t/users/7" }]).map((o) => o.path), ["/users/me"]);
});
