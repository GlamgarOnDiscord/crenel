import { test } from "node:test";
import assert from "node:assert/strict";
import { ownIdentifier, stackTrace, traceOracle } from "./trace.js";

const PY = `Traceback (most recent call last):\n  File "/srv/app/shop/views.py", line 32, in detail\n    item = Item.objects.get(sku=sku)\n  File "/usr/lib/python3/site-packages/orm/query.py", line 380, in get\n    raise self.model.DoesNotExist\nshop.models.DoesNotExist: Item matching query does not exist.`;
const JAVA = `java.lang.NullPointerException: name\n\tat com.acme.billing.InvoiceService.find(InvoiceService.java:88)\n\tat com.acme.web.InvoiceController.get(InvoiceController.java:41)\n\tat sun.reflect.NativeMethodAccessorImpl.invoke0(Native Method)`;
const NODE = `Error: Unexpected path: /rest/x\n    at /srv/app/build/routes/angular.js:38:18\n    at Layer.handle [as handle_request] (/srv/app/node_modules/express/lib/router/layer.js:95:5)\n    at trim_prefix (/srv/app/node_modules/express/lib/router/index.js:328:13)`;
const DOTNET = `System.InvalidOperationException: Sequence contains no elements\n   at System.Linq.Enumerable.First[TSource](IEnumerable\`1 source)\n   at Acme.Web.Controllers.OrdersController.Get(Int32 id) in C:\\src\\Acme.Web\\Controllers\\OrdersController.cs:line 27`;
const RUBY = `NoMethodError (undefined method 'name' for nil):\n/srv/app/app/controllers/orders_controller.rb:14:in 'show'\n/usr/lib/ruby/gems/3.2.0/gems/actionpack-7.1.2/lib/action_controller/metal/basic_implicit_render.rb:6:in 'send_action'`;
const PHPW = `<br />\n<b>Warning</b>:  mysqli_fetch_assoc() expects parameter 1 to be mysqli_result, bool given in <b>/var/www/html/product.php</b> on line <b>42</b><br />`;
const PHPT = `PDOException: SQLSTATE[42000] in /var/www/app/src/Repo.php:19\nStack trace:\n#0 /var/www/app/src/Repo.php(19): PDO->query('SELECT')\n#1 /var/www/app/public/index.php(7): Repo->find('x')\n#2 {main}`;
const GO = `panic: runtime error: index out of range [3] with length 3\n\ngoroutine 19 [running]:\nmain.handler(0xc0000a2000)\n\t/srv/app/handler.go:41 +0x1d\nnet/http.HandlerFunc.ServeHTTP(...)\n\t/usr/local/go/src/net/http/server.go:2136 +0x29`;

test("stackTrace: the trace of each runtime is recognised by the shape of its frames", () => {
  for (const [runtime, body] of [["Python", PY], ["Java", JAVA], ["Node.js", NODE], [".NET", DOTNET], ["Ruby", RUBY], ["PHP", PHPW], ["PHP", PHPT], ["Go", GO]] as const) {
    assert.equal(stackTrace(body)?.runtime, runtime, runtime);
  }
});

test("stackTrace: a trace served inside a JSON string or as escaped HTML is still a trace", () => {
  assert.equal(stackTrace(JSON.stringify(PY.split("\n").map((l) => l + "\n")))?.runtime, "Python");
  assert.equal(stackTrace(JSON.stringify({ error: { message: "x", stack: NODE } }))?.runtime, "Node.js");
  assert.equal(stackTrace(`<pre>${PY.replace(/"/g, "&quot;").replace(/</g, "&lt;")}</pre>`)?.runtime, "Python");
  assert.equal(stackTrace(`<ul>${JAVA.split("\n").map((l) => `<li>${l}</li>`).join("")}</ul>`)?.runtime, "Java");
});

test("stackTrace: an error message, a path or a line number alone is not a trace", () => {
  for (const body of [
    `{"error":"Internal Server Error","message":"Item matching query does not exist."}`,
    `{"status":500,"detail":"NullPointerException at line 88"}`,
    `<h1>Not Found</h1><p>The requested URL /srv/app/x.py was not found on this server.</p>`,
    `Error: Unexpected path: /rest/x`,
    `{"file":"/srv/app/build/routes/angular.js","line":38,"column":18}`,
    `We open at 9:30 and close at 18:00, see /about/hours.php for details`,
    `Warning: this product is in limited stock in /eu/ stores`,
    `one frame only\n    at Layer.handle (/srv/app/node_modules/express/lib/router/layer.js:95:5)`,
    "",
  ]) assert.equal(stackTrace(body), null, body);
});

test("traceOracle: proven on an error carrying a trace the well-formed request lacks", () => {
  const clean = { status: 200, body: `{"sku":"A1","name":"Lamp"}` };
  const v = traceOracle({ probe: { status: 500, body: PY }, control: clean, sent: "GET /items/zz/", sameRoute: false });
  assert.equal(v.verdict, "proven", v.reason);
  assert.equal(v.hit?.runtime, "Python");
  // A trace served with HTTP 200 needs the differential on the same route.
  assert.equal(traceOracle({ probe: { status: 200, body: PY }, control: clean, sent: "GET /items/zz/", sameRoute: false }).verdict, "denied");
  assert.equal(traceOracle({ probe: { status: 200, body: PY }, control: clean, sent: "GET /items/zz/", sameRoute: true }).verdict, "proven");
});

test("traceOracle: denied when there is no trace, when the request carries it, or when every page prints one", () => {
  const clean = { status: 200, body: "ok" };
  assert.equal(traceOracle({ probe: { status: 500, body: `{"error":"boom"}` }, control: clean, sent: "GET /x", sameRoute: true }).verdict, "denied");
  assert.match(traceOracle({ probe: { status: 500, body: `you sent: ${NODE}` }, control: clean, sent: `GET /x?q=${encodeURIComponent(NODE)}\n${NODE}`, sameRoute: true }).reason, /echo/);
  // A trace served with HTTP 200 against a control that itself fails: nothing is shown.
  assert.match(traceOracle({ probe: { status: 200, body: NODE }, control: { status: 404, body: "not found" }, sent: "GET /x?q=1", sameRoute: true }).reason, /must be a request the route answers normally/);
  // The same echo, sent form-encoded ("+" for a space): still the request's own text.
  const form = `GET /x?q=${encodeURIComponent(NODE).replace(/%20/g, "+")}`;
  assert.match(traceOracle({ probe: { status: 500, body: `you sent: ${NODE}` }, control: clean, sent: form, sameRoute: true }).reason, /echo/);
  assert.match(traceOracle({ probe: { status: 500, body: JAVA }, control: { status: 200, body: `tutorial\n${JAVA}` }, sent: "GET /x", sameRoute: true }).reason, /whatever is asked/);
  assert.equal(traceOracle({ probe: { status: 500, body: JAVA }, control: null, sent: "GET /x", sameRoute: true }).verdict, "denied");
});

test("trace: a PHP diagnostic is named as one, not as a stack trace", () => {
  const v = traceOracle({ probe: { status: 200, body: PHPW }, control: { status: 200, body: "<p>product</p>" }, sent: "GET /product.php?id='", sameRoute: true });
  assert.equal(v.verdict, "proven");
  assert.match(v.reason, /PHP diagnostic that names its source file and line/);
  assert.doesNotMatch(v.reason, /stack trace/);
});


test("the identifier of the validator's own is written as the one that failed is, and keeps its random part", () => {
  assert.equal(ownIdentifier("zz", "cr0a1b2c3d4e"), "crenelcr0a1b2c3d4e");
  assert.equal(ownIdentifier("no-such-item", "cr0a1b2c3d4e"), "crenel-cr0a1b2c3d4e");
  assert.equal(ownIdentifier("A", "cr0a1b2c3d4e"), "CRENELCR0A1B2C3D4E", "capitals alone: a route that reads only capitals");
  assert.equal(ownIdentifier("978-X", "cr0a1b2c3d4e"), "CRENEL-CR0A1B2C3D4E");
  assert.equal(ownIdentifier("ABC_123", "cr0a1b2c3d4e"), "CRENEL_CR0A1B2C3D4E", "the separator is the failed identifier's own");
  assert.equal(ownIdentifier("v1.2", "cr0a1b2c3d4e"), "crenel.cr0a1b2c3d4e");
  assert.equal(ownIdentifier("1'", "cr0a1b2c3d4e"), "crenel-cr0a1b2c3d4e", "a character a path segment does not carry as it is gives a hyphen");
  assert.equal(ownIdentifier("Ab1", "cr0a1b2c3d4e"), "crenelcr0a1b2c3d4e", "mixed case is left as it is");
  const n = ownIdentifier("999999", "cr0a1b2c3d4e");
  assert.match(n, /^[1-9][0-9]{8,}$/, "digits alone: a number, never shorter than nine digits");
  assert.notEqual(n, ownIdentifier("999999", "cr9f8e7d6c5b"), "two random parts give two numbers");
});

test("a trace served with a success status on a route that does not fail on the validator's own identifier says so", () => {
  const body = `Traceback (most recent call last):\n  File "/srv/app/views.py", line 3, in show\n    raise KeyError(k)\nKeyError: 'k'`;
  const v = traceOracle({ probe: { status: 200, body }, control: { status: 200, body: "ok" }, sent: "GET /kb/tracing", sameRoute: false, own: { id: "crenelcr0a1b2c3d4e", status: 404 } });
  assert.equal(v.verdict, "denied");
  assert.match(v.reason, /"crenelcr0a1b2c3d4e"\), the route answers HTTP 404 without a trace/);
  assert.doesNotMatch(v.reason, /give detail\.control/, "the control was given: asking for it again sends the same claim back");
  assert.match(v.reason, /with another query would prove it$/, "the refusal ends on what would prove it");
  assert.match(traceOracle({ probe: { status: 200, body }, control: { status: 200, body: "ok" }, sent: "GET /kb/tracing", sameRoute: false }).reason, /give detail\.control/);
});
