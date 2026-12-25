// Generic injection oracles for the exploration layer (explore.injection).
//
// These prove an injection the way the authz oracle proves a leak: by a
// deterministic differential, a reflection or a computation the server performed
// — never by a signature for a particular target. The exploration model may
// point at a candidate parameter; the validator generates its OWN payloads from
// a fresh nonce and these oracles decide. A guess, an error page or the model's
// confidence never counts.
//
// Four classes, each a pure function so it is tested without a network:
//   - reflected XSS: a nonce wrapped in an HTML-breaking payload comes back
//     verbatim and UNESCAPED in the body (escaped reflection is only a lead).
//   - SQL injection: boolean-based (a TRUE condition matches the baseline while
//     a FALSE one differs materially) or error-based (a database error surfaces).
//   - template/command injection: a unique arithmetic the server computed
//     (nonce + 7*7 -> nonce + "49") appears, so it cannot be a coincidence.
//   - NoSQL operator injection: an always-true operator behaves like the
//     baseline while an always-false one diverges, or a document-store error
//     appears only when an operator is sent.

import { createHash } from "node:crypto";

const sha = (s: string) => createHash("sha256").update(s).digest("hex");
/** A rate limiter answered instead of the application: that response says nothing about what the request asked. */
/** The ways a page writes a value it prints back: as sent, HTML-escaped, URL-encoded (as a path, as a form), in a JSON string. */
const ECHO_FORMS: ((v: string) => string)[] = (() => {
  const html = (quot: string, apos: string) => (v: string) => v.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, quot).replace(/'/g, apos);
  return [(v) => v, html("&quot;", "&#039;"), html("&quot;", "&#39;"), html("&quot;", "&#x27;"), html("&quot;", "&apos;"), html("&quot;", "'"), html('"', "'"), (v) => encodeURIComponent(v), (v) => encodeURIComponent(v).replace(/%20/g, "+"), (v) => new URLSearchParams({ v }).toString().slice(2), (v) => JSON.stringify(v).slice(1, -1)];
})();
/** A body where the value it prints back (a search box that keeps what was typed) is replaced by `by`, written the
 *  way the page wrote the value, and how many times it stood there. Two answers that differ only by that echo then
 *  compare equal. Pure. */
export function withoutEcho(body: string, sent: string, by: string): { body: string; n: number } {
  if (sent.length < 6) return { body, n: 0 };
  let n = 0, out = body;
  const seen = new Set<string>();
  for (const [from, to] of ECHO_FORMS.map((f) => [f(sent), f(by)] as const).sort((a, b) => b[0].length - a[0].length)) {
    if (seen.has(from)) continue;
    seen.add(from);
    const parts = out.split(from);
    if (parts.length > 1) { n += parts.length - 1; out = parts.join(to); }
  }
  return { body: out, n };
}

const DELIM = /([\s"'<>=&;,]+)/;
/** A place where a page changes by itself: the text just before it, and which of that text's occurrences are such
 *  places (counted from 0 among `of` in the page it was learned from; null when all of them are). */
export interface Volatile { mark: string; at: number[] | null; of: number }
/** Where a page changes by itself (a form token issued at every response, a clock, a request id): the same request
 *  asked twice gives two bodies, and the text just before each place they differ marks that place. Empty when the two
 *  are equal; null when they differ in shape or in too many places, which no mask steadies. More than twelve places
 *  are still one when the same value stands at each of them and the same text before it (";jsessionid=" in every
 *  link of a page). Pure. */
export function volatileMarks(a: string, b: string): Volatile[] | null {
  if (a === b) return [];
  const ta = a.split(DELIM), tb = b.split(DELIM);
  if (ta.length !== tb.length) return null;
  const ends = new Map<string, Set<number>>(), was = new Set<string>(), now = new Set<string>();
  let off = 0, lastEnd = 0;
  for (let i = 0; i < ta.length; i++) {
    if (ta[i] !== tb[i]) {
      // A delimiter run that differs is a change of shape, and so is a name: a tag (the text after "<") or an
      // attribute or key (the text before "="). Only a value or a text changes by itself. A mark needs enough text
      // to name one place, and stops short of the value that changed just before it, which no other answer repeats.
      // In an address the text before "=" may be the end of the path and the first name of the query in one run
      // ("…;jsessionid=<id>?page="): the name is what follows the last "?", and only what stands before it changed.
      const named = (ta[i + 1] ?? "").startsWith("=") && !(ta[i]!.includes("?") && ta[i]!.slice(ta[i]!.lastIndexOf("?")) === tb[i]!.slice(tb[i]!.lastIndexOf("?")));
      if (i % 2 === 1 || (ta[i - 1] ?? "").endsWith("<") || named) return null;
      const mark = a.slice(Math.max(0, off - 24, lastEnd), off);
      if (mark.length < 8) return null;
      if (!ends.has(mark)) ends.set(mark, new Set());
      ends.get(mark)!.add(off);
      was.add(ta[i]!.split("?")[0]!); now.add(tb[i]!.split("?")[0]!);
      if (ends.size > 200) return null;
      lastEnd = off + ta[i]!.length;
    }
    off += ta[i]!.length;
  }
  // Many places, but one value written at each of them (a session identifier in every link of the page): what
  // stands just before all of them, when they share enough of it, marks them as one place.
  if (ends.size > 12) {
    const marks = [...ends.keys()];
    let tail = marks[0]!;
    for (const m of marks) { let k = 0; while (k < tail.length && k < m.length && tail[tail.length - 1 - k] === m[m.length - 1 - k]) k++; tail = tail.slice(tail.length - k); }
    if (was.size !== 1 || now.size !== 1 || tail.length < 8) return null;
    const all = new Set<number>();
    for (const at of ends.values()) for (const o of at) all.add(o);
    ends.clear(); ends.set(tail, all);
  }
  const out: Volatile[] = [];
  for (const [mark, at] of ends) {
    // The mark may also stand before text that never changes (one row's markup, repeated): only its occurrences
    // that changed are masked, as long as a page has as many of them as this one.
    const seen: number[] = [];
    for (let p = a.indexOf(mark), n = 0; p >= 0; p = a.indexOf(mark, p + mark.length), n++) { if (at.has(p + mark.length)) seen.push(n); }
    const of = a.split(mark).length - 1;
    out.push({ mark, at: seen.length === at.size && seen.length < of ? seen : null, of });
  }
  return out;
}
/** A body with the value that follows each such place blanked, up to the next delimiter or the "?" that opens a
 *  query: the name of a parameter that follows is kept, and still compared. Pure. */
export function steady(body: string, marks: Volatile[]): string {
  let out = body;
  for (const m of marks) {
    const parts = out.split(m.mark);
    const all = m.at === null || parts.length - 1 !== m.of;
    out = parts.map((part, i) => (i === 0 || (!all && !m.at!.includes(i - 1)) ? part : part.replace(/^[^\s"'<>=&;,?]*/, ""))).join(m.mark);
  }
  return out;
}

/** A 503 is one only when it says when to retry (throttle.ts): alone, it is a failure of the application. */
export const throttled = (r: { status: number; retryAfter?: boolean }): boolean => r.status === 429 || (r.status === 503 && r.retryAfter === true);
type Answer = { status: number; body: string; retryAfter?: boolean };
const THROTTLED: InjVerdict = { verdict: "lead", kind: "throttled", reason: "a probe was answered by a rate limiter (HTTP 429, or 503 with Retry-After), not by the application: a differential read through it proves nothing, replay it later" };
/** Two answers are the same: status and body, or the same lines in another order (a store read without a sort). */
export const sameAnswer = (a: { status: number; body: string }, b: { status: number; body: string }): boolean =>
  a.status === b.status && (a.body === b.body || a.body.split("\n").sort().join("\n") === b.body.split("\n").sort().join("\n"));
export type InjVerdict = { verdict: "proven" | "lead" | "denied"; kind: string; reason: string; /** xss-attribute: the quote that encloses the reflected value. */ quote?: string; /** xss-attribute, xss-inert: what closes the context the value is reflected in. */ close?: string };

/** A short, unique, URL-safe token to tie a probe to its response. */
export function nonce(seed = ""): string {
  return "cr" + sha(seed + Date.now() + Math.random()).slice(0, 10);
}

/** Common SQL error fragments across engines — evidence of error-based SQLi. */
const SQL_ERRORS = [
  "you have an error in your sql syntax", "warning: mysql", "mysql_fetch",
  "unclosed quotation mark", "quoted string not properly terminated",
  "pg_query", "postgresql", "psql:", "sqlite3.operationalerror", "sqlite error", "sqlite_error",
  "unrecognized token:", // SQLite's tokenizer, as the engine words it whatever the driver (a quote it could not close)
  "ora-0", "odbc", "sqlstate", "syntax error at or near", "unterminated quoted string",
  "operationalerror", "programmingerror", // Python DB-API 2.0 (PEP 249) SQL execution/syntax errors, any driver
];

/** A shell's own diagnostic ("/bin/sh: 1: Syntax error: Unterminated quoted string", "bash: -c: line 1: unexpected EOF"):
 *  the value reached a command line, not a database. Its words must not be read as a database error. */
const SHELL_DIAGNOSTIC = /(?:\/[\w.\/-]*\/)?\b(?:ba|da|k|z|a)?sh: ?(?:-c: )?(?:line )?\d+: [^\n<]{0,240}/gi;
export const withoutShellDiagnostics = (body: string): string => body.replace(SHELL_DIAGNOSTIC, " ");

/* ---------------- reflected XSS ---------------- */
/**
 * Where position `at` falls in a page: the quote that encloses it inside a quoted attribute value, "comment",
 * "script" or "style" inside a comment or the text of such an element, else null (text, an unquoted attribute).
 * In the first four, markup is a string: it runs only if what closes that context gets through. One pass over the
 * page before `at`. Pure.
 */
export function markupContext(body: string, at: number): string | null {
  let q: string | null = null, inTag = false, name = "";
  for (let i = 0; i < at; i++) {
    const c = body[i]!;
    if (!inTag) {
      if (c !== "<") continue;
      if (body.startsWith("<!--", i)) { const end = body.indexOf("-->", i + 4); if (end < 0 || end >= at) return "comment"; i = end + 2; continue; }
      const m = /^<\/?([a-zA-Z][\w:-]*)/.exec(body.slice(i, i + 40));
      if (m) { inTag = true; name = body[i + 1] === "/" ? "" : m[1]!.toLowerCase(); i += m[0].length - 1; }
    } else if (q) { if (c === q) q = null; }
    else if (c === '"' || c === "'") q = c;
    else if (c === ">") {
      inTag = false;
      if (name === "script" || name === "style") { const end = body.toLowerCase().indexOf(`</${name}`, i); if (end < 0 || end >= at) return name; i = end - 1; }
    }
  }
  return inTag ? q : null;
}
/** The quote that encloses position `at` when it falls inside a quoted attribute value of a tag, else null. Pure. */
export function attributeQuote(body: string, at: number): string | null {
  const c = markupContext(body, at);
  return c === '"' || c === "'" ? c : null;
}

/** True when a Content-Security-Policy keeps a browser from running inline script (an event handler, a script
 *  element written in the page): it restricts scripts and does not allow 'unsafe-inline'. Pure. */
export function cspForbidsInline(csp: string | null | undefined): boolean {
  if (!csp) return false;
  // Several policies (one header each, joined by commas when read) all apply: one that forbids is enough.
  if (csp.includes(",")) return csp.split(",").some((p) => cspForbidsInline(p));
  const dirs = new Map(csp.split(";").map((d) => d.trim().split(/\s+/)).filter((d) => d[0]).map((d) => [d[0]!.toLowerCase(), d.slice(1).map((x) => x.toLowerCase())] as const));
  const src = dirs.get("script-src-attr") ?? dirs.get("script-src") ?? dirs.get("default-src");
  return !!src && !src.includes("'unsafe-inline'");
}

// payload the validator should send: `<svg/onload=1>${token}` (angle brackets matter).
export function xssOracle(input: { token: string; body: string; status: number }): InjVerdict {
  const { token, body } = input;
  if (!body.includes(token)) return { verdict: "denied", kind: "xss", reason: "the marker is not reflected at all" };
  // Raw, HTML-breaking reflection: the tag characters survive unescaped next to the token.
  // Only what the payload itself carries: a page's own inline SVG (`"><svg viewBox…`) is not our markup.
  const rawForms = [`<svg/onload=1>${token}`, `<svg/onload=1>`, `<script>${token}`];
  if (rawForms.some((f) => body.includes(f))) {
    // Every copy of the markup sits inside a quoted attribute value, a comment, or the text of a script or style
    // element: a string there, not an element, unless what closes that context gets through too.
    const form = rawForms.find((f) => body.includes(f))!;
    const ctx: Array<string | null> = [];
    for (let i = body.indexOf(form); i >= 0; i = body.indexOf(form, i + 1)) ctx.push(markupContext(body, i));
    if (ctx.every((x) => x)) {
      const c = ctx.find((x) => x === '"' || x === "'") ?? ctx[0]!;
      if (c === '"' || c === "'") return { verdict: "lead", kind: "xss-attribute", quote: c, close: `${c}>`, reason: `the markup is reflected unescaped, but inside an attribute value in ${c === '"' ? "double" : "single"} quotes: it is a string there unless the quote itself gets through` };
      return { verdict: "lead", kind: "xss-inert", close: c === "comment" ? "-->" : `</${c}>`, reason: `the markup is reflected unescaped, but inside ${c === "comment" ? "an HTML comment" : `the text of a ${c} element`}: it is not an element there unless the value closes that ${c === "comment" ? "comment" : "element"}` };
    }
    return { verdict: "proven", kind: "xss", reason: "the injected markup is reflected unescaped (HTML context)" };
  }
  // Reflected but the angle brackets were encoded -> not exploitable as-is.
  if (body.includes(`&lt;svg`) || body.includes(`&#60;svg`) || body.includes(`\\u003csvg`)) {
    return { verdict: "lead", kind: "xss", reason: "the marker is reflected but the markup is HTML-escaped" };
  }
  return { verdict: "lead", kind: "xss", reason: "the marker is reflected; escaping context unclear, review by hand" };
}

/* ---------------- SQL injection ---------------- */
// baseline: the param's normal value; truthy: value + "' OR '1'='1"; falsy: value + "' AND '1'='2".
export function sqliOracle(input: {
  baseline: Answer;
  truthy: Answer;
  falsy: Answer;
  /** Optional: a second, differently written TRUE condition (2=2 for 1=1). */
  truthy2?: Answer;
}): InjVerdict {
  const { baseline, truthy, falsy } = input;
  if ([baseline, truthy, falsy, input.truthy2].some((r) => r && throttled(r))) return THROTTLED;
  const base = baseline.body.toLowerCase();
  // An error only counts when the injection CAUSED it: the marker must be new,
  // not already present in the baseline page (e.g. "postgresql" in ordinary text).
  // A shell that could not close the quote says so in words a database also uses: that line is set aside,
  // and the command probes decide.
  const errored = [truthy, falsy].find((r) => { const b = withoutShellDiagnostics(r.body).toLowerCase(); return SQL_ERRORS.some((e) => b.includes(e) && !base.includes(e)); });
  if (errored) return { verdict: "proven", kind: "sqli-error", reason: "a NEW database error surfaced when the quote was injected (absent from the baseline)" };
  const same = (a: { status: number; body: string }, b: { status: number; body: string }) =>
    a.status === b.status && (a.body === b.body || sha(a.body) === sha(b.body));
  // Boolean-based: TRUE behaves like the baseline, FALSE diverges from both.
  const truthyLikeBase = same(truthy, baseline);
  const falsyDiffers = !same(falsy, baseline) && !same(falsy, truthy);
  if (truthyLikeBase && falsyDiffers) {
    return { verdict: "proven", kind: "sqli-boolean", reason: "TRUE condition matches the baseline while FALSE diverges (boolean-based)" };
  }
  // Auth/filter bypass: a TRUE tautology SUCCEEDS (2xx) where the literal value
  // and the FALSE tautology are both denied -> the condition was interpreted by
  // the query (e.g. a login ' OR 1=1-- that returns a session). Same generic
  // differential as the NoSQL bypass, no target signature.
  const ok = (r: { status: number; body: string }) => r.status >= 200 && r.status < 300;
  if (ok(truthy) && !ok(baseline) && !ok(falsy) && !same(truthy, falsy)) {
    // As for NoSQL: a 2xx whose body is empty or reads as an error is not a success.
    if (!truthy.body.trim() || /\b(error|invalid|denied|forbidden|unauthori[sz]ed|fail(ed|ure)?|captcha|challenge|not allowed)\b/i.test(truthy.body.slice(0, 2000))) return { verdict: "lead", kind: "sqli-bypass", reason: `the TRUE tautology gets HTTP ${truthy.status} where the literal value and FALSE are denied, but the body is empty or reads as an error: review by hand` };
    return { verdict: "proven", kind: "sqli-bypass", reason: "a TRUE tautology (' OR '1'='1) is accepted where the literal value and a FALSE tautology are both denied (auth/filter bypass)" };
  }
  // Two differently written TRUE conditions answer identically while FALSE answers differently: the server
  // evaluated the condition (a literal or reflected value would differ between 1=1 and 2=2). This holds even when
  // TRUE does not match the baseline (the payload also cut a trailing clause of the query).
  const t2 = input.truthy2;
  if (t2 && ok(truthy) && truthy.body.length > 0 && same(truthy, t2) && !same(falsy, truthy)) {
    return { verdict: "proven", kind: "sqli-boolean", reason: "two differently written TRUE conditions (1=1, 2=2) give the same response while FALSE (1=2) differs (boolean-based)" };
  }
  if (!same(truthy, falsy)) {
    return { verdict: "lead", kind: "sqli", reason: "TRUE and FALSE responses differ but not cleanly against the baseline: review by hand" };
  }
  return { verdict: "denied", kind: "sqli", reason: "no differential between TRUE and FALSE injections" };
}

/* ---------------- expression injection (boolean) ---------------- */
// The value is pasted into an expression the server evaluates (a MongoDB $where, a filter run as JavaScript).
// truthy and truthy2: the value closed and joined with || to a TRUE comparison written two ways ('1'=='1',
// '2'=='2'); falsy: joined with && to a FALSE one. Proven iff the two TRUE forms answer the same and FALSE
// differently: a value compared or echoed as text cannot do both. No baseline and no error text are read.
// Answers are compared by their lines whatever the order: a store read without a sort returns the same records in
// another order from one request to the next.
export function expressionOracle(input: { truthy: Answer; truthy2: Answer; falsy: Answer }): InjVerdict {
  const { truthy, truthy2, falsy } = input;
  if ([truthy, truthy2, falsy].some(throttled)) return THROTTLED;
  const same = sameAnswer;
  if (same(truthy, falsy)) return { verdict: "denied", kind: "expression", reason: "no differential between TRUE and FALSE conditions" };
  if (truthy.status < 200 || truthy.status >= 300 || !truthy.body.trim()) return { verdict: "lead", kind: "expression", reason: `TRUE and FALSE differ but TRUE is not a served page (HTTP ${truthy.status}): review by hand` };
  if (!same(truthy, truthy2)) return { verdict: "denied", kind: "expression", reason: "TRUE and FALSE differ, but TRUE written another way differs too: the value is echoed or compared as text" };
  return { verdict: "proven", kind: "expression-boolean", reason: "two differently written TRUE conditions joined with || give the same response while a FALSE one joined with && differs" };
}

/* ---------------- NoSQL injection ---------------- */
// Mongo/document stores: operator injection ($ne, $gt, $in) through bracket query
// keys or a JSON body turns a filter into always-true / always-false. The proof is
// the same boolean differential as SQLi (an always-true operator behaves like the
// baseline while an always-false one diverges), or a document-store parse error.
// Generic operator technique, no target signature.
const NOSQL_ERRORS = [
  "mongoerror", "bson", "unknown operator", "$where", "casterror",
  "failed to parse", "e11000", "unterminated object",
];
export function nosqlOracle(input: {
  baseline: Answer;
  truthy: Answer;
  falsy: Answer;
}): InjVerdict {
  const { baseline, truthy, falsy } = input;
  if ([baseline, truthy, falsy].some(throttled)) return THROTTLED;
  // A document-store error counts only when the operator brought it: the same text on the baseline is the page, not a signal.
  const errs = (r: { body: string }) => NOSQL_ERRORS.filter((e) => r.body.toLowerCase().includes(e));
  const baseErrs = errs(baseline);
  const errored = [truthy, falsy].map(errs).flat().find((e) => !baseErrs.includes(e));
  if (errored) return { verdict: "proven", kind: "nosqli-error", reason: `a document-store error ("${errored}") surfaced only when an operator was injected, not on the baseline` };
  const same = (a: { status: number; body: string }, b: { status: number; body: string }) =>
    a.status === b.status && (a.body === b.body || sha(a.body) === sha(b.body));
  const truthyLikeBase = same(truthy, baseline);
  const falsyDiffers = !same(falsy, baseline) && !same(falsy, truthy);
  if (truthyLikeBase && falsyDiffers) {
    return { verdict: "proven", kind: "nosqli-boolean", reason: "an always-true operator ($ne) matches the baseline while an always-false one diverges (boolean-based)" };
  }
  // Auth/filter bypass: the always-true operator SUCCEEDS where the literal value
  // and the always-false operator are both denied the same way -> the operator was
  // interpreted. A 2xx alone is not success: a body that reads as an error, a
  // validation message or a challenge keeps it a lead.
  const ok = (r: { status: number; body: string }) => r.status >= 200 && r.status < 300;
  const errorish = /\b(error|invalid|denied|forbidden|unauthori[sz]ed|fail(ed|ure)?|captcha|challenge|not allowed)\b/i;
  if (ok(truthy) && !ok(baseline) && baseline.status >= 400 && baseline.status === falsy.status && !same(truthy, falsy)) {
    if (!truthy.body.trim() || errorish.test(truthy.body.slice(0, 2000))) return { verdict: "lead", kind: "nosqli-bypass", reason: `the always-true operator gets HTTP ${truthy.status} where the literal value and the always-false operator get ${baseline.status}, but the body is empty or reads as an error: review by hand` };
    return { verdict: "proven", kind: "nosqli-bypass", reason: `an always-true operator ($ne) is accepted (HTTP ${truthy.status}) where the literal value and an always-false operator are both denied with HTTP ${baseline.status} (auth/filter bypass)` };
  }
  if (!same(truthy, falsy)) {
    return { verdict: "lead", kind: "nosqli", reason: "operator-injected responses differ but not cleanly against the baseline: review by hand" };
  }
  return { verdict: "denied", kind: "nosqli", reason: "no differential between always-true and always-false operators" };
}

/* ---------------- template / command injection ---------------- */
// payload: `${token}` wraps a computation, e.g. send `A${token}B` where the raw
// marker is `<nonce>` and the computed marker is `<nonce>` with 7*7 replaced by 49.
// The validator sends a value like `${nonce}-${49-probe}` using engine-specific
// forms; this oracle just checks the computed result appears tied to the nonce.
export function templateOracle(input: { token: string; product: string; body: string }): InjVerdict {
  const { token, product, body } = input;
  // The server must have evaluated the expression: token immediately followed by the product (49).
  if (body.includes(token + product)) {
    return { verdict: "proven", kind: "template-injection", reason: `the server evaluated the expression (${token}${product} in the response)` };
  }
  if (body.includes(product) && body.includes(token)) {
    return { verdict: "lead", kind: "template-injection", reason: "both the nonce and the computed value appear but not adjacent: review by hand" };
  }
  if (body.includes(token)) return { verdict: "lead", kind: "template-injection", reason: "the nonce is reflected but the expression was not evaluated" };
  return { verdict: "denied", kind: "template-injection", reason: "no evaluation of the injected expression" };
}
