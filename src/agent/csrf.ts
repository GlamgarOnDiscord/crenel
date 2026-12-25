// Cross-site request forgery oracle for the exploration layer (explore.csrf).
//
// A write that a page of another site can make a signed-in browser send. What such a page sends without the
// server's leave (no preflight) is narrow: a GET, or a POST whose body is a form or plain text, with no header
// of its own choosing. The browser adds the session cookie unless its SameSite attribute keeps it back: Strict
// never goes, Lax goes only with a top-level GET.
//
// The proof is a write with a control, read back by the account itself:
//   control : the write as a foreign page sends it, with no cookie          -> its value is NOT in the account's read
//   forged  : the same, with only the cookies a browser adds from elsewhere -> its value IS in the account's read
// A value written without any cookie is a write open to anyone: another finding, never called a forgery.
// A token the model put in the body is replaced before anything is sent (a foreign page does not know it), so a
// server that checks its token refuses the forged write. Mechanism only, no target names. Pure.

export const FOREIGN_ORIGIN = "https://crenel-cross-site.invalid";
/** The body types a form can send. Anything else needs a preflight the foreign page does not pass by itself. */
export const SIMPLE_TYPES = ["application/x-www-form-urlencoded", "multipart/form-data", "text/plain"] as const;

/** A host a browser trusts as it trusts https: a Secure cookie goes there over plain http too. */
const LOOPBACK = /^(localhost|127(?:\.\d{1,3}){3}|\[::1\])$/i;

/**
 * One Set-Cookie line, set by `src`, as a browser holding it treats a request to `dst`: `gone` when the line
 * deletes the cookie, `dropped` when the browser never stores it (a Domain the setting host is not under), `off`
 * when it is stored but stays home for this request (another host, another path, Secure over plain http). Pure.
 */
export function cookieFor(sc: string, src: URL, dst: URL, now = Date.now()): { name: string; value: string; gone: boolean; dropped: boolean; off?: string; secure: boolean; sameSite?: string; path: string; slot: string } | null {
  const [pair = "", ...attrs] = sc.split(";");
  const eq = pair.indexOf("=");
  if (eq <= 0) return null;
  const name = pair.slice(0, eq).trim(), value = pair.slice(eq + 1).trim();
  const attr = (key: string) => attrs.map((a) => new RegExp(`^\\s*${key}\\s*=\\s*(.*?)\\s*$`, "i").exec(a)?.[1]).find((x) => x !== undefined);
  // Max-Age, when it is a number, wins over Expires; a date that does not parse is ignored; an empty value is a value.
  const maxAge = attr("max-age"), expires = attr("expires"), until = expires === undefined ? NaN : Date.parse(expires);
  const gone = maxAge !== undefined && /^-?\d+$/.test(maxAge) ? Number(maxAge) <= 0 : Number.isFinite(until) && until <= now;
  const domain = attr("domain")?.replace(/^\./, "").toLowerCase(), path = attr("path"), secure = attrs.some((a) => a.trim().toLowerCase() === "secure");
  const within = (host: string, d: string) => host === d || host.endsWith(`.${d}`);
  const cut = src.pathname.lastIndexOf("/"), scope = path?.startsWith("/") ? path : cut > 0 ? src.pathname.slice(0, cut) : "/";
  const under = dst.pathname === scope || (dst.pathname.startsWith(scope) && (scope.endsWith("/") || dst.pathname[scope.length] === "/"));
  const off = (domain ? !within(dst.hostname, domain) : dst.hostname !== src.hostname) ? "not for this host"
    : !under ? "not for this path"
    : secure && !(dst.protocol === "https:" || LOOPBACK.test(dst.hostname)) ? "Secure, over plain http" : undefined;
  // A jar tells cookies apart by name, by host or Domain, and by Path: `slot` is that identity.
  return { name, value, gone, dropped: !!domain && !within(src.hostname, domain), off, secure, sameSite: attr("samesite")?.toLowerCase(), path: scope, slot: `${name};${domain ? `.${domain}` : src.hostname};${scope}` };
}

/**
 * The cookies of a login's answer (set by `from`, the login's URL) that a browser adds to a request for `to` made
 * from another site. A cookie goes only where it applies: its host or Domain, its Path, and https (or a loopback
 * host) when it is Secure. Then SameSite decides: None or no attribute goes, Lax only on a GET, Strict never.
 * `unset` names the cookies sent for want of an attribute (a browser that defaults to Lax keeps those back on a
 * POST after two minutes), `withheld` the ones kept back and why, `unsure` the SameSite=None cookies without
 * Secure, which the browsers that enforce the rule drop and the others send everywhere: those are not sent. Pure.
 */
export function crossSiteCookies(setCookies: string[], method: "GET" | "POST", from: string, to: string): { cookie: string; unset: string[]; withheld: string[]; unsure: string[] } {
  const src = new URL(from), dst = new URL(to);
  const sent = new Map<string, string>(), unset = new Set<string>(), withheld = new Map<string, string>(), unsure = new Set<string>();
  for (const sc of setCookies) {
    const c = cookieFor(sc, src, dst);
    if (!c) continue;
    const { name } = c;
    sent.delete(name); unset.delete(name); withheld.delete(name); unsure.delete(name);
    if (c.gone || c.dropped) continue;
    if (c.off) { withheld.set(name, c.off); continue; }
    // An attribute that is there with a value no browser knows is not an absent one: taken as Lax, the stricter reading.
    const said = c.sameSite, same = said === undefined || said === "none" || said === "strict" ? said : "lax";
    if (same === "none" && !c.secure) { unsure.add(name); continue; }
    if (same === "strict" || (same === "lax" && method !== "GET")) { withheld.set(name, `SameSite=${same === "strict" ? "Strict" : "Lax"}`); continue; }
    sent.set(name, c.value);
    if (same !== "none" && same !== "lax") unset.add(name);
  }
  return { cookie: [...sent].map(([k, v]) => `${k}=${v}`).join("; "), unset: [...unset], withheld: [...withheld].map(([k, why]) => `${k} (${why})`), unsure: [...unsure] };
}

/** A field whose name says it holds what a page gives its own forms. */
const TOKEN_NAME = /csrf|xsrf|token|nonce|authenticity|secret|signature|(?:sess(?:ion)?|form|api|auth)[_-]?(?:key|id)/i;
/** A value that reads as a secret or an identifier a page gave its form: long, one run of token characters, not a plain word. */
const tokenish = (v: string): boolean => /^[A-Za-z0-9+/_=.:%~-]{16,}$/.test(v) && (/[0-9]/.test(v) || (/[a-z]/.test(v) && /[A-Z]/.test(v)));
/** A segment of a path written as words: letters only, each capital opening a word of its own (ChangePassword, updateEmailAddress), the words joined or set apart by - _ ., with or without a file's extension. It is the application's own name for a folder or a page, the same for everybody. Of the 65 536 ways to set the case of sixteen letters, 1 220 read that way (1.9 %), and a random token of sixteen characters out of 62 has no digit 6 % of the time: about one such token in a thousand would be left in a path. A field's or a query's value is never read so: there a token under a plain name is what the claim was told not to carry. */
const worded = (v: string): boolean => v.replace(/\.[a-z][a-z0-9]{1,4}$/i, "").split(/[-_.]/).every((w) => /^[A-Za-z][a-z]+(?:[A-Z][a-z]+)*$/.test(w));
/** What a foreign page cannot be taken to know: a value under a token's name whatever its shape, or one that reads as a token under any name. */
const unknowable = (key: string, value: string): boolean => value !== "" && (TOKEN_NAME.test(key) || tokenish(value));
type Random = (length: number) => string;

/**
 * The fields of the forged form: `unique` goes where the claim wrote __UNIQUE__, and a value the foreign page
 * cannot be taken to know (by its field's name or by its shape) is replaced by `random` of the same length.
 * Replacing too much only costs a proof; replacing too little would grant one. What stays out of reach: a short
 * token under a name that does not say what it is. Pure.
 */
export function forgedFields(fields: [string, string][], unique: string, random: Random): { fields: [string, string][]; replaced: string[] } {
  const replaced: string[] = [];
  const out = fields.map(([k, v]): [string, string] => {
    if (v.includes("__UNIQUE__")) return [k, v.split("__UNIQUE__").join(unique)];
    if (!unknowable(k, v)) return [k, v];
    replaced.push(k);
    return [k, random(v.length)];
  });
  return { fields: out, replaced };
}

/**
 * The forged URL: the same replacement in its query, and in its path for a segment that reads as a token and is not
 * a name written as words. The scheme and the host are left alone. Pure.
 */
export function forgedUrl(url: string, unique: string, random: Random): { url: string; replaced: string[] } {
  const m = /^([a-z][a-z0-9+.-]*:\/\/[^/?#]*)?([^?#]*)(?:\?([^#]*))?/i.exec(url)!;
  const replaced: string[] = [];
  const raw = (x: string) => { try { return decodeURIComponent(x); } catch { return x; } };
  const path = (m[2] ?? "").split("/").map((seg) => (seg.includes("__UNIQUE__") ? seg.split("__UNIQUE__").join(unique) : tokenish(raw(seg)) && !worded(raw(seg)) ? (replaced.push("a segment of the path"), random(seg.length)) : seg)).join("/");
  const query = m[3] === undefined ? "" : `?${m[3].split("&").map((pair) => {
    const eq = pair.indexOf("="), k = eq < 0 ? pair : pair.slice(0, eq), v = eq < 0 ? "" : pair.slice(eq + 1);
    if (v.includes("__UNIQUE__")) return `${k}=${v.split("__UNIQUE__").join(unique)}`;
    if (!unknowable(raw(k), raw(v))) return pair.split("__UNIQUE__").join(unique);
    replaced.push(raw(k));
    return `${k}=${random(raw(v).length)}`;
  }).join("&")}`;
  return { url: `${m[1] ?? ""}${path}${query}`, replaced };
}

/**
 * The forged plain-text body. A JSON document is walked to its leaves; any other text has the value after a
 * token's name replaced, and every run that reads as a token wherever it stands. Pure.
 */
export function forgedText(text: string, unique: string, random: Random): { text: string; replaced: string[] } {
  const replaced = new Set<string>();
  let doc: unknown;
  try { doc = JSON.parse(text); } catch { doc = undefined; }
  if (doc !== null && typeof doc === "object") {
    const walk = (x: unknown, key: string): unknown => {
      if (typeof x === "string") return x.includes("__UNIQUE__") ? x.split("__UNIQUE__").join(unique) : unknowable(key, x) ? (replaced.add(key), random(x.length)) : x;
      if (typeof x === "number") return TOKEN_NAME.test(key) ? (replaced.add(key), 0) : x;
      if (Array.isArray(x)) return x.map((y) => walk(y, key));
      return x && typeof x === "object" ? Object.fromEntries(Object.entries(x).map(([k, v]) => [k, walk(v, k)])) : x;
    };
    return { text: JSON.stringify(walk(doc, "")), replaced: [...replaced] };
  }
  const out = text.split("__UNIQUE__").map((part) => part
    .replace(/([\w.[\]-]*(?:csrf|xsrf|token|nonce|authenticity|secret|signature|(?:sess(?:ion)?|form|api|auth)[_-]?(?:key|id))[\w.[\]-]*)(["']?\s*[=:]\s*["']?)([^&\s"',;]+)/gi, (_all, k: string, sep: string, v: string) => { replaced.add(k); return `${k}${sep}${random(v.length)}`; })
    .replace(/[A-Za-z0-9+/_.%~-]{16,}/g, (run) => (tokenish(run) ? (replaced.add("a value of the text"), random(run.length)) : run))).join(unique);
  return { text: out, replaced: [...replaced] };
}

export interface Read { status: number; control: boolean; forged: boolean }
const ok2xx = (s: number) => s >= 200 && s < 300;
const REFUSED = new Set([400, 401, 403, 419, 422]);

export function csrfOracle(input: {
  method: string;
  contentType?: string;
  /** What a browser adds from another site (crossSiteCookies). */
  cookie: string;
  unset: string[];
  withheld: string[];
  unsure: string[];
  /** The account's own read: before anything, after the write with no cookie, after the forged write. */
  before: Read;
  afterControl: Read;
  after: Read;
  /** How the forged write was answered. */
  forgedStatus: number;
}): { verdict: "proven" | "refuted" | "open" | "lead"; reason: string } {
  const method = input.method.toUpperCase();
  if (method !== "GET" && method !== "POST") return { verdict: "lead", reason: `a page of another site cannot send a ${method} without the server's leave (a preflight): not a forgery by itself` };
  const type = (input.contentType ?? "").split(";")[0]!.trim().toLowerCase();
  if (method === "POST" && !(SIMPLE_TYPES as readonly string[]).includes(type)) return { verdict: "lead", reason: `a page of another site cannot send a ${type || "typeless"} body without a preflight: only a form or plain text` };
  const dropped = `${input.unsure.join(", ")} is SameSite=None without Secure: the browsers that enforce the rule drop such a cookie, the others send it from any site, so it was not sent`;
  if (!input.cookie && input.unsure.length) return { verdict: "lead", reason: `${dropped}; check by hand` };
  if (!input.cookie) return { verdict: "refuted", reason: `a browser adds no session cookie to a cross-site ${method}${input.withheld.length ? `: it keeps back ${input.withheld.join(", ")}` : ""}` };
  if (!ok2xx(input.before.status)) return { verdict: "lead", reason: `the account cannot read the page that shows the write (HTTP ${input.before.status}): no way to see it` };
  if (input.before.control || input.before.forged) return { verdict: "lead", reason: "the value to write is already in the account's read: nothing to compare" };
  // The cookieless write counts whenever its value shows, also when it shows late, in the last read.
  if (input.afterControl.control || input.after.control) return { verdict: "open", reason: "the same write with no cookie at all leaves its value: this route writes for anyone, which is not a forgery" };
  if (!ok2xx(input.afterControl.status) || !ok2xx(input.after.status)) return { verdict: "lead", reason: `the account's read failed during the proof (HTTP ${ok2xx(input.afterControl.status) ? input.after.status : input.afterControl.status}): inconclusive` };
  if (input.after.forged) {
    const lax = input.unset.length ? `; ${input.unset.join(", ")} has no SameSite attribute: a browser that defaults to Lax sends it on such a ${method} only within two minutes of setting it, the others always` : "";
    return { verdict: "proven", reason: `a ${method} sent as a page of another site sends it (${method === "GET" ? "a navigation with a foreign Referer, no body" : `foreign Origin, ${type}`}, no header of its own, only the cookies a browser adds cross-site, no token it could not know) left its value in the account's own read, while the same request with no cookie left none${lax}` };
  }
  if (input.unsure.length) return { verdict: "lead", reason: `the forged ${method} was answered ${input.forgedStatus} and left nothing, but ${dropped}` };
  if (REFUSED.has(input.forgedStatus)) return { verdict: "refuted", reason: `the forged ${method} was answered ${input.forgedStatus} and left nothing in the account's read` };
  return { verdict: "lead", reason: `the forged ${method} was answered ${input.forgedStatus} but its value is not in the account's read: refused, or written where this read does not show` };
}
