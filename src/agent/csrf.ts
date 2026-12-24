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

/**
 * The cookies of a login's answer that a browser adds to a request made from another site: every one for a
 * SameSite=None cookie or one with no attribute, a Lax one only on a GET, a Strict one never. `unset` names the
 * cookies sent for want of an attribute (a browser that defaults to Lax keeps those back on a POST after two
 * minutes), `withheld` the ones SameSite keeps back. Pure.
 */
export function crossSiteCookies(setCookies: string[], method: "GET" | "POST"): { cookie: string; unset: string[]; withheld: string[] } {
  const sent = new Map<string, string>(), unset = new Set<string>(), withheld = new Set<string>();
  for (const sc of setCookies) {
    const [pair = "", ...attrs] = sc.split(";");
    const eq = pair.indexOf("=");
    if (eq <= 0) continue;
    const name = pair.slice(0, eq).trim(), value = pair.slice(eq + 1).trim();
    sent.delete(name); unset.delete(name); withheld.delete(name);
    if (!value || attrs.some((a) => /^\s*max-age\s*=\s*(0|-\d+)\s*$/i.test(a) || /^\s*expires\s*=\s*thu, 01 jan 1970/i.test(a))) continue;
    const same = attrs.map((a) => /^\s*samesite\s*=\s*(\w+)\s*$/i.exec(a)?.[1]?.toLowerCase()).find((x) => x);
    if (same === "strict" || (same === "lax" && method !== "GET")) { withheld.add(name); continue; }
    sent.set(name, value);
    if (same !== "none" && same !== "lax") unset.add(name);
  }
  return { cookie: [...sent].map(([k, v]) => `${k}=${v}`).join("; "), unset: [...unset], withheld: [...withheld] };
}

/** A value that reads as a secret a page gave its form: long, one run of token characters, letters and digits mixed. */
const tokenish = (v: string): boolean => /^[A-Za-z0-9+/_=.:-]{16,}$/.test(v) && /[0-9]/.test(v) && /[A-Za-z]/.test(v);

/**
 * The fields of the forged form: `unique` goes where the claim wrote __UNIQUE__, and a value that reads as an
 * anti-forgery token is replaced by `random` of the same length, since a foreign page does not know it. Pure.
 */
export function forgedFields(fields: [string, string][], unique: string, random: (length: number) => string): { fields: [string, string][]; replaced: string[] } {
  const replaced: string[] = [];
  const out = fields.map(([k, v]): [string, string] => {
    if (v.includes("__UNIQUE__")) return [k, v.split("__UNIQUE__").join(unique)];
    if (!tokenish(v)) return [k, v];
    replaced.push(k);
    return [k, random(v.length)];
  });
  return { fields: out, replaced };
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
  if (!input.cookie) return { verdict: "refuted", reason: `a browser adds no session cookie to a cross-site ${method}${input.withheld.length ? `: SameSite keeps ${input.withheld.join(", ")} back` : ""}` };
  if (!ok2xx(input.before.status)) return { verdict: "lead", reason: `the account cannot read the page that shows the write (HTTP ${input.before.status}): no way to see it` };
  if (input.before.control || input.before.forged) return { verdict: "lead", reason: "the value to write is already in the account's read: nothing to compare" };
  if (input.afterControl.control) return { verdict: "open", reason: "the same write with no cookie at all leaves its value: this route writes for anyone, which is not a forgery" };
  if (!ok2xx(input.afterControl.status) || !ok2xx(input.after.status)) return { verdict: "lead", reason: `the account's read failed during the proof (HTTP ${ok2xx(input.afterControl.status) ? input.after.status : input.afterControl.status}): inconclusive` };
  if (input.after.forged) {
    const lax = input.unset.length ? `; ${input.unset.join(", ")} has no SameSite attribute: a browser that defaults to Lax sends it on such a ${method} only within two minutes of setting it, the others always` : "";
    return { verdict: "proven", reason: `a ${method} sent as a page of another site sends it (foreign Origin, ${method === "GET" ? "no body" : type}, no header of its own, only the cookies a browser adds cross-site, no token it could not know) left its value in the account's own read, while the same request with no cookie left none${lax}` };
  }
  if (REFUSED.has(input.forgedStatus)) return { verdict: "refuted", reason: `the forged ${method} was answered ${input.forgedStatus} and left nothing in the account's read` };
  return { verdict: "lead", reason: `the forged ${method} was answered ${input.forgedStatus} but its value is not in the account's read: refused, or written where this read does not show` };
}
