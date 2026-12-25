// Cross-account write oracle for the exploration layer (explore.cross-actor-write).
//
// OWASP API1/API5 on writes: account A deletes or changes an object of account B.
// Ownership is not inferred: the validator has B CREATE the object first, so it
// is B's by construction. Then, with B re-reading after each step:
//   before     : B reads its new object                      -> 2xx
//   anonymous  : the same write with no credentials (control) -> B's read unchanged
//   attacker   : the same write with A's token               -> B's read changed
// Proven iff the object was readable and unchanged after the anonymous attempt,
// and only A's write changed it: DELETE leaves B a 404/410; PUT/PATCH leaves the
// field at exactly the value A wrote (and it was different before). When the
// anonymous write already changes it, that is the worse flaw and is reported as
// such. Mechanism only, no target names. Pure, so it is tested without a network.

import { fieldValue, canonical } from "./massassign.js";

export interface Observed { status: number; body: string }
const ok2xx = (s: number) => s >= 200 && s < 300;
const gone = (s: number) => s === 404 || s === 410;
const escHtml = (s: string) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
/** The ways a page writes a value: as it is, or escaped for HTML (the apostrophe has three spellings). */
const written = (value: string): string[] => [...new Set([value, ...["&#39;", "&#039;", "&#x27;", "&apos;"].map((q) => escHtml(value).replace(/'/g, q))])];
const unescHtml = (s: string) => s.replace(/&(?:#39|#039|#x27|apos);/gi, "'").replace(/&quot;/g, '"').replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&amp;/g, "&");
/** The place is in the text a page renders: not inside a tag (an attribute), a comment, a script or a style. */
const inText = (html: string, i: number): boolean => {
  if (html.lastIndexOf("<", i - 1) > html.lastIndexOf(">", i - 1)) return false;
  const c = html.lastIndexOf("<!--", i);
  if (c >= 0) { const e = html.indexOf("-->", c + 4); if (e < 0 || e >= i) return false; }
  const low = html.toLowerCase();
  for (const el of ["script", "style"]) { const o = low.lastIndexOf(`<${el}`, i); if (o >= 0) { const e = low.indexOf(`</${el}`, o); if (e < 0 || e >= i) return false; } }
  return true;
};
/** Where a page renders a value as text: as it is, or escaped for HTML. An attribute, a script or a comment that carries it is not the page showing it. */
const shownAt = (body: string, value: string): { at: number; as: string }[] => {
  const out: { at: number; as: string }[] = [];
  if (value) for (const w of written(value)) for (let i = body.indexOf(w); i >= 0; i = body.indexOf(w, i + w.length)) if (inText(body, i)) out.push({ at: i, as: w });
  return out;
};
export const shows = (body: string, value: string): boolean => shownAt(body, value).length > 0;

export function crossWriteOracle(input: {
  method: "DELETE" | "PUT" | "PATCH" | "POST";
  field?: string;
  value?: unknown;
  before: Observed;
  afterAnon: Observed;
  attacker: Observed;
  after: Observed;
  /** A unique value the owner's create carried: an application that answers 200 with its shell page for an object that is gone no longer returns it. */
  unique?: string;
}): { verdict: "written" | "anon-written" | "lead" | "denied"; reason: string } {
  const { method, field, before, afterAnon, attacker, after } = input;
  if (!ok2xx(before.status)) return { verdict: "lead", reason: `the owner cannot read its own new object (HTTP ${before.status}): nothing to compare` };
  if (method === "DELETE") {
    if (gone(afterAnon.status)) return { verdict: "anon-written", reason: "a DELETE with no credentials removed the owner's object (its read now answers " + afterAnon.status + ")" };
    if (!ok2xx(afterAnon.status)) return { verdict: "lead", reason: `the owner's read failed after the anonymous control (HTTP ${afterAnon.status}): inconclusive` };
    if (gone(after.status) && ok2xx(attacker.status)) return { verdict: "written", reason: `the object the owner had just created and could read was deleted by the attacker's DELETE (HTTP ${attacker.status}); the owner now gets ${after.status}, while an anonymous DELETE had left it in place` };
    if (gone(after.status)) return { verdict: "lead", reason: `the object is gone but the attacker's DELETE answered HTTP ${attacker.status}: review by hand` };
    // No 404 for a missing object (a single-page application answers 200 with its shell): the object is gone when
    // the unique value its owner wrote, still served after the anonymous attempt, is no longer in the owner's read.
    const u = input.unique;
    if (u && ok2xx(attacker.status) && ok2xx(after.status) && before.body.includes(u) && afterAnon.body.includes(u) && !after.body.includes(u)) return { verdict: "written", reason: `the object the owner had just created was deleted by the attacker's DELETE (HTTP ${attacker.status}); the owner's read (HTTP ${after.status}) no longer returns what it had written, while an anonymous DELETE had left it in place` };
    return { verdict: "denied", reason: `the owner still reads its object (HTTP ${after.status}) after the attacker's DELETE (HTTP ${attacker.status})` };
  }
  if (!field) return { verdict: "lead", reason: "a PUT, PATCH or POST needs detail.field: the value the write sets" };
  const want = canonical(input.value);
  const v0 = fieldValue(before.body, field);
  if (v0 === undefined) return { verdict: "lead", reason: `"${field}" is not in the owner's read: cannot see a change` };
  if (v0 === want) return { verdict: "lead", reason: `"${field}" is already ${want}: pick a value that differs` };
  const vAnon = fieldValue(afterAnon.body, field);
  if (ok2xx(afterAnon.status) && vAnon === want) return { verdict: "anon-written", reason: `a ${method} with no credentials set "${field}" of the owner's object to ${want}` };
  if (!ok2xx(afterAnon.status) || vAnon !== v0) return { verdict: "lead", reason: `the owner's read changed or failed after the anonymous control (HTTP ${afterAnon.status}): inconclusive` };
  if (!ok2xx(after.status)) return { verdict: "lead", reason: `the owner's read failed after the attacker's write (HTTP ${after.status}): inconclusive` };
  const v1 = fieldValue(after.body, field);
  if (v1 === want) return { verdict: "written", reason: `"${field}" of the object the owner had just created was ${v0}; the attacker's ${method} set it to ${want} and the owner's own re-read confirms it, while an anonymous ${method} had left it at ${v0}` };
  // A control the owner's page leaves empty (a form that asks for a new value without showing the current one): the
  // value is then looked for in the owner's read itself, where the page shows it. The owner's read is a request of
  // the owner's that does not carry the value: what it shows was stored where the owner reads.
  const shown = typeof input.value === "string" && input.value.length >= 8 ? input.value : undefined;
  if (shown && v0 === canonical("") && v1 === v0 && !shows(before.body, shown) && !shows(afterAnon.body, shown) && shows(after.body, shown)) return { verdict: "written", reason: `the owner's read leaves the control "${field}" empty and did not carry "${shown.slice(0, 80)}"; after the attacker's ${method} the owner's own re-read carries it, where an anonymous ${method} had left the read without it` };
  return { verdict: "denied", reason: `"${field}" is still ${v1 ?? "(absent)"} for the owner after the attacker's ${method}` };
}

/**
 * What stood, in the owner's read before the write, where the value written now shows: found by the text around it,
 * which must be at one place only in the read of before and must not cross a tag. The text is returned as a browser
 * shows it (HTML entities decoded), since it is what goes back in a form. Undefined when it cannot be told: the
 * caller then leaves the value as written and says so.
 */
export function stoodAt(before: string, after: string, value: string): string | undefined {
  if (!value) return undefined;
  const olds = new Set<string>();
  for (const { at: i, as: w } of shownAt(after, value)) {
    const pre = after.slice(Math.max(0, i - 24), i), post = after.slice(i + w.length, i + w.length + 12);
    if (pre.length < 6 || post.length < 1) continue;
    const s = before.indexOf(pre);
    if (s < 0 || before.indexOf(pre, s + 1) >= 0) continue;
    const from = s + pre.length, e = before.indexOf(post, from);
    if (e < 0 || e - from > 300) continue;
    const old = before.slice(from, e);
    if (/[<>]/.test(old)) continue;
    olds.add(unescHtml(old));
  }
  return olds.size === 1 ? [...olds][0] : undefined;
}
