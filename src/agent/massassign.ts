// Mass-assignment oracle for the exploration layer (explore.mass-assignment).
//
// OWASP API6: an update endpoint binds the whole request body onto the object,
// so a field the client was never meant to set (role, isAdmin, credits, plan,
// verified…) is accepted and persisted. The exploration model names the field
// and the value; this validator proves the MECHANISM with a differential and a
// control, never a signature:
//
//   baseline  : read the object as the actor            -> field = v0
//   control   : update WITHOUT the field, re-read        -> field still v0 (the
//               field is not moved by an unrelated write)
//   injected  : update WITH field = value, re-read       -> field = value
//
// Proven iff the field took exactly the injected value, that value differs from
// the baseline, and the control update left it unchanged (so the change is
// caused by our injection, not a coincidence or an echo). Whether the field is
// one the client should control is the model's reading; what is proven is that
// the API accepted and persisted it. The object is the actor's own, so no other
// tenant is touched; the writes mutate state, so this needs active mode.

export interface Observed { status: number; body: string }
const ok2xx = (s: number) => s >= 200 && s < 300;

/** Find a JSON key at any depth and return its scalar value as a canonical
 * string ("true", "42", "admin"), or undefined when absent or non-scalar.
 * First occurrence in a depth-first walk wins. Pure. */
export function fieldValue(body: string, field: string): string | undefined {
  const v = fieldRaw(body, field);
  return v === undefined ? undefined : String(v);
}

/** The scalar itself (typed: true stays a boolean), for restoring it. Pure. */
export function fieldRaw(body: string, field: string): string | number | boolean | null | undefined {
  let root: unknown;
  // A page: the form control of that name when there is one (two that disagree give nothing, and no label is read
  // in their place), else the value printed after the field's name as a label.
  try { root = JSON.parse(body); } catch { const controls = formControls(body, field); return controls.length ? (controls.every((v) => v === controls[0]) ? controls[0] : undefined) : labelledValue(body, field); }
  // A dotted name ("user.admin") is a path from the root; an answer that wraps or unwraps differently is searched for its last part.
  if (field.includes(".")) {
    let at: unknown = root;
    for (const part of field.split(".")) at = at && typeof at === "object" && !Array.isArray(at) ? (at as Record<string, unknown>)[part] : undefined;
    if (at === null || typeof at === "string" || typeof at === "number" || typeof at === "boolean") return at;
    field = field.slice(field.lastIndexOf(".") + 1);
  }
  const seen = new Set<unknown>();
  const walk = (node: unknown): string | number | boolean | null | undefined => {
    if (node === null || typeof node !== "object") return undefined;
    if (seen.has(node)) return undefined;
    seen.add(node);
    if (!Array.isArray(node)) {
      const obj = node as Record<string, unknown>;
      if (Object.prototype.hasOwnProperty.call(obj, field)) {
        const v = obj[field];
        if (v === null || typeof v === "string" || typeof v === "number" || typeof v === "boolean") return v;
      }
      for (const k of Object.keys(obj)) { const r = walk(obj[k]); if (r !== undefined) return r; }
    } else {
      for (const el of node) { const r = walk(el); if (r !== undefined) return r; }
    }
    return undefined;
  };
  return walk(root);
}

export const unescapeHtml = (t: string) => t.replace(/&(?:#(\d+)|#x([0-9a-f]+)|(amp|lt|gt|quot|apos));/gi, (m: string, d: string | undefined, h: string | undefined, n: string | undefined) => d || h ? ((c) => (c <= 0x10ffff ? String.fromCodePoint(c) : m))(d ? Number(d) : parseInt(h!, 16)) : ({ amp: "&", lt: "<", gt: ">", quot: '"', apos: "'" } as Record<string, string>)[n!.toLowerCase()]!);

/** What to write to put a field back: a value read from a page is text, and a route that was just given a number or a
 * boolean is given the same kind again when the text reads as one. A value read from JSON keeps its own type. Pure. */
export function typedLike(read: string | number | boolean | null, written: unknown): string | number | boolean | null {
  if (typeof read !== "string") return read;
  if (typeof written === "number" && read.trim() !== "" && Number.isFinite(Number(read))) return Number(read);
  if (typeof written === "boolean" && /^(?:true|false)$/i.test(read.trim())) return read.trim().toLowerCase() === "true";
  return read;
}

/** A page that shows an object as text prints a value after its label: "Email : ana@example.test" in one run of text,
 * or the run that follows the one holding the label ("<b>Email:</b> ana@example.test", a table's row, a definition
 * list). The label is `field`, whatever its case. Undefined when the page is not HTML, when no label reads so, or
 * when two are followed by different values (which one is the object's cannot be told). Pure. */
export function labelledValue(html: string, field: string): string | undefined {
  if (!/<[a-z!/]/i.test(html) || !field) return undefined;
  const runs = html.replace(/<(script|style)\b[\s\S]*?<\/\1\s*>/gi, "<x>").replace(/<!--[\s\S]*?-->/g, "<x>").split(/<[^>]*>|\r?\n/).map((t) => unescapeHtml(t.replace(/&nbsp;/gi, " ")).trim()).filter(Boolean);
  const name = field.toLowerCase(), found: string[] = [];
  for (const [i, run] of runs.entries()) {
    const sep = run.search(/[:=]/), label = (sep < 0 ? run : run.slice(0, sep)).trim().toLowerCase();
    if (label !== name) continue;
    // The value is what follows the separator in the same run, else the next run; a separator that stands in a run of
    // its own ("<span>Email</span>: ana") is stepped over, and a run that ends on one is another label, not a value.
    let v: string | undefined = sep < 0 ? "" : run.slice(sep + 1).trim(), at = i + 1;
    if (!v && sep < 0 && /^[:=]/.test(runs[at] ?? "")) { v = runs[at]!.slice(1).trim(); at++; }
    if (!v) v = runs[at];
    if (v !== undefined && !/[:=]$/.test(v)) found.push(v);
  }
  return found.length && found.every((v) => v === found[0]) ? found[0] : undefined;
}

/** A server-rendered page shows an object to its owner as a form: the value of the control named `field` (an input's
 * value, a textarea's text, a select's chosen option). Undefined when no control has that name, or when two hold
 * different values (which one is the object's cannot be told). Pure. */
export function formField(html: string, field: string): string | undefined {
  const found = formControls(html, field);
  return found.length && found.every((v) => v === found[0]) ? found[0] : undefined;
}

/** The value of every control named `field` in the page, in order: none when the page has no such control. Pure. */
export function formControls(html: string, field: string): string[] {
  if (!html.includes("<")) return [];
  const attr = (tag: string, name: string): string | undefined => { const m = new RegExp(`\\s${name}\\s*=\\s*(?:"([^"]*)"|'([^']*)'|([^\\s"'>]+))`, "i").exec(tag); return m ? unescapeHtml(m[1] ?? m[2] ?? m[3] ?? "") : undefined; };
  const found: string[] = [];
  for (const m of html.matchAll(/<(input|textarea|select)\b[^>]*>/gi)) {
    const tag = m[0], kind = m[1]!.toLowerCase();
    if (attr(tag, "name") !== field) continue;
    if (kind === "input") {
      const type = (attr(tag, "type") ?? "text").toLowerCase();
      if ((type === "checkbox" || type === "radio") && !/\schecked\b/i.test(tag)) continue;
      if (type === "password" || type === "file" || type === "submit" || type === "button") continue;
      found.push(attr(tag, "value") ?? "");
    } else {
      const end = html.toLowerCase().indexOf(`</${kind}`, m.index! + tag.length);
      if (end < 0) continue;
      const inner = html.slice(m.index! + tag.length, end);
      if (kind === "textarea") found.push(unescapeHtml(inner.replace(/^\r?\n/, "")));
      // The chosen option, or the first one: a browser shows that one when none is marked.
      else { const o = /<option\b[^>]*\sselected\b[^>]*>([^<]*)/i.exec(inner) ?? /<option\b[^>]*>([^<]*)/i.exec(inner); if (o) found.push(attr(o[0].slice(0, o[0].indexOf(">") + 1), "value") ?? unescapeHtml(o[1]!.trim())); }
    }
  }
  return found;
}

/** Canonical string form of a value the model supplied (so "true"/true/1 compare
 * against what the server echoes back through fieldValue). */
export function canonical(value: unknown): string {
  if (value === null) return "null";
  return String(value);
}

export function massAssignOracle(input: {
  field: string;
  injected: unknown;
  baseline: Observed;
  control: Observed;
  injectedRead: Observed;
}): { verdict: "set" | "lead" | "denied"; reason: string } {
  const { field, baseline, control, injectedRead } = input;
  const injected = canonical(input.injected);
  if (!ok2xx(baseline.status)) return { verdict: "denied", reason: `cannot read the object as the actor (HTTP ${baseline.status})` };
  const v0 = fieldValue(baseline.body, field);
  if (v0 === undefined) return { verdict: "lead", reason: `field "${field}" is not in the actor's own read: cannot prove persistence, review by hand` };
  if (injected === v0) return { verdict: "lead", reason: `the injected value equals the current value of "${field}": pick a value that differs` };
  if (!ok2xx(control.status)) return { verdict: "lead", reason: `the re-read after the control update failed (HTTP ${control.status}): inconclusive` };
  const vC = fieldValue(control.body, field);
  if (vC !== v0) return { verdict: "lead", reason: `"${field}" changed (${v0} -> ${vC ?? "absent"}) on an update that did NOT include it: the field is not isolated, review by hand` };
  if (!ok2xx(injectedRead.status)) return { verdict: "lead", reason: `the re-read after the injected update failed (HTTP ${injectedRead.status}): inconclusive` };
  const vI = fieldValue(injectedRead.body, field);
  if (vI === undefined) return { verdict: "lead", reason: `"${field}" vanished from the read after the injected update: inconclusive` };
  if (vI === injected) return { verdict: "set", reason: `"${field}" was ${v0}, the request body set it to ${injected} and the actor's own re-read confirms ${vI}; the control update without the field left it at ${v0}` };
  return { verdict: "lead", reason: `"${field}" did not take the injected value (read back ${vI}, injected ${injected}): the field may be ignored or coerced, review by hand` };
}

/** Build a JSON or form body merging `base` with an optional extra field. Pure. */
/** Set a value in a JSON object by name; a dotted name ("user.admin") nests, keeping what is already there. */
export function setPath(obj: Record<string, unknown>, name: string, value: unknown): Record<string, unknown> {
  const parts = name.split(".").filter(Boolean);
  // A name that would reach the prototype chain is a plain key, never a path.
  if (parts.length < 2 || parts.some((x) => x === "__proto__" || x === "constructor" || x === "prototype")) { Object.defineProperty(obj, name, { value, enumerable: true, writable: true, configurable: true }); return obj; }
  let at = obj;
  for (const part of parts.slice(0, -1)) { const next = at[part]; at = (next && typeof next === "object" && !Array.isArray(next) ? next : (at[part] = {})) as Record<string, unknown>; }
  at[parts[parts.length - 1]!] = value;
  return obj;
}

/** A base body that already sets the field would write it in the control too: take it out, and say where it was (its dotted path). Pure. */
export function withoutField(base: Record<string, unknown>, field: string): { base: Record<string, unknown>; path?: string } {
  const leaf = field.slice(field.lastIndexOf(".") + 1);
  const copy = structuredClone(base);
  let found: string | undefined;
  const walk = (node: Record<string, unknown>, at: string, depth: number) => {
    for (const k of Object.keys(node)) {
      const v = node[k];
      if (k === leaf) { delete node[k]; found ??= at ? `${at}.${k}` : k; }
      else if (v && typeof v === "object" && !Array.isArray(v) && depth < 4) walk(v as Record<string, unknown>, at ? `${at}.${k}` : k, depth + 1);
    }
  };
  walk(copy, "", 0);
  return { base: copy, path: found };
}

export function buildBody(base: Record<string, unknown>, extra: Record<string, unknown> | null, as: "json" | "form"): { body: string; contentType: string } {
  // In JSON a dotted field name nests (APIs that wrap their bodies: {"user": {...}}); a form keeps it as the field's name.
  const merged = as === "form" ? (extra ? { ...base, ...extra } : { ...base }) : Object.entries(extra ?? {}).reduce((o, [k, v]) => setPath(o, k, v), structuredClone(base));
  if (as === "form") {
    const p = new URLSearchParams();
    for (const [k, v] of Object.entries(merged)) p.set(k, typeof v === "string" ? v : JSON.stringify(v));
    return { body: p.toString(), contentType: "application/x-www-form-urlencoded" };
  }
  return { body: JSON.stringify(merged), contentType: "application/json" };
}

/* Create-time mass assignment: the same field set on CREATION (a sign-up that
 * takes role:"admin"). Two objects are created, one without the field (control)
 * and one with it; each is read back by its new id. Proven iff the injected one
 * reads back exactly the injected value while the control reads back something
 * else (the server's default): the value came from the request body and was
 * stored. Pure. */

/** The new object's id in a create response: id at the root, or under one wrapper (data, result, user, …). */
export function createdId(body: string): string | undefined {
  let j: unknown;
  try { j = JSON.parse(body); } catch { return undefined; }
  const pick = (o: unknown) => { const v = o && typeof o === "object" && !Array.isArray(o) ? (o as Record<string, unknown>).id ?? (o as Record<string, unknown>)._id : undefined; return typeof v === "string" || typeof v === "number" ? String(v) : undefined; };
  const root = pick(j);
  if (root !== undefined) return root;
  if (j && typeof j === "object" && !Array.isArray(j)) for (const w of Object.values(j as Record<string, unknown>)) { const v = pick(w); if (v !== undefined) return v; }
  return undefined;
}

export function createAssignOracle(input: { field: string; injected: unknown; controlRead: Observed; injectedRead: Observed }): { verdict: "set" | "lead" | "denied"; reason: string } {
  const { field, controlRead, injectedRead } = input;
  const injected = canonical(input.injected);
  if (!ok2xx(controlRead.status) || !ok2xx(injectedRead.status)) return { verdict: "lead", reason: `a created object could not be read back (HTTP ${controlRead.status} / ${injectedRead.status}): inconclusive` };
  const v0 = fieldValue(controlRead.body, field), vI = fieldValue(injectedRead.body, field);
  if (vI === undefined) return { verdict: "lead", reason: `"${field}" is not in the created object's read: cannot prove it was stored` };
  if (v0 === injected) return { verdict: "lead", reason: `the object created WITHOUT "${field}" already has ${v0}: pick a value that differs from the default` };
  if (vI === injected) return { verdict: "set", reason: `an object created with "${field}": ${injected} reads back ${vI}, while one created without it reads back ${v0 ?? "(absent)"}: the server stored a field from the request body` };
  return { verdict: "denied", reason: `"${field}" was not taken from the body (read back ${vI}, injected ${injected})` };
}

/**
 * Does a field name read as a right, a role, an owner or a balance? A generic
 * vocabulary, used only to cap severity: an accepted write to an ordinary field
 * (a title, a note) is proven the same way but is not a flaw by itself.
 */
export function privilegeField(name: string): boolean {
  const last = name.split(".").filter(Boolean).pop() ?? name;
  const n = last.toLowerCase().replace(/[^a-z0-9]/g, "");
  return /^(is)?(admin|superuser|staff|root|moderator|owner)$/.test(n) || /(role|permission|privilege|scope|verified|approved|credit|balance|plan|tier|quota|tenant)/.test(n) || /^(owner|user|account|org|organization|tenant)(id)?$/.test(n);
}
