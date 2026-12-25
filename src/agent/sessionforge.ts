// Forged session cookie oracle for the exploration layer (explore.session-forge).
//
// A session cookie that carries the account's name where the client can read it (plain, URL-encoded, base64, or
// base64 in one field of a value of several) and that the server follows without a signature lets any account
// write another's name in its own cookie. The proof
// swaps the name and reads a page: it must then be the other account's page, while the same cookie with a name
// that cannot exist is not. Everything here is pure; the validator sends the reads.

export interface ForgedCookie { header: string; cookie: string; coding: string; index: number }

const printable = (s: string): boolean => s.length > 0 && !/[\u0000-\u0008\u000b\u000c\u000e-\u001f\ufffd]/.test(s);
const esc = (s: string): string => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

const BASE64 = [["base64", /^[A-Za-z0-9+/]+={0,2}$/], ["base64url", /^[A-Za-z0-9_-]+={0,2}$/]] as const;
// What separates the fields of a value that holds several (a name, an identifier, a role).
const FIELD_SEPARATORS = ["&", "|", ":", ".", ","];

/** The text `v` is the base64 of, by each alphabet that writes that text back to the very same `v` (a random identifier is not text), with how to write another. Pure. */
function decoded(v: string): { kind: string; text: string; write: (t: string) => string }[] {
  const out: { kind: string; text: string; write: (t: string) => string }[] = [];
  for (const [kind, alphabet] of BASE64) {
    if (v.length < 2 || !alphabet.test(v)) continue;
    const text = Buffer.from(v, kind).toString("utf8"), raw = (t: string) => Buffer.from(t, "utf8").toString(kind);
    // The padding is kept as the value has it: whole, stripped, or added.
    const shape = [(b: string) => b, (b: string) => b.replace(/=+$/, ""), (b: string) => b.padEnd(Math.ceil(b.length / 4) * 4, "=")].find((f) => f(raw(text)) === v);
    if (printable(text) && shape) out.push({ kind, text, write: (t) => shape(raw(t)) });
  }
  return out;
}

/**
 * The texts a cookie value carries, by each coding that reads it: as it is, as base64 or base64url when that coding
 * writes the text back to the very same value, each field of a value of several that is base64 on its own (the
 * other fields are written back as they were), and the same again under URL encoding. A value both base64
 * alphabets read is given in both: they write a new text differently. Pure.
 */
export function readings(value: string): { coding: string; text: string; write: (t: string) => string }[] {
  const out: { coding: string; text: string; write: (t: string) => string }[] = [];
  const layer = (v: string, name: string, wrap: (s: string) => string) => {
    const say = (what: string) => (name ? `${name}, ${what}` : what);
    out.push({ coding: name || "plain", text: v, write: wrap });
    for (const d of decoded(v)) out.push({ coding: say(d.kind), text: d.text, write: (t) => wrap(d.write(t)) });
    for (const sep of FIELD_SEPARATORS) {
      const fields = v.split(sep);
      if (fields.length < 2 || fields.length > 8) continue;
      fields.forEach((field, i) => { for (const d of decoded(field)) out.push({ coding: say(`field ${i + 1} of ${fields.length} split on "${sep}", ${d.kind}`), text: d.text, write: (t) => wrap(fields.map((f, k) => (k === i ? d.write(t) : f)).join(sep)) }); });
    }
  };
  layer(value, "", (s) => s);
  if (value.includes("%")) {
    let dec: string | undefined;
    try { dec = decodeURIComponent(value); } catch { dec = undefined; }
    // Whatever the case of its escapes: the new value is written in an encoding of its own, as valid as the first.
    if (dec !== undefined && dec !== value) layer(dec, "URL-encoded", encodeURIComponent);
  }
  return out;
}

/** `text` with `to` in place of every `from` that stands as a whole word (not inside a longer name or number). Pure. */
export function swapName(text: string, from: string, to: string): string {
  return from ? text.replace(new RegExp(`(?<![A-Za-z0-9_])${esc(from)}(?![A-Za-z0-9_])`, "g"), () => to) : text;
}

/**
 * Every way to write `to` in place of `from` in the Cookie header `header`: one cookie at a time, by each coding
 * that shows `from` in it. Only that one cookie changes (by its place, should two share a name): every other one, a
 * server-side session identifier included, is sent as it was. A value sent in double quotes is read without them
 * and written back with them. Two ways that give the same header are one. Pure.
 */
export function forgeCookies(header: string, from: string, to: string): ForgedCookie[] {
  const pairs = header.split(";").map((c) => c.trim()).filter(Boolean).map((c) => { const i = c.indexOf("="); return i > 0 ? [c.slice(0, i), c.slice(i + 1)] as const : [c, ""] as const; });
  const out: ForgedCookie[] = [];
  pairs.forEach(([name, value], index) => {
    const quoted = value.length >= 2 && value.startsWith('"') && value.endsWith('"'), bare = quoted ? value.slice(1, -1) : value;
    for (const r of readings(bare)) {
      const swapped = swapName(r.text, from, to);
      if (swapped === r.text) continue;
      const written = quoted ? `"${r.write(swapped)}"` : r.write(swapped);
      const forged = pairs.map(([n, v], k) => `${n}=${k === index ? written : v}`).join("; ");
      if (!out.some((o) => o.header === forged)) out.push({ header: forged, cookie: name, coding: r.coding, index });
    }
  });
  return out;
}
/**
 * The cookies two accounts hold under one name whose value is a small number for each, and not the same number:
 * what an application that numbers its accounts hands each of them. A random identifier is not a small number, and
 * a cookie the two hold alike (a preference) names nobody. Pure.
 */
export function counterCookies(mine: string, theirs: string): { name: string; from: string; to: string }[] {
  // Every cookie of a jar, namesakes included (a browser may hold two), each read without the quotes it may be sent in.
  const jar = (h: string) => h.split(";").map((c) => c.trim()).filter(Boolean).map((c) => { const i = c.indexOf("="), v = i > 0 ? c.slice(i + 1) : ""; return [i > 0 ? c.slice(0, i) : c, v.length >= 2 && v.startsWith('"') && v.endsWith('"') ? v.slice(1, -1) : v] as const; });
  const small = (v: string) => /^\d{1,10}$/.test(v);
  const out: { name: string; from: string; to: string }[] = [], seen = new Set<string>();
  const their = jar(theirs).filter(([, v]) => small(v));
  for (const [name, from] of jar(mine)) if (small(from)) for (const [other, to] of their) {
    const key = `${name}=${from}>${to}`;
    if (other === name && from !== to && !seen.has(key)) { seen.add(key); out.push({ name, from, to }); }
  }
  return out;
}
/**
 * The same ways, one per place (a cookie, a field of it, a layer of encoding) before a second way to write the same
 * place: a caller that tries only the first few then covers every place before a second alphabet or a second name
 * of one. `ways` are in the order found, and keep it within a turn. Pure.
 */
export function byPlace<T extends { forged: ForgedCookie }>(ways: T[]): T[] {
  const place = (f: ForgedCookie) => `${f.index} ${f.coding.replace(/base64url$/, "base64")}`;
  const turn = ways.map((w, i) => ways.slice(0, i).filter((o) => place(o.forged) === place(w.forged)).length);
  return ways.map((w, i) => ({ w, i })).sort((x, y) => turn[x.i]! - turn[y.i]! || x.i - y.i).map((x) => x.w);
}
/** The first of them, or null when no cookie carries the name. Pure. */
export const forgeCookie = (header: string, from: string, to: string): ForgedCookie | null => forgeCookies(header, from, to)[0] ?? null;

export interface ForgeReads {
  /** The page read with the attacker's own cookie, the victim's own (twice), no cookie at all. */
  attacker: string; victim: string; victimAgain: string; visitor: string;
  /** The attacker's cookie with the victim's name, and with a name that cannot exist. */
  forged: string; nobody: string;
  /** The victim's marker, when one is declared; the name written into the forged cookie, and the one it replaced. */
  marker?: string; written: string; replaced: string;
}

/** Whether the forged cookie was served the victim's page. Pure. */
export function forgeOracle(r: ForgeReads): { verdict: "proven" | "refuted" | "lead"; reason: string } {
  if (r.attacker === r.victim) return { verdict: "lead", reason: "the page is the same for both accounts: it does not tell whose session reads it; give a page that shows the signed-in account's own data" };
  if (r.visitor === r.victim) return { verdict: "lead", reason: "a visitor with no cookie gets the victim's page: the page needs no session, so a forged one shows nothing" };
  if (r.forged === r.attacker) return { verdict: "refuted", reason: "the cookie with the other account's name is still served the attacker's own page: the server does not follow the name in the cookie" };
  if (r.nobody === r.victim) return { verdict: "lead", reason: "a cookie with a name that cannot exist is served the victim's page too: the page does not depend on the name" };
  // Or the victim's marker, when it is not what was written into the cookie (a page may simply print the name).
  const m = r.marker;
  if (m && !r.written.includes(m) && r.victim.includes(m) && r.forged.includes(m) && !r.attacker.includes(m) && !r.visitor.includes(m) && !r.nobody.includes(m)) {
    return { verdict: "proven", reason: "the attacker's cookie with the victim's name in place of its own is served a page that carries the victim's marker, which the attacker's own page, a visitor's and the same cookie with a name that cannot exist do not" };
  }
  // The whole page, when the victim's own page is the same twice, and only if the two accounts' pages differ by
  // more than the names: a page that prints the name the cookie gives, over nothing of the account's own, would
  // match the victim's too.
  const nameOnly = r.victim.split(r.written).join("\u0000") === r.attacker.split(r.replaced).join("\u0000");
  if (r.victim === r.victimAgain && r.forged === r.victim && nameOnly) return { verdict: "lead", reason: "the rewritten cookie is served the victim's page, but the two accounts' pages differ only by the name the cookie carries: a page that prints that name would look the same. Give a page that shows the account's own data, or declare the victim's marker" };
  if (r.victim === r.victimAgain && r.forged === r.victim) return { verdict: "proven", reason: "the attacker's cookie with the victim's name in place of its own is served the victim's page, byte for byte, while its own page, a visitor's and the same cookie with a name that cannot exist are all different" };
  return { verdict: "refuted", reason: "the cookie with the other account's name is served neither the victim's page nor its marker: the name in the cookie is not what the server trusts, or the cookie is signed" };
}
