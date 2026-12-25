// Forged session cookie oracle for the exploration layer (explore.session-forge).
//
// A session cookie that carries the account's name where the client can read it (plain, URL-encoded, base64) and
// that the server follows without a signature lets any account write another's name in its own cookie. The proof
// swaps the name and reads a page: it must then be the other account's page, while the same cookie with a name
// that cannot exist is not. Everything here is pure; the validator sends the reads.

export interface ForgedCookie { header: string; cookie: string; coding: string }

const printable = (s: string): boolean => s.length > 0 && !/[\u0000-\u0008\u000b\u000c\u000e-\u001f\ufffd]/.test(s);
const esc = (s: string): string => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

/** The texts a cookie value carries, by each coding that writes the text back to the very same value. Pure. */
export function readings(value: string): { coding: string; text: string; write: (t: string) => string }[] {
  const out: { coding: string; text: string; write: (t: string) => string }[] = [];
  const layer = (v: string, name: string, wrap: (s: string) => string) => {
    out.push({ coding: name || "plain", text: v, write: wrap });
    for (const [kind, alphabet] of [["base64", /^[A-Za-z0-9+/]+={0,2}$/], ["base64url", /^[A-Za-z0-9_-]+={0,2}$/]] as const) {
      if (v.length < 8 || !alphabet.test(v)) continue;
      const text = Buffer.from(v, kind).toString("utf8"), raw = (t: string) => Buffer.from(t, "utf8").toString(kind);
      // The padding is kept as the value has it: whole, stripped, or added.
      const shape = [(b: string) => b, (b: string) => b.replace(/=+$/, ""), (b: string) => b.padEnd(Math.ceil(b.length / 4) * 4, "=")].find((f) => f(raw(text)) === v);
      // Only a value this coding writes back unchanged is read as such: a random identifier is not text.
      if (!printable(text) || !shape) continue;
      out.push({ coding: name ? `${name}, ${kind}` : kind, text, write: (t) => wrap(shape(raw(t))) });
      break;
    }
  };
  layer(value, "", (s) => s);
  if (value.includes("%")) {
    let dec: string | undefined;
    try { dec = decodeURIComponent(value); } catch { dec = undefined; }
    if (dec !== undefined && dec !== value && encodeURIComponent(dec) === value) layer(dec, "URL-encoded", encodeURIComponent);
  }
  return out;
}

/** `text` with `to` in place of every `from` that stands as a whole word (not inside a longer name or number). Pure. */
export function swapName(text: string, from: string, to: string): string {
  return from ? text.replace(new RegExp(`(?<![A-Za-z0-9_])${esc(from)}(?![A-Za-z0-9_])`, "g"), () => to) : text;
}

/**
 * The Cookie header `header` with `to` written in place of `from` in the first cookie that carries `from` readable.
 * Only that cookie changes: every other one, a server-side session identifier included, is sent as it was. Null
 * when no cookie carries the name. Pure.
 */
export function forgeCookie(header: string, from: string, to: string): ForgedCookie | null {
  const pairs = header.split(";").map((c) => c.trim()).filter(Boolean).map((c) => { const i = c.indexOf("="); return i > 0 ? [c.slice(0, i), c.slice(i + 1)] as const : [c, ""] as const; });
  for (const [name, value] of pairs) {
    for (const r of readings(value)) {
      const swapped = swapName(r.text, from, to);
      if (swapped === r.text) continue;
      return { header: pairs.map(([n, v]) => `${n}=${n === name ? r.write(swapped) : v}`).join("; "), cookie: name, coding: r.coding };
    }
  }
  return null;
}

export interface ForgeReads {
  /** The page read with the attacker's own cookie, the victim's own (twice), no cookie at all. */
  attacker: string; victim: string; victimAgain: string; visitor: string;
  /** The attacker's cookie with the victim's name, and with a name that cannot exist. */
  forged: string; nobody: string;
  /** The victim's marker, when one is declared, and the text written into the forged cookie. */
  marker?: string; written: string;
}

/** Whether the forged cookie was served the victim's page. Pure. */
export function forgeOracle(r: ForgeReads): { verdict: "proven" | "refuted" | "lead"; reason: string } {
  if (r.attacker === r.victim) return { verdict: "lead", reason: "the page is the same for both accounts: it does not tell whose session reads it; give a page that shows the signed-in account's own data" };
  if (r.visitor === r.victim) return { verdict: "lead", reason: "a visitor with no cookie gets the victim's page: the page needs no session, so a forged one shows nothing" };
  if (r.forged === r.attacker) return { verdict: "refuted", reason: "the cookie with the other account's name is still served the attacker's own page: the server does not follow the name in the cookie" };
  if (r.nobody === r.victim) return { verdict: "lead", reason: "a cookie with a name that cannot exist is served the victim's page too: the page does not depend on the name" };
  // The whole page, when the victim's own page is the same twice.
  if (r.victim === r.victimAgain && r.forged === r.victim) return { verdict: "proven", reason: "the attacker's cookie with the victim's name in place of its own is served the victim's page, byte for byte, while its own page, a visitor's and the same cookie with a name that cannot exist are all different" };
  // Or the victim's marker, when it is not what was written into the cookie (a page may simply print the name).
  const m = r.marker;
  if (m && !r.written.includes(m) && r.victim.includes(m) && r.forged.includes(m) && !r.attacker.includes(m) && !r.visitor.includes(m) && !r.nobody.includes(m)) {
    return { verdict: "proven", reason: "the attacker's cookie with the victim's name in place of its own is served a page that carries the victim's marker, which the attacker's own page, a visitor's and the same cookie with a name that cannot exist do not" };
  }
  return { verdict: "refuted", reason: "the cookie with the other account's name is served neither the victim's page nor its marker: the name in the cookie is not what the server trusts, or the cookie is signed" };
}
