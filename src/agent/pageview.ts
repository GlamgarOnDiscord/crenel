// What the exploration shows the model of an HTML page too long to be shown whole.
//
// A server-rendered page opens with its chrome: head, navigation, menu. The first kilobytes of every page of a
// site are then the same, and the part that matters (the form, the result, the message) comes after them. Showing
// the model the start of the page shows it nothing. This view keeps, in order:
//   - where the values the request sent came back, raw, so their encoding is seen
//   - the forms: method, action, and every field with its name, type and value
//   - the inline scripts, comments and links no page shown before carried
//   - the text no page shown before carried, then how much was left out as already seen
// "Seen" is a set the caller keeps for the run: a line of text counts once, on the first page that shows it.
// Mechanism only: no name of a field, a route or a framework is looked for. Pure.

const ENT: Record<string, string> = { amp: "&", lt: "<", gt: ">", quot: '"', apos: "'", nbsp: " " };
const decode = (s: string): string => s.replace(/&(#x?[0-9a-f]+|[a-z]+);/gi, (m, e: string) => (e[0] === "#" ? String.fromCodePoint(Math.min(0x10ffff, parseInt(e.slice(e[1] === "x" || e[1] === "X" ? 2 : 1), e[1] === "x" || e[1] === "X" ? 16 : 10) || 0x20)) : ENT[e.toLowerCase()] ?? m));
const one = (s: string, n: number): string => { const t = s.replace(/\s+/g, " ").trim(); return t.length > n ? `${t.slice(0, n)}…` : t; };
const attr = (tag: string, name: string): string | undefined => { const m = new RegExp(`\\s${name}\\s*=\\s*(?:"([^"]*)"|'([^']*)'|([^\\s>]+))`, "i").exec(tag); return m ? decode(m[1] ?? m[2] ?? m[3] ?? "") : undefined; };

/** Whether a body reads as an HTML page. */
export const looksHtml = (body: string, contentType?: string | null): boolean => /html/i.test(contentType ?? "") || /^\s*(?:<!doctype html|<html[\s>])/i.test(body.slice(0, 300));

export interface Field { name: string; type: string; value?: string; options?: string[] }
export interface Form { method: string; action: string; fields: Field[] }

const fieldsOf = (html: string): Field[] => {
  const out: Field[] = [];
  // An input or a button has no content to read; a select or a textarea is read up to its closing tag.
  for (const m of html.matchAll(/<(input|button)\b([^>]*)>|<(select|textarea)\b([^>]*)>([\s\S]*?)<\/\3\s*>/gi)) {
    const tag = (m[1] ?? m[3])!.toLowerCase(), a = ` ${m[2] ?? m[4] ?? ""}`, name = attr(a, "name");
    if (!name) continue;
    if (tag === "select") out.push({ name, type: "select", options: [...(m[5] ?? "").matchAll(/<option\b([^>]*)>([^<]*)/gi)].slice(0, 6).map((o) => one(attr(` ${o[1] ?? ""}`, "value") ?? decode(o[2] ?? ""), 30)) });
    else if (tag === "textarea") out.push({ name, type: "textarea", value: one(decode(m[5] ?? ""), 60) || undefined });
    else out.push({ name, type: (attr(a, "type") ?? (tag === "button" ? "submit" : "text")).toLowerCase(), value: attr(a, "value") === undefined ? undefined : one(attr(a, "value")!, 60) });
  }
  return out;
};

/** The forms of a page, and the named fields that stand outside any form (a script sends those). Pure. */
export function formsOf(html: string): Form[] {
  const forms: Form[] = [];
  let rest = html;
  for (const m of html.matchAll(/<form\b([^>]*)>([\s\S]*?)(?:<\/form>|(?=<form\b)|$)/gi)) {
    const a = ` ${m[1] ?? ""}`;
    forms.push({ method: (attr(a, "method") ?? "GET").toUpperCase(), action: attr(a, "action") ?? "", fields: fieldsOf(m[2] ?? "") });
    rest = rest.replace(m[0], "");
  }
  const loose = fieldsOf(rest);
  if (loose.length) forms.push({ method: "", action: "", fields: loose });
  return forms;
}

const showField = (f: Field): string => `${f.name}${f.type === "text" ? "" : ` (${f.type})`}${f.value ? `="${f.value}"` : ""}${f.options?.length ? ` [${f.options.join(" | ")}]` : ""}`;

/**
 * The view of `html`, or null when the page fits in `max` characters or is not HTML. `seen` is read, then filled
 * with what this view shows and nothing else: a line left out for want of room is still new on the next page.
 * `sent` are the values the request carried. Each part has its own room, so a long menu cannot push the form out.
 */
export function pageView(html: string, opts: { seen: Set<string>; sent?: string[]; max: number; contentType?: string | null }): string | null {
  if (html.length <= opts.max || !looksHtml(html, opts.contentType)) return null;
  const { seen } = opts, parts: string[] = [];
  /** The items of `all` no page showed yet, as many as fit in `room` characters; those are marked seen. */
  const take = (kind: string, all: string[], room: number, sep = "\n"): { shown: string[]; more: number; old: number } => {
    const uniq = [...new Set(all.filter(Boolean))], news = uniq.filter((x) => !seen.has(`${kind}:${x}`)), shown: string[] = [];
    for (let used = 0; shown.length < news.length && used + news[shown.length]!.length <= room; used += news[shown.length - 1]!.length + sep.length) shown.push(news[shown.length]!);
    if (!shown.length && news.length) shown.push(`${news[0]!.slice(0, room)}…`);
    for (const x of news.slice(0, shown.length)) seen.add(`${kind}:${x}`);
    return { shown, more: news.length - shown.length, old: uniq.length - news.length };
  };
  // Where the request's own values came back, as the server wrote them.
  const echoes: string[] = [];
  for (const v of [...new Set(opts.sent ?? [])].filter((x) => x.length >= 4).slice(0, 6)) {
    let at = html.indexOf(v), n = 0;
    for (; at >= 0 && n < 2 && echoes.length < 5; at = html.indexOf(v, at + v.length), n++) echoes.push(`…${html.slice(Math.max(0, at - 70), at + v.length + 70).replace(/\s+/g, " ")}…`);
  }
  if (echoes.length) parts.push(`Tes valeurs dans la réponse (brut):\n${echoes.join("\n")}`);
  const forms = formsOf(html).slice(0, 8).map((f) => (f.method ? `${f.method} ${f.action || "(même adresse)"}: ` : "champs hors formulaire: ") + (f.fields.slice(0, 20).map(showField).join(", ") || "aucun champ nommé"));
  if (forms.length) parts.push(`Formulaires:\n${forms.join("\n").slice(0, 1400)}`);
  const bare = html.replace(/<!--[\s\S]*?-->/g, "");
  const lines = bare.replace(/<(script|style)\b[\s\S]*?<\/\1>/gi, "\n").replace(/<[^>]+>/g, "\n").split("\n").map((l) => one(decode(l), 300)).filter((l) => l.length > 1);
  const text = take("t", lines, Math.min(1800, Math.max(1000, opts.max - parts.join("\n").length)));
  const left = [text.more ? `${text.more} ligne(s) nouvelle(s) non montrée(s) faute de place` : "", text.old ? `${text.old} déjà montrée(s) sur une page précédente` : ""].filter(Boolean).join(", ");
  parts.push(`${text.shown.length ? `Texte nouveau:\n${text.shown.join("\n")}` : "Aucun texte nouveau sur cette page."}${left ? `\n(${left})` : ""}`);
  const scripts = take("s", [...bare.matchAll(/<script\b(?![^>]*\ssrc\s*=)[^>]*>([\s\S]*?)<\/script>/gi)].map((m) => one(m[1] ?? "", 400)).filter((x) => x.length > 20), 850);
  if (scripts.shown.length) parts.push(`Scripts en ligne nouveaux:\n${scripts.shown.join("\n")}`);
  const comments = take("c", [...html.matchAll(/<!--([\s\S]*?)-->/g)].map((m) => one(m[1] ?? "", 150)).filter((x) => x.length > 3), 450);
  if (comments.shown.length) parts.push(`Commentaires nouveaux:\n${comments.shown.join("\n")}`);
  const links = take("l", [...bare.matchAll(/<a\b[^>]*\shref\s*=\s*(?:"([^"#]*)|'([^'#]*))/gi)].map((m) => decode(m[1] ?? m[2] ?? "")).filter((x) => x && !/^(?:javascript|mailto|tel):/i.test(x)), 500, " ");
  if (links.shown.length) parts.push(`Liens nouveaux: ${links.shown.join(" ")}${links.more ? ` (et ${links.more} autres)` : ""}`);
  return parts.join("\n");
}

/**
 * The map entries of a page: its same-origin links and its forms, each resolved against the page's address. The
 * caller keeps them for the whole run, because the history of a run is shortened and a menu shown once is then
 * gone. The key names the place (a path, or a method and a path); the value is the line to show. Pure.
 */
export function pageMap(html: string, url: string): Map<string, string> {
  const out = new Map<string, string>();
  let base: URL;
  try { base = new URL(url); } catch { return out; }
  const at = (ref: string): URL | null => { try { const u = new URL(ref || base.href, base); return u.origin === base.origin ? u : null; } catch { return null; } };
  for (const f of formsOf(html)) {
    const u = f.method ? at(f.action) : base;
    if (!u || !f.fields.length) continue;
    const key = `${f.method || "SCRIPT"} ${u.pathname}`;
    out.set(key, `${f.method || "(champs envoyés par script)"} ${u.pathname}${u.search}: ${one(f.fields.slice(0, 12).map(showField).join(", "), 220)}`);
  }
  for (const m of html.replace(/<!--[\s\S]*?-->/g, "").matchAll(/<a\b[^>]*\shref\s*=\s*(?:"([^"#]*)|'([^'#]*))/gi)) {
    const ref = decode(m[1] ?? m[2] ?? "");
    if (!ref || /^(?:javascript|mailto|tel|data):/i.test(ref)) continue;
    const u = at(ref);
    if (u && !out.has(u.pathname)) out.set(u.pathname, one(`${u.pathname}${u.search}`, 160));
  }
  return out;
}

/** The values a request carried in its query and its body, for pageView's `sent`. Pure. */
export function sentValues(url: string, body: unknown): string[] {
  const out: string[] = [];
  try { for (const v of new URL(url).searchParams.values()) out.push(v); } catch { /* not a URL */ }
  const walk = (x: unknown): void => { if (typeof x === "string") out.push(x); else if (Array.isArray(x)) x.forEach(walk); else if (x && typeof x === "object") Object.values(x).forEach(walk); };
  if (typeof body === "string") { try { walk(JSON.parse(body)); } catch { for (const v of new URLSearchParams(body).values()) out.push(v); } } else walk(body);
  return out;
}
