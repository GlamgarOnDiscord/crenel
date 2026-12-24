// What the exploration shows the model of an HTML page too long to be shown whole.
//
// A server-rendered page opens with its chrome: head, navigation, menu. The first kilobytes of every page of a
// site are then the same, and the part that matters (the form, the result, the message) comes after them. Showing
// the model the start of the page shows it nothing. This view keeps, in order, each part within its own room:
//   - where the values the request sent came back, raw, so their encoding is seen
//   - the forms a browser renders: method, action, and the named fields with their type and value
//   - the text no page shown before carried, then how much was left out
//   - the inline scripts, comments and links no page shown before carried
// "Seen" is a set the caller keeps for the run: a line counts once, on the first page that shows it, and only
// what a view really shows is marked. Whatever is left out is counted in the view, never dropped silently.
// Mechanism only: no name of a field, a route or a framework is looked for. Pure.

const ENT: Record<string, string> = { amp: "&", lt: "<", gt: ">", quot: '"', apos: "'", nbsp: " " };
const decode = (s: string): string => s.replace(/&(#x?[0-9a-f]+|[a-z]+);/gi, (m, e: string) => (e[0] === "#" ? String.fromCodePoint(Math.min(0x10ffff, parseInt(e.slice(e[1] === "x" || e[1] === "X" ? 2 : 1), e[1] === "x" || e[1] === "X" ? 16 : 10) || 0x20)) : ENT[e.toLowerCase()] ?? m));
const one = (s: string, n: number): string => { const t = s.replace(/\s+/g, " ").trim(); return t.length > n ? `${t.slice(0, n)}…` : t; };
const attr = (tag: string, name: string): string | undefined => { const m = new RegExp(`\\s${name}\\s*=\\s*(?:"([^"]*)"|'([^']*)'|([^\\s>]+))`, "i").exec(tag); return m ? decode(m[1] ?? m[2] ?? m[3] ?? "") : undefined; };
const uncommented = (html: string): string => html.replace(/<!--[\s\S]*?-->/g, "");
/** The markup a browser renders: comments, and what a script, a style sheet or a template holds, taken out. */
const rendered = (html: string): string => uncommented(html).replace(/<(script|style|template)\b[\s\S]*?<\/\1\s*>/gi, "\n");

/** The longest a view can be, whatever the page: the caller's cut must not be shorter, or it would cut what was marked seen. */
export const PAGE_VIEW_MAX = 6000;
const ROOM = { form: 500, forms: 1200, text: 1600, scripts: 700, comments: 300, links: 450, echoes: 4, echoValue: 120, echoAround: 50 };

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
    else out.push({ name, type: one(attr(a, "type") ?? (tag === "button" ? "submit" : "text"), 20).toLowerCase(), value: attr(a, "value") === undefined ? undefined : one(attr(a, "value")!, 60) });
  }
  return out;
};

/**
 * The forms a browser renders on a page, and the named fields that stand outside any form (a script sends
 * those). A form written in a comment, a script or a template is not one. Pure.
 */
export function formsOf(html: string): Form[] {
  const forms: Form[] = [], live = rendered(html);
  let rest = live;
  for (const m of live.matchAll(/<form\b([^>]*)>([\s\S]*?)(?:<\/form>|(?=<form\b)|$)/gi)) {
    const a = ` ${m[1] ?? ""}`;
    forms.push({ method: one(attr(a, "method") || "GET", 10).toUpperCase(), action: attr(a, "action") ?? "", fields: fieldsOf(m[2] ?? "") });
    rest = rest.replace(m[0], "");
  }
  const loose = fieldsOf(rest);
  if (loose.length) forms.push({ method: "", action: "", fields: loose });
  return forms;
}

/** The addresses the links of a rendered page point to, quoted or not, without their fragment. Pure. */
export function linksOf(html: string): string[] {
  return [...rendered(html).matchAll(/<a\b([^>]*)>/gi)].map((m) => (attr(` ${m[1] ?? ""}`, "href") ?? "").replace(/#.*$/, "").trim()).filter((x) => x && !/^(?:javascript|mailto|tel|data):/i.test(x));
}

const showField = (f: Field): string => `${one(f.name, 40)}${f.type === "text" ? "" : ` (${f.type})`}${f.value ? `="${f.value}"` : ""}${f.options?.length ? ` [${f.options.join(" | ")}]` : ""}`;
/** One form on one line within `room`: the fields that fit, then how many are left. */
const showForm = (f: Form, action: string, room: number): string => {
  const head = f.method ? `${f.method} ${one(action, 140) || "(même adresse)"}: ` : "champs hors formulaire: ";
  if (!f.fields.length) return `${head}aucun champ nommé`;
  const shown: string[] = [];
  for (let used = head.length, i = 0; i < f.fields.length; i++) {
    const x = showField(f.fields[i]!);
    if (shown.length && used + x.length + 2 > room) break;
    shown.push(x); used += x.length + 2;
  }
  const more = f.fields.length - shown.length;
  return `${head}${shown.join(", ")}${more ? ` (et ${more} autre(s) champ(s))` : ""}`;
};
/** The lines that fit in `room`, in order, and how many do not. */
const fit = (lines: string[], room: number): { shown: string[]; more: number } => {
  const shown: string[] = [];
  for (let used = 0; shown.length < lines.length && (!shown.length || used + lines[shown.length]!.length + 1 <= room); used += lines[shown.length - 1]!.length + 1) shown.push(lines[shown.length]!);
  return { shown, more: lines.length - shown.length };
};

const HTML_ESC: Record<string, string> = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" };
/** The ways a server writes a value back: as it is, escaped for HTML (two spellings of the apostrophe), encoded for a URL or for a form (a space as "+"). */
const written = (v: string): string[] => { const e = v.replace(/[&<>"']/g, (c) => HTML_ESC[c]!), u = encodeURIComponent(v); return [...new Set([v, e, e.replace(/&#39;/g, "&#x27;"), u, u.replace(/%20/g, "+")])]; };

/**
 * The inline scripts a page runs, read in the order the markup opens its elements: a script written inside a template
 * or a style sheet is text there and is left out, and markup named inside a script's own string stays part of that
 * script. Pure.
 */
export function inlineScripts(html: string): string[] {
  const out: string[] = [], open = /<(script|style|template)\b([^>]*)>/gi;
  for (let m = open.exec(html); m; m = open.exec(html)) {
    const tag = m[1]!.toLowerCase(), from = open.lastIndex, end = new RegExp(`</${tag}\\s*>`, "i").exec(html.slice(from));
    const stop = end ? from + end.index : html.length;
    if (tag === "script" && !/\ssrc\s*=/i.test(` ${m[2] ?? ""}`)) out.push(html.slice(from, stop));
    open.lastIndex = end ? stop + end[0].length : html.length;
  }
  return out;
}

/**
 * The view of `html`, or null when the page fits in `max` characters or is not HTML. `seen` is read, then filled
 * with what this view shows and nothing else: a line left out for want of room is still new on the next page.
 * `sent` are the values the request carried. Each part has its own room, so a long menu cannot push the form
 * out, and the whole never exceeds PAGE_VIEW_MAX.
 */
export function pageView(html: string, opts: { seen: Set<string>; sent?: string[]; max: number; contentType?: string | null }): string | null {
  if (html.length <= opts.max || !looksHtml(html, opts.contentType)) return null;
  const { seen } = opts, parts: string[] = [];
  /** The items of `all` no page showed yet, as many as fit in `room` characters; those are marked seen. Every item is shorter than its room. */
  const take = (kind: string, all: string[], room: number, sep = "\n"): { shown: string[]; more: number; old: number } => {
    const uniq = [...new Set(all.filter(Boolean))], news = uniq.filter((x) => !seen.has(`${kind}:${x}`)), shown: string[] = [];
    for (let used = 0; shown.length < news.length && used + news[shown.length]!.length <= room; used += news[shown.length - 1]!.length + sep.length) shown.push(news[shown.length]!);
    for (const x of shown) seen.add(`${kind}:${x}`);
    return { shown, more: news.length - shown.length, old: uniq.length - news.length };
  };
  // Where the request's own values came back, in each spelling the server gave them: raw here and escaped there is what tells.
  const echoes: string[] = [];
  for (const v of [...new Set(opts.sent ?? [])].filter((x) => x.length >= 4).slice(0, 6)) {
    for (const w of written(v)) {
      const at = html.indexOf(w);
      if (at < 0 || echoes.length >= ROOM.echoes) continue;
      echoes.push(`…${`${html.slice(Math.max(0, at - ROOM.echoAround), at)}${w.length > ROOM.echoValue ? `${w.slice(0, ROOM.echoValue)}[…]` : w}${html.slice(at + w.length, at + w.length + ROOM.echoAround)}`.replace(/\s+/g, " ")}…`);
    }
  }
  if (echoes.length) parts.push(`Tes valeurs dans la réponse (brut):\n${echoes.join("\n")}`);
  const forms = formsOf(html), formLines = fit(forms.map((f) => showForm(f, f.action, ROOM.form)), ROOM.forms);
  if (forms.length) parts.push(`Formulaires:\n${formLines.shown.join("\n")}${formLines.more ? `\n(et ${formLines.more} autre(s) formulaire(s) non montré(s))` : ""}`);
  const lines = rendered(html).replace(/<[^>]+>/g, "\n").split("\n").map((l) => one(decode(l), 300)).filter((l) => l.length > 1);
  const text = take("t", lines, Math.min(ROOM.text, Math.max(900, opts.max - parts.join("\n").length)));
  const left = [text.more ? `${text.more} ligne(s) nouvelle(s) non montrée(s) faute de place` : "", text.old ? `${text.old} déjà montrée(s) sur une page précédente` : ""].filter(Boolean).join(", ");
  parts.push(`${text.shown.length ? `Texte nouveau:\n${text.shown.join("\n")}` : "Aucun texte nouveau sur cette page."}${left ? `\n(${left})` : ""}`);
  const bare = uncommented(html), more = (n: number): string => (n ? `\n(et ${n} autre(s), faute de place)` : "");
  const scripts = take("s", inlineScripts(bare).map((x) => one(x, 400)).filter((x) => x.length > 20), ROOM.scripts);
  if (scripts.shown.length || scripts.more) parts.push(`Scripts en ligne nouveaux:\n${scripts.shown.join("\n")}${more(scripts.more)}`);
  const comments = take("c", [...html.matchAll(/<!--([\s\S]*?)-->/g)].map((m) => one(m[1] ?? "", 150)).filter((x) => x.length > 3), ROOM.comments);
  if (comments.shown.length || comments.more) parts.push(`Commentaires nouveaux:\n${comments.shown.join("\n")}${more(comments.more)}`);
  const links = take("l", linksOf(html).map((x) => one(x, 200)), ROOM.links, " ");
  if (links.shown.length || links.more) parts.push(`Liens nouveaux: ${links.shown.join(" ")}${links.more ? ` (et ${links.more} autres, faute de place)` : ""}`);
  return parts.join("\n");
}

/**
 * The map entries of a page: its forms and its same-origin links, each resolved against the page's address. The
 * caller keeps them for the whole run, because the history of a run is shortened and a menu shown once is then
 * gone. A key names a place: a link by its path and the names of its parameters (another page number is the same
 * place, another parameter is not), a form by its method, that same address and the names of its fields. Pure.
 */
export function pageMap(html: string, url: string): { forms: Map<string, string>; links: Map<string, string> } {
  const forms = new Map<string, string>(), links = new Map<string, string>();
  let base: URL;
  try { base = new URL(url); } catch { return { forms, links }; }
  const at = (ref: string): URL | null => { try { const u = new URL(ref || base.href, base); return u.origin === base.origin ? u : null; } catch { return null; } };
  // Names are kept as a list, not joined: a name may hold any separator.
  const place = (u: URL): string => JSON.stringify([u.pathname, [...new Set(u.searchParams.keys())].sort()]);
  for (const f of formsOf(html)) {
    const u = f.method ? at(f.action) : base;
    // Fields no form holds are sent by a script, to an address the markup does not give: kept under the page's.
    if (!u || (!f.method && !f.fields.length)) continue;
    const key = JSON.stringify([f.method || "SCRIPT", place(u), f.fields.map((x) => x.name).sort()]);
    if (!forms.has(key)) forms.set(key, f.method ? showForm(f, `${u.pathname}${u.search}`, 260) : `(champs envoyés par script) ${u.pathname}${u.search}: ${showForm(f, "", 220).replace(/^champs hors formulaire: /, "")}`);
  }
  for (const ref of linksOf(html)) {
    const u = at(ref);
    if (u && !links.has(place(u))) links.set(place(u), one(`${u.pathname}${u.search}`, 160));
  }
  return { forms, links };
}

/** The values a request carried in its query and its body, for pageView's `sent`. Pure. */
export function sentValues(url: string, body: unknown): string[] {
  const out: string[] = [];
  try { for (const v of new URL(url).searchParams.values()) out.push(v); } catch { /* not a URL */ }
  const walk = (x: unknown): void => { if (typeof x === "string") out.push(x); else if (Array.isArray(x)) x.forEach(walk); else if (x && typeof x === "object") Object.values(x).forEach(walk); };
  if (typeof body === "string") { try { walk(JSON.parse(body)); } catch { for (const v of new URLSearchParams(body).values()) out.push(v); } } else walk(body);
  return out;
}
