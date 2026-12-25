// Anti-forgery tokens of forms. A page gives its form a hidden field (or a meta tag for scripts) that the server
// expects back with the write; a replayed request that lacks it is refused before the application reads it, and
// nothing behind the form can be proven. This is what a browser sends, taken from the same session's own page:
// generic, by the shape of the value (a hidden field holding a long opaque token), never by a framework's name.

import { linkedPages } from "./published.js";
import { actingPath } from "./gate.js";
import { cookieFor } from "./csrf.js";

const attr = (tag: string, name: string): string | undefined => {
  const m = new RegExp(`\\b${name}\\s*=\\s*(?:"([^"]*)"|'([^']*)'|([^\\s"'>]+))`, "i").exec(tag);
  if (!m) return undefined;
  return (m[1] ?? m[2] ?? m[3] ?? "").replace(/&amp;/g, "&").replace(/&quot;/g, '"').replace(/&#0?39;|&#x27;|&apos;/gi, "'").replace(/&lt;/g, "<").replace(/&gt;/g, ">");
};
/** A long opaque value: what a session or a page issues, not what a person types or a form presets. */
const opaque = (v: string) => v.length >= 16 && v.length <= 512 && /^[A-Za-z0-9_\-+/=.:%~]+$/.test(v) && (/[0-9]/.test(v) ? /[A-Za-z]/.test(v) : /[a-z]/.test(v) && /[A-Z]/.test(v)) && !/^\/|:\/\//.test(v);

export interface FormTokens { fields: Record<string, string>; meta?: string; /** The request header a script sends the meta token in. */ header?: string; /** Cookies the page set with its tokens (a token is often checked against one). */ cookie?: string }

const hiddenTokens = (html: string): Record<string, string> => {
  const fields: Record<string, string> = {};
  for (const tag of html.match(/<input\b[^>]*>/gi) ?? []) {
    if ((attr(tag, "type") ?? "").toLowerCase() !== "hidden") continue;
    const name = attr(tag, "name"), value = attr(tag, "value");
    if (name && value && opaque(value) && !(name in fields)) fields[name] = value;
  }
  return fields;
};
const samePlace = (a: string, b: string): boolean => { try { const x = new URL(a), y = new URL(b); return x.origin === y.origin && x.pathname.replace(/\/$/, "") === y.pathname.replace(/\/$/, ""); } catch { return false; } };

/** The hidden fields of a page that hold a token, and the token it gives scripts in a meta tag. With `at` (the page's
 *  URL and the URL the write goes to), the fields are those of the forms that post to that URL when the page has one:
 *  another form's fields do not go with this write. A page with no such form gives every token it carries, unless
 *  `only` is set: then the fields are those of the forms that post to that URL, and of no other. Pure. */
export function formTokens(html: string, at?: { page: string; to: string; only?: boolean }): FormTokens {
  let fields = hiddenTokens(html);
  if (at) {
    const own: Record<string, string> = {};
    for (const form of html.match(/<form\b[^>]*>[\s\S]*?<\/form>/gi) ?? []) {
      const open = /^<form\b[^>]*>/i.exec(form)![0];
      if ((attr(open, "method") ?? "get").toLowerCase() === "get") continue;
      let action: string;
      try { action = new URL(attr(open, "action") || at.page, at.page).toString(); } catch { continue; }
      if (!samePlace(action, at.to)) continue;
      for (const [k, v] of Object.entries(hiddenTokens(form))) if (!(k in own)) own[k] = v;
    }
    if (Object.keys(own).length || at.only) fields = own;
  }
  let meta: string | undefined, header: string | undefined;
  for (const tag of html.match(/<meta\b[^>]*>/gi) ?? []) {
    const name = attr(tag, "name") ?? "", content = attr(tag, "content");
    if (/^(csrf|xsrf)[-_]?token$|^_csrf$/i.test(name) && content && opaque(content)) { meta = content; header = /xsrf/i.test(name) ? "x-xsrf-token" : "x-csrf-token"; break; }
  }
  return { fields, ...(meta ? { meta, header } : {}) };
}

const placeOf = (u: string): string => { const x = new URL(u); return x.origin + x.pathname.replace(/\/$/, ""); };
/** The places (origin and path) the forms of a page post a token to: a form that writes, and holds a token or stands
 *  on a page that gives scripts one in a meta tag. Pure. */
export function formPlaces(html: string, page: string): string[] {
  const out: string[] = [], meta = formTokens(html).meta !== undefined;
  for (const form of html.match(/<form\b[^>]*>[\s\S]*?<\/form>/gi) ?? []) {
    const open = /^<form\b[^>]*>/i.exec(form)![0];
    if ((attr(open, "method") ?? "get").toLowerCase() === "get" || (!meta && !Object.keys(hiddenTokens(form)).length)) continue;
    try { const at = placeOf(new URL(attr(open, "action") || page, page).toString()); if (!out.includes(at)) out.push(at); } catch { /* not a URL */ }
  }
  return out;
}

/** Where the value of each member of a JSON object stands in its text (the object's own members, not those of an
 *  object inside it). The text is known to parse as an object. Pure. */
function topMembers(text: string): { key: string; from: number; to: number }[] {
  const out: { key: string; from: number; to: number }[] = [];
  const str = (i: number): number => { for (i++; i < text.length && text[i] !== '"'; i++) if (text[i] === "\\") i++; return i + 1; };
  const ws = (i: number): number => { while (/\s/.test(text[i] ?? "")) i++; return i; };
  let i = ws(0) + 1;
  for (;;) {
    i = ws(i);
    if (text[i] !== '"') return out;
    const k = i; i = str(i);
    let key: string;
    try { key = JSON.parse(text.slice(k, i)) as string; } catch { return out; }
    i = ws(ws(i) + 1);
    const from = i;
    for (let depth = 0; i < text.length; i++) {
      const c = text[i]!;
      if (c === '"') { i = str(i) - 1; continue; }
      if (c === "{" || c === "[") depth++;
      else if (c === "}" || c === "]") { if (!depth) break; depth--; }
      else if (c === "," && !depth) break;
    }
    out.push({ key, from, to: from + text.slice(from, i).trimEnd().length });
    if (text[i] !== ",") return out;
    i++;
  }
}

/** The body with the token fields it does not already set. With `replace`, a field the body sets to another value
 *  takes the page's: a token copied from a page read earlier is stale, and a browser sends the one its form holds
 *  now. Form-encoded and multipart bodies, and a JSON body that is an object (the field goes next to its other
 *  members: a server that reads its forms' fields from JSON reads this one there too). Null for another kind of body,
 *  or when there is nothing to change. A request with no body and no declared type is an empty form only as a POST,
 *  the one write a form sends: a bare DELETE or PATCH is left as it is. Pure. */
export function withFormTokens(body: string | undefined, contentType: string | undefined, fields: Record<string, string>, method = "POST", replace = false): string | null {
  const ct = (contentType ?? "").toLowerCase();
  const names = Object.keys(fields);
  if (!names.length) return null;
  const esc = (n: string) => n.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  if (ct.includes("multipart/form-data")) {
    const b = /boundary=("?)([^";]+)\1/i.exec(contentType ?? "")?.[2];
    if (!b || body === undefined) return null;
    let out = body;
    // A part the body already holds under that name: it opens at a boundary, its headers run to the blank line (a
    // part may declare a type after its name), and its value runs to the next boundary. A file whose content merely
    // looks like such a header is inside another part, and is never taken for one.
    const head = "(?:(?!\\r\\n\\r\\n)[\\s\\S])*";
    const part = (n: string) => new RegExp(`(--${esc(b)}\\r\\n${head}?name="${esc(n)}"${head}\\r\\n\\r\\n)([\\s\\S]*?)(?=\\r\\n--${esc(b)})`);
    if (replace) for (const n of names) out = out.replace(part(n), (_m, opening: string) => opening + fields[n]!);
    const end = out.lastIndexOf(`--${b}--`);
    if (end < 0) return null;
    const missing = names.filter((n) => !part(n).test(out));
    if (missing.length) out = out.slice(0, end) + missing.map((n) => `--${b}\r\nContent-Disposition: form-data; name="${n}"\r\n\r\n${fields[n]}\r\n`).join("") + out.slice(end);
    return out === body ? null : out;
  }
  if (/[/+]json\b/.test(ct)) {
    let o: unknown;
    try { o = JSON.parse(body ?? ""); } catch { return null; }
    if (!o || typeof o !== "object" || Array.isArray(o)) return null;
    const rec = o as Record<string, unknown>;
    const stale = replace ? names.filter((n) => Object.hasOwn(rec, n) && rec[n] !== fields[n]) : [];
    const missing = names.filter((n) => !Object.hasOwn(rec, n));
    if (!stale.length && !missing.length) return null;
    // What the request wrote (its numbers, its key order, a key written twice) stays as sent: a stale value is
    // replaced where it stands, and a member to add goes before the closing brace.
    let text = (body ?? "").trimEnd();
    if (stale.length) {
      const spans = topMembers(text).filter((m) => stale.includes(m.key)).sort((x, y) => y.from - x.from);
      for (const m of spans) text = text.slice(0, m.from) + JSON.stringify(fields[m.key]) + text.slice(m.to);
    }
    if (!missing.length) return text;
    const add = missing.map((n) => `${JSON.stringify(n)}:${JSON.stringify(fields[n])}`).join(",");
    return `${text.slice(0, -1).trimEnd()}${Object.keys(rec).length ? "," : ""}${add}}`;
  }
  const formLike = ct.includes("application/x-www-form-urlencoded") || (!ct && (body === undefined || body === "" ? method.toUpperCase() === "POST" : /^[^=&{}[\]<>\s]+=/.test(body)));
  if (!formLike) return null;
  const enc = (n: string) => `${encodeURIComponent(n)}=${encodeURIComponent(fields[n]!)}`;
  const key = (pair: string): string => { const k = pair.split("=")[0]!.replace(/\+/g, " "); try { return decodeURIComponent(k); } catch { return k; } };
  // The pairs are rewritten one by one, so that what the request encodes its own way stays as it was sent.
  let out = body ?? "";
  if (replace && out) out = out.split("&").map((pair) => (names.includes(key(pair)) ? enc(key(pair)) : pair)).join("&");
  const set = new Set(out ? out.split("&").map(key) : []);
  const missing = names.filter((n) => !set.has(n));
  if (missing.length) out = out ? `${out}&${missing.map(enc).join("&")}` : missing.map(enc).join("&");
  return out === (body ?? "") ? null : out;
}

/** A refusal a server may give a write whose anti-forgery token is missing or stale. The status alone does not say
 *  why: what makes the second attempt a token attempt is that the route's own page carries a token this request did
 *  not send. A refused write changed nothing, and it is sent once more, never in a loop. */
export const forgeryRefusal = (status: number): boolean => status === 403 || status === 419 || status === 422;

interface Answer { status: number; body: string }
interface Page extends Answer { /** The Set-Cookie lines of the answer (or bare name=value pairs). */ cookies?: string[]; /** Where the answer came from, once redirects were followed. */ url?: string; /** Where an unfollowed redirect points. */ to?: string }
/** The site a write belongs to, as one kind of reader browses it: `who` names the reader (a visitor, an account),
 *  `entry` is the page it starts from. Readers that see the same pages share a name: the pages are read once for all. */
export interface Site { who: string; entry: string }
// Where each session found the site's forms, starting from its entry page: the page of a form, by the place it posts to.
const formsSeen = new WeakMap<object, Map<string, Promise<Forms>>>();
const sameOrigin = (a: string, b: string): boolean => { try { return new URL(a).origin === new URL(b).origin; } catch { return false; } };

/** What a browser was told on its way: each Set-Cookie line, and the address that answered with it. */
export type Told = { line: string; from: string }[];
/** The Cookie header a browser that was told this sends to `to`: each cookie where it applies (its host or Domain,
 *  its Path, Secure), the last line of a name, host and path standing, a line that deletes taking it away. Pure. */
export function cookiesTo(told: Told, to: string, now = Date.now()): string {
  const jar = new Map<string, { name: string; value: string; path: string }>();
  let dst: URL;
  try { dst = new URL(to); } catch { return ""; }
  for (const t of told) {
    let c: ReturnType<typeof cookieFor>;
    try { c = cookieFor(t.line, new URL(t.from), dst, now); } catch { continue; }
    if (!c || c.dropped) continue;
    if (c.gone) jar.delete(c.slot); else if (!c.off) jar.set(c.slot, { name: c.name, value: c.value, path: c.path });
  }
  return [...jar.values()].sort((a, b) => b.path.length - a.path.length).map((c) => `${c.name}=${c.value}`).join("; ");
}
type Read = (url: string, cookie?: string, manual?: boolean) => Promise<Page>;
/** A page of the site as a browser reaches it: the site's own redirects followed one hop at a time (three at most),
 *  what each answer set kept and sent on where it applies. `left` is how many reads may still be made: each one
 *  counts, a redirect hop included. A redirect to another origin is not followed, nor is one to an address that
 *  reads as an action (signing out, deleting): read as a signed-in account, it would be carried out. */
async function walk(page: Read, origin: string, url: string, told: Told, left: { n: number }): Promise<{ body: string; at: string; told: Told } | undefined> {
  try {
    told = [...told];
    for (let hop = 0, at = url; hop < 4 && left.n > 0; hop++) {
      left.n--;
      const p = await page(at, cookiesTo(told, at) || undefined, true), where = p.url && sameOrigin(p.url, origin) ? p.url : at;
      for (const line of p.cookies ?? []) told.push({ line, from: where });
      if (p.status >= 300 && p.status < 400 && p.to) { const next = new URL(p.to, where).toString(); if (!sameOrigin(next, origin) || actingPath(next)) return undefined; at = next; continue; }
      return p.status >= 400 || (p.url !== undefined && !sameOrigin(p.url, origin)) ? undefined : { body: p.body, at: where, told };
    }
  } catch { /* unread */ }
  return undefined;
}

/** Where the forms of a site post, each under the page that serves it, and the first page read that gives scripts a
 *  token in a meta tag, by the address its read started from: the redirects that lead to the page are walked again,
 *  and what they set goes with the token. */
interface Forms { places: Map<string, string>; meta?: string }
/** A form is often served on one page and posted to another address, which has no page of its own (a sign-in form
 *  that posts to a sessions route). A browser gets there from the entry page: that page and the pages it links to
 *  (one link away, no further) are read once per kind of reader, sixteen reads at most with their redirects, and
 *  each token-carrying form is filed under the place it posts to. A link whose address reads as an action (signing
 *  out, deleting) is not followed: read as a signed-in account, it would be carried out. */
function formPages(run: object, site: Site, page: Read): Promise<Forms> {
  let per = formsSeen.get(run);
  if (!per) formsSeen.set(run, (per = new Map()));
  let origin: string;
  try { origin = new URL(site.entry).origin; } catch { return Promise.resolve({ places: new Map() }); }
  const k = `${site.who}|${origin}`;
  let seen = per.get(k);
  if (!seen) per.set(k, (seen = (async () => {
    const found: Forms = { places: new Map() }, left = { n: 16 };
    const file = (p: { body: string; at: string }, from: string) => {
      for (const place of formPlaces(p.body, p.at)) if (!found.places.has(place)) found.places.set(place, p.at);
      if (found.meta === undefined && formTokens(p.body).meta !== undefined) found.meta = from;
    };
    const entry = await walk(page, origin, site.entry, [], left);
    if (!entry) return found;
    file(entry, site.entry);
    for (const u of linkedPages(entry.body, entry.at)) { if (left.n <= 0) break; if (actingPath(u)) continue; const p = await walk(page, origin, u, entry.told, left); if (p) file(p, u); }
    return found;
  })()));
  return seen;
}

// What each session learned, per run (the scope object) and per route: the tokens of its page (null: its page carries
// none, or they do not lift the refusal), whether they change at every read, and how often a refusal outlived them.
interface Learned { tokens: FormTokens | null; rotating?: boolean; strikes: number }
const learned = new WeakMap<object, Map<string, Learned>>();
const sameTokens = (a: FormTokens, b: FormTokens) => JSON.stringify([a.fields, a.meta, a.header]) === JSON.stringify([b.fields, b.meta, b.header]);

/** Send a write the way a browser would. `send` sends the request with the given body, extra headers and extra
 *  cookies; `page` reads a page with the same session. Once a route's tokens are known they go with every write to it.
 *  On a refusal they are read from the route's own page, then from the page the request names as its referer, then,
 *  when `site` is given, from the page of the site whose form posts to this route (found from the entry page) or,
 *  when no form read posts there, from a page that gives scripts a token in a meta tag, and
 *  the write is sent once more, the fresh tokens taking the place of any the request carried under the same name.
 *  A route whose refusals outlive fresh tokens refuses for its own reasons: it is left alone. */
export async function sendWithFormTokens<R extends Answer>(o: {
  run: object; key: string; url: string; method?: string; referer?: string; body: string | undefined; contentType: string | undefined;
  send: (body: string | undefined, headers: Record<string, string>, cookie: string | undefined) => Promise<R>;
  /** Reads a page with the same session, and with `cookie` when given: what a browser picked up on its way there.
   *  With `manual`, a redirect is answered as it is (its status, and where it points), not followed. */
  page: Read;
  site?: Site;
}): Promise<R> {
  let map = learned.get(o.run);
  if (!map) learned.set(o.run, (map = new Map()));
  // `fresh`: the request was refused and the tokens were read again, so they replace one it carries under the same name.
  const dress = (t: FormTokens | null | undefined, fresh = false) => {
    const body = t ? withFormTokens(o.body, o.contentType, t.fields, o.method, fresh) ?? o.body : o.body;
    // A body this added to a request that declared no type is a form: say so, or the server does not read it.
    const headers: Record<string, string> = { ...(t?.meta ? { [t.header ?? "x-csrf-token"]: t.meta } : {}), ...(body !== o.body && !o.contentType ? { "content-type": "application/x-www-form-urlencoded" } : {}) };
    return { body, headers, cookie: t?.cookie };
  };
  const read = async (): Promise<FormTokens | null> => {
    for (const from of [o.url, ...(o.referer && o.referer !== o.url ? [o.referer] : [])]) {
      try {
        const p = await o.page(from);
        if (p.status >= 400) continue;
        const t = formTokens(p.body, { page: from, to: o.url });
        if (!Object.keys(t.fields).length && !t.meta) continue;
        const cookie = (p.cookies ?? []).map((c) => c.split(";")[0]!.trim()).filter((c) => /^[^=\s]+=/.test(c)).join("; ");
        return { ...t, ...(cookie ? { cookie } : {}) };
      } catch { /* the next page */ }
    }
    // Neither carries one: the form may be served elsewhere. Only the form that posts here gives its tokens, read
    // as a browser that came from the entry page: the cookies set on the way go with them.
    if (!o.site || !sameOrigin(o.site.entry, o.url)) return null;
    try {
      const origin = new URL(o.url).origin, want = placeOf(o.url);
      const forms = await formPages(o.run, o.site, o.page), own = forms.places.get(want), from = own ?? forms.meta;
      if (!from) return null;
      const left = { n: 6 }, entry = await walk(o.page, origin, o.site.entry, [], left);
      const p = entry && (entry.at === from || (own === undefined && from === o.site.entry)) ? entry : await walk(o.page, origin, from, entry?.told ?? [], left);
      if (!p) return null;
      let t: FormTokens;
      if (own !== undefined) {
        if (!formPlaces(p.body, p.at).includes(want)) return null;
        t = formTokens(p.body, { page: p.at, to: o.url, only: true });
      } else {
        // No form read posts here. A token a page gives its scripts in a meta tag is no one form's: a script sends
        // it with whatever it writes, to any route of the site. It goes in its header, and no form's field with it.
        const m = formTokens(p.body);
        t = { fields: {}, ...(m.meta ? { meta: m.meta, header: m.header } : {}) };
      }
      if (!Object.keys(t.fields).length && !t.meta) return null;
      const cookie = cookiesTo(p.told, o.url);
      return { ...t, ...(cookie ? { cookie } : {}) };
    } catch { return null; }
  };
  const st = map.get(o.key);
  if (st && (st.tokens === null || st.strikes >= 2)) { const d = dress(st.tokens); return o.send(d.body, d.headers, d.cookie); }
  // Tokens that change at every read are read before the write, not after its refusal.
  if (st?.rotating) { const t = await read(); if (t) st.tokens = { ...t, cookie: t.cookie ?? st.tokens?.cookie }; }
  const first = dress(st?.tokens);
  const res = await o.send(first.body, first.headers, first.cookie);
  if (!forgeryRefusal(res.status)) return res;
  // Tokens read just before this write were the freshest there are: a refusal is not theirs to lift, unless the
  // request carried its own under the same name and that one went instead.
  if (st?.rotating && dress(st.tokens, true).body === first.body) return res;
  const fresh = await read();
  if (!fresh) { if (!st) map.set(o.key, { tokens: null, strikes: 0 }); return res; }
  const next = dress(fresh, true);
  if (next.body === first.body && JSON.stringify(next.headers) === JSON.stringify(first.headers) && next.cookie === first.cookie) { if (!st) map.set(o.key, { tokens: null, strikes: 0 }); return res; }
  const again = await o.send(next.body, next.headers, next.cookie);
  if (forgeryRefusal(again.status)) {
    // Fresh tokens did not lift it. Tokens never seen to work are dropped; tokens that worked are kept, and counted against.
    if (!st) map.set(o.key, { tokens: null, strikes: 0 }); else st.strikes++;
    return again;
  }
  map.set(o.key, { tokens: fresh, strikes: 0, ...(st?.tokens && !sameTokens(st.tokens, fresh) ? { rotating: true } : {}) });
  return again;
}

const header = (h: Record<string, string>, name: string): string | undefined => { for (const k of Object.keys(h)) if (k.toLowerCase() === name) return h[k]; return undefined; };

/** The same, for a request about to go through a fetch: `fetchIt` sends it with the given headers and body. Reads are
 *  sent as they are. The referer counts only on the request's own origin. With `site`, a form served on another page
 *  than the one it posts to is found from the site's entry page. `fetchIt` is asked with `manual` for the reads of
 *  that walk: it then answers a redirect as it is, without following it. */
export async function writeLikeBrowser<R extends Answer & { headers: Headers; url?: string }>(o: {
  run: object; who: string; url: string; method: string; headers: Record<string, string>; body: string | undefined; site?: Site;
  fetchIt: (method: string, url: string, headers: Record<string, string>, body: string | undefined, manual?: boolean) => Promise<R>;
}): Promise<R> {
  const method = o.method.toUpperCase();
  if (method === "GET" || method === "HEAD" || method === "OPTIONS") return o.fetchIt(method, o.url, o.headers, o.body);
  const u = new URL(o.url);
  const ref = header(o.headers, "referer");
  let referer: string | undefined;
  try { if (ref && new URL(ref, o.url).origin === u.origin) referer = new URL(ref, o.url).toString(); } catch { /* not a URL */ }
  // A cookie the page set again replaces the session's own of that name: both sent, the server reads the stale one.
  const cookieOf = (extra: string | undefined): Record<string, string> => {
    if (!extra) return {};
    const jar = new Map<string, string>();
    for (const c of `${header(o.headers, "cookie") ?? ""}; ${extra}`.split(";")) { const i = c.indexOf("="); if (i > 0) jar.set(c.slice(0, i).trim(), c.slice(i + 1).trim()); }
    return { cookie: [...jar].map(([k, v]) => `${k}=${v}`).join("; ") };
  };
  const sent = Object.fromEntries(Object.entries(o.headers).filter(([k]) => k.toLowerCase() !== "cookie"));
  // The page is read as the same client (its key, its tenant, its session), without what describes the write's body.
  const reading = { ...Object.fromEntries(Object.entries(o.headers).filter(([k]) => !["content-type", "content-length", "accept"].includes(k.toLowerCase()))), accept: "text/html,*/*" };
  return sendWithFormTokens<R>({
    run: o.run, key: `${o.who}|${u.origin}${u.pathname}`, url: o.url, method, referer, body: o.body, contentType: header(o.headers, "content-type"),
    send: (body, headers, cookie) => o.fetchIt(method, o.url, cookie ? { ...sent, ...headers, ...cookieOf(cookie) } : { ...o.headers, ...headers }, body),
    page: async (url, cookie, manual) => { const r = await o.fetchIt("GET", url, cookie ? { ...Object.fromEntries(Object.entries(reading).filter(([k]) => k.toLowerCase() !== "cookie")), ...cookieOf(cookie) } : reading, undefined, manual); return { status: r.status, body: r.body, cookies: r.headers.getSetCookie?.() ?? [], ...(r.url ? { url: r.url } : {}), ...(r.headers.get("location") ? { to: r.headers.get("location")! } : {}) }; },
    ...(o.site?.entry ? { site: o.site } : {}),
  });
}
