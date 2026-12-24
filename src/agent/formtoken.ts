// Anti-forgery tokens of forms. A page gives its form a hidden field (or a meta tag for scripts) that the server
// expects back with the write; a replayed request that lacks it is refused before the application reads it, and
// nothing behind the form can be proven. This is what a browser sends, taken from the same session's own page:
// generic, by the shape of the value (a hidden field holding a long opaque token), never by a framework's name.

const attr = (tag: string, name: string): string | undefined => {
  const m = new RegExp(`\\b${name}\\s*=\\s*(?:"([^"]*)"|'([^']*)'|([^\\s"'>]+))`, "i").exec(tag);
  if (!m) return undefined;
  return (m[1] ?? m[2] ?? m[3] ?? "").replace(/&amp;/g, "&").replace(/&quot;/g, '"').replace(/&#0?39;|&#x27;|&apos;/gi, "'").replace(/&lt;/g, "<").replace(/&gt;/g, ">");
};
/** A long opaque value: what a session or a page issues, not what a person types or a form presets. */
const opaque = (v: string) => v.length >= 16 && v.length <= 512 && /^[A-Za-z0-9_\-+/=.:%~]+$/.test(v) && (/[0-9]/.test(v) ? /[A-Za-z]/.test(v) : /[a-z]/.test(v) && /[A-Z]/.test(v)) && !/^\/|:\/\//.test(v);

export interface FormTokens { fields: Record<string, string>; meta?: string; /** Cookies the page set with its tokens (a token is often checked against one). */ cookie?: string }

/** The hidden fields of a page that hold a token, and the token it gives scripts in a meta tag. Pure. */
export function formTokens(html: string): FormTokens {
  const fields: Record<string, string> = {};
  for (const tag of html.match(/<input\b[^>]*>/gi) ?? []) {
    if ((attr(tag, "type") ?? "").toLowerCase() !== "hidden") continue;
    const name = attr(tag, "name"), value = attr(tag, "value");
    if (name && value && opaque(value) && !(name in fields)) fields[name] = value;
  }
  let meta: string | undefined;
  for (const tag of html.match(/<meta\b[^>]*>/gi) ?? []) {
    const name = attr(tag, "name") ?? "", content = attr(tag, "content");
    if (/^(csrf|xsrf)[-_]?token$|^_csrf$/i.test(name) && content && opaque(content)) { meta = content; break; }
  }
  return { fields, ...(meta ? { meta } : {}) };
}

/** The body with the token fields it does not already set. Form-encoded and multipart bodies only: null for another
 *  kind of body, or when there is nothing to add. Pure. */
export function withFormTokens(body: string | undefined, contentType: string | undefined, fields: Record<string, string>): string | null {
  const ct = (contentType ?? "").toLowerCase();
  const names = Object.keys(fields);
  if (!names.length) return null;
  if (ct.includes("multipart/form-data")) {
    const b = /boundary=("?)([^";]+)\1/i.exec(contentType ?? "")?.[2];
    if (!b || body === undefined) return null;
    const end = body.lastIndexOf(`--${b}--`);
    if (end < 0) return null;
    const missing = names.filter((n) => !new RegExp(`name="${n.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}"`).test(body));
    if (!missing.length) return null;
    return body.slice(0, end) + missing.map((n) => `--${b}\r\nContent-Disposition: form-data; name="${n}"\r\n\r\n${fields[n]}\r\n`).join("") + body.slice(end);
  }
  const formLike = ct.includes("application/x-www-form-urlencoded") || (!ct && (body === undefined || body === "" || /^[^=&{}[\]<>\s]+=/.test(body)));
  if (!formLike) return null;
  const set = new Set([...new URLSearchParams(body ?? "").keys()]);
  const missing = names.filter((n) => !set.has(n));
  if (!missing.length) return null;
  const add = missing.map((n) => `${encodeURIComponent(n)}=${encodeURIComponent(fields[n]!)}`).join("&");
  return body ? `${body}&${add}` : add;
}

/** A refusal a server gives a write whose anti-forgery token is missing or stale. */
export const forgeryRefusal = (status: number): boolean => status === 403 || status === 419 || status === 422;

interface Answer { status: number; body: string }
interface Page extends Answer { /** The name=value pairs of the cookies the page set. */ cookies?: string[] }
// What each session learned, per run (the scope object) and per route: the tokens of its page (null: its page carries
// none, or they do not lift the refusal), whether they change at every read, and how often a refusal outlived them.
interface Learned { tokens: FormTokens | null; rotating?: boolean; strikes: number }
const learned = new WeakMap<object, Map<string, Learned>>();
const sameTokens = (a: FormTokens, b: FormTokens) => JSON.stringify([a.fields, a.meta]) === JSON.stringify([b.fields, b.meta]);

/** Send a write the way a browser would. `send` sends the request with the given body, extra headers and extra
 *  cookies; `page` reads a page with the same session. Once a route's tokens are known they go with every write to it.
 *  On a refusal they are read from the route's own page, then from the page the request names as its referer, and the
 *  write is sent once more. A route whose refusals outlive fresh tokens refuses for its own reasons: it is left alone. */
export async function sendWithFormTokens<R extends Answer>(o: {
  run: object; key: string; url: string; referer?: string; body: string | undefined; contentType: string | undefined;
  send: (body: string | undefined, headers: Record<string, string>, cookie: string | undefined) => Promise<R>;
  page: (url: string) => Promise<Page>;
}): Promise<R> {
  let map = learned.get(o.run);
  if (!map) learned.set(o.run, (map = new Map()));
  const dress = (t: FormTokens | null | undefined) => ({ body: t ? withFormTokens(o.body, o.contentType, t.fields) ?? o.body : o.body, headers: (t?.meta ? { "x-csrf-token": t.meta } : {}) as Record<string, string>, cookie: t?.cookie });
  const read = async (): Promise<FormTokens | null> => {
    for (const from of [o.url, ...(o.referer && o.referer !== o.url ? [o.referer] : [])]) {
      try {
        const p = await o.page(from);
        if (p.status >= 400) continue;
        const t = formTokens(p.body);
        if (!Object.keys(t.fields).length && !t.meta) continue;
        const cookie = (p.cookies ?? []).map((c) => c.split(";")[0]!.trim()).filter((c) => /^[^=\s]+=/.test(c)).join("; ");
        return { ...t, ...(cookie ? { cookie } : {}) };
      } catch { /* the next page */ }
    }
    return null;
  };
  const st = map.get(o.key);
  if (st && (st.tokens === null || st.strikes >= 2)) { const d = dress(st.tokens); return o.send(d.body, d.headers, d.cookie); }
  // Tokens that change at every read are read before the write, not after its refusal.
  if (st?.rotating) { const t = await read(); if (t) st.tokens = { ...t, cookie: t.cookie ?? st.tokens?.cookie }; }
  const first = dress(st?.tokens);
  const res = await o.send(first.body, first.headers, first.cookie);
  if (!forgeryRefusal(res.status) || st?.rotating) return res;
  const fresh = await read();
  if (!fresh) { if (!st) map.set(o.key, { tokens: null, strikes: 0 }); return res; }
  const next = dress(fresh);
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
 *  sent as they are. The referer counts only on the request's own origin. */
export async function writeLikeBrowser<R extends Answer & { headers: Headers }>(o: {
  run: object; who: string; url: string; method: string; headers: Record<string, string>; body: string | undefined;
  fetchIt: (method: string, url: string, headers: Record<string, string>, body: string | undefined) => Promise<R>;
}): Promise<R> {
  const method = o.method.toUpperCase();
  if (method === "GET" || method === "HEAD" || method === "OPTIONS") return o.fetchIt(method, o.url, o.headers, o.body);
  const u = new URL(o.url);
  const ref = header(o.headers, "referer");
  let referer: string | undefined;
  try { if (ref && new URL(ref, o.url).origin === u.origin) referer = new URL(ref, o.url).toString(); } catch { /* not a URL */ }
  const cookieOf = (extra: string | undefined): Record<string, string> => { const own = header(o.headers, "cookie"); return extra ? { cookie: own ? `${own}; ${extra}` : extra } : {}; };
  const reading = Object.fromEntries(Object.entries(o.headers).filter(([k]) => ["cookie", "authorization"].includes(k.toLowerCase())));
  return sendWithFormTokens<R>({
    run: o.run, key: `${o.who}|${u.origin}${u.pathname}`, url: o.url, referer, body: o.body, contentType: header(o.headers, "content-type"),
    send: (body, headers, cookie) => o.fetchIt(method, o.url, { ...o.headers, ...headers, ...cookieOf(cookie) }, body),
    page: async (url) => { const r = await o.fetchIt("GET", url, reading, undefined); return { status: r.status, body: r.body, cookies: r.headers.getSetCookie?.() ?? [] }; },
  });
}
