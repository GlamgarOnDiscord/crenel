/**
 * What an application publishes: the pages its own entry page leads any visitor to.
 *
 * A marker that is the owner's alone tells a broken access control from public content. A marker the application
 * shows to a visitor who only follows its links (a public profile, a post on a public wall) is not the owner's
 * alone: reading it without a token, there or through another route, shows nothing by itself.
 */
import { linksOf } from "./pageview.js";

/**
 * The pages of the same origin a page links to: absolute http(s) addresses, in page order, once each, at most `max`.
 * Links are resolved as a browser resolves them, against the document's `<base href>` when it has one. Pure.
 */
export function linkedPages(html: string, from: string, max = 12): string[] {
  let page: URL;
  try { page = new URL(from); } catch { return []; }
  let base = page;
  const declared = /<base\b[^>]*?\bhref\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/i.exec(html);
  if (declared) { try { base = new URL((declared[1] ?? declared[2] ?? declared[3] ?? "").trim(), page); } catch { /* an unusable base: the page's own address */ } }
  const out: string[] = [], self = page.origin + page.pathname + page.search;
  for (const href of linksOf(html)) {
    if (out.length >= max) break;
    let u: URL;
    try { u = new URL(href, base); } catch { continue; }
    const to = u.origin + u.pathname + u.search;
    if (!/^https?:$/.test(u.protocol) || u.origin !== page.origin || to === self || out.includes(to)) continue;
    out.push(to);
  }
  return out;
}

/** The first of `pages` whose body shows `marker`, by its address. Pure. */
export function shownOn(marker: string, pages: { url: string; body: string }[]): string | undefined {
  return marker ? pages.find((p) => p.body.includes(marker))?.url : undefined;
}

/** What kind of object id a path segment or a query value is: digits, a UUID, a token mixing letters and digits. */
const idKind = (v: string): "n" | "u" | "m" | undefined => /^\d+$/.test(v) ? "n" : /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(v) ? "u" : /[a-z]/i.test(v) && /\d/.test(v) && /^[\w-]{3,64}$/.test(v) && !/^v\d+$/i.test(v) ? "m" : undefined;
const plain = (s: string) => { try { return decodeURIComponent(s); } catch { return s; } };

/**
 * The objects of the route an address names, among `links`: same origin, the same path but for the one segment that
 * is the object's id, or the same path with a value for the one query parameter that carries it. The claim's `id`
 * says which, in the path or in the query; when it is not given, or is nowhere in the address, the last path segment
 * shaped like an id, else the first query value shaped like one. A linked id is of the same kind (digits for digits):
 * "/users/settings" is no object of "/users/7". `mine` is the id the address itself names. Pure.
 */
function routeObjects(url: string, links: string[], id?: string): { mine?: string; found: { url: string; id: string }[] } {
  let u: URL;
  try { u = new URL(url); } catch { return { found: [] }; }
  const segs = u.pathname.split("/"), found: { url: string; id: string }[] = [];
  let at = id ? segs.findIndex((s) => s !== "" && plain(s) === id) : -1;
  let key = at < 0 && id ? [...u.searchParams].find(([, v]) => v === id)?.[0] : undefined;
  if (at < 0 && key === undefined) {
    for (let i = segs.length - 1; i >= 0 && at < 0; i--) if (idKind(plain(segs[i]!))) at = i;
    if (at < 0) key = [...u.searchParams].find(([, v]) => idKind(v) !== undefined)?.[0];
  }
  const mine = at >= 0 ? plain(segs[at]!) : key !== undefined ? u.searchParams.get(key)! : undefined, kind = mine === undefined ? undefined : idKind(mine);
  if (mine === undefined || !kind) return { found };
  for (const link of links) {
    let v: URL;
    try { v = new URL(link); } catch { continue; }
    if (v.origin !== u.origin) continue;
    let other: string | undefined;
    if (at >= 0) { const ls = v.pathname.split("/"); if (ls.length === segs.length && ls.every((s, i) => i === at || s === segs[i])) other = plain(ls[at]!); }
    else if (v.pathname === u.pathname) other = v.searchParams.get(key!) ?? undefined;
    if (other === undefined || idKind(other) !== kind) continue;
    found.push({ url: v.origin + v.pathname + v.search, id: other });
  }
  return { mine, found };
}

/** The OTHER objects of the route an address names, among `links` (see routeObjects): once per id, in the order of the links. Pure. */
export function sameRouteObjects(url: string, links: string[], id?: string): { url: string; id: string }[] {
  const r = routeObjects(url, links, id), out: { url: string; id: string }[] = [];
  for (const o of r.found) if (o.id !== r.mine && !out.some((x) => x.id === o.id)) out.push(o);
  return out;
}

/** What one account's pages link to: a page of the application, and the same-origin addresses it links. */
export interface Linked { page: string; links: string[] }

/**
 * Whether the application itself shows the objects of a route to accounts that do not own them. Two signs, both read
 * in the application's own pages, never in what a caller can reach by guessing an id:
 *   itself : a page the reader is led to links the very object claimed (the same address, or the same object of the
 *            route whatever else its query says);
 *   route  : a same object of that route is linked for the reader and for the owner alike, whatever the query each
 *            link carries. An application that keeps each account to its own objects links each account to its own,
 *            and no object to both.
 * `mine` are the pages of the account that reads, `theirs` those of the account that owns. Pure.
 */
export function shownByDesign(url: string, id: string | undefined, mine: Linked[], theirs: Linked[]): { how: "itself" | "route"; object: string; page: string } | undefined {
  let u: URL;
  try { u = new URL(url); } catch { return undefined; }
  const bare = (x: URL) => x.origin + x.pathname.replace(/\/$/, "");
  const same = (a: string) => { try { const x = new URL(a); return bare(x) === bare(u) && x.search === u.search; } catch { return false; } };
  const isObject = (a: string) => { try { return bare(new URL(a)) === bare(u); } catch { return false; } };
  for (const p of mine) {
    // The object's own page linking itself says nothing.
    if (isObject(p.page) && new URL(p.page).search === u.search) continue;
    const r = routeObjects(url, p.links, id);
    if (p.links.some(same) || r.found.some((o) => o.id === r.mine)) return { how: "itself", object: u.pathname + u.search, page: p.page };
  }
  const forOwner = new Set(theirs.flatMap((p) => sameRouteObjects(url, p.links, id).map((o) => o.id)));
  for (const p of mine) for (const o of sameRouteObjects(url, p.links, id)) if (forOwner.has(o.id)) return { how: "route", object: o.url, page: p.page };
  return undefined;
}
