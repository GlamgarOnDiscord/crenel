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
