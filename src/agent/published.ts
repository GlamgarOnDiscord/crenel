/**
 * What an application publishes: the pages its own entry page leads any visitor to.
 *
 * A marker that is the owner's alone tells a broken access control from public content. A marker the application
 * shows to a visitor who only follows its links (a public profile, a post on a public wall) is not the owner's
 * alone: reading it without a token, there or through another route, shows nothing by itself.
 */
import { linksOf } from "./pageview.js";

/** The pages of the same origin a page links to: absolute addresses, in page order, once each, at most `max`. Pure. */
export function linkedPages(html: string, from: string, max = 12): string[] {
  let base: URL;
  try { base = new URL(from); } catch { return []; }
  const out: string[] = [], self = base.origin + base.pathname + base.search;
  for (const href of linksOf(html)) {
    let u: URL;
    try { u = new URL(href, base); } catch { continue; }
    const page = u.origin + u.pathname + u.search;
    if (u.origin !== base.origin || page === self || out.includes(page)) continue;
    out.push(page);
    if (out.length >= max) break;
  }
  return out;
}

/** The first of `pages` whose body shows `marker`, by its address. Pure. */
export function shownOn(marker: string, pages: { url: string; body: string }[]): string | undefined {
  return marker ? pages.find((p) => p.body.includes(marker))?.url : undefined;
}
