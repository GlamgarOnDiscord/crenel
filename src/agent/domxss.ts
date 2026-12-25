// DOM-based XSS detection for the exploration layer (explore.dom-xss).
//
// Reflected/stored oracles read the HTTP body, so they miss XSS that only fires
// when the browser executes JavaScript (payload reflected into a DOM sink by the
// page's own script). The only honest proof of DOM XSS is to RUN the page in a
// real browser and observe the injected script execute. We do exactly that, with
// a unique nonce: the payload calls alert(nonce); if a dialog with that nonce
// fires, the script ran — proven. No signature, and no false positive (a page
// that escapes or never reaches the sink never fires the dialog).
//
// A page only a signed-in account reads is loaded with that account's session cookies, as the account's own browser
// would hold them. Without them the browser gets the login wall, and a sink behind the session is never reached.
// A browser sends a cookie to every port of its host: with a session, a request to the target's host on another
// port or scheme is aborted, so the session reaches the target's origin and nothing else. An account whose session
// is a token its client holds has no cookie to give: the page is then loaded as a visitor.
//
// Several addresses are loaded in one browser, one after the other, within one overall time limit.
//
// The browser is OPTIONAL: Playwright is imported dynamically. Without it (or a
// chromium), the validator reports "unavailable" and the claim stays a lead, so
// Crenel's core keeps no hard dependency on a browser.

/** `url` is the address whose load ran the script, when one did. */
export interface DomXssResult { available: boolean; executed: boolean; reason: string; url?: string }

/**
 * Load each address in turn in one headless chromium and report whether a dialog carrying `nonce` fired, and for
 * which address. Stops at the first that fires. `timeoutMs` bounds one load, `totalMs` all of them.
 */
export async function proveDomXss(url: string | string[], nonce: string, opts?: { playwrightPath?: string; executablePath?: string; timeoutMs?: number; totalMs?: number; allowHost?: (url: string) => boolean; session?: BrowserSession }): Promise<DomXssResult> {
  const pwPath = opts?.playwrightPath ?? process.env.CRENEL_PLAYWRIGHT ?? "playwright";
  let chromium: { launch: (o?: unknown) => Promise<unknown> };
  try {
    // An ESM entry exports chromium; a CommonJS one (index.js) puts it under default.
    const mod = (await import(pwPath)) as { chromium?: typeof chromium; default?: { chromium?: typeof chromium } };
    const c = mod.chromium ?? mod.default?.chromium;
    if (!c) throw new Error("no chromium export");
    chromium = c;
  } catch {
    return { available: false, executed: false, reason: "no browser: install playwright (or set CRENEL_PLAYWRIGHT) to prove DOM XSS" };
  }
  const exe = opts?.executablePath ?? process.env.CRENEL_BROWSER;
  const urls = typeof url === "string" ? [url] : url, timeoutMs = opts?.timeoutMs ?? 15_000, deadline = Date.now() + (opts?.totalMs ?? timeoutMs * Math.min(urls.length, 3));
  type Route = { abort: () => Promise<void>; continue: () => Promise<void> };
  type Req = { url: () => string };
  type Page = { on: (ev: string, fn: (d: { message?: () => string; accept: () => Promise<void> }) => void) => void; goto: (u: string, o?: unknown) => Promise<unknown>; waitForTimeout: (ms: number) => Promise<void>; close: () => Promise<void> };
  type Context = { addCookies: (c: { name: string; value: string; url: string }[]) => Promise<void>; route: (p: string, h: (r: Route, q: Req) => unknown) => Promise<void>; newPage: () => Promise<Page> };
  let browser: { newContext: () => Promise<Context>; close: () => Promise<void> } | undefined;
  try {
    browser = (await chromium.launch(exe ? { executablePath: exe } : {})) as typeof browser;
    const context = await browser!.newContext();
    const held = opts?.session ? cookiePairs(opts.session.cookie).map(([name, value]) => ({ name, value, url: opts.session!.origin })) : [];
    if (held.length) await context.addCookies(held);
    // Keep the browser inside the perimeter: every request it makes (navigation, redirects, subresources) must be
    // to an allowed host, or it is aborted. With a session, so is one that would take the cookies off the target's origin.
    const allowed = (u: string): boolean => (!opts?.allowHost || opts.allowHost(u)) && !(held.length > 0 && leavesOrigin(u, opts!.session!.origin));
    await context.route("**/*", (route, req) => { try { return allowed(req.url()) ? route.continue() : route.abort(); } catch { return route.abort(); } });
    let fired = false, loaded = 0;
    for (const u of urls) {
      const left = deadline - Date.now();
      if (left < 1_000) break;
      const page = await context.newPage();
      page.on("dialog", (d) => { try { if ((d.message?.() ?? "") === nonce) fired = true; } catch { /* */ } d.accept().catch(() => {}); });
      try { await page.goto(u, { waitUntil: "networkidle", timeout: Math.min(timeoutMs, left) }); } catch { /* a slow/hung page can still have fired */ }
      await page.waitForTimeout(600);
      loaded++;
      try { await page.close(); } catch { /* */ }
      if (fired) return { available: true, executed: true, reason: "the injected script executed in the browser (alert with our nonce)", url: u };
    }
    return { available: true, executed: false, reason: `no script execution observed in the browser${loaded < urls.length ? ` (${loaded} of ${urls.length} addresses loaded within the time limit)` : ""}` };
  } catch (e) {
    return { available: false, executed: false, reason: `browser error: ${(e as Error).message}` };
  } finally {
    try { await browser?.close(); } catch { /* */ }
  }
}

/**
 * Whether a request to `url` would carry the cookies set for `origin` without going to that origin: the same host
 * on another port or scheme, since a cookie is held for a host and not for a port. Pure; an address that does not
 * parse counts as leaving.
 */
export function leavesOrigin(url: string, origin: string): boolean {
  try { const u = new URL(url), o = new URL(origin); return u.hostname === o.hostname && u.origin !== o.origin; } catch { return true; }
}

/** Whether a browser can be driven at all (Playwright importable), without launching one. */
export async function browserAvailable(opts?: { playwrightPath?: string }): Promise<boolean> {
  try {
    const mod = (await import(opts?.playwrightPath ?? process.env.CRENEL_PLAYWRIGHT ?? "playwright")) as { chromium?: unknown; default?: { chromium?: unknown } };
    return !!(mod.chromium ?? mod.default?.chromium);
  } catch { return false; }
}

/**
 * The two ways a value is written into an address, since a page's script reads its own address three ways: decoded
 * as a component, decoded as a whole address (which leaves "/", "=", ":" and the like encoded if they were), or not
 * decoded at all.
 *   - "component": every reserved character encoded, what a form or a link builder sends
 *   - "typed": as typed in the address bar, only what would end the value or the address encoded
 * Pure.
 */
export type AddressSpelling = "component" | "typed";
export function spellInAddress(value: string, how: AddressSpelling): string {
  return how === "component" ? encodeURIComponent(value) : encodeURI(value).replace(/[#&+]/g, (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`);
}

/** An account's session for the browser: its Cookie header, and the one origin it is set for. */
export interface BrowserSession { cookie: string; origin: string }

/** The name and value of each cookie of a Cookie header. Pure. */
export function cookiePairs(header: string): [string, string][] {
  return header.split(";").map((c) => c.trim()).filter((c) => c.indexOf("=") > 0).map((c) => [c.slice(0, c.indexOf("=")).trim(), c.slice(c.indexOf("=") + 1).trim()]);
}

/** The payload to inject so a DOM sink executes alert(nonce). Kept broad but generic. */
export function domXssPayload(nonce: string): string {
  return domXssPayloads(nonce)[0]!;
}

/**
 * The payloads tried in turn, one per place a sink can write to. Where the value lands decides what runs:
 *   - in markup or in an attribute: an element with an error handler, after closing the attribute
 *   - inside an element whose content is not parsed as markup (an option of a select, a textarea, a title):
 *     the same element, after closing those
 *   - in markup, on a page whose server reads the same value and fails on a quote (a search it also runs, a
 *     filter in front of it): the same element written without any quote, so that the page is rendered at all
 *   - in an address the page navigates to or loads: a javascript: URL
 * Each calls alert(nonce); nothing is proven unless that dialog fires. Pure.
 */
export function domXssPayloads(nonce: string): string[] {
  // No space in the element: a query string carries a space as "+", which a script that reads location with
  // decodeURIComponent does not turn back. A slash separates the attributes as well.
  const img = `<img/src="x"/onerror="alert('${nonce}')">`;
  // Without a quote the nonce is spelled as the source of a regular expression, which a nonce of letters and
  // digits is; any other nonce has no such spelling and the payload is left out.
  const bare = /^[a-z0-9]+$/i.test(nonce) ? [`<img/src/onerror=alert(/${nonce}/.source)>`] : [];
  return [`">${img}`, `</option></select></textarea></title>${img}`, ...bare, `javascript:alert('${nonce}')`];
}
