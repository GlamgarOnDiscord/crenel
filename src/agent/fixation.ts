// Session fixation oracle for the exploration layer (explore.session-fixation).
//
// A session identifier that survives the login: the cookie a visitor is given before signing in still names the
// session afterwards. Whoever knew that cookie beforehand (it was planted in the browser, or read from it) is
// then signed in as the account, with no password.
//
// The proof follows one visitor's cookie through an account's own login, on a page only the account reads:
//   before   : the visitor's cookie reads the page as a visitor does
//   victim   : the account logs in with that cookie in its browser, and reads the page as itself
//   attacker : the visitor's cookie, exactly as it was before the login, reads the page as the account does
//   other    : another visitor's cookie, never used to log in, still reads it as a visitor
// What the page says is told from two reads by the account's own session and two by visitors: by the status and
// the redirect when they differ, else by the words of the page (loginTells). Mechanism only. Pure.

import { answeredAsAccepted, answeredAsRefused, loginTells } from "./authguard.js";
import { cookieFor } from "./csrf.js";

export interface Page { status: number; location?: string; body: string }
export type Reader = "account" | "visitor" | "neither";
/** A browser's cookies, each under its name, host or Domain, and path (cookieFor's `slot`). */
export type Jar = Map<string, { name: string; value: string; path: string }>;

const shape = (p: Page): string => `${p.status} ${p.location ?? ""}`;

/**
 * A browser's jar after an answer from `from`: `held`, with the cookies of `setCookies` it would send to every
 * one of `to` (its host or Domain, its Path, Secure). A cookie that would stay home for one of them is not kept:
 * the proof only follows what a browser carries to the login and to the page alike. Pure.
 */
export function heldCookies(setCookies: string[], from: string, to: string[], held: Jar = new Map(), now = Date.now()): Jar {
  const src = new URL(from);
  for (const sc of setCookies) {
    const seen = to.map((u) => cookieFor(sc, src, new URL(u), now));
    const c = seen[0];
    if (!c || c.dropped) continue;
    // A Set-Cookie replaces or deletes the cookie of its own name, host and path, never a namesake set elsewhere.
    // A replacement keeps the place of the cookie it replaces: a browser keeps its creation time, and orders by it.
    if (!c.gone && seen.every((x) => x && !x.off)) held.set(c.slot, { name: c.name, value: c.value, path: c.path });
    else held.delete(c.slot);
  }
  return held;
}

/** The Cookie header of a jar: the longer path first, then the older cookie, as a browser orders them. Pure. */
export const cookieHeader = (jar: Jar): string => [...jar.values()].sort((a, b) => b.path.length - a.path.length).map((c) => `${c.name}=${c.value}`).join("; ");

/**
 * Who a page was served to, from two reads by the account's session and two by visitors. Null when the page
 * answers both alike, or one kind in two ways: it does not tell a session. Null too when names of the account are
 * given (`names`) and its own reads show none that a visitor's lack: every name they do show must then be on a
 * page for it to be the account's, so a public page that only resembles the account's is not. Pure.
 */
export function readerOf(account: Page[], visitor: Page[], names: string[]): ((p: Page) => Reader) | null {
  const a = account[0], v = visitor[0];
  if (!a || !v || account.length < 2 || visitor.length < 2) return null;
  if (account.some((p) => shape(p) !== shape(a)) || visitor.some((p) => shape(p) !== shape(v))) return null;
  const given = names.filter(Boolean), own = given.filter((n) => account.every((p) => p.body.includes(n)) && !visitor.some((p) => p.body.includes(n)));
  // Names were given and the account's own reads show none that a visitor's lack: the page does not name the account.
  if (given.length && !own.length) return null;
  const named = (p: Page) => own.every((n) => p.body.includes(n));
  if (shape(a) !== shape(v)) return (p) => (shape(p) === shape(a) && named(p) ? "account" : shape(p) === shape(v) ? "visitor" : "neither");
  const tells = loginTells({ accepted: account.map((p) => p.body), refused: visitor.map((p) => p.body), names });
  if (!tells) return null;
  return (p) => (shape(p) !== shape(a) ? "neither" : answeredAsAccepted(p.body, tells) && named(p) ? "account" : answeredAsRefused(p.body, tells) ? "visitor" : "neither");
}

export function fixationOracle(input: { before: Reader; victim: Reader; attacker: Reader; other: Reader }): { verdict: "proven" | "refuted" | "lead"; reason: string } {
  if (input.before !== "visitor") return { verdict: "lead", reason: "the cookie a visitor holds before any login does not read the page as a visitor: nothing to compare" };
  if (input.victim !== "account") return { verdict: "lead", reason: "the login sent with the visitor's cookie did not open a session the page shows: nothing was tested" };
  if (input.other !== "visitor") return { verdict: "lead", reason: "another visitor's cookie, never used to log in, does not read the page as a visitor: the page does not tell one session from another" };
  if (input.attacker === "account") return { verdict: "proven", reason: "the cookie a visitor held before the login, presented alone and unchanged after it, reads the page as the account does; before the login it read it as a visitor, and another visitor's cookie still does" };
  if (input.attacker === "visitor") return { verdict: "refuted", reason: "the cookie a visitor held before the login still reads the page as a visitor after it: the login gives the session another identifier" };
  return { verdict: "lead", reason: "after the login, the visitor's cookie reads the page neither as the account nor as a visitor: review by hand" };
}
