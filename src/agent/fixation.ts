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

const shape = (p: Page): string => `${p.status} ${p.location ?? ""}`;

/**
 * A browser's jar after an answer from `from`: `held`, with the cookies of `setCookies` it would send to every
 * one of `to` (its host or Domain, its Path, Secure). A cookie that would stay home for one of them is not kept:
 * the proof only follows what a browser carries to the login and to the page alike. Pure.
 */
export function heldCookies(setCookies: string[], from: string, to: string[], held = new Map<string, string>()): Map<string, string> {
  const src = new URL(from);
  for (const sc of setCookies) {
    const seen = to.map((u) => cookieFor(sc, src, new URL(u)));
    const c = seen[0];
    if (!c || c.dropped) continue;
    if (c.gone) held.delete(c.name);
    else if (seen.every((x) => x && !x.off)) held.set(c.name, c.value);
  }
  return held;
}

/**
 * Who a page was served to, from two reads by the account's session and two by visitors. Null when the page
 * answers both alike, or one kind in two ways: it does not tell a session. A name of the account (`names`) that
 * its own reads show and no visitor's does must be there too: a public page that only resembles the account's is
 * not the account's. Pure.
 */
export function readerOf(account: Page[], visitor: Page[], names: string[]): ((p: Page) => Reader) | null {
  const a = account[0], v = visitor[0];
  if (!a || !v || account.length < 2 || visitor.length < 2) return null;
  if (account.some((p) => shape(p) !== shape(a)) || visitor.some((p) => shape(p) !== shape(v))) return null;
  const own = names.filter((n) => n && account.every((p) => p.body.includes(n)) && !visitor.some((p) => p.body.includes(n)));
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
