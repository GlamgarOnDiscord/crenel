// Two controls a login is expected to have, each proven against the login flow the operator declared:
//
//   - throttling: a burst of wrong passwords for a declared test account is answered like the first one,
//     and the real password still logs in at once (no throttle, no lockout);
//   - a guessable password: an account the model saw (never a declared one) logs in with one of a short,
//     fixed list of the passwords people most often choose, while a random one is refused.
//
// Both oracles are pure. The list holds no target's value: it is the head of the usual most-common-password
// rankings plus the classic defaults of a fresh install, and the account's own name. Nothing here is a
// dictionary attack: at most GUESSES attempts per account, on a staging target with active testing on.

export const BURST = 20;
export const GUESSES = 24;

/** GUESSES minus the three name-derived guesses: every entry is tried for every account. */
const COMMON = [
  "123456", "password", "12345678", "qwerty", "123456789", "12345", "abc123", "password1",
  "admin", "admin123", "administrator", "root", "toor", "changeme", "letmein", "welcome", "test", "guest", "P@ssw0rd", "passw0rd", "default",
];

/** The passwords tried for an account: its own name first (and name+123), then the whole common list. At most GUESSES. Pure. */
export function guessList(username: string): string[] {
  const local = username.split("@")[0] ?? username;
  const own = [local, `${local}123`, username].filter((v) => v.length >= 3);
  return [...new Set([...own, ...COMMON])].slice(0, GUESSES);
}

/** A found password, masked for a report: its first character and its length, the length alone when it is short. Pure. */
export function maskPassword(p: string): string {
  return p.length < 6 ? `${"•".repeat(p.length)} (${p.length} characters)` : `${p[0]}${"•".repeat(Math.min(p.length - 1, 9))} (${p.length} characters)`;
}

/** The words of a login's answer: letters and digits, two characters or more. A bare number (a counter, a clock) is not one. */
const words = (body: string): Set<string> => new Set((body.slice(0, 200_000).toLowerCase().match(/[\p{L}\p{N}_]{2,}/gu) ?? []).filter((w) => !/^\p{N}+$/u.test(w)));

/** What a login's answer says only when it accepts a password, and only when it refuses one. */
export interface LoginTells { accepted: string[]; refused: string[] }

/**
 * A login that answers the right and the wrong password with the same status and the same redirect, and sets a
 * cookie on both: only the page tells them apart. From two accepted answers (the declared accounts' own
 * passwords) and two refused ones (random passwords): the words every accepted answer carries and no refused one
 * does, and the reverse. The names of the accounts are left out, another account's page would not carry them, and
 * so is what changes from one answer to the next, which is in neither pair. Null when no word tells an accepted
 * answer: a missing error message alone is not a session. Pure.
 */
export function loginTells(input: { accepted: string[]; refused: string[]; names: string[] }): LoginTells | null {
  if (input.accepted.length < 2 || input.refused.length < 2) return null;
  const acc = input.accepted.map(words), ref = input.refused.map(words);
  const names = new Set(input.names.flatMap((n) => [...words(n)]));
  const only = (these: Set<string>[], those: Set<string>[]) => [...these[0]!].filter((w) => !names.has(w) && these.every((s) => s.has(w)) && !those.some((s) => s.has(w)));
  const accepted = only(acc, ref);
  return accepted.length ? { accepted, refused: only(ref, acc) } : null;
}

/**
 * An answer that carries the words of an accepted login and none of a refused one. Nine of its words in ten are
 * enough: what the declared accounts have in common (a team, a plan, a name the operator gave both) is on their
 * pages and not on another account's, and it is never more than a few words. Pure.
 */
export function answeredAsAccepted(body: string, tells: LoginTells): boolean {
  const w = words(body), n = tells.accepted.length;
  return n > 0 && tells.accepted.filter((x) => !w.has(x)).length <= Math.floor(n / 10) && !tells.refused.some((x) => w.has(x));
}

/** An answer that carries every word of a refused login and is not an accepted one. An answer that is neither was not judged. Pure. */
export function answeredAsRefused(body: string, tells: LoginTells): boolean {
  const w = words(body);
  return tells.refused.length > 0 && tells.refused.every((x) => w.has(x)) && !answeredAsAccepted(body, tells);
}

/** One login attempt as the oracles see it: `opened` is a session, `ms` the time the answer took. */
export interface Attempt { status: number; opened: boolean; retryAfter: boolean; ms?: number }

const median = (xs: number[]) => { const s = [...xs].sort((a, b) => a - b); return s[Math.floor(s.length / 2)] ?? 0; };

/**
 * No throttle and no lockout: every wrong password was refused the same way as the first (same status, no
 * 429, no Retry-After, none opened a session), and the real password logged in right after. Pure.
 */
export function throttleOracle(input: { realBefore: Attempt | null; wrong: Attempt[]; realAfter: Attempt | null; needed?: number }): { verdict: "proven" | "refuted" | "lead"; reason: string } {
  const need = input.needed ?? BURST;
  const w = input.wrong;
  // Without a login that works BEFORE the burst, a refusal after it says nothing about a lockout.
  if (!input.realBefore?.opened) return { verdict: "lead", reason: `the declared password did not log in before the burst (${input.realBefore ? input.realBefore.status : "no answer"}): nothing was tested` };
  const first = w[0];
  if (!first) return { verdict: "lead", reason: "no attempt was answered" };
  if (first.opened) return { verdict: "lead", reason: "a wrong password opened a session: this is not a throttling question" };
  if (first.status >= 500) return { verdict: "lead", reason: `the login answered ${first.status} to a wrong password: nothing to compare` };
  const i = w.findIndex((a) => a.status === 429 || a.retryAfter || a.status !== first.status || a.opened);
  if (i === 0) return { verdict: "refuted", reason: `the first attempt was already answered ${first.status}${first.retryAfter ? " with Retry-After" : ""}: the login is throttled` };
  if (i > 0) return { verdict: "refuted", reason: `attempt ${i + 1} was answered ${w[i]!.status}${w[i]!.retryAfter ? " with Retry-After" : ""} where the first got ${first.status}: the login reacts to a burst` };
  if (w.length < need) return { verdict: "lead", reason: `only ${w.length} of ${need} attempts were answered` };
  if (!input.realAfter) return { verdict: "lead", reason: "the real password could not be tried after the burst" };
  // A throttle can also be a growing delay with the same answer: the last attempts against the first ones.
  const head = median(w.slice(0, 5).map((a) => a.ms ?? 0)), tail = median(w.slice(-5).map((a) => a.ms ?? 0));
  if (tail > 1000 && tail > 3 * Math.max(head, 1)) return { verdict: "refuted", reason: `the answers slowed from about ${Math.round(head)} ms to ${Math.round(tail)} ms across the burst: the login delays repeated failures` };
  if (!input.realAfter.opened) return { verdict: "refuted", reason: `after the burst the real password was answered ${input.realAfter.status} with no session: the account is locked or throttled` };
  return { verdict: "proven", reason: `${w.length} wrong passwords in a row were each answered ${first.status}, none refused differently or slowed down, and the real password logged in right after: no throttle and no lockout on this login` };
}

/** A guessed password: one guess opened a session while a random password for the same account was refused. Pure. */
export function guessOracle(input: { control: Attempt | null; hit: { index: number; attempt: Attempt } | null; tried: number }): { verdict: "proven" | "refuted" | "lead"; reason: string } {
  if (!input.control) return { verdict: "lead", reason: "the control attempt (a random password) got no answer" };
  if (input.control.opened) return { verdict: "lead", reason: "a random password opened a session: the login accepts anything, which is another finding" };
  if (input.control.status === 429 || input.control.retryAfter || input.control.status >= 500) return { verdict: "lead", reason: `the control was answered ${input.control.status}${input.control.retryAfter ? " with Retry-After" : ""}: the login is throttled or failing, no guess was sent` };
  if (!input.hit || !input.hit.attempt.opened) return { verdict: "refuted", reason: `none of ${input.tried} common passwords opened a session` };
  return { verdict: "proven", reason: `guess ${input.hit.index + 1} of a fixed list of common passwords opened a session, while a random password was refused (${input.control.status})` };
}
