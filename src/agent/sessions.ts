// Sessions for the exploration layer: an account that declares a `login` flow
// (short-lived JWTs, no pre-obtained token) is logged in by the run itself, and
// logged in again when its JWT is about to expire. The session lives in memory
// only (never in the config, a journal line or a finding); the password is read
// from the environment at call time, by the NAME the config gives.
//
// A session proves nothing: it only lets the validators run as that account.
// A failed login means fewer probes, never a finding. Logging in is a POST, so
// it needs scope.allowActiveTesting, like the authz-matrix login it mirrors.
// A login may give a bearer, a session cookie, or both: whatever it gives is
// carried. A cookie-only session has no token to read an identity from, nor
// a lifetime: it is taken again every ten minutes.
//
// Sessions are held per login spec OBJECT of the loaded config, so a second
// run, another target or a reloaded config never reuses a token: it holds
// other objects. A changed password value drops the held session too.

import { createHash } from "node:crypto";
import { login, loginUrl, type LoginSpec } from "../checks/session.js";
import type { Scope } from "../core/scope.js";
import type { CheckContext } from "../core/types.js";

export interface SessionAccount { token?: string; cookie?: string; login?: LoginSpec }
interface Held { token: string; cookie?: string; exp?: number; cred: string; origin: string }

const held = new WeakMap<LoginSpec, Held>();
const failed = new WeakMap<LoginSpec, number>();
const RETRY_MS = 30_000;
/** Renew this long before the token's own expiry, so a multi-request proof does not straddle it. */
const SKEW_MS = 10_000;
/** A cookie says nothing readable about its lifetime: a cookie-only session is taken again after this long. */
const COOKIE_TTL_MS = 10 * 60_000;

/** The `exp` of a JWT in milliseconds, or undefined (opaque token, no exp). Pure. */
export function jwtExpiry(token: string): number | undefined {
  const part = token.split(".")[1];
  if (!part) return undefined;
  try {
    const exp = (JSON.parse(Buffer.from(part, "base64url").toString("utf8")) as { exp?: unknown }).exp;
    return typeof exp === "number" && Number.isFinite(exp) ? exp * 1000 : undefined;
  } catch { return undefined; }
}

/** True when a held token should be replaced before the next request. Pure. */
export function needsLogin(h: { exp?: number } | undefined, now: number): boolean {
  return !h || (h.exp !== undefined && h.exp - now < SKEW_MS);
}

const live = (acc: SessionAccount | undefined, now: number): Held | undefined => {
  const h = acc?.login ? held.get(acc.login) : undefined;
  return h && (h.exp === undefined || h.exp > now) ? h : undefined;
};

/** The bearer token of an account: the declared one, else the one a login obtained, while it has not expired. */
export function sessionToken(acc: SessionAccount | undefined, now = Date.now()): string | undefined {
  return acc?.token || live(acc, now)?.token || undefined;
}

/**
 * What stands for the account's session when one only needs to know there is
 * one, or whether two accounts hold the same: the bearer, else the cookie.
 * Never sent anywhere and never shown.
 */
export function sessionCredential(acc: SessionAccount | undefined, now = Date.now()): string | undefined {
  const t = sessionToken(acc, now);
  if (t) return t;
  const c = sessionCookie(acc, now);
  return c ? `cookie ${c}` : undefined;
}

/** The account's session cookie (never for a declared token): the one its login set, else the one the config
 *  declares (accounts.<x>.cookie, a session the operator took by hand, as the authorization matrix uses it). */
export function sessionCookie(acc: SessionAccount | undefined, now = Date.now(), url?: string, home?: string): string | undefined {
  const h = acc?.token ? undefined : live(acc, now);
  const cookie = h?.cookie ?? (acc?.token ? undefined : acc?.cookie || undefined);
  if (!cookie) return undefined;
  // A cookie belongs to the origin whose login set it, and a declared one to the staging origin (`home`): another
  // declared host never receives it.
  if (url) { try { const own = h?.cookie ? h.origin : home ? new URL(home).origin : undefined; if (!own || new URL(url).origin !== own) return undefined; } catch { return undefined; } }
  return cookie;
}

/** Drop the session a login obtained (after a proof changed the account's credentials). */
export function forgetSession(spec: LoginSpec | undefined): void {
  if (spec) { held.delete(spec); failed.delete(spec); }
}

/** What the login of an account sends, hashed: a changed password, client secret or grant field is another session. */
const credOf = (spec: LoginSpec, env: NodeJS.ProcessEnv): string => {
  const extra = JSON.stringify([Object.entries(spec.extra ?? {}).sort(), Object.entries(spec.extraEnv ?? {}).sort().map(([f, name]) => [f, env[name] ?? ""])]);
  return createHash("sha256").update(`${spec.usernameEnv ? env[spec.usernameEnv] ?? "" : spec.username ?? ""}\n${env[spec.passwordEnv] ?? ""}\n${extra}`).digest("hex");
};

/**
 * Hold a session a proof opened itself, for an account whose declared password no longer opens one (a password
 * change the proof could not undo). Without it every later proof of the run loses that account. The session
 * lasts as long as its token says, or as a cookie is held; it is never renewed, the declared login being dead,
 * so a long run may still lose the account once it expires. A token the account declares comes before it.
 */
export function holdSession(spec: LoginSpec | undefined, s: { token?: string; cookie?: string } | null | undefined, stagingUrl: string | undefined, env: NodeJS.ProcessEnv = process.env, now = Date.now()): boolean {
  if (!spec || !stagingUrl || (!s?.token && !s?.cookie)) return false;
  let origin: string;
  try { origin = new URL(loginUrl({ stagingUrl }, spec)).origin; } catch { return false; }
  held.set(spec, { token: s.token ?? "", cookie: s.cookie, exp: s.token ? jwtExpiry(s.token) : now + COOKIE_TTL_MS, cred: credOf(spec, env), origin });
  failed.delete(spec);
  return true;
}

/** Log in every account that declares a login and has no usable token. Returns one line per event (no secret). */
export async function ensureSessions(accounts: Record<string, SessionAccount | undefined> | undefined, scope: Scope, stagingUrl: string | undefined, env: NodeJS.ProcessEnv = process.env, now = Date.now()): Promise<string[]> {
  const lines: string[] = [];
  if (!accounts || !stagingUrl || !scope.allowActiveTesting) return lines;
  try { new URL(stagingUrl); } catch { return lines; }
  for (const [k, acc] of Object.entries(accounts)) {
    const spec = acc?.login;
    if (!spec || acc.token) continue;
    // The session belongs to the origin that gave it: the login's own, which may be another declared host than the staging URL.
    let origin: string;
    try { origin = new URL(loginUrl({ stagingUrl }, spec)).origin; } catch { continue; }
    // Everything the login sends: a changed client secret or grant field is another session, like a changed password.
    const cred = credOf(spec, env);
    const h = held.get(spec);
    const stale = !!h && (h.cred !== cred || h.origin !== origin);
    if (stale) held.delete(spec);
    if (!stale && !needsLogin(h, now)) continue;
    const last = failed.get(spec);
    if (!stale && last !== undefined && now - last < RETRY_MS) continue;
    try {
      const s = await login({ stagingUrl, scope } as unknown as CheckContext, spec, env);
      if (!s.token && !s.cookie) { failed.set(spec, now); lines.push(`account ${k}: the login returned neither a token nor a session cookie`); continue; }
      held.set(spec, { token: s.token ?? "", cookie: s.cookie, exp: s.token ? jwtExpiry(s.token) : now + COOKIE_TTL_MS, cred, origin });
      failed.delete(spec);
      lines.push(`account ${k} logged in`);
    } catch (err) {
      failed.set(spec, now);
      lines.push(`account ${k} could not log in: ${(err as Error).message}`);
    }
  }
  return lines;
}
