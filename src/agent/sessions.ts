// Sessions for the exploration layer: an account that declares a `login` flow
// (short-lived JWTs, no pre-obtained token) is logged in by the run itself, and
// logged in again when its JWT is about to expire. The token lives in memory
// only (never in the config, a journal line or a finding); the password is read
// from the environment at call time, by the NAME the config gives.
//
// A session proves nothing: it only lets the validators run as that account.
// A failed login means fewer probes, never a finding. Logging in is a POST, so
// it needs scope.allowActiveTesting, like the authz-matrix login it mirrors.
// Bearer tokens only: a cookie-only session is not carried by the exploration.

import { login, type LoginSpec } from "../checks/session.js";
import type { Scope } from "../core/scope.js";
import type { CheckContext } from "../core/types.js";

export interface SessionAccount { token?: string; login?: LoginSpec }
interface Held { token: string; exp?: number }

const held = new Map<string, Held>();
const failed = new Map<string, number>();
const RETRY_MS = 30_000;
/** Renew this long before the token's own expiry, so a multi-request proof does not straddle it. */
const SKEW_MS = 10_000;

const keyOf = (s: LoginSpec, base = "") => `${base}|${s.url}|${s.usernameEnv ?? s.username ?? ""}|${s.passwordEnv}`;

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
export function needsLogin(h: Held | undefined, now: number): boolean {
  return !h || (h.exp !== undefined && h.exp - now < SKEW_MS);
}

/** The bearer token of an account: the declared one, else the one a login obtained. */
export function sessionToken(acc: SessionAccount | undefined): string | undefined {
  if (!acc) return undefined;
  if (acc.token) return acc.token;
  if (!acc.login) return undefined;
  return held.get(keyOf(acc.login, ""))?.token;
}

/** Log in every account that declares a login and has no usable token. Returns one line per event (no secret). */
export async function ensureSessions(accounts: Record<string, SessionAccount | undefined> | undefined, scope: Scope, stagingUrl: string | undefined, env: NodeJS.ProcessEnv = process.env, now = Date.now()): Promise<string[]> {
  const lines: string[] = [];
  if (!accounts || !stagingUrl || !scope.allowActiveTesting) return lines;
  for (const [k, acc] of Object.entries(accounts)) {
    if (!acc?.login || acc.token) continue;
    const key = keyOf(acc.login, "");
    if (!needsLogin(held.get(key), now)) continue;
    const last = failed.get(key);
    if (last !== undefined && now - last < RETRY_MS) continue;
    try {
      const s = await login({ stagingUrl, scope } as unknown as CheckContext, acc.login, env);
      if (!s.token) { failed.set(key, now); lines.push(`account ${k}: the login returned a cookie session only, which the exploration does not carry`); continue; }
      held.set(key, { token: s.token, exp: jwtExpiry(s.token) });
      failed.delete(key);
      lines.push(`account ${k} logged in`);
    } catch (err) {
      failed.set(key, now);
      lines.push(`account ${k} could not log in: ${(err as Error).message}`);
    }
  }
  return lines;
}

/** Test hook: forget every held session. */
export function resetSessions(): void { held.clear(); failed.clear(); }
