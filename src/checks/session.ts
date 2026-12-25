// Authenticated sessions for the authz checks: a test account may declare a
// login flow instead of a pre-obtained token, and the run logs in itself. Short
// tokens (a 60 s JWT) and cookie sessions are out of reach of a static token in
// the config; a fresh login per run reaches them.
//
// A session proves nothing. It only lets the existing oracles (authzOracle, the
// same-identity guard) run as that account; a failed login means fewer probes,
// never a finding. The password is read from the environment at call time, by
// the NAME the config gives (never a value in the config, argv or a log).

import { safeFetch } from "../core/net.js";
import type { CheckContext } from "../core/types.js";
import { getField } from "./active-common.js";
import { writeLikeBrowser } from "../agent/formtoken.js";
import { cookieFor } from "../agent/csrf.js";
import { randomBytes } from "node:crypto";

export interface LoginSpec {
  /** Login endpoint: a path on the staging URL or an absolute URL on a declared host. */
  url: string;
  username?: string;
  /** Env var holding the username (instead of `username`). */
  usernameEnv?: string;
  /** Env var holding the password (required: never the value). */
  passwordEnv: string;
  usernameField?: string;
  passwordField?: string;
  /** "json" (default) or "form" (application/x-www-form-urlencoded). */
  format?: "json" | "form";
  /** Dotted path of the token in the JSON answer, when it is not found by shape. */
  tokenPath?: string;
  /** Fixed fields the login also expects (an OAuth password grant: grant_type, client_id). Never a secret. */
  extra?: Record<string, string>;
  /** Fields whose value is a secret: field name to the NAME of the env var holding it (a client secret). */
  extraEnv?: Record<string, string>;
}
export interface Session { token?: string; cookie?: string; headers?: Record<string, string> }
type Answer = { status: number; headers: Headers; body: string };

const ENV_NAME = /^[A-Z_][A-Z0-9_]{0,127}$/;
const JWT = /^[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*$/;
const TOKEN_KEYS = ["access_token", "accessToken", "auth_token", "authToken", "token", "jwt", "id_token", "idToken"];

/** Every credential returned by a login belongs to the same session. Send both:
 * some stacks require a bearer for the API and a CSRF/session cookie together. */
export function sessionHeaders(session?: Session): Record<string, string> {
  if (!session) return {};
  const custom = effectiveCustomHeaders(session);
  return { ...custom, ...(session.token ? { authorization: `Bearer ${session.token}` } : {}), ...(session.cookie ? { cookie: session.cookie } : {}) };
}

/** Redacted curl flags matching the credentials that were actually sent. */
export function sessionReplayHeaders(session?: Session, label = "SESSION"): string {
  if (!session) return "";
  const custom = Object.keys(effectiveCustomHeaders(session))
    .map((name) => ` -H ${shellQuote(`${name}: <${label}_AUTH>`)}`)
    .join("");
  return `${session.token ? ` -H 'authorization: Bearer <${label}_TOKEN>'` : ""}${session.cookie ? ` -H 'cookie: <${label}_COOKIE>'` : ""}${custom}`;
}

/** One effective value per case-insensitive custom header. Explicit token and
 * cookie fields take precedence over custom aliases of Authorization/Cookie. */
function effectiveCustomHeaders(session: Session): Record<string, string> {
  const out: Record<string, string> = {};
  const names = new Map<string, string>();
  for (const [name, value] of Object.entries(session.headers ?? {})) {
    const lower = name.toLowerCase();
    if ((lower === "authorization" && session.token) || (lower === "cookie" && session.cookie)) continue;
    const previous = names.get(lower);
    if (previous) delete out[previous];
    names.set(lower, name);
    out[name] = value;
  }
  return out;
}

const shellQuote = (value: string): string => `'${value.replaceAll("'", `'"'"'`)}'`;

/** True for a string that is a JWT: three base64url parts whose header decodes to JSON with `alg`. */
export function isJwt(s: string): boolean {
  if (!JWT.test(s)) return false;
  try { return typeof (JSON.parse(Buffer.from(s.split(".")[0]!, "base64url").toString("utf8")) as { alg?: unknown }).alg === "string"; } catch { return false; }
}

function findJwt(v: unknown, depth = 0): string | undefined {
  if (typeof v === "string") return isJwt(v) ? v : undefined;
  if (depth > 6 || !v || typeof v !== "object") return undefined;
  for (const x of Object.values(v as Record<string, unknown>)) { const t = findJwt(x, depth + 1); if (t) return t; }
  return undefined;
}

function findTokenKey(v: unknown, depth = 0): string | undefined {
  if (depth > 6 || !v || typeof v !== "object" || Array.isArray(v)) return undefined;
  const o = v as Record<string, unknown>;
  for (const k of TOKEN_KEYS) if (typeof o[k] === "string" && (o[k] as string).length >= 16 && !/\s/.test(o[k] as string)) return o[k] as string;
  for (const x of Object.values(o)) { const t = findTokenKey(x, depth + 1); if (t) return t; }
  return undefined;
}

/**
 * The session a login answer carries, or null. Pure: a 2xx/3xx answer, a token
 * (declared path, else a JWT anywhere in the JSON, else a conventional token key)
 * and/or the cookies it sets (cookies being cleared are left out).
 */
export function extractSession(res: Answer, tokenPath?: string): Session | null {
  if (res.status < 200 || res.status >= 400) return null;
  let json: unknown;
  try { json = JSON.parse(res.body); } catch { json = undefined; }
  let token: string | undefined;
  if (json !== undefined) {
    if (tokenPath) { const t = getField(json, tokenPath); token = typeof t === "string" && t ? t : undefined; }
    else token = findJwt(json) ?? findTokenKey(json);
  }
  const pairs: string[] = [];
  for (const sc of res.headers.getSetCookie()) {
    const [pair = "", ...attrs] = sc.split(";");
    const eq = pair.indexOf("=");
    if (eq <= 0) continue;
    const value = pair.slice(eq + 1).trim();
    if (!value || attrs.some((a) => /^\s*max-age\s*=\s*(0|-\d+)\s*$/i.test(a) || /^\s*expires\s*=\s*thu, 01 jan 1970/i.test(a))) continue;
    pairs.push(`${pair.slice(0, eq).trim()}=${value}`);
  }
  const cookie = pairs.length ? pairs.join("; ") : undefined;
  if (!token && !cookie) return null;
  return { ...(token ? { token } : {}), ...(cookie ? { cookie } : {}) };
}

/**
 * The cookies a client holds after the answer of `url`: those it sent, each replaced by the answer's cookie of the
 * same name and dropped when the answer deletes it (Max-Age first, else an Expires in the past), then the answer's
 * new ones. A namesake the answer sets for another path or host is another cookie: it neither replaces nor deletes
 * the one that was sent. Pure; undefined when none is left.
 */
export function cookiesAfter(sent: string, setCookies: string[], url: string, now = Date.now()): string | undefined {
  const jar = new Map<string, string>(), at = new URL(url);
  for (const c of sent.split(";")) { const i = c.indexOf("="); if (i > 0) jar.set(c.slice(0, i).trim(), c.slice(i + 1).trim()); }
  for (const sc of setCookies) {
    const c = cookieFor(sc, at, at, now);
    if (!c || c.dropped) continue;
    if (c.off) { if (!c.gone && !jar.has(c.name)) jar.set(c.name, c.value); continue; }
    if (c.gone) jar.delete(c.name); else jar.set(c.name, c.value);
  }
  return jar.size ? [...jar].map(([k, v]) => `${k}=${v}`).join("; ") : undefined;
}

/** Log in once as a declared account. Throws with a reason (never the password) when no session comes back. */
export async function login(ctx: CheckContext, spec: LoginSpec, env: NodeJS.ProcessEnv = process.env): Promise<Session> {
  if (!spec?.url || !ENV_NAME.test(spec.passwordEnv ?? "")) throw new Error("login needs `url` and `passwordEnv` (the NAME of an env var)");
  if (spec.usernameEnv !== undefined && !ENV_NAME.test(spec.usernameEnv)) throw new Error("usernameEnv must be the NAME of an env var");
  const password = env[spec.passwordEnv];
  const username = spec.usernameEnv ? env[spec.usernameEnv] : spec.username;
  if (!password) throw new Error(`${spec.passwordEnv} is not set`);
  if (!username) throw new Error(spec.usernameEnv ? `${spec.usernameEnv} is not set` : "login needs `username` or `usernameEnv`");
  const a = await loginAttempt(ctx, spec, username, password, env);
  // The redirects a browser answers with a read: a 307 or a 308 would have the form sent again, which is not a landing.
  const to = a.status === 301 || a.status === 302 || a.status === 303 ? a.locationRaw : undefined;
  const at = new URL(loginUrl(ctx, spec)).pathname;
  const settle = async (opened: Session): Promise<Session> => {
    const s = await landed(ctx, spec, opened, to);
    if (!s.token && !s.cookie) throw new Error(`login at ${at} opened a session that the page it leads to cleared`);
    return s;
  };
  if (a.session) return settle(a.session);
  if (a.pageCookie) {
    // The answer set nothing of its own, and the form carried the cookie of its page: a server that opened the
    // session on that page keeps it there. What tells this from a refusal is the answer to a wrong password, sent
    // from a page of its own so that it does not touch the session just opened.
    const w = await loginAttempt(ctx, spec, username, `Cr-${randomBytes(12).toString("base64url")}`, env, undefined, "control");
    if (w.status < 500 && loginShape(a) !== loginShape(w)) return settle({ cookie: a.pageCookie });
    throw new Error(`login at ${at} answered ${a.status} as it answers a wrong password, with no token or session cookie of its own`);
  }
  throw new Error(`login at ${at} answered ${a.status} with no token or session cookie`);
}

/**
 * The session a browser holds once the login has taken it where it leads. A login that answers with a redirect is
 * followed as a browser follows it (a read, on the login's own origin, two pages at most), and the cookies those pages
 * set join the session: an application that sets a preference or a second identifier on the page after the login
 * expects it on every later request. A login that answers without a redirect, or with a token alone, is left as it is.
 * A page that clears every cookie on the way leaves no cookie session, as in a browser.
 */
async function landed(ctx: CheckContext, spec: LoginSpec, session: Session, to: string | undefined): Promise<Session> {
  if (!session.cookie || !to) return session;
  const origin = new URL(loginUrl(ctx, spec)).origin;
  let cookie: string | undefined = session.cookie, from = loginUrl(ctx, spec), next: string | undefined = to;
  for (let hop = 0; hop < 2 && next && cookie; hop++) {
    let url: URL;
    try { url = new URL(next, from); } catch { break; }
    if (url.origin !== origin) break;
    try {
      const res = await safeFetch(url.toString(), ctx.scope, { method: "GET", headers: { cookie, accept: "text/html,*/*" }, followRedirects: false });
      cookie = cookiesAfter(cookie, res.headers.getSetCookie(), url.toString());
      from = url.toString();
      next = res.status >= 300 && res.status < 400 ? res.headers.get("location") ?? undefined : undefined;
    } catch { break; }
  }
  if (cookie === session.cookie) return session;
  const { cookie: _gone, ...rest } = session;
  return cookie ? { ...rest, cookie } : rest;
}

/** The absolute URL of a login flow. */
export function loginUrl(ctx: Pick<CheckContext, "stagingUrl">, spec: LoginSpec): string {
  return /^https?:\/\//i.test(spec.url) ? spec.url : (ctx.stagingUrl ?? "").replace(/\/$/, "") + "/" + spec.url.replace(/^\//, "");
}

/** One login request with the given credentials: its status, the session it opened (or null), and any Retry-After. */
/** A JSON body from field names: a dotted name ("user.email") nests, as the logins that wrap their fields expect. Pure. */
export function nested(fields: Record<string, string>): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [name, value] of Object.entries(fields)) {
    const parts = name.split(".").filter(Boolean);
    if (parts.some((x) => x === "__proto__" || x === "constructor" || x === "prototype")) { Object.defineProperty(out, name, { value, enumerable: true, writable: true, configurable: true }); continue; }
    let at = out;
    for (const part of parts.slice(0, -1)) { const next = at[part]; at = (next && typeof next === "object" ? next : (at[part] = {})) as Record<string, unknown>; }
    at[parts[parts.length - 1] ?? name] = value;
  }
  return out;
}

/** The fixed fields of a login: the declared ones, then those read from the environment. Throws on a bad name or an unset variable, never with a value. */
export function extraFields(spec: Pick<LoginSpec, "extra" | "extraEnv">, env: NodeJS.ProcessEnv = process.env): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(spec.extra ?? {})) if (typeof v === "string") out[k] = v;
  for (const [k, name] of Object.entries(spec.extraEnv ?? {})) {
    if (!ENV_NAME.test(name ?? "")) throw new Error(`login.extraEnv.${k} must be the NAME of an env var`);
    const v = env[name];
    if (!v) throw new Error(`${name} is not set`);
    out[k] = v;
  }
  return out;
}

/**
 * `cookie` is what the browser already holds when the form is sent (a visitor's cookie, for a fixation proof).
 * `jar` names a browser of its own for this attempt: what one learned of the login page is not shared with another.
 * `pageCookie`: the answer set no session of its own, and these are the cookies of the login page the form carried.
 */
export async function loginAttempt(ctx: CheckContext, spec: LoginSpec, username: string, password: string, env: NodeJS.ProcessEnv = process.env, cookie?: string, jar = ""): Promise<{ status: number; session: Session | null; pageCookie?: string; retryAfter: boolean; ms: number; location?: string; /** The Location header as sent, host included. */ locationRaw?: string; /** The page or the document the login answered with. */ body: string; /** Its Set-Cookie headers, attributes included. */ setCookie: string[] }> {
  const fields = { ...extraFields(spec, env), [spec.usernameField ?? "username"]: username, [spec.passwordField ?? "password"]: password };
  const form = spec.format === "form";
  const body = form ? new URLSearchParams(fields).toString() : JSON.stringify(nested(fields));
  const t0 = Date.now();
  // The form is sent as a browser sends it. A login that refuses a form without the anti-forgery token of its own
  // page is read once, and the form goes again with that token and the cookie the page set with it.
  let carried: string | undefined;
  const res = await writeLikeBrowser({
    // One browser per account, and one per cookie the caller holds: a token and the cookie of its page belong to
    // the session they were read in, and are never sent with another account's credentials.
    run: ctx.scope, who: `login ${jar} ${username} ${cookie ?? ""}`, url: loginUrl(ctx, spec), method: "POST", body,
    // Every login starts as a visitor: where the site serves its forms is read once, each form's token by its own browser.
    ...(ctx.stagingUrl ? { site: { who: "anon", entry: ctx.stagingUrl } } : {}),
    headers: { "content-type": form ? "application/x-www-form-urlencoded" : "application/json", accept: "application/json, */*", ...(cookie ? { cookie } : {}) },
    fetchIt: (method, url, headers, b, manual) => {
      if (method === "POST") carried = Object.entries(headers).find(([k]) => k.toLowerCase() === "cookie")?.[1];
      return safeFetch(url, ctx.scope, { method, body: b, headers, ...(method === "POST" || manual ? { followRedirects: false } : {}) });
    },
  });
  // Where the login sends the browser (path and query: /login?error=1 is not /login): on a form login, often all
  // that tells a session from a refusal.
  let location: string | undefined;
  try { const l = res.headers.get("location"); if (l) { const to = new URL(l, loginUrl(ctx, spec)); location = to.pathname + to.search; } } catch { /* not a URL */ }
  // A cookie the login page set and the form carried goes with the session the answer opens. When the answer opens
  // none of its own, those cookies are reported apart: whether they are a session is the caller's to establish.
  // The caller's own cookie is the caller's to keep.
  const own = extractSession(res, spec.tokenPath), ok = res.status >= 200 && res.status < 400;
  const held = ok && carried !== undefined && carried !== cookie ? cookiesAfter(carried, res.headers.getSetCookie(), loginUrl(ctx, spec)) : undefined;
  const session = own && held ? { ...own, cookie: held } : own;
  return { status: res.status, session, ...(!own && held ? { pageCookie: held } : {}), retryAfter: res.headers.has("retry-after"), ms: Date.now() - t0, location, locationRaw: res.headers.get("location") ?? undefined, body: res.body, setCookie: res.headers.getSetCookie() };
}

/** How a login answered: its status and where it redirects. Many form logins set a cookie whatever the password;
 *  the answer to the real password and to a random one then differ only by this. */
export const loginShape = (a: { status: number; location?: string }): string => `${a.status} ${a.location ?? ""}`;

/**
 * Accounts with a `login` get a fresh session (a declared token or cookie wins).
 * Logging in is a POST, so it needs active testing, like the live probes it serves.
 */
export async function resolveAccounts<R extends { [K in keyof R]?: Session & { login?: LoginSpec } }>(ctx: CheckContext, accounts: R, check: string, env?: NodeJS.ProcessEnv): Promise<R> {
  const out: Record<string, unknown> = { ...accounts };
  for (const [key, a] of Object.entries(accounts) as [string, (Session & { login?: LoginSpec }) | undefined][]) {
    if (!a?.login || a.token || a.cookie) continue;
    ctx.scope.assertActiveAllowed(`${check} (login of account ${key})`);
    try {
      const s = await login(ctx, a.login, env);
      out[key] = { ...a, ...s };
      ctx.log(`${check}: account ${key} logged in (${s.token ? "token" : ""}${s.token && s.cookie ? " + " : ""}${s.cookie ? "session cookie" : ""})`);
    } catch (err) {
      ctx.log(`${check}: account ${key} could not log in: ${(err as Error).message}`);
    }
  }
  return out as R;
}

/** The `sub` claim of a JWT (the account's identity), or undefined. */
export function jwtSub(token?: string): string | undefined {
  if (!token || !isJwt(token)) return undefined;
  try { const sub = (JSON.parse(Buffer.from(token.split(".")[1]!, "base64url").toString("utf8")) as { sub?: unknown }).sub; return typeof sub === "string" || typeof sub === "number" ? String(sub) : undefined; } catch { return undefined; }
}

/** The values of `idField` on every object of a JSON listing (any depth), in order, deduplicated. */
export function listedIds(body: string, idField: string): string[] {
  let json: unknown;
  try { json = JSON.parse(body); } catch { return []; }
  const out = new Set<string>();
  const walk = (v: unknown, depth: number) => {
    if (depth > 6 || !v || typeof v !== "object") return;
    if (!Array.isArray(v)) { const id = (v as Record<string, unknown>)[idField]; if ((typeof id === "string" && id) || typeof id === "number") out.add(String(id)); }
    for (const x of Object.values(v as Record<string, unknown>)) walk(x, depth + 1);
  };
  walk(json, 0);
  return [...out];
}

/** True when `who` appears in `body` as a whole token (not inside a longer name: "name2" is not in "name20"). */
export function mentions(body: string, who: string): boolean {
  return new RegExp(`(?<![\\w.@-])${who.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}(?![\\w-])`).test(body);
}
