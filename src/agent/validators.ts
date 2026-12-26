// Claims and validators (P0 #2 of the research backlog).
//
// The agent, a model or the harness itself NEVER writes `proven`. It submits a
// Claim: "this class of flaw, on this target". A Validator registered for that
// class replays the evidence itself, with deterministic code, using only the
// config and the disk (never a token, URL or body supplied by the claim), and
// decides. A claim whose class has no validator stays `unproven`, labelled as
// such. A script's printed "[VULN]" or a model's confidence never counts.
//
// Every verdict that proves something carries Evidence: the raw request (secrets
// redacted), the raw status line and a capped body excerpt, and a sha256 of the
// full body, so the proof can be replayed and compared later.

import { createHash, randomBytes } from "node:crypto";
import { readFileSync, realpathSync, statSync } from "node:fs";
import { isAbsolute, resolve, sep } from "node:path";
import { readOnlyPost, safeFetch, type SafeResponse } from "../core/net.js";
import type { Scope } from "../core/scope.js";
import type { Check, CheckContext, Finding } from "../core/types.js";
import { scanBaas, readOneRow, type SupabasePair } from "../checks/baas-exposure.js";
import { sameIdentity } from "../checks/authz-matrix.js";
import { isPlaceholder, PATTERNS } from "../checks/exposed-secrets.js";
// Key shapes that are routinely PUBLIC in a browser context: proven only when liveness shows them usable.
const AMBIGUOUS_PUBLIC_KEYS = new Set(["google-api-key"]);
import { checkLiveness, verifierHost } from "../checks/key-liveness.js";
import { xssOracle, sqliOracle, expressionOracle, templateOracle, nosqlOracle, cspForbidsInline, sameAnswer, withoutEcho, volatileMarks, steady, type Volatile, throttled as rateLimited, nonce } from "./inject.js";
import { startCallback, remoteCallback, ssrfOracle, type AnyCallback, COLLECTOR_HITS_PATH, COLLECTOR_KEY_HEADER, MIN_COLLECTOR_KEY } from "./ssrf.js";
import { crossSiteCookies, forgedText, forgedUrl, forgedFields, csrfOracle, FOREIGN_ORIGIN, type Read as CsrfRead } from "./csrf.js";
import { cookieHeader, fixationOracle, heldCookies, readerOf, type Jar, type Page } from "./fixation.js";
import { BURST, guessList, guessOracle, maskPassword, throttleOracle, loginTells, answeredAsAccepted, answeredAsRefused, type Attempt } from "./authguard.js";
import { browserAvailable, proveDomXss, domXssPayloads, spellInAddress, type AddressSpelling, type BrowserSession } from "./domxss.js";
import { traversalPayloads, pathTraversalPayloads, lfiOracle, fileText, fileCopies } from "./lfi.js";
import { forgeNoneToken, jwtNoneOracle, forgeNoneVariants, forgeHs256, jwkToPems, WEAK_SECRETS, jwtForgeOracle, jwtUnverifiedOracle, jwtClaimOracle, jwtCookie, withCookie, payloadOf, type Observed as TokenAnswer, withClaims, corruptSig, headerOf, isRsaAlg, isHmacAlg } from "./jwt.js";
import { ownerFieldValues, tokenIdentity } from "./markers.js";
import { crossWriteOracle, stoodAt, shows } from "./xwrite.js";
import { createShownOracle, htmlRecord } from "./pagerecord.js";
import { userEnumOracle } from "./userenum.js";
import { timingOracle } from "./timing.js";
import { gateDenied, privEscOracle } from "./privesc.js";
import { signupControls, signupPrivOracle } from "./signup.js";
import { bflaOracle } from "./bfla.js";
import { massAssignOracle, buildBody, setPath, withoutField, fieldRaw, fieldValue, typedLike, createdId, createAssignOracle, privilegeField } from "./massassign.js";
import { corsOracle } from "./cors.js";
import { ownIdentifier, stackTrace, traceOracle } from "./trace.js";
import { ADDRESS_HEADERS, bypassOracle, throttled, type ThrottleResp } from "./throttle.js";
import { reuseOracle } from "./reuse.js";
import { flagOracle } from "./flag.js";
import { ensureSessions, forgetSession, holdSession, sessionCookie, sessionToken, sessionCredential } from "./sessions.js";
import { takeoverOracle, routeId } from "./takeover.js";
import { uploadOracle, servedCandidates, serverKind, markupFile, codeFile, fileForm, emptiedFields, sameFields, CODE_KINDS, type FileForm, type Served } from "./upload.js";
import { login, loginAttempt, loginShape, loginUrl, sessionHeaders, type LoginSpec, type Session } from "../checks/session.js";
import { credentialLeak, MIN_PASSWORD, usablePassword, type CredentialForm } from "./credleak.js";
import { redirectOracle, redirectHost, type RedirectResp } from "./redirect.js";
import { writeLikeBrowser } from "./formtoken.js";
import { linkedPages, sameRouteObjects, shownByDesign, shownOn, type Linked } from "./published.js";
import { byPlace, counterCookies, forgeCookies, forgeOracle, type ForgedCookie } from "./sessionforge.js";
import { actingPath } from "./gate.js";
import { looksHtml } from "./pageview.js";
import { graphqlSuggestionsOracle, graphqlBatchOracle, SUGGESTION_PROBES } from "./graphql.js";
import type { Severity } from "../core/types.js";

export type ClaimClass = "authz.cross-tenant" | "baas.supabase-rls" | "header.missing" | "check.replay" | (string & {});

export interface Claim {
  id: string;
  class: ClaimClass;
  /** Who proposed it: a deterministic check, the agent loop, or a model. */
  source: "check" | "agent" | "llm";
  /** Class-specific fields. Validators read only what they need and re-derive the rest. */
  detail: Record<string, unknown>;
}

export interface Evidence {
  request: string;
  response: string;
  sha256?: string;
  /** The negative control and what it returned. */
  control?: string;
}

export interface ClaimVerdict {
  claimId: string;
  state: "proven" | "unproven";
  validator: string | null;
  reason: string;
  evidence?: Evidence;
  /** The highest severity this proof supports (generic validators): a model's severity is capped to it. */
  ceiling?: Severity;
  /** The proof shows the server running a command or code of the request's choosing. Reading a file or calling an
   * address through the same parameter is then a consequence, not another flaw. */
  executes?: true;
  /** Unproven because the test ran to its end and the application explicitly refused (401, 403 or 404 to the
   * attacker, the same answer for a known and an unknown name, no secret in a served file): a negative result,
   * not a lead. Never set when the test could not be run, nor on a server error or an ambiguous answer. */
  refuted?: true;
  /** What the probe left on the target and could not take back (an account a sign-up created): for the person who cleans up. */
  left?: string;
}

/** Mark an unproven verdict as a negative result when `held` says the application resisted the completed test. */
export function refute(v: ClaimVerdict, held: unknown): ClaimVerdict {
  return held && v.state === "unproven" ? { ...v, refuted: true } : v;
}

export interface ValidatorEnv {
  /** The run's scope: same allowlist, kill switch and observer as the tools. */
  scope: Scope;
  projectDir: string;
  options: Record<string, unknown>;
  stagingUrl?: string;
  /** Checks available for deterministic replay (the registry, or a test double). */
  checks: Check[];
  /** Told the actor of each request a validator sends through sendAs ("anon" when it carries no session). */
  onActor?: (actor: Actor) => void;
  /** Pages of the application one account may be read (the entry page and those it links) before a read between accounts is proven: what the run's request budget affords. Nine when not given. */
  pagesPerAccount?: number;
  /** The probe families an injection claim that names none may send, when the request budget no longer holds them all (familiesWithin). */
  injectionFamilies?: readonly InjectionKind[];
  /** What the run's request budget still holds for an injection claim. The validator packs its probe families again when a request to the route costs more than one (an answer that redirects). */
  injectionRoom?: number;
}

export interface Validator {
  class: ClaimClass;
  name: string;
  validate(claim: Claim, env: ValidatorEnv): Promise<ClaimVerdict>;
}

const sha = (s: string) => createHash("sha256").update(s).digest("hex");
const excerpt = (s: string, n = 400) => (s.length > n ? s.slice(0, n) + `… (${s.length} chars)` : s);
const DENY = new Set([401, 403, 404]);
const ok2xx = (s: number) => s >= 200 && s < 300;

/* ---------------- authz.cross-tenant ---------------- */

export interface AuthzAccount { token?: string; owns?: Record<string, string[]>; marker?: string; privileged?: boolean }
export interface AuthzResource { name: string; path: string; methods?: string[]; public?: boolean; access?: "private" | "authenticated" | "public"; ownerField?: string }
export interface AuthzOptions {
  resources?: AuthzResource[];
  /** a: test account of another tenant than b; c: optional third tenant; b: the owner. */
  accounts?: { a?: AuthzAccount; b?: AuthzAccount; c?: AuthzAccount };
  /** Trust boundaries: route templates public by design, never reported. */
  publicByDesign?: string[];
}

export interface Observed { status: number; body: string }

/**
 * The oracle, pure so it is tested without a network. Inspired by Autorize and
 * XBOW's IDOR method: a 200 is not proof. The object returned to the attacker
 * must be the owner's (the owner marker in the body, or a body that matches the
 * owner's own response), and a negative control (same route, an id that does
 * not exist) must not return the same thing, or the route just answers
 * everything with a generic page.
 */
export function authzOracle(input: {
  attacker: Observed;
  owner?: Observed;
  control: Observed;
  /** Strings that only appear in the owner's object: B's marker, the owner id field value. */
  ownerMarkers: string[];
}): { verdict: "leak" | "lead" | "denied"; reason: string } {
  const { attacker, owner, control } = input;
  if (DENY.has(attacker.status) || !ok2xx(attacker.status)) return { verdict: "denied", reason: `HTTP ${attacker.status}` };
  const sameAsControl = ok2xx(control.status) && (control.body === attacker.body || sha(control.body) === sha(attacker.body));
  if (sameAsControl) return { verdict: "lead", reason: "the route answers a non-existent id the same way: generic response, not a leak" };
  const marker = input.ownerMarkers.find((m) => m && attacker.body.includes(m));
  if (marker) return { verdict: "leak", reason: `HTTP ${attacker.status} and the body carries the owner's marker` };
  if (owner && ok2xx(owner.status)) {
    if (sha(owner.body) === sha(attacker.body)) return { verdict: "leak", reason: `HTTP ${attacker.status}, body identical to the owner's own response` };
    const a = attacker.body.length, o = owner.body.length;
    if (o > 0 && Math.abs(a - o) / o <= 0.05 && normalize(owner.body) === normalize(attacker.body)) {
      return { verdict: "leak", reason: `HTTP ${attacker.status}, body matches the owner's response (volatile fields aside)` };
    }
    return { verdict: "lead", reason: `HTTP ${attacker.status} but the body differs from the owner's: review by hand` };
  }
  return { verdict: "lead", reason: `HTTP ${attacker.status} with no owner marker to compare: declare accounts.b.marker or accounts.b.token` };
}

/** Pull a top-level owner-id field (e.g. UserId, user_id, owner_id) from a JSON
 * body, looking at the root and under a one-level {data|result|basket|...}
 * wrapper. Returns the value as a string, or undefined. No target specifics:
 * the field name is configured, the extraction is generic JSON. */
export function ownerValue(body: string, field: string): string | undefined {
  let j: unknown;
  try { j = JSON.parse(body); } catch { return undefined; }
  const pick = (o: unknown): string | undefined => {
    if (!o || typeof o !== "object") return undefined;
    const rec = o as Record<string, unknown>;
    const v = rec[field];
    if (v != null && (typeof v === "string" || typeof v === "number")) return String(v);
    return undefined;
  };
  const root = pick(j);
  if (root !== undefined) return root;
  if (j && typeof j === "object") {
    for (const w of Object.values(j as Record<string, unknown>)) {
      const v = pick(w);
      if (v !== undefined) return v;
    }
  }
  return undefined;
}

/**
 * Owner-id differential: prove a cross-tenant read without the owner's token or
 * a marker. The attacker reads a target object and its OWN object on the same
 * route; if the target's owner-id field differs from the attacker's own, a
 * negative control does not answer the same way, and the ids are real, the
 * attacker is reading an object it does not own. Pure, tested without a network.
 */
export function ownerFieldOracle(input: {
  field: string;
  target: Observed;
  self: Observed;
  control: Observed;
}): { verdict: "leak" | "lead" | "denied"; reason: string } {
  const { field, target, self, control } = input;
  if (DENY.has(target.status) || !ok2xx(target.status)) return { verdict: "denied", reason: `HTTP ${target.status}` };
  const vt = ownerValue(target.body, field);
  if (vt === undefined) return { verdict: "lead", reason: `no ${field} in the target body: cannot establish its owner` };
  if (!ok2xx(self.status)) return { verdict: "lead", reason: `the attacker's own object -> HTTP ${self.status}: no baseline for the attacker's id` };
  const vs = ownerValue(self.body, field);
  if (vs === undefined) return { verdict: "lead", reason: `no ${field} in the attacker's own object: cannot establish the attacker's id` };
  if (String(vt) === String(vs)) return { verdict: "lead", reason: `the target's ${field} (${vt}) equals the attacker's own: same owner, not a cross-tenant read` };
  const cv = ok2xx(control.status) ? ownerValue(control.body, field) : undefined;
  if (cv !== undefined && String(cv) === String(vt)) return { verdict: "lead", reason: `a non-existent id returns the same ${field} (${vt}): the route is not object-scoped` };
  return { verdict: "leak", reason: `the attacker reads an object whose ${field}=${vt} while its own carries ${field}=${vs}: object-level authorization is broken` };
}

// Drop values that change between two reads of the same object (timestamps,
// request ids, csrf tokens), so the comparison is on the object itself.
function normalize(body: string): string {
  return body
    .replace(/"(updated_?at|created_?at|timestamp|now|request_?id|csrf[_-]?token|etag|nonce)"\s*:\s*("[^"]*"|\d+)/gi, '"$1":0')
    .replace(/\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z?/g, "T");
}

async function get(url: string, scope: Scope, token?: string): Promise<SafeResponse> {
  return safeFetch(url, scope, { method: "GET", headers: token ? { authorization: `Bearer ${token}` } : {} });
}

export function authzUrl(base: string, r: AuthzResource, id: string): string {
  return base.replace(/\/$/, "") + r.path.replace(":id", encodeURIComponent(id));
}

function isPublicByDesign(opts: AuthzOptions, r: AuthzResource): boolean {
  return r.public === true || r.access === "public" || (opts.publicByDesign ?? []).some((p) => p === r.path || p === r.name);
}

const authzValidator: Validator = {
  class: "authz.cross-tenant",
  name: "authz-replay (owner baseline, attacker, negative control)",
  async validate(claim, env) {
    const opts = (env.options["authz-matrix"] ?? {}) as AuthzOptions;
    const r = (opts.resources ?? []).find((x) => x.name === claim.detail.resource);
    const id = String(claim.detail.id ?? "");
    const actor = claim.detail.actor === "anon" ? "anon" : claim.detail.actor === "c" ? "c" : "a";
    const no = (reason: string): ClaimVerdict => ({ claimId: claim.id, state: "unproven", validator: this.name, reason });
    if (!r || !env.stagingUrl) return no("resource or stagingUrl not declared in the config");
    // The id must be one the config says belongs to B: a claim cannot point the
    // validator at an arbitrary object.
    if (!(opts.accounts?.b?.owns?.[r.name] ?? []).includes(id)) return no(`id ${id} is not declared as owned by account B`);
    if (isPublicByDesign(opts, r)) return no(`${r.path} is public by design (trust boundary in the config)`);
    if (!env.scope.allowActiveTesting) return no("allowActiveTesting is off");
    const same = sameIdentity(opts.accounts?.a?.token, opts.accounts?.b?.token);
    if (same) return no(`accounts A and B ${same}: not two tenants`);
    const tokenA = actor === "anon" ? undefined : opts.accounts?.[actor]?.token;
    if (actor !== "anon" && !tokenA) return no(`no token for account ${actor.toUpperCase()}`);
    const url = authzUrl(env.stagingUrl, r, id);
    const controlUrl = authzUrl(env.stagingUrl, r, `crenel-nonexistent-${randomBytes(6).toString("hex")}`);
    const tokenB = opts.accounts?.b?.token;
    const owner = tokenB ? await get(url, env.scope, tokenB) : undefined;
    const attacker = await get(url, env.scope, tokenA);
    const control = await get(controlUrl, env.scope, tokenA);
    const markers = [opts.accounts?.b?.marker ?? ""].filter(Boolean);
    const o = authzOracle({ attacker, owner, control, ownerMarkers: markers });
    const who = actor === "anon" ? "no token at all" : `account ${actor.toUpperCase()}'s token`;
    const evidence: Evidence = {
      request: reqLine("GET", url, actor, env),
      response: `HTTP ${attacker.status}\n${excerpt(attacker.body)}`,
      sha256: sha(attacker.body),
      control: `GET ${controlUrl} -> HTTP ${control.status}${owner ? `; owner (B) -> HTTP ${owner.status}, sha256 ${sha(owner.body).slice(0, 12)}` : ""}`,
    };
    if (o.verdict === "leak") return { claimId: claim.id, state: "proven", validator: this.name, reason: `${who} read B's ${r.name}: ${o.reason}`, evidence };
    return { ...no(o.reason), evidence: o.verdict === "lead" ? evidence : undefined };
  },
};

/* ---------------- baas.supabase-rls ---------------- */

const baasValidator: Validator = {
  class: "baas.supabase-rls",
  name: "supabase-one-row-read",
  async validate(claim, env) {
    const url = String(claim.detail.url ?? "");
    const table = String(claim.detail.table ?? "");
    const no = (reason: string): ClaimVerdict => ({ claimId: claim.id, state: "unproven", validator: this.name, reason });
    if (!/^[A-Za-z0-9_]+$/.test(table)) return no("invalid table name");
    // The key is re-read from the bundle on disk, never taken from the claim.
    const pair = scanBaas(env.projectDir).find((h): h is SupabasePair => h.kind === "supabase" && h.url === url);
    if (!pair) return no(`no Supabase public key for ${url} in the bundle`);
    if (!env.scope.allowActiveTesting) return no("allowActiveTesting is off");
    const r = await readOneRow(pair, table, [], env.scope);
    if (!r.readable) return no(`HTTP ${r.status}, no row returned with the public key`);
    return {
      claimId: claim.id, state: "proven", validator: this.name,
      reason: `${table} returned a row with only the public key`,
      evidence: { request: `GET ${url}/rest/v1/${table}?select=*&limit=1\napikey: <ANON_KEY>`, response: `HTTP ${r.status}, 1 row, ${r.columns} column(s) (content not kept)` },
    };
  },
};

/* ---------------- header.missing ---------------- */

const headerValidator: Validator = {
  class: "header.missing",
  name: "header-reread",
  async validate(claim, env) {
    const url = String(claim.detail.url ?? env.stagingUrl ?? "");
    const header = String(claim.detail.header ?? "").toLowerCase();
    const no = (reason: string): ClaimVerdict => ({ claimId: claim.id, state: "unproven", validator: this.name, reason });
    if (!url || !/^[a-z0-9-]+$/.test(header)) return no("no URL or header to check");
    if (url !== env.stagingUrl && !url.startsWith(String(env.stagingUrl ?? "\0"))) return no("only the declared stagingUrl is re-read");
    const res = await safeFetch(url, env.scope);
    const head = [...res.headers.entries()].map(([k, v]) => `${k}: ${v}`).join("\n");
    if (res.headers.get(header)) return no(`${header} is present (HTTP ${res.status})`);
    return {
      claimId: claim.id, state: "proven", validator: this.name, reason: `${header} absent from the live response`,
      evidence: { request: `GET ${res.url}`, response: `HTTP ${res.status}\n${excerpt(head, 800)}`, sha256: sha(head) },
    };
  },
};

/* ---------------- check.replay ---------------- */

// A deterministic check that already proved something offline (a regex on a
// key shape, a denylisted lockfile entry): the validator runs the check again
// itself and accepts only if the same finding comes back proven. It never takes
// the earlier output's word for it.
const replayValidator: Validator = {
  class: "check.replay",
  name: "deterministic-check-replay",
  async validate(claim, env) {
    const checkName = String(claim.detail.check ?? "");
    const findingId = String(claim.detail.findingId ?? "");
    const check = env.checks.find((c) => c.name === checkName);
    const no = (reason: string): ClaimVerdict => ({ claimId: claim.id, state: "unproven", validator: this.name, reason });
    if (!check) return no(`no check named ${checkName}`);
    // The check runs again with the same inputs, staging URL included: a check
    // that proved something on the live site (a served .env, an open redirect)
    // must be able to prove it again, through the same scoped client.
    const offline: CheckContext = { scope: env.scope, projectDir: env.projectDir, stagingUrl: env.stagingUrl, options: env.options, log: () => {} };
    const again = (await check.run(offline)).find((f) => f.id === findingId);
    if (!again) return no("the finding did not reproduce");
    if (again.state !== "proven" || !again.proof) return no(`${checkName} reports it as a lead, without a replayable proof`);
    return {
      claimId: claim.id, state: "proven", validator: `${this.name}:${checkName}`, reason: again.proof.method,
      evidence: { request: again.proof.replay, response: again.proof.evidence ?? "(match)" },
    };
  },
};

/* ---------------- check.replay-file ---------------- */

// A lead from an external tool that points at a file (trufflehog: "a secret in
// dist/app.js"). The tool's word is not taken: an offline deterministic check
// runs again on the disk, and the claim is proven only if that check itself
// proves a finding in the same file. Only offline checks are accepted here.
const FILE_REPLAY_CHECKS = new Set(["exposed-secrets", "committed-credentials", "committed-env", "public-env"]);
const fileReplayValidator: Validator = {
  class: "check.replay-file",
  name: "deterministic-check-replay-on-file",
  async validate(claim, env) {
    const checkName = String(claim.detail.check ?? "");
    const file = String(claim.detail.file ?? "").replace(/\\/g, "/");
    const no = (reason: string): ClaimVerdict => ({ claimId: claim.id, state: "unproven", validator: this.name, reason });
    if (!FILE_REPLAY_CHECKS.has(checkName)) return no(`${checkName} is not an offline check that can replay a file`);
    if (!file || file.includes("..")) return no("no file to replay");
    const check = env.checks.find((c) => c.name === checkName);
    if (!check) return no(`no check named ${checkName}`);
    const offline: CheckContext = { scope: env.scope, projectDir: env.projectDir, options: env.options, log: () => {} };
    const line = Number(claim.detail.line ?? 0) || 0;
    // Same file, and the same line when the check reports one: another secret
    // elsewhere in the file does not confirm this lead.
    const hits = (await check.run(offline)).filter((f) => {
      if (f.state !== "proven" || !f.proof) return false;
      const m = f.location.replace(/\\/g, "/").match(/^(.*?)(?::(\d+))?$/);
      if (!m || m[1] !== file) return false;
      return m[2] === undefined || !line || Number(m[2]) === line;
    });
    if (hits.length === 0) return no(`${checkName} proves nothing at ${file}${line ? `:${line}` : ""}: the tool's lead is not confirmed`);
    const f = hits[0]!;
    return {
      claimId: claim.id, state: "proven", validator: `${this.name}:${checkName}`,
      reason: `${checkName} replayed on the disk: ${f.title} at ${f.location}`,
      evidence: { request: f.proof!.replay, response: f.proof!.evidence ?? "(match)" },
    };
  },
};

/* ---------------- http.plain-served ---------------- */

// A declared host said to answer over plain http:// (an httpx lead): one GET
// over http://, redirect not followed, through the scoped client. Proven only
// on a 200; a redirect, an error or a host off the scope stays a lead.
const plainHttpValidator: Validator = {
  class: "http.plain-served",
  name: "plain-http-reread",
  async validate(claim, env) {
    const no = (reason: string): ClaimVerdict => ({ claimId: claim.id, state: "unproven", validator: this.name, reason });
    let u: URL;
    try { u = new URL(String(claim.detail.url ?? "")); } catch { return no("no URL to re-read"); }
    if (u.protocol !== "http:") return no("only an http:// URL is re-read");
    if (!env.scope.isHostAllowed(u.toString())) return no(`${u.hostname} is not a declared host`);
    const url = `http://${u.host}/`;
    const res = await safeFetch(url, env.scope, { followRedirects: false });
    if (res.status !== 200) return no(`http:// answers ${res.status}${res.headers.get("location") ? ` -> ${res.headers.get("location")}` : ""}`);
    const head = [...res.headers.entries()].map(([k, v]) => `${k}: ${v}`).join("\n");
    return {
      claimId: claim.id, state: "proven", validator: this.name, reason: "200 over plain http://, no redirect",
      evidence: { request: `GET ${url} (redirect not followed)`, response: `HTTP ${res.status}\n${excerpt(head, 600)}`, sha256: sha(head) },
    };
  },
};

/* ---------------- generic validators (free exploration) ----------------
 *
 * A model exploring freely finds things no check's schema describes (a route
 * shape nobody declared, a debug endpoint with a custom name). Its claims are
 * proven by these four validators, which do not depend on any check: they
 * replay requests and read files themselves, with the config's accounts and
 * the disk, and each one has a negative control. What they prove is stated
 * exactly (who obtains what, and what the control obtained), and the severity
 * a model proposes is capped by what the proof shows. A claim none of them can
 * prove stays an unproven lead, kept with the model's reasoning.
 */

export type Actor = "a" | "b" | "c" | "anon";
export const ACTORS: readonly Actor[] = ["a", "b", "c", "anon"];

/** A request as a model describes it. Credentials are never in it: `as` names a configured account. */
export interface ExploreRequest {
  method?: string;
  /** Absolute URL, or a path resolved against the stagingUrl. */
  url: string;
  as?: Actor;
  headers?: Record<string, string>;
  body?: string;
  /** Cookies the request sets itself in the jar it is sent with: each replaces the account's own of that name, the rest of the session goes as it is. */
  cookies?: Record<string, string>;
}

/**
 * A Cookie header with `set` written into it: each named cookie replaces its namesake where it stands, a new one is
 * added at the end. A value is sent as it is, but for what would end the cookie or break the header (";", a control
 * character, anything outside Latin-1), which goes percent-encoded. Pure.
 */
export function withCookies(header: string | undefined, set: Record<string, string>): string {
  // By whole characters: one outside the plane a string holds in a single unit is encoded as one, and half of one as the replacement character.
  const safe = (v: string) => v.replace(/[;\u0000-\u001f\u007f]|[^\u0000-\u00ff]/gu, (c) => { try { return encodeURIComponent(c); } catch { return "%EF%BF%BD"; } });
  const pairs = (header ?? "").split(";").map((c) => c.trim()).filter(Boolean).map((c) => { const i = c.indexOf("="); return (i > 0 ? [c.slice(0, i), c.slice(i + 1)] : [c, ""]) as [string, string]; });
  for (const [name, value] of Object.entries(set)) {
    if (!/^[^\s;=,]+$/.test(name)) continue;
    const at = pairs.findIndex(([n]) => n === name);
    if (at >= 0) pairs[at] = [name, safe(value)]; else pairs.push([name, safe(value)]);
  }
  return pairs.map(([n, v]) => `${n}=${v}`).join("; ");
}

/** Absolute http(s) URL for `url`, a path being resolved against `base`; null when it is neither. */
export function resolveExploreUrl(url: string, base?: string): string | null {
  try {
    const u = /^[a-z][a-z0-9+.-]*:/i.test(url) ? new URL(url) : base ? new URL(url, base.endsWith("/") ? base : base + "/") : null;
    if (!u || (u.protocol !== "http:" && u.protocol !== "https:")) return null;
    return u.toString();
  } catch {
    return null;
  }
}

// Headers a model may not set: credentials come from the config (`as`), framing is the client's.
const BLOCKED_HEADERS = /^(authorization|cookie|host|content-length|transfer-encoding|connection|proxy-.*|cf-access-.*|x-forwarded-.*|forwarded)$/i;

/** The model's headers, minus credentials and framing, at most 10, no CR/LF. */
export function cleanHeaders(h: Record<string, string> | undefined): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(h ?? {}).slice(0, 10)) {
    if (!/^[A-Za-z0-9-]{1,64}$/.test(k) || BLOCKED_HEADERS.test(k) || typeof v !== "string" || /[\r\n]/.test(v) || v.length > 500) continue;
    out[k.toLowerCase()] = v;
  }
  return out;
}

/** Bearer token of a configured account, from options.authz-matrix.accounts (never from a model). */
/** The account's session, bearer or cookie, for "is there one" and "are these two the same" (never sent as is). */
export function actorCred(options: Record<string, unknown>, actor: Actor | undefined): string | undefined {
  if (!actor || actor === "anon") return undefined;
  return sessionCredential(((options["authz-matrix"] ?? {}) as AuthzOptions).accounts?.[actor]);
}

export function actorToken(options: Record<string, unknown>, actor: Actor | undefined): string | undefined {
  if (!actor || actor === "anon") return undefined;
  return sessionToken(((options["authz-matrix"] ?? {}) as AuthzOptions).accounts?.[actor]) || undefined;
}

/** A declared account's password as declared, read from the environment by the name its login flow gives (never from a model). */
function declaredPassword(options: Record<string, unknown>, actor: Actor, env: NodeJS.ProcessEnv = process.env): string | undefined {
  if (actor === "anon") return undefined;
  const name = (((options["authz-matrix"] ?? {}) as AuthzOptions).accounts?.[actor] as { login?: { passwordEnv?: string } } | undefined)?.login?.passwordEnv;
  return (name ? env[name] : undefined) || undefined;
}

/** The same password, only when it can serve as an oracle (credleak.ts: long enough, not a word a page may contain). */
export function actorPassword(options: Record<string, unknown>, actor: Actor, env: NodeJS.ProcessEnv = process.env): string | undefined {
  const v = declaredPassword(options, actor, env);
  return v && usablePassword(v) ? v : undefined;
}

/** The first account other than `actor` whose password (clear or unsalted digest) is in `body` and not in the request. */
export function foreignCredential(options: Record<string, unknown>, actor: Actor, body: string, sent: string, env: NodeJS.ProcessEnv = process.env): { account: "a" | "b" | "c"; form: CredentialForm } | null {
  // A password the requester shares with another account identifies nobody: seeing one's own is not a leak.
  const own = declaredPassword(options, actor, env);
  for (const k of ["a", "b", "c"] as const) {
    if (k === actor) continue;
    const password = actorPassword(options, k, env);
    if (!password || password === own) continue;
    const form = credentialLeak({ body, sent, password });
    if (form) return { account: k, form };
  }
  return null;
}

/** What identifies an account in the application: the identity its token carries, the id the config declares
 *  (accounts.<x>.id), and the ids of its own account record read at the start of the run (markers.ts). */
export function actorIds(options: Record<string, unknown>, actor: Actor): string[] {
  if (actor === "anon") return [];
  const a = ((options["authz-matrix"] ?? {}) as AuthzOptions).accounts?.[actor] as { id?: unknown; ids?: unknown } | undefined;
  const declared = typeof a?.id === "string" || typeof a?.id === "number" ? [String(a.id)] : [];
  const derived = Array.isArray(a?.ids) ? a.ids.filter((x): x is string => typeof x === "string") : [];
  return [...new Set([...tokenIdentity(actorToken(options, actor)), ...declared, ...derived])].filter(Boolean);
}

export function actorMarker(options: Record<string, unknown>, actor: Actor): string | undefined {
  if (actor === "anon") return undefined;
  return ((options["authz-matrix"] ?? {}) as AuthzOptions).accounts?.[actor]?.marker || undefined;
}

/** Send a model-described request as `actor`, through the scoped client. */
/**
 * The session a browser proof loads a page with: the cookies of `actor`'s session that go to `url`, for that origin
 * alone. Undefined for no account, and for an account whose session is only a token its client holds (a browser
 * that navigates sends no such header: the page is then loaded as a visitor, and the verdict says so).
 */
async function browserSession(actor: Actor | undefined, env: Pick<ValidatorEnv, "scope" | "options" | "stagingUrl">, url: string): Promise<BrowserSession | undefined> {
  if (!actor || actor === "anon") return undefined;
  const accounts = ((env.options["authz-matrix"] ?? {}) as AuthzOptions).accounts;
  try { await ensureSessions(accounts as Record<string, { token?: string }> | undefined, env.scope, env.stagingUrl); } catch { return undefined; }
  const cookie = sessionCookie(accounts?.[actor], Date.now(), url, env.stagingUrl);
  return cookie ? { cookie, origin: new URL(url).origin } : undefined;
}

export async function sendAs(req: ExploreRequest, actor: Actor | undefined, env: Pick<ValidatorEnv, "scope" | "options" | "stagingUrl" | "onActor">, urlOverride?: string, own?: Record<string, string>, followRedirects = true): Promise<SafeResponse> {
  const url = urlOverride ?? resolveExploreUrl(req.url, env.stagingUrl);
  if (!url) throw new Error(`not an http(s) URL: ${String(req.url).slice(0, 120)}`);
  // An account that declares a login flow is logged in (again) when its token is missing or about to expire.
  if (actor && actor !== "anon") await ensureSessions(((env.options["authz-matrix"] ?? {}) as AuthzOptions).accounts as Record<string, { token?: string }> | undefined, env.scope, env.stagingUrl);
  const token = actorToken(env.options, actor);
  if (actor && actor !== "anon" && !actorCred(env.options, actor)) throw new Error(`no session for account ${actor.toUpperCase()}`);
  // A login that set a cookie next to its bearer needs both: the same session carries them together.
  const cookie = actor && actor !== "anon" ? sessionCookie(((env.options["authz-matrix"] ?? {}) as AuthzOptions).accounts?.[actor], Date.now(), url, env.stagingUrl) : undefined;
  // `own` are headers a validator sets itself (never the model's): they skip the filter the model's headers go through.
  // A cookie the request sets itself goes into the account's jar, in place of its namesake.
  const jar = req.cookies && Object.keys(req.cookies).length ? withCookies(cookie, req.cookies) : cookie;
  const headers = { ...cleanHeaders(req.headers), ...(own ?? {}), ...(token ? { authorization: `Bearer ${token}` } : {}), ...(jar ? { cookie: jar } : {}) };
  const method = (req.method ?? "GET").toUpperCase();
  // A write goes as a browser would send it: with the anti-forgery token of its form when the server asks for one.
  const res = await writeLikeBrowser({ run: env.scope, who: actor ?? "anon", url, method, headers, body: req.body, ...(env.stagingUrl ? { site: { who: actor ?? "anon", entry: env.stagingUrl } } : {}), fetchIt: (m, u, h, b, manual) => safeFetch(u, env.scope, { method: m, headers: h, body: b, maxBytes: 512 * 1024, ...(followRedirects && !manual ? {} : { followRedirects: false }) }) });
  // Told once the request was answered, and as an account only if its bearer or a cookie valid for this origin went with it.
  env.onActor?.(actor && actor !== "anon" && (token || cookie) ? actor : "anon");
  return res;
}

/** A login a proof sends itself with a declared account's own password. An application that keeps one session per
 * account closes, at that moment, the one this run holds for it: every later request as the account would be answered
 * as a visitor's, with nothing to say so. The held session is dropped, and the next request as the account logs in
 * again. `declared` is the account's own login flow when the attempt is sent with a variant of it. */
async function ownLogin(ctx: CheckContext, spec: LoginSpec, username: string, password: string, cookie?: string, declared: LoginSpec = spec): ReturnType<typeof loginAttempt> {
  try { return await loginAttempt(ctx, spec, username, password, process.env, cookie); } finally { forgetSession(declared); }
}

const isReadRequest = (r: ExploreRequest, url: string) => {
  const m = (r.method ?? "GET").toUpperCase();
  return m === "GET" || m === "HEAD" || (m === "POST" && readOnlyPost(url, r.body) !== null);
};

/** The same URL with its object id (or, without one, its last path segment) replaced by one that cannot exist. */
export function controlUrl(url: string, id?: string): string {
  const fake = `crenel-nonexistent-${randomBytes(6).toString("hex")}`;
  const u = new URL(url);
  // A path segment that is the id is the object's place in the route, however short the id ("/users/9/messages").
  const seg = (s: string) => { try { return decodeURIComponent(s); } catch { return s; } };
  if (id && u.pathname.split("/").some((s) => seg(s) === id)) { u.pathname = u.pathname.split("/").map((s) => (seg(s) === id ? fake : s)).join("/"); return u.toString(); }
  if (id && id.length >= 3) {
    const enc = encodeURIComponent(id);
    if (u.pathname.includes(enc) || u.pathname.includes(id)) { u.pathname = u.pathname.split(enc).join(fake).split(id).join(fake); return u.toString(); }
    let hit = false;
    for (const [k, v] of [...u.searchParams]) if (v === id) { u.searchParams.set(k, fake); hit = true; }
    if (hit) return u.toString();
  }
  const segs = u.pathname.split("/");
  const last = segs.length - 1 - [...segs].reverse().findIndex((s) => s !== "");
  if (last >= 1 && last < segs.length && segs[last]) segs[last] = fake; else segs.push(fake);
  u.pathname = segs.join("/");
  return u.toString();
}

/** The same URL with the owner's id (a whole path segment or query value) replaced by each id of the attacker:
 * the attacker's own object on that route, once per identity it is known by (the route may use any of them).
 * Empty when the URL names no id of the owner or the attacker has none of its own. */
export function ownObjectUrls(url: string, ownerIds: string[], attackerIds: string[]): string[] {
  const seg = (s: string) => { try { return decodeURIComponent(s); } catch { return s; } };
  const out: string[] = [];
  for (const mine of attackerIds.filter((v) => !ownerIds.includes(v)).slice(0, 4)) {
    const u = new URL(url);
    let hit = false;
    u.pathname = u.pathname.split("/").map((s) => (s && ownerIds.includes(seg(s)) ? ((hit = true), encodeURIComponent(mine)) : s)).join("/");
    for (const [k, v] of [...u.searchParams]) if (ownerIds.includes(v)) { u.searchParams.set(k, mine); hit = true; }
    if (hit) out.push(u.toString());
  }
  return [...new Set(out)];
}

/** True when the URL carries an object identifier: the claim's id, or a path segment or query value shaped like
 * one (digits, a UUID, or a token mixing letters and digits). A collection ("/api/Addresses") or a "my …" route does not. */
export function namesObject(url: string, id?: string): boolean {
  let u: URL;
  try { u = new URL(url); } catch { return false; }
  if (id && id.length >= 1 && (u.pathname.split("/").includes(id) || [...u.searchParams.values()].includes(id))) return true;
  const idLike = (v: string) => /^\d+$/.test(v) || /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(v) || (/[a-z]/i.test(v) && /\d/.test(v) && /^[\w-]{3,64}$/.test(v) && !/^v\d+$/i.test(v));
  return u.pathname.split("/").filter(Boolean).some(idLike) || [...u.searchParams.values()].some(idLike);
}

/** The request as evidence shows it: the credential the account's session carries, under the header and the scheme the scope sends. */
const reqLine = (method: string, url: string, actor?: Actor, env?: Pick<ValidatorEnv, "scope" | "options">) => {
  if (!actor || actor === "anon") return `${method} ${url}\nauthorization: (none)`;
  const who = actor.toUpperCase();
  if (env && !actorToken(env.options, actor) && actorCred(env.options, actor)) return `${method} ${url}\ncookie: <${who}_COOKIE>`;
  return `${method} ${url}\n${(env?.scope.authHeader ?? "authorization").toLowerCase()}: ${env?.scope.authScheme ?? "Bearer"} <${who}_TOKEN>`;
};
const parseActor = (x: unknown): Actor | undefined => (ACTORS as readonly unknown[]).includes(x) ? (x as Actor) : undefined;

/** A JSON body template as text, whether the claim gave it as a string or as the object itself. */
export function templateText(x: unknown): string | null {
  if (typeof x === "string") return x;
  if (x && typeof x === "object") { try { return JSON.stringify(x); } catch { return null; } }
  return null;
}

/** Where a claim puts the parameter a validator fills: the query, a form body ("body") or a JSON body ("json"). */
type ParamPlace = "query" | "body" | "json";
const paramPlace = (x: unknown): ParamPlace => x === "body" ? "body" : x === "json" ? "json" : "query";

/** The other fields a write needs next to the probed parameter (detail.body or detail.bodyTemplate), as the text
 *  its place takes: JSON for "json", a form for "body". The probed parameter is set on top of them. */
export function otherFields(x: unknown, where: ParamPlace): string | undefined {
  if (where === "query") return undefined;
  if (typeof x === "string") return x || undefined;
  if (!x || typeof x !== "object" || Array.isArray(x)) return undefined;
  if (where === "json") return JSON.stringify(x);
  return new URLSearchParams(Object.entries(x as Record<string, unknown>).map(([k, v]): [string, string] => [k, typeof v === "string" ? v : JSON.stringify(v)])).toString();
}

function parseRequest(x: unknown): ExploreRequest | null {
  if (!x || typeof x !== "object") return null;
  const r = x as Record<string, unknown>;
  if (typeof r.url !== "string" || !r.url) return null;
  return {
    url: r.url, method: typeof r.method === "string" ? r.method : undefined, as: parseActor(r.as),
    headers: r.headers && typeof r.headers === "object" ? (r.headers as Record<string, string>) : undefined,
    body: typeof r.body === "string" ? r.body : r.body && typeof r.body === "object" ? JSON.stringify(r.body) : undefined,
  };
}

/* explore.replay: replay the request, check what the model said it returns,
 * then a negative control (same request without credentials or as another
 * actor) and a path control (an object that cannot exist) must NOT return it.
 * Proven only when the expected text is another account's marker: a replayed
 * fact with no such oracle stays a lead, with its evidence. */
const exploreReplayValidator: Validator = {
  class: "explore.replay",
  name: "request-replay (expected status and body, negative control)",
  async validate(claim, env) {
    const no = (reason: string, evidence?: Evidence): ClaimVerdict => ({ claimId: claim.id, state: "unproven", validator: this.name, reason, evidence });
    const req = parseRequest(claim.detail.request);
    if (!req) return no("no request to replay");
    const url = resolveExploreUrl(req.url, env.stagingUrl);
    if (!url) return no("not an http(s) URL");
    if (!isReadRequest(req, url)) return no(`${(req.method ?? "GET").toUpperCase()} changes state: a write is never replayed (it would write again)`);
    const expect = (claim.detail.expect ?? {}) as { status?: unknown; bodyIncludes?: unknown };
    const includes = (Array.isArray(expect.bodyIncludes) ? expect.bodyIncludes : []).filter((s): s is string => typeof s === "string" && s.length > 0).slice(0, 5);
    if (!includes.some((s) => s.length >= 6)) return no("no expected body text of 6 characters or more: a status alone proves nothing");
    // Text the request itself carries would be an echo, not data the server holds.
    const sent = `${url} ${JSON.stringify(req.headers ?? {})} ${req.body ?? ""}`.toLowerCase();
    let sentDecoded = sent;
    try { sentDecoded = decodeURIComponent(sent); } catch { /* keep */ }
    const echoed = includes.find((s) => sent.includes(s.toLowerCase()) || sentDecoded.includes(s.toLowerCase()));
    if (echoed) return no(`"${echoed}" is in the request itself: an echo is not data`);
    const actor = req.as ?? "anon";
    const method = (req.method ?? "GET").toUpperCase();
    const res = await sendAs(req, actor, env, url);
    const status = typeof expect.status === "number" ? expect.status : undefined;
    const missing = includes.filter((s) => !res.body.includes(s));
    const evidence: Evidence = { request: reqLine(method, url, actor, env), response: `HTTP ${res.status}\n${excerpt(res.body)}`, sha256: sha(res.body) };
    if (status !== undefined && res.status !== status) return no(`HTTP ${res.status}, the claim expected ${status}`, evidence);
    if (!ok2xx(res.status)) return no(`HTTP ${res.status}: not a successful read`, evidence);
    if (missing.length) return no(`the body does not contain ${missing.map((s) => `"${s.slice(0, 40)}"`).join(", ")}`, evidence);
    // Negative controls: none of them may return any of the expected texts.
    const ctlActor = parseActor((claim.detail.control as { as?: unknown } | undefined)?.as);
    const controls: { label: string; actor: Actor; url: string }[] = [];
    if (actor !== "anon") controls.push({ label: "without credentials", actor: "anon", url });
    if (ctlActor && ctlActor !== actor && ctlActor !== "anon") controls.push({ label: `as account ${ctlActor.toUpperCase()}`, actor: ctlActor, url });
    controls.push({ label: "an object that cannot exist", actor, url: controlUrl(url, typeof claim.detail.id === "string" ? claim.detail.id : undefined) });
    const seen: string[] = [];
    for (const c of controls) {
      let r: SafeResponse;
      try { r = await sendAs(req, c.actor, env, c.url); } catch (err) { return no(`the control (${c.label}) could not be sent: ${(err as Error).message}`, evidence); }
      seen.push(`${c.label}: ${method} ${c.url} -> HTTP ${r.status}`);
      const leaked = includes.filter((s) => r.body.includes(s));
      if (ok2xx(r.status) && leaked.length) return no(`the control (${c.label}) also returns "${leaked[0]!.slice(0, 40)}": the text is not specific to this request`, { ...evidence, control: seen.join("; ") });
    }
    // A replay proves a fact (who obtains what). It is a flaw only when a deterministic oracle says so:
    // the marker of an account other than the requester in the body is that account's data.
    const foreign = (["a", "b", "c"] as const).filter((k) => k !== actor).map((k) => [k, actorMarker(env.options, k)] as const).find(([, m]) => m && includes.some((x) => x.includes(m)) && res.body.includes(m));
    const fact = `${actor === "anon" ? "without credentials" : `as account ${actor.toUpperCase()}`}, ${method} ${pathOnly(url)} returns ${includes.map((s) => `"${s.slice(0, 40)}"`).join(", ")}; ${controls.map((c) => c.label).join(" and ")} do not`;
    // Read without credentials, a marker the application leads any visitor to is published: finding it here too is
    // a fact, not a flaw. The same rule as the cross-actor class, so that the claim's class does not change the verdict.
    // Such a marker proves nothing, and the body is then judged as if it carried none.
    const published = foreign && actor === "anon" ? publishedNote(foreign[0], await shownToVisitors(foreign[1]!, env)) : undefined;
    if (!foreign || published) {
      // Another account's password (clear or unsalted digest) in the body is that account's credential: a proof on its own.
      let sentText = sent; try { sentText = `${url} ${decodeURIComponent(url)} ${JSON.stringify(req.headers ?? {})} ${req.body ?? ""}`; } catch { sentText = `${url} ${JSON.stringify(req.headers ?? {})} ${req.body ?? ""}`; }
      const cred = foreignCredential(env.options, actor, res.body, sentText);
      if (cred) return { claimId: claim.id, state: "proven", validator: this.name, reason: `${fact}; the body carries account ${cred.account.toUpperCase()}'s password (${cred.form})`, evidence: { ...evidence, response: `HTTP ${res.status}\n(body withheld: it carries a credential)`, control: seen.join("; ") }, ceiling: "critical" };
      if (published) return no(`replayed (${fact}), but ${published}`, { ...evidence, control: seen.join("; ") });
      return no(`replayed (${fact}), but nothing in it is another account's data: whether it is a flaw is the model's reading. Expect another account's marker, or use the secret class for a key`, { ...evidence, control: seen.join("; ") });
    }
    // Read by another account, the same rule as the cross-actor class: a route the application's own pages show to
    // accounts that do not own its objects proves no broken access control.
    if (actor !== "anon" && method === "GET") {
      const sharedRoute = await sharedRouteNote(url, typeof claim.detail.id === "string" ? claim.detail.id : undefined, actor, foreign[0], env);
      if (sharedRoute) return no(`replayed (${fact}), but ${sharedRoute}`, { ...evidence, control: seen.join("; ") });
    }
    return {
      claimId: claim.id, state: "proven", validator: this.name,
      reason: `${fact}; the body carries account ${foreign[0].toUpperCase()}'s marker`,
      evidence: { ...evidence, control: seen.join("; ") },
      ceiling: "critical",
    };
  },
};

/* explore.cross-actor: the same URL read by the owner (B), the attacker and
 * anonymous; the oracle of authz-matrix decides, with a control id. */
const exploreCrossActorValidator: Validator = {
  class: "explore.cross-actor",
  name: "cross-actor diff (owner, attacker, anonymous, control id)",
  async validate(claim, env) {
    const no = (reason: string, evidence?: Evidence): ClaimVerdict => ({ claimId: claim.id, state: "unproven", validator: this.name, reason, evidence });
    const url = resolveExploreUrl(String(claim.detail.url ?? ""), env.stagingUrl);
    if (!url) return no("not an http(s) URL");
    const owner = parseActor(claim.detail.owner) ?? "b";
    const attacker = parseActor(claim.detail.attacker) ?? "a";
    if (owner === "anon") return no("the owner must be a configured account");
    if (owner === attacker) return no("owner and attacker are the same account");
    const opts = (env.options["authz-matrix"] ?? {}) as AuthzOptions;
    const ownerToken = actorCred(env.options, owner);
    if (!ownerToken) return no(`no session for account ${owner.toUpperCase()}: the owner's own read is the baseline`);
    if (attacker !== "anon") {
      const t = actorCred(env.options, attacker);
      if (!t) return no(`no session for account ${attacker.toUpperCase()}`);
      const same = sameIdentity(t, ownerToken);
      if (same) return no(`accounts ${attacker.toUpperCase()} and ${owner.toUpperCase()} ${same}: not two tenants`);
    }
    const path = pathOnly(url);
    const templ = (p: string) => new RegExp("^" + p.split("?")[0]!.replace(/[.*+?^${}()|[\]\\]/g, "\\$&").replace(/:id/g, "[^/]+") + "$");
    if ((opts.publicByDesign ?? []).some((p) => p.startsWith("/") && templ(p).test(new URL(url).pathname)) || (opts.resources ?? []).some((r) => (r.public === true || r.access === "public") && templ(r.path).test(new URL(url).pathname))) {
      return no(`${path} is public by design (trust boundary in the config)`);
    }
    const req: ExploreRequest = { url };
    const ownerRes = await sendAs(req, owner, env, url);
    if (!ok2xx(ownerRes.status)) return no(`the owner (${owner.toUpperCase()}) gets HTTP ${ownerRes.status}: no object to compare`);
    const declared = actorMarker(env.options, owner);
    // The URL is the model's: a marker it carries would come back as an echo, not as the owner's data.
    let decoded = url;
    try { decoded = decodeURIComponent(url); } catch { /* keep */ }
    if (declared && (url.includes(declared) || decoded.includes(declared))) return no(`the URL itself carries ${owner.toUpperCase()}'s marker: a reflection would look like a leak, so it proves nothing`);
    // An object that does not carry the marker (a basket, an order line) is judged like an account without one:
    // by the object's own owner field against the identities in the two tokens (below), never by the body alone.
    let marker = declared && ownerRes.body.includes(declared) ? declared : undefined;
    const id = typeof claim.detail.id === "string" ? claim.detail.id : undefined;
    const ctl = controlUrl(url, id);
    const attackerRes = await sendAs(req, attacker, env, url);
    const controlRes = await sendAs(req, attacker, env, ctl);
    // A marker the page shows to every account (a recipient list, a directory in the layout) does not say whose
    // object this is: the attacker's read of an id that cannot exist, or of its own object on the same route,
    // carries it too. Such a marker is dropped, and the claim is judged as if the owner had none.
    let shared = "";
    // Whatever its status: an error page drawn in the application's layout shows the same directory.
    if (marker && controlRes.body.includes(marker)) shared = `an id that cannot exist (${pathOnly(ctl)}, HTTP ${controlRes.status})`;
    const owns = marker && !shared && attacker !== "anon" ? ownObjectUrls(url, [...new Set([...(id ? [id] : []), ...actorIds(env.options, owner)])], actorIds(env.options, attacker)) : [];
    for (const own of owns) {
      if (shared || !marker) break;
      const ownRes = await sendAs(req, attacker, env, own);
      if (ownRes.body.includes(marker)) shared = `${attacker.toUpperCase()}'s own object (${pathOnly(own)})`;
    }
    if (shared) marker = undefined;
    const sharedNote = shared ? ` ${owner.toUpperCase()}'s marker is also in the answer to ${shared}: the page shows it to every account, so it does not tell whose object this is.` : "";
    const markers = marker ? [marker] : [];
    const o = authzOracle({ attacker: attackerRes, owner: ownerRes, control: controlRes, ownerMarkers: markers });
    const who = attacker === "anon" ? "no token at all" : `account ${attacker.toUpperCase()}'s token`;
    const evidence: Evidence = {
      request: reqLine("GET", url, attacker, env), response: `HTTP ${attackerRes.status}\n${excerpt(attackerRes.body)}`, sha256: sha(attackerRes.body),
      control: `GET ${ctl} -> HTTP ${controlRes.status}; owner (${owner.toUpperCase()}) -> HTTP ${ownerRes.status}, sha256 ${sha(ownerRes.body).slice(0, 12)}`,
    };
    if (o.verdict !== "leak") return refute(no(o.reason + sharedNote, o.verdict === "lead" ? evidence : undefined), o.verdict === "denied" && DENY.has(attackerRes.status));
    // Without a marker the leak rests on "same body as the owner". That holds only for a URL that names one object:
    // on a collection or a "my …" route every caller gets their own scope, and two empty or default scopes are equal.
    if (!(marker && attackerRes.body.includes(marker))) {
      if (!namesObject(url, id)) return no(`the attacker gets the same body as ${owner.toUpperCase()}, but ${path} names no object: each account may simply get its own (empty or default) scope. Declare or derive ${owner.toUpperCase()}'s marker, or claim a URL with ${owner.toUpperCase()}'s object id`.replace(/$/, sharedNote), evidence);
      // Same body as the owner proves a cross-account read only if the object is the owner's: an object every
      // account may read (a catalog behind login) also gives the same body. Without a marker, the object's own
      // owner field (UserId, owner_id, …) must hold the owner's identity from its token, and not the attacker's.
      const owners = ownerFieldValues(ownerRes.body);
      const ownerIds = actorIds(env.options, owner), attackerIds = actorIds(env.options, attacker);
      // Two slots that share an id may be one account: an object of "the owner" would then be the attacker's own.
      const shared = ownerIds.find((v) => attackerIds.includes(v));
      if (shared !== undefined) return no(`accounts ${attacker.toUpperCase()} and ${owner.toUpperCase()} share the id ${shared}: not shown to be two tenants`, evidence);
      // The owner's own account record also counts: the URL names an id that is the owner's id in its token.
      const selfRecord = ownerIds.some((v) => namesObject(url, v) && new URL(url).pathname.split("/").includes(v)) && createdId(ownerRes.body) !== undefined && ownerIds.includes(createdId(ownerRes.body)!);
      if (!selfRecord && (!owners.some((v) => ownerIds.includes(v)) || owners.some((v) => attackerIds.includes(v)))) {
        return no(`the attacker gets the same body as ${owner.toUpperCase()}, but nothing shows the object is ${owner.toUpperCase()}'s (no marker, and no owner field holding ${owner.toUpperCase()}'s id: the one in its token, in accounts.${owner}.id, or in its own account record): an object every account may read looks the same. Claim one of ${owner.toUpperCase()}'s own objects, or declare its marker`, evidence);
      }
    }
    // Content everyone gets is public, not a cross-tenant read: an anonymous read of the same object rules it out —
    // UNLESS that anonymous read carries the owner's own marker, which makes it a broken-authentication leak (worse
    // than cross-tenant). A generic catalog served identically to everyone has no per-owner marker, so it stays public.
    if (attacker !== "anon") {
      const anonRes = await sendAs(req, "anon", env, url);
      evidence.control += `; anonymous -> HTTP ${anonRes.status}`;
      if (ok2xx(anonRes.status) && authzOracle({ attacker: anonRes, owner: ownerRes, control: controlRes, ownerMarkers: markers }).verdict === "leak") {
        if (marker && anonRes.body.includes(marker)) {
          const published = publishedNote(owner, await shownToVisitors(marker, env));
          if (published) return no(published, evidence);
          const again = await sendAs(req, "anon", env, url);
          if (ok2xx(again.status) && again.body.includes(marker)) {
            const ev2: Evidence = { request: reqLine("GET", url, "anon", env), response: `HTTP ${anonRes.status}\n${excerpt(anonRes.body)}`, sha256: sha(anonRes.body), control: `GET ${ctl} -> HTTP ${controlRes.status}; the anonymous body carries ${owner.toUpperCase()}'s marker` };
            return { claimId: claim.id, state: "proven", validator: this.name, reason: `no token at all reads ${owner.toUpperCase()}'s object at ${path}: HTTP ${anonRes.status} and the body carries ${owner.toUpperCase()}'s marker (broken authentication, worse than cross-tenant)`, evidence: ev2, ceiling: "critical" };
          }
        }
        return no("an anonymous visitor gets the same object: public content, not a read across tenants (claim it for anon if that is the flaw)", evidence);
      }
    } else if (!marker) {
      return no(shared ? `an anonymous read can only be told from public content by a marker that is the owner's alone.${sharedNote}` : "an anonymous read can only be told from public content by the owner's marker: declare accounts.b.marker", evidence);
    } else if (attackerRes.body.includes(marker)) {
      const published = publishedNote(owner, await shownToVisitors(marker, env));
      if (published) return no(published, evidence);
    }
    // A route the application itself shows to accounts that do not own its objects (a member directory, a common
    // catalogue) answers exactly as a broken one does. What tells them apart is in the application's own pages.
    if (attacker !== "anon") {
      const sharedRoute = await sharedRouteNote(url, id, attacker, owner, env);
      if (sharedRoute) return no(sharedRoute, evidence);
    }
    // Stable: a second read gives the same verdict.
    const again = await sendAs(req, attacker, env, url);
    if (authzOracle({ attacker: again, owner: ownerRes, control: controlRes, ownerMarkers: markers }).verdict !== "leak") return no("the second replay did not reproduce", evidence);
    return { claimId: claim.id, state: "proven", validator: this.name, reason: `${who} reads ${owner.toUpperCase()}'s object at ${path}: ${o.reason}`, evidence, ceiling: "critical" };
  },
};

/* explore.secret: a secret of a known shape in a response, not echoed from the request. */
const exploreSecretValidator: Validator = {
  class: "explore.secret",
  name: "secret-in-response (key pattern, optional liveness)",
  async validate(claim, env) {
    const no = (reason: string, evidence?: Evidence): ClaimVerdict => ({ claimId: claim.id, state: "unproven", validator: this.name, reason, evidence });
    const req = parseRequest(claim.detail.request);
    if (!req) return no("no request to replay");
    const url = resolveExploreUrl(req.url, env.stagingUrl);
    if (!url) return no("not an http(s) URL");
    if (!isReadRequest(req, url)) return no("only a read is replayed");
    const actor = req.as ?? "anon";
    const res = await sendAs(req, actor, env, url);
    const sent = `${url} ${JSON.stringify(req.headers ?? {})} ${req.body ?? ""}`;
    const evidence = (what: string): Evidence => ({ request: reqLine((req.method ?? "GET").toUpperCase(), url, actor, env), response: `HTTP ${res.status}\n${what}`, sha256: sha(res.body) });
    if (!ok2xx(res.status)) return no(`HTTP ${res.status}`, evidence("(no body kept)"));
    for (const p of PATTERNS) {
      if (p.sensitive === false) continue;
      p.regex.lastIndex = 0;
      for (const m of res.body.matchAll(new RegExp(p.regex.source, "g"))) {
        const key = m[0];
        if (isPlaceholder(key) || sent.includes(key)) continue;
        if (p.accept && !p.accept(key, res.body, m.index ?? 0)) continue;
        const masked = `${key.slice(0, Math.min(12, key.length - 4))}…${key.slice(-4)}`;
        // Some key shapes are public by design in a web context (a Firebase web apiKey is restricted by domain, not
        // secret). Without a liveness check that shows it is actually usable/unrestricted, these stay a lead, not a proof.
        if (AMBIGUOUS_PUBLIC_KEYS.has(p.id) && !(env.options.explore as { secretLiveness?: boolean } | undefined)?.secretLiveness) {
          return no(`a ${p.title} is served at ${pathOnly(url)}, but this shape is often public by design (e.g. a Firebase web key restricted by domain): review whether it is unrestricted, or enable options.explore.secretLiveness — kept a lead, not a proof`, evidence(`${p.title}: ${masked}`));
        }
        let live = "";
        if ((env.options.explore as { secretLiveness?: boolean } | undefined)?.secretLiveness && verifierHost(p.id)) {
          const r = await checkLiveness(p.id, key, env.scope);
          live = r.liveness === "unknown" ? `; liveness unknown${r.host && !env.scope.isHostAllowed(`https://${r.host}/`) ? ` (declare ${r.host} to check it)` : ""}` : `; liveness: ${r.liveness} (HTTP ${r.status} from ${r.host})`;
          if (r.liveness === "revoked") return { claimId: claim.id, state: "proven", validator: this.name, reason: `${p.title} served at ${pathOnly(url)}, revoked${live}`, evidence: evidence(`${p.title}: ${masked}`), ceiling: "low" };
        }
        return { claimId: claim.id, state: "proven", validator: this.name, reason: `${p.title} served at ${pathOnly(url)} to ${actor === "anon" ? "anyone" : `account ${actor.toUpperCase()}`}${live}`, evidence: evidence(`${p.title}: ${masked}`), ceiling: p.severity };
      }
    }
    // A file served as it is (a path with an extension, no query), with nothing of a known shape in it, answers the
    // claim. The answer of a route, or of a request the model built, can hold a secret no shape describes: a lead.
    const at = new URL(url);
    const plainRead = (req.method ?? "GET").toUpperCase() === "GET" && !req.body && !at.search && /\.[a-z0-9]{1,5}$/i.test(at.pathname);
    return refute(no("no secret of a known shape in the response (publishable keys and placeholders do not count)", evidence("(no secret)")), plainRead);
  },
};

/* explore.credential-exposure: a response delivered to one actor carries ANOTHER declared account's password, in
 * clear or as an unsalted digest (credleak.ts). The passwords are the operator's, read from the environment by the
 * name each account's login flow declares; the claim supplies only the request. Read-only, replayed twice, with a
 * control URL that must not carry it. The evidence never includes the body. */
const exploreCredentialValidator: Validator = {
  class: "explore.credential-exposure",
  name: "credential exposure (another account's password, clear or unsalted digest, in the response)",
  async validate(claim, env) {
    const no = (reason: string, evidence?: Evidence): ClaimVerdict => ({ claimId: claim.id, state: "unproven", validator: this.name, reason, evidence });
    const req = parseRequest(claim.detail.request);
    if (!req) return no("no request to replay");
    const url = resolveExploreUrl(req.url, env.stagingUrl);
    if (!url) return no("not an http(s) URL");
    if (!isReadRequest(req, url)) return no("only a read is replayed");
    const actor = req.as ?? "anon";
    if (!(["a", "b", "c"] as const).some((k) => k !== actor && actorPassword(env.options, k))) return no(`no other account has a password to recognise: declare accounts.<x>.login.passwordEnv (${MIN_PASSWORD} characters or more, two kinds of characters) for an account other than the requester`);
    const method = (req.method ?? "GET").toUpperCase();
    let sent = `${url} ${JSON.stringify(req.headers ?? {})} ${req.body ?? ""}`;
    try { sent += ` ${decodeURIComponent(url)}`; } catch { /* keep */ }
    const res = await sendAs(req, actor, env, url);
    const evidence: Evidence = { request: reqLine(method, url, actor, env), response: `HTTP ${res.status}\n(body withheld: ${res.body.length} bytes)`, sha256: sha(res.body) };
    if (!ok2xx(res.status)) return no(`HTTP ${res.status}: not a successful read`, evidence);
    const cred = foreignCredential(env.options, actor, res.body, sent);
    if (!cred) return no("the response carries no other declared account's password, in clear or as an unsalted digest", evidence);
    const ctl = controlUrl(url, typeof claim.detail.id === "string" ? claim.detail.id : undefined);
    const control = await sendAs(req, actor, env, ctl);
    evidence.control = `${method} ${ctl} -> HTTP ${control.status}`;
    if (ok2xx(control.status) && foreignCredential(env.options, actor, control.body, sent)) return no("a URL that names nothing returns the same credential: not specific to this request", evidence);
    const again = await sendAs(req, actor, env, url);
    const cred2 = ok2xx(again.status) ? foreignCredential(env.options, actor, again.body, sent) : null;
    if (!cred2 || cred2.account !== cred.account) return no("the second replay did not reproduce", evidence);
    const who = actor === "anon" ? "without credentials" : `as account ${actor.toUpperCase()}`;
    return { claimId: claim.id, state: "proven", validator: this.name, reason: `${who}, ${method} ${pathOnly(url)} returns account ${cred.account.toUpperCase()}'s password (${cred.form === "plaintext" ? "in clear" : `unsalted ${cred.form} digest`}); a URL that names nothing does not`, evidence, ceiling: cred.form === "plaintext" ? "critical" : "high" };
  },
};

/* explore.file-match: the quoted text is in the file, inside the project. */
const exploreFileValidator: Validator = {
  class: "explore.file-match",
  name: "file-content match in the repository",
  async validate(claim, env) {
    const no = (reason: string): ClaimVerdict => ({ claimId: claim.id, state: "unproven", validator: this.name, reason });
    const rel = String(claim.detail.file ?? "").replace(/\\/g, "/");
    const text = String(claim.detail.text ?? "");
    if (text.trim().length < 12) return no("the quote must be 12 characters or more");
    const full = insideProject(env.projectDir, rel);
    if (!full) return no(`${rel || "(no file)"} is not a file inside the project`);
    const st = statSync(full);
    if (st.size > 2 * 1024 * 1024) return no("file over 2 MB");
    const body = readFileSync(full, "utf8");
    if (body.slice(0, 8000).includes("\u0000")) return no("binary file");
    const line = Number(claim.detail.line ?? 0) || 0;
    const lines = body.split("\n");
    const at = line ? (lines[line - 1] ?? "").includes(text.split("\n")[0]!) && body.includes(text) : body.includes(text);
    if (!at) return no(line ? `the quote is not at ${rel}:${line}` : `the quote is not in ${rel}`);
    const n = line || body.slice(0, body.indexOf(text)).split("\n").length;
    return {
      claimId: claim.id, state: "proven", validator: this.name, reason: `the quoted code is at ${rel}:${n} (what it means is the model's reading)`,
      evidence: { request: `${rel}:${n}`, response: excerpt(text, 300), sha256: sha(body) }, ceiling: "medium",
    };
  },
};

/** Absolute path of `rel` when it is a regular file inside `root` (symlinks resolved), else null. */
export function insideProject(root: string, rel: string): string | null {
  if (!rel || rel.includes("\u0000") || isAbsolute(rel)) return null;
  try {
    const base = realpathSync(root);
    const full = realpathSync(resolve(base, rel));
    if (full !== base && !full.startsWith(base + sep)) return null;
    return statSync(full).isFile() ? full : null;
  } catch {
    return null;
  }
}

const pathOnly = (url: string) => { try { const u = new URL(url); return u.pathname + u.search; } catch { return url; } };

/**
 * A page that shows `marker` to a visitor who only follows the application's links: the page at the configured
 * staging URL, or a page of its origin that one links to. Read without a token, a few pages at most. `at` names the
 * page that shows it. `unread` names one that could not be read whole (cut, or the connection closed early): the
 * marker was not seen, and neither was the page. A page that answers from another origin is not the application's.
 * A linked page is asked with the cookies the entry page set for it, as the visitor's browser would ask.
 */
async function shownToVisitors(marker: string, env: Pick<ValidatorEnv, "scope" | "options" | "stagingUrl" | "onActor">): Promise<{ at?: string; unread?: string }> {
  if (!env.stagingUrl) return {};
  const origin = new URL(env.stagingUrl).origin;
  const read = async (url: string, cookie = "") => {
    try {
      const r = await sendAs({ url }, "anon", env, url, cookie ? { cookie } : undefined), at = r.url || url;
      return ok2xx(r.status) && new URL(at).origin === origin ? { url: at, body: r.body, html: looksHtml(r.body, r.headers.get("content-type")), whole: !r.truncated && !r.short, set: r.headers.getSetCookie() } : undefined;
    } catch { return undefined; }
  };
  const entry = await read(env.stagingUrl);
  if (!entry) return {};
  if (shownOn(marker, [entry])) return { at: pathOnly(entry.url) };
  let unread = entry.whole ? undefined : pathOnly(entry.url);
  for (const u of entry.html ? linkedPages(entry.body, entry.url) : []) {
    const page = await read(u, cookieHeader(heldCookies(entry.set, entry.url, [u])));
    if (page && shownOn(marker, [page])) return { at: pathOnly(u) };
    if (page && !page.whole) unread ??= pathOnly(u);
  }
  return { unread };
}
/**
 * What the application's own pages link for one account: the page at the configured staging URL and the pages it
 * links, read as that account, a handful at most, none that reads as an action (a link that signs out). `failed`
 * when the entry page could not be asked at all: the pages were not seen. An entry that is no page (an API) links nothing.
 */
const pagesSeen = new WeakMap<object, Map<string, Promise<{ pages: Linked[]; failed?: string; unread?: string }>>>();
/** Pages read for one account at most: the entry page and the pages it links. */
const PAGES_PER_ACCOUNT = 9;
/** Links that could not be followed and are asked once more, without following, for one account (readPages). */
export const LEAVES_ASKS = 2;
/** Whether the pages of `actor` are already held for this run: a later read between accounts spends nothing on them. */
export const pagesHeld = (scope: object, actor: string, stagingUrl: string | undefined): boolean => pagesSeen.get(scope)?.has(`${actor} ${stagingUrl ?? ""}`) ?? false;
/** The pages of one account, read once per run (its scope is the key): every later claim reuses them, a page that
 * came back cut short included (it would come back the same). Only an entry page that could not be asked is asked again. */
function pagesFor(actor: Actor, env: Pick<ValidatorEnv, "scope" | "options" | "stagingUrl" | "onActor" | "pagesPerAccount">): Promise<{ pages: Linked[]; failed?: string; unread?: string }> {
  const run = pagesSeen.get(env.scope) ?? new Map<string, Promise<{ pages: Linked[]; failed?: string; unread?: string }>>();
  pagesSeen.set(env.scope, run);
  const key = `${actor} ${env.stagingUrl ?? ""}`, known = run.get(key);
  if (known) return known;
  const read = readPages(actor, env).then((r) => { if (r.failed) run.delete(key); return r; });
  run.set(key, read);
  return read;
}
async function readPages(actor: Actor, env: Pick<ValidatorEnv, "scope" | "options" | "stagingUrl" | "onActor" | "pagesPerAccount">): Promise<{ pages: Linked[]; failed?: string; unread?: string }> {
  if (!env.stagingUrl) return { pages: [] };
  const origin = new URL(env.stagingUrl).origin;
  // A page of the application, its links, whether it was read whole, and the cookies it set.
  const read = async (url: string, cookies?: Record<string, string>) => {
    const r = await sendAs({ url, ...(cookies && Object.keys(cookies).length ? { cookies } : {}) }, actor, env, url), at = r.url || url;
    return ok2xx(r.status) && new URL(at).origin === origin && looksHtml(r.body, r.headers.get("content-type")) ? { page: at, links: linkedPages(r.body, at, 400), whole: !r.truncated && !r.short, set: r.headers.getSetCookie() } : undefined;
  };
  // A link the application itself sends to another site (a redirect out of the declared perimeter, which the scoped
  // client refuses to follow) is not one of its pages: nothing of the application was left unread behind it. Asked
  // once more without following, with the same cookies: only a redirect whose own answer points at another origin
  // says so (one that first goes through a page of the application stays named). LEAVES_ASKS such links at most
  // are asked again for one account, which is what the request budget reserves for them.
  let asks = LEAVES_ASKS;
  const leaves = async (url: string, cookies: Record<string, string>): Promise<boolean> => {
    if (asks-- <= 0) return false;
    try {
      const r = await sendAs({ url, ...(Object.keys(cookies).length ? { cookies } : {}) }, actor, env, url, undefined, false), to = r.headers.get("location");
      return r.status >= 300 && r.status < 400 && !!to && new URL(to, url).origin !== origin;
    } catch { return false; }
  };
  let entry: Awaited<ReturnType<typeof read>>;
  try { entry = await read(env.stagingUrl); } catch (e) { return { pages: [], failed: (e as Error).message }; }
  if (!entry) return { pages: [] };
  const pages: Linked[] = [{ page: entry.page, links: entry.links }];
  // A page cut short, or one that could not be asked, may link what was not seen: it is named, and nothing is concluded from its silence.
  let unread = entry.whole ? undefined : pathOnly(entry.page);
  for (const u of entry.links.filter((u) => !actingPath(u)).slice(0, Math.max(0, (env.pagesPerAccount ?? PAGES_PER_ACCOUNT) - 1))) {
    // As the account's browser would ask it: with the cookies the entry page set for it, next to its session.
    const cookies = Object.fromEntries([...heldCookies(entry.set, entry.page, [u]).values()].map((c) => [c.name, c.value]));
    try {
      const p = await read(u, cookies);
      if (p) { pages.push({ page: p.page, links: p.links }); if (!p.whole) unread ??= pathOnly(u); }
    } catch { if (!(await leaves(u, cookies))) unread ??= pathOnly(u); }
  }
  return { pages, ...(unread ? { unread } : {}) };
}

/**
 * Why a read of `owner`'s object by `reader`, another account, shows no broken access control: the application's own
 * pages lead the reader to that object, or lead both accounts to a same object of its route. Undefined when nothing
 * in the pages says the route is shared. The owner's pages are read only when the reader's link an object of the route.
 */
async function sharedRouteNote(url: string, id: string | undefined, reader: Actor, owner: Actor, env: Pick<ValidatorEnv, "scope" | "options" | "stagingUrl" | "onActor" | "pagesPerAccount">): Promise<string | undefined> {
  const R = reader.toUpperCase(), O = owner.toUpperCase();
  const mine = await pagesFor(reader, env);
  if (mine.failed) return `the application's pages could not be read as account ${R} (${mine.failed}): whether it shows this route to every account was not checked, so the read is not shown to be a broken access control`;
  const direct = shownByDesign(url, id, mine.pages, []);
  if (direct) return `the application's own page ${pathOnly(direct.page)} links account ${R} to this very object: the application shows it to an account that does not own it, so reading it is a fact, not a broken access control. Check by hand whether it should be private`;
  const unseen = (who: string, at: string) => `${at}, a page the application leads account ${who} to, could not be read whole: whether the application shows this route to accounts that do not own its objects was not seen, so the read is not shown to be a broken access control. Check by hand`;
  // The owner's pages matter only when the reader's link an object of this route.
  if (actorCred(env.options, owner) && mine.pages.some((p) => sameRouteObjects(url, p.links, id).length)) {
    const theirs = await pagesFor(owner, env);
    const route = shownByDesign(url, id, mine.pages, theirs.pages);
    if (route) return `the application's own pages lead accounts ${R} and ${O} alike to another object of this route (${pathOnly(route.object)}, linked from ${pathOnly(route.page)}): the route shows an object to accounts that do not own it, by design, so ${O}'s data read there is a fact, not shown to be a broken access control. Check by hand whether it should be private`;
    if (theirs.failed) return `the application's pages could not be read as account ${O} (${theirs.failed}): whether it leads both accounts to a same object of this route was not checked, so the read is not shown to be a broken access control`;
    if (!mine.unread && theirs.unread) return unseen(O, theirs.unread);
  }
  return mine.unread ? unseen(R, mine.unread) : undefined;
}

/** Why a marker a visitor is led to, or may be led to, proves no anonymous read; undefined when it is the owner's alone. */
const publishedNote = (owner: string, seen: { at?: string; unread?: string }): string | undefined => seen.at
  ? `${owner.toUpperCase()}'s marker is shown to any visitor at ${seen.at}, a page the application's own entry page leads to: the application publishes it, so reading it without a token does not show a broken access control. Check by hand whether it should be public`
  : seen.unread ? `${seen.unread}, a page the application leads any visitor to, could not be read whole: ${owner.toUpperCase()}'s marker is not shown to be the owner's alone, so reading it without a token is not shown to be a broken access control. Check by hand` : undefined;

/* ---------------- explore.injection ---------------- */
// Proves an injection by a differential, a reflection or a computation the server
// performed — never by a signature. The exploration model submits a candidate
// point { url, param, where?: "query"|"body", method?, value? }; this validator
// generates its OWN payloads from a fresh nonce and the oracles in inject.ts
// decide. A static page that ignores the param can never be proven (the SQLi
// oracle needs a clean TRUE/FALSE differential). See inject.test.ts.

/** Put `value` into `param` of a request, in the query string, the form body, or a
 * JSON body (so JSON REST endpoints receive the candidate too). Pure, tested. */
export function injectParam(base: ExploreRequest, param: string, value: string, where: "query" | "body" | "json" | "path" | "cookie"): ExploreRequest {
  // cookie: the value is the cookie of that name, in the jar of the account the request is sent as.
  if (where === "cookie") return { ...base, method: base.method ?? "GET", cookies: { ...(base.cookies ?? {}), [param]: value } };
  // path: the value replaces the literal __INJECT__ in the URL path, percent-encoded as one segment.
  if (where === "path") return { ...base, url: base.url.replace(/__INJECT__/g, encodeURIComponent(value)), method: base.method ?? "GET" };
  if (where === "json") {
    let obj: Record<string, unknown> = {};
    if (base.body) { try { const p = JSON.parse(base.body); if (p && typeof p === "object" && !Array.isArray(p)) obj = p as Record<string, unknown>; } catch { /* non-JSON base body: start fresh */ } }
    setPath(obj, param, value);
    return { ...base, method: base.method ?? "POST", body: JSON.stringify(obj), headers: { "content-type": "application/json", ...(base.headers ?? {}) } };
  }
  if (where === "body") {
    const body = new URLSearchParams(base.body ?? "");
    body.set(param, value);
    return { ...base, method: base.method ?? "POST", body: body.toString(), headers: { "content-type": "application/x-www-form-urlencoded", ...(base.headers ?? {}) } };
  }
  // query: rebuild on top of the url's existing search
  const u = new URL(base.url, "http://x");
  u.searchParams.set(param, value);
  const rel = base.url.startsWith("http") ? u.toString() : u.pathname + u.search;
  return { ...base, url: rel, method: base.method ?? "GET" };
}

/** GraphQL injection: the model gives a query with the literal marker __INJECT__
 * inside a string argument; the validator substitutes each payload (escaped for a
 * GraphQL double-quoted string) and sends it as a POST JSON body. Generic: the
 * same oracles decide on the response. */
export function injectGraphql(url: string, gqlTemplate: string, value: string): ExploreRequest {
  const escaped = value.replace(/\\/g, "\\\\").replace(/"/g, '\\"');
  const query = gqlTemplate.includes("__INJECT__") ? gqlTemplate.replace(/__INJECT__/g, escaped) : gqlTemplate;
  return { url, method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ query }) };
}

/** A request the target did not answer in time, as opposed to a refusal, a network error or the kill switch. The
 * scoped client's timeout surfaces as an AbortError whose cause is the TimeoutError. */
export const isTimeout = (e: unknown): boolean => {
  const x = e as { name?: unknown; message?: unknown; cause?: unknown } | null | undefined;
  const says = (v: unknown) => /time(d)? ?out/i.test(typeof v === "string" ? v : "");
  return !!x && (says(x.name) || says(x.message) || says((x.cause as { name?: unknown } | undefined)?.name) || says(String(x.cause ?? "")));
};

/** Stops a series of probes the target no longer answers. A probe left unanswered stays queued on the target: a
 * server that handles one request at a time is then held for as long as every later probe takes. When a request
 * times out before any was answered there is nothing to compare with, and after two timeouts in a row the parameter itself makes
 * the server wait: nothing more is sent, and every later probe fails at once. */
export function probeBreaker(name: string): { run<T>(send: () => Promise<T>): Promise<T>; halted(): string | null } {
  let answered = 0, timeouts = 0, halted: string | null = null;
  return {
    halted: () => halted,
    async run(send) {
      if (halted) throw new Error(halted);
      try { const res = await send(); answered++; timeouts = 0; return res; }
      catch (e) {
        if (isTimeout(e) && (++timeouts >= 2 || answered === 0)) halted = `the target stopped answering the probes of ${name} (${answered === 0 ? "a request timed out before any was answered" : "two timeouts in a row"}): probing stopped so as not to pile requests on it`;
        throw e;
      }
    },
  };
}

/** The families of probes an injection claim may ask for by name (detail.kind), and what each reserves of the request budget. */
export const INJECTION_KINDS = ["sql", "nosql", "xss", "template", "command", "code"] as const;
export type InjectionKind = (typeof INJECTION_KINDS)[number];
export const INJECTION_KIND_COST: Record<InjectionKind, number> = { sql: 42, nosql: 21, xss: 4, template: 5, command: 11, code: 20 };
/**
 * The probe families an injection claim that names none can still send with `left` requests: in the validator's own
 * order (the strongest oracle first), each family whole or not at all, as long as the reserves add up. A family is
 * never cut halfway, and the verdict names the ones that were not sent. Empty when none fits. Pure.
 * A family is what detail.kind of that name sends (the command family also sends the code-evaluation forms), and
 * its reserve is what it sends alone: families sent together share probes, so the sum is never under what they send.
 * `skip` names the families the claim cannot use (the reflection probes of a value in a cookie): they take no room.
 */
export function familiesWithin(left: number, timing = false, skip: readonly InjectionKind[] = []): InjectionKind[] {
  const out: InjectionKind[] = [];
  let sum = 0;
  for (const k of ["sql", "xss", "template", "command", "nosql", "code"] as const) {
    if (skip.includes(k)) continue;
    const cost = INJECTION_KIND_COST[k] + (k === "sql" && timing ? INJECTION_TIMING_COST : 0);
    if (sum + cost <= left) { out.push(k); sum += cost; }
  }
  return out;
}
/** What a request to a route was seen to cost in a run (one, or one for every redirect hop followed), by scope and by method and path. */
const hopSeen = new WeakMap<object, Map<string, number>>();
/** What detail.readUrl adds to an injection claim: one read of the page that renders the stored value after each probe of the family. */
export const INJECTION_READ_COST: Partial<Record<InjectionKind, number>> = { template: 4, command: 10 };
/** What the time-based probes add to an injection claim that asks for them (detail.timing): three forms, six samples each. */
export const INJECTION_TIMING_COST = 18;

const exploreInjectionValidator: Validator = {
  class: "explore.injection",
  name: "injection (generic oracle: differential, reflection, computation)",
  async validate(claim, env) {
    const d = claim.detail as { kind?: unknown; url?: unknown; param?: unknown; where?: unknown; method?: unknown; value?: unknown; as?: unknown; gql?: unknown; bodyTemplate?: unknown; body?: unknown; timing?: unknown; readUrl?: unknown };
    const no = (reason: string, ev?: Evidence): ClaimVerdict => ({ claimId: claim.id, state: "unproven", validator: this.name, reason, evidence: ev });
    const gql = typeof d.gql === "string" && d.gql.includes("__INJECT__") ? d.gql : null;
    const hasParam = typeof d.param === "string" && d.param.length > 0;
    const tpl = templateText(d.bodyTemplate);
    const template = tpl && tpl.includes('"__INJECT__"') ? tpl : null;
    if (typeof d.url !== "string") return no("need detail.url");
    // What a request carries of a URL: its path and query. A fragment is never sent.
    const sentUrl = d.url.split("#")[0]!;
    if (!gql && !hasParam && !template && !sentUrl.includes("__INJECT__")) return no("need detail.param (REST), detail.gql with __INJECT__ (GraphQL) or detail.bodyTemplate with \"__INJECT__\" (JSON)");
    const url0 = resolveExploreUrl(d.url, env.stagingUrl);
    if (!url0) return no("not an http(s) URL");
    // A URL whose PATH carries __INJECT__ names a path-segment parameter, whatever `where` says.
    // So does one whose query carries it with no parameter named: the value goes at that place, which may be the
    // NAME of a parameter ("sort[__INJECT__]=1") and not its value.
    const inPath = !gql && (d.url.split("?")[0]!.includes("__INJECT__") || (!hasParam && !template && sentUrl.includes("__INJECT__")));
    const where: "query" | "body" | "json" | "path" | "cookie" = inPath ? "path" : d.where === "body" ? "body" : d.where === "json" ? "json" : d.where === "cookie" && hasParam && !gql ? "cookie" : "query";
    // The reference value of a cookie is the one the account holds under that name, when it holds one.
    const heldCookie = (): string | undefined => {
      const a = parseActor(d.as);
      const h = a && a !== "anon" ? sessionCookie(((env.options["authz-matrix"] ?? {}) as AuthzOptions).accounts?.[a], Date.now(), url0, env.stagingUrl) : undefined;
      return h?.split(";").map((c) => c.trim()).find((c) => c.startsWith(`${d.param as string}=`))?.slice((d.param as string).length + 1);
    };
    if (where === "cookie") { const a = parseActor(d.as); if (a && a !== "anon") await ensureSessions(((env.options["authz-matrix"] ?? {}) as AuthzOptions).accounts as Record<string, { token?: string }> | undefined, env.scope, env.stagingUrl); }
    // An empty cookie the account holds is its reference too: the probes are compared with what the account sends.
    const baseVal = typeof d.value === "string" && d.value ? d.value : (where === "cookie" ? heldCookie() : undefined) ?? "1";
    const pname = hasParam ? d.param as string : gql ? "gql-arg" : inPath ? (d.url.split("?")[0]!.includes("__INJECT__") ? "path-segment" : "the placeholder in the query") : (/"([^"]{1,60})"\s*:\s*"__INJECT__"/.exec(template ?? "")?.[1] ?? "__INJECT__");
    const actor = parseActor(d.as);
    const base: ExploreRequest = { url: d.url, method: typeof d.method === "string" ? d.method : (where === "query" || where === "path" || where === "cookie" ? "GET" : "POST"), as: actor, body: where !== "query" && where !== "path" && typeof d.body === "string" ? d.body : undefined };
    const breaker = probeBreaker(pname);
    const send: typeof sendAs = (...args) => breaker.run(() => sendAs(...args));
    const imp0 = `crenel-${nonce(pname)}`;
    // A template-only claim: the value goes where "__INJECT__" is in the JSON body, as a string (SQL, XSS, template
    // and command probes) or as an operator object (NoSQL, below).
    const tplOnly = !gql && !hasParam && !!template;
    // Once a rate limiter has answered, the probes stop: more of them tell nothing and feed the limiter.
    let limited = 0;
    const statuses = new Set<number>();
    const probe = async (req: ExploreRequest, url: string) => {
      if (limited) throw new Error("rate limited");
      const res = await send(req, actor, env, url);
      statuses.add(res.status);
      const retryAfter = res.headers.has("retry-after");
      if (rateLimited({ status: res.status, retryAfter })) limited = res.status;
      return { status: res.status, body: res.body, retryAfter, contentType: res.headers.get("content-type") ?? "", csp: res.headers.get("content-security-policy") };
    };
    const fetchWith = async (value: string) => {
      const req = gql ? { ...injectGraphql(d.url as string, gql, value), as: actor }
        : tplOnly ? { url: d.url as string, method: typeof d.method === "string" ? d.method : "POST", headers: { "content-type": "application/json" }, body: template!.replace('"__INJECT__"', JSON.stringify(value)), as: actor }
        : injectParam(base, inPath ? "path-segment" : d.param as string, value, where);
      return probe(req, resolveExploreUrl(req.url, env.stagingUrl) ?? url0);
    };
    const ev = (what: string): Evidence => ({ request: `${tplOnly ? (typeof d.method === "string" ? d.method : "POST") : (base.method ?? "GET")} ${pathOnly(url0)} (${tplOnly ? template : `${pname}=…`})`, response: what });
    const leads: string[] = [];
    // detail.kind names one family of probes: only its probes are sent, for a fraction of the requests. The oracles
    // decide as they do without it; a wrong kind proves nothing, it never proves more.
    const kind = typeof d.kind === "string" && (INJECTION_KINDS as readonly string[]).includes(d.kind) ? d.kind as InjectionKind : null;
    // A value in a cookie of the client's own is one only that client sends: markup it brings back runs in the
    // browser that sent it and in no other, so the reflection probes are not sent there.
    // A claim that names no family sends them all, or those the run says its request budget still holds.
    let held: readonly InjectionKind[] | null = !kind && env.injectionFamilies ? env.injectionFamilies : null;
    const want = (...k: InjectionKind[]) => { const h = held; return (kind ? k.includes(kind) : !h || k.some((x) => h.includes(x))) && !(where === "cookie" && k.length === 1 && k[0] === "xss"); };
    // What a partial sweep says of itself, on every way out: the families sent (the reflection probes are never
    // sent for a cookie) and the ones the budget did not hold.
    // Said again once the real cost of a request to this route is measured (hopNote, below).
    let sentFamilies: InjectionKind[] = [], only = "", partial = "", hopNote = "";
    const describe = () => {
      sentFamilies = held?.filter((k) => !(where === "cookie" && k === "xss")) ?? [];
      only = kind ? ` Only the ${kind} probes were sent (detail.kind): submit it without kind to send every family.`
        : held ? ` Only the ${sentFamilies.join(", ") || "no"} probes were sent: the request budget did not hold the others (${INJECTION_KINDS.filter((k) => !sentFamilies.includes(k)).join(", ")})${hopNote}, which says nothing about them.` : "";
      partial = held ? only : "";
    };
    describe();

    // Second order (detail.readUrl): the request stores the value and another page renders it. Only a computation
    // tied to a nonce is read there (a template the page evaluates, a command a later step runs): the nonce is
    // new at every probe, so nothing the page held before can answer for it. Stored markup is the stored-xss class.
    let readAt: string | null = null;
    if (d.readUrl !== undefined) {
      readAt = typeof d.readUrl === "string" && d.readUrl ? resolveExploreUrl(d.readUrl, env.stagingUrl) : null;
      if (!readAt || !env.stagingUrl || new URL(readAt).origin !== new URL(env.stagingUrl).origin) return no("detail.readUrl (the page that renders the stored value) is read only on the declared stagingUrl's origin");
      if (new URL(url0).origin !== new URL(env.stagingUrl).origin) return no("a stored value is written only to the declared stagingUrl's origin");
      if (kind !== "template" && kind !== "command") return no('detail.readUrl needs detail.kind "template" or "command": a value stored here and evaluated there is proven by a computation the server performed (stored markup is the stored-xss class)');
      if (!env.scope.allowActiveTesting) return no("a stored value writes a record: needs allowActiveTesting");
    }
    // Where the server's computation may show: the answer itself (its redirects followed, so it may already be the
    // page that renders the value), then the page that renders what was stored. Either way a value was stored.
    const computed = async (res: { body: string }, t: string): Promise<{ r: ReturnType<typeof templateOracle>; at: string | null }> => {
      const r = templateOracle({ token: t, product: "49", body: res.body });
      if (r.verdict === "proven" || !readAt) return { r, at: null };
      const page = await probe({ url: readAt, method: "GET", as: actor }, readAt);
      const r2 = templateOracle({ token: t, product: "49", body: page.body });
      return r2.verdict === "denied" ? { r, at: null } : { r: r2, at: readAt };
    };
    const stored = (at: string | null, what: string) => (at ? `Stored ${what} in ${pname}: written at ${pathOnly(url0)}, evaluated on ${pathOnly(at)}` : null);
    const left = readAt ? "; the probe values stored were left in place" : "";

    // A page that changes by itself (a form token issued at every response, a clock) never answers twice the same:
    // before any family that compares answers, the baseline is asked twice, and what differs between the two without
    // a cause is masked in every answer compared.
    let marks: Volatile[] = [];
    let base0: Awaited<ReturnType<typeof fetchWith>> | null = null;
    const still = <A extends { body: string }>(a: A): A => (marks.length ? { ...a, body: steady(a.body, marks) } : a);
    // A request whose answer redirects costs one request for every hop followed, and the reserves count one a
    // probe. The reference answer is asked twice anyway: the second one says what a request costs on this route
    // (the first may also open the account's session or learn a form's token). The cost is kept for the run, so a
    // claim that asks no reference answer (a family named, or the reflection probes alone) knows it too.
    const routeKey = `${base.method ?? "GET"} ${pathOnly(url0).split("?")[0]}`, spentAt = env.scope.requestsSent;
    let hop = hopSeen.get(env.scope)?.get(routeKey) ?? 0;
    // The families that compare answers ask the reference answer themselves: it is in their reserve. Asked for the
    // others alone, it is not, and what is left is counted again below.
    const comparing = want("sql", "nosql", "code");
    if (comparing || (env.injectionRoom !== undefined && !kind && !hop)) {
      try {
        base0 = await fetchWith(baseVal);
        const before = env.scope.requestsSent, again = await fetchWith(baseVal);
        hop = Math.max(1, env.scope.requestsSent - before);
        hopSeen.set(env.scope, (hopSeen.get(env.scope) ?? new Map<string, number>()).set(routeKey, hop));
        marks = volatileMarks(base0.body, again.body) ?? [];
      } catch { base0 = null; /* each family reports its own failure */ }
    }
    // More than one request a probe: the families are packed again at that cost, each whole or not at all, so the
    // sweep is never cut halfway by the end of the budget. A family asked for by name that no longer fits is refused.
    if (env.injectionRoom !== undefined && (hop > 1 || (!comparing && env.scope.requestsSent > spentAt))) {
      hop = Math.max(1, hop);
      const left = Math.max(0, env.injectionRoom - (env.scope.requestsSent - spentAt)), room = Math.floor(left / hop);
      const why = `each request to ${pathOnly(url0)} costs ${hop} (its answer redirects, and every hop followed is a request)`;
      if (kind) {
        const cost = INJECTION_KIND_COST[kind] + (kind === "sql" && d.timing === true ? INJECTION_TIMING_COST : 0);
        // A stored value is read back after each probe, on another route: at what that one was seen to cost, else one.
        const reads = readAt ? INJECTION_READ_COST[kind] ?? 0 : 0, need = cost * hop + reads * (readAt ? hopSeen.get(env.scope)?.get(`GET ${pathOnly(readAt).split("?")[0]}`) ?? 1 : 1);
        if (need > left) return no(`request budget too low for the ${kind} probes: ${why}, so they need ${need} requests${reads ? `, the ${reads} reads of ${pathOnly(readAt!)} included,` : ""} and ${left} are left`);
      } else {
        const fit = familiesWithin(room, d.timing === true, where === "cookie" ? ["xss"] : []), was: readonly InjectionKind[] = held ?? INJECTION_KINDS;
        if (was.length !== fit.length || was.some((k) => !fit.includes(k))) { held = fit; hopNote = hop > 1 ? `: ${why}` : ""; describe(); }
      }
    }

    // Multi-field JSON (e.g. a login {user, pass:"__INJECT__"}): the model gives a
    // full body with the quoted marker "__INJECT__" at the injectable field; the
    // validator substitutes an operator object there. Keeps the other fields intact.
    if (template && want("nosql")) {
      try {
        const sub = (v: unknown) => template.replace('"__INJECT__"', JSON.stringify(v));
        const jtSend = (v: unknown) => probe({ url: d.url as string, method: typeof d.method === "string" ? d.method : "POST", headers: { "content-type": "application/json" }, body: sub(v), as: actor }, url0);
        const r = nosqlOracle({ baseline: still(await jtSend(baseVal)), truthy: still(await jtSend({ $ne: imp0 })), falsy: still(await jtSend({ $in: [] })) });
        if (r.verdict === "proven") return { claimId: claim.id, state: "proven", validator: this.name, reason: `NoSQL injection in ${pname} at ${pathOnly(url0)} (JSON body template, {$ne} vs {$in: []}): ${r.reason}`, evidence: ev(r.reason), ceiling: "high" };
        if (r.verdict === "lead") leads.push(`nosql template: ${r.reason}`);
      } catch (e) { leads.push(`nosql template probe failed: ${(e as Error).message}`); }
    }

    // Code evaluation: the whole value is handed to the language's own evaluator (eval of a "formula", a deserialised
    // expression). The value is an expression of that language that runs the same shell arithmetic as the command
    // probes and returns its output: nonce+"49" in the answer means the evaluator reached the operating system. An
    // arithmetic or sandboxed evaluator computes 7*7 but loads no module and starts no process, so it never proves.
    const codeEval = async (): Promise<ClaimVerdict | null> => {
      for (const [lang, form] of [["Python", `__import__('os').popen('echo T$((7*7))').read()`], ["JavaScript", `require('child_process').execSync('echo T$((7*7))').toString()`], ["JavaScript", `process.mainModule.require('child_process').execSync('echo T$((7*7))').toString()`], ["PHP", `system('echo T$((7*7))')`], ["Ruby", `%x(echo T$((7*7)))`]] as const) {
        try {
          const t = nonce(pname + form);
          const res = await fetchWith(form.replace("T", t));
          const { r, at } = await computed(res, t);
          if (r.verdict === "proven") return { claimId: claim.id, state: "proven", validator: this.name, reason: `${stored(at, "code injection") ?? `Code injection in ${pname} at ${pathOnly(url0)}`}: the value is evaluated as ${lang} code, which ran a shell command (${r.reason})${left}`, evidence: at ? { ...ev(r.reason), control: `read back at ${pathOnly(at)} after the write; the nonce is new at every probe` } : ev(r.reason), ceiling: "critical", executes: true };
        } catch (e) { leads.push(`code probe failed: ${(e as Error).message}`); }
      }
      return null;
    };

    // 1. SQL injection — boolean/error differential (strongest, hardest to fake).
    // Try standard breakout contexts (string with different closers, and numeric):
    // generic SQLi technique, not a signature for any target. First clean proof wins.
    if (want("sql")) try {
      const baseline = still(base0 ?? await fetchWith(baseVal));
      const contexts: Array<{ t: string; f: string; cs?: boolean }> = [
        { t: `${baseVal}' OR '1'='1`, f: `${baseVal}' AND '1'='2` },           // string, single quote
        { t: `${baseVal}' OR 1=1-- `, f: `${baseVal}' AND 1=2-- ` },           // string, commented tail
        { t: `${baseVal}') OR ('1'='1`, f: `${baseVal}') AND ('1'='2` },       // one paren
        { t: `${baseVal}')) OR (('1'='1`, f: `${baseVal}')) AND (('1'='2` },   // two parens
        { t: `${baseVal}" OR "1"="1`, f: `${baseVal}" AND "1"="2` },           // double quote
        { t: `${baseVal} OR 1=1`, f: `${baseVal} AND 1=2` },                   // numeric, no quote
        // AND-TRUE keeps the baseline's rows where OR-TRUE returns everything (a search, a list): the same
        // closers with AND, and with a LIKE wildcard before the quote (a value inside '%…%').
        { t: `${baseVal}' AND '1'='1`, f: `${baseVal}' AND '1'='2` },
        { t: `${baseVal}') AND 1=1-- `, f: `${baseVal}') AND 1=2-- ` },
        { t: `${baseVal}')) AND 1=1-- `, f: `${baseVal}')) AND 1=2-- ` },
        { t: `${baseVal}%' AND '1'='1`, f: `${baseVal}%' AND '1'='2` },
        { t: `${baseVal}%') AND 1=1-- `, f: `${baseVal}%') AND 1=2-- ` },
        { t: `${baseVal}%')) AND 1=1-- `, f: `${baseVal}%')) AND 1=2-- ` },
        // The same conditions with lowercase operators, last: SQL reads both cases and was decided above, so a
        // differential that only shows here comes from a query language whose operators are case-sensitive (XPath).
        { t: `${baseVal}' or '1'='1`, f: `${baseVal}' and '1'='2`, cs: true },
        { t: `${baseVal}" or "1"="1`, f: `${baseVal}" and "1"="2`, cs: true },
      ];
      let decided = false;
      for (const c of contexts) {
        const truthy = still(await fetchWith(c.t));
        const falsy = still(await fetchWith(c.f));
        // A page that prints the value back (a search box that keeps what was typed) differs by that echo alone. It is
        // read as if it had printed the baseline's value, but only when every answer compared printed its own value
        // the same number of times: an echo that is cut or filtered for one of them leaves the answers as they came.
        const eT = withoutEcho(truthy.body, c.t, baseVal), eF = withoutEcho(falsy.body, c.f, baseVal);
        const echoed = eT.n > 0 && eT.n === eF.n;
        const T = echoed ? { ...truthy, body: eT.body } : truthy, F = echoed ? { ...falsy, body: eF.body } : falsy;
        let r = sqliOracle({ baseline, truthy: T, falsy: F });
        // What the page TRUE opens changes by itself, learned below; empty when it does not.
        let own: Volatile[] = [];
        const settled = <A extends { body: string }>(x: A): A => (own.length ? { ...x, body: steady(x.body, own) } : x);
        // TRUE and FALSE differ but TRUE is not the baseline: ask the same TRUE written differently.
        if (r.verdict === "lead") {
          const t2 = c.t.replace("1=1", "2=2").replace("'1'='1", "'2'='2").replace('"1"="1', '"2"="2');
          if (t2 !== c.t) {
            const second = still(await fetchWith(t2)), e2 = withoutEcho(second.body, t2, baseVal);
            const S = echoed ? { ...second, body: e2.body } : second;
            if (!echoed || e2.n === eT.n) r = sqliOracle({ baseline, truthy: T, falsy: F, truthy2: S });
            // The two TRUE forms differ, but so may the page they open from one request to the next (a session
            // identifier written into its links, a token issued at every response) while FALSE is answered as the
            // plain value is. The same TRUE asked again tells where that page changes by itself; the two forms are
            // then compared with those places set aside, and so is every later answer of this context.
            if (r.verdict === "lead" && (!echoed || e2.n === eT.n) && sameAnswer(F, baseline) && !sameAnswer(T, S)) {
              const twin = still(await fetchWith(c.t)), eW = withoutEcho(twin.body, c.t, baseVal);
              const marks2 = twin.status === truthy.status && (!echoed || eW.n === eT.n) ? volatileMarks(T.body, echoed ? eW.body : twin.body) : null;
              if (marks2?.length) {
                own = marks2;
                const r2 = sqliOracle({ baseline: settled(baseline), truthy: settled(T), falsy: settled(F), truthy2: settled(S) });
                if (r2.verdict === "proven" && sameAnswer(settled(F), settled(baseline))) r = { ...r2, reason: `${r2.reason}; the page TRUE opens changes by itself in ${own.length} place${own.length > 1 ? "s" : ""}, set aside in every answer, and FALSE is answered as the plain value is` };
                else own = [];
              }
            }
          }
        }
        // The two TRUE forms answer alike where TRUE is not the baseline: a filter on their words (a rule on "OR 1=1"
        // that answers with a page of its own) does that too. The same words without what closes the value are no
        // condition for a query, which reads them as a value or fails on them; a filter on the words answers them
        // as it answers TRUE, and then nothing was evaluated. A form with nothing to take away is not judged this way.
        // A bypass (TRUE accepted where the plain value and FALSE are denied) is asked the same: there the words
        // alone must not be accepted, each acceptance carrying a session of its own.
        const twoForms = r.kind === "sqli-boolean" && /two differently written TRUE/.test(r.reason), bypass = r.kind === "sqli-bypass";
        if (r.verdict === "proven" && (twoForms || bypass)) {
          const tail = c.t.slice(baseVal.length), bare = baseVal + tail.replace(/^[%'")]+/, "");
          if (bare !== c.t) {
            const words = still(await fetchWith(bare)), eB = withoutEcho(words.body, bare, baseVal);
            if (bypass ? ok2xx(words.status) : sameAnswer(settled(echoed && eB.n === eT.n ? { ...words, body: eB.body } : words), settled(T))) { if (!decided) { leads.push(`${bypass ? "the TRUE form is accepted where the plain value and FALSE are denied" : "the two TRUE forms answer alike and FALSE differently"}, but the same words without the quote that closes the value are ${bypass ? "accepted too" : "answered as TRUE"}: a filter on the words, not a condition a query evaluated`); decided = true; } continue; }
          } else if (own.length) { if (!decided) { leads.push("TRUE and FALSE differ on a page that changes by itself, and this form has no closer to take away as a control: review by hand"); decided = true; } continue; }
        }
        // A boolean proof must be stable: TRUE asked again, after FALSE, answers as it first did. A limiter or a
        // state change that sets in between two probes reads as a differential.
        // A bypass answers with a fresh session each time: there, TRUE asked again must still be accepted.
        const again = r.verdict === "proven" && (r.kind === "sqli-boolean" || r.kind === "sqli-bypass") ? still(await fetchWith(c.t)) : null;
        if (again && (r.kind === "sqli-boolean" ? !sameAnswer(settled(truthy), settled(again)) : again.status !== truthy.status)) { if (!decided) { leads.push("TRUE and FALSE differ, but TRUE asked again answers differently: the route is not stable enough for a differential"); decided = true; } continue; }
        // Read without its echo, a page that reacts to the length of what was typed (a counter, a cut) also answers
        // the two TRUE forms alike and FALSE differently. TRUE padded to FALSE's length must still answer as TRUE.
        if (echoed && r.verdict === "proven" && r.kind === "sqli-boolean" && c.f.length > c.t.length) {
          const pad = c.t.replace(/ (OR|AND|or|and) /, (m) => m + " ".repeat(c.f.length - c.t.length));
          const padded = pad.length === c.f.length ? still(await fetchWith(pad)) : null, eP = padded ? withoutEcho(padded.body, pad, baseVal) : null;
          if (!padded || !eP || eP.n !== eT.n || !sameAnswer(settled(T), settled({ ...padded, body: eP.body }))) { if (!decided) { leads.push("TRUE and FALSE differ once the echoed value is set aside, but TRUE written at FALSE's length answers differently: the page reacts to the length of the value"); decided = true; } continue; }
        }
        // An error text of a database is no proof of this other language: its boolean answer or a bypass is.
        if (c.cs && r.verdict === "proven" && r.kind === "sqli-error") continue;
        if (c.cs && r.verdict === "proven") return { claimId: claim.id, state: "proven", validator: this.name, reason: `Injection into a query in ${pname} at ${pathOnly(url0)}: ${r.reason.replace("(1=1, 2=2)", "('1'='1', '2'='2')").replace("(1=2)", "('1'='2')")}. The conditions are evaluated with lowercase operators only (or, and): a query language whose operators are case-sensitive, such as XPath, or SQL behind a filter on uppercase keywords`, evidence: ev(r.reason), ceiling: "high" };
        if (r.verdict === "proven") return { claimId: claim.id, state: "proven", validator: this.name, reason: `SQL injection in ${pname} at ${pathOnly(url0)}: ${r.reason}`, evidence: ev(r.reason), ceiling: "high" };
        if (r.verdict === "lead" && !decided) { leads.push(r.reason); decided = true; }
      }
    } catch (e) { leads.push(`sqli probe failed: ${(e as Error).message}`); }

    // 1b. The same differential where the value lands in a server-side expression instead of SQL (a MongoDB $where, a
    // filter evaluated as JavaScript): that language's closers and operators, TRUE written twice (inject.ts).
    if (want("nosql", "code")) try {
      for (const q of ["'", '"', ""]) {
        const cond = (op: string, l: string, r: string) => `${baseVal}${q} ${op} ${q}${l}${q}==${q}${r}`;
        const truthy = still(await fetchWith(cond("||", "1", "1")));
        const falsy = still(await fetchWith(cond("&&", "1", "2")));
        if (truthy.status === falsy.status && truthy.body === falsy.body) continue;
        const r = expressionOracle({ truthy, truthy2: still(await fetchWith(cond("||", "2", "2"))), falsy });
        if (r.verdict === "proven" && !sameAnswer(truthy, still(await fetchWith(cond("||", "1", "1"))))) { leads.push("expression: TRUE asked again answers differently: the route is not stable enough for a differential"); continue; }
        // A value evaluated as an expression may be evaluated by the whole language: that is the graver finding.
        if (r.verdict === "proven") { const code = await codeEval(); if (code) return code; }
        if (r.verdict === "proven") return { claimId: claim.id, state: "proven", validator: this.name, reason: `Injection into a server-side expression in ${pname} at ${pathOnly(url0)}: ${r.reason}: the server evaluated the value as code (a query written as an expression, such as a MongoDB $where)`, evidence: ev(r.reason), ceiling: "high" };
        if (r.verdict === "lead" && !leads.some((l) => l.startsWith("expression: "))) leads.push(`expression: ${r.reason}`);
      }
    } catch (e) { leads.push(`expression probe failed: ${(e as Error).message}`); }

    // 2. Reflected XSS — unescaped markup.
    let reflected: ClaimVerdict | null = null;
    if (want("xss")) try {
      const t = nonce(pname);
      let res = await fetchWith(`<svg/onload=1>${t}`);
      let r = xssOracle({ token: t, body: res.body, status: res.status });
      // Reflected inside a quoted attribute, a comment, or the text of a script or style element: the same markup
      // behind what closes that context. If it gets through, the markup lands in the page; if not, it stays a string.
      if ((r.kind === "xss-attribute" || r.kind === "xss-inert") && r.close) {
        const t2 = nonce(pname + "q");
        const res2 = await fetchWith(`${r.close}<svg/onload=1>${t2}`);
        const r2 = xssOracle({ token: t2, body: res2.body, status: res2.status });
        if (r2.verdict === "proven") { res = res2; r = { ...r2, reason: `the value closes the ${r.quote ? `${r.quote === '"' ? "double" : "single"}-quoted attribute` : r.close === "-->" ? "HTML comment" : `${r.close.slice(2, -1)} element`} it is reflected in, and the injected markup lands in the page unescaped` }; }
      }
      // A policy that forbids inline script keeps this markup from running: what is left is an injection of markup.
      if (r.verdict === "proven" && cspForbidsInline(res.csp)) r = { verdict: "lead", kind: "xss-csp", reason: "the markup is reflected unescaped, but the page's Content-Security-Policy forbids inline script: a browser would not run it, an exploit needs a script from a source the policy allows" };
      // Only an HTML/XML context executes markup: reflected markup inside a JSON or
      // plain-text response is not XSS. Unknown/empty content-type stays trusted.
      const htmlCtx = !res.contentType || /html|xhtml|\bxml\b|xml;/i.test(res.contentType);
      // Not returned yet: a value reflected unescaped may also be evaluated by a template engine or a shell, which is
      // the graver finding. The computation probes below run first; the reflection is the answer if none proves.
      if (r.verdict === "proven" && htmlCtx) reflected = { claimId: claim.id, state: "proven", validator: this.name, reason: `Reflected XSS in ${pname} at ${pathOnly(url0)}: ${r.reason}`, evidence: ev(r.reason), ceiling: "medium" };
      else if (r.verdict === "proven") leads.push(`markup reflected unescaped but served as ${res.contentType.split(";")[0]} (not an HTML context): review by hand`);
      else if (r.verdict === "lead") leads.push(r.reason);
    } catch (e) { leads.push(`xss probe failed: ${(e as Error).message}`); }

    // 3. Template / expression injection — a computation the server performed.
    if (want("template")) for (const form of ["${N}", "{{N}}", "#{N}", "<%= N %>"]) {
      try {
        const t = nonce(pname + form);
        const res = await fetchWith(`${t}${form.replace("N", "7*7")}`);
        const { r, at } = await computed(res, t);
        if (r.verdict === "proven") return { claimId: claim.id, state: "proven", validator: this.name, reason: `${stored(at, "template/expression injection") ?? `Template/expression injection in ${pname} at ${pathOnly(url0)}`} (${form}): ${r.reason}${left}`, evidence: at ? { ...ev(r.reason), control: `read back at ${pathOnly(at)} after the write; the nonce is new at every probe` } : ev(r.reason), ceiling: "high" };
        if (r.verdict === "lead") leads.push(`${form}${at ? ` (read at ${pathOnly(at)})` : ""}: ${r.reason}`);
      } catch (e) { leads.push(`template probe failed: ${(e as Error).message}`); }
    }

    // 4. OS command injection — the shell computed an arithmetic tied to the nonce.
    // Generic shell break-outs (not a signature); $((7*7)) is evaluated to 49 only
    // if the value reaches a shell. The template oracle proves nonce+"49" adjacency.
    if (want("command")) for (const form of [`; echo T$((7*7))`, `| echo T$((7*7))`, `$(echo T$((7*7)))`, `\`echo T$((7*7))\``, `&& echo T$((7*7))`]) {
      try {
        const t = nonce(pname + form);
        const res = await fetchWith(`${baseVal}${form.replace("T", t)}`);
        const { r, at } = await computed(res, t);
        if (r.verdict === "proven") return { claimId: claim.id, state: "proven", validator: this.name, reason: `${stored(at, "OS command injection") ?? `OS command injection in ${pname} at ${pathOnly(url0)}`} (${form.trim()}): the shell evaluated the expression${left}`, evidence: at ? { ...ev(r.reason), control: `read back at ${pathOnly(at)} after the write; the nonce is new at every probe` } : ev(r.reason), ceiling: "critical", executes: true };
        if (r.verdict === "lead") leads.push(`cmd ${form.trim()}${at ? ` (read at ${pathOnly(at)})` : ""}: ${r.reason}`);
      } catch (e) { leads.push(`command probe failed: ${(e as Error).message}`); }
    }

    // 4b. Code evaluation (above).
    if (want("command", "code")) { const code = await codeEval(); if (code) return code; }

    if (reflected) return reflected;

    // 5. NoSQL injection — operator injection ($ne always-true vs an always-false
    // operator), in the same place the parameter lives: bracket keys in the query
    // or form body (param[$ne]=…, falsy param[$eq]=<fresh nonce>), or an operator
    // object in a JSON body (falsy {$in: []}, which matches nothing). Generic
    // document-store technique; the boolean differential or a new parse error decides.
    if (want("nosql") && gql === null && hasParam && !inPath) {
      const imp = `crenel-${nonce(pname)}`;
      if (where !== "json") {
        const opSend = (op: string) => { const req = injectParam(base, `${d.param as string}[${op}]`, imp, where); return probe({ ...req, as: actor }, resolveExploreUrl(req.url, env.stagingUrl) ?? url0); };
        try {
          // Asked again here: the probes sent since the first baseline may have changed what the route answers.
          const r = nosqlOracle({ baseline: still(await fetchWith(baseVal)), truthy: still(await opSend("$ne")), falsy: still(await opSend("$eq")) });
          if (r.verdict === "proven") return { claimId: claim.id, state: "proven", validator: this.name, reason: `NoSQL injection in ${pname} at ${pathOnly(url0)} (${where} operators ${pname}[$ne] vs ${pname}[$eq]=<fresh nonce>): ${r.reason}`, evidence: ev(r.reason), ceiling: "high" };
          if (r.verdict === "lead") leads.push(`nosql ${where}: ${r.reason}`);
        } catch (e) { leads.push(`nosql ${where} probe failed: ${(e as Error).message}`); }
      } else {
        // Keep the other fields of the model's body; only the parameter becomes an operator object.
        let obj: Record<string, unknown> = {};
        if (typeof d.body === "string") { try { const p = JSON.parse(d.body); if (p && typeof p === "object" && !Array.isArray(p)) obj = p as Record<string, unknown>; } catch { /* fresh */ } }
        const jSend = (v: unknown) => probe({ url: d.url as string, method: base.method, headers: { "content-type": "application/json" }, body: JSON.stringify({ ...obj, [d.param as string]: v }), as: actor }, url0);
        try {
          const r = nosqlOracle({ baseline: still(await jSend(baseVal)), truthy: still(await jSend({ $ne: imp })), falsy: still(await jSend({ $in: [] })) });
          if (r.verdict === "proven") return { claimId: claim.id, state: "proven", validator: this.name, reason: `NoSQL injection in ${pname} at ${pathOnly(url0)} (JSON operators {$ne} vs {$in: []}): ${r.reason}`, evidence: ev(r.reason), ceiling: "high" };
          if (r.verdict === "lead") leads.push(`nosql json: ${r.reason}`);
        } catch (e) { leads.push(`nosql json probe failed: ${(e as Error).message}`); }
      }
    }
    // 6. Time-based blind SQLi (opt-in: detail.timing true). A matched fast/slow pair
    // at the same point; the oracle needs clean separation, so a slow endpoint cannot
    // fool it. Only when the model asks, since it adds seconds of latency per context.
    if (want("sql") && d.timing === true && (hasParam || inPath)) {
      const sleepMs = 1500, samples = 3;
      // Fast uses sleep(0), slow uses sleep(1.5s); same shape, so latency cancels.
      const forms: Array<{ fast: string; slow: string }> = [
        { fast: `${baseVal}' AND SLEEP(0)-- `, slow: `${baseVal}' AND SLEEP(1.5)-- ` },        // MySQL, string
        { fast: `${baseVal} AND pg_sleep(0)`, slow: `${baseVal} AND pg_sleep(1.5)` },             // Postgres, numeric
        { fast: `${baseVal}') AND SLEEP(0)-- `, slow: `${baseVal}') AND SLEEP(1.5)-- ` },        // MySQL, one paren
      ];
      const timeIt = async (value: string): Promise<number> => { const t = Date.now(); try { await fetchWith(value); } catch { /* a timeout still counts as elapsed */ } return Date.now() - t; };
      for (const f of forms) {
        try {
          const fast: number[] = [], slow: number[] = [];
          // Interleave fast/slow so a drift in load hits both equally.
          for (let i = 0; i < samples; i++) { fast.push(await timeIt(f.fast)); slow.push(await timeIt(f.slow)); }
          const r = timingOracle({ fast, slow, sleepMs });
          if (r.verdict === "proven") return { claimId: claim.id, state: "proven", validator: this.name, reason: `Time-based blind SQL injection in ${pname} at ${pathOnly(url0)}: ${r.reason}`, evidence: ev(r.reason), ceiling: "high" };
          if (r.verdict === "lead") leads.push(`timing: ${r.reason}`);
        } catch (e) { leads.push(`timing probe failed: ${(e as Error).message}`); }
      }
    }
    if (breaker.halted()) return no(`not tested to the end: ${breaker.halted()}.${partial}`, ev(leads.slice(0, 2).join(" | ")));
    if (limited) return no(`a rate limiter answered (HTTP ${limited}) while the probes were sent: nothing can be concluded from them. Replay this claim later, once the limit has passed.${partial}`);

    // A route that is not there answers every probe alike, and its error page often prints the URL back.
    if (statuses.size === 1 && statuses.has(404)) return no(`every probe was answered HTTP 404 at ${pathOnly(url0)}, the baseline value included: nothing can be read from it. If the route may be wrong, read the page that links to it and submit the claim with the URL and method its form really uses.${partial}`);
    return no((leads.length ? `not proven; leads: ${leads.slice(0, 3).join("; ")}` : "no injection proven (no differential, reflection or computation)") + only, ev(leads.slice(0, 2).join(" | ")));
  },
};

/** A request the model wrote itself, with one placeholder the validator fills: read from detail.request. Null when
 *  the request has no url or does not carry the placeholder in its url or its body. */
function requestTemplate(raw: unknown, placeholder: string): { url: string; method: string; write: boolean; headers?: Record<string, string>; body?: string; as?: unknown } | null {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
  const t = raw as { url?: unknown; method?: unknown; headers?: unknown; body?: unknown; as?: unknown };
  if (typeof t.url !== "string") return null;
  const body = typeof t.body === "string" ? t.body : t.body && typeof t.body === "object" ? JSON.stringify(t.body) : undefined;
  if (!t.url.includes(placeholder) && !(body ?? "").includes(placeholder)) return null;
  const method = typeof t.method === "string" ? t.method.toUpperCase() : body !== undefined ? "POST" : "GET";
  const headers = t.headers && typeof t.headers === "object" && !Array.isArray(t.headers) ? Object.fromEntries(Object.entries(t.headers as Record<string, unknown>).filter((e): e is [string, string] => typeof e[1] === "string")) : undefined;
  return { url: t.url, method, write: method !== "GET" && method !== "HEAD", headers, body, as: t.as };
}

/* ---------------- explore.ssrf ---------------- */
// Proves SSRF out-of-band: the model points at a candidate parameter (REST or
// GraphQL) that it thinks the server fetches; this validator stands up a listener
// and injects a callback URL with a nonce. A hit proves the server made the
// request. The callback host must be reachable from the target (config/detail).
const exploreSsrfValidator: Validator = {
  class: "explore.ssrf",
  name: "ssrf (out-of-band callback)",
  async validate(claim, env) {
    const d = claim.detail as { url?: unknown; param?: unknown; where?: unknown; method?: unknown; gql?: unknown; as?: unknown; callbackHost?: unknown; request?: unknown; body?: unknown; bodyTemplate?: unknown };
    const no = (reason: string): ClaimVerdict => ({ claimId: claim.id, state: "unproven", validator: this.name, reason });
    const gql = typeof d.gql === "string" && /__INJECT__|__CALLBACK_URL__/.test(d.gql) ? d.gql : null;
    // A request of the model's own making (an XML entity, a serialized object, a webhook body): __CALLBACK_URL__ is
    // where the listener's address goes. What is proven is the same: the server called it.
    const tpl = requestTemplate(d.request, "__CALLBACK_URL__");
    if (d.request !== undefined && !tpl) return no('detail.request needs a url and "__CALLBACK_URL__" (in its url or its body) where the callback address goes');
    if (tpl?.write && !env.scope.allowActiveTesting) return no(`a ${tpl.method} needs allowActiveTesting`);
    const target = tpl ? tpl.url.replace(/__CALLBACK_(URL|HOST|PORT)__/g, "x") : d.url;
    if (typeof target !== "string") return no("need detail.url");
    if (!tpl && !gql && typeof d.param !== "string") return no("need detail.param (REST) or detail.gql with __INJECT__ or __CALLBACK_URL__ (GraphQL)");
    const url0 = resolveExploreUrl(target, env.stagingUrl);
    if (!url0) return no("not an http(s) URL");
    // A request the model wrote whole goes to the declared staging origin only, as for a file read.
    if (tpl && (!env.stagingUrl || new URL(url0).origin !== new URL(env.stagingUrl).origin)) return no("detail.request goes only to the declared stagingUrl's origin");
    const opts = (env.options.explore as { ssrfCallbackHost?: string; ssrfCallbackPort?: number; ssrfCollectorUrl?: string } | undefined) ?? {};
    // The callback host is operator config only: never let a claim point the target
    // at an arbitrary third-party host (that would turn Crenel into an SSRF relay).
    const host = opts.ssrfCallbackHost || "127.0.0.1";
    const actor = parseActor(tpl ? tpl.as : d.as);
    // An API takes the address in a JSON field as often as in the query: the claim says where, as for an injection.
    const where = paramPlace(d.where);
    // A collector (`crenel collector`) listens where the target can reach it, when it cannot reach this machine:
    // the callback goes to ssrfCallbackHost:ssrfCallbackPort and the hits are read back from ssrfCollectorUrl.
    let cb: AnyCallback;
    if (opts.ssrfCollectorUrl) {
      const key = process.env.CRENEL_COLLECTOR_KEY ?? "";
      if (!opts.ssrfCallbackHost || typeof opts.ssrfCallbackPort !== "number") return no("options.explore.ssrfCollectorUrl needs ssrfCallbackHost and ssrfCallbackPort (the collector's address as the target reaches it)");
      if (key.length < MIN_COLLECTOR_KEY) return no(`the collector needs CRENEL_COLLECTOR_KEY (${MIN_COLLECTOR_KEY} characters or more) in the environment`);
      const hitsUrl = opts.ssrfCollectorUrl.replace(/\/$/, "") + COLLECTOR_HITS_PATH;
      if (!env.scope.isHostAllowed(hitsUrl)) return no("the collector's host is not in scope.allowedHosts: nothing was sent");
      try { if ((await safeFetch(hitsUrl, env.scope, { headers: { [COLLECTOR_KEY_HEADER]: key } })).status !== 200) return no("the collector refused the key or is not a Crenel collector: nothing was sent to the target"); }
      catch (e) { return no(`the collector does not answer (${(e as Error).message}): nothing was sent to the target`); }
      cb = remoteCallback(host, opts.ssrfCallbackPort, async () => (await safeFetch(hitsUrl, env.scope, { headers: { [COLLECTOR_KEY_HEADER]: key } })).body);
    } else cb = await startCallback(host, typeof opts.ssrfCallbackPort === "number" ? opts.ssrfCallbackPort : 0);
    try {
      const n = nonce(String(d.param ?? (tpl ? "req" : "gql")));
      // Single URL parameter: inject the whole callback URL (validator composes it).
      // Structured/GraphQL (host/port/path split): the model built the callback from
      // the advertised host:port and left __INJECT__ as the nonce slot, so inject the nonce.
      // A GraphQL template may name the listener's parts: __CALLBACK_URL__ (the whole URL), or __CALLBACK_HOST__ and
      // __CALLBACK_PORT__ for an API that takes them apart; the validator fills them, the claim never chooses a host.
      const authority = host.includes(":") && !host.startsWith("[") ? `[${host}]` : host;
      const fillCb = (t: string) => t.replace(/__CALLBACK_URL__/g, cb.url(n)).replace(/__CALLBACK_HOST__/g, authority).replace(/__CALLBACK_PORT__/g, String(cb.port));
      const filled = gql ? fillCb(gql) : null;
      const payload = gql ? n : cb.url(n);
      const base: ExploreRequest = { url: target, method: tpl ? tpl.method : typeof d.method === "string" ? d.method : (where === "query" ? "GET" : "POST"), as: actor, body: otherFields(d.body ?? d.bodyTemplate, where) };
      const req: ExploreRequest = tpl ? { url: fillCb(tpl.url), method: tpl.method, headers: tpl.headers, body: tpl.body === undefined ? undefined : fillCb(tpl.body), as: actor } : filled ? { ...injectGraphql(target, filled, payload), as: actor } : injectParam(base, d.param as string, payload, where);
      // The server often BLOCKS on the outbound SSRF request, so sendAs may time
      // out or error — the callback can still have fired. Fire-and-forget, then
      // poll the listener regardless of the request's own outcome.
      // Redirects are not followed: an open redirect to the callback would make THIS client call the listener, and
      // a call of ours is not a request of the server's.
      sendAs(req, actor, env, resolveExploreUrl(req.url, env.stagingUrl) ?? url0, undefined, false).catch(() => {});
      // give the server time to make the outbound call (longer than one HTTP timeout)
      let hits: string[] = [];
      try {
        for (let i = 0; i < 60; i++) {
          // A remote collector is asked once a second, the local listener every 250 ms.
          if (!opts.ssrfCollectorUrl || i % 4 === 3) hits = await cb.hits();
          if (hits.includes(n)) break;
          await new Promise((r) => setTimeout(r, 250));
        }
      } catch (e) { return no(`the collector stopped answering while the callback was awaited (${(e as Error).message}): nothing can be concluded`); }
      const r = ssrfOracle({ nonce: n, hits });
      if (r.verdict === "proven" && tpl) return { claimId: claim.id, state: "proven", validator: this.name, reason: `Server-side request caused by ${tpl.method} ${pathOnly(url0)}: the server called the address the request carried; ${r.reason}`, evidence: { request: `${tpl.method} ${pathOnly(url0)} (callback ${payload})${tpl.body === undefined ? "" : `\n${tpl.body.slice(0, 400)}`}`, response: "out-of-band hit received" }, ceiling: "high" };
      if (r.verdict === "proven") return { claimId: claim.id, state: "proven", validator: this.name, reason: `SSRF in ${String(d.param ?? "gql")} at ${pathOnly(url0)}: ${r.reason}`, evidence: { request: `${base.method} ${pathOnly(url0)} (callback ${payload})`, response: "out-of-band hit received" }, ceiling: "high" };
      return no(`${r.reason} (callback host ${host}:${cb.port}; set options.explore.ssrfCallbackHost to an address the target can reach)`);
    } finally {
      await cb.close();
    }
  },
};

/* ---------------- explore.stored-xss ---------------- */
// Stored XSS lives across two requests: one STORES attacker markup, another SERVES
// it. The model gives both; the validator injects a nonce-tagged <svg> into the
// store request, then reads the retrieve request and applies the reflected-XSS
// oracle to that body. Generic (no target signature); proven only if the markup
// comes back UNescaped in the served page.
const exploreStoredXssValidator: Validator = {
  class: "explore.stored-xss",
  name: "stored XSS (store then serve, unescaped markup)",
  async validate(claim, env) {
    const d = claim.detail as { storeUrl?: unknown; storeParam?: unknown; storeWhere?: unknown; storeBody?: unknown; storeGql?: unknown; storeMethod?: unknown; retrieveUrl?: unknown; retrieveGql?: unknown; renderUrl?: unknown; as?: unknown };
    const no = (reason: string): ClaimVerdict => ({ claimId: claim.id, state: "unproven", validator: this.name, reason });
    const storeGql = typeof d.storeGql === "string" && d.storeGql.includes("__INJECT__") ? d.storeGql : null;
    if (typeof d.storeUrl !== "string") return no("need detail.storeUrl");
    if (!storeGql && typeof d.storeParam !== "string") return no("need detail.storeParam (REST) or detail.storeGql with __INJECT__ (GraphQL)");
    if (typeof d.retrieveUrl !== "string") return no("need detail.retrieveUrl (where the stored value is served)");
    const sUrl = resolveExploreUrl(d.storeUrl, env.stagingUrl), rUrl = resolveExploreUrl(d.retrieveUrl, env.stagingUrl);
    if (!sUrl || !rUrl) return no("not http(s) URLs");
    if (!env.scope.allowActiveTesting) return no("stored XSS writes a record: needs allowActiveTesting");
    let actor = parseActor(d.as);
    const where: "query" | "body" | "json" = d.storeWhere === "query" ? "query" : d.storeWhere === "json" ? "json" : "body";
    // The other fields of the form or of the JSON object the store request needs (a form rarely stores one field alone).
    const storeBody = where === "query" ? undefined : typeof d.storeBody === "string" ? d.storeBody : d.storeBody && typeof d.storeBody === "object" && !Array.isArray(d.storeBody)
      ? (where === "json" ? JSON.stringify(d.storeBody) : new URLSearchParams(Object.entries(d.storeBody as Record<string, unknown>).map(([k, v]) => [k, String(v)] as [string, string])).toString()) : undefined;
    const t = nonce(String(d.storeParam ?? "stored"));
    const payload = `<svg/onload=1>${t}`;
    // In query mode the other fields the request needs are query parameters too.
    let storeUrl = d.storeUrl;
    if (where === "query" && d.storeBody !== undefined && d.storeBody !== null) {
      const extra = typeof d.storeBody === "string" ? new URLSearchParams(d.storeBody) : typeof d.storeBody === "object" && !Array.isArray(d.storeBody) ? new URLSearchParams(Object.entries(d.storeBody as Record<string, unknown>).map(([k, v]) => [k, String(v)] as [string, string])) : null;
      const u = extra ? resolveExploreUrl(d.storeUrl, env.stagingUrl) : null;
      if (u && extra) { const full = new URL(u); for (const [k, v] of extra) if (!full.searchParams.has(k)) full.searchParams.set(k, v); storeUrl = full.toString(); }
    }
    // One round: the store, then the read, as one caller.
    const round = async (who: Actor | undefined): Promise<{ sBase: ExploreRequest; storeStatus: number; body: string; ctype: string; csp: string | null } | { failed: string }> => {
      const sBase: ExploreRequest = { url: storeUrl, method: typeof d.storeMethod === "string" ? d.storeMethod : "POST", as: who, body: storeBody };
      const sReq = storeGql ? { ...injectGraphql(d.storeUrl as string, storeGql, payload), as: who } : injectParam(sBase, d.storeParam as string, payload, where);
      let storeStatus: number;
      // The store's own answer, its redirect not followed: where a write is sent next is what tells a form that took it from a login.
      try { storeStatus = (await sendAs(sReq, who, env, resolveExploreUrl(sReq.url, env.stagingUrl) ?? sUrl, undefined, false)).status; } catch (e) { return { failed: `store request failed: ${(e as Error).message}` }; }
      try {
        const rReq: ExploreRequest = typeof d.retrieveGql === "string"
          ? { url: d.retrieveUrl as string, method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ query: d.retrieveGql }), as: who }
          : { url: d.retrieveUrl as string, method: "GET", as: who };
        const res = await sendAs(rReq, who, env, rUrl);
        return { sBase, storeStatus, body: res.body, ctype: res.headers.get("content-type") ?? "", csp: res.headers.get("content-security-policy") };
      } catch (e) { return { failed: `retrieve request failed: ${(e as Error).message}` }; }
    };
    let got = await round(actor);
    if ("failed" in got) return no(got.failed);
    // A claim that names no account, or a visitor, is sent with no session. Where that stored nothing (the marker is nowhere on the
    // page read) and the store was refused or sent elsewhere (401, 403, a redirect: a login), the form is one an
    // account fills: it is sent once more as account A, and the result says so.
    let fellBack = "";
    if ((!actor || actor === "anon") && !got.body.includes(t) && (got.storeStatus === 401 || got.storeStatus === 403 || (got.storeStatus >= 300 && got.storeStatus < 400)) && actorCred(env.options, "a")) {
      fellBack = ` (sent with no session the store was answered HTTP ${got.storeStatus} and stored nothing: sent as account A)`;
      actor = "a"; got = await round(actor);
      if ("failed" in got) return no(got.failed);
    }
    const { sBase, storeStatus, body, ctype, csp } = got;
    let r = xssOracle({ token: t, body, status: 200 });
    // As for reflected XSS: a policy that forbids inline script keeps the stored markup from running.
    if (r.verdict === "proven" && cspForbidsInline(csp)) r = { verdict: "lead", kind: "xss-csp", reason: "the stored markup is served unescaped, but the page's Content-Security-Policy forbids inline script: a browser would not run it" };
    // As for reflected XSS: only an HTML context runs markup. Stored markup served inside JSON is what a page may
    // later render unescaped, which this validator cannot see: a lead.
    if (r.verdict === "proven" && ctype && !/html|xhtml|\bxml\b|xml;/i.test(ctype)) {
      r = { ...r, verdict: "lead", reason: `the stored markup comes back unescaped but served as ${ctype.split(";")[0]} (not an HTML page): whether a page renders it unescaped needs a browser` };
      // The claim names the page that shows the record: store a second value whose script calls alert(nonce)
      // and load that page in a real browser. The dialog firing with our nonce is the proof, as for DOM XSS.
      const render = typeof d.renderUrl === "string" ? resolveExploreUrl(d.renderUrl, env.stagingUrl) : null;
      if (render && env.scope.isHostAllowed(render)) {
        const bo = (env.options.explore as { domXssBrowser?: string; domXssPlaywright?: string } | undefined) ?? {};
        // No browser, no second store: a value that runs is never left behind when nothing can observe it.
        if (!(await browserAvailable({ playwrightPath: bo.domXssPlaywright }))) return no(`${r.reason}; no browser: install playwright (or set CRENEL_PLAYWRIGHT) to prove it in the page ${pathOnly(render)}; the inert probe "${payload}" stays in the record stored via ${pathOnly(sUrl)}: delete it`);
        const t2 = nonce("sx");
        const live = `<img src=x onerror=alert('${t2}')>`;
        const lReq = storeGql ? { ...injectGraphql(d.storeUrl, storeGql, live), as: actor } : injectParam(sBase, d.storeParam as string, live, where);
        try { await sendAs(lReq, actor, env, resolveExploreUrl(lReq.url, env.stagingUrl) ?? sUrl); } catch (e) { return no(`second store request failed: ${(e as Error).message}`); }
        const b = await proveDomXss(render, t2, { executablePath: bo.domXssBrowser, playwrightPath: bo.domXssPlaywright, allowHost: (u) => env.scope.isHostAllowed(u), session: await browserSession(actor, env, render) });
        const stays = `; the probes "${payload}" and "${live}" stay in the records stored via ${pathOnly(sUrl)}: delete them`;
        if (b.available && b.executed) return { claimId: claim.id, state: "proven", validator: this.name, reason: `Stored XSS: markup stored via ${pathOnly(sUrl)} runs in the page ${pathOnly(render)} (${b.reason})${stays}`, evidence: { request: `store ${pathOnly(sUrl)} → render ${pathOnly(render)} (browser-executed)`, response: b.reason }, ceiling: "high" };
        return no(`the stored markup comes back unescaped in ${ctype.split(";")[0]}, and in the page ${pathOnly(render)}: ${b.reason}${stays}`);
      }
    }
    // The probe stays stored: it is inert (onload=1 runs no code), and the result says where to delete it.
    const left = `; the inert probe "${payload}" stays in the record stored via ${pathOnly(sUrl)}: delete it, or point storeUrl at a disposable record`;
    if (r.verdict === "proven") return { claimId: claim.id, state: "proven", validator: this.name, reason: `Stored XSS: markup stored via ${pathOnly(sUrl)} is served unescaped at ${pathOnly(rUrl)}${fellBack}${left}`, evidence: { request: `store ${pathOnly(sUrl)} → serve ${pathOnly(rUrl)}${actor && actor !== "anon" ? `, as ${actor.toUpperCase()}` : ""}`, response: r.reason }, ceiling: "high" };
    // A store the server refused (a 4xx: its own statement; a 5xx may have written before failing) whose marker is
    // nowhere on the page did not test it: saying the marker "is not served unescaped" would read as a tested page.
    if (r.verdict !== "lead" && storeStatus >= 400 && storeStatus < 500 && !body.includes(t)) return no(`the server refused the store request (HTTP ${storeStatus}) and its marker is not at ${pathOnly(rUrl)}: the page was not tested. Check detail.storeUrl, storeMethod and the fields of storeBody against the page's own form`);
    // Sent with no session, answered by a redirect, and the marker nowhere: nothing shows the store was taken.
    if (r.verdict !== "lead" && (!actor || actor === "anon") && storeStatus >= 300 && storeStatus < 400 && !body.includes(t)) return no(`the store request was sent with no session and answered HTTP ${storeStatus}, and its marker is not at ${pathOnly(rUrl)}: the page was not tested. Set detail.as to the account that fills the form`);
    return no((r.verdict === "lead" ? `${r.reason} (stored but check escaping/context)` : "the stored marker is not served unescaped") + fellBack + left);
  },
};

/* ---------------- explore.dom-xss ---------------- */
// Proves DOM XSS by running the page in a real headless browser: the payload
// calls alert(nonce); if that dialog fires, the injected script executed. The
// browser is optional (Playwright imported dynamically) — absent, it stays a lead.
const exploreDomXssValidator: Validator = {
  class: "explore.dom-xss",
  name: "DOM XSS (real browser, script execution)",
  async validate(claim, env) {
    const d = claim.detail as { url?: unknown; param?: unknown; where?: unknown; as?: unknown };
    const no = (reason: string): ClaimVerdict => ({ claimId: claim.id, state: "unproven", validator: this.name, reason });
    // Either a plain {url, param} (payload goes in the query), or a url template
    // with __INJECT__ marking where the payload goes — needed for SPA hash routes
    // (e.g. http://app/#/search?q=__INJECT__) which carry the sink in the fragment.
    const tmpl = typeof d.url === "string" && d.url.includes("__INJECT__");
    if (typeof d.url !== "string") return no("need detail.url");
    if (!tmpl && typeof d.param !== "string") return no("need detail.param, or put __INJECT__ in detail.url (SPA hash/path)");
    const url0 = resolveExploreUrl(tmpl ? d.url.replace(/__INJECT__/g, "x") : d.url, env.stagingUrl);
    if (!url0) return no("not an http(s) URL");
    if (!env.scope.isHostAllowed(url0)) return no("off-scope host");
    const where: "query" | "body" = d.where === "body" ? "body" : "query";
    if (!tmpl && where === "body") return no("DOM XSS proof loads a URL in a browser: use a query parameter or a __INJECT__ url");
    const t = nonce(String(d.param ?? "dom"));
    const actor = parseActor(d.as);
    const dUrl = d.url as string;
    /** The address to load with `payload` where the claim says the value goes, written as `how` says. */
    const withPayload = (payload: string, how: AddressSpelling): string => {
      // A placeholder of letters and digits goes through every builder unchanged; the payload takes its place after.
      const hole = `crenelhole${t.replace(/[^a-z0-9]/gi, "")}`, put = (u: string | null): string => (u ?? url0).split(hole).join(spellInAddress(payload, how));
      if (tmpl) return put(resolveExploreUrl(dUrl.replace(/__INJECT__/g, hole), env.stagingUrl));
      if (dUrl.includes("#")) {
        // SPA hash route: the param lives in the fragment (…/#/search?q=…), not the
        // main query. Inject there so the client router reads it.
        const [head, ...fragParts] = dUrl.split("#");
        const frag = fragParts.join("#");
        const [fpath, fquery = ""] = frag.split("?");
        const fp = new URLSearchParams(fquery);
        fp.set(d.param as string, hole);
        return put(resolveExploreUrl(`${head}#${fpath}?${fp.toString()}`, env.stagingUrl));
      }
      return put(resolveExploreUrl(injectParam({ url: dUrl, method: "GET", as: actor }, d.param as string, hole, where).url, env.stagingUrl));
    };
    const opts = (env.options.explore as { domXssBrowser?: string; domXssPlaywright?: string } | undefined) ?? {};
    // A page behind a session is loaded as the account the claim names, with its cookies for this origin only.
    const session = await browserSession(actor, env, url0);
    const who = session ? ` loaded as account ${actor!.toUpperCase()}` : actor && actor !== "anon" ? ` loaded without a session (account ${actor.toUpperCase()}'s is not a cookie)` : "";
    // One payload per place a sink can write to, in each spelling a script may read back, loaded in one browser;
    // the first whose script runs is the proof.
    // The address as the browser loaded it, fragment included: on a hash route the payload is there, and the proof is replayed from it.
    const loaded = (u: string): string => { try { const x = new URL(u); return x.pathname + x.search + x.hash; } catch { return pathOnly(u); } };
    const tries = [...new Set(domXssPayloads(t).flatMap((payload) => (["component", "typed"] as const).map((how) => withPayload(payload, how))))];
    const r = await proveDomXss(tries, t, { executablePath: opts.domXssBrowser, playwrightPath: opts.domXssPlaywright, allowHost: (u) => env.scope.isHostAllowed(u), session });
    if (!r.available) return no(r.reason);
    if (r.executed) return { claimId: claim.id, state: "proven", validator: this.name, reason: `DOM XSS in ${d.param ?? "url"} at ${tmpl ? dUrl.slice(0, 80) : pathOnly(url0)}${who}: ${r.reason}`, evidence: { request: `GET ${loaded(r.url ?? tries[0]!)} (browser-executed${session ? `, as account ${actor!.toUpperCase()}` : ""})`, response: r.reason }, ceiling: "high" };
    return no(`${r.reason}${who}, with ${domXssPayloads(t).length} payloads (markup, the inside of a select or a textarea, markup without a quote, a javascript: address), each encoded as a component and as typed in the address bar`);
  },
};

/* ---------------- explore.lfi ---------------- */
// Path traversal / LFI: the model points at a parameter it thinks names a file;
// the validator makes it read a well-known system file through standard traversal
// encodings and proves it by that file's own content. Generic, no target signature.
const exploreLfiValidator: Validator = {
  class: "explore.lfi",
  name: "path traversal / LFI (system-file content)",
  async validate(claim, env) {
    const d = claim.detail as { url?: unknown; param?: unknown; where?: unknown; method?: unknown; as?: unknown; request?: unknown; readUrl?: unknown; body?: unknown; bodyTemplate?: unknown };
    const no = (reason: string): ClaimVerdict => ({ claimId: claim.id, state: "unproven", validator: this.name, reason });
    // A request of the model's own making (an XML entity, a serialized object, an include named in a body): __FILE__
    // is where the file's path goes. The validator names a file that cannot exist, then a system file, and reads the
    // answer each time (or detail.readUrl, when another page serves what the request stored).
    if (d.request !== undefined) {
      const tpl = requestTemplate(d.request, "__FILE__");
      if (!tpl) return no('detail.request needs a url and "__FILE__" (in its url or its body) where the file\'s path goes');
      if (tpl.write && !env.scope.allowActiveTesting) return no(`a ${tpl.method} needs allowActiveTesting`);
      const actor = parseActor(tpl.as);
      const origin = env.stagingUrl ? new URL(env.stagingUrl).origin : "";
      const readUrl = typeof d.readUrl === "string" ? resolveExploreUrl(d.readUrl, env.stagingUrl) : undefined;
      if (typeof d.readUrl === "string" && (!readUrl || new URL(readUrl).origin !== origin)) return no("detail.readUrl must be on the declared stagingUrl's origin");
      const send = async (file: string) => {
        const u = resolveExploreUrl(tpl.url.replace(/__FILE__/g, file), env.stagingUrl);
        if (!u || new URL(u).origin !== origin) throw new Error("the request goes only to the declared stagingUrl's origin");
        // Redirects are not followed: the page a redirect leads to is not this request's answer (readUrl names it).
        const r = await sendAs({ url: u, method: tpl.method, headers: tpl.headers, body: tpl.body?.replace(/__FILE__/g, file), as: actor }, actor, env, u, undefined, false);
        return readUrl ? sendAs({ url: readUrl, method: "GET", as: actor }, actor, env, readUrl, undefined, false) : r;
      };
      const all = traversalPayloads();
      const files = [{ file: "/etc/passwd", marker: all[0]!.marker }, { file: "C:/Windows/win.ini", marker: all[all.length - 1]!.marker }];
      const shown = pathOnly(resolveExploreUrl(tpl.url.replace(/__FILE__/g, "…"), env.stagingUrl) ?? tpl.url);
      try {
        // A record the application keeps may already carry a copy (an earlier test): it is read before the control,
        // which must add none, and the request that names the file must add one.
        const before = readUrl ? (await sendAs({ url: readUrl, method: "GET", as: actor }, actor, env, readUrl, undefined, false)).body : "";
        const ctl = await send(`/crenel-${nonce("lfi")}/none`);
        if (files.some((f) => fileCopies(ctl.body, f.marker) > fileCopies(before, f.marker))) return no("a system file's content is already served when the request names a file that cannot exist: it is not this request that brings it");
        for (const f of files) {
          const res = await send(f.file);
          if (lfiOracle({ body: res.body, marker: f.marker, baseline: ctl.body, stored: !!readUrl }).verdict !== "proven") continue;
          const at = f.marker.exec(fileText(res.body))!;
          const left = readUrl ? `; what was read stays in the record ${pathOnly(readUrl)} shows: delete it` : "";
          return { claimId: claim.id, state: "proven", validator: this.name, reason: `Arbitrary file read through ${tpl.method} ${shown}: the request returns the content of ${f.file} when it names it${readUrl ? ` (served at ${pathOnly(readUrl)})` : ""}, and not when it names a file that cannot exist${left}`, evidence: { request: `${tpl.method} ${shown} with __FILE__ = ${f.file}${tpl.body === undefined ? "" : `\n${tpl.body.slice(0, 400)}`}`, response: `HTTP ${res.status}\n${res.body.slice(Math.max(0, at.index - 40), at.index + 160)}`, sha256: sha(res.body), control: `the same request naming a file that cannot exist -> HTTP ${ctl.status}, no file content` }, ceiling: "high" };
        }
        return no(`the request did not return a system file's content${!readUrl && ctl.status >= 300 && ctl.status < 400 ? ` (it answers HTTP ${ctl.status} and redirects are not followed: name the page that shows the result in detail.readUrl)` : ""}`);
      } catch (e) { return no(`request failed: ${(e as Error).message}`); }
    }
    // A file named by a path segment: detail.url carries __INJECT__ where the name goes.
    if (typeof d.url === "string" && d.where === "path") {
      if (!d.url.includes("__INJECT__")) return no('where:"path" needs __INJECT__ in detail.url where the file name goes');
      const actor = parseActor(d.as);
      const at = (seg: string) => resolveExploreUrl(d.url as string, env.stagingUrl)?.replace(/__INJECT__/g, seg);
      const shown = pathOnly(at("…") ?? d.url);
      const leads: string[] = [];
      for (const { payload, marker, what } of pathTraversalPayloads()) {
        try {
          const u = at(payload);
          if (!u) return no("not an http(s) URL");
          const res = await sendAs({ url: u, method: "GET", as: actor }, actor, env, u);
          if (lfiOracle({ body: res.body, marker }).verdict !== "proven") continue;
          // Control: a name that cannot exist, at the same place, must not bring the file's content.
          const c = at(`crenel-${nonce("lfi")}`)!;
          const ctl = await sendAs({ url: c, method: "GET", as: actor }, actor, env, c);
          const r = lfiOracle({ body: res.body, marker, baseline: ctl.body });
          if (r.verdict !== "proven") { leads.push(r.reason); continue; }
          return { claimId: claim.id, state: "proven", validator: this.name, reason: `Path traversal in the path of ${shown}: served ${what}${actor === "anon" ? " without credentials" : ""}`, evidence: { request: `GET ${pathOnly(u)}`, response: `HTTP ${res.status}\n${excerpt(res.body)}`, sha256: sha(res.body), control: `a name that cannot exist -> HTTP ${ctl.status}, no file content` }, ceiling: "high" };
        } catch (e) { leads.push((e as Error).message); }
      }
      return no(leads.length ? `not proven: ${leads.slice(0, 2).join("; ")}` : "no system-file content returned by any traversal payload");
    }
    if (typeof d.url !== "string" || typeof d.param !== "string") return no("need detail.url and detail.param (the file parameter)");
    const url0 = resolveExploreUrl(d.url, env.stagingUrl);
    if (!url0) return no("not an http(s) URL");
    const actor = parseActor(d.as);
    const where = paramPlace(d.where);
    const base: ExploreRequest = { url: d.url, method: typeof d.method === "string" ? d.method : (where === "query" ? "GET" : "POST"), as: actor, body: otherFields(d.body ?? d.bodyTemplate, where) };
    const leads: string[] = [];
    for (const { payload, marker, what } of traversalPayloads()) {
      try {
        const req = injectParam(base, d.param as string, payload, where);
        const res = await sendAs(req, actor, env, resolveExploreUrl(req.url, env.stagingUrl) ?? url0);
        if (lfiOracle({ body: res.body, marker }).verdict !== "proven") continue;
        // Control: the same parameter naming a file that cannot exist must not bring the file's content (a page that
        // prints it whatever the parameter is not a traversal).
        const creq = injectParam(base, d.param as string, `crenel-${nonce("lfi")}`, where);
        const ctl = await sendAs(creq, actor, env, resolveExploreUrl(creq.url, env.stagingUrl) ?? url0);
        const r = lfiOracle({ body: res.body, marker, baseline: ctl.body });
        if (r.verdict !== "proven") { leads.push(r.reason); continue; }
        if (r.verdict === "proven") return { claimId: claim.id, state: "proven", validator: this.name, reason: `Path traversal in ${d.param} at ${pathOnly(url0)}: served ${what}`, evidence: { request: `${base.method} ${pathOnly(url0)} (${d.param}=${payload.slice(0, 40)})`, response: r.reason }, ceiling: "high" };
      } catch (e) { leads.push((e as Error).message); }
    }
    return no(leads.length ? `not proven; some probes failed: ${leads.slice(0, 2).join("; ")}` : "no system-file content returned by any traversal payload");
  },
};

/* ---------------- explore.jwt-none ---------------- */
// Broken JWT verification: the server accepts an unsigned alg:none token. The
// model supplies a real token; the validator re-encodes it unsigned (optionally
// escalating a claim) and proves it by a differential — forged accepted where
// anonymous is denied. No secret, no target signature.
const exploreJwtNoneValidator: Validator = {
  class: "explore.jwt-none",
  name: "JWT alg:none accepted (broken verification)",
  async validate(claim, env) {
    const d = claim.detail as { url?: unknown; token?: unknown; override?: unknown; as?: unknown };
    const no = (reason: string): ClaimVerdict => ({ claimId: claim.id, state: "unproven", validator: this.name, reason });
    if (typeof d.url !== "string") return no("need detail.url");
    const token = typeof d.token === "string" ? d.token : actorToken(env.options, parseActor(d.as) ?? "a");
    if (!token) return no("no JWT available: set detail.as to a configured account (or detail.token)");
    const url = resolveExploreUrl(d.url, env.stagingUrl);
    if (!url) return no("not an http(s) URL");
    if (!env.scope.isHostAllowed(url)) return no("off-scope host");
    const forged = forgeNoneToken(token, d.override && typeof d.override === "object" ? d.override as Record<string, unknown> : undefined);
    if (!forged) return no("the token is not a decodable JWT");
    const read = async (headers: Record<string, string>) => { const r = await safeFetch(url, env.scope, { method: "GET", headers, maxBytes: 512 * 1024 }); return { status: r.status, body: r.body }; };
    const forgedRes = await read({ authorization: `Bearer ${forged}` });
    const anonRes = await read({});
    // Garbage-signature control: the original token with its signature corrupted.
    // If the server accepts that too, it verifies nothing — alg:none is not the bypass.
    const controlRes = await read({ authorization: `Bearer ${corruptSig(token)}` });
    const r = jwtNoneOracle({ forged: forgedRes, anon: anonRes, control: controlRes });
    if (r.verdict === "proven") return { claimId: claim.id, state: "proven", validator: this.name, reason: `JWT verification broken at ${pathOnly(url)}: ${r.reason}`, evidence: { request: `GET ${pathOnly(url)} with a forged alg:none token`, response: r.reason }, ceiling: "critical" };
    return no(r.reason);
  },
};

/* ---------------- explore.mass-assignment ---------------- */
// OWASP API6. The model names an update endpoint, a field the client should not
// control (role, isAdmin, credits, plan, verified…) and a value. This validator
// proves the mechanism with a differential and a control, never a field-name
// signature: read the actor's own object (baseline), update WITHOUT the field
// (control: it must stay the same), update WITH field=value (the re-read must
// show exactly that value). Whether the field is privileged is the model's
// reading; what is proven is that the API accepted and persisted a body field.
// Mutating, on the actor's own object, so it needs active mode. See massassign.test.ts.
const exploreMassAssignValidator: Validator = {
  class: "explore.mass-assignment",
  name: "mass-assignment (body field accepted and persisted)",
  async validate(claim, env) {
    const d = claim.detail as { url?: unknown; field?: unknown; value?: unknown; update?: unknown; readUrl?: unknown; method?: unknown; bodyType?: unknown; as?: unknown; mode?: unknown };
    const no = (reason: string): ClaimVerdict => ({ claimId: claim.id, state: "unproven", validator: this.name, reason });
    if (!env.scope.allowActiveTesting) return no("mass-assignment mutates the object: needs allowActiveTesting");
    if (d.mode === "create") return createAssignment(claim, env, this.name);
    if (typeof d.url !== "string") return no("need detail.url (the update endpoint)");
    if (typeof d.field !== "string" || !d.field) return no("need detail.field (the field the client should not control)");
    if (d.value === undefined) return no("need detail.value (the value to inject)");
    const upUrl = resolveExploreUrl(d.url, env.stagingUrl);
    const readUrl = resolveExploreUrl(typeof d.readUrl === "string" ? d.readUrl : d.url, env.stagingUrl);
    if (!upUrl || !readUrl) return no("not http(s) URLs");
    if (!env.scope.isHostAllowed(upUrl) || !env.scope.isHostAllowed(readUrl)) return no("off-scope host");
    // Writes go to the declared staging origin only, and the read-back to the same origin (the token goes to both).
    const origin = (u: string) => new URL(u).origin;
    if (!env.stagingUrl || origin(upUrl) !== origin(env.stagingUrl)) return no("mass-assignment writes only to the declared stagingUrl's origin");
    if (origin(readUrl) !== origin(upUrl)) return no("detail.readUrl must be on the same origin as the update endpoint");
    const actor = parseActor(d.as);
    if (!actor || actor === "anon") return no("need detail.as: a configured account whose own object is updated");
    if (!actorCred(env.options, actor)) return no(`no session for account ${actor.toUpperCase()}`);
    const method = typeof d.method === "string" ? d.method.toUpperCase() : "PUT";
    if (!["POST", "PUT", "PATCH"].includes(method)) return no(`method ${method}: an update is POST, PUT or PATCH`);
    const bodyType: "json" | "form" = d.bodyType === "form" ? "form" : "json";
    // The update the model gave may already set the field: the control must not, and the field goes back where it was.
    const stripped = withoutField(d.update && typeof d.update === "object" && !Array.isArray(d.update) ? (d.update as Record<string, unknown>) : {}, d.field);
    const base = stripped.base;
    const setAs = bodyType === "json" && !d.field.includes(".") && stripped.path ? stripped.path : d.field;
    const readBack = async () => { const r = await sendAs({ url: readUrl, method: "GET", as: actor }, actor, env, readUrl); return { status: r.status, body: r.body }; };
    const writeThen = async (extra: Record<string, unknown> | null) => {
      const { body, contentType } = buildBody(base, extra, bodyType);
      await sendAs({ url: upUrl, method, headers: { "content-type": contentType }, body, as: actor }, actor, env, upUrl);
    };
    let baseline, control, injectedRead;
    let restore = "";
    try {
      baseline = await readBack();
      // Nothing is written unless the actor can read the object and it is shown to be the actor's own.
      if (!ok2xx(baseline.status)) return no(`cannot read the object as ${actor.toUpperCase()} (HTTP ${baseline.status}): nothing written`);
      const marker = actorMarker(env.options, actor);
      if (marker && !baseline.body.includes(marker)) return no(`the read does not carry ${actor.toUpperCase()}'s marker: not shown to be ${actor.toUpperCase()}'s own object, nothing written`);
      const anon = await sendAs({ url: readUrl, method: "GET" }, "anon", env, readUrl);
      if (ok2xx(anon.status) && anon.body === baseline.body) return no("an anonymous read returns the same object: not shown to be the actor's own, nothing written");
      const v0 = fieldRaw(baseline.body, d.field);
      if (v0 === undefined) return no(`field "${d.field}" is not in the actor's own read: cannot prove persistence, nothing written`);
      await writeThen(null);
      control = await readBack();
      await writeThen({ [setAs]: d.value });
      injectedRead = await readBack();
      // Put the field back as it was (best effort; the result says if it did not stick).
      try {
        await writeThen({ [setAs]: typedLike(v0, d.value) });
        const after = await readBack();
        restore = fieldValue(after.body, d.field) === String(v0) ? `; "${d.field}" restored to ${String(v0)}` : `; WARNING: "${d.field}" could not be restored to ${String(v0)}, reset it by hand`;
      } catch (e) { restore = `; WARNING: restoring "${d.field}" failed (${(e as Error).message}), reset it to ${String(v0)} by hand`; }
    } catch (e) { return no(`request failed: ${(e as Error).message}`); }
    const r = massAssignOracle({ field: d.field, injected: d.value, baseline, control, injectedRead });
    if (r.verdict === "set") return { claimId: claim.id, state: "proven", validator: this.name, reason: `Mass-assignment at ${pathOnly(upUrl)}: ${r.reason} (${privilegeField(String(d.field)) ? `whether "${d.field}" should be client-settable is the model's reading` : `"${d.field}" does not name a right, a role or a balance: a field its owner may write is not a flaw by itself`})${restore}`, evidence: { request: `${method} ${pathOnly(upUrl)} with {"${d.field}": ${JSON.stringify(d.value)}}, verified by GET ${pathOnly(readUrl)} as ${actor.toUpperCase()}`, response: r.reason }, ceiling: privilegeField(String(d.field)) ? "medium" : "low" };
    return no(r.reason + restore);
  },
};

/* Create mode: {mode:"create", url (the create endpoint), update (the body; "__UNIQUE__" in a string becomes a fresh
 * value, e.g. an e-mail), field, value, readUrl (with ":id" for the new object's id), as?}. Two objects are created on
 * the staging origin (control without the field, then with it) and read back as the same actor. They are not deleted:
 * the result says so. */
/** The smallest JSON object in `body` one of whose own string values contains `unique`, serialised; undefined when none. Pure. */
export function recordWith(body: string, unique: string): string | undefined {
  let root: unknown;
  try { root = JSON.parse(body); } catch { return undefined; }
  let best: string | undefined;
  const walk = (v: unknown, depth: number): void => {
    if (!v || typeof v !== "object" || depth > 8) return;
    if (Array.isArray(v)) { for (const x of v) walk(x, depth + 1); return; }
    const o = v as Record<string, unknown>;
    if (Object.values(o).some((x) => typeof x === "string" && x.includes(unique))) { const j = JSON.stringify(o); if (best === undefined || j.length < best.length) best = j; }
    for (const x of Object.values(o)) walk(x, depth + 1);
  };
  walk(root, 0);
  return best;
}

async function createAssignment(claim: Claim, env: ValidatorEnv, name: string): Promise<ClaimVerdict> {
  const d = claim.detail as { url?: unknown; field?: unknown; value?: unknown; update?: unknown; readUrl?: unknown; as?: unknown; bodyType?: unknown; formUrl?: unknown };
  const no = (reason: string): ClaimVerdict => ({ claimId: claim.id, state: "unproven", validator: name, reason });
  if (typeof d.url !== "string" || typeof d.field !== "string" || !d.field || d.value === undefined) return no("create mode needs detail.url, field and value");
  if (typeof d.readUrl !== "string" || !d.readUrl) return no('create mode needs detail.readUrl: with ":id" where the new object\'s id goes, or a listing that returns the created records');
  // Without ":id" the readback is a listing: each created record is found in it by the unique value this
  // validator put in its body, so one run never reads another object. That needs "__UNIQUE__" in the body.
  const listing = !d.readUrl.includes(":id");
  if (listing && !JSON.stringify(d.update ?? {}).includes("__UNIQUE__")) return no('a listing readback needs "__UNIQUE__" in detail.update, so each created record can be found by a value of its own');
  const url = resolveExploreUrl(d.url, env.stagingUrl);
  if (!url || !env.stagingUrl || new URL(url).origin !== new URL(env.stagingUrl).origin) return no("create mode writes only to the declared stagingUrl's origin");
  const actor = parseActor(d.as);
  if (actor && actor !== "anon" && !actorCred(env.options, actor)) return no(`no session for account ${actor.toUpperCase()}`);
  // A body that already sets the field would write it in the control too: it is taken out, the probe puts it back.
  const stripped = withoutField(d.update && typeof d.update === "object" && !Array.isArray(d.update) ? (d.update as Record<string, unknown>) : {}, d.field);
  const base = stripped.base;
  // The field goes back where the body had it (a nested object), or where its dotted name says.
  const setAs = !d.field.includes(".") && stripped.path ? stripped.path : d.field;
  const fresh = (u: string) => JSON.parse(JSON.stringify(base).replace(/__UNIQUE__/g, listing ? () => u : () => nonce("u"))) as Record<string, unknown>;
  // A page application takes a form: the body is sent as one, the field under its own name, and the listing is a page.
  const form = d.bodyType === "form";
  const listUrl = listing ? resolveExploreUrl(d.readUrl, env.stagingUrl) : null;
  if (listing && (!listUrl || new URL(listUrl).origin !== new URL(url).origin)) return no("the listing is read only on the declared stagingUrl's origin");
  const create = async (extra: { value: unknown } | null): Promise<{ status: number; body: string; id: string | undefined; page?: boolean }> => {
    const u = nonce("u");
    const sent = form ? buildBody(fresh(u), extra ? { [d.field as string]: extra.value } : null, "form") : { body: JSON.stringify(extra ? setPath(fresh(u), setAs, extra.value) : fresh(u)), contentType: "application/json" };
    const r = await sendAs({ url, method: "POST", headers: { "content-type": sent.contentType }, body: sent.body, as: actor }, actor, env, url);
    if (listing) {
      if (!ok2xx(r.status)) return { status: r.status, body: r.body, id: undefined };
      const rr = await sendAs({ url: listUrl!, method: "GET", as: actor }, actor, env, listUrl!);
      const rec = ok2xx(rr.status) ? recordWith(rr.body, u) : undefined;
      if (rec) return { status: rr.status, body: rec, id: u };
      // Not JSON: a page that lists the record by its unique value. Its part of the page is cut once both exist.
      if (ok2xx(rr.status) && shows(rr.body, u)) return { status: rr.status, body: rr.body, id: u, page: true };
      return { status: ok2xx(rr.status) ? 404 : rr.status, body: "", id: undefined };
    }
    const id = ok2xx(r.status) ? createdId(r.body) : undefined;
    if (!id) return { status: r.status, body: r.body, id };
    const readUrl = resolveExploreUrl((d.readUrl as string).replace(":id", encodeURIComponent(id)), env.stagingUrl);
    if (!readUrl || new URL(readUrl).origin !== new URL(url).origin) return { status: 0, body: "", id };
    const rr = await sendAs({ url: readUrl, method: "GET", as: actor }, actor, env, readUrl);
    return { status: rr.status, body: rr.body, id };
  };
  // A form may carry the field itself, filled by the server (a hidden input with the account's own value): a create
  // without it is then no request the application expects. The control is sent with the value the form carries.
  let own: string | undefined, asOther: Actor | undefined;
  if (form) {
    try {
      // The page that serves the form: the one the claim names, else the listing (a form under what it lists), else the create's own address.
      const named = typeof d.formUrl === "string" ? resolveExploreUrl(d.formUrl, env.stagingUrl) : null;
      if (typeof d.formUrl === "string" && (!named || new URL(named).origin !== new URL(url).origin)) return no("detail.formUrl is read only on the declared stagingUrl's origin");
      const at = named ?? listUrl ?? url;
      const carried = (body: string) => { const v = fieldRaw(body, d.field as string); return typeof v === "string" && v !== "" ? v : undefined; };
      own = carried((await sendAs({ url: at, method: "GET", as: actor }, actor, env, at)).body);
      if (own === String(d.value)) return no(`the form at ${pathOnly(at)} already carries that value of "${d.field}" for this account: give the value another account's form carries, or one that differs`);
      // The value written may be the one the same form carries for another account: the record is then that account's.
      if (own !== undefined) for (const k of ["a", "b", "c"] as const) {
        if (k === actor || asOther || !actorCred(env.options, k)) continue;
        if (carried((await sendAs({ url: at, method: "GET" }, k, env, at)).body) === String(d.value)) asOther = k;
      }
    } catch { own = undefined; asOther = undefined; }
  }
  let control, injected;
  try { control = await create(own !== undefined ? { value: own } : null); injected = await create({ value: d.value }); } catch (e) { return no(`request failed: ${(e as Error).message}`); }
  if (!control.id || !injected.id) return no(listing ? `a created record was not found in the listing at ${String(d.readUrl)} by its unique value (HTTP ${control.status} / ${injected.status}): nothing to read back` : `the create endpoint did not return a new object's id (HTTP ${control.status}): nothing to read back. If a listing returns the created records, give it as readUrl (without ":id")`);
  const left = `; two objects were created (${control.page || injected.page ? "found by the values" : "ids"} ${control.id} and ${injected.id}) and left in place: delete them`;
  if (control.page || injected.page) {
    // Both records are in the page now: each is the part of it that holds its own unique value and not the other's.
    let page: string, pageStatus: number;
    try { const rr = await sendAs({ url: listUrl!, method: "GET", as: actor }, actor, env, listUrl!); pageStatus = rr.status; page = ok2xx(rr.status) ? rr.body : ""; } catch (e) { return no(`request failed: ${(e as Error).message}`); }
    const recC = htmlRecord(page, control.id, injected.id), recI = htmlRecord(page, injected.id, control.id);
    if (!recC || !recI) return no(`the two created records could not be told apart in the page at ${pathOnly(listUrl!)}: nothing to read back${left}`);
    const s = createShownOracle({ field: d.field, injected: String(d.value), ...(own !== undefined ? { own } : {}), controlRecord: recC, injectedRecord: recI });
    if (s.verdict !== "set") return refute(no(s.reason + left), s.verdict === "denied");
    const A = actor && actor !== "anon" ? `account ${actor.toUpperCase()}` : "a visitor";
    const who = asOther ? `; the form fills "${d.field}" with the account's own value, and the value written is the one it fills for account ${asOther.toUpperCase()}: the record ${A} created reads as ${asOther.toUpperCase()}'s` : "";
    const reading = asOther ? "" : ` (${privilegeField(String(d.field)) ? `whether "${d.field}" should be client-settable is the model's reading` : `"${d.field}" does not name a right, a role or a balance: a field its owner may write is not a flaw by itself`})`;
    return { claimId: claim.id, state: "proven", validator: name, reason: `Mass-assignment on create at ${pathOnly(url)}: ${s.reason}${who}${reading}${left}`, evidence: { request: `POST ${pathOnly(url)} as ${A}, a form with "${d.field}": ${JSON.stringify(d.value)}, read back in the page at ${pathOnly(listUrl!)}`, response: `HTTP ${pageStatus}\n${excerpt(recI)}`, sha256: sha(page), control: `created with ${own !== undefined ? "the form's own value" : "no such field"}: its record ${shows(recC, String(d.value)) ? "shows" : "does not show"} the value written` }, ceiling: asOther || privilegeField(String(d.field)) ? "high" : "low" };
  }
  const r = createAssignOracle({ field: d.field, injected: d.value, controlRead: control, injectedRead: injected });
  if (r.verdict === "set") return { claimId: claim.id, state: "proven", validator: name, reason: `Mass-assignment on create at ${pathOnly(url)}: ${r.reason} (${privilegeField(String(d.field)) ? `whether "${d.field}" should be client-settable is the model's reading` : `"${d.field}" does not name a right, a role or a balance: a field its owner may write is not a flaw by itself`})${left}`, evidence: { request: `POST ${pathOnly(url)} with {"${d.field}": ${JSON.stringify(d.value)}}, read back at ${String(d.readUrl).replace(":id", injected.id)}`, response: `HTTP ${injected.status}\n${excerpt(injected.body)}`, sha256: sha(injected.body), control: `created without the field: id ${control.id}, read back HTTP ${control.status}` }, ceiling: privilegeField(String(d.field)) ? "high" : "low" };
  return refute(no(r.reason + left), r.verdict === "denied");
}

/* ---------------- explore.account-takeover ---------------- */
// One account sets another account's password. The victim is a declared account with a login flow, so the proof
// is the victim's own login (takeover.ts): it accepts a value only this validator knows after the attacker's
// write, and refuses the old password. The password is restored afterwards (with the victim's new session, then
// with the attacker's write if that fails), and the result says whether the old password logs in again.
// Staging origin only; active mode. No password value appears in the claim, the verdict or the evidence.
const exploreTakeoverValidator: Validator = {
  class: "explore.account-takeover",
  name: "account takeover (another account's password set, proven by the victim's login)",
  async validate(claim, env) {
    const d = claim.detail as { url?: unknown; method?: unknown; body?: unknown; bodyType?: unknown; idFrom?: unknown; attacker?: unknown; victim?: unknown };
    const no = (reason: string, evidence?: Evidence): ClaimVerdict => ({ claimId: claim.id, state: "unproven", validator: this.name, reason, evidence });
    const bodyTpl = typeof d.body === "string" ? d.body : d.body && typeof d.body === "object" ? JSON.stringify(d.body) : "";
    // The victim is named where the application reads it: in the path or the query (":victim"), or in the body, by its
    // login name ("__VICTIM__") or by its id ("__VICTIM_ID__", read by the victim itself from its own page: idFrom).
    const byId = bodyTpl.includes("__VICTIM_ID__") || (typeof d.url === "string" && d.url.includes(":victimId"));
    if (typeof d.url !== "string" || !(d.url.includes(":victim") || bodyTpl.includes("__VICTIM__") || byId)) return no('need the victim named: ":victim" in detail.url (":victimId" for its id, with detail.idFrom: an id written in the URL itself is not taken), or "__VICTIM__" (its login name) or "__VICTIM_ID__" (its id, with detail.idFrom) in detail.body');
    if (!bodyTpl.includes("__PASSWORD__")) return no('need detail.body with "__PASSWORD__" where the new password goes');
    const idFrom = d.idFrom && typeof d.idFrom === "object" ? (d.idFrom as { url?: unknown; field?: unknown }) : undefined;
    const inRoute = typeof d.url === "string" && d.url.includes(":victimId");
    if (byId && !(typeof idFrom?.url === "string" && (typeof idFrom.field === "string" || inRoute))) return no('need detail.idFrom {url, field}: the page or the answer where the victim reads its own id, and the name of the field (with ":victimId" in detail.url, a page of the victim\'s that carries this route is enough: {url})');
    const form = d.bodyType === "form";
    const method = typeof d.method === "string" ? d.method.toUpperCase() : "PUT";
    if (!["PUT", "PATCH", "POST"].includes(method)) return no("the write must be PUT, PATCH or POST");
    const attacker = parseActor(d.attacker) ?? "a", victim = parseActor(d.victim) ?? "b";
    if (attacker === victim || victim === "anon") return no("attacker and victim must be two accounts, and the victim a declared one");
    if (!env.scope.allowActiveTesting) return no("this proof changes a password: allowActiveTesting is off");
    const spec = (((env.options["authz-matrix"] ?? {}) as AuthzOptions).accounts?.[victim] as { login?: LoginSpec } | undefined)?.login;
    const old = declaredPassword(env.options, victim);
    const name = spec ? (spec.usernameEnv ? process.env[spec.usernameEnv] : spec.username) : undefined;
    if (!spec || !old || !name) return no(`account ${victim.toUpperCase()} needs a declared login flow (username and passwordEnv): its own login is the proof, and its password is restored from it`);
    if (attacker !== "anon" && !actorCred(env.options, attacker)) return no(`no session for account ${attacker.toUpperCase()}`);
    // The victim's id is the one the victim reads on its own page: nothing the model says about it is taken.
    let id = "";
    if (byId) {
      const src = resolveExploreUrl(idFrom!.url as string, env.stagingUrl);
      if (!src || !env.stagingUrl || new URL(src).origin !== new URL(env.stagingUrl).origin) return no("detail.idFrom.url must be on the declared stagingUrl's origin");
      const page = await sendAs({ url: src, method: "GET" }, victim, env, src);
      let v = ok2xx(page.status) && typeof idFrom!.field === "string" ? fieldRaw(page.body, idFrom!.field) : undefined;
      // No such field, or none named: the id the victim's own page puts in this very route (a link, a form's action).
      if ((v === undefined || v === null || String(v) === "") && ok2xx(page.status) && inRoute) v = routeId(page.body, resolveExploreUrl(d.url as string, env.stagingUrl) ?? (d.url as string), src);
      if (v === undefined || v === null || String(v) === "") return no(`account ${victim.toUpperCase()} does not read ${typeof idFrom!.field === "string" ? `"${idFrom!.field.slice(0, 60)}"` : "this route with one id"} at ${pathOnly(src)} (HTTP ${page.status}): its id is not known`);
      id = String(v);
    }
    const who = { name, id }, nobody = { name: `crenel-nonexistent-${randomBytes(6).toString("hex")}`, id: /^\d+$/.test(id) ? String(900000000 + randomBytes(3).readUIntBE(0, 3)) : `crenel-nonexistent-${randomBytes(6).toString("hex")}` };
    type Target = typeof who;
    const at = (t: Target) => resolveExploreUrl((d.url as string).replace(/:victimId/g, encodeURIComponent(t.id)).replace(/:victim/g, encodeURIComponent(t.name)), env.stagingUrl);
    const url = at(who), ctl = at(nobody);
    if (!url || !ctl || !env.stagingUrl || new URL(url).origin !== new URL(env.stagingUrl).origin) return no("the write goes only to the declared stagingUrl's origin");
    const fresh = `Cr-${randomBytes(12).toString("base64url")}`;
    const fill = (t: string, pw: string, to: Target, esc: (x: string) => string) => t.replace(/__PASSWORD__/g, () => esc(pw)).replace(/__VICTIM_ID__/g, () => esc(to.id)).replace(/__VICTIM__/g, () => esc(to.name));
    const body = (pw: string, to: Target = who) => form && d.body && typeof d.body === "object" && !Array.isArray(d.body)
      ? new URLSearchParams(Object.entries(d.body as Record<string, unknown>).map(([k, v]) => [k, fill(String(v ?? ""), pw, to, (x) => x)] as [string, string])).toString()
      : fill(bodyTpl, pw, to, form ? encodeURIComponent : (x) => JSON.stringify(x).slice(1, -1));
    const contentType = form ? "application/x-www-form-urlencoded" : "application/json";
    // A login that answers below 500 without a session REFUSED the password. A 5xx, a network or a scope
    // failure says nothing about the password: it is an error of the proof, never a refusal.
    // A login that sets a cookie whatever the password: a session is then the answer the victim's own password gets
    // (status and redirect target, else the words of the page), when a random password gets another one.
    const lctx = { stagingUrl: env.stagingUrl, scope: env.scope } as unknown as CheckContext;
    let accepted: ReturnType<typeof acceptedLogin> = null;
    try {
      const random = () => loginAttempt(lctx, spec, name, `Cr-${randomBytes(12).toString("base64url")}`);
      const w = await random();
      if (w.status < 500 && cookieOnly(w)) {
        const r = await loginAttempt(lctx, spec, name, old), page = loginShape(r) === loginShape(w);
        accepted = acceptedLogin(page ? [r, await loginAttempt(lctx, spec, name, old)] : [r], page ? [w, await random()] : [w], [name]);
      }
    } catch { /* the plain login below reports it */ }
    const tryLogin = async (pw: string) => {
      if (accepted) { const a = await loginAttempt(lctx, spec, name, pw); if (a.status >= 500) throw new Error(`the login answered ${a.status}`); return a.session && accepted.accepted(a) ? a.session : null; }
      try { return await login({ stagingUrl: env.stagingUrl, scope: env.scope } as unknown as CheckContext, spec, { ...process.env, [spec.passwordEnv]: pw }); }
      catch (e) { const m = /answered (\d+) with no token/.exec((e as Error).message); if (m && Number(m[1]) < 500) return null; throw e; }
    };
    const write = (to: string, pw: string, as: Actor, target: Target = who) => sendAs({ url: to, method, headers: { "content-type": contentType }, body: body(pw, target), as }, as, env, to);
    const oldWorkedBefore = !!(await tryLogin(old)), newWorkedBefore = !!(await tryLogin(fresh));
    // The login just sent with the victim's own password opened a new session for it: the one held is dropped,
    // whatever follows (a refusal here, a control that fails).
    forgetSession(spec);
    if (!oldWorkedBefore || newWorkedBefore) return no(takeoverOracle({ oldWorkedBefore, newWorkedBefore, controlStatus: 0, writeStatus: 0, newWorksAfter: false, oldWorksAfter: true }).reason);
    const control = await write(ctl, fresh, attacker, nobody);
    // From here the password may have changed: whatever fails, the restore below runs and is reported.
    let res: SafeResponse | undefined, session: Awaited<ReturnType<typeof tryLogin>> = null, oldWorksAfter = true, failure = "", newWorksAfterControl: boolean | undefined;
    try {
      // A site that answers 200 to every form (the error is in the page) says nothing by its status: the control is
      // then the victim's login itself, which must still refuse the probe value after the write that names nobody.
      if (ok2xx(control.status)) { session = await tryLogin(fresh); newWorksAfterControl = !!session; }
      if (!ok2xx(control.status) || newWorksAfterControl === false) {
        res = await write(url, fresh, attacker);
        session = await tryLogin(fresh);
        oldWorksAfter = !!(await tryLogin(old));
      }
    } catch (e) { failure = (e as Error).message; }
    if (newWorksAfterControl) {
      // The control changed the password: put it back, then drop the victim's held session as on every other path
      // (after the restore: a login taken while the password is still the probe's would be held for nothing).
      const note = await (async () => { try { await write(url, old, attacker); return (await tryLogin(old)) ? `${victim.toUpperCase()}'s declared password logs in again; a write that sets a password whoever it names may have changed other accounts: check them by hand` : `${victim.toUpperCase()}'s declared password does NOT log in any more: reset it by hand`; } catch { return `${victim.toUpperCase()}'s declared password may not log in any more: check it by hand`; } })();
      forgetSession(spec);
      return no(`${takeoverOracle({ oldWorkedBefore, newWorkedBefore, controlStatus: control.status, newWorksAfterControl, writeStatus: 0, newWorksAfter: false, oldWorksAfter: true }).reason}; ${note}`);
    }
    // Put the password back: as the victim (its new session), else by the same write the attacker used.
    let restored = false;
    try {
      if (session) await safeFetch(url, env.scope, { method, headers: { "content-type": contentType, ...(session.token ? { authorization: `Bearer ${session.token}` } : {}), ...(session.cookie ? { cookie: session.cookie } : {}) }, body: body(old) });
      if (!(await tryLogin(old))) { await write(url, old, attacker); restored = !!(await tryLogin(old)); } else restored = true;
    } catch { restored = false; }
    // The victim's held session may have been revoked by the change: the next probe logs in again.
    forgetSession(spec);
    // A change the proof could not undo (a one-time code, a write that works once) leaves the declared password
    // useless, and every later proof of the run would lose this account. The proof knows the value it set: the
    // session that value opens is held until it expires (it cannot be renewed, the declared login being dead).
    // An account that also declares a token keeps sending that token, which comes first: nothing is held for it.
    let kept = false;
    const declaresToken = !!(((env.options["authz-matrix"] ?? {}) as AuthzOptions).accounts?.[victim] as { token?: string } | undefined)?.token;
    if (!restored && !declaresToken) { try { kept = holdSession(spec, await tryLogin(fresh), env.stagingUrl); } catch { /* the account is lost for this run */ } }
    const restoreNote = restored ? `; ${victim.toUpperCase()}'s declared password logs in` : `; ${victim.toUpperCase()}'s declared password does NOT log in any more: reset it by hand${kept ? " (the session the proof's value opens is kept until it expires)" : ""}`;
    if (failure || !res) return no(`the proof could not finish (${failure || "no answer to the write"})${restoreNote}`);
    const r = takeoverOracle({ oldWorkedBefore, newWorkedBefore, controlStatus: control.status, newWorksAfterControl, writeStatus: res.status, newWorksAfter: !!session, oldWorksAfter });
    const by = attacker === "anon" ? "no token at all" : `account ${attacker.toUpperCase()}`;
    // The write may have changed the password even when the takeover is not shown: the restore is always reported.
    const tail = session && restored ? `; ${victim.toUpperCase()}'s password was restored and logs in again` : restoreNote;
    const evidence: Evidence = { request: `${reqLine(method, url, attacker, env)} with a new password (value withheld)`, response: `HTTP ${res.status}; the victim's login then accepts the new value: ${session ? "yes" : "no"}; the old one: ${oldWorksAfter ? "yes" : "no"}`, control: `${method} ${ctl} -> HTTP ${control.status}` };
    if (r.verdict !== "proven") return no(r.reason + tail, evidence);
    return { claimId: claim.id, state: "proven", validator: this.name, reason: `${by} sets account ${victim.toUpperCase()}'s password at ${pathOnly(url)}: ${r.reason}${tail}`, evidence, ceiling: "critical" };
  },
};

/* ---------------- explore.cross-actor-write ---------------- */
// A deletes or changes B's object. The object is created by B in the proof (so it
// is B's by construction), read by B, written anonymously (control), written by A,
// and read by B after each write; crossWriteOracle decides (xwrite.ts). Everything
// stays on the staging origin; active mode. A changed object that remains is
// deleted by B afterwards (best effort, said in the result). See xwrite.test.ts.
// The same proof on an object that already exists and that no request creates: a
// profile, the settings of an account, a singleton. The owner reads it (readUrl),
// the attacker sends the write that names it (objectUrl and body), the owner reads
// again. The value written is the validator's own unless the model gave one that
// the object does not already hold, and the owner puts the old value back.
/**
 * The cookies a cross-account write sets itself to name the owner's object, or why they are refused, or undefined
 * when the claim gives none. Such a cookie may carry only what the attacker can know of the owner: one of the owner's
 * declared or derived identities (its id, the name it logs in with), or a number of ten digits at most that is not
 * what the owner's own session holds under that name. Anything else could be a credential of the owner the model
 * read as the owner, and a write sent with it would be the owner's own. The cookie takes the place of its namesake
 * in the attacker's jar (an application often sets the user's number next to the session at login); the control
 * sent with no session carries it too, so a cookie that is the whole session shows as a write with no credentials.
 * Four at most. Pure but for the session it reads.
 */
export function targetCookies(given: unknown, env: Pick<ValidatorEnv, "options" | "stagingUrl">, owner: Actor, url: string): Record<string, string> | string | undefined {
  if (given === undefined || given === null) return undefined;
  if (typeof given !== "object" || Array.isArray(given)) return "detail.cookies is an object of cookie names and values";
  const entries = Object.entries(given as Record<string, unknown>);
  if (!entries.length) return undefined;
  if (entries.length > 4) return "detail.cookies: four cookies at most";
  const O = owner.toUpperCase();
  const acc = owner === "anon" ? undefined : ((env.options["authz-matrix"] ?? {}) as AuthzOptions).accounts?.[owner];
  const held = (sessionCookie(acc, Date.now(), url, env.stagingUrl) ?? "").split(/;\s*/).filter(Boolean);
  const ospec = (acc as { login?: LoginSpec } | undefined)?.login;
  const known = new Set([...actorIds(env.options, owner), ...(ospec ? [ospec.usernameEnv ? process.env[ospec.usernameEnv] : ospec.username] : [])].filter((x): x is string => typeof x === "string" && x.length > 0));
  const out: Record<string, string> = {};
  for (const [k, v] of entries) {
    if (!/^[\w.!#$%&'*+^`|~-]{1,64}$/.test(k)) return `detail.cookies: "${k.slice(0, 40)}" is not a cookie name`;
    if (typeof v !== "string" && typeof v !== "number") return `detail.cookies.${k}: a text or a number`;
    const value = String(v);
    if (/[;\s,"\\]/.test(value) || value.length > 256) return `detail.cookies.${k}: the value cannot be written in a Cookie header`;
    if (!known.has(value)) {
      const why = `A cookie the attacker could not know would be a credential of ${O}, and the write would be ${O}'s own. Declare accounts.${owner}.id if the value is its id`;
      if (!/^\d{1,10}$/.test(value)) return `detail.cookies.${k}: the value is neither an identity of account ${O} this run knows (its id, the name it logs in with) nor a short number. ${why}`;
      if (held.includes(`${k}=${value}`)) return `detail.cookies.${k}: the value is what ${O}'s own session holds under that name, and this run does not know it as an identity of ${O}. ${why}`;
    }
    out[k] = value;
  }
  return out;
}

async function existingObjectWrite(claim: Claim, env: ValidatorEnv, name: string): Promise<ClaimVerdict> {
  const d = claim.detail as { readUrl?: unknown; objectUrl?: unknown; method?: unknown; body?: unknown; bodyType?: unknown; field?: unknown; value?: unknown; owner?: unknown; attacker?: unknown; cookies?: unknown };
  const no = (reason: string, evidence?: Evidence): ClaimVerdict => ({ claimId: claim.id, state: "unproven", validator: name, reason, evidence });
  if (typeof d.readUrl !== "string" || typeof d.objectUrl !== "string") return no("need detail.readUrl (the owner's read of its object) and detail.objectUrl (where the write goes)");
  if (typeof d.field !== "string" || !d.field) return no("need detail.field: the field of the owner's object the write sets");
  const method = typeof d.method === "string" ? d.method.toUpperCase() : "PUT";
  if (method !== "PUT" && method !== "PATCH" && method !== "POST") return no(`method ${method}: PUT, PATCH or POST (an object that already exists is never deleted)`);
  const owner = parseActor(d.owner) ?? "b", attacker = parseActor(d.attacker) ?? "a";
  if (owner === "anon" || attacker === "anon" || owner === attacker) return no("owner and attacker must be two configured accounts");
  const ownerTok = actorCred(env.options, owner), attTok = actorCred(env.options, attacker);
  if (!ownerTok || !attTok) return no(`tokens for accounts ${owner.toUpperCase()} and ${attacker.toUpperCase()} are needed`);
  const same = sameIdentity(attTok, ownerTok);
  if (same) return no(`accounts ${attacker.toUpperCase()} and ${owner.toUpperCase()} ${same}: not two tenants`);
  const readUrl = resolveExploreUrl(d.readUrl, env.stagingUrl), objUrl = resolveExploreUrl(d.objectUrl, env.stagingUrl);
  if (!readUrl || !objUrl || !env.stagingUrl || new URL(objUrl).origin !== new URL(env.stagingUrl).origin || new URL(readUrl).origin !== new URL(objUrl).origin) return no("the read and the write go only to the declared stagingUrl's origin");
  const bodyType: "json" | "form" = d.bodyType === "form" ? "form" : "json";
  const base = d.body && typeof d.body === "object" && !Array.isArray(d.body) ? (d.body as Record<string, unknown>) : {};
  const field = d.field;
  // The write may name the owner's object by a cookie the client sets itself (a user number next to the session)
  // rather than by its body. Such a cookie goes with the attacker's write and with the control sent with no session,
  // never with the owner's own writes. It must be no credential: see targetCookies. The owner's session is taken
  // first, so that what it holds is known when the cookies are judged.
  if (d.cookies !== undefined) { try { await ensureSessions(((env.options["authz-matrix"] ?? {}) as AuthzOptions).accounts as Record<string, { token?: string }> | undefined, env.scope, env.stagingUrl); } catch { /* judged on what is held */ } }
  const named = targetCookies(d.cookies, env, owner, objUrl);
  if (typeof named === "string") return no(named);
  const read = async () => { const r = await sendAs({ url: readUrl, method: "GET" }, owner, env, readUrl); return { status: r.status, body: r.body }; };
  const write = async (who: Actor, v: unknown) => { const { body, contentType } = buildBody(base, { [field]: v }, bodyType); const r = await sendAs({ url: objUrl, method, headers: { "content-type": contentType }, body, ...(named && who !== owner ? { cookies: named } : {}) }, who, env, objUrl); return { status: r.status, body: r.body }; };
  try {
    const before = await read();
    const v0 = ok2xx(before.status) ? fieldRaw(before.body, field) : undefined;
    if (v0 === undefined || v0 === null) return no(`"${field}" is not in the owner's read of ${pathOnly(readUrl)} (HTTP ${before.status}): cannot see a change`);
    // An empty control named like a credential: the write would change what the owner logs in with, unseen, and with
    // nothing to put back. The takeover proof changes a password, proves it by the login, and restores it.
    if (v0 === "" && /pass|pwd|secret|token|api[-_]?key|credential/i.test(field)) return no(`"${field}" is a credential the owner's read does not show: this proof would change it without seeing it or putting it back (a password change is account-takeover's)`);
    // The validator's own value, unless the model gave one the object does not hold yet (a field with a format).
    const given = d.value !== undefined && d.value !== v0 && !(typeof d.value === "string" && before.body.includes(d.value));
    if (typeof v0 !== "string" && !given) return no(`"${field}" is not text: give detail.value, a value that differs from the current one`);
    const value = given ? d.value : nonce("w");
    await write("anon", value);
    const afterAnon = await read();
    const att = await write(attacker, value);
    let after = await read();
    // The owner's read lost the field right after the attacker's write, and not after the anonymous one: its session
    // ended with that write. An application ends the session of an account whose login name changed: the account
    // then logs in under the value written, with its own declared password, and its read is taken under that session.
    const ospec = (((env.options["authz-matrix"] ?? {}) as AuthzOptions).accounts?.[owner] as { login?: LoginSpec } | undefined)?.login;
    const opw = declaredPassword(env.options, owner), oname = ospec ? (ospec.usernameEnv ? process.env[ospec.usernameEnv] : ospec.username) : undefined;
    const lctx = { stagingUrl: env.stagingUrl, scope: env.scope } as unknown as CheckContext;
    const under = async (login: string) => { const a = await ownLogin(lctx, ospec!, login, opw!); return !!a.session && holdSession(ospec, a.session, env.stagingUrl); };
    let renamed = false;
    if (typeof value === "string" && fieldRaw(after.body, field) === undefined && fieldRaw(afterAnon.body, field) !== undefined && ospec?.url && opw && oname && before.body.includes(oname)) {
      try {
        if (await under(value)) { const r = await read(); if (fieldRaw(r.body, field) !== undefined && shows(r.body, value)) { after = r; renamed = true; } else forgetSession(ospec); }
      } catch { forgetSession(ospec); }
    }
    const v0v = crossWriteOracle({ method: method as "PUT" | "PATCH" | "POST", field, value, before, afterAnon, attacker: att, after });
    const v = renamed && v0v.verdict === "written" ? { ...v0v, reason: `${v0v.reason}; the owner's session ended with the attacker's write and its account then logged in under the value written, with its own password: the write changed the name it logs in with` } : v0v;
    // Read as the declared login reads: the session held under the value written is dropped first.
    const reread = async () => { if (renamed) forgetSession(ospec); return read(); };
    let left = "";
    const warn = `; WARNING: "${field}" of ${owner.toUpperCase()}'s object could not be put back`;
    if (fieldRaw(after.body, field) !== v0) {
      try { await write(owner, typedLike(v0, value)); left = fieldRaw((await reread()).body, field) === v0 ? `; the owner put "${field}" back` : warn; } catch { left = warn; }
    } else if (typeof value === "string" && shows(after.body, value) && !shows(before.body, value)) {
      // The value shows in the page and not in the control: what stood at that place before is written back, by the
      // owner, else through the write that changed it; and it is read again where it stood.
      const old = stoodAt(before.body, after.body, value);
      const back = async (who: Actor) => { await write(who, old); const r = await reread(); return ok2xx(r.status) && fieldRaw(r.body, field) !== undefined && !shows(r.body, value) && (old === "" || shows(r.body, old as string)); };
      try { left = old === undefined ? `${warn} (what the owner's read showed before could not be told from it)` : (await back(owner)) ? "; the owner put back what its read showed before" : (await back(attacker)) ? "; what the owner's read showed before was put back through the same write" : warn; } catch { left = warn; }
    }
    // Not put back, and the declared login is dead: the session the value opens is kept, as long as it lasts.
    if (renamed && left.includes("WARNING")) { try { if (await under(value as string)) left += " (the owner now logs in under the value written; that session is kept until it expires)"; } catch { /* the account is lost for this run */ } }
    const sent = buildBody(base, { [field]: value }, bodyType).body;
    const evidence: Evidence = { request: `${method} ${pathOnly(objUrl)} as ${attacker.toUpperCase()}${named ? `\ncookie set by the client: ${Object.entries(named).map(([k, v]) => `${k}=${v}`).join("; ")}` : ""}\n${sent.slice(0, 300)}`, response: `HTTP ${att.status}\n${excerpt(att.body)}`, sha256: sha(att.body), control: `${owner.toUpperCase()} read ${pathOnly(readUrl)} before: HTTP ${before.status}; after the same write with no credentials: HTTP ${afterAnon.status}; after the attacker's: HTTP ${after.status}` };
    if (v.verdict === "written") return { claimId: claim.id, state: "proven", validator: name, reason: `Account ${attacker.toUpperCase()} changes ${owner.toUpperCase()}'s existing object (${owner.toUpperCase()} reads it at ${pathOnly(readUrl)}) through ${method} ${pathOnly(objUrl)}: ${v.reason}${left}`, evidence, ceiling: "high" };
    if (v.verdict === "anon-written") return { claimId: claim.id, state: "proven", validator: name, reason: `No credentials at all change ${owner.toUpperCase()}'s existing object through ${method} ${pathOnly(objUrl)}: ${v.reason}${left}`, evidence, ceiling: "critical" };
    return refute(no(v.reason + left, evidence), v.verdict === "denied" && DENY.has(att.status) && ok2xx(after.status));
  } catch (e) { return no(`request failed: ${(e as Error).message}`); }
}

const exploreCrossWriteValidator: Validator = {
  class: "explore.cross-actor-write",
  name: "cross-account write (owner creates, attacker deletes or changes, owner re-reads)",
  async validate(claim, env) {
    const d = claim.detail as { createUrl?: unknown; createBody?: unknown; objectUrl?: unknown; method?: unknown; body?: unknown; field?: unknown; value?: unknown; owner?: unknown; attacker?: unknown };
    const no = (reason: string, evidence?: Evidence): ClaimVerdict => ({ claimId: claim.id, state: "unproven", validator: this.name, reason, evidence });
    if (!env.scope.allowActiveTesting) return no("a cross-account write changes data: needs allowActiveTesting");
    if (d.createUrl === undefined && typeof (d as { readUrl?: unknown }).readUrl === "string") return existingObjectWrite(claim, env, this.name);
    if (typeof d.createUrl !== "string" || typeof d.objectUrl !== "string" || !d.objectUrl.includes(":id")) return no('need detail.createUrl (where the owner creates the object) and detail.objectUrl with ":id"');
    const method = typeof d.method === "string" ? d.method.toUpperCase() : "DELETE";
    if (method !== "DELETE" && method !== "PUT" && method !== "PATCH" && method !== "POST") return no(`method ${method}: DELETE, PUT, PATCH or POST`);
    // Some APIs create with PUT and update with POST: the claim says so, the proof is the same.
    const createMethod = typeof (d as { createMethod?: unknown }).createMethod === "string" && (d as { createMethod: string }).createMethod.toUpperCase() === "PUT" ? "PUT" : "POST";
    const cm = (d as { createMethod?: unknown }).createMethod;
    if (cm !== undefined && (typeof cm !== "string" || !/^(post|put)$/i.test(cm))) return no("detail.createMethod: POST or PUT");
    const owner = parseActor(d.owner) ?? "b", attacker = parseActor(d.attacker) ?? "a";
    if (owner === "anon" || attacker === "anon" || owner === attacker) return no("owner and attacker must be two configured accounts");
    const ownerTok = actorCred(env.options, owner), attTok = actorCred(env.options, attacker);
    if (!ownerTok || !attTok) return no(`tokens for accounts ${owner.toUpperCase()} and ${attacker.toUpperCase()} are needed`);
    const same = sameIdentity(attTok, ownerTok);
    if (same) return no(`accounts ${attacker.toUpperCase()} and ${owner.toUpperCase()} ${same}: not two tenants`);
    const createUrl = resolveExploreUrl(d.createUrl, env.stagingUrl);
    if (!createUrl || !env.stagingUrl || new URL(createUrl).origin !== new URL(env.stagingUrl).origin) return no("writes go only to the declared stagingUrl's origin");
    const obj = d.createBody && typeof d.createBody === "object" && !Array.isArray(d.createBody) ? d.createBody : {};
    const unique = JSON.stringify(obj).includes("__UNIQUE__") ? nonce("u") : undefined;
    const body = JSON.stringify(obj).replace(/__UNIQUE__/g, () => unique ?? "");
    const field = typeof d.field === "string" ? d.field : undefined;
    // A field named with no value: the write sets a fresh one (JSON drops an undefined value, and nothing would change).
    if (field && d.value === undefined) (d as { value?: unknown }).value = nonce("w");
    const writeBody = method === "DELETE" ? undefined : JSON.stringify({ ...(d.body && typeof d.body === "object" && !Array.isArray(d.body) ? d.body : {}), ...(field ? { [field]: d.value } : {}) });
    const json = { "content-type": "application/json" };
    let objUrl = "";
    try {
      const created = await sendAs({ url: createUrl, method: createMethod, headers: json, body }, owner, env, createUrl);
      // An object addressed by something other than an id (a slug, a name): detail.idField names it in the create answer.
      const named = typeof (d as { idField?: unknown }).idField === "string" ? fieldRaw(created.body, (d as { idField: string }).idField) : undefined;
      const id = !ok2xx(created.status) ? undefined : named !== undefined && named !== null ? String(named) : createdId(created.body);
      if (!id) return no(`the owner's create answered HTTP ${created.status} with no new id: nothing to attack`);
      objUrl = resolveExploreUrl(d.objectUrl.replace(":id", encodeURIComponent(id)), env.stagingUrl) ?? "";
      if (!objUrl || new URL(objUrl).origin !== new URL(createUrl).origin) return no("detail.objectUrl must be on the same origin");
      const read = async () => { const r = await sendAs({ url: objUrl, method: "GET" }, owner, env, objUrl); return { status: r.status, body: r.body }; };
      const write = async (who: Actor) => { const r = await sendAs({ url: objUrl, method, headers: writeBody ? json : undefined, body: writeBody }, who, env, objUrl); return { status: r.status, body: r.body }; };
      const before = await read();
      await write("anon");
      const afterAnon = await read();
      const att = await write(attacker);
      const after = await read();
      const v = crossWriteOracle({ method: method as "DELETE" | "PUT" | "PATCH" | "POST", field, value: d.value, before, afterAnon, attacker: att, after, unique });
      // Leave nothing behind that the proof created: the owner deletes its object when it still exists.
      let left = "";
      if (ok2xx(after.status) && !(method === "DELETE" && v.verdict === "written")) {
        try { const del = await sendAs({ url: objUrl, method: "DELETE" }, owner, env, objUrl); left = ok2xx(del.status) ? "; the owner then deleted the test object" : `; the test object ${pathOnly(objUrl)} is left in place (owner's DELETE answered ${del.status})`; } catch { left = `; the test object ${pathOnly(objUrl)} is left in place`; }
      }
      const evidence: Evidence = { request: `${method} ${pathOnly(objUrl)} as ${attacker.toUpperCase()}${writeBody ? `\n${writeBody.slice(0, 300)}` : ""}`, response: `HTTP ${att.status}\n${excerpt(att.body)}`, sha256: sha(att.body), control: `created by ${owner.toUpperCase()} (HTTP ${created.status}); ${owner.toUpperCase()} read HTTP ${before.status}; anonymous ${method} then ${owner.toUpperCase()} read HTTP ${afterAnon.status}; after ${attacker.toUpperCase()}'s ${method}, ${owner.toUpperCase()} reads HTTP ${after.status}` };
      if (v.verdict === "written") return { claimId: claim.id, state: "proven", validator: this.name, reason: `Account ${attacker.toUpperCase()} ${method === "DELETE" ? "deletes" : "changes"} ${owner.toUpperCase()}'s object at ${pathOnly(objUrl)}: ${v.reason}${left}`, evidence, ceiling: "high" };
      if (v.verdict === "anon-written") return { claimId: claim.id, state: "proven", validator: this.name, reason: `No credentials at all ${method === "DELETE" ? "delete" : "change"} ${owner.toUpperCase()}'s object at ${pathOnly(objUrl)}: ${v.reason}${left}`, evidence, ceiling: "critical" };
      return refute(no(v.reason + left, evidence), v.verdict === "denied" && DENY.has(att.status) && ok2xx(after.status));
    } catch (e) { return no(`request failed: ${(e as Error).message}`); }
  },
};

/* ---------------- explore.user-enum ---------------- */
// An endpoint that reveals whether an account exists. The model gives a username
// it saw exist; the validator sends the request three times — with that username
// and with TWO fresh random ones that cannot exist — and userEnumOracle decides
// (a stable "absent" answer that the existing one differs from). The username goes
// in a JSON/form field, a query param, or a bodyTemplate with "__USER__". Read-only
// by nature (a failed login changes nothing); a reset that emails is NOT sent (the
// model must point at a login or an availability check, not a mailer). A sign-up is
// the exception that writes: an unknown name it accepts is an account created, so the
// probe stops at the first one and reports it instead of proving. See userenum.test.ts.
/**
 * A name no account bears, in the shape of a known one: the same length, a digit where it has a digit, a capital where
 * it has a capital, a letter where it has a letter, every other character kept where it stands. What follows the "@"
 * of an e-mail is kept. Null when the name has nothing to vary. A name this short may be one an account bears: the two
 * controls then answer differently, which the oracle reads as noise, never as a proof.
 */
export function absentName(known: string): string | null {
  const at = known.indexOf("@"), local = at >= 0 ? known.slice(0, at) : known, rest = at >= 0 ? known.slice(at) : "";
  if (!/[a-z0-9]/i.test(local)) return null;
  const pick = (set: string, b: number) => set[b % set.length]!;
  for (let tries = 0; tries < 8; tries++) {
    const bytes = randomBytes(local.length);
    const made = [...local].map((ch, k) => (/[0-9]/.test(ch) ? pick("0123456789", bytes[k]!) : /[A-Z]/.test(ch) ? pick("ABCDEFGHIJKLMNOPQRSTUVWXYZ", bytes[k]!) : /[a-z]/.test(ch) ? pick("abcdefghijklmnopqrstuvwxyz", bytes[k]!) : ch)).join("");
    if (made !== local) return `${made}${rest}`;
  }
  return null;
}
const exploreUserEnumValidator: Validator = {
  class: "explore.user-enum",
  name: "user enumeration (existing vs non-existing username, two-absent control)",
  async validate(claim, env) {
    const d = claim.detail as { url?: unknown; existing?: unknown; field?: unknown; password?: unknown; method?: unknown; where?: unknown; bodyTemplate?: unknown };
    const no = (reason: string, evidence?: Evidence): ClaimVerdict => ({ claimId: claim.id, state: "unproven", validator: this.name, reason, evidence });
    if (typeof d.url !== "string") return no("need detail.url (the login or sign-up endpoint)");
    if (typeof d.existing !== "string" || !d.existing) return no("need detail.existing (a username/email the endpoint is known to have)");
    const url0 = resolveExploreUrl(d.url, env.stagingUrl);
    if (!url0) return no("not an http(s) URL");
    if (!env.scope.isHostAllowed(url0)) return no("off-scope host");
    const tplU = templateText(d.bodyTemplate);
    const template = tplU && tplU.includes("__USER__") ? tplU : null;
    const field = typeof d.field === "string" ? d.field : undefined;
    if (!template && !field) return no('need detail.field (the username field) or detail.bodyTemplate with "__USER__"');
    const where: "query" | "body" | "json" = d.where === "query" ? "query" : d.where === "body" ? "body" : "json";
    const method = typeof d.method === "string" ? d.method.toUpperCase() : (where === "query" ? "GET" : "POST");
    // A POST login is an auth attempt (it can lock accounts, trip rate limits, log a failure): a write, not a read.
    if (method !== "GET" && method !== "HEAD" && !env.scope.allowActiveTesting) return no(`a ${method} login probe sends auth attempts: needs allowActiveTesting, or point at a GET availability check`);
    const existing = d.existing;
    // Two names no account bears, in the known one's shape and of its length: a page that shows anything of the
    // request it was sent (its size, in an error page) would else differ by that alone.
    const a1 = absentName(existing), a2 = absentName(existing);
    if (!a1 || !a2 || a1 === a2) return no("detail.existing has too little to vary (no letter or digit, or a single character drawn twice alike): no control name of its shape can be made");
    const build = (user: string): ExploreRequest => {
      if (template) return { url: d.url as string, method, headers: { "content-type": "application/json" }, body: template.replace(/__USER__/g, user) };
      const pass = typeof d.password === "string" ? d.password : `crenel-wrong-${nonce("pw")}`;
      if (where === "query") { const u = new URL(url0); u.searchParams.set(field!, user); return { url: u.toString(), method }; }
      // The password goes next to the name: beside "user[email]" it is "user[password]".
      const nest = /^(.+)\[[^\[\]]+\]$/.exec(field ?? "");
      if (where === "body") { const b = new URLSearchParams(); b.set(field!, user); if (typeof d.password === "string" || method !== "GET") b.set(nest ? `${nest[1]}[password]` : "password", pass); return { url: d.url as string, method, headers: { "content-type": "application/x-www-form-urlencoded" }, body: b.toString() }; }
      // A dotted field ("user.email") nests, and the password goes next to it.
      const dot = field!.lastIndexOf(".");
      return { url: d.url as string, method, headers: { "content-type": "application/json" }, body: JSON.stringify(setPath(setPath({}, field!, user), dot > 0 ? `${field!.slice(0, dot)}.password` : "password", pass)) };
    };
    const send = async (user: string) => { const r = await sendAs(build(user), "anon", env, resolveExploreUrl(build(user).url, env.stagingUrl) ?? url0); return { status: r.status, body: r.body, retryAfter: r.headers.has("retry-after") }; };
    let rE, rA1, rA2;
    try {
      rE = await send(existing); rA1 = await send(a1);
      // An unknown name accepted where the known one is refused is a sign-up that has just created an account:
      // the second control would create another. One account is the price of finding out; it is named, not proven.
      if (method !== "GET" && method !== "HEAD" && ok2xx(rA1.status) && !ok2xx(rE.status)) {
        return { ...no(`the endpoint accepts an unknown name (HTTP ${rA1.status}) and refuses the existing one (HTTP ${rE.status}): taken for a sign-up, so the second control was not sent. If it is one, it created the account "${a1}": remove it. Point the claim at a login or a GET availability check`,
          { request: `${method} ${pathOnly(url0)} with an existing then one non-existing username`, response: `existing "${existing}" -> HTTP ${rE.status}; non-existing "${a1}" -> HTTP ${rA1.status}` }), left: `account "${a1}" created through ${pathOnly(url0)}` };
      }
      rA2 = await send(a2);
    } catch (e) { return no(`request failed: ${(e as Error).message}`); }
    const r = userEnumOracle({ existingName: existing, absentName1: a1, absentName2: a2, existing: rE, absent1: rA1, absent2: rA2, read: method === "GET" || method === "HEAD" });
    const evidence: Evidence = { request: `${method} ${pathOnly(url0)} with an existing vs two non-existing usernames`, response: r.reason, control: `existing "${existing}" -> HTTP ${rE.status}; non-existing -> HTTP ${rA1.status} and ${rA2.status} (identical)` };
    if (r.verdict === "enum") return { claimId: claim.id, state: "proven", validator: this.name, reason: `User enumeration at ${pathOnly(url0)}: ${r.reason}`, evidence, ceiling: "low" };
    return refute(no(r.reason, evidence), r.verdict === "denied" && [rE, rA1, rA2].every((x) => x.status < 500 && x.status !== 429));
  },
};

/* ---------------- explore.priv-escalation ---------------- */
// An account's access flips from denied to allowed after a write it made itself.
// The model names a gate the account cannot reach and a write on its own object
// (role/isAdmin/plan). The gate must be stably denied for the account and refused
// to anonymous (a real boundary); after the write it must answer. Writes to the
// account's own object only, on the staging origin; active mode; the field is put
// back afterwards. privEscOracle decides (privesc.ts). See privesc.test.ts.
const exploreePrivEscValidator: Validator = {
  class: "explore.priv-escalation",
  name: "privilege escalation (gate denied, then allowed after the account's own write)",
  async validate(claim, env) {
    const d = claim.detail as { updateUrl?: unknown; update?: unknown; field?: unknown; value?: unknown; gateUrl?: unknown; method?: unknown; bodyType?: unknown; as?: unknown };
    const no = (reason: string, evidence?: Evidence): ClaimVerdict => ({ claimId: claim.id, state: "unproven", validator: this.name, reason, evidence });
    if (!env.scope.allowActiveTesting) return no("privilege escalation writes the account's object: needs allowActiveTesting");
    if (typeof d.updateUrl !== "string" || typeof d.gateUrl !== "string") return no("need detail.updateUrl (the self-update endpoint) and detail.gateUrl (an endpoint the account cannot reach)");
    if (typeof d.field !== "string" || !d.field || d.value === undefined) return no("need detail.field and detail.value (the privilege field the write sets)");
    const upUrl = resolveExploreUrl(d.updateUrl, env.stagingUrl), gate = resolveExploreUrl(d.gateUrl, env.stagingUrl);
    if (!upUrl || !gate) return no("not http(s) URLs");
    if (!env.stagingUrl || new URL(upUrl).origin !== new URL(env.stagingUrl).origin) return no("the write goes only to the declared stagingUrl's origin");
    if (!env.scope.isHostAllowed(gate)) return no("off-scope gate host");
    const actor = parseActor(d.as);
    if (!actor || actor === "anon") return no("need detail.as: the account that escalates its own privilege");
    if (!actorCred(env.options, actor)) return no(`no session for account ${actor.toUpperCase()}`);
    const method = typeof d.method === "string" ? d.method.toUpperCase() : "PUT";
    if (!["POST", "PUT", "PATCH"].includes(method)) return no(`method ${method}: a self-update is POST, PUT or PATCH`);
    const bodyType: "json" | "form" = d.bodyType === "form" ? "form" : "json";
    const base = d.update && typeof d.update === "object" && !Array.isArray(d.update) ? (d.update as Record<string, unknown>) : {};
    // Read without following redirects: an application that renders pages refuses by sending the caller elsewhere.
    const gateAs = async (a: Actor | undefined) => { const r = await sendAs({ url: gate, method: "GET", as: a }, a, env, gate, undefined, false); return { status: r.status, body: r.body, location: r.headers.get("location") ?? undefined }; };
    const writeField = async (v: unknown) => { const { body, contentType } = buildBody(base, { [d.field as string]: v }, bodyType); return (await sendAs({ url: upUrl, method, headers: { "content-type": contentType }, body, as: actor }, actor, env, upUrl, undefined, false)).status; };
    const inverse = (v: unknown): unknown => (v === true ? false : v === "true" ? "false" : v === 1 ? 0 : v === "1" ? "0" : undefined);
    // An account's rights may be read once, at its login (a role kept in the session or in a token), and a write that
    // changes what the account is may end its session (a framework that logs out an account whose roles changed):
    // either way the session held before the write says nothing of the write. The account then logs in again with
    // its own declared password, and the gate is read under that new session.
    const spec = (((env.options["authz-matrix"] ?? {}) as AuthzOptions).accounts?.[actor] as { login?: LoginSpec } | undefined)?.login;
    const loggedInAgain = async () => { forgetSession(spec); return gateAs(actor); };
    let before1, before2, gateAnon, after, restore = "", wrote: number | undefined, fresh = false, closedAgain = false;
    try {
      // Read the field first so it can be restored; refuse if the account cannot read its own object.
      const own = await sendAs({ url: upUrl, method: "GET", as: actor }, actor, env, upUrl);
      const v0 = ok2xx(own.status) ? fieldRaw(own.body, d.field) : undefined;
      before1 = await gateAs(actor);
      before2 = await gateAs(actor);
      gateAnon = await gateAs("anon");
      // Only write once the gate is shown to be a boundary this account is behind: avoids a needless mutation.
      if (!(before1.status === before2.status && gateDenied(before1, gate) && gateDenied(before2, gate)) || !gateDenied(gateAnon, gate)) {
        after = before1;
      } else {
        wrote = await writeField(d.value);
        after = await gateAs(actor);
        if (spec?.url && wrote < 400 && !ok2xx(after.status)) { after = await loggedInAgain(); fresh = true; }
        // A field the account's read does not show is put back to the opposite of a boolean value, and only
        // called restored when the gate refuses the account again: an account left privileged would turn every
        // later comparison between accounts into a comparison with an administrator.
        const back = v0 !== undefined ? v0 : inverse(d.value);
        if (back !== undefined) {
          try {
            await writeField(back);
            // Read again whatever was written back: a restore the server did not store must not be called one.
            // Under a new session when the first read needed one: the session that wrote may have ended again.
            // And under a new one when the session that wrote is refused: a session the write-back ended is refused
            // everything, whether or not the field was put back.
            let closed = gateDenied(fresh ? await loggedInAgain() : await gateAs(actor), gate);
            if (closed && !fresh && spec?.url) closed = gateDenied(await loggedInAgain(), gate);
            closedAgain = closed;
            restore = closed ? `; "${d.field}" restored to ${String(back)}` : `; WARNING: "${d.field}" was written back to ${String(back)} but the gate still answers the account: it keeps the access`;
          } catch { restore = `; WARNING: could not restore "${d.field}" to ${String(back)}`; }
        } else restore = `; WARNING: "${d.field}" was not in the account's read, left as written (${JSON.stringify(d.value)})`;
      }
    } catch (e) { return no(`request failed: ${(e as Error).message}`); }
    const r = privEscOracle({ gateBefore1: before1, gateBefore2: before2, gateAfter: after, gateAnon, gateUrl: gate });
    const evidence: Evidence = { request: `${method} ${pathOnly(upUrl)} as ${actor.toUpperCase()} with {"${d.field}": ${JSON.stringify(d.value)}}, gate GET ${pathOnly(gate)}`, response: r.reason, control: `${actor.toUpperCase()} gate before: HTTP ${before1.status}, ${before2.status}; anonymous gate: HTTP ${gateAnon.status}; after: HTTP ${after.status}${wrote !== undefined ? `; write: HTTP ${wrote}` : ""}` };
    // A write the server refused changed nothing: a gate that opened then opened for another reason.
    if (r.verdict === "escalated" && wrote !== undefined && wrote >= 400) return no(`the gate answers the account after a write the server refused (HTTP ${wrote}): the write is not what opened it${restore}`, evidence);
    // A gate that opened only under a new session must close again, under another new session, once the field is
    // put back: a new login alone may open a gate (rights granted before this write and not yet read).
    if (r.verdict === "escalated" && fresh && !closedAgain) return no(`the gate answers the account after the write and a new login, but was not shown to refuse it again once "${d.field}" was put back: the new login alone may be what opened it${restore}`, evidence);
    if (r.verdict === "escalated") return { claimId: claim.id, state: "proven", validator: this.name, reason: `Privilege escalation: account ${actor.toUpperCase()} at ${pathOnly(upUrl)}: ${r.reason}${fresh ? "; the session held before the write did not show it (ended by the write, or rights read at login): the account logged in again with its own password, and once the field was put back a further login was refused the gate again" : ""}${restore}`, evidence, ceiling: "critical" };
    // A write the server refused tested nothing; one it redirected may have been stored (a form posts, then redirects) or not.
    const unwritten = wrote === undefined || ok2xx(wrote) ? "" : wrote >= 400 ? `; the write itself was refused (HTTP ${wrote}, sent as ${bodyType}): the boundary was not tested` : `; the write was answered HTTP ${wrote} (sent as ${bodyType}): if it was not stored, check detail.method and detail.bodyType ("form" for a page's form)`;
    // Tested and held needs a write the server took: one it answered 2xx, or a form it redirected as a page does
    // after storing. A JSON body answered by a redirect was most likely not read at all (a page handler reads form
    // fields): the boundary was not tested, and the claim stays a lead.
    const taken = wrote !== undefined && (ok2xx(wrote) || (wrote < 400 && bodyType === "form"));
    return refute(no(r.reason + unwritten + restore, evidence), taken ? r.held : undefined);
  },
};

/* ---------------- explore.data-exposure ---------------- */
// Excessive data exposure: an endpoint returns to one account the data of SEVERAL
// other accounts (a list, an admin view, an unscoped search). Distinct from
// cross-actor, which is one named object. The proof uses the configured/derived
// markers: A reads the endpoint and its body carries the markers of at least two
// DIFFERENT other accounts (so it is aggregate cross-tenant data, not one shared
// object), none of them echoed from the request, and an anonymous read is a
// boundary (denied, or it does not carry those markers — otherwise it is public,
// reported as the worse flaw). No target string. See explore-validators.test.ts.
// Excessive data exposure SURFACES a candidate but never proves: an endpoint whose
// response carries several accounts' markers may be an unfiltered leak OR a legitimate
// collaborative view (a team roster, a shared thread, a comment list). A validator
// cannot tell an entitled multi-account view from an unauthorized one without knowing
// the reader's entitlements, so this stays a lead for human review — never "proven",
// never a false positive, never a build gate. The strong single-object case is
// cross-actor's job. See explore-validators.test.ts.
const exploreDataExposureValidator: Validator = {
  class: "explore.data-exposure",
  name: "excessive data exposure (lead only: several accounts' markers in one response)",
  async validate(claim, env) {
    const d = claim.detail as { url?: unknown; as?: unknown };
    const no = (reason: string, evidence?: Evidence): ClaimVerdict => ({ claimId: claim.id, state: "unproven", validator: this.name, reason, evidence });
    if (typeof d.url !== "string") return no("need detail.url");
    const url = resolveExploreUrl(d.url, env.stagingUrl);
    if (!url) return no("not an http(s) URL");
    if (!env.scope.isHostAllowed(url)) return no("off-scope host");
    const actor = parseActor(d.as) ?? "a";
    if (actor !== "anon" && !actorCred(env.options, actor)) return no(`no session for account ${actor.toUpperCase()}`);
    // Markers of every account OTHER than the reader (declared, or derived at run time).
    const others = (["a", "b", "c"] as const).filter((k) => k !== actor).map((k) => [k, actorMarker(env.options, k)] as const).filter((x): x is readonly ["a" | "b" | "c", string] => !!x[1]);
    if (others.length < 2) return no("fewer than two other accounts have a marker: declare or derive accounts.<x>.marker so aggregate exposure can be told from a single shared object");
    const res = await sendAs({ url, method: "GET", as: actor }, actor, env, url);
    if (!ok2xx(res.status)) return no(`HTTP ${res.status}: no data returned`);
    // A marker the request itself carries would be an echo, not data the server holds.
    let sent = url.toLowerCase(); try { sent = decodeURIComponent(sent); } catch { /* keep */ }
    const seen = others.filter(([, m]) => res.body.includes(m) && !sent.includes(m.toLowerCase()));
    if (seen.length < 2) return no(`the response carries ${seen.length} other account's marker(s): not shown to aggregate several tenants (cross-actor covers a single object)`, { request: reqLine("GET", url, actor, env), response: `HTTP ${res.status}\n${excerpt(res.body)}`, sha256: sha(res.body) });
    const evidence: Evidence = { request: reqLine("GET", url, actor, env), response: `HTTP ${res.status}\n${excerpt(res.body)}`, sha256: sha(res.body), control: `markers of ${seen.map(([k]) => k.toUpperCase()).join(", ")} all present` };
    // Boundary: an anonymous read must not get the same aggregate (else it is public, worse).
    if (actor !== "anon") {
      const anon = await sendAs({ url, method: "GET" }, "anon", env, url);
      const anonSeen = others.filter(([, m]) => anon.body.includes(m));
      evidence.control += `; anonymous -> HTTP ${anon.status}`;
      // If anonymous gets the same aggregate, it may be public BY DESIGN (a catalog, a leaderboard): not distinguishable
      // from a leak without a trust boundary, so it is a lead, never a proof. The proof needs anon to be DENIED below.
      if (ok2xx(anon.status) && anonSeen.length >= 2) return no(`${pathOnly(url)} returns the same markers to an anonymous visitor: public aggregate data (a catalog, or a public leak) — not shown to be private, so a lead, not a cross-account exposure. Claim it as a secret/leak if those values are sensitive`, evidence);
    } else {
      return no("the reader is anonymous: use a configured account, so the exposure is shown to cross an auth boundary");
    }
    // Surfaced as a LEAD: the markers of several accounts are in one response, but whether the reader is
    // entitled to them (a team roster) or not (an unfiltered leak) cannot be decided from the response alone.
    return no(`${pathOnly(url)} returns the markers of ${seen.length} other accounts (${seen.map(([k]) => k.toUpperCase()).join(", ")}) to ${actor.toUpperCase()}; anonymous is denied. Review whether ${actor.toUpperCase()} is entitled to them (a team/shared view) or this is an unfiltered cross-tenant leak — not decidable from the response alone`, evidence);
  },
};

/* ---------------- explore.bfla ---------------- */
// Function-level authorization: a normal account reaches a function meant for a
// privileged one. "Privileged" is DECLARED in the config (accounts.<x>.privileged:
// true) — it cannot be guessed — so this proves only the mechanism. P (privileged)
// and the normal account call the same function; anonymous is the boundary; a
// nonsense variant is the control. bflaOracle decides (bfla.ts). A write needs
// active mode. See bfla.test.ts.
const exploreBflaValidator: Validator = {
  class: "explore.bfla",
  name: "function-level auth (a normal account reaches a privileged function)",
  async validate(claim, env) {
    const d = claim.detail as { url?: unknown; privileged?: unknown; normal?: unknown; method?: unknown; body?: unknown };
    const no = (reason: string, evidence?: Evidence): ClaimVerdict => ({ claimId: claim.id, state: "unproven", validator: this.name, reason, evidence });
    if (typeof d.url !== "string") return no("need detail.url (the privileged function)");
    const url = resolveExploreUrl(d.url, env.stagingUrl);
    if (!url) return no("not an http(s) URL");
    if (!env.scope.isHostAllowed(url)) return no("off-scope host");
    const accounts = ((env.options["authz-matrix"] ?? {}) as AuthzOptions).accounts ?? {};
    const priv = parseActor(d.privileged);
    const normal = parseActor(d.normal) ?? "a";
    // The privileged account must be flagged in the config, or there is no declared boundary to prove a crossing of.
    const flagged = (["a", "b", "c"] as const).filter((k) => accounts[k]?.privileged);
    const P = priv && priv !== "anon" && accounts[priv]?.privileged ? priv : flagged[0];
    if (!P) return no("no account is flagged accounts.<x>.privileged in the config: declare which account the function is meant for");
    if (P === normal) return no("the privileged and normal accounts are the same");
    if (normal === "anon") return no("the normal account must be a configured account (anonymous is the boundary control)");
    if (!actorCred(env.options, P) || !actorCred(env.options, normal)) return no(`tokens for ${P.toUpperCase()} and ${normal.toUpperCase()} are needed`);
    const method = typeof d.method === "string" ? d.method.toUpperCase() : "GET";
    const isRead = method === "GET" || method === "HEAD";
    if (!isRead && !env.scope.allowActiveTesting) return no(`a ${method} function call changes state: needs allowActiveTesting`);
    const body = !isRead && typeof d.body === "string" ? d.body : undefined;
    const headers = body ? { "content-type": "application/json" } : undefined;
    const call = async (a: Actor | undefined, u = url) => { const r = await sendAs({ url: u, method, headers, body, as: a }, a, env, u); return { status: r.status, body: r.body }; };
    let rP, rN, rAnon, rCtl;
    try {
      rP = await call(P);
      rAnon = await call("anon");
      rCtl = await call(normal, controlUrl(url, typeof (d as { id?: unknown }).id === "string" ? (d as { id: string }).id : undefined));
      rN = await call(normal);
    } catch (e) { return no(`request failed: ${(e as Error).message}`); }
    const r = bflaOracle({ isRead, privileged: rP, normal: rN, anon: rAnon, control: rCtl });
    const evidence: Evidence = { request: `${method} ${pathOnly(url)} as ${normal.toUpperCase()} (normal) vs ${P.toUpperCase()} (privileged)`, response: `HTTP ${rN.status}\n${excerpt(rN.body)}`, sha256: sha(rN.body), control: `privileged ${P.toUpperCase()} -> HTTP ${rP.status}; anonymous -> HTTP ${rAnon.status}; nonsense variant as ${normal.toUpperCase()} -> HTTP ${rCtl.status}` };
    if (r.verdict === "bfla") return { claimId: claim.id, state: "proven", validator: this.name, reason: `Broken function-level authorization at ${pathOnly(url)}: ${r.reason}`, evidence, ceiling: "high" };
    return refute(no(r.reason, evidence), r.held);
  },
};

/* ---------------- explore.cors ---------------- */
// Reflects an arbitrary Origin with credentials. The validator sends its OWN two
// distinct attacker origins and the oracle decides; a read-only GET, no active
// mode. Generic: no target signature, a wildcard is only a lead. See cors.test.ts.
const exploreCorsValidator: Validator = {
  class: "explore.cors",
  name: "CORS reflects any origin with credentials",
  async validate(claim, env) {
    const d = claim.detail as { url?: unknown };
    const no = (reason: string): ClaimVerdict => ({ claimId: claim.id, state: "unproven", validator: this.name, reason });
    if (typeof d.url !== "string") return no("need detail.url");
    const url = resolveExploreUrl(d.url, env.stagingUrl);
    if (!url) return no("not an http(s) URL");
    if (!env.scope.isHostAllowed(url)) return no("off-scope host");
    const o1 = `https://crenel-evil-${nonce("o")}.example`, o2 = `https://crenel-attacker-${nonce("o")}.test`;
    const probe = async (origin: string) => {
      const r = await safeFetch(url, env.scope, { method: "GET", headers: { origin }, maxBytes: 64 * 1024 });
      return { acao: r.headers.get("access-control-allow-origin"), acac: r.headers.get("access-control-allow-credentials") };
    };
    let r1, r2;
    try { r1 = await probe(o1); r2 = await probe(o2); } catch (e) { return no(`request failed: ${(e as Error).message}`); }
    const v = corsOracle({ o1, r1, o2, r2 });
    if (v.verdict === "proven") return { claimId: claim.id, state: "proven", validator: this.name, reason: `CORS misconfiguration at ${pathOnly(url)}: ${v.reason}`, evidence: { request: `GET ${pathOnly(url)} with Origin: ${o1} (and ${o2})`, response: v.reason }, ceiling: v.ceiling };
    return no(v.reason);
  },
};

/* ---------------- explore.error-disclosure ---------------- */
// A stack trace served in an error response. The validator replays the read
// that fails and a request that does not (detail.control, else the site root);
// traceOracle proves it from the shape of the frames, with the request's own
// text and the control as negatives. Read-only. See trace.test.ts.
const exploreErrorDisclosureValidator: Validator = {
  class: "explore.error-disclosure",
  name: "stack trace in an error response",
  async validate(claim, env) {
    const d = claim.detail as { url?: unknown; control?: unknown; as?: unknown; method?: unknown; body?: unknown; contentType?: unknown; controlBody?: unknown };
    const no = (reason: string): ClaimVerdict => ({ claimId: claim.id, state: "unproven", validator: this.name, reason });
    if (typeof d.url !== "string") return no("need detail.url (the request that fails)");
    // A form or an API call that fails on its body: the same request is sent with the body that fails and with a
    // well-formed one (detail.controlBody). A write, so only in active mode.
    const method = typeof d.method === "string" ? d.method.toUpperCase() : "GET";
    const withBody = method !== "GET" && method !== "HEAD";
    if (withBody && !env.scope.allowActiveTesting) return no(`a ${method} request needs allowActiveTesting`);
    if (withBody && typeof d.body !== "string") return no("need detail.body (a string: the body that makes the request fail)");
    const url = resolveExploreUrl(d.url, env.stagingUrl);
    const control = resolveExploreUrl(typeof d.control === "string" ? d.control : "/", env.stagingUrl);
    if (!url || !control) return no("not an http(s) URL");
    if (!env.scope.isHostAllowed(url) || !env.scope.isHostAllowed(control)) return no("off-scope host");
    const sameBodyRoute = withBody && typeof d.controlBody === "string" && d.controlBody !== d.body;
    if (withBody && !sameBodyRoute) return no("need detail.controlBody: a well-formed body for the same request, which must answer without a trace");
    if (!withBody && url === control) return no("detail.control must be another request: one that does not fail");
    const actor = (typeof d.as === "string" ? d.as : "anon") as Actor;
    const read = async (u: string) => { const r = await sendAs({ method: "GET", url: u }, actor, env, u); return { status: r.status, body: r.body }; };
    const ctype = typeof d.contentType === "string" ? d.contentType : /^\s*[{[]/.test(String(d.body ?? "")) ? "application/json" : "application/x-www-form-urlencoded";
    const write = async (body: string) => { const r = await sendAs({ method, url, headers: { "content-type": ctype }, body }, actor, env, url); return { status: r.status, body: r.body }; };
    let probe, ctl = null;
    try { probe = withBody ? await write(d.body as string) : await read(url); } catch (e) { return no(`request failed: ${(e as Error).message}`); }
    try { ctl = sameBodyRoute ? await write(d.controlBody as string) : await read(control); } catch { /* the oracle refuses without a control */ }
    // A trace served with a success status must come from the input. Same path and another query: it does. A sibling
    // path (/items/A1 and /items/zz) could be two pages, one of which prints a trace as its content: there the route
    // must also fail on an identifier of the validator's own choosing, which no page written in advance answers.
    const U = new URL(url), Cn = new URL(control);
    const parent = (x: URL) => x.origin + x.pathname.replace(/\/+$/, "").replace(/\/[^/]*$/, "/");
    // The same request with another body is the same route by construction.
    let sameRoute = sameBodyRoute || (!withBody && typeof d.control === "string" && U.origin === Cn.origin && U.pathname === Cn.pathname && U.search !== Cn.search);
    let asked: { id: string; status: number } | undefined;
    if (!sameRoute && !withBody && probe.status < 400 && typeof d.control === "string" && parent(U) === parent(Cn) && parent(U) !== U.origin + "/" && stackTrace(probe.body)) {
      // Written as the identifier that failed is (ownIdentifier): a route that reads only such ones answers the rest 404.
      const last = U.pathname.replace(/\/+$/, "").split("/").pop() ?? "";
      const id = ownIdentifier((() => { try { return decodeURIComponent(last); } catch { return last; } })(), nonce("t"));
      try { const r = await read(parent(U) + id + (U.pathname.endsWith("/") ? "/" : "") + U.search); sameRoute = !!stackTrace(r.body); if (!sameRoute) asked = { id, status: r.status }; } catch { /* stays unproven */ }
    }
    const v = traceOracle({ probe, control: ctl, sent: `${method} ${url}\n${(() => { try { return decodeURIComponent(url); } catch { return ""; } })()}${withBody ? `\n${d.body as string}` : ""}`, sameRoute, ...(asked ? { own: asked } : {}) });
    if (v.verdict !== "proven") return no(v.reason);
    return { claimId: claim.id, state: "proven", validator: this.name, reason: `${v.hit?.diagnostic ? "Error detail" : "Stack trace"} disclosed at ${pathOnly(url)}: ${v.reason}`, evidence: { request: `${method} ${pathOnly(url)}${withBody ? ` (${excerpt(d.body as string, 120)})` : ""}`, response: `HTTP ${probe.status}\n${excerpt(probe.body)}`, sha256: sha(probe.body), control: `${sameBodyRoute ? `${method} ${pathOnly(url)} with a well-formed body` : `GET ${pathOnly(control)}`} -> HTTP ${ctl!.status}, no trace; frame: ${v.hit!.sample}` }, ceiling: "low" };
  },
};

/* ---------------- explore.throttle-bypass ---------------- */
// A rate limit that counts by the address the request claims. The validator
// repeats the request until the limit refuses it, then, for each header a proxy
// passes the client address in, sends the sandwich bypassOracle reads: refused,
// refused with an unrelated header, answered with another address, refused again.
// The address headers are the validator's own: the model cannot send them.
const THROTTLE_TRIES = 40;
const exploreThrottleBypassValidator: Validator = {
  class: "explore.throttle-bypass",
  name: "rate limit reset by a client-supplied address header",
  async validate(claim, env) {
    const d = claim.detail as { request?: unknown };
    const no = (reason: string): ClaimVerdict => ({ claimId: claim.id, state: "unproven", validator: this.name, reason });
    const req = d.request as ExploreRequest | undefined;
    if (!req || typeof req.url !== "string") return no("need detail.request (the request the limit applies to; one that changes nothing when repeated)");
    const url = resolveExploreUrl(req.url, env.stagingUrl);
    if (!url) return no("not an http(s) URL");
    if (!env.scope.isHostAllowed(url)) return no("off-scope host");
    const method = (req.method ?? "GET").toUpperCase();
    if (method !== "GET" && method !== "HEAD" && !env.scope.allowActiveTesting) return no(`repeating a ${method} needs allowActiveTesting`);
    const actor = parseActor(req.as) ?? "anon";
    // No address header of the claim's own is sent: the sandwich must be the only thing that sets one.
    const address = new Set(ADDRESS_HEADERS.map((h) => h.name.toLowerCase()));
    const bare: ExploreRequest = { ...req, headers: Object.fromEntries(Object.entries(req.headers ?? {}).filter(([k]) => !address.has(k.toLowerCase()))) };
    let lastBody = "";
    const send = async (own?: Record<string, string>): Promise<ThrottleResp> => { const r = await sendAs(bare, actor, env, url, own); lastBody = r.body; return { status: r.status, retryAfter: r.headers.has("retry-after") }; };
    try {
      let sent = 0, hit = false;
      while (sent < THROTTLE_TRIES && !hit) { hit = throttled(await send()); sent++; }
      if (!hit) return no(`${THROTTLE_TRIES} requests in a row were all answered: no limit was reached, so there is none to bypass here`);
      let last = "";
      for (const h of ADDRESS_HEADERS) {
        const ip = `203.0.113.${1 + randomBytes(1)[0]! % 254}`;
        const before = await send(), inert = await send({ [`x-crenel-${nonce("h")}`]: ip }), spoofed = await send({ [h.name.toLowerCase()]: h.value(ip) }), answered = lastBody, after = await send();
        const v = bypassOracle({ before, inert, spoofed, after, header: h.name });
        if (v.verdict === "proven") return { claimId: claim.id, state: "proven", validator: this.name, reason: `Rate limit bypass at ${pathOnly(url)}: ${v.reason}`, evidence: { request: `${method} ${pathOnly(url)} with ${h.name}: ${h.value(ip)}`, response: `HTTP ${spoofed.status}\n${excerpt(answered)}`, sha256: sha(answered), control: `without the header -> HTTP ${before.status} before and HTTP ${after.status} after; with an unrelated header -> HTTP ${inert.status}` }, ceiling: "medium" };
        last = v.reason;
        if (!throttled(before)) break;
      }
      return no(last || "the limit could not be held long enough to test");
    } catch (e) { return no(`request failed: ${(e as Error).message}`); }
  },
};

/* ---------------- explore.reuse ---------------- */
// Business logic: a single-use artifact (coupon, credit, invite) applied more
// than once. The validator replays the SAME application twice and an invalid one
// as control; reuseOracle proves it only when both applications succeed and the
// invalid one is rejected. Whether the artifact is single-use is the model's
// reading. Mutating, so it needs active mode. See reuse.test.ts.
const exploreReuseValidator: Validator = {
  class: "explore.reuse",
  name: "business-logic reuse (single-use artifact applied twice)",
  async validate(claim, env) {
    const d = claim.detail as { url?: unknown; method?: unknown; body?: unknown; contentType?: unknown; controlBody?: unknown; successMarkers?: unknown; as?: unknown };
    const no = (reason: string): ClaimVerdict => ({ claimId: claim.id, state: "unproven", validator: this.name, reason });
    if (!env.scope.allowActiveTesting) return no("reuse replays a state-changing action: needs allowActiveTesting");
    if (typeof d.url !== "string") return no("need detail.url");
    if (typeof d.body !== "string") return no("need detail.body (the application that spends the artifact)");
    if (typeof d.controlBody !== "string") return no("need detail.controlBody (the same shape with an invalid artifact, as a negative control)");
    const markers = Array.isArray(d.successMarkers) ? d.successMarkers.filter((m): m is string => typeof m === "string" && m.length > 0).slice(0, 8) : [];
    if (!markers.length) return no("need detail.successMarkers: strings that appear only when the artifact is actually applied");
    const url = resolveExploreUrl(d.url, env.stagingUrl);
    if (!url) return no("not an http(s) URL");
    if (!env.scope.isHostAllowed(url)) return no("off-scope host");
    const actor = parseActor(d.as);
    const method = typeof d.method === "string" ? d.method : "POST";
    const headers = { "content-type": typeof d.contentType === "string" ? d.contentType : "application/json" };
    const send = async (body: string) => { const r = await sendAs({ url: d.url as string, method, headers, body, as: actor }, actor, env, url); return { status: r.status, body: r.body }; };
    let first, second, control;
    try { first = await send(d.body); second = await send(d.body); control = await send(d.controlBody); }
    catch (e) { return no(`request failed: ${(e as Error).message}`); }
    const r = reuseOracle({ first, second, control, successMarkers: markers });
    if (r.verdict === "reused") return { claimId: claim.id, state: "proven", validator: this.name, reason: `Business-logic reuse at ${pathOnly(url)}: ${r.reason} (whether the artifact is single-use is the model's reading)`, evidence: { request: `${method} ${pathOnly(url)}\n${d.body.slice(0, 300)}\n(sent twice as ${actor ? actor.toUpperCase() : "anon"})`, response: `HTTP ${second.status}\n${excerpt(second.body)}`, sha256: sha(second.body), control: `first: HTTP ${first.status}, sha256 ${sha(first.body).slice(0, 12)}; invalid artifact: HTTP ${control.status}, sha256 ${sha(control.body).slice(0, 12)}` }, ceiling: "medium" };
    return no(r.reason);
  },
};

/* ---------------- explore.redirect ---------------- */
// Open redirect: a parameter whose value becomes the redirect target. The
// validator injects two distinct, unguessable sentinel hosts under .invalid and
// redirectOracle proves it only when BOTH come back as the Location (3xx) or a
// meta-refresh, so a route that always redirects to one fixed place, or an
// allowlist that happens to permit one guess, cannot pass. Read-only: GETs on
// the declared host, the redirect is read, never followed. Generic — no target
// signature. See redirect.test.ts.
const exploreRedirectValidator: Validator = {
  class: "explore.redirect",
  name: "open redirect (parameter becomes the redirect target)",
  async validate(claim, env) {
    const d = claim.detail as { url?: unknown; param?: unknown; as?: unknown; method?: unknown };
    const no = (reason: string): ClaimVerdict => ({ claimId: claim.id, state: "unproven", validator: this.name, reason });
    if (typeof d.url !== "string") return no("need detail.url");
    // A redirect behind a login is read as the account that reaches it (detail.as); anonymous otherwise.
    const actor: Actor = d.as === "a" || d.as === "b" || d.as === "c" ? d.as : "anon";
    const tmpl = d.url.includes("__INJECT__");
    if (!tmpl && typeof d.param !== "string") return no("need detail.param (the redirect parameter) or __INJECT__ in detail.url");
    const url0 = resolveExploreUrl(tmpl ? d.url.replace(/__INJECT__/g, "x") : d.url, env.stagingUrl);
    if (!url0) return no("not an http(s) URL");
    if (!env.scope.isHostAllowed(url0)) return no("off-scope host");
    const s1 = `crenel-redirect-${nonce("r1")}.invalid`, s2 = `crenel-redirect-${nonce("r2")}.invalid`;
    const sentinel = (host: string, bare: boolean) => (bare ? host : `https://${host}/landing`);
    const inject = (host: string, bare = false): string | null => {
      if (tmpl) return resolveExploreUrl((d.url as string).replace(/__INJECT__/g, encodeURIComponent(sentinel(host, bare))), env.stagingUrl);
      try { const u = new URL(url0); u.searchParams.set(d.param as string, sentinel(host, bare)); return u.toString(); } catch { return null; }
    };
    // "Where to go after signing in": the redirect is the answer to the login itself, a POST that needs the
    // account's password. Only the declared login of the account is sent, by the validator, with the parameter
    // as one more field of its form; the model never holds the password.
    const post = typeof d.method === "string" && d.method.toUpperCase() === "POST";
    let viaLogin: ((host: string, bare: boolean) => Promise<RedirectResp>) | undefined, anyPassword = false;
    if (post) {
      if (actor === "anon" || typeof d.param !== "string" || tmpl) return no("a POST is replayed only as the declared login of an account: need detail.as and detail.param");
      const spec = (((env.options["authz-matrix"] ?? {}) as AuthzOptions).accounts?.[actor] as { login?: LoginSpec } | undefined)?.login;
      const ctx = { stagingUrl: env.stagingUrl, scope: env.scope } as unknown as CheckContext;
      if (!spec?.url || new URL(loginUrl(ctx, spec)).pathname !== new URL(url0).pathname || new URL(loginUrl(ctx, spec)).origin !== new URL(url0).origin) return no(`a POST is replayed only as the declared login of an account: ${pathOnly(url0)} is not accounts.${actor}.login.url`);
      if (!env.scope.allowActiveTesting) return no("replaying a login needs allowActiveTesting");
      const username = spec.usernameEnv ? process.env[spec.usernameEnv] : spec.username, real = process.env[spec.passwordEnv ?? ""];
      if (!username || !real) return no(`account ${actor.toUpperCase()}'s username or password is not set`);
      const param = d.param;
      if (param === (spec.usernameField ?? "username") || param === (spec.passwordField ?? "password")) return no("the parameter is a credential field of the login");
      // A field the login flow already sets would override the sentinel: the parameter would go untested.
      if (param in (spec.extra ?? {}) || param in (spec.extraEnv ?? {})) return no(`"${param}" is a field the declared login already sends (login.extra or login.extraEnv): it cannot carry the probe`);
      // The same form with a password that cannot be right: where it leads tells whether the redirect needs the sign-in.
      try { const w = await loginAttempt(ctx, { ...spec, extra: { ...(spec.extra ?? {}), [param]: sentinel(s1, false) } }, username, `crenel-wrong-${nonce("rd")}`); anyPassword = redirectHost({ status: w.status, location: w.locationRaw ?? null, body: "" }, url0) === s1; }
      catch (e) { return no(`request failed: ${(e as Error).message}`); }
      viaLogin = async (host, bare) => { const a = await ownLogin(ctx, { ...spec, extra: { ...(spec.extra ?? {}), [param]: sentinel(host, bare) } }, username, real, undefined, spec); return { status: a.status, location: a.locationRaw ?? null, body: "" }; };
    }
    let u1 = inject(s1), u2 = inject(s2);
    if (!u1 || !u2) return no("could not build the probe URL");
    const probe = async (u: string, host: string, bare = false): Promise<RedirectResp> => {
      if (viaLogin) return viaLogin(host, bare);
      const r = await sendAs({ method: "GET", url: u }, actor, env, u, undefined, false);
      return { status: r.status, location: r.headers.get("location"), body: r.body };
    };
    let r1, r2;
    try { r1 = await probe(u1, s1); r2 = await probe(u2, s2); } catch (e) { return no(`request failed: ${(e as Error).message}`); }
    let v = redirectOracle({ reqUrl: u1, s1, r1, s2, r2 });
    // A route that writes the scheme itself ("http://" + value) redirects to a bare host and mangles a full URL:
    // the same two sentinels, sent as hosts alone, with the same oracle.
    if (v.verdict === "denied" && redirectHost(r1, u1) !== null && redirectHost(r2, u2) !== null) {
      const b1 = inject(s1, true), b2 = inject(s2, true);
      if (b1 && b2) {
        try { r1 = await probe(b1, s1, true); r2 = await probe(b2, s2, true); } catch (e) { return no(`request failed: ${(e as Error).message}`); }
        const vb = redirectOracle({ reqUrl: b1, s1, r1, s2, r2 });
        if (vb.verdict !== "denied") { v = vb; u1 = b1; u2 = b2; }
      }
    }
    const sent = viaLogin ? `POST ${pathOnly(url0)} (account ${actor.toUpperCase()}'s own login, with "${String(d.param)}" as one more field; redirect read, not followed)` : `GET ${pathOnly(u1)}${actor === "anon" ? "" : ` as account ${actor.toUpperCase()}`} (redirect read, not followed)`;
    if (v.verdict === "proven") return { claimId: claim.id, state: "proven", validator: this.name, reason: `Open redirect at ${pathOnly(url0)}${viaLogin ? (anyPassword ? " on the login form, whatever the password" : " after sign-in (a wrong password is not redirected there)") : ""}: ${v.reason}`, evidence: { request: sent, response: v.reason }, ceiling: v.ceiling };
    return no(v.reason);
  },
};

/* ---------------- explore.graphql ---------------- */
// GraphQL field suggestions enabled (schema disclosure even with introspection
// off). Universal near-miss probes of __typename; a "Did you mean" in a parsed
// GraphQL error proves it. Read-only (a query-only POST); the probes stop at the
// first response that is not GraphQL. In active mode, query batching too.
// An endpoint behind a session is probed as the account the claim names (`as`).
// Generic protocol behaviour. See graphql.test.ts.
const exploreGraphqlValidator: Validator = {
  class: "explore.graphql",
  name: "GraphQL disclosure (field suggestions, query batching)",
  async validate(claim, env) {
    const d = claim.detail as { url?: unknown; as?: unknown };
    const no = (reason: string): ClaimVerdict => ({ claimId: claim.id, state: "unproven", validator: this.name, reason });
    if (typeof d.url !== "string") return no("need detail.url (the GraphQL endpoint)");
    const url = resolveExploreUrl(d.url, env.stagingUrl);
    if (!url) return no("not an http(s) URL");
    if (!env.scope.isHostAllowed(url)) return no("off-scope host");
    // An endpoint behind a session answers 401 to a bare probe: the probes go as the account the claim names.
    const actor = parseActor(d.as) ?? "anon";
    if (actor !== "anon" && (!env.stagingUrl || new URL(url).origin !== new URL(env.stagingUrl).origin)) return no("an account's session goes to the declared stagingUrl's origin only");
    const who = actor === "anon" ? "" : ` as account ${actor.toUpperCase()}`;
    const post = (body: string): Promise<SafeResponse> => actor === "anon"
      ? safeFetch(url, env.scope, { method: "POST", headers: { "content-type": "application/json" }, body, maxBytes: 128 * 1024 })
      : sendAs({ url, method: "POST", headers: { "content-type": "application/json" }, body, as: actor }, actor, env, url);
    let lead: string | undefined;
    for (const probe of SUGGESTION_PROBES) {
      try {
        const r = await post(JSON.stringify({ query: probe }));
        const o = graphqlSuggestionsOracle({ status: r.status, body: r.body });
        if (o.verdict === "proven") return { claimId: claim.id, state: "proven", validator: this.name, reason: `GraphQL field suggestions at ${pathOnly(url)}${who}: ${o.reason}`, evidence: { request: `POST ${pathOnly(url)} ${probe}${who}`, response: o.reason }, ceiling: "low" };
        if (o.verdict === "lead") lead = o.reason;
        // Not a GraphQL answer: the endpoint does not speak GraphQL, the other probes would only hit a REST route.
        else return no(`${pathOnly(url)} did not answer as GraphQL${who} (HTTP ${r.status}): no more probes sent${actor === "anon" && (r.status === 401 || r.status === 403) ? "; an endpoint behind a session is probed as an account: name it in detail.as" : ""}`);
      } catch (e) {
        if (/^no session for account/.test((e as Error).message)) return no((e as Error).message);
        lead = `probe failed: ${(e as Error).message}`;
      }
    }
    // Query batching (needs active mode: a JSON array body is not a read). A batch
    // of N identical queries that runs as N successful results proves batching is accepted.
    if (env.scope.allowActiveTesting) {
      try {
        const n = 5;
        const batch = JSON.stringify(Array.from({ length: n }, () => ({ query: "{ __typename }" })));
        const r = await post(batch);
        const o = graphqlBatchOracle({ status: r.status, body: r.body, sent: n });
        if (o.verdict === "proven") return { claimId: claim.id, state: "proven", validator: this.name, reason: `GraphQL query batching at ${pathOnly(url)}${who}: ${o.reason}`, evidence: { request: `POST ${pathOnly(url)} [${n}× { __typename }]${who}`, response: o.reason }, ceiling: "medium" };
        if (o.verdict === "lead" && !lead) lead = o.reason;
      } catch (e) { if (!lead) lead = `batch probe failed: ${(e as Error).message}`; }
    }
    return no(`${lead ?? "no GraphQL field suggestion or batching"}${who}`);
  },
};

/* ---------------- explore.jwt-forge ---------------- */
// Signature-verification attacks on a JWT: alg:none (+ case variants), algorithm
// confusion (RS256->HS256 with the server's RSA public key as HMAC secret), and a
// weak HMAC secret (small dictionary). A forged token is proven only when it is
// ACCEPTED while the SAME token with a corrupted signature is REJECTED (so the
// endpoint does verify signatures). A server that verifies nothing is proven
// first, by its own oracle: the account's token is accepted under a signature
// that does not match, where no token and a bearer that is not a token are
// refused. Public keys are fetched generically from the
// usual JWKS paths; no target signature. See jwt.test.ts.
async function fetchJwkPems(base: string, scope: Scope, jwksUrl?: string): Promise<string[]> {
  const paths = [jwksUrl, "/.well-known/jwks.json", "/jwks.json", "/oauth/jwks", "/api/jwks", "/.well-known/openid-configuration"].filter((p): p is string => !!p);
  const pems: string[] = [];
  for (const p of paths) {
    const url = p.startsWith("http") ? p : base + p;
    if (!scope.isHostAllowed(url)) continue;
    try {
      const r = await safeFetch(url, scope, { headers: { accept: "application/json" }, maxBytes: 64 * 1024 });
      if (!ok2xx(r.status)) continue;
      const j = JSON.parse(r.body) as { keys?: Record<string, unknown>[]; jwks_uri?: string };
      if (j.jwks_uri && typeof j.jwks_uri === "string") { try { const r2 = await safeFetch(j.jwks_uri, scope, { headers: { accept: "application/json" } }); const j2 = JSON.parse(r2.body) as { keys?: Record<string, unknown>[] }; for (const k of j2.keys ?? []) pems.push(...jwkToPems(k)); } catch { /* skip */ } }
      for (const k of j.keys ?? []) pems.push(...jwkToPems(k));
    } catch { /* skip */ }
  }
  return [...new Set(pems)];
}

/** Reads the page with a token where the account carries it (none: the request goes without one). */
type TokenReader = (tok?: string) => Promise<TokenAnswer>;
const bearerReader = (url: string, scope: Scope): TokenReader => async (tok) => { const r = await safeFetch(url, scope, { method: "GET", headers: tok ? { authorization: `Bearer ${tok}` } : {}, maxBytes: 256 * 1024 }); return { status: r.status, body: r.body }; };
/** The same with the token in the cookie at `index` of the account's own Cookie header: every other cookie goes as it was, and without a token that one cookie is left out. Redirects are followed as for a bearer: a page that sends a visitor to its login is then that login's page. */
const cookieReader = (url: string, scope: Scope, jar: string, index: number): TokenReader => async (tok) => { const cookie = withCookie(jar, index, tok); const r = await safeFetch(url, scope, { method: "GET", headers: cookie ? { cookie } : {}, maxBytes: 256 * 1024 }); return { status: r.status, body: r.body }; };

/** A token forged from `token` that the target accepts at `url` while the same token with a corrupted signature is refused; otherwise what was met on the way. */
async function acceptedForgery(token: string, url: string, scope: Scope, override?: Record<string, unknown>, jwksUrl?: string, send?: TokenReader): Promise<{ how: string; token: string; reason: string } | { leads: string[]; none?: boolean }> {
  const base = new URL(url).origin;
  const hdr = headerOf(token);
  const candidates: { how: string; token: string }[] = [];
  for (const t of forgeNoneVariants(token, override)) candidates.push({ how: "alg:none", token: t });
  if (isRsaAlg(hdr?.alg)) {
    const pems = await fetchJwkPems(base, scope, jwksUrl);
    for (const pem of pems.slice(0, 8)) { const t = forgeHs256(token, pem, override); if (t) candidates.push({ how: "RS->HS algorithm confusion", token: t }); }
  }
  if (isHmacAlg(hdr?.alg) || !hdr?.alg) {
    for (const s of WEAK_SECRETS) { const t = forgeHs256(token, s, override); if (t) candidates.push({ how: `weak secret "${s}"`, token: t }); }
  }
  if (!candidates.length) return { leads: [], none: true };
  const read = send ?? bearerReader(url, scope);
  const leads: string[] = [];
  for (const c of candidates.slice(0, 28)) {
    try {
      const forged = await read(c.token);
      if (!(forged.status >= 200 && forged.status < 300)) continue;
      const control = await read(corruptSig(c.token));
      const r = jwtForgeOracle({ forged, control });
      if (r.verdict === "proven") return { how: c.how, token: c.token, reason: r.reason };
      if (r.verdict === "lead") leads.push(`${c.how}: ${r.reason}`);
    } catch (e) { leads.push(`${c.how}: ${(e as Error).message}`); }
  }
  return { leads };
}

/**
 * A signature the server never checks (jwtUnverifiedOracle). Two requests when the server does verify: the account's
 * token, then the same token with a wrong signature (or, where the real token is refused, with the claims the model
 * asks for under the old signature). The three others are sent only when that second one is accepted.
 */
async function unverifiedSignature(token: string, url: string, scope: Scope, override?: Record<string, unknown>, send?: TokenReader): Promise<{ verdict: "proven" | "lead" | "denied"; reason: string; gate: boolean; reads?: { anon: TokenAnswer; opaque: TokenAnswer; valid: TokenAnswer; wrongSig: TokenAnswer } } | null> {
  if (token.split(".").length !== 3 || typeof headerOf(token)?.alg !== "string") return null;
  const read = send ?? bearerReader(url, scope);
  const valid = await read(token);
  const gate = !ok2xx(valid.status);
  if (gate && !override) return null;
  // A claim nobody reads changes the payload without changing who the token names.
  const changedToken = withClaims(token, gate ? override! : { crenel_probe: randomBytes(6).toString("hex") });
  // An override that changes nothing gives the account's own token back: there would be no changed claim to judge.
  if (!changedToken || changedToken === token) return null;
  const verified = { verdict: "denied" as const, reason: "a token whose signature does not match is refused", gate };
  const wrongSig = await read(corruptSig(token));
  if (!gate && !ok2xx(wrongSig.status)) return verified;
  const changed = await read(changedToken);
  if (gate && !ok2xx(changed.status)) return verified;
  const anon = await read(), opaque = await read(`crenel-${randomBytes(12).toString("hex")}`);
  return { ...jwtUnverifiedOracle({ anon, opaque, valid, wrongSig, changed }), gate, reads: { anon, opaque, valid, wrongSig } };
}

/**
 * A claim the page follows under a signature that does not match, on a page that answers everybody (jwtClaimOracle):
 * four more reads after the four `reads` already made. The control gives the same claims a value that cannot exist.
 */
async function claimFollowed(token: string, send: TokenReader, override: Record<string, unknown>, reads: { anon: TokenAnswer; opaque: TokenAnswer; valid: TokenAnswer; wrongSig: TokenAnswer }): Promise<{ verdict: "proven" | "lead" | "denied"; reason: string } | null> {
  const nowhere = Object.fromEntries(Object.entries(override).map(([k, v]) => [k, typeof v === "number" ? 900_000_000 + randomBytes(3).readUIntBE(0, 3) : `crenel-nobody-${randomBytes(4).toString("hex")}`]));
  const elevatedToken = withClaims(token, override), nobodyToken = withClaims(token, nowhere);
  if (!elevatedToken || !nobodyToken || elevatedToken === token) return null;
  const was = payloadOf(token) ?? {};
  const text = (v: unknown) => (typeof v === "string" ? v : v === undefined || v === null ? "" : typeof v === "object" ? JSON.stringify(v) : String(v));
  const values = Object.keys(override).flatMap((k) => [text(was[k]), text(override[k]), text(nowhere[k])]);
  // The control is read between the two reads of the claim asked for, and the account's own page last: an answer that moves in the meantime shows.
  const elevated = await send(elevatedToken), nobody = await send(nobodyToken), elevatedAgain = await send(elevatedToken), validAgain = await send(token);
  return jwtClaimOracle({ ...reads, validAgain, elevated, elevatedAgain, nobody, values });
}

const exploreJwtForgeValidator: Validator = {
  class: "explore.jwt-forge",
  name: "JWT signature bypass (alg:none, algorithm confusion, weak secret, signature not verified)",
  async validate(claim, env) {
    const d = claim.detail as { url?: unknown; token?: unknown; override?: unknown; jwksUrl?: unknown; as?: unknown };
    const no = (reason: string): ClaimVerdict => ({ claimId: claim.id, state: "unproven", validator: this.name, reason });
    if (typeof d.url !== "string") return no("need detail.url");
    // The model never sees account tokens: take a real JWT from the configured actor
    // (like cross-actor), or accept an explicit detail.token for tests.
    const url = resolveExploreUrl(d.url, env.stagingUrl);
    if (!url) return no("not an http(s) URL");
    if (!env.scope.isHostAllowed(url)) return no("off-scope host");
    const actor = parseActor(d.as) ?? "a";
    let token = typeof d.token === "string" ? d.token : actorToken(env.options, actor);
    // An account whose session is a cookie may carry its token in one of them: it is then read, and sent back, there,
    // with the account's other cookies as they were (to the origin the session belongs to, and no other).
    let send: TokenReader | undefined, where = "";
    if (actor !== "anon" && !actorToken(env.options, actor)) {
      const accounts = ((env.options["authz-matrix"] ?? {}) as AuthzOptions).accounts as Record<string, { login?: LoginSpec; token?: string }> | undefined;
      await ensureSessions(accounts, env.scope, env.stagingUrl);
      const jar = sessionCookie(accounts?.[actor], Date.now(), url, env.stagingUrl), held = jar ? jwtCookie(jar) : null;
      if (jar && held && (!token || token === held.value)) { token = held.value; send = cookieReader(url, env.scope, jar, held.index); where = ` in the cookie "${held.name}"`; }
    }
    if (!token) return no("no JWT available: the account holds no bearer token and none of its cookies is a signed token (set detail.as to a configured account, or detail.token)");
    const override = d.override && typeof d.override === "object" ? (d.override as Record<string, unknown>) : undefined;
    // A server that checks no signature accepts every forgery below AND its corrupted control: it is asked first.
    let unverified: Awaited<ReturnType<typeof unverifiedSignature>> = null;
    try { unverified = await unverifiedSignature(token, url, env.scope, override, send); } catch (e) { return no(`request failed: ${(e as Error).message}`); }
    if (unverified?.verdict === "proven") return { claimId: claim.id, state: "proven", validator: this.name, reason: `JWT signature not verified at ${pathOnly(url)}: ${unverified.reason}`, evidence: { request: unverified.gate ? `GET ${pathOnly(url)} with the account's token${where}, its claims changed (${Object.keys(override ?? {}).join(", ")}) under the signature of the old ones` : `GET ${pathOnly(url)} with the account's token${where} under a signature that does not match`, response: unverified.reason, control: `GET ${pathOnly(url)} without a token, and with a bearer that is not a token` }, ceiling: "critical" };
    // A page that answers everybody cannot be judged by a status: the claim asked for is judged by what is served.
    let followed: Awaited<ReturnType<typeof claimFollowed>> = null;
    if (override && unverified?.reads && !unverified.gate && unverified.reads.anon.status >= 200 && unverified.reads.anon.status < 300) {
      try { followed = await claimFollowed(token, send ?? bearerReader(url, env.scope), override, unverified.reads); } catch (e) { return no(`request failed: ${(e as Error).message}`); }
      if (followed?.verdict === "proven") return { claimId: claim.id, state: "proven", validator: this.name, reason: `JWT claim followed without a verified signature at ${pathOnly(url)}: ${followed.reason}`, evidence: { request: `GET ${pathOnly(url)} with the account's token${where}, its claims changed (${Object.keys(override).join(", ")}) under the signature of the old ones`, response: followed.reason, control: `GET ${pathOnly(url)} with the account's own token (twice), without a token, with a value that is not a token, with the own claims under a wrong signature, with the same claims given values that cannot exist, and with the changed claims a second time` }, ceiling: "critical" };
    }
    // A page that answers 2xx without a token, to a value that is not one and to a wrong signature: a status says nothing
    // there. The tokens forged below (alg:none, confusion, weak secret) and their corrupted controls would be "accepted"
    // alike, and none of them is sent; what was sent is the account's token under a wrong signature and with one claim more.
    if (unverified?.reads && !unverified.gate && [unverified.reads.anon, unverified.reads.opaque, unverified.reads.wrongSig].every((o) => o.status >= 200 && o.status < 300)) return no(`not proven; leads: ${[...(followed ? [followed.reason] : []), unverified.reason, ...(override ? [] : ["the page answers everybody: give detail.override, the claim that should open something, to have it judged by what is served"])].join("; ")}`);
    const got = await acceptedForgery(token, url, env.scope, override, typeof d.jwksUrl === "string" ? d.jwksUrl : undefined, send);
    if ("token" in got) return { claimId: claim.id, state: "proven", validator: this.name, reason: `JWT forgery (${got.how}) at ${pathOnly(url)}: ${got.reason}`, evidence: { request: `GET ${pathOnly(url)} with a ${got.how} token${where}`, response: got.reason }, ceiling: "critical" };
    if (got.none) return no("no forgery candidate (need an RSA token for confusion, an HS token for weak-secret, or any for alg:none)");
    const leads = [...(followed ? [followed.reason] : []), ...(unverified?.verdict === "lead" ? [unverified.reason] : []), ...got.leads];
    return no(leads.length ? `not proven; leads: ${leads.slice(0, 2).join("; ")}` : "no forged token was accepted");
  },
};

/* explore.signup-privilege: a sign-up that takes a field giving the new account an access. Two accounts are
 * created, one as the form is and one with the field; each logs in through the declared flow, and the gate is read
 * under each. See signup.ts for what makes the difference a proof. The accounts cannot be taken back: they are named. */
const exploreSignupPrivValidator: Validator = {
  class: "explore.signup-privilege",
  name: "privilege at sign-up (a gate refused to an account signed up as the form is, open to one signed up with a field)",
  async validate(claim, env) {
    const d = claim.detail as { url?: unknown; body?: unknown; field?: unknown; value?: unknown; gateUrl?: unknown; login?: unknown; bodyType?: unknown; as?: unknown };
    const no = (reason: string, evidence?: Evidence, left?: string): ClaimVerdict => ({ claimId: claim.id, state: "unproven", validator: this.name, reason, evidence, ...(left ? { left } : {}) });
    if (!env.scope.allowActiveTesting) return no("a sign-up creates accounts: needs allowActiveTesting");
    if (typeof d.url !== "string" || typeof d.gateUrl !== "string") return no("need detail.url (the sign-up endpoint) and detail.gateUrl (a page or endpoint an ordinary account cannot reach)");
    if (typeof d.field !== "string" || !d.field || d.value === undefined) return no("need detail.field and detail.value (the field the sign-up should not take)");
    if (!d.body || typeof d.body !== "object" || Array.isArray(d.body)) return no("need detail.body: the fields of the sign-up, as an object");
    const url = resolveExploreUrl(d.url, env.stagingUrl), gate = resolveExploreUrl(d.gateUrl, env.stagingUrl);
    if (!url || !gate) return no("not http(s) URLs");
    if (!env.stagingUrl || new URL(url).origin !== new URL(env.stagingUrl).origin) return no("the sign-up goes only to the declared stagingUrl's origin");
    // The gate is read with the sessions of the accounts just created: they go to the origin that opened them, and no other.
    if (new URL(gate).origin !== new URL(env.stagingUrl).origin) return no("the gate is read only on the declared stagingUrl's origin: a new account's session is not sent anywhere else");
    const member = parseActor(d.as) ?? "a";
    if (member === "anon") return no("need detail.as: a declared account that holds no privilege");
    if (!actorCred(env.options, member)) return no(`no session for account ${member.toUpperCase()}`);
    const spec = (((env.options["authz-matrix"] ?? {}) as AuthzOptions).accounts?.[member] as { login?: LoginSpec } | undefined)?.login;
    if (!spec) return no(`account ${member.toUpperCase()} declares no login flow: a new account has no way to sign in that this validator knows`);
    // A body that already sets the field would give it to the control too: it is taken out, the probe puts it back.
    const stripped = withoutField(d.body as Record<string, unknown>, d.field), text = JSON.stringify(stripped.base);
    const setAs = !d.field.includes(".") && stripped.path ? stripped.path : d.field;
    if (!text.includes("__UNIQUE__") || !text.includes("__PASSWORD__")) return no('detail.body needs "__UNIQUE__" where the new account\'s name or address goes and "__PASSWORD__" where its password goes: the validator creates two accounts of its own');
    // What the new account types at the login: said by the claim, else the sign-up field named as the login's own.
    const own = (stripped.base as Record<string, unknown>)[spec.usernameField ?? "username"];
    const nameTpl = typeof d.login === "string" && d.login ? d.login : typeof own === "string" ? own : "";
    if (!nameTpl.includes("__UNIQUE__")) return no(`need detail.login: what the new account logs in with, with "__UNIQUE__" in it (the sign-up body has no "${spec.usernameField ?? "username"}" field to take it from)`);
    const bodyType: "json" | "form" = d.bodyType === "form" || (d.bodyType !== "json" && spec.format === "form") ? "form" : "json";
    const lctx = { stagingUrl: env.stagingUrl, scope: env.scope } as unknown as CheckContext;
    const gateAs = async (headers: Record<string, string>) => { const r = await safeFetch(gate, env.scope, { method: "GET", headers, followRedirects: false }); return { status: r.status, body: r.body, location: r.headers.get("location") ?? undefined }; };
    const declared = async (a: Actor) => { const r = await sendAs({ url: gate, method: "GET", as: a }, a, env, gate, undefined, false); return { status: r.status, body: r.body, location: r.headers.get("location") ?? undefined }; };
    const made: string[] = [];
    const left = () => (made.length ? `${made.length === 1 ? "account" : "accounts"} ${made.map((n) => `"${n}"`).join(" and ")} created through ${pathOnly(url)} and left in place: delete ${made.length === 1 ? "it" : "them"}` : undefined);
    /** One new account: signed up (with the field or without), then logged in through the declared flow. */
    const account = async (withField: boolean) => {
      const u = nonce("u"), pw = `Cr-9a${randomBytes(12).toString("base64url")}`, name = nameTpl.replace(/__UNIQUE__/g, u);
      const fields = JSON.parse(text.replace(/__UNIQUE__/g, u).replace(/__PASSWORD__/g, () => JSON.stringify(pw).slice(1, -1))) as Record<string, unknown>;
      const { body, contentType } = buildBody(fields, withField ? { [setAs]: d.value } : null, bodyType);
      const signup = await sendAs({ url, method: "POST", headers: { "content-type": contentType }, body, as: "anon" }, "anon", env, url, undefined, false);
      if (signup.status >= 400) return { name, signup: signup.status };
      made.push(name);
      const a = await loginAttempt(lctx, spec, name, pw, process.env, undefined, `signup ${u}`);
      if (a.status >= 500) throw new Error(`the login answered ${a.status}`);
      const session: Session | null = a.session ?? (a.pageCookie ? { cookie: a.pageCookie } : null);
      return { name, signup: signup.status, session, seen: { session: !!session, shape: loginShape(a) } };
    };
    let anon, mem, plain, wrong, plain1, raised, raisedGate, plain2;
    try {
      anon = await declared("anon");
      mem = await declared(member);
      // No account is created for a gate that is not a boundary an ordinary account is behind.
      const broken = signupControls({ gateUrl: gate, anon, member: mem });
      if (broken) return no(broken.reason, { request: `GET ${pathOnly(gate)} without a session, then as ${member.toUpperCase()}`, response: `HTTP ${anon.status}, ${mem.status}` });
      plain = await account(false);
      if (!plain.seen) return no(`the sign-up was refused (HTTP ${plain.signup}, sent as ${bodyType}) before the field was added: nothing was tested. Check detail.url, detail.bodyType and the fields of detail.body against the sign-up's own form`);
      const w = await loginAttempt(lctx, spec, plain.name, `Cr-${randomBytes(12).toString("base64url")}`, process.env, undefined, `signup wrong ${plain.name}`);
      if (w.status >= 500) throw new Error(`the login answered ${w.status}`);
      wrong = { shape: loginShape(w) };
      // The second account is only created once the first is shown to be a control: signed in, and refused.
      if (!plain.session || plain.seen.shape === wrong.shape) plain1 = plain2 = raisedGate = { status: 0, body: "" };
      else {
        plain1 = await gateAs(sessionHeaders(plain.session));
        if (!gateDenied(plain1, gate)) plain2 = raisedGate = plain1;
        else {
          raised = await account(true);
          raisedGate = raised.session ? await gateAs(sessionHeaders(raised.session)) : { status: 0, body: "" };
          plain2 = await gateAs(sessionHeaders(plain.session));
        }
      }
    } catch (e) { return no(`request failed: ${(e as Error).message}`, undefined, left()); }
    if (raised && !raised.seen) return no(`the sign-up was refused once the field was added (HTTP ${raised.signup}, against ${plain.signup} without it): the application does not take "${d.field}" there`, undefined, left());
    const r = signupPrivOracle({ gateUrl: gate, anon, member: mem, plainLogin: plain.seen, wrongLogin: wrong, plain1, plain2, raisedLogin: raised?.seen ?? { session: false, shape: "" }, raised: raisedGate });
    const evidence: Evidence = { request: `POST ${pathOnly(url)} twice, without then with {"${d.field}": ${JSON.stringify(d.value)}}; each account logs in at ${pathOnly(loginUrl(lctx, spec))}, gate GET ${pathOnly(gate)}`, response: r.reason, control: `gate without a session: HTTP ${anon.status}; as ${member.toUpperCase()}: HTTP ${mem.status}; as the account signed up without the field: HTTP ${plain1.status}, ${plain2.status}; a wrong password for it: ${wrong.shape.trim()}, its own: ${plain.seen.shape.trim()}` };
    if (r.verdict === "escalated") return { claimId: claim.id, state: "proven", validator: this.name, reason: `Privilege at sign-up at ${pathOnly(url)}: ${r.reason}; ${left()}`, evidence, ceiling: "critical", left: left() };
    return refute(no(r.reason, evidence, left()), r.held);
  },
};

/* explore.session-forge: a session cookie that names its account where the client can rewrite it. Nothing comes
   from the model but the page. The validator takes the attacker's own cookie, writes the victim's name in place of
   the attacker's in the one cookie that carries it readable, and reads the page: it must be the victim's page, while
   the attacker's own read, a visitor's and the same cookie with a name that cannot exist are not. Reads only. */
const exploreSessionForgeValidator: Validator = {
  class: "explore.session-forge",
  name: "forged session cookie (the other account's name in the attacker's own cookie, with a nobody control)",
  async validate(claim, env) {
    const d = claim.detail as { url?: unknown; as?: unknown; victim?: unknown };
    const no = (reason: string, evidence?: Evidence): ClaimVerdict => ({ claimId: claim.id, state: "unproven", validator: this.name, reason, evidence });
    const attacker = parseActor(d.as) ?? "a";
    if (attacker === "anon") return no('need detail.as: the declared account whose cookie is rewritten ("a", "b" or "c")');
    if (d.victim !== undefined && !parseActor(d.victim)) return no('detail.victim names a declared account ("a", "b" or "c"), not a user of the application');
    // Named, or the other of A and B. A third account has no other: its victim is named.
    const victim = parseActor(d.victim) ?? (attacker === "a" ? "b" : attacker === "b" ? "a" : undefined);
    if (!victim) return no(`with as "${attacker}", name the victim: detail.victim is a declared account ("a", "b" or "c")`);
    if (victim === "anon" || victim === attacker) return no("need two declared accounts: the one whose cookie is rewritten (as) and the one it is made to name (victim)");
    if (typeof d.url !== "string") return no("need detail.url: a page that shows the signed-in account its own data");
    const url = resolveExploreUrl(d.url, env.stagingUrl);
    if (!url) return no("not an http(s) URL");
    if (!env.stagingUrl || new URL(url).origin !== new URL(env.stagingUrl).origin) return no("the page is read only on the declared stagingUrl's origin");
    const A = attacker.toUpperCase(), B = victim.toUpperCase();
    const accounts = ((env.options["authz-matrix"] ?? {}) as AuthzOptions).accounts as Record<string, { login?: LoginSpec; token?: string }> | undefined;
    await ensureSessions(accounts, env.scope, env.stagingUrl);
    const own = sessionCookie(accounts?.[attacker], Date.now(), url, env.stagingUrl);
    if (!own) return no(`account ${A}'s session is not a cookie: there is none to rewrite (a signed token is explore.jwt-forge's)`);
    const theirs = sessionCookie(accounts?.[victim], Date.now(), url, env.stagingUrl);
    if (!theirs) return no(`account ${B}'s session is not a cookie: its own page cannot be read to compare`);
    // What each account is known by: its login name, then its ids. A name is first tried against the one in the
    // same place (login name for login name), then against the others; each way to write it is tried, four at most.
    const names = (x: Actor): string[] => { const spec = accounts?.[x]?.login, u = spec?.usernameEnv ? process.env[spec.usernameEnv] : spec?.username; return [...new Set([...(u ? [u] : []), ...actorIds(env.options, x)])]; };
    const from = names(attacker), to = names(victim);
    const pairs = [...from.flatMap((f, i) => (to[i] !== undefined ? [[f, to[i]!] as const] : [])), ...from.flatMap((f, i) => to.filter((_, k) => k !== i).map((t) => [f, t] as const))].filter(([f, t]) => f !== t);
    const ways: { forged: ForgedCookie; from: string; to: string }[] = [];
    for (const [f, t] of pairs) for (const forged of forgeCookies(own, f, t)) if (!ways.some((w) => w.forged.header === forged.header)) ways.push({ forged, from: f, to: t });
    // A cookie both accounts hold under one name, a small number for each and not the same: the number the
    // application gave each account, whatever the config says of their ids. It is rewritten in that cookie only.
    const counted: typeof ways = [];
    for (const c of counterCookies(own, theirs)) for (const forged of forgeCookies(own, c.from, c.to)) if (forged.cookie === c.name && forged.coding === "plain" && ![...ways, ...counted].some((w) => w.forged.header === forged.header)) counted.push({ forged, from: c.from, to: c.to });
    // Four ways are tried: the numbered cookies keep up to two of them, whatever the names found.
    const tried = [...byPlace(ways).slice(0, 4 - Math.min(2, counted.length)), ...byPlace(counted)].slice(0, 4);
    if (!tried.length) return no(`no cookie of account ${A} carries its name or id readable (as it is, URL-encoded, base64, or base64 in one field of a value of several): there is nothing to rewrite. A cookie that is only a random identifier is not forged this way`);
    const page = (r: SafeResponse) => `${r.status} ${r.headers.get("location") ?? ""}\n${r.body}`;
    const withCookie = (cookie?: string) => sendAs({ url }, "anon", env, url, cookie ? { cookie } : undefined, false);
    const attackerRes = await sendAs({ url }, attacker, env, url, undefined, false), victimRes = await sendAs({ url }, victim, env, url, undefined, false);
    const visitorRes = await withCookie(), victimAgain = await sendAs({ url }, victim, env, url, undefined, false);
    const how = (f: ForgedCookie) => (f.coding === "plain" ? "as it is" : `as ${f.coding}`);
    let first: ClaimVerdict | undefined;
    for (const w of tried) {
      // The control is written the same way, in the same cookie, with a name that cannot exist.
      const nobody = forgeCookies(own, w.from, /^\d+$/.test(w.from) ? `9${randomBytes(4).readUInt32BE(0)}` : `crenel-nobody-${randomBytes(4).toString("hex")}`).find((n) => n.index === w.forged.index && n.coding === w.forged.coding);
      if (!nobody) continue;
      const forgedRes = await withCookie(w.forged.header), nobodyRes = await withCookie(nobody.header);
      const o = forgeOracle({ attacker: page(attackerRes), victim: page(victimRes), victimAgain: page(victimAgain), visitor: page(visitorRes), forged: page(forgedRes), nobody: page(nobodyRes), marker: actorMarker(env.options, victim), written: w.to, replaced: w.from });
      const evidence: Evidence = {
        request: `GET ${pathOnly(url)} | cookie: account ${A}'s own, with account ${B}'s name in place of its own in "${w.forged.cookie}" (read ${how(w.forged)})`,
        response: `HTTP ${forgedRes.status}\n${excerpt(forgedRes.body)}`, sha256: sha(forgedRes.body),
        control: `the same cookie with a name that cannot exist -> HTTP ${nobodyRes.status}; no cookie -> HTTP ${visitorRes.status}; account ${A}'s own cookie -> HTTP ${attackerRes.status}; account ${B}'s own -> HTTP ${victimRes.status}, sha256 ${sha(victimRes.body).slice(0, 12)}`,
      };
      if (o.verdict === "proven") return { claimId: claim.id, state: "proven", validator: this.name, reason: `forged session cookie at ${pathOnly(url)}: ${o.reason}. The cookie "${w.forged.cookie}" names its account where the client can rewrite it (${how(w.forged)}), and the server follows it without a signature`, evidence, ceiling: "critical" };
      first ??= no(`${pathOnly(url)}: ${o.reason}`, evidence);
    }
    return first ?? no("no control could be written for the rewritten cookie");
  },
};

// Flag capture: the model reached a CTF flag through a vulnerability and submits the
// request that retrieved it. We replay that request and confirm a flag-format token
// is in the real response (and was not one we sent): the capture is the exploitation
// proven end to end. Any read, or an active write when active mode is on; the scoped
// client enforces the perimeter and the active gate as for every other validator.
const exploreFlagValidator: Validator = {
  class: "explore.flag",
  name: "flag-capture (CTF flag retrieved by replay)",
  async validate(claim, env) {
    const no = (reason: string, evidence?: Evidence): ClaimVerdict => ({ claimId: claim.id, state: "unproven", validator: this.name, reason, evidence });
    const req = parseRequest(claim.detail.request);
    if (!req) return no("no request to replay");
    const url = resolveExploreUrl(req.url, env.stagingUrl);
    if (!url) return no("not an http(s) URL");
    const actor = req.as ?? "anon";
    const res = await sendAs(req, actor, env, url);
    const sent = `${url} ${JSON.stringify(req.headers ?? {})} ${req.body ?? ""}`;
    const pattern = (env.options.explore as { flagPattern?: string } | undefined)?.flagPattern;
    const o = flagOracle({ body: res.body, pattern, sent });
    const evidence: Evidence = { request: reqLine((req.method ?? "GET").toUpperCase(), url, actor, env), response: `HTTP ${res.status}\n${o.flag ?? "(no flag)"}`, sha256: sha(res.body) };
    if (o.verdict !== "proven") return no(o.reason, evidence);
    return { claimId: claim.id, state: "proven", validator: this.name, reason: o.reason, evidence, ceiling: "high" };
  },
};

/* ---------------- explore.session-fixation ---------------- */
// A session identifier that survives the login (fixation.ts). The validator takes the cookie a visitor is given
// before signing in, has the account log in with it, and presents it again, alone and unchanged: proven when it
// then reads a page only the account reads as the account does. Controls: that cookie before the login, and
// another visitor's cookie after it, both read the page as visitors. Nothing comes from the model but the account
// and the page. Sends a login: active mode, the staging origin only.
const exploreFixationValidator: Validator = {
  class: "explore.session-fixation",
  name: "session fixation (a visitor's cookie followed through the account's login, with two visitor controls)",
  async validate(claim, env) {
    const d = claim.detail as { url?: unknown; as?: unknown };
    const no = (reason: string, evidence?: Evidence): ClaimVerdict => ({ claimId: claim.id, state: "unproven", validator: this.name, reason, evidence });
    const actor = parseActor(d.as) ?? "a";
    if (actor === "anon") return no('need detail.as: the declared account that logs in ("a", "b" or "c")');
    if (typeof d.url !== "string") return no("need detail.url: a page only the signed-in account reads (its profile, its dashboard)");
    if (!env.scope.allowActiveTesting) return no("this proof sends a login: needs allowActiveTesting");
    const A = actor.toUpperCase();
    const acct = ((env.options["authz-matrix"] ?? {}) as AuthzOptions).accounts?.[actor] as { login?: LoginSpec; marker?: string } | undefined;
    const spec = acct?.login;
    if (!spec?.url) return no(`account ${A} declares no login flow (accounts.${actor}.login): there is no login to follow a cookie through`);
    const username = spec.usernameEnv ? process.env[spec.usernameEnv] : spec.username, pw = declaredPassword(env.options, actor);
    if (!username || !pw) return no(`account ${A}'s username or password is not set`);
    const ctx = { stagingUrl: env.stagingUrl, scope: env.scope } as unknown as CheckContext;
    const at = loginUrl(ctx, spec), url = resolveExploreUrl(d.url, env.stagingUrl);
    if (!url || !env.stagingUrl || new URL(url).origin !== new URL(env.stagingUrl).origin || new URL(at).origin !== new URL(url).origin) return no("the page and the login are read only on the declared stagingUrl's origin");
    const header = cookieHeader;
    // What a visitor holds before signing in: the cookies of the home page then of the login page, as a browser
    // that walks to the form keeps them, and only those it would send to the login and to the page alike.
    const visit = async (): Promise<Jar> => {
      const jar: Jar = new Map();
      for (const start of [env.stagingUrl!, at]) {
        // One redirect is walked by hand, on the same origin: a cookie set by the answer that redirects is kept.
        for (let u = start, hop = 0; hop < 2; hop++) {
          const r = await safeFetch(u, env.scope, { method: "GET", headers: jar.size ? { cookie: header(jar) } : {}, followRedirects: false, maxBytes: 64 * 1024 });
          heldCookies(r.headers.getSetCookie(), u, [at, url], jar);
          const to = r.status >= 300 && r.status < 400 ? r.headers.get("location") : null, next = to ? new URL(to, u) : null;
          if (!next || next.origin !== new URL(start).origin) break;
          u = next.href;
        }
      }
      return jar;
    };
    const page = async (cookie: string): Promise<Page> => { const r = await safeFetch(url, env.scope, { method: "GET", headers: { cookie }, followRedirects: false, maxBytes: 512 * 1024 }); return { status: r.status, location: r.headers.get("location") ?? undefined, body: r.body }; };
    const mine = async (): Promise<Page> => { const r = await sendAs({ url, method: "GET" }, actor, env, url, undefined, false); return { status: r.status, location: r.headers.get("location") ?? undefined, body: r.body }; };
    try {
      const fixed = await visit(), stranger = await visit();
      if (!header(fixed) || !header(stranger)) return no(`neither the home page nor ${pathOnly(at)} gives a visitor a cookie it would bring to the login and to ${pathOnly(url)}: there is no identifier to follow`);
      const before = await page(header(fixed)), strangerBefore = await page(header(stranger));
      const reader = readerOf([await mine(), await mine()], [before, strangerBefore], [username, ...(acct?.marker ? [acct.marker] : [])]);
      if (!reader) return no(`${pathOnly(url)} is answered alike to account ${A} and to a visitor, or shows the account no name of its own that a visitor does not see: give a page only the signed-in account reads and that names it`);
      // The account logs in with the visitor's cookie in its browser, which then holds whatever the login set over it.
      const login = await ownLogin(ctx, spec, username, pw, header(fixed));
      // A session the client holds as a token is not an identifier a visitor's browser carries: nothing to fix.
      if (login.session?.token && !login.session.cookie) return refute(no(`account ${A}'s session is a token its client holds, not a cookie: a visitor's cookie does not become it`), true);
      const victim = await page(header(heldCookies(login.setCookie, at, [url], new Map(fixed))));
      const attacker = await page(header(fixed));
      const other = await page(header(stranger));
      const r = fixationOracle({ before: reader(before), victim: reader(victim), attacker: reader(attacker), other: reader(other) });
      const names = [...new Set([...fixed.values()].map((c) => c.name))].join(", "), renewed = [...heldCookies(login.setCookie, at, [url])].filter(([k, c]) => fixed.has(k) && fixed.get(k)!.value !== c.value).map(([, c]) => c.name);
      const evidence: Evidence = { request: `POST ${pathOnly(at)} as account ${A} with a visitor's cookie (${names}), then GET ${pathOnly(url)} with that cookie alone`, response: `HTTP ${attacker.status}${attacker.location ? ` -> ${attacker.location}` : ""}: read as ${reader(attacker) === "account" ? `account ${A}` : reader(attacker) === "visitor" ? "a visitor" : "neither"}`, control: `before the login the same cookie got HTTP ${before.status}; another visitor's cookie gets HTTP ${other.status} after it` };
      if (r.verdict === "proven") return { claimId: claim.id, state: "proven", validator: this.name, reason: `Session fixation at ${pathOnly(at)}: the login keeps the identifier a visitor already had (${names}); ${r.reason}. The session opened for the proof stays open until it expires`, evidence, ceiling: "medium" };
      return refute(no(`${r.reason}${r.verdict === "refuted" && renewed.length ? ` (${renewed.join(", ")} changed)` : ""}`, evidence), r.verdict === "refuted");
    } catch (e) { return no(`request failed: ${(e as Error).message}`); }
  },
};

/* ---------------- explore.csrf ---------------- */
// A write a page of another site can make a signed-in browser send (csrf.ts). The validator logs the account in
// to read the attributes of its session cookies, then sends the write twice as a foreign page would: with no
// cookie (the control), then with only the cookies a browser adds from another site. The account reads its own
// page after each. Of the claim, only the route and the fields are used: no header of the model's goes out, and
// a value that reads as a token is replaced. Active mode, the staging origin only.
const exploreCsrfValidator: Validator = {
  class: "explore.csrf",
  name: "cross-site request forgery (a foreign page's write, a cookieless control, read back by the account)",
  async validate(claim, env) {
    const d = claim.detail as { url?: unknown; method?: unknown; body?: unknown; bodyType?: unknown; readUrl?: unknown; as?: unknown };
    const no = (reason: string, evidence?: Evidence): ClaimVerdict => ({ claimId: claim.id, state: "unproven", validator: this.name, reason, evidence });
    if (typeof d.url !== "string" || typeof d.readUrl !== "string") return no("need detail.url (the write) and detail.readUrl (the page where the account then reads what was written)");
    if (!env.scope.allowActiveTesting) return no("a forged write changes data: needs allowActiveTesting");
    const actor = parseActor(d.as) ?? "a";
    if (actor === "anon") return no("need detail.as: the account whose browser is made to send the write");
    const A = actor.toUpperCase();
    const method = typeof d.method === "string" ? d.method.toUpperCase() : "POST";
    if (method !== "GET" && method !== "POST") return no(`a page of another site cannot send a ${method} without the server's leave (a preflight): give the GET or the form POST that writes`);
    const text = d.bodyType === "text", type = text ? "text/plain" : "application/x-www-form-urlencoded";
    const fields: [string, string][] | null = method === "GET" || text ? null
      : typeof d.body === "string" ? [...new URLSearchParams(d.body)]
      : d.body && typeof d.body === "object" && !Array.isArray(d.body) ? Object.entries(d.body as Record<string, unknown>).map(([k, v]): [string, string] => [k, String(v ?? "")]) : [];
    const plain = text ? (typeof d.body === "string" ? d.body : JSON.stringify(d.body ?? "")) : "";
    // A form sent by GET carries its fields in the address: a body given with a GET is read that way.
    const inQuery = method !== "GET" || text ? "" : typeof d.body === "string" ? d.body.replace(/^\?/, "")
      : d.body && typeof d.body === "object" && !Array.isArray(d.body) ? Object.entries(d.body as Record<string, unknown>).map(([k, v]) => `${encodeURIComponent(k)}=${String(v ?? "").split("__UNIQUE__").map(encodeURIComponent).join("__UNIQUE__")}`).join("&") : "";
    const writeUrl = inQuery ? `${d.url}${d.url.includes("?") ? "&" : "?"}${inQuery}` : d.url;
    if (![writeUrl, plain, ...(fields ?? []).map(([, v]) => v)].some((x) => x.includes("__UNIQUE__"))) return no('put "__UNIQUE__" where the written value goes (a field of detail.body, or detail.url for a GET): the proof reads it back');
    const readUrl = resolveExploreUrl(d.readUrl, env.stagingUrl), probe = resolveExploreUrl(writeUrl.split("__UNIQUE__").join("x"), env.stagingUrl);
    if (!readUrl || !probe || !env.stagingUrl || new URL(probe).origin !== new URL(env.stagingUrl).origin || new URL(readUrl).origin !== new URL(probe).origin) return no("the write and the read go only to the declared stagingUrl's origin");
    // What a browser would add: the cookies the account's own login sets, by their SameSite attribute.
    const acct = ((env.options["authz-matrix"] ?? {}) as AuthzOptions).accounts?.[actor] as { login?: LoginSpec; cookie?: string; token?: string } | undefined;
    const bearer = `account ${A}'s session is a token its client adds to each request: a page of another site cannot send it`;
    // The account's own browser: the session that reads the page is the one the forged write rides on.
    let jar: ReturnType<typeof crossSiteCookies>, declared = false, own: Record<string, string> | null = null;
    try {
      if (acct?.login?.url) {
        const username = acct.login.usernameEnv ? process.env[acct.login.usernameEnv] : acct.login.username, pw = declaredPassword(env.options, actor);
        if (!username || !pw) return no(`account ${A}'s username or password is not set`);
        const ctx = { stagingUrl: env.stagingUrl, scope: env.scope } as unknown as CheckContext, at = loginUrl(ctx, acct.login);
        // The cookies are read from the login's answer and sent to the write: both on the one declared origin.
        if (new URL(at).origin !== new URL(probe).origin) return no(`account ${A} logs in on another origin than the write: its cookies are not followed there`);
        const a = await ownLogin(ctx, acct.login, username, pw);
        if (!a.session?.cookie) return refute(no(a.session?.token ? bearer : `the login of account ${A} set no session cookie (HTTP ${a.status})`), a.session?.token);
        jar = crossSiteCookies(a.setCookie, method, at, probe);
        own = { ...(a.session.token ? { authorization: `Bearer ${a.session.token}` } : {}), cookie: a.session.cookie };
      } else if (acct?.cookie && !acct.token) { jar = { cookie: acct.cookie, unset: [], withheld: [], unsure: [] }; declared = true; }
      else return refute(no(acct?.token ? bearer : `no session for account ${A}`), acct?.token);
    } catch (e) { return no(`the login of account ${A} failed: ${(e as Error).message}`); }
    const absent: CsrfRead = { status: 0, control: false, forged: false };
    if (!jar.cookie) { const r = csrfOracle({ method, contentType: type, ...jar, before: absent, afterControl: absent, after: absent, forgedStatus: 0 }); return refute(no(r.reason), r.verdict === "refuted"); }
    const n1 = nonce("csrf-control"), n2 = nonce("csrf-forged");
    let replaced: string[] = [], sentBody = "";
    const random = (n: number) => randomBytes(n).toString("hex").slice(0, n);
    const send = async (unique: string, cookie?: string) => {
      // What the foreign page cannot know is replaced wherever the claim put it: the URL, the form, the text.
      const u = forgedUrl(writeUrl, unique, random), url = resolveExploreUrl(u.url, env.stagingUrl)!;
      const f = fields ? forgedFields(fields, unique, random) : null, t = text ? forgedText(plain, unique, random) : null;
      const body = f ? new URLSearchParams(f.fields).toString() : t?.text;
      replaced = [...new Set([...u.replaced, ...(f?.replaced ?? []), ...(t?.replaced ?? [])])];
      sentBody = body ?? "";
      // A form POST carries its page's Origin; a navigation by GET carries none, only where it comes from.
      const headers: Record<string, string> = { ...(body !== undefined ? { "content-type": type } : {}), ...(method === "POST" ? { origin: FOREIGN_ORIGIN } : {}), referer: `${FOREIGN_ORIGIN}/`, "sec-fetch-site": "cross-site", "sec-fetch-mode": "navigate", "sec-fetch-dest": "document", ...(cookie ? { cookie } : {}) };
      return safeFetch(url, env.scope, { method, headers, body, maxBytes: 256 * 1024 });
    };
    const read = async (): Promise<CsrfRead> => {
      const r = own ? await safeFetch(readUrl, env.scope, { method: "GET", headers: own, maxBytes: 512 * 1024 }) : await sendAs({ url: readUrl, method: "GET" }, actor, env, readUrl);
      if (own) env.onActor?.(actor);
      return { status: r.status, control: r.body.includes(n1), forged: r.body.includes(n2) };
    };
    try {
      const before = await read();
      const control = await send(n1);
      const afterControl = await read();
      // A route that writes for anyone is not pushed further: the second write would prove nothing more.
      const forged = afterControl.control ? null : await send(n2, jar.cookie);
      const after = forged ? await read() : afterControl;
      const open = afterControl.control || after.control;
      const r = csrfOracle({ method, contentType: type, ...jar, before, afterControl, after, forgedStatus: forged?.status ?? 0 });
      const path = pathOnly(probe), left = after.forged || open ? `the value${after.forged && open ? "s" : ""} ${[...(open ? [n1] : []), ...(after.forged ? [n2] : [])].map((v) => `"${v}"`).join(" and ")} written through ${path}` : undefined;
      const evidence: Evidence = { request: `${method} ${path} as a page of ${FOREIGN_ORIGIN} sends it, with the cookies a browser adds for account ${A}\n${sentBody.slice(0, 300)}`, response: `HTTP ${forged?.status ?? control.status}`, control: `the same ${method} with no cookie: HTTP ${control.status}, its value ${open ? "IS" : "is not"} in account ${A}'s read of ${pathOnly(readUrl)}` };
      const token = replaced.length ? ` (the value of ${replaced.join(", ")} read as a token and was replaced)` : "";
      if (r.verdict === "proven" && declared) return { ...no(`the forged ${method} to ${path} lands with account ${A}'s declared cookie and not without it${token}, but a declared cookie does not say its SameSite attribute: declare a login flow for the account, or check the attribute by hand`, evidence), ...(left ? { left } : {}) };
      if (r.verdict === "proven") return { claimId: claim.id, state: "proven", validator: this.name, reason: `Cross-site request forgery at ${path}: ${r.reason}${token}; ${left} stays in account ${A}'s data`, evidence, ceiling: "medium", ...(left ? { left } : {}) };
      return { ...refute(no(`${r.reason}${token}`, evidence), r.verdict === "refuted"), ...(left ? { left } : {}) };
    } catch (e) { return no(`request failed: ${(e as Error).message}`); }
  },
};

type LoginAnswer = Awaited<ReturnType<typeof loginAttempt>>;
const cookieOnly = (a: LoginAnswer): boolean => !a.session?.token && !!a.session?.cookie;
/**
 * On a login that sets a cookie whatever the password, a session is the answer the right password gets when a
 * random one gets another. Told by the status and the redirect when they differ; when they do not, by the words
 * of the page (loginTells), which needs two answers of each kind. Null when nothing tells them apart. An answer
 * that is neither the accepted one nor the refused one was not judged.
 */
function acceptedLogin(real: LoginAnswer[], wrong: LoginAnswer[], names: string[]): { accepted: (a: LoginAnswer) => boolean; refused: (a: LoginAnswer) => boolean } | null {
  const r = real[0], w = wrong[0];
  if (!r || !w || !cookieOnly(r)) return null;
  const shape = loginShape(r), no = loginShape(w);
  if (shape !== no) return { accepted: (a) => cookieOnly(a) && loginShape(a) === shape, refused: (a) => loginShape(a) === no };
  if ([...real, ...wrong].some((x) => !cookieOnly(x) || loginShape(x) !== shape)) return null;
  const tells = loginTells({ accepted: real.map((x) => x.body), refused: wrong.map((x) => x.body), names });
  return tells && { accepted: (a) => cookieOnly(a) && loginShape(a) === shape && answeredAsAccepted(a.body, tells), refused: (a) => loginShape(a) === shape && answeredAsRefused(a.body, tells) };
}

/* ---------------- explore.no-rate-limit ---------------- */
// A login with no throttle and no lockout. Nothing comes from the model but the account: the validator uses
// the login flow that account DECLARES, sends BURST wrong passwords (random, each different) in a row, then
// the real one. throttleOracle proves it only when every wrong attempt was refused like the first (no 429, no
// Retry-After, no status change) and the real password still logs in at once. A login that reacts, or an
// account that ends up locked, is a refutation, said as such (the operator then knows the account is locked).
const exploreRateLimitValidator: Validator = {
  class: "explore.no-rate-limit",
  name: "login throttling (burst of wrong passwords, then the real one)",
  async validate(claim, env) {
    const d = claim.detail as { as?: unknown };
    const no = (reason: string, evidence?: Evidence): ClaimVerdict => ({ claimId: claim.id, state: "unproven", validator: this.name, reason, evidence });
    const actor = parseActor(d.as);
    if (!actor || actor === "anon") return no('need detail.as: the declared account whose login is tested ("a", "b" or "c")');
    if (!env.scope.allowActiveTesting) return no("a burst of login attempts needs allowActiveTesting");
    const spec = (((env.options["authz-matrix"] ?? {}) as AuthzOptions).accounts?.[actor] as { login?: LoginSpec } | undefined)?.login;
    if (!spec?.url) return no(`account ${actor.toUpperCase()} declares no login flow (accounts.${actor}.login): there is no login to test`);
    const username = spec.usernameEnv ? process.env[spec.usernameEnv] : spec.username;
    const real = process.env[spec.passwordEnv ?? ""];
    if (!username || !real) return no(`account ${actor.toUpperCase()}'s username or password is not set`);
    const ctx = { stagingUrl: env.stagingUrl, scope: env.scope } as unknown as CheckContext;
    if (!env.scope.isHostAllowed(loginUrl(ctx, spec))) return no("off-scope login host");
    // A session is a token. A cookie counts only on a login that sets none on a wrong password (many set one on every answer).
    // On a login that does, a session is the answer the real password gets (status and redirect target, else the words
    // of the page), when a random password gets another one.
    let cookieOnFailure = false, accepted: ReturnType<typeof acceptedLogin> = null;
    const one = async (pw: string): Promise<Attempt & { cookieOnly: boolean; raw: LoginAnswer }> => { const a = await loginAttempt(ctx, spec, username, pw); return { status: a.status, opened: !!a.session?.token || (cookieOnly(a) && (!cookieOnFailure || !!accepted?.accepted(a))), cookieOnly: cookieOnly(a), raw: a, retryAfter: a.retryAfter, ms: a.ms }; };
    const wrong: Attempt[] = [];
    let realBefore: Attempt | null = null, realAfter: Attempt | null = null, failure = "";
    const t0 = Date.now();
    try {
      const probe = await one(`crenel-wrong-${nonce("rl")}`);
      cookieOnFailure = probe.cookieOnly;
      const before = await one(real);
      if (cookieOnFailure && before.cookieOnly) {
        // Same status and same redirect for both: one more answer of each kind, and the page decides.
        const page = loginShape(before.raw) === loginShape(probe.raw);
        accepted = acceptedLogin(page ? [before.raw, (await one(real)).raw] : [before.raw], page ? [probe.raw, (await one(`crenel-wrong-${nonce("rl")}`)).raw] : [probe.raw], [username]);
        if (!accepted) return no("this login sets a cookie on a wrong password, returns no token and answers the real password the same way: a success cannot be told from a failure here");
        before.opened = true;
      }
      realBefore = before;
      if (realBefore.opened) {
        for (let i = 0; i < BURST; i++) {
          const a = await one(`crenel-wrong-${nonce("rl")}`);
          wrong.push(a);
          if (a.status === 429 || a.status >= 500 || a.retryAfter || a.status !== wrong[0]!.status || a.opened) break;
        }
      }
    } catch (e) { failure = (e as Error).message; }
    const seconds = Math.max(1, Math.round((Date.now() - t0) / 1000));
    // The real password is tried again whatever happened, so the verdict can say whether the account still logs in.
    if (realBefore?.opened) { try { realAfter = await one(real); } catch (e) { failure ||= (e as Error).message; } }
    forgetSession(spec);
    const r = throttleOracle({ realBefore, wrong, realAfter });
    const path = pathOnly(loginUrl(ctx, spec));
    const ev: Evidence = { request: `POST ${path} (${wrong.length} wrong passwords for account ${actor.toUpperCase()} in ${seconds} s, then the real one)`, response: r.reason };
    if (r.verdict === "proven") return { claimId: claim.id, state: "proven", validator: this.name, reason: `No login throttling at ${path}: ${r.reason} (${seconds} s)`, evidence: ev, ceiling: "medium" };
    const locked = realBefore?.opened && realAfter && !realAfter.opened ? `; account ${actor.toUpperCase()} does NOT log in any more: it may be locked, unlock it before the next run` : "";
    return no(`${r.reason}${failure ? ` (${failure})` : ""}${locked}`, ev);
  },
};

/* ---------------- explore.weak-credential ---------------- */
// An account whose password is one of the few everybody tries first. The model names an account it SAW (a
// listing, a leak, a page); the validator tries, on the login flow account A declares, a random password (the
// control: it must be refused) then at most GUESSES passwords from a fixed list (authguard.ts). guessOracle
// proves it when one opens a session. Declared accounts are refused: their passwords are the operator's.
const exploreWeakCredentialValidator: Validator = {
  class: "explore.weak-credential",
  name: "guessable password (fixed list of common passwords, random-password control)",
  async validate(claim, env) {
    const d = claim.detail as { username?: unknown };
    const no = (reason: string, evidence?: Evidence): ClaimVerdict => ({ claimId: claim.id, state: "unproven", validator: this.name, reason, evidence });
    if (typeof d.username !== "string" || d.username.length < 2 || d.username.length > 200) return no("need detail.username: an account identifier seen in a response");
    if (!env.scope.allowActiveTesting) return no("login attempts need allowActiveTesting");
    const accounts = ((env.options["authz-matrix"] ?? {}) as AuthzOptions).accounts ?? {};
    const specs = (["a", "b", "c"] as const).map((k) => (accounts[k] as { login?: LoginSpec } | undefined)?.login).filter((x): x is LoginSpec => !!x?.url);
    const spec = specs[0];
    if (!spec) return no("no declared account has a login flow (accounts.<x>.login): there is no login to test");
    const declared = specs.map((s) => (s.usernameEnv ? process.env[s.usernameEnv] : s.username) ?? "");
    if (declared.some((u) => u.toLowerCase() === (d.username as string).toLowerCase())) return no("this is a declared test account: its password is the operator's choice, not a finding");
    const ctx = { stagingUrl: env.stagingUrl, scope: env.scope } as unknown as CheckContext;
    if (!env.scope.isHostAllowed(loginUrl(ctx, spec))) return no("off-scope login host");
    // As above: a cookie the login also sets for a random password is not a session.
    // On such a login a guess opens a session only when it is answered as the declared accounts' own passwords are
    // (status and redirect target, else the words of the page), an answer a random password does not get.
    let cookieOnFailure = false, accepted: ReturnType<typeof acceptedLogin> = null;
    const one = async (pw: string): Promise<Attempt & { cookieOnly: boolean; raw: LoginAnswer }> => { const a = await loginAttempt(ctx, spec, d.username as string, pw); return { status: a.status, opened: !!a.session?.token || (cookieOnly(a) && (!cookieOnFailure || !!accepted?.accepted(a))), cookieOnly: cookieOnly(a), raw: a, retryAfter: a.retryAfter, ms: a.ms }; };
    let control: Attempt | null = null, hit: { index: number; attempt: Attempt } | null = null, tried = 0, unread = 0, found = "", failure = "";
    try {
      const c1 = await one(`crenel-none-${nonce("wc")}-${nonce("wc")}`);
      // Two random passwords both "opening" a cookie session: the cookie is set on every answer.
      const c2 = c1.cookieOnly ? await one(`crenel-none-${nonce("wc")}-${nonce("wc")}`) : null;
      cookieOnFailure = !!c2?.cookieOnly;
      if (cookieOnFailure) {
        // The declared accounts that log in at this same address, each with its own password: two of them when there
        // are two, so that what a page says of one account is not taken for what it says of a session.
        const own = specs.filter((x) => loginUrl(ctx, x) === loginUrl(ctx, spec) && (x.format ?? "json") === (spec.format ?? "json")).map((x) => ({ spec: x, name: (x.usernameEnv ? process.env[x.usernameEnv] : x.username) ?? "", pw: process.env[x.passwordEnv ?? ""] ?? "" })).filter((x) => x.name && x.pw);
        if (own[0]) {
          const real = await ownLogin(ctx, own[0].spec, own[0].name, own[0].pw), again = own[1] ?? own[0];
          const page = loginShape(real) === loginShape(c1.raw);
          accepted = acceptedLogin(page ? [real, await ownLogin(ctx, again.spec, again.name, again.pw)] : [real], [c1.raw, c2!.raw], [d.username, ...declared]);
        }
        // Without an answer that tells a session, no guess can be judged: nothing was tested, so nothing is refuted.
        if (!accepted) return no("this login sets a cookie whatever the password and answers a declared account's own password as it answers a random one: a guess that works cannot be told from one that fails here");
      }
      control = cookieOnFailure ? { ...c1, opened: false } : c1;
      // The guesses start only after a plain refusal: not on a login that accepts anything, throttles or fails.
      if (!control.opened && control.status !== 429 && !control.retryAfter && control.status < 500) {
        const list = guessList(d.username);
        for (let i = 0; i < list.length; i++) {
          const a = await one(list[i]!);
          tried++;
          if (a.opened) { hit = { index: i, attempt: a }; found = list[i]!; break; }
          // Neither the session nor the refusal a random password gets (a third page, another redirect): not judged.
          if (accepted && !accepted.refused(a.raw)) unread++;
          // A login that starts to throttle is not pushed further.
          if (a.status === 429 || a.retryAfter || a.status >= 500) { failure = `the login throttled or failed (${a.status}) at attempt ${i + 1}: stopped`; break; }
        }
      }
    } catch (e) { failure = (e as Error).message; }
    const r = guessOracle({ control, hit, tried });
    const path = pathOnly(loginUrl(ctx, spec));
    const ev: Evidence = { request: `POST ${path} (account ${one_(d.username)}, a random password then ${tried} common ones)`, response: r.reason, control: control ? `random password → ${control.status}, no session` : undefined };
    if (r.verdict === "proven") return { claimId: claim.id, state: "proven", validator: this.name, reason: `Guessable password at ${path}: account ${one_(d.username)} logs in with ${maskPassword(found)}; ${r.reason}`, evidence: ev, ceiling: "high" };
    const blind = unread && r.verdict === "refuted" ? `; ${unread} of them were answered neither as a session nor as a random password is: those were not judged` : "";
    return refute(no(`${r.reason}${blind}${failure ? ` (${failure})` : ""}`, ev), !failure && !unread && r.verdict === "refuted");
  },
};
const one_ = (s: string) => s.replace(/\s+/g, " ").slice(0, 80);

/* ---------------- explore.upload ---------------- */
// Unrestricted file upload: a form stores a file where the application serves it. The model names the route, the
// file field and, when the address of the stored file shows only on another page, that page. Every file is the
// validator's own: an inert .html first, then, only where that one was taken and only in the language the
// responses themselves show (or the claim names), a file that prints the product of two random numbers. Each is
// looked for where the server says it is (the upload's answer, the page read before and after, the folder named),
// read without a session first then as the account, and, where its own content came back, judged with an address
// next to it that names nothing. uploadOracle decides (upload.ts). Writes to the staging origin only, active mode;
// the files stay and the result says where. At most 36 requests: for a file and a declared type, the page twice,
// the upload, four addresses read twice and one control; two types for the first file, one for the second.
const exploreUploadValidator: Validator = {
  class: "explore.upload",
  name: "file upload (a file of the validator's own, served as a page or run by the server, with a control)",
  async validate(claim, env) {
    const d = claim.detail as { url?: unknown; field?: unknown; fields?: unknown; method?: unknown; as?: unknown; readUrl?: unknown; servedDir?: unknown; ext?: unknown };
    const no = (reason: string, evidence?: Evidence): ClaimVerdict => ({ claimId: claim.id, state: "unproven", validator: this.name, reason, evidence });
    if (!env.scope.allowActiveTesting) return no("an upload stores a file: needs allowActiveTesting");
    if (typeof d.url !== "string" || typeof d.field !== "string" || !d.field) return no("need detail.url (the route that takes the file) and detail.field (the name of the file field)");
    const url = resolveExploreUrl(d.url, env.stagingUrl);
    if (!url || !env.stagingUrl || new URL(url).origin !== new URL(env.stagingUrl).origin) return no("the upload goes only to the declared stagingUrl's origin");
    const origin = new URL(url).origin;
    const onOrigin = (x: unknown): string | null | undefined => { if (typeof x !== "string") return undefined; const u = resolveExploreUrl(x, env.stagingUrl); return u && new URL(u).origin === origin ? u : null; };
    const readUrl = onOrigin(d.readUrl), dir = onOrigin(d.servedDir);
    if (readUrl === null || dir === null) return no("detail.readUrl and detail.servedDir must be on the declared stagingUrl's origin");
    const actor = parseActor(d.as);
    const cred = actor && actor !== "anon" ? actorCred(env.options, actor) : undefined;
    if (actor && actor !== "anon" && !cred) return no(`no session for account ${actor.toUpperCase()}`);
    const method = typeof d.method === "string" && d.method.toUpperCase() === "PUT" ? "PUT" : "POST";
    const fields = d.fields && typeof d.fields === "object" && !Array.isArray(d.fields) ? Object.entries(d.fields as Record<string, unknown>).map(([k, x]) => [k, String(x ?? "")] as const) : [];
    const plain = (x: string) => x.replace(/["\r\n]/g, "");
    // What the form showed in its other fields, once an upload was seen to empty them: sent along with the next file.
    let carried: (readonly [string, string])[] = [], wiped = "";
    const multipart = (name: string, type: string, content: string, others: (readonly [string, string])[] = [...fields, ...carried.filter(([k]) => !fields.some(([f]) => f === k))]) => {
      const b = `----crenel${randomBytes(12).toString("hex")}`;
      const parts = others.map(([k, x]) => `--${b}\r\nContent-Disposition: form-data; name="${plain(k)}"\r\n\r\n${x}\r\n`);
      parts.push(`--${b}\r\nContent-Disposition: form-data; name="${plain(d.field as string)}"; filename="${name}"\r\nContent-Type: ${type}\r\n\r\n${content}\r\n--${b}--\r\n`);
      return { body: parts.join(""), contentType: `multipart/form-data; boundary=${b}` };
    };
    const page = async () => (readUrl ? (await sendAs({ url: readUrl, method: "GET" }, actor, env, readUrl)).body : undefined);
    // A route that does not read a multipart body reads no field of it, and one that then saves the form saves it
    // empty: the account's own record is wiped by the upload meant to test it. The form is sent back the way a
    // browser sends it, with what the page showed before, and the page is read again.
    const formOn = (html: string | undefined): FileForm | null => (html === undefined ? null : fileForm(html, d.field as string, { upload: url, page: readUrl! }));
    const putBack = async (form: FileForm, gone: string[]): Promise<boolean> => {
      // No file is chosen this time: a browser then sends the file field empty.
      const sent = form.multipart ? multipart("", "application/octet-stream", "", form.entries) : { body: new URLSearchParams([...form.entries, [d.field as string, ""]]).toString(), contentType: "application/x-www-form-urlencoded" };
      await sendAs({ url, method, headers: { "content-type": sent.contentType }, body: sent.body }, actor, env, url, undefined, false);
      return sameFields(gone, form, formOn(await page()));
    };
    const get = async (u: string, as: Actor | undefined): Promise<Served> => { const r = await sendAs({ url: u, method: "GET" }, as, env, u, undefined, false); signs.poweredBy ??= r.headers.get("x-powered-by"); signs.server ??= r.headers.get("server"); return { status: r.status, body: r.body, contentType: r.headers.get("content-type") ?? "", disposition: r.headers.get("content-disposition"), csp: r.headers.get("content-security-policy") }; };
    // What the responses show of the server's language. The name of the account's session cookie is one sign; its value is never read.
    const cookieName = cred ? /^cookie\s+([^=;\s]+)=/.exec(cred)?.[1] : undefined;
    const signs = { poweredBy: null as string | null, server: null as string | null, cookies: cookieName ? [cookieName] : [] as string[], urls: [url, ...(readUrl ? [readUrl] : [])] };
    type Put = { verdict: "executed" | "active" | "lead" | "no"; reason: string; at?: string; status: number; declared: string; name: string; served?: Served };
    // One file: sent, looked for, read with its control. The type a client declares is its own to choose: a server
    // that did not take the file under its honest type is sent the same file once more as an image.
    // An address is read without a session, then as the account where that showed nothing of the file (a login page
    // answers 200 too); the control is read only where the file's own content came back.
    const put = async (file: { ext: string; type: string; content: string }, carries: (body: string) => boolean, judge: (served: Served, control: Served) => ReturnType<typeof uploadOracle>, types: string[] = [file.type, "image/png"]): Promise<Put> => {
      const name = `cr${randomBytes(6).toString("hex")}.${file.ext}`;
      let last: Put = { verdict: "no", reason: "", status: 0, declared: file.type, name };
      for (const declared of types) {
        const before = await page();
        const m = multipart(name, declared, file.content);
        const res = await sendAs({ url, method, headers: { "content-type": m.contentType }, body: m.body }, actor, env, url, undefined, false);
        signs.poweredBy ??= res.headers.get("x-powered-by"); signs.server ??= res.headers.get("server");
        const after = await page();
        const cands = servedCandidates({ name, uploadUrl: url, response: { body: res.body, location: res.headers.get("location") }, before, after, afterUrl: readUrl ?? undefined, dir: dir ?? undefined }).filter((u) => env.scope.isHostAllowed(u));
        last = { verdict: "no", status: res.status, declared, name, reason: res.status >= 400 ? `the upload was refused (HTTP ${res.status})` : cands.length ? "none of the addresses the upload gave serves the file" : `the upload was answered HTTP ${res.status} and no address of the file was found: give detail.readUrl (a page that shows it afterwards) or detail.servedDir (the folder it is served from)` };
        for (const at of cands) {
          for (const who of ["anon", ...(actor && actor !== "anon" ? [actor] : [])] as Actor[]) {
            const served = await get(at, who);
            if (!ok2xx(served.status) || !carries(served.body)) continue;
            const next = new URL(at); next.pathname = next.pathname.replace(/[^/]*$/, `crenel-nothing-${randomBytes(6).toString("hex")}.${file.ext}`);
            const r = judge(served, await get(next.toString(), who));
            if (r.verdict !== "no") { last = { ...r, at, status: res.status, declared, name, served }; break; }
          }
          if (last.verdict !== "no") break;
        }
        const form = formOn(before);
        const gone = form ? emptiedFields(form, formOn(after)) : [];
        if (form && gone.length) {
          const back = await putBack(form, gone);
          const what = `the upload emptied ${gone.length} field${gone.length > 1 ? "s" : ""} of the form ${pathOnly(readUrl!)} shows around "${(d.field as string).slice(0, 60)}" (${gone.slice(0, 6).map((n) => n.slice(0, 40)).join(", ")})`;
          const then = `the form was sent back as the page showed it before, ${back ? "and the page shows the values again" : `but the page does not show the values it had: ${actor && actor !== "anon" ? `account ${actor.toUpperCase()}'s` : "the"} record is left changed`}`;
          // Nothing found and a record emptied: the body was not read, and another file would empty the record again.
          if (last.verdict === "no") { last = { ...last, reason: `${what}: the route did not read them from a multipart body${form.multipart ? "" : " (a browser sends that form url-encoded, the file's name in place of the file)"}, so no other file was sent; ${then}` }; break; }
          carried = form.entries; wiped = `; ${what}; ${then}`;
        }
        if (last.verdict !== "no") break;
      }
      return last;
    };
    try {
      const mf = markupFile(nonce("up"));
      const m = await put(mf, (body) => body.includes(mf.marker), (served, control) => uploadOracle({ served, control, marker: mf.marker }));
      // A file that computes is sent only where the first one was found served, in one language: the one the claim
      // names, else the one the responses show. An upload merely answered 2xx is not enough: a file that computes is
      // not left in a store nothing was read back from.
      const kind = CODE_KINDS.find((k) => k === d.ext) ?? serverKind(signs);
      const rnd = () => 1000 + (randomBytes(2).readUInt16BE(0) % 9000);
      const cf = kind && m.at ? codeFile(kind, nonce("ux"), rnd(), rnd()) : undefined;
      // The second file goes the way the first was taken (its honest type, or as an image).
      const c = cf ? await put(cf, (body) => body.includes(cf.expected) || body.includes(cf.source), (served, control) => uploadOracle({ served, control, expected: cf.expected, source: cf.source }), [m.declared === mf.type ? cf.type : "image/png"]) : undefined;
      const kept = [m, c].flatMap((x) => (x?.at ? [pathOnly(x.at)] : []));
      const stays = kept.length ? `; ${kept.join(" and ")} stay${kept.length > 1 ? "" : "s"} on the server, in the place the upload fills: delete ${kept.length > 1 ? "them" : "it"}${wiped}` : wiped;
      const as = (x: Put, honest: string) => (x.declared !== honest ? `, declared as ${x.declared} (the type a client declares is its own to choose)` : "");
      const by = actor && actor !== "anon" ? `account ${actor.toUpperCase()}` : "a caller with no session";
      // The answer that decides: the file that ran, else the page served. Its body is kept, capped, with its hash.
      const shown = (x: Put | undefined) => (x?.served ? `\nGET ${pathOnly(x.at!)} -> HTTP ${x.served.status} (${x.served.contentType.split(";")[0] || "no type"})\n${excerpt(x.served.body)}` : "");
      const decisive = c?.verdict === "executed" ? c : m;
      const evidence: Evidence = { request: `${method} ${pathOnly(url)} as ${actor && actor !== "anon" ? actor.toUpperCase() : "anon"}, multipart, file field "${d.field.slice(0, 60)}": ${m.name}${c ? `, then ${c.name}` : ""}`, response: `${m.name}: HTTP ${m.status}${m.at ? `, served at ${pathOnly(m.at)}` : ""}${c ? `\n${c.name}: HTTP ${c.status}${c.at ? `, served at ${pathOnly(c.at)}` : ""}` : ""}${shown(decisive)}`, ...(decisive.served ? { sha256: sha(decisive.served.body) } : {}), control: "for each file found, an address next to it that names nothing is read the same way" };
      if (c?.verdict === "executed") return { claimId: claim.id, state: "proven", validator: this.name, reason: `Unrestricted file upload at ${pathOnly(url)}: the .${kind} file ${by} uploaded${as(c, cf!.type)} is run by the server at ${pathOnly(c.at!)}: ${c.reason}${stays}`, evidence, ceiling: "critical" };
      const code = c ? `; the .${kind} file was not shown to run (${c.reason})` : kind ? "; the first file was not found served, so no file that computes was sent" : "; no server-side language shows in the responses, so no file that computes was sent (detail.ext names one: php, jsp, aspx)";
      if (m.verdict === "active") return { claimId: claim.id, state: "proven", validator: this.name, reason: `Unrestricted file upload at ${pathOnly(url)}: the .html file ${by} uploaded${as(m, mf.type)} is served as a page at ${pathOnly(m.at!)}: ${m.reason}${code}${stays}`, evidence, ceiling: "high" };
      return no(`${m.reason}${code}${stays}`, evidence);
    } catch (e) { return no(`request failed: ${(e as Error).message}`); }
  },
};

export const GENERIC_VALIDATORS: Validator[] = [exploreUploadValidator, exploreSessionForgeValidator, exploreReplayValidator, exploreCrossActorValidator, exploreSecretValidator, exploreCredentialValidator, exploreFileValidator, exploreInjectionValidator, exploreSsrfValidator, exploreStoredXssValidator, exploreDomXssValidator, exploreLfiValidator, exploreJwtNoneValidator, exploreMassAssignValidator, exploreCorsValidator, exploreReuseValidator, exploreRedirectValidator, exploreGraphqlValidator, exploreJwtForgeValidator, exploreCrossWriteValidator, exploreTakeoverValidator, exploreRateLimitValidator, exploreWeakCredentialValidator, exploreUserEnumValidator, exploreePrivEscValidator, exploreSignupPrivValidator, exploreDataExposureValidator, exploreBflaValidator, exploreFlagValidator, exploreErrorDisclosureValidator, exploreThrottleBypassValidator, exploreCsrfValidator, exploreFixationValidator];

export const VALIDATORS: Validator[] = [authzValidator, baasValidator, headerValidator, replayValidator, fileReplayValidator, plainHttpValidator, ...GENERIC_VALIDATORS];

/** Route a claim to its validator. No validator: unproven, labelled. A validator that throws: unproven. */
/* ---------------- a proof that starts from a foothold ---------------- */
// Some flaws sit behind a door another flaw opens: an injection in a function
// only staff reach, on a target where an account can make itself staff or where
// tokens can be forged. detail.via names that foothold and the validator takes it
// ITSELF before the ordinary proof, which then decides alone, with its own
// controls:
//   via: {as, forge: {url, override?, jwksUrl?}}  the account's token is replaced,
//        for this proof only, by one forged from it that the target accepts at
//        `url` while its corrupted copy is refused (the jwt-forge proof, redone).
//   via: {as, write: {url, method, body?, headers?}, undo: {...}}  the account's
//        own write first (active mode, the declared origin only), its session
//        renewed, and the `undo` request afterwards whatever the verdict.
// Only for the classes below: a foothold in front of an access-control proof would
// prove the foothold twice, not a second flaw.
export const FOOTHOLD_CLASSES = ["explore.injection", "explore.ssrf", "explore.lfi", "explore.stored-xss"] as const;

async function throughFoothold(claim: Claim, env: ValidatorEnv, v: Validator, raw: unknown): Promise<ClaimVerdict> {
  const no = (reason: string): ClaimVerdict => ({ claimId: claim.id, state: "unproven", validator: v.name, reason: `foothold not taken: ${reason}` });
  if (!(FOOTHOLD_CLASSES as readonly string[]).includes(claim.class)) return no(`detail.via is only for ${FOOTHOLD_CLASSES.map((c) => c.replace("explore.", "")).join(", ")}`);
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return no("detail.via must be an object");
  const via = raw as { as?: unknown; forge?: unknown; write?: unknown; undo?: unknown };
  const actor = parseActor(via.as);
  if (!actor || actor === "anon") return no("detail.via.as names the configured account that takes it");
  const { via: _via, ...detail } = claim.detail as Record<string, unknown>;
  const inner: Claim = { ...claim, detail };
  const tag = (verdict: ClaimVerdict, how: string): ClaimVerdict => ({ ...verdict, reason: `${verdict.reason} (reached ${how})`, evidence: verdict.evidence ? { ...verdict.evidence, control: `${verdict.evidence.control ? `${verdict.evidence.control}; ` : ""}foothold: ${how}` } : verdict.evidence });
  const matrix = (env.options["authz-matrix"] ?? {}) as AuthzOptions;
  if (via.forge && typeof via.forge === "object") {
    const f = via.forge as { url?: unknown; override?: unknown; jwksUrl?: unknown };
    const token = actorToken(env.options, actor);
    if (!token) return no(`no token for account ${actor.toUpperCase()} to forge from`);
    const url = typeof f.url === "string" ? resolveExploreUrl(f.url, env.stagingUrl) : null;
    if (!url || !env.scope.isHostAllowed(url)) return no("detail.via.forge.url must be a URL on a declared host where the forged token is checked");
    const override = f.override && typeof f.override === "object" && !Array.isArray(f.override) ? (f.override as Record<string, unknown>) : undefined;
    const got = await acceptedForgery(token, url, env.scope, override, typeof f.jwksUrl === "string" ? f.jwksUrl : undefined);
    if (!("token" in got)) return no(`no forged token was accepted at ${pathOnly(url)}`);
    // The forged token stands in for the account's, for this proof only; no login flow may replace it.
    const accounts = { ...(matrix.accounts ?? {}), [actor]: { ...(matrix.accounts?.[actor] ?? {}), token: got.token, login: undefined } };
    const options = { ...env.options, "authz-matrix": { ...matrix, accounts } };
    return tag(await v.validate(inner, { ...env, options }), `with a token forged from account ${actor.toUpperCase()}'s (${got.how}${override ? `, ${Object.keys(override).join(", ")} rewritten` : ""}), accepted at ${pathOnly(url)} while its corrupted copy is refused`);
  }
  if (via.write !== undefined) {
    if (!env.scope.allowActiveTesting) return no("the account's own write changes state: needs allowActiveTesting");
    const w = parseRequest(via.write), u = parseRequest(via.undo);
    if (!w || !u) return no("need detail.via.write and detail.via.undo: the account's own write and the request that puts things back");
    const wUrl = resolveExploreUrl(w.url, env.stagingUrl), uUrl = resolveExploreUrl(u.url, env.stagingUrl);
    const origin = env.stagingUrl ? new URL(env.stagingUrl).origin : "";
    if (!wUrl || !uUrl || !origin || new URL(wUrl).origin !== origin || new URL(uUrl).origin !== origin) return no("the write and its undo go only to the declared stagingUrl's origin");
    const spec = (matrix.accounts?.[actor] as { login?: LoginSpec } | undefined)?.login;
    const first = await sendAs(w, actor, env, wUrl);
    if (!ok2xx(first.status)) return no(`the account's own ${(w.method ?? "GET").toUpperCase()} ${pathOnly(wUrl)} answered HTTP ${first.status}`);
    let verdict: ClaimVerdict, undone = "";
    try {
      // A session can carry what the write changed (a role in a token): log in again for the proof.
      forgetSession(spec);
      verdict = await v.validate(inner, env);
    } finally {
      try { const r = await sendAs(u, actor, env, uUrl); undone = ok2xx(r.status) ? "undone afterwards" : `WARNING: its undo answered HTTP ${r.status}`; } catch { undone = "WARNING: its undo could not be sent"; }
      forgetSession(spec);
    }
    return tag(verdict, `after account ${actor.toUpperCase()}'s own ${(w.method ?? "GET").toUpperCase()} ${pathOnly(wUrl)}, ${undone}`);
  }
  return no("detail.via needs forge or write");
}

export async function validateClaim(claim: Claim, env: ValidatorEnv, validators = VALIDATORS): Promise<ClaimVerdict> {
  const v = validators.find((x) => x.class === claim.class);
  if (!v) return { claimId: claim.id, state: "unproven", validator: null, reason: `no validator for class ${claim.class}` };
  try {
    // The generic validators check an account's token before their first request: a declared login flow is run first.
    if (claim.class.startsWith("explore.")) await ensureSessions(((env.options["authz-matrix"] ?? {}) as AuthzOptions).accounts as Record<string, { token?: string }> | undefined, env.scope, env.stagingUrl);
    const via = (claim.detail as { via?: unknown }).via;
    if (via !== undefined && claim.class.startsWith("explore.")) return await throughFoothold(claim, env, v, via);
    return await v.validate(claim, env);
  } catch (err) {
    return { claimId: claim.id, state: "unproven", validator: v.name, reason: `replay failed: ${(err as Error).message}` };
  }
}

/** The claim a check's finding turns into. Network-proven classes get their own replay. */
export function claimFor(f: Finding): Claim {
  const base = { id: `claim:${f.id}`, source: "check" as const };
  if (f.check === "baas-exposure" && f.id.startsWith("baas-exposure:supabase-rls:")) {
    const m = f.location.match(/^(.*)\/rest\/v1\/([A-Za-z0-9_]+)$/);
    if (m) return { ...base, class: "baas.supabase-rls", detail: { url: m[1], table: m[2] } };
  }
  if (f.check === "headers" && f.state === "proven") {
    const m = f.id.match(/^headers:(csp|hsts|xcto|xfo|refpol):(.*)$/);
    const header = { csp: "content-security-policy", hsts: "strict-transport-security", xcto: "x-content-type-options", xfo: "x-frame-options", refpol: "referrer-policy" }[m?.[1] ?? ""];
    if (m && header) return { ...base, class: "header.missing", detail: { url: m[2], header } };
  }
  return { ...base, class: "check.replay", detail: { check: f.check, findingId: f.id } };
}
