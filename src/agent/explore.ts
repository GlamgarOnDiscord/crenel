// Free exploration: a layer ON TOP of the deterministic floor.
//
// The fixed plan only runs checks whose schema we wrote, so a flaw on a route
// shape nobody declared, or a debug endpoint with a custom name, is missed. With
// a model enabled, exploration hands it a few generic tools (an HTTP client, a
// code search and reader, the served JS, the toolbox with free arguments, a
// notebook of leads) and lets it look where it wants, within the same perimeter:
//
//   - every tool goes through the gate, the scoped client (scope, private IPs,
//     redirects, methods), the run's journal and its kill switch; a write needs
//     explore "full", allowActiveTesting and the gate, which asks every time;
//   - budgets in code: model calls, tokens, requests, wall time, toolbox runs;
//   - every tool output reaches the model fenced as untrusted data, capped;
//   - the model never writes a state. Its claims go to the generic validators
//     (request replay, cross-actor diff, secret in response, file match), which
//     replay them with deterministic code. A claim they cannot prove is kept as
//     an unproven lead with the model's reasoning and the exact requests.
//
// Modes: off (nothing), assist (read tools, small budget), full (adds the
// toolbox with free arguments and writes under the gate, larger budget).

import { FOOTHOLD_CLASSES, INJECTION_KINDS, INJECTION_KIND_COST, INJECTION_READ_COST, INJECTION_TIMING_COST, familiesWithin, LEAVES_ASKS, pagesHeld, type InjectionKind } from "./validators.js";
import { writeLikeBrowser } from "./formtoken.js";
import { apiOperations, describeOperations, untested, type ApiOperation } from "./apidoc.js";
import { createHash } from "node:crypto";
import { readFileSync, realpathSync, statSync } from "node:fs";
import { z } from "zod";
import type { Config } from "../core/config.js";
import { safeFetch, type SafeResponse } from "../core/net.js";
import { deriveIds, deriveMarkers, tokenIdentity, WHOAMI_PATHS } from "./markers.js";
import { ensureSessions, sessionCookie } from "./sessions.js";
import { Scope, ScopeError, type NetEvent } from "../core/scope.js";
import type { Check, Finding, Severity } from "../core/types.js";
import { relative, walkFiles } from "../core/walk.js";
import { crawlLiveBundle, extractEndpoints, type ServedFile } from "../checks/live-bundle.js";
import type { PlannedRequest } from "./gate.js";
import { estimateTokens, type Llm } from "./llm.js";
import { discoverSourceRoutes } from "./source-routes.js";
import { fence, untrusted, UNTRUSTED_PREAMBLE } from "./untrusted.js";
import { looksHtml, PAGE_VIEW_MAX, pageMap, pageView, sentValues } from "./pageview.js";
import {
  ACTORS, actorMarker, actorToken, actorCred, cleanHeaders, insideProject, resolveExploreUrl, validateClaim,
  type Actor, type AuthzOptions, type Claim, type ClaimVerdict, type ExploreRequest, type ValidatorEnv,
} from "./validators.js";
import { backendFor, type Backend } from "../toolbox/backend.js";
import { freeArgsProblem, freeArgv } from "../toolbox/free-args.js";
import { httpxTargets, toolboxOptions } from "../toolbox/run.js";
import { TOOL_NAMES, type ToolName } from "../toolbox/names.js";

export type ExploreMode = "off" | "assist" | "full";
export const EXPLORE_MODES: readonly ExploreMode[] = ["off", "assist", "full"];

export const ExploreOptions = z.object({
  maxCalls: z.number().int().min(1).max(50).optional(),
  maxRequests: z.number().int().min(1).max(5000).optional(),
  maxTokens: z.number().int().min(1000).max(2_000_000).optional(),
  maxMs: z.number().int().min(5000).max(3_600_000).optional(),
  maxToolRuns: z.number().int().min(0).max(10).optional(),
  /** secret-in-response: one read-only call to the key's own provider (its host must be declared). */
  secretLiveness: z.boolean().default(false),
  /** How long a target that stopped answering is waited for before the exploration stops (default 180 s). */
  targetWaitMs: z.number().int().min(0).max(600_000).optional(),
  /** explore.ssrf: address the TARGET can reach back for the out-of-band callback (e.g. the host bridge IP for a container target). Default 127.0.0.1. */
  ssrfCallbackHost: z.string().max(255).optional(),
  /** explore.ssrf: a fixed callback port to advertise, so the model can compose structured SSRF (host/port/path split). Default: an ephemeral port (single-URL SSRF only). */
  ssrfCallbackPort: z.number().int().min(1).max(65535).optional(),
  /** explore.ssrf: where Crenel reads the hits of a `crenel collector` that listens at ssrfCallbackHost:ssrfCallbackPort, for a target that cannot reach this machine. Its host must be in scope.allowedHosts; the key is CRENEL_COLLECTOR_KEY. */
  ssrfCollectorUrl: z.string().url().max(500).optional(),
  /** explore.dom-xss: path to Playwright's entry (index.mjs) and to a chromium executable, to prove DOM XSS in a real browser. Optional; absent, DOM XSS stays a lead. */
  domXssPlaywright: z.string().max(1024).optional(),
  domXssBrowser: z.string().max(1024).optional(),
}).strict();

export interface ExploreBudget { maxCalls: number; maxRequests: number; maxTokens: number; maxMs: number; maxToolRuns: number }
const DEFAULTS: Record<"assist" | "full", ExploreBudget> = {
  assist: { maxCalls: 6, maxRequests: 40, maxTokens: 120_000, maxMs: 5 * 60_000, maxToolRuns: 0 },
  full: { maxCalls: 24, maxRequests: 450, maxTokens: 600_000, maxMs: 25 * 60_000, maxToolRuns: 10 },
};

/** The run's exploration mode: the run's choice, else the config's, else assist with a model and off without. */
export function resolveExploreMode(config: Pick<Config, "explore">, llmOn: boolean, override?: string): ExploreMode {
  if (!llmOn) return "off";
  if (override && (EXPLORE_MODES as readonly string[]).includes(override)) return override as ExploreMode;
  return config.explore ?? "assist";
}

export function exploreBudget(config: Config, mode: "assist" | "full"): ExploreBudget {
  const r = ExploreOptions.safeParse(config.options.explore ?? {});
  if (!r.success) throw new Error(`options.explore: ${r.error.issues.map((i) => `${i.path.join(".") || "(root)"}: ${i.message}`).join("; ")}`);
  const d = DEFAULTS[mode];
  return {
    maxCalls: r.data.maxCalls ?? d.maxCalls, maxRequests: r.data.maxRequests ?? d.maxRequests, maxTokens: r.data.maxTokens ?? d.maxTokens,
    maxMs: r.data.maxMs ?? d.maxMs, maxToolRuns: mode === "full" ? (r.data.maxToolRuns ?? d.maxToolRuns) : 0,
  };
}

/* ---------------- what the model may send ---------------- */

const actor = z.enum(ACTORS as unknown as [Actor, ...Actor[]]);
const requestShape = z.object({
  method: z.string().max(10).optional(), url: z.string().min(1).max(2000), as: actor.optional(),
  headers: z.record(z.string(), z.string()).optional(), body: z.string().max(20_000).optional(),
  /** Bypass the read repetition detector when a second observation is intentional. */
  fresh: z.boolean().optional(),
});
/** A model often writes a lead's request as one line ("GET /path"): accept it instead of refusing the whole lead. */
const requestOrLine = z.preprocess((v) => {
  if (typeof v !== "string") return v;
  const m = /^\s*(GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS)\s+(\S+)/i.exec(v);
  return m ? { method: m[1]!.toUpperCase(), url: m[2]! } : { url: v.trim() };
}, requestShape);
const severity = z.enum(["info", "low", "medium", "high", "critical"]);
const CLAIM_CLASSES = { replay: "explore.replay", "cross-actor": "explore.cross-actor", secret: "explore.secret", "credential-exposure": "explore.credential-exposure", "account-takeover": "explore.account-takeover", "no-rate-limit": "explore.no-rate-limit", "weak-credential": "explore.weak-credential", "file-match": "explore.file-match", injection: "explore.injection", ssrf: "explore.ssrf", "stored-xss": "explore.stored-xss", "dom-xss": "explore.dom-xss", lfi: "explore.lfi", "jwt-none": "explore.jwt-none", "mass-assignment": "explore.mass-assignment", cors: "explore.cors", reuse: "explore.reuse", redirect: "explore.redirect", graphql: "explore.graphql", "jwt-forge": "explore.jwt-forge", "cross-actor-write": "explore.cross-actor-write", "user-enum": "explore.user-enum", "priv-escalation": "explore.priv-escalation", "data-exposure": "explore.data-exposure", bfla: "explore.bfla", flag: "explore.flag", "error-disclosure": "explore.error-disclosure", "throttle-bypass": "explore.throttle-bypass", csrf: "explore.csrf", "session-fixation": "explore.session-fixation", "session-forge": "explore.session-forge", "signup-privilege": "explore.signup-privilege", upload: "explore.upload" } as const;
const TOOL_ARGS = {
  "http.request": requestShape,
  "code.search": z.object({ pattern: z.string().min(1).max(200), glob: z.string().max(100).optional(), ignoreCase: z.boolean().optional() }),
  "code.read": z.object({ path: z.string().min(1).max(500), from: z.number().int().min(1).optional(), to: z.number().int().min(1).optional() }),
  "bundle.fetch": z.object({ path: z.string().max(2000).optional(), grep: z.string().max(200).optional() }),
  "toolbox.run": z.object({ tool: z.enum(TOOL_NAMES as unknown as [ToolName, ...ToolName[]]), args: z.array(z.string()).max(40).default([]) }),
  "note.lead": z.object({ title: z.string().min(1).max(200), reasoning: z.string().max(2000).default(""), severity: severity.default("low"), location: z.string().max(500).optional(), requests: z.array(requestOrLine).max(5).optional() }),
  "note.residue": z.object({ what: z.string().min(1).max(300), location: z.string().max(300).optional() }),
  "claim.submit": z.object({
    class: z.enum(Object.keys(CLAIM_CLASSES) as [keyof typeof CLAIM_CLASSES, ...(keyof typeof CLAIM_CLASSES)[]]),
    title: z.string().min(1).max(200), severity: severity.default("medium"), reasoning: z.string().max(2000).default(""),
    detail: z.record(z.string(), z.unknown()),
  }),
} as const;
export type ExploreTool = keyof typeof TOOL_ARGS;
const TURN = z.object({ thought: z.string().max(4000).optional(), calls: z.array(z.object({ tool: z.string(), args: z.unknown().optional() })).max(20).default([]), done: z.boolean().default(false) });
const MAX_CALLS_PER_TURN = 8;
/** Claims one exploration may submit. A proof costs requests, which the request budget already bounds. */
/** Claims a validator replays, per exploration. The request budget is the real bound; this stops a runaway. */
const MAX_CLAIMS = 40;
/** Leads the model may note, counted apart: a note never takes the place of a claim a validator could replay. */
const MAX_LEADS = 30;
/** Times an exploration is sent back to work after "done" while budget and untested ground remain. */
const MAX_RESUMES = 2;

/* ---------------- results ---------------- */

export interface ExploreItem { f: Finding; v?: ClaimVerdict }
/** A claim a validator tested to the end and the application resisted: recorded, not a lead to review. */
export interface RefutedClaim { title: string; location: string; reason: string }
export interface ExploreResult {
  found: ExploreItem[];
  /** Negative results: tested, the application held. */
  refuted: RefutedClaim[];
  /** Unproven items dropped because a proven finding covers the same route and kind. */
  superseded: number;
  /** What the exploration left on the target (test objects, accounts): to clean up, never a finding. */
  residue: string[];
  calls: number;
  requests: number;
  tokens: number;
  toolRuns: number;
  duplicateReads: number;
  /** Why exploration ended before the model said it was done. */
  stopped?: string;
  lines: string[];
}

export interface ExploreDeps {
  llm: Llm;
  mode: "assist" | "full";
  config: Config;
  projectDir: string;
  budget: ExploreBudget;
  /** The run's kill switch. */
  signal: AbortSignal;
  /** The gate of the run (asks the user in "ask" mode). */
  gate: (tool: string, requests: PlannedRequest[]) => Promise<boolean>;
  /** Every request sent (journal, probe count, audit); refusals of the scope are reported separately. */
  onNet: (e: NetEvent) => void;
  emit: (type: string, data: unknown) => void;
  checks: Check[];
  /** What the user asked, and what the fixed plan already found (one line each). */
  userPrompt: string;
  context?: string[];
  /** Toolbox backend (tests inject one). */
  backend?: Backend;
}

const sha = (s: string) => createHash("sha256").update(s).digest("hex");
const SEV_RANK: Record<Severity, number> = { info: 0, low: 1, medium: 2, high: 3, critical: 4 };
const capSev = (s: Severity, max: Severity): Severity => (SEV_RANK[s] <= SEV_RANK[max] ? s : max);
const one = (s: string, n = 200) => s.replace(/\s+/g, " ").trim().slice(0, n);
const pathOf = (url: string) => { try { const u = new URL(url); return u.pathname + u.search; } catch { return url; } };

interface Logged { method: string; url: string; as: Actor; status?: number; sha256?: string; refused?: string }

export class Explorer {
  private readonly ac = new AbortController();
  private readonly scope: Scope;
  private readonly started = Date.now();
  private calls = 0;
  private tokens = 0;
  private toolRuns = 0;
  private toolRequests = 0;
  private refusals = 0;
  private stopped?: string;
  /** Operations of an API description the target served during this exploration. */
  private documented: ApiOperation[] = [];
  /** Times the model was sent back to work after saying it was done. */
  private resumed = 0;
  private readonly history: string[] = [];
  private readonly log: Logged[] = [];
  private found: ExploreItem[] = [];
  private readonly claimed = new Set<string>();
  private bundle?: ServedFile[];
  private readonly approved = new Set<string>();
  // Where findings are lost, per claim class: submitted, proven, and the stage that stopped the rest.
  private readonly funnel: Record<string, { submitted: number; proven: number; lost: Record<string, number> }> = {};
  private notedLeads = 0;
  private residue: string[] = [];
  private provenSubjects = new Set<string>();
  private executed: Executed = new Map();
  private noted = new Set<string>();
  private idsTried = false;
  private repeatedProofs = 0;
  private duplicateReads = 0;
  private readonly readCache = new Map<string, string>();
  // The config's options, with account markers derived at run time where none is declared.
  private options: Record<string, unknown>;
  private rejectedTurns = 0;

  constructor(private readonly d: ExploreDeps) {
    this.options = d.config.options;
    const onAbort = () => this.ac.abort(d.signal.reason);
    if (d.signal.aborted) onAbort(); else d.signal.addEventListener("abort", onAbort, { once: true });
    const s = d.config.scope;
    this.scope = new Scope({
      allowedHosts: s.allowedHosts, allowActiveTesting: s.allowActiveTesting, allowPrivate: s.allowPrivate, authScheme: s.authScheme, authHeader: s.authHeader, stagingUrl: s.stagingUrl,
      access: s.access, ratePerSec: s.ratePerSec,
      // The scope is the backstop of the request budget; the explorer refuses first.
      maxRequests: Math.min(d.budget.maxRequests, s.maxRequests ?? Infinity),
      signal: this.ac.signal,
      onRequest: (e) => {
        if (e.refused) { this.d.emit("net", { ...e, explore: true }); return; }
        this.d.onNet(e);
      },
    });
  }

  /** Requests sent to the target: the explorer's own, and those the toolbox sent through its proxy. */
  get requests(): number { return this.scope.requestsSent + this.toolRequests; }

  /** Stop exploring (budget, monitor); the run itself goes on. */
  private halt(reason: string): void {
    if (this.ac.signal.aborted) return;
    this.stopped = reason;
    this.d.emit("explore.stop", { reason });
    this.ac.abort(new Error(reason));
  }

  /**
   * After a request that got no answer, or a proof that did not conclude: is the target still there? One read
   * of the staging URL; if it does not answer either, wait for it (up to TARGET_WAIT_MS), then say so to the
   * model, or stop the exploration: every further request to a hung target is budget spent on nothing.
   * Returns a note for the model, or "" when the target answers.
   */
  private async targetDown(after: string): Promise<string> {
    const base = this.d.config.scope.stagingUrl;
    if (!base || this.ac.signal.aborted) return "";
    // A refusal of our own (request budget, scope) is not a dead target: only a request that went out and got no answer is.
    if (this.budgetLeft()) return "";
    const alive = async () => { try { await safeFetch(base, this.scope, { method: "GET", maxBytes: 1024 }); return true; } catch (e) { return e instanceof ScopeError && !/cannot resolve/i.test(e.message); } };
    if (await alive()) return "";
    const t0 = Date.now();
    const wait = (this.d.config.options.explore as { targetWaitMs?: number } | undefined)?.targetWaitMs ?? TARGET_WAIT_MS;
    this.d.emit("log", { m: `exploration: the target stopped answering after ${after}; waiting for it` });
    while (Date.now() - t0 < wait && !this.ac.signal.aborted) {
      await new Promise((r) => setTimeout(r, Math.min(5000, wait)));
      if (await alive()) {
        const s = Math.round((Date.now() - t0) / 1000);
        this.d.emit("log", { m: `exploration: the target answers again after ${s} s` });
        return `La cible n'a plus répondu pendant environ ${s} s après ${after}: ne répète pas cette requête telle quelle, elle bloque le serveur.`;
      }
    }
    this.halt(`the target stopped answering after ${after}`);
    return `La cible ne répond plus depuis ${after}: exploration arrêtée.`;
  }

  private overBudget(): string | null {
    const b = this.d.budget;
    if (Date.now() - this.started > b.maxMs) return `wall time over ${Math.round(b.maxMs / 1000)} s`;
    if (this.tokens >= b.maxTokens) return `token budget (${b.maxTokens}) spent`;
    if (this.requests >= b.maxRequests) return `request budget (${b.maxRequests}) spent`;
    return null;
  }

  async run(): Promise<ExploreResult> {
    this.d.emit("explore.start", { mode: this.d.mode, budget: this.d.budget, llm: this.d.llm.label });
    // Reconnaissance before the first model call, deterministic and cheap: the
    // page and the routes its scripts cite, so the first turn already has
    // something to work on (a model call costs more than a few GETs).
    await this.sessions();
    await this.deriveAccountMarkers();
    const sourceRoutes = discoverSourceRoutes(this.d.projectDir);
    if (sourceRoutes.length) this.history.push(`[reconnaissance source, avant le premier tour]\n${sourceRoutes.length} route(s) déclarée(s) dans le code — carte seulement, jamais une preuve:\n${fence(untrusted("source-routes", sourceRoutes.map((r) => `${r.method} ${r.path}  (${r.file}:${r.line})`).join("\n"), 8000))}`);
    if (this.d.config.scope.stagingUrl && this.d.budget.maxRequests >= 10) {
      const out = await this.tool("bundle.fetch", {});
      const page = this.bundle?.find((f) => f.kind === "html");
      const links = page ? [...new Set([...page.body.matchAll(/(?:href|src|action)=["']([^"'#]+)["']/gi)].map((m) => m[1]!))].slice(0, 40) : [];
      // API endpoints the served scripts cite: the richest map to enumerate and attack.
      // Only those the per-file listing above does not already show (it keeps 15 per file): the history is resent every turn.
      const eps = this.bundle ? [...new Set(this.bundle.filter((f) => f.kind !== "map").flatMap((f) => extractEndpoints(f.body)))].filter((e) => !out.text.includes(e)).slice(0, 60) : [];
      this.history.push(`[reconnaissance, avant le premier tour]\n→ bundle.fetch {}\n${out.text}`
        + (eps.length ? `\nAutres endpoints API cités par les scripts (à énumérer et attaquer en priorité):\n${fence(untrusted("endpoints", eps.join("\n"), 3000))}` : "")
        + (links.length ? `\nLiens de la page d'accueil:\n${fence(untrusted("links", links.join("\n"), 2000))}` : ""));
    }
    for (let turn = 1; turn <= this.d.budget.maxCalls; turn++) {
      await this.sessions();
      if (this.ac.signal.aborted) break;
      const over = this.overBudget();
      if (over) { this.halt(over); break; }
      const prompt = this.prompt(turn);
      if (this.tokens + estimateTokens(prompt) > this.d.budget.maxTokens) { this.halt(`token budget (${this.d.budget.maxTokens}) spent`); break; }
      let raw: string;
      try {
        raw = await this.d.llm.ask(prompt, { signal: this.ac.signal, timeoutMs: Math.max(5000, Math.min(180_000, this.d.budget.maxMs - (Date.now() - this.started))) });
      } catch (err) {
        if (!this.ac.signal.aborted) this.d.emit("llm.error", { message: (err as Error).message.slice(0, 300) });
        break;
      }
      this.calls++;
      this.tokens += estimateTokens(prompt) + estimateTokens(raw);
      const parsed = parseTurn(raw);
      if (!parsed) {
        this.rejectedTurns++;
        this.d.emit("explore.rejected", { turn, reason: "not the expected JSON", sha256: sha(raw) });
        this.history.push(`[tour ${turn}] ta réponse n'était pas le JSON attendu, rien n'a été exécuté.`);
        continue;
      }
      this.d.emit("explore.turn", { turn, thought: one(parsed.thought ?? "", 500), calls: parsed.calls.map((c) => c.tool) });
      const turnLines: string[] = [];
      if (parsed.calls.length > MAX_CALLS_PER_TURN) turnLines.push(`(${parsed.calls.length - MAX_CALLS_PER_TURN} appel(s) au-delà de ${MAX_CALLS_PER_TURN} ignoré(s))`);
      for (const call of parsed.calls.slice(0, MAX_CALLS_PER_TURN)) {
        if (this.ac.signal.aborted) break;
        const out = await this.tool(call.tool, call.args);
        this.d.emit("explore.tool", { turn, tool: call.tool, result: one(out.summary, 300) });
        turnLines.push(`→ ${call.tool} ${one(JSON.stringify(call.args ?? {}), 300)}\n${out.text}`);
      }
      this.history.push(`[tour ${turn}]\n${turnLines.join("\n")}`);
      if (parsed.done) {
        const more = this.unfinished(turn);
        if (!more) break;
        this.history.push(more);
      }
    }
    const over = this.overBudget();
    if (over && !this.stopped && this.calls < this.d.budget.maxCalls) this.stopped = over;
    const triage = triageLeads(this.found);
    this.found = triage.kept;
    const proven = this.found.filter((x) => x.f.state === "proven").length;
    const funnel = { claims: this.funnel, notedLeads: this.notedLeads, rejectedTurns: this.rejectedTurns, duplicateReads: this.duplicateReads, requestsByActor: this.byActor() };
    const funnelLine = Object.entries(this.funnel).map(([c, v]) => `${c} ${v.proven}/${v.submitted}${Object.keys(v.lost).length ? ` (perdu: ${Object.entries(v.lost).map(([k, n]) => `${k} ${n}`).join(", ")})` : ""}`).join(" · ");
    const lines = [
      `${this.calls} appel(s) au modèle, ${this.requests} requête(s), ~${this.tokens} jetons${this.toolRuns ? `, ${this.toolRuns} outil(s) lancé(s)` : ""}`,
      `${proven} prouvé(s) par un validateur générique, ${this.found.length - proven} piste(s) gardée(s)`,
      ...(triage.refuted.length || triage.superseded ? [`${triage.refuted.length} affirmation(s) testée(s) et réfutée(s) (l'application a tenu), ${triage.superseded} doublon(s) d'un constat prouvé écarté(s)`] : []),
      ...(this.duplicateReads ? [`${this.duplicateReads} lecture(s) identique(s) évitée(s), budget conservé`] : []),
      ...(this.repeatedProofs ? [`${this.repeatedProofs} affirmation(s) déjà prouvée(s) non rejouée(s)`] : []),
      ...(this.residue.length ? [`${this.residue.length} élément(s) laissé(s) sur la cible, à nettoyer: ${this.residue.slice(0, 6).join(" · ")}${this.residue.length > 6 ? ` · et ${this.residue.length - 6} autre(s), tous dans explore.end` : ""}`] : []),
      ...(funnelLine ? [`entonnoir: ${funnelLine}${this.notedLeads ? ` · ${this.notedLeads} piste(s) notée(s) sans claim` : ""}`] : this.notedLeads ? [`entonnoir: aucune claim, ${this.notedLeads} piste(s) notée(s)`] : []),
      ...(this.stopped ? [`arrêt: ${this.stopped}`] : []),
    ];
    this.d.emit("explore.end", { calls: this.calls, requests: this.requests, tokens: this.tokens, toolRuns: this.toolRuns, duplicateReads: this.duplicateReads, stopped: this.stopped, proven, leads: this.found.length - proven, refuted: triage.refuted, superseded: triage.superseded, residue: this.residue, funnel });
    return { found: this.found, refuted: triage.refuted, superseded: triage.superseded, residue: this.residue, calls: this.calls, requests: this.requests, tokens: this.tokens, toolRuns: this.toolRuns, duplicateReads: this.duplicateReads, stopped: this.stopped, lines };
  }

  /** Accounts that declare a login flow get a session (and a new one when a short-lived token is about to expire). */
  private async sessions(): Promise<void> {
    const accounts = ((this.d.config.options["authz-matrix"] ?? {}) as AuthzOptions).accounts as Record<string, { token?: string }> | undefined;
    try { for (const line of await ensureSessions(accounts, this.scope, this.d.config.scope.stagingUrl)) this.d.emit("log", { m: `exploration: ${line}` }); } catch { /* a failed login means fewer probes, never a finding */ }
  }

  /* ---------------- the prompt ---------------- */

  private prompt(turn: number): string {
    const cfg = this.d.config;
    const opts = (cfg.options["authz-matrix"] ?? {}) as AuthzOptions;
    const exOpts = (cfg.options.explore ?? {}) as { ssrfCallbackHost?: string; ssrfCallbackPort?: number };
    const ssrfCb = exOpts.ssrfCallbackHost && exOpts.ssrfCallbackPort
      ? ` Un écouteur hors-bande est configuré (${exOpts.ssrfCallbackHost}:${exOpts.ssrfCallbackPort}): le validateur compose lui-même l'URL de rappel avec un nonce, ne la mets pas dans detail.`
      : "";
    const accounts = (["a", "b", "c"] as const).filter((k) => actorCred(cfg.options, k)).map((k) => `${k}${actorMarker(this.options, k) ? ` (marqueur présent seulement dans ses objets: ${actorMarker(this.options, k)})` : ""}`);
    const b = this.d.budget;
    const tools = [
      `http.request {method?, url, as?, headers?, body?, fresh?}: une requête vers un hôte déclaré (url absolue ou chemin relatif à la cible). as = "a" | "b" | "c" | "anon" (le jeton du compte est ajouté par l'outil; tu ne le vois jamais). Une lecture strictement identique est évitée; mets fresh:true seulement quand une seconde observation est volontaire (stabilité/temps). GET/HEAD seulement${this.d.mode === "full" ? "; une écriture (POST, PUT, PATCH, DELETE) passe par la porte et allowActiveTesting, et l'utilisateur est sollicité à chaque fois" : ""}. Une réponse de plus de 3000 caractères est coupée; une page HTML plus longue est montrée en vue résumée: tes valeurs là où elles reviennent (brut), ses formulaires (méthode, action, champs avec nom, type et valeur: prends les noms de champs là, ne les devine pas), puis le texte, les scripts en ligne, les commentaires et les liens qu'aucune page précédente ne portait, chacun dans sa place: ce qui n'a pas tenu est compté, et revient avec la page suivante qui le porte.`,
      `code.search {pattern, glob?, ignoreCase?}: regex sur les fichiers texte du projet (40 résultats max).`,
      `code.read {path, from?, to?}: lire un fichier du projet (300 lignes max), chemin relatif.`,
      `bundle.fetch {path?, grep?}: sans path, la liste des fichiers JS servis par le site et les routes qu'ils citent; avec path, le contenu (ou les lignes qui contiennent grep).`,
      ...(this.d.mode === "full" && b.maxToolRuns > 0 ? [`toolbox.run {tool: "katana"|"httpx"|"nuclei"|"trufflehog", args: [...]}: un outil de la boîte à outils avec tes arguments; le proxy, le débit et les fichiers sont imposés par Crenel (${b.maxToolRuns} lancement(s) max).`] : []),
      `note.lead {title, reasoning, severity?, location?, requests?}: noter une hypothèse (elle reste une piste). Préfère TOUJOURS claim.submit quand un validateur peut décider: dès qu'un paramètre/argument te semble injectable (SQL/XSS/template/commande) soumets une claim injection, et dès qu'un paramètre semble provoquer une requête côté serveur (URL, host, importFrom, webhook, fetch, avatar_url…) soumets une claim ssrf. note.lead seulement si aucun validateur ne s'applique, et seulement pour une faille possible: pas pour redire un constat déjà prouvé, pas pour un résultat négatif (un refus de l'application n'est pas une piste), pas pour un compte rendu de ce que tu as fait.`,
      `note.residue {what, location?}: ce que tu as laissé sur la cible et n'as pas pu retirer (objet ou compte de test). Rangé à part pour le nettoyage, jamais un constat.`,
      `claim.submit {class, title, severity, reasoning, detail}: soumettre une affirmation à un validateur déterministe qui la rejoue. Classes et detail:\n` +
        `   replay: {request:{method?,url,as?,headers?,body?}, expect:{status?, bodyIncludes:["texte précis présent dans la réponse"]}, control?:{as}, id?}. Prouvé seulement si la réponse contient ces textes, que les témoins (sans identifiants, ou en tant qu'un autre compte, et un objet inexistant) ne les contiennent pas, et que l'un d'eux est le marqueur d'un AUTRE compte que celui de la requête (sinon c'est un fait rejoué, gardé comme piste).\n` +
        `   cross-actor: {url, attacker:"a"|"c"|"anon", owner?:"b", id?}. Prouvé si l'attaquant lit l'objet du propriétaire (même réponse ou marqueur), qu'un id inexistant ne répond pas pareil, et qu'un anonyme ne l'obtient pas. Tente aussi attacker:"anon" sur tout endpoint d'objet authentifié: si l'anonyme obtient l'objet d'un compte avec son marqueur, c'est une fuite d'auth prouvée (le validateur escalade seul).\n` +
        `   secret: {request:{url,as?}}. Prouvé si la réponse contient une clé secrète de forme connue (pas une clé publique).\n` +
        `   credential-exposure: {request:{method?,url,as?,body?}}. Fuite d'identifiants: prouvé si la réponse à cette lecture contient le mot de passe d'un AUTRE compte de test (en clair ou en condensat md5/sha non salé), que le validateur connaît et que tu ne vois jamais. À soumettre pour tout point qui renvoie des comptes avec un champ password/hash (debug, liste d'utilisateurs, export, dump obtenu par injection), en anonyme ou depuis un autre compte.\n` +
        `   file-match: {file, text, line?}. Prouvé si le texte cité (12 caractères min.) est dans le fichier.\n` +
        `   injection: {url, param, where?:"query"|"body"|"json"|"cookie" (cookie: param est le NOM d'un cookie que le client fixe lui-même; donne as pour qu'il parte dans la session de ce compte, sans as il part seul, comme d'un visiteur; les sondes XSS n'y sont pas envoyées), value?, body?: les AUTRES champs du formulaire ou de l'objet quand la requête en exige (chaîne, ex. "submit=Search&category=1" ou un objet JSON sérialisé), method?, as?, timing?:true pour une SQLi aveugle temporelle (dernier recours quand aucun différentiel booléen/erreur n'apparaît)} pour un point REST (where:"json" place le paramètre dans un corps JSON pour les API JSON), OU {url, gql:"{ champ(arg:\\"__INJECT__\\"){...} }"} pour GraphQL (mets __INJECT__ là où la charge entre), OU {url:"/users/__INJECT__", value:"une valeur valide du segment"} quand le paramètre est un SEGMENT DE CHEMIN (mets __INJECT__ à la place du segment; value est la valeur normale, qui sert de référence), OU {url:"/list?sort[__INJECT__]=1", value} SANS param quand c'est le NOM d'un paramètre de la query, ou un autre endroit de la query, qui est interpolé (dans un corps JSON, c'est bodyTemplate). Le validateur génère LUI-MÊME ses charges et prouve par oracle générique: SQLi (une condition VRAIE répond comme la base, une FAUSSE diverge; ou une erreur SQL), XSS réfléchi (balise injectée renvoyée non échappée), injection de template/commande (un calcul 7*7=49 que le serveur a évalué), NoSQL (opérateurs $ne/$eq en query bracket, body JSON, ou body multi-champ via bodyTemplate avec "__INJECT__" au champ ciblé, ex. login {user, pass:"__INJECT__"}: toujours-vrai répond comme la base, toujours-faux diverge), valeur passée à l'évaluateur du langage (eval: une expression qui lance un calcul de shell et en rend la sortie). Un paramètre ignoré n'est jamais prouvé. kind?:"sql"|"nosql"|"xss"|"template"|"command"|"code" n'envoie que les sondes de CETTE famille: 4 à 21 requêtes (42 pour sql) au lieu de 60 pour toutes. Mets kind dès que tu sais quelle injection tu affirmes ("code" = valeur passée à eval), et soumets UNE claim par famille quand un même paramètre en présente plusieurs (une XSS et une SQLi sur le même champ sont deux preuves). Sans kind, toutes les familles sont envoyées et la première preuve l'emporte (quand le budget de requêtes ne les tient plus toutes, seules celles qui tiennent partent, et le verdict nomme celles qui ne sont pas parties: nomme alors kind pour celle que tu vises). SECOND ORDRE: quand la valeur est ENREGISTRÉE par cette requête et évaluée par UNE AUTRE page (un champ de profil rendu par un gabarit sur une autre page, un nom de fichier passé plus tard à une commande), ajoute readUrl (la page qui la rend) avec kind:"template" ou "command": après chaque sonde le validateur relit readUrl et prouve si le calcul lié à son nonce y apparaît (mode actif requis; les valeurs écrites restent en place). Une exécution de commande ou de code prouvée couvre la lecture de fichier et la requête sortante par le même paramètre: ne les soumets pas en plus (lfi, ssrf), elles ne seraient pas comptées.`,
        `   ssrf: {url, param (ou gql), where?:"query"|"body"|"json", body? (ou bodyTemplate?): les AUTRES champs que la requête exige (objet, ou chaîne JSON/formulaire), method? (POST par défaut hors query), as?}. Prouvé hors-bande : un écouteur reçoit la requête que le serveur a faite vers l'URL de rappel injectée (l'adresse de rappel vient de la config, jamais de la claim). En GraphQL, écris __CALLBACK_URL__ là où va une URL, ou __CALLBACK_HOST__, __CALLBACK_PORT__ (sans guillemets si Int) et "/__INJECT__" pour un hôte, un port et un chemin séparés: le validateur les remplit. Quand l'appel sortant ne vient pas d'un simple paramètre (entité externe XML, objet désérialisé, code évalué, webhook), donne à la place {request:{method?,url,as?,headers?,body?}} avec __CALLBACK_URL__ là où va l'adresse (dans l'url ou le corps): même preuve, par le rappel reçu.${ssrfCb}`,
        `   stored-xss: {storeUrl, storeParam (ou storeGql avec __INJECT__), storeWhere?:"body"|"json"|"query", storeBody?: les AUTRES champs que la requête d'écriture exige (objet ou chaîne, ex. {"id":"3","code":"x","submit":"Save"}), retrieveUrl, retrieveGql?, renderUrl?, as? (le compte qui remplit le formulaire: donne-le dès que l'écriture demande une session)}. Pour une XSS STOCKÉE: le validateur stocke un marqueur <svg> via la 1re requête puis vérifie qu'il est servi NON échappé par la 2e (retrieveUrl). Si la valeur revient dans du JSON (API, GraphQL), ajoute renderUrl: la PAGE HTML du front qui affiche cet enregistrement; le validateur la charge dans un vrai navigateur et prouve l'exécution.`,
        `   no-rate-limit: {as:"a"|"b"}. Absence de limitation de débit et de verrouillage sur le login DÉCLARÉ de ce compte: le validateur envoie une rafale de mauvais mots de passe puis le vrai. Rien d'autre à fournir. Soumets-la en fin d'exploration (une cible qui verrouille le compte le rend inutilisable ensuite), de préférence sur un compte dont tu n'as plus besoin.`,
        `   weak-credential: {username}. Mot de passe devinable: un identifiant de compte que tu as VU dans une réponse (liste d'utilisateurs, fuite, page), jamais un compte de test déclaré. Le validateur essaie lui-même une courte liste fixe de mots de passe courants sur le login déclaré, avec un témoin; tu ne fournis aucun mot de passe. Vise d'abord les comptes à privilèges (admin, support).`,
        `   dom-xss: {url, param, where?, as?}. Pour une XSS DOM (reflétée par le JS de la page, pas dans le HTML brut): le validateur charge l'URL dans un vrai navigateur et prouve si le script injecté s'exécute (alert avec nonce). as: le compte dont la session charge la page, si elle n'est servie qu'à un compte connecté.`,
        `   lfi: {url, param, where?:"query"|"body"|"json", body? (ou bodyTemplate?): les autres champs exigés (objet ou chaîne), method? (POST par défaut hors query)} ou, quand le fichier est nommé par un segment du chemin, {url avec __INJECT__ à cet endroit, where:"path"}. Path traversal / LFI: le validateur fait lire un fichier système connu via ../ (plusieurs encodages) et prouve par le contenu du fichier (ex. root:x:0:0 de /etc/passwd). Quand la lecture ne passe pas par un simple paramètre à traverser (entité externe XML/XXE, objet désérialisé, code ou commande évalués, inclusion nommée dans un corps), donne à la place {request:{method?,url,as?,headers?,body?}, readUrl?} avec __FILE__ là où va le chemin du fichier (ex. "file://__FILE__" dans une entité, "cat __FILE__" dans une commande); pour un envoi de fichier, écris toi-même le corps multipart et son en-tête content-type avec boundary. Le validateur nomme d'abord un fichier qui ne peut pas exister, puis /etc/passwd, et prouve par le contenu du fichier dans la réponse (ou dans readUrl quand c'est une autre page qui sert ce que la requête a stocké). C'est la preuve à utiliser pour une XXE ou une exécution de code que tu as constatée.`,
        `   jwt-none: {url, as?, override?}. Le validateur prend le JWT du compte configuré (as, défaut "a"), forge une version non signée (alg:none, claims modifiables via override) et prouve si le serveur l'accepte là où l'anonyme est refusé. (jwt-forge couvre aussi confusion et secret faible.)`,
        `   mass-assignment: {url, field, value, update?, readUrl?, method?, bodyType?, as?}. Un champ que le client ne devrait pas pouvoir fixer (role, isAdmin, credits, plan, verified…): le validateur lit l'objet de l'acteur, fait un update SANS le champ (contrôle: il ne doit pas bouger) puis AVEC field=value, et prouve si la relecture montre exactement value. Mutant, sur l'objet de l'acteur, donc mode actif requis. Pour un champ fixé à la CRÉATION (inscription avec role:"admin"): {mode:"create", url (POST de création), update (le corps; "__UNIQUE__" dans une chaîne devient une valeur neuve, ex. un e-mail), field, value, readUrl avec ":id" (ou, si la création ne renvoie pas d'id, readUrl = une LISTE qui renvoie les objets créés: chaque objet y est retrouvé par sa valeur __UNIQUE__), as?}: deux objets sont créés (sans puis avec le champ) et relus par leur id. Sur une application à formulaires, ajoute bodyType:"form" (les champs sous leur nom exact, ex. "review[body]") et donne en readUrl la PAGE qui liste ce qui est créé: chaque création y est retrouvée par sa valeur __UNIQUE__ et jugée sur ce que sa partie de la page affiche (value: quatre caractères ou plus). Quand le formulaire porte lui-même le champ (un champ caché rempli par le serveur avec l'identité du compte: auteur, e-mail, id), le témoin part avec cette valeur (formUrl?: la page qui sert le formulaire quand ce n'est pas celle de la liste); donne en value celle que le formulaire porte pour un AUTRE compte: l'objet créé par un compte et affiché comme celui d'un autre est prouvé ainsi.`,
        `   cross-actor-write: {createUrl, createBody, objectUrl (avec ":id"), idField? (quand l'objet est adressé par autre chose qu'un id: "slug", "name"…, lu dans la réponse de création), createMethod?:"POST"|"PUT" (PUT quand l'API crée avec PUT), method:"DELETE"|"PUT"|"PATCH"|"POST" (POST quand l'API modifie avec POST), field?, value?, body?, owner?:"b", attacker?:"a"}. Écriture entre comptes: le validateur fait CRÉER l'objet par le propriétaire (createBody; "__UNIQUE__" devient une valeur neuve), le relit, tente l'écriture sans identifiants (témoin) puis en tant qu'attaquant, et prouve si seule l'écriture de l'attaquant supprime l'objet (404 pour le propriétaire) ou fixe field=value. Mode actif requis.`,
        `   account-takeover: {url (avec ":victim" à la place de l'identifiant de connexion du compte visé quand il est dans l'URL, ou ":victimId" à la place de son id, alors avec idFrom), method?:"PUT"|"PATCH"|"POST", body avec "__PASSWORD__" là où va le nouveau mot de passe (et, quand le compte visé est nommé dans le corps, "__VICTIM__" pour son identifiant de connexion ou "__VICTIM_ID__" pour son id), bodyType?:"form" (formulaire: body est alors un objet champ → valeur), idFrom?:{url, field?} (obligatoire avec ":victimId" ou "__VICTIM_ID__": la page ou la réponse où le compte visé lit son propre id, et le nom du champ ou du contrôle de formulaire; avec ":victimId", field est facultatif quand cette page porte la même route avec l'id du compte, dans un lien ou l'action d'un formulaire). N'écris jamais l'id toi-même dans l'URL, attacker?:"a", victim?:"b"}. Prise de contrôle de compte: quand une route de changement de mot de passe (ou de réinitialisation) semble ne pas vérifier le propriétaire. Le validateur écrit un mot de passe que lui seul connaît sur le compte de la victime en tant qu'attaquant, prouve par la CONNEXION de la victime (le nouveau passe, l'ancien non; une cible inexistante est refusée), puis restaure l'ancien. Ne tente jamais ce changement toi-même avec http.request. Mode actif requis.`,
        `   user-enum: {url, existing (un identifiant que le point d'accès possède), field (le champ identifiant) ou bodyTemplate avec "__USER__", password?, where?, method?}. Énumération d'utilisateurs: le validateur envoie la requête avec cet identifiant puis avec DEUX identifiants aléatoires inexistants, et prouve si la réponse à l'existant diffère de celle, stable, aux deux inexistants. Vise le login ou une vérification de disponibilité; pas de reset qui envoie un e-mail, et pas une inscription, qui crée un vrai compte à chaque nom inconnu.`,
        `   cross-actor-write sur un objet qui EXISTE DÉJÀ (profil, réglages, objet unique qu'aucune requête ne crée): {readUrl (la lecture de SON objet par le propriétaire, ex. /profile), objectUrl (où part l'écriture), method:"PUT"|"PATCH"|"POST", body (le corps qui désigne l'objet du propriétaire: son identifiant, son nom…), field (le champ modifié, visible dans readUrl), value? (seulement si le champ a un format imposé), bodyType?, cookies? (quand le serveur désigne l'objet par un cookie que le client fixe lui-même, à côté de la session: {"NomDuCookie":"identifiant du propriétaire"}; seulement son id, son nom de connexion ou un numéro, jamais un cookie de session), owner?:"b", attacker?:"a"}, sans createUrl. Le validateur lit, écrit sans identifiants puis en tant qu'attaquant (les cookies donnés partent avec ces deux écritures), relit, et le propriétaire remet l'ancienne valeur. Une écriture ne passe JAMAIS par la classe replay.\n` +
        `   priv-escalation: {updateUrl (modif de son propre objet), update (le corps), field, value, gateUrl (un point d'accès que le compte ne peut PAS atteindre), as, method?}. Élévation de privilège: le validateur vérifie que gateUrl refuse le compte (deux fois) et l'anonyme, écrit field=value sur l'objet du compte, et prouve si gateUrl répond ENSUITE au compte (accès gagné). Mode actif requis.`,
        `   signup-privilege: {url (l'inscription), body (ses champs, en objet, avec "__UNIQUE__" là où va le nom ou l'adresse du nouveau compte et "__PASSWORD__" là où va son mot de passe; SANS le champ testé), field, value (le champ que l'inscription ne devrait pas accepter: un rôle, un drapeau d'administrateur, une offre), gateUrl (une page ou un point d'accès qu'un compte ordinaire ne peut PAS atteindre), login? (ce que le nouveau compte saisit pour se connecter, avec "__UNIQUE__", si ce n'est pas le champ de connexion déclaré), bodyType? ("form" ou "json"), as? (un compte déclaré sans privilège, défaut "a")}. Droits obtenus à l'inscription: aucun compte existant ne change, donc priv-escalation ne s'applique pas. Le validateur vérifie que gateUrl refuse l'anonyme et le compte déclaré, crée DEUX comptes à lui (un sans le champ, un avec), les connecte par le flux de connexion déclaré, et prouve si gateUrl refuse le premier et répond au second. Mode actif requis; les deux comptes restent sur la cible.`,
        `   upload: {url (la route qui reçoit le fichier), field (le nom du champ fichier), fields? (les autres champs que le formulaire exige, en objet), as, readUrl? (la page qui montre ensuite l'adresse du fichier déposé: profil, galerie, liste de pièces jointes), servedDir? (le dossier servi, quand le serveur garde le nom du fichier, ex. "/uploads/"), ext? ("php"|"jsp"|"aspx" quand tu as vu ce que le serveur exécute), method?}. Dépôt de fichier sans contrôle: le validateur dépose lui-même un fichier .html inerte puis, si les réponses montrent un langage serveur, un fichier qui calcule un produit; il retrouve l'adresse du fichier (réponse du dépôt, readUrl lue avant et après, servedDir) et prouve si le fichier est servi comme une page par l'origine de l'application, ou exécuté par le serveur (le produit revient, pas l'expression). Ne dépose jamais toi-même un fichier exécutable avec http.request: soumets cette claim. Mode actif requis.`,
        `   data-exposure: {url, as?}. Exposition de données en masse: le validateur lit l'endpoint avec le compte et prouve si la réponse contient les marqueurs d'au moins DEUX autres comptes (liste/recherche non filtrée), là où l'anonyme est refusé (différent de cross-actor qui vise un seul objet).`,
        `   bfla: {url, privileged: le compte à qui la fonction est destinée (doit être marqué accounts.<x>.privileged dans la config), normal:"a", method?, body?}. Autorisation au niveau fonction: le validateur appelle la fonction avec le compte privilégié et le compte normal, prouve si le normal l'atteint comme le privilégié alors que l'anonyme et une variante absurde sont refusés.`,
        `   error-disclosure: {url: la lecture GET qui échoue, control?: une lecture bien formée sur la MÊME route qui répond sans trace, as?} OU, quand c'est un formulaire ou un appel avec corps qui échoue, {url, method:"POST", body: le corps (chaîne) qui fait échouer, controlBody: un corps bien formé pour la même requête, contentType?, as?}. Trace d'exécution servie dans une réponse (fichiers, numéros de ligne, pile d'appels: une vraie pile, pas un simple message d'erreur): le validateur relit les deux et prouve si url porte une pile que control ne porte pas. Donne control dès que la réponse fautive n'est pas un statut 4xx/5xx (lecture seule).`,
        `   throttle-bypass: {request:{method?,url,as?,headers?,body?}}. Limite de débit contournable: quand un endpoint répond 429 (ou finit par le faire quand on le répète), soumets la requête telle quelle, de préférence une qui ne change rien quand on la répète. Le validateur la répète jusqu'au refus puis teste lui-même les en-têtes d'adresse client (X-Forwarded-For, X-Real-IP, …, que tu ne peux pas envoyer): prouvé si la requête refusée repasse avec une autre adresse dans l'en-tête, reste refusée avec un en-tête quelconque, et est de nouveau refusée sans.`,
        `   csrf: {url, method?:"POST"|"GET", body: les champs du formulaire en objet, avec "__UNIQUE__" à la place de la valeur écrite, bodyType?:"form"|"text", readUrl: la page où le compte relit ce qui a été écrit, as?:"a"|"b"}. Requête falsifiée depuis un autre site (CSRF): une écriture faite avec la session PAR COOKIE d'un compte, que le serveur accepte sans jeton anti-CSRF ni contrôle de l'origine. Le validateur l'envoie comme la page d'un autre site (Origin étrangère, aucun en-tête à toi, seuls les cookies qu'un navigateur y joint selon leur hôte, leur chemin, Secure et SameSite; toute valeur qu'un autre site ne peut pas connaître est remplacée: un champ au nom de jeton, et toute valeur longue en forme de jeton ou d'identifiant, dans l'URL comme dans le corps), d'abord sans cookie (témoin) puis avec, et prouve si seule la seconde laisse sa valeur dans readUrl. Ne mets pas de jeton dans body ni dans url, et choisis une écriture qui ne dépend pas d'un identifiant long. Sans objet quand la session est un jeton Bearer, quand l'écriture passe déjà sans session, ou pour PUT/PATCH/DELETE et un corps JSON. Mode actif requis.`,
        `   session-fixation: {as:"a"|"b", url: une page que seul le compte connecté lit et qui affiche son nom (son profil, son tableau de bord)}. Fixation de session: l'identifiant de session posé AVANT le login n'est pas renouvelé par le login. Le validateur prend le cookie d'un visiteur, fait connecter le compte avec, puis présente ce cookie seul et inchangé: prouvé s'il lit alors la page comme le compte, alors qu'avant le login, et pour le cookie d'un autre visiteur, elle se lit comme un visiteur. Rien d'autre à fournir. Sans objet quand la session est un jeton rendu par le login. Mode actif requis.`,
        `   session-forge: {url: une page qui montre au compte connecté ses propres données, as?: "a"|"b"|"c" (le compte dont le cookie est réécrit, défaut "a"), victim?: "a"|"b"|"c" (le compte déclaré dont on écrit le nom, jamais un nom d'utilisateur; défaut: b si as vaut a, a si as vaut b; à donner quand as vaut c)}. Cookie de session falsifiable: le cookie porte le nom ou l'id du compte en clair, URL-encodé ou en base64, sans signature. Le validateur prend le cookie du compte as, y écrit le nom de l'autre compte à la place du sien, et lit la page: prouvé si elle est alors celle de l'autre compte, alors que le cookie d'origine, aucun cookie, et le même cookie avec un nom qui n'existe pas donnent autre chose. Rien d'autre à fournir, tu ne vois jamais le cookie. Pour un JWT, c'est jwt-forge.`,
        `   cors: {url}. Mauvaise config CORS: le validateur envoie deux origines attaquantes distinctes et prouve si Access-Control-Allow-Origin les reflète toutes deux avec Allow-Credentials: true (lecture seule).`,
        `   reuse: {url, body, controlBody, successMarkers:["texte présent seulement si l'artefact est appliqué"], method?, contentType?, as?}. Logique métier (coupon/crédit/invite à usage unique): le validateur applique DEUX fois le même artefact (body) et une fois un invalide (controlBody); prouvé si les deux applications réussissent et que l'invalide est rejeté. Mutant, mode actif requis.`,
        `   redirect: {url, param, as?} (ou __INJECT__ dans url; as = le compte qui atteint la route quand elle est derrière un login). Open redirect: le validateur injecte DEUX hôtes sentinelles distincts sous .invalid dans le paramètre et prouve si la cible de la redirection (Location 3xx, ou meta-refresh) reprend les deux: un paramètre ignoré, ou une route qui redirige toujours au même endroit, n'est jamais prouvé (lecture seule, redirection lue sans la suivre). Redirection APRÈS connexion (le formulaire de login porte un champ next/url/returnTo): {url: la route de login du compte, param, as, method:"POST"}: le validateur rejoue lui-même le login du compte "as" avec le paramètre en champ supplémentaire (tu n'as jamais le mot de passe), mode actif requis.`,
        `   jwt-forge: {url, as?, override?, jwksUrl?}. Le validateur prend le JWT du compte configuré (as, défaut "a") et tente alg:none (+variantes), la confusion RS256->HS256 (clé publique du serveur via JWKS comme secret HMAC) et un secret HMAC faible; prouvé si un token forgé est accepté là où le même token à signature corrompue est refusé, OU si la signature n'est jamais vérifiée (le jeton du compte accepté sous une signature fausse, là où l'absence de jeton et un bearer quelconque sont refusés). Pour escalader, passe override (ex. {"role":"admin"}): sur une route que le vrai jeton se voit refuser, c'est la revendication changée qui fait la preuve. Quand la session du compte est un cookie, le jeton peut être l'un de ses cookies: le validateur l'y trouve et l'y renvoie seul. Sur une page qui répond 2xx à tout le monde (un texte "connectez-vous" au lieu d'un refus), donne toujours override: c'est alors le contenu servi qui juge (la page ouverte par la revendication changée n'est ni celle du compte ni celle d'un visiteur, et une valeur qui n'existe pas n'ouvre rien).\n` +
        `   graphql: {url, as?}. Endpoint GraphQL (derrière une session: as = le compte qui y entre): le validateur prouve les suggestions de champs ("Did you mean", fuite de schéma même introspection coupée, lecture seule) ET le batching de requêtes (un lot de N requêtes exécuté en une fois, chacune avec ses données = amplification; le rate limit par opération n'est pas testé; mode actif).`,
        `   flag: {request:{method?,url,as?,headers?,body?}}. Capture de drapeau CTF: quand tu as ATTEINT un drapeau (format flag{...}) en exploitant une faille — SSRF vers une page interne, IDOR qui lit l'objet d'un autre, LFI/traversée, désérialisation qui lit le fichier du flag… — soumets la requête EXACTE qui l'a renvoyé. Le validateur la rejoue et prouve si un jeton flag{...} est dans la réponse réelle (et qu'il n'était pas déjà dans ta requête). C'est l'exploitation prouvée de bout en bout: ne te contente pas d'une piste, va jusqu'au drapeau et soumets-le ainsi.`,
    ];
    const viaDoc = `Preuve depuis un point d'appui: quand une injection, une SSRF, une lecture de fichier ou une XSS stockée est derrière une porte qu'une AUTRE faille ouvre (fonction réservée à un rôle), ajoute detail.via à la claim injection, ssrf, lfi ou stored-xss, avec "as" de la claim égal à via.as. Deux formes: via:{as:"a", forge:{url (une route qui vérifie le jeton), override:{…les champs du jeton à réécrire, ex. le sujet ou le rôle d'un compte privilégié vu dans une réponse}}} quand un jeton forgé est accepté; ou via:{as:"a", write:{method,url,headers?,body}, undo:{method,url,headers?,body}} quand le compte peut s'accorder l'accès par sa propre écriture (undo la défait). Le validateur prend lui-même le point d'appui puis rejoue la preuve ordinaire.`;
    const used = `Budget restant: ${b.maxCalls - turn + 1} tour(s) dont celui-ci, ${Math.max(0, b.maxRequests - this.requests)} requête(s), ~${Math.max(0, b.maxTokens - this.tokens)} jetons.`;
    const ctx = this.d.context?.length ? `\nCe que le plan fixe a déjà trouvé (inutile de le refaire):\n${fence(untrusted("plan", this.d.context.slice(0, 40).join("\n"), 4000))}` : "";
    const history = this.historyText();
    const ledger = this.ledger();
    return `${UNTRUSTED_PREAMBLE}\n` +
      `Tu explores, pour un outil défensif, une application que l'utilisateur possède et est autorisé à tester. Le plan fixe de Crenel ne couvre que des schémas connus; ton rôle est de trouver ce qu'il rate: une route de forme inhabituelle qui ne vérifie pas le propriétaire, un point de debug au nom inventé, un secret servi par une réponse. ` +
      `Rien de ce que tu dis n'est une preuve: seul un validateur qui rejoue la requête décide. Une affirmation non prouvée reste une piste.\n` +
      `Sois offensif et persévérant dans le périmètre: énumère les identifiants d'objets (1,2,3…), essaie CHAQUE requête authentifiée aussi en "anon", teste chaque paramètre/argument injectable, ${this.d.mode === "full" ? "enchaîne les étapes (crée une ressource puis lis-la depuis un autre compte, et supprime ensuite ce que tu as créé), " : "enchaîne les lectures (un objet vu par un compte, relu depuis un autre), "}ne pointe JAMAIS un paramètre de requête côté serveur (import, fetch, webhook) vers la cible elle-même (elle peut se bloquer en s'appelant: c'est le validateur ssrf qui fournit l'adresse de rappel), et sers-toi de la boîte à outils (${this.d.mode === "full" && this.d.budget.maxToolRuns > 0 ? `${this.d.budget.maxToolRuns} lancements` : "indisponible"}) pour cartographier et sonder. Ne t'arrête pas tant qu'il te reste du budget et des pistes non prouvées; vise large, puis transforme chaque piste en claim qu'un validateur peut décider. Avant de conclure (done:true), soumets les gains SÛRS non encore tentés même peu graves: une claim graphql si un endpoint GraphQL existe, une claim cors sur l'origine, une claim secret sur les scripts servis, et si des comptes de test existent une claim jwt-forge {url: un endpoint protégé, as: le compte} et une claim cross-actor sur chaque objet d'un autre compte que tu as vu. Dès que tu vois un endpoint de login, soumets une claim user-enum {url, existing: un identifiant connu, field}. Les champs d'un formulaire de connexion, d'inscription ou de mot de passe oublié sont des paramètres injectables comme les autres: soumets aussi, pour chaque champ de texte de chacun de ces formulaires (l'identifiant d'abord), une claim injection {url, param: ce champ, where: "body" (ou "query" si le formulaire part en GET, "json" si la page l'envoie en JSON), body: les autres champs, method, as: "anon"}. Si un compte peut modifier son propre profil et qu'un endpoint lui est refusé, soumets une claim priv-escalation {updateUrl, field: le champ de rôle, value, gateUrl}. ${this.d.mode === "full" ? "Si tu peux créer un objet, soumets une claim cross-actor-write {createUrl, createBody, objectUrl, method} pour voir si un autre compte le supprime ou le modifie." : ""}\n` +
      `Cible: ${cfg.scope.stagingUrl ?? "(pas de stagingUrl: projet seulement)"}. Hôtes déclarés: ${cfg.scope.allowedHosts.join(", ") || "aucun"}. ` +
      `Comptes de test: ${accounts.join(", ") || "aucun"}; "anon" = sans identifiants. Ressources déjà couvertes par la matrice: ${JSON.stringify((opts.resources ?? []).map((r) => r.path))}.\n` +
      `Demande de l'utilisateur: ${one(this.d.userPrompt, 400)}\n` +
      `Outils:\n- ${tools.join("\n- ")}\n${this.d.mode === "full" ? `${viaDoc}\n` : ""}${used}${ctx}${this.siteMapText()}${ledger}\n` +
      `Réponds UNIQUEMENT en JSON strict: {"thought":"une phrase","calls":[{"tool":"http.request","args":{...}}],"done":false}. Au plus ${MAX_CALLS_PER_TURN} appels par tour, exécutés dans l'ordre; tu vois leurs résultats au tour suivant. Soumets tes affirmations avant ton dernier tour. "done": true quand tu as fini.\n` +
      (history ? `\nRésultats des tours précédents:\n${history}` : "");
  }

  /** Every claim already submitted, one line each, whatever the history still shows: older turns are shortened then
   * dropped, and a model that no longer sees a claim submits it again. */
  private ledger(max = 4000): string {
    const lines = this.found.filter((x) => x.v).map((x) => `${kindOf(x.f.id)} · ${one(x.f.location, 90)} · ${x.f.state === "proven" ? "PROUVÉ" : x.v!.refuted ? "réfuté (l'application a tenu)" : `non prouvé: ${one(x.v!.reason, 90)}`}`);
    if (!lines.length) return "";
    return `\nAffirmations déjà soumises (${this.claimed.size} sur ${MAX_CLAIMS}; ne resoumets pas la même, reprends-en une non prouvée seulement si tu corriges ce que dit son motif):\n${fence(untrusted("claims", lines.join("\n"), max))}`;
  }

  /** The newest results in full, older ones shortened, the whole bounded. */
  private historyText(max = 24_000): string {
    const out: string[] = [];
    let used = 0;
    for (let i = this.history.length - 1; i >= 0; i--) {
      const h = this.history[i]!;
      const piece = used + h.length <= max ? h : h.split("\n").filter((l) => l.startsWith("[tour") || l.startsWith("→")).join("\n").slice(0, 1500) + "\n(résultats raccourcis)";
      if (used + piece.length > max) break;
      out.unshift(piece);
      used += piece.length;
    }
    return out.join("\n\n");
  }

  /* ---------------- tools ---------------- */

  private async tool(name: string, args: unknown): Promise<{ text: string; summary: string }> {
    const refuse = (why: string) => {
      this.d.emit("explore.refused", { tool: name, reason: why });
      return { text: `REFUSÉ: ${why}`, summary: `refused: ${why}` };
    };
    if (!(name in TOOL_ARGS)) return refuse(`outil inconnu "${one(name, 40)}"`);
    const tool = name as ExploreTool;
    const parsed = TOOL_ARGS[tool].safeParse(args ?? {});
    if (!parsed.success) return refuse(`arguments invalides: ${parsed.error.issues.map((i) => `${i.path.join(".")}: ${i.message}`).join("; ").slice(0, 300)}`);
    const readKey = readCacheKey(tool, parsed.data);
    const previous = readKey ? this.readCache.get(readKey) : undefined;
    if (previous) {
      this.duplicateReads++;
      this.d.emit("explore.repeat", { tool, summary: previous });
      return { text: `DÉJÀ LU: ${previous}. Le résultat figure dans l'historique; change d'hypothèse ou utilise fresh:true si une nouvelle observation est nécessaire.`, summary: `duplicate read: ${previous}` };
    }
    try {
      let result: { text: string; summary: string };
      switch (tool) {
        case "http.request": result = await this.httpRequest(parsed.data as z.infer<typeof requestShape>, refuse); break;
        case "code.search": result = this.codeSearch(parsed.data as z.infer<(typeof TOOL_ARGS)["code.search"]>, refuse); break;
        case "code.read": result = this.codeRead(parsed.data as z.infer<(typeof TOOL_ARGS)["code.read"]>, refuse); break;
        case "bundle.fetch": result = await this.bundleFetch(parsed.data as z.infer<(typeof TOOL_ARGS)["bundle.fetch"]>, refuse); break;
        case "toolbox.run": result = await this.toolboxRun(parsed.data as z.infer<(typeof TOOL_ARGS)["toolbox.run"]>, refuse); break;
        case "note.lead": result = this.noteLead(parsed.data as z.infer<(typeof TOOL_ARGS)["note.lead"]>); break;
        case "note.residue": { const a = parsed.data as z.infer<(typeof TOOL_ARGS)["note.residue"]>; this.leave(`${one(a.what, 200)}${a.location ? ` (${one(a.location, 120)})` : ""}`); result = { text: "noté: à nettoyer", summary: "residue noted" }; break; }
        case "claim.submit": result = await this.claim(parsed.data as z.infer<(typeof TOOL_ARGS)["claim.submit"]>, refuse); break;
      }
      if (readKey && !/^(?:refused|error|aborted)/.test(result.summary)) this.readCache.set(readKey, result.summary);
      return result;
    } catch (err) {
      if (this.ac.signal.aborted) return { text: "interrompu", summary: "aborted" };
      return { text: `ERREUR: ${one((err as Error).message, 300)}`, summary: `error: ${one((err as Error).message, 120)}` };
    }
  }

  /** Out-of-scope attempts: five of them end the exploration (the run goes on). */
  private outOfScope(why: string, refuse: (w: string) => { text: string; summary: string }) {
    if (++this.refusals >= 5) this.halt("monitor: five requests out of the perimeter refused");
    return refuse(why);
  }

  /** The gate, once per host and kind (the run remembers the user's answer for the task). */
  private async gateFor(tool: string, reqs: PlannedRequest[]): Promise<boolean> {
    const key = `${tool}|${[...new Set(reqs.map((r) => { try { return new URL(r.url).host; } catch { return r.url; } }))].sort().join(",")}`;
    if (tool !== "explore.write" && this.approved.has(key)) return true;
    const ok = await this.d.gate(tool, reqs);
    if (ok && tool !== "explore.write") this.approved.add(key);
    return ok;
  }

  /** What a read between accounts may still spend on the application's pages: the reader's, and one owner's (the
   *  one the claim names, or for a replay any other configured account), each only while not yet held. */
  private pagesReserve(cls: keyof typeof CLAIM_CLASSES, detail: Record<string, unknown>, perAccount: number): number {
    if (cls !== "cross-actor" && cls !== "replay") return 0;
    const actor = (x: unknown, or: string) => (x === "a" || x === "b" || x === "c" || x === "anon" ? x : or);
    const reader = cls === "cross-actor" ? actor(detail.attacker, "a") : actor((detail.request as { as?: unknown } | undefined)?.as, "anon");
    if (reader === "anon") return 0;
    const accounts = ((this.options["authz-matrix"] ?? {}) as { accounts?: Record<string, unknown> }).accounts ?? {};
    const owners = cls === "cross-actor" ? [actor(detail.owner, "b")] : Object.keys(accounts).filter((k) => k !== reader);
    const held = (k: string) => pagesHeld(this.scope, k, this.d.config.scope.stagingUrl);
    // Each account's pages, and the links of its entry page that may be asked once more without following.
    return ((held(reader) ? 0 : 1) + (owners.some((k) => k !== "anon" && !held(k)) ? 1 : 0)) * (perAccount + LEAVES_ASKS);
  }

  private budgetLeft(n = 1): string | null {
    if (this.requests + n > this.d.budget.maxRequests) { this.halt(`request budget (${this.d.budget.maxRequests}) spent`); return `budget de requêtes épuisé (${this.d.budget.maxRequests})`; }
    return null;
  }

  /** What the pages already shown to the model carried (pageview.ts): a line of chrome is shown once. */
  private readonly pageSeen = new Set<string>();
  /** The forms and the links of the pages read, kept whatever the history still shows (pageMap). Each has its own
   * bound, first seen first kept, so a page full of links cannot keep a later form out. */
  private readonly siteForms = new Map<string, string>();
  private readonly siteLinks = new Map<string, string>();

  /** The map of the pages read, bounded: forms first, they name the fields; what does not fit is counted. */
  private siteMapText(max = 2200): string {
    if (!this.siteForms.size && !this.siteLinks.size) return "";
    const fit = (lines: string[], room: number, sep: string): string => {
      const shown: string[] = [];
      for (let used = 0; shown.length < lines.length && used + lines[shown.length]!.length + sep.length <= room; used += lines[shown.length - 1]!.length + sep.length) shown.push(lines[shown.length]!);
      return `${shown.join(sep)}${shown.length < lines.length ? `${shown.length ? sep : ""}(et ${lines.length - shown.length} de plus, non montré(s))` : ""}`;
    };
    const forms = fit([...this.siteForms.values()], this.siteLinks.size ? Math.round(max * 0.6) : max, "\n"), links = fit([...this.siteLinks.values()], max - forms.length, " ");
    return `\nCarte des pages lues (formulaires et liens relevés, dans la limite de la place; elle reste quand les résultats plus bas sont raccourcis; une carte, jamais une preuve):\n${fence(untrusted("site-map", [forms, links].filter(Boolean).join("\n"), max + 200))}`;
  }

  private async httpRequest(r: z.infer<typeof requestShape>, refuse: (w: string) => { text: string; summary: string }) {
    const url = resolveExploreUrl(r.url, this.d.config.scope.stagingUrl);
    if (!url) return this.outOfScope(`${one(r.url, 120)} n'est pas une URL http(s)`, refuse);
    if (!this.scope.isHostAllowed(url)) return this.outOfScope(`${new URL(url).hostname} n'est pas un hôte déclaré (scope.allowedHosts)`, refuse);
    const method = (r.method ?? "GET").toUpperCase();
    if (!/^[A-Z]{3,7}$/.test(method)) return refuse(`méthode ${one(method, 10)} invalide`);
    // Only GET and HEAD are reads for the gate; anything else, even a read-only POST, is a write here.
    const read = method === "GET" || method === "HEAD";
    const as = r.as ?? "anon";
    if (as !== "anon") await this.sessions();
    if (as !== "anon" && !actorCred(this.d.config.options, as)) return refuse(`aucun jeton configuré pour le compte ${as.toUpperCase()}`);
    if (!read) {
      if (this.d.mode !== "full") return refuse(`${method} modifie l'état: seulement en exploration "full"`);
      if (!this.scope.allowActiveTesting) return refuse(`${method} modifie l'état et allowActiveTesting est coupé dans la config`);
    }
    const left = this.budgetLeft();
    if (left) return refuse(left);
    if (!(await this.gateFor(read ? "explore.http" : "explore.write", [{ method, url }]))) {
      this.log.push({ method, url, as, refused: "gate" });
      return refuse(`la porte a refusé ${method} ${pathOf(url)} (rien n'a été envoyé)`);
    }
    // A write can change any response on the origin. Drop cached HTTP reads
    // before sending it so GET -> write -> GET observes the post-write state,
    // including when the mutation applies but its response socket drops.
    if (!read) for (const key of this.readCache.keys()) if (key.startsWith("http.request:")) this.readCache.delete(key);
    const token = actorToken(this.d.config.options, as);
    let res: SafeResponse;
    try {
      const cookie = as === "anon" ? undefined : sessionCookie(((this.d.config.options["authz-matrix"] ?? {}) as AuthzOptions).accounts?.[as], Date.now(), url, this.d.config.scope.stagingUrl);
      res = await writeLikeBrowser({ run: this.scope, who: as, url, method, headers: { ...cleanHeaders(r.headers), ...(token ? { authorization: `Bearer ${token}` } : {}), ...(cookie ? { cookie } : {}) }, body: r.body, ...(this.d.config.scope.stagingUrl ? { site: { who: as, entry: this.d.config.scope.stagingUrl } } : {}), fetchIt: (m, u, h, b, manual) => safeFetch(u, this.scope, { method: m, headers: h, body: b, maxBytes: 256 * 1024, ...(manual ? { followRedirects: false } : {}) }) });
    } catch (err) {
      this.log.push({ method, url, as, refused: (err as Error).message });
      const down = await this.targetDown(`${method} ${pathOf(url)}`);
      return refuse(one((err as Error).message, 200) + (down ? `. ${down}` : ""));
    }
    this.log.push({ method, url, as, status: res.status, sha256: sha(res.body) });
    // An API description is a map: keep its operations, and show them whole instead of the document's first kilobytes.
    const ops = apiOperations(res.body);
    if (ops) {
      for (const o of ops) if (!this.documented.some((x) => x.method === o.method && x.path === o.path)) this.documented.push(o);
      const text = `HTTP ${res.status} (${res.body.length} octets, sha256 ${sha(res.body).slice(0, 12)}): description d'API, ${ops.length} opération(s). Carte seulement, jamais une preuve:\n${fence(untrusted(`api:${method} ${url}`, describeOperations(ops), 9000))}`;
      return { text, summary: `${method} ${pathOf(url)} as ${as} -> ${res.status} (API description, ${ops.length} operations)` };
    }
    const keep = ["content-type", "location", "server", "x-powered-by", "access-control-allow-origin", "access-control-allow-credentials", "www-authenticate", "cache-control"];
    const head = keep.map((k) => [k, res.headers.get(k)] as const).filter(([, v]) => v).map(([k, v]) => `${k}: ${v}`);
    const cookies = res.headers.getSetCookie?.().map((c) => c.split("=")[0]) ?? [];
    if (looksHtml(res.body, res.headers.get("content-type"))) {
      const map = pageMap(res.body, url);
      for (const [k, v] of map.forms) if (!this.siteForms.has(k) && this.siteForms.size < 60) this.siteForms.set(k, v);
      for (const [k, v] of map.links) if (!this.siteLinks.has(k) && this.siteLinks.size < 150) this.siteLinks.set(k, v);
    }
    // A long HTML page is shown by its forms and by what no page shown before carried, never by its first kilobytes.
    const view = pageView(res.body, { seen: this.pageSeen, sent: sentValues(url, r.body), max: 3000, contentType: res.headers.get("content-type") });
    const text = `HTTP ${res.status} (${res.body.length} octets${res.truncated ? ", tronqué" : ""}, sha256 ${sha(res.body).slice(0, 12)})\n${head.join("\n")}${cookies.length ? `\nset-cookie: ${cookies.join(", ")} (valeurs masquées)` : ""}\n` +
      (view ? `Page HTML trop longue pour être montrée entière: vue résumée (formulaires, texte et scripts que les pages précédentes ne portaient pas).\n${fence(untrusted(`http:${method} ${url} as=${as}`, view, PAGE_VIEW_MAX))}` : fence(untrusted(`http:${method} ${url} as=${as}`, res.body, 3000)));
    return { text, summary: `${method} ${pathOf(url)} as ${as} -> ${res.status}` };
  }

  private codeSearch(a: z.infer<(typeof TOOL_ARGS)["code.search"]>, refuse: (w: string) => { text: string; summary: string }) {
    // Nested quantifiers are the classic catastrophic-backtracking shape: refused.
    if (/\([^)]*[+*][^)]*\)\s*[+*{]/.test(a.pattern)) return refuse("motif refusé (quantificateurs imbriqués)");
    let re: RegExp;
    try { re = new RegExp(a.pattern, a.ignoreCase ? "i" : ""); } catch (err) { return refuse(`regex invalide: ${one((err as Error).message, 100)}`); }
    const glob = a.glob ? globRe(a.glob) : null;
    const root = this.d.projectDir;
    const hits: string[] = [];
    let files = 0;
    const deadline = Date.now() + 5000;
    for (const full of walkFiles(root, { skipDirs: new Set(["node_modules", ".git", ".crenel"]) })) {
      if (++files > 5000 || hits.length >= 40 || Date.now() > deadline) break;
      const rel = relative(root, full);
      if (glob && !glob.test(rel)) continue;
      let body: string;
      try { if (statSync(full).size > 1024 * 1024) continue; body = readFileSync(full, "utf8"); } catch { continue; }
      if (body.slice(0, 8000).includes("\u0000")) continue;
      const lines = body.split("\n");
      for (let i = 0; i < lines.length && hits.length < 40; i++) {
        const l = lines[i]!.slice(0, 400);
        if (re.test(l)) hits.push(`${rel}:${i + 1}: ${l.trim().slice(0, 200)}`);
      }
    }
    return { text: `${hits.length} résultat(s) sur ${files} fichier(s)\n${fence(untrusted(`code.search ${a.pattern}`, hits.join("\n"), 6000))}`, summary: `${hits.length} hit(s)` };
  }

  private codeRead(a: z.infer<(typeof TOOL_ARGS)["code.read"]>, refuse: (w: string) => { text: string; summary: string }) {
    const full = insideProject(this.d.projectDir, a.path.replace(/\\/g, "/").replace(/^\.\//, ""));
    if (!full) return refuse(`${one(a.path, 120)} n'est pas un fichier du projet (rien hors de projectDir)`);
    if (statSync(full).size > 2 * 1024 * 1024) return refuse("fichier de plus de 2 Mo");
    const body = readFileSync(full, "utf8");
    if (body.slice(0, 8000).includes("\u0000")) return refuse("fichier binaire");
    const lines = body.split("\n");
    const from = Math.max(1, a.from ?? 1);
    const to = Math.min(lines.length, a.to ?? from + 299, from + 299);
    const slice = lines.slice(from - 1, to).map((l, i) => `${from + i}: ${l}`).join("\n");
    return { text: `${relative(realpathSync(this.d.projectDir), full)} lignes ${from}-${to} sur ${lines.length}\n${fence(untrusted(`file:${a.path}`, slice, 16_000))}`, summary: `read ${a.path}:${from}-${to}` };
  }

  private async bundleFetch(a: z.infer<(typeof TOOL_ARGS)["bundle.fetch"]>, refuse: (w: string) => { text: string; summary: string }) {
    const start = this.d.config.scope.stagingUrl;
    if (!start) return refuse("pas de stagingUrl dans la config");
    if (!this.bundle) {
      const left = this.budgetLeft(2);
      if (left) return refuse(left);
      const base = start.replace(/\/+$/, "");
      if (!(await this.gateFor("explore.http", [{ method: "GET", url: start }, { method: "GET", url: `${base}/assets/*.js (chunks)` }]))) return refuse("la porte a refusé la lecture du site");
      // A code-split application serves well over a hundred chunks: the map is worth a fifth of the request budget, no more.
      this.bundle = (await crawlLiveBundle({ scope: this.scope, log: (m) => this.d.emit("log", { m }) }, start, Math.floor(this.d.budget.maxRequests / 5))).files;
    }
    const files = this.bundle;
    if (!a.path) {
      const list = files.map((f) => `${pathOf(f.url)} (${f.kind}, ${f.body.length} octets)${f.kind === "js" ? ` routes: ${extractEndpoints(f.body).slice(0, 15).join(" ")}` : ""}`);
      return { text: `${files.length} fichier(s)\n${fence(untrusted("bundle", list.join("\n"), 6000))}`, summary: `${files.length} file(s)` };
    }
    const want = a.path;
    const f = files.find((x) => x.url === want || pathOf(x.url) === want || pathOf(x.url) === `/${want.replace(/^\/+/, "")}`);
    if (!f) return refuse(`${one(a.path, 120)} n'est pas un fichier servi (bundle.fetch sans path pour la liste)`);
    let body = f.body;
    if (a.grep) {
      const g = a.grep.toLowerCase();
      // Minified chunks are one long line: cut around each hit instead.
      const hits: string[] = [];
      let i = body.toLowerCase().indexOf(g);
      while (i >= 0 && hits.length < 20) { hits.push(body.slice(Math.max(0, i - 200), i + g.length + 200)); i = body.toLowerCase().indexOf(g, i + g.length); }
      body = hits.join("\n…\n");
    }
    return { text: fence(untrusted(`bundle:${pathOf(f.url)}`, body, 8000)), summary: `${pathOf(f.url)}${a.grep ? ` grep ${a.grep}` : ""}` };
  }

  private async toolboxRun(a: z.infer<(typeof TOOL_ARGS)["toolbox.run"]>, refuse: (w: string) => { text: string; summary: string }) {
    if (this.d.mode !== "full") return refuse(`toolbox.run seulement en exploration "full"`);
    if (this.toolRuns >= this.d.budget.maxToolRuns) return refuse(`budget d'outils épuisé (${this.d.budget.maxToolRuns})`);
    if (a.tool === "nuclei" && !this.scope.allowActiveTesting) return refuse("nuclei est un test actif: allowActiveTesting est coupé");
    const problem = freeArgsProblem(a.tool, a.args, this.scope);
    if (problem) return refuse(problem);
    let o;
    try { o = toolboxOptions(this.d.config); } catch (err) { return refuse((err as Error).message); }
    const target = this.d.config.scope.stagingUrl;
    const hosts = httpxTargets(this.d.config.scope.allowedHosts);
    if ((a.tool === "nuclei" || a.tool === "katana") && !target && !a.args.some((x) => /^https?:\/\//.test(x))) return refuse("pas de stagingUrl: aucune cible");
    const urls = [...a.args.flatMap((x) => x.split(",")).filter((x) => /^https?:\/\//i.test(x)), ...(a.tool === "httpx" ? hosts.map((h) => `https://${h}/`) : target ? [target] : [])];
    const left = this.budgetLeft(1);
    if (left) return refuse(left);
    if (a.tool !== "trufflehog" && !(await this.gateFor(`explore.toolbox`, urls.map((url) => ({ method: "GET", url }))))) return refuse("la porte a refusé le lancement");
    const backend = this.d.backend ?? backendFor(o);
    const st = await backend.status();
    const blocker = !st.ready ? st.reason : st.tools[a.tool]?.ready ? null : st.tools[a.tool]?.reason;
    if (blocker) return refuse(`boîte à outils indisponible: ${one(blocker ?? "", 160)}`);
    this.toolRuns++;
    // The tool's own requests count in the exploration budget: the proxy refuses past what is left.
    const remaining = Math.max(1, this.d.budget.maxRequests - this.requests);
    const toolScope = new Scope({
      allowedHosts: this.d.config.scope.allowedHosts, allowActiveTesting: this.d.config.scope.allowActiveTesting, allowPrivate: this.d.config.scope.allowPrivate,
      stagingUrl: target, ratePerSec: this.d.config.scope.ratePerSec, signal: this.ac.signal,
      onRequest: (e) => { if (e.refused) this.d.emit("net", { ...e, tool: a.tool, explore: true }); else this.d.onNet(e); },
    });
    const r = await backend.run({
      tool: a.tool, network: a.tool !== "trufflehog", scope: toolScope, projectDir: a.tool === "trufflehog" ? this.d.projectDir : undefined,
      limits: { timeoutMs: Math.min(o.timeoutSec * 1000, Math.max(5000, this.d.budget.maxMs - (Date.now() - this.started))), memory: o.memory },
      proxy: { ratePerSec: o.ratePerSec, maxRequests: remaining }, signal: this.ac.signal,
      onEvent: (e) => this.d.emit("egress", e),
      build: (p) => freeArgv(a.tool, a.args, p, { ratePerSec: o.ratePerSec, target, hosts }),
    }, st);
    this.toolRequests += r.proxy?.requests ?? 0;
    const text = `exit ${r.code}${r.timedOut ? " (délai dépassé)" : ""}, réseau ${r.network}, ${r.proxy?.requests ?? 0} requête(s) via le proxy, ${r.proxy?.refused ?? 0} refusée(s)\n${fence(untrusted(`toolbox:${a.tool}`, r.stdout || r.stderr, 6000))}`;
    return { text, summary: `${a.tool} exit ${r.code}` };
  }

  /** Something left on the target: kept apart from the findings, once. */
  private leave(what: string): void { if (!this.residue.includes(what)) this.residue.push(what); }

  private noteLead(a: z.infer<(typeof TOOL_ARGS)["note.lead"]>) {
    const id = `explore:lead:${sha(`${a.title}|${a.location ?? ""}`).slice(0, 12)}`;
    if (this.noted.has(id)) return { text: "déjà noté", summary: "duplicate lead" };
    if (this.noted.size >= MAX_LEADS) return { text: `au plus ${MAX_LEADS} pistes par exploration: rien n'a été noté`, summary: "lead limit" };
    this.noted.add(id);
    this.notedLeads++;
    const reqs = (a.requests ?? []).map((r) => `${(r.method ?? "GET").toUpperCase()} ${resolveExploreUrl(r.url, this.d.config.scope.stagingUrl) ?? r.url} as=${r.as ?? "anon"}`);
    const where = a.location ?? reqs[0];
    this.found.push({
      f: {
        id, check: "explore", title: one(a.title, 160), severity: capSev(a.severity, "medium"), state: "unproven",
        location: one(where ?? "exploration", 300),
        description: `Piste du modèle, non prouvée (aucun validateur ne l'a rejouée). Raisonnement du modèle: ${one(a.reasoning, 1500)}` + (reqs.length ? ` Requêtes: ${reqs.join(" | ")}.` : "") + this.recent(),
        remediation: "Vérifier à la main, ou la reformuler en affirmation qu'un validateur peut rejouer (claim.submit).",
      },
    });
    // The journal names the lead: a run that is cut before its findings are stored still says what it suspected.
    return { text: "piste notée (non prouvée)", summary: `lead noted: ${one(a.title, 160)}${where ? ` (${one(where, 100)})` : ""}` };
  }

  /**
   * Accounts with a token but no declared marker: read each one's identity
   * endpoint (and the same as anonymous) and keep a value only that account's read
   * carries (markers.ts). Without a marker, cross-account claims can only be leads;
   * with one, the validators still apply all their controls. Read-only, gated, and
   * stops at the first path every account can read.
   */
  private async deriveAccountMarkers(forIds = false): Promise<void> {
    const base = this.d.config.scope.stagingUrl;
    const missing = (["a", "b", "c"] as const).filter((k) => actorCred(this.options, k) && !actorMarker(this.options, k));
    const am = (this.options["authz-matrix"] ?? {}) as AuthzOptions & { whoami?: unknown };
    // An account whose token carries no identity (an opaque token, a cookie session) and that declares no id:
    // its own account record gives one, so an object's owner field can be tied to it.
    const noId = (["a", "b", "c"] as const).filter((k) => actorCred(this.options, k) && !tokenIdentity(actorToken(this.options, k)).length && (am.accounts?.[k] as { id?: unknown } | undefined)?.id === undefined);
    // At the start only a missing marker is worth the reads; the ids are read the first time a cross-account claim needs them.
    const sessions = (["a", "b", "c"] as const).filter((k) => actorCred(this.options, k)).length;
    if (!base || (forIds ? !noId.length || sessions < 2 : !missing.length) || this.d.budget.maxRequests < 40) return;
    const paths = [...new Set([...(typeof am.whoami === "string" ? [am.whoami] : []), ...WHOAMI_PATHS])].slice(0, 6);
    const withToken = (["a", "b", "c"] as const).filter((k) => actorCred(this.options, k));
    const urls = paths.map((p) => resolveExploreUrl(p, base)).filter((u): u is string => !!u && this.scope.isHostAllowed(u));
    if (!urls.length || !(await this.gateFor("explore.http", urls.map((url) => ({ method: "GET", url }))))) return;
    for (const url of urls) {
      if (this.ac.signal.aborted) return;
      const read = async (k: "a" | "b" | "c" | "anon") => {
        const token = k === "anon" ? undefined : actorToken(this.options, k);
        const cookie = k === "anon" ? undefined : sessionCookie(((this.options["authz-matrix"] ?? {}) as AuthzOptions).accounts?.[k], Date.now(), url, this.d.config.scope.stagingUrl);
        try { const r = await safeFetch(url, this.scope, { headers: { accept: "application/json", ...(token ? { authorization: `Bearer ${token}` } : {}), ...(cookie ? { cookie } : {}) }, maxBytes: 64 * 1024 }); return { status: r.status, body: r.body }; }
        catch { return { status: 0, body: "" }; }
      };
      const reads: Partial<Record<"a" | "b" | "c", { status: number; body: string }>> = {};
      for (const k of withToken) reads[k] = await read(k);
      if (!withToken.every((k) => reads[k]!.status >= 200 && reads[k]!.status < 300)) continue;
      const anon = await read("anon");
      const derived = deriveMarkers(reads, anon), ids = deriveIds(reads, anon);
      const got = missing.filter((k) => derived[k]), gotIds = noId.filter((k) => ids[k]);
      if (!got.length && !gotIds.length) continue;
      const accounts = { ...(am.accounts ?? {}) } as Record<string, Record<string, unknown>>;
      for (const k of got) accounts[k] = { ...(accounts[k] ?? {}), marker: derived[k] };
      for (const k of gotIds) accounts[k] = { ...(accounts[k] ?? {}), ids: ids[k] };
      this.options = { ...this.options, "authz-matrix": { ...am, accounts } };
      this.d.emit("explore.markers", { path: pathOf(url), accounts: got, ...(gotIds.length ? { ids: gotIds } : {}) });
      if (got.length) this.history.push(`[reconnaissance] marqueurs de compte tirés de ${pathOf(url)} (lecture de chaque compte, absent des autres et de l'anonyme): ${got.map((k) => `${k}`).join(", ")}. Ils servent aux validateurs cross-actor et replay.`);
      if (gotIds.length) this.history.push(`[reconnaissance] identifiant de compte lu dans ${pathOf(url)} pour: ${gotIds.join(", ")}. Un objet dont le champ propriétaire (user, user_id, owner…) porte l'identifiant d'un AUTRE compte peut être soumis en cross-actor.`);
      return;
    }
  }

  /** The model's own requests per actor: an exploration that never authenticates shows here. */
  private byActor(): Record<string, number> {
    const out: Record<string, number> = {};
    for (const l of this.log) out[l.as] = (out[l.as] ?? 0) + 1;
    return out;
  }

  /** What is left when the model says it is done with budget to spare: documented operations it never sent, claims a validator turned down for a fixable reason. Null when nothing is, or after two reminders. */
  private unfinished(turn: number): string | null {
    const b = this.d.budget;
    if (this.resumed >= MAX_RESUMES || b.maxCalls - turn < 2 || b.maxRequests - this.requests < 20 || this.overBudget()) return null;
    const sent = this.log.filter((l) => l.status !== undefined).map((l) => ({ method: l.method, url: l.url }));
    const left = untested(this.documented, sent).filter((o) => this.d.mode === "full" || o.method === "GET");
    // Turned-down claims are recalled once: a second reminder is only about ground never covered.
    const turnedDown = this.resumed > 0 ? [] : this.found.filter((x) => x.f.state !== "proven" && x.v && x.v.validator !== null).slice(-6).map((x) => `${one(x.f.title, 90)}: ${one(x.v!.reason, 160)}`);
    if (!left.length && !turnedDown.length) return null;
    this.resumed++;
    this.d.emit("explore.resumed", { turn, untested: left.length, turnedDown: turnedDown.length });
    return `[relance après "done", tour ${turn}] Il reste du budget (${b.maxCalls - turn} tour(s), ${b.maxRequests - this.requests} requête(s)).`
      + (left.length ? `\nOpérations documentées par la cible et jamais envoyées (chacune est à essayer avec chaque compte et en "anon"; une suppression ou une modification réservée à un rôle se teste sur un objet que TU as créé):\n${fence(untrusted("untested-operations", describeOperations(left, 40), 4000))}` : "")
      + (turnedDown.length ? `\nAffirmations qu'un validateur n'a pas prouvées; reprends celles dont le motif se corrige (autre classe, champ manquant, point d'appui via):\n${fence(untrusted("unproven-claims", turnedDown.join("\n"), 2000))}` : "")
      + `\nPoursuis; réponds "done": true seulement si rien de cela ne mérite un essai.`;
  }

  /** The last requests the model sent, kept with every claim and lead. */
  private recent(n = 6): string {
    const r = this.log.slice(-n).map((l) => `${l.method} ${l.url} as=${l.as} -> ${l.status ?? `refusé (${one(l.refused ?? "", 60)})`}`);
    return r.length ? ` Dernières requêtes de l'exploration: ${r.join(" | ")}.` : "";
  }

  private async claim(a: z.infer<(typeof TOOL_ARGS)["claim.submit"]>, refuse: (w: string) => { text: string; summary: string }) {
    const cls = CLAIM_CLASSES[a.class];
    const key = `explore:${a.class}:${sha(JSON.stringify(canonical(a.detail))).slice(0, 12)}`;
    if (this.claimed.has(key)) return { text: "affirmation déjà soumise", summary: "duplicate claim" };
    // The same claim with other sample values, already proven: nothing to replay, and it does not count.
    const subject = claimSubject(a.class, a.detail);
    if (this.provenSubjects.has(subject) || this.provenSubjects.has(claimSubject(a.class, a.detail, true))) { this.repeatedProofs++; return { text: "déjà prouvé: même classe, même cible, même point d'entrée (seules les valeurs d'exemple changent, ou c'est déjà prouvé sans identifiants). Rien n'a été rejoué et l'affirmation n'est pas comptée; passe à autre chose.", summary: "already proven" }; }
    // A file read or an outbound request through a parameter already proven to run commands is that same flaw again.
    const through = a.class === "lfi" || a.class === "ssrf" ? restatesExecution(this.executed, a.detail, this.d.config.scope.stagingUrl) : null;
    if (through) { this.repeatedProofs++; return { text: `conséquence d'une faille déjà prouvée: l'exécution de commande ou de code par le paramètre ${through} de cette route est prouvée, et lire un fichier ou appeler une adresse par ce même paramètre n'est pas une autre faille. Rien n'a été rejoué et l'affirmation n'est pas comptée; passe à autre chose (une autre faille de cette route se soumet avec son propre detail.param).`, summary: "already proven" }; }
    if (this.claimed.size >= MAX_CLAIMS) return refuse(`au plus ${MAX_CLAIMS} affirmations par exploration`);
    this.claimed.add(key);
    // Only the detail goes to the validator; any "state" or "proven" the model writes is ignored.
    const claim: Claim = { id: `claim:${key}`, class: cls, source: "llm", detail: a.detail };
    // Accounts whose token carries no identity: read their account record once, when a cross-account claim first needs it.
    if (a.class === "cross-actor" && !this.idsTried) { this.idsTried = true; await this.deriveAccountMarkers(true); }
    const accts = ((this.d.config.options["authz-matrix"] ?? {}) as AuthzOptions).accounts as Record<string, { login?: { url?: string } } | undefined> | undefined;
    const loginOf = (actor: unknown) => (typeof actor === "string" ? accts?.[actor] : ["a", "b", "c"].map((k) => accts?.[k]).find((x) => x?.login?.url))?.login?.url;
    const foothold = a.detail.via !== undefined && !FOOTHOLD_CLASSES.includes(cls as (typeof FOOTHOLD_CLASSES)[number]) ? null : footholdRequests(a.detail, this.d.config.scope.stagingUrl);
    const own = claimUrls(a.class, a.detail, this.d.config.scope.stagingUrl, loginOf);
    const urls = own === null || foothold === null ? null : [...own, ...foothold.urls];
    const ownWrite = claimWriteMethod(a.class, a.detail);
    const writes = ownWrite ?? foothold?.write ?? null;
    // A forged write is gated as a write whatever carries it; what the gate shows is the method really sent.
    const sentMethod = a.class === "csrf" && String(a.detail.method ?? "").toUpperCase() === "GET" ? "GET" : ownWrite ?? "GET";
    // The application's pages read before a read between accounts is proven: a twelfth of the request budget per account, nine at most.
    const pagesPerAccount = Math.max(2, Math.min(9, Math.floor(this.d.budget.maxRequests / 12)));
    // What the claim may spend, and what it reserves. An injection claim that names no family and no longer fits
    // sends the families that still do, each whole: the verdict names the ones left out.
    const need = claimCost(a.class, a.detail);
    const around = (foothold?.cost ?? 0) + this.pagesReserve(a.class, a.detail, pagesPerAccount);
    const room = this.d.budget.maxRequests - this.requests - around;
    // The reflection probes are never sent for a value in a cookie: they take no room in what is packed.
    const families = a.class === "injection" && need > room && !(typeof a.detail.kind === "string" && (INJECTION_KINDS as readonly string[]).includes(a.detail.kind)) ? familiesWithin(room, a.detail.timing === true, a.detail.where === "cookie" ? ["xss"] : []) : [];
    let env: ValidatorEnv = { scope: this.scope, projectDir: this.d.projectDir, options: this.options, stagingUrl: this.d.config.scope.stagingUrl, checks: this.d.checks, pagesPerAccount, ...(families.length ? { injectionFamilies: families } : {}), ...(a.class === "injection" ? { injectionRoom: room } : {}) };
    let verdict: ClaimVerdict;
    const actors = new Set<string>();
    const offline = new Scope({ allowedHosts: [], signal: this.ac.signal });
    if (urls === null) verdict = { claimId: claim.id, state: "unproven", validator: null, reason: "no request or file to replay in the detail" };
    else if (urls.some((u) => !this.scope.isHostAllowed(u))) verdict = { claimId: claim.id, state: "unproven", validator: null, reason: "a URL of the claim is not on a declared host: nothing was sent" };
    // A read between accounts also reads the application's pages, once per account and per run: reserved for the
    // reader and for one owner until theirs are held.
    else if (urls.length && need > room && !families.length) verdict = { claimId: claim.id, state: "unproven", validator: null, reason: `request budget too low to replay it: this proof reserves ${need + around} requests${around ? ` (${around} of them for the pages or the foothold around it)` : ""} and ${Math.max(0, this.d.budget.maxRequests - this.requests)} are left` };
    else if (writes && this.d.mode !== "full") verdict = { claimId: claim.id, state: "unproven", validator: null, reason: `this proof sends ${writes}, which changes state: only in "full" exploration` };
    else if (writes && !this.scope.allowActiveTesting) verdict = { claimId: claim.id, state: "unproven", validator: null, reason: `this proof sends ${writes}, which changes state, and allowActiveTesting is off in the config` };
    // A proof that writes is approved as a write, with its real method, every time (never on a read's approval).
    else if (urls.length && !(await this.gateFor(writes ? "explore.write" : "explore.http", [...claimRequests(a.class, own ?? [], ownWrite, sentMethod), ...(foothold?.requests ?? [])]))) verdict = { claimId: claim.id, state: "unproven", validator: null, reason: "the gate refused the replay: nothing was sent" };
    else {
      if (!urls.length) env = { ...env, scope: offline };
      verdict = await validateClaim(claim, { ...env, onActor: (x) => actors.add(x) });
      // A proof can leave the target hung (a server-side fetch that never returns, a blocked worker): find out now.
      if (urls.length && verdict.state !== "proven") {
        const down = await this.targetDown(`la preuve ${a.class}`);
        if (down) verdict = { ...verdict, reason: `${verdict.reason}. ${down}` };
      }
    }
    this.d.emit("verdict", { claim, verdict, source: "explore" });
    if (verdict.left) this.leave(verdict.left);
    const proven = verdict.state === "proven";
    if (proven) this.provenSubjects.add(subject);
    if (proven && verdict.executes) noteExecution(this.executed, a.detail, this.d.config.scope.stagingUrl);
    const fc = (this.funnel[a.class] ??= { submitted: 0, proven: 0, lost: {} });
    fc.submitted++;
    if (proven) fc.proven++;
    else { const stage = lossStage(verdict); fc.lost[stage] = (fc.lost[stage] ?? 0) + 1; }
    const loc = a.class === "file-match" ? `${String(a.detail.file ?? "")}${a.detail.line ? `:${String(a.detail.line)}` : ""}`
      : `${String(((a.detail.request as ExploreRequest | undefined)?.method ?? writes ?? "GET")).toUpperCase()} ${pathOf(urls?.[0] ?? String(a.detail.url ?? ""))}`;
    const sev = proven ? capSev(a.severity, verdict.ceiling ?? "medium") : capSev(a.severity, "medium");
    const f: Finding = {
      id: key, check: "explore", title: one(a.title, 160), severity: sev, state: proven ? "proven" : "unproven", location: one(loc, 300),
      description: proven
        ? `Prouvé par ${verdict.validator}: ${verdict.reason}. Lecture du modèle (non vérifiée au-delà de la preuve): ${one(a.reasoning, 1200)}`
        : `Affirmation du modèle non prouvée: ${verdict.reason}. Raisonnement du modèle: ${one(a.reasoning, 1200)}. Détail soumis: ${one(JSON.stringify(a.detail), 600)}.${this.recent()}`,
      remediation: a.class === "cross-actor" ? "Filtrer chaque lecture par compte côté serveur (where owner_id = session.account_id) et renvoyer 404 sinon."
        : a.class === "secret" ? "Retirer la clé de la réponse, la révoquer et en émettre une nouvelle côté serveur seulement."
        : "Corriger selon la preuve ci-dessus, puis garder le test de régression.",
      proof: proven && verdict.evidence ? { method: verdict.validator ?? "validator", replay: verdict.evidence.request.replace(/\n/g, " | "), evidence: `${verdict.evidence.response.split("\n")[0]}${verdict.evidence.control ? ` · témoin: ${verdict.evidence.control}` : ""}` } : undefined,
      regressionHint: proven ? one(`${a.title}: ne doit plus se reproduire`, 120) : undefined,
    };
    this.found.push({ f, v: verdict });
    // A claim that names no account is replayed without a session. When the model itself only reached that route as an
    // account, say so: the same claim with "as" is another claim, and it may submit it.
    let hint = "";
    // Said only when the replay was seen to go out without a session: some classes take an account by default.
    if (!proven && urls?.length && actors.size > 0 && [...actors].every((x) => x === "anon") && !NAMES_ACCOUNT.some((k) => a.detail[k] !== undefined) && (a.detail.request as ExploreRequest | undefined)?.as === undefined) {
      const path = pathOf(urls[0]!).split("?")[0];
      const seen = this.log.filter((l) => l.status !== undefined && pathOf(l.url).split("?")[0] === path);
      const by = [...new Set(seen.filter((l) => l.as !== "anon").map((l) => l.as))];
      if (by.length && !seen.some((l) => l.as === "anon" && l.status! < 300)) hint = ` Rejoué SANS session (le detail ne nomme aucun compte), alors que tu n'as atteint ${path} qu'en tant que ${by.join(", ")}: précise "as" si la route demande un compte.`;
    }
    return { text: `${proven ? "PROUVÉ" : "NON PROUVÉ (gardé comme piste)"}: ${one(verdict.reason, 400)}${hint}`, summary: `${a.class} -> ${verdict.state}` };
  }
}

/** Exact read calls are idempotent by default. Writes and deliberate fresh reads never cache. */
function readCacheKey(tool: ExploreTool, data: unknown): string | null {
  if (tool === "http.request") {
    const r = data as z.infer<typeof requestShape>;
    const method = (r.method ?? "GET").toUpperCase();
    if (r.fresh || (method !== "GET" && method !== "HEAD")) return null;
    const { fresh: _fresh, ...rest } = r;
    return `${tool}:${JSON.stringify(canonical({ ...rest, method }))}`;
  }
  return tool === "code.search" || tool === "code.read" || tool === "bundle.fetch"
    ? `${tool}:${JSON.stringify(canonical(data))}` : null;
}

/** Detail fields by which a claim says which account its proof runs as. */
const NAMES_ACCOUNT = ["as", "attacker", "owner", "victim", "actor", "normal", "privileged"] as const;
const READ_KINDS = new Set(["replay", "cross-actor", "data-exposure"]);
const kindOf = (id: string) => id.split(":")[1] ?? "";
/** A location's target: its path and its query, parameters sorted. A parameter can name the object, so two queries are two targets. */
const routeOf = (location: string) => {
  const [path, query = ""] = location.replace(/^[A-Z]+ /, "").split("#")[0]!.split(/\?(.*)/s);
  return query ? `${path}?${query.split("&").sort().join("&")}` : path!;
};

/**
 * What is left for a human to read. Pure. Proven findings are kept as they are. Among the unproven:
 * a claim its validator refuted (the test ran, the application explicitly refused) is a negative result,
 * and a claim on the target (path and query) of a proven finding of the same kind (or a read claim next to a
 * proven read) repeats it, as does a claim of the same kind on the same target that got the same verdict before. A lead the model noted, and everything a validator could not test or found ambiguous, stays.
 */
export function triageLeads(found: ExploreItem[]): { kept: ExploreItem[]; refuted: RefutedClaim[]; superseded: number } {
  const proven = found.filter((x) => x.f.state === "proven").map((x) => ({ route: routeOf(x.f.location), kind: kindOf(x.f.id) }));
  const kept: ExploreItem[] = [], refuted: RefutedClaim[] = [];
  const tested = new Set<string>();
  let superseded = 0;
  for (const x of found) {
    if (x.f.state === "proven") { kept.push(x); continue; }
    const route = routeOf(x.f.location), kind = kindOf(x.f.id);
    if (x.v?.refuted) { refuted.push({ title: x.f.title, location: x.f.location, reason: one(x.v.reason, 300) }); continue; }
    if (proven.some((p) => p.route === route && (p.kind === kind || (READ_KINDS.has(p.kind) && READ_KINDS.has(kind))))) { superseded++; continue; }
    // The same claim tested twice with the same verdict is one thing to read.
    if (x.v) { const again = `${kind} ${route} ${x.v.reason}`; if (tested.has(again)) { superseded++; continue; } tested.add(again); }
    kept.push(x);
  }
  return { kept, refuted, superseded };
}

/** The stage that stopped an unproven claim, for the funnel: before any request, or the validator's own verdict. */
export function lossStage(v: ClaimVerdict): string {
  if (v.validator !== null) return "validator";
  if (/declared host/.test(v.reason)) return "scope";
  if (/budget/.test(v.reason)) return "budget";
  if (/gate/.test(v.reason)) return "gate";
  if (/changes state/.test(v.reason)) return "write-mode";
  return "detail";
}

/** How long a hung target is waited for before the exploration stops. */
const TARGET_WAIT_MS = 180_000;

/** Most requests a claim's validator can send, reserved before it runs so a proof is never cut halfway. */
/** What a claim reserves of the request budget: an injection claim that names its family of probes reserves that family's share. */
const claimCost = (cls: keyof typeof CLAIM_CLASSES, detail: Record<string, unknown>): number => {
  if (cls !== "injection") return CLAIM_COST[cls] ?? 6;
  const kind = typeof detail.kind === "string" && (INJECTION_KINDS as readonly string[]).includes(detail.kind) ? detail.kind as InjectionKind : null;
  // The time-based probes are sent with the SQL family, when the claim asks for them.
  // A stored value is read back on the page that renders it, once per probe of the family.
  const reads = kind && typeof detail.readUrl === "string" ? INJECTION_READ_COST[kind] ?? 0 : 0;
  return (kind ? INJECTION_KIND_COST[kind] : CLAIM_COST.injection!) + reads + (detail.timing === true && (!kind || kind === "sql") ? INJECTION_TIMING_COST : 0);
};
// The whole injection sweep sends 54 to 59 requests on a page that proves nothing (measured on query, form and JSON
// parameters, on pages that echo the value and pages that do not).
const CLAIM_COST: Partial<Record<keyof typeof CLAIM_CLASSES, number>> = { injection: 60, graphql: 13, "cross-actor-write": 8, "user-enum": 4, "priv-escalation": 16, "data-exposure": 4, bfla: 6, "jwt-forge": 33, "mass-assignment": 9, "cross-actor": 10, "account-takeover": 16, "no-rate-limit": 26, "weak-credential": 28, "error-disclosure": 3, "throttle-bypass": 60, csrf: 12, "session-fixation": 18, "session-forge": 12, "signup-privilege": 26, upload: 42 };

/** The state-changing method a claim's validator sends to its first URL, or null when it only reads. */
/** What the gate is shown for a claim's own addresses, in the order claimUrls lists them: the first is the write,
 * when the proof writes. A sign-up proof also posts to the login its new accounts go through (the third it lists). */
export function claimRequests(cls: keyof typeof CLAIM_CLASSES, urls: string[], write: string | null, sent: string): { method: string; url: string }[] {
  return urls.map((url, i) => ({ method: write && (i === 0 || (cls === "signup-privilege" && i === 2)) ? sent : "GET", url }));
}

export function claimWriteMethod(cls: keyof typeof CLAIM_CLASSES, d: Record<string, unknown>): string | null {
  const m = (x: unknown) => (typeof x === "string" && x ? x.toUpperCase() : null);
  const isWrite = (x: string) => x !== "GET" && x !== "HEAD";
  let method: string;
  switch (cls) {
    case "mass-assignment": method = m(d.method) ?? "PUT"; break;
    case "reuse": method = m(d.method) ?? "POST"; break;
    // The owner's create first, then the attacker's DELETE/PUT/PATCH; on an object that exists, the write itself.
    case "cross-actor-write": method = d.createUrl === undefined && typeof d.readUrl === "string" ? m(d.method) ?? "PUT" : m(d.createMethod) === "PUT" ? "PUT" : "POST"; break;
    case "user-enum": method = m(d.method) ?? (d.where === "query" ? "GET" : "POST"); break;
    case "priv-escalation": method = m(d.method) ?? "PUT"; break;
    case "redirect": method = m(d.method) === "POST" ? "POST" : "GET"; break;
    case "account-takeover": method = m(d.method) ?? "PUT"; break;
    case "no-rate-limit": case "weak-credential": case "session-fixation": case "signup-privilege": method = "POST"; break;
    case "bfla": method = m(d.method) ?? "GET"; break;
    case "throttle-bypass": method = m((d.request as { method?: unknown } | undefined)?.method) ?? "GET"; break;
    case "error-disclosure": method = m(d.method) ?? "GET"; break;
    // A forged write is gated as a write even when the route takes it as a GET (the gate is shown the GET).
    case "csrf": method = "POST"; break;
    case "stored-xss": method = m(d.storeMethod) ?? "POST"; break;
    case "upload": method = m(d.method) === "PUT" ? "PUT" : "POST"; break;
    case "injection": case "ssrf": case "lfi":
      // A request the model wrote itself (ssrf, lfi): its own method, POST when it has a body.
      if ((cls === "ssrf" || cls === "lfi") && d.request && typeof d.request === "object") { const r = d.request as { method?: unknown; body?: unknown }; method = m(r.method) ?? (r.body !== undefined ? "POST" : "GET"); break; }
      method = m(d.method) ?? (typeof d.gql === "string" || typeof d.bodyTemplate === "string" || d.where === "body" || d.where === "json" ? "POST" : "GET");
      // A second-order injection stores its probe values, whatever carries them: a GET that stores is gated as a write.
      if (cls === "injection" && typeof d.readUrl === "string") return method;
      break;
    // GET reads; the replay validator refuses any write but a read-only POST, and the GraphQL probes are read-only queries.
    default: return null;
  }
  return isWrite(method) ? method : null;
}

/** What a claim's foothold (detail.via) adds to its proof: URLs to clear, the write it sends, requests to reserve. Null when it is malformed. */
export function footholdRequests(d: Record<string, unknown>, base?: string): { urls: string[]; requests: { method: string; url: string }[]; write: string | null; cost: number } | null {
  if (d.via === undefined) return { urls: [], requests: [], write: null, cost: 0 };
  if (!d.via || typeof d.via !== "object" || Array.isArray(d.via)) return null;
  const via = d.via as { forge?: { url?: unknown }; write?: { url?: unknown; method?: unknown }; undo?: { url?: unknown; method?: unknown } };
  const abs = (x: unknown) => (typeof x === "string" ? resolveExploreUrl(x, base) : null);
  if (via.forge && typeof via.forge === "object") { const u = abs(via.forge.url); return u ? { urls: [u], requests: [{ method: "GET", url: u }], write: null, cost: 56 } : null; }
  if (via.write && typeof via.write === "object" && via.undo && typeof via.undo === "object") {
    const w = abs(via.write.url), u = abs(via.undo.url);
    const m = typeof via.write.method === "string" ? via.write.method.toUpperCase() : "";
    const um = typeof via.undo.method === "string" ? via.undo.method.toUpperCase() : "";
    // Each request is shown to the gate with its own method: the write and its undo are both writes.
    return w && u && m && um && m !== "GET" && m !== "HEAD" && um !== "GET" && um !== "HEAD" ? { urls: [w, u], requests: [{ method: m, url: w }, { method: um, url: u }], write: m, cost: 4 } : null;
  }
  return null;
}

/** The URLs a claim's validator will request (null: nothing to replay; [] for a file). */
export function claimUrls(cls: keyof typeof CLAIM_CLASSES, d: Record<string, unknown>, base?: string, loginOf?: (actor: unknown) => string | undefined): string[] | null {
  if (cls === "file-match") return typeof d.file === "string" ? [] : null;
  // These two proofs talk to a login the config declares, never to a URL of the claim.
  if (cls === "no-rate-limit" || cls === "weak-credential") {
    const u = loginOf?.(cls === "no-rate-limit" ? d.as : undefined);
    const abs = u ? resolveExploreUrl(u, base) : null;
    return abs ? [abs] : null;
  }
  // Stored XSS mutates storeUrl then reads retrieveUrl: BOTH must clear the scope
  // and the gate before the write, so an off-scope retrieval cannot be discovered
  // only after the mutation.
  if (cls === "stored-xss") {
    const urls = [d.storeUrl, d.retrieveUrl, d.renderUrl].filter((x): x is string => typeof x === "string").map((x) => resolveExploreUrl(x, base)).filter((u): u is string => !!u);
    return urls.length ? urls : null;
  }
  // ssrf and lfi take either a url with a parameter, or a whole request the model wrote (and, for lfi, a page that serves what it stored).
  if ((cls === "ssrf" || cls === "lfi") && d.request && typeof d.request === "object") {
    const urls = [(d.request as { url?: unknown }).url, d.readUrl].filter((x): x is string => typeof x === "string").map((x) => resolveExploreUrl(x.replace(/__(FILE|CALLBACK_URL|CALLBACK_HOST|CALLBACK_PORT)__/g, "x"), base)).filter((u): u is string => !!u);
    return urls.length ? urls : null;
  }
  const raw = (cls === "error-disclosure" || cls === "cross-actor" || cls === "injection" || cls === "ssrf" || cls === "dom-xss" || cls === "lfi" || cls === "mass-assignment" || cls === "cors" || cls === "reuse" || cls === "redirect" || cls === "graphql" || cls === "user-enum" || cls === "data-exposure" || cls === "bfla" || cls === "account-takeover" || cls === "session-forge") ? d.url : (cls === "jwt-none" || cls === "jwt-forge") ? d.url : (d.request as { url?: unknown } | undefined)?.url;
  if (cls === "cross-actor-write") {
    // An object that already exists: the write (first, it is the one gated as a write) and the owner's read.
    if (d.createUrl === undefined && typeof d.readUrl === "string") {
      const pair = [d.objectUrl, d.readUrl].filter((x): x is string => typeof x === "string").map((x) => resolveExploreUrl(x, base)).filter((u): u is string => !!u);
      return pair.length === 2 ? pair : null;
    }
    const urls = [d.createUrl, d.objectUrl].filter((x): x is string => typeof x === "string").map((x) => resolveExploreUrl(x, base)).filter((u): u is string => !!u);
    return urls.length === 2 ? urls : null;
  }
  // The account's declared login (first: it is the request gated as a write) and the page read around it.
  if (cls === "session-fixation") {
    const pair = [loginOf?.(d.as ?? "a"), d.url].filter((x): x is string => typeof x === "string").map((x) => resolveExploreUrl(x, base)).filter((u): u is string => !!u);
    return pair.length === 2 ? pair : null;
  }
  // The upload (first: it is the request gated as a write), then the page that shows the file and the folder that serves it.
  if (cls === "upload") {
    const urls = [d.url, d.readUrl, d.servedDir].filter((x): x is string => typeof x === "string").map((x) => resolveExploreUrl(x, base)).filter((u): u is string => !!u);
    return typeof d.url === "string" && urls.length ? urls : null;
  }
  // The forged write (first: it is the one gated as a write) and the account's read of what it left.
  if (cls === "csrf") {
    const pair = [typeof d.url === "string" ? d.url.split("__UNIQUE__").join("x") : undefined, d.readUrl].filter((x): x is string => typeof x === "string").map((x) => resolveExploreUrl(x, base)).filter((u): u is string => !!u);
    return pair.length === 2 ? pair : null;
  }
  // The sign-up (first: it is the request gated as a write), the gate, and the declared login the new accounts use.
  if (cls === "signup-privilege") {
    const urls = [d.url, d.gateUrl].filter((x): x is string => typeof x === "string").map((x) => resolveExploreUrl(x, base)).filter((u): u is string => !!u);
    const at = loginOf?.(d.as ?? "a"), login = at ? resolveExploreUrl(at, base) : null;
    return urls.length === 2 ? [...urls, ...(login ? [login] : [])] : null;
  }
  if (cls === "priv-escalation") {
    const urls = [d.updateUrl, d.gateUrl].filter((x): x is string => typeof x === "string").map((x) => resolveExploreUrl(x, base)).filter((u): u is string => !!u);
    return urls.length === 2 ? urls : null;
  }
  if (typeof raw !== "string") return null;
  const u = resolveExploreUrl(raw, base);
  if (!u) return null;
  // The request that does not fail is read too.
  if (cls === "error-disclosure") { const c = resolveExploreUrl(typeof d.control === "string" ? d.control : "/", base); return c && c !== u ? [u, c] : [u]; }
  // Mass-assignment reads the object back (with the actor's token): that URL is checked too.
  // So does an injection claim whose value is stored and rendered by another page.
  const read = (cls === "mass-assignment" || cls === "injection") && typeof d.readUrl === "string" ? resolveExploreUrl(d.readUrl, base) : null;
  return read && read !== u ? [u, read] : [u];
}

/** The keys of a claim's detail that only carry sample values: the baseline a probe starts from, the known name
 * an enumeration compares with, the body a create is sent with, what the answer is expected to hold. */
const SAMPLE_KEYS = new Set(["value", "existing", "password", "update", "override", "expect", "control", "timing", "storeBody"]);
/** The classes whose validator acts as account A when the claim names no account; the others act without credentials. */
const ACTS_AS_A = new Set(["jwt-none", "jwt-forge", "data-exposure", "session-forge", "signup-privilege"]);

/** Where the server was proven to run a command or code of the request's choosing: "METHOD origin/path" -> the
 *  parameters, each with the part of the request it travels in ("q:name" in the query, "b:name" in the body). */
export type Executed = Map<string, Set<string>>;
const jsonKeys = (v: unknown, prefix: string, out: Set<string>): void => {
  if (!v || typeof v !== "object" || Array.isArray(v)) return;
  // A nested field is named by its dotted path, as a claim's param names it.
  for (const [k, x] of Object.entries(v)) { out.add(`b:${prefix}${k}`); jsonKeys(x, `${prefix}${k}.`, out); }
};
const claimRequest = (detail: Record<string, unknown>, stagingUrl: string | undefined): { key: string; fields: Set<string>; own: string | null } | null => {
  const r = (detail.request ?? {}) as { url?: unknown; body?: unknown; method?: unknown };
  const url = typeof detail.url === "string" ? detail.url : typeof r.url === "string" ? r.url : null;
  if (!url) return null;
  let u: URL;
  try { u = new URL(url, stagingUrl); } catch { return null; }
  const fields = new Set<string>([...u.searchParams.keys()].map((k) => `q:${k}`));
  const body = typeof detail.body === "string" ? detail.body : typeof r.body === "string" ? r.body : "";
  let json: unknown;
  try { json = JSON.parse(body); } catch { json = undefined; }
  if (json && typeof json === "object") jsonKeys(json, "", fields);
  else for (const k of new URLSearchParams(body).keys()) fields.add(`b:${k}`);
  const inBody = detail.where === "body" || detail.where === "json";
  // The injected place is a path segment or a GraphQL argument: whatever param says, it names no field of a request.
  const unnamed = typeof detail.gql === "string" || url.split("?")[0]!.includes("__INJECT__");
  const method = typeof detail.method === "string" ? detail.method : typeof r.method === "string" ? r.method : detail.request === undefined && inBody ? "POST" : "GET";
  return { key: `${method.toUpperCase()} ${u.origin}${u.pathname}`, fields, own: typeof detail.param === "string" && detail.param && !unnamed ? `${inBody ? "b" : "q"}:${detail.param}` : null };
};
/** Records a proof of execution by its method, route, parameter and where the parameter travels. A proof whose
 *  injected place has no name (a path segment, a GraphQL argument) records nothing: there would be nothing sure to
 *  compare a later claim with, and a consequence replayed costs a claim where one wrongly set aside loses a flaw.
 *  Pure but for the map it fills. */
export function noteExecution(executed: Executed, detail: Record<string, unknown>, stagingUrl: string | undefined): void {
  const at = claimRequest(detail, stagingUrl);
  if (!at?.own) return;
  if (!executed.has(at.key)) executed.set(at.key, new Set());
  executed.get(at.key)!.add(at.own);
}
/** The parameter through which this route is already proven to run commands, when a file-read or outbound-request
 *  claim goes through that same parameter, by the same method and in the same part of the request: it restates the
 *  flaw by one of its consequences. A claim that names another parameter, or whose request does not set the proven
 *  one, is another claim. Pure. */
export function restatesExecution(executed: Executed, detail: Record<string, unknown>, stagingUrl: string | undefined): string | null {
  const at = claimRequest(detail, stagingUrl);
  const params = at && executed.get(at.key);
  if (!at || !params) return null;
  const hit = at.own ? (params.has(at.own) ? at.own : undefined) : [...params].find((p) => at.fields.has(p));
  return hit ? hit.slice(2) : null;
}

/** What a claim is about, apart from its sample values: its class and every other field of its detail, with the
 * account it acts as written out. Two claims with one subject ask a validator for the same proof. Pure. Any field
 * this does not know keeps two claims apart, so a claim is never mistaken for another one. */
export function claimSubject(cls: string, detail: Record<string, unknown>, anonymous = false): string {
  const d: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(detail)) if (!SAMPLE_KEYS.has(k)) d[k] = v;
  if (typeof d.as !== "string" && d.request === undefined && d.attacker === undefined) d.as = ACTS_AS_A.has(cls) ? "a" : "anon";
  if (typeof d.method === "string") d.method = d.method.toUpperCase();
  // A body template says where the marker goes: only that place is part of the subject, and nothing when the
  // claim already names it as its parameter or field.
  if (d.bodyTemplate !== undefined) {
    const at = /"([^"]{1,60})"\s*:\s*"__[A-Z]+__"/.exec(typeof d.bodyTemplate === "string" ? d.bodyTemplate : JSON.stringify(d.bodyTemplate))?.[1];
    if (at && (at === d.param || at === d.field)) delete d.bodyTemplate; else if (at) d.bodyTemplate = `@${at}`;
  }
  // A GraphQL document is about the argument its marker sits in ("pastes.filter"), whatever else it selects.
  for (const k of Object.keys(d)) if (/gql$/i.test(k) && typeof d[k] === "string") {
    const doc = (d[k] as string).replace(/\s+/g, " ").trim();
    const at = /([A-Za-z_]\w*)\s*\([^()]*?([A-Za-z_]\w*)\s*:\s*"?__[A-Z_]+__/.exec(doc);
    d[k] = at ? `@${at[1]}.${at[2]}` : doc;
  }
  // The same claim made without credentials: what is proven for anyone need not be proven again for an account.
  if (anonymous) {
    if (typeof d.as === "string") d.as = "anon";
    if (typeof d.attacker === "string") d.attacker = "anon";
    if (d.request && typeof d.request === "object" && !Array.isArray(d.request)) d.request = { ...(d.request as Record<string, unknown>), as: "anon" };
  }
  const req = d.request as Record<string, unknown> | undefined;
  if (req && typeof req === "object" && !Array.isArray(req)) d.request = { ...req, as: typeof req.as === "string" ? req.as : "anon", method: typeof req.method === "string" ? req.method.toUpperCase() : "GET" };
  return `${cls} ${JSON.stringify(canonical(d))}`;
}

function canonical(x: unknown): unknown {
  if (Array.isArray(x)) return x.map(canonical);
  if (x && typeof x === "object") return Object.fromEntries(Object.keys(x as object).sort().map((k) => [k, canonical((x as Record<string, unknown>)[k])]));
  return x;
}

function globRe(g: string): RegExp {
  const re = g.replace(/[.+^${}()|[\]\\]/g, "\\$&").replace(/\*\*\/?/g, "\u0000").replace(/\*/g, "[^/]*").replace(/\?/g, "[^/]").replace(/\u0000/g, ".*");
  return new RegExp(g.includes("/") ? `^${re}$` : `(^|/)${re}$`);
}

/** The JSON object of a model's answer (fences and prose around it tolerated), or null. */
export function parseTurn(raw: string): z.infer<typeof TURN> | null {
  const start = raw.indexOf("{");
  const end = raw.lastIndexOf("}");
  if (start < 0 || end <= start) return null;
  try {
    const r = TURN.safeParse(JSON.parse(raw.slice(start, end + 1)));
    return r.success ? r.data : null;
  } catch {
    return null;
  }
}
