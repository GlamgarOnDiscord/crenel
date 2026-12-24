// dev-server: a development server (Vite, webpack-dev-server, Next.js dev) left
// reachable on a public host. It serves source files, hot-reload channels and
// often the whole filesystem around the project (Vite's /@fs/), and it has had
// its own CVEs. GETs on the declared host; the proof is the dev runtime itself
// (Vite's createHotContext, an HMR event stream), not a status code.

import { randomBytes } from "node:crypto";
import type { Check, CheckContext, Finding } from "../core/types.js";
import { safeFetch } from "../core/net.js";
import { stackTrace } from "../agent/trace.js";

const DEV_FIX = "Serve the production build (vite build / next build && next start), never the dev server, and bind dev servers to localhost.";
const PROBES: { path: string; what: string; signature: RegExp; headers?: Record<string, string>; risk?: string; fix?: string }[] = [
  { path: "/@vite/client", what: "Vite dev server", signature: /createHotContext|import\.meta\.hot|__vite__/ },
  { path: "/_next/webpack-hmr", what: "Next.js dev server (HMR channel)", signature: /^(data:|event:|:)/m, headers: { accept: "text/event-stream" } },
  { path: "/webpack-dev-server", what: "webpack-dev-server", signature: /webpack-dev-server|Webpack Dev Server/i },
  { path: "/sockjs-node/info", what: "webpack-dev-server (sockjs)", signature: /"websocket"\s*:\s*(true|false)/ },
  // The Werkzeug (Flask) debugger left on in production: debug=True serves its
  // own assets through the ?__debugger__=yes&cmd=resource magic query on any
  // route. Those markers belong only to that debugger, so a 200 carrying them
  // proves the debugger middleware is mounted. The asset is served whether or not
  // evalex is on, so the proof is debug mode (tracebacks with source and locals),
  // not that the PIN-protected console is reachable.
  { path: "/?__debugger__=yes&cmd=resource&f=debugger.js", what: "Werkzeug debugger (Flask debug mode)", signature: /createInteractiveConsole|initPinBox|EVALEX_TRUSTED/,
    risk: "Every unhandled error renders a traceback with source and local variables, and with evalex on (Flask's default under debug=True) a PIN-protected Python console; a leaked or derived PIN is code execution.",
    fix: "Run with debug off in production (FLASK_DEBUG=0, app.run(debug=False) or a WSGI server such as gunicorn), and never wrap the app in Werkzeug's DebuggedApplication outside local development." },
];

// A framework's debug error page: what it answers to a path that does not exist.
// The page of a debug build names itself (Django) or carries the stack trace of
// the routing failure (Rails, Symfony, Spring with traces on); a production 404
// carries neither.
const DEBUG_PAGES: { what: string; signature: RegExp; fix: string }[] = [
  { what: "Django debug mode", signature: /You're seeing this error because you have <code>DEBUG = True<\/code>/, fix: "Set DEBUG = False in the deployed settings and set ALLOWED_HOSTS; errors then answer with a plain 404/500 page." },
];
export function debugPage(body: string): { what: string; evidence: string; fix: string } | null {
  for (const d of DEBUG_PAGES) if (d.signature.test(body)) return { what: d.what, evidence: `${d.what} error page`, fix: d.fix };
  const t = stackTrace(body);
  return t ? { what: t.diagnostic ? `${t.runtime} diagnostic naming its source file on a missing page` : `${t.runtime} stack trace on a missing page`, evidence: t.diagnostic ? t.sample : `${t.frames} frame(s), e.g. ${t.sample}`, fix: t.diagnostic ? "Set display_errors to Off in the deployed PHP configuration and keep log_errors on, so a warning goes to the server's log and never to the page." : "Turn the framework's debug or development mode off in the deployed build, so an error answers with a plain page and the trace goes to the logs." } : null;
}

export const devServer: Check = {
  name: "dev-server",
  title: "Development server reachable on the deployed host",
  readOnly: true,
  async run(ctx: CheckContext): Promise<Finding[]> {
    if (!ctx.stagingUrl) return [];
    const base = ctx.stagingUrl.replace(/\/+$/, "");
    if (!ctx.scope.isHostAllowed(base)) return [];
    let control = "";
    try { const c = await safeFetch(`${base}/crenel-${randomBytes(5).toString("hex")}.js`, ctx.scope); if (c.status === 200) control = c.body; } catch { /* host down */ }
    const out: Finding[] = [];
    for (const p of PROBES) {
      let res;
      try { res = await safeFetch(base + p.path, ctx.scope, { headers: p.headers, maxBytes: 64 * 1024 }); } catch { continue; }
      if (res.status !== 200 || (control && res.body === control) || !p.signature.test(res.body)) continue;
      out.push({
        id: `dev-server:${p.path}`, check: "dev-server", title: `${p.what} exposed on ${new URL(base).host}`, severity: "high", state: "proven",
        location: base + p.path,
        description: `${p.path} answers with the ${p.what} runtime. ${p.risk ?? "A dev server serves source files and, for Vite, files around the project through /@fs/; it is not built to face the internet."}`,
        remediation: p.fix ?? DEV_FIX,
        proof: { method: "GET of the dev runtime path, runtime signature in the body, random path as control", replay: `curl -s '${base}${p.path}' | head -c 300`, evidence: `HTTP 200, ${p.what} signature` },
        regressionHint: `After deploy, ${p.path} must return 404.`,
      });
    }
    const missing = `/crenel-${randomBytes(5).toString("hex")}`;
    try {
      // Read without following: the page judged is the direct answer to the missing path, the one the replay shows.
      const res = await safeFetch(base + missing, ctx.scope, { maxBytes: 256 * 1024, followRedirects: false });
      let page = res.status >= 400 ? debugPage(res.body) : null;
      // A site whose home page carries the same marks prints them as content: not the failure of a missing path.
      if (page) { const home = await safeFetch(base + "/", ctx.scope, { maxBytes: 256 * 1024, followRedirects: false }); if (debugPage(home.body)) page = null; }
      if (page) out.push({
        id: "dev-server:debug-error-page", check: "dev-server", title: `${page.what} on ${new URL(base).host}: error pages show the application's internals`, severity: "medium", state: "proven",
        location: base + missing,
        description: `A path that does not exist answers HTTP ${res.status} with a debug error page (${page.evidence}). Such a page lists routes, file paths, versions and, on an unhandled error, source lines and settings.`,
        remediation: page.fix,
        proof: { method: "GET of a random path that cannot exist; the debug page is recognised by what only a debug build prints", replay: `curl -s '${base}${missing}' | head -c 600`, evidence: `HTTP ${res.status}, ${page.evidence}` },
        regressionHint: "After deploy, a missing path must answer with a plain 404 page.",
      });
    } catch { /* host down */ }
    ctx.log(`dev-server: ${out.length} finding(s)`);
    return out;
  },
};
