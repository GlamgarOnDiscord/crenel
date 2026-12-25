// Unrestricted file upload oracle for the exploration layer (explore.upload).
//
// A form that takes a file and stores it where the application serves it. Two things
// are proven, each by a file the validator writes itself and by where that file comes
// back, never by what the model says:
//   active   : an .html file is served by the application's own origin as a page, its
//              markup intact, not as a download and not under a policy that forbids
//              inline script: a script in such a file runs in the site's origin.
//   executed : a file in the server's own language is run by the server: the answer
//              carries the product of two random numbers the file computes, and not
//              the expression that computes it.
// Control, for both: an address next to the file, that names nothing, does not answer
// the same (an application that answers every address with a page that echoes it
// would). Mechanism only, no target names. Pure, so it is tested without a network.

import { actingPath } from "./gate.js";
import { cspForbidsInline } from "./inject.js";
import { formField } from "./massassign.js";

export interface Served { status: number; body: string; contentType: string; disposition?: string | null; csp?: string | null }
const ok2xx = (s: number) => s >= 200 && s < 300;

/** A server-side language a file can be written in, and what such a file is: it prints a token and a product. */
export const CODE_KINDS = ["php", "jsp", "aspx"] as const;
export type CodeKind = (typeof CODE_KINDS)[number];

/** The inert markup file: a token and a tag whose handler runs nothing. */
export function markupFile(token: string): { ext: "html"; type: string; content: string; marker: string } {
  const marker = `<svg/onload=1>${token}`;
  return { ext: "html", type: "text/html", content: `<!doctype html><title>${token}</title><p>${marker}</p>\n`, marker };
}

/** The file that computes: `expected` is in the answer only when the server ran it, `source` only when it served it as text. */
export function codeFile(kind: CodeKind, token: string, a: number, b: number): { ext: CodeKind; type: string; content: string; expected: string; source: string } {
  const source = `${a}*${b}`, expected = `${token}${a * b}x`;
  const content = kind === "php" ? `<?php echo "${token}" . (${source}) . "x"; ?>\n` : `<%= "${token}" + (${source}) + "x" %>\n`;
  return { ext: kind, type: kind === "php" ? "application/x-php" : "text/plain", content, expected, source };
}

/**
 * The server-side language the responses themselves show: the header a runtime adds, the name of its session cookie,
 * the extension of the pages. Nothing is guessed: with no sign, no file that computes is sent.
 */
export function serverKind(signs: { poweredBy?: string | null; server?: string | null; cookies?: string[]; urls?: string[] }): CodeKind | undefined {
  const head = `${signs.poweredBy ?? ""} ${signs.server ?? ""}`.toLowerCase(), cookies = (signs.cookies ?? []).join(" ").toLowerCase();
  const ext = (e: string) => (signs.urls ?? []).some((u) => new RegExp(`\\.${e}(?:[?#/]|$)`, "i").test(u));
  if (/\bphp\b/.test(head) || /\bphpsessid\b/.test(cookies) || ext("php")) return "php";
  if (/asp\.net/.test(head) || /asp\.net_sessionid|\.aspxauth/.test(cookies) || ext("aspx")) return "aspx";
  if (/\b(jsp|servlet|tomcat|jetty)\b/.test(head) || /\bjsessionid\b/.test(cookies) || ext("jsp")) return "jsp";
  return undefined;
}

/**
 * Where the file may be served: the addresses that name it in the upload's answer or in the page read after it, then
 * what that page carries and did not carry before (a server that renames what it stores), then the folder the claim
 * names. Of what is new on the page, only what a browser reads by itself when it shows it (a `src`) and a link that
 * ends with the file's own extension: a new link is as often the action that removes the file, and it is not followed.
 * No address that reads as an action is a candidate. Same origin as the upload only, a handful at most.
 */
export function servedCandidates(input: { name: string; uploadUrl: string; response: { body: string; location?: string | null }; before?: string; after?: string; afterUrl?: string; dir?: string }): string[] {
  const origin = new URL(input.uploadUrl).origin, ext = input.name.slice(input.name.lastIndexOf("."));
  const out: string[] = [];
  const add = (raw: string, base: string) => { try { const u = new URL(raw.replace(/&amp;/g, "&"), base); u.hash = ""; if (u.origin === origin && !actingPath(u.toString()) && !out.includes(u.toString())) out.push(u.toString()); } catch { /* not an address */ } };
  // An address is what stands in an attribute, or a run of path characters around the name.
  const addresses = (text: string): string[] => [...text.matchAll(/(?:href|src|action|data-[\w-]+|content|value)\s*=\s*["']([^"'<>\s]{1,400})["']/gi)].map((m) => m[1] ?? "")
    .concat([...text.matchAll(/[A-Za-z0-9_.~%:/\\-]{0,300}/g)].map((m) => m[0]).filter((x) => x.includes("/") || x.includes(".")));
  const named = (text: string, base: string) => { for (const a of addresses(text)) if (a.includes(input.name)) add(a.replace(/\\/g, "/"), base); };
  named(input.response.body, input.uploadUrl);
  if (input.response.location) { const l = input.response.location; if (l.includes(input.name) || l.toLowerCase().endsWith(ext)) add(l, input.uploadUrl); }
  if (input.after !== undefined) {
    const base = input.afterUrl ?? input.uploadUrl;
    named(input.after, base);
    const attrs = (text: string) => [...text.matchAll(/\b(href|src)\s*=\s*["']([^"'<>\s]{1,400})["']/gi)].map((m) => ({ attr: m[1]!.toLowerCase(), at: m[2] ?? "" }));
    const had = new Set(input.before === undefined ? [] : attrs(input.before).map((x) => x.at));
    const fresh = input.before === undefined ? [] : attrs(input.after).filter((x) => x.at && !had.has(x.at) && !/^(?:#|javascript:|mailto:|data:)/i.test(x.at));
    const sameExt = (x: string) => x.split(/[?#]/)[0]!.toLowerCase().endsWith(ext);
    for (const x of fresh.filter((x) => sameExt(x.at))) add(x.at, base);
    for (const x of fresh.filter((x) => x.attr === "src")) add(x.at, base);
  }
  if (input.dir) add(input.name, new URL(input.dir.endsWith("/") ? input.dir : `${input.dir}/`, input.uploadUrl).toString());
  return out.slice(0, 4);
}

/**
 * The form a page shows around a file field: how a browser sends it, and the value of each of its other named
 * controls. A form with no multipart enctype is sent url-encoded, the file's name in place of the file. Passwords,
 * files and buttons have no value to read. Null when the page shows no form with that file field. Pure.
 */
export function fileForm(html: string, field: string): { multipart: boolean; values: Record<string, string> } | null {
  for (const m of html.replace(/<!--[\s\S]*?-->/g, "").matchAll(/<form\b([^>]*)>([\s\S]*?)(?:<\/form>|(?=<form\b)|$)/gi)) {
    const inner = m[2] ?? "", names: string[] = [];
    let file = false;
    for (const c of inner.matchAll(/<(input|textarea|select)\b[^>]*>/gi)) {
      const name = /\sname\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+))/i.exec(c[0]);
      const n = name ? name[1] ?? name[2] ?? name[3] ?? "" : "";
      if (!n) continue;
      if (c[1]!.toLowerCase() === "input" && /\stype\s*=\s*["']?file\b/i.test(c[0])) { if (n === field) file = true; continue; }
      if (!names.includes(n)) names.push(n);
    }
    if (!file) continue;
    const values: Record<string, string> = {};
    for (const n of names) { const v = formField(inner, n); if (v !== undefined) values[n] = v; }
    return { multipart: /\senctype\s*=\s*["']?multipart\/form-data/i.test(` ${m[1] ?? ""}`), values };
  }
  return null;
}

/**
 * The fields a write emptied: those the form showed with a value before it and shows empty after it. A route that
 * does not read a multipart body reads no field of it, and one that then saves the form saves it empty: the
 * account's own record is wiped by the upload meant to test it. A field the page no longer shows is not counted
 * (another page answered). Pure.
 */
export function emptiedFields(before: Record<string, string>, after: Record<string, string> | undefined): string[] {
  return after ? Object.keys(before).filter((n) => before[n] !== "" && after[n] === "") : [];
}

const ACTIVE_TYPE = /^(?:text\/html|application\/xhtml\+xml|image\/svg\+xml)\b/i;

export function uploadOracle(input: { served: Served; control: Served; marker?: string; expected?: string; source?: string }): { verdict: "executed" | "active" | "lead" | "no"; reason: string } {
  const { served, control } = input;
  if (!ok2xx(served.status)) return { verdict: "no", reason: `the address answers HTTP ${served.status}: the file is not served there` };
  const type = served.contentType.split(";")[0]!.trim().toLowerCase() || "(no type)";
  if (input.expected !== undefined) {
    if (!served.body.includes(input.expected)) return served.body.includes(input.source ?? "\u0000")
      ? { verdict: "lead", reason: `the file is stored and served as it was written (${type}): the server does not run it there` }
      : { verdict: "no", reason: "the answer does not carry what the file computes" };
    if (input.source && served.body.includes(input.source)) return { verdict: "lead", reason: "the answer carries the product and the expression that computes it: not shown to be the server's own computation" };
    if (ok2xx(control.status) && control.body.includes(input.expected)) return { verdict: "lead", reason: "an address next to the file, that names nothing, answers the same: review by hand" };
    return { verdict: "executed", reason: `the server ran the file: its answer carries the product of two random numbers the file computes, and not the expression; an address next to it that names nothing does not (HTTP ${control.status})` };
  }
  const marker = input.marker ?? "";
  if (!marker || !served.body.includes(marker)) return { verdict: "no", reason: "the answer does not carry the file's markup as it was written" };
  if (ok2xx(control.status) && control.body.includes(marker)) return { verdict: "lead", reason: "an address next to the file, that names nothing, answers the same: review by hand" };
  if (/attachment/i.test(served.disposition ?? "")) return { verdict: "lead", reason: "the file is stored and served, as a download (Content-Disposition: attachment): a browser does not render it" };
  if (!ACTIVE_TYPE.test(type)) return { verdict: "lead", reason: `the file is stored and served, as ${type}: a browser does not render it as a page` };
  if (cspForbidsInline(served.csp) || /(?:^|[;,])\s*sandbox\b/i.test(served.csp ?? "")) return { verdict: "lead", reason: "the file is served as a page, under a Content-Security-Policy that forbids its script" };
  return { verdict: "active", reason: `the file is served by the application's own origin as ${type}, its markup intact, not as a download: a script in such a file runs in the site's origin; an address next to it that names nothing does not answer the same (HTTP ${control.status})` };
}
