/**
 * A record in a page: the part of a listing that belongs to one created object, and what it shows.
 *
 * A page application lists what was created (reviews under a product, comments under a post) with no id to read one
 * record by. Two records created by the same proof, each holding a unique value, tell each other apart: the record of
 * one is the outermost element that holds its unique value and not the other's. Pure, no DOM: tags are paired by name.
 */
import { shows } from "./xwrite.js";

const VOID = new Set(["area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source", "track", "wbr"]);

/** The elements of a page with where each starts and ends; an element never closed ends with the page. Comments, scripts and styles are skipped whole. */
function elements(html: string): { start: number; end: number }[] {
  const out: { start: number; end: number }[] = [], open: { tag: string; at: number }[] = [];
  const tok = /<!--[\s\S]*?-->|<(script|style)\b[\s\S]*?<\/\1\s*>|<(\/?)([a-zA-Z][\w:-]*)\b[^>]*?(\/?)>/gi;
  for (let m = tok.exec(html); m; m = tok.exec(html)) {
    const tag = m[3]?.toLowerCase();
    if (!tag) continue;
    if (!m[2]) { if (!VOID.has(tag) && !m[4]) open.push({ tag, at: out.push({ start: m.index, end: html.length }) - 1 }); continue; }
    // A closing tag closes the nearest open element of its name, and what was left open inside it.
    let i = open.length - 1;
    while (i >= 0 && open[i]!.tag !== tag) i--;
    if (i < 0) continue;
    // The element itself ends after its closing tag; what stayed open inside it ends where that tag begins.
    const closed = open.splice(i);
    for (const o of closed) out[o.at]!.end = m.index + (o === closed[0] ? m[0].length : 0);
  }
  return out;
}

/**
 * The record of `mine` in a page that also lists the record of `other`: the outermost element that holds `mine` and
 * not `other`. Undefined when the page does not hold both, or when no element tells them apart (both in one text).
 */
export function htmlRecord(html: string, mine: string, other: string): string | undefined {
  if (!mine || !other || mine === other) return undefined;
  const others: number[] = [];
  for (let i = html.indexOf(other); i >= 0; i = html.indexOf(other, i + other.length)) others.push(i);
  if (!others.length) return undefined;
  const els = elements(html);
  for (let p = html.indexOf(mine); p >= 0; p = html.indexOf(mine, p + mine.length)) {
    // Outermost first: elements are listed in the order they open.
    const rec = els.find((e) => e.start <= p && p < e.end && !others.some((q) => e.start <= q && q < e.end));
    if (rec) return html.slice(rec.start, rec.end);
  }
  return undefined;
}

/**
 * Did a create store a field of its body, as the listing shows it? `injectedRecord` is the record created with the
 * injected value, `controlRecord` the one created with the control: the value the form itself carries for the
 * account (`own`), or nothing. Set when the injected record shows the value as text and the control record does not.
 * A value under four characters is not told from the rest of a page.
 */
export function createShownOracle(input: { field: string; injected: string; own?: string; controlRecord: string; injectedRecord: string }): { verdict: "set" | "lead" | "denied"; reason: string } {
  const { field, injected, own, controlRecord, injectedRecord } = input;
  if (injected.length < 4) return { verdict: "lead", reason: `"${injected}" is too short to be told from the rest of a page: give a value of four characters or more` };
  if (shows(controlRecord, injected)) return { verdict: "lead", reason: `the record created ${own !== undefined ? `with the form's own "${field}"` : `without "${field}"`} already shows ${injected}: pick a value the page does not show by itself` };
  if (shows(injectedRecord, injected)) {
    const control = own !== undefined ? (shows(controlRecord, own) ? `the one created with the form's own value shows ${own}` : `the one created with the form's own value does not`) : `the one created without it does not`;
    return { verdict: "set", reason: `the record created with "${field}": ${injected} shows ${injected} in the listing, while ${control}: the server stored a field from the request body` };
  }
  if (own !== undefined && own.length >= 4 && shows(injectedRecord, own)) return { verdict: "denied", reason: `the record created with "${field}": ${injected} shows the form's own value (${own}): the field was not taken from the body` };
  return { verdict: "lead", reason: `the record created with "${field}": ${injected} does not show it in the listing: stored or not, the page does not say` };
}
