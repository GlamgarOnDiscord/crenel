/**
 * A record in a page: the part of a listing that belongs to one created object, and what it shows.
 *
 * A page application lists what was created (reviews under a product, comments under a post) with no id to read one
 * record by. Two records created by the same proof, each holding a unique value, tell each other apart: the record of
 * one is the outermost element that holds its unique value and not the other's. Pure, no DOM: tags are paired by name.
 */
import { shows } from "./xwrite.js";

const VOID = new Set(["area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source", "track", "wbr"]);

/** The elements of a page with where each starts and ends (an element never closed ends with the page), and the
 *  places that are no rendered text: tags with their attributes, comments, scripts and styles. A tag is read with its
 *  quoted attribute values, so a ">" inside one does not end it. */
function parse(html: string): { els: { start: number; end: number }[]; unseen: [number, number][] } {
  const els: { start: number; end: number }[] = [], unseen: [number, number][] = [], open: { tag: string; at: number }[] = [];
  const tok = /<!--[\s\S]*?-->|<(script|style)\b(?:"[^"]*"|'[^']*'|[^'">])*>[\s\S]*?<\/\1\s*>|<(\/?)([a-zA-Z][\w:-]*)((?:"[^"]*"|'[^']*'|[^'">])*)>/gi;
  for (let m = tok.exec(html); m; m = tok.exec(html)) {
    unseen.push([m.index, m.index + m[0].length]);
    const tag = m[3]?.toLowerCase();
    if (!tag) continue;
    if (!m[2]) { if (!VOID.has(tag) && !/\/\s*$/.test(m[4] ?? "")) open.push({ tag, at: els.push({ start: m.index, end: html.length }) - 1 }); continue; }
    // A closing tag closes the nearest open element of its name, and what was left open inside it.
    let i = open.length - 1;
    while (i >= 0 && open[i]!.tag !== tag) i--;
    if (i < 0) continue;
    // The element itself ends after its closing tag; what stayed open inside it ends where that tag begins.
    const closed = open.splice(i);
    for (const o of closed) els[o.at]!.end = m.index + (o === closed[0] ? m[0].length : 0);
  }
  return { els, unseen };
}

/** Where a page renders `value` as text: not inside a tag, a comment, a script or a style. */
function rendered(html: string, value: string, unseen: [number, number][]): number[] {
  const out: number[] = [];
  for (let i = html.indexOf(value); i >= 0; i = html.indexOf(value, i + value.length)) if (!unseen.some(([a, b]) => a <= i && i < b)) out.push(i);
  return out;
}

/**
 * The record of `mine` in a page that also lists the record of `other`: the outermost element that holds `mine` and
 * not `other`, each where the page renders it as text (a script, a comment or an attribute that carries one is no
 * record). Undefined when the page does not render both, or when no element tells them apart (both in one text).
 */
export function htmlRecord(html: string, mine: string, other: string): string | undefined {
  if (!mine || !other || mine === other) return undefined;
  const { els, unseen } = parse(html);
  const others = rendered(html, other, unseen);
  if (!others.length) return undefined;
  for (const p of rendered(html, mine, unseen)) {
    // Outermost first: elements are listed in the order they open.
    const rec = els.find((e) => e.start <= p && p < e.end && !others.some((q) => e.start <= q && q < e.end));
    if (rec) return html.slice(rec.start, rec.end);
  }
  return undefined;
}

/** A tag that does not break the line of text it is in and draws nothing of its own (a comment renders nothing
 *  either). Not "q", which draws quotation marks, nor "wbr", "sub" and "sup", which may break or shift the text. */
const INLINE = /^<(?:!--|\/?(?:a|abbr|b|bdi|bdo|cite|code|em|font|i|kbd|label|mark|s|small|span|strong|time|u|var)\b)/i;
/** The text a record renders: its markup, scripts, styles and comments taken out, entities read. An inline tag
 *  leaves the text on both sides joined, as a browser renders it; any other tag separates it. */
function textOf(html: string): string {
  const { unseen } = parse(html);
  let out = "", at = 0;
  for (const [a, b] of unseen) { if (a >= at) { out += html.slice(at, a) + (INLINE.test(html.slice(a, b)) ? "" : " "); at = b; } }
  out += html.slice(at);
  return out.replace(/&(?:#39|#039|#x27|apos);/gi, "'").replace(/&quot;/g, '"').replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&amp;/g, "&");
}
/** The record renders `value` as a whole: not as a part of a longer word, number or address ("ben@x.io" in "reuben@x.io" is another value). */
export function showsWhole(record: string, value: string): boolean {
  if (!value) return false;
  const text = textOf(record);
  for (let i = text.indexOf(value); i >= 0; i = text.indexOf(value, i + 1)) {
    const before = text[i - 1] ?? " ", after = text[i + value.length] ?? " ";
    if (!/[\p{L}\p{N}_]/u.test(before) && !/[\p{L}\p{N}_]/u.test(after)) return true;
  }
  return false;
}

/**
 * Did a create store a field of its body, as the listing shows it? `injectedRecord` is the record created with the
 * injected value, `controlRecord` the one created with the control: the value the form itself carries for the
 * account (`own`), or nothing. Set when the injected record renders the value as a whole and the control record does
 * not render it at all. A value under four characters is not told from the rest of a page. The form's own value is
 * the account's: it is compared, never written in the reason.
 */
export function createShownOracle(input: { field: string; injected: string; own?: string; controlRecord: string; injectedRecord: string }): { verdict: "set" | "lead" | "denied"; reason: string } {
  const { field, injected, own, controlRecord, injectedRecord } = input;
  if (injected.length < 4) return { verdict: "lead", reason: `"${injected}" is too short to be told from the rest of a page: give a value of four characters or more` };
  // The control is held to the stricter reading: the value anywhere in its rendered text, even inside a longer word.
  if (shows(controlRecord, injected) || textOf(controlRecord).includes(injected)) return { verdict: "lead", reason: `the record created ${own !== undefined ? `with the form's own "${field}"` : `without "${field}"`} already shows ${injected}: pick a value the page does not show by itself` };
  if (showsWhole(injectedRecord, injected)) {
    const control = own !== undefined ? (showsWhole(controlRecord, own) ? `the one created with the form's own value shows that value` : `the one created with the form's own value does not`) : `the one created without it does not`;
    return { verdict: "set", reason: `the record created with "${field}": ${injected} shows ${injected} in the listing, while ${control}: the server stored a field from the request body` };
  }
  if (own !== undefined && own.length >= 4 && showsWhole(injectedRecord, own)) return { verdict: "denied", reason: `the record created with "${field}": ${injected} shows the form's own value: the field was not taken from the body` };
  return { verdict: "lead", reason: `the record created with "${field}": ${injected} does not show it in the listing: stored or not, the page does not say` };
}
