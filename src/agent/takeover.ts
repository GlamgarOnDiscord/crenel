// Account takeover oracle: one account sets ANOTHER account's password. A
// password is write-only in most APIs, so the proof is the login itself: after
// the attacker's write, the victim's login accepts the value only the validator
// knows and refuses the old one. Controls make it unarguable: the old password
// worked before, the new one did not, and the same write aimed at an account
// that cannot exist was not accepted (an accept-all endpoint proves nothing).
// Pure: the caller sends the requests and restores the password afterwards.

export interface TakeoverObservation {
  /** The victim's declared password logged in before anything was written. */
  oldWorkedBefore: boolean;
  /** The probe password logged in before anything was written (it must not). */
  newWorkedBefore: boolean;
  /** Status of the attacker's write aimed at an account that cannot exist. */
  controlStatus: number;
  /** When that control was answered 2xx (a site that answers every form with a page): whether the victim's login
   *  accepted the probe password right after it. Only `false` lets the proof go on. */
  newWorksAfterControl?: boolean;
  /** Status of the attacker's write aimed at the victim. */
  writeStatus: number;
  newWorksAfter: boolean;
  oldWorksAfter: boolean;
}

const ok2xx = (s: number) => s >= 200 && s < 300;

export function takeoverOracle(o: TakeoverObservation): { verdict: "proven" | "denied" | "lead"; reason: string } {
  if (!o.oldWorkedBefore) return { verdict: "lead", reason: "the victim's declared login did not work before the write: no baseline" };
  if (o.newWorkedBefore) return { verdict: "lead", reason: "the probe password already logged in before the write: the login accepts anything" };
  if (ok2xx(o.controlStatus) && o.newWorksAfterControl) return { verdict: "lead", reason: `the same write aimed at an account that cannot exist (HTTP ${o.controlStatus}) already set the victim's password: the write does not go to the account it names` };
  if (ok2xx(o.controlStatus) && o.newWorksAfterControl !== false) return { verdict: "lead", reason: `the same write aimed at an account that cannot exist answered HTTP ${o.controlStatus}: an accept-all endpoint proves nothing` };
  if (!o.newWorksAfter) return { verdict: "denied", reason: `the victim's login does not accept the attacker's value after the write (HTTP ${o.writeStatus})` };
  if (o.oldWorksAfter) return { verdict: "lead", reason: "the victim's login accepts both the old and the new password after the write: inconclusive" };
  return { verdict: "proven", reason: `after the attacker's write (HTTP ${o.writeStatus}) the victim's login accepts the attacker's value and refuses the old password, while the same write to an account that cannot exist ${ok2xx(o.controlStatus) ? `(HTTP ${o.controlStatus}) left the victim's login refusing that value` : `was refused (HTTP ${o.controlStatus})`}` };
}

/**
 * The id a page puts in a route: the one value standing where ":victimId" is in the route, in the links and the form
 * actions of the page (not in its text or its scripts). The placeholder is one whole segment of the path, or the
 * value of one query parameter. A page of the victim's own that carries the route carries it with the victim's id; a
 * page that carries it with several ids (a list of accounts) names nobody, and nothing is returned. Each address is
 * resolved against the page's own, on its origin only, and the id is returned decoded (the caller encodes it again).
 */
export function routeId(html: string, urlTemplate: string, pageUrl = "http://page.invalid/"): string | undefined {
  const P = ":victimId";
  let tpl: URL, origin: string;
  try { tpl = new URL(urlTemplate, pageUrl); origin = new URL(pageUrl).origin; } catch { return undefined; }
  const trim = (x: string) => x.replace(/\/+$/, "");
  const segs = trim(tpl.pathname).split("/"), at = segs.indexOf(P);
  const inPath = segs.filter((x) => x.includes(P)).length, params = [...tpl.searchParams].filter(([, v]) => v.includes(P));
  // One place only, and something of the route's own around it: a route that is nothing but the id matches every link.
  const byPath = inPath === 1 && at >= 0 && params.length === 0 && /[A-Za-z0-9]/.test(segs.filter((_, k) => k !== at).join(""));
  const byQuery = inPath === 0 && params.length === 1 && params[0]![1] === P;
  if (!byPath && !byQuery) return undefined;
  const ids = new Set<string>();
  for (const m of html.matchAll(/(?:href|action|formaction)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'<>]+))/gi)) {
    let u: URL;
    try { u = new URL((m[1] ?? m[2] ?? m[3] ?? "").replace(/&amp;/g, "&"), pageUrl); } catch { continue; }
    if (u.origin !== origin) continue;
    let id: string | null | undefined;
    if (byPath) {
      const got = trim(u.pathname).split("/");
      if (got.length !== segs.length || !segs.every((x, k) => k === at || x === got[k])) continue;
      try { id = decodeURIComponent(got[at] ?? ""); } catch { continue; }
    } else {
      if (trim(u.pathname) !== trim(tpl.pathname)) continue;
      id = u.searchParams.get(params[0]![0]);
    }
    if (id && id.length <= 128 && !/[\u0000-\u001f]/.test(id)) ids.add(id);
  }
  return ids.size === 1 ? [...ids][0] : undefined;
}
