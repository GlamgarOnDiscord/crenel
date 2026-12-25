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
 * The id a page puts in a route: the one value standing where ":victimId" is in the route's path, in the links and the
 * form actions of the page. A page of the victim's own that carries the route carries it with the victim's id; a
 * page that carries it with several ids (a list of accounts) names nobody, and nothing is returned.
 */
export function routeId(html: string, urlTemplate: string): string | undefined {
  const path = urlTemplate.replace(/^https?:\/\/[^/]+/i, "").split(/[?#]/)[0] ?? "";
  const parts = path.split(":victimId"), head = parts[0] ?? "", tail = parts[1] ?? "";
  if (parts.length !== 2 || (head + tail).replace(/[^A-Za-z0-9]/g, "").length < 3) return undefined;
  const esc = (x: string) => x.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const re = new RegExp(`(?<![A-Za-z0-9_.~-])${esc(head)}([A-Za-z0-9_.~-]{1,64})${esc(tail)}(?![A-Za-z0-9_.~-])`, "g");
  const ids = new Set<string>();
  for (const m of html.matchAll(re)) if (m[1]) ids.add(m[1]);
  return ids.size === 1 ? [...ids][0] : undefined;
}
