// Privilege-escalation oracle for the exploration layer (explore.priv-escalation).
//
// The strongest, least arguable proof of a broken privilege boundary: an account's
// ACCESS flips from denied to allowed after a write the account made itself. The
// model names a privileged endpoint the account cannot reach (a "gate") and a write
// it can make on its own object (set role/isAdmin/plan). The validator checks the
// gate is STABLY denied for the account (two reads: the negative control), makes the
// write, then checks the SAME gate now answers. Proven iff the gate was denied
// before (both reads) and is allowed after — the account gained access it did not
// have. No target string: the proof is the state flip, not any value. The write
// mutates the account's own object, so it needs active mode; the field is restored
// afterwards. Pure, so it is tested without a network.

//
// A server-rendered application refuses by sending the caller elsewhere (the login
// page, the home page) and not by a status: the gate is read WITHOUT following
// redirects, and a redirect to another path is a denial. A redirect to the gate's
// own path (a trailing slash, another scheme) is not: it says nothing of access.

export interface Observed { status: number; body: string; /** The Location header of a redirect, when the gate was read without following it. */ location?: string }
const ok2xx = (s: number) => s >= 200 && s < 300;
const samePath = (a: string, b: string) => a.replace(/\/+$/, "") === b.replace(/\/+$/, "");
/** Where a redirect leads, as a path and query on its host: "/login", "/login/" and "http://h/login" are one place. */
const target = (o: Observed, gateUrl?: string): string => {
  if (!o.location) return "";
  try { const u = new URL(o.location, gateUrl ?? "http://gate.invalid"); return `${u.host}${u.pathname.replace(/\/+$/, "")}${u.search}`; } catch { return o.location; }
};
/** The gate refuses this caller: 401/403/404, or a redirect that leads away from the gate's own path. */
export function gateDenied(o: Observed, gateUrl?: string): boolean {
  if (o.status === 401 || o.status === 403 || o.status === 404) return true;
  if (!(o.status >= 300 && o.status < 400) || !o.location || !gateUrl) return false;
  try { return !samePath(new URL(o.location, gateUrl).pathname, new URL(gateUrl).pathname); } catch { return false; }
}
/** How the gate answered, to compare two callers: its status, and where a redirect leads (a Location on another status leads nowhere). */
export const gateShape = (o: Observed, gateUrl?: string): string => `${o.status} ${o.status >= 300 && o.status < 400 ? target(o, gateUrl) : ""}`;
const how = (o: Observed) => (o.status >= 300 && o.status < 400 && o.location ? `HTTP ${o.status} to ${o.location.slice(0, 80)}` : `HTTP ${o.status}`);

export function privEscOracle(input: {
  gateBefore1: Observed; gateBefore2: Observed; gateAfter: Observed; gateAnon: Observed;
  /** The gate's URL: needed to tell a redirect away (a denial) from a redirect to the gate itself. */
  gateUrl?: string;
}): { verdict: "escalated" | "lead" | "denied"; reason: string; /** The test ran and the boundary held. */ held?: true } {
  const { gateBefore1, gateBefore2, gateAfter, gateAnon, gateUrl } = input;
  const denied = (o: Observed) => gateDenied(o, gateUrl);
  // The gate must be a real boundary: an anonymous caller is refused.
  if (ok2xx(gateAnon.status)) return { verdict: "lead", reason: `the gate answers an anonymous caller (HTTP ${gateAnon.status}): it is not a privilege boundary` };
  if (!denied(gateAnon)) return { verdict: "lead", reason: `the gate does not refuse an anonymous caller (${how(gateAnon)}): not shown to be a privilege boundary` };
  // The account must be refused BEFORE, twice (stable), or there is no boundary to cross.
  if (!denied(gateBefore1) || !denied(gateBefore2)) return { verdict: "denied", reason: `the account already reaches the gate before any write (HTTP ${gateBefore1.status}/${gateBefore2.status}): nothing was escalated` };
  if (gateBefore1.status !== gateBefore2.status || target(gateBefore1, gateUrl) !== target(gateBefore2, gateUrl)) return { verdict: "lead", reason: `the gate's denial is unstable before the write (HTTP ${gateBefore1.status} then ${gateBefore2.status}): review by hand` };
  // After the account's own write, the gate must answer it.
  if (ok2xx(gateAfter.status)) return { verdict: "escalated", reason: `the account was denied the gate (${how(gateBefore1)}, twice) and reaches it (HTTP ${gateAfter.status}) only after its own write: it gained access it did not have` };
  // The boundary is shown to hold only when the gate refuses the account as it did before the write. Refused another
  // way (403 before, sent to the login page after), the session is what changed: the write may have ended it, and a
  // caller without a session is refused everything, whatever the write did.
  const same = denied(gateAfter) && gateShape(gateAfter, gateUrl) === gateShape(gateBefore1, gateUrl);
  return { verdict: "denied", held: same || undefined, reason: `the gate still denies the account after the write (${how(gateAfter)})${denied(gateAfter) && !same ? `, but not as it did before it (${how(gateBefore1)}): the session may have ended with the write, so the boundary was not shown to hold` : ""}` };
}
