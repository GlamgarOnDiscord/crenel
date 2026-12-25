// User-enumeration oracle for the exploration layer (explore.user-enum).
//
// An endpoint leaks whether an account exists when its answer to a KNOWN account
// differs from its answer to a random one that cannot exist (OWASP: login, sign-up,
// password-reset that say "no such user" vs "wrong password"). The proof is a
// differential with a negative control: the same request is sent three times —
// with a username the model saw exist, and with TWO different random usernames
// that cannot exist. Proven iff the two non-existing answers are the SAME (so the
// difference is existence, not noise) and the existing answer differs from them in
// a stable way (status, or a phrase present in one and not the other). The
// submitted usernames are stripped from each body first, so an endpoint that only
// echoes the input back is never mistaken for a leak. Mechanism only, no target
// string. Pure, so it is tested without a network.

import { volatileMarks, steady } from "./inject.js";

const sha = (s: string) => s; // bodies are compared after normalization, below
export interface Observed { status: number; body: string; /** The answer carries Retry-After. */ retryAfter?: boolean }

/** Remove the submitted identifier (and generic volatile noise) so two answers that
 * differ only by the echoed username compare equal. */
function normalize(body: string, injected: string): string {
  let b = body;
  if (injected) b = b.split(injected).join("§U§");
  return b
    .replace(/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/gi, "§UUID§")
    .replace(/\b\d{10,}\b/g, "§N§")
    .replace(/"(csrf|token|nonce|requestId|timestamp|time|date)"\s*:\s*"[^"]*"/gi, '"$1":"§"')
    .replace(/\s+/g, " ")
    .trim();
}

/** How many times `name` stands alone as a value in a body: between quotes, or as the whole text between two tags. */
export function wholeValues(body: string, name: string): number {
  if (!name) return 0;
  const n = name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  return (body.match(new RegExp(`(?:["'>]|&quot;)\\s*${n}\\s*(?=["'<]|&quot;)`, "g")) ?? []).length;
}

export function userEnumOracle(input: {
  existingName: string; absentName1: string; absentName2: string;
  existing: Observed; absent1: Observed; absent2: Observed;
  /** The probe is a plain read (GET). */
  read?: boolean;
}): { verdict: "enum" | "lead" | "denied"; reason: string; signal?: string } {
  const { existing, absent1, absent2 } = input;
  // A rate limiter that starts between two probes reads as "the existing name answers differently".
  if ([existing, absent1, absent2].some((r) => r.status === 429 || (r.status === 503 && r.retryAfter === true))) {
    return { verdict: "lead", reason: "a probe was answered by a rate limiter (HTTP 429, or 503 with Retry-After), not by the endpoint: nothing can be concluded, replay it later" };
  }
  // Three server errors are three failures of the request, not three answers to a name: an error page shows the
  // request it was sent, and differs by that. The form was not sent as the endpoint reads it.
  if ([existing, absent1, absent2].every((r) => r.status >= 500)) {
    return { verdict: "lead", reason: `every probe was answered by a server error (HTTP ${existing.status}, ${absent1.status}, ${absent2.status}): the endpoint did not process the request, nothing can be concluded. Check detail.field, detail.where and the fields the form sends with the name` };
  }
  let nE = normalize(existing.body, input.existingName);
  let nA1 = normalize(absent1.body, input.absentName1);
  let nA2 = normalize(absent2.body, input.absentName2);
  // A page that changes by itself (a form token issued at every response): what differs between the two absent
  // answers, in the same shape, is masked in all three. Answers of another shape stay noisy.
  if (absent1.status === absent2.status && nA1 !== nA2) {
    const marks = volatileMarks(nA1, nA2);
    if (marks?.length) { nE = steady(nE, marks); nA1 = steady(nA1, marks); nA2 = steady(nA2, marks); }
  }
  // The two non-existing probes must answer identically, or the endpoint is just noisy.
  if (absent1.status !== absent2.status || nA1 !== nA2) {
    return { verdict: "lead", reason: `the two non-existing usernames get different answers (HTTP ${absent1.status} vs ${absent2.status}): the endpoint is noisy, not a clean enumeration` };
  }
  // The existing probe must differ from that stable "absent" answer.
  const statusDiff = existing.status !== absent1.status;
  const bodyDiff = nE !== nA1;
  if (!statusDiff && !bodyDiff) {
    return { verdict: "denied", reason: "an existing and a non-existing username get the same answer: no enumeration" };
  }
  // A read that answers with the account it was asked for (a search, a profile, a directory) is a lookup: its purpose
  // is to say who exists. Whether it should be readable is a question of access, which other classes judge; it is not
  // the side channel of a login or a reset that this class is about. The account is "returned" when the name stands
  // as a whole value (a JSON string, a text node, an attribute) more often than a name that does not exist does in
  // its own answer: an echoed query counts for both, and a sentence that merely contains the name ("alice is
  // taken") is not a record.
  if (input.read) {
    const e = wholeValues(existing.body, input.existingName);
    if (e > wholeValues(absent1.body, input.absentName1) && e > wholeValues(absent2.body, input.absentName2)) {
      return { verdict: "lead", reason: "this read returns the account it is asked for: a lookup or a search, not an enumeration side channel (whether it should be readable is a question of access)" };
    }
  }
  const signal = statusDiff
    ? `existing -> HTTP ${existing.status}, non-existing -> HTTP ${absent1.status}`
    : `same HTTP ${existing.status} but the body differs for an existing vs a non-existing username`;
  return { verdict: "enum", reason: `the endpoint answers an existing username differently from a non-existing one, and identically for two different non-existing ones (${signal})`, signal };
}

void sha;
