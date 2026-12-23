// Rate-limit bypass oracle for the exploration layer (explore.throttle-bypass).
//
// A limiter that counts by the client address the REQUEST claims (X-Forwarded-For
// and its cousins) instead of the address of the connection is reset by anyone
// who writes another address in that header. The proof is a sandwich around the
// spoofed request, all sent while the limit is hit:
//   refused -> refused with an unrelated header -> ANSWERED with the address header -> refused again without it.
// The unrelated header shows that a changed request is not enough, and the last
// refusal shows the window did not simply expire. Generic: no target signature.

export interface ThrottleResp { status: number; retryAfter: boolean }

/** A throttled answer: 429, or a 503 that says when to come back. */
export const throttled = (r: ThrottleResp): boolean => r.status === 429 || (r.status === 503 && r.retryAfter);

export interface ThrottleInput { before: ThrottleResp; inert: ThrottleResp; spoofed: ThrottleResp; after: ThrottleResp; header: string }

export function bypassOracle(i: ThrottleInput): { verdict: "proven" | "denied"; reason: string } {
  if (!throttled(i.before)) return { verdict: "denied", reason: "the request was not refused by a rate limit to begin with" };
  if (!throttled(i.inert)) return { verdict: "denied", reason: "a request with an unrelated header is answered too: the limit had expired, or any change resets it; no proof that the address header does" };
  if (throttled(i.spoofed)) return { verdict: "denied", reason: `the request stays refused with another address in ${i.header}: the limiter does not trust it` };
  if (i.spoofed.status >= 500) return { verdict: "denied", reason: `with ${i.header} the answer is HTTP ${i.spoofed.status}: an error, not the limit lifted` };
  if (!throttled(i.after)) return { verdict: "denied", reason: "the request is answered again without the header right after: the window expired during the probe, nothing is shown" };
  return { verdict: "proven", reason: `while the limit refuses the request (HTTP ${i.before.status}, also with an unrelated header), the same request with another address in ${i.header} is answered HTTP ${i.spoofed.status}, and refused again without it: the limiter counts by a client-supplied address` };
}

/** The headers a proxy uses to pass the client address on, and the value each carries. */
export const ADDRESS_HEADERS: { name: string; value: (ip: string) => string }[] = [
  { name: "X-Forwarded-For", value: (ip) => ip },
  { name: "X-Real-IP", value: (ip) => ip },
  { name: "X-Client-IP", value: (ip) => ip },
  { name: "True-Client-IP", value: (ip) => ip },
  { name: "Forwarded", value: (ip) => `for=${ip}` },
];
