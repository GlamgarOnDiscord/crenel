// Stack trace disclosure oracle for the exploration layer (explore.error-disclosure).
//
// An error response that carries the server's stack trace tells a reader the
// framework, its version, file paths and the code around the failure. The proof
// is the trace itself, recognised by the SHAPE of its frames (a file, a line
// number, a call), never by a word: "error", "exception" or a status code prove
// nothing. Two controls keep it honest: the frames must not be in the request
// (an echo is not a disclosure), and a well-formed request on the same route
// must answer without a trace (a page that always prints one, such as a tutorial
// about debugging, is content, not a failure). Generic: no target signature.

export interface TraceHit { runtime: string; frames: number; sample: string; /** Set when the runtime printed a diagnostic naming its source file and line instead of a list of frames. */ diagnostic?: boolean }

/** Tags out, entities and JSON string escapes decoded: a trace is served as HTML, as text or inside a JSON string. */
function plain(body: string): string {
  return body.slice(0, 400_000)
    .replace(/\\r?\\n|\\n/g, "\n").replace(/\\t/g, "\t").replace(/\\"/g, '"').replace(/\\\//g, "/").replace(/\\\\/g, "\\")
    .replace(/<br\s*\/?>|<\/(p|div|li|tr|pre|h\d)>/gi, "\n").replace(/<[^>]{0,400}>/g, "")
    .replace(/&quot;|&#34;|&#x22;/gi, '"').replace(/&#39;|&#x27;|&apos;/gi, "'").replace(/&lt;/gi, "<").replace(/&gt;/gi, ">").replace(/&nbsp;/gi, " ").replace(/&amp;/gi, "&");
}

const SHAPES: { runtime: string; frame: RegExp; min: number; head?: RegExp; diagnostic?: boolean }[] = [
  { runtime: "Python", head: /Traceback \(most recent call last\)/, frame: /File "[^"\n]{2,300}", line \d+(?:, in [^\n]{1,120})?/g, min: 1 },
  { runtime: "Java", frame: /\bat [\w$.<>]{3,200}\((?:[\w$]{1,80}\.(?:java|kt|scala|groovy):\d+|Native Method|Unknown Source)\)/g, min: 2 },
  { runtime: "Node.js", frame: /\bat (?:[^\n()]{1,160} \()?(?:\/|[A-Za-z]:\\|file:\/\/|node:)[^\s()]{1,300}:\d+:\d+\)?/g, min: 2 },
  { runtime: ".NET", frame: /\bat [\w.<>`,\[\] ]{3,240}\([^\n)]{0,300}\) in [^\n]{1,300}:line \d+/g, min: 1 },
  { runtime: "Ruby", frame: /(?:\/|[A-Za-z]:\\)[^\s:'"]{1,300}\.rb:\d+:in [`'][^\n]{1,120}'/g, min: 2 },
  { runtime: "PHP", frame: /#\d+ (?:\/|[A-Za-z]:\\)[^\s(]{1,300}\.php\(\d+\): /g, min: 2 },
  { runtime: "PHP", frame: /(?:Fatal error|Warning|Notice|Parse error|Deprecated)\s*:\s+[^\n]{1,400} in (?:\/|[A-Za-z]:\\)[^\s]{1,300}\.php(?: on line |:)\d+/g, min: 1, diagnostic: true },
  { runtime: "Go", head: /goroutine \d+ \[[a-z ]+\]:/, frame: /(?:\/|[A-Za-z]:\\)[^\s:]{1,300}\.go:\d+/g, min: 2 },
];

/** The stack trace a body carries, or null. A frame is a file, a line and a call, in the shape its runtime prints. */
export function stackTrace(body: string): TraceHit | null {
  const text = plain(body);
  for (const s of SHAPES) {
    if (s.head && !s.head.test(text)) continue;
    const frames = text.match(s.frame) ?? [];
    if (frames.length >= s.min) return { runtime: s.runtime, frames: frames.length, sample: frames[0]!.slice(0, 200), ...(s.diagnostic ? { diagnostic: true } : {}) };
  }
  return null;
}

export interface TraceInput { probe: { status: number; body: string }; control: { status: number; body: string } | null; sent: string; sameRoute: boolean }

/** Proven when the probe carries a trace that the request did not put there, and a request that does not fail on the
 *  same site carries none. A trace served with a success status must be shown to come from the input (sameRoute):
 *  a page that prints a trace as its content, next to a sibling page that does not, is not a failure. */
export function traceOracle(i: TraceInput): { verdict: "proven" | "denied"; reason: string; hit?: TraceHit } {
  const hit = stackTrace(i.probe.body);
  if (!hit) return { verdict: "denied", reason: "no stack trace in the response (an error message alone is not a trace)" };
  // The request as sent, percent-decoded, and with "+" read as a space (a form-encoded query).
  let sent = i.sent;
  try { sent += "\n" + decodeURIComponent(i.sent); } catch { /* keep the raw text */ }
  try { sent += "\n" + decodeURIComponent(i.sent.replace(/\+/g, " ")); } catch { sent += "\n" + i.sent.replace(/\+/g, " "); }
  if (stackTrace(sent) || plain(sent).includes(hit.sample)) return { verdict: "denied", reason: "the trace is in the request itself: an echo is not a disclosure" };
  if (!i.control) return { verdict: "denied", reason: "the control request could not be read" };
  if (stackTrace(i.control.body)) return { verdict: "denied", reason: "the control request carries a trace too: the page prints one whatever is asked, which is content, not a failure" };
  // Against a success-status trace, the control must itself be an answer: a 404 or a 500 without a trace shows nothing.
  if (i.probe.status < 400 && i.sameRoute && i.control.status >= 400) return { verdict: "denied", reason: `the control answers HTTP ${i.control.status}: against a trace served with HTTP ${i.probe.status}, it must be a request the route answers normally` };
  if (i.probe.status < 400 && !i.sameRoute) return { verdict: "denied", reason: `the response is HTTP ${i.probe.status}, not an error: give detail.control, a well-formed request on the SAME route that answers without a trace` };
  return { verdict: "proven", hit, reason: hit.diagnostic
    ? `HTTP ${i.probe.status} carries a ${hit.runtime} diagnostic that names its source file and line (${hit.sample}), which a well-formed request does not`
    : `HTTP ${i.probe.status} carries a ${hit.runtime} stack trace (${hit.frames} frame${hit.frames > 1 ? "s" : ""}, e.g. ${hit.sample}) that a well-formed request does not` };
}
