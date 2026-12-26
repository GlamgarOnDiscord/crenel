# Architecture

Crenel is two parts in one repo: a small, auditable engine, and a web console.

```
src/            the engine (CLI + library)
  core/         scope, config, net, runner, registry, baseline, audit, types
  checks/       one file per check (deterministic, read-only)
  agent/        experimental LLM triage via the local Claude CLI
  report/       text, JSON, SARIF
  generate/     regression tests from findings
web/            the Crenel console (Vite + React + react-router + lucide)
examples/       a deliberately vulnerable app the demo scans
docs/           identity, design notes, this file
```

## The engine

A run turns a **config** into a list of **findings**. The pieces:

- **Scope** (`core/scope.ts`) is the safety core. Checks never reach the network
  directly; the allowlist, the active-testing gate and the "no destructive
  action" rule live in code, not in a prompt. This is deliberate: research shows
  agents drift out of a scope that is only an instruction.
- **Scoped HTTP client** (`core/net.ts`) is the only way out. It enforces the
  allowlist, refuses hosts that resolve to private/loopback addresses (SSRF),
  re-validates every redirect hop, and caps the body. The checked address is
  not pinned yet (a DNS rebinding between the check and the connection is an
  open gap, tracked as H2 in HARDENING-LOG.md); the toolbox egress proxy pins it.
- **Checks** (`core/types.ts` `Check`) are deterministic and read-only. Each
  returns findings that are either `proven` (a deterministic match or a
  replayable probe) or `unproven` (a lead). The registry (`core/registry.ts`)
  lists them explicitly, so a build never runs an unreviewed check.
- **Runner** (`core/runner.ts`) builds the scope, runs each check in isolation
  (one failing check never sinks the run), and returns the result.
- **Baseline** (`core/baseline.ts`) diffs a run against a saved snapshot:
  new / fixed / persisting. A new proven high or critical is a regression and
  fails CI; known leads do not.
- **Audit** (`core/audit.ts`) appends one JSON line per run: a durable,
  greppable record of what ran and what it saw.

## Proof discipline

A finding is only `proven` by a deterministic check or a replayable probe. The
LLM triage (`agent/triage.ts`) can advise on a lead but can never set `proven`.
This is the core rule behind every design choice: the tool is trustworthy
because its verdicts do not come from a model.

## Free exploration

Beyond the deterministic checks, `crenel explore` (or an agent run with `explore:
assist|full` in the config) lets a model choose its own requests and reads inside
the declared perimeter. The model only **claims**: it submits a `claim.submit` with
a class and a `detail`, and a validator in `agent/validators.ts` replays it. Any
`state` or `proven` the model writes is ignored; at most 30 claims per exploration.
Budgets (`maxCalls`, `maxRequests`, `maxTokens`, `maxMs`, `maxToolRuns`) live in
`options.explore`.

Before the first model turn, exploration builds a bounded, read-only route map
from the project source. It recognizes common server declarations (Express,
Fastify, Flask/FastAPI, Spring, Laravel, Rails/Sinatra and Go), client `fetch` /
Axios / Ky calls, and file-system routes under Next.js `app/api` and
`pages/api`. These entries are fenced as untrusted context and are only a map:
they can guide a request, but can never create or prove a finding. Exact repeated
reads (`http.request` GET/HEAD, `code.search`, `code.read`, `bundle.fetch`) are
skipped to preserve the request and context budgets. A caller can set
`fresh: true` on an HTTP read when a second observation is part of a deliberate
stability or timing check.

The deterministic `autoprobe` path uses the same map conservatively: it admits
only one-parameter GET object routes, rejects catch-alls and state-changing
names, normalizes the parameter to an `:id` template, and submits the resulting
requests to the existing cross-actor validators. POST/PUT/PATCH/DELETE and
`ANY` hints never enter this path. A source hint can increase reach, but it has
no authority to create a claim or a proof.

`autoprobe` reads the API description the target serves the same way (the
usual OpenAPI and Swagger paths, or the document embedded in a Swagger UI): its
GET operations become endpoints, with their query parameters and at most one
path parameter, and a POST on a login route is kept for the login probes. A
route with several path parameters or any other write is left out, and so is a
GET whose name starts with a verb of change from a fixed list (create, reset,
delete, run, send and the like). The list is a precaution, not a guarantee: a
GET that changes state under a name it does not hold is still requested, as it
is by any crawler. An API with no web front end is thus probed without a model.

Every finding is proven by a **generic oracle**, never a target-specific
signature: a differential, a reflection, a computation, an out-of-band callback,
real execution or a file signature. Each oracle also has guards against false
positives: a parameter the server ignores gives no differential, no reflection and
no callback, so it is never proven (at best a lead, which never gates CI).

| Claim class | What it proves | Oracle |
|---|---|---|
| `explore.credential-exposure` | A read delivers another declared account's password to the requester (anonymous or a different account) | the password is the operator's, read from the environment by the name the account's `login.passwordEnv` gives (8 characters or more and two kinds of characters, so a word a page may contain is never an oracle; a password the requester shares is skipped), never from the claim: the body carries it in clear or as an unsalted md5/sha1/sha256/sha512 digest, the request does not, a URL that names nothing does not return it, and a second read reproduces. The evidence withholds the body. `explore.replay` applies the same oracle to a replayed fact |
| `explore.injection` | SQL injection (boolean, error, and time-based blind with `timing:true`), reflected XSS, template/expression injection, OS command injection, NoSQL operator injection ($ne against $eq to a fresh nonce, or $in: [] in JSON) in one parameter, or a JSON `bodyTemplate` with `"__INJECT__"` at the field. REST query or form body, a cookie the client sets itself (`where: "cookie"`: the probe is written into the jar of the account the request is sent as, in place of its namesake, the session beside it kept; the reference value is the cookie the account holds; no reflection probe is sent there, since markup in a cookie of the client's own runs in its own browser only), a path segment (`__INJECT__` in the URL path, `value` as the baseline), a place of the query marked the same way when no parameter is named (the NAME of a query parameter, as in `sort[__INJECT__]=1`; never the fragment, which is not sent), JSON-body operators, or GraphQL with `__INJECT__` inside a string argument | differential (TRUE matches the baseline, FALSE diverges, or a database/parse error), reflection (unescaped markup only), computation (`7*7` returned as `49` next to a nonce); time-based proves on a matched fast/slow sleep pair with clean separation (every slow sample above every fast one) A shell's own diagnostic on an unbalanced quote is not read as a database error, and a reflection is returned only after the template and command probes: the graver class is the one named. `body` carries the other fields the request needs. A value evaluated as a server-side expression (a MongoDB `$where`, a filter run as JavaScript) is proven by the same boolean differential with that language's operators: TRUE written twice (`||`) answers the same lines, FALSE (`&&`) differs. Markup reflected only inside a quoted attribute value is a string: it is proven when the same markup sent behind that quote and a closing bracket lands in the page, and stays a lead when the quote is escaped. Under a Content-Security-Policy that forbids inline script, reflected or stored markup stays a lead. An answer from a rate limiter (HTTP 429, or 503 with `Retry-After`) is never one side of a differential and stops the probes; an SQL or expression boolean proof holds only if TRUE, asked again after FALSE, answers as it first did, and an SQL bypass only if TRUE asked again is still accepted (the NoSQL operator proofs are not asked again). Markup reflected inside a quoted attribute, a comment, or the text of a script or style element is a lead until the value, sent again behind what closes that context, lands in the page. `detail.kind` (`sql`, `nosql`, `xss`, `template`, `command`, `code`) sends one family of probes only and reserves that family's share of the request budget; the oracles decide as they do without it, so a wrong kind proves nothing and never proves more. `command` also sends the evaluator probes, since a value handed to `eval` runs the same shell arithmetic: the verdict then names code injection, the mechanism it found. `detail.timing` adds the time-based probes to the SQL family and to what the claim reserves. A page that changes by itself (a form token issued at every response, a clock) is asked twice before any family that compares answers (SQL, NoSQL, expression), and what differs between the two without a cause is masked in every answer compared; where the same markup also stands before a value that does not change, only the occurrences that changed are masked. A page that prints the value back is compared as if it had printed the baseline's value, only when each answer printed its own value the same number of times. A value handed to the language's own evaluator is proven by an expression of that language (Python, JavaScript, PHP, Ruby) that runs a shell arithmetic and returns its output; an evaluator that only computes never proves. The boolean conditions are also sent with lowercase operators, last: a differential that only shows there is reported as an injection into a query with case-sensitive operators (XPath or similar), not as SQL. Where TRUE is not the baseline (a login bypass opens another page), the two TRUE forms must answer alike and FALSE as the plain value does. The page TRUE opens may change by itself (a session identifier written into its links): the same TRUE asked again tells where, those places are set aside in every answer of that form, and TRUE asked a third time must still match. For that proof and for a bypass (TRUE accepted where the plain value and FALSE are denied), the same words without what closes the value (`x OR '1'='1`) are sent as a control and must not be answered as TRUE, or accepted: a filter on the words answers them alike, a query does not. A numeric form (`1 OR 1=1`) has nothing to take away and so no such control: it is proven as before, except on a page that changes by itself, where it is left as a lead. Second order: with `readUrl` and `kind` `template` or `command`, the request stores the value; when its own answer (redirects followed) does not show the computation, the validator reads `readUrl` after that probe, and the same computation oracle decides on that page (the nonce is new at every probe, so nothing the page held before answers for it). Active mode, gated as a write whatever its method; the write and `readUrl` both on the staging origin; the stored probe values are left in place. A claim that names no family and no longer fits the request budget sends the families that still fit, each whole, in the validator's order (`familiesWithin`); the verdict names the ones that were not sent, and says nothing about them. A request whose answer redirects costs one request for every hop followed: the reference answer, asked twice, says on its second ask what a request costs on the route (the first may also open a session or learn a form token), and the cost is kept for the run by method and path. When it is more than one the families are packed again whole at that cost (a family asked for by name that no longer fits is refused with the count), so a sweep is never cut halfway by the end of the budget. A family asked for by name that asks no reference answer (`xss`, `template`, `command`, whose reserves are 4, 5 and 11 requests, upper bounds on what they send) is not measured on a route never seen: measuring takes two reference requests of its own. The reads of `readUrl` after each probe (4 for `template`, 10 for `command`) are counted with the family, at what the read route was seen to cost, else one each |
| `explore.ssrf` | The server fetches a URL taken from a parameter (REST or GraphQL) | out-of-band: Crenel starts a listener and injects a callback URL with a nonce; a hit proves it. When the target cannot reach the machine Crenel runs on, the same listener runs where it can (`crenel collector`) and Crenel reads its hits back (`ssrfCollectorUrl`, key in `CRENEL_COLLECTOR_KEY`) The probe does not follow redirects: an open redirect to the listener would make the client call it, not the server. A call that does not come from a plain parameter is claimed as a whole request with `__CALLBACK_URL__` where the address goes; the proof is the same hit. The parameter goes where the claim says (`where`: the query, a form body with `"body"`, or a JSON body with `"json"`), next to the other fields the request needs (`body` or `bodyTemplate`, an object or the text itself). Outside the query the request is a POST unless `method` says otherwise, so it needs active mode. |
| `explore.stored-xss` | Markup sent through a store request is served unescaped by another request | reflection, on the retrieve response. When the value comes back inside JSON, the claim may name the page that shows it (`renderUrl`): a second value whose script calls `alert(nonce)` is stored and the page is loaded in a real browser, the dialog being the proof `storeBody` carries the other fields of the form (or JSON object) the store request needs. The store's own answer is read, its redirect not followed. A claim that names no account, or a visitor, is sent with no session; where that stored nothing and the store was answered 401, 403 or a redirect (a form only an account fills), it is sent once more as account A and the result says so. Any other refusal (404, 422) is the server's own statement on the request: the result says the page was not tested. |
| `explore.dom-xss` | The page's own script runs the injected payload | real execution in headless Chromium: `alert(nonce)` must fire. The page is loaded as the account the claim names when its session is a cookie (the cookies go to the target's origin only; an account whose session is a token its client holds is loaded as a visitor, and the verdict says so), with one payload per place a sink writes to (markup, the inside of a select or a textarea, an address) and one written without any quote, for a page whose server reads the same value and fails on one, each spelled as a component and as typed in the address bar |
| `explore.lfi` | Path traversal reading a system file | file signature (`/etc/passwd` or `win.ini` content) over several traversal encodings A file included in the middle of a page counts when the root entry is followed by a second entry of the same shape; a page that quotes the entry does not. The parameter proof has a control: the same parameter naming a file that cannot exist must not bring the content. A read that does not go through a parameter (an XML external entity, a deserialized object, evaluated code) is claimed as a whole request with `__FILE__` where the path goes: the validator names a file that cannot exist, then a system file, and reads the answer (or `readUrl`, when another page serves what the request stored). The content is read through JSON string escapes. Where the result is a record the application keeps (`readUrl`), the record is read before the control: the control must add no copy and the request that names the file must add one. The parameter goes where the claim says (`where`: the query, a form body with `"body"`, or a JSON body with `"json"`), next to the other fields the request needs (`body` or `bodyTemplate`, an object or the text itself). Outside the query the request is a POST unless `method` says otherwise, so it needs active mode. A file named by a path segment is claimed with `__INJECT__` in `url` (`where: "path"`). |
| `explore.jwt-none` | A forged unsigned `alg:none` token is accepted | differential: accepted where the anonymous request is denied |
| `explore.mass-assignment` | A body field is accepted and persisted by the update (whether the client should be able to set it is the model's reading) | differential on the actor's own object (its marker in the read, not what anonymous gets), writes only to the staging origin with POST/PUT/PATCH: the re-read shows the injected value, a control update without the field leaves it exactly unchanged; the field is restored afterwards. Create mode (`mode: "create"`): an object created with the field reads back the injected value while one created without it reads back the default (active mode); a `readUrl` without `:id` is a listing: each created record is found in it by the unique value the validator put in its body, so `update` must carry `"__UNIQUE__"`. On a page application (`bodyType: "form"`) the body is sent as a form and the listing is a page: once both records exist, each is the outermost element of the page that holds its own unique value and not the other's (`src/agent/pagerecord.ts`), each where the page renders it as text, and the field is stored when the injected record renders the value as a whole (four characters or more, not a part of a longer word or address) and the control record does not render it at all. When the form itself carries the field (a hidden input the server fills with the account's own value), a create without it is no request the application expects: the control is sent with the value the form carries (read on `formUrl`, else on the listing, else at the create's address; the value is compared, never written in the verdict), and when the value written is the one the same form carries for another configured account, the verdict says whose the record now reads as (ceiling high) |
| `explore.cross-actor-write` | Account A deletes or changes an object of account B | the owner creates the object in the proof (it is B's by construction) and reads it; an anonymous write (control) leaves it unchanged; after A's DELETE the owner gets 404/410, or after A's PUT/PATCH the owner's re-read shows exactly A's value; an anonymous write that already succeeds is reported as worse; the owner deletes a leftover test object (active mode) The owner's read may be a server-rendered page: the field is then the form control of that name (an input's value, a textarea's text, a select's chosen option). A page that holds no such control is read by the value it prints after the field's name as a label (`Email : …` in one run of text, or the cell after the one that holds the label alone), whatever the label's case; two labels followed by different values give nothing, and neither do two controls that disagree (no label is read in their place). A value read from a page is text: it is put back as a number or a boolean when the write that changed it gave one. |
| `explore.account-takeover` | One account (or nobody) sets another declared account's password | the victim declares a `login` flow, so the proof is its own login (takeover.ts): before the write the declared password logs in and the probe value does not; the same write aimed at an account that cannot exist is refused; after the attacker's write the login accepts the probe value and refuses the old one. The password is then restored (as the victim, else by the same write) and the result says whether the old one logs in again. Active mode, staging origin, no password value in the verdict The victim is named where the application reads it: in the URL (`:victim` for its login name, `:victimId` for its id), or in the body by its login name (`__VICTIM__`) or by its id (`__VICTIM_ID__`), an id the victim itself reads on its own page (`idFrom`: a named field, or with `:victimId` the one id that page puts in this very route, in a link or a form's action and nowhere else, as one whole segment of the path or the value of one query parameter; a page that carries the route with several ids names nobody, and an id written in the claim is never taken). `bodyType: "form"` sends a form. When the control write is answered 2xx (a site that answers every form with a page), the control is the victim's login, which must still refuse the probe value after it. When the restore fails (a change behind a one-time code works once), the verdict says the password must be reset by hand, and the session the probe value opens is held until it expires (it cannot be renewed: a long run may still lose the account then), so the later proofs keep that account meanwhile. Nothing is held for an account that also declares a token, which comes first. |
| `explore.cross-actor-write` on an object that exists | Account A changes an object of B that no request creates (a profile, settings): the write names it in its body | with `readUrl` and no `createUrl`: B reads its object, the write is sent with no credentials then as A with the validator's own value, B reads again, and B puts the old value back; PUT, PATCH or POST, never DELETE. With `cookies`, the write also sets cookies of its own, in place of their namesakes in A's jar: the case of a server that takes the object's owner from a cookie the client sets (a user number put next to the session at login). They go with A's write and with the control sent with no session, never with B's own writes; a value is accepted only when it is an identity of B the run knows (its id, the name it logs in with) or a number of ten digits at most that B's own session does not hold under that name, so that a credential of B read as B is never sent as A's. A cookie that opens the write with no session at all is reported as the worse flaw. A page that shows the value as text and leaves the control that changes it empty is judged on the value, when the value is at least eight characters long (a shorter one stays unproven): absent from the text B's read renders before and after the anonymous write, present after A's (an attribute, a script, a style or a comment that carries it is not the page showing it); what stood at that place before is then written back, by B, else through the same write, when it can be told from the two reads (the text around the value, at one place only); when it cannot, the value stays as written and the verdict carries a WARNING. When B's read loses the field right after A's write and not after the anonymous one (an account whose login name changed is logged out), and B's read showed its declared login name before the write, B logs in under the value written with its own declared password, and its read is taken under that session; the name is put back and the declared login read again. Without those two signs nothing of the kind is tried, and the write stays unproven. An empty control whose name says a credential (`pass`, `pwd`, `secret`, `token`, `apikey`, `credential`) is never written (a password change is `explore.account-takeover`'s) |
| `explore.no-rate-limit` | The login a declared account uses has no throttle and no lockout | nothing comes from the model but the account: 20 wrong passwords in a row on the declared `login` flow, then the real one (authguard.ts). Proven only when each wrong attempt is refused like the first (no 429, no `Retry-After`, no status change) and the real password still logs in; a login that reacts (a 429, a `Retry-After`, another status, answers that slow down) or an account left locked is said as such. Sends login attempts: needs `allowActiveTesting` On a form login that sets a cookie whatever the password, a session is the answer the real password gets (status and redirect target) when a random one gets another. When status and redirect are the same for both, the page decides: from two accepted answers and two refused ones, the words every accepted answer carries and no refused one does (`loginTells`, the accounts' names left out); an answer is a session when it carries them (nine in ten: what two test accounts share is not on another account's page) and no word of a refusal, and a refusal when it carries every word of one. The same calibration serves `explore.weak-credential` (which takes the accepted answers from two declared accounts when two of them log in at the same address and in the same format, else twice from the same one) and `explore.account-takeover`. When nothing tells them apart, nothing is proven and nothing is refuted. |
| `explore.weak-credential` | An account the model names (never a declared one) has a password everybody tries first | on the declared `login` flow: a random password must be refused (the control), then at most 24 guesses from a fixed list (the account's own name, the head of the usual rankings, fresh-install defaults). Proven when one opens a session; the password is masked in the finding; a login that throttles or fails is not pushed further. A guess answered neither as a session nor the way a random password is answered (a third page, another redirect) is not judged, and the result is then not a refutation. Sends login attempts: needs `allowActiveTesting` |
| `explore.user-enum` | A login or sign-up endpoint reveals whether an account exists | the request is sent with a known username and with two fresh non-existing ones in its shape (the same length, a digit for a digit, a capital for a capital, a letter for a letter, the rest kept, what follows the `@` kept: a page that shows the request it was sent, its size in an error page, would else differ by that alone), the password next to the name as the form nests it (`user[password]` beside `user[email]`); the two non-existing answers must be identical (control) and the existing one must differ in a stable way (status or a body phrase, after the submitted username is stripped, and after what a page changes by itself between the two non-existing answers is masked in all three). Three server errors are three failures of the request, not answers to a name: a lead. A POST login is an auth attempt, so it needs active mode A read (GET) that returns the account it is asked for is a lookup or a search, not a side channel: it stays a lead. |
| `explore.priv-escalation` | An account gains access it did not have by writing its own object (self role/plan change) | a gate endpoint is stably denied for the account (two reads) and refused to anonymous; after the account's own write it answers the account; the field is restored (active mode). The gate is read without following redirects: 401, 403, 404 or a redirect to another path is a denial (a page application sends the caller to its login or home page), a redirect to the gate's own path is not. A field the account's read does not show is written back to the opposite of a boolean value, and called restored only when the gate refuses the account again. When the gate stays closed after a write the server did not refuse, and the account has a declared login, the account logs in again with its own password and the gate is read under that new session (a write that changes what the account is may end its session, and rights may be read once, at login); a gate that opens only then is proven only if a further login is refused it once the field is put back, a new login alone being able to open a gate. A restore is likewise read under a new login when the session that wrote it is refused |
| `explore.signup-privilege` | A sign-up takes a field that gives the new account an access (a role, an admin flag) | no existing account changes, so there is no "denied, then allowed" to show. The validator creates two accounts of its own, one as the form is and one with the field, logs each in through the declared login flow, and reads a gate under each. Proven iff the gate refuses a caller with no session and a declared ordinary account, refuses the account signed up without the field (before and after the other is created) while that account is shown signed in (its login is answered another way than a wrong password for it), and answers the account signed up with the field, which logged in the same way. No account is created for a gate that is not such a boundary, and the second one only once the first is a valid control. The accounts cannot be taken back: the verdict names them (active mode) |
| `explore.upload` | A form stores a file where the application serves it: any file is taken (unrestricted upload) | every file is the validator's own. An inert `.html` is uploaded (multipart, the file field and the other fields the claim names), then looked for where the server says it is: the address that names it in the upload's answer, what the page named by `readUrl` carries after the upload and did not carry before (a server that renames what it stores: a new `src`, which a browser reads by itself, or a new link that ends with the file's extension; no other new link is followed, and no address that reads as an action), the folder `servedDir` names. Each address is read without a session, then as the account where that showed nothing of the file. Proven **active** when the application's own origin serves it as a page (`text/html`, XHTML or SVG), its markup intact, not as a download and not under a policy that forbids inline script or sandboxes it. Then, only where that file was found served and only in the language the responses themselves show (`X-Powered-By`, `Server`, the session cookie's name, the extension of the pages) or `ext` names, a file that prints the product of two random numbers: proven **executed** when the answer carries the product and not the expression. Control for both: an address next to the file, that names nothing, does not answer the same. A file not found served after it was sent under its honest type, refused or answered 2xx alike (many forms answer 200 with their refusal), is sent once more declared as an image (the declared type is the client's to choose), and the verdict says so. Staging origin only, active mode, 42 requests at most (36 for the files, two more for each of the three uploads that empties the form); the files found stay on the server and the verdict says where, and a file taken but never found may stay too, where nothing shows it. A route that does not read a multipart body reads no field of it, and one that then saves the form saves it empty: when the page read after an upload shows fields of the form around the file field empty, unchecked or unchosen that were sent a value before, the form is sent back the way a browser sends it with no file chosen (url-encoded unless the form says multipart) with what the page showed, the page is read again, and the verdict says whether the page writes those fields as it did (compared as written, so a value the reader could not decode is never called put back). With nothing found, no other file is sent (`upload.ts`) |
| `explore.data-exposure` (lead only) | An endpoint returns several accounts' markers to one caller | surfaced as a lead for review, NEVER proven: a multi-account response can be an unfiltered leak or an entitled collaborative view (team roster, shared thread) and the two are not decidable from the response alone. The strong single-object case is `cross-actor` |
| `explore.bfla` | A normal account reaches a function meant for a privileged one | the privileged account (declared `accounts.<x>.privileged`) and the normal account both call the function; proven iff the privileged account succeeds, anonymous is denied (a boundary), a nonsense variant as the normal account is denied, and the normal account succeeds the same way (for a read, the same view). A write needs active mode |
| `explore.cors` | CORS reflects any origin with credentials | differential: two distinct attacker origins are both reflected into `Access-Control-Allow-Origin` with the exact `Allow-Credentials: true`, or `Access-Control-Allow-Origin: null` with credentials on both (a sandboxed iframe); a wildcard or a single reflected origin is only a lead |
| `explore.error-disclosure` | A read that answers with the server's stack trace | the trace is recognised by the shape of its frames (a file, a line, a call, as Python, Java, Node.js, .NET, Ruby, PHP or Go print them), never by a word or a status; negatives: the frames are not in the request (an echo), and a request that does not fail carries none (a page that always prints a trace is content). A trace served with a success status must also be shown to come from the input: the control is the same path with another query, or, for a sibling path, the route also fails on an identifier of the validator's own choosing, which a page written in advance cannot answer; that identifier is written as the one that failed is (capitals alone, digits alone, no punctuation, or the same separator among `-`, `_`, `.` and `~`, a hyphen for any other punctuation), since a route that reads only such identifiers answers "not found" to any other before its code runs, and a refusal names the identifier asked and what the route answered. Read-only, capped at low A request with a body (`method`, `body`) is replayed in active mode against the same request with a well-formed body (`controlBody`, required). |
| `explore.throttle-bypass` | A rate limit reset by a client-supplied address header | the validator repeats the request until the limit refuses it (429, or 503 with `Retry-After`), then sends a sandwich for each header a proxy passes the client address in (`X-Forwarded-For`, `X-Real-IP`, `X-Client-IP`, `True-Client-IP`, `Forwarded`): refused, refused with an unrelated header, answered with another address, refused again without it. The unrelated header rules out "any change resets it", the last refusal rules out an expired window. The address headers are the validator's own (the model's are filtered out). Repeating a write needs active mode; capped at medium |
| `explore.csrf` | A write a page of another site can make a signed-in browser send | the validator logs the account in to read its session cookies and their `SameSite` attribute, then sends the write as a foreign page sends it (a GET navigation, or a form or plain-text POST with a foreign `Origin`; no header of the claim): first with no cookie (the control), then with only the cookies a browser adds from another site (csrf.ts). A cookie is added only where it applies (its host or `Domain`, its `Path`, https or a loopback host when it is `Secure`) and where `SameSite` lets it go; a `SameSite=None` cookie without `Secure`, which browsers treat differently, is not sent and leaves the result a lead. What a foreign page cannot be taken to know is replaced before anything goes out, in the URL, the form and a plain-text body (a JSON document sent as plain text is walked to its leaves; a body sent as JSON needs a preflight and is never sent): a value under a token's name, and any long value that reads as a token or an identifier (replacing too much costs a proof, never grants one; a short token under a name that does not say what it is would pass, which is why the claim is told to carry none). A segment of the path written as words, letters only with each capital opening a word (`ChangePassword.aspx`, a context folder), is the application's own name and is left as it is; a value of the query, of the form or of the text never is. Of the 65 536 ways to set the case of sixteen letters 1 220 read as words (1.9 %), and a random token of sixteen characters out of 62 has no digit 6 % of the time: about one such token in a thousand would be left in a path. A body given with a GET is sent as the fields of its address, as a form does. The account reads `readUrl` after each. Proven when only the second leaves its value. A write that lands without any cookie, even late, is said to be open to anyone and is not a forgery; a bearer session, a `SameSite` that keeps the cookie back, a refused write are negative results; a declared cookie, whose attribute is not known, stays a lead. Needs `allowActiveTesting`; the value written stays |
| `explore.session-fixation` | The login keeps the session identifier a visitor already had | nothing comes from the model but the account and a page only the account reads. The validator takes the cookies a visitor holds before signing in (those of the home page then of the login page, a redirect walked by hand, and only the ones a browser would send to the login and to the page alike, by host, path and `Secure`), has the account log in with them, then presents them alone and unchanged (fixation.ts). Proven when it then reads the page as the account does, while it read it as a visitor before the login and another visitor's cookie still does after it. Who a page was served to is told from two reads by the account and two by visitors: by status and redirect, else by the words of the page; a name of the account that its own reads show and no visitor's does must be there too. A login that gives the session another identifier, or a session held as a token, is a negative result. Sends a login: needs `allowActiveTesting`; the session opened stays open until it expires |
| `explore.session-forge` | A session cookie names its account where the client can rewrite it, and the server follows it without a signature | nothing comes from the model but a page that shows the signed-in account its own data. The validator takes the attacker's own cookie and looks for the attacker's login name or id in each cookie, read as it is, URL-encoded, as base64, or as base64 in one field of a value that holds several (split on `&`, `\|`, `:`, `.` or `,`; the other fields, a session identifier among them, are sent as they were), one way per place before a second way to write the same place, four at most; a cookie that is only a random identifier gives nothing to rewrite. A cookie both accounts hold under one name, a small number for each (ten digits at most) and not the same, is taken as the number the application gave each account, whatever the config says of their ids, and is rewritten in that cookie only (read without the quotes it may be sent in; up to two of the four ways tried are kept for these cookies). It writes the victim's name in that one cookie and reads the page: proven when the answer carries the victim's marker and that marker is not what was written, or is the victim's own page byte for byte (the victim's page being the same twice), while the attacker's own read, a visitor's and the same cookie with a name that cannot exist do not. Two pages that differ only by the name the cookie carries prove nothing by themselves: a page that prints that name would match. Each way to rewrite the cookie is tried, four at most. Its own requests are reads; signing the two accounts in, when they declare a login flow, sends that login and needs `allowActiveTesting` as for every class (`src/agent/sessionforge.ts`). |
| `explore.reuse` | A single-use artifact (coupon, credit, invite) applied more than once | differential: the same application succeeds twice while an invalid artifact is rejected (active mode) |
| `explore.redirect` | A parameter whose value becomes the redirect target (open redirect) | differential: two distinct unguessable sentinel hosts under `.invalid` are both reflected into the redirect (3xx `Location` or a meta-refresh), read without following; a route that always redirects to one fixed place, or an allowlist that permits only one guess, is never proven (read-only) A route behind a login is read as the declared account that reaches it (`as`). When both answers redirect (a `Location` or a meta-refresh) but to neither sentinel, the same two sentinels are sent as bare hosts (a route that writes the scheme itself); a relative redirect resolves to the site and stays denied. A partial reflection stays a lead and is not retried. With `method: "POST"` on the declared login route of account `as`, the validator replays that account's own declared login (its username as configured, its password from the environment variable `passwordEnv` names, never from the model) with the parameter as one more field, and reads the answer's `Location` the same way. One more attempt with a password that cannot be right tells a redirect that follows the sign-in from one the form sends whatever the password, and the verdict says which (active mode). No other POST is replayed, and a field the login flow already sets (`extra`, `extraEnv`) cannot be the parameter. |
| `explore.graphql` | GraphQL field suggestions enabled, or query batching with no rate limit | suggestions: a near-miss of common fields returns "Did you mean" (read-only); batching: a batch of N queries runs as N results (active mode). An endpoint behind a session is probed as the account the claim names (`as`), on the staging origin, and the verdict says so, proven or not |
| `explore.jwt-forge` | JWT signature bypass: alg:none (+ case variants), RS256→HS256 algorithm confusion (server public key as HMAC secret), weak HMAC secret | a forged token is accepted while the same token with a corrupted signature is rejected (public keys fetched from the usual JWKS paths). A server that checks no signature at all is asked first and has its own oracle (`jwtUnverifiedOracle`): the account's token is accepted under a signature that does not match and again with a changed payload, where the request without a token and a bearer that is not a token are both refused; or, on a route the account's own token is refused at, the claim the model asks for (`override`) opens it under the old signature, with the same two controls. The corrupted signature changes its first character, so the decoded bytes always differ. An account whose session is a cookie has its token looked for among its cookies (three parts, a header naming an algorithm, an object payload) and sent back in that cookie, the others unchanged. A page that answers 2xx without a token, to a value that is not one and to a wrong signature is not judged by a status: after those probes (the account's token under a wrong signature, and with one claim more) none of the forgeries above is sent, and with an `override` it is judged by content (`jwtClaimOracle`): the own claims under a wrong signature are served the account's page, the claims asked for are served, twice, a 2xx page that is neither the account's, a visitor's nor a non-token's once every claim value is taken out, and the same claims with values that cannot exist are served a page already seen; a claim value with a character a page writes in several ways (markup, a quote, a letter outside ASCII) is not judged |

The older classes (`explore.replay`, `explore.cross-actor`, `explore.secret`,
`explore.file-match`) replay a request, compare two actors, check a secret in a
response and match a line in a file.

**Account markers.** `explore.replay` and `explore.cross-actor` prove a
cross-account read by an account's marker in the body. When an account has a
token but no declared `marker`, the exploration first reads an identity endpoint
(`options.authz-matrix.whoami` first, then common identity paths —
`/api/me`, `/me`, `/api/users/me`, `/api/whoami`, …) as each account and as anonymous, and keeps an identity field
(email, username, id, …) that only that account's read carries: 6+ characters
with a letter or 8+ digits, absent from every other account's read and from the
anonymous one (`src/agent/markers.ts`). It is read-only and gated, and a
declared marker always wins. Without either, those claims stay leads.

**A marker every account sees.** A page may print the owner's marker whoever
it belongs to (a recipient list, a directory in the layout). `explore.cross-actor`
therefore looks for the marker in the attacker's read of an id that cannot exist,
put in the place of the claim's id, whatever the status of that answer. If it is
not there, the attacker is not anonymous, both accounts have an id and the URL
names the owner's, it reads the route once more per id of the attacker (four at
most): its own object. A marker found in any of these answers
is dropped, and the claim is judged as if the owner had none.

**A marker the application publishes.** A read with no token is told from
public content by the owner's marker, so the marker must be the owner's alone.
When a staging URL is configured, before `explore.cross-actor` proves a read
with no token (claimed for a visitor, or for an account whose read a visitor
repeats) it reads the page at that URL without a token and, if it is HTML, the
pages of the same origin it links to (twelve at most), each with the cookies the
first page set for it. If one of them
shows the marker, the application publishes it (a post on a public wall, a
public profile): the claim stays a lead that names the page, whether the claimed
address is that page or another route to the same data. It also stays a lead
when one of those pages could not be read whole, since the marker may be in the
part that was not read. A page that answers from another origin is not counted
(`src/agent/published.ts`). Without a staging URL the check is not made.
`explore.replay` sent without credentials makes the same check before it proves
by another account's marker, so the class a read is claimed under does not
change its verdict.

**A route the application shows to other accounts.** A member directory, a
common catalogue behind the login: the owner's marker is there, another account
reads it, a visitor does not, and nothing is broken. What tells such a route from
a broken one is in the application's own pages, not in what an id guessed by
hand returns. Before `explore.cross-actor` proves a read by another account, and
before `explore.replay` proves one sent with GET by another account's marker, the page at the
staging URL and the pages it links (eight at most, fewer when the request budget
is small, none that reads as an action) are read as the reader, once per run. If one of them links the very object
claimed, the application leads that account to it: the claim stays a lead that
names the page. Otherwise the owner's pages are read the same way, and if an
object of the same route (the same path but for the id, an id of the same kind)
is linked for both accounts, the route shows an object to accounts that do not
own it: a lead too. The exploration reserves these reads (a twelfth of the request budget per
account, nine at most) for the reader and for the owner, each until its pages
are held, then nothing more. An application that keeps each account to its own objects
links each account to its own, and no object to both, so its broken route is
still proven. The decision is pure (`shownByDesign` in `src/agent/published.ts`).
Linked pages are asked with the cookies the entry page set, next to the account's
session. A page that could not be asked, or that came back cut short, may link
what was not seen: the claim then stays a lead that names it. A link the
application itself redirects straight to another site is not one of its pages: the
scoped client refuses to follow it, the link is asked once more without following
(same cookies, two such links at most for one account, which the request budget
reserves), and when its own answer points at another origin nothing is held back
for it. A link that first goes through a page of the application before leaving
is still named.
An entry that is no HTML page (an API) links nothing and changes nothing.

**Ownership without a marker.** `explore.cross-actor` with no marker rests on "the
attacker gets the owner's own body". That proves a cross-account read only for a
URL that names one object (a collection or a "my …" route gives every caller their
own scope) and for an object shown to be the owner's: an owner field (`UserId`,
`owner_id`, `createdBy`, a bare `user` or `owner`, …) holding the owner's id and
not the attacker's, or the owner's own account record. The owner's id is the one
its token carries, the one the config declares (`accounts.<x>.id`), or, for an
opaque token or a cookie session, the id of the account record read on the
identity endpoint at the start of the run: the object that names the account
(email, username, login, handle), its own id fields only, kept when it differs
between the accounts and is absent from the anonymous read. An object every
account may read (a catalog behind login) stays a lead.

**Sessions behind a login.** A test account of `authz-matrix` may declare a
`login` (`url`, `username` or `usernameEnv`, `passwordEnv`, optional
`usernameField`, `passwordField` (a dotted name such as `user.email` nests in a JSON body), `format: json|form`, `tokenPath`, `extra` for the fixed fields a login also expects such as an OAuth password grant's `grant_type` and `client_id`, `extraEnv` for a secret one, given as the NAME of its env var) instead of a
pre-obtained `token` or `cookie`: the check logs in at the start of the run
(`src/checks/session.ts`), so short-lived tokens and cookie sessions are reached.
The token is the declared path, else a JWT anywhere in the JSON answer, else a
conventional key (`access_token`, `token`, ...); the cookie is what `Set-Cookie`
sets (cleared cookies left out). A login that answers with a redirect a browser follows with a read (301, 302, 303) is
followed the same way (on the login's own origin, two pages at most), and the
cookies those pages set join the session: an application that sets a preference or
a second identifier on the page after the login expects it on every later request. This is for a
session that holds a cookie: a login that answers with a token alone is not followed, and a token
the login returned is kept whatever the pages do to the cookies. A page that clears every cookie of
a session that held nothing else leaves no session, and the login says so. The password is read from the named env var at
call time. Logging in is a POST, so it needs `allowActiveTesting`, like the live
probes. A session proves nothing: the proof is still `authzOracle` and the
same-identity guard; a failed login only means fewer probes.
The same `login` works for the accounts of `nested-authz`, `authz-write`,
`mass-assignment` (bearer token only, as their client sends) and the account
`data-exposure` reads as (`as`). When a login returns both a bearer and a cookie,
`data-exposure` sends and redacts both; it logs in only the selected `as`
account, not every account in the matrix.
The exploration layer uses the same `login`: an account without a token is
logged in at the start of a run and again when its JWT is about to expire, so
its validators reach an API whose tokens live a minute. The session stays in
memory, held per login declaration of the loaded config, so another run or
target never reuses it; whatever the login gives is carried: a bearer, a
session cookie, or both. A cookie-only session has no token to read an
identity from, and a write behind a CSRF token is not handled.

**One session per account.** Some applications close an account's earlier session
at each login. A proof that logs a declared account in itself (a guess judged by
the declared accounts' own logins, the forged-write and session-fixation proofs,
a redirect that follows a sign-in, the login-throttling proof, a password change
that is put back) therefore
drops the session the run held for that account: the next request as the account
logs in again. Without it every later request as the account is answered as a
visitor's, and nothing says so.

**A login form with an anti-forgery token.** The declared login is sent the same
way (see the next paragraph): a login that refuses the form without the token of
its own page is read once, and the form goes again with that token and the cookie
the page set, read in a browser of its own for each account. The cookies the form
carried go with the session the answer opens, replaced or deleted by the answer's
own. When the answer opens none (a server that opened the session on the login
page does not set it again), they count as the session only if a wrong password,
sent from a page of its own, is answered differently.

**Forms with an anti-forgery token.** A write the server refuses (HTTP 403, 419 or
422) is sent once more with what a browser would have sent: the hidden fields that
hold a long opaque value in the form that posts to this route (every such field of
the page when no form names the route), the token its `meta` tag gives scripts (as
`X-CSRF-Token`, or `X-XSRF-Token` when the tag is named so), and the cookies that
page set, each replacing the session's own of that name
(`src/agent/formtoken.ts`). The status does not say why a write was refused: the
second attempt is made only when that page carries a token the request did not
send, and a refused write changed nothing. A request with no body is an empty form
only as a POST. The page is read as the same client, with its own headers, then the
page the request names as its referer, on the same origin only. When neither carries
a token, the form may be served on another page than the address it posts to (a
sign-in page that posts to a sessions route). The page at the staging URL and the
pages of its origin it links to (one link away, twelve at most, no further) are
read once per kind of reader, sixteen reads at most with the site's own redirects
(three hops a page): once for all declared logins, which all start as a visitor,
and once for each account whose own writes are refused. Each form that writes and
holds a token, or stands on a page with a `meta` token, is filed under the place it
posts to. A refused route is then given the tokens of the form that posts to it and
of no other form, read afresh by the browser that sends the write: it walks from
the entry page to the form's page, one redirect hop at a time, and the cookies set
on the way go with the write where a browser would send them (host or Domain, Path,
Secure, a deletion honoured). A form two links away from the entry page, or built by a script, is not
found. When no form read posts to the route, the first of those pages that gives
scripts a token in a `meta` tag gives that one: it is no one form's, a script sends
it with whatever it writes, so it goes in its header and no form's field with it.
A link whose address reads as an action (signing out, deleting) is not followed:
read as a signed-in account, it would be carried out. A field the request
already sets is kept on the first attempt. On the refusal, the token just read from
the page takes its place: a token copied from a page read earlier is stale, and a
browser sends the one its form holds now. The fields go into a form-encoded or
multipart body, and into a JSON body that is an object, as a member added before
its closing brace so that what the request wrote stays as sent. Once known, a
route's tokens go with every write to
it; a token good for one write is read before each write; a route whose refusals
outlive fresh tokens refuses for its own reasons and is left alone. This applies to
the model's own requests and to every validator, controls included: it carries no
proof, it only lets the request reach the application.

Several personal emails plus an anonymous denial are not, by themselves, a PII
proof: a gated member directory can be legitimate. `data-exposure.pii: true`
therefore emits a lead. A proven PII finding requires an explicit `owner-only`
contract (`ownerField` and an `ownerValueEnv`) that observes a foreign owner, or
a `canary` contract whose `canaryEnv` value is returned. Values stay redacted.

**B's objects from a listing.** A resource may declare `list` (a listing path)
and `idField` (default `id`) instead of ids under `accounts.b.owns`. B reads the
listing with its session; an id is kept only when B reads the object (2xx) and
its body names B as a whole token (B's `marker`, else the `sub` of B's JWT) and
does not name A. Being listed proves nothing (a listing can be global); the
proof is the same matrix as for declared ids.

**Funnel.** `explore.end` reports, per claim class, how many claims were
submitted and proven and where the rest stopped (`scope`, `budget`, `gate`,
`write-mode`, `detail`, or the `validator`'s own verdict), plus the leads noted
without a claim and the model's requests per account. A low recall shows there
where it is lost.

**Leads are what a human should read.** An unproven claim whose validator ran
its test to the end and saw an explicit refusal (401, 403 or 404 to the
attacker, the same answer for a known and an unknown name, no secret in the
served file) is a negative result: it leaves the findings and is listed in
`explore.end` under `refuted`, with the validator's reason. A server error, a
write that answers 2xx and changes nothing, or a probe that found no signal is
not a refusal: it stays a lead. An unproven claim on the route of a proven
finding of the same class (or a read claim next to a proven read: `replay`,
`cross-actor`, `data-exposure`) is a repeat and is only counted
(`superseded`). A lead the model noted is never dropped. None of this touches
what is proven. What a run left on the target and could not take back (a test
object the model created, an account a sign-up probe made) is neither: it is
listed under `residue`, for whoever cleans the staging box.

An exploration replays at most forty claims and keeps at most thirty noted
leads, counted apart: a note never takes the place of a claim a validator could
replay. Every turn the model is shown the claims it already submitted, one line
each with its verdict, because the history of older turns is shortened and then
dropped, and a model that no longer sees a claim submits it again.

A claim already proven is not replayed when only its sample values change (the
baseline value of a probe, the known name an enumeration compares with, the
body a create is sent with), when its body template only restates its field, or
when the same claim is already proven without credentials: it costs no request
and does not count towards the forty. Any other difference in the detail (route,
parameter, account, a field this rule does not know) makes it another claim.

A file read or an outbound request claimed through a parameter already proven to
run a command or code restates that flaw by one of its consequences: it is not
replayed and does not count either. The match is on the origin (scheme, host and port), the method, the
route, the parameter (a nested JSON field by its dotted path) and the part of the
request it travels in. A claim that differs in any of them, or whose request does
not set the proven parameter, is replayed; so is every claim after a proof whose
injected place has no name (a path segment, a GraphQL argument).

The injection validator stops probing a parameter the target no longer answers:
when its first request times out, or after two timeouts in a row. A probe left
unanswered stays queued on the target, and a server that handles one request at
a time (a parameter passed to a command that waits on the network) was held for
as long as the forty probes took. The claim stays unproven, "not tested to the
end".

A claim whose validator writes (mass-assignment, reuse, stored XSS, an injection
or SSRF in a body) is gated as a write with its real method: only in `full`
exploration, with `allowActiveTesting`, and the gate asks every time.

Options for the classes above, under `options.explore`:

- `ssrfCallbackHost`: an address the **target** can reach back (default
  `127.0.0.1`, which only works when the target runs on the same host).
  `ssrfCallbackPort` fixes the callback port (default: an ephemeral one, which
  fits single-URL SSRF only).
- `ssrfCollectorUrl`: for a target that cannot reach this machine. Run
  `crenel collector --port 9013` where the target can reach it, set
  `ssrfCallbackHost` and `ssrfCallbackPort` to that address as the target sees
  it, and `ssrfCollectorUrl` to the collector's base URL as Crenel reaches it
  (Crenel appends the hits path itself; the host must be in
  `scope.allowedHosts`). The collector speaks plain HTTP: over a path that is
  not private, put it behind a TLS reverse proxy and give an `https` URL. Both sides share `CRENEL_COLLECTOR_KEY` (16 characters
  or more); without the key the collector refuses to start and Crenel sends nothing.
- `targetWaitMs`: how long a target that stopped answering is waited for
  (default 180 s). After a request with no answer or a proof that did not
  conclude, the exploration reads the staging URL once; if that fails too it
  waits, then tells the model which request hung the target, or stops.
- `scope.authHeader`: the header the target reads a token from when it is not `Authorization` (`X-Auth-Token`); every bearer token Crenel sends under the scope then goes in that header, and a redirect to another host or port, or down to http, drops it like any credential
- `scope.authScheme`: the word the target expects in front of a token in `Authorization` when it is not `Bearer` (`Token`, `JWT`); every token Crenel sends under the scope then carries it

A proof can start from a foothold. `detail.via` on an injection, SSRF, file-read or stored-XSS claim names a door another flaw opens, and the validator takes it itself before the ordinary proof, which still decides alone: `via.forge` replaces the account's token, for that proof only, by one forged from it that the target accepts while its corrupted copy is refused; `via.write` sends the account's own write (active mode, the declared origin), renews its session, and sends `via.undo` afterwards whatever the verdict. The verdict says how the flaw was reached. No other class takes a foothold: in front of an access-control proof it would count the foothold twice.

An API description the target serves is read as a map: its operations, parameters and body fields are shown to the model whole, instead of the first kilobytes of the document. An HTML page longer than what an answer keeps is shown the same way, by what matters on it (pageview.ts), each part within its own room: where the values the request sent came back, as the server wrote them (raw, escaped for HTML or encoded for a URL); the forms a browser renders, with method, action and named fields; then the text, inline scripts, comments and links no page shown before carried, so the head, the navigation and the menu a site repeats on every page are read once. The view is bounded: what does not fit is counted in it, and is still new on the next page that carries it. The forms and same-origin links of the pages read are also kept as a bounded map in every prompt (60 forms, 150 links, first seen first kept), since older turns are shortened; a link is one place by its path and parameter names, a form by its method, address and field names. No name of a field, a route or a framework is looked for. When the model says it is done with budget to spare, it is told, twice at most, which documented operations it never sent and which claims a validator turned down.
- `domXssPlaywright` and `domXssBrowser`: path to Playwright's entry and to a
  Chromium executable. The environment variables `CRENEL_PLAYWRIGHT` and
  `CRENEL_BROWSER` work too.

**The browser is an optional dependency.** Playwright is imported dynamically.
Without it, `explore.dom-xss` stays a lead ("no browser") and everything else
works. A DOM-XSS claim takes `{url, param}` (payload in the query, or in the
fragment of an SPA hash route) or a `url` containing `__INJECT__`, for sinks in a
hash or path (e.g. `http://app/#/search?q=__INJECT__`).

## From finding to "stays fixed"

`generate/tests.ts` turns each finding into a regression test. Once that test is
in CI, the issue cannot come back without breaking the build. That loop, proof to
regression, is the product.

## The console

`web/` is a static SPA. It renders the same model the engine produces
(findings, severity, state, proof) with a design system in `web/src/styles`.
The agent page mirrors a Claude-Code-style run; in production the console talks
to a backend, in this repo it renders scripted mock data.

## Adding a check

Create `src/checks/<name>.ts` exporting a `Check`, add it to the registry, add a
unit test, and (if it needs the network) route every request through
`safeFetch`. Keep it deterministic; prefer a `proven` finding with a `replay`
string over a guess.
