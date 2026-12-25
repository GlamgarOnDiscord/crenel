import { test } from "node:test";
import assert from "node:assert/strict";
import { createHmac, generateKeyPairSync, createPublicKey } from "node:crypto";
import { forgeNoneToken, forgeNoneVariants, forgeHs256, jwkToPems, jwtForgeOracle, jwtNoneOracle, jwtUnverifiedOracle, jwtClaimOracle, jwtCookie, withCookie, withClaims, corruptSig, headerOf, payloadOf, isRsaAlg, isHmacAlg, WEAK_SECRETS } from "./jwt.js";

const b64 = (o: unknown) => Buffer.from(JSON.stringify(o)).toString("base64url");
const mkToken = (alg: string, payload: object, sig = "sig") => `${b64({ alg, typ: "JWT" })}.${b64(payload)}.${sig}`;

test("forgeNoneToken / variants: payload kept, override applied, alg set", () => {
  const t = mkToken("RS256", { sub: "a", role: "user" });
  const none = forgeNoneToken(t, { role: "admin" })!;
  assert.equal(headerOf(none)!.alg, "none");
  assert.equal(payloadOf(none)!.role, "admin");
  assert.equal(payloadOf(none)!.sub, "a");
  assert.ok(none.endsWith("."));
  assert.deepEqual(forgeNoneVariants(t).map((x) => headerOf(x)!.alg), ["none", "None", "NONE", "nOnE"]);
});

test("forgeHs256 signs with the given secret (verifiable)", () => {
  const t = mkToken("RS256", { sub: "a" });
  const forged = forgeHs256(t, "s3cr3t", { role: "admin" })!;
  const [h, p, s] = forged.split(".");
  assert.equal(createHmac("sha256", "s3cr3t").update(`${h}.${p}`).digest("base64url"), s);
  assert.equal(headerOf(forged)!.alg, "HS256");
  assert.equal(payloadOf(forged)!.role, "admin");
});

test("jwkToPems turns an RSA JWK into usable PEM strings", () => {
  const { publicKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const jwk = publicKey.export({ format: "jwk" });
  const pems = jwkToPems(jwk as Record<string, unknown>);
  assert.ok(pems.some((p) => p.includes("BEGIN PUBLIC KEY")) || pems.some((p) => p.includes("BEGIN RSA PUBLIC KEY")));
  // a PEM from the JWK must match the key's own export
  const spki = createPublicKey({ key: jwk as never, format: "jwk" }).export({ type: "spki", format: "pem" }).toString();
  assert.ok(pems.includes(spki) || pems.includes(spki.trimEnd()));
});

test("alg helpers", () => {
  assert.ok(isRsaAlg("RS256") && isRsaAlg("PS384") && !isRsaAlg("HS256"));
  assert.ok(isHmacAlg("HS256") && !isHmacAlg("RS256"));
  assert.ok(WEAK_SECRETS.includes("secret"));
});

test("corruptSig flips the signature", () => {
  const t = "a.b.cccca";
  assert.notEqual(corruptSig(t), t);
  assert.equal(corruptSig("a.b.").length >= 4, true);
});

test("corruptSig always changes the bytes of the signature, whatever its last character", () => {
  // The last character of a 32-byte signature carries two padding bits: a change there can decode to the same bytes.
  for (let i = 0; i < 64; i++) {
    const sig = createHmac("sha256", `k${i}`).update("x").digest("base64url");
    const out = corruptSig(`a.b.${sig}`).split(".")[2]!;
    assert.ok(!Buffer.from(out, "base64url").equals(Buffer.from(sig, "base64url")), sig);
    assert.equal(out.length, sig.length);
  }
});

test("withClaims: the payload changes, header and signature stay", () => {
  const t = forgeHs256(mkToken("HS256", { sub: "a", role: "user" }), "k")!;
  const c = withClaims(t, { role: "admin" })!;
  assert.deepEqual(payloadOf(c), { sub: "a", role: "admin" });
  assert.equal(c.split(".")[0], t.split(".")[0]);
  assert.equal(c.split(".")[2], t.split(".")[2]);
  assert.equal(withClaims("not-a-token", { a: 1 }), null);
  assert.equal(withClaims("a.b.", { a: 1 }), null);
});

test("jwtUnverifiedOracle: a wrong signature accepted, with both controls refused, is proven", () => {
  const ok = { status: 200, body: '{"me":"a"}' }, no = { status: 401, body: "" }, forbidden = { status: 403, body: "" };
  assert.equal(jwtUnverifiedOracle({ anon: no, opaque: no, valid: ok, wrongSig: ok, changed: ok }).verdict, "proven");
  // The server verifies: the wrong signature is refused.
  assert.equal(jwtUnverifiedOracle({ anon: no, opaque: no, valid: ok, wrongSig: no, changed: no }).verdict, "denied");
  // Not gated, or any bearer taken: nothing is shown about the signature.
  assert.equal(jwtUnverifiedOracle({ anon: ok, opaque: no, valid: ok, wrongSig: ok, changed: ok }).verdict, "lead");
  assert.equal(jwtUnverifiedOracle({ anon: no, opaque: ok, valid: ok, wrongSig: ok, changed: ok }).verdict, "lead");
  assert.equal(jwtUnverifiedOracle({ anon: { status: 500, body: "" }, opaque: no, valid: ok, wrongSig: ok, changed: ok }).verdict, "lead");
  assert.equal(jwtUnverifiedOracle({ anon: no, opaque: { status: 429, body: "" }, valid: ok, wrongSig: ok, changed: ok }).verdict, "lead");
  // Accepted with the same payload only (a session looked up by an id in the token): not enough.
  assert.equal(jwtUnverifiedOracle({ anon: no, opaque: no, valid: ok, wrongSig: ok, changed: no }).verdict, "lead");
  // A gate the real token is refused at, opened by a changed claim under the old signature.
  const gate = jwtUnverifiedOracle({ anon: no, opaque: no, valid: forbidden, wrongSig: forbidden, changed: ok });
  assert.equal(gate.verdict, "proven");
  assert.match(gate.reason, /claim alone decides/);
  assert.equal(jwtUnverifiedOracle({ anon: no, opaque: no, valid: forbidden, wrongSig: forbidden, changed: forbidden }).verdict, "denied");
  assert.equal(jwtUnverifiedOracle({ anon: ok, opaque: no, valid: forbidden, wrongSig: forbidden, changed: ok }).verdict, "lead");
  assert.equal(jwtUnverifiedOracle({ anon: no, opaque: no, valid: forbidden, wrongSig: ok, changed: ok }).verdict, "lead");
  // The account's own token answered by an error: nothing to compare.
  assert.equal(jwtUnverifiedOracle({ anon: no, opaque: no, valid: { status: 500, body: "" }, wrongSig: ok, changed: ok }).verdict, "denied");
});

const ok = { status: 200, body: '{"ok":1}' };
const denied = { status: 401, body: "no" };
test("jwtCookie / withCookie: the one cookie that is a signed token is found, rewritten or taken out, the others kept", () => {
  const t = mkToken("HS256", { sub: "ana", role: "user" });
  assert.deepEqual(jwtCookie(`sid=9f8a7c6b; jwt=${t}; theme=dark`), { index: 1, name: "jwt", value: t });
  assert.equal(jwtCookie("sid=9f8a7c6b; v=1.2.3; x=a.b.c"), null, "three parts that are not a header and a payload are not a token");
  // A payload that is a number, a string or a list is no token: the real one, further on, is the one found.
  for (const p of [7, "x", [1, 2], null]) assert.deepEqual(jwtCookie(`trk=${b64({ alg: "HS256" })}.${b64(p)}.sig; jwt=${t}`), { index: 1, name: "jwt", value: t }, JSON.stringify(p));
  assert.equal(jwtCookie(""), null);
  assert.equal(withCookie(`sid=9f8a7c6b; jwt=${t}; theme=dark`, 1, "x.y.z"), "sid=9f8a7c6b; jwt=x.y.z; theme=dark");
  assert.equal(withCookie(`sid=9f8a7c6b; jwt=${t}; theme=dark`, 1), "sid=9f8a7c6b; theme=dark");
  assert.equal(withCookie(`jwt=${t}`, 0), "");
});

test("jwtClaimOracle: a claim followed under a wrong signature is proven by the page it opens, with its controls", () => {
  const p = (body: string, status = 200) => ({ status, body });
  const member = p("<p>Member area of ana</p>"), admin = p("<h1>Administration</h1><ul><li>bob</li></ul>"), visitor = p("<p>Please sign in</p>");
  const values = ["user", "admin", "crenel-nobody-1a2b3c4d"];
  const base = { valid: member, validAgain: member, anon: visitor, opaque: visitor, wrongSig: member, elevated: admin, elevatedAgain: admin, nobody: member, values };
  assert.equal(jwtClaimOracle(base).verdict, "proven");
  // The value that cannot exist may also be answered as a visitor is: still a page already seen.
  assert.equal(jwtClaimOracle({ ...base, nobody: visitor }).verdict, "proven");
  // A page that moves between two reads, a signature that is checked, a claim nobody follows, a token that opens nothing.
  assert.equal(jwtClaimOracle({ ...base, validAgain: p("<p>Member area of ana</p><!-- 2 -->") }).verdict, "lead");
  assert.equal(jwtClaimOracle({ ...base, wrongSig: visitor, elevated: visitor, nobody: visitor }).verdict, "denied");
  assert.equal(jwtClaimOracle({ ...base, elevated: member, elevatedAgain: member }).verdict, "denied");
  assert.equal(jwtClaimOracle({ ...base, elevated: visitor, elevatedAgain: visitor }).verdict, "denied");
  // An error the server gives once, or every time, is a page of its own and proves nothing.
  assert.equal(jwtClaimOracle({ ...base, elevated: p("pool empty", 500) }).verdict, "lead");
  assert.equal(jwtClaimOracle({ ...base, elevatedAgain: p("<h1>Administration</h1><ul><li>bob</li><li>eve</li></ul>") }).verdict, "lead");
  assert.equal(jwtClaimOracle({ ...base, elevated: p("pool empty", 500), elevatedAgain: p("pool empty", 500) }).verdict, "lead");
  // A page that prints the claim, whatever the case: the same page once the values are out.
  const printed = (role: string) => p(`<p>ana, role ${role}</p>`);
  assert.equal(jwtClaimOracle({ ...base, valid: printed("USER"), validAgain: printed("USER"), wrongSig: printed("USER"), elevated: printed("Admin"), elevatedAgain: printed("Admin"), nobody: printed("CRENEL-NOBODY-1A2B3C4D") }).verdict, "denied");
  // Any change of the claim gives the page, or the value that cannot exist gets a page of its own: not this value's doing.
  assert.equal(jwtClaimOracle({ ...base, nobody: admin }).verdict, "lead");
  assert.equal(jwtClaimOracle({ ...base, nobody: p("<p>Unknown role</p>") }).verdict, "lead");
  // A value with characters a pattern would read is taken out as it is written, and as an address writes it.
  assert.equal(jwtClaimOracle({ ...base, values: ["a.b(c", "x+y"], valid: p("m a.b(c"), validAgain: p("m a.b(c"), wrongSig: p("m a.b(c"), elevated: p("m x+y"), elevatedAgain: p("m x+y"), nobody: p("m ") }).verdict, "denied");
  assert.equal(jwtClaimOracle({ ...base, values: ["read", "read:all write/all", "crenel-nobody-1a2b3c4d"], valid: p("s read"), validAgain: p("s read"), wrongSig: p("s read"), elevated: p("s read%3Aall%20write%2Fall"), elevatedAgain: p("s read%3Aall%20write%2Fall"), nobody: p("s crenel-nobody-1a2b3c4d") }).verdict, "denied");
  // A value a page escapes (markup, a quote, a letter outside ASCII) is printed in ways nobody can list: its reflection
  // would read as a page of its own, so nothing is concluded, whether it is the value asked for or the one replaced.
  const escaped = { ...base, valid: printed("user"), validAgain: printed("user"), wrongSig: printed("user"), elevated: printed("&lt;admin&gt;"), elevatedAgain: printed("&lt;admin&gt;"), nobody: printed("crenel-nobody-1a2b3c4d") };
  assert.equal(jwtClaimOracle({ ...escaped, values: ["user", "<admin>", "crenel-nobody-1a2b3c4d"] }).verdict, "lead");
  for (const v of ["O'Brien", 'a"b', "a&b", "José", "a\\b"]) assert.equal(jwtClaimOracle({ ...base, values: [v, "admin", "crenel-nobody-1a2b3c4d"] }).verdict, "lead", v);
});

test("jwtNoneOracle: proven only when anon denied AND a corrupt-signature control is denied", () => {
  const ok = { status: 200, body: '{"role":"admin"}' }, denied = { status: 401, body: "" };
  // forged accepted, anon denied, corrupt-sig control denied -> proven
  assert.equal(jwtNoneOracle({ forged: ok, anon: denied, control: denied }).verdict, "proven");
  // server also accepts a corrupt signature (same body) -> not specific to alg:none
  assert.equal(jwtNoneOracle({ forged: ok, anon: denied, control: { status: 200, body: '{"role":"admin"}' } }).verdict, "lead");
  // anon not denied -> lead
  assert.equal(jwtNoneOracle({ forged: ok, anon: { status: 200, body: "x" }, control: denied }).verdict, "lead");
  // forged rejected -> denied
  assert.equal(jwtNoneOracle({ forged: denied, anon: denied, control: denied }).verdict, "denied");
});

test("jwtForgeOracle: forged accepted + corrupted rejected -> proven", () => {
  assert.equal(jwtForgeOracle({ forged: ok, control: denied }).verdict, "proven");
});
test("jwtForgeOracle: corrupted also accepted -> lead (signature ignored)", () => {
  assert.equal(jwtForgeOracle({ forged: ok, control: { status: 200, body: '{"ok":1}' } }).verdict, "lead");
});
test("jwtForgeOracle: forged rejected -> denied", () => {
  assert.equal(jwtForgeOracle({ forged: denied, control: denied }).verdict, "denied");
});
