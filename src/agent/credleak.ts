// Credential exposure oracle. A test account's password is a value only that
// account knows: when a response delivered to ANOTHER actor (a different
// account, or nobody) carries it, in clear or as an unsalted digest, the server
// served one account's credential to someone else. No reading of the response
// is needed, so this is a proof and not a lead.
//
// Pure: the passwords come from the caller (read from the environment by the
// name the config declares); nothing here sends a request or logs a value.

import { createHash } from "node:crypto";

/** Below this length a password can occur in a page by chance: it is never used as an oracle. */
export const MIN_PASSWORD = 8;

/**
 * Whether a declared password can serve as an oracle. A word a page may contain on its own ("password",
 * "12345678") would prove nothing: the value needs the minimum length and two kinds of characters among
 * lower case, upper case, digits and others. The operator chooses the test accounts' passwords; one that
 * fails this is simply never used.
 */
export function usablePassword(password: string): boolean {
  if (password.length < MIN_PASSWORD) return false;
  return [/[a-z]/, /[A-Z]/, /\d/, /[^A-Za-z0-9]/].filter((re) => re.test(password)).length >= 2;
}

export type CredentialForm = "plaintext" | "md5" | "sha1" | "sha256" | "sha512";
const DIGESTS: Exclude<CredentialForm, "plaintext">[] = ["md5", "sha1", "sha256", "sha512"];

/** The forms under which a password is recognised: itself, and its unsalted hex digests. */
export function credentialForms(password: string): { form: CredentialForm; value: string }[] {
  if (!usablePassword(password)) return [];
  return [{ form: "plaintext", value: password }, ...DIGESTS.map((d) => ({ form: d, value: createHash(d).update(password, "utf8").digest("hex") }))];
}

/**
 * The form of `password` present in `body`, or null. A form the request itself
 * carries (`sent`: URL, headers, body, decoded) is an echo and never counts.
 * Digests match case-insensitively; the plaintext must match exactly.
 */
export function credentialLeak(input: { body: string; sent: string; password: string }): CredentialForm | null {
  const lower = input.body.toLowerCase(), sentLower = input.sent.toLowerCase();
  for (const { form, value } of credentialForms(input.password)) {
    if (form === "plaintext") { if (input.body.includes(value) && !input.sent.includes(value)) return form; }
    else if (lower.includes(value) && !sentLower.includes(value)) return form;
  }
  return null;
}
