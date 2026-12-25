// Sign-up privilege oracle for the exploration layer (explore.signup-privilege).
//
// A sign-up that takes a field it should not (a role, an admin flag, a plan) creates an account that holds a
// privilege from its first request. No account rewrites its own object, so the proof of explore.priv-escalation
// (denied, then allowed after the account's own write) has nothing to stand on: the account that reaches the gate
// was never refused. The proof here is a difference between two accounts created the same way, one after the
// other: one signed up as the form is, one with the field added. Proven iff
//   - the gate refuses a caller with no session (it is a boundary),
//   - it refuses a declared, ordinary account (a session is not enough to pass it),
//   - the account signed up WITHOUT the field is signed in (its login is answered another way than a wrong
//     password for it is) and the gate refuses it, before and after the other account is created,
//   - the account signed up WITH the field logs in the way the first did, and the gate answers it.
// The only thing that differs between the two is the field. No target string: the proof is who is let in.
// Mechanism only. Pure, so it is tested without a network.

import { gateDenied, gateShape, type Observed } from "./privesc.js";

const ok2xx = (s: number) => s >= 200 && s < 300;
const how = (o: Observed) => (o.status >= 300 && o.status < 400 && o.location ? `HTTP ${o.status} to ${o.location.slice(0, 80)}` : `HTTP ${o.status}`);

/** How a login answered: whether it opened a session, and its shape (status and where it redirects). */
export interface LoginSeen { session: boolean; shape: string }

export interface SignupGates {
  /** The gate's URL: needed to tell a redirect away (a denial) from a redirect to the gate itself. */
  gateUrl?: string;
  anon: Observed;
  /** The gate read by a declared account that holds no privilege. */
  member: Observed;
}

/** Why the gate is not a boundary an ordinary account is behind, or null when it is. Known before any account is created. */
export function signupControls(i: SignupGates): { verdict: "lead"; reason: string } | null {
  const denied = (o: Observed) => gateDenied(o, i.gateUrl);
  if (!denied(i.anon)) return { verdict: "lead", reason: `the gate does not refuse a caller with no session (${how(i.anon)}): it is not a privilege boundary` };
  if (!denied(i.member)) return { verdict: "lead", reason: `the gate does not refuse the declared account (${how(i.member)}): an ordinary account already passes it, or that account is not an ordinary one` };
  return null;
}

export function signupPrivOracle(i: SignupGates & {
  /** The login of the account signed up without the field, and a wrong password for the same name. */
  plainLogin: LoginSeen; wrongLogin: { shape: string };
  /** The gate read by that account, before the other account is created and after it was read. */
  plain1: Observed; plain2: Observed;
  /** The login of the account signed up with the field, and the gate read by it. */
  raisedLogin: LoginSeen; raised: Observed;
}): { verdict: "escalated" | "lead" | "denied"; reason: string; /** The test ran and the boundary held. */ held?: true } {
  const broken = signupControls(i);
  if (broken) return broken;
  const denied = (o: Observed) => gateDenied(o, i.gateUrl);
  // The control account must be signed in: refused as a visitor, its denial would say nothing of an account.
  if (!i.plainLogin.session) return { verdict: "lead", reason: "the account signed up without the field did not get a session from the declared login: the sign-up did not create it, or detail.login is not what it logs in with" };
  if (i.plainLogin.shape === i.wrongLogin.shape) return { verdict: "lead", reason: `the login answers the new account's own password as it answers a wrong one (${i.plainLogin.shape.trim()}): the account is not shown to be signed in, so it is no control` };
  if (ok2xx(i.plain1.status) || ok2xx(i.plain2.status)) return { verdict: "denied", reason: `an account signed up without the field reaches the gate (HTTP ${i.plain1.status}/${i.plain2.status}): the field is not what opens it` };
  if (!denied(i.plain1) || !denied(i.plain2) || gateShape(i.plain1, i.gateUrl) !== gateShape(i.plain2, i.gateUrl)) return { verdict: "lead", reason: `the gate's answer to the account signed up without the field is not a stable denial (${how(i.plain1)} then ${how(i.plain2)}): review by hand` };
  if (!i.raisedLogin.session || i.raisedLogin.shape !== i.plainLogin.shape) return { verdict: "lead", reason: `the account signed up with the field does not log in as the other did (${i.raisedLogin.shape.trim()} against ${i.plainLogin.shape.trim()}): the sign-up may have refused the field, the two are not compared` };
  if (ok2xx(i.raised.status)) return { verdict: "escalated", reason: `the gate refuses a caller with no session (${how(i.anon)}), the declared account (${how(i.member)}) and an account signed up as the form is (${how(i.plain1)}, before and after), and answers the account signed up with the field (HTTP ${i.raised.status}): the sign-up gave it an access the others do not have` };
  return { verdict: "denied", held: denied(i.raised) || undefined, reason: `the gate still refuses the account signed up with the field (${how(i.raised)})` };
}
