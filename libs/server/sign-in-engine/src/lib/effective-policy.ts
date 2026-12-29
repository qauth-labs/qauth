import type { MfaMode, RealmSignInPolicy, SignInPolicy } from './ports';

/** How strict each MFA mode is: `required_for_admins` asks some accounts, `required` every one. */
const MFA_STRICTNESS: Readonly<Record<MfaMode, number>> = Object.freeze({
  off: 0,
  optional: 1,
  required_for_admins: 2,
  required: 3,
});

/**
 * The policy a round runs under: the stricter of the realm's and the
 * client's, member by member (ADR-020 §2 B, ADR-017 Decision 4, #1511).
 *
 * - `methods`: what both allow. A client that lists a method its realm has
 *   turned off since does not bring it back, so the list may be empty: then
 *   no method signs anyone in to that client.
 * - `mfa`: the stricter mode.
 * - `passkeyFirst`: on when either has it on.
 * - `stepUp.freshSignInSeconds`: the shorter window.
 *
 * So a client can only ever tighten, whatever its row holds: a value looser
 * than the realm's, refused when it is set, changes nothing here either.
 */
export function effectiveSignInPolicy({
  realm,
  client,
}: SignInPolicy): RealmSignInPolicy {
  const { methods, mfa, passkeyFirst, stepUp } = client;
  return Object.freeze({
    methods:
      methods === null
        ? realm.methods
        : realm.methods.filter((method) => methods.includes(method)),
    mfa:
      mfa !== null && MFA_STRICTNESS[mfa] > MFA_STRICTNESS[realm.mfa]
        ? mfa
        : realm.mfa,
    passkeyFirst: realm.passkeyFirst || passkeyFirst === true,
    stepUp: Object.freeze({
      freshSignInSeconds: Math.min(
        realm.stepUp.freshSignInSeconds,
        stepUp.freshSignInSeconds ?? realm.stepUp.freshSignInSeconds
      ),
    }),
  });
}
