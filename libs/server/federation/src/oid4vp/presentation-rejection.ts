/**
 * Presentation-validation refusals (issue #234).
 *
 * ## Two audiences, one wire shape
 *
 * #234 asks for "distinct outcomes" for an invalid issuer signature, an expired
 * credential, a disclosure-digest mismatch, a holder-binding failure and an
 * unsupported Credential Format. #236's `issuer-trust-rejection.ts` asks for the
 * exact opposite on the wire:
 *
 * > **#234 must reuse this for MALFORMED presentations too.** [...] if
 * > presentation validation rejects a bad signature with its own distinct error,
 * > the difference between "bad credential" and "good credential, wrong issuer"
 * > becomes observable again and the guarantee is lost at the seam.
 *
 * Both are satisfiable at once, and only by splitting the audiences — the same
 * split `direct-post.ts` already makes for the transport layer. The
 * {@link PresentationRejectionReason} is a precise, machine-readable outcome for
 * the SERVER (logs, metrics, a wallet-integration bug report); every one of them
 * renders to the byte-identical {@link import('../trust/issuer-trust-rejection')}
 * refusal on the wire.
 *
 * So: a caller may branch on `reason` for logging. A caller may NOT put `reason`,
 * `detail`, or this error's `message` on a response. Use
 * {@link PresentationValidationRejection.toClientError}.
 *
 * ## Why the reasons are enumerated at all
 *
 * A single opaque failure would make this layer undebuggable: an operator
 * integrating a wallet needs to know whether the credential was expired or the
 * `sd_hash` did not match, and "Verifiable Presentation rejected" tells them
 * nothing. The enumeration is also what makes the rejection paths TESTABLE — a
 * test asserting "it threw" cannot tell a digest check that fired for the right
 * reason from one that fired because the signature check was skipped.
 */

import type { InvalidCredentialsError } from '@qauth-labs/shared-errors';

import { issuerTrustRejection } from '../trust/issuer-trust-rejection';

/**
 * Why one Verifiable Presentation was refused (#234).
 *
 * Every member is SERVER-SIDE ONLY. The mapping to the wire is total and
 * constant: all of them become the one refusal in
 * `trust/issuer-trust-rejection.ts`.
 *
 * - `unsupported-credential-format` — the Credential Format is unknown to QAuth
 *   or forbidden by the active `VerifierProfile`. Covers `mso_mdoc` until its
 *   adapter ships.
 * - `malformed-presentation` — structurally unusable: not the SD-JWT compact
 *   serialization, an undecodable JOSE segment, a missing `vct`/`iss`, an
 *   unsupported `_sd_alg`, or a credential type the DCQL query never asked for.
 * - `issuer-key-unresolvable` — no verification key could be obtained for the
 *   `iss` the credential claims (unknown issuer, ambiguous key set, a resolver
 *   that failed). Deliberately NOT the same as a bad signature: nothing was
 *   verified, so nothing was disproved either.
 * - `issuer-signature-invalid` — a key WAS resolved and the Issuer-signed JWS
 *   did not verify under it, or the validated identity could not be asserted.
 * - `credential-expired` / `credential-not-yet-valid` — the credential's own
 *   validity window (`exp` / `nbf`) excludes now.
 * - `disclosure-digest-mismatch` — a Disclosure did not hash to a digest present
 *   in the SD-JWT, a digest was claimed twice, or a Disclosure was altered.
 * - `forbidden-selective-disclosure` — a claim that may not be selectively
 *   disclosable arrived through a Disclosure instead of as a plain claim of the
 *   Issuer-signed JWT. SD-JWT VC §3.2.2.2 forbids six (`iss`, `nbf`, `exp`,
 *   `cnf`, `vct`, `status`) and this verifier adds `vct#integrity` and
 *   `key_storage`; the set and the reasons for the additions live on
 *   `NON_SELECTIVELY_DISCLOSABLE_CLAIMS` in `sd-jwt-vc.ts`. Distinct from
 *   `disclosure-digest-mismatch` on purpose: every digest checked out, so this
 *   is not a holder tampering with a credential — it is an ISSUER that minted a
 *   non-compliant one, and an operator needs to be told which of the two it is.
 *   Refusing matters because those claims are the ones the verifier ENFORCES:
 *   an `exp` the validity window never saw, or a `status` the revocation check
 *   never reads, would still surface in the claims and read as enforced.
 * - `key-storage-assurance-unestablished` — the active `VerifierProfile`
 *   requires the holder's key to be shown to live in a certified secure
 *   cryptographic device (HAIP §9.2 / §4.5.1, #308) and that could not be
 *   established, or a key attestation conveyed into the presentation did not
 *   validate. ONE reason here for the nine the gate distinguishes internally:
 *   the precise failure mode is
 *   `attestation/key-storage-assurance-rejection.ts`'s vocabulary and travels on
 *   this rejection's `cause`, because those nine describe the holder's DEVICE —
 *   whether their key is in certified hardware, at what grade, and whether their
 *   wallet vendor's chain is anchored here — and a caller able to tell them apart
 *   learns facts about a stranger's hardware from a login attempt.
 * - `credential-status-unestablished` — the active `VerifierProfile` requires a
 *   credential status mechanism (`requireCredentialStatus`, HAIP §6.1) and this
 *   deployment wired no `CredentialStatusChecker`, so no bit can be read for any
 *   credential. A misconfiguration rather than a bad credential, and refused for
 *   the same fail-closed reason every other status outcome is: a mandate no code
 *   can satisfy must not resolve to "accepted".
 *
 *   It is the ONLY status refusal raised here, and deliberately so. Every other
 *   one — revoked, suspended, unknown bit, malformed `status` claim, URI outside
 *   the SSRF allowlist, dead endpoint, unverifiable Status List Token, open
 *   circuit — is raised by the checker itself as the `InvalidCredentialsError`
 *   from `status/credential-status-rejection.ts`, and PROPAGATES UNWRAPPED. Not
 *   wrapping it is the point: that error's message already IS
 *   `ISSUER_TRUST_REJECTION_MESSAGE`, so the wire stays uniform with no help
 *   from here, while its precise reason is deliberately discarded before it can
 *   reach an error and travels only on the checker's `onAudit` event. Wrapping
 *   would mean inventing a `detail` string, and the only honest content for one
 *   is data the wallet chose — the status list URI and index. Those belong in
 *   the audit sink, not in a field callers put in logs beside a request id.
 * - `holder-binding-invalid` — the Key Binding JWT is absent, unverifiable
 *   against the credential's `cnf` key, or carries the wrong `aud`, `nonce`,
 *   `sd_hash` or `iat`. One reason rather than four on purpose: they are all the
 *   same finding — this Presentation was not bound to this request by this
 *   holder — and splitting them would tempt a caller into reporting WHICH of our
 *   request parameters a probe got wrong.
 */
export type PresentationRejectionReason =
  | 'unsupported-credential-format'
  | 'malformed-presentation'
  | 'issuer-key-unresolvable'
  | 'issuer-signature-invalid'
  | 'credential-expired'
  | 'credential-not-yet-valid'
  | 'disclosure-digest-mismatch'
  | 'forbidden-selective-disclosure'
  | 'key-storage-assurance-unestablished'
  | 'credential-status-unestablished'
  | 'holder-binding-invalid';

/**
 * A refused Verifiable Presentation.
 *
 * Carries the precise outcome for the server and renders the single
 * non-enumerating error for the client. Never construct the client error
 * independently — going through {@link toClientError} is what keeps the two
 * bound together as the code evolves.
 */
export class PresentationValidationRejection extends Error {
  /** The distinct, SERVER-SIDE outcome. Never put this on the wire. */
  readonly reason: PresentationRejectionReason;

  /** Free-text server-side detail for logs. Never put this on the wire. */
  readonly detail: string;

  constructor(
    reason: PresentationRejectionReason,
    detail: string,
    options?: { cause?: unknown }
  ) {
    super(`Verifiable Presentation rejected (${reason}): ${detail}`, options);
    this.name = 'PresentationValidationRejection';
    this.reason = reason;
    this.detail = detail;
    Object.setPrototypeOf(this, PresentationValidationRejection.prototype);
    if (Error.captureStackTrace) {
      Error.captureStackTrace(this, PresentationValidationRejection);
    }
  }

  /**
   * The client-facing error: the SAME `InvalidCredentialsError` an untrusted
   * issuer produces (#236), with the same message, for every reason.
   *
   * That identity is the security property. A probing caller cannot tell an
   * expired credential from a forged one, nor either from a perfectly valid
   * credential whose issuer this realm does not trust.
   */
  toClientError(): InvalidCredentialsError {
    return issuerTrustRejection();
  }
}

/**
 * Build a rejection.
 *
 * A helper rather than bare `new` at ~30 call sites, so the reason and the
 * detail always travel together and no site is tempted to throw a plain `Error`
 * (which would escape a route's `catch` as a 500 — an oracle, since only some
 * inputs would produce it).
 *
 * @param reason - the server-side outcome.
 * @param detail - what actually went wrong, for the server log.
 * @param cause - the underlying error, when there was one.
 */
export function rejectPresentation(
  reason: PresentationRejectionReason,
  detail: string,
  cause?: unknown
): PresentationValidationRejection {
  return new PresentationValidationRejection(
    reason,
    detail,
    cause === undefined ? undefined : { cause }
  );
}

/**
 * Narrow an unknown thrown value to a {@link PresentationValidationRejection}.
 *
 * `instanceof` is sufficient here — unlike `ValidatedIssuer.isValidated`, this
 * type carries no authority, so there is nothing to forge. A caller uses it to
 * decide whether it already has a non-enumerating refusal or is holding an
 * unexpected fault that must NOT be converted into one silently.
 */
export function isPresentationValidationRejection(
  value: unknown
): value is PresentationValidationRejection {
  return value instanceof PresentationValidationRejection;
}
