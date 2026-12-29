/**
 * The post-quantum half of a hybrid token (#741, #1249, ADR-005, ADR-022).
 *
 * A hybrid token is an ordinary compact JWS, Ed25519 or, since #1245, P-384,
 * whose signed protected header carries `pqc_ver`, `pqc_alg` and `pqc_kid`,
 * and, under the carrier's `v1-rc.1` (ADR-022, the 2026-12-05 amendment),
 * `pqc_hbs_alg` and `pqc_hbs_kid`. Its ML-DSA signature, and its SLH-DSA
 * signature when the header names one, cover the same signing input but
 * travel apart from the token: QAuth hands them out over introspection and
 * its reference endpoint (`pqc-signature-reference.ts`), as `pqc_signature`
 * and `pqc_hbs_signature`, and a client may pass the ML-DSA one on in the
 * request's `PQC-Signature` field (`pqc-signature-field.ts`); no request
 * field carries the hash-based one. These are the rules of the parallel
 * hybrid carrier, `urn:qauth:jws:parallel-hybrid:v1-rc.0` and `v1-rc.1`
 * (draft-ayan-jose-parallel-hybrid-jws-00), in the order the shared vectors
 * `pqc/parallel-hybrid-jws` state them; the classical check, step 1, is the
 * guard's ordinary token check and runs first:
 *
 * 2. a header with none of the five members asserts nothing post-quantum:
 *    it is refused when the guard requires a post-quantum signature, and
 *    accepted on its classical signature otherwise. A detached signature that
 *    comes with it is ignored, since nothing the issuer signed vouches for it;
 * 3. `pqc_ver` is `v1-rc.0` or `v1-rc.1`, and a `v1-rc.0` header carries no
 *    `pqc_hbs_*` member;
 * 4. `pqc_alg` is `ML-DSA-65` or `ML-DSA-87` (#1198);
 * 5. the ML-DSA signature is there;
 * 6. the algorithm the transport reports with it, if any, is `pqc_alg`;
 * 7. exactly one ML-DSA key of the AS JWKS matches: of the signed `pqc_alg`,
 *    by the signed `pqc_kid`, or the set's only one of that `alg` without it;
 * 8. the ML-DSA signature verifies over the token's signing input, under the
 *    parameter set `pqc_alg` names;
 * 9. a header with neither `pqc_hbs_alg` nor `pqc_hbs_kid` is refused when
 *    the guard requires the hash-based signature, and accepted otherwise; a
 *    hash-based signature that comes with it is ignored;
 * 10. `pqc_hbs_alg` is `SLH-DSA-SHA2-128f` and `pqc_hbs_kid` is a string;
 * 11. the SLH-DSA signature is there;
 * 12. it is unpadded base64url of exactly 17088 bytes;
 * 13. the algorithm the transport reports with it, if any, is `pqc_hbs_alg`;
 * 14. exactly one SLH-DSA key of the AS JWKS has the `kid` `pqc_hbs_kid` and
 *     the `alg` `pqc_hbs_alg`, and its `pub` is a 32-byte public key;
 * 15. the SLH-DSA signature verifies over the same signing input.
 *
 * A header that asserts a signature binds as a whole, whatever the guard's
 * mode: a token whose signature is missing or does not verify is refused, not
 * read as classical. Only the policy decides what happens to a token that
 * asserts none (steps 2 and 9).
 */

import { base64url, errors as joseErrors } from 'jose';

import type { PqcMode, ResourceGuardLogger } from '../types.js';
import { InvalidTokenError, ResourceGuardConfigError } from './errors.js';
import { DeniedKidError, type JwksCache } from './jwks-cache.js';
import { isJwksUnavailable } from './jwt-validator.js';
import {
  isMlDsaAlgorithm,
  ML_DSA_PARAMETER_SETS,
  type MlDsaAlgorithm,
  verifyMlDsa,
} from './ml-dsa.js';
import { PQC_SIGNATURE_FIELD_REFUSAL } from './pqc-signature-field.js';
import { signingInputDigest } from './pqc-signature-reference.js';
import {
  isSlhDsaAlgorithm,
  namesSlhDsaAlgorithm,
  SLH_DSA_PARAMETER_SETS,
  verifySlhDsa,
} from './slh-dsa.js';

/** The carrier without the hash-based signature, which the guard keeps accepting (ADR-022). */
const PQC_PARALLEL_HYBRID_ID_V1_RC_0 = 'urn:qauth:jws:parallel-hybrid:v1-rc.0';

/** The carrier with the hash-based signature (ADR-022, the 2026-12-05 amendment). */
const PQC_PARALLEL_HYBRID_ID_V1_RC_1 = 'urn:qauth:jws:parallel-hybrid:v1-rc.1';

/** The members of the hash-based signature; either one asserts it. */
const HBS_HEADER_MEMBERS = ['pqc_hbs_alg', 'pqc_hbs_kid'] as const;

/** The protected-header members of the carrier; any one of them asserts a post-quantum signature. */
const PQC_HEADER_MEMBERS = [
  'pqc_ver',
  'pqc_alg',
  'pqc_kid',
  ...HBS_HEADER_MEMBERS,
] as const;

const PQC_MODES: readonly string[] = ['off', 'accept', 'required'];

/**
 * Why a token is refused by the post-quantum check: the `reason` of its
 * `InvalidTokenError`. Short and non-sensitive, as every reason is.
 */
export const PQC_REFUSAL = {
  /** Step 2: the token asserts no post-quantum signature, and the guard requires one. */
  required:
    'token carries no post-quantum signature, which this resource requires',
  /** Step 3. */
  version: 'unsupported post-quantum carrier version',
  /** Step 4. */
  algorithm: 'unsupported post-quantum algorithm',
  /** Step 5: no ML-DSA signature reached the guard. */
  signatureMissing: 'post-quantum signature unavailable',
  /** Step 5: the request's `PQC-Signature` field does not parse; no other source is tried. */
  field: PQC_SIGNATURE_FIELD_REFUSAL,
  /** Step 6. */
  transportAlgorithm:
    'post-quantum algorithm reported with the signature does not match the token',
  /** Step 7. */
  key: 'no matching post-quantum key',
  /** Step 8. */
  signature: 'post-quantum signature verification failed',
  /** Step 9: the token asserts no hash-based signature, and the guard requires one. */
  hbsRequired:
    'token carries no hash-based signature, which this resource requires',
  /** Step 10. */
  hbsAlgorithm: 'unsupported hash-based algorithm',
  /** Step 11: no SLH-DSA signature reached the guard. */
  hbsSignatureMissing: 'hash-based signature unavailable',
  /** Step 13. */
  hbsTransportAlgorithm:
    'hash-based algorithm reported with the signature does not match the token',
  /** Step 14. */
  hbsKey: 'no matching hash-based key',
  /** Steps 12 and 15. */
  hbsSignature: 'hash-based signature verification failed',
} as const;

/** What a token's verified header asserts: the algorithms and the keys its detached signatures need. */
export interface PqcAssertion {
  /** The signed `pqc_alg`: the parameter set the ML-DSA signature is checked under. */
  readonly alg: MlDsaAlgorithm;
  /** The signed `pqc_kid`, as the header carries it; checked at step 7. */
  readonly kid: unknown;
  /**
   * The signed `pqc_hbs_alg` and `pqc_hbs_kid`, as the header carries them,
   * when it carries either; checked at step 10. `undefined` for a header that
   * asserts no hash-based signature.
   */
  readonly hbs: { readonly alg: unknown; readonly kid: unknown } | undefined;
  /**
   * Whether the token must carry the hash-based signature (step 9), as the
   * policy read it for the key that signed it; `undefined` for the policy's
   * whole-set rule ({@link PqcPolicy.requiresHashBasedSignature}).
   */
  readonly hbsRequired?: boolean;
}

/** The key a signature verified with: enough to find it again in the JWKS, and to tell it from another key of the same `kid`. */
export interface CheckedKey {
  readonly alg: string;
  /** The signed key id the key was found by; `undefined` for an ML-DSA key found as its set's only one. */
  readonly kid: string | undefined;
  /** The SHA-256 digest of the key's `pub`, base64url: the key, without keeping it. */
  readonly digest: string;
}

/** The outcome of checking one of a token's detached signatures. */
export type SignatureOutcome =
  | { readonly verified: true; readonly key: CheckedKey }
  | {
      readonly verified: false;
      readonly reason: string;
      /**
       * For a refusal because the JWKS had no single usable key of the
       * signed `alg` and `kid` (steps 7 and 14): that key, looked up again on
       * every request by the cache rule, so a key the issuer publishes
       * later is found, and the token's signature fetched again then.
       */
      readonly awaitsKey?: KeyLookup;
    };

/** A key the token names: the signed algorithm, and the signed key id when there is one. */
export interface KeyLookup {
  readonly alg: string;
  readonly kid: string | undefined;
}

/** The outcomes of checking a token's detached signatures, as one source delivered them. */
export interface SignatureChecks {
  /** Steps 5 to 8. */
  readonly mlDsa: SignatureOutcome;
  /** Steps 10 to 15, for a token whose header asserts the hash-based signature; `undefined` otherwise. */
  readonly hashBased: SignatureOutcome | undefined;
}

/**
 * The configured {@link PqcMode}, or `undefined` when it is unset.
 *
 * @throws {ResourceGuardConfigError} for any other value.
 */
export function configuredPqcMode(value: unknown): PqcMode | undefined {
  if (value === undefined) {
    return undefined;
  }
  if (typeof value !== 'string' || !PQC_MODES.includes(value)) {
    throw new ResourceGuardConfigError(
      "`pqc` must be 'off', 'accept' or 'required'"
    );
  }
  return value as PqcMode;
}

export interface PqcPolicyOptions {
  /** The configured mode; unset follows the issuer's JWKS. */
  readonly configured: PqcMode | undefined;
  /** The AS JWKS the classical check uses, which also holds the post-quantum keys. */
  readonly jwks: JwksCache;
  readonly logger: ResourceGuardLogger;
}

/** The guard's post-quantum check, steps 2 to 15 above. */
export class PqcPolicy {
  readonly #configured: PqcMode | undefined;
  readonly #jwks: JwksCache;
  readonly #logger: ResourceGuardLogger;

  constructor(options: PqcPolicyOptions) {
    this.#configured = options.configured;
    this.#jwks = options.jwks;
    this.#logger = options.logger;
    if (this.#configured === 'accept') {
      this.#logger.warn(
        "resource-guard: pqc is 'accept', so a token with a classical signature alone (Ed25519 or P-384) is accepted, " +
          'and so is one without its hash-based signature. Anyone able to forge that signature can then ' +
          'present a token without its post-quantum signatures: this is a downgrade. Set pqc to ' +
          "'required' once the issuer signs every token hybrid."
      );
    }
  }

  /**
   * The mode for the token at hand: the configured one, or else the issuer's,
   * read from the JWKS the classical check just used.
   *
   * When the issuer names, on the classical key that signed the token, the
   * post-quantum algorithms of its set (`pqc_algs`, #1195), the token is held
   * to that set: `required` when it names any, `off` for a key outside a set,
   * which signs only while its realm moves to a set and stays published only
   * as long as its tokens live after the switch. The server holds its own tokens to the same rule (ADR-022).
   * Otherwise, the whole set decides: `required` while it publishes an `AKP`
   * key, `off` only while it publishes none. Before any set was fetched the
   * issuer is unknown, and that counts as `required`.
   *
   * @param keyAlgorithms the `pqc_algs` of the token's classical key, when
   *   its issuer names them
   */
  mode(keyAlgorithms?: readonly string[]): PqcMode {
    if (this.#configured !== undefined) {
      return this.#configured;
    }
    if (keyAlgorithms !== undefined) {
      return keyAlgorithms.length > 0 ? 'required' : 'off';
    }
    return this.#jwks.publishesAkpKey() === false ? 'off' : 'required';
  }

  /** The `pqc_algs` of the classical key the protected header names, when its issuer names them. */
  #keyAlgorithmsOf(
    protectedHeader: Readonly<Record<string, unknown>>
  ): readonly string[] | undefined {
    return this.#jwks.pqcAlgorithmsOf(
      protectedHeader['alg'],
      protectedHeader['kid']
    );
  }

  /**
   * Whether the token at hand must carry the hash-based signature (step 9):
   * while the issuer's JWKS publishes an SLH-DSA key, unless the guard was
   * configured `'accept'`, which accepts a token without any post-quantum
   * signature and so without this one. Before any set was fetched the issuer
   * is unknown, and that counts as required.
   */
  requiresHashBasedSignature(keyAlgorithms?: readonly string[]): boolean {
    if (this.#configured === 'accept' || this.#configured === 'off') {
      return false;
    }
    // The set of the key that signed the token (#1195): only one with an
    // SLH-DSA key makes the hash-based signature.
    if (keyAlgorithms !== undefined) {
      return keyAlgorithms.some((algorithm) => namesSlhDsaAlgorithm(algorithm));
    }
    return this.#jwks.publishesSlhDsaKey() !== false;
  }

  /**
   * Whether a token the classical check could not reach a verdict on (the
   * JWKS could not be fetched) may still be judged by introspection alone, as
   * before #741. A post-quantum check needs the verified header and the
   * post-quantum keys, and the outage gives neither, so only a guard that does
   * not check post-quantum signatures may: one configured `off`, or one left
   * unset that has not seen the issuer publish an `AKP` key. Before the
   * first fetch succeeds that is not known, and the authoritative
   * introspection verdict decides, as it always did; a QAuth server that
   * signs hybrid checks the post-quantum half itself before it answers
   * `active` (#1187), and the token's `pqcVerified` stays `false`.
   */
  allowsUnverifiedFallthrough(): boolean {
    if (this.#configured !== undefined) {
      return this.#configured === 'off';
    }
    return this.#jwks.publishesAkpKey() !== true;
  }

  /**
   * Steps 2 to 4, on the protected header the verified classical signature
   * covers, never on a decoded one.
   *
   * @returns what the token asserts, for the checks that follow, or `null`
   *   when no post-quantum check applies to it.
   * @throws {InvalidTokenError} when the token is refused.
   */
  assess(
    protectedHeader: Readonly<Record<string, unknown>>
  ): PqcAssertion | null {
    const keyAlgorithms = this.#keyAlgorithmsOf(protectedHeader);
    const mode = this.mode(keyAlgorithms);
    if (mode === 'off') {
      return null;
    }
    if (
      !PQC_HEADER_MEMBERS.some(
        (member) => protectedHeader[member] !== undefined
      )
    ) {
      if (mode === 'required') {
        throw new InvalidTokenError(PQC_REFUSAL.required);
      }
      return null;
    }
    const assertsHashBased = HBS_HEADER_MEMBERS.some(
      (member) => protectedHeader[member] !== undefined
    );
    const version = protectedHeader['pqc_ver'];
    if (
      !(version === PQC_PARALLEL_HYBRID_ID_V1_RC_1) &&
      !(version === PQC_PARALLEL_HYBRID_ID_V1_RC_0 && !assertsHashBased)
    ) {
      throw new InvalidTokenError(PQC_REFUSAL.version);
    }
    const alg = protectedHeader['pqc_alg'];
    if (!isMlDsaAlgorithm(alg)) {
      throw new InvalidTokenError(PQC_REFUSAL.algorithm);
    }
    return {
      alg,
      kid: protectedHeader['pqc_kid'],
      hbs: assertsHashBased
        ? {
            alg: protectedHeader['pqc_hbs_alg'],
            kid: protectedHeader['pqc_hbs_kid'],
          }
        : undefined,
      hbsRequired: this.requiresHashBasedSignature(keyAlgorithms),
    };
  }

  /**
   * Steps 5 to 15 on one transport, which carries every signature: for a
   * Security Event Token, whose signatures the guard fetches each time.
   *
   * @param transport the answer that carries the signatures: the
   *   introspection response or the reference endpoint's.
   * @throws {InvalidTokenError} when the token is refused.
   */
  async verify(
    token: string,
    assertion: PqcAssertion,
    transport: Readonly<Record<string, unknown>>
  ): Promise<void> {
    await this.checkMlDsa(token, assertion, transport);
    if (this.appliesHashBased(assertion)) {
      await this.checkHashBased(token, assertion, transport);
    }
  }

  /**
   * Steps 5 to 8: the ML-DSA signature of `transport` (`pqc_signature`, and
   * optionally `pqc_alg`), verified with the ML-DSA key of the AS JWKS that
   * the signed `pqc_kid` names.
   *
   * @returns the key it verified with.
   * @throws {InvalidTokenError} when the token is refused.
   */
  async checkMlDsa(
    token: string,
    assertion: PqcAssertion,
    transport: Readonly<Record<string, unknown>>
  ): Promise<CheckedKey> {
    const signature = transport['pqc_signature'];
    if (typeof signature !== 'string' || signature.length === 0) {
      throw new InvalidTokenError(PQC_REFUSAL.signatureMissing);
    }
    // Informational only: it may never pick the algorithm, but a transport
    // that reports another one than the issuer signed is refused.
    const transportAlg = transport['pqc_alg'];
    if (transportAlg !== undefined && transportAlg !== assertion.alg) {
      throw new InvalidTokenError(PQC_REFUSAL.transportAlgorithm);
    }
    if (assertion.kid !== undefined && typeof assertion.kid !== 'string') {
      throw new InvalidTokenError(PQC_REFUSAL.key);
    }
    const { publicKey, key } = await this.#publicKey(
      assertion.alg,
      assertion.kid,
      PQC_REFUSAL.key
    );
    const signatureBytes = decodeBase64Url(
      signature,
      ML_DSA_PARAMETER_SETS[assertion.alg].signatureBytes
    );
    if (
      signatureBytes === undefined ||
      !verifyMlDsa(
        assertion.alg,
        publicKey,
        signingInputOf(token),
        signatureBytes
      )
    ) {
      throw new InvalidTokenError(PQC_REFUSAL.signature);
    }
    return key;
  }

  /**
   * Step 9: whether the hash-based checks apply to the token, by its header
   * and the policy of this moment.
   *
   * @throws {InvalidTokenError} when the token asserts no hash-based
   *   signature and the guard requires one.
   */
  appliesHashBased(assertion: PqcAssertion): boolean {
    if (assertion.hbs !== undefined) {
      return true;
    }
    if (assertion.hbsRequired ?? this.requiresHashBasedSignature()) {
      throw new InvalidTokenError(PQC_REFUSAL.hbsRequired);
    }
    return false;
  }

  /**
   * Steps 10 to 15: the SLH-DSA signature of `transport`
   * (`pqc_hbs_signature`, and optionally `pqc_hbs_alg`), verified with the
   * SLH-DSA key of the AS JWKS that the signed `pqc_hbs_kid` names.
   *
   * @returns the key it verified with.
   * @throws {InvalidTokenError} when the token is refused.
   */
  async checkHashBased(
    token: string,
    assertion: PqcAssertion,
    transport: Readonly<Record<string, unknown>>
  ): Promise<CheckedKey> {
    const alg = assertion.hbs?.alg;
    const kid = assertion.hbs?.kid;
    if (!isSlhDsaAlgorithm(alg) || typeof kid !== 'string') {
      throw new InvalidTokenError(PQC_REFUSAL.hbsAlgorithm);
    }
    const signature = transport['pqc_hbs_signature'];
    if (typeof signature !== 'string' || signature.length === 0) {
      throw new InvalidTokenError(PQC_REFUSAL.hbsSignatureMissing);
    }
    const expectedBytes = SLH_DSA_PARAMETER_SETS[alg].signatureBytes;
    const signatureBytes = decodeBase64Url(signature, expectedBytes);
    if (
      signatureBytes === undefined ||
      signatureBytes.length !== expectedBytes
    ) {
      throw new InvalidTokenError(PQC_REFUSAL.hbsSignature);
    }
    const transportAlg = transport['pqc_hbs_alg'];
    if (transportAlg !== undefined && transportAlg !== alg) {
      throw new InvalidTokenError(PQC_REFUSAL.hbsTransportAlgorithm);
    }
    const { publicKey, key } = await this.#publicKey(
      alg,
      kid,
      PQC_REFUSAL.hbsKey
    );
    if (!verifySlhDsa(alg, publicKey, signingInputOf(token), signatureBytes)) {
      throw new InvalidTokenError(PQC_REFUSAL.hbsSignature);
    }
    return key;
  }

  /**
   * Steps 5 to 8 and 10 to 15 on one source's answer, each signature's
   * outcome apart, a refusal as an outcome: what the guard keeps for the
   * token. Step 9 is the policy of each request and is not part of it.
   *
   * @throws {InvalidTokenError} with `jwksUnavailable` when the JWKS could
   *   not be fetched for a key: no verdict, nothing to keep.
   */
  async checkTransport(
    token: string,
    assertion: PqcAssertion,
    transport: Readonly<Record<string, unknown>>
  ): Promise<SignatureChecks> {
    const mlDsaKid = assertion.kid;
    const mlDsa = await outcomeOf(
      () => this.checkMlDsa(token, assertion, transport),
      PQC_REFUSAL.key,
      mlDsaKid === undefined || typeof mlDsaKid === 'string'
        ? { alg: assertion.alg, kid: mlDsaKid }
        : undefined
    );
    const hbsKid = assertion.hbs?.kid;
    const hashBased =
      assertion.hbs === undefined
        ? undefined
        : await outcomeOf(
            () => this.checkHashBased(token, assertion, transport),
            PQC_REFUSAL.hbsKey,
            typeof hbsKid === 'string'
              ? { alg: String(assertion.hbs.alg), kid: hbsKid }
              : undefined
          );
    return { mlDsa, hashBased };
  }

  /**
   * Hold the token to an outcome: refused as it was, or, for one kept from
   * an earlier request, verified only while the key it verified with is
   * still the key of the JWKS of this moment that the token names, by the
   * deny-list and the cache rule. A key the issuer retired or replaced
   * refuses the token at once.
   *
   * @param kept whether the outcome was kept from an earlier request.
   * @returns `true` when the outcome holds; `false` for a kept refusal that
   *   {@link SignatureOutcome awaited a key} the JWKS now has, so the
   *   signature must be fetched and checked again.
   * @throws {InvalidTokenError} when the token is refused.
   */
  async confirm(outcome: SignatureOutcome, kept: boolean): Promise<boolean> {
    if (!outcome.verified) {
      if (kept && outcome.awaitsKey !== undefined) {
        await this.#publicKey(
          outcome.awaitsKey.alg,
          outcome.awaitsKey.kid,
          outcome.reason
        );
        return false;
      }
      throw new InvalidTokenError(outcome.reason);
    }
    if (!kept) {
      return true;
    }
    const hashBased = isSlhDsaAlgorithm(outcome.key.alg);
    const { key } = await this.#publicKey(
      outcome.key.alg,
      outcome.key.kid,
      hashBased ? PQC_REFUSAL.hbsKey : PQC_REFUSAL.key
    );
    // The signature verified with another key of the same `kid`; it is not
    // kept, so it cannot be verified with this one, and with this one it
    // would not verify.
    if (key.digest !== outcome.key.digest) {
      throw new InvalidTokenError(
        hashBased ? PQC_REFUSAL.hbsSignature : PQC_REFUSAL.signature
      );
    }
    return true;
  }

  /**
   * Steps 7 and 14: the raw public key of `alg`, by the JWKS cache rule and
   * the deny-list, and what identifies it.
   */
  async #publicKey(
    alg: string,
    kid: string | undefined,
    refusal: string
  ): Promise<{ readonly publicKey: Uint8Array; readonly key: CheckedKey }> {
    let pub: unknown;
    try {
      ({ pub } = await this.#jwks.resolveAkpKey(alg, kid));
    } catch (error) {
      if (error instanceof DeniedKidError) {
        throw new InvalidTokenError('signing key is denied');
      }
      if (
        error instanceof joseErrors.JWKSNoMatchingKey ||
        error instanceof joseErrors.JWKSMultipleMatchingKeys
      ) {
        throw new InvalidTokenError(refusal);
      }
      throw new InvalidTokenError('token verification failed', {
        jwksUnavailable: isJwksUnavailable(error),
      });
    }
    const publicKeyBytes = isMlDsaAlgorithm(alg)
      ? ML_DSA_PARAMETER_SETS[alg].publicKeyBytes
      : isSlhDsaAlgorithm(alg)
        ? SLH_DSA_PARAMETER_SETS[alg].publicKeyBytes
        : undefined;
    const publicKey =
      publicKeyBytes === undefined
        ? undefined
        : decodeBase64Url(pub, publicKeyBytes);
    if (publicKey === undefined || publicKey.length !== publicKeyBytes) {
      throw new InvalidTokenError(refusal);
    }
    return {
      publicKey,
      key: { alg, kid, digest: await sha256(pub as string) },
    };
  }
}

/**
 * A check's outcome: the key it verified with, or the reason it refused,
 * kept apart from a missing verdict. A refusal for want of a key, `keyRefusal`,
 * awaits `lookup`.
 */
async function outcomeOf(
  check: () => Promise<CheckedKey>,
  keyRefusal: string,
  lookup: KeyLookup | undefined
): Promise<SignatureOutcome> {
  try {
    return { verified: true, key: await check() };
  } catch (error) {
    if (error instanceof InvalidTokenError && !error.jwksUnavailable) {
      return {
        verified: false,
        reason: error.reason,
        ...(error.reason === keyRefusal && lookup !== undefined
          ? { awaitsKey: lookup }
          : {}),
      };
    }
    throw error;
  }
}

/** The JWS Signing Input (RFC 7515 §5.1): the token up to its last full stop, as ASCII bytes, the bytes every signature covers. */
function signingInputOf(token: string): Uint8Array {
  return new TextEncoder().encode(token.slice(0, token.lastIndexOf('.')));
}

async function sha256(value: string): Promise<string> {
  const digest = await globalThis.crypto.subtle.digest(
    'SHA-256',
    new TextEncoder().encode(value)
  );
  return base64url.encode(new Uint8Array(digest));
}

/**
 * The signatures to check, each with the algorithm its source reported, from
 * the first of `sources` that carries it: introspection may hand out the
 * ML-DSA signature and the reference endpoint the hash-based one. No source
 * is a trust anchor; every signature counts only once it verifies.
 */
export function signaturesOf(
  sources: readonly (Readonly<Record<string, unknown>> | undefined)[]
): Readonly<Record<string, unknown>> {
  const take = (signature: string, alg: string): Record<string, unknown> => {
    const source = sources.find((candidate) =>
      isSignature(candidate?.[signature])
    );
    if (source === undefined) return {};
    return {
      [signature]: source[signature],
      ...(source[alg] === undefined ? {} : { [alg]: source[alg] }),
    };
  };
  return {
    ...take('pqc_signature', 'pqc_alg'),
    ...take('pqc_hbs_signature', 'pqc_hbs_alg'),
  };
}

/**
 * Whether `transport` carries every signature a token needs: the ML-DSA one,
 * and the hash-based one when the token asserts it.
 */
export function carriesSignatures(
  transport: Readonly<Record<string, unknown>> | undefined,
  hashBased: boolean
): boolean {
  return (
    isSignature(transport?.['pqc_signature']) &&
    (!hashBased || isSignature(transport?.['pqc_hbs_signature']))
  );
}

function isSignature(value: unknown): boolean {
  return typeof value === 'string' && value.length > 0;
}

/** How many tokens' outcomes a guard keeps. */
export const SIGNATURE_CHECK_CACHE_SIZE = 1_000;

/** What is kept for a token: each signature's outcome, once known. */
export interface KeptChecks {
  /** Steps 5 to 8: from a source, or from a `PQC-Signature` field that verified. */
  readonly mlDsa: SignatureOutcome | undefined;
  /** Steps 10 to 15, from a source; `undefined` until a source was asked, or for a token that asserts none. */
  readonly hashBased: SignatureOutcome | undefined;
}

/**
 * The outcomes of checking tokens' detached signatures, kept until each
 * token expires (ADR-022, the 2026-12-05 amendment, replacing §4 item 2):
 * each source is asked, and each signature verified, once per token rather
 * than on every request. The AS limits introspection per client (600 a
 * minute by default, #750) and its reference endpoint per address, an SLH-DSA
 * verification takes up to 23 ms, and a signature never changes for its
 * token.
 *
 * The outcome is kept, not the signatures (about 29 KB a token with the
 * hash-based one): for a signature that verified, the key it verified with
 * ({@link CheckedKey}), which every request finds again in the JWKS of that
 * moment by the deny-list and the cache rule before the outcome counts
 * ({@link PqcPolicy.confirm}), so a key the AS retires stops verifying here
 * at once; for one that was refused, or that no source had, the reason, so
 * the token is refused on every request without asking again. Tokens are
 * keyed by the SHA-256 digest of their JWS Signing Input, the key of the
 * reference endpoint (ADR-022 §2), so the cache holds no bearer token.
 */
export class SignatureCheckCache {
  readonly #maxEntries: number;
  readonly #entries = new Map<
    string,
    KeptChecks & { readonly expiresAtMs: number }
  >();
  readonly #pending = new Map<string, Promise<SignatureChecks>>();

  constructor(maxEntries: number = SIGNATURE_CHECK_CACHE_SIZE) {
    this.#maxEntries = maxEntries;
  }

  /** The key a token is kept under: the digest of its JWS Signing Input. */
  keyOf(token: string): Promise<string> {
    return signingInputDigest(token);
  }

  /**
   * `check`'s outcome, shared by every caller that asks for the same `key`
   * while it is under way: a burst of requests with a new token costs one
   * call to each source and one verification, not one each. The shared call
   * is forgotten once it settles, so a failed one is tried again by the next
   * request.
   */
  checkOnce(
    key: string,
    check: () => Promise<SignatureChecks>
  ): Promise<SignatureChecks> {
    const pending = this.#pending.get(key);
    if (pending !== undefined) {
      return pending;
    }
    const started = check();
    this.#pending.set(key, started);
    const forget = (): void => {
      this.#pending.delete(key);
    };
    started.then(forget, forget);
    return started;
  }

  /** What is kept for the token, or `undefined`. */
  get(key: string): KeptChecks | undefined {
    const entry = this.#entries.get(key);
    if (entry === undefined) {
      return undefined;
    }
    if (entry.expiresAtMs <= Date.now()) {
      this.#entries.delete(key);
      return undefined;
    }
    return entry;
  }

  /**
   * Keep a source's outcomes for the token until `expiresAt` (the token's
   * `exp`, in seconds), each only where nothing is kept: an ML-DSA signature
   * a concurrent request's `PQC-Signature` field verified stays. A token
   * without `exp` is not kept.
   */
  keep(
    key: string,
    checks: SignatureChecks,
    expiresAt: number | undefined
  ): void {
    if (expiresAt === undefined) {
      return;
    }
    const kept = this.get(key);
    this.#keep(key, {
      mlDsa: kept?.mlDsa ?? checks.mlDsa,
      hashBased: kept?.hashBased ?? checks.hashBased,
      expiresAtMs: expiresAt * 1000,
    });
  }

  /**
   * Keep the ML-DSA outcome of a `PQC-Signature` field that verified until
   * `expiresAt`, in place of whatever was kept for that signature. A token
   * without `exp` is not kept.
   */
  keepPresented(
    key: string,
    mlDsa: SignatureOutcome,
    expiresAt: number | undefined
  ): void {
    if (expiresAt === undefined) {
      return;
    }
    this.#keep(key, {
      mlDsa,
      hashBased: this.get(key)?.hashBased,
      expiresAtMs: expiresAt * 1000,
    });
  }

  /** Keep `entry` under `key`; at capacity, the entry kept longest goes first. */
  #keep(
    key: string,
    entry: KeptChecks & { readonly expiresAtMs: number }
  ): void {
    this.#entries.delete(key);
    while (this.#entries.size >= this.#maxEntries) {
      const oldest = this.#entries.keys().next();
      if (oldest.done === true) break;
      this.#entries.delete(oldest.value);
    }
    this.#entries.set(key, entry);
  }

  /** Forget what is kept for the token, so the next request asks a source again. */
  forget(key: string): void {
    this.#entries.delete(key);
  }

  /** How many tokens' outcomes are kept. */
  get size(): number {
    return this.#entries.size;
  }
}

/** A source's answer: its members, and whether it holds for as long as the token does. */
export interface SignatureAnswer {
  readonly transport: Readonly<Record<string, unknown>>;
  /** `false` for an answer that must not be kept (`PqcSignatureAnswer.lasting`). */
  readonly lasting: boolean;
}

/** Where a request's token gets its detached signatures from. */
export interface SignatureSources {
  /**
   * The ML-DSA signature the request's `PQC-Signature` field carries, as a
   * transport (`pqc_signature`): it alone decides steps 5 to 8, with no
   * fallback. The hash-based signature still comes from the cache or `fetch`.
   */
  readonly presented?: Readonly<Record<string, unknown>> | undefined;
  /** The token's signatures from a source (introspection or the reference endpoint), by the token's digest. */
  readonly fetch: (digest: string) => Promise<SignatureAnswer>;
}

/**
 * Steps 5 to 15 for a token, with what is kept: each signature's outcome is
 * taken from the {@link SignatureCheckCache}, and from `sources` only when
 * none is kept, once for concurrent requests; step 9 is the policy of each
 * request.
 *
 * @throws {InvalidTokenError} when the token is refused.
 * @throws whatever `sources.fetch` throws: an outage, or a token
 *   introspection reports inactive.
 */
export async function checkDetachedSignatures(
  policy: PqcPolicy,
  cache: SignatureCheckCache,
  token: string,
  assertion: PqcAssertion,
  expiresAt: number | undefined,
  sources: SignatureSources
): Promise<void> {
  const key = await cache.keyOf(token);
  let fetched: SignatureChecks | undefined;
  const fromSource = async (): Promise<SignatureChecks> => {
    fetched ??= await cache.checkOnce(key, async () => {
      const answer = await sources.fetch(key);
      const checks = await policy.checkTransport(
        token,
        assertion,
        answer.transport
      );
      if (answer.lasting) cache.keep(key, checks, expiresAt);
      return checks;
    });
    return fetched;
  };

  // Whether an outcome kept for the token holds; a kept refusal whose key
  // the JWKS now has is forgotten, so the source is asked again.
  const holds = async (
    kept: SignatureOutcome | undefined
  ): Promise<boolean> => {
    if (kept === undefined) return false;
    if (await policy.confirm(kept, true)) return true;
    cache.forget(key);
    return false;
  };

  // Steps 5 to 8.
  if (sources.presented !== undefined) {
    const verifiedWith = await policy.checkMlDsa(
      token,
      assertion,
      sources.presented
    );
    cache.keepPresented(key, { verified: true, key: verifiedWith }, expiresAt);
  } else if (!(await holds(cache.get(key)?.mlDsa))) {
    await policy.confirm((await fromSource()).mlDsa, false);
  }

  // Step 9.
  if (!policy.appliesHashBased(assertion)) {
    return;
  }

  // Steps 10 to 15.
  if (fetched === undefined && (await holds(cache.get(key)?.hashBased))) {
    return;
  }
  const hashBased = (await fromSource()).hashBased;
  await policy.confirm(
    hashBased ?? { verified: false, reason: PQC_REFUSAL.hbsSignatureMissing },
    false
  );
}

/** Unpadded base64url (RFC 4648 §5), the alphabet only. */
const BASE64URL = /^[A-Za-z0-9_-]+$/;

/**
 * Decode `value` as unpadded base64url of at most `maxBytes` bytes, or
 * `undefined` when it is anything else. The length is bounded before
 * decoding, so an oversized value costs nothing.
 */
function decodeBase64Url(
  value: unknown,
  maxBytes: number
): Uint8Array | undefined {
  if (
    typeof value !== 'string' ||
    value.length > Math.ceil((maxBytes * 4) / 3) ||
    value.length % 4 === 1 ||
    !BASE64URL.test(value)
  ) {
    return undefined;
  }
  try {
    return base64url.decode(value);
  } catch {
    return undefined;
  }
}
