/**
 * The post-quantum half of a hybrid token (#741, ADR-005).
 *
 * A hybrid token is an ordinary compact JWS, Ed25519 or, since #1245, P-384,
 * whose signed protected
 * header carries `pqc_ver`, `pqc_alg` and `pqc_kid`. Its ML-DSA signature
 * covers the same signing input but travels apart from the token: QAuth hands
 * it out as `pqc_signature` over introspection and its reference endpoint
 * (`pqc-signature-reference.ts`), and a client may pass it on in the request's
 * `PQC-Signature` field (`pqc-signature-field.ts`, ADR-022). These are the rules of the
 * parallel hybrid carrier `urn:qauth:jws:parallel-hybrid:v1-rc.0`
 * (draft-ayan-jose-parallel-hybrid-jws-00), in the order the shared vectors
 * `pqc/parallel-hybrid-jws` state them; the classical check, step 1, is the
 * guard's ordinary token check and runs first:
 *
 * 2. a header with none of the three members asserts nothing post-quantum:
 *    it is refused when the guard requires a post-quantum signature, and
 *    accepted on its classical signature otherwise. A detached signature that
 *    comes with it is ignored, since nothing the issuer signed vouches for it;
 * 3. `pqc_ver` is the carrier's identifier;
 * 4. `pqc_alg` is `ML-DSA-65` or `ML-DSA-87` (#1198);
 * 5. the detached signature is there;
 * 6. the algorithm the transport reports with it, if any, is `pqc_alg`;
 * 7. exactly one ML-DSA key of the AS JWKS matches: of the signed `pqc_alg`,
 *    by the signed `pqc_kid`, or the set's only one of that `alg` without it;
 * 8. the signature verifies over the token's signing input, under the
 *    parameter set `pqc_alg` names.
 *
 * A header that asserts a post-quantum signature binds as a whole, whatever
 * the guard's mode: a token whose signature is missing or does not verify is
 * refused, not read as classical. Only the mode decides what happens to a
 * token that asserts none.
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

/** The versioned identifier of the parallel hybrid carrier, as a hybrid token's `pqc_ver` names it. */
const PQC_PARALLEL_HYBRID_ID = 'urn:qauth:jws:parallel-hybrid:v1-rc.0';

/** The protected-header members of the carrier; any one of them asserts a post-quantum signature. */
const PQC_HEADER_MEMBERS = ['pqc_ver', 'pqc_alg', 'pqc_kid'] as const;

const PQC_MODES: readonly string[] = ['off', 'accept', 'required'];

/**
 * Why a token is refused by the post-quantum check: the `reason` of its
 * `InvalidTokenError`. Short and non-sensitive, as every reason is.
 */
export const PQC_REFUSAL = {
  /** Step 2: the token asserts no post-quantum signature, and the guard requires one. */
  required: 'token carries no post-quantum signature, which this resource requires',
  /** Step 3. */
  version: 'unsupported post-quantum carrier version',
  /** Step 4. */
  algorithm: 'unsupported post-quantum algorithm',
  /** Step 5: no detached signature reached the guard. */
  signatureMissing: 'post-quantum signature unavailable',
  /** Step 5: the request's `PQC-Signature` field does not parse; no other source is tried. */
  field: PQC_SIGNATURE_FIELD_REFUSAL,
  /** Step 6. */
  transportAlgorithm: 'post-quantum algorithm reported with the signature does not match the token',
  /** Step 7. */
  key: 'no matching post-quantum key',
  /** Step 8. */
  signature: 'post-quantum signature verification failed',
} as const;

/** What a token's verified header asserts: the algorithm and the key its detached signature needs. */
export interface PqcAssertion {
  /** The signed `pqc_alg`: the parameter set the detached signature is checked under. */
  readonly alg: MlDsaAlgorithm;
  /** The signed `pqc_kid`, as the header carries it; checked at step 7. */
  readonly kid: unknown;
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
    throw new ResourceGuardConfigError("`pqc` must be 'off', 'accept' or 'required'");
  }
  return value as PqcMode;
}

export interface PqcPolicyOptions {
  /** The configured mode; unset follows the issuer's JWKS. */
  readonly configured: PqcMode | undefined;
  /** The AS JWKS the classical check uses, which also holds the ML-DSA keys. */
  readonly jwks: JwksCache;
  readonly logger: ResourceGuardLogger;
}

/** The guard's post-quantum check, steps 2 to 8 above. */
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
        "resource-guard: pqc is 'accept', so a token with a classical signature alone (Ed25519 or P-384) is accepted. " +
          'Anyone able to forge that signature can then present a token without its ' +
          "post-quantum signature: this is a downgrade. Set pqc to 'required' once the issuer " +
          'signs every token hybrid.'
      );
    }
  }

  /**
   * The mode for the token at hand: the configured one, or else the issuer's,
   * read from the JWKS the classical check just used: `required` while it
   * publishes an ML-DSA key, `off` only while it publishes none. Before any
   * set was fetched the issuer is unknown, and that counts as `required`.
   */
  mode(): PqcMode {
    if (this.#configured !== undefined) {
      return this.#configured;
    }
    return this.#jwks.publishesAkpKey() === false ? 'off' : 'required';
  }

  /**
   * Whether a token the classical check could not reach a verdict on (the
   * JWKS could not be fetched) may still be judged by introspection alone, as
   * before #741. A post-quantum check needs the verified header and the
   * ML-DSA key, and the outage gives neither, so only a guard that does not
   * check post-quantum signatures may: one configured `off`, or one left
   * unset that has not seen the issuer publish an ML-DSA key. Before the
   * first fetch succeeds that is not known, and the authoritative
   * introspection verdict decides, as it always did; a QAuth server that
   * signs hybrid checks the ML-DSA half itself before it answers `active`
   * (#1187), and the token's `pqcVerified` stays `false`.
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
   * @returns what the token asserts, for {@link verify}, or `null` when no
   *   post-quantum check applies to it.
   * @throws {InvalidTokenError} when the token is refused.
   */
  assess(protectedHeader: Readonly<Record<string, unknown>>): PqcAssertion | null {
    const mode = this.mode();
    if (mode === 'off') {
      return null;
    }
    if (!PQC_HEADER_MEMBERS.some((member) => protectedHeader[member] !== undefined)) {
      if (mode === 'required') {
        throw new InvalidTokenError(PQC_REFUSAL.required);
      }
      return null;
    }
    if (protectedHeader['pqc_ver'] !== PQC_PARALLEL_HYBRID_ID) {
      throw new InvalidTokenError(PQC_REFUSAL.version);
    }
    const alg = protectedHeader['pqc_alg'];
    if (!isMlDsaAlgorithm(alg)) {
      throw new InvalidTokenError(PQC_REFUSAL.algorithm);
    }
    return { alg, kid: protectedHeader['pqc_kid'] };
  }

  /**
   * Steps 5 to 8: the detached signature, verified with the ML-DSA key of the
   * AS JWKS that the signed `pqc_kid` names.
   *
   * @param token the compact JWS, which passed the classical check.
   * @param transport the answer that carries the signature (`pqc_signature`,
   *   and optionally `pqc_alg`): the introspection response, the reference
   *   endpoint's, or the request's `PQC-Signature` field, or `undefined` when
   *   no source had one.
   * @throws {InvalidTokenError} when the token is refused.
   */
  async verify(
    token: string,
    assertion: PqcAssertion,
    transport: Readonly<Record<string, unknown>> | undefined
  ): Promise<void> {
    const signature = transport?.['pqc_signature'];
    if (typeof signature !== 'string' || signature.length === 0) {
      throw new InvalidTokenError(PQC_REFUSAL.signatureMissing);
    }
    // Informational only: it may never pick the algorithm, but a transport
    // that reports another one than the issuer signed is refused.
    const transportAlg = transport?.['pqc_alg'];
    if (transportAlg !== undefined && transportAlg !== assertion.alg) {
      throw new InvalidTokenError(PQC_REFUSAL.transportAlgorithm);
    }
    if (assertion.kid !== undefined && typeof assertion.kid !== 'string') {
      throw new InvalidTokenError(PQC_REFUSAL.key);
    }
    const publicKey = await this.#publicKey(assertion.alg, assertion.kid);
    const signatureBytes = decodeBase64Url(
      signature,
      ML_DSA_PARAMETER_SETS[assertion.alg].signatureBytes
    );
    // The JWS signing input (RFC 7515 §5.1): the token up to its last full
    // stop, as ASCII bytes, the same bytes its classical signature covers.
    const signingInput = new TextEncoder().encode(token.slice(0, token.lastIndexOf('.')));
    if (
      signatureBytes === undefined ||
      !verifyMlDsa(assertion.alg, publicKey, signingInput, signatureBytes)
    ) {
      throw new InvalidTokenError(PQC_REFUSAL.signature);
    }
  }

  /** Step 7: the raw ML-DSA public key of `alg`, by the JWKS cache rule and the deny-list. */
  async #publicKey(alg: MlDsaAlgorithm, kid: string | undefined): Promise<Uint8Array> {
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
        throw new InvalidTokenError(PQC_REFUSAL.key);
      }
      throw new InvalidTokenError('token verification failed', {
        jwksUnavailable: isJwksUnavailable(error),
      });
    }
    const { publicKeyBytes } = ML_DSA_PARAMETER_SETS[alg];
    const publicKey = decodeBase64Url(pub, publicKeyBytes);
    if (publicKey === undefined || publicKey.length !== publicKeyBytes) {
      throw new InvalidTokenError(PQC_REFUSAL.key);
    }
    return publicKey;
  }
}

/** How many hybrid tokens' detached signatures a guard keeps in `jwt` mode. */
export const DETACHED_SIGNATURE_CACHE_SIZE = 1_000;

/** What is kept for a token no source had a signature for: a transport without one. */
const MISSING: Readonly<Record<string, unknown>> = Object.freeze({});

/** Whether a source's answer carries a signature to verify. */
export function carriesSignature(
  transport: Readonly<Record<string, unknown>> | undefined
): boolean {
  const signature = transport?.['pqc_signature'];
  return typeof signature === 'string' && signature.length > 0;
}

/**
 * The detached signatures a `jwt`-mode guard has taken from a source,
 * kept until their token expires, so each source is asked once per token
 * rather than on every request: the AS rate-limits introspection per caller
 * (30 a minute by default) and its reference endpoint per address, and a
 * signature never changes for its token.
 *
 * It only saves the fetch. Every request still verifies what is kept,
 * against the JWKS key of that moment, so a key the AS retires stops
 * verifying here at once, and a kept signature counts only once it verifies.
 * A source's answer is kept whatever it holds: a signature that does not
 * verify, or none, is refused on every request without asking again. Tokens
 * are keyed by the SHA-256 digest of their JWS Signing Input, the key of the
 * reference endpoint (ADR-022 §2), so the cache holds no bearer token.
 */
export class DetachedSignatureCache {
  readonly #maxEntries: number;
  readonly #entries = new Map<
    string,
    { readonly transport: Readonly<Record<string, unknown>>; readonly expiresAtMs: number }
  >();
  readonly #pending = new Map<string, Promise<Readonly<Record<string, unknown>>>>();

  constructor(maxEntries: number = DETACHED_SIGNATURE_CACHE_SIZE) {
    this.#maxEntries = maxEntries;
  }

  /** The key a token is kept under: the digest of its JWS Signing Input. */
  keyOf(token: string): Promise<string> {
    return signingInputDigest(token);
  }

  /**
   * `fetch`'s answer, shared by every caller that asks for the same `key`
   * while it is under way: a burst of requests with a new token costs one
   * call to each source, not one each. The shared call is forgotten once it
   * settles, so a failed one is tried again by the next request.
   */
  fetchOnce(
    key: string,
    fetch: () => Promise<Readonly<Record<string, unknown>>>
  ): Promise<Readonly<Record<string, unknown>>> {
    const pending = this.#pending.get(key);
    if (pending !== undefined) {
      return pending;
    }
    const started = fetch();
    this.#pending.set(key, started);
    const forget = (): void => {
      this.#pending.delete(key);
    };
    started.then(forget, forget);
    return started;
  }

  /**
   * The kept signature, as {@link PqcPolicy.verify} reads a transport, an
   * empty one for a token no source had a signature for, or `undefined`.
   */
  get(key: string): Readonly<Record<string, unknown>> | undefined {
    const entry = this.#entries.get(key);
    if (entry === undefined) {
      return undefined;
    }
    if (entry.expiresAtMs <= Date.now()) {
      this.#entries.delete(key);
      return undefined;
    }
    return entry.transport;
  }

  /**
   * Keep the signature of `transport`, which verified, until `expiresAt`
   * (the token's `exp`, in seconds), in place of whatever is kept. A token
   * without `exp` is not kept. At capacity, the entry kept longest goes
   * first.
   */
  set(
    key: string,
    transport: Readonly<Record<string, unknown>>,
    expiresAt: number | undefined
  ): void {
    const signature = transport['pqc_signature'];
    if (expiresAt === undefined || typeof signature !== 'string') {
      return;
    }
    const pqcAlg = transport['pqc_alg'];
    this.#keep(key, {
      transport: { pqc_signature: signature, ...(pqcAlg === undefined ? {} : { pqc_alg: pqcAlg }) },
      expiresAtMs: expiresAt * 1000,
    });
  }

  /**
   * Keep a source's answer for the token until `expiresAt` (the token's
   * `exp`, in seconds), verified or not: its signature, or that it had none,
   * so the token is refused without asking again. Nothing kept is replaced:
   * a signature a concurrent request's `PQC-Signature` field verified stays.
   * A token without `exp` is not kept.
   */
  keepAnswer(
    key: string,
    transport: Readonly<Record<string, unknown>>,
    expiresAt: number | undefined
  ): void {
    if (expiresAt === undefined || this.get(key) !== undefined) {
      return;
    }
    if (carriesSignature(transport)) {
      this.set(key, transport, expiresAt);
      return;
    }
    this.#keep(key, { transport: MISSING, expiresAtMs: expiresAt * 1000 });
  }

  /** Keep `entry` under `key`; at capacity, the entry kept longest goes first. */
  #keep(
    key: string,
    entry: { readonly transport: Readonly<Record<string, unknown>>; readonly expiresAtMs: number }
  ): void {
    this.#entries.delete(key);
    while (this.#entries.size >= this.#maxEntries) {
      const oldest = this.#entries.keys().next();
      if (oldest.done === true) break;
      this.#entries.delete(oldest.value);
    }
    this.#entries.set(key, entry);
  }

  /** How many signatures are kept. */
  get size(): number {
    return this.#entries.size;
  }
}

/** Unpadded base64url (RFC 4648 §5), the alphabet only. */
const BASE64URL = /^[A-Za-z0-9_-]+$/;

/**
 * Decode `value` as unpadded base64url of at most `maxBytes` bytes, or
 * `undefined` when it is anything else. The length is bounded before
 * decoding, so an oversized value costs nothing.
 */
function decodeBase64Url(value: unknown, maxBytes: number): Uint8Array | undefined {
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
