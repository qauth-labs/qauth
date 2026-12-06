import { createHash } from 'node:crypto';

import {
  HYBRID_CLASSICAL_ALGORITHMS,
  type HybridClassicalAlgorithm,
  isHybridClassicalAlgorithm,
  type SignatureAlgorithm,
} from './algorithms';
import { getSignatureBackend } from './backend-registry';
import { CryptoVerificationError } from './errors';
import {
  assertsPqc,
  isPqcAlgorithm,
  PQC_HEADER_ALG_MEMBER,
  PQC_HEADER_KID_MEMBER,
  PQC_HEADER_VERSION_MEMBER,
  PQC_PARALLEL_HYBRID_ID,
  type PqcAlgorithm,
} from './hybrid-constants';
import type { MlDsaKey, SigningKey } from './keys';
import { sign, type SignOptions, type VerifyOptions, verifyWithHeader } from './signing';

/**
 * Hybrid PQC signing (ADR-005, #245): a DETACHED PARALLEL signature combining a
 * classical signature (compatibility) with an ML-DSA signature
 * (forward security): ML-DSA-65, or ML-DSA-87 since #1198. The parameter set is
 * the ML-DSA key's, and the signed `pqc_alg` names it. The classical half is
 * Ed25519 (`EdDSA`) or, since #1245, ECDSA P-384 (`ES384`): the classical
 * key's algorithm, which the JWS `alg` names. The carrier's members mean the
 * same under both (ADR-022 §5). Where this text says Ed25519, read either.
 *
 * ## Wire shape (the compatibility guarantee)
 *
 * A hybrid token IS an ordinary Ed25519 compact JWS produced by the existing
 * {@link sign} path — a stock JOSE verifier validates `token` byte-for-byte and
 * ignores the extra NON-critical `pqc_ver`/`pqc_alg`/`pqc_kid` protected-header
 * members (#245 AC#2: classical-only verifiers keep working with zero changes).
 * `pqc_ver` names the carrier's versioned identifier,
 * `urn:qauth:jws:parallel-hybrid:v1-rc.0` (#740, ADR-018 §5). The
 * ML-DSA signature covers the IDENTICAL JWS signing-input and is carried
 * ALONGSIDE in {@link HybridSignedToken.pqcSignature}, NEVER inside the compact
 * string. A PQC-capable verifier checks both components.
 *
 * ## What this is NOT
 *
 * This deliberately deviates from the strict single-alg-id + concatenated
 * composite of the LAMPS / `draft-ietf-jose-pq-composite-sigs` line of drafts
 * (which a stock verifier cannot parse,
 * violating AC#2). A CLASSICAL verifier cannot be forced to reject a stripped
 * token, because `pqc_alg` must stay non-critical for it to keep working.
 *
 * A PQC-AWARE verifier, however, does not get that latitude: since #275 (#248
 * finding F1) {@link verifyHybrid} treats a PRESENT, Ed25519-SIGNED PQC
 * assertion as BINDING — the detached signature must then be present and valid
 * regardless of the `requirePqc` flag. Since #740 the assertion is any of the
 * three members, and it binds as a whole: the version must be one this code
 * knows and the algorithm one it supports. Downgrade resistance is therefore an
 * ISSUER-SIGNED control on this code path, not a per-call policy toggle;
 * `requirePqc` only governs tokens whose issuer made no PQC assertion at all.
 * Against an attacker who can forge the classical signature, only
 * `requirePqc` helps: such an attacker forges a header with no PQC member.
 */
export interface HybridSigningKey {
  /** Classical private key (existing JWT signing key), of {@link classicalAlg}. */
  ed: SigningKey;
  /**
   * The algorithm of {@link ed}, the JWS `alg` of the token: `EdDSA` (the
   * default, for an Ed25519 key) or `ES384` (a P-384 key, #1245).
   */
  classicalAlg?: HybridClassicalAlgorithm;
  /**
   * ML-DSA private key (#243 backend / #244 native) of either parameter set:
   * its `alg` is the `pqc_alg` the token is signed with (#1198).
   */
  mlDsa: MlDsaKey;
  /** Optional classical key id, stamped into the protected header. */
  edKid?: string;
  /** Optional ML-DSA key id, stamped as `pqc_kid` for JWKS resolution (#246). */
  mlDsaKid?: string;
}

/**
 * Resolves the ML-DSA public key to verify with, from the key id and the
 * parameter set the ISSUER SIGNED into the `pqc_kid` and `pqc_alg`
 * protected-header members (#248 F5, #1198).
 *
 * Both arguments are always the values read from the Ed25519-verified
 * protected header — never an unauthenticated transport field — so an attacker
 * cannot steer verification at a key of their choosing. Return `undefined` when
 * the kid is unknown, or names a key of another parameter set;
 * {@link verifyHybrid} then fails closed. It refuses a resolved key of another
 * parameter set than `signedPqcAlg` itself as well.
 *
 * @param signedPqcKid - Verified `pqc_kid`, or `undefined` when the issuer
 *   stamped no key id (single-active-key deployments).
 * @param signedPqcAlg - Verified `pqc_alg`: the parameter set the key must be of.
 */
export type MlDsaKeyResolver = (
  signedPqcKid: string | undefined,
  signedPqcAlg: PqcAlgorithm
) => MlDsaKey | undefined | Promise<MlDsaKey | undefined>;

export interface HybridVerifyKey {
  /**
   * Classical public key: Ed25519 or, since #1245, P-384. The token's `alg`
   * must be the key's own algorithm (`EdDSA` or `ES384`); `jose` refuses a
   * key of another type, so the header cannot steer the key into another
   * primitive.
   */
  ed: SigningKey;
  /**
   * ML-DSA public key, or a {@link MlDsaKeyResolver} invoked with the SIGNED
   * `pqc_kid` and `pqc_alg`. Pass a resolver whenever more than one ML-DSA key
   * may be active (rotation, multi-issuer JWKS); a bare key is the
   * single-active-key case, and it must be of the signed `pqc_alg`.
   */
  mlDsa: MlDsaKey | MlDsaKeyResolver;
}

/**
 * The operator-enabled signature algorithms (`SIGNING_ALGORITHM_MODE`, threaded
 * from `cryptoEnv.enabledSignatureAlgorithms`) that gate the PQC component.
 *
 * REQUIRED, never defaulted (#248 F7/F11): the hybrid path previously reached
 * for the noble backend directly, which both bypassed the operator allowlist —
 * a deployment running `SIGNING_ALGORITHM_MODE=ed25519` would still emit ML-DSA
 * signatures — and made the native backend unreachable. Routing through
 * {@link getSignatureBackend} makes the allowlist authoritative and lets a
 * registered native backend serve the same call sites.
 */
export interface PqcBackendSelection {
  /** Operator-enabled algorithms; the ML-DSA parameter set in use must be among them. */
  enabledSignatureAlgorithms: readonly SignatureAlgorithm[];
}

export interface HybridSignedToken {
  /** The classical Ed25519 compact JWS — a complete, stock-verifiable token. */
  token: string;
  /** base64url detached ML-DSA signature over `token`'s JWS signing-input. */
  pqcSignature: string;
  /**
   * The parallel PQC algorithm (`ML-DSA-65` or `ML-DSA-87`). This is an UNAUTHENTICATED
   * transport hint: {@link verifyHybrid} cross-checks it against the signed
   * `pqc_alg` protected-header member and rejects on mismatch. Never use it to
   * negotiate an algorithm on its own.
   *
   * There is deliberately NO `pqcKid` companion field (#248 F5): a key id that
   * drives key resolution must come from the signed header, so carrying an
   * unsigned copy would only invite misuse.
   */
  pqcAlg: PqcAlgorithm;
}

/**
 * The JWS signing-input of a compact JWS: the `base64url(header).base64url(payload)`
 * prefix (RFC 7515 §5.1) as UTF-8 bytes — the EXACT preimage the JWS signature
 * covers. Both the Ed25519 and ML-DSA signatures sign this, so any header/payload
 * mutation breaks both and neither can be swapped.
 */
export function extractJwsSigningInput(compactJws: string): Uint8Array {
  const lastDot = compactJws.lastIndexOf('.');
  if (lastDot <= 0) {
    throw new CryptoVerificationError('invalid', { detail: 'not a compact JWS' });
  }
  return new TextEncoder().encode(compactJws.slice(0, lastDot));
}

/**
 * The digest a hybrid token's detached signature is kept and served under
 * (ADR-022 §2): the SHA-256 of the token's JWS Signing Input
 * ({@link extractJwsSigningInput}), base64url without padding, 43 characters.
 *
 * It names exactly one JWS: the signing input is the bytes both signatures
 * cover, so a token whose header or payload differs by one byte has another
 * digest. It reveals nothing of the token, and a party without the token
 * cannot compute it.
 *
 * @throws CryptoVerificationError when `compactJws` is not a compact JWS
 */
export function jwsSigningInputDigest(compactJws: string): string {
  return createHash('sha256').update(extractJwsSigningInput(compactJws)).digest('base64url');
}

/**
 * A digest as {@link jwsSigningInputDigest} spells it: 43 base64url characters,
 * the last of which carries only the 4 bits that remain of the 256 (RFC 4648
 * §3.5), so every 32-byte value has exactly one spelling that matches.
 */
export const JWS_SIGNING_INPUT_DIGEST_PATTERN = /^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/;

/** Whether `value` is a digest as {@link jwsSigningInputDigest} spells it. */
export function isJwsSigningInputDigest(value: string): boolean {
  return JWS_SIGNING_INPUT_DIGEST_PATTERN.test(value);
}

/**
 * Produce a hybrid-signed token: an Ed25519 compact JWS with `kid`/`pqc_ver`/
 * `pqc_alg`/`pqc_kid` in its (signed) protected header, plus a detached ML-DSA
 * signature over the same signing-input, under the parameter set of
 * `keys.mlDsa`, which `pqc_alg` names.
 */
export async function signHybrid(
  claims: Record<string, unknown>,
  keys: HybridSigningKey,
  options: SignOptions & PqcBackendSelection
): Promise<HybridSignedToken> {
  // The key's own parameter set, checked before anything is signed: a key of
  // a set the carrier does not name must never produce a token.
  const pqcAlg = keys.mlDsa.alg;
  if (!isPqcAlgorithm(pqcAlg)) {
    throw new Error(`signHybrid: '${String(pqcAlg)}' is not an ML-DSA parameter set`);
  }
  const classicalAlg = keys.classicalAlg ?? 'EdDSA';
  if (!isHybridClassicalAlgorithm(classicalAlg)) {
    throw new Error(
      `signHybrid: '${String(classicalAlg)}' is not a classical algorithm of a hybrid token ` +
        `(${HYBRID_CLASSICAL_ALGORITHMS.join(', ')})`
    );
  }
  // Resolve BEFORE signing: a disabled parameter set must abort the whole
  // operation, never leave a classical-only token behind as a silent downgrade.
  const backend = getSignatureBackend(pqcAlg, options.enabledSignatureAlgorithms);
  const header: Record<string, unknown> = {
    [PQC_HEADER_VERSION_MEMBER]: PQC_PARALLEL_HYBRID_ID,
    [PQC_HEADER_ALG_MEMBER]: pqcAlg,
  };
  if (keys.edKid !== undefined) header['kid'] = keys.edKid;
  if (keys.mlDsaKid !== undefined) header[PQC_HEADER_KID_MEMBER] = keys.mlDsaKid;

  const token = await sign(claims, keys.ed, classicalAlg, { ...options, header });
  const signingInput = extractJwsSigningInput(token);
  const pqcSignature = Buffer.from(backend.sign(keys.mlDsa, signingInput)).toString('base64url');

  // The key id is deliberately NOT echoed as an unsigned transport field: the
  // authoritative copy is the `pqc_kid` member inside the Ed25519-signed
  // protected header, which is what verifyHybrid resolves keys from (#248 F5).
  return { token, pqcSignature, pqcAlg };
}

/**
 * Verify a hybrid token. Always verifies the classical Ed25519 component
 * (`token`), then applies the PQC policy below and returns the verified claims.
 *
 * ## Downgrade resistance is ISSUER-SIGNED (#248 F1)
 *
 * Every PQC decision is driven by the Ed25519-AUTHENTICATED protected header,
 * never by the unsigned transport fields of {@link HybridSignedToken}:
 *
 * - **Any signed `pqc_ver`, `pqc_alg` or `pqc_kid` present** → BINDING,
 *   irrespective of `requirePqc` (#740 widened it from `pqc_alg` alone). The
 *   signed `pqc_ver` MUST be {@link PQC_PARALLEL_HYBRID_ID} and the signed
 *   `pqc_alg` one of `PQC_ALGORITHMS` (`ML-DSA-65`, `ML-DSA-87`); the
 *   detached signature MUST be present and valid under that parameter set,
 *   the ML-DSA key MUST be of it too (#1198), and `hybrid.pqcAlg` must match
 *   the signed value. Stripping `pqcSignature`
 *   off such a token is rejected even with `requirePqc: false` — an attacker
 *   cannot strip their way back to classical-only. A version this code does
 *   not know is refused, not read as classical: the issuer asserted rules it
 *   cannot check.
 * - **None of them signed** → the issuer asserted nothing post-quantum. With
 *   `requirePqc: true` the token is rejected; otherwise it verifies as an
 *   ordinary Ed25519 token. Any attached `pqcSignature` is IGNORED, because
 *   nothing the issuer signed vouches for it.
 *
 * The ML-DSA key is resolved from the signed `pqc_kid` and `pqc_alg` (#248 F5)
 * when the caller supplies a {@link MlDsaKeyResolver}. A key of another
 * parameter set than the signed `pqc_alg` is refused (#1198), so a token that
 * names `ML-DSA-65` never verifies under an `ML-DSA-87` key, nor the reverse.
 *
 * @throws CryptoVerificationError if the classical component fails, if a signed
 * PQC assertion is unsatisfied (unknown version, unsupported algorithm,
 * absent/mismatched/invalid signature), if no ML-DSA key of the signed
 * `pqc_alg` resolves for the signed `pqc_kid`, or if `requirePqc` is set on a
 * token carrying no signed PQC assertion.
 */
export async function verifyHybrid(
  hybrid: HybridSignedToken,
  keys: HybridVerifyKey,
  options: VerifyOptions & PqcBackendSelection & { requirePqc: boolean }
): Promise<Record<string, unknown>> {
  // 1. Classical (Ed25519 or P-384) — covers the header (incl.
  //    pqc_ver/pqc_alg/pqc_kid) and the payload.
  //    `algorithms` is pinned AFTER the spread so a caller cannot inject `none`.
  //    Either classical algorithm of the carrier (#1245); the key decides
  //    which, since `jose` checks the key's type against the header `alg`.
  const { claims, protectedHeader } = await verifyWithHeader(hybrid.token, keys.ed, {
    ...options,
    algorithms: [...HYBRID_CLASSICAL_ALGORITHMS],
  });

  // 2. Read the issuer's PQC assertion from the AUTHENTICATED header only.
  const hasPqcSignature = typeof hybrid.pqcSignature === 'string' && hybrid.pqcSignature.length > 0;

  if (!assertsPqc(protectedHeader)) {
    // No issuer-signed PQC assertion. An attached signature is unvouched-for,
    // so it can neither be trusted nor satisfy a `requirePqc` policy.
    if (options.requirePqc) {
      throw new CryptoVerificationError('invalid', {
        detail: 'PQC signature required but the signed header asserts none (no pqc_ver/pqc_alg)',
      });
    }
    return claims;
  }

  // From here the issuer SIGNED a PQC assertion: it is binding as a whole.
  const signedVersion = protectedHeader[PQC_HEADER_VERSION_MEMBER];
  if (signedVersion !== PQC_PARALLEL_HYBRID_ID) {
    throw new CryptoVerificationError('invalid', {
      detail:
        signedVersion === undefined
          ? 'signed PQC header carries no pqc_ver'
          : `unsupported signed pqc_ver: ${String(signedVersion)}`,
    });
  }
  const signedPqcAlg = protectedHeader[PQC_HEADER_ALG_MEMBER];
  if (!isPqcAlgorithm(signedPqcAlg)) {
    throw new CryptoVerificationError('invalid', {
      detail: `unsupported signed pqc_alg: ${String(signedPqcAlg)}`,
    });
  }
  if (!hasPqcSignature) {
    throw new CryptoVerificationError('invalid', {
      detail: 'signed pqc_alg present but PQC signature absent (downgrade attempt)',
    });
  }
  // Cross-check the unsigned transport hint against the signed truth: they must
  // agree, so a mismatched hint can never route verification elsewhere.
  if (hybrid.pqcAlg !== signedPqcAlg) {
    throw new CryptoVerificationError('invalid', {
      detail: 'pqcAlg does not match the signed pqc_alg header',
    });
  }

  // 3. Resolve the ML-DSA key from the SIGNED pqc_kid and pqc_alg (#248 F5).
  const signedPqcKid = protectedHeader[PQC_HEADER_KID_MEMBER];
  if (signedPqcKid !== undefined && typeof signedPqcKid !== 'string') {
    throw new CryptoVerificationError('invalid', {
      detail: 'signed pqc_kid is not a string',
    });
  }
  // The resolver is caller-supplied and may reach a JWKS cache, a database, or
  // the network, so it can reject with anything. Normalise to a verification
  // failure: an unresolvable key is a token we cannot verify, and callers must
  // not have to distinguish that from any other verification error.
  let mlDsaKey: MlDsaKey | undefined;
  try {
    mlDsaKey =
      typeof keys.mlDsa === 'function' ? await keys.mlDsa(signedPqcKid, signedPqcAlg) : keys.mlDsa;
  } catch (cause) {
    throw new CryptoVerificationError('invalid', {
      detail: `failed to resolve an ${signedPqcAlg} key for the signed pqc_kid`,
      cause,
    });
  }
  if (mlDsaKey === undefined) {
    throw new CryptoVerificationError('invalid', {
      detail: `no ${signedPqcAlg} key resolved for the signed pqc_kid`,
    });
  }
  // The signed pqc_alg names the parameter set, and the key must be of it
  // (#1198): a token that names ML-DSA-65 is never checked with an ML-DSA-87
  // key, nor the reverse, whatever key the caller handed in or resolved.
  if (mlDsaKey.alg !== signedPqcAlg) {
    throw new CryptoVerificationError('invalid', {
      detail: `the signed pqc_alg is ${signedPqcAlg}, but the key for its pqc_kid is ${String(mlDsaKey.alg)}`,
    });
  }

  // Resolved OUTSIDE the try below on purpose: a disabled parameter set is an
  // OPERATOR MISCONFIGURATION (SIGNING_ALGORITHM_MODE), not a bad token, and
  // must keep propagating as itself. Normalising it into a verification error
  // would tell an operator their tokens are invalid when their allowlist is
  // wrong — and would silently defeat the F7/F11 refusal test.
  const backend = getSignatureBackend(signedPqcAlg, options.enabledSignatureAlgorithms);

  const signingInput = extractJwsSigningInput(hybrid.token);
  const signatureBytes = new Uint8Array(Buffer.from(hybrid.pqcSignature, 'base64url'));
  // The cross product of #275 and #276: the key comes from the SIGNED pqc_kid
  // (F5), and the backend from the operator allowlist (F7/F11). Taking either
  // branch's line alone silently drops the other's control.
  //
  // The noble backend throws CryptoVerificationError already, but a REGISTERED
  // backend (the native #244 addon, or any third-party one) is outside our
  // control, so normalise anything else it throws.
  try {
    backend.verify(mlDsaKey, signingInput, signatureBytes);
  } catch (cause) {
    if (cause instanceof CryptoVerificationError) throw cause;
    throw new CryptoVerificationError('invalid', {
      detail: `${signedPqcAlg} signature verification failed`,
      cause,
    });
  }

  return claims;
}
