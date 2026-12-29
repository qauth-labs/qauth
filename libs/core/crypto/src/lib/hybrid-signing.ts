import { createHash } from 'node:crypto';

import {
  HYBRID_CLASSICAL_ALGORITHMS,
  type HybridClassicalAlgorithm,
  isHybridClassicalAlgorithm,
  type SignatureAlgorithm,
} from './algorithms';
import { getSignatureBackend } from './backend-registry';
import { decodeCanonicalBase64url } from './base64url';
import { CryptoVerificationError } from './errors';
import {
  assertsPqc,
  assertsPqcHbs,
  isPqcAlgorithm,
  isPqcHbsAlgorithm,
  isPqcParallelHybridId,
  PQC_HBS_HEADER_ALG_MEMBER,
  PQC_HBS_HEADER_KID_MEMBER,
  PQC_HEADER_ALG_MEMBER,
  PQC_HEADER_KID_MEMBER,
  PQC_HEADER_VERSION_MEMBER,
  PQC_PARALLEL_HYBRID_ID,
  PQC_PARALLEL_HYBRID_ID_V1_RC_0,
  type PqcAlgorithm,
  type PqcHbsAlgorithm,
  type PqcParallelHybridId,
} from './hybrid-constants';
import {
  type MlDsaKey,
  type SigningKey,
  SLH_DSA_LENGTHS,
  SlhDsaKey,
} from './keys';
import {
  sign,
  type SignOptions,
  type VerifyOptions,
  verifyWithHeader,
} from './signing';

/**
 * Hybrid PQC signing (ADR-005, #245): a DETACHED PARALLEL signature combining a
 * classical signature (compatibility) with an ML-DSA signature
 * (forward security): ML-DSA-65, or ML-DSA-87 since #1198. The parameter set is
 * the ML-DSA key's, and the signed `pqc_alg` names it. The classical half is
 * Ed25519 (`EdDSA`) or, since #1245, ECDSA P-384 (`ES384`): the classical
 * key's algorithm, which the JWS `alg` names. The carrier's members mean the
 * same under both (ADR-022 §5). Where this text says Ed25519, read either.
 *
 * Since #1247 a token may carry a THIRD signature, a hash-based one:
 * SLH-DSA-SHA2-128f (FIPS 205), detached like the ML-DSA one and over the same
 * JWS Signing Input, named by the signed `pqc_hbs_alg` and `pqc_hbs_kid`
 * members (ADR-022, the 2026-12-05 amendment). Such a token carries the
 * carrier version `urn:qauth:jws:parallel-hybrid:v1-rc.1`; one without it
 * keeps `v1-rc.0`. The hash-based signature is added to the ML-DSA one,
 * never in place of it.
 *
 * ## Wire shape (the compatibility guarantee)
 *
 * A hybrid token IS an ordinary Ed25519 compact JWS produced by the existing
 * {@link sign} path — a stock JOSE verifier validates `token` byte-for-byte and
 * ignores the extra NON-critical `pqc_ver`/`pqc_alg`/`pqc_kid` protected-header
 * members (#245 AC#2: classical-only verifiers keep working with zero changes).
 * `pqc_ver` names the carrier's versioned identifier,
 * `urn:qauth:jws:parallel-hybrid:v1-rc.0`, or `v1-rc.1` with the hash-based
 * signature (#740, #1247, ADR-018 §5). The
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
  /**
   * The hash-based second signature's private key and its key id (#1247,
   * ADR-022, the 2026-12-05 amendment). When given, the token carries
   * `pqc_ver` `v1-rc.1`, `pqc_hbs_alg` (the key's parameter set) and
   * `pqc_hbs_kid`, and {@link HybridSignedToken.pqcHbsSignature}. Omitted,
   * the token is a `v1-rc.0` token as before. The key id is required:
   * every verifier refuses a hash-based signature it cannot find the key of.
   */
  slhDsa?: HybridHbsSigningKey;
}

/** The SLH-DSA half of a {@link HybridSigningKey} (#1247). */
export interface HybridHbsSigningKey {
  /** A private SLH-DSA key of a `pqc_hbs_alg` the carrier takes. */
  key: SlhDsaKey;
  /** Its key id in the JWKS, stamped as `pqc_hbs_kid`. */
  kid: string;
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

/**
 * Resolves the SLH-DSA public key of a token's hash-based signature from the
 * key id and the parameter set the ISSUER SIGNED into `pqc_hbs_kid` and
 * `pqc_hbs_alg` (#1247), as {@link MlDsaKeyResolver} does for ML-DSA. Return
 * the one key of the set with that kid and that `alg`, or `undefined`;
 * {@link verifyHybrid} then fails closed.
 *
 * @param signedHbsKid - Verified `pqc_hbs_kid`: always present, since a
 *   header that asserts the hash-based signature without one is refused.
 * @param signedHbsAlg - Verified `pqc_hbs_alg`: the parameter set the key must be of.
 */
export type SlhDsaKeyResolver = (
  signedHbsKid: string,
  signedHbsAlg: PqcHbsAlgorithm
) => SlhDsaKey | undefined | Promise<SlhDsaKey | undefined>;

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
  /**
   * SLH-DSA public key, or a {@link SlhDsaKeyResolver} invoked with the SIGNED
   * `pqc_hbs_kid` and `pqc_hbs_alg` (#1247). Without it, a token whose header
   * asserts the hash-based signature is refused: the assertion binds, and a
   * verifier that cannot check the signature does not accept the token.
   */
  slhDsa?: SlhDsaKey | SlhDsaKeyResolver;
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
  /**
   * base64url detached SLH-DSA signature over the same JWS signing-input
   * (#1247): 17088 bytes for SLH-DSA-SHA2-128f. Present when the token was
   * signed with an SLH-DSA key, which its signed `pqc_hbs_alg` says.
   */
  pqcHbsSignature?: string;
  /**
   * The hash-based algorithm, an UNAUTHENTICATED transport hint like
   * {@link pqcAlg}: {@link verifyHybrid} refuses the token when it is present
   * and differs from the signed `pqc_hbs_alg`. Absent, the signed value
   * alone decides. There is no transport key id either, for the reason
   * {@link pqcAlg} gives.
   */
  pqcHbsAlg?: PqcHbsAlgorithm;
}

/**
 * The JWS signing-input of a compact JWS: the `base64url(header).base64url(payload)`
 * prefix (RFC 7515 §5.1) as UTF-8 bytes — the EXACT preimage the JWS signature
 * covers. The Ed25519, the ML-DSA and (#1247) the SLH-DSA signatures all sign
 * this, so any header/payload mutation breaks every one and none can be swapped.
 */
export function extractJwsSigningInput(compactJws: string): Uint8Array {
  const lastDot = compactJws.lastIndexOf('.');
  if (lastDot <= 0) {
    throw new CryptoVerificationError('invalid', {
      detail: 'not a compact JWS',
    });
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
  return createHash('sha256')
    .update(extractJwsSigningInput(compactJws))
    .digest('base64url');
}

/**
 * A digest as {@link jwsSigningInputDigest} spells it: 43 base64url characters,
 * the last of which carries only the 4 bits that remain of the 256 (RFC 4648
 * §3.5), so every 32-byte value has exactly one spelling that matches.
 */
export const JWS_SIGNING_INPUT_DIGEST_PATTERN =
  /^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/;

/** Whether `value` is a digest as {@link jwsSigningInputDigest} spells it. */
export function isJwsSigningInputDigest(value: string): boolean {
  return JWS_SIGNING_INPUT_DIGEST_PATTERN.test(value);
}

/**
 * Produce a hybrid-signed token: an Ed25519 compact JWS with `kid`/`pqc_ver`/
 * `pqc_alg`/`pqc_kid` in its (signed) protected header, plus a detached ML-DSA
 * signature over the same signing-input, under the parameter set of
 * `keys.mlDsa`, which `pqc_alg` names.
 *
 * With `keys.slhDsa` (#1247) the header also carries `pqc_hbs_alg` and
 * `pqc_hbs_kid`, `pqc_ver` is `v1-rc.1`, and a detached SLH-DSA signature over
 * the same signing-input comes back as `pqcHbsSignature`. It is signed
 * asynchronously, through the SLH-DSA backend the registry resolves, so the
 * server can run it on its own pool (#1248). Without `keys.slhDsa`, `pqc_ver`
 * stays `v1-rc.0` (ADR-022, the 2026-12-05 amendment): a verifier of
 * `v1-rc.0` keeps accepting every token that has no hash-based signature.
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
    throw new Error(
      `signHybrid: '${String(pqcAlg)}' is not an ML-DSA parameter set`
    );
  }
  const classicalAlg = keys.classicalAlg ?? 'EdDSA';
  if (!isHybridClassicalAlgorithm(classicalAlg)) {
    throw new Error(
      `signHybrid: '${String(classicalAlg)}' is not a classical algorithm of a hybrid token ` +
        `(${HYBRID_CLASSICAL_ALGORITHMS.join(', ')})`
    );
  }
  const hbs = keys.slhDsa;
  if (hbs !== undefined) {
    if (!(hbs.key instanceof SlhDsaKey) || !isPqcHbsAlgorithm(hbs.key.alg)) {
      throw new Error(
        `signHybrid: '${String((hbs.key as { alg?: unknown } | undefined)?.alg)}' is not a hash-based algorithm of the carrier`
      );
    }
    if (typeof hbs.kid !== 'string' || hbs.kid.length === 0) {
      throw new Error(
        'signHybrid: the SLH-DSA key needs its key id, stamped as pqc_hbs_kid'
      );
    }
    // ADR-022: a header with the hash-based members carries the ML-DSA ones
    // too, and its key ids are always present (§5).
    if (typeof keys.mlDsaKid !== 'string' || keys.mlDsaKid.length === 0) {
      throw new Error(
        'signHybrid: a token with the hash-based signature needs the ML-DSA key id, stamped as pqc_kid'
      );
    }
  }
  // Resolve BEFORE signing: a disabled parameter set must abort the whole
  // operation, never leave a classical-only token behind as a silent downgrade.
  // The same holds for the hash-based one: a token never goes out without a
  // signature its keys name.
  const backend = getSignatureBackend(
    pqcAlg,
    options.enabledSignatureAlgorithms
  );
  const hbsSigner =
    hbs === undefined
      ? undefined
      : {
          ...hbs,
          alg: hbs.key.alg,
          backend: getSignatureBackend(
            hbs.key.alg,
            options.enabledSignatureAlgorithms
          ),
        };
  const header: Record<string, unknown> = {
    // v1-rc.1 only on a token that carries the hash-based signature (ADR-022).
    [PQC_HEADER_VERSION_MEMBER]:
      hbsSigner === undefined
        ? PQC_PARALLEL_HYBRID_ID_V1_RC_0
        : PQC_PARALLEL_HYBRID_ID,
    [PQC_HEADER_ALG_MEMBER]: pqcAlg,
  };
  if (keys.edKid !== undefined) header['kid'] = keys.edKid;
  if (keys.mlDsaKid !== undefined)
    header[PQC_HEADER_KID_MEMBER] = keys.mlDsaKid;
  if (hbsSigner !== undefined) {
    header[PQC_HBS_HEADER_ALG_MEMBER] = hbsSigner.alg;
    header[PQC_HBS_HEADER_KID_MEMBER] = hbsSigner.kid;
  }

  const token = await sign(claims, keys.ed, classicalAlg, {
    ...options,
    header,
  });
  const signingInput = extractJwsSigningInput(token);
  const pqcSignature = Buffer.from(
    backend.sign(keys.mlDsa, signingInput)
  ).toString('base64url');

  // The key ids are deliberately NOT echoed as unsigned transport fields: the
  // authoritative copies are `pqc_kid` and `pqc_hbs_kid` inside the
  // Ed25519-signed protected header, which is what verifyHybrid resolves keys
  // from (#248 F5).
  if (hbsSigner === undefined) return { token, pqcSignature, pqcAlg };
  const pqcHbsSignature = Buffer.from(
    await hbsSigner.backend.sign(hbsSigner.key, signingInput)
  ).toString('base64url');
  return {
    token,
    pqcSignature,
    pqcAlg,
    pqcHbsSignature,
    pqcHbsAlg: hbsSigner.alg,
  };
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
 * - **Any signed `pqc_ver`, `pqc_alg`, `pqc_kid`, `pqc_hbs_alg` or
 *   `pqc_hbs_kid` present** → BINDING, irrespective of `requirePqc` (#740
 *   widened it from `pqc_alg` alone, #1247 added the hash-based members). The
 *   signed `pqc_ver` MUST be `v1-rc.0` or `v1-rc.1`
 *   ({@link PQC_PARALLEL_HYBRID_ID_V1_RC_0}, {@link PQC_PARALLEL_HYBRID_ID}),
 *   a `v1-rc.0` header MUST carry no `pqc_hbs_*` member, and the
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
 * ## The hash-based signature (#1247, ADR-022, the 2026-12-05 amendment)
 *
 * Checked after the ML-DSA one, which it never replaces:
 *
 * - **The header carries `pqc_hbs_alg` or `pqc_hbs_kid`** → it asserts the
 *   hash-based signature, and the assertion binds like the ML-DSA one: both
 *   members MUST be present, `pqc_hbs_alg` one of `PQC_HBS_ALGORITHMS`
 *   (`SLH-DSA-SHA2-128f`); `pqcHbsSignature` MUST be present and of the
 *   set's length (17088 bytes); `pqcHbsAlg`, when the transport reports it,
 *   MUST equal the signed `pqc_hbs_alg`; exactly one key of that set MUST
 *   resolve for the signed `pqc_hbs_kid`; and the signature MUST verify over
 *   the same JWS Signing Input, pure SLH-DSA with the empty context.
 * - **It carries neither** → the token verifies on its ML-DSA signature,
 *   unless `requirePqcHbs` is set. A verifier that knows the issuer signs
 *   with an SLH-DSA key sets it; otherwise an attacker who forged the
 *   classical and the ML-DSA signatures would simply leave the members out.
 *   `requirePqcHbs` implies `requirePqc`.
 *
 * The version never decides whether the hash-based signature is required:
 * a `v1-rc.1` header without the members is accepted where the policy
 * allows it. The policy decides.
 *
 * @throws CryptoVerificationError if the classical component fails, if a signed
 * PQC assertion is unsatisfied (unknown version, unsupported algorithm,
 * absent/mismatched/invalid signature), if no ML-DSA key of the signed
 * `pqc_alg` resolves for the signed `pqc_kid`, or no SLH-DSA key of the signed
 * `pqc_hbs_alg` for the signed `pqc_hbs_kid`, if `requirePqc` or
 * `requirePqcHbs` is set on a token carrying no signed PQC assertion, or if
 * `requirePqcHbs` is set on a token whose header carries no `pqc_hbs_alg`.
 */
export async function verifyHybrid(
  hybrid: HybridSignedToken,
  keys: HybridVerifyKey,
  options: VerifyOptions & PqcBackendSelection & HybridVerifyPolicy
): Promise<Record<string, unknown>> {
  // 1. Classical (Ed25519 or P-384) — covers the header (incl.
  //    pqc_ver/pqc_alg/pqc_kid) and the payload.
  //    `algorithms` is pinned AFTER the spread so a caller cannot inject `none`.
  //    Either classical algorithm of the carrier (#1245); the key decides
  //    which, since `jose` checks the key's type against the header `alg`.
  const { claims, protectedHeader } = await verifyWithHeader(
    hybrid.token,
    keys.ed,
    {
      ...options,
      algorithms: (
        options.classicalAlgorithms ?? HYBRID_CLASSICAL_ALGORITHMS
      ).filter((algorithm) =>
        HYBRID_VERIFY_CLASSICAL_ALGORITHMS.includes(algorithm)
      ),
    }
  );

  // 2. Read the issuer's PQC assertion from the AUTHENTICATED header only.
  const hasPqcSignature =
    typeof hybrid.pqcSignature === 'string' && hybrid.pqcSignature.length > 0;

  if (!assertsPqc(protectedHeader)) {
    // No issuer-signed PQC assertion. An attached signature is unvouched-for,
    // so it can neither be trusted nor satisfy a `requirePqc` policy.
    if (options.requirePqc || options.requirePqcHbs === true) {
      throw new CryptoVerificationError('invalid', {
        detail:
          'PQC signature required but the signed header asserts none (no pqc_ver/pqc_alg)',
      });
    }
    return claims;
  }

  // From here the issuer SIGNED a PQC assertion: it is binding as a whole.
  const signedVersion = protectedHeader[PQC_HEADER_VERSION_MEMBER];
  if (
    !isPqcParallelHybridId(signedVersion) ||
    (options.pqcVersions !== undefined &&
      !options.pqcVersions.includes(signedVersion))
  ) {
    throw new CryptoVerificationError('invalid', {
      detail:
        signedVersion === undefined
          ? 'signed PQC header carries no pqc_ver'
          : `unsupported signed pqc_ver: ${typeof signedVersion === 'string' ? signedVersion : JSON.stringify(signedVersion)}`,
    });
  }
  // v1-rc.0 has no hash-based signature: a verifier of v1-rc.0 would ignore
  // the members, so a header that pairs them is refused (ADR-022).
  const assertsHbs = assertsPqcHbs(protectedHeader);
  if (signedVersion === PQC_PARALLEL_HYBRID_ID_V1_RC_0 && assertsHbs) {
    throw new CryptoVerificationError('invalid', {
      detail: `signed pqc_ver ${PQC_PARALLEL_HYBRID_ID_V1_RC_0} carries a hash-based signature member`,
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
      detail:
        'signed pqc_alg present but PQC signature absent (downgrade attempt)',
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
      typeof keys.mlDsa === 'function'
        ? await keys.mlDsa(signedPqcKid, signedPqcAlg)
        : keys.mlDsa;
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
  const backend = getSignatureBackend(
    signedPqcAlg,
    options.enabledSignatureAlgorithms
  );

  const signingInput = extractJwsSigningInput(hybrid.token);
  const signatureBytes = new Uint8Array(
    Buffer.from(hybrid.pqcSignature, 'base64url')
  );
  // The cross product of #275 and #276: the key comes from the SIGNED pqc_kid
  // (F5), and the backend from the operator allowlist (F7/F11). Taking either
  // branch's line alone silently drops the other's control.
  //
  // The noble backend throws CryptoVerificationError already, but a REGISTERED
  // backend (the native #244 addon, or any third-party one) is outside our
  // control, so normalise anything else it throws.
  // Awaited, so a registered backend whose verify rejects instead of
  // throwing refuses the token too.
  try {
    await backend.verify(mlDsaKey, signingInput, signatureBytes);
  } catch (cause) {
    if (cause instanceof CryptoVerificationError) throw cause;
    throw new CryptoVerificationError('invalid', {
      detail: `${signedPqcAlg} signature verification failed`,
      cause,
    });
  }

  // 4. The hash-based signature (#1247), after the ML-DSA one.
  if (!assertsHbs) {
    if (options.requirePqcHbs === true) {
      throw new CryptoVerificationError('invalid', {
        detail:
          'the hash-based signature is required but the signed header carries no pqc_hbs_alg',
      });
    }
    return claims;
  }
  await verifyHbsSignature(
    hybrid,
    keys,
    options,
    protectedHeader,
    signingInput
  );
  return claims;
}

/** The verifier's policy beside the verify options (#1247). */
export interface HybridVerifyPolicy {
  /**
   * Refuse a token whose signed header asserts no post-quantum signature.
   * Since #740 a header that asserts one binds whatever this says.
   */
  requirePqc: boolean;
  /**
   * Refuse a token whose signed header carries no `pqc_hbs_alg` (#1247,
   * ADR-022, the 2026-12-05 amendment): set it once the issuer signs with an
   * SLH-DSA key, which a verifier learns from its JWKS. It implies
   * {@link requirePqc}. Default `false`.
   */
  requirePqcHbs?: boolean;
  /**
   * The carrier versions this verifier accepts, a subset of
   * `PQC_PARALLEL_HYBRID_IDS` (the default). A signed `pqc_ver` outside
   * it is refused as an unsupported version. The server passes the versions
   * it signs, so its own check accepts no `v1-rc.1` token before #1248.
   */
  pqcVersions?: readonly PqcParallelHybridId[];
  /**
   * The classical algorithms the token's `alg` may be (#1235): EdDSA and
   * ES384 by default ({@link HYBRID_CLASSICAL_ALGORITHMS}), the classical
   * halves of an access token. The carrier allows any classical algorithm
   * (ADR-022 §5), so a verifier of an ID token, a logout token or a SET whose
   * key may be RS256, or of another issuer's token, names it here. Only the
   * four of {@link HybridVerifyClassicalAlgorithm} are let in, whatever the
   * list holds; `keys.ed` must still be a key of the token's `alg`.
   */
  classicalAlgorithms?: readonly HybridVerifyClassicalAlgorithm[];
}

/**
 * A classical algorithm {@link verifyHybrid} may let in (#1235): those of
 * {@link HYBRID_CLASSICAL_ALGORITHMS}; RS256, which an ID token, a logout
 * token or a SET of a realm with an RS256 key is signed with; and ES256,
 * which another issuer's token may be signed with.
 */
export type HybridVerifyClassicalAlgorithm =
  | HybridClassicalAlgorithm
  | 'RS256'
  | 'ES256';

/** Every algorithm {@link HybridVerifyPolicy.classicalAlgorithms} may name. */
const HYBRID_VERIFY_CLASSICAL_ALGORITHMS: readonly string[] = [
  ...HYBRID_CLASSICAL_ALGORITHMS,
  'RS256',
  'ES256',
];

/**
 * Check the hash-based signature of a token whose signed header asserts one,
 * in the order of the ADR-022 amendment: both members, the algorithm, the
 * signature's presence and length, the transport's algorithm, the key, then
 * the signature itself.
 */
async function verifyHbsSignature(
  hybrid: HybridSignedToken,
  keys: HybridVerifyKey,
  options: PqcBackendSelection,
  protectedHeader: Readonly<Record<string, unknown>>,
  signingInput: Uint8Array
): Promise<void> {
  const refuse = (detail: string, cause?: unknown): never => {
    throw new CryptoVerificationError('invalid', {
      detail,
      ...(cause === undefined ? {} : { cause }),
    });
  };
  const signedHbsAlg = protectedHeader[PQC_HBS_HEADER_ALG_MEMBER];
  if (!isPqcHbsAlgorithm(signedHbsAlg)) {
    return refuse(
      signedHbsAlg === undefined
        ? 'signed header asserts the hash-based signature but carries no pqc_hbs_alg'
        : `unsupported signed pqc_hbs_alg: ${typeof signedHbsAlg === 'string' ? signedHbsAlg : JSON.stringify(signedHbsAlg)}`
    );
  }
  const signedHbsKid = protectedHeader[PQC_HBS_HEADER_KID_MEMBER];
  if (typeof signedHbsKid !== 'string') {
    return refuse(
      signedHbsKid === undefined
        ? 'signed header asserts the hash-based signature but carries no pqc_hbs_kid'
        : 'signed pqc_hbs_kid is not a string'
    );
  }
  if (
    typeof hybrid.pqcHbsSignature !== 'string' ||
    hybrid.pqcHbsSignature.length === 0
  ) {
    return refuse(
      'signed pqc_hbs_alg present but the hash-based signature absent (downgrade attempt)'
    );
  }
  // Unpadded canonical base64url only, so one signature has one spelling
  // and every verifier reads the same bytes.
  let signatureBytes: Uint8Array;
  try {
    signatureBytes = new Uint8Array(
      decodeCanonicalBase64url(
        hybrid.pqcHbsSignature,
        `the ${signedHbsAlg} signature`
      )
    );
  } catch (cause) {
    return refuse(
      `${signedHbsAlg} signature verification failed: not canonical base64url`,
      cause
    );
  }
  const length = SLH_DSA_LENGTHS[signedHbsAlg].signature;
  if (signatureBytes.length !== length) {
    return refuse(
      `${signedHbsAlg} signature verification failed: ${signatureBytes.length} bytes, not ${length}`
    );
  }
  // The unsigned transport hint must agree with the signed truth when present.
  if (hybrid.pqcHbsAlg !== undefined && hybrid.pqcHbsAlg !== signedHbsAlg) {
    return refuse('pqcHbsAlg does not match the signed pqc_hbs_alg header');
  }

  // The key comes from the SIGNED pqc_hbs_kid and pqc_hbs_alg only. A resolver
  // may reject with anything: normalise it to a verification failure.
  let slhDsaKey: SlhDsaKey | undefined;
  try {
    slhDsaKey =
      typeof keys.slhDsa === 'function'
        ? await keys.slhDsa(signedHbsKid, signedHbsAlg)
        : keys.slhDsa;
  } catch (cause) {
    return refuse(
      `failed to resolve an ${signedHbsAlg} key for the signed pqc_hbs_kid`,
      cause
    );
  }
  if (slhDsaKey === undefined) {
    return refuse(`no ${signedHbsAlg} key resolved for the signed pqc_hbs_kid`);
  }
  if (!(slhDsaKey instanceof SlhDsaKey) || slhDsaKey.alg !== signedHbsAlg) {
    return refuse(
      `the signed pqc_hbs_alg is ${signedHbsAlg}, but the key for its pqc_hbs_kid is ${String((slhDsaKey as { alg?: unknown }).alg)}`
    );
  }

  // Outside the try below, as for ML-DSA: a disabled parameter set is an
  // operator's misconfiguration, not a bad token, and propagates as itself.
  const backend = getSignatureBackend(
    signedHbsAlg,
    options.enabledSignatureAlgorithms
  );
  // Awaited: #1248's signing pool may verify off the thread, and a rejection
  // must refuse the token, never pass it.
  try {
    await backend.verify(slhDsaKey, signingInput, signatureBytes);
  } catch (cause) {
    if (cause instanceof CryptoVerificationError) throw cause;
    return refuse(`${signedHbsAlg} signature verification failed`, cause);
  }
}
