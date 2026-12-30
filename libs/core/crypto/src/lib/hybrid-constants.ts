import type { MlDsaAlgorithm, SlhDsaAlgorithm } from './algorithms';

/**
 * Standards firewall for hybrid PQC signing (ADR-005, #245; corrected in #274).
 *
 * Every value that tracks an external JOSE specification lives HERE and only
 * here, so a specification bump is a single reviewed edit rather than a scatter
 * of magic strings. The hybrid feature is also flag-gated
 * (`HYBRID_SIGNING_ENABLED`, default off), so churn cannot affect a running
 * deployment.
 *
 * @remarks #274 corrected a mis-attribution: the AKP JWK shape and the
 * `ML-DSA-65` algorithm spelling were previously pinned to the *composite*
 * signature draft, which specifies the concatenated construction QAuth
 * deliberately does NOT implement (see `hybrid-signing.ts`). Both are in fact
 * governed by {@link PQC_JOSE_MLDSA_SPEC}. The emitted wire shape did not
 * change; only the citation was wrong.
 */

/**
 * The governing specification for the ML-DSA JOSE key representation QAuth
 * emits: `kty: 'AKP'`, the `pub` member, and the `ML-DSA-65` and `ML-DSA-87`
 * algorithm spellings.
 *
 * This is **RFC 9964**, "ML-DSA for JSON Object Signing and Encryption (JOSE)
 * and CBOR Object Signing and Encryption (COSE)" (Standards Track, May 2026).
 * It is the published successor to `draft-ietf-cose-dilithium`, whose final
 * revision was `-11`; the identifiers are therefore **stable and IANA
 * registered**, not draft-churn-prone. RFC 9964 registers `ML-DSA-44`,
 * `ML-DSA-65` and `ML-DSA-87` in the IANA "JSON Web Signature and Encryption
 * Algorithms" registry with usage location `alg`.
 *
 * @see https://www.rfc-editor.org/rfc/rfc9964.html
 */
export const PQC_JOSE_MLDSA_SPEC = 'RFC 9964' as const;

/**
 * The governing policy for JOSE algorithm identifiers: **RFC 9864**,
 * "Fully-Specified Algorithms for JSON Object Signing and Encryption (JOSE) and
 * CBOR Object Signing and Encryption (COSE)" (Proposed Standard, October 2025).
 *
 * `ML-DSA-65` is a fully-specified identifier in RFC 9864's sense: it names the
 * parameter set, so no companion curve/parameter member is needed to determine
 * the signing operation. This is why the AKP JWK carries a self-sufficient
 * `alg` rather than a polymorphic identifier plus a `crv`-style discriminator.
 *
 * @see https://www.rfc-editor.org/rfc/rfc9864.html
 */
export const PQC_JOSE_ALG_POLICY_SPEC = 'RFC 9864' as const;

/**
 * The document whose spelling QAuth's SLH-DSA algorithm name follows:
 * draft-ietf-cose-sphincs-plus `-13` (20 December 2026), "SLH-DSA for JOSE and
 * COSE" (#1247, ADR-022, the 2026-12-05 amendment). It registers
 * `SLH-DSA-SHA2-128s` and `SLH-DSA-SHAKE-128s` for RFC 9964's `AKP` keys, and
 * no fast set. `SLH-DSA-SHA2-128f` is FIPS 205's set in that spelling, which
 * Node.js 26 also writes in a JWK's `alg`. It is **not registered**: it stays
 * a QAuth value until IANA registers it, like the carrier's header names.
 *
 * @see https://datatracker.ietf.org/doc/draft-ietf-cose-sphincs-plus/13/
 */
export const PQC_JOSE_SLHDSA_SPEC = 'draft-ietf-cose-sphincs-plus-13' as const;

/**
 * The exact member set QAuth emits for a **public** ML-DSA AKP JWK.
 *
 * Per RFC 9964, `kty`, `alg` and `pub` are REQUIRED for AKP keys, and `priv`
 * MUST NOT be present in a public key. `use` is the ordinary RFC 7517 §4.2
 * member (RFC 9964 neither defines nor forbids it) and `kid` is RFC 7517 §4.5,
 * emitted only when the operator configured one.
 *
 * Asserted by the JWKS tests so that adding a member — in particular any
 * private component — is a deliberate, test-breaking change.
 */
export const PQC_AKP_PUBLIC_JWK_MEMBERS = [
  'kty',
  'pub',
  'use',
  'alg',
  'kid',
] as const;

/**
 * The versioned QAuth identifier of the detached-parallel hybrid carrier
 * (ADR-018 §3 and §5, #740): the rules a hybrid token follows, namely what the
 * detached signatures cover, how they are encoded and the binding rule of
 * `verifyHybrid`. Every hybrid token carries a version in the signed
 * {@link PQC_HEADER_VERSION_MEMBER}, so a verifier knows which rules apply.
 *
 * This is the current version, `v1-rc.1` (#1247, ADR-022, the 2026-12-05
 * amendment): the rules of {@link PQC_PARALLEL_HYBRID_ID_V1_RC_0} plus the
 * hash-based second signature, which {@link PQC_HBS_HEADER_ALG_MEMBER} and
 * {@link PQC_HBS_HEADER_KID_MEMBER} assert. A verifier of `v1-rc.0` would
 * ignore those members and accept a token whose hash-based signature it never
 * checked, so the change is breaking and raised the `rc` number.
 *
 * `signHybrid` stamps it only on a token that carries the hash-based
 * signature; a token without one keeps `v1-rc.0` (ADR-022), so no token
 * carries `v1-rc.1` before a realm signs with an SLH-DSA key.
 *
 * It is a release candidate until QAuth 1.0.0 (ADR-018 §5): a breaking change
 * to the carrier before then raises the `rc` number, and the release that ships
 * 1.0.0 drops the suffix. A standard identifier, once the Internet-Draft that
 * defines the carrier advances, can then sit beside it.
 */
export const PQC_PARALLEL_HYBRID_ID =
  'urn:qauth:jws:parallel-hybrid:v1-rc.1' as const;

/**
 * The carrier's first version, `v1-rc.0` (#740): one detached post-quantum
 * signature, ML-DSA. A hybrid token without the hash-based signature carries
 * it, and every verifier QAuth ships still accepts it (ADR-022, the 2026-12-05
 * amendment), but refuses a `v1-rc.0` header that carries a
 * {@link PQC_HBS_HEADER_MEMBERS} member. When they stop accepting it follows
 * ADR-018's rules for removed behaviour.
 */
export const PQC_PARALLEL_HYBRID_ID_V1_RC_0 =
  'urn:qauth:jws:parallel-hybrid:v1-rc.0' as const;

/** Every carrier version `verifyHybrid` accepts, oldest first. */
export const PQC_PARALLEL_HYBRID_IDS = [
  PQC_PARALLEL_HYBRID_ID_V1_RC_0,
  PQC_PARALLEL_HYBRID_ID,
] as const;

/** A carrier version of {@link PQC_PARALLEL_HYBRID_IDS}. */
export type PqcParallelHybridId = (typeof PQC_PARALLEL_HYBRID_IDS)[number];

/** Whether `value` is a carrier version of {@link PQC_PARALLEL_HYBRID_IDS}. */
export function isPqcParallelHybridId(
  value: unknown
): value is PqcParallelHybridId {
  return (
    typeof value === 'string' &&
    (PQC_PARALLEL_HYBRID_IDS as readonly string[]).includes(value)
  );
}

/**
 * Protected-header member naming the version of the parallel construction the
 * token follows, as {@link PQC_PARALLEL_HYBRID_ID} (#740). Non-critical, like
 * the other two: a classical verifier ignores it.
 */
export const PQC_HEADER_VERSION_MEMBER = 'pqc_ver' as const;

/** Protected-header member advertising the parallel PQC algorithm (non-critical). */
export const PQC_HEADER_ALG_MEMBER = 'pqc_alg' as const;

/** Protected-header member carrying the ML-DSA key id, for JWKS resolution (#246). */
export const PQC_HEADER_KID_MEMBER = 'pqc_kid' as const;

/**
 * Protected-header member naming the algorithm of the hash-based second
 * signature (#1247, ADR-022, the 2026-12-05 amendment): one of
 * {@link PQC_HBS_ALGORITHMS}. "hbs" stands for hash-based signature. Only a
 * stateless hash-based algorithm may appear here. Non-critical, like the
 * other members: a classical verifier ignores it.
 */
export const PQC_HBS_HEADER_ALG_MEMBER = 'pqc_hbs_alg' as const;

/**
 * Protected-header member carrying the key id of the SLH-DSA key in the JWKS
 * (#1247). The server always writes it, as it writes `pqc_kid`, and a
 * verifier requires it whenever the header asserts the hash-based signature.
 */
export const PQC_HBS_HEADER_KID_MEMBER = 'pqc_hbs_kid' as const;

/**
 * The members that assert the hash-based second signature (#1247). A header
 * that carries either carries both, and the ML-DSA members too: the hash-based
 * signature is added to the lattice one, never in place of it.
 */
export const PQC_HBS_HEADER_MEMBERS = [
  PQC_HBS_HEADER_ALG_MEMBER,
  PQC_HBS_HEADER_KID_MEMBER,
] as const;

/**
 * The protected-header members of the parallel carrier (#740, #1247). A token
 * whose signed header carries ANY of them makes a post-quantum assertion, and
 * the assertion is binding as a whole: a header with only some of them is
 * refused rather than read as classical.
 */
export const PQC_HEADER_MEMBERS = [
  PQC_HEADER_VERSION_MEMBER,
  PQC_HEADER_ALG_MEMBER,
  PQC_HEADER_KID_MEMBER,
  ...PQC_HBS_HEADER_MEMBERS,
] as const;

/**
 * Whether a protected header makes a post-quantum assertion: whether it carries
 * any of {@link PQC_HEADER_MEMBERS}. Read it only from a header a verified
 * signature covers.
 */
export function assertsPqc(
  protectedHeader: Readonly<Record<string, unknown>>
): boolean {
  return PQC_HEADER_MEMBERS.some(
    (member) => protectedHeader[member] !== undefined
  );
}

/**
 * Whether a protected header asserts the hash-based second signature (#1247):
 * whether it carries either of {@link PQC_HBS_HEADER_MEMBERS}. Read it only
 * from a header a verified signature covers.
 */
export function assertsPqcHbs(
  protectedHeader: Readonly<Record<string, unknown>>
): boolean {
  return PQC_HBS_HEADER_MEMBERS.some(
    (member) => protectedHeader[member] !== undefined
  );
}

/**
 * The member that carries a hybrid token's detached signature, base64url, in
 * an introspection response (RFC 7662) and in the reference endpoint's answer
 * (ADR-022 §2), beside {@link PQC_HEADER_ALG_MEMBER}, the token's `pqc_alg`.
 */
export const PQC_SIGNATURE_MEMBER = 'pqc_signature' as const;

/**
 * The member that carries a hybrid token's hash-based (SLH-DSA) signature,
 * base64url, in an introspection response and in the reference endpoint's
 * answer (ADR-022, the 2026-12-05 amendment; #1248), beside
 * {@link PQC_HBS_HEADER_ALG_MEMBER}, the token's `pqc_hbs_alg`. Present only
 * for a token whose header names one. No access-token body member and no
 * request header carries it: at 22784 characters it is over the header
 * limits of common servers.
 */
export const PQC_HBS_SIGNATURE_MEMBER = 'pqc_hbs_signature' as const;

/**
 * The suffix of the member that carries a hybrid token's detached signature
 * in the body that hands the token out, beside the token's own member
 * (ADR-022 §3, #1233). Name such a member with {@link pqcSignatureMemberOf},
 * never by hand.
 */
export const PQC_SIGNATURE_MEMBER_SUFFIX = '_pqc_signature' as const;

/** The member that carries the detached signature of the token in body member `M`. */
export type PqcSignatureMemberOf<M extends string> =
  `${M}${typeof PQC_SIGNATURE_MEMBER_SUFFIX}`;

/**
 * The member of a body that carries the detached signature of the token the
 * body hands out in `tokenMember` (ADR-022 §3): the token's member followed by
 * {@link PQC_SIGNATURE_MEMBER_SUFFIX}. A token response's `access_token` comes
 * with `access_token_pqc_signature`; once ID tokens and logout tokens are
 * hybrid (#1235), `id_token` comes with `id_token_pqc_signature` and a
 * back-channel logout request's `logout_token` with
 * `logout_token_pqc_signature`. The value is the signature as
 * {@link PQC_SIGNATURE_MEMBER} carries it: base64url without padding.
 *
 * Only a JSON or form body carries it. The signature is over 4 KB, so it is
 * never put in a cookie or a URL (ADR-022 §3).
 */
export function pqcSignatureMemberOf<M extends string>(
  tokenMember: M
): PqcSignatureMemberOf<M> {
  return `${tokenMember}${PQC_SIGNATURE_MEMBER_SUFFIX}`;
}

/**
 * The suffix of the member that carries a hybrid token's hash-based
 * (SLH-DSA) signature in the body that hands the token out (ADR-022, the
 * 2026-12-05 amendment; #1235). Name such a member with
 * {@link pqcHbsSignatureMemberOf}, never by hand.
 */
export const PQC_HBS_SIGNATURE_MEMBER_SUFFIX = '_pqc_hbs_signature' as const;

/** The member that carries the hash-based signature of the token in body member `M`. */
export type PqcHbsSignatureMemberOf<M extends string> =
  `${M}${typeof PQC_HBS_SIGNATURE_MEMBER_SUFFIX}`;

/**
 * The member of a body that carries the hash-based signature of the token the
 * body hands out in `tokenMember`: `id_token_pqc_hbs_signature` beside a token
 * response's `id_token`, `logout_token_pqc_hbs_signature` beside a back-channel
 * logout request's `logout_token` (ADR-022, the 2026-12-05 amendment). Only a
 * body whose receiver verifies the token carries one: a client does not verify
 * its access token, so there is no `access_token_pqc_hbs_signature`. The value
 * is base64url without padding, about 22.8 KB for SLH-DSA-SHA2-128f.
 */
export function pqcHbsSignatureMemberOf<M extends string>(
  tokenMember: M
): PqcHbsSignatureMemberOf<M> {
  return `${tokenMember}${PQC_HBS_SIGNATURE_MEMBER_SUFFIX}`;
}

/**
 * The authorization server metadata member (RFC 8414) that names the
 * reference endpoint of hybrid tokens' detached signatures (ADR-022 §2).
 */
export const PQC_SIGNATURE_ENDPOINT_METADATA_MEMBER =
  'pqc_signature_endpoint' as const;

/**
 * The authorization server metadata member (RFC 8414) that lists the
 * {@link PQC_HEADER_VERSION_MEMBER} values of the hybrid tokens the issuer
 * signs (#1199), so a verifier learns from discovery which version of the
 * carrier the issuer speaks, before its first token. Named like RFC 8414's
 * `*_values_supported` members, after the header member it lists values of.
 *
 * It names the rules the issuer's hybrid tokens follow, nothing more. It does
 * not say that every token is hybrid, and a verifier never lowers its own
 * requirement of a post-quantum signature on what it reads there.
 */
export const PQC_VERSIONS_METADATA_MEMBER = 'pqc_ver_values_supported' as const;

/**
 * The `pqc_alg` value for ML-DSA-65. A private QAuth token-header value (never
 * the JWS `alg`, which stays `EdDSA` so stock verifiers accept the token). The
 * spelling follows {@link PQC_JOSE_MLDSA_SPEC}, so a PQC-capable verifier
 * reading `pqc_alg` sees the same IANA-registered identifier it finds in the
 * AKP JWK's `alg`.
 */
export const PQC_ALG_ML_DSA_65 = 'ML-DSA-65' as const;

/**
 * The `pqc_alg` value for ML-DSA-87 (FIPS 204, category 5; #1198), spelled as
 * RFC 9964 registers it, like {@link PQC_ALG_ML_DSA_65}.
 */
export const PQC_ALG_ML_DSA_87 = 'ML-DSA-87' as const;

/**
 * Every `pqc_alg` value the parallel carrier takes, in `v1-rc.0` and `v1-rc.1`: the ML-DSA
 * parameter set of the detached signature. The carrier's rules do not depend
 * on it (ADR-005, the 2026-12-05 amendment), so `ML-DSA-87` is another value,
 * not another version. A verifier that does not support the value a token
 * names refuses the token, and never reads it as classical (the #740 binding
 * rule). The value also names the parameter set of the key the signature
 * verifies under: a key of another set is refused, never tried.
 */
export const PQC_ALGORITHMS = [
  PQC_ALG_ML_DSA_65,
  PQC_ALG_ML_DSA_87,
] as const satisfies readonly MlDsaAlgorithm[];

/** A `pqc_alg` value of {@link PQC_ALGORITHMS}. */
export type PqcAlgorithm = (typeof PQC_ALGORITHMS)[number];

/** Whether `value` is a `pqc_alg` of {@link PQC_ALGORITHMS}. */
export function isPqcAlgorithm(value: unknown): value is PqcAlgorithm {
  return (
    typeof value === 'string' &&
    (PQC_ALGORITHMS as readonly string[]).includes(value)
  );
}

/**
 * The `pqc_hbs_alg` value for SLH-DSA-SHA2-128f (FIPS 205; #1247), spelled as
 * {@link PQC_JOSE_SLHDSA_SPEC} spells its sets. Unregistered (see there).
 */
export const PQC_HBS_ALG_SLH_DSA_SHA2_128F = 'SLH-DSA-SHA2-128f' as const;

/**
 * Every `pqc_hbs_alg` value the carrier `v1-rc.1` takes: the parameter set of
 * the hash-based signature, which is also the `alg` of the AKP key it
 * verifies under. A verifier that does not support the value a token names
 * refuses the token, and never reads it as one without the signature.
 */
export const PQC_HBS_ALGORITHMS = [
  PQC_HBS_ALG_SLH_DSA_SHA2_128F,
] as const satisfies readonly SlhDsaAlgorithm[];

/** A `pqc_hbs_alg` value of {@link PQC_HBS_ALGORITHMS}. */
export type PqcHbsAlgorithm = (typeof PQC_HBS_ALGORITHMS)[number];

/** Whether `value` is a `pqc_hbs_alg` of {@link PQC_HBS_ALGORITHMS}. */
export function isPqcHbsAlgorithm(value: unknown): value is PqcHbsAlgorithm {
  return (
    typeof value === 'string' &&
    (PQC_HBS_ALGORITHMS as readonly string[]).includes(value)
  );
}
