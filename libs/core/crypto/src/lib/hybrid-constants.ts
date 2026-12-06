import type { MlDsaAlgorithm } from './algorithms';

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
export const PQC_AKP_PUBLIC_JWK_MEMBERS = ['kty', 'pub', 'use', 'alg', 'kid'] as const;

/**
 * The versioned QAuth identifier of the detached-parallel hybrid carrier
 * (ADR-018 §3 and §5, #740): the rules a hybrid token follows, namely what the
 * detached signature covers, how it is encoded and the binding rule of
 * `verifyHybrid`. Every hybrid token carries it in the signed
 * {@link PQC_HEADER_VERSION_MEMBER}, so a verifier knows which rules apply.
 *
 * It is a release candidate until QAuth 1.0.0 (ADR-018 §5): a breaking change
 * to the carrier before then raises the `rc` number, and the release that ships
 * 1.0.0 drops the suffix. A standard identifier, once the Internet-Draft that
 * defines the carrier advances, can then sit beside it.
 */
export const PQC_PARALLEL_HYBRID_ID = 'urn:qauth:jws:parallel-hybrid:v1-rc.0' as const;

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
 * The protected-header members of the parallel carrier (#740). A token whose
 * signed header carries ANY of them makes a post-quantum assertion, and the
 * assertion is binding as a whole: a header with only some of them is refused
 * rather than read as classical.
 */
export const PQC_HEADER_MEMBERS = [
  PQC_HEADER_VERSION_MEMBER,
  PQC_HEADER_ALG_MEMBER,
  PQC_HEADER_KID_MEMBER,
] as const;

/**
 * Whether a protected header makes a post-quantum assertion: whether it carries
 * any of {@link PQC_HEADER_MEMBERS}. Read it only from a header a verified
 * signature covers.
 */
export function assertsPqc(protectedHeader: Readonly<Record<string, unknown>>): boolean {
  return PQC_HEADER_MEMBERS.some((member) => protectedHeader[member] !== undefined);
}

/**
 * The member that carries a hybrid token's detached signature, base64url, in
 * an introspection response (RFC 7662) and in the reference endpoint's answer
 * (ADR-022 §2), beside {@link PQC_HEADER_ALG_MEMBER}, the token's `pqc_alg`.
 */
export const PQC_SIGNATURE_MEMBER = 'pqc_signature' as const;

/**
 * The suffix of the member that carries a hybrid token's detached signature
 * in the body that hands the token out, beside the token's own member
 * (ADR-022 §3, #1233). Name such a member with {@link pqcSignatureMemberOf},
 * never by hand.
 */
export const PQC_SIGNATURE_MEMBER_SUFFIX = '_pqc_signature' as const;

/** The member that carries the detached signature of the token in body member `M`. */
export type PqcSignatureMemberOf<M extends string> = `${M}${typeof PQC_SIGNATURE_MEMBER_SUFFIX}`;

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
export function pqcSignatureMemberOf<M extends string>(tokenMember: M): PqcSignatureMemberOf<M> {
  return `${tokenMember}${PQC_SIGNATURE_MEMBER_SUFFIX}`;
}

/**
 * The authorization server metadata member (RFC 8414) that names the
 * reference endpoint of hybrid tokens' detached signatures (ADR-022 §2).
 */
export const PQC_SIGNATURE_ENDPOINT_METADATA_MEMBER = 'pqc_signature_endpoint' as const;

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
 * Every `pqc_alg` value the parallel carrier `v1-rc.0` takes: the ML-DSA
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
  return typeof value === 'string' && (PQC_ALGORITHMS as readonly string[]).includes(value);
}
