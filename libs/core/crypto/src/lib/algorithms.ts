/**
 * Signature algorithm identifiers understood by the crypto abstraction.
 *
 * ADR-005's PQC roadmap: Phase 1 ships the classical `EdDSA` (JOSE identifier),
 * and #1245 the classical `ES384`;
 * `ML-DSA-65` (FIPS 204, NIST category 3) is added by #243 as a byte-level
 * signing backend (see the `SignatureBackend` seam), and `ML-DSA-87` (FIPS 204,
 * category 5) by #1198, and `SLH-DSA-SHA2-128f` (FIPS 205) by #1247, the
 * hash-based second signature of a hybrid token (ADR-022, the 2026-12-05
 * amendment). This is deliberately a named union rather than a bare
 * `string`: it is the extension point where future backends are added, and
 * backend dispatch in the `backend-registry` switches EXHAUSTIVELY over it — a
 * newly added algorithm must be handled there before the code compiles.
 * Existing call sites keep compiling unchanged when the union widens.
 *
 * @see docs/adr/005-pqc-hybrid-signing.md
 */
export type SignatureAlgorithm =
  | HybridClassicalAlgorithm
  | MlDsaAlgorithm
  | SlhDsaAlgorithm;

/**
 * The classical algorithms QAuth signs its own tokens with, the first half of
 * a hybrid token (ADR-005): `EdDSA` (Ed25519) and, since #1245, `ES384`
 * (ECDSA on P-384 with SHA-384, RFC 7518 §3.4), the interim classical choice
 * of CNSA 1.0 that the 2026-12-05 amendment of ADR-005 moves QAuth to.
 *
 * Both are carried by the jose token layer, so neither has a byte-level
 * backend; they are {@link SignatureAlgorithm}s so that
 * `SIGNING_ALGORITHM_MODE` can name the one a deployment's new keys get.
 * The carrier of a hybrid token takes either (ADR-022 §5): `pqc_ver`,
 * `pqc_alg` and `pqc_kid` mean the same under both.
 */
export const HYBRID_CLASSICAL_ALGORITHMS = ['EdDSA', 'ES384'] as const;

/** A classical algorithm of {@link HYBRID_CLASSICAL_ALGORITHMS}. */
export type HybridClassicalAlgorithm =
  (typeof HYBRID_CLASSICAL_ALGORITHMS)[number];

/** Whether `value` names a classical algorithm of {@link HYBRID_CLASSICAL_ALGORITHMS}. */
export function isHybridClassicalAlgorithm(
  value: unknown
): value is HybridClassicalAlgorithm {
  return (
    typeof value === 'string' &&
    (HYBRID_CLASSICAL_ALGORITHMS as readonly string[]).includes(value)
  );
}

/**
 * The ML-DSA parameter sets (FIPS 204) the byte-level backends implement, in
 * their RFC 9964 JOSE spelling, which is also how a hybrid token's signed
 * `pqc_alg`, a plain ML-DSA JWS's `alg` and an AKP JWK's `alg` name them.
 *
 * - `ML-DSA-44`: NIST security category 2 (#1241). A 1312-byte public key and
 *   a 2420-byte signature. It signs plain ML-DSA tokens only, for a client or
 *   a resource that asked for them; it is never the second key of a hybrid
 *   pair (`PQC_ALGORITHMS`).
 * - `ML-DSA-65`: NIST security category 3. A 1952-byte public key and a
 *   3309-byte signature.
 * - `ML-DSA-87`: category 5 (#1198), the highest level FIPS 204 defines. A
 *   2592-byte public key and a 4627-byte signature (FIPS 204, Table 2).
 *
 * A key is of exactly one of them ({@link import('./keys').MlDsaKey.alg}), and
 * nothing signs or verifies under a parameter set other than its key's.
 */
export const ML_DSA_ALGORITHMS = [
  'ML-DSA-44',
  'ML-DSA-65',
  'ML-DSA-87',
] as const;

/** An ML-DSA parameter set. See {@link ML_DSA_ALGORITHMS}. */
export type MlDsaAlgorithm = (typeof ML_DSA_ALGORITHMS)[number];

/** Whether `value` names an ML-DSA parameter set of {@link ML_DSA_ALGORITHMS}. */
export function isMlDsaAlgorithm(value: unknown): value is MlDsaAlgorithm {
  return (
    typeof value === 'string' &&
    (ML_DSA_ALGORITHMS as readonly string[]).includes(value)
  );
}

/**
 * The SLH-DSA parameter sets (FIPS 205) the byte-level backends implement
 * (#1247): `SLH-DSA-SHA2-128f`, the hash-based second signature of a hybrid
 * token (ADR-022, the 2026-12-05 amendment). A 32-byte public key, a 64-byte
 * private key and a 17088-byte signature (FIPS 205, Table 2).
 *
 * The name is FIPS 205's set in the spelling of draft-ietf-cose-sphincs-plus,
 * which registers only the `s` sets for JOSE; this one stays unregistered
 * (`PQC_JOSE_SLHDSA_SPEC`). Only pure SLH-DSA (`slh_sign` and `slh_verify`,
 * FIPS 205 §10.2.1 and §10.3) with the empty context string is used, never
 * HashSLH-DSA.
 */
export const SLH_DSA_ALGORITHMS = ['SLH-DSA-SHA2-128f'] as const;

/** An SLH-DSA parameter set. See {@link SLH_DSA_ALGORITHMS}. */
export type SlhDsaAlgorithm = (typeof SLH_DSA_ALGORITHMS)[number];

/** Whether `value` names an SLH-DSA parameter set of {@link SLH_DSA_ALGORITHMS}. */
export function isSlhDsaAlgorithm(value: unknown): value is SlhDsaAlgorithm {
  return (
    typeof value === 'string' &&
    (SLH_DSA_ALGORITHMS as readonly string[]).includes(value)
  );
}

/**
 * The subset of {@link SignatureAlgorithm}, plus classical JOSE algorithms that
 * are NOT post-quantum backends, that the jose-based JWT token layer (`sign` /
 * `verify` / the key-management import/generate functions) can carry in a
 * compact JWS today: `EdDSA` (Ed25519) and `RS256` (RSASSA-PKCS1-v1_5 + SHA-256).
 *
 * `RS256` (#309) is added to unblock OIDC Basic/Config OP certification (#286):
 * the conformance suite hard-fails an EdDSA-only OP because it requires the ID
 * token to be verifiable as `RS256`. `jose` produces and verifies RS256 JWS
 * natively via `generateKeyPair`/`importPKCS8`/`importSPKI`/`SignJWT`/`jwtVerify`,
 * so widening this union is all the token layer needs — no byte-level backend.
 * RS256 is DELIBERATELY absent from {@link SignatureAlgorithm}: that union is
 * the byte-level `SignatureBackend` dispatch seam (see `backend-registry`), and
 * RS256 is jose-carried, so adding it there would demand a spurious backend.
 *
 * `ES256` (#298) is ECDSA on P-256 with SHA-256. It is added for the WALLET
 * FEDERATION surface (OID4VP / HAIP §7, which names it as the one mandatory
 * signature algorithm) — request-object signing, and verification of
 * wallet-supplied KB-JWTs, credential signatures, and status lists. Practically
 * every wallet's secure element does P-256 and nothing else, so no meaningful
 * interop happens without it.
 *
 * ES256 is DELIBERATELY absent from {@link SignatureAlgorithm}, for exactly the
 * reason `RS256` is: that union is the byte-level `SignatureBackend` dispatch
 * seam, `jose` carries ES256 natively, and adding it there would demand a
 * spurious backend AND drag a wallet-federation algorithm into the ADR-005
 * hybrid-signing path that issues QAuth's OWN tokens. Keeping it out is what
 * makes "QAuth's token issuance stays EdDSA/hybrid" a structural property rather
 * than a convention: `PqcBackendSelection`, `getSignatureBackend`, and
 * `SIGNING_ALGORITHM_MODE` cannot even name `ES256`.
 *
 * `ES384` (#1245) is ECDSA on P-384 with SHA-384, the classical half of
 * QAuth's own tokens from ADR-005's 2026-12-05 amendment on (see
 * {@link HYBRID_CLASSICAL_ALGORITHMS}). Unlike `ES256`, it IS a
 * {@link SignatureAlgorithm}, because `SIGNING_ALGORITHM_MODE` names it.
 *
 * Widening this union does NOT widen what any verifier accepts. Acceptance is
 * decided per call site by `VerifyOptions.algorithms`, which every verifier
 * pins explicitly (RFC 9700 / the classic JOSE algorithm-confusion class);
 * `verifyAccessToken` still pins `['EdDSA']` and must keep doing so.
 *
 * `ML-DSA-44`, `ML-DSA-65` and `ML-DSA-87` ARE registered JOSE `alg`
 * identifiers (RFC 9964). They are EXCLUDED here: the server signs ML-DSA
 * only through the byte-level `SignatureBackend` seam, never through jose, so
 * handing one to the classical token layer's generate and sign functions is
 * a COMPILE error, not a runtime throw. #245 (hybrid composite signing)
 * reaches ML-DSA only through that seam, and so does a plain ML-DSA JWS
 * (#1241): {@link import('./ml-dsa-jws').signMlDsaJws} and
 * {@link import('./ml-dsa-jws').verifyMlDsaJwsWithHeader}.
 */
export type JwsAlgorithm = 'EdDSA' | 'RS256' | 'ES256' | 'ES384';

/**
 * The elliptic curve every ES256 signature and every ECDH-ES key agreement in
 * this library is pinned to (#298).
 *
 * HAIP §5 mandates P-256 for response-encryption key agreement and §7 mandates
 * `ES256` (which is P-256 by definition, RFC 7518 §3.4) for signatures. `jose`
 * pins the curve itself when importing a JWK for `ES256`, but NOT when importing
 * one for `ECDH-ES` — a P-384 JWK imports happily — so this library validates it
 * explicitly at every JWK boundary. See `importEncryptionPublicJwk`.
 */
export const JOSE_P256_CURVE = 'P-256';

/**
 * The curve of every `ES384` key (#1245): RFC 7518 §3.4 defines `ES384` as
 * ECDSA on P-384 with SHA-384. Checked at the JWK boundary like
 * {@link JOSE_P256_CURVE}, so a key of another curve is never imported for it.
 */
export const JOSE_P384_CURVE = 'P-384';

/**
 * JWE key-management (`alg`) identifiers this library supports (#298).
 *
 * `ECDH-ES` — Ephemeral-Static Elliptic Curve Diffie-Hellman in DIRECT key
 * agreement mode (RFC 7518 §4.6): the agreed secret IS the content encryption
 * key, so there is no wrapped CEK. This is what HAIP §5 mandates for
 * `direct_post.jwt` response encryption, and it is deliberately the ONLY member:
 * the key-wrapping variants (`ECDH-ES+A128KW` and friends) are not required by
 * the profile, and `RSA1_5` — the classic JWE attack surface (Bleichenbacher) —
 * must never become reachable.
 */
export const JWE_KEY_AGREEMENT_ALGORITHMS = ['ECDH-ES'] as const;

/** A JWE key-management algorithm this library supports — see {@link JWE_KEY_AGREEMENT_ALGORITHMS}. */
export type JweKeyAgreementAlgorithm =
  (typeof JWE_KEY_AGREEMENT_ALGORITHMS)[number];

/**
 * JWE content-encryption (`enc`) identifiers this library supports (#298).
 *
 * Both AES-GCM variants HAIP §5 requires a Verifier to advertise in
 * `encrypted_response_enc_values_supported`, and nothing else. The AES-CBC-HMAC
 * family is excluded on purpose: it is not required by the profile, and the
 * encrypt-then-MAC composition has a far worse implementation-error history than
 * a single AEAD.
 */
export const JWE_CONTENT_ENCRYPTION_ALGORITHMS = [
  'A128GCM',
  'A256GCM',
] as const;

/** A JWE content-encryption algorithm this library supports — see {@link JWE_CONTENT_ENCRYPTION_ALGORITHMS}. */
export type JweContentEncryptionAlgorithm =
  (typeof JWE_CONTENT_ENCRYPTION_ALGORITHMS)[number];
