import type { SignatureAlgorithm, SlhDsaAlgorithm } from './algorithms';
import type {
  MlDsaKey,
  RawSigningKeyPair,
  SlhDsaKey,
  SlhDsaKeyPair,
} from './keys';

/** Options for {@link SignatureBackend.generateKeyPair}. */
export interface GenerateRawKeyPairOptions {
  /**
   * Whether the generated private key may be exported. Defaults to `false`
   * (parity with the jose key layer). Advisory only — raw key bytes in JS
   * memory cannot be hardware-protected.
   */
  extractable?: boolean;
}

/** Options for {@link SignatureBackend.importKey}. */
export interface ImportRawKeyOptions {
  extractable?: boolean;
}

/**
 * A byte-level signing backend (ADR-005, #243) — the swappable seam beneath the
 * crypto abstraction. This is where post-quantum algorithms plug in without
 * touching the jose-based JWT token layer: ML-DSA-65 today (pure-TS
 * `@noble/post-quantum`), the napi-rs native binding next (#244, same
 * interface, byte-for-byte compatible), and hybrid composites later (#245,
 * which builds the JWS carrier on top of these primitives).
 *
 * Backends operate on raw bytes and {@link MlDsaKey} material — NOT on JOSE/JWS.
 * They perform no temporal-claims logic (no `exp`), so verification failure is
 * always `reason: 'invalid'`, never `'expired'` (a token-layer concept).
 */
export interface SignatureBackend {
  /**
   * The algorithm this backend implements. Never an SLH-DSA set: those have
   * their own contract, {@link SlhDsaSignatureBackend}, with asynchronous
   * signing and {@link SlhDsaKey} material.
   */
  readonly algorithm: Exclude<SignatureAlgorithm, SlhDsaAlgorithm>;

  /** Generate a fresh key pair from a CSPRNG-sourced seed. */
  generateKeyPair(options?: GenerateRawKeyPairOptions): RawSigningKeyPair;

  /**
   * Produce a detached signature over `message` with a private key.
   * @throws Error if `privateKey` is not a private key of this algorithm.
   */
  sign(privateKey: MlDsaKey, message: Uint8Array): Uint8Array;

  /**
   * Verify a detached signature. Returns normally on success and throws
   * {@link import('./errors').CryptoVerificationError} (`reason: 'invalid'`) on
   * any failure — a forged/mismatched signature, a malformed input, or a
   * wrong-length key/signature — with one indistinguishable failure vocabulary
   * (no error-shape oracle). A registered backend may return a promise, which
   * every caller awaits: one that rejects refuses the signature too.
   */
  verify(
    publicKey: MlDsaKey,
    message: Uint8Array,
    signature: Uint8Array
  ): void | Promise<void>;

  /**
   * Serialize a key to a compact `base64url` string. For a private key this is
   * the 32-byte seed (the canonical FIPS 204 private form); for a public key
   * the raw key bytes.
   * @throws Error if a private key is not extractable.
   */
  exportKey(key: MlDsaKey): string;

  /** Import a `base64url` key produced by {@link exportKey}. */
  importKey(
    encoded: string,
    kind: 'public' | 'private',
    options?: ImportRawKeyOptions
  ): MlDsaKey;
}

/**
 * The byte-level backend of a hash-based signature (FIPS 205 SLH-DSA, #1247):
 * the {@link SignatureBackend} seam for the second post-quantum signature of a
 * hybrid token (ADR-022, the 2026-12-05 amendment), with
 * {@link SlhDsaKey}s in place of `MlDsaKey`s.
 *
 * It differs from {@link SignatureBackend} in one way: {@link sign} is
 * asynchronous. An SLH-DSA-SHA2-128f signature takes about 25 ms of CPU, so
 * it never runs on the event loop. The built-in backend hands it to
 * `node:crypto`'s asynchronous `sign`; the server registers its own signing
 * pool in its place (#1248) through `registerSignatureBackend`, and every
 * caller of `getSignatureBackend` gets that one.
 *
 * Every operation is pure SLH-DSA (`slh_sign` and `slh_verify`, FIPS 205
 * §10.2.1 and §10.3) with the empty context string, never HashSLH-DSA.
 */
export interface SlhDsaSignatureBackend {
  /** The parameter set this backend implements. */
  readonly algorithm: SlhDsaAlgorithm;

  /** Generate a fresh key pair from the backend's CSPRNG. */
  generateKeyPair(options?: GenerateRawKeyPairOptions): SlhDsaKeyPair;

  /**
   * Produce a detached signature over `message` with a private key, off the
   * event loop.
   * @throws Error (the promise rejects) if `privateKey` is not a private key
   *   of this parameter set.
   */
  sign(privateKey: SlhDsaKey, message: Uint8Array): Promise<Uint8Array>;

  /**
   * Verify a detached signature: about 1.5 ms, so synchronous in the
   * `node:crypto` backend; a registered one (#1248's pool) may return a
   * promise, which every caller awaits. Returns normally (or resolves) on
   * success and throws (or rejects with)
   * {@link import('./errors').CryptoVerificationError} (`reason: 'invalid'`)
   * on any failure, a signature of the wrong length included, with one
   * failure vocabulary.
   */
  verify(
    publicKey: SlhDsaKey,
    message: Uint8Array,
    signature: Uint8Array
  ): void | Promise<void>;

  /**
   * Serialize a key to `base64url`: the FIPS 205 private key (64 bytes for
   * SLH-DSA-SHA2-128f) or the public key (32 bytes).
   * @throws Error if a private key is not extractable.
   */
  exportKey(key: SlhDsaKey): string;

  /** Import a `base64url` key produced by {@link exportKey}. */
  importKey(
    encoded: string,
    kind: 'public' | 'private',
    options?: ImportRawKeyOptions
  ): SlhDsaKey;
}
