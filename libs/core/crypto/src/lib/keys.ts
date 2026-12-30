import type { CryptoKey, JWK } from 'jose';

import type { MlDsaAlgorithm, SlhDsaAlgorithm } from './algorithms';

/**
 * JWK members that carry PRIVATE key material (RFC 7518 §6.2.2, §6.3.2, §6.4).
 *
 * The ONE list every "this JWK must be public" check in the workspace reads,
 * so a member added here is refused everywhere at once. A public-key JWK
 * carrying any of them is rejected outright rather than stripped: a peer that
 * sent us its private key is either broken or hostile, and a caller about to
 * PUBLISH a JWK that carries one is about to leak a secret — quietly repairing
 * the input hides both cases.
 */
export const PRIVATE_JWK_MEMBERS = [
  'd',
  'p',
  'q',
  'dp',
  'dq',
  'qi',
  'k',
] as const;

/**
 * The first private member a JWK carries, or `undefined` for a public one.
 *
 * Synchronous and import-free on purpose: it is the check a caller runs
 * BEFORE handing a JWK to anything — `jose`, a signed request object, a
 * database — and it must be usable from code that never imports the key.
 *
 * @param jwk - Any JWK, trusted or not.
 * @returns The offending member name, for the caller's error message.
 */
export function findPrivateJwkMember(
  jwk: JWK
): (typeof PRIVATE_JWK_MEMBERS)[number] | undefined {
  return PRIVATE_JWK_MEMBERS.find((member) => jwk[member] !== undefined);
}

/**
 * A single classical (Ed25519) asymmetric signing/verification key.
 *
 * Aliases the runtime-agnostic {@link CryptoKey} used by the jose token layer.
 * UNCHANGED since #242: ML-DSA keys are NOT WebCrypto keys and use the separate
 * {@link MlDsaKey} type — the two never share a variable, which keeps every
 * existing jose call site (and its `SigningKey` imports) compiling unchanged.
 */
export type SigningKey = CryptoKey;

/** A generated or imported classical (Ed25519) asymmetric key pair. */
export interface SigningKeyPair {
  /** Private key used to produce signatures. */
  privateKey: SigningKey;
  /** Public key used to verify signatures. */
  publicKey: SigningKey;
}

/** The byte lengths of one ML-DSA parameter set (FIPS 204, Table 2). */
export interface MlDsaLengths {
  /** Seed (ξ) — the canonical private-key form; keys expand deterministically from it. */
  readonly seed: number;
  readonly publicKey: number;
  /** Expanded secret key (derived from the seed; used for signing). */
  readonly secretKey: number;
  readonly signature: number;
}

/** FIPS 204 ML-DSA-44 byte lengths (from `@noble/post-quantum`; FIPS 204, Table 2; #1241). */
export const ML_DSA_44_LENGTHS = {
  /** Seed (ξ) — the canonical private-key form; keys expand deterministically from it. */
  seed: 32,
  publicKey: 1312,
  /** Expanded secret key (derived from the seed; used for signing). */
  secretKey: 2560,
  signature: 2420,
} as const satisfies MlDsaLengths;

/** FIPS 204 ML-DSA-65 byte lengths (from `@noble/post-quantum`). */
export const ML_DSA_65_LENGTHS = {
  /** Seed (ξ) — the canonical private-key form; keys expand deterministically from it. */
  seed: 32,
  publicKey: 1952,
  /** Expanded secret key (derived from the seed; used for signing). */
  secretKey: 4032,
  signature: 3309,
} as const satisfies MlDsaLengths;

/** FIPS 204 ML-DSA-87 byte lengths (from `@noble/post-quantum`; FIPS 204, Table 2). */
export const ML_DSA_87_LENGTHS = {
  /** Seed (ξ) — the canonical private-key form; keys expand deterministically from it. */
  seed: 32,
  publicKey: 2592,
  /** Expanded secret key (derived from the seed; used for signing). */
  secretKey: 4896,
  signature: 4627,
} as const satisfies MlDsaLengths;

/** The byte lengths of each ML-DSA parameter set, by its JOSE name. */
export const ML_DSA_LENGTHS: Readonly<Record<MlDsaAlgorithm, MlDsaLengths>> =
  Object.freeze({
    'ML-DSA-44': ML_DSA_44_LENGTHS,
    'ML-DSA-65': ML_DSA_65_LENGTHS,
    'ML-DSA-87': ML_DSA_87_LENGTHS,
  });

/**
 * Which {@link import('./primitives').SignatureBackend} produced a private
 * {@link MlDsaKey} (#248 F2).
 *
 * The two shipped ML-DSA backends store DIFFERENT bytes in
 * {@link MlDsaKey.material}: the pure-TS `@noble/post-quantum` backend stores
 * the expanded secret key (2560 bytes for ML-DSA-44, 4032 for ML-DSA-65, 4896
 * for ML-DSA-87) and
 * signs from it, while the native backend stores (and signs from) the 32-byte
 * seed. The two are
 * interoperable at the SEED/WIRE level, but a key OBJECT is not portable between
 * them — handing a native key to the noble `sign()` would feed a 32-byte seed
 * where a 4032-byte secret key is expected. This tag makes that mismatch a loud,
 * fail-closed error instead of undefined byte-level behaviour.
 *
 * Only PRIVATE keys carry a backend tag. Public keys hold the raw FIPS 204
 * public key in both backends, so they are genuinely portable and are
 * deliberately left untagged.
 */
export type MlDsaBackendId = 'noble' | 'native';

/**
 * A raw ML-DSA key (FIPS 204), of one parameter set: ML-DSA-65 or, since
 * #1198, ML-DSA-87. ML-DSA keys are opaque byte strings, not WebCrypto
 * {@link CryptoKey}s, so they get their own type rather than widening
 * {@link SigningKey} (which would ripple into every jose call site).
 *
 * The class wraps the key material behind accessor methods and redacts it from
 * `JSON.stringify` / `util.inspect`, so a stray log line can never dump the
 * 32-byte seed or the expanded secret key. {@link alg} is the dispatch
 * discriminant (structural algorithm-confusion defence: a key can only be used
 * with its own parameter set, and a backend of another set refuses it), and
 * {@link backend} is the same defence across the noble/native backend seam
 * (#248 F2).
 */
export class MlDsaKey {
  /** The parameter set the key is of — `'ML-DSA-44'`, `'ML-DSA-65'` or `'ML-DSA-87'`. Set once, by its backend. */
  readonly alg: MlDsaAlgorithm;
  readonly kind: 'public' | 'private';
  /** Whether the private key material may be exported (advisory — see docs). */
  readonly extractable: boolean;
  /**
   * Backend that produced this key's private material — see
   * {@link MlDsaBackendId}. Always set by a backend for a private key; `undefined`
   * on public keys (portable) and on directly-constructed private keys, which
   * {@link assertMlDsaSigningKey} then refuses to sign with.
   */
  readonly backend?: MlDsaBackendId;

  #material: Uint8Array;
  /** Seed (ξ) — present only on private keys; the canonical export form. */
  #seed?: Uint8Array;
  #destroyed = false;

  /** @internal — construct via the backend's generate/import functions. */
  constructor(params: {
    /** The parameter set. Required: a key's set is never guessed from its length. */
    alg: MlDsaAlgorithm;
    kind: 'public' | 'private';
    /** Public key bytes (public keys) or the expanded secret key (private keys). */
    material: Uint8Array;
    /** 32-byte seed — required for private keys, omitted for public keys. */
    seed?: Uint8Array;
    extractable?: boolean;
    /** Producing backend — REQUIRED for private keys (#248 F2), omit for public. */
    backend?: MlDsaBackendId;
  }) {
    this.alg = params.alg;
    this.kind = params.kind;
    this.#material = params.material;
    this.#seed = params.seed;
    this.extractable = params.extractable ?? false;
    this.backend = params.backend;
  }

  #assertLive(): void {
    if (this.#destroyed) {
      throw new Error('MlDsaKey has been destroyed and can no longer be used');
    }
  }

  /** Public-key bytes (public keys) / expanded secret-key bytes (private keys). */
  material(): Uint8Array {
    this.#assertLive();
    return this.#material;
  }

  /** The 32-byte seed for a private key (its canonical serialized form). */
  seed(): Uint8Array {
    this.#assertLive();
    if (this.kind !== 'private' || this.#seed === undefined) {
      throw new Error('Seed is available only on a private MlDsaKey');
    }
    return this.#seed;
  }

  /**
   * Best-effort zeroization: overwrite the key material and mark the key
   * unusable. JS cannot guarantee no GC-copied bytes remain, so this reduces
   * but does not eliminate residual exposure.
   */
  destroy(): void {
    this.#material.fill(0);
    this.#seed?.fill(0);
    this.#destroyed = true;
  }

  /** Redact key material from JSON serialization. */
  toJSON(): Record<string, unknown> {
    return {
      type: 'MlDsaKey',
      alg: this.alg,
      kind: this.kind,
      ...(this.backend !== undefined ? { backend: this.backend } : {}),
      material: '[redacted]',
    };
  }

  /** Redact key material from `util.inspect` / console logging. */
  [Symbol.for('nodejs.util.inspect.custom')](): string {
    return `MlDsaKey<${this.alg} ${this.kind} [redacted]>`;
  }
}

/**
 * Gate a private {@link MlDsaKey} into a backend's `sign()` (#248 F2).
 *
 * Enforces three properties before ANY key bytes are read, so a mismatch can
 * never reach the underlying primitive:
 * 1. the key is of the calling backend's parameter set, `alg`,
 * 2. the key is a private key,
 * 3. the key was produced by THIS backend.
 *
 * Property 1 keeps an ML-DSA-65 key out of an ML-DSA-87 backend and the
 * reverse (#1198): the seed is 32 bytes in both sets, so nothing else would
 * tell them apart. Property 3 closes the backend-portability footgun:
 * `material()` means the expanded secret key under the noble backend and the
 * seed under the native one, so a cross-backend key object would otherwise be
 * interpreted as the wrong byte string. An UNTAGGED private key (constructed
 * directly rather than via a backend) is also refused — fail-closed beats
 * guessing a provenance.
 *
 * @param privateKey - Key offered for signing.
 * @param backend - The calling backend's {@link MlDsaBackendId}.
 * @param alg - The calling backend's parameter set.
 * @throws Error if the key is not a private `alg` key from `backend`.
 */
export function assertMlDsaSigningKey(
  privateKey: MlDsaKey,
  backend: MlDsaBackendId,
  alg: MlDsaAlgorithm
): void {
  if (privateKey.alg !== alg || privateKey.kind !== 'private') {
    throw new Error(`${alg} sign requires a private ${alg} key`);
  }
  if (privateKey.backend !== backend) {
    throw new Error(
      `${alg} sign requires a key produced by the '${backend}' backend, got ` +
        `'${privateKey.backend ?? 'untagged'}'. MlDsaKey objects are not portable across ` +
        `backends (material() is the expanded secret key under 'noble' and the seed under ` +
        `'native'); re-import the key via this backend's importKey() instead.`
    );
  }
}

/** Type guard for {@link MlDsaKey}. */
export function isMlDsaKey(value: unknown): value is MlDsaKey {
  return value instanceof MlDsaKey;
}

/** A generated or imported raw ML-DSA key pair, both keys of one parameter set. */
export interface RawSigningKeyPair {
  privateKey: MlDsaKey;
  publicKey: MlDsaKey;
}

/**
 * The byte lengths of one SLH-DSA parameter set (FIPS 205, Table 2; #1247).
 * FIPS 205 §9.1: the private key is `SK.seed || SK.prf || PK.seed || PK.root`
 * and the public key `PK.seed || PK.root`, so a private key ends with its
 * public key.
 */
export interface SlhDsaLengths {
  /** `PK.seed || PK.root`: 2n bytes. */
  readonly publicKey: number;
  /** `SK.seed || SK.prf || PK.seed || PK.root`: 4n bytes, the canonical private form. */
  readonly secretKey: number;
  readonly signature: number;
}

/** FIPS 205 SLH-DSA-SHA2-128f byte lengths (n = 16; FIPS 205, Table 2). */
export const SLH_DSA_SHA2_128F_LENGTHS = {
  publicKey: 32,
  secretKey: 64,
  signature: 17088,
} as const satisfies SlhDsaLengths;

/** The byte lengths of each SLH-DSA parameter set, by its name. */
export const SLH_DSA_LENGTHS: Readonly<Record<SlhDsaAlgorithm, SlhDsaLengths>> =
  Object.freeze({
    'SLH-DSA-SHA2-128f': SLH_DSA_SHA2_128F_LENGTHS,
  });

/**
 * A raw SLH-DSA key (FIPS 205, #1247), of one parameter set:
 * `SLH-DSA-SHA2-128f`, the key of a hybrid token's hash-based second
 * signature (ADR-022, the 2026-12-05 amendment). Like {@link MlDsaKey}, it is
 * an opaque byte string rather than a WebCrypto {@link CryptoKey}, its
 * material sits behind an accessor, and it is redacted from `JSON.stringify`
 * and `util.inspect`.
 *
 * A private key holds the FIPS 205 private key, `SK.seed || SK.prf || PK.seed
 * || PK.root` (64 bytes for SLH-DSA-SHA2-128f), the form every implementation
 * reads, so a key object is portable between backends and carries no backend
 * tag. A public key holds `PK.seed || PK.root` (32 bytes).
 */
export class SlhDsaKey {
  /** The parameter set the key is of. Set once, by its backend. */
  readonly alg: SlhDsaAlgorithm;
  readonly kind: 'public' | 'private';
  /** Whether the private key material may be exported (advisory). */
  readonly extractable: boolean;

  #material: Uint8Array;
  #destroyed = false;

  /** @internal — construct via the backend's generate/import functions. */
  constructor(params: {
    /** The parameter set. Required: a key's set is never guessed from its length. */
    alg: SlhDsaAlgorithm;
    kind: 'public' | 'private';
    /** The public key (public keys) or the FIPS 205 private key (private keys). */
    material: Uint8Array;
    extractable?: boolean;
  }) {
    this.alg = params.alg;
    this.kind = params.kind;
    this.#material = params.material;
    this.extractable = params.extractable ?? false;
  }

  /** The public key bytes (public keys) or the FIPS 205 private key bytes (private keys). */
  material(): Uint8Array {
    if (this.#destroyed) {
      throw new Error('SlhDsaKey has been destroyed and can no longer be used');
    }
    return this.#material;
  }

  /**
   * Best-effort zeroization: overwrite the key material and mark the key
   * unusable. JS cannot guarantee no GC-copied bytes remain, and a backend's
   * own copy (OpenSSL's, for the length of one call) is outside its reach.
   */
  destroy(): void {
    this.#material.fill(0);
    this.#destroyed = true;
  }

  /** Redact key material from JSON serialization. */
  toJSON(): Record<string, unknown> {
    return {
      type: 'SlhDsaKey',
      alg: this.alg,
      kind: this.kind,
      material: '[redacted]',
    };
  }

  /** Redact key material from `util.inspect` / console logging. */
  [Symbol.for('nodejs.util.inspect.custom')](): string {
    return `SlhDsaKey<${this.alg} ${this.kind} [redacted]>`;
  }
}

/**
 * Gate a private {@link SlhDsaKey} into a backend's `sign()` (#1247): the key
 * must be a private key of the calling backend's parameter set, `alg`, checked
 * before any key byte is read.
 *
 * @throws Error if the key is not a private `alg` key.
 */
export function assertSlhDsaSigningKey(
  privateKey: SlhDsaKey,
  alg: SlhDsaAlgorithm
): void {
  if (
    !(privateKey instanceof SlhDsaKey) ||
    privateKey.alg !== alg ||
    privateKey.kind !== 'private'
  ) {
    throw new Error(`${alg} sign requires a private ${alg} key`);
  }
}

/** Type guard for {@link SlhDsaKey}. */
export function isSlhDsaKey(value: unknown): value is SlhDsaKey {
  return value instanceof SlhDsaKey;
}

/** A generated or imported raw SLH-DSA key pair, both keys of one parameter set. */
export interface SlhDsaKeyPair {
  privateKey: SlhDsaKey;
  publicKey: SlhDsaKey;
}
