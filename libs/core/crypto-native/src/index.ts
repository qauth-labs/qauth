import { randomBytes } from 'node:crypto';

import {
  assertMlDsaSigningKey,
  CryptoVerificationError,
  type GenerateRawKeyPairOptions,
  type ImportRawKeyOptions,
  ML_DSA_LENGTHS,
  type MlDsaAlgorithm,
  type MlDsaBackendId,
  MlDsaKey,
  type RawSigningKeyPair,
  type SignatureBackend,
} from '@qauth-labs/core-crypto';

import {
  isNativeAddonAvailable,
  type NativeMlDsaAddon,
  requireAddon,
} from './addon';

export {
  isNativeAddonAvailable,
  type NativeAddonStatus,
  nativeAddonStatus,
} from './addon';

/**
 * Native ML-DSA (FIPS 204) signing backends over `aws-lc-rs` (ADR-005, #244):
 * ML-DSA-65 and, since #1198, ML-DSA-87, one {@link SignatureBackend} each.
 *
 * Each implements the SAME {@link SignatureBackend} interface as the pure-TS
 * `@noble/post-quantum` backend of its parameter set (#243) — the whole point
 * of the ADR-005 crypto seam — and is byte-for-byte interoperable with it: both
 * key off the same 32-byte seed (ξ), so keys, exports, and signatures
 * cross-verify. Swapping backends requires ZERO changes to any consumer (the
 * epic's central promise; proven by the shared conformance suite in
 * `index.test.ts`).
 *
 * The native backend, like noble, treats the seed as the canonical private key
 * (aws-lc-rs `from_seed`); it signs directly from the seed and never needs the
 * expanded secret key. A private {@link MlDsaKey} it produces stores the seed
 * in both `seed` and `material` (the native sign path reads `seed()`), while
 * public keys hold the raw key (1952 bytes for ML-DSA-65, 2592 for ML-DSA-87)
 * — identical to noble's public representation.
 */
function base64urlEncode(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString('base64url');
}

function base64urlDecode(encoded: string): Uint8Array {
  return new Uint8Array(Buffer.from(encoded, 'base64url'));
}

/**
 * Backend tag stamped on every private key this backend produces (#248 F2).
 * The native backend signs from the 32-byte SEED, so a key object from the
 * expanded-secret-key noble backend must never reach `sign()`.
 */
const NATIVE_BACKEND: MlDsaBackendId = 'native';

/** The three addon functions of one parameter set (`src/lib.rs`). */
interface NativeParameterSet {
  publicKeyFromSeed(addon: NativeMlDsaAddon, seed: Uint8Array): Uint8Array;
  sign(
    addon: NativeMlDsaAddon,
    seed: Uint8Array,
    message: Uint8Array
  ): Uint8Array;
  verify(
    addon: NativeMlDsaAddon,
    publicKey: Uint8Array,
    message: Uint8Array,
    signature: Uint8Array
  ): boolean;
}

const NATIVE_PARAMETER_SETS: Readonly<
  Record<MlDsaAlgorithm, NativeParameterSet>
> = Object.freeze({
  'ML-DSA-44': {
    publicKeyFromSeed: (addon, seed) => addon.mldsa44PublicKeyFromSeed(seed),
    sign: (addon, seed, message) => addon.mldsa44Sign(seed, message),
    verify: (addon, publicKey, message, signature) =>
      addon.mldsa44Verify(publicKey, message, signature),
  },
  'ML-DSA-65': {
    publicKeyFromSeed: (addon, seed) => addon.mldsa65PublicKeyFromSeed(seed),
    sign: (addon, seed, message) => addon.mldsa65Sign(seed, message),
    verify: (addon, publicKey, message, signature) =>
      addon.mldsa65Verify(publicKey, message, signature),
  },
  'ML-DSA-87': {
    publicKeyFromSeed: (addon, seed) => addon.mldsa87PublicKeyFromSeed(seed),
    sign: (addon, seed, message) => addon.mldsa87Sign(seed, message),
    verify: (addon, publicKey, message, signature) =>
      addon.mldsa87Verify(publicKey, message, signature),
  },
});

function privateKeyFromSeed(
  alg: MlDsaAlgorithm,
  seed: Uint8Array,
  extractable: boolean
): MlDsaKey {
  const lengths = ML_DSA_LENGTHS[alg];
  if (seed.length !== lengths.seed) {
    throw new CryptoVerificationError('invalid', {
      detail: `${alg} seed must be ${lengths.seed} bytes, got ${seed.length}`,
    });
  }
  // Native signs from the seed (aws-lc-rs from_seed); `material` mirrors the
  // seed so `material()` never throws, but the native sign path reads seed().
  return new MlDsaKey({
    alg,
    kind: 'private',
    material: seed,
    seed,
    extractable,
    backend: NATIVE_BACKEND,
  });
}

/** The native backend of one parameter set. */
function nativeMlDsaBackend(alg: MlDsaAlgorithm): SignatureBackend {
  const native = NATIVE_PARAMETER_SETS[alg];
  const lengths = ML_DSA_LENGTHS[alg];
  return Object.freeze({
    algorithm: alg,

    generateKeyPair(
      options: GenerateRawKeyPairOptions = {}
    ): RawSigningKeyPair {
      const addon = requireAddon();
      const seed = new Uint8Array(randomBytes(lengths.seed));
      const publicKey = native.publicKeyFromSeed(addon, seed);
      return {
        privateKey: privateKeyFromSeed(alg, seed, options.extractable ?? false),
        publicKey: new MlDsaKey({ alg, kind: 'public', material: publicKey }),
      };
    },

    sign(privateKey: MlDsaKey, message: Uint8Array): Uint8Array {
      // #248 F2: also refuses a noble-backend (expanded-secret-key) key
      // object, and #1198: a key of the other parameter set.
      assertMlDsaSigningKey(privateKey, NATIVE_BACKEND, alg);
      return native.sign(requireAddon(), privateKey.seed(), message);
    },

    verify(
      publicKey: MlDsaKey,
      message: Uint8Array,
      signature: Uint8Array
    ): void {
      if (publicKey.alg !== alg || publicKey.kind !== 'public') {
        throw new CryptoVerificationError('invalid', {
          detail: `${alg} verify requires a public ${alg} key`,
        });
      }
      let ok: boolean;
      try {
        ok = native.verify(
          requireAddon(),
          publicKey.material(),
          message,
          signature
        );
      } catch (cause) {
        throw new CryptoVerificationError('invalid', {
          detail: 'signature verification failed',
          cause,
        });
      }
      if (!ok) {
        throw new CryptoVerificationError('invalid', {
          detail: 'signature verification failed',
        });
      }
    },

    exportKey(key: MlDsaKey): string {
      if (key.alg !== alg) {
        throw new Error(`exportKey requires an ${alg} key`);
      }
      if (key.kind === 'private') {
        if (!key.extractable) {
          throw new Error(`Cannot export a non-extractable ${alg} private key`);
        }
        return base64urlEncode(key.seed());
      }
      return base64urlEncode(key.material());
    },

    importKey(
      encoded: string,
      kind: 'public' | 'private',
      options: ImportRawKeyOptions = {}
    ): MlDsaKey {
      const bytes = base64urlDecode(encoded);
      if (kind === 'private') {
        return privateKeyFromSeed(alg, bytes, options.extractable ?? false);
      }
      if (bytes.length !== lengths.publicKey) {
        throw new CryptoVerificationError('invalid', {
          detail: `${alg} public key must be ${lengths.publicKey} bytes, got ${bytes.length}`,
        });
      }
      return new MlDsaKey({ alg, kind: 'public', material: bytes });
    },
  });
}

/** Native ML-DSA-65 (`aws_lc_rs::signature::ML_DSA_65_SIGNING` / `ML_DSA_65`). */
export const mlDsaNativeBackend: SignatureBackend =
  nativeMlDsaBackend('ML-DSA-65');

/** Native ML-DSA-87 (`aws_lc_rs::signature::ML_DSA_87_SIGNING` / `ML_DSA_87`, #1198). */
export const mlDsa87NativeBackend: SignatureBackend =
  nativeMlDsaBackend('ML-DSA-87');

/** Native ML-DSA-44 (`aws_lc_rs::signature::ML_DSA_44_SIGNING` / `ML_DSA_44`, #1241). */
export const mlDsa44NativeBackend: SignatureBackend =
  nativeMlDsaBackend('ML-DSA-44');

/** Every native backend, one per ML-DSA parameter set, by its algorithm. */
export const NATIVE_ML_DSA_BACKENDS: Readonly<
  Record<MlDsaAlgorithm, SignatureBackend>
> = Object.freeze({
  'ML-DSA-44': mlDsa44NativeBackend,
  'ML-DSA-65': mlDsaNativeBackend,
  'ML-DSA-87': mlDsa87NativeBackend,
});

/** The native ML-DSA-65 backend if its addon is built for this host, else null. */
export function getNativeBackendIfAvailable(): SignatureBackend | null {
  return isNativeAddonAvailable() ? mlDsaNativeBackend : null;
}
