import { randomBytes } from 'node:crypto';

import { ml_dsa44, ml_dsa65, ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';

import type { MlDsaAlgorithm } from '../algorithms';
import { CryptoVerificationError } from '../errors';
import {
  assertMlDsaSigningKey,
  ML_DSA_LENGTHS,
  type MlDsaBackendId,
  MlDsaKey,
  type RawSigningKeyPair,
} from '../keys';
import type {
  GenerateRawKeyPairOptions,
  ImportRawKeyOptions,
  SignatureBackend,
} from '../primitives';

/**
 * ML-DSA (FIPS 204) signing backends over the pure-TypeScript
 * `@noble/post-quantum` library (ADR-005, #243): ML-DSA-65 (NIST category 3),
 * since #1198 ML-DSA-87 (category 5), and since #1241 ML-DSA-44 (category
 * 2), which signs plain ML-DSA tokens only. No native code — the AC's "no
 * native dependencies" holds by construction.
 *
 * `@noble/post-quantum` v0.8.0 API used here, the same for both parameter
 * sets (`ml_dsa44`, `ml_dsa65` and `ml_dsa87` from `@noble/post-quantum/ml-dsa.js`):
 * - `keygen(seed)` → `{ publicKey, secretKey }` (deterministic from a 32-byte
 *   seed).
 * - `sign(message, secretKey)` → signature. Default signing is HEDGED
 *   (FIPS 204's randomized mode): two signatures over the same input differ.
 *   NEVER assert byte-exact signature output.
 * - `verify(signature, message, publicKey)` → boolean; throws on a signature
 *   or key of another length than the set's.
 *
 * The 32-byte seed (ξ) is treated as the canonical private key: FIPS 204 keys
 * expand deterministically from it, so serialization stores the seed (43
 * base64url chars) and re-expands on import — far smaller than the expanded
 * secret key (4032 bytes for ML-DSA-65, 4896 for ML-DSA-87), and the exact
 * shape #246's AKP JWK `priv` member needs.
 */
function base64urlEncode(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString('base64url');
}

function base64urlDecode(encoded: string): Uint8Array {
  return new Uint8Array(Buffer.from(encoded, 'base64url'));
}

/**
 * Backend tag stamped on every private key this backend produces (#248 F2).
 * The noble backend signs from the EXPANDED secret key in `material()`, so a
 * key object from the seed-signing native backend must never reach `sign()`.
 */
const NOBLE_BACKEND: MlDsaBackendId = 'noble';

/** The noble implementation of each parameter set. */
const NOBLE_ML_DSA = Object.freeze({
  'ML-DSA-44': ml_dsa44,
  'ML-DSA-65': ml_dsa65,
  'ML-DSA-87': ml_dsa87,
} satisfies Record<MlDsaAlgorithm, typeof ml_dsa65>);

/** Build a private key of `alg` from a 32-byte seed by re-expanding it. */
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
  const { secretKey } = NOBLE_ML_DSA[alg].keygen(seed);
  return new MlDsaKey({
    alg,
    kind: 'private',
    material: secretKey,
    seed,
    extractable,
    backend: NOBLE_BACKEND,
  });
}

/**
 * Derive the public key from a private ML-DSA key (its seed), of the key's own
 * parameter set. FIPS 204 keys expand deterministically, so this is exact and
 * backend-agnostic — used to publish the public half in JWKS (#246) from a
 * configured private seed.
 */
export function deriveMlDsaPublicKey(privateKey: MlDsaKey): MlDsaKey {
  if (
    privateKey.kind !== 'private' ||
    !Object.hasOwn(NOBLE_ML_DSA, privateKey.alg)
  ) {
    throw new Error('deriveMlDsaPublicKey requires a private ML-DSA key');
  }
  const { publicKey } = NOBLE_ML_DSA[privateKey.alg].keygen(privateKey.seed());
  return new MlDsaKey({
    alg: privateKey.alg,
    kind: 'public',
    material: publicKey,
  });
}

/**
 * Derive the ML-DSA public key from a private key and immediately ZEROIZE
 * the private key (#248 F10).
 *
 * Boot-time JWKS publication needs the private seed for exactly one operation —
 * deriving the public half — and has no reason to keep it resident for the
 * process lifetime. This pairs the derivation with
 * {@link MlDsaKey.destroy}, so the transient seed is overwritten and the key
 * object is marked unusable before the caller ever sees the public key.
 *
 * Zeroization is best-effort (a managed runtime may retain GC copies), and the
 * private key is destroyed even if it is the caller's only reference — pass a
 * key you own, typically one freshly produced by `importKey(seed, 'private')`.
 *
 * @param privateKey - Transient private key; DESTROYED before this returns.
 * @returns The derived public {@link MlDsaKey}.
 */
export function deriveMlDsaPublicKeyAndZeroize(privateKey: MlDsaKey): MlDsaKey {
  try {
    return deriveMlDsaPublicKey(privateKey);
  } finally {
    privateKey.destroy();
  }
}

/** The noble backend of one parameter set. */
function nobleMlDsaBackend(alg: MlDsaAlgorithm): SignatureBackend {
  const noble = NOBLE_ML_DSA[alg];
  const lengths = ML_DSA_LENGTHS[alg];
  return Object.freeze({
    algorithm: alg,

    generateKeyPair(
      options: GenerateRawKeyPairOptions = {}
    ): RawSigningKeyPair {
      // Fresh CSPRNG seed on every call — NEVER a fixed seed outside tests.
      const seed = new Uint8Array(randomBytes(lengths.seed));
      const { publicKey } = noble.keygen(seed);
      const privateKey = privateKeyFromSeed(
        alg,
        seed,
        options.extractable ?? false
      );
      return {
        privateKey,
        publicKey: new MlDsaKey({ alg, kind: 'public', material: publicKey }),
      };
    },

    sign(privateKey: MlDsaKey, message: Uint8Array): Uint8Array {
      // #248 F2: also refuses a native-backend (seed-material) key object, and
      // #1198: a key of the other parameter set.
      assertMlDsaSigningKey(privateKey, NOBLE_BACKEND, alg);
      // noble: sign(message, secretKey).
      return noble.sign(message, privateKey.material());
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
        // noble: verify(signature, message, publicKey). Returns false for a
        // forged signature. It throws a RangeError for a wrong-length
        // signature (since 0.8.0; false before) or public key (which importKey
        // already rejects, so only a directly-constructed bad key gets here),
        // and a TypeError for a signature that is not a Uint8Array. The catch and the `!ok`
        // branch normalize to the SAME CryptoVerificationError, so no oracle
        // distinguishes forged from malformed.
        ok = noble.verify(signature, message, publicKey.material());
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
        // Canonical private form is the seed, not the expanded secret key.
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
        // privateKeyFromSeed validates the seed length.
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

/** ML-DSA-44 over `@noble/post-quantum` (`ml_dsa44`, #1241). */
export const mlDsa44Backend: SignatureBackend = nobleMlDsaBackend('ML-DSA-44');

/** ML-DSA-65 over `@noble/post-quantum` (`ml_dsa65`). */
export const mlDsa65Backend: SignatureBackend = nobleMlDsaBackend('ML-DSA-65');

/** ML-DSA-87 over `@noble/post-quantum` (`ml_dsa87`, #1198). */
export const mlDsa87Backend: SignatureBackend = nobleMlDsaBackend('ML-DSA-87');
