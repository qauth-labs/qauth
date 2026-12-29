import {
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  type JsonWebKeyInput,
  type KeyObject,
  sign as nodeSign,
  verify as nodeVerify,
} from 'node:crypto';

import type { SlhDsaAlgorithm } from '../algorithms';
import { CryptoVerificationError } from '../errors';
import {
  assertSlhDsaSigningKey,
  SLH_DSA_LENGTHS,
  SlhDsaKey,
  type SlhDsaKeyPair,
} from '../keys';
import type {
  GenerateRawKeyPairOptions,
  ImportRawKeyOptions,
  SlhDsaSignatureBackend,
} from '../primitives';

/**
 * SLH-DSA (FIPS 205) over `node:crypto` (#1247): the backend of a hybrid
 * token's hash-based second signature, `SLH-DSA-SHA2-128f` (ADR-022, the
 * 2026-12-05 amendment). OpenSSL 3.5, which Node.js 26 links, implements it;
 * the native backend (#244) does not, because its cryptography library has no
 * SLH-DSA, and `@noble/post-quantum` takes about ten times as long to sign
 * (256 ms against 25 ms, ADR-022), so it never signs here.
 *
 * Every operation is pure SLH-DSA, `slh_sign` and `slh_verify` (FIPS 205
 * §10.2.1 and §10.3), with the empty context string: `node:crypto` signs and
 * verifies so when no context is given, and never pre-hashes (HashSLH-DSA is
 * another algorithm, with other OIDs, that this backend cannot reach).
 * OpenSSL's signing is randomized (FIPS 205's hedged variant, `opt_rand`
 * fresh): two signatures over the same input differ, so never assert
 * byte-exact signature output.
 *
 * Keys are the FIPS 205 byte strings (`SlhDsaKey`); each call builds the
 * `KeyObject` it needs from them as an AKP JWK, the form Node.js 26 reads
 * and writes for SLH-DSA.
 */

/** The `node:crypto` key type of each parameter set. */
const NODE_KEY_TYPE = Object.freeze({
  'SLH-DSA-SHA2-128f': 'slh-dsa-sha2-128f',
} as const satisfies Record<SlhDsaAlgorithm, string>);

function base64urlEncode(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString('base64url');
}

function base64urlDecode(encoded: string): Uint8Array {
  return new Uint8Array(Buffer.from(encoded, 'base64url'));
}

/**
 * The `node:crypto` private key of FIPS 205 private key bytes. The public key
 * is their last half (FIPS 205 §9.1), which Node.js wants beside them in the
 * JWK.
 */
function privateKeyObject(
  alg: SlhDsaAlgorithm,
  secretKey: Uint8Array
): KeyObject {
  const half = SLH_DSA_LENGTHS[alg].publicKey;
  const jwk = {
    kty: 'AKP',
    alg,
    pub: base64urlEncode(secretKey.subarray(secretKey.length - half)),
    priv: base64urlEncode(secretKey),
  };
  return createPrivateKey({ key: jwk, format: 'jwk' } as JsonWebKeyInput);
}

function publicKeyObject(
  alg: SlhDsaAlgorithm,
  publicKey: Uint8Array
): KeyObject {
  const jwk = { kty: 'AKP', alg, pub: base64urlEncode(publicKey) };
  return createPublicKey({ key: jwk, format: 'jwk' } as JsonWebKeyInput);
}

/** The FIPS 205 bytes of a `node:crypto` key, read from its AKP JWK. */
function exportedBytes(key: KeyObject, member: 'pub' | 'priv'): Uint8Array {
  const value = (key.export({ format: 'jwk' }) as Record<string, unknown>)[
    member
  ];
  if (typeof value !== 'string') {
    throw new Error(`node:crypto exported no '${member}' for an SLH-DSA key`);
  }
  return base64urlDecode(value);
}

/**
 * Derive the public key of a private SLH-DSA key: the last half of its FIPS
 * 205 bytes, `PK.seed || PK.root` (FIPS 205 §9.1). Exact and backend-agnostic,
 * like `deriveMlDsaPublicKey`; used to publish the public half in a JWKS.
 */
export function deriveSlhDsaPublicKey(privateKey: SlhDsaKey): SlhDsaKey {
  if (!(privateKey instanceof SlhDsaKey) || privateKey.kind !== 'private') {
    throw new Error('deriveSlhDsaPublicKey requires a private SLH-DSA key');
  }
  const lengths = SLH_DSA_LENGTHS[privateKey.alg];
  const secretKey = privateKey.material();
  return new SlhDsaKey({
    alg: privateKey.alg,
    kind: 'public',
    material: Uint8Array.from(
      secretKey.subarray(lengths.secretKey - lengths.publicKey)
    ),
  });
}

/** The `node:crypto` backend of one SLH-DSA parameter set. */
function nodeSlhDsaBackend(alg: SlhDsaAlgorithm): SlhDsaSignatureBackend {
  const lengths = SLH_DSA_LENGTHS[alg];
  const refuse = (cause?: unknown): never => {
    // One failure vocabulary: a forged, malformed or wrong-length signature
    // and a key of another set all read the same (no error-shape oracle).
    throw new CryptoVerificationError('invalid', {
      detail: 'signature verification failed',
      ...(cause === undefined ? {} : { cause }),
    });
  };

  return Object.freeze({
    algorithm: alg,

    generateKeyPair(options: GenerateRawKeyPairOptions = {}): SlhDsaKeyPair {
      // OpenSSL draws SK.seed, SK.prf and PK.seed from its CSPRNG.
      const { privateKey, publicKey } = generateKeyPairSync(NODE_KEY_TYPE[alg]);
      return {
        privateKey: new SlhDsaKey({
          alg,
          kind: 'private',
          material: exportedBytes(privateKey, 'priv'),
          extractable: options.extractable ?? false,
        }),
        publicKey: new SlhDsaKey({
          alg,
          kind: 'public',
          material: exportedBytes(publicKey, 'pub'),
        }),
      };
    },

    async sign(
      privateKey: SlhDsaKey,
      message: Uint8Array
    ): Promise<Uint8Array> {
      assertSlhDsaSigningKey(privateKey, alg);
      const keyObject = privateKeyObject(alg, privateKey.material());
      // The callback form runs on libuv's thread pool, off the event loop.
      // The server's own signing pool (#1248) replaces this backend.
      const signature = await new Promise<Buffer>((resolve, reject) => {
        nodeSign(null, message, keyObject, (error, signed) => {
          if (error === null) resolve(signed);
          else reject(error);
        });
      });
      if (signature.length !== lengths.signature) {
        throw new Error(
          `${alg} sign produced ${signature.length} bytes, not ${lengths.signature}`
        );
      }
      return new Uint8Array(signature);
    },

    verify(
      publicKey: SlhDsaKey,
      message: Uint8Array,
      signature: Uint8Array
    ): void {
      if (
        !(publicKey instanceof SlhDsaKey) ||
        publicKey.alg !== alg ||
        publicKey.kind !== 'public'
      ) {
        throw new CryptoVerificationError('invalid', {
          detail: `${alg} verify requires a public ${alg} key`,
        });
      }
      if (
        !(signature instanceof Uint8Array) ||
        signature.length !== lengths.signature
      )
        refuse();
      let ok: boolean;
      try {
        ok = nodeVerify(
          null,
          message,
          publicKeyObject(alg, publicKey.material()),
          signature
        );
      } catch (cause) {
        return refuse(cause);
      }
      if (!ok) refuse();
    },

    exportKey(key: SlhDsaKey): string {
      if (!(key instanceof SlhDsaKey) || key.alg !== alg) {
        throw new Error(`exportKey requires an ${alg} key`);
      }
      if (key.kind === 'private' && !key.extractable) {
        throw new Error(`Cannot export a non-extractable ${alg} private key`);
      }
      return base64urlEncode(key.material());
    },

    importKey(
      encoded: string,
      kind: 'public' | 'private',
      options: ImportRawKeyOptions = {}
    ): SlhDsaKey {
      const bytes = base64urlDecode(encoded);
      const expected =
        kind === 'private' ? lengths.secretKey : lengths.publicKey;
      if (bytes.length !== expected) {
        throw new CryptoVerificationError('invalid', {
          detail: `${alg} ${kind} key must be ${expected} bytes, got ${bytes.length}`,
        });
      }
      // Read once by OpenSSL, so a key it cannot load is refused here rather
      // than at the first signature.
      try {
        if (kind === 'private') privateKeyObject(alg, bytes);
        else publicKeyObject(alg, bytes);
      } catch (cause) {
        throw new CryptoVerificationError('invalid', {
          detail: `${alg} ${kind} key is not one OpenSSL reads`,
          cause,
        });
      }
      return new SlhDsaKey({
        alg,
        kind,
        material: bytes,
        ...(kind === 'private'
          ? { extractable: options.extractable ?? false }
          : {}),
      });
    },
  });
}

/** SLH-DSA-SHA2-128f over `node:crypto` (#1247). */
export const slhDsaSha2128fBackend: SlhDsaSignatureBackend =
  nodeSlhDsaBackend('SLH-DSA-SHA2-128f');
