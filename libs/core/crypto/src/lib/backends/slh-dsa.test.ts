import {
  createHash,
  createPrivateKey,
  type JsonWebKeyInput,
  sign as nodeSign,
} from 'node:crypto';
import { inspect } from 'node:util';

import { slh_dsa_sha2_128f } from '@noble/post-quantum/slh-dsa.js';
import { describe, expect, it } from 'vitest';

import { CryptoVerificationError } from '../errors';
import type { SlhDsaKey } from '../keys';
import { SLH_DSA_SHA2_128F_LENGTHS } from '../keys';
import { mlDsa65Backend } from './ml-dsa';
import {
  deriveSlhDsaPublicKey,
  slhDsaSha2128fBackend as backend,
} from './slh-dsa';

/**
 * The SLH-DSA-SHA2-128f backend over `node:crypto` (#1247). `@noble/post-quantum`,
 * an implementation that shares no code with OpenSSL, checks its signatures
 * here and signs the ones it must verify: noble never signs on the server
 * (ADR-022), only in tests.
 */
const message = new TextEncoder().encode('header.payload');

/** A fixed-seed key: noble derives the FIPS 205 private key from 48 bytes. */
function fixedKey(label: string) {
  const seed = createHash('sha384')
    .update(`slh-dsa backend test ${label}`)
    .digest();
  const { secretKey, publicKey } = slh_dsa_sha2_128f.keygen(seed);
  return {
    secretKey,
    publicKey,
    privateKey: backend.importKey(
      Buffer.from(secretKey).toString('base64url'),
      'private',
      {
        extractable: true,
      }
    ),
    public: backend.importKey(
      Buffer.from(publicKey).toString('base64url'),
      'public'
    ),
  };
}

describe('SLH-DSA-SHA2-128f over node:crypto (#1247)', () => {
  it('generates a key pair of the FIPS 205 lengths, the private key ending with the public one', () => {
    const { privateKey, publicKey } = backend.generateKeyPair({
      extractable: true,
    });
    expect(privateKey.alg).toBe('SLH-DSA-SHA2-128f');
    expect(privateKey.kind).toBe('private');
    expect(publicKey.kind).toBe('public');
    expect(privateKey.material()).toHaveLength(
      SLH_DSA_SHA2_128F_LENGTHS.secretKey
    );
    expect(publicKey.material()).toHaveLength(
      SLH_DSA_SHA2_128F_LENGTHS.publicKey
    );
    expect(Buffer.from(privateKey.material().subarray(32))).toEqual(
      Buffer.from(publicKey.material())
    );
    expect(deriveSlhDsaPublicKey(privateKey).material()).toEqual(
      publicKey.material()
    );
  });

  it('signs asynchronously, 17088 bytes, and verifies its own signature', async () => {
    const { privateKey, publicKey } = backend.generateKeyPair();
    const pending = backend.sign(privateKey, message);
    expect(pending).toBeInstanceOf(Promise);
    const signature = await pending;
    expect(signature).toHaveLength(17088);
    expect(() => backend.verify(publicKey, message, signature)).not.toThrow();
  });

  it('signs with fresh randomness: two signatures over one input differ', async () => {
    const { privateKey } = fixedKey('hedged');
    const [a, b] = await Promise.all([
      backend.sign(privateKey, message),
      backend.sign(privateKey, message),
    ]);
    expect(Buffer.from(a).equals(Buffer.from(b))).toBe(false);
  });

  it('makes pure SLH-DSA signatures with the empty context, which noble verifies', async () => {
    const key = fixedKey('noble verifies');
    const signature = await backend.sign(key.privateKey, message);
    // noble's verify is slh_verify with the empty context unless one is given.
    expect(slh_dsa_sha2_128f.verify(signature, message, key.publicKey)).toBe(
      true
    );
    expect(
      slh_dsa_sha2_128f.verify(signature, message, key.publicKey, {
        context: new Uint8Array([1]),
      })
    ).toBe(false);
  });

  it('verifies a signature noble made, and refuses one made with a context string', () => {
    const key = fixedKey('node verifies');
    const nobleSignature = slh_dsa_sha2_128f.sign(message, key.secretKey);
    expect(() =>
      backend.verify(key.public, message, nobleSignature)
    ).not.toThrow();
    const withContext = nodeSign(null, message, {
      key: createPrivateKey({
        key: {
          kty: 'AKP',
          alg: 'SLH-DSA-SHA2-128f',
          pub: Buffer.from(key.publicKey).toString('base64url'),
          priv: Buffer.from(key.secretKey).toString('base64url'),
        },
        format: 'jwk',
      } as JsonWebKeyInput),
      context: new Uint8Array([1]),
    } as Parameters<typeof nodeSign>[2]);
    expect(() => backend.verify(key.public, message, withContext)).toThrow(
      CryptoVerificationError
    );
  });

  it('refuses a flipped bit, another message, and a signature of the wrong length, alike', async () => {
    const key = fixedKey('refusals');
    const signature = await backend.sign(key.privateKey, message);
    const flipped = Uint8Array.from(signature);
    flipped[100] = (flipped[100] ?? 0) ^ 1;
    const other = new TextEncoder().encode('header.other');
    for (const [input, sig] of [
      [message, flipped],
      [other, signature],
      [message, signature.subarray(0, 17087)],
      [message, Uint8Array.from([...signature, 0])],
      [message, new Uint8Array(0)],
    ] as const) {
      expect(() => backend.verify(key.public, input, sig)).toThrow(
        new CryptoVerificationError('invalid', {
          detail: 'signature verification failed',
        })
      );
    }
  });

  it('refuses to sign with a public key, an ML-DSA key or a destroyed key', async () => {
    const key = fixedKey('sign refusals');
    await expect(backend.sign(key.public, message)).rejects.toThrow(
      /private SLH-DSA-SHA2-128f/
    );
    const mlDsa = mlDsa65Backend.generateKeyPair().privateKey;
    await expect(
      backend.sign(mlDsa as unknown as SlhDsaKey, message)
    ).rejects.toThrow(/private SLH-DSA-SHA2-128f/);
    const doomed = backend.importKey(
      Buffer.from(key.secretKey).toString('base64url'),
      'private'
    );
    doomed.destroy();
    await expect(backend.sign(doomed, message)).rejects.toThrow(/destroyed/);
  });

  it('refuses to verify with a private key', async () => {
    const key = fixedKey('verify refusals');
    const signature = await backend.sign(key.privateKey, message);
    expect(() => backend.verify(key.privateKey, message, signature)).toThrow(
      /requires a public SLH-DSA-SHA2-128f key/
    );
  });

  it('exports a key as the FIPS 205 bytes and imports it back', async () => {
    const key = fixedKey('export');
    expect(backend.exportKey(key.privateKey)).toBe(
      Buffer.from(key.secretKey).toString('base64url')
    );
    expect(backend.exportKey(key.public)).toBe(
      Buffer.from(key.publicKey).toString('base64url')
    );
    // The public key's 32 bytes are 43 base64url characters.
    expect(backend.exportKey(key.public)).toHaveLength(43);
    const signature = await backend.sign(key.privateKey, message);
    const reimported = backend.importKey(
      backend.exportKey(key.public),
      'public'
    );
    expect(() => backend.verify(reimported, message, signature)).not.toThrow();
  });

  it('refuses to export a private key imported without extractable', () => {
    const key = fixedKey('not extractable');
    const locked = backend.importKey(
      Buffer.from(key.secretKey).toString('base64url'),
      'private'
    );
    expect(() => backend.exportKey(locked)).toThrow(/non-extractable/);
  });

  it.each([
    ['private', 63],
    ['private', 65],
    ['private', 32],
    ['public', 31],
    ['public', 33],
    ['public', 64],
  ] as const)('refuses a %s key of %d bytes', (kind, length) => {
    expect(() =>
      backend.importKey(Buffer.alloc(length, 1).toString('base64url'), kind)
    ).toThrow(CryptoVerificationError);
  });

  it('keeps key material out of logs', () => {
    const key = fixedKey('redaction');
    const hex = Buffer.from(key.secretKey).toString('hex');
    expect(JSON.stringify(key.privateKey)).not.toContain(
      Buffer.from(key.secretKey).toString('base64url')
    );
    expect(JSON.stringify(key.privateKey)).toContain('[redacted]');
    expect(inspect(key.privateKey)).toBe(
      'SlhDsaKey<SLH-DSA-SHA2-128f private [redacted]>'
    );
    expect(inspect(key.privateKey)).not.toContain(hex.slice(0, 16));
  });

  it('derives the public key of a private key, and refuses a public one', () => {
    const key = fixedKey('derive');
    expect(
      Buffer.from(deriveSlhDsaPublicKey(key.privateKey).material())
    ).toEqual(Buffer.from(key.publicKey));
    expect(() => deriveSlhDsaPublicKey(key.public)).toThrow(
      /private SLH-DSA key/
    );
  });
});
