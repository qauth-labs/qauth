import { generateKeyPairSync, sign as nodeSign } from 'node:crypto';

import { slh_dsa_sha2_128f } from '@noble/post-quantum/slh-dsa.js';
import { base64url, type JWK } from 'jose';
import { afterEach, describe, expect, it, vi } from 'vitest';

import type { FetchLike } from '../types';
import {
  JWKS_CACHE_MAX_AGE_MS,
  JWKS_UNKNOWN_KID_COOLDOWN_MS,
  JwksCache,
} from './jwks-cache';
import { KidDenylist } from './kid-denylist';
import {
  isSlhDsaAlgorithm,
  namesSlhDsaAlgorithm,
  SLH_DSA_PARAMETER_SETS,
  slhDsaVerifier,
  verifySlhDsa,
} from './slh-dsa';

/**
 * The guard's SLH-DSA verification (#1249): `node:crypto` where the runtime
 * has SLH-DSA, `@noble/post-quantum` where it has not, to the same verdicts.
 */

const ALG = 'SLH-DSA-SHA2-128f';
const message = new TextEncoder().encode(
  'eyJhbGciOiJFZERTQSJ9.eyJzdWIiOiJ1c2VyLTEifQ'
);

/** A key pair and a signature of `message` made by `node:crypto`. */
const nodePair = generateKeyPairSync('slh-dsa-sha2-128f');
const nodePublicKey = base64url.decode(
  (nodePair.publicKey.export({ format: 'jwk' }) as { pub: string }).pub
);
const nodeSignature = new Uint8Array(
  nodeSign(null, message, nodePair.privateKey)
);

/** A key pair and a signature of `message` made by `@noble/post-quantum`, from a fixed seed. */
const noblePair = slh_dsa_sha2_128f.keygen(new Uint8Array(48).fill(3));
const nobleSignature = slh_dsa_sha2_128f.sign(message, noblePair.secretKey);

/** Make `node:crypto` unavailable, as on a runtime without `process.getBuiltinModule` or SLH-DSA. */
function withoutNodeCrypto(): void {
  const builtin = process.getBuiltinModule.bind(process);
  vi.spyOn(process, 'getBuiltinModule').mockImplementation(((id: string) =>
    id === 'node:crypto'
      ? undefined
      : builtin(id)) as typeof process.getBuiltinModule);
}

function flipped(bytes: Uint8Array, at: number): Uint8Array {
  const copy = new Uint8Array(bytes);
  copy[at] = (copy[at] ?? 0) ^ 0x01;
  return copy;
}

afterEach(() => {
  vi.restoreAllMocks();
});

describe('the SLH-DSA parameter sets', () => {
  it('holds SLH-DSA-SHA2-128f alone, with the sizes of FIPS 205', () => {
    expect(Object.keys(SLH_DSA_PARAMETER_SETS)).toEqual([ALG]);
    expect(SLH_DSA_PARAMETER_SETS[ALG]).toMatchObject({
      publicKeyBytes: 32,
      signatureBytes: 17088,
    });
    expect(nodePublicKey).toHaveLength(32);
    expect(nodeSignature).toHaveLength(17088);
    expect(nobleSignature).toHaveLength(17088);
  });

  it('accepts only the exact spelling of a supported set, and names every SLH-DSA set', () => {
    expect(isSlhDsaAlgorithm(ALG)).toBe(true);
    for (const other of [
      'slh-dsa-sha2-128f',
      'SLH-DSA-SHA2-128s',
      'SLH-DSA-SHAKE-128f',
      'ML-DSA-65',
      1,
    ]) {
      expect(isSlhDsaAlgorithm(other)).toBe(false);
    }
    expect(isSlhDsaAlgorithm('toString')).toBe(false);
    expect(namesSlhDsaAlgorithm('SLH-DSA-SHAKE-256s')).toBe(true);
    for (const other of ['ML-DSA-65', 'slh-dsa-sha2-128f', undefined, 7]) {
      expect(namesSlhDsaAlgorithm(other)).toBe(false);
    }
  });
});

describe.each([
  ['node:crypto', () => undefined],
  ['@noble/post-quantum', withoutNodeCrypto],
] as const)('verifySlhDsa with %s', (verifier, arrange) => {
  it('is the implementation the runtime selects', () => {
    arrange();
    expect(slhDsaVerifier()).toBe(verifier);
  });

  it('verifies signatures made by either implementation', () => {
    arrange();
    expect(verifySlhDsa(ALG, nodePublicKey, message, nodeSignature)).toBe(true);
    expect(
      verifySlhDsa(ALG, noblePair.publicKey, message, nobleSignature)
    ).toBe(true);
  });

  it('refuses another message, another key and a changed signature', () => {
    arrange();
    expect(
      verifySlhDsa(ALG, nodePublicKey, flipped(message, 3), nodeSignature)
    ).toBe(false);
    expect(verifySlhDsa(ALG, noblePair.publicKey, message, nodeSignature)).toBe(
      false
    );
    for (const at of [0, 16, 8000, 17087]) {
      expect(
        verifySlhDsa(ALG, nodePublicKey, message, flipped(nodeSignature, at))
      ).toBe(false);
    }
  });

  it('refuses a key or signature of another length, and an unknown set, without throwing', () => {
    arrange();
    expect(
      verifySlhDsa(ALG, nodePublicKey.slice(0, 31), message, nodeSignature)
    ).toBe(false);
    expect(
      verifySlhDsa(ALG, nodePublicKey, message, nodeSignature.slice(0, 17087))
    ).toBe(false);
    expect(
      verifySlhDsa(
        ALG,
        nodePublicKey,
        message,
        new Uint8Array([...nodeSignature, 0])
      )
    ).toBe(false);
    expect(
      verifySlhDsa(ALG, new Uint8Array(32), message, new Uint8Array(17088))
    ).toBe(false);
    expect(
      verifySlhDsa(
        'SLH-DSA-SHA2-128s' as typeof ALG,
        nodePublicKey,
        message,
        nodeSignature
      )
    ).toBe(false);
  });
});

describe('the JWKS cache', () => {
  const URL = 'https://auth.example.com/.well-known/jwks.json';

  function cacheServing(keys: JWK[]): JwksCache {
    const body = { keys };
    return new JwksCache({
      url: URL,
      timing: {
        maxAgeMs: JWKS_CACHE_MAX_AGE_MS,
        unknownKidCooldownMs: JWKS_UNKNOWN_KID_COOLDOWN_MS,
      },
      denylist: new KidDenylist(),
      fetch: (async () => ({
        ok: true,
        status: 200,
        json: async () => structuredClone(body),
        text: async () => JSON.stringify(body),
      })) as FetchLike,
    });
  }

  const slhJwk: JWK = {
    kty: 'AKP',
    alg: ALG,
    kid: 'slh-1',
    use: 'sig',
    pub: base64url.encode(nodePublicKey),
  };
  const mlJwk: JWK = {
    kty: 'AKP',
    alg: 'ML-DSA-65',
    kid: 'ml-1',
    use: 'sig',
    pub: 'AAAA',
  };

  it('says whether the set publishes an SLH-DSA key, once it has one', async () => {
    const withSlh = cacheServing([mlJwk, slhJwk]);
    expect(withSlh.publishesSlhDsaKey()).toBeUndefined();
    await expect(withSlh.resolveAkpKey(ALG, 'slh-1')).resolves.toMatchObject({
      pub: slhJwk.pub,
    });
    expect(withSlh.publishesSlhDsaKey()).toBe(true);
    const without = cacheServing([mlJwk, { ...slhJwk, kty: 'OKP' }]);
    await without.resolveAkpKey('ML-DSA-65', 'ml-1');
    expect(without.publishesSlhDsaKey()).toBe(false);
    expect(without.publishesAkpKey()).toBe(true);
  });
});
