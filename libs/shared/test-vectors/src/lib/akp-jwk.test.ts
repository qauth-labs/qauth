import {
  createHash,
  createPrivateKey,
  createPublicKey,
  type webcrypto,
} from 'node:crypto';

import { describe, expect, it } from 'vitest';

import { loadVectors } from './load';

/**
 * The AKP JWK vectors (`test-vectors/pqc/akp-jwk.json`, #1200), checked by a
 * reader written here from the file's description alone, with `node:crypto`:
 * OpenSSL 3.5 reads each valid key as an ML-DSA public key of its set and writes
 * the same `pub` back, not the `@noble/post-quantum` code that derived the keys.
 * tools/pqc-interop checks the same file with Go's crypto/mldsa.
 */
interface AkpJwkInput {
  jwk: Record<string, unknown>;
}

type Expected =
  | { valid: true; thumbprint: string }
  | { valid: false; reason: string };

const vectors = loadVectors<AkpJwkInput, Expected>('pqc/akp-jwk');

/** FIPS 204, Table 2: the public key of each parameter set, in bytes. */
const PUBLIC_KEY_LENGTHS: Readonly<Record<string, number>> = {
  'ML-DSA-44': 1312,
  'ML-DSA-65': 1952,
  'ML-DSA-87': 2592,
};

/** Unpadded base64url (RFC 7515 §2). */
const BASE64URL = /^[A-Za-z0-9_-]*$/;

const thumbprintOf = (alg: string, pub: string) =>
  createHash('sha256')
    .update(JSON.stringify({ alg, kty: 'AKP', pub }))
    .digest('base64url');

/** The reader the file's description defines, step by step. */
function read({ jwk }: AkpJwkInput): Expected {
  const fail = (reason: string): Expected => ({ valid: false, reason });
  // (1) and (2).
  if (jwk['kty'] !== 'AKP') return fail('key-type');
  const alg = jwk['alg'];
  if (typeof alg !== 'string' || !Object.hasOwn(PUBLIC_KEY_LENGTHS, alg))
    return fail('algorithm');
  // (3).
  if ('priv' in jwk) return fail('private-key');
  // (4): unpadded, canonical base64url of the raw key of alg's set.
  const pub = jwk['pub'];
  if (typeof pub !== 'string' || !BASE64URL.test(pub))
    return fail('public-key');
  const raw = Buffer.from(pub, 'base64url');
  if (
    raw.length !== PUBLIC_KEY_LENGTHS[alg] ||
    raw.toString('base64url') !== pub
  ) {
    return fail('public-key');
  }
  // OpenSSL reads it as a public key of that set and writes the same bytes back.
  const exported = createPublicKey({
    key: { kty: 'AKP', alg, pub } as webcrypto.JsonWebKey,
    format: 'jwk',
  }).export({ format: 'jwk' }) as webcrypto.JsonWebKey & { pub?: string };
  if (exported.alg !== alg || exported.pub !== pub) return fail('public-key');
  return { valid: true, thumbprint: thumbprintOf(alg, pub) };
}

/** RFC 9881 seed-only PKCS#8 of an ML-DSA private key: this prefix, then the 32-byte seed. */
const SEED_PKCS8_PREFIX: Readonly<Record<string, string>> = {
  'ML-DSA-44': '3034020100300b0609608648016503040311' + '04228020',
  'ML-DSA-65': '3034020100300b0609608648016503040312' + '04228020',
  'ML-DSA-87': '3034020100300b0609608648016503040313' + '04228020',
};

/** The kid RFC 9964 Appendix A printed for each all-zero-seed key: its thumbprint. */
const RFC9964_KIDS: Readonly<Record<string, string>> = {
  'ML-DSA-44': 'T4xl70S7MT6Zeq6r9V9fPJGVn76wfnXJ21-gyo0Gu6o',
  'ML-DSA-65': 'Suiu29qbfuaBaR4Ats-c6XQBePB_OpAxAwcTR_0KXVM',
  'ML-DSA-87': 'tRn1JNIkgMsABVQBlXeDHxAIcclh-2IX0UdDEzPt5XU',
};

describe('pqc/akp-jwk vectors, checked with node:crypto (OpenSSL ML-DSA)', () => {
  it.each(vectors.cases)('$id', ({ input, expected }) => {
    expect(read(input)).toEqual(expected);
  });

  it.each(Object.keys(RFC9964_KIDS))(
    'holds the RFC 9964 example key of %s, as OpenSSL derives it from the all-zero seed',
    (alg) => {
      const privateKey = createPrivateKey({
        key: Buffer.concat([
          Buffer.from(SEED_PKCS8_PREFIX[alg] ?? '', 'hex'),
          Buffer.alloc(32),
        ]),
        format: 'der',
        type: 'pkcs8',
      });
      const { pub } = createPublicKey(privateKey).export({ format: 'jwk' }) as {
        pub?: string;
      };
      expect(thumbprintOf(alg, pub ?? '')).toBe(RFC9964_KIDS[alg]);
      const example = vectors.cases.find(
        ({ id }) => id === `rfc9964-example-${alg.toLowerCase()}`
      );
      expect(example?.input.jwk['pub']).toBe(pub);
      expect(example?.expected).toEqual({
        valid: true,
        thumbprint: RFC9964_KIDS[alg],
      });
    }
  );

  it('is recorded in the file as a cross-check of every case (#1200)', () => {
    expect(vectors.source).toContain(
      'Cross-checked, every case: with node:crypto over OpenSSL 3.5 (libs/shared/test-vectors)'
    );
  });

  it('has a valid key of each parameter set, and a case for each reason', () => {
    const outcomes = vectors.cases.map(({ input, expected }) => ({
      alg: input.jwk['alg'],
      ...expected,
    }));
    for (const alg of Object.keys(PUBLIC_KEY_LENGTHS)) {
      expect(outcomes.some((o) => o.valid && o.alg === alg)).toBe(true);
    }
    const reasons = new Set(
      outcomes.flatMap((o) => (o.valid ? [] : [o.reason]))
    );
    expect([...reasons].sort()).toEqual([
      'algorithm',
      'key-type',
      'private-key',
      'public-key',
    ]);
  });
});
