import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';

import {
  deriveMlDsaPublicKey,
  getSignatureBackend,
  isMlDsaAlgorithm,
  type MlDsaAlgorithm,
} from '@qauth-labs/core-crypto';
import { describe, expect, it } from 'vitest';

import { isNativeAddonAvailable, NATIVE_ML_DSA_BACKENDS } from './index';

/**
 * The AKP JWK vectors (`test-vectors/pqc/akp-jwk.json`, #1200) under the
 * native ML-DSA backends. The `pub` of every valid case, ML-DSA-44 (#1241),
 * ML-DSA-65 or ML-DSA-87, is the public key of the seed it was derived from: the throwaway seed of the
 * generator (`libs/core/crypto/src/scripts/export-akp-jwk-vectors.ts`), or for
 * an `rfc9964-example-*` case the all-zero seed of RFC 9964 Appendix A. The
 * native backend signs with that seed, and its own verify and the noble
 * backend's both take the signature under the case's `pub`. A case refused
 * for the length of its `pub` is refused by the native import too. The file is read by
 * path; skipped where the addon is not built, like the other interop suites.
 */
interface VectorCase {
  id: string;
  input: { jwk: { alg?: unknown; pub?: unknown; kid?: unknown } };
  expected: { valid: boolean; reason?: string };
}

const root = resolve(__dirname, '..', '..', '..', '..');
const file = JSON.parse(
  readFileSync(join(root, 'test-vectors', 'pqc', 'akp-jwk.json'), 'utf8')
) as { source: string; cases: VectorCase[] };

/** A 32-byte seed: SHA-256 of a label that says it is a throwaway test key, as the generator makes it. */
const throwawaySeed = (label: string) =>
  createHash('sha256').update(`qauth test-vectors throwaway ${label}`).digest();

/** The seed of each valid key, by its kid. */
const SEEDS: Readonly<Record<string, Buffer>> = {
  'throwaway-test-akp-jwk-ml-dsa-44-1': throwawaySeed(
    'akp-jwk ml-dsa-44 key 1'
  ),
  'throwaway-test-akp-jwk-ml-dsa-65-1': throwawaySeed(
    'akp-jwk ml-dsa-65 key 1'
  ),
  'throwaway-test-akp-jwk-ml-dsa-87-1': throwawaySeed(
    'akp-jwk ml-dsa-87 key 1'
  ),
  'throwaway-test-rfc9964-example-ml-dsa-44': Buffer.alloc(32),
  'throwaway-test-rfc9964-example-ml-dsa-65': Buffer.alloc(32),
  'throwaway-test-rfc9964-example-ml-dsa-87': Buffer.alloc(32),
};

const algOf = (vector: VectorCase): MlDsaAlgorithm => {
  const alg = vector.input.jwk.alg;
  if (!isMlDsaAlgorithm(alg))
    throw new Error(`${vector.id}: not a native parameter set`);
  return alg;
};

/** The valid keys of the parameter sets the native backend has. */
const validCases = file.cases.filter(
  (c) => c.expected.valid && isMlDsaAlgorithm(c.input.jwk.alg)
);

/** The raw public key of each native parameter set, in bytes (FIPS 204, Table 2). */
const PUBLIC_KEY_LENGTHS: Readonly<Record<MlDsaAlgorithm, number>> = {
  'ML-DSA-44': 1312,
  'ML-DSA-65': 1952,
  'ML-DSA-87': 2592,
};

/** The cases refused for a pub, in unpadded base64url, that decodes to the wrong length. */
const wrongLengthCases = file.cases.filter((c) => {
  const { alg, pub } = c.input.jwk;
  return (
    c.expected.reason === 'public-key' &&
    isMlDsaAlgorithm(alg) &&
    typeof pub === 'string' &&
    /^[A-Za-z0-9_-]+$/.test(pub) &&
    Buffer.from(pub, 'base64url').length !== PUBLIC_KEY_LENGTHS[alg]
  );
});

const MESSAGE = new TextEncoder().encode(
  'qauth test-vectors pqc/akp-jwk native cross-check'
);

const suite = isNativeAddonAvailable() ? describe : describe.skip;

describe('the AKP JWK vectors the native cross-check reads', () => {
  it('hold a valid key of every native parameter set, each with a known seed, and wrong lengths', () => {
    for (const alg of ['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87'] as const) {
      expect(
        validCases.filter((c) => algOf(c) === alg).length,
        alg
      ).toBeGreaterThanOrEqual(2);
    }
    for (const vector of validCases) {
      expect(SEEDS[String(vector.input.jwk.kid)], vector.id).toBeDefined();
    }
    expect(wrongLengthCases.length).toBeGreaterThan(0);
  });

  it("derive each valid case's pub from its seed, with the noble backend", () => {
    for (const vector of validCases) {
      const noble = getSignatureBackend(algOf(vector), [algOf(vector)]);
      const seed = SEEDS[String(vector.input.jwk.kid)] ?? Buffer.alloc(0);
      const derived = deriveMlDsaPublicKey(
        noble.importKey(seed.toString('base64url'), 'private')
      );
      expect(noble.exportKey(derived), vector.id).toBe(vector.input.jwk.pub);
    }
  });

  it('record this cross-check in the file', () => {
    expect(file.source).toContain(
      'The native backend (libs/core/crypto-native)'
    );
  });
});

suite('pqc/akp-jwk vectors under the native ML-DSA backends', () => {
  it.each(validCases)('$id: pub is the native key of its seed', (vector) => {
    const alg = algOf(vector);
    const native = NATIVE_ML_DSA_BACKENDS[alg];
    const noble = getSignatureBackend(alg, [alg]);
    const seed = SEEDS[String(vector.input.jwk.kid)] ?? Buffer.alloc(0);
    const pub = String(vector.input.jwk.pub);

    const signature = native.sign(
      native.importKey(seed.toString('base64url'), 'private'),
      MESSAGE
    );

    expect(() =>
      native.verify(native.importKey(pub, 'public'), MESSAGE, signature)
    ).not.toThrow();
    expect(() =>
      noble.verify(noble.importKey(pub, 'public'), MESSAGE, signature)
    ).not.toThrow();
  });

  it.each(wrongLengthCases)('$id: the native import refuses pub', (vector) => {
    const native = NATIVE_ML_DSA_BACKENDS[algOf(vector)];
    expect(() =>
      native.importKey(String(vector.input.jwk.pub), 'public')
    ).toThrow(/public key must be/);
  });
});
