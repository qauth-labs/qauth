import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';

import {
  deriveMlDsaPublicKey,
  extractJwsSigningInput,
  getSignatureBackend,
  isMlDsaAlgorithm,
  type MlDsaAlgorithm,
} from '@qauth-labs/core-crypto';
import { describe, expect, it } from 'vitest';

import { isNativeAddonAvailable, NATIVE_ML_DSA_BACKENDS } from './index';

/**
 * The parallel hybrid JWS vectors (`test-vectors/pqc/parallel-hybrid-jws.json`,
 * #740), cross-checked with the native ML-DSA backends of this library, each
 * case under the parameter set its signed `pqc_alg` names (ML-DSA-65 or, since
 * #1198, ML-DSA-87): every case whose outcome rests on the ML-DSA signature
 * itself, the valid ones and
 * the `pqc-signature` failures, comes out the same here as under the noble
 * backend that signed them. The other way round too (#1197): the native
 * backend signs each valid case's signing input again with the case's key,
 * which it derives from the fixed seed the generator derived it from, and the
 * noble backend verifies that signature with the case's published key. The
 * file is read by path; libs/server/jwt loads it through the shared loader.
 * Skipped, like the other interop suites, where the addon is not built; the
 * supply-chain workflow builds it.
 */
interface VectorCase {
  id: string;
  input: {
    token: string;
    pqc_signature?: string;
    jwks: {
      keys: { kty?: string; kid?: string; alg?: string; pub?: string }[];
    };
  };
  expected: { valid: boolean; reason?: string };
}

const root = resolve(__dirname, '..', '..', '..', '..');
const file = JSON.parse(
  readFileSync(
    join(root, 'test-vectors', 'pqc', 'parallel-hybrid-jws.json'),
    'utf8'
  )
) as { source: string; cases: VectorCase[] };

/** The ML-DSA key the case's signed header names, as check (7) finds it. */
function publicKeyOf(vector: VectorCase): string | undefined {
  return mlDsaKeyOf(vector)?.pub;
}

/**
 * The parameter set the case's signed `pqc_alg` names, when it is one this
 * library has. A header without `pqc_alg` names none; its detached signature,
 * as in `classical-unvouched-signature`, is the set's ML-DSA-65 key's.
 */
function signedAlgOf({ input }: VectorCase): MlDsaAlgorithm | undefined {
  const header = JSON.parse(
    Buffer.from(input.token.split('.')[0] ?? '', 'base64url').toString('utf8')
  ) as Record<string, unknown>;
  const alg = header['pqc_alg'];
  if (alg === undefined) return 'ML-DSA-65';
  return isMlDsaAlgorithm(alg) ? alg : undefined;
}

function mlDsaKeyOf(
  vector: VectorCase
): VectorCase['input']['jwks']['keys'][number] | undefined {
  const { input } = vector;
  const header = JSON.parse(
    Buffer.from(input.token.split('.')[0] ?? '', 'base64url').toString('utf8')
  ) as Record<string, unknown>;
  const kid = header['pqc_kid'];
  const alg = signedAlgOf(vector);
  if (alg === undefined) return undefined;
  const keys = input.jwks.keys.filter(
    (key) =>
      key.kty === 'AKP' &&
      key.alg === alg &&
      (kid === undefined || key.kid === kid)
  );
  return keys.length === 1 ? keys[0] : undefined;
}

/** The case's parameter set; only cases with one reach the suites below. */
function algOf(vector: VectorCase): MlDsaAlgorithm {
  const alg = signedAlgOf(vector);
  if (alg === undefined) throw new Error(`${vector.id}: no ML-DSA pqc_alg`);
  return alg;
}

/**
 * The labels the generator derives each ML-DSA-65 key's seed from
 * (`libs/core/crypto/src/scripts/export-parallel-hybrid-vectors.ts`), by kid.
 */
const SEED_LABELS: Readonly<Record<string, string>> = {
  'throwaway-test-parallel-hybrid-ml-dsa-65-1':
    'parallel-hybrid ml-dsa-65 key 1',
  'throwaway-test-parallel-hybrid-ml-dsa-65-2':
    'parallel-hybrid ml-dsa-65 key 2',
  'throwaway-test-parallel-hybrid-ml-dsa-87-1':
    'parallel-hybrid ml-dsa-87 key 1',
};

/** A 32-byte seed: SHA-256 of a label that says it is a throwaway test key, as the generator makes it. */
function seedOf(label: string): string {
  return createHash('sha256')
    .update(`qauth test-vectors throwaway ${label}`)
    .digest()
    .toString('base64url');
}

/**
 * Cases decided by the ML-DSA-65 signature: the valid ones that carry one
 * (including `classical-unvouched-signature`, whose signature is genuine though
 * ignored) and the `pqc-signature` failures.
 */
const signatureCases = file.cases.filter(
  (c) =>
    c.input.pqc_signature !== undefined &&
    publicKeyOf(c) !== undefined &&
    (c.expected.valid || c.expected.reason === 'pqc-signature')
);

const suite = isNativeAddonAvailable() ? describe : describe.skip;

describe('the vectors the native cross-check reads', () => {
  it('include valid cases and pqc-signature failures, of both parameter sets', () => {
    expect(signatureCases.some((c) => c.expected.valid)).toBe(true);
    expect(
      signatureCases.some((c) => c.expected.reason === 'pqc-signature')
    ).toBe(true);
    for (const alg of ['ML-DSA-65', 'ML-DSA-87'] as const) {
      const ofAlg = signatureCases.filter((c) => algOf(c) === alg);
      expect(
        ofAlg.some((c) => c.expected.valid),
        alg
      ).toBe(true);
      expect(
        ofAlg.some((c) => c.expected.reason === 'pqc-signature'),
        alg
      ).toBe(true);
    }
  });

  it('record this cross-check in the file (#1200)', () => {
    expect(file.source).toContain(
      'The native backend (libs/core/crypto-native)'
    );
  });

  it("derive each valid case's key from the seed the generator derived it from", () => {
    expect(validCases.length).toBeGreaterThan(0);
    for (const vector of validCases) {
      const published = mlDsaKeyOf(vector);
      const label = SEED_LABELS[published?.kid ?? ''];
      expect(label, vector.id).toBeDefined();
      const noble = nobleOf(algOf(vector));
      const derived = deriveMlDsaPublicKey(
        noble.importKey(seedOf(label ?? ''), 'private')
      );
      expect(noble.exportKey(derived), vector.id).toBe(published?.pub);
    }
  });
});

/** The valid cases that carry a signature: their key and signing input are what a hybrid token has. */
const validCases = signatureCases.filter((c) => c.expected.valid);

/** The noble backend of `alg`, the one that signed the vectors. */
const nobleOf = (alg: MlDsaAlgorithm) => getSignatureBackend(alg, [alg]);

suite(
  'pqc/parallel-hybrid-jws vectors under the native ML-DSA backends',
  () => {
    it.each(signatureCases)('$id', (vector) => {
      const native = NATIVE_ML_DSA_BACKENDS[algOf(vector)];
      const key = native.importKey(publicKeyOf(vector) ?? '', 'public');
      const check = () =>
        native.verify(
          key,
          extractJwsSigningInput(vector.input.token),
          new Uint8Array(
            Buffer.from(vector.input.pqc_signature ?? '', 'base64url')
          )
        );
      if (vector.expected.valid) expect(check).not.toThrow();
      else expect(check).toThrow();
    });
  }
);

suite(
  'pqc/parallel-hybrid-jws vectors signed by the native backend, verified by the noble backend',
  () => {
    it.each(validCases)('$id', (vector) => {
      const published = mlDsaKeyOf(vector);
      const label = SEED_LABELS[published?.kid ?? ''];
      if (published?.pub === undefined || label === undefined)
        throw new Error('no key for the case');
      const message = extractJwsSigningInput(vector.input.token);
      const native = NATIVE_ML_DSA_BACKENDS[algOf(vector)];
      const noble = nobleOf(algOf(vector));

      const signature = native.sign(
        native.importKey(seedOf(label), 'private'),
        message
      );

      // The published key is the noble backend's derivation of the same seed:
      // it verifies only if both backends make one key of it.
      expect(() =>
        noble.verify(
          noble.importKey(published.pub ?? '', 'public'),
          message,
          signature
        )
      ).not.toThrow();
      // And the signature is bound to the input.
      const altered = Uint8Array.from(message);
      altered[0] = (altered[0] ?? 0) ^ 1;
      expect(() =>
        noble.verify(
          noble.importKey(published.pub ?? '', 'public'),
          altered,
          signature
        )
      ).toThrow();
    });
  }
);
