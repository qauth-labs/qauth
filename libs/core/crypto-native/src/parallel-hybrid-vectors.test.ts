import { readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';

import { extractJwsSigningInput } from '@qauth-labs/core-crypto';
import { describe, expect, it } from 'vitest';

import { isNativeAddonAvailable, mlDsaNativeBackend } from './index';

/**
 * The parallel hybrid JWS vectors (`test-vectors/pqc/parallel-hybrid-jws.json`,
 * #740), cross-checked with the native ML-DSA-65 backend of this library: every case
 * whose outcome rests on the ML-DSA-65 signature itself, the valid ones and
 * the `pqc-signature` failures, comes out the same here as under the noble
 * backend that signed them. The file is read by path; libs/server/jwt loads it
 * through the shared loader. Skipped, like the other interop suites, where the
 * addon is not built; the supply-chain workflow builds it.
 */
interface VectorCase {
  id: string;
  input: {
    token: string;
    pqc_signature?: string;
    jwks: { keys: { kty?: string; kid?: string; alg?: string; pub?: string }[] };
  };
  expected: { valid: boolean; reason?: string };
}

const root = resolve(__dirname, '..', '..', '..', '..');
const file = JSON.parse(
  readFileSync(join(root, 'test-vectors', 'pqc', 'parallel-hybrid-jws.json'), 'utf8')
) as { cases: VectorCase[] };

/** The ML-DSA-65 key the case's signed header names, as check (7) finds it. */
function publicKeyOf({ input }: VectorCase): string | undefined {
  const header = JSON.parse(
    Buffer.from(input.token.split('.')[0] ?? '', 'base64url').toString('utf8')
  ) as Record<string, unknown>;
  const kid = header['pqc_kid'];
  const keys = input.jwks.keys.filter(
    (key) => key.kty === 'AKP' && key.alg === 'ML-DSA-65' && (kid === undefined || key.kid === kid)
  );
  return keys.length === 1 ? keys[0]?.pub : undefined;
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
  it('include valid cases and pqc-signature failures', () => {
    expect(signatureCases.some((c) => c.expected.valid)).toBe(true);
    expect(signatureCases.some((c) => c.expected.reason === 'pqc-signature')).toBe(true);
  });
});

suite('pqc/parallel-hybrid-jws vectors under the native ML-DSA-65 backend', () => {
  it.each(signatureCases)('$id', (vector) => {
    const key = mlDsaNativeBackend.importKey(publicKeyOf(vector) ?? '', 'public');
    const check = () =>
      mlDsaNativeBackend.verify(
        key,
        extractJwsSigningInput(vector.input.token),
        new Uint8Array(Buffer.from(vector.input.pqc_signature ?? '', 'base64url'))
      );
    if (vector.expected.valid) expect(check).not.toThrow();
    else expect(check).toThrow();
  });
});
