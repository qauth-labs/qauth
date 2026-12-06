import { createPublicKey, verify, type webcrypto } from 'node:crypto';

import { describe, expect, it } from 'vitest';

import { loadVectors } from './load';

/**
 * The parallel hybrid JWS vectors (draft-ayan-jose-parallel-hybrid-jws-00,
 * #740), checked by a reader written here from the file's description alone,
 * with `node:crypto`: OpenSSL's Ed25519, ML-DSA-65 and ML-DSA-87, not the
 * `@noble/post-quantum` backend of libs/core/crypto that signed them. This is
 * the independent ML-DSA implementation the vectors are cross-checked with;
 * libs/server/jwt runs the same file through `verifyHybrid`.
 */
type JsonWebKey = webcrypto.JsonWebKey;

interface ParallelHybridInput {
  token: string;
  pqc_signature?: string;
  pqc_alg?: string;
  jwks: { keys: (JsonWebKey & { kid?: string; alg?: string; pub?: string })[] };
  now: number;
  require_pqc: boolean;
}

type Expected = { valid: true } | { valid: false; reason: string };

const vectors = loadVectors<ParallelHybridInput, Expected>('pqc/parallel-hybrid-jws');

const VERSION = 'urn:qauth:jws:parallel-hybrid:v1-rc.0';
const PQC_MEMBERS = ['pqc_ver', 'pqc_alg', 'pqc_kid'];

const json = (segment: string): Record<string, unknown> =>
  JSON.parse(Buffer.from(segment, 'base64url').toString('utf8'));

/** The reader the file's description defines, step by step. */
function read(input: ParallelHybridInput): Expected {
  const fail = (reason: string): Expected => ({ valid: false, reason });
  const [encodedHeader = '', encodedPayload = '', signature = ''] = input.token.split('.');
  const header = json(encodedHeader);
  const signingInput = Buffer.from(`${encodedHeader}.${encodedPayload}`, 'ascii');

  // (1) An ordinary JWS and JWT.
  const ed = input.jwks.keys.find(
    (key) => key.kty === 'OKP' && key.alg === 'EdDSA' && key.kid === header['kid']
  );
  if (header['alg'] !== 'EdDSA' || ed === undefined) return fail('classical');
  const edKey = createPublicKey({ key: { kty: ed.kty, crv: ed.crv, x: ed.x }, format: 'jwk' });
  if (!verify(null, signingInput, edKey, Buffer.from(signature, 'base64url'))) {
    return fail('classical');
  }
  const exp = json(encodedPayload)['exp'];
  if (typeof exp !== 'number' || input.now >= exp) return fail('classical');

  // (2) No PQC assertion: classical, and any detached signature is ignored.
  if (!PQC_MEMBERS.some((member) => header[member] !== undefined)) {
    return input.require_pqc ? fail('pqc-required') : { valid: true };
  }
  // (3) to (6).
  if (header['pqc_ver'] !== VERSION) return fail('version');
  const pqcAlg = header['pqc_alg'];
  if (pqcAlg !== 'ML-DSA-65' && pqcAlg !== 'ML-DSA-87') return fail('algorithm');
  if (!input.pqc_signature) return fail('signature-missing');
  if (input.pqc_alg !== undefined && input.pqc_alg !== header['pqc_alg']) {
    return fail('transport-alg');
  }
  // (7) Exactly one key.
  const kid = header['pqc_kid'];
  if (kid !== undefined && typeof kid !== 'string') return fail('key');
  const candidates = input.jwks.keys.filter(
    (key) =>
      key.kty === 'AKP' && key.alg === header['pqc_alg'] && (kid === undefined || key.kid === kid)
  );
  const [akp] = candidates;
  if (candidates.length !== 1 || akp === undefined) return fail('key');
  // (8) The parameter set pqc_alg names, pure, empty context, over the same signing input.
  const pqcKey = createPublicKey({
    key: { kty: 'AKP', alg: pqcAlg, pub: akp.pub } as JsonWebKey,
    format: 'jwk',
  });
  if (!verify(null, signingInput, pqcKey, Buffer.from(input.pqc_signature, 'base64url'))) {
    return fail('pqc-signature');
  }
  return { valid: true };
}

describe('pqc/parallel-hybrid-jws vectors, checked with node:crypto (OpenSSL ML-DSA)', () => {
  it.each(vectors.cases)('$id', ({ input, expected }) => {
    expect(read(input)).toEqual(expected);
  });

  it('marks every key as a throwaway test key, and holds no private member', () => {
    const keys = vectors.cases.flatMap(({ input }) => input.jwks.keys);
    expect(keys.length).toBeGreaterThan(0);
    for (const key of keys) {
      expect(key.kid).toMatch(/^throwaway-test-/);
      expect(key).not.toHaveProperty('d');
      expect(key).not.toHaveProperty('priv');
    }
  });

  it('reads an ML-DSA-87 case with OpenSSL ML-DSA-87, and fails it with one bit flipped (#1198)', () => {
    const valid = vectors.cases.find(({ id }) => id === 'hybrid-ml-dsa-87');
    expect(valid?.expected).toEqual({ valid: true });
    if (valid === undefined) return;
    // FIPS 204, Table 2: 4627 bytes.
    expect(Buffer.from(valid.input.pqc_signature ?? '', 'base64url')).toHaveLength(4627);
    const flipped = Buffer.from(valid.input.pqc_signature ?? '', 'base64url');
    flipped[0] = (flipped[0] ?? 0) ^ 0x80;
    expect(read({ ...valid.input, pqc_signature: flipped.toString('base64url') })).toEqual({
      valid: false,
      reason: 'pqc-signature',
    });
  });

  it('fails a valid case whose detached signature has one bit flipped', () => {
    // A check on the reader itself: it really runs the ML-DSA verification.
    const valid = vectors.cases.find(({ id }) => id === 'hybrid');
    expect(valid).toBeDefined();
    if (valid === undefined) return;
    const flipped = Buffer.from(valid.input.pqc_signature ?? '', 'base64url');
    flipped[0] = (flipped[0] ?? 0) ^ 0x80;
    expect(read({ ...valid.input, pqc_signature: flipped.toString('base64url') })).toEqual({
      valid: false,
      reason: 'pqc-signature',
    });
  });
});
