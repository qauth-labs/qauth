import { createPublicKey, verify, type webcrypto } from 'node:crypto';

import { describe, expect, it } from 'vitest';

import { loadVectors } from './load';

/**
 * The parallel hybrid JWS vectors (draft-ayan-jose-parallel-hybrid-jws-00,
 * #740), checked by a reader written here from the file's description alone,
 * with `node:crypto`: OpenSSL's Ed25519, ECDSA P-384 (#1245), ML-DSA-65 and ML-DSA-87, not the
 * `@noble/post-quantum` backend of libs/core/crypto that signed them. This is
 * the independent ML-DSA implementation the vectors are cross-checked with;
 * libs/server/jwt runs the same file through `verifyHybrid`. Since #1247 it
 * checks the hash-based signature of the `v1-rc.1` cases with OpenSSL's
 * SLH-DSA-SHA2-128f too, the implementation the server signs with, which the
 * Go verifier (CIRCL) and `@noble/post-quantum` check independently.
 */
type JsonWebKey = webcrypto.JsonWebKey;

interface ParallelHybridInput {
  token: string;
  pqc_signature?: string;
  pqc_alg?: string;
  pqc_hbs_signature?: string;
  pqc_hbs_alg?: string;
  jwks: { keys: (JsonWebKey & { kid?: string; alg?: string; pub?: string })[] };
  now: number;
  require_pqc: boolean;
  require_pqc_hbs?: boolean;
}

type Expected = { valid: true } | { valid: false; reason: string };

const vectors = loadVectors<ParallelHybridInput, Expected>(
  'pqc/parallel-hybrid-jws'
);

const VERSION_RC_0 = 'urn:qauth:jws:parallel-hybrid:v1-rc.0';
const VERSION_RC_1 = 'urn:qauth:jws:parallel-hybrid:v1-rc.1';
const HBS_MEMBERS = ['pqc_hbs_alg', 'pqc_hbs_kid'];
const PQC_MEMBERS = ['pqc_ver', 'pqc_alg', 'pqc_kid', ...HBS_MEMBERS];
/** FIPS 205, Table 2: the signature of SLH-DSA-SHA2-128f. */
const SLH_DSA_SHA2_128F_SIGNATURE_BYTES = 17088;
const SLH_DSA_SHA2_128F_PUBLIC_KEY_BYTES = 32;

const json = (segment: string): Record<string, unknown> =>
  JSON.parse(Buffer.from(segment, 'base64url').toString('utf8'));

/** The reader the file's description defines, step by step. */
function read(input: ParallelHybridInput): Expected {
  const fail = (reason: string): Expected => ({ valid: false, reason });
  const [encodedHeader = '', encodedPayload = '', signature = ''] =
    input.token.split('.');
  const header = json(encodedHeader);
  const signingInput = Buffer.from(
    `${encodedHeader}.${encodedPayload}`,
    'ascii'
  );

  // (1) An ordinary JWS and JWT, with the key the header kid names, of the
  // type the header alg needs.
  const alg = header['alg'];
  const classical = input.jwks.keys.find(
    (key) =>
      key.kid === header['kid'] &&
      ((alg === 'EdDSA' &&
        key.kty === 'OKP' &&
        key.crv === 'Ed25519' &&
        key.alg === 'EdDSA') ||
        (alg === 'ES384' &&
          key.kty === 'EC' &&
          key.crv === 'P-384' &&
          key.alg === 'ES384'))
  );
  if (classical === undefined) return fail('classical');
  const classicalKey = createPublicKey({
    key:
      alg === 'ES384'
        ? { kty: 'EC', crv: 'P-384', x: classical.x, y: classical.y }
        : { kty: 'OKP', crv: 'Ed25519', x: classical.x },
    format: 'jwk',
  });
  // RFC 7518 §3.4: an ES384 signature is R || S, 48 bytes each, not DER.
  const classicalVerified =
    alg === 'ES384'
      ? verify(
          'sha384',
          signingInput,
          { key: classicalKey, dsaEncoding: 'ieee-p1363' },
          Buffer.from(signature, 'base64url')
        )
      : verify(
          null,
          signingInput,
          classicalKey,
          Buffer.from(signature, 'base64url')
        );
  if (!classicalVerified) return fail('classical');
  const exp = json(encodedPayload)['exp'];
  if (typeof exp !== 'number' || input.now >= exp) return fail('classical');

  // (2) No PQC assertion: classical, and any detached signature is ignored.
  if (!PQC_MEMBERS.some((member) => header[member] !== undefined)) {
    return input.require_pqc || input.require_pqc_hbs === true
      ? fail('pqc-required')
      : { valid: true };
  }
  // (3) to (6). A v1-rc.0 header asserts no hash-based signature.
  const assertsHbs = HBS_MEMBERS.some((member) => header[member] !== undefined);
  if (
    header['pqc_ver'] !== VERSION_RC_0 &&
    header['pqc_ver'] !== VERSION_RC_1
  ) {
    return fail('version');
  }
  if (header['pqc_ver'] === VERSION_RC_0 && assertsHbs) return fail('version');
  const pqcAlg = header['pqc_alg'];
  if (pqcAlg !== 'ML-DSA-65' && pqcAlg !== 'ML-DSA-87')
    return fail('algorithm');
  if (!input.pqc_signature) return fail('signature-missing');
  if (input.pqc_alg !== undefined && input.pqc_alg !== header['pqc_alg']) {
    return fail('transport-alg');
  }
  // (7) Exactly one key.
  const kid = header['pqc_kid'];
  if (kid !== undefined && typeof kid !== 'string') return fail('key');
  const candidates = input.jwks.keys.filter(
    (key) =>
      key.kty === 'AKP' &&
      key.alg === header['pqc_alg'] &&
      (kid === undefined || key.kid === kid)
  );
  const [akp] = candidates;
  if (candidates.length !== 1 || akp === undefined) return fail('key');
  // (8) The parameter set pqc_alg names, pure, empty context, over the same signing input.
  const pqcKey = createPublicKey({
    key: { kty: 'AKP', alg: pqcAlg, pub: akp.pub } as JsonWebKey,
    format: 'jwk',
  });
  if (
    !verify(
      null,
      signingInput,
      pqcKey,
      Buffer.from(input.pqc_signature, 'base64url')
    )
  ) {
    return fail('pqc-signature');
  }

  // (9) No hash-based assertion: valid unless the policy requires one.
  if (!assertsHbs)
    return input.require_pqc_hbs === true
      ? fail('hbs-required')
      : { valid: true };
  // (10) to (13).
  const hbsAlg = header['pqc_hbs_alg'];
  const hbsKid = header['pqc_hbs_kid'];
  if (hbsAlg !== 'SLH-DSA-SHA2-128f' || typeof hbsKid !== 'string')
    return fail('hbs-algorithm');
  if (!input.pqc_hbs_signature) return fail('hbs-signature-missing');
  // (12) Unpadded base64url only: Buffer.from would also read +, /, = and whitespace.
  // A dangling final character is ignored too, so the bytes must spell it back.
  if (!/^[A-Za-z0-9_-]+$/.test(input.pqc_hbs_signature))
    return fail('hbs-signature');
  const hbsSignature = Buffer.from(input.pqc_hbs_signature, 'base64url');
  if (hbsSignature.toString('base64url') !== input.pqc_hbs_signature)
    return fail('hbs-signature');
  if (hbsSignature.length !== SLH_DSA_SHA2_128F_SIGNATURE_BYTES)
    return fail('hbs-signature');
  if (input.pqc_hbs_alg !== undefined && input.pqc_hbs_alg !== hbsAlg) {
    return fail('hbs-transport-alg');
  }
  // (14) Exactly one key.
  const hbsCandidates = input.jwks.keys.filter(
    (key) => key.kty === 'AKP' && key.alg === hbsAlg && key.kid === hbsKid
  );
  const [slh] = hbsCandidates;
  if (hbsCandidates.length !== 1 || slh === undefined) return fail('hbs-key');
  // Its pub is the 32-byte public key, in unpadded base64url.
  const hbsPub = typeof slh.pub === 'string' ? slh.pub : '';
  if (
    !/^[A-Za-z0-9_-]+$/.test(hbsPub) ||
    Buffer.from(hbsPub, 'base64url').toString('base64url') !== hbsPub ||
    Buffer.from(hbsPub, 'base64url').length !==
      SLH_DSA_SHA2_128F_PUBLIC_KEY_BYTES
  ) {
    return fail('hbs-key');
  }
  // (15) Pure SLH-DSA, empty context, over the same signing input. OpenSSL
  // imports an AKP SLH-DSA public key from its pub alone.
  const hbsKey = createPublicKey({
    key: { kty: 'AKP', alg: hbsAlg, pub: hbsPub } as JsonWebKey,
    format: 'jwk',
  });
  if (!verify(null, signingInput, hbsKey, hbsSignature))
    return fail('hbs-signature');
  return { valid: true };
}

describe('pqc/parallel-hybrid-jws vectors, checked with node:crypto (OpenSSL ML-DSA)', () => {
  it.each(vectors.cases)('$id', ({ input, expected }) => {
    expect(read(input)).toEqual(expected);
  });

  it('is recorded in the file as a cross-check of every case (#1200)', () => {
    expect(vectors.source).toContain(
      'Cross-checked, every case: with node:crypto over OpenSSL 3.5 (libs/shared/test-vectors)'
    );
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
    expect(
      Buffer.from(valid.input.pqc_signature ?? '', 'base64url')
    ).toHaveLength(4627);
    const flipped = Buffer.from(valid.input.pqc_signature ?? '', 'base64url');
    flipped[0] = (flipped[0] ?? 0) ^ 0x80;
    expect(
      read({ ...valid.input, pqc_signature: flipped.toString('base64url') })
    ).toEqual({
      valid: false,
      reason: 'pqc-signature',
    });
  });

  it('reads an ES384 case with OpenSSL ECDSA P-384, and fails it with its classical signature cut (#1245)', () => {
    const valid = vectors.cases.find(({ id }) => id === 'hybrid-es384');
    expect(valid?.expected).toEqual({ valid: true });
    if (valid === undefined) return;
    const [header = '', payload = '', signature = ''] =
      valid.input.token.split('.');
    // RFC 7518 §3.4: R || S, 48 bytes each.
    expect(Buffer.from(signature, 'base64url')).toHaveLength(96);
    const flipped = Buffer.from(signature, 'base64url');
    flipped[0] = (flipped[0] ?? 0) ^ 0x80;
    expect(
      read({
        ...valid.input,
        token: `${header}.${payload}.${flipped.toString('base64url')}`,
      })
    ).toEqual({ valid: false, reason: 'classical' });
  });

  it('reads a v1-rc.1 case with OpenSSL SLH-DSA-SHA2-128f, and fails it with one bit flipped (#1247)', () => {
    const valid = vectors.cases.find(({ id }) => id === 'hbs-es384-ml-dsa-87');
    expect(valid?.expected).toEqual({ valid: true });
    if (valid === undefined) return;
    expect(
      Buffer.from(valid.input.pqc_hbs_signature ?? '', 'base64url')
    ).toHaveLength(17088);
    const flipped = Buffer.from(
      valid.input.pqc_hbs_signature ?? '',
      'base64url'
    );
    flipped[0] = (flipped[0] ?? 0) ^ 0x80;
    expect(
      read({ ...valid.input, pqc_hbs_signature: flipped.toString('base64url') })
    ).toEqual({
      valid: false,
      reason: 'hbs-signature',
    });
  });

  it('names its format qauth-vectors/1-rc.1, since its v1-rc.1 cases carry new input members (#1247)', () => {
    expect(vectors.schema).toBe('qauth-vectors/1-rc.1');
  });

  it('fails a valid case whose detached signature has one bit flipped', () => {
    // A check on the reader itself: it really runs the ML-DSA verification.
    const valid = vectors.cases.find(({ id }) => id === 'hybrid');
    expect(valid).toBeDefined();
    if (valid === undefined) return;
    const flipped = Buffer.from(valid.input.pqc_signature ?? '', 'base64url');
    flipped[0] = (flipped[0] ?? 0) ^ 0x80;
    expect(
      read({ ...valid.input, pqc_signature: flipped.toString('base64url') })
    ).toEqual({
      valid: false,
      reason: 'pqc-signature',
    });
  });
});
