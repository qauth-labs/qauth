import {
  createHash,
  createPublicKey,
  type KeyObject,
  verify,
  type webcrypto,
} from 'node:crypto';

import { describe, expect, it } from 'vitest';

import { loadVectors } from './load';

/**
 * The composite JWS vectors (`test-vectors/pqc/composite-jws.json`, #1200),
 * experimental, at draft-ietf-jose-pq-composite-sigs-07. Checked by a reader
 * written here from the file's description alone, with `node:crypto`: OpenSSL
 * 3.5's ML-DSA with a context string, ECDSA and Ed25519, not the
 * `@noble/post-quantum` code that signed QAuth's cases. The draft's own
 * examples, signed by its authors, pass the same reader. tools/pqc-interop
 * checks the same file with Go's standard library.
 */
interface CompositeInput {
  jws: string;
  jwk: Record<string, unknown>;
}

type Expected = { valid: true } | { valid: false; reason: string };

const vectors = loadVectors<CompositeInput, Expected>('pqc/composite-jws');

interface Algorithm {
  readonly mlDsa: string;
  /** The ML-DSA public key and signature, in bytes (FIPS 204, Table 2). */
  readonly mlDsaPublicKey: number;
  readonly mlDsaSignature: number;
  readonly traditional: 'P-256' | 'P-384' | 'Ed25519';
  readonly preHash: 'sha256' | 'sha512';
  readonly label: string;
}

/** The description's five algorithms, with their labels and pre-hashes. */
const ALGORITHMS: Readonly<Record<string, Algorithm>> = {
  'ML-DSA-44-ES256': {
    mlDsa: 'ML-DSA-44',
    mlDsaPublicKey: 1312,
    mlDsaSignature: 2420,
    traditional: 'P-256',
    preHash: 'sha256',
    label: 'COMPSIG-MLDSA44-ECDSA-P256-SHA256',
  },
  'ML-DSA-65-ES256': {
    mlDsa: 'ML-DSA-65',
    mlDsaPublicKey: 1952,
    mlDsaSignature: 3309,
    traditional: 'P-256',
    preHash: 'sha512',
    label: 'COMPSIG-MLDSA65-ECDSA-P256-SHA512',
  },
  'ML-DSA-65-ES384': {
    mlDsa: 'ML-DSA-65',
    mlDsaPublicKey: 1952,
    mlDsaSignature: 3309,
    traditional: 'P-384',
    preHash: 'sha512',
    label: 'COMPSIG-MLDSA65-ECDSA-P384-SHA512',
  },
  'ML-DSA-87-ES384': {
    mlDsa: 'ML-DSA-87',
    mlDsaPublicKey: 2592,
    mlDsaSignature: 4627,
    traditional: 'P-384',
    preHash: 'sha512',
    label: 'COMPSIG-MLDSA87-ECDSA-P384-SHA512',
  },
  'ML-DSA-44-Ed25519': {
    mlDsa: 'ML-DSA-44',
    mlDsaPublicKey: 1312,
    mlDsaSignature: 2420,
    traditional: 'Ed25519',
    preHash: 'sha512',
    label: 'COMPSIG-MLDSA44-Ed25519-SHA512',
  },
};

const PREFIX = Buffer.from('CompositeAlgorithmSignatures2025', 'ascii');
const BASE64URL = /^[A-Za-z0-9_-]*$/;

/** The bytes of canonical unpadded base64url, or undefined for anything else. */
function decode(value: unknown): Buffer | undefined {
  if (typeof value !== 'string' || !BASE64URL.test(value)) return undefined;
  const bytes = Buffer.from(value, 'base64url');
  return bytes.toString('base64url') === value ? bytes : undefined;
}

/** The two component keys of a composite public key, or undefined when it has another shape. */
function componentKeys(
  alg: Algorithm,
  pub: Buffer
): [KeyObject, KeyObject] | undefined {
  const traditionalLength = { 'P-256': 65, 'P-384': 97, Ed25519: 32 }[
    alg.traditional
  ];
  if (pub.length !== alg.mlDsaPublicKey + traditionalLength) return undefined;
  const mlDsa = pub.subarray(0, alg.mlDsaPublicKey);
  const traditional = pub.subarray(alg.mlDsaPublicKey);
  try {
    const mlDsaKey = createPublicKey({
      key: {
        kty: 'AKP',
        alg: alg.mlDsa,
        pub: mlDsa.toString('base64url'),
      } as webcrypto.JsonWebKey,
      format: 'jwk',
    });
    if (alg.traditional === 'Ed25519') {
      return [
        mlDsaKey,
        createPublicKey({
          key: {
            kty: 'OKP',
            crv: 'Ed25519',
            x: traditional.toString('base64url'),
          },
          format: 'jwk',
        }),
      ];
    }
    // X9.62 uncompressed: 0x04, x, y.
    if (traditional[0] !== 0x04) return undefined;
    const size = (traditional.length - 1) / 2;
    return [
      mlDsaKey,
      createPublicKey({
        key: {
          kty: 'EC',
          crv: alg.traditional,
          x: traditional.subarray(1, 1 + size).toString('base64url'),
          y: traditional.subarray(1 + size).toString('base64url'),
        },
        format: 'jwk',
      }),
    ];
  } catch {
    return undefined;
  }
}

/** The reader the file's description defines, step by step. */
function read({ jws, jwk }: CompositeInput): Expected {
  const fail = (reason: string): Expected => ({ valid: false, reason });
  const [encodedHeader = '', encodedPayload = '', encodedSignature = ''] =
    jws.split('.');
  let header: Record<string, unknown>;
  try {
    header = JSON.parse(
      Buffer.from(encodedHeader, 'base64url').toString('utf8')
    );
  } catch {
    return fail('algorithm');
  }
  // (1)
  const name = header['alg'];
  if (typeof name !== 'string' || !Object.hasOwn(ALGORITHMS, name))
    return fail('algorithm');
  const alg = ALGORITHMS[name] as Algorithm;
  // (2)
  if (jwk['kty'] !== 'AKP' || jwk['alg'] !== name || 'priv' in jwk)
    return fail('key');
  const pub = decode(jwk['pub']);
  const keys = pub === undefined ? undefined : componentKeys(alg, pub);
  if (keys === undefined) return fail('key');
  const [mlDsaKey, traditionalKey] = keys;
  // (3)
  const signature = decode(encodedSignature);
  if (signature === undefined || signature.length <= alg.mlDsaSignature)
    return fail('signature');
  const label = Buffer.from(alg.label, 'ascii');
  const representative = Buffer.concat([
    PREFIX,
    label,
    Buffer.from([0]),
    createHash(alg.preHash)
      .update(Buffer.from(`${encodedHeader}.${encodedPayload}`, 'ascii'))
      .digest(),
  ]);
  const mlDsaSignature = signature.subarray(0, alg.mlDsaSignature);
  const traditionalSignature = signature.subarray(alg.mlDsaSignature);
  try {
    const mlDsaValid = verify(
      null,
      representative,
      { key: mlDsaKey, context: label },
      mlDsaSignature
    );
    const traditionalValid =
      alg.traditional === 'Ed25519'
        ? verify(null, representative, traditionalKey, traditionalSignature)
        : verify(
            alg.traditional === 'P-256' ? 'sha256' : 'sha384',
            representative,
            { key: traditionalKey, dsaEncoding: 'der' },
            traditionalSignature
          );
    return mlDsaValid && traditionalValid ? { valid: true } : fail('signature');
  } catch {
    return fail('signature');
  }
}

describe('pqc/composite-jws vectors, checked with node:crypto (OpenSSL)', () => {
  it.each(vectors.cases)('$id', ({ input, expected }) => {
    expect(read(input)).toEqual(expected);
  });

  it('is recorded in the file as a cross-check of every case (#1200)', () => {
    expect(vectors.source).toContain(
      'Cross-checked, every case: with node:crypto over OpenSSL 3.5 (libs/shared/test-vectors)'
    );
  });

  it('has a valid case of each algorithm, from QAuth and from the draft', () => {
    for (const name of Object.keys(ALGORITHMS)) {
      const id = name.toLowerCase();
      for (const caseId of [id, `draft-07-example-${id}`]) {
        expect(
          vectors.cases.find((c) => c.id === caseId)?.expected,
          caseId
        ).toEqual({
          valid: true,
        });
      }
    }
  });

  it('fails a valid case whose ML-DSA signature has one bit flipped', () => {
    // A check on the reader itself: it really runs the ML-DSA verification.
    const valid = vectors.cases.find(
      ({ id }) => id === 'draft-07-example-ml-dsa-87-es384'
    );
    if (valid === undefined)
      throw new Error('no draft-07-example-ml-dsa-87-es384 case');
    const [header, payload, signature = ''] = valid.input.jws.split('.');
    const flipped = Buffer.from(signature, 'base64url');
    flipped[0] = (flipped[0] ?? 0) ^ 0x80;
    expect(
      read({
        ...valid.input,
        jws: `${header}.${payload}.${flipped.toString('base64url')}`,
      })
    ).toEqual({ valid: false, reason: 'signature' });
  });
});
