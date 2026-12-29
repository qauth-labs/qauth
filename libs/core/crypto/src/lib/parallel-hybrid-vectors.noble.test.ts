import { readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';

import { slh_dsa_sha2_128f } from '@noble/post-quantum/slh-dsa.js';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

import {
  getSignatureBackend,
  registerSignatureBackend,
  resetSignatureBackends,
} from './backend-registry';
import { slhDsaSha2128fBackend } from './backends/slh-dsa';
import { CryptoVerificationError } from './errors';
import {
  isPqcAlgorithm,
  PQC_ALG_ML_DSA_65,
  type PqcAlgorithm,
} from './hybrid-constants';
import { type HybridSignedToken, verifyHybrid } from './hybrid-signing';
import { importPublicSigningJwk } from './key-management';
import type { MlDsaKey, SlhDsaKey } from './keys';
import { importPublicSlhDsaJwk } from './slh-dsa-jwk';

/**
 * The parallel hybrid JWS vectors (`test-vectors/pqc/parallel-hybrid-jws.json`),
 * every case through {@link verifyHybrid} with the SLH-DSA signature checked
 * by `@noble/post-quantum` (#1247): an SLH-DSA implementation that shares no
 * code with OpenSSL, which signed the `v1-rc.1` cases and which
 * libs/shared/test-vectors checks them with, nor with CIRCL, which the Go
 * verifier of tools/pqc-interop checks them with. Noble only verifies here,
 * through a backend registered in place of the `node:crypto` one, as the
 * server never lets it sign. The file is read by path: this library is below
 * the shared loader.
 */
interface ParallelHybridInput {
  token: string;
  pqc_signature?: string;
  pqc_alg?: string;
  pqc_hbs_signature?: string;
  pqc_hbs_alg?: string;
  jwks: { keys: Record<string, unknown>[] };
  now: number;
  require_pqc: boolean;
  require_pqc_hbs?: boolean;
}

type Expected = { valid: true } | { valid: false; reason: string };

const root = resolve(__dirname, '..', '..', '..', '..', '..');
const file = JSON.parse(
  readFileSync(
    join(root, 'test-vectors', 'pqc', 'parallel-hybrid-jws.json'),
    'utf8'
  )
) as {
  schema: string;
  source: string;
  cases: { id: string; input: ParallelHybridInput; expected: Expected }[];
};

const ENABLED = [
  'EdDSA',
  'ES384',
  'ML-DSA-65',
  'ML-DSA-87',
  'SLH-DSA-SHA2-128f',
] as const;

/** The signatures noble checked, and what it found, by case. */
const nobleChecks: boolean[] = [];

/** The node:crypto backend, with noble in place of OpenSSL for verification, and no signing. */
const nobleVerifier = {
  ...slhDsaSha2128fBackend,
  sign(): Promise<Uint8Array> {
    return Promise.reject(new Error('noble never signs here'));
  },
  verify(
    publicKey: SlhDsaKey,
    message: Uint8Array,
    signature: Uint8Array
  ): void {
    let verified: boolean;
    try {
      verified =
        publicKey.kind === 'public' &&
        signature.length === 17088 &&
        slh_dsa_sha2_128f.verify(signature, message, publicKey.material());
    } catch {
      verified = false;
    }
    nobleChecks.push(verified);
    if (!verified) {
      throw new CryptoVerificationError('invalid', {
        detail: 'signature verification failed',
      });
    }
  },
};

beforeAll(() => {
  registerSignatureBackend(nobleVerifier);
});

afterAll(() => {
  resetSignatureBackends();
});

const headerOf = (token: string): Record<string, unknown> =>
  JSON.parse(
    Buffer.from(token.split('.')[0] ?? '', 'base64url').toString('utf8')
  );

/** The one AKP key of the set the description's checks (7) and (14) find, or undefined. */
function akpKey(
  keys: Record<string, unknown>[],
  alg: string,
  kid: string | undefined
): Record<string, unknown> | undefined {
  const found = keys.filter(
    (key) =>
      key['kty'] === 'AKP' &&
      key['alg'] === alg &&
      (kid === undefined || key['kid'] === kid)
  );
  return found.length === 1 ? found[0] : undefined;
}

/** Which of the description's checks a verifyHybrid failure stands for. */
function reasonOf(
  error: unknown,
  mlDsaResolved: boolean,
  hbsResolved: boolean
): string {
  if (!(error instanceof CryptoVerificationError)) throw error;
  const detail = error.detail ?? '';
  const reasons: [RegExp, string][] = [
    [/asserts none/, 'pqc-required'],
    [/hash-based signature is required/, 'hbs-required'],
    [/hash-based signature absent/, 'hbs-signature-missing'],
    [
      /unsupported signed pqc_hbs_alg|carries no pqc_hbs_|pqc_hbs_kid is not a string/,
      'hbs-algorithm',
    ],
    [/does not match the signed pqc_hbs_alg/, 'hbs-transport-alg'],
    [/for the signed pqc_hbs_kid|the key for its pqc_hbs_kid/, 'hbs-key'],
    [/^SLH-DSA-\S+ signature verification failed/, 'hbs-signature'],
    [/pqc_ver/, 'version'],
    [/unsupported signed pqc_alg/, 'algorithm'],
    [/PQC signature absent/, 'signature-missing'],
    [/does not match the signed pqc_alg/, 'transport-alg'],
    [/pqc_kid/, 'key'],
  ];
  const known = reasons.find(([pattern]) => pattern.test(detail));
  if (known !== undefined) return known[1];
  if (hbsResolved) return 'hbs-signature';
  return mlDsaResolved ? 'pqc-signature' : 'classical';
}

async function outcome(input: ParallelHybridInput): Promise<Expected> {
  const { kid, alg, pqc_alg: signedAlg } = headerOf(input.token);
  const classicalJwk = input.jwks.keys.find(
    (key) =>
      key['kid'] === kid &&
      ((alg === 'EdDSA' && key['kty'] === 'OKP' && key['alg'] === 'EdDSA') ||
        (alg === 'ES384' &&
          key['kty'] === 'EC' &&
          key['crv'] === 'P-384' &&
          key['alg'] === 'ES384'))
  );
  if (classicalJwk === undefined || (alg !== 'EdDSA' && alg !== 'ES384')) {
    return { valid: false, reason: 'classical' };
  }
  const classical = await importPublicSigningJwk(classicalJwk, alg);
  const hybrid: HybridSignedToken = {
    token: input.token,
    pqcSignature: input.pqc_signature ?? '',
    pqcAlg: (input.pqc_alg ??
      (isPqcAlgorithm(signedAlg)
        ? signedAlg
        : PQC_ALG_ML_DSA_65)) as PqcAlgorithm,
    ...(input.pqc_hbs_signature === undefined
      ? {}
      : { pqcHbsSignature: input.pqc_hbs_signature }),
    ...(input.pqc_hbs_alg === undefined
      ? {}
      : { pqcHbsAlg: input.pqc_hbs_alg as HybridSignedToken['pqcHbsAlg'] }),
  };
  let mlDsaResolved = false;
  let hbsResolved = false;
  try {
    await verifyHybrid(
      hybrid,
      {
        ed: classical,
        mlDsa: (signedKid, signedPqcAlg): MlDsaKey | undefined => {
          const pub = akpKey(input.jwks.keys, signedPqcAlg, signedKid)?.['pub'];
          mlDsaResolved = typeof pub === 'string';
          return typeof pub === 'string'
            ? getSignatureBackend(signedPqcAlg, ENABLED).importKey(
                pub,
                'public'
              )
            : undefined;
        },
        slhDsa: (signedHbsKid, signedHbsAlg) => {
          const jwk = akpKey(input.jwks.keys, signedHbsAlg, signedHbsKid);
          hbsResolved = jwk !== undefined;
          return jwk === undefined
            ? undefined
            : importPublicSlhDsaJwk(jwk, signedHbsAlg, {
                enabledSignatureAlgorithms: ENABLED,
              });
        },
      },
      {
        algorithms: ['EdDSA', 'ES384'],
        currentDate: new Date(input.now * 1000),
        requirePqc: input.require_pqc,
        requirePqcHbs: input.require_pqc_hbs === true,
        enabledSignatureAlgorithms: ENABLED,
      }
    );
    return { valid: true };
  } catch (error) {
    return {
      valid: false,
      reason: reasonOf(error, mlDsaResolved, hbsResolved),
    };
  }
}

describe('pqc/parallel-hybrid-jws vectors, the SLH-DSA signature checked by @noble/post-quantum (#1247)', () => {
  it.each(file.cases)('$id', async ({ input, expected }) => {
    expect(await outcome(input)).toEqual(expected);
  });

  it('checked every hash-based signature with noble: the valid ones verify, the refused ones do not', async () => {
    nobleChecks.length = 0;
    for (const { input } of file.cases) await outcome(input);
    const reachingNoble = file.cases.filter(({ input, expected }) => {
      const header = headerOf(input.token);
      const assertsHbs =
        header['pqc_hbs_alg'] !== undefined ||
        header['pqc_hbs_kid'] !== undefined;
      return (
        assertsHbs && (expected.valid || expected.reason === 'hbs-signature')
      );
    });
    // The truncated and the respelled signatures are refused before the key resolves.
    const refusedEarly = file.cases.filter(({ id }) =>
      [
        'hbs-signature-truncated',
        'hbs-signature-standard-base64',
        'hbs-signature-trailing-character',
      ].includes(id)
    );
    expect(refusedEarly).toHaveLength(3);
    expect(nobleChecks).toHaveLength(
      reachingNoble.length - refusedEarly.length
    );
    expect(nobleChecks.filter(Boolean)).toHaveLength(
      reachingNoble.filter(({ expected }) => expected.valid).length
    );
    expect(nobleChecks.length).toBeGreaterThanOrEqual(7);
  });

  it('is recorded in the file as a check of every case', () => {
    expect(file.schema).toBe('qauth-vectors/1-rc.1');
    expect(file.source).toContain(
      'Every case runs through verifyHybrid a second time with the SLH-DSA signature checked by @noble/post-quantum (libs/core/crypto)'
    );
  });
});
