import {
  CryptoVerificationError,
  getSignatureBackend,
  type HybridSignedToken,
  importPublicSigningJwk,
  isPqcAlgorithm,
  type MlDsaKey,
  PQC_ALG_ML_DSA_65,
  type PqcAlgorithm,
  verifyHybrid,
} from '@qauth-labs/core-crypto';
import { loadVectors } from '@qauth-labs/shared-test-vectors';
import { decodeProtectedHeader, type JWK } from 'jose';
import { describe, expect, it } from 'vitest';

/**
 * The parallel hybrid JWS vectors (`test-vectors/pqc/parallel-hybrid-jws.json`,
 * the appendix of draft-ayan-jose-parallel-hybrid-jws-00), run through
 * {@link verifyHybrid} from libs/core/crypto: the classical key is the case's
 * JWKS key named by the header `kid`, the ML-DSA key is resolved from the
 * SIGNED `pqc_kid` and `pqc_alg` the way the file's description says, and the clock is the
 * case's `now`. libs/shared/test-vectors runs the same file through
 * `node:crypto` alone, an ML-DSA implementation independent of this one.
 */
interface ParallelHybridInput {
  token: string;
  pqc_signature?: string;
  pqc_alg?: string;
  jwks: { keys: JWK[] };
  now: number;
  require_pqc: boolean;
}

type ParallelHybridExpected = { valid: true } | { valid: false; reason: string };

const vectors = loadVectors<ParallelHybridInput, ParallelHybridExpected>('pqc/parallel-hybrid-jws');
const ENABLED = ['EdDSA', 'ML-DSA-65', 'ML-DSA-87'] as const;

/** The ML-DSA key of the signed `pqc_alg` the description's check (7) finds, or undefined. */
function mlDsaKeyFor(
  keys: JWK[],
  signedKid: string | undefined,
  signedAlg: PqcAlgorithm
): MlDsaKey | undefined {
  const candidates = keys.filter(
    (key) =>
      key.kty === 'AKP' &&
      key.alg === signedAlg &&
      (signedKid === undefined || key.kid === signedKid)
  );
  const pub = candidates.length === 1 ? (candidates[0] as JWK & { pub?: unknown }).pub : undefined;
  return typeof pub === 'string'
    ? getSignatureBackend(signedAlg, ENABLED).importKey(pub, 'public')
    : undefined;
}

/** Which of the description's checks a verifyHybrid failure stands for. */
function reasonOf(error: unknown, pqcSignatureChecked: boolean): string {
  if (!(error instanceof CryptoVerificationError)) throw error;
  const detail = error.detail ?? '';
  if (/asserts none/.test(detail)) return 'pqc-required';
  if (/pqc_ver/.test(detail)) return 'version';
  if (/unsupported signed pqc_alg/.test(detail)) return 'algorithm';
  if (/PQC signature absent/.test(detail)) return 'signature-missing';
  if (/does not match the signed pqc_alg/.test(detail)) return 'transport-alg';
  if (/pqc_kid/.test(detail)) return 'key';
  // The ML-DSA check runs last, after the key resolved: a failure once it has
  // is the detached signature's; any earlier one is the classical JWS's.
  return pqcSignatureChecked ? 'pqc-signature' : 'classical';
}

async function outcome(input: ParallelHybridInput): Promise<ParallelHybridExpected> {
  const { kid, alg, pqc_alg: signedAlg } = decodeProtectedHeader(input.token);
  // Check (1): the key the header kid names, of the type the header alg needs
  // (an Ed25519 key for EdDSA, a P-384 key for ES384, #1245).
  const classicalJwk = input.jwks.keys.find(
    (key) =>
      key.kid === kid &&
      ((alg === 'EdDSA' && key.kty === 'OKP' && key.alg === 'EdDSA') ||
        (alg === 'ES384' && key.kty === 'EC' && key.crv === 'P-384' && key.alg === 'ES384'))
  );
  if (classicalJwk === undefined || (alg !== 'EdDSA' && alg !== 'ES384')) {
    return { valid: false, reason: 'classical' };
  }
  const ed = await importPublicSigningJwk(classicalJwk, alg);

  const hybrid: HybridSignedToken = {
    token: input.token,
    pqcSignature: input.pqc_signature ?? '',
    // verifyHybrid takes the transport hint as required; a case without one
    // stands in the signed value, which is what an absent hint amounts to.
    pqcAlg: (input.pqc_alg ??
      (isPqcAlgorithm(signedAlg) ? signedAlg : PQC_ALG_ML_DSA_65)) as PqcAlgorithm,
  };
  let resolved = false;
  try {
    await verifyHybrid(
      hybrid,
      {
        ed,
        mlDsa: (signedKid, signedPqcAlg) => {
          const key = mlDsaKeyFor(input.jwks.keys, signedKid, signedPqcAlg);
          resolved = key !== undefined;
          return key;
        },
      },
      {
        algorithms: ['EdDSA', 'ES384'],
        currentDate: new Date(input.now * 1000),
        requirePqc: input.require_pqc,
        enabledSignatureAlgorithms: ENABLED,
      }
    );
    return { valid: true };
  } catch (error) {
    return { valid: false, reason: reasonOf(error, resolved) };
  }
}

describe('pqc/parallel-hybrid-jws shared vectors, through verifyHybrid', () => {
  it.each(vectors.cases)('$id', async ({ input, expected }) => {
    expect(await outcome(input)).toEqual(expected);
  });

  it('holds ML-DSA-87 cases, valid and refused (#1198)', () => {
    const ids = vectors.cases.map(({ id }) => id);
    expect(ids).toEqual(
      expect.arrayContaining([
        'hybrid-ml-dsa-87',
        'pqc-alg-ml-dsa-65-key-ml-dsa-87',
        'pqc-alg-ml-dsa-87-key-ml-dsa-65',
      ])
    );
    expect(ids).not.toContain('unsupported-pqc-alg');
  });

  it('holds ES384 cases, valid and refused (#1245)', () => {
    const ids = vectors.cases.map(({ id }) => id);
    expect(ids).toEqual(
      expect.arrayContaining([
        'hybrid-es384',
        'hybrid-es384-ml-dsa-87',
        'classical-es384',
        'es384-kid-names-ed25519-key',
        'eddsa-kid-names-p384-key',
      ])
    );
  });

  it('is recorded in the file as a cross-check of every case (#1200)', () => {
    expect(vectors.source).toContain("through libs/core/crypto's verifyHybrid (libs/server/jwt)");
  });

  it('covers every reason the description names', () => {
    const reasons = new Set(
      vectors.cases.flatMap(({ expected }) => (expected.valid ? [] : [expected.reason]))
    );
    expect([...reasons].sort()).toEqual([
      'algorithm',
      'classical',
      'key',
      'pqc-required',
      'pqc-signature',
      'signature-missing',
      'transport-alg',
      'version',
    ]);
  });
});
