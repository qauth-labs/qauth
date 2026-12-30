import {
  CryptoVerificationError,
  getSignatureBackend,
  type HybridSignedToken,
  importPublicSigningJwk,
  importPublicSlhDsaJwk,
  isPqcAlgorithm,
  type MlDsaKey,
  PQC_ALG_ML_DSA_65,
  type PqcAlgorithm,
  type PqcHbsAlgorithm,
  type SlhDsaKey,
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
 * Since #1247 the SLH-DSA key of a `v1-rc.1` case is resolved from the SIGNED
 * `pqc_hbs_kid` and `pqc_hbs_alg` the same way, and `require_pqc_hbs` is the
 * `requirePqcHbs` policy.
 */
interface ParallelHybridInput {
  token: string;
  pqc_signature?: string;
  pqc_alg?: string;
  pqc_hbs_signature?: string;
  pqc_hbs_alg?: string;
  jwks: { keys: JWK[] };
  now: number;
  require_pqc: boolean;
  require_pqc_hbs?: boolean;
}

type ParallelHybridExpected =
  | { valid: true }
  | { valid: false; reason: string };

const vectors = loadVectors<ParallelHybridInput, ParallelHybridExpected>(
  'pqc/parallel-hybrid-jws'
);
const ENABLED = [
  'EdDSA',
  'ES384',
  'ML-DSA-65',
  'ML-DSA-87',
  'SLH-DSA-SHA2-128f',
] as const;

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
  const pub =
    candidates.length === 1
      ? (candidates[0] as JWK & { pub?: unknown }).pub
      : undefined;
  return typeof pub === 'string'
    ? getSignatureBackend(signedAlg, ENABLED).importKey(pub, 'public')
    : undefined;
}

/** The SLH-DSA key of the signed `pqc_hbs_alg` the description's check (14) finds, or undefined. */
function slhDsaKeyFor(
  keys: JWK[],
  signedHbsKid: string,
  signedHbsAlg: PqcHbsAlgorithm
): SlhDsaKey | undefined {
  const candidates = keys.filter(
    (key) =>
      key.kty === 'AKP' && key.alg === signedHbsAlg && key.kid === signedHbsKid
  );
  const [jwk] = candidates;
  return candidates.length === 1 && jwk !== undefined
    ? importPublicSlhDsaJwk(jwk as Record<string, unknown>, signedHbsAlg, {
        enabledSignatureAlgorithms: ENABLED,
      })
    : undefined;
}

/** Which of the description's checks a verifyHybrid failure stands for. */
function reasonOf(
  error: unknown,
  pqcSignatureChecked: boolean,
  hbsSignatureChecked: boolean
): string {
  if (!(error instanceof CryptoVerificationError)) throw error;
  const detail = error.detail ?? '';
  if (/asserts none/.test(detail)) return 'pqc-required';
  // The hash-based checks (9) to (15), #1247.
  if (/hash-based signature is required/.test(detail)) return 'hbs-required';
  if (/hash-based signature absent/.test(detail))
    return 'hbs-signature-missing';
  if (
    /unsupported signed pqc_hbs_alg|carries no pqc_hbs_|pqc_hbs_kid is not a string/.test(
      detail
    )
  ) {
    return 'hbs-algorithm';
  }
  if (/does not match the signed pqc_hbs_alg/.test(detail))
    return 'hbs-transport-alg';
  if (/for the signed pqc_hbs_kid|the key for its pqc_hbs_kid/.test(detail))
    return 'hbs-key';
  if (/^SLH-DSA-\S+ signature verification failed/.test(detail))
    return 'hbs-signature';
  if (/pqc_ver/.test(detail)) return 'version';
  if (/unsupported signed pqc_alg/.test(detail)) return 'algorithm';
  if (/PQC signature absent/.test(detail)) return 'signature-missing';
  if (/does not match the signed pqc_alg/.test(detail)) return 'transport-alg';
  if (/pqc_kid/.test(detail)) return 'key';
  // The SLH-DSA check runs last, after its key resolved, and the ML-DSA check
  // before it, after its own: a failure once a key has resolved is that
  // signature's; any earlier one is the classical JWS's.
  if (hbsSignatureChecked) return 'hbs-signature';
  return pqcSignatureChecked ? 'pqc-signature' : 'classical';
}

async function outcome(
  input: ParallelHybridInput
): Promise<ParallelHybridExpected> {
  const { kid, alg, pqc_alg: signedAlg } = decodeProtectedHeader(input.token);
  // Check (1): the key the header kid names, of the type the header alg needs
  // (an Ed25519 key for EdDSA, a P-384 key for ES384, #1245).
  const classicalJwk = input.jwks.keys.find(
    (key) =>
      key.kid === kid &&
      ((alg === 'EdDSA' && key.kty === 'OKP' && key.alg === 'EdDSA') ||
        (alg === 'ES384' &&
          key.kty === 'EC' &&
          key.crv === 'P-384' &&
          key.alg === 'ES384'))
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
      (isPqcAlgorithm(signedAlg)
        ? signedAlg
        : PQC_ALG_ML_DSA_65)) as PqcAlgorithm,
    ...(input.pqc_hbs_signature === undefined
      ? {}
      : { pqcHbsSignature: input.pqc_hbs_signature }),
    ...(input.pqc_hbs_alg === undefined
      ? {}
      : { pqcHbsAlg: input.pqc_hbs_alg as PqcHbsAlgorithm }),
  };
  let resolved = false;
  let hbsResolved = false;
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
        slhDsa: (signedHbsKid, signedHbsAlg) => {
          const key = slhDsaKeyFor(input.jwks.keys, signedHbsKid, signedHbsAlg);
          hbsResolved = key !== undefined;
          return key;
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
    return { valid: false, reason: reasonOf(error, resolved, hbsResolved) };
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

  it('holds v1-rc.1 cases with the hash-based signature, valid and refused (#1247)', () => {
    const ids = vectors.cases.map(({ id }) => id);
    expect(ids).toEqual(
      expect.arrayContaining([
        'hbs-es384-ml-dsa-87',
        'hbs-es384-ml-dsa-87-hbs-required',
        'v1-rc-0-with-hbs-members',
        'v1-rc-1-without-hbs-members-hbs-required',
        'hbs-stripped-signature',
        'hbs-signature-bit-flipped',
      ])
    );
    expect(vectors.schema).toBe('qauth-vectors/1-rc.1');
  });

  it('is recorded in the file as a cross-check of every case (#1200)', () => {
    expect(vectors.source).toContain(
      "through libs/core/crypto's verifyHybrid (libs/server/jwt)"
    );
  });

  it('covers every reason the description names', () => {
    const reasons = new Set(
      vectors.cases.flatMap(({ expected }) =>
        expected.valid ? [] : [expected.reason]
      )
    );
    expect([...reasons].sort()).toEqual([
      'algorithm',
      'classical',
      'hbs-algorithm',
      'hbs-key',
      'hbs-required',
      'hbs-signature',
      'hbs-signature-missing',
      'hbs-transport-alg',
      'key',
      'pqc-required',
      'pqc-signature',
      'signature-missing',
      'transport-alg',
      'version',
    ]);
  });
});
