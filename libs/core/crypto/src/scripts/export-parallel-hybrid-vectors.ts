/**
 * Write `test-vectors/pqc/parallel-hybrid-jws.json`: the parallel hybrid JWS
 * of ADR-005 under its versioned identifier (#740), made by this library —
 * `signHybrid` for the tokens QAuth issues, `sign` and the ML-DSA-65 and
 * ML-DSA-87 backends (#1198) for the ones it never issues — from throwaway
 * keys derived from fixed seeds. The classical half is Ed25519 or, since
 * #1245, ECDSA P-384 (ES384). Since #1247 the file holds `v1-rc.1` cases too,
 * with the hash-based signature, SLH-DSA-SHA2-128f, signed by the
 * `node:crypto` backend, and names the format `qauth-vectors/1-rc.1`.
 * The same cases are the test-vector appendix of
 * draft-ayan-jose-parallel-hybrid-jws-00. Run through
 * `pnpm exec nx run core-crypto:vectors-export`. Nothing imports this script.
 *
 * ML-DSA signing is hedged (FIPS 204 §3.4), and a token's `iat` is the
 * time it is signed, so a run never writes the same bytes twice. Vectors are
 * append-only (test-vectors/README.md): the script keeps every case already
 * committed, by id, and writes only the cases the file lacks. To change a
 * case, give it a new id and delete the old one by hand.
 */
import {
  createECDH,
  createHash,
  createPrivateKey,
  createPublicKey,
} from 'node:crypto';

import { slh_dsa_sha2_128f } from '@noble/post-quantum/slh-dsa.js';

import type { MlDsaAlgorithm } from '../lib/algorithms';
import { getSignatureBackend } from '../lib/backend-registry';
import { deriveMlDsaPublicKey } from '../lib/backends/ml-dsa';
import {
  PQC_ALG_ML_DSA_65,
  PQC_ALG_ML_DSA_87,
  PQC_HBS_ALG_SLH_DSA_SHA2_128F,
  PQC_PARALLEL_HYBRID_ID,
  PQC_PARALLEL_HYBRID_ID_V1_RC_0,
} from '../lib/hybrid-constants';
import { extractJwsSigningInput, signHybrid } from '../lib/hybrid-signing';
import { importPrivateSigningKey } from '../lib/key-management';
import type { MlDsaKey, SlhDsaKey } from '../lib/keys';
import { sign } from '../lib/signing';
import { throwawaySeed, writeVectorFile } from './vector-file';

const ID = 'pqc/parallel-hybrid-jws';
/**
 * The format this file names since #1247: its v1-rc.1 cases carry input
 * members a reader of the file at qauth-vectors/1-rc.0 does not know.
 */
const FORMAT = 'qauth-vectors/1-rc.1';
const ENABLED = ['EdDSA', 'ML-DSA-65', 'ML-DSA-87'] as const;
const ENABLED_HBS = ['ES384', ...ENABLED, 'SLH-DSA-SHA2-128f'] as const;
const backendOf = (alg: MlDsaAlgorithm) => getSignatureBackend(alg, ENABLED);
const slhBackend = getSignatureBackend('SLH-DSA-SHA2-128f', ENABLED_HBS);

const ISSUER = 'https://as.example.com';
const AUDIENCE = 'https://rs.example.com';
const LIFETIME = 3600;

const ED_KID = 'throwaway-test-parallel-hybrid-ed25519-1';
const EC_KID = 'throwaway-test-parallel-hybrid-p384-1';
const ML1_KID = 'throwaway-test-parallel-hybrid-ml-dsa-65-1';
const ML2_KID = 'throwaway-test-parallel-hybrid-ml-dsa-65-2';
const ML87_KID = 'throwaway-test-parallel-hybrid-ml-dsa-87-1';
const SLH1_KID = 'throwaway-test-parallel-hybrid-slh-dsa-sha2-128f-1';
const SLH2_KID = 'throwaway-test-parallel-hybrid-slh-dsa-sha2-128f-2';
/** A hash-based algorithm the carrier does not name: FIPS 205's small SHA2 set. */
const UNSUPPORTED_HBS_ALG = 'SLH-DSA-SHA2-128s';

/**
 * A carrier version no verifier implements, and none will: QAuth's versions are
 * `v<major>` and `v<major>-rc.<n>` (ADR-018 §5). Not `v1-rc.1`, which ADR-022
 * assigns to the carrier with the hash-based signature (#1247).
 */
const UNASSIGNED_VERSION = 'urn:qauth:jws:parallel-hybrid:unassigned';

/** A 32-byte seed: SHA-256 of a label that says it is a throwaway test key. */
const seedOf = throwawaySeed;

async function ed25519Key() {
  const pkcs8 = Buffer.concat([
    Buffer.from('302e020100300506032b657004220420', 'hex'),
    seedOf('parallel-hybrid ed25519 key 1'),
  ]);
  const keyObject = createPrivateKey({
    key: pkcs8,
    format: 'der',
    type: 'pkcs8',
  });
  const pem = keyObject.export({ format: 'pem', type: 'pkcs8' }).toString();
  const { kty, crv, x } = createPublicKey(keyObject).export({ format: 'jwk' });
  return {
    privateKey: await importPrivateSigningKey(pem, 'EdDSA'),
    jwk: { kty, crv, x, kid: ED_KID, use: 'sig', alg: 'EdDSA' },
  };
}

/**
 * The P-384 key of the ES384 cases (#1245): its private scalar is SHA-384 of a
 * label that says it is a throwaway test key (below the group order, as any
 * 384-bit hash value is but with a chance of about 2^-190).
 */
async function p384Key() {
  const d = createHash('sha384')
    .update('qauth test-vectors throwaway parallel-hybrid p384 key 1')
    .digest();
  const ecdh = createECDH('secp384r1');
  ecdh.setPrivateKey(d);
  const point = ecdh.getPublicKey();
  const x = point.subarray(1, 49).toString('base64url');
  const y = point.subarray(49, 97).toString('base64url');
  const keyObject = createPrivateKey({
    key: { kty: 'EC', crv: 'P-384', x, y, d: d.toString('base64url') },
    format: 'jwk',
  });
  const pem = keyObject.export({ format: 'pem', type: 'pkcs8' }).toString();
  return {
    privateKey: await importPrivateSigningKey(pem, 'ES384'),
    jwk: {
      kty: 'EC',
      crv: 'P-384',
      x,
      y,
      kid: EC_KID,
      use: 'sig',
      alg: 'ES384',
    },
  };
}

function mlDsaKey(
  label: string,
  kid: string,
  alg: MlDsaAlgorithm = PQC_ALG_ML_DSA_65
) {
  const backend = backendOf(alg);
  const privateKey = backend.importKey(
    seedOf(label).toString('base64url'),
    'private'
  );
  const pub = backend.exportKey(deriveMlDsaPublicKey(privateKey));
  return { privateKey, jwk: { kty: 'AKP', alg, pub, kid, use: 'sig' } };
}

/**
 * An SLH-DSA-SHA2-128f key (#1247): FIPS 205 key generation from a 48-byte
 * seed, SK.seed, SK.prf and PK.seed, which is SHA-384 of a label that says it
 * is a throwaway test key. `@noble/post-quantum` derives the key; the
 * `node:crypto` backend imports it and signs with it.
 */
function slhDsaKey(label: string, kid: string) {
  const seed = createHash('sha384')
    .update(`qauth test-vectors throwaway ${label}`)
    .digest();
  const { secretKey, publicKey } = slh_dsa_sha2_128f.keygen(seed);
  const privateKey = slhBackend.importKey(
    Buffer.from(secretKey).toString('base64url'),
    'private'
  );
  const pub = Buffer.from(publicKey).toString('base64url');
  return {
    privateKey,
    jwk: {
      kty: 'AKP',
      alg: PQC_HBS_ALG_SLH_DSA_SHA2_128F,
      pub,
      kid,
      use: 'sig',
    },
  };
}

const b64url = (value: unknown) =>
  Buffer.from(JSON.stringify(value)).toString('base64url');
const payloadOf = (token: string): Record<string, unknown> =>
  JSON.parse(
    Buffer.from(token.split('.')[1] ?? '', 'base64url').toString('utf8')
  );
const pqcSign = (key: MlDsaKey, token: string) =>
  Buffer.from(
    backendOf(key.alg).sign(key, extractJwsSigningInput(token))
  ).toString('base64url');
const hbsSign = async (key: SlhDsaKey, token: string) =>
  Buffer.from(
    await slhBackend.sign(key, extractJwsSigningInput(token))
  ).toString('base64url');

interface CaseInput {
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

type Reason =
  | 'classical'
  | 'pqc-required'
  | 'version'
  | 'algorithm'
  | 'signature-missing'
  | 'transport-alg'
  | 'key'
  | 'pqc-signature'
  | 'hbs-required'
  | 'hbs-algorithm'
  | 'hbs-signature-missing'
  | 'hbs-transport-alg'
  | 'hbs-key'
  | 'hbs-signature';

interface VectorCase {
  id: string;
  input: CaseInput;
  expected: { valid: true } | { valid: false; reason: Reason };
  notes: string;
}

async function cases(): Promise<VectorCase[]> {
  const ed = await ed25519Key();
  const ec = await p384Key();
  const ml1 = mlDsaKey('parallel-hybrid ml-dsa-65 key 1', ML1_KID);
  const ml2 = mlDsaKey('parallel-hybrid ml-dsa-65 key 2', ML2_KID);
  const ml87 = mlDsaKey(
    'parallel-hybrid ml-dsa-87 key 1',
    ML87_KID,
    PQC_ALG_ML_DSA_87
  );
  const slh1 = slhDsaKey('parallel-hybrid slh-dsa-sha2-128f key 1', SLH1_KID);
  const slh2 = slhDsaKey('parallel-hybrid slh-dsa-sha2-128f key 2', SLH2_KID);
  const jwks = { keys: [ed.jwk, ml1.jwk] };
  const jwksTwoMlDsa = { keys: [ed.jwk, ml1.jwk, ml2.jwk] };
  // A realm moving from an ML-DSA-65 partner to an ML-DSA-87 one publishes both (#1198).
  const jwksBothSets = { keys: [ed.jwk, ml1.jwk, ml87.jwk] };
  // A realm that signs with P-384 (#1245), and one that publishes both classical keys.
  const jwksP384 = { keys: [ec.jwk, ml1.jwk, ml87.jwk] };
  const jwksBothClassical = { keys: [ed.jwk, ec.jwk, ml1.jwk] };
  // A realm whose key sets have an SLH-DSA partner too (#1247, ADR-022).
  const jwksHbs = { keys: [ec.jwk, ml1.jwk, ml87.jwk, slh1.jwk] };
  const jwksHbsTwoKeys = { keys: [ec.jwk, ml87.jwk, slh1.jwk, slh2.jwk] };
  // Two SLH-DSA keys under one kid: the verifier does not try them in turn.
  const jwksHbsSameKid = {
    keys: [ec.jwk, ml87.jwk, slh1.jwk, { ...slh2.jwk, kid: SLH1_KID }],
  };
  // The SLH-DSA key under the signed pqc_hbs_kid, its pub one byte short.
  const jwksHbsMalformedKey = {
    keys: [
      ec.jwk,
      ml87.jwk,
      {
        ...slh1.jwk,
        pub: Buffer.from(slh1.jwk.pub, 'base64url')
          .subarray(0, 31)
          .toString('base64url'),
      },
    ],
  };

  const claims = (n: number) => ({
    sub: 'throwaway-test-subject',
    client_id: 'throwaway-test-client',
    jti: `throwaway-test-token-${n}`,
  });
  const signOptions = {
    issuer: ISSUER,
    audience: AUDIENCE,
    expiresIn: LIFETIME,
    typ: 'at+jwt',
  };
  const hybrid = (n: number) =>
    signHybrid(
      claims(n),
      {
        ed: ed.privateKey,
        mlDsa: ml1.privateKey,
        edKid: ED_KID,
        mlDsaKid: ML1_KID,
      },
      { ...signOptions, enabledSignatureAlgorithms: ENABLED }
    );
  const hybrid87 = (n: number) =>
    signHybrid(
      claims(n),
      {
        ed: ed.privateKey,
        mlDsa: ml87.privateKey,
        edKid: ED_KID,
        mlDsaKid: ML87_KID,
      },
      { ...signOptions, enabledSignatureAlgorithms: ENABLED }
    );
  const hybridEs384 = (
    n: number,
    mlDsa: { privateKey: MlDsaKey },
    mlDsaKid: string
  ) =>
    signHybrid(
      claims(n),
      {
        ed: ec.privateKey,
        classicalAlg: 'ES384',
        mlDsa: mlDsa.privateKey,
        edKid: EC_KID,
        mlDsaKid,
      },
      { ...signOptions, enabledSignatureAlgorithms: ['ES384', ...ENABLED] }
    );
  /**
   * A token whose header QAuth never writes, with a real ML-DSA signature by
   * `signer`: the ML-DSA-65 key 1 unless another is named.
   */
  const withHeader = async (
    n: number,
    header: Record<string, unknown>,
    signer: MlDsaKey = ml1.privateKey
  ) => {
    const token = await sign(claims(n), ed.privateKey, 'EdDSA', {
      ...signOptions,
      header: { kid: ED_KID, ...header },
    });
    return { token, pqcSignature: pqcSign(signer, token) };
  };
  /** The three keys of a v1-rc.1 token: P-384, an ML-DSA partner and SLH-DSA key 1. */
  const hybridHbs = (
    n: number,
    mlDsa: { privateKey: MlDsaKey },
    mlDsaKid: string
  ) =>
    signHybrid(
      claims(n),
      {
        ed: ec.privateKey,
        classicalAlg: 'ES384',
        mlDsa: mlDsa.privateKey,
        edKid: EC_KID,
        mlDsaKid,
        slhDsa: { key: slh1.privateKey, kid: SLH1_KID },
      },
      { ...signOptions, enabledSignatureAlgorithms: ENABLED_HBS }
    );
  /**
   * An ES384 token whose header QAuth never writes, with real ML-DSA-87 and
   * SLH-DSA signatures by the keys of the set unless others are named.
   */
  const withHbsHeader = async (
    n: number,
    header: Record<string, unknown>,
    signers: { mlDsa?: MlDsaKey; slhDsa?: SlhDsaKey } = {}
  ) => {
    const token = await sign(claims(n), ec.privateKey, 'ES384', {
      ...signOptions,
      header: { kid: EC_KID, ...header },
    });
    return {
      token,
      pqcSignature: pqcSign(signers.mlDsa ?? ml87.privateKey, token),
      pqcHbsSignature: await hbsSign(signers.slhDsa ?? slh1.privateKey, token),
    };
  };
  /** One minute after the token was signed: inside its lifetime. */
  const nowFor = (token: string) => Number(payloadOf(token)['iat']) + 60;
  const input = (
    token: string,
    extra: Partial<CaseInput> & { pqc_signature?: string | undefined } = {}
  ): CaseInput => ({
    token,
    ...extra,
    jwks: extra.jwks ?? jwks,
    now: extra.now ?? nowFor(token),
    require_pqc: extra.require_pqc ?? false,
  });
  /** The input of a #1247 case: the policy names require_pqc_hbs too. */
  const hbsInput = (
    token: string,
    extra: Partial<CaseInput> = {}
  ): CaseInput => ({
    ...input(token, { jwks: jwksHbs, ...extra }),
    require_pqc_hbs: extra.require_pqc_hbs ?? false,
  });

  const t1 = await hybrid(1);
  const t2 = await hybrid(2);
  const classical = await sign(claims(3), ed.privateKey, 'EdDSA', {
    ...signOptions,
    header: { kid: ED_KID },
  });
  const noKid = await withHeader(4, {
    pqc_ver: PQC_PARALLEL_HYBRID_ID_V1_RC_0,
    pqc_alg: PQC_ALG_ML_DSA_65,
  });
  const unknownKid = await withHeader(5, {
    pqc_ver: PQC_PARALLEL_HYBRID_ID_V1_RC_0,
    pqc_alg: PQC_ALG_ML_DSA_65,
    pqc_kid: 'throwaway-test-parallel-hybrid-unknown',
  });
  const classicalKid = await withHeader(6, {
    pqc_ver: PQC_PARALLEL_HYBRID_ID_V1_RC_0,
    pqc_alg: PQC_ALG_ML_DSA_65,
    pqc_kid: ED_KID,
  });
  const noVersion = await withHeader(7, {
    pqc_alg: PQC_ALG_ML_DSA_65,
    pqc_kid: ML1_KID,
  });
  const otherVersion = await withHeader(8, {
    pqc_ver: UNASSIGNED_VERSION,
    pqc_alg: PQC_ALG_ML_DSA_65,
    pqc_kid: ML1_KID,
  });
  const noAlg = await withHeader(9, {
    pqc_ver: PQC_PARALLEL_HYBRID_ID_V1_RC_0,
    pqc_kid: ML1_KID,
  });
  const otherAlg = await withHeader(10, {
    pqc_ver: PQC_PARALLEL_HYBRID_ID_V1_RC_0,
    pqc_alg: 'ML-DSA-87',
    pqc_kid: ML1_KID,
  });

  const t87 = await hybrid87(11);
  const noKid87 = await withHeader(
    12,
    { pqc_ver: PQC_PARALLEL_HYBRID_ID_V1_RC_0, pqc_alg: PQC_ALG_ML_DSA_87 },
    ml87.privateKey
  );
  // The acceptance case of #1198: the signed pqc_alg names ML-DSA-65, the key
  // its pqc_kid names is ML-DSA-87, which made the signature.
  const alg65Key87 = await withHeader(
    13,
    {
      pqc_ver: PQC_PARALLEL_HYBRID_ID_V1_RC_0,
      pqc_alg: PQC_ALG_ML_DSA_65,
      pqc_kid: ML87_KID,
    },
    ml87.privateKey
  );
  const otherAlg44 = await withHeader(14, {
    pqc_ver: PQC_PARALLEL_HYBRID_ID_V1_RC_0,
    pqc_alg: 'ML-DSA-44',
    pqc_kid: ML1_KID,
  });
  // Signed by key 1, its signed pqc_kid naming key 2 of the same set (#1200).
  const otherMlDsaKid = await withHeader(20, {
    pqc_ver: PQC_PARALLEL_HYBRID_ID_V1_RC_0,
    pqc_alg: PQC_ALG_ML_DSA_65,
    pqc_kid: ML2_KID,
  });
  const flipped87 = Buffer.from(t87.pqcSignature, 'base64url');
  flipped87[100] = (flipped87[100] ?? 0) ^ 0x01;

  // ES384, the classical half of a realm that signs with P-384 (#1245).
  const tEc = await hybridEs384(15, ml1, ML1_KID);
  const tEc87 = await hybridEs384(16, ml87, ML87_KID);
  const classicalEc = await sign(claims(17), ec.privateKey, 'ES384', {
    ...signOptions,
    header: { kid: EC_KID },
  });
  // An ES384 signature by the P-384 key whose header names the Ed25519 key.
  const ecSignedEdKid = await sign(claims(18), ec.privateKey, 'ES384', {
    ...signOptions,
    header: {
      kid: ED_KID,
      pqc_ver: PQC_PARALLEL_HYBRID_ID_V1_RC_0,
      pqc_alg: PQC_ALG_ML_DSA_65,
      pqc_kid: ML1_KID,
    },
  });
  // An EdDSA signature by the Ed25519 key whose header names the P-384 key.
  const edSignedEcKid = await sign(claims(19), ed.privateKey, 'EdDSA', {
    ...signOptions,
    header: { kid: EC_KID },
  });
  const [hEc, , sEc] = tEc.token.split('.');
  const tamperedEc = `${hEc}.${b64url({ ...payloadOf(tEc.token), sub: 'throwaway-test-other-subject' })}.${sEc}`;
  const flippedEc = Buffer.from(tEc.pqcSignature, 'base64url');
  flippedEc[100] = (flippedEc[100] ?? 0) ^ 0x01;

  // The hash-based signature, v1-rc.1 (#1247, ADR-022, the 2026-12-05 amendment).
  const tHbs = await hybridHbs(21, ml87, ML87_KID);
  const tHbs65 = await hybridHbs(22, ml1, ML1_KID);
  const tHbsOther = await hybridHbs(23, ml87, ML87_KID);
  const hbsSignatureOf = (hybrid: { pqcHbsSignature?: string }): string => {
    if (hybrid.pqcHbsSignature === undefined)
      throw new Error('no hash-based signature');
    return hybrid.pqcHbsSignature;
  };
  const tHbsSignature = hbsSignatureOf(tHbs);
  /** The same bytes in base64's standard alphabet, which a lenient decoder also reads. */
  const standardBase64 = (signature: string): string => {
    const respelled = signature.replaceAll('-', '+').replaceAll('_', '/');
    if (respelled === signature)
      throw new Error('the signature has no URL-safe character');
    return respelled;
  };
  const tHbsDelivered = {
    pqc_signature: tHbs.pqcSignature,
    pqc_alg: tHbs.pqcAlg,
    pqc_hbs_signature: tHbsSignature,
    pqc_hbs_alg: PQC_HBS_ALG_SLH_DSA_SHA2_128F,
  };
  const flippedHbs = Buffer.from(tHbsSignature, 'base64url');
  flippedHbs[100] = (flippedHbs[100] ?? 0) ^ 0x01;
  const flippedHbsMlDsa = Buffer.from(tHbs.pqcSignature, 'base64url');
  flippedHbsMlDsa[100] = (flippedHbsMlDsa[100] ?? 0) ^ 0x01;
  const [hHbs, , sHbs] = tHbs.token.split('.');
  const tamperedHbs = `${hHbs}.${b64url({ ...payloadOf(tHbs.token), sub: 'throwaway-test-other-subject' })}.${sHbs}`;
  const ml87Header = { pqc_alg: PQC_ALG_ML_DSA_87, pqc_kid: ML87_KID };
  const hbsHeader = {
    pqc_hbs_alg: PQC_HBS_ALG_SLH_DSA_SHA2_128F,
    pqc_hbs_kid: SLH1_KID,
  };
  const rc1WithoutHbs = await withHbsHeader(24, {
    pqc_ver: PQC_PARALLEL_HYBRID_ID,
    ...ml87Header,
  });
  const rc0 = await withHbsHeader(25, {
    pqc_ver: PQC_PARALLEL_HYBRID_ID_V1_RC_0,
    ...ml87Header,
  });
  const rc0WithHbs = await withHbsHeader(26, {
    pqc_ver: PQC_PARALLEL_HYBRID_ID_V1_RC_0,
    ...ml87Header,
    ...hbsHeader,
  });
  const hbsNoKid = await withHbsHeader(27, {
    pqc_ver: PQC_PARALLEL_HYBRID_ID,
    ...ml87Header,
    pqc_hbs_alg: PQC_HBS_ALG_SLH_DSA_SHA2_128F,
  });
  const hbsNoAlg = await withHbsHeader(28, {
    pqc_ver: PQC_PARALLEL_HYBRID_ID,
    ...ml87Header,
    pqc_hbs_kid: SLH1_KID,
  });
  const hbsUnsupportedAlg = await withHbsHeader(29, {
    pqc_ver: PQC_PARALLEL_HYBRID_ID,
    ...ml87Header,
    ...hbsHeader,
    pqc_hbs_alg: UNSUPPORTED_HBS_ALG,
  });
  const hbsWithoutMlDsa = await withHbsHeader(30, {
    pqc_ver: PQC_PARALLEL_HYBRID_ID,
    ...hbsHeader,
  });
  const hbsUnknownKid = await withHbsHeader(31, {
    pqc_ver: PQC_PARALLEL_HYBRID_ID,
    ...ml87Header,
    ...hbsHeader,
    pqc_hbs_kid: 'throwaway-test-parallel-hybrid-unknown',
  });
  const hbsKidNamesMlDsa = await withHbsHeader(32, {
    pqc_ver: PQC_PARALLEL_HYBRID_ID,
    ...ml87Header,
    ...hbsHeader,
    pqc_hbs_kid: ML87_KID,
  });
  // Signed by SLH-DSA key 2, its signed pqc_hbs_kid naming key 1.
  const hbsByKey2 = await withHbsHeader(
    33,
    { pqc_ver: PQC_PARALLEL_HYBRID_ID, ...ml87Header, ...hbsHeader },
    { slhDsa: slh2.privateKey }
  );
  const hbsOnly = await withHbsHeader(34, hbsHeader);
  const classicalEcHbs = await sign(claims(35), ec.privateKey, 'ES384', {
    ...signOptions,
    header: { kid: EC_KID },
  });

  const [h1, , s1] = t1.token.split('.');
  const tamperedPayload = `${h1}.${b64url({ ...payloadOf(t1.token), sub: 'throwaway-test-other-subject' })}.${s1}`;
  const flipped = Buffer.from(t1.pqcSignature, 'base64url');
  flipped[100] = (flipped[100] ?? 0) ^ 0x01;

  return [
    {
      id: 'hybrid',
      input: input(t1.token, {
        pqc_signature: t1.pqcSignature,
        pqc_alg: t1.pqcAlg,
      }),
      expected: { valid: true },
      notes:
        'A token as QAuth issues it, with its detached signature and the transport pqc_alg.',
    },
    {
      id: 'hybrid-pqc-required',
      input: input(t1.token, {
        pqc_signature: t1.pqcSignature,
        pqc_alg: t1.pqcAlg,
        require_pqc: true,
      }),
      expected: { valid: true },
      notes:
        'The same token at a verifier whose policy requires the post-quantum signature.',
    },
    {
      id: 'hybrid-without-transport-alg',
      input: input(t1.token, { pqc_signature: t1.pqcSignature }),
      expected: { valid: true },
      notes:
        'The transport pqc_alg is optional: the signed header names the algorithm.',
    },
    {
      id: 'classical',
      input: input(classical),
      expected: { valid: true },
      notes:
        'A token with no PQC member: an ordinary JWS, valid where the policy allows it.',
    },
    {
      id: 'classical-pqc-required',
      input: input(classical, { require_pqc: true }),
      expected: { valid: false, reason: 'pqc-required' },
      notes:
        'A token with no PQC member at a verifier whose policy requires one.',
    },
    {
      id: 'classical-unvouched-signature',
      input: input(classical, {
        pqc_signature: pqcSign(ml1.privateKey, classical),
        pqc_alg: PQC_ALG_ML_DSA_65,
      }),
      expected: { valid: true },
      notes:
        'A valid ML-DSA-65 signature over a token whose header asserts nothing is ignored: nothing the issuer signed vouches for it.',
    },
    {
      id: 'classical-unvouched-signature-pqc-required',
      input: input(classical, {
        pqc_signature: pqcSign(ml1.privateKey, classical),
        pqc_alg: PQC_ALG_ML_DSA_65,
        require_pqc: true,
      }),
      expected: { valid: false, reason: 'pqc-required' },
      notes:
        'An unvouched signature cannot satisfy a policy that requires one.',
    },
    {
      id: 'stripped-signature',
      input: input(t1.token),
      expected: { valid: false, reason: 'signature-missing' },
      notes:
        'Stripping: the header asserts a post-quantum signature, so its absence fails the token even where the policy does not require one.',
    },
    {
      id: 'signature-of-another-token',
      input: input(t1.token, {
        pqc_signature: t2.pqcSignature,
        pqc_alg: t2.pqcAlg,
      }),
      expected: { valid: false, reason: 'pqc-signature' },
      notes:
        'Mixing: a valid signature by the same key over another token of the same issuer does not verify over this one.',
    },
    {
      id: 'signature-bit-flipped',
      input: input(t1.token, {
        pqc_signature: flipped.toString('base64url'),
        pqc_alg: t1.pqcAlg,
      }),
      expected: { valid: false, reason: 'pqc-signature' },
      notes: 'One bit of the detached signature flipped (byte 100).',
    },
    {
      id: 'signature-by-another-key',
      input: input(t1.token, {
        pqc_signature: pqcSign(ml2.privateKey, t1.token),
        pqc_alg: t1.pqcAlg,
        jwks: jwksTwoMlDsa,
      }),
      expected: { valid: false, reason: 'pqc-signature' },
      notes:
        'Key substitution: the signature is by another key of the same key set; the verifier uses only the key the signed pqc_kid names.',
    },
    {
      id: 'tampered-payload',
      input: input(tamperedPayload, {
        pqc_signature: t1.pqcSignature,
        pqc_alg: t1.pqcAlg,
      }),
      expected: { valid: false, reason: 'classical' },
      notes:
        'The payload changed after signing: the classical signature fails first.',
    },
    {
      id: 'expired',
      input: input(t1.token, {
        pqc_signature: t1.pqcSignature,
        pqc_alg: t1.pqcAlg,
        now: Number(payloadOf(t1.token)['exp']),
      }),
      expected: { valid: false, reason: 'classical' },
      notes:
        'now is the token exp: the classical JWT checks fail before any post-quantum one.',
    },
    {
      id: 'no-pqc-kid-one-key',
      input: input(noKid.token, {
        pqc_signature: noKid.pqcSignature,
        pqc_alg: PQC_ALG_ML_DSA_65,
      }),
      expected: { valid: true },
      notes:
        'No pqc_kid: the key set holds exactly one ML-DSA-65 key, and it is used.',
    },
    {
      id: 'no-pqc-kid-two-keys',
      input: input(noKid.token, {
        pqc_signature: noKid.pqcSignature,
        pqc_alg: PQC_ALG_ML_DSA_65,
        jwks: jwksTwoMlDsa,
      }),
      expected: { valid: false, reason: 'key' },
      notes:
        'No pqc_kid and two ML-DSA-65 keys: the verifier does not try them in turn.',
    },
    {
      id: 'pqc-kid-names-another-ml-dsa-key',
      input: input(otherMlDsaKid.token, {
        pqc_signature: otherMlDsaKid.pqcSignature,
        pqc_alg: PQC_ALG_ML_DSA_65,
        jwks: jwksTwoMlDsa,
      }),
      expected: { valid: false, reason: 'pqc-signature' },
      notes:
        'The signed pqc_kid names the second ML-DSA-65 key of the set, as during a rotation, but the first key made the signature: the verifier tries only the key pqc_kid names (#1200).',
    },
    {
      id: 'unknown-pqc-kid',
      input: input(unknownKid.token, {
        pqc_signature: unknownKid.pqcSignature,
        pqc_alg: PQC_ALG_ML_DSA_65,
      }),
      expected: { valid: false, reason: 'key' },
      notes: 'The signed pqc_kid names no key of the set.',
    },
    {
      id: 'pqc-kid-names-classical-key',
      input: input(classicalKid.token, {
        pqc_signature: classicalKid.pqcSignature,
        pqc_alg: PQC_ALG_ML_DSA_65,
      }),
      expected: { valid: false, reason: 'key' },
      notes:
        'The signed pqc_kid names the Ed25519 key: the key must be an AKP key for pqc_alg.',
    },
    {
      id: 'no-pqc-ver',
      input: input(noVersion.token, {
        pqc_signature: noVersion.pqcSignature,
        pqc_alg: PQC_ALG_ML_DSA_65,
      }),
      expected: { valid: false, reason: 'version' },
      notes:
        'pqc_alg and pqc_kid without pqc_ver, the header QAuth wrote before the identifier existed (#740).',
    },
    {
      id: 'unassigned-pqc-ver',
      input: input(otherVersion.token, {
        pqc_signature: otherVersion.pqcSignature,
        pqc_alg: PQC_ALG_ML_DSA_65,
      }),
      expected: { valid: false, reason: 'version' },
      notes:
        'A version the verifier does not know is refused, not read as classical: the issuer asserted rules the verifier cannot check. The version is one no verifier implements, not v1-rc.1, which names the carrier with the hash-based signature (#1247).',
    },
    {
      id: 'unassigned-pqc-ver-pqc-required',
      input: input(otherVersion.token, {
        pqc_signature: otherVersion.pqcSignature,
        pqc_alg: PQC_ALG_ML_DSA_65,
        require_pqc: true,
      }),
      expected: { valid: false, reason: 'version' },
      notes:
        'The same unknown version at a verifier whose policy requires the post-quantum signature (#1199): the signature verifies, but the rules the version names are not ones the verifier implements.',
    },
    {
      id: 'no-pqc-alg',
      input: input(noAlg.token, { pqc_signature: noAlg.pqcSignature }),
      expected: { valid: false, reason: 'algorithm' },
      notes: 'pqc_ver without pqc_alg: the assertion binds as a whole.',
    },
    {
      id: 'unsupported-pqc-alg-ml-dsa-44',
      input: input(otherAlg44.token, {
        pqc_signature: otherAlg44.pqcSignature,
        pqc_alg: 'ML-DSA-44',
      }),
      expected: { valid: false, reason: 'algorithm' },
      notes:
        'A signed pqc_alg the verifier does not support: ML-DSA-44, a FIPS 204 parameter set this profile does not name, unlike ML-DSA-65 and ML-DSA-87 (#1198).',
    },
    {
      id: 'hybrid-ml-dsa-87',
      input: input(t87.token, {
        pqc_signature: t87.pqcSignature,
        pqc_alg: t87.pqcAlg,
        jwks: jwksBothSets,
      }),
      expected: { valid: true },
      notes:
        'A token as QAuth issues it for a realm whose pair has an ML-DSA-87 partner (#1198): a 4627-byte signature, the key set holding the ML-DSA-65 key too.',
    },
    {
      id: 'hybrid-ml-dsa-87-pqc-required',
      input: input(t87.token, {
        pqc_signature: t87.pqcSignature,
        pqc_alg: t87.pqcAlg,
        jwks: jwksBothSets,
        require_pqc: true,
      }),
      expected: { valid: true },
      notes:
        'The same ML-DSA-87 token at a verifier whose policy requires the post-quantum signature.',
    },
    {
      id: 'ml-dsa-87-signature-bit-flipped',
      input: input(t87.token, {
        pqc_signature: flipped87.toString('base64url'),
        pqc_alg: t87.pqcAlg,
        jwks: jwksBothSets,
      }),
      expected: { valid: false, reason: 'pqc-signature' },
      notes: 'One bit of the ML-DSA-87 detached signature flipped (byte 100).',
    },
    {
      id: 'ml-dsa-87-transport-alg-ml-dsa-65',
      input: input(t87.token, {
        pqc_signature: t87.pqcSignature,
        pqc_alg: PQC_ALG_ML_DSA_65,
        jwks: jwksBothSets,
      }),
      expected: { valid: false, reason: 'transport-alg' },
      notes:
        'The transport reports ML-DSA-65 for a token whose signed pqc_alg is ML-DSA-87.',
    },
    {
      id: 'no-pqc-kid-ml-dsa-87',
      input: input(noKid87.token, {
        pqc_signature: noKid87.pqcSignature,
        pqc_alg: PQC_ALG_ML_DSA_87,
        jwks: jwksBothSets,
      }),
      expected: { valid: true },
      notes:
        'No pqc_kid: the set holds one ML-DSA-65 and one ML-DSA-87 key, and the one of the signed pqc_alg is used.',
    },
    {
      id: 'pqc-alg-ml-dsa-65-key-ml-dsa-87',
      input: input(alg65Key87.token, {
        pqc_signature: alg65Key87.pqcSignature,
        pqc_alg: PQC_ALG_ML_DSA_65,
        jwks: jwksBothSets,
      }),
      expected: { valid: false, reason: 'key' },
      notes:
        'The signed pqc_alg says ML-DSA-65, but the key its pqc_kid names is ML-DSA-87 (which made the signature): the key must be of the signed pqc_alg (#1198).',
    },
    {
      id: 'pqc-alg-ml-dsa-87-key-ml-dsa-65',
      input: input(otherAlg.token, {
        pqc_signature: otherAlg.pqcSignature,
        pqc_alg: PQC_ALG_ML_DSA_87,
        jwks: jwksBothSets,
      }),
      expected: { valid: false, reason: 'key' },
      notes:
        'The signed pqc_alg says ML-DSA-87, but the key its pqc_kid names is ML-DSA-65 (which made the signature).',
    },
    {
      id: 'transport-alg-mismatch',
      input: input(t1.token, {
        pqc_signature: t1.pqcSignature,
        pqc_alg: 'ML-DSA-44',
      }),
      expected: { valid: false, reason: 'transport-alg' },
      notes: 'The transport pqc_alg contradicts the signed one.',
    },
    {
      id: 'hybrid-es384',
      input: input(tEc.token, {
        pqc_signature: tEc.pqcSignature,
        pqc_alg: tEc.pqcAlg,
        jwks: jwksP384,
      }),
      expected: { valid: true },
      notes:
        'A token as QAuth issues it for a realm that signs with P-384 (#1245): alg ES384 and an ML-DSA-65 partner, the key set holding an EC P-384 key.',
    },
    {
      id: 'hybrid-es384-pqc-required',
      input: input(tEc.token, {
        pqc_signature: tEc.pqcSignature,
        pqc_alg: tEc.pqcAlg,
        jwks: jwksP384,
        require_pqc: true,
      }),
      expected: { valid: true },
      notes:
        'The same ES384 token at a verifier whose policy requires the post-quantum signature.',
    },
    {
      id: 'hybrid-es384-ml-dsa-87',
      input: input(tEc87.token, {
        pqc_signature: tEc87.pqcSignature,
        pqc_alg: tEc87.pqcAlg,
        jwks: jwksP384,
      }),
      expected: { valid: true },
      notes:
        'An ES384 token with an ML-DSA-87 partner, the pair of the ecdsa-p384+ml-dsa-87 mode.',
    },
    {
      id: 'hybrid-es384-both-classical-keys',
      input: input(tEc.token, {
        pqc_signature: tEc.pqcSignature,
        pqc_alg: tEc.pqcAlg,
        jwks: jwksBothClassical,
      }),
      expected: { valid: true },
      notes:
        'The key set holds an Ed25519 and a P-384 key: the header kid names the key, and the key fits alg ES384.',
    },
    {
      id: 'classical-es384',
      input: input(classicalEc, { jwks: jwksP384 }),
      expected: { valid: true },
      notes:
        'An ES384 token with no PQC member: an ordinary JWS, valid where the policy allows it.',
    },
    {
      id: 'classical-es384-pqc-required',
      input: input(classicalEc, { jwks: jwksP384, require_pqc: true }),
      expected: { valid: false, reason: 'pqc-required' },
      notes:
        'An ES384 token with no PQC member at a verifier whose policy requires one.',
    },
    {
      id: 'es384-stripped-signature',
      input: input(tEc.token, { jwks: jwksP384 }),
      expected: { valid: false, reason: 'signature-missing' },
      notes: 'Stripping applies to an ES384 token as to an EdDSA one.',
    },
    {
      id: 'es384-signature-bit-flipped',
      input: input(tEc.token, {
        pqc_signature: flippedEc.toString('base64url'),
        pqc_alg: tEc.pqcAlg,
        jwks: jwksP384,
      }),
      expected: { valid: false, reason: 'pqc-signature' },
      notes:
        'One bit of the detached signature of an ES384 token flipped (byte 100).',
    },
    {
      id: 'es384-tampered-payload',
      input: input(tamperedEc, {
        pqc_signature: tEc.pqcSignature,
        pqc_alg: tEc.pqcAlg,
        jwks: jwksP384,
      }),
      expected: { valid: false, reason: 'classical' },
      notes:
        'The payload of an ES384 token changed after signing: the ECDSA signature fails first.',
    },
    {
      id: 'es384-kid-names-ed25519-key',
      input: input(ecSignedEdKid, {
        pqc_signature: pqcSign(ml1.privateKey, ecSignedEdKid),
        pqc_alg: PQC_ALG_ML_DSA_65,
        jwks: jwksBothClassical,
      }),
      expected: { valid: false, reason: 'classical' },
      notes:
        'Alg ES384, but the header kid names the OKP Ed25519 key: no key of the set fits both, so the classical check fails, though the detached signature is valid.',
    },
    {
      id: 'eddsa-kid-names-p384-key',
      input: input(edSignedEcKid, { jwks: jwksBothClassical }),
      expected: { valid: false, reason: 'classical' },
      notes:
        'Alg EdDSA, but the header kid names the EC P-384 key: the key must fit the header alg.',
    },
    {
      id: 'hbs-es384-ml-dsa-87',
      input: hbsInput(tHbs.token, tHbsDelivered),
      expected: { valid: true },
      notes:
        'A v1-rc.1 token (#1247): ES384, a detached ML-DSA-87 signature and a detached SLH-DSA-SHA2-128f signature of 17088 bytes, the key set holding an ML-DSA-65 key beside the P-384, ML-DSA-87 and SLH-DSA-SHA2-128f keys that signed it.',
    },
    {
      id: 'hbs-es384-ml-dsa-87-hbs-required',
      input: hbsInput(tHbs.token, {
        ...tHbsDelivered,
        require_pqc: true,
        require_pqc_hbs: true,
      }),
      expected: { valid: true },
      notes:
        'The same token at a verifier whose policy requires the post-quantum and the hash-based signatures.',
    },
    {
      id: 'hbs-without-transport-algs',
      input: hbsInput(tHbs.token, {
        pqc_signature: tHbs.pqcSignature,
        pqc_hbs_signature: tHbsSignature,
      }),
      expected: { valid: true },
      notes: 'Neither transport algorithm: the signed header names both.',
    },
    {
      id: 'hbs-es384-ml-dsa-65',
      input: hbsInput(tHbs65.token, {
        pqc_signature: tHbs65.pqcSignature,
        pqc_alg: tHbs65.pqcAlg,
        pqc_hbs_signature: hbsSignatureOf(tHbs65),
        pqc_hbs_alg: PQC_HBS_ALG_SLH_DSA_SHA2_128F,
      }),
      expected: { valid: true },
      notes: 'A v1-rc.1 token whose ML-DSA partner is ML-DSA-65.',
    },
    {
      id: 'v1-rc-1-without-hbs-members',
      input: hbsInput(rc1WithoutHbs.token, {
        pqc_signature: rc1WithoutHbs.pqcSignature,
        pqc_alg: PQC_ALG_ML_DSA_87,
      }),
      expected: { valid: true },
      notes:
        'A v1-rc.1 header without pqc_hbs_alg and pqc_hbs_kid: the version does not decide whether the hash-based signature is required, the policy does.',
    },
    {
      id: 'v1-rc-1-without-hbs-members-hbs-required',
      input: hbsInput(rc1WithoutHbs.token, {
        pqc_signature: rc1WithoutHbs.pqcSignature,
        pqc_alg: PQC_ALG_ML_DSA_87,
        require_pqc_hbs: true,
      }),
      expected: { valid: false, reason: 'hbs-required' },
      notes:
        'The same token at a verifier whose policy requires the hash-based signature: an attacker who forged the other two would leave the members out.',
    },
    {
      id: 'v1-rc-0-hbs-required',
      input: hbsInput(rc0.token, {
        pqc_signature: rc0.pqcSignature,
        pqc_alg: PQC_ALG_ML_DSA_87,
        require_pqc_hbs: true,
      }),
      expected: { valid: false, reason: 'hbs-required' },
      notes:
        'A v1-rc.0 token, which has no hash-based signature, where the policy requires one.',
    },
    {
      id: 'v1-rc-0-unvouched-hbs-signature',
      input: hbsInput(rc0.token, {
        pqc_signature: rc0.pqcSignature,
        pqc_alg: PQC_ALG_ML_DSA_87,
        pqc_hbs_signature: rc0.pqcHbsSignature,
        pqc_hbs_alg: PQC_HBS_ALG_SLH_DSA_SHA2_128F,
      }),
      expected: { valid: true },
      notes:
        'A valid SLH-DSA signature beside a v1-rc.0 token is ignored: nothing the issuer signed vouches for it.',
    },
    {
      id: 'v1-rc-0-unvouched-hbs-signature-hbs-required',
      input: hbsInput(rc0.token, {
        pqc_signature: rc0.pqcSignature,
        pqc_alg: PQC_ALG_ML_DSA_87,
        pqc_hbs_signature: rc0.pqcHbsSignature,
        pqc_hbs_alg: PQC_HBS_ALG_SLH_DSA_SHA2_128F,
        require_pqc_hbs: true,
      }),
      expected: { valid: false, reason: 'hbs-required' },
      notes:
        'An unvouched hash-based signature cannot satisfy a policy that requires one.',
    },
    {
      id: 'classical-hbs-required',
      input: hbsInput(classicalEcHbs, { require_pqc_hbs: true }),
      expected: { valid: false, reason: 'pqc-required' },
      notes:
        'A token with no PQC member at a verifier whose policy requires the hash-based signature, and so a post-quantum one.',
    },
    {
      id: 'v1-rc-0-with-hbs-members',
      input: hbsInput(rc0WithHbs.token, {
        pqc_signature: rc0WithHbs.pqcSignature,
        pqc_alg: PQC_ALG_ML_DSA_87,
        pqc_hbs_signature: rc0WithHbs.pqcHbsSignature,
        pqc_hbs_alg: PQC_HBS_ALG_SLH_DSA_SHA2_128F,
      }),
      expected: { valid: false, reason: 'version' },
      notes:
        'A v1-rc.0 header with pqc_hbs_alg and pqc_hbs_kid: a verifier of v1-rc.0 would ignore them, so the header is refused, though every signature is valid.',
    },
    {
      id: 'hbs-without-pqc-ver',
      input: hbsInput(hbsOnly.token, {
        pqc_signature: hbsOnly.pqcSignature,
        pqc_hbs_signature: hbsOnly.pqcHbsSignature,
      }),
      expected: { valid: false, reason: 'version' },
      notes:
        'pqc_hbs_alg and pqc_hbs_kid alone: either member asserts a post-quantum signature, so the token is not read as classical.',
    },
    {
      id: 'hbs-without-ml-dsa-members',
      input: hbsInput(hbsWithoutMlDsa.token, {
        pqc_signature: hbsWithoutMlDsa.pqcSignature,
        pqc_hbs_signature: hbsWithoutMlDsa.pqcHbsSignature,
      }),
      expected: { valid: false, reason: 'algorithm' },
      notes:
        'pqc_ver v1-rc.1 and the hash-based members without pqc_alg: the hash-based signature is added to the ML-DSA one, never in place of it.',
    },
    {
      id: 'hbs-ml-dsa-signature-bit-flipped',
      input: hbsInput(tHbs.token, {
        ...tHbsDelivered,
        pqc_signature: flippedHbsMlDsa.toString('base64url'),
      }),
      expected: { valid: false, reason: 'pqc-signature' },
      notes:
        'One bit of the ML-DSA-87 signature of a v1-rc.1 token flipped: the ML-DSA check comes before the hash-based one, which would pass.',
    },
    {
      id: 'hbs-tampered-payload',
      input: hbsInput(tamperedHbs, tHbsDelivered),
      expected: { valid: false, reason: 'classical' },
      notes:
        'The payload of a v1-rc.1 token changed after signing: the ECDSA signature fails first.',
    },
    {
      id: 'hbs-no-pqc-hbs-kid',
      input: hbsInput(hbsNoKid.token, {
        pqc_signature: hbsNoKid.pqcSignature,
        pqc_hbs_signature: hbsNoKid.pqcHbsSignature,
      }),
      expected: { valid: false, reason: 'hbs-algorithm' },
      notes:
        'pqc_hbs_alg without pqc_hbs_kid: the assertion needs both members.',
    },
    {
      id: 'hbs-no-pqc-hbs-alg',
      input: hbsInput(hbsNoAlg.token, {
        pqc_signature: hbsNoAlg.pqcSignature,
        pqc_hbs_signature: hbsNoAlg.pqcHbsSignature,
      }),
      expected: { valid: false, reason: 'hbs-algorithm' },
      notes:
        'pqc_hbs_kid without pqc_hbs_alg: the assertion needs both members.',
    },
    {
      id: 'hbs-unsupported-alg-slh-dsa-sha2-128s',
      input: hbsInput(hbsUnsupportedAlg.token, {
        pqc_signature: hbsUnsupportedAlg.pqcSignature,
        pqc_hbs_signature: hbsUnsupportedAlg.pqcHbsSignature,
      }),
      expected: { valid: false, reason: 'hbs-algorithm' },
      notes:
        'A signed pqc_hbs_alg the verifier does not support: SLH-DSA-SHA2-128s, a FIPS 205 set the carrier does not name. The signature is a valid SLH-DSA-SHA2-128f one.',
    },
    {
      id: 'hbs-stripped-signature',
      input: hbsInput(tHbs.token, {
        pqc_signature: tHbs.pqcSignature,
        pqc_alg: tHbs.pqcAlg,
      }),
      expected: { valid: false, reason: 'hbs-signature-missing' },
      notes:
        'Stripping: the header asserts the hash-based signature, so its absence fails the token even where the policy does not require one.',
    },
    {
      id: 'hbs-signature-truncated',
      input: hbsInput(tHbs.token, {
        ...tHbsDelivered,
        pqc_hbs_signature: Buffer.from(tHbsSignature, 'base64url')
          .subarray(0, 17087)
          .toString('base64url'),
      }),
      expected: { valid: false, reason: 'hbs-signature' },
      notes:
        'The hash-based signature without its last byte: 17087 bytes, not 17088.',
    },
    {
      id: 'hbs-signature-standard-base64',
      input: hbsInput(tHbs.token, {
        ...tHbsDelivered,
        pqc_hbs_signature: standardBase64(tHbsSignature),
      }),
      expected: { valid: false, reason: 'hbs-signature' },
      notes:
        "The valid hash-based signature spelled in base64's standard alphabet (+ and /): the same 17088 bytes to a lenient decoder, but not base64url, so one signature has one spelling.",
    },
    {
      id: 'hbs-signature-trailing-character',
      input: hbsInput(tHbs.token, {
        ...tHbsDelivered,
        pqc_hbs_signature: `${tHbsSignature}A`,
      }),
      expected: { valid: false, reason: 'hbs-signature' },
      notes:
        'The valid hash-based signature with one character more, 22785 in all: a lenient decoder drops the dangling character and reads the same 17088 bytes, but it is not unpadded base64url.',
    },
    {
      id: 'hbs-transport-alg-mismatch',
      input: hbsInput(tHbs.token, {
        ...tHbsDelivered,
        pqc_hbs_alg: UNSUPPORTED_HBS_ALG,
      }),
      expected: { valid: false, reason: 'hbs-transport-alg' },
      notes: 'The transport pqc_hbs_alg contradicts the signed one.',
    },
    {
      id: 'hbs-unknown-kid',
      input: hbsInput(hbsUnknownKid.token, {
        pqc_signature: hbsUnknownKid.pqcSignature,
        pqc_hbs_signature: hbsUnknownKid.pqcHbsSignature,
      }),
      expected: { valid: false, reason: 'hbs-key' },
      notes: 'The signed pqc_hbs_kid names no key of the set.',
    },
    {
      id: 'hbs-kid-names-ml-dsa-key',
      input: hbsInput(hbsKidNamesMlDsa.token, {
        pqc_signature: hbsKidNamesMlDsa.pqcSignature,
        pqc_hbs_signature: hbsKidNamesMlDsa.pqcHbsSignature,
      }),
      expected: { valid: false, reason: 'hbs-key' },
      notes:
        'The signed pqc_hbs_kid names the ML-DSA-87 key: the key must be an AKP key of the signed pqc_hbs_alg.',
    },
    {
      id: 'hbs-kid-two-keys',
      input: hbsInput(tHbs.token, { ...tHbsDelivered, jwks: jwksHbsSameKid }),
      expected: { valid: false, reason: 'hbs-key' },
      notes:
        'Two SLH-DSA keys of the set under the signed pqc_hbs_kid: exactly one must match, and the verifier does not try them in turn.',
    },
    {
      id: 'hbs-kid-names-malformed-key',
      input: hbsInput(tHbs.token, {
        ...tHbsDelivered,
        jwks: jwksHbsMalformedKey,
      }),
      expected: { valid: false, reason: 'hbs-key' },
      notes:
        'The one SLH-DSA key under the signed pqc_hbs_kid has a pub of 31 bytes, not 32: a key the set cannot hold is a key fault, not a signature fault.',
    },
    {
      id: 'hbs-signature-bit-flipped',
      input: hbsInput(tHbs.token, {
        ...tHbsDelivered,
        pqc_hbs_signature: flippedHbs.toString('base64url'),
      }),
      expected: { valid: false, reason: 'hbs-signature' },
      notes: 'One bit of the SLH-DSA signature flipped (byte 100).',
    },
    {
      id: 'hbs-signature-of-another-token',
      input: hbsInput(tHbs.token, {
        ...tHbsDelivered,
        pqc_hbs_signature: hbsSignatureOf(tHbsOther),
      }),
      expected: { valid: false, reason: 'hbs-signature' },
      notes:
        'Mixing: a valid SLH-DSA signature by the same key over another token of the same issuer.',
    },
    {
      id: 'hbs-signature-by-another-key',
      input: hbsInput(hbsByKey2.token, {
        pqc_signature: hbsByKey2.pqcSignature,
        pqc_hbs_signature: hbsByKey2.pqcHbsSignature,
        jwks: jwksHbsTwoKeys,
      }),
      expected: { valid: false, reason: 'hbs-signature' },
      notes:
        'Key substitution: the SLH-DSA signature is by the second key of the set; the verifier uses only the key the signed pqc_hbs_kid names.',
    },
  ];
}

const DESCRIPTION = [
  'The parallel hybrid JWS of draft-ayan-jose-parallel-hybrid-jws-00, under the QAuth identifiers urn:qauth:jws:parallel-hybrid:v1-rc.0 and, with the hash-based second signature of ADR-022 (the 2026-12-05 amendment, #1247), urn:qauth:jws:parallel-hybrid:v1-rc.1 (ADR-005, ADR-018 section 5).',
  'input.token is a compact JWS signed with Ed25519 (alg EdDSA) or with ECDSA over P-384 and SHA-384 (alg ES384, RFC 7518 section 3.4). input.pqc_signature, when present, is the detached ML-DSA signature, base64url; input.pqc_alg, when present, is the algorithm the transport (an introspection response) reports with it. input.pqc_hbs_signature, when present, is the detached SLH-DSA signature, base64url; input.pqc_hbs_alg, when present, is the algorithm the transport reports with that one.',
  'input.jwks is the issuer key set: an OKP Ed25519 key, an EC P-384 key, or both, AKP ML-DSA-65 and ML-DSA-87 keys (RFC 9964), and AKP SLH-DSA-SHA2-128f keys, whose pub is the 32-byte FIPS 205 public key PK.seed || PK.root. input.now is the time in seconds. input.require_pqc and input.require_pqc_hbs are the verifier policy; an absent require_pqc_hbs is false.',
  'A reader runs these checks in this order and stops at the first that fails, with the reason in brackets.',
  '(1) The token is an ordinary JWS and JWT: alg is EdDSA or ES384, the key of the set whose kid is the header kid fits alg (kty OKP and crv Ed25519 for EdDSA, kty EC and crv P-384 for ES384), the signature verifies with it, and now is before exp [classical].',
  '(2) If the protected header has none of pqc_ver, pqc_alg, pqc_kid, pqc_hbs_alg and pqc_hbs_kid, the token is valid unless require_pqc or require_pqc_hbs is true [pqc-required]; input.pqc_signature and input.pqc_hbs_signature are then ignored. Otherwise the remaining checks all apply.',
  '(3) pqc_ver is the string urn:qauth:jws:parallel-hybrid:v1-rc.0 or the string urn:qauth:jws:parallel-hybrid:v1-rc.1, and a v1-rc.0 header has neither pqc_hbs_alg nor pqc_hbs_kid [version].',
  '(4) pqc_alg is the string ML-DSA-65 or the string ML-DSA-87 [algorithm].',
  '(5) input.pqc_signature is present and not empty [signature-missing].',
  '(6) input.pqc_alg, when present, equals the header pqc_alg [transport-alg].',
  '(7) Exactly one key is found: when the header has pqc_kid, a string, the key of the set with that kid, kty AKP and alg equal to pqc_alg; when it has none, the only key of the set with kty AKP and that alg [key].',
  '(8) The detached ML-DSA signature verifies with that key under the parameter set pqc_alg names (FIPS 204, pure, empty context) over the JWS signing input: the ASCII bytes of the token up to its last full stop [pqc-signature].',
  '(9) If the header has neither pqc_hbs_alg nor pqc_hbs_kid, the token is valid unless require_pqc_hbs is true [hbs-required]; input.pqc_hbs_signature is then ignored. Otherwise the remaining checks all apply.',
  '(10) pqc_hbs_alg is the string SLH-DSA-SHA2-128f and pqc_hbs_kid is a string [hbs-algorithm].',
  '(11) input.pqc_hbs_signature is present and not empty [hbs-signature-missing].',
  '(12) It is unpadded base64url (RFC 7515 §2: the URL-safe alphabet only, no padding, no whitespace, no dangling final character) and decodes to exactly 17088 bytes [hbs-signature].',
  '(13) input.pqc_hbs_alg, when present, equals the header pqc_hbs_alg [hbs-transport-alg].',
  '(14) Exactly one key of the set has the kid pqc_hbs_kid, kty AKP and alg equal to pqc_hbs_alg, and its pub is the 32-byte public key in unpadded base64url [hbs-key].',
  '(15) The detached SLH-DSA signature verifies with that key (FIPS 205 slh_verify: pure SLH-DSA, empty context, never HashSLH-DSA) over the same JWS signing input [hbs-signature].',
  'expected is {"valid":true} when every check passes, otherwise {"valid":false,"reason":"<reason>"}.',
].join(' ');

const SOURCE = [
  'Generated by libs/core/crypto (signHybrid, sign, its ML-DSA-65 and ML-DSA-87 backends over @noble/post-quantum and, for the v1-rc.1 cases, its SLH-DSA-SHA2-128f backend over node:crypto) from throwaway keys whose seeds are SHA-256 of fixed labels (the P-384 private scalar and the SLH-DSA key seeds SHA-384 of one), with libs/core/crypto/src/scripts/export-parallel-hybrid-vectors.ts.',
  "Cross-checked, every case: with node:crypto over OpenSSL 3.5 (libs/shared/test-vectors) and through libs/core/crypto's verifyHybrid (libs/server/jwt), which CI runs on every change to this file, and with the Go standard library, crypto/mldsa, crypto/ed25519 and crypto/ecdsa, and the CIRCL module's sign/slhdsa for the SLH-DSA signature (tools/pqc-interop, the independent verifier of #1201), which the pqc interop workflow runs on every change to this file, its generator or the verifier.",
  'Every case runs through verifyHybrid a second time with the SLH-DSA signature checked by @noble/post-quantum (libs/core/crypto), an implementation that shares no code with OpenSSL or CIRCL, which CI runs on every change to this file.',
  'The native backend (libs/core/crypto-native), which the crypto-native workflow runs on every change to this file or its generator, building its addon, checks every case whose result rests on the ML-DSA signature, the valid cases that carry one and the pqc-signature failures, and signs the signing input of each valid one again for the noble backend to verify. It has no SLH-DSA.',
].join(' ');

async function main(): Promise<void> {
  writeVectorFile(
    ID,
    { description: DESCRIPTION, source: SOURCE },
    await cases(),
    {
      schema: FORMAT,
    }
  );
}

main().catch((error: unknown) => {
  console.error(error);
  process.exitCode = 1;
});
