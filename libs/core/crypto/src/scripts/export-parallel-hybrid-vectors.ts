/**
 * Write `test-vectors/pqc/parallel-hybrid-jws.json`: the parallel hybrid JWS
 * of ADR-005 under its versioned identifier (#740), made by this library —
 * `signHybrid` for the tokens QAuth issues, `sign` and the ML-DSA-65 and
 * ML-DSA-87 backends (#1198) for the ones it never issues — from throwaway
 * keys derived from fixed seeds. The classical half is Ed25519 or, since
 * #1245, ECDSA P-384 (ES384).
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
import { createECDH, createHash, createPrivateKey, createPublicKey } from 'node:crypto';

import type { MlDsaAlgorithm } from '../lib/algorithms';
import { getSignatureBackend } from '../lib/backend-registry';
import { deriveMlDsaPublicKey } from '../lib/backends/ml-dsa';
import {
  PQC_ALG_ML_DSA_65,
  PQC_ALG_ML_DSA_87,
  PQC_PARALLEL_HYBRID_ID,
} from '../lib/hybrid-constants';
import { extractJwsSigningInput, signHybrid } from '../lib/hybrid-signing';
import { importPrivateSigningKey } from '../lib/key-management';
import type { MlDsaKey } from '../lib/keys';
import { sign } from '../lib/signing';
import { throwawaySeed, writeVectorFile } from './vector-file';

const ID = 'pqc/parallel-hybrid-jws';
const ENABLED = ['EdDSA', 'ML-DSA-65', 'ML-DSA-87'] as const;
const backendOf = (alg: MlDsaAlgorithm) => getSignatureBackend(alg, ENABLED);

const ISSUER = 'https://as.example.com';
const AUDIENCE = 'https://rs.example.com';
const LIFETIME = 3600;

const ED_KID = 'throwaway-test-parallel-hybrid-ed25519-1';
const EC_KID = 'throwaway-test-parallel-hybrid-p384-1';
const ML1_KID = 'throwaway-test-parallel-hybrid-ml-dsa-65-1';
const ML2_KID = 'throwaway-test-parallel-hybrid-ml-dsa-65-2';
const ML87_KID = 'throwaway-test-parallel-hybrid-ml-dsa-87-1';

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
  const keyObject = createPrivateKey({ key: pkcs8, format: 'der', type: 'pkcs8' });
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
    jwk: { kty: 'EC', crv: 'P-384', x, y, kid: EC_KID, use: 'sig', alg: 'ES384' },
  };
}

function mlDsaKey(label: string, kid: string, alg: MlDsaAlgorithm = PQC_ALG_ML_DSA_65) {
  const backend = backendOf(alg);
  const privateKey = backend.importKey(seedOf(label).toString('base64url'), 'private');
  const pub = backend.exportKey(deriveMlDsaPublicKey(privateKey));
  return { privateKey, jwk: { kty: 'AKP', alg, pub, kid, use: 'sig' } };
}

const b64url = (value: unknown) => Buffer.from(JSON.stringify(value)).toString('base64url');
const payloadOf = (token: string): Record<string, unknown> =>
  JSON.parse(Buffer.from(token.split('.')[1] ?? '', 'base64url').toString('utf8'));
const pqcSign = (key: MlDsaKey, token: string) =>
  Buffer.from(backendOf(key.alg).sign(key, extractJwsSigningInput(token))).toString('base64url');

interface CaseInput {
  token: string;
  pqc_signature?: string;
  pqc_alg?: string;
  jwks: { keys: Record<string, unknown>[] };
  now: number;
  require_pqc: boolean;
}

type Reason =
  | 'classical'
  | 'pqc-required'
  | 'version'
  | 'algorithm'
  | 'signature-missing'
  | 'transport-alg'
  | 'key'
  | 'pqc-signature';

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
  const ml87 = mlDsaKey('parallel-hybrid ml-dsa-87 key 1', ML87_KID, PQC_ALG_ML_DSA_87);
  const jwks = { keys: [ed.jwk, ml1.jwk] };
  const jwksTwoMlDsa = { keys: [ed.jwk, ml1.jwk, ml2.jwk] };
  // A realm moving from an ML-DSA-65 partner to an ML-DSA-87 one publishes both (#1198).
  const jwksBothSets = { keys: [ed.jwk, ml1.jwk, ml87.jwk] };
  // A realm that signs with P-384 (#1245), and one that publishes both classical keys.
  const jwksP384 = { keys: [ec.jwk, ml1.jwk, ml87.jwk] };
  const jwksBothClassical = { keys: [ed.jwk, ec.jwk, ml1.jwk] };

  const claims = (n: number) => ({
    sub: 'throwaway-test-subject',
    client_id: 'throwaway-test-client',
    jti: `throwaway-test-token-${n}`,
  });
  const signOptions = { issuer: ISSUER, audience: AUDIENCE, expiresIn: LIFETIME, typ: 'at+jwt' };
  const hybrid = (n: number) =>
    signHybrid(
      claims(n),
      { ed: ed.privateKey, mlDsa: ml1.privateKey, edKid: ED_KID, mlDsaKid: ML1_KID },
      { ...signOptions, enabledSignatureAlgorithms: ENABLED }
    );
  const hybrid87 = (n: number) =>
    signHybrid(
      claims(n),
      { ed: ed.privateKey, mlDsa: ml87.privateKey, edKid: ED_KID, mlDsaKid: ML87_KID },
      { ...signOptions, enabledSignatureAlgorithms: ENABLED }
    );
  const hybridEs384 = (n: number, mlDsa: { privateKey: MlDsaKey }, mlDsaKid: string) =>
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

  const t1 = await hybrid(1);
  const t2 = await hybrid(2);
  const classical = await sign(claims(3), ed.privateKey, 'EdDSA', {
    ...signOptions,
    header: { kid: ED_KID },
  });
  const noKid = await withHeader(4, {
    pqc_ver: PQC_PARALLEL_HYBRID_ID,
    pqc_alg: PQC_ALG_ML_DSA_65,
  });
  const unknownKid = await withHeader(5, {
    pqc_ver: PQC_PARALLEL_HYBRID_ID,
    pqc_alg: PQC_ALG_ML_DSA_65,
    pqc_kid: 'throwaway-test-parallel-hybrid-unknown',
  });
  const classicalKid = await withHeader(6, {
    pqc_ver: PQC_PARALLEL_HYBRID_ID,
    pqc_alg: PQC_ALG_ML_DSA_65,
    pqc_kid: ED_KID,
  });
  const noVersion = await withHeader(7, { pqc_alg: PQC_ALG_ML_DSA_65, pqc_kid: ML1_KID });
  const otherVersion = await withHeader(8, {
    pqc_ver: UNASSIGNED_VERSION,
    pqc_alg: PQC_ALG_ML_DSA_65,
    pqc_kid: ML1_KID,
  });
  const noAlg = await withHeader(9, { pqc_ver: PQC_PARALLEL_HYBRID_ID, pqc_kid: ML1_KID });
  const otherAlg = await withHeader(10, {
    pqc_ver: PQC_PARALLEL_HYBRID_ID,
    pqc_alg: 'ML-DSA-87',
    pqc_kid: ML1_KID,
  });

  const t87 = await hybrid87(11);
  const noKid87 = await withHeader(
    12,
    { pqc_ver: PQC_PARALLEL_HYBRID_ID, pqc_alg: PQC_ALG_ML_DSA_87 },
    ml87.privateKey
  );
  // The acceptance case of #1198: the signed pqc_alg names ML-DSA-65, the key
  // its pqc_kid names is ML-DSA-87, which made the signature.
  const alg65Key87 = await withHeader(
    13,
    { pqc_ver: PQC_PARALLEL_HYBRID_ID, pqc_alg: PQC_ALG_ML_DSA_65, pqc_kid: ML87_KID },
    ml87.privateKey
  );
  const otherAlg44 = await withHeader(14, {
    pqc_ver: PQC_PARALLEL_HYBRID_ID,
    pqc_alg: 'ML-DSA-44',
    pqc_kid: ML1_KID,
  });
  // Signed by key 1, its signed pqc_kid naming key 2 of the same set (#1200).
  const otherMlDsaKid = await withHeader(20, {
    pqc_ver: PQC_PARALLEL_HYBRID_ID,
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
      pqc_ver: PQC_PARALLEL_HYBRID_ID,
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

  const [h1, , s1] = t1.token.split('.');
  const tamperedPayload = `${h1}.${b64url({ ...payloadOf(t1.token), sub: 'throwaway-test-other-subject' })}.${s1}`;
  const flipped = Buffer.from(t1.pqcSignature, 'base64url');
  flipped[100] = (flipped[100] ?? 0) ^ 0x01;

  return [
    {
      id: 'hybrid',
      input: input(t1.token, { pqc_signature: t1.pqcSignature, pqc_alg: t1.pqcAlg }),
      expected: { valid: true },
      notes: 'A token as QAuth issues it, with its detached signature and the transport pqc_alg.',
    },
    {
      id: 'hybrid-pqc-required',
      input: input(t1.token, {
        pqc_signature: t1.pqcSignature,
        pqc_alg: t1.pqcAlg,
        require_pqc: true,
      }),
      expected: { valid: true },
      notes: 'The same token at a verifier whose policy requires the post-quantum signature.',
    },
    {
      id: 'hybrid-without-transport-alg',
      input: input(t1.token, { pqc_signature: t1.pqcSignature }),
      expected: { valid: true },
      notes: 'The transport pqc_alg is optional: the signed header names the algorithm.',
    },
    {
      id: 'classical',
      input: input(classical),
      expected: { valid: true },
      notes: 'A token with no PQC member: an ordinary JWS, valid where the policy allows it.',
    },
    {
      id: 'classical-pqc-required',
      input: input(classical, { require_pqc: true }),
      expected: { valid: false, reason: 'pqc-required' },
      notes: 'A token with no PQC member at a verifier whose policy requires one.',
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
      notes: 'An unvouched signature cannot satisfy a policy that requires one.',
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
      input: input(t1.token, { pqc_signature: t2.pqcSignature, pqc_alg: t2.pqcAlg }),
      expected: { valid: false, reason: 'pqc-signature' },
      notes:
        'Mixing: a valid signature by the same key over another token of the same issuer does not verify over this one.',
    },
    {
      id: 'signature-bit-flipped',
      input: input(t1.token, { pqc_signature: flipped.toString('base64url'), pqc_alg: t1.pqcAlg }),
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
      input: input(tamperedPayload, { pqc_signature: t1.pqcSignature, pqc_alg: t1.pqcAlg }),
      expected: { valid: false, reason: 'classical' },
      notes: 'The payload changed after signing: the classical signature fails first.',
    },
    {
      id: 'expired',
      input: input(t1.token, {
        pqc_signature: t1.pqcSignature,
        pqc_alg: t1.pqcAlg,
        now: Number(payloadOf(t1.token)['exp']),
      }),
      expected: { valid: false, reason: 'classical' },
      notes: 'now is the token exp: the classical JWT checks fail before any post-quantum one.',
    },
    {
      id: 'no-pqc-kid-one-key',
      input: input(noKid.token, { pqc_signature: noKid.pqcSignature, pqc_alg: PQC_ALG_ML_DSA_65 }),
      expected: { valid: true },
      notes: 'No pqc_kid: the key set holds exactly one ML-DSA-65 key, and it is used.',
    },
    {
      id: 'no-pqc-kid-two-keys',
      input: input(noKid.token, {
        pqc_signature: noKid.pqcSignature,
        pqc_alg: PQC_ALG_ML_DSA_65,
        jwks: jwksTwoMlDsa,
      }),
      expected: { valid: false, reason: 'key' },
      notes: 'No pqc_kid and two ML-DSA-65 keys: the verifier does not try them in turn.',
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
      notes: 'The signed pqc_kid names the Ed25519 key: the key must be an AKP key for pqc_alg.',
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
        'A version the verifier does not know is refused, not read as classical: the issuer asserted rules the verifier cannot check. The version is one no verifier implements. Replaces unknown-pqc-ver, whose v1-rc.1 ADR-022 assigns to the carrier with the hash-based signature (#1247).',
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
        'A signed pqc_alg the verifier does not support: ML-DSA-44, a FIPS 204 parameter set this profile does not name. Replaces unsupported-pqc-alg, whose ML-DSA-87 the profile names since #1198.',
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
      notes: 'The transport reports ML-DSA-65 for a token whose signed pqc_alg is ML-DSA-87.',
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
      input: input(t1.token, { pqc_signature: t1.pqcSignature, pqc_alg: 'ML-DSA-44' }),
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
      notes: 'The same ES384 token at a verifier whose policy requires the post-quantum signature.',
    },
    {
      id: 'hybrid-es384-ml-dsa-87',
      input: input(tEc87.token, {
        pqc_signature: tEc87.pqcSignature,
        pqc_alg: tEc87.pqcAlg,
        jwks: jwksP384,
      }),
      expected: { valid: true },
      notes: 'An ES384 token with an ML-DSA-87 partner, the pair of the ecdsa-p384+ml-dsa-87 mode.',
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
      notes: 'An ES384 token with no PQC member at a verifier whose policy requires one.',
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
      notes: 'One bit of the detached signature of an ES384 token flipped (byte 100).',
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
  ];
}

const DESCRIPTION = [
  'The parallel hybrid JWS of draft-ayan-jose-parallel-hybrid-jws-00, under the QAuth identifier urn:qauth:jws:parallel-hybrid:v1-rc.0 (ADR-005, ADR-018 section 5).',
  'input.token is a compact JWS signed with Ed25519 (alg EdDSA) or with ECDSA over P-384 and SHA-384 (alg ES384, RFC 7518 section 3.4). input.pqc_signature, when present, is the detached signature, base64url; input.pqc_alg, when present, is the algorithm the transport (an introspection response) reports with it.',
  'input.jwks is the issuer key set: an OKP Ed25519 key, an EC P-384 key, or both, and AKP ML-DSA-65 and ML-DSA-87 keys (RFC 9964). input.now is the time in seconds. input.require_pqc is the verifier policy.',
  'A reader runs these checks in this order and stops at the first that fails, with the reason in brackets.',
  '(1) The token is an ordinary JWS and JWT: alg is EdDSA or ES384, the key of the set whose kid is the header kid fits alg (kty OKP and crv Ed25519 for EdDSA, kty EC and crv P-384 for ES384), the signature verifies with it, and now is before exp [classical].',
  '(2) If the protected header has none of pqc_ver, pqc_alg and pqc_kid, the token is valid unless require_pqc is true [pqc-required]; input.pqc_signature is then ignored. Otherwise the remaining checks all apply.',
  '(3) pqc_ver is the string urn:qauth:jws:parallel-hybrid:v1-rc.0 [version].',
  '(4) pqc_alg is the string ML-DSA-65 or the string ML-DSA-87 [algorithm].',
  '(5) input.pqc_signature is present and not empty [signature-missing].',
  '(6) input.pqc_alg, when present, equals the header pqc_alg [transport-alg].',
  '(7) Exactly one key is found: when the header has pqc_kid, a string, the key of the set with that kid, kty AKP and alg equal to pqc_alg; when it has none, the only key of the set with kty AKP and that alg [key].',
  '(8) The detached signature verifies with that key under the parameter set pqc_alg names (FIPS 204, pure, empty context) over the JWS signing input: the ASCII bytes of the token up to its last full stop [pqc-signature].',
  'expected is {"valid":true} when every check passes, otherwise {"valid":false,"reason":"<reason>"}.',
].join(' ');

const SOURCE = [
  'Generated by libs/core/crypto (signHybrid, sign and its ML-DSA-65 and ML-DSA-87 backends over @noble/post-quantum) from throwaway keys whose seeds are SHA-256 of fixed labels (the P-384 private scalar SHA-384 of one), with libs/core/crypto/src/scripts/export-parallel-hybrid-vectors.ts.',
  "Cross-checked, every case: with node:crypto over OpenSSL 3.5 (libs/shared/test-vectors) and through libs/core/crypto's verifyHybrid (libs/server/jwt), which CI runs on every change to this file, and with the Go standard library, crypto/mldsa, crypto/ed25519 and crypto/ecdsa (tools/pqc-interop, the independent verifier of #1201), which the pqc interop workflow runs on every change to this file, its generator or the verifier.",
  'The native backend (libs/core/crypto-native), which the crypto-native workflow runs on every change to this file or its generator, building its addon, checks every case whose result rests on the ML-DSA signature, the valid cases that carry one and the pqc-signature failures, and signs the signing input of each valid one again for the noble backend to verify.',
].join(' ');

async function main(): Promise<void> {
  writeVectorFile(ID, { description: DESCRIPTION, source: SOURCE }, await cases());
}

main().catch((error: unknown) => {
  console.error(error);
  process.exitCode = 1;
});
