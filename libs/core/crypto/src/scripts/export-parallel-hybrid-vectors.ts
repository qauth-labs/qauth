/**
 * Write `test-vectors/pqc/parallel-hybrid-jws.json`: the parallel hybrid JWS
 * of ADR-005 under its versioned identifier (#740), made by this library —
 * `signHybrid` for the tokens QAuth issues, `sign` and the ML-DSA-65 and
 * ML-DSA-87 backends (#1198) for the ones it never issues — from throwaway
 * keys derived from fixed seeds.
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
import { execFileSync } from 'node:child_process';
import { createHash, createPrivateKey, createPublicKey } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';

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

const ID = 'pqc/parallel-hybrid-jws';
const PATH = `test-vectors/${ID}.json`;
const ENABLED = ['EdDSA', 'ML-DSA-65', 'ML-DSA-87'] as const;
const backendOf = (alg: MlDsaAlgorithm) => getSignatureBackend(alg, ENABLED);

const ISSUER = 'https://as.example.com';
const AUDIENCE = 'https://rs.example.com';
const LIFETIME = 3600;

const ED_KID = 'throwaway-test-parallel-hybrid-ed25519-1';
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
const seedOf = (label: string) =>
  createHash('sha256').update(`qauth test-vectors throwaway ${label}`).digest();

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
  const ml1 = mlDsaKey('parallel-hybrid ml-dsa-65 key 1', ML1_KID);
  const ml2 = mlDsaKey('parallel-hybrid ml-dsa-65 key 2', ML2_KID);
  const ml87 = mlDsaKey('parallel-hybrid ml-dsa-87 key 1', ML87_KID, PQC_ALG_ML_DSA_87);
  const jwks = { keys: [ed.jwk, ml1.jwk] };
  const jwksTwoMlDsa = { keys: [ed.jwk, ml1.jwk, ml2.jwk] };
  // A realm moving from an ML-DSA-65 partner to an ML-DSA-87 one publishes both (#1198).
  const jwksBothSets = { keys: [ed.jwk, ml1.jwk, ml87.jwk] };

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
  const flipped87 = Buffer.from(t87.pqcSignature, 'base64url');
  flipped87[100] = (flipped87[100] ?? 0) ^ 0x01;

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
  ];
}

const DESCRIPTION = [
  'The parallel hybrid JWS of draft-ayan-jose-parallel-hybrid-jws-00, under the QAuth identifier urn:qauth:jws:parallel-hybrid:v1-rc.0 (ADR-005, ADR-018 section 5).',
  'input.token is a compact JWS signed with Ed25519 (alg EdDSA). input.pqc_signature, when present, is the detached signature, base64url; input.pqc_alg, when present, is the algorithm the transport (an introspection response) reports with it.',
  'input.jwks is the issuer key set: an OKP Ed25519 key and AKP ML-DSA-65 and ML-DSA-87 keys (RFC 9964). input.now is the time in seconds. input.require_pqc is the verifier policy.',
  'A reader runs these checks in this order and stops at the first that fails, with the reason in brackets.',
  '(1) The token is an ordinary JWS and JWT: alg is EdDSA, the signature verifies with the OKP key of the set whose kid is the header kid, and now is before exp [classical].',
  '(2) If the protected header has none of pqc_ver, pqc_alg and pqc_kid, the token is valid unless require_pqc is true [pqc-required]; input.pqc_signature is then ignored. Otherwise the remaining checks all apply.',
  '(3) pqc_ver is the string urn:qauth:jws:parallel-hybrid:v1-rc.0 [version].',
  '(4) pqc_alg is the string ML-DSA-65 or the string ML-DSA-87 [algorithm].',
  '(5) input.pqc_signature is present and not empty [signature-missing].',
  '(6) input.pqc_alg, when present, equals the header pqc_alg [transport-alg].',
  '(7) Exactly one key is found: when the header has pqc_kid, a string, the key of the set with that kid, kty AKP and alg equal to pqc_alg; when it has none, the only key of the set with kty AKP and that alg [key].',
  '(8) The detached signature verifies with that key under the parameter set pqc_alg names (FIPS 204, pure, empty context) over the JWS signing input: the ASCII bytes of the token up to its last full stop [pqc-signature].',
  'expected is {"valid":true} when every check passes, otherwise {"valid":false,"reason":"<reason>"}.',
].join(' ');

async function main(): Promise<void> {
  const root = resolve(__dirname, '..', '..', '..', '..', '..');
  const path = join(root, PATH);
  const committed: VectorCase[] = existsSync(path)
    ? (JSON.parse(readFileSync(path, 'utf8')) as { cases: VectorCase[] }).cases
    : [];
  const kept = new Set(committed.map((c) => c.id));
  const added = (await cases()).filter((c) => !kept.has(c.id));
  const file = {
    schema: 'qauth-vectors/1-rc.0',
    id: ID,
    description: DESCRIPTION,
    source:
      'Generated by libs/core/crypto (signHybrid, sign and its ML-DSA-65 and ML-DSA-87 backends over @noble/post-quantum) from throwaway keys whose seeds are SHA-256 of fixed labels, with libs/core/crypto/src/scripts/export-parallel-hybrid-vectors.ts.',
    cases: [...committed, ...added],
  };
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, `${JSON.stringify(file, null, 2)}\n`);
  execFileSync('pnpm', ['exec', 'oxfmt', path], { cwd: root, stdio: 'inherit' });
  console.log(
    `core-crypto: wrote ${PATH} (${file.cases.length} cases, ${added.length} new, ${committed.length} kept)`
  );
}

main().catch((error: unknown) => {
  console.error(error);
  process.exitCode = 1;
});
