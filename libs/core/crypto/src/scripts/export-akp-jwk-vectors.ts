/**
 * Write `test-vectors/pqc/akp-jwk.json` (#1200): ML-DSA public keys as RFC 9964
 * AKP JWKs, valid and invalid, with the RFC 7638 thumbprint RFC 9964 §6
 * defines for a valid one. The ML-DSA-65 and ML-DSA-87 keys are derived by this
 * library's backends, the ML-DSA-44 ones by `@noble/post-quantum`, which this
 * library has no backend of; every seed is SHA-256 of a fixed label that says it
 * is a throwaway test key, except the three `rfc9964-example-*` keys, which are
 * the all-zero-seed examples of RFC 9964 Appendix A. The script refuses to write
 * them unless their thumbprints are the `kid`s the RFC printed.
 *
 * Nothing is signed, so a run writes the same bytes again. Run through
 * `pnpm exec nx run core-crypto:vectors-export`. Nothing imports this script.
 */
import { createHash, createPublicKey, type webcrypto } from 'node:crypto';

import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';

import type { MlDsaAlgorithm } from '../lib/algorithms';
import { getSignatureBackend } from '../lib/backend-registry';
import { deriveMlDsaPublicKey } from '../lib/backends/ml-dsa';
import {
  nonCanonicalBase64url,
  throwawaySeed,
  type VectorCase,
  writeVectorFile,
} from './vector-file';

const ID = 'pqc/akp-jwk';

type AkpAlgorithm = 'ML-DSA-44' | MlDsaAlgorithm;

/** The `kid` of each RFC 9964 Appendix A example: the key's thumbprint, as the RFC computed it. */
const RFC9964_EXAMPLE_KIDS: Readonly<Record<AkpAlgorithm, string>> = {
  'ML-DSA-44': 'T4xl70S7MT6Zeq6r9V9fPJGVn76wfnXJ21-gyo0Gu6o',
  'ML-DSA-65': 'Suiu29qbfuaBaR4Ats-c6XQBePB_OpAxAwcTR_0KXVM',
  'ML-DSA-87': 'tRn1JNIkgMsABVQBlXeDHxAIcclh-2IX0UdDEzPt5XU',
};

/** The raw public key of `alg` from a 32-byte seed (FIPS 204 ML-DSA.KeyGen_internal). */
function publicKeyOf(alg: AkpAlgorithm, seed: Uint8Array): Buffer {
  if (alg === 'ML-DSA-44') return Buffer.from(ml_dsa44.keygen(seed).publicKey);
  const backend = getSignatureBackend(alg, [alg]);
  const privateKey = backend.importKey(Buffer.from(seed).toString('base64url'), 'private');
  return Buffer.from(deriveMlDsaPublicKey(privateKey).material());
}

/** RFC 7638 over the members RFC 9964 §6 requires, in their lexicographic order. */
const thumbprintOf = (alg: string, pub: string): string =>
  createHash('sha256')
    .update(JSON.stringify({ alg, kty: 'AKP', pub }))
    .digest('base64url');

type Reason = 'key-type' | 'algorithm' | 'private-key' | 'public-key';
type Expected = { valid: true; thumbprint: string } | { valid: false; reason: Reason };

function cases(): VectorCase<{ jwk: Record<string, unknown> }, Expected>[] {
  const throwaway = (alg: AkpAlgorithm) => {
    const seed = throwawaySeed(`akp-jwk ${alg.toLowerCase()} key 1`);
    const pub = publicKeyOf(alg, seed).toString('base64url');
    return {
      seed,
      pub,
      jwk: {
        kty: 'AKP',
        alg,
        pub,
        kid: `throwaway-test-akp-jwk-${alg.toLowerCase()}-1`,
        use: 'sig',
      },
    };
  };
  const k44 = throwaway('ML-DSA-44');
  const k65 = throwaway('ML-DSA-65');
  const k87 = throwaway('ML-DSA-87');
  const rfcExample = (alg: AkpAlgorithm) => {
    const pub = publicKeyOf(alg, new Uint8Array(32)).toString('base64url');
    const kid = RFC9964_EXAMPLE_KIDS[alg];
    if (thumbprintOf(alg, pub) !== kid) {
      throw new Error(`${alg}: the all-zero-seed key's thumbprint is not RFC 9964's kid ${kid}`);
    }
    // Its seed is public, so the key is a throwaway one; the RFC's kid is the expected thumbprint.
    return { kid: `throwaway-test-rfc9964-example-${alg.toLowerCase()}`, kty: 'AKP', alg, pub };
  };
  const valid = (
    id: string,
    jwk: Record<string, unknown> & { alg: string; pub: string },
    notes: string
  ) => ({
    id,
    input: { jwk },
    expected: { valid: true as const, thumbprint: thumbprintOf(jwk.alg, jwk.pub) },
    notes,
  });
  const invalid = (id: string, jwk: Record<string, unknown>, reason: Reason, notes: string) => ({
    id,
    input: { jwk },
    expected: { valid: false as const, reason },
    notes,
  });
  const raw65 = Buffer.from(k65.pub, 'base64url');
  const spki65 = createPublicKey({
    key: { kty: 'AKP', alg: 'ML-DSA-65', pub: k65.pub } as webcrypto.JsonWebKey,
    format: 'jwk',
  }).export({ format: 'der', type: 'spki' });
  const { pub: _pub, ...withoutPub } = k65.jwk;

  return [
    valid('ml-dsa-44', k44.jwk, 'An ML-DSA-44 public key: 1312 bytes.'),
    valid('ml-dsa-65', k65.jwk, 'An ML-DSA-65 public key, the shape QAuth publishes: 1952 bytes.'),
    valid('ml-dsa-87', k87.jwk, 'An ML-DSA-87 public key: 2592 bytes.'),
    valid(
      'rfc9964-example-ml-dsa-44',
      rfcExample('ML-DSA-44'),
      'RFC 9964 Appendix A, Figure 3: the key of the all-zero seed, whose private half the RFC publishes. The expected thumbprint is the kid the RFC printed, T4xl70S7MT6Zeq6r9V9fPJGVn76wfnXJ21-gyo0Gu6o.'
    ),
    valid(
      'rfc9964-example-ml-dsa-65',
      rfcExample('ML-DSA-65'),
      'RFC 9964 Appendix A, Figure 4: the key of the all-zero seed, whose private half the RFC publishes. The expected thumbprint is the kid the RFC printed, Suiu29qbfuaBaR4Ats-c6XQBePB_OpAxAwcTR_0KXVM.'
    ),
    valid(
      'rfc9964-example-ml-dsa-87',
      rfcExample('ML-DSA-87'),
      'RFC 9964 Appendix A, Figure 5: the key of the all-zero seed, whose private half the RFC publishes. The expected thumbprint is the kid the RFC printed, tRn1JNIkgMsABVQBlXeDHxAIcclh-2IX0UdDEzPt5XU.'
    ),
    invalid(
      'priv-present',
      { ...k65.jwk, priv: k65.seed.toString('base64url') },
      'private-key',
      'A public key that carries its private seed (RFC 9964 §3: priv MUST NOT be present in a public key). The seed is the throwaway one the file derives the ml-dsa-65 key from.'
    ),
    invalid(
      'pub-one-byte-short',
      { ...k65.jwk, pub: raw65.subarray(0, raw65.length - 1).toString('base64url') },
      'public-key',
      'The ML-DSA-65 key without its last byte: 1951 bytes.'
    ),
    invalid(
      'pub-one-byte-long',
      { ...k65.jwk, pub: Buffer.concat([raw65, Buffer.alloc(1)]).toString('base64url') },
      'public-key',
      'The ML-DSA-65 key with a zero byte appended: 1953 bytes.'
    ),
    invalid(
      'pub-of-another-parameter-set',
      { ...k44.jwk, alg: 'ML-DSA-65' },
      'public-key',
      'An ML-DSA-44 key (1312 bytes) under alg ML-DSA-65: the length is that of the set alg names.'
    ),
    invalid(
      'pub-spki',
      { ...k65.jwk, pub: spki65.toString('base64url') },
      'public-key',
      'The ML-DSA-65 key as a DER SubjectPublicKeyInfo (1974 bytes), not the raw key RFC 9964 §5 requires.'
    ),
    invalid(
      'pub-padded',
      { ...k65.jwk, pub: raw65.toString('base64').replaceAll('+', '-').replaceAll('/', '_') },
      'public-key',
      'The ML-DSA-65 key in base64url with its = padding, which JOSE leaves out (RFC 7515 §2).'
    ),
    invalid('pub-missing', withoutPub, 'public-key', 'No pub member (RFC 9964 §3: REQUIRED).'),
    invalid(
      'alg-missing',
      { kty: 'AKP', pub: k65.pub, kid: k65.jwk.kid },
      'algorithm',
      'No alg member (RFC 9964 §3: REQUIRED for every AKP key).'
    ),
    invalid(
      'alg-unknown',
      { ...k65.jwk, alg: 'ML-DSA-128' },
      'algorithm',
      'An alg that names no FIPS 204 parameter set.'
    ),
    invalid(
      'alg-composite',
      { ...k65.jwk, alg: 'ML-DSA-65-ES256' },
      'algorithm',
      'The alg of a composite key (draft-ietf-jose-pq-composite-sigs), which is an AKP key too: a reader of ML-DSA keys does not take it for one.'
    ),
    invalid(
      'kty-okp',
      { ...k65.jwk, kty: 'OKP' },
      'key-type',
      'An ML-DSA key under kty OKP, the key type of Ed25519.'
    ),
    invalid(
      'pub-non-canonical-trailing-bits',
      { ...k65.jwk, pub: nonCanonicalBase64url(k65.pub) },
      'public-key',
      'The ML-DSA-65 key with an unused bit of its last base64url character set: a lenient decoder reads the same 1952 bytes, and the key would have a second thumbprint.'
    ),
    invalid(
      'pub-non-canonical-trailing-bits-ml-dsa-44',
      { ...k44.jwk, pub: nonCanonicalBase64url(k44.pub) },
      'public-key',
      'The ML-DSA-44 key with an unused bit of its last base64url character set: a lenient decoder reads the same 1312 bytes, and the key would have a second thumbprint.'
    ),
  ];
}

const DESCRIPTION = [
  'ML-DSA public keys as JSON Web Keys of the AKP key type (RFC 9964), the form a verifier reads from a JWK Set.',
  'input.jwk is the key. A reader runs these checks in this order and stops at the first that fails, with the reason in brackets.',
  '(1) kty is the string AKP [key-type].',
  '(2) alg is the string ML-DSA-44, ML-DSA-65 or ML-DSA-87 [algorithm].',
  '(3) The key has no priv member [private-key].',
  '(4) pub is a string of canonical unpadded base64url (RFC 7515 section 2: no = padding, only the URL-safe alphabet, and the unused low bits of the last character zero, so that encoding the decoded bytes again gives the same string) that decodes to the raw public key of the parameter set alg names (FIPS 204 section 7.2): 1312 bytes for ML-DSA-44, 1952 for ML-DSA-65, 2592 for ML-DSA-87 [public-key].',
  'Other members, such as kid and use, are not read.',
  'expected is {"valid":true,"thumbprint":"<t>"} when every check passes, where t is the JWK Thumbprint of RFC 7638 with SHA-256 over the members RFC 9964 section 6 requires, {"alg":"<alg>","kty":"AKP","pub":"<pub>"} with no whitespace, base64url without padding; otherwise {"valid":false,"reason":"<reason>"}.',
].join(' ');

const SOURCE = [
  'Generated by libs/core/crypto with libs/core/crypto/src/scripts/export-akp-jwk-vectors.ts: the ML-DSA-65 and ML-DSA-87 keys by its backends, the ML-DSA-44 ones by @noble/post-quantum, from throwaway seeds that are SHA-256 of fixed labels.',
  'The rfc9964-example cases are the all-zero-seed keys of RFC 9964 Appendix A, whose private halves the RFC publishes, under a throwaway-test- kid; the script checks that their thumbprints are the kids the RFC printed.',
  'Cross-checked, every case: with node:crypto over OpenSSL 3.5 (libs/shared/test-vectors), which CI runs on every change to this file, and with the Go standard library, crypto/mldsa (tools/pqc-interop, the independent verifier of #1201), which the pqc interop workflow runs on every change to this file, its generator or the verifier.',
  'The native backend (libs/core/crypto-native), which the crypto-native workflow runs on every change to this file or its generator, building its addon, signs with the seed of every valid ML-DSA-65 and ML-DSA-87 case and verifies under its pub, and its import refuses every pub of the wrong length; it has no ML-DSA-44.',
].join(' ');

writeVectorFile(ID, { description: DESCRIPTION, source: SOURCE }, cases());
