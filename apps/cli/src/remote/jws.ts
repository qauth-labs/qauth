import { constants, type KeyObject, sign } from 'node:crypto';

/**
 * COMPACT JWS SIGNING WITH NODE'S OWN CRYPTO (RFC 7515): the CLI signs its
 * DPoP proofs (RFC 9449) and its service account's client assertions
 * (RFC 7523) with `node:crypto`, so it needs no JOSE library.
 */

/**
 * The algorithms the CLI signs with: those the token endpoint verifies a
 * client assertion with (`token_endpoint_auth_signing_alg_values_supported`),
 * all asymmetric.
 */
export const SIGNING_ALGORITHMS = Object.freeze([
  'RS256',
  'RS384',
  'RS512',
  'PS256',
  'PS384',
  'PS512',
  'ES256',
  'ES384',
  'ES512',
  'EdDSA',
] as const);

export type SigningAlgorithm = (typeof SIGNING_ALGORITHMS)[number];

/** A private key and the algorithm it signs with. */
export interface SigningKey {
  readonly key: KeyObject;
  readonly alg: SigningAlgorithm;
}

/** `data` in base64url, unpadded. */
export const base64url = (data: Buffer | string): string =>
  Buffer.from(data).toString('base64url');

/** The digest an algorithm hashes with, from its last three characters. */
function digestOf(alg: Exclude<SigningAlgorithm, 'EdDSA'>): string {
  return `sha${alg.slice(2)}`;
}

/** The signature of `data` with `signer`, in the form JWS carries it. */
function signatureOf(signer: SigningKey, data: Buffer): Buffer {
  const { alg, key } = signer;
  if (alg === 'EdDSA') return sign(null, data, key);
  if (alg.startsWith('ES'))
    return sign(digestOf(alg), data, { key, dsaEncoding: 'ieee-p1363' });
  if (alg.startsWith('PS')) {
    return sign(digestOf(alg), data, {
      key,
      padding: constants.RSA_PKCS1_PSS_PADDING,
      saltLength: constants.RSA_PSS_SALTLEN_DIGEST,
    });
  }
  return sign(digestOf(alg), data, key);
}

/** A compact JWS of `payload` with `header`, signed by `signer`; `alg` is set from it. */
export function signJws(
  header: Readonly<Record<string, unknown>>,
  payload: Readonly<Record<string, unknown>>,
  signer: SigningKey
): string {
  const input = `${base64url(JSON.stringify({ ...header, alg: signer.alg }))}.${base64url(JSON.stringify(payload))}`;
  return `${input}.${base64url(signatureOf(signer, Buffer.from(input, 'ascii')))}`;
}
