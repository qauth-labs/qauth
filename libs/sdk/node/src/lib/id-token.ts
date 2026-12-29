import {
  base64url,
  compactVerify,
  type CompactVerifyResult,
  errors,
  type JWTPayload,
  type JWTVerifyGetKey,
} from 'jose';

import { type IdTokenFailure, LoginError } from './errors.js';

/**
 * ID token validation (openid-connect-core-1_0@live §3.1.3.7), the checks of
 * `test-vectors/client/id-token.json` (#598). The header and the signature
 * are checked first, then the claims.
 */

/** The claims of a verified ID token. */
export interface IdTokenClaims extends JWTPayload {
  readonly iss: string;
  readonly sub: string;
  readonly aud: string | string[];
  readonly exp: number;
  readonly iat: number;
  readonly nonce?: string;
  readonly auth_time?: number;
  /** The session at the authorization server, for logout (OpenID Connect Front- and Back-Channel Logout). */
  readonly sid?: string;
  readonly azp?: string;
}

/**
 * The algorithms an ID token may be signed with, where the runtime verifies
 * them. Never `none`, never an HMAC algorithm: this client verifies with the
 * issuer's published keys alone.
 */
export const ID_TOKEN_ALGORITHMS: readonly string[] = [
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
  'Ed25519',
  'ML-DSA-44',
  'ML-DSA-65',
  'ML-DSA-87',
];

/** The default when the metadata lists no ID token algorithms (openid-connect-core-1_0@live §3.1.3.7 step 7). */
export const DEFAULT_ID_TOKEN_ALGORITHMS: readonly string[] = ['RS256'];

/** The longest clock tolerance accepted, in seconds. */
export const MAX_CLOCK_TOLERANCE_SECONDS = 300;

/** What an ID token is checked against. */
export interface IdTokenExpectations {
  readonly issuer: string;
  readonly clientId: string;
  /** The nonce sent with the authentication request. */
  readonly nonce: string;
  /** The `max_age` sent with it, if any. */
  readonly maxAge?: number;
  /** The algorithms accepted. */
  readonly algorithms: readonly string[];
  /** The issuer's keys. */
  readonly keys: JWTVerifyGetKey;
  /** The current time, in Unix seconds. */
  readonly now: number;
  /** The clock tolerance, in seconds. */
  readonly clockTolerance: number;
}

export const JWS_PART = /^[A-Za-z0-9_-]+$/;

/** A JSON object decoded from UTF-8 `bytes`, or `undefined`. */
export function parseObject(
  bytes: Uint8Array
): Record<string, unknown> | undefined {
  try {
    const value: unknown = JSON.parse(
      new TextDecoder('utf-8', { fatal: true }).decode(bytes)
    );
    return typeof value === 'object' && value !== null && !Array.isArray(value)
      ? (value as Record<string, unknown>)
      : undefined;
  } catch {
    return undefined;
  }
}

/** A JSON object decoded from a base64url segment, or `undefined`. */
export function decodeObject(
  segment: string
): Record<string, unknown> | undefined {
  if (!JWS_PART.test(segment)) return undefined;
  try {
    return parseObject(base64url.decode(segment));
  } catch {
    return undefined;
  }
}

const fail = (reason: IdTokenFailure) =>
  new LoginError('id_token_invalid', { reason });

/** Whether `alg` is one an ID token can never be accepted in. */
export function isForbiddenAlgorithm(alg: string): boolean {
  return alg === 'none' || /^HS\d+$/i.test(alg);
}

/**
 * Verify the signature, trying each candidate key when the JWKS offers
 * several. Shared with the logout token (#676), signed by the same keys.
 */
export async function verifySignature(
  token: string,
  expected: Pick<IdTokenExpectations, 'algorithms' | 'keys'>
): Promise<CompactVerifyResult> {
  const options = { algorithms: [...expected.algorithms] };
  try {
    return await compactVerify(token, expected.keys, options);
  } catch (error) {
    if (!(error instanceof errors.JWKSMultipleMatchingKeys)) throw error;
    for await (const key of error) {
      try {
        return await compactVerify(token, key, options);
      } catch {
        // the next candidate
      }
    }
    throw new errors.JWSSignatureVerificationFailed();
  }
}

/** The claims of `token`, once it passes every check; otherwise an `id_token_invalid` error. */
export async function validateIdToken(
  token: string,
  expected: IdTokenExpectations
): Promise<IdTokenClaims> {
  const parts = token.split('.');
  if (parts.length !== 3 || !JWS_PART.test(parts[2] ?? '') || parts[2] === '') {
    // An empty signature part is the unsecured JWS of `alg: none`.
    const header =
      parts.length === 3 ? decodeObject(parts[0] ?? '') : undefined;
    throw fail(header !== undefined && parts[2] === '' ? 'alg' : 'malformed');
  }
  const header = decodeObject(parts[0] ?? '');
  if (header === undefined || decodeObject(parts[1] ?? '') === undefined)
    throw fail('malformed');

  const alg = header['alg'];
  if (
    typeof alg !== 'string' ||
    isForbiddenAlgorithm(alg) ||
    !expected.algorithms.includes(alg)
  ) {
    throw fail('alg');
  }
  const typ = header['typ'];
  if (typ !== undefined) {
    const type =
      typeof typ === 'string'
        ? typ.toLowerCase().replace(/^application\//, '')
        : '';
    if (type !== 'jwt') throw fail('typ');
  }

  let verified: CompactVerifyResult;
  try {
    verified = await verifySignature(token, expected);
  } catch (error) {
    if (
      error instanceof errors.JWSSignatureVerificationFailed ||
      error instanceof errors.JWKSNoMatchingKey
    ) {
      throw fail('signature');
    }
    if (
      error instanceof errors.JOSEAlgNotAllowed ||
      error instanceof errors.JOSENotSupported
    ) {
      throw fail('alg');
    }
    if (error instanceof errors.JWSInvalid) throw fail('malformed');
    // The keys could not be read: no verdict on the token.
    throw new LoginError('jwks_unavailable');
  }

  const claims = parseObject(verified.payload);
  if (claims === undefined) throw fail('malformed');
  checkClaims(claims, expected);
  return claims as IdTokenClaims;
}

const isNumber = (value: unknown): value is number =>
  typeof value === 'number' && Number.isFinite(value);

/** The claim checks, in the order the vector file states. */
function checkClaims(
  claims: Record<string, unknown>,
  expected: IdTokenExpectations
): void {
  const { now, clockTolerance: tolerance } = expected;
  if (claims['iss'] !== expected.issuer) throw fail('iss');
  if (typeof claims['sub'] !== 'string' || claims['sub'] === '')
    throw fail('sub');

  const aud = claims['aud'];
  const audiences = typeof aud === 'string' ? [aud] : aud;
  // openid-connect-core-1_0@live §3.1.3.7 step 3: the client, and no
  // audience it does not trust; this client trusts none but itself.
  if (
    !Array.isArray(audiences) ||
    audiences.length === 0 ||
    !audiences.every((entry) => entry === expected.clientId)
  ) {
    throw fail('aud');
  }
  if (claims['azp'] !== undefined && claims['azp'] !== expected.clientId)
    throw fail('azp');

  const exp = claims['exp'];
  if (!isNumber(exp) || exp <= now - tolerance) throw fail('exp');
  const nbf = claims['nbf'];
  if (nbf !== undefined && (!isNumber(nbf) || nbf > now + tolerance))
    throw fail('nbf');
  if (!isNumber(claims['iat'])) throw fail('iat');

  if (expected.nonce === '' || claims['nonce'] !== expected.nonce)
    throw fail('nonce');

  if (expected.maxAge !== undefined) {
    const authTime = claims['auth_time'];
    // openid-connect-core-1_0@live §3.1.2.1: with max_age, auth_time is
    // required; §3.1.3.7 step 13: the sign-in must be recent enough.
    if (!isNumber(authTime) || now - authTime > expected.maxAge + tolerance) {
      throw fail('auth_time');
    }
  }
}
