import {
  type CompactVerifyResult,
  errors,
  type JWTPayload,
  type JWTVerifyGetKey,
} from 'jose';

import { LogoutTokenError, type LogoutTokenFailure } from './errors.js';
import {
  decodeObject,
  isForbiddenAlgorithm,
  JWS_PART,
  parseObject,
  verifySignature,
} from './id-token.js';

/**
 * Back-channel logout token validation (openid-connect-backchannel-1_0@live
 * §2.6), the checks of `test-vectors/client/logout-token.json` (#676). The
 * header and the signature are checked first, as for an ID token, then the
 * claims.
 */

/** The member of `events` that makes a JWT a logout token (§2.4). */
export const BACKCHANNEL_LOGOUT_EVENT =
  'http://schemas.openid.net/event/backchannel-logout';

/** The claims of a verified logout token. */
export interface LogoutTokenClaims extends JWTPayload {
  readonly iss: string;
  readonly aud: string | string[];
  readonly iat: number;
  readonly exp: number;
  readonly jti: string;
  readonly events: Readonly<Record<string, unknown>>;
  /** The user whose sessions end; with no `sid`, every session of theirs. */
  readonly sub?: string;
  /** The authorization server's session that ended: the `sid` its ID tokens carried. */
  readonly sid?: string;
}

/** What a logout token is checked against. */
export interface LogoutTokenExpectations {
  readonly issuer: string;
  readonly clientId: string;
  /** The algorithms accepted: those of the ID tokens (§2.6 step 3). */
  readonly algorithms: readonly string[];
  /** The issuer's keys: those of the ID tokens (§2.4). */
  readonly keys: JWTVerifyGetKey;
  /** The current time, in Unix seconds. */
  readonly now: number;
  /** The clock tolerance, in seconds. */
  readonly clockTolerance: number;
}

const fail = (reason: LogoutTokenFailure) =>
  new LogoutTokenError('logout_token_invalid', reason);

const isNumber = (value: unknown): value is number =>
  typeof value === 'number' && Number.isFinite(value);

const isObject = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value);

const isNonEmptyString = (value: unknown): value is string =>
  typeof value === 'string' && value !== '';

/** The claims of `token`, once it passes every check; otherwise a `logout_token_invalid` error. */
export async function validateLogoutToken(
  token: string,
  expected: LogoutTokenExpectations
): Promise<LogoutTokenClaims> {
  if (typeof token !== 'string') throw fail('malformed');
  const parts = token.split('.');
  if (parts.length !== 3 || !JWS_PART.test(parts[2] ?? '') || parts[2] === '') {
    // An empty signature part is the unsecured JWS of `alg: none` (§2.6 step 3).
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
  // §2.4 and §4.1: a typed logout token is `logout+jwt`. An untyped one is
  // accepted, as the specification allows; any other type, such as an ID
  // token's `JWT` or an access token's `at+jwt`, is another kind of JWT.
  const typ = header['typ'];
  if (typ !== undefined) {
    const type =
      typeof typ === 'string'
        ? typ.toLowerCase().replace(/^application\//, '')
        : '';
    if (type !== 'logout+jwt') throw fail('typ');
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
    throw new LogoutTokenError('jwks_unavailable');
  }

  const claims = parseObject(verified.payload);
  if (claims === undefined) throw fail('malformed');
  checkClaims(claims, expected);
  return claims as LogoutTokenClaims;
}

/** The claim checks, in the order the vector file states. */
function checkClaims(
  claims: Record<string, unknown>,
  expected: LogoutTokenExpectations
): void {
  const { now, clockTolerance: tolerance } = expected;
  // §2.6 step 4: iss, aud, iat and exp as for an ID token.
  if (claims['iss'] !== expected.issuer) throw fail('iss');
  const aud = claims['aud'];
  const audiences = typeof aud === 'string' ? [aud] : aud;
  if (
    !Array.isArray(audiences) ||
    audiences.length === 0 ||
    !audiences.every((entry) => entry === expected.clientId)
  ) {
    throw fail('aud');
  }
  if (!isNumber(claims['iat'])) throw fail('iat');
  const exp = claims['exp'];
  if (!isNumber(exp) || exp <= now - tolerance) throw fail('exp');
  // §2.4: jti is required.
  if (!isNonEmptyString(claims['jti'])) throw fail('jti');
  // §2.6 step 6: the event that makes it a logout token, with an object value (§2.4).
  const events = claims['events'];
  if (!isObject(events) || !isObject(events[BACKCHANNEL_LOGOUT_EVENT]))
    throw fail('events');
  // §2.6 step 5: a sub, a sid or both, each a string when present.
  const { sub, sid } = claims;
  if (
    (sub !== undefined && !isNonEmptyString(sub)) ||
    (sid !== undefined && !isNonEmptyString(sid)) ||
    (sub === undefined && sid === undefined)
  ) {
    throw fail('sub_or_sid');
  }
  // §2.6 step 7: never a nonce, so a logout token is never an ID token.
  if (claims['nonce'] !== undefined) throw fail('nonce');
}
