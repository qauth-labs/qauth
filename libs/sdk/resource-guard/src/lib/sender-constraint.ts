/**
 * Refusal of every access token that is not a plain bearer token.
 *
 * A token that carries a `cnf` (confirmation) claim (RFC 7800 §3) is bound to
 * a key. A DPoP-bound token names that key's thumbprint in `cnf.jkt` (RFC 9449
 * §6) and is reported by introspection with `token_type: DPoP` (RFC 9449
 * §6.2). A certificate-bound token names a certificate in `cnf["x5t#S256"]`
 * (RFC 8705 §3.1). Other confirmation methods exist. Whatever the method, the
 * holder must prove possession of the key on every request, and the resource
 * server must check that proof before it grants access (RFC 9449 §7.1, RFC
 * 8705 §3). Accepting such a token as a plain bearer would let anyone who
 * copied it use it, which is exactly the theft binding exists to stop
 * (RFC 9449 §7.2).
 *
 * With `dpop: 'off'`, the default, and in the validators used alone, the SDK
 * verifies no proof of possession, so it refuses every sender-constrained
 * token outright ({@link refuseNonBearerToken}), as before #667. QAuth's own
 * protected routes refuse a bound token presented as a Bearer token in the
 * same way. With `dpop: 'accept'` or `'required'`, a DPoP-bound token is read
 * for its thumbprint ({@link boundThumbprint}) and accepted only under the
 * `DPoP` scheme, once the guard has verified the request's proof under that
 * key. A certificate-bound token stays refused in every mode: the guard sees
 * no client certificate.
 *
 * An introspection `token_type` is read as an allow-list, not a deny-list:
 * only an absent one or `Bearer` is a token this SDK can accept. Another
 * authorization server may name a bound token type this SDK has never heard
 * of (`PoP`, a misspelt `DPoP`, a non-string value), and a deny-list would let
 * it through as a bearer token.
 *
 * Internal: not exported from the package entry points.
 */

import type { DpopMode } from '../types.js';
import { InvalidTokenError } from './errors.js';

/** The reason given for a token bound to a DPoP key. */
export const DPOP_BOUND_REASON =
  'sender-constrained (DPoP-bound) token presented without a proof';

/** The reason given for a token bound by any other confirmation method. */
export const SENDER_CONSTRAINED_REASON =
  'sender-constrained token presented without a proof';

/** The reason given for an introspected `token_type` that is neither absent nor `Bearer`. */
export const NOT_BEARER_REASON = 'token type is not Bearer';

/**
 * Whether an introspection `token_type` is `want`, compared ignoring case as
 * RFC 6749 §5.1 says, but otherwise exactly: no trimming, strings only.
 */
function isTokenType(tokenType: unknown, want: string): boolean {
  return typeof tokenType === 'string' && tokenType.toLowerCase() === want;
}

/** Whether a `cnf` value carries the DPoP member `jkt`. */
function hasJwkThumbprint(cnf: unknown): boolean {
  return typeof cnf === 'object' && cnf !== null && 'jkt' in cnf;
}

/**
 * Refuse a token that is not a plain bearer token. Call it after the token
 * has been verified, with the verified claims only.
 *
 * @param cnf the token's `cnf` claim (JWT payload) or member (introspection
 *   response). Any value other than `undefined` refuses the token, a malformed
 *   one included, so an unknown confirmation method fails closed.
 * @param tokenType the introspection response's `token_type`, when there is
 *   one. Only `undefined` (absent) or `Bearer` in any case is accepted; `DPoP`
 *   is refused as DPoP-bound, and any other value as not Bearer. The JWT
 *   validator passes nothing, since a JWT carries no `token_type`.
 * @throws {InvalidTokenError} when the token is sender-constrained or its type
 *   is not Bearer.
 */
export function refuseNonBearerToken(cnf: unknown, tokenType?: unknown): void {
  if (isTokenType(tokenType, 'dpop') || hasJwkThumbprint(cnf)) {
    throw new InvalidTokenError(DPOP_BOUND_REASON);
  }
  if (cnf !== undefined) {
    throw new InvalidTokenError(SENDER_CONSTRAINED_REASON);
  }
  if (tokenType !== undefined && !isTokenType(tokenType, 'bearer')) {
    throw new InvalidTokenError(NOT_BEARER_REASON);
  }
}

/** The reason given for a token presented under the `DPoP` scheme that is not DPoP-bound. */
export const NOT_DPOP_BOUND_REASON =
  'token presented under the DPoP scheme is not DPoP-bound';

/** The reason given for an introspected `token_type` that is neither `Bearer` nor `DPoP`. */
export const UNKNOWN_TOKEN_TYPE_REASON =
  'token type is neither Bearer nor DPoP';

/** The reason given for a `token_type` that contradicts the token's `cnf`. */
export const CONTRADICTORY_BINDING_REASON =
  "token type contradicts the token's binding";

/** The reason given for a `cnf.jkt` that is not a SHA-256 JWK thumbprint. */
export const MALFORMED_THUMBPRINT_REASON =
  'token is bound to a malformed key thumbprint';

/** The reason given when the introspection answer and the token disagree on the binding. */
export const BINDING_MISMATCH_REASON =
  'introspection reports another binding than the token carries';

/** An RFC 7638 SHA-256 thumbprint: 32 bytes, unpadded base64url. */
const JWK_THUMBPRINT = /^[A-Za-z0-9_-]{43}$/;

function isJsonObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/**
 * The key thumbprint a token is bound to (`cnf.jkt`, RFC 9449 §6), or
 * `undefined` for a plain bearer token. Call it after the token has been
 * verified, with the verified claims only.
 *
 * - `token_type` is read as an allow-list: absent, `Bearer` or `DPoP` in any
 *   case; `DPoP` needs a `cnf.jkt`, and `Bearer` may not come with one.
 * - `cnf` is a DPoP binding only when its one member is `jkt` and that is a
 *   SHA-256 thumbprint. Any other `cnf`, a certificate-bound one
 *   (`x5t#S256`, RFC 8705 §3.1) included, is refused: the guard can verify no
 *   other proof of possession.
 *
 * @throws {InvalidTokenError} for a binding the guard cannot check.
 */
export function dpopThumbprintOf(
  cnf: unknown,
  tokenType?: unknown
): string | undefined {
  const typedDpop = isTokenType(tokenType, 'dpop');
  const typedBearer = isTokenType(tokenType, 'bearer');
  if (tokenType !== undefined && !typedDpop && !typedBearer) {
    throw new InvalidTokenError(UNKNOWN_TOKEN_TYPE_REASON);
  }
  if (cnf === undefined) {
    if (typedDpop) {
      throw new InvalidTokenError(CONTRADICTORY_BINDING_REASON);
    }
    return undefined;
  }
  if (
    !isJsonObject(cnf) ||
    Object.keys(cnf).length !== 1 ||
    !hasJwkThumbprint(cnf)
  ) {
    throw new InvalidTokenError(SENDER_CONSTRAINED_REASON);
  }
  const jkt = cnf['jkt'];
  if (typeof jkt !== 'string' || !JWK_THUMBPRINT.test(jkt)) {
    throw new InvalidTokenError(MALFORMED_THUMBPRINT_REASON);
  }
  if (typedBearer) {
    throw new InvalidTokenError(CONTRADICTORY_BINDING_REASON);
  }
  return jkt;
}

/**
 * What binds a verified token, under the guard's DPoP mode and the scheme the
 * token was presented under: the thumbprint whose key must sign the request's
 * proof, or `undefined` for a bearer token.
 *
 * - `off` refuses every token that is not a plain bearer token, exactly as
 *   {@link refuseNonBearerToken} does (the scheme is always `Bearer` there).
 * - `accept` and `required` read the binding ({@link dpopThumbprintOf}); a
 *   DPoP-bound token under the `Bearer` scheme is refused (RFC 9449 §7.2), and
 *   so is a token under the `DPoP` scheme that is not DPoP-bound.
 *
 * @throws {InvalidTokenError} when the token may not be used as presented.
 */
export function boundThumbprint(
  claims: { readonly cnf: unknown; readonly tokenType?: unknown },
  mode: DpopMode,
  scheme: 'Bearer' | 'DPoP'
): string | undefined {
  if (mode === 'off') {
    refuseNonBearerToken(claims.cnf, claims.tokenType);
    return undefined;
  }
  const jkt = dpopThumbprintOf(claims.cnf, claims.tokenType);
  if (scheme === 'Bearer' && jkt !== undefined) {
    throw new InvalidTokenError(DPOP_BOUND_REASON);
  }
  if (scheme === 'DPoP' && jkt === undefined) {
    throw new InvalidTokenError(NOT_DPOP_BOUND_REASON);
  }
  return jkt;
}
