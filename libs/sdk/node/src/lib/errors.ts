/**
 * The errors of `@qauth-labs/node`. Every message is fixed text: none carries
 * a value taken from a request, a response or a token, so no secret, code,
 * state or token reaches a message or a log line through one (#598).
 */

/** Why a sign-in could not start or finish. */
export type LoginErrorCode =
  /** `returnTo` was not a relative path on this site. */
  | 'invalid_return_to'
  /** An option of `login.start` was not valid. */
  | 'invalid_request'
  /** The authorization server's metadata could not be read, or failed a check. */
  | 'discovery_failed'
  /** A call to the authorization server did not complete. */
  | 'network_error'
  /** The callback carried no login cookie, or its pending login is gone (used, or never made). */
  | 'login_not_found'
  /** The pending login expired before the callback. */
  | 'login_expired'
  /** The callback repeated a response parameter. */
  | 'invalid_response'
  /** The response's `state` is not the one this login sent. */
  | 'state_mismatch'
  /** The response's `iss` is not the configured issuer. */
  | 'iss_mismatch'
  /** The response has no `iss`, and the authorization server says it sends one. */
  | 'iss_missing'
  /** The authorization server answered with an error, such as `access_denied`. */
  | 'authorization_error'
  /** The response has no authorization code. */
  | 'code_missing'
  /** The token endpoint refused the code. */
  | 'token_error'
  /** The token endpoint's answer is not a valid token response. */
  | 'invalid_token_response'
  /** The ID token failed a check; `reason` says which. */
  | 'id_token_invalid'
  /** The issuer's keys could not be read to verify the ID token. */
  | 'jwks_unavailable'
  /** The client asks for DPoP-bound tokens, and the token endpoint issued unbound ones. */
  | 'dpop_unsupported'
  /** The pending-login store failed. Its error is not passed on: it may hold the pending login. */
  | 'store_unavailable';

/** The check an ID token failed (`test-vectors/client/id-token.json`). */
export type IdTokenFailure =
  | 'malformed'
  | 'alg'
  | 'typ'
  | 'signature'
  | 'iss'
  | 'sub'
  | 'aud'
  | 'azp'
  | 'exp'
  | 'nbf'
  | 'iat'
  | 'nonce'
  | 'auth_time';

const MESSAGES: Record<LoginErrorCode, string> = {
  invalid_return_to: 'returnTo must be a relative path on this site',
  invalid_request: 'an option of the login request is not valid',
  discovery_failed: "the authorization server's metadata could not be used",
  network_error: 'a call to the authorization server did not complete',
  login_not_found: 'no pending login matches this callback',
  login_expired: 'the pending login expired',
  invalid_response: 'the authorization response repeats a parameter',
  state_mismatch:
    'the authorization response state does not match the pending login',
  iss_mismatch: 'the authorization response iss is not the configured issuer',
  iss_missing:
    'the authorization response has no iss, and the authorization server sends one',
  authorization_error: 'the authorization server refused the request',
  code_missing: 'the authorization response has no code',
  token_error: 'the token endpoint refused the authorization code',
  invalid_token_response:
    'the token endpoint answer is not a valid token response',
  id_token_invalid: 'the ID token is not valid',
  jwks_unavailable: "the issuer's signing keys could not be read",
  dpop_unsupported:
    'the token endpoint did not bind the tokens to the DPoP key',
  store_unavailable: 'the pending-login store failed',
};

/**
 * Codes that come from the browser's request or the user's sign-in rather
 * than from a fault in the authorization server: an adapter answers them
 * with `400`, the rest with `502`.
 */
const REQUEST_SIDE: ReadonlySet<LoginErrorCode> = new Set<LoginErrorCode>([
  'invalid_return_to',
  'invalid_request',
  'login_not_found',
  'login_expired',
  'invalid_response',
  'state_mismatch',
  'iss_mismatch',
  'iss_missing',
  'authorization_error',
  'code_missing',
]);

/** An OAuth error code as RFC 6749 allows it: printable ASCII but `"` and `\`, at most 64 here. */
const OAUTH_ERROR = /^[\x20\x21\x23-\x5b\x5d-\x7e]{1,64}$/;

/** `value` when it is a well-formed OAuth error code, otherwise `undefined`. */
export function oauthErrorCode(value: unknown): string | undefined {
  return typeof value === 'string' && OAUTH_ERROR.test(value)
    ? value
    : undefined;
}

/** Options of a {@link LoginError}. */
export interface LoginErrorOptions {
  /** For `id_token_invalid`: the check the ID token failed. */
  readonly reason?: IdTokenFailure;
  /** For `authorization_error` and `token_error`: the server's OAuth error code, such as `access_denied`. */
  readonly oauthError?: string;
  /** For `token_error`: the token endpoint's HTTP status. */
  readonly upstreamStatus?: number;
}

/** A sign-in that could not start or finish. */
export class LoginError extends Error {
  override readonly name = 'LoginError';
  /** Why, as a stable code. */
  readonly code: LoginErrorCode;
  /** For `id_token_invalid`: the check the ID token failed. */
  readonly reason?: IdTokenFailure;
  /**
   * For `authorization_error` and `token_error`: the server's OAuth error
   * code, when it sent a well-formed one. The server's `error_description`
   * is never kept: on the redirect anyone can write it.
   */
  readonly oauthError?: string;
  /** For `token_error`: the token endpoint's HTTP status. */
  readonly upstreamStatus?: number;
  /** The HTTP status an adapter answers with: `400` for the request's fault, `502` for the server's. */
  readonly status: 400 | 502;

  constructor(code: LoginErrorCode, options: LoginErrorOptions = {}) {
    const oauthError = oauthErrorCode(options.oauthError);
    const detail = [
      options.reason === undefined
        ? undefined
        : `failed check: ${options.reason}`,
      oauthError === undefined ? undefined : `error: ${oauthError}`,
    ].filter((part) => part !== undefined);
    super(
      detail.length === 0
        ? MESSAGES[code]
        : `${MESSAGES[code]} (${detail.join(', ')})`
    );
    this.code = code;
    if (options.reason !== undefined) this.reason = options.reason;
    if (oauthError !== undefined) this.oauthError = oauthError;
    if (options.upstreamStatus !== undefined)
      this.upstreamStatus = options.upstreamStatus;
    this.status = REQUEST_SIDE.has(code) ? 400 : 502;
  }
}

/**
 * Why a call to the token or revocation endpoint failed (#676): a refresh, a
 * token exchange, a revocation. The OAuth error codes are the server's
 * (RFC 6749 §5.2, RFC 8693 §2.2.2, RFC 8707 §2, RFC 9449 §7.1); the others are
 * the SDK's own.
 */
export type TokenErrorCode =
  /** The server refused the request as malformed, or the SDK did before sending it; `reason` says why for the SDK's own. */
  | 'invalid_request'
  /** The server did not accept the client's authentication. */
  | 'invalid_client'
  /** The refresh token, or the grant, is no longer valid: expired, revoked or used. */
  | 'invalid_grant'
  /** The client may not use this grant. */
  | 'unauthorized_client'
  /** The server does not support this grant. */
  | 'unsupported_grant_type'
  /** The scope asked for is wider than the grant, or unknown. */
  | 'invalid_scope'
  /** The resource or audience asked for is not one the token may be for. */
  | 'invalid_target'
  /** The DPoP proof was refused, also after a retry with the server's nonce. */
  | 'invalid_dpop_proof'
  /** Any other refusal; `oauthError` holds the server's code when it sent a well-formed one. */
  | 'server_error'
  /** A call to the authorization server did not complete. */
  | 'network_error'
  /** The authorization server's metadata could not be read, or lacks the endpoint. */
  | 'discovery_failed'
  /** The answer is not a valid token response. */
  | 'invalid_token_response';

/** What the SDK refused before sending a token request (`invalid_request`). */
export type TokenRequestProblem =
  /** RFC 8693 §2.1: `actor_token` without `actor_token_type`. */
  | 'missing_actor_token_type'
  /** RFC 8693 §2.1: `actor_token_type` without `actor_token`. */
  | 'actor_token_type_without_actor_token'
  /** A token, a token type, a scope or a target that cannot be sent. */
  | 'invalid_parameter';

const TOKEN_MESSAGES: Record<TokenErrorCode, string> = {
  invalid_request: 'the token request is not valid',
  invalid_client:
    'the authorization server did not accept the client authentication',
  invalid_grant: 'the grant is no longer valid',
  unauthorized_client: 'the client may not use this grant',
  unsupported_grant_type:
    'the authorization server does not support this grant',
  invalid_scope: 'the requested scope is not valid for this grant',
  invalid_target:
    'the requested resource or audience is not valid for this grant',
  invalid_dpop_proof: 'the authorization server refused the DPoP proof',
  server_error: 'the authorization server refused the request',
  network_error: 'a call to the authorization server did not complete',
  discovery_failed: "the authorization server's metadata could not be used",
  invalid_token_response:
    'the token endpoint answer is not a valid token response',
};

/** The server's codes that keep their own {@link TokenErrorCode}; any other is `server_error`. */
const KNOWN_TOKEN_ERRORS: ReadonlySet<string> = new Set([
  'invalid_request',
  'invalid_client',
  'invalid_grant',
  'unauthorized_client',
  'unsupported_grant_type',
  'invalid_scope',
  'invalid_target',
  'invalid_dpop_proof',
]);

/** The {@link TokenErrorCode} of an OAuth error code the server sent. */
export function tokenErrorCodeOf(
  oauthError: string | undefined
): TokenErrorCode {
  // A nonce asked for again after the retry with one (RFC 9449 §8): the proof
  // could not be made acceptable.
  if (oauthError === 'use_dpop_nonce') return 'invalid_dpop_proof';
  return oauthError !== undefined && KNOWN_TOKEN_ERRORS.has(oauthError)
    ? (oauthError as TokenErrorCode)
    : 'server_error';
}

/** Options of a {@link TokenError}. */
export interface TokenErrorOptions {
  /** For an `invalid_request` the SDK refused itself: what it refused. */
  readonly reason?: TokenRequestProblem;
  /** The server's OAuth error code, when it sent a well-formed one. */
  readonly oauthError?: string;
  /** The endpoint's HTTP status. */
  readonly upstreamStatus?: number;
}

/**
 * A refresh, token exchange or revocation that failed (#676). The server's
 * `error_description` is never kept, nor any token: the message is fixed text.
 */
export class TokenError extends Error {
  override readonly name = 'TokenError';
  /** Why, as a stable code. */
  readonly code: TokenErrorCode;
  /** For an `invalid_request` the SDK refused before sending: what it refused. */
  readonly reason?: TokenRequestProblem;
  /** The server's OAuth error code, when it sent a well-formed one. */
  readonly oauthError?: string;
  /** The endpoint's HTTP status, when it answered. */
  readonly upstreamStatus?: number;

  constructor(code: TokenErrorCode, options: TokenErrorOptions = {}) {
    const oauthError = oauthErrorCode(options.oauthError);
    const detail = [
      options.reason === undefined ? undefined : `refused: ${options.reason}`,
      oauthError === undefined ? undefined : `error: ${oauthError}`,
    ].filter((part) => part !== undefined);
    super(
      detail.length === 0
        ? TOKEN_MESSAGES[code]
        : `${TOKEN_MESSAGES[code]} (${detail.join(', ')})`
    );
    this.code = code;
    if (options.reason !== undefined) this.reason = options.reason;
    if (oauthError !== undefined) this.oauthError = oauthError;
    if (options.upstreamStatus !== undefined)
      this.upstreamStatus = options.upstreamStatus;
  }
}

/** Why a session could not give an access token (#676). */
export type SessionErrorCode =
  /** The session is gone: signed out, ended by back-channel logout, or past its life. */
  | 'session_not_found'
  /**
   * The session was ended now: its refresh token was refused (`invalid_grant`,
   * revoked or replayed), its access token expired with no refresh token, or
   * its `sid` ended while the sign-in was completing.
   * The user signs in again.
   */
  | 'session_ended'
  /** A refresh failed for a reason that may pass (`cause` holds the token error); the session is kept. */
  | 'refresh_failed'
  /** Another request held the session's refresh lock past the wait; the session is kept. */
  | 'refresh_busy'
  /** The session store failed. Its error is not passed on: it may hold the session's tokens. */
  | 'store_unavailable';

const SESSION_MESSAGES: Record<SessionErrorCode, string> = {
  session_not_found: 'the session does not exist',
  session_ended: 'the session ended: its tokens can no longer be refreshed',
  refresh_failed: "the session's tokens could not be refreshed",
  refresh_busy: "another request is refreshing the session's tokens",
  store_unavailable: 'the session store failed',
};

/** A session that could not give a token (#676). */
export class SessionError extends Error {
  override readonly name = 'SessionError';
  readonly code: SessionErrorCode;
  /** For `session_ended` and `refresh_failed`: the token error behind it, if any. */
  override readonly cause?: TokenError;

  constructor(code: SessionErrorCode, cause?: TokenError) {
    super(
      cause === undefined
        ? SESSION_MESSAGES[code]
        : `${SESSION_MESSAGES[code]} (${cause.code})`
    );
    this.code = code;
    if (cause !== undefined) this.cause = cause;
  }
}

/** The check a back-channel logout token failed (`test-vectors/client/logout-token.json`). */
export type LogoutTokenFailure =
  | 'malformed'
  | 'alg'
  | 'typ'
  | 'signature'
  | 'iss'
  | 'aud'
  | 'iat'
  | 'exp'
  | 'jti'
  | 'events'
  | 'sub_or_sid'
  | 'nonce';

/** Why a back-channel logout token was not accepted (#676). */
export type LogoutTokenErrorCode =
  /** The token failed a check; `reason` says which. */
  | 'logout_token_invalid'
  /** The issuer's keys could not be read to verify it: no verdict on the token. */
  | 'jwks_unavailable'
  /** The authorization server's metadata could not be read. */
  | 'discovery_failed'
  /** A call to the authorization server did not complete. */
  | 'network_error';

const LOGOUT_TOKEN_MESSAGES: Record<LogoutTokenErrorCode, string> = {
  logout_token_invalid: 'the logout token is not valid',
  jwks_unavailable: "the issuer's signing keys could not be read",
  discovery_failed: "the authorization server's metadata could not be used",
  network_error: 'a call to the authorization server did not complete',
};

/** A back-channel logout token that was not accepted (#676). */
export class LogoutTokenError extends Error {
  override readonly name = 'LogoutTokenError';
  readonly code: LogoutTokenErrorCode;
  /** For `logout_token_invalid`: the check the token failed. */
  readonly reason?: LogoutTokenFailure;
  /** `400` when the token is at fault, as Back-Channel Logout 1.0 §2.6 answers; `502` otherwise. */
  readonly status: 400 | 502;

  constructor(code: LogoutTokenErrorCode, reason?: LogoutTokenFailure) {
    super(
      reason === undefined
        ? LOGOUT_TOKEN_MESSAGES[code]
        : `${LOGOUT_TOKEN_MESSAGES[code]} (failed check: ${reason})`
    );
    this.code = code;
    if (reason !== undefined) this.reason = reason;
    this.status = code === 'logout_token_invalid' ? 400 : 502;
  }
}

/** A `createClient` configuration that cannot work. */
export class ConfigurationError extends Error {
  override readonly name = 'ConfigurationError';
  /** `unsupported_alg` for a signing algorithm this SDK never uses; `invalid_config` otherwise. */
  readonly code: 'invalid_config' | 'unsupported_alg';

  constructor(code: 'invalid_config' | 'unsupported_alg', message: string) {
    super(message);
    this.code = code;
  }
}
