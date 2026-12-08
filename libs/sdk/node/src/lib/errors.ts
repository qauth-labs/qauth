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
  | 'jwks_unavailable';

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
  state_mismatch: 'the authorization response state does not match the pending login',
  iss_mismatch: 'the authorization response iss is not the configured issuer',
  iss_missing: 'the authorization response has no iss, and the authorization server sends one',
  authorization_error: 'the authorization server refused the request',
  code_missing: 'the authorization response has no code',
  token_error: 'the token endpoint refused the authorization code',
  invalid_token_response: 'the token endpoint answer is not a valid token response',
  id_token_invalid: 'the ID token is not valid',
  jwks_unavailable: "the issuer's signing keys could not be read",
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
  return typeof value === 'string' && OAUTH_ERROR.test(value) ? value : undefined;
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
      options.reason === undefined ? undefined : `failed check: ${options.reason}`,
      oauthError === undefined ? undefined : `error: ${oauthError}`,
    ].filter((part) => part !== undefined);
    super(detail.length === 0 ? MESSAGES[code] : `${MESSAGES[code]} (${detail.join(', ')})`);
    this.code = code;
    if (options.reason !== undefined) this.reason = options.reason;
    if (oauthError !== undefined) this.oauthError = oauthError;
    if (options.upstreamStatus !== undefined) this.upstreamStatus = options.upstreamStatus;
    this.status = REQUEST_SIDE.has(code) ? 400 : 502;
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
