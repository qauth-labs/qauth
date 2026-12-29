import { oauthErrorCode } from '../errors.js';

/**
 * The faults of `@qauth-labs/node/first-party` (#717). What a user can cause
 * is a value ({@link FirstPartyResult}); what is thrown is a mistake in the
 * calling code, a broken configuration or an answer that must not be acted on.
 */

/**
 * Why a first-party call threw.
 *
 * @experimental
 */
export type FirstPartyErrorCode =
  /** The server's metadata has no usable `authorization_challenge_endpoint`: first-party login is off there. */
  | 'endpoint_not_advertised'
  /** The server's metadata could not be read, or names another issuer. */
  | 'discovery_failed'
  /** `sessionKey` is not a non-empty string of at most 512 characters. */
  | 'invalid_session_key'
  /** `endUser` is missing, or no end-user address follows from it; `reason` says why. */
  | 'invalid_end_user'
  /** Another option of the call is not valid. */
  | 'invalid_request'
  /** The answer is for a step the last result did not offer, or has not that step's shape. */
  | 'invalid_answer'
  /** Another call for the same `sessionKey` has not finished. */
  | 'round_in_flight'
  /** The store failed. Its own error is not passed on: a store's error may hold the record, tokens and keys included. */
  | 'store_unavailable'
  /** The `state` is not the one the browser leg of this `sessionKey` was started with. */
  | 'state_mismatch'
  /** An answer does not name the pinned issuer in `iss`: nothing was redeemed. */
  | 'iss_mismatch'
  /** An answer of the server has not the shape the wire gives it. */
  | 'invalid_response'
  /** The server refused the client or its request; `oauthError` holds its code. */
  | 'request_refused'
  /** The ID token failed a check. */
  | 'id_token_invalid'
  /** The client asks for DPoP-bound tokens, and the server issued unbound ones. */
  | 'dpop_unsupported';

/**
 * Which part of `endUser` gave no address.
 *
 * @experimental
 */
export type EndUserProblem =
  /** There is no `endUser` object. */
  | 'missing'
  /** `peerAddress` is absent, or is no IP address. */
  | 'peer_address'
  /** The peer is a trusted proxy, and `forwardedFor` is absent or names no IP address where one is needed. */
  | 'forwarded_for'
  /** An entry of `trustedProxies` is no address or range, or trusts every address. */
  | 'trusted_proxies';

const MESSAGES: Record<FirstPartyErrorCode, string> = {
  endpoint_not_advertised:
    'the authorization server advertises no authorization_challenge_endpoint: first-party login is off there',
  discovery_failed: "the authorization server's metadata could not be used",
  invalid_session_key:
    'sessionKey must be a non-empty string of at most 512 characters',
  invalid_end_user: 'endUser gives no end-user address',
  invalid_request: 'an option of the call is not valid',
  invalid_answer: 'the answer does not fit a step that was offered',
  round_in_flight: 'another call for this sessionKey has not finished',
  store_unavailable: 'the first-party store could not be used',
  state_mismatch:
    'the state does not belong to the browser leg of this sessionKey',
  iss_mismatch: 'the answer does not name the configured issuer',
  invalid_response: "the authorization server's answer is not valid",
  request_refused: 'the authorization server refused the request',
  id_token_invalid: 'the ID token is not valid',
  dpop_unsupported:
    'the token endpoint did not bind the tokens to the DPoP key',
};

/**
 * Options of a {@link FirstPartyError}.
 *
 * @experimental
 */
export interface FirstPartyErrorOptions {
  /** For `invalid_end_user`: what gave no address. */
  readonly reason?: EndUserProblem;
  /** For `request_refused`: the server's error code. */
  readonly oauthError?: string;
}

/**
 * A fault of a first-party call. Its message is fixed text: it never carries
 * a password, a code, a token, a handle or an address.
 *
 * @experimental
 */
export class FirstPartyError extends Error {
  override readonly name = 'FirstPartyError';
  /** Why, as a stable code. */
  readonly code: FirstPartyErrorCode;
  /** For `invalid_end_user`: what gave no address. */
  readonly reason?: EndUserProblem;
  /** For `request_refused`: the server's error code, when it sent a well-formed one. */
  readonly oauthError?: string;

  constructor(code: FirstPartyErrorCode, options: FirstPartyErrorOptions = {}) {
    const oauthError = oauthErrorCode(options.oauthError);
    const detail = options.reason ?? oauthError;
    super(
      detail === undefined ? MESSAGES[code] : `${MESSAGES[code]} (${detail})`
    );
    this.code = code;
    if (options.reason !== undefined) this.reason = options.reason;
    if (oauthError !== undefined) this.oauthError = oauthError;
  }
}
