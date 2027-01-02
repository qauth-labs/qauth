/**
 * Error thrown when a token request asks for `authorization_details` that it may
 * not have (rfc9396@rfc9396 §5 and §6 `invalid_authorization_details`): a value
 * that is not what its type allows, or more than the token it is made from holds
 * or the client is registered for (ADR-014 §4(d) and §5, #1710), or a code for more
 * than the agent it names may ask for by now (§13, #1705).
 *
 * The constructor argument is the RFC 6749 §5.2 `error_description`, not the
 * message — see {@link import('./invalid-client.error').InvalidClientError} for
 * why the message is always the code.
 */
export class InvalidAuthorizationDetailsError extends Error {
  readonly statusCode = 400;
  readonly code = 'INVALID_AUTHORIZATION_DETAILS';
  readonly errorDescription?: string;

  constructor(errorDescription?: string) {
    super('invalid_authorization_details');
    this.name = 'InvalidAuthorizationDetailsError';
    this.errorDescription = errorDescription;
    Object.setPrototypeOf(this, InvalidAuthorizationDetailsError.prototype);
    if (Error.captureStackTrace) {
      Error.captureStackTrace(this, InvalidAuthorizationDetailsError);
    }
  }
}
