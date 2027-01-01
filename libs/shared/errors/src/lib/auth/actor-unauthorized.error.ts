/**
 * Error thrown when a valid token exchange asks for an actor that policy does
 * not allow (draft-ietf-oauth-actor-profile-00 §3.6.2 and §9
 * `actor_unauthorized`): an agent type that the `spawn_allowlist` of the one it
 * was started by does not name (ADR-014 §4, #1694).
 *
 * Distinct from `InvalidRequestError` (`invalid_request`), which is raised when
 * the exchange itself does not hold, whatever policy says.
 *
 * The constructor argument is the RFC 6749 §5.2 `error_description`, not the
 * message — see {@link import('./invalid-client.error').InvalidClientError} for
 * why the message is always the code.
 */
export class ActorUnauthorizedError extends Error {
  readonly statusCode = 400;
  readonly code = 'ACTOR_UNAUTHORIZED';
  readonly errorDescription?: string;

  constructor(errorDescription?: string) {
    super('actor_unauthorized');
    this.name = 'ActorUnauthorizedError';
    this.errorDescription = errorDescription;
    Object.setPrototypeOf(this, ActorUnauthorizedError.prototype);
    if (Error.captureStackTrace) {
      Error.captureStackTrace(this, ActorUnauthorizedError);
    }
  }
}
