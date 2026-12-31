import { TemporarilyUnavailableError } from './temporarily-unavailable.error';

/** Seconds a caller waits before it tries again when the registrations cannot be read. */
const RESOURCE_REGISTRATIONS_RETRY_SECONDS = 5;

/**
 * Error thrown when the server cannot read whether the audiences of a plain
 * ML-DSA access token are registered resources that asked for its algorithm
 * (ADR-022 as amended 2026-12-06, #1850).
 *
 * Such a token has no classical signature, so it is accepted only for a
 * resource that asked for it: one whose registrations cannot be read is
 * refused. The answer says nothing about the token itself, so it is a
 * {@link TemporarilyUnavailableError}: a route that lets it through answers
 * `503` with `Retry-After`, and introspection answers `active: false`, as
 * both do when a hybrid token's stored signature cannot be read
 * (`PqcSignatureUnavailableError`, #1187).
 */
export class ResourceRegistrationsUnavailableError extends TemporarilyUnavailableError {
  constructor(options: { cause?: unknown } = {}) {
    super(RESOURCE_REGISTRATIONS_RETRY_SECONDS, {
      reason: 'resource_registrations_unavailable',
    });
    this.name = 'ResourceRegistrationsUnavailableError';
    if (options.cause !== undefined) {
      Object.defineProperty(this, 'cause', {
        value: options.cause,
        enumerable: false,
        writable: true,
        configurable: true,
      });
    }
    // The base class pins its own prototype; put this class's back, so
    // `instanceof ResourceRegistrationsUnavailableError` holds.
    Object.setPrototypeOf(
      this,
      ResourceRegistrationsUnavailableError.prototype
    );
    if (Error.captureStackTrace) {
      Error.captureStackTrace(this, ResourceRegistrationsUnavailableError);
    }
  }
}
