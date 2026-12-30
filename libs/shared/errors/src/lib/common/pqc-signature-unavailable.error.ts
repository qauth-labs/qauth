import { TemporarilyUnavailableError } from './temporarily-unavailable.error';

/** Seconds a caller waits before it tries again after a signature store outage. */
const PQC_SIGNATURE_RETRY_SECONDS = 5;

/**
 * Error thrown when the server cannot read the stored ML-DSA-65 signature of
 * one of its own hybrid tokens (ADR-005, #1187): the store did not answer, so
 * the token's post-quantum half cannot be checked.
 *
 * With hybrid signing on, a token whose post-quantum half cannot be checked is
 * never accepted on its Ed25519 signature alone: that classical fallback is the
 * downgrade #1187 removes. So the check fails closed, and each route answers
 * as it answers any check it could not make. It is a
 * {@link TemporarilyUnavailableError}, so a route that lets it through answers
 * `503` with `Retry-After`; introspection answers `active: false`, and the
 * admin guard refuses the token.
 */
export class PqcSignatureUnavailableError extends TemporarilyUnavailableError {
  constructor(options: { cause?: unknown } = {}) {
    super(PQC_SIGNATURE_RETRY_SECONDS, {
      reason: 'pqc_signature_store_unavailable',
    });
    this.name = 'PqcSignatureUnavailableError';
    if (options.cause !== undefined) {
      Object.defineProperty(this, 'cause', {
        value: options.cause,
        enumerable: false,
        writable: true,
        configurable: true,
      });
    }
    // The base class pins its own prototype; put this class's back, so
    // `instanceof PqcSignatureUnavailableError` holds.
    Object.setPrototypeOf(this, PqcSignatureUnavailableError.prototype);
    if (Error.captureStackTrace) {
      Error.captureStackTrace(this, PqcSignatureUnavailableError);
    }
  }
}
