import { TemporarilyUnavailableError } from './temporarily-unavailable.error';

/** Seconds a caller waits before it asks again for a token whose hash-based signature was refused. */
export const PQC_HBS_SIGNING_RETRY_SECONDS = 1;

/**
 * Error thrown when the pool that makes the hash-based signatures of hybrid
 * tokens (SLH-DSA-SHA2-128f, ADR-022, #1248) cannot take one more: the
 * realm's queue is full, or the pool is draining for shutdown.
 *
 * A token is never issued without a signature its key set makes, so the
 * request that needed the token is answered `503` with `Retry-After`
 * ({@link PQC_HBS_SIGNING_RETRY_SECONDS}), as any
 * {@link TemporarilyUnavailableError} is.
 */
export class PqcHbsSigningBusyError extends TemporarilyUnavailableError {
  constructor() {
    super(PQC_HBS_SIGNING_RETRY_SECONDS, {
      reason: 'pqc_hbs_signing_queue_full',
    });
    this.name = 'PqcHbsSigningBusyError';
    // The base class pins its own prototype; put this class's back, so
    // `instanceof PqcHbsSigningBusyError` holds.
    Object.setPrototypeOf(this, PqcHbsSigningBusyError.prototype);
    if (Error.captureStackTrace) {
      Error.captureStackTrace(this, PqcHbsSigningBusyError);
    }
  }
}
