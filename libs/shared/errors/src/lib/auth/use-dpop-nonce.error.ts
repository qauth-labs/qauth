/**
 * Error thrown when a DPoP proof must carry a nonce the server provided and
 * has none, or an old one: the `use_dpop_nonce` error code of RFC 9449 §12.2.
 *
 * An authorization server answers it with 400 and the RFC 6749 §5.2 error
 * body, and the nonce to use in the `DPoP-Nonce` header (RFC 9449 §8), which
 * the error handler sets from {@link nonce}. The client sends its request
 * again with a new proof that carries it.
 */
export class UseDpopNonceError extends Error {
  readonly statusCode = 400;
  readonly code = 'USE_DPOP_NONCE';
  /** The fresh nonce of the response's `DPoP-Nonce` header. */
  readonly nonce: string;

  constructor(nonce: string) {
    super('use_dpop_nonce');
    this.name = 'UseDpopNonceError';
    this.nonce = nonce;
    Object.setPrototypeOf(this, UseDpopNonceError.prototype);
    if (Error.captureStackTrace) {
      Error.captureStackTrace(this, UseDpopNonceError);
    }
  }
}
