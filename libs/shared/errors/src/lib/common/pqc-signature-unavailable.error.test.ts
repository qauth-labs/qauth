import { describe, expect, it } from 'vitest';

import { PqcSignatureUnavailableError } from './pqc-signature-unavailable.error';
import { TemporarilyUnavailableError } from './temporarily-unavailable.error';

describe('PqcSignatureUnavailableError', () => {
  it('is a 503 with Retry-After, and keeps its own class for the routes that answer it otherwise', () => {
    const cause = new Error('connection refused');
    const err = new PqcSignatureUnavailableError({ cause });

    expect(err).toBeInstanceOf(PqcSignatureUnavailableError);
    expect(err).toBeInstanceOf(TemporarilyUnavailableError);
    expect(err).toBeInstanceOf(Error);
    expect(err.name).toBe('PqcSignatureUnavailableError');
    expect(err.statusCode).toBe(503);
    expect(err.code).toBe('TEMPORARILY_UNAVAILABLE');
    expect(err.message).toBe('temporarily_unavailable');
    expect(err.retryAfterSeconds).toBeGreaterThan(0);
    expect(err.details).toEqual({ reason: 'pqc_signature_store_unavailable' });
    expect(err.cause).toBe(cause);
  });

  it('is not every TemporarilyUnavailableError', () => {
    expect(new TemporarilyUnavailableError(1)).not.toBeInstanceOf(
      PqcSignatureUnavailableError
    );
  });
});
