import { describe, expect, it } from 'vitest';

import { PqcSignatureUnavailableError } from './pqc-signature-unavailable.error';
import { ResourceRegistrationsUnavailableError } from './resource-registrations-unavailable.error';
import { TemporarilyUnavailableError } from './temporarily-unavailable.error';

describe('ResourceRegistrationsUnavailableError', () => {
  it('is a 503 with Retry-After, and keeps its own class for the routes that answer it otherwise', () => {
    const cause = new Error('connection refused');
    const err = new ResourceRegistrationsUnavailableError({ cause });

    expect(err).toBeInstanceOf(ResourceRegistrationsUnavailableError);
    expect(err).toBeInstanceOf(TemporarilyUnavailableError);
    expect(err).not.toBeInstanceOf(PqcSignatureUnavailableError);
    expect(err.name).toBe('ResourceRegistrationsUnavailableError');
    expect(err.statusCode).toBe(503);
    expect(err.code).toBe('TEMPORARILY_UNAVAILABLE');
    expect(err.message).toBe('temporarily_unavailable');
    expect(err.retryAfterSeconds).toBeGreaterThan(0);
    expect(err.details).toEqual({
      reason: 'resource_registrations_unavailable',
    });
    expect(err.cause).toBe(cause);
  });
});
