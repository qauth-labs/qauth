import { describe, expect, it } from 'vitest';

import { clientErrorMessage } from './client-error';

describe('clientErrorMessage', () => {
  it('explains a 404 as not-found / not-owned', () => {
    expect(clientErrorMessage({ code: 'NOT_FOUND', message: '', status: 404 })).toContain(
      'not found'
    );
  });

  it('joins validation detail arrays', () => {
    expect(
      clientErrorMessage({
        code: 'VALIDATION_ERROR',
        message: 'bad',
        details: ['Redirect URI must be https.', 'Name is required.'],
        status: 400,
      })
    ).toBe('Redirect URI must be https. Name is required.');
  });

  it('maps rate limiting to a wait-and-retry message', () => {
    expect(clientErrorMessage({ code: 'RATE_LIMITED', message: '', status: 429 })).toContain(
      'Too many requests'
    );
  });
});
