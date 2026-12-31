import { describe, expect, it } from 'vitest';

import { clientErrorMessage, mayHaveRun } from './client-error';

describe('clientErrorMessage', () => {
  it('explains a 404 as not-found / not-owned', () => {
    expect(
      clientErrorMessage({ code: 'NOT_FOUND', message: '', status: 404 })
    ).toContain('not found');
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
    expect(
      clientErrorMessage({ code: 'RATE_LIMITED', message: '', status: 429 })
    ).toContain('Too many requests');
  });
});

describe('mayHaveRun', () => {
  it.each([
    ['no answer came, or none that could be read', 'NETWORK_ERROR', 0, true],
    ['a gateway gave up on the call', 'UNKNOWN', 504, true],
    ['the server failed', 'UNKNOWN', 500, true],
    ['the server refused it with a status of its own', 'UNKNOWN', 409, false],
    ['a value was refused', 'VALIDATION_ERROR', 400, false],
  ])('%s', (_what, code, status, expected) => {
    expect(mayHaveRun({ code, message: '', status })).toBe(expected);
  });
});
