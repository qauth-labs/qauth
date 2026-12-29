import { describe, expect, it } from 'vitest';

import { csrfValue, isCsrfValue } from './csrf';

const SECRET = 'a session secret of the console, long enough to sign';

describe('the check value of a session’s posts', () => {
  it('is the session’s own, and the secret’s', () => {
    const value = csrfValue(SECRET, 'session-1');
    expect(value).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(isCsrfValue(SECRET, 'session-1', value)).toBe(true);
    expect(isCsrfValue(SECRET, 'session-2', value)).toBe(false);
    expect(isCsrfValue(`${SECRET}!`, 'session-1', value)).toBe(false);
    expect(csrfValue(SECRET, 'session-2')).not.toBe(value);
  });

  it('refuses anything else: no value, a value of another type, a long one', () => {
    const value = csrfValue(SECRET, 'session-1');
    for (const given of [
      undefined,
      null,
      '',
      42,
      { value },
      [value],
      `${value}x`,
      'a'.repeat(4096),
    ]) {
      expect(isCsrfValue(SECRET, 'session-1', given), String(given)).toBe(
        false
      );
    }
  });
});
