import { describe, expect, it } from 'vitest';

import {
  formatClaimPath,
  isClaimName,
  isClaimPath,
  MAX_CLAIM_NAME_LENGTH,
  MAX_CLAIM_PATH_DEPTH,
  readClaimPath,
} from './claim-path';

describe('claim paths (#703)', () => {
  it('takes a list of 1 to 4 names', () => {
    expect(isClaimPath(['department'])).toBe(true);
    expect(isClaimPath(['realm_access', 'roles'])).toBe(true);
    expect(isClaimPath(['https://example.com/roles'])).toBe(true);
    expect(
      isClaimPath(Array.from({ length: MAX_CLAIM_PATH_DEPTH }, () => 'a'))
    ).toBe(true);
    expect(
      isClaimPath(Array.from({ length: MAX_CLAIM_PATH_DEPTH + 1 }, () => 'a'))
    ).toBe(false);
    expect(isClaimPath([])).toBe(false);
    expect(isClaimPath('department')).toBe(false);
  });

  it('refuses a name with a space, a quote, an angle bracket, a backslash, a backquote or a control', () => {
    for (const name of [
      '',
      'a b',
      'a"b',
      'a<b',
      'a>b',
      'a\\b',
      'a`b',
      'a\nb',
      'é',
    ]) {
      expect(isClaimName(name), JSON.stringify(name)).toBe(false);
    }
    expect(isClaimName('x'.repeat(MAX_CLAIM_NAME_LENGTH))).toBe(true);
    expect(isClaimName('x'.repeat(MAX_CLAIM_NAME_LENGTH + 1))).toBe(false);
  });

  it("refuses a name that reaches an object's prototype", () => {
    for (const name of ['__proto__', 'constructor', 'prototype']) {
      expect(isClaimName(name), name).toBe(false);
      expect(isClaimPath(['a', name]), name).toBe(false);
    }
  });

  it('reads own members only', () => {
    const claims = { a: { b: ['x'] }, c: 'text' };
    expect(readClaimPath(claims, ['a', 'b'])).toEqual(['x']);
    expect(readClaimPath(claims, ['c'])).toBe('text');
    expect(readClaimPath(claims, ['c', 'length'])).toBeUndefined();
    expect(readClaimPath(claims, ['missing', 'b'])).toBeUndefined();
    expect(readClaimPath(claims, ['toString'])).toBeUndefined();
    expect(readClaimPath(null, ['a'])).toBeUndefined();
  });

  it('formats a path with dots', () => {
    expect(formatClaimPath(['realm_access', 'roles'])).toBe(
      'realm_access.roles'
    );
  });
});
