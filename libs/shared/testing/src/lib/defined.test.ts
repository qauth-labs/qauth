import { describe, expect, it } from 'vitest';

import { defined } from './defined';

describe('defined', () => {
  it.each([0, '', false, null, 'value'])('gives back %j', (value) => {
    expect(defined(value)).toBe(value);
  });

  it('throws for undefined', () => {
    expect(() => defined(undefined)).toThrow(
      'The test expected a value here and got undefined'
    );
  });
});
