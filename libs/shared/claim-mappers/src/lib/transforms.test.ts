import { describe, expect, it } from 'vitest';

import {
  applyClaimTransform,
  CLAIM_TRANSFORMS,
  isClaimTransform,
} from './transforms';

describe('transforms (#703)', () => {
  it('is a fixed list', () => {
    expect([...CLAIM_TRANSFORMS]).toEqual([
      'trim',
      'lowercase',
      'uppercase',
      'first',
    ]);
    expect(isClaimTransform('lowercase')).toBe(true);
    expect(isClaimTransform('script')).toBe(false);
  });

  it('gives each value as expected', () => {
    expect(applyClaimTransform('  Sales  ', 'trim')).toBe('Sales');
    expect(applyClaimTransform('Sales', 'lowercase')).toBe('sales');
    expect(applyClaimTransform('Sales', 'uppercase')).toBe('SALES');
    expect(applyClaimTransform(['a', 'b'], 'first')).toBe('a');
    expect(applyClaimTransform('a', 'first')).toBe('a');
    expect(applyClaimTransform([' A ', 'B'], 'trim')).toEqual(['A', 'B']);
    expect(applyClaimTransform(['A', 'B'], 'lowercase')).toEqual(['a', 'b']);
  });

  it('gives no value for a missing claim, whatever the transform', () => {
    for (const transform of CLAIM_TRANSFORMS) {
      expect(
        applyClaimTransform(undefined, transform),
        transform
      ).toBeUndefined();
    }
    expect(applyClaimTransform(undefined)).toBeUndefined();
    expect(applyClaimTransform([], 'first')).toBeUndefined();
  });

  it('gives no value for an empty string or a value it cannot change', () => {
    expect(applyClaimTransform('   ', 'trim')).toBeUndefined();
    expect(applyClaimTransform(42, 'lowercase')).toBeUndefined();
    expect(applyClaimTransform({ a: 'b' }, 'uppercase')).toBeUndefined();
    expect(applyClaimTransform(['a', 1], 'trim')).toBeUndefined();
  });

  it('leaves a value as it is without a transform', () => {
    expect(applyClaimTransform('  x ')).toBe('  x ');
  });
});
