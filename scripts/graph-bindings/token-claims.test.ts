/** The line scripts/graph-bindings/token-claims.mjs prints, which the bindings hold (#568). */
import { describe, expect, it } from 'vitest';

import { lineOf } from './token-claims.mjs';

describe('lineOf', () => {
  it('says each claim asked for as JSON, in the order asked', () => {
    const claims = { sub: 'user-1', aud: ['web', 'notes'], other: true };

    expect(lineOf(200, claims, ['aud', 'sub'])).toBe(
      '200 aud=["web","notes"] sub="user-1"'
    );
  });

  it('says that a claim is not there, and not that it is null', () => {
    expect(lineOf(200, { roles: null }, ['roles', 'tier'])).toBe(
      '200 roles=null tier=absent'
    );
  });
});
