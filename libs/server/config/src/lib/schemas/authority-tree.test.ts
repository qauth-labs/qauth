import { describe, expect, it } from 'vitest';

import { authorityTreeEnvSchema } from './authority-tree';

/** The Authority Tree's switch (ADR-014 "Decision", issue #1660). */

const parse = (env: Record<string, string>) =>
  authorityTreeEnvSchema.parse(env).AUTHORITY_TREE_ENABLED;

describe('authorityTreeEnvSchema', () => {
  it('is off when unset or blank, and false is accepted', () => {
    expect(parse({})).toBe(false);
    expect(parse({ AUTHORITY_TREE_ENABLED: '' })).toBe(false);
    expect(parse({ AUTHORITY_TREE_ENABLED: ' ' })).toBe(false);
    expect(parse({ AUTHORITY_TREE_ENABLED: 'false' })).toBe(false);
  });

  it('turns on with true', () => {
    expect(parse({ AUTHORITY_TREE_ENABLED: 'true' })).toBe(true);
  });

  it.each(['1', 'yes', 'TRUE', 'on'])('refuses %s', (value) => {
    const result = authorityTreeEnvSchema.safeParse({
      AUTHORITY_TREE_ENABLED: value,
    });
    expect(result.success).toBe(false);
    expect(result.error?.issues.map((issue) => issue.path)).toEqual([
      ['AUTHORITY_TREE_ENABLED'],
    ]);
  });
});
