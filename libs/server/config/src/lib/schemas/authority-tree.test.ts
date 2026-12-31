import { describe, expect, it } from 'vitest';

import { authorityTreeEnvSchema } from './authority-tree';

/** The Authority Tree's switch (ADR-014 "Decision", issue #1660) and its ledger's retention (#1672). */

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

  it('keeps the ledger 90 days by default, and takes whole days from 1 to ten years', () => {
    const days = (env: Record<string, string>) =>
      authorityTreeEnvSchema.parse(env).AGENT_LEDGER_RETENTION_DAYS;
    expect(days({})).toBe(90);
    expect(days({ AGENT_LEDGER_RETENTION_DAYS: '1' })).toBe(1);
    expect(days({ AGENT_LEDGER_RETENTION_DAYS: '3650' })).toBe(3650);
  });

  it.each(['0', '3651', '1.5', '-1', 'ninety', ''])(
    'refuses a retention of "%s"',
    (value) => {
      const result = authorityTreeEnvSchema.safeParse({
        AGENT_LEDGER_RETENTION_DAYS: value,
      });
      expect(result.success).toBe(false);
      expect(result.error?.issues.map((issue) => issue.path)).toEqual([
        ['AGENT_LEDGER_RETENTION_DAYS'],
      ]);
    }
  );
});
