import { describe, expect, it } from 'vitest';

import { authorityTreeEnvSchema } from './authority-tree';

/**
 * The Authority Tree's switch (ADR-014 "Decision", issue #1660), its ledger's
 * retention (#1672) and the resources that get a bearer leaf (§3, #1691).
 */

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

  const resources = (value: string) =>
    authorityTreeEnvSchema.parse({ AGENT_BEARER_LEAF_RESOURCES: value })
      .AGENT_BEARER_LEAF_RESOURCES;

  it('lists no bearer resource when unset or blank', () => {
    expect(
      authorityTreeEnvSchema.parse({}).AGENT_BEARER_LEAF_RESOURCES
    ).toEqual([]);
    for (const value of ['', ' ', ' , \n'])
      expect(resources(value), JSON.stringify(value)).toEqual([]);
  });

  it('takes resources separated by spaces or commas, each once and as written', () => {
    expect(
      resources(
        'https://r.example/mcp, https://R.example/mcp/\nurn:example:db,https://r.example/mcp'
      )
    ).toEqual([
      'https://r.example/mcp',
      'https://R.example/mcp/',
      'urn:example:db',
    ]);
  });

  it.each([
    ['not-a-uri', 'is not an absolute URI'],
    ['/mcp', 'is not an absolute URI'],
    ['https://r.example/#x', 'has a fragment'],
    ['https://r.example/#', 'has a fragment'],
    ['urn:qauth:aud:account:v1-rc.1', 'is a QAuth API audience'],
    ['URN:QAuth:aud:anything', 'is a QAuth API audience'],
  ])('refuses the bearer resource %s, and names it', (value, problem) => {
    const result = authorityTreeEnvSchema.safeParse({
      AGENT_BEARER_LEAF_RESOURCES: `https://fine.example ${value}`,
    });
    expect(result.success).toBe(false);
    expect(
      result.error?.issues.map(({ path, message }) => [path, message])
    ).toEqual([
      [
        ['AGENT_BEARER_LEAF_RESOURCES'],
        expect.stringContaining(`${value} ${problem}`),
      ],
    ]);
  });
});
