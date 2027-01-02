import { CREDENTIAL_SERVICE_AUDIENCE } from '@qauth-labs/shared-validation';
import { describe, expect, it } from 'vitest';

import { authorityTreeEnvSchema } from './authority-tree';

/**
 * The Authority Tree's switch (ADR-014 "Decision", issue #1660), its ledger's
 * retention (#1672), the resources that get a bearer leaf (§3, #1691), the most
 * nodes of a tree (#1694) and the resources with a revocation window of their own
 * (§6, #1703).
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

  it('lets a tree have 200 live nodes by default, and takes whole numbers from 1 to 1000', () => {
    const nodes = (env: Record<string, string>) =>
      authorityTreeEnvSchema.parse(env).AGENT_TREE_MAX_LIVE_NODES;
    expect(nodes({})).toBe(200);
    expect(nodes({ AGENT_TREE_MAX_LIVE_NODES: '1' })).toBe(1);
    expect(nodes({ AGENT_TREE_MAX_LIVE_NODES: '1000' })).toBe(1000);
  });

  it.each(['0', '1001', '2.5', '-1', 'many', ''])(
    'refuses "%s" as the most live nodes of a tree',
    (value) => {
      const result = authorityTreeEnvSchema.safeParse({
        AGENT_TREE_MAX_LIVE_NODES: value,
      });
      expect(result.success).toBe(false);
      expect(result.error?.issues.map((issue) => issue.path)).toEqual([
        ['AGENT_TREE_MAX_LIVE_NODES'],
      ]);
    }
  );

  it('takes a report of an action up to 300 seconds old by default, and whole seconds from a minute to an hour', () => {
    const seconds = (env: Record<string, string>) =>
      authorityTreeEnvSchema.parse(env).AGENT_EVENT_WINDOW;
    expect(seconds({})).toBe(300);
    expect(seconds({ AGENT_EVENT_WINDOW: '60' })).toBe(60);
    expect(seconds({ AGENT_EVENT_WINDOW: '3600' })).toBe(3600);
  });

  it.each(['59', '3601', '90.5', '-60', 'a minute', ''])(
    'refuses a window of "%s" seconds for a report',
    (value) => {
      const result = authorityTreeEnvSchema.safeParse({
        AGENT_EVENT_WINDOW: value,
      });
      expect(result.success).toBe(false);
      expect(result.error?.issues.map((issue) => issue.path)).toEqual([
        ['AGENT_EVENT_WINDOW'],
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
    // The credential service makes a credential of a token that only its holder can
    // use: one that a copy is enough for stops the boot (ADR-014 §9, #1716).
    [CREDENTIAL_SERVICE_AUDIENCE, 'is a QAuth API audience'],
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

  const windows = (value: string) =>
    authorityTreeEnvSchema.parse({ AGENT_RESOURCE_REVOCATION_WINDOWS: value })
      .AGENT_RESOURCE_REVOCATION_WINDOWS;

  it('gives no resource a window of its own when unset or blank', () => {
    expect(
      authorityTreeEnvSchema.parse({}).AGENT_RESOURCE_REVOCATION_WINDOWS
    ).toEqual([]);
    for (const value of ['', ' ', ' , \n'])
      expect(windows(value), JSON.stringify(value)).toEqual([]);
  });

  it('takes resources separated by spaces or commas, as written, for the seconds after the last | or for 300', () => {
    expect(
      windows(
        'https://r.example/mcp|60, https://R.example/mcp/\nurn:example:db|10,https://r.example|900 https://r.example/a|b|120'
      )
    ).toEqual([
      { resource: 'https://r.example/mcp', seconds: 60 },
      { resource: 'https://R.example/mcp/', seconds: 300 },
      { resource: 'urn:example:db', seconds: 10 },
      { resource: 'https://r.example', seconds: 900 },
      { resource: 'https://r.example/a|b', seconds: 120 },
    ]);
  });

  const NO_SECONDS =
    'has no whole number of seconds from 10 to 900 after its last |';
  it.each([
    ['not-a-uri', 'is not an absolute URI'],
    ['not-a-uri|60', 'is not an absolute URI'],
    ['|60', 'is empty'],
    ['https://r.example/#x', 'has a fragment'],
    ['https://r.example/#x|60', 'has a fragment'],
    ['urn:qauth:aud:account:v1-rc.1|60', 'is a QAuth API audience'],
    ['https://r.example|5', NO_SECONDS],
    ['https://r.example|9', NO_SECONDS],
    ['https://r.example|901', NO_SECONDS],
    ['https://r.example|x', NO_SECONDS],
    ['https://r.example|', NO_SECONDS],
    ['https://r.example|60.5', NO_SECONDS],
    ['https://r.example|6e1', NO_SECONDS],
    ['https://r.example|-60', NO_SECONDS],
    ['https://fine.example', 'lists a resource twice'],
    ['https://fine.example|60', 'lists a resource twice'],
  ])('refuses the revocation window %s, and names it', (entry, problem) => {
    const result = authorityTreeEnvSchema.safeParse({
      AGENT_RESOURCE_REVOCATION_WINDOWS: `https://fine.example ${entry}`,
    });
    expect(result.success).toBe(false);
    expect(
      result.error?.issues.map(({ path, message }) => [path, message])
    ).toEqual([
      [
        ['AGENT_RESOURCE_REVOCATION_WINDOWS'],
        expect.stringContaining(`${entry} ${problem}`),
      ],
    ]);
  });
});
