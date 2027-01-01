import { describe, expect, it } from 'vitest';

import {
  AGENT_MODES,
  AGENT_TYPE_GRANT_TYPES,
  isAgentType,
  isAgentTypeGrant,
} from './agent-type';

/** What an agent type is, and which grants it may use (ADR-014 §1, #1673). */

describe('isAgentType', () => {
  it.each(AGENT_MODES)('is an agent client with the mode %s', (maxAgentMode) =>
    expect(isAgentType({ isAgent: true, maxAgentMode })).toBe(true)
  );

  it.each([
    ['no client', undefined],
    ['null', null],
    ['a client that says nothing', {}],
    ['an agent client without a mode', { isAgent: true, maxAgentMode: null }],
    ['an agent client whose mode was not read', { isAgent: true }],
    ['a mode this release does not know', { isAgent: true, maxAgentMode: 'x' }],
    ['a mode in capitals', { isAgent: true, maxAgentMode: 'EXEC' }],
    ['a mode on a client that is no agent', { maxAgentMode: 'exec' }],
    ['the same, said', { isAgent: false, maxAgentMode: 'exec' }],
    ['a truthy isAgent', { isAgent: 1 as never, maxAgentMode: 'exec' }],
  ])('is not %s', (_what, client) => {
    expect(isAgentType(client)).toBe(false);
  });
});

describe('isAgentTypeGrant', () => {
  it('allows the grants a tree uses, and no other', () => {
    expect(AGENT_TYPE_GRANT_TYPES).toEqual([
      'authorization_code',
      'refresh_token',
      'urn:ietf:params:oauth:grant-type:token-exchange',
    ]);
    expect(AGENT_TYPE_GRANT_TYPES.every(isAgentTypeGrant)).toBe(true);
    for (const grant of [
      'client_credentials',
      'urn:ietf:params:oauth:grant-type:jwt-bearer',
      'urn:ietf:params:oauth:grant-type:device_code',
      'urn:openid:params:grant-type:ciba',
      'a_grant_of_a_later_release',
      '',
    ]) {
      expect(isAgentTypeGrant(grant), grant).toBe(false);
    }
  });
});
