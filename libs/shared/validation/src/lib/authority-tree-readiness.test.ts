import { describe, expect, it } from 'vitest';

import {
  type AuthorityTreeClient,
  authorityTreeReadiness,
  type AuthorityTreeRule,
} from './authority-tree-readiness';

/** What the Authority Tree means for a client (ADR-014, issue #1660). */

const TOKEN_EXCHANGE = 'urn:ietf:params:oauth:grant-type:token-exchange';

/** An agent client with no mode that no rule of the server's stops. */
const client = (
  settings: Partial<AuthorityTreeClient> = {}
): AuthorityTreeClient => ({
  isAgent: true,
  maxAgentMode: null,
  grantTypes: ['client_credentials'],
  scopes: [],
  ...settings,
});

const noExec: AuthorityTreeRule = ({ maxAgentMode }) =>
  maxAgentMode === 'exec' ? { name: 'no-exec', message: 'exec' } : null;
const noMode: AuthorityTreeRule = ({ maxAgentMode }) =>
  maxAgentMode === null ? { name: 'no-mode', message: 'none' } : null;

describe('authorityTreeReadiness', () => {
  it('has nothing to say of a client that is no agent, whatever its mode', () => {
    for (const maxAgentMode of [null, 'exec']) {
      expect(
        authorityTreeReadiness(client({ isAgent: false, maxAgentMode }), [
          noExec,
          noMode,
        ])
      ).toBeNull();
    }
  });

  it('tells an agent type from an agent client without a mode', () => {
    expect(
      authorityTreeReadiness(client({ maxAgentMode: 'readonly' }))
    ).toEqual({ kind: 'agent-type', problems: [] });
    expect(authorityTreeReadiness(client())).toEqual({
      kind: 'agent-without-mode',
      problems: [],
    });
  });

  it('names the problem of each rule the client breaks, in the order of the rules', () => {
    const rules = [noMode, noExec, () => ({ name: 'always', message: 'yes' })];
    expect(
      authorityTreeReadiness(client({ maxAgentMode: 'exec' }), rules)?.problems
    ).toEqual([
      { name: 'no-exec', message: 'exec' },
      { name: 'always', message: 'yes' },
    ]);
  });

  // #753, GATE 4d: a delegated token holds only scopes its agent is registered for.
  describe('an agent client that may exchange tokens', () => {
    const problemsOf = (settings: Partial<AuthorityTreeClient>) =>
      authorityTreeReadiness(client(settings))?.problems.map(
        ({ name }) => name
      );
    const grantTypes = ['client_credentials', TOKEN_EXCHANGE];

    it.each([null, 'readonly'])(
      'has a problem while it is registered for no scope, with the mode %s',
      (maxAgentMode) => {
        expect(problemsOf({ grantTypes, scopes: [], maxAgentMode })).toEqual([
          'exchange-without-scopes',
        ]);
      }
    );

    it('has none once it is registered for a scope', () => {
      expect(problemsOf({ grantTypes, scopes: ['read:docs'] })).toEqual([]);
    });

    it('is the only one the rule is about', () => {
      expect(problemsOf({ scopes: [] })).toEqual([]);
      expect(
        authorityTreeReadiness(client({ isAgent: false, grantTypes }))
      ).toBeNull();
    });
  });
});
