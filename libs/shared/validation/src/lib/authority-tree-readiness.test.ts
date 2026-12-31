import { describe, expect, it } from 'vitest';

import {
  AUTHORITY_TREE_RULES,
  authorityTreeReadiness,
  type AuthorityTreeRule,
} from './authority-tree-readiness';

/** What the Authority Tree means for a client (ADR-014, issue #1660). */

const noExec: AuthorityTreeRule = ({ maxAgentMode }) =>
  maxAgentMode === 'exec' ? { name: 'no-exec', message: 'exec' } : null;
const noMode: AuthorityTreeRule = ({ maxAgentMode }) =>
  maxAgentMode === null ? { name: 'no-mode', message: 'none' } : null;

describe('authorityTreeReadiness', () => {
  it('has nothing to say of a client that is no agent, whatever its mode', () => {
    for (const maxAgentMode of [null, 'exec']) {
      expect(
        authorityTreeReadiness({ isAgent: false, maxAgentMode }, [
          noExec,
          noMode,
        ])
      ).toBeNull();
    }
  });

  it('tells an agent type from an agent client without a mode', () => {
    expect(
      authorityTreeReadiness({ isAgent: true, maxAgentMode: 'readonly' })
    ).toEqual({ kind: 'agent-type', problems: [] });
    expect(
      authorityTreeReadiness({ isAgent: true, maxAgentMode: null })
    ).toEqual({ kind: 'agent-without-mode', problems: [] });
  });

  it('names the problem of each rule the client breaks, in the order of the rules', () => {
    const rules = [noMode, noExec, () => ({ name: 'always', message: 'yes' })];
    expect(
      authorityTreeReadiness({ isAgent: true, maxAgentMode: 'exec' }, rules)
        ?.problems
    ).toEqual([
      { name: 'no-exec', message: 'exec' },
      { name: 'always', message: 'yes' },
    ]);
  });

  it('finds no problem yet: no part of the tree that stops a client is built', () => {
    expect(AUTHORITY_TREE_RULES).toEqual([]);
  });
});
