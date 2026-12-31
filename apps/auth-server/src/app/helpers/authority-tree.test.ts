import { describe, expect, it } from 'vitest';

import { codeStartsTree, treeIdFor } from './authority-tree';

const TREE = '6f1c2a7e-3b4d-4e5f-9a6b-7c8d9e0f1a2b';

describe('treeIdFor (ADR-014 §1, #1679)', () => {
  it('goes on with the tree it is given', () => {
    expect(treeIdFor(TREE)).toBe(TREE);
  });

  it('starts a new tree each time it is given none, named by a random UUID', () => {
    const first = treeIdFor();
    expect(first).toMatch(
      /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/
    );
    expect(treeIdFor(undefined)).not.toBe(first);
  });
});

describe('codeStartsTree (ADR-014 §1, #1679)', () => {
  const approved = { agentClient: true, consentBasis: 'user' } as const;

  it('takes a code the person approved for an agent that is still one', () => {
    expect(codeStartsTree(approved, { isAgent: true })).toBe(true);
  });

  it.each([
    [
      'a client that is an agent only since the approval',
      { ...approved, agentClient: false },
      { isAgent: true },
    ],
    ['a client that is no agent any more', { ...approved }, { isAgent: false }],
    [
      'a consent that was not the person’s own',
      { ...approved, consentBasis: 'administrative' as const },
      { isAgent: true },
    ],
    [
      'a client that is no agent',
      { ...approved, agentClient: false },
      { isAgent: false },
    ],
  ])('refuses %s', (_case, code, client) => {
    expect(codeStartsTree(code, client)).toBe(false);
  });
});
