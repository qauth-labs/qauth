import { beforeEach, describe, expect, it, vi } from 'vitest';

const env = vi.hoisted(() => ({ AUTHORITY_TREE_ENABLED: true }));
vi.mock('../../config/env', () => ({ env }));

import { treesAtOwnSignOut } from './sign-out-trees';

describe('what a sign-out does to the person’s agents (ADR-014 decision 1, #1726)', () => {
  beforeEach(() => {
    env.AUTHORITY_TREE_ENABLED = true;
  });

  it('spares them at the person’s own sign-out', () => {
    expect(treesAtOwnSignOut()).toEqual({ trees: 'spare' });
    expect(treesAtOwnSignOut({})).toEqual({ trees: 'spare' });
  });

  it('ends them when someone else signs the person out', () => {
    const act = { sub: 'an-admin', iss: 'https://auth.example.com/operator' };
    expect(treesAtOwnSignOut({ act })).toEqual({ trees: 'end' });
  });

  it('ends them while the Authority Tree is off', () => {
    env.AUTHORITY_TREE_ENABLED = false;
    expect(treesAtOwnSignOut()).toEqual({ trees: 'end' });
  });
});
