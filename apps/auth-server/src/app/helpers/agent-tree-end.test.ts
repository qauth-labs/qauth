import type { FastifyInstance } from 'fastify';
import { describe, expect, it, vi } from 'vitest';

import { denylistTree, endTree } from './agent-tree-end';
import type { EventTransaction } from './user-events';

/**
 * How an end in an Authority Tree is made and how it reaches the denylist (ADR-014
 * §6, #1702). What the walk ends is SQL, in the repository's own suite; what the
 * revocation endpoint makes of it is in `routes/oauth/revoke.test.ts`.
 */

const NOW = 1_800_000_000_000;
const TREE = { realmId: 'realm-1', treeId: 'tree-1' };

describe('endTree', () => {
  it('takes the token lock of the person before it touches the tree, in the same transaction', async () => {
    const tx = {} as EventTransaction;
    const calls: unknown[][] = [];
    const fastify = {
      repositories: {
        refreshTokens: {
          lockForRevocation: async (...args: unknown[]) => {
            calls.push(['lock', ...args]);
          },
        },
        agentTokenLedger: {
          endTree: async (...args: unknown[]) => {
            calls.push(['end', ...args]);
            return 3;
          },
        },
      },
    } as unknown as FastifyInstance;
    const ending = {
      ...TREE,
      nodeId: 'node-1',
      jti: 'jti-1',
      endedBy: 'client:agent',
      reason: 'client_revocation',
    } as const;

    expect(await endTree(fastify, { userId: 'user-1', ...ending }, tx)).toBe(3);

    expect(calls).toEqual([
      ['lock', 'user-1', tx],
      ['end', ending, tx],
    ]);
  });
});

describe('denylistTree', () => {
  it.each([
    ['an entry fails', async () => [[new Error('READONLY'), undefined]]],
    [
      'the pipeline does',
      async () => {
        throw new Error('Connection is closed.');
      },
    ],
  ])(
    'asks to try again in five seconds when %s, and logs the tree',
    async (_, exec) => {
      vi.spyOn(Date, 'now').mockReturnValue(NOW);
      const error = vi.fn();
      const fastify = {
        redis: { pipeline: () => ({ setex: vi.fn(), exec }) },
        log: { error },
        repositories: {
          agentTokenLedger: {
            listRevoked: async () => [
              {
                jti: 'jti-1',
                realmId: TREE.realmId,
                clientId: 'agent',
                expiresAt: NOW + 1500,
              },
            ],
          },
        },
      } as unknown as FastifyInstance;

      await expect(denylistTree(fastify, TREE)).rejects.toMatchObject({
        statusCode: 503,
        retryAfterSeconds: 5,
        details: { reason: 'token_denylist_unavailable' },
      });

      expect(error).toHaveBeenCalledWith(
        expect.objectContaining(TREE),
        expect.stringContaining('agent-denylist-repair')
      );
      vi.restoreAllMocks();
    }
  );
});
