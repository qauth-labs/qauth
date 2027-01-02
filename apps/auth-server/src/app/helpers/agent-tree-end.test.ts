import type { FastifyInstance } from 'fastify';
import { describe, expect, it, vi } from 'vitest';

import {
  denylistAgent,
  denylistTree,
  endTree,
  endTreeCounted,
} from './agent-tree-end';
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

describe('endTreeCounted', () => {
  const ENDING = {
    ...TREE,
    endedBy: 'user:user-1',
    reason: 'owner_revocation',
  } as const;

  /** What it gives when the walk marks `marked` tokens, and the calls it made, in order. */
  async function counted(marked: number) {
    const calls: [string, unknown][] = [];
    const called =
      <T>(what: string, answer: T) =>
      async (of: unknown) => {
        calls.push([what, of]);
        return answer;
      };
    const fastify = {
      repositories: {
        refreshTokens: { lockForRevocation: called('lock', undefined) },
        agentTokenLedger: {
          endTree: called('end', marked),
          describeEnd: called('describe', { nodes: 2, lastExpiresAt: NOW }),
        },
      },
    } as unknown as FastifyInstance;
    vi.spyOn(Date, 'now').mockReturnValue(NOW);
    const ended = await endTreeCounted(
      fastify,
      { userId: 'user-1', ...ENDING },
      {} as EventTransaction
    );
    vi.restoreAllMocks();
    return { calls, ended };
  }

  it('counts what the walk marked, by the time it marked it with, all under the lock of the person', async () => {
    const at = { ...ENDING, at: NOW };
    expect(await counted(3)).toEqual({
      ended: { nodes: 2, lastExpiresAt: NOW },
      calls: [
        ['lock', 'user-1'],
        ['end', at],
        ['describe', at],
      ],
    });
  });

  it('counts nothing where the walk marked nothing', async () => {
    const { calls, ended } = await counted(0);
    expect(ended).toEqual({ nodes: 0, lastExpiresAt: null });
    expect(calls.map(([what]) => what)).toEqual(['lock', 'end']);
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

describe('denylistAgent (#1704)', () => {
  it('asks for the revoked tokens of the agent alone, and logs which agent when the cache fails', async () => {
    const agent = { realmId: TREE.realmId, agentId: 'agent-1' };
    const listRevokedOfAgent = vi.fn(async () => []);
    const error = vi.fn();
    const fastify = {
      redis: {
        pipeline: () => {
          throw new Error('Connection is closed.');
        },
      },
      log: { error },
      repositories: { agentTokenLedger: { listRevokedOfAgent } },
    } as unknown as FastifyInstance;

    await denylistAgent(fastify, agent);
    expect(listRevokedOfAgent).toHaveBeenCalledExactlyOnceWith(
      expect.objectContaining({ agent })
    );

    listRevokedOfAgent.mockResolvedValueOnce([
      {
        jti: 'jti-1',
        realmId: TREE.realmId,
        clientId: 'agent',
        expiresAt: Date.now() + 1500,
      },
    ] as never);
    await expect(denylistAgent(fastify, agent)).rejects.toMatchObject({
      statusCode: 503,
      retryAfterSeconds: 5,
    });
    expect(error).toHaveBeenCalledWith(
      expect.objectContaining(agent),
      expect.stringContaining('agent-denylist-repair')
    );
  });
});
