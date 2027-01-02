import type { FastifyInstance } from 'fastify';
import { describe, expect, it, vi } from 'vitest';

import {
  endEveryTree,
  endTree,
  endTreeCounted,
  settleAgent,
  settlePerson,
  settleTree,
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
    expect(await counted(3)).toEqual({
      ended: { nodes: 2, lastExpiresAt: NOW },
      calls: [
        ['lock', 'user-1'],
        ['end', { ...ENDING, at: NOW }],
        [
          'describe',
          {
            realmId: TREE.realmId,
            treeIds: [TREE.treeId],
            endedBy: ENDING.endedBy,
            at: NOW,
          },
        ],
      ],
    });
  });

  it('counts nothing where the walk marked nothing', async () => {
    const { calls, ended } = await counted(0);
    expect(ended).toEqual({ nodes: 0, lastExpiresAt: null });
    expect(calls.map(([what]) => what)).toEqual(['lock', 'end']);
  });
});

describe('endEveryTree', () => {
  it('takes its locks in the order every other writer does, and keeps a time it read under the lock of the person', async () => {
    const tx = {} as EventTransaction;
    const calls: unknown[][] = [];
    let now = NOW;
    const noted =
      <T>(what: string, answer: T) =>
      async (...args: unknown[]) => {
        expect(args.pop()).toBe(tx);
        calls.push([what, ...args]);
        // Every step takes a second, such as a wait for the lock.
        now += 1000;
        return answer;
      };
    const fastify = {
      repositories: {
        users: {
          lockForAgentSessionsRevoked: noted('lock account', undefined),
          recordAgentSessionsRevoked: noted('record', undefined),
        },
        refreshTokens: {
          lockForRevocation: noted('lock person', undefined),
          lockClientsForRevocation: noted('lock clients', undefined),
          revokeAgentFamiliesOutsideTrees: noted('families', 1),
        },
        agentTokenLedger: {
          endTreesOf: noted('trees', {
            trees: 3,
            nodes: 7,
            lastExpiresAt: NOW + 9,
          }),
        },
      },
    } as unknown as FastifyInstance;
    vi.spyOn(Date, 'now').mockImplementation(() => now);
    const person = { realmId: 'realm-1', userId: 'user-1' };
    const ending = {
      ...person,
      endedBy: 'user:user-1',
      reason: 'owner_revocation',
    } as const;

    const ended = await endEveryTree(fastify, ending, tx);
    vi.restoreAllMocks();

    const at = NOW + 2000;
    expect(calls).toEqual([
      ['lock account', 'realm-1', 'user-1'],
      ['lock person', 'user-1'],
      ['record', 'realm-1', 'user-1', at],
      ['lock clients', 'user-1'],
      ['families', 'user-1', 'owner_revocation'],
      ['trees', { ...ending, at }],
    ]);
    expect(ended).toEqual({
      trees: 3,
      nodes: 7,
      lastExpiresAt: NOW + 9,
      families: 1,
    });
  });
});

describe('settlePerson', () => {
  it('lists the ended tokens and the ends of every tree of the person, and of nobody else', async () => {
    const listRevoked = vi.fn(async () => []);
    const listUnannounced = vi.fn(async () => []);
    const person = { realmId: 'realm-1', userId: 'user-1' };
    await settlePerson(
      {
        repositories: { agentTokenLedger: { listRevoked, listUnannounced } },
      } as unknown as FastifyInstance,
      person
    );
    for (const list of [listRevoked, listUnannounced]) {
      expect(list).toHaveBeenCalledExactlyOnceWith(
        expect.objectContaining({ person })
      );
      expect(list).toHaveBeenCalledWith(
        expect.not.objectContaining({ tree: expect.anything() })
      );
    }
  });
});

describe('settleTree', () => {
  it('writes the denylist first, and then tells of the end', async () => {
    const calls: string[] = [];
    const listed = (what: string) => async (page: unknown) => {
      calls.push(what);
      expect(page).toMatchObject({ tree: TREE });
      return [];
    };
    await settleTree(
      {
        repositories: {
          agentTokenLedger: {
            listRevoked: listed('denylist'),
            listUnannounced: listed('announce'),
          },
        },
      } as unknown as FastifyInstance,
      TREE
    );
    expect(calls).toEqual(['denylist', 'announce']);
  });

  it.each([
    ['an entry fails', async () => [[new Error('READONLY'), undefined]]],
    [
      'the pipeline does',
      async () => {
        throw new Error('Connection is closed.');
      },
    ],
  ])(
    'asks to try again in five seconds when %s, logs the tree and tells of the end all the same',
    async (_, exec) => {
      vi.spyOn(Date, 'now').mockReturnValue(NOW);
      const error = vi.fn();
      const listUnannounced = vi.fn(async () => []);
      const fastify = {
        redis: { pipeline: () => ({ setex: vi.fn(), exec }) },
        log: { error },
        repositories: {
          agentTokenLedger: {
            listUnannounced,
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

      await expect(settleTree(fastify, TREE)).rejects.toMatchObject({
        statusCode: 503,
        retryAfterSeconds: 5,
        details: { reason: 'token_denylist_unavailable' },
      });

      expect(error).toHaveBeenCalledWith(
        expect.objectContaining(TREE),
        expect.stringContaining('agent-denylist-repair')
      );
      expect(listUnannounced).toHaveBeenCalledOnce();
      vi.restoreAllMocks();
    }
  );
});

describe('settleAgent (#1704)', () => {
  const AGENT = { realmId: TREE.realmId, agentId: 'agent-1' };
  const OWNED = { ...AGENT, ownerUserId: 'user-1' };

  it('lists the ended tokens of the agent alone, and then the ends of its owner, whose record names no agent', async () => {
    const calls: unknown[] = [];
    const listed = (what: string) => async (page: object) => {
      calls.push([what, page]);
      return [];
    };
    await settleAgent(
      {
        repositories: {
          agentTokenLedger: {
            listRevokedOfAgent: listed('denylist'),
            listUnannounced: listed('announce'),
          },
        },
      } as unknown as FastifyInstance,
      OWNED
    );
    expect(calls).toEqual([
      ['denylist', expect.objectContaining({ agent: AGENT })],
      [
        'announce',
        expect.objectContaining({
          person: { realmId: TREE.realmId, userId: 'user-1' },
        }),
      ],
    ]);
  });

  it('logs which agent it was when the cache fails, and tells of the ends all the same', async () => {
    const error = vi.fn();
    const listUnannounced = vi.fn(async () => []);
    const fastify = {
      redis: {
        pipeline: () => {
          throw new Error('Connection is closed.');
        },
      },
      log: { error },
      repositories: {
        agentTokenLedger: {
          listUnannounced,
          listRevokedOfAgent: async () => [
            {
              jti: 'jti-1',
              realmId: TREE.realmId,
              clientId: 'agent',
              expiresAt: Date.now() + 1500,
            },
          ],
        },
      },
    } as unknown as FastifyInstance;

    await expect(settleAgent(fastify, OWNED)).rejects.toMatchObject({
      statusCode: 503,
      retryAfterSeconds: 5,
    });
    expect(error).toHaveBeenCalledWith(
      expect.objectContaining(AGENT),
      expect.stringContaining('agent-denylist-repair')
    );
    expect(listUnannounced).toHaveBeenCalledOnce();
  });
});
