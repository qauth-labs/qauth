import type { FastifyInstance } from 'fastify';
import { describe, expect, it, vi } from 'vitest';

import {
  DENYLIST_PAGE_SIZE,
  denylistRevoked,
  denylistTree,
  endTree,
} from './agent-tree-end';
import type { EventTransaction } from './user-events';

/**
 * How an end in an Authority Tree is made and how it reaches the denylist (ADR-014
 * §6, #1702). What the walk ends is SQL, in the repository's own suite; what the
 * revocation endpoint makes of it is in `routes/oauth/revoke.test.ts`.
 */

const NOW = 1_800_000_000_000;
const TREE = { realmId: 'realm-1', treeId: 'tree-1' };

const revoked = (count: number, from = 0) =>
  Array.from({ length: count }, (_, i) => ({
    jti: `jti-${from + i}`,
    realmId: TREE.realmId,
    clientId: 'agent',
    expiresAt: NOW + 1500,
  }));

/** A server whose ledger lists `pages`, one after the other. */
function setup(
  pages: ReturnType<typeof revoked>[] = [],
  exec: () => Promise<unknown> = async () => []
) {
  const listRevoked = vi.fn(async (_page: unknown) => pages.shift() ?? []);
  const setex = vi.fn();
  const pipeline = vi.fn(() => ({ setex, exec }));
  const error = vi.fn();
  const fastify = {
    redis: { pipeline },
    log: { error },
    repositories: { agentTokenLedger: { listRevoked } },
  } as unknown as FastifyInstance;
  return { fastify, listRevoked, setex, pipeline, error };
}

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

describe('denylistRevoked', () => {
  it('puts each token on the denylist for the rest of its life, with its owner, a page in a pipeline', async () => {
    const first = revoked(DENYLIST_PAGE_SIZE);
    const { fastify, listRevoked, setex, pipeline } = setup([
      first,
      revoked(1, DENYLIST_PAGE_SIZE),
    ]);

    expect(await denylistRevoked(fastify, { now: NOW, tree: TREE })).toBe(
      DENYLIST_PAGE_SIZE + 1
    );

    expect(listRevoked.mock.calls).toEqual(
      [undefined, first.at(-1)].map((after) => [
        { now: NOW, tree: TREE, after, limit: DENYLIST_PAGE_SIZE },
      ])
    );
    expect(pipeline).toHaveBeenCalledTimes(2);
    expect(setex).toHaveBeenCalledTimes(DENYLIST_PAGE_SIZE + 1);
    expect(setex).toHaveBeenLastCalledWith(
      `revoked-access-token:jti-${DENYLIST_PAGE_SIZE}`,
      2,
      JSON.stringify({ realmId: TREE.realmId, clientId: 'agent' })
    );
  });

  it('stops between two pages once it is told to', async () => {
    const stop = new AbortController();
    const { fastify, listRevoked } = setup(
      [revoked(DENYLIST_PAGE_SIZE), revoked(1)],
      async () => {
        stop.abort(new Error('shutdown'));
        return [];
      }
    );
    await expect(
      denylistRevoked(fastify, { now: NOW, signal: stop.signal })
    ).rejects.toThrow('shutdown');
    expect(listRevoked).toHaveBeenCalledOnce();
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
      const { fastify, error } = setup([revoked(1)], exec);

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
