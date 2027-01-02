import type { FastifyInstance } from 'fastify';
import { describe, expect, it, vi } from 'vitest';

import { DENYLIST_PAGE_SIZE, denylistRevoked } from './agent-denylist';

/**
 * How the ended tokens of a tree reach the denylist (ADR-014 §6, #1702). Which
 * tokens the ledger lists is SQL, in the repository's own suite.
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
  const fastify = {
    redis: { pipeline },
    repositories: { agentTokenLedger: { listRevoked } },
  } as unknown as FastifyInstance;
  return { fastify, listRevoked, setex, pipeline };
}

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
