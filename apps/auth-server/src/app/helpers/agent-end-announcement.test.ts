import { parseEvent } from '@qauth-labs/shared-events';
import type { FastifyInstance } from 'fastify';
import { afterEach, describe, expect, it, vi } from 'vitest';

import {
  type AnnouncedEnd,
  announceEnds,
  ANNOUNCEMENT_PAGE_SIZE,
  announceOwnEnds,
  eventsOfEnd,
} from './agent-end-announcement';

/**
 * What is told of an end in an Authority Tree, and that each is told of once (#1736).
 * Which rows are left and which tokens a node had is SQL, in the repository's own
 * suite; what a receiver gets is in `authority-tree-ssf.integration.test.ts`.
 */

const NOW = 1_800_000_000_000;
const REALM = '0192a000-0000-7000-8000-000000000001';
const USER = '0192a000-0000-7000-8000-0000000000b1';
const ADMIN = '0192a000-0000-7000-8000-0000000000b2';
const TREE = '0192a000-0000-4000-8000-0000000000e7';
const TOKENS = [
  '0192a000-0000-4000-8000-0000000000e8',
  '0192a000-0000-4000-8000-0000000000e9',
] as const;
const TREE_REVOKED = 'urn:qauth:event:agent.tree_revoked:v1-rc.0';
const NODE_REVOKED = 'urn:qauth:event:agent.node_revoked:v1-rc.0';

const treeEnd = (overrides: Partial<AnnouncedEnd> = {}): AnnouncedEnd => ({
  realmId: REALM,
  treeId: TREE,
  userId: USER,
  wholeTree: true,
  endedBy: `user:${USER}`,
  reason: 'owner_revocation',
  endedAt: NOW - 5000,
  nodeTokens: [],
  ...overrides,
});

afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
});

describe('eventsOfEnd', () => {
  it('is one event for a tree, about the person whose tree it is', () => {
    expect(eventsOfEnd(treeEnd())).toEqual([
      {
        type: TREE_REVOKED,
        realm: REALM,
        actor: { type: 'user', id: USER },
        subject: { type: 'user', id: USER },
        data: { treeId: TREE, endedBy: 'user', reason: 'owner_revocation' },
      },
    ]);
  });

  it('is one event for each token of a node, and none for a node without one', () => {
    const end = treeEnd({ wholeTree: false, nodeTokens: TOKENS });
    expect(eventsOfEnd(end).map(({ type, data }) => [type, data])).toEqual(
      TOKENS.map((jti) => [
        NODE_REVOKED,
        { treeId: TREE, jti, endedBy: 'user', reason: 'owner_revocation' },
      ])
    );
    expect(eventsOfEnd({ ...end, nodeTokens: [] })).toEqual([]);
  });

  it.each<[AnnouncedEnd['endedBy'], AnnouncedEnd['reason'], string, unknown]>([
    [`user:${USER}`, 'owner_revocation', 'user', { type: 'user', id: USER }],
    [`admin:${ADMIN}`, 'consent_revoked', 'admin', undefined],
    // A client's document URL has colons of its own.
    [
      'client:https://agent.example.com/client.json',
      'client_revocation',
      'client',
      { type: 'client', id: 'https://agent.example.com/client.json' },
    ],
    [`node:${TREE}`, 'node_revocation', 'node', undefined],
    ['system', 'replay_detected', 'system', { type: 'system' }],
    ['system', 'password_changed', 'system', { type: 'system' }],
    // The database ended the tree, and the person withdrew its consent.
    ['system', 'consent_revoked', 'user', { type: 'user', id: USER }],
    ['by hand' as never, 'unknown', 'system', { type: 'system' }],
  ])(
    'says by whose hand %s ended it, for %s: %s',
    (endedBy, reason, hand, actor) => {
      const [event] = eventsOfEnd(treeEnd({ endedBy, reason }));
      expect(event?.data).toEqual({ treeId: TREE, endedBy: hand, reason });
      expect(event?.actor).toEqual(actor);
      // What the event store takes.
      expect(() =>
        parseEvent({
          id: '0192a000-0000-7000-8000-00000000000a',
          time: new Date(NOW).toISOString(),
          category: 'user',
          ...event,
        })
      ).not.toThrow();
    }
  );

  it('repeats no text that someone wrote as the reason by hand', () => {
    const reason = 'password is hunter2' as never;
    expect(eventsOfEnd(treeEnd({ reason }))[0]?.data.reason).toBe('unknown');
  });
});

describe('announceEnds', () => {
  /** A ledger with `ends`, and an event store that keeps what a transaction commits. */
  function setup(
    ends: ReadonlyMap<string, AnnouncedEnd>,
    emit: (id: string) => void | Promise<void> = () => undefined
  ) {
    const marked = new Set<string>();
    const stored: { type: string; at: unknown }[] = [];
    const warn = vi.fn();
    const ids = [...ends.keys()];
    const listUnannounced = vi.fn(
      async ({
        after,
        limit,
      }: {
        after?: { id: string };
        limit: number;
        tree?: unknown;
      }) =>
        ids
          .slice(after === undefined ? 0 : ids.indexOf(after.id) + 1)
          .filter((id) => !marked.has(id))
          .slice(0, limit)
          .map((id) => ({ id, endedAt: NOW }))
    );
    const fastify = {
      db: {
        transaction: async (work: (tx: unknown) => Promise<unknown>) => {
          const tx = { mark: '', events: [] as typeof stored };
          const result = await work(tx);
          if (tx.mark !== '') marked.add(tx.mark);
          stored.push(...tx.events);
          return result;
        },
      },
      log: { warn },
      repositories: {
        agentTokenLedger: {
          listUnannounced,
          markAnnounced: async (
            id: string,
            at: number,
            tx: { mark: string }
          ) => {
            expect(at).toBe(NOW);
            if (marked.has(id)) return undefined;
            tx.mark = id;
            return ends.get(id);
          },
        },
        events: {
          emit: async (
            tx: { mark: string; events: typeof stored },
            { type }: { type: string },
            { at }: { at: number }
          ) => {
            await emit(tx.mark);
            tx.events.push({ type, at });
          },
        },
      },
    } as unknown as FastifyInstance;
    vi.spyOn(Date, 'now').mockReturnValue(NOW);
    return { fastify, marked, stored, listUnannounced, warn };
  }

  const always = () => true;
  const many = (count: number) =>
    new Map(
      Array.from({ length: count }, (_, n) => [`end-${n}`, treeEnd()] as const)
    );

  it('stores the events of each end at the time it ended, once', async () => {
    const { fastify, stored } = setup(
      new Map([
        ['end-1', treeEnd()],
        ['end-2', treeEnd({ wholeTree: false, nodeTokens: TOKENS })],
      ])
    );

    expect(await announceEnds(fastify, {}, always)).toBe(2);
    expect(await announceEnds(fastify, {}, always)).toBe(0);

    expect(stored).toEqual([
      { type: TREE_REVOKED, at: NOW - 5000 },
      { type: NODE_REVOKED, at: NOW - 5000 },
      { type: NODE_REVOKED, at: NOW - 5000 },
    ]);
  });

  it('marks no end whose events could not be stored, tells of the others, and says so', async () => {
    const failure = new Error('no event');
    const { fastify, marked, stored } = setup(
      new Map([
        ['end-1', treeEnd({ wholeTree: false, nodeTokens: TOKENS })],
        ['end-2', treeEnd()],
      ]),
      (id) => {
        if (id === 'end-1') throw failure;
      }
    );

    await expect(announceEnds(fastify, {}, always)).rejects.toMatchObject({
      message: expect.stringContaining('1 end(s)'),
      cause: failure,
    });

    expect([...marked]).toEqual(['end-2']);
    expect(stored).toEqual([{ type: TREE_REVOKED, at: NOW - 5000 }]);
  });

  it('counts no end that another call told of meanwhile', async () => {
    const { fastify, marked, stored } = setup(many(2));
    const told = await announceEnds(fastify, {}, () => {
      marked.add('end-1');
      return true;
    });
    expect(told).toBe(1);
    expect(stored).toHaveLength(1);
  });

  it('reads page after page to the end, or until it may not go on', async () => {
    const ends = many(2 * ANNOUNCEMENT_PAGE_SIZE + 1);
    const all = setup(ends);
    expect(await announceEnds(all.fastify, {}, always)).toBe(ends.size);
    expect(all.listUnannounced).toHaveBeenCalledTimes(3);

    const some = setup(ends);
    let left = 5;
    expect(await announceEnds(some.fastify, {}, () => left-- > 0)).toBe(5);
    expect(some.listUnannounced).toHaveBeenCalledOnce();
  });

  describe('for the request that ended something', () => {
    const tree = { realmId: REALM, treeId: TREE };
    const own = [{ tree }];

    it('asks for its own ends alone, and leaves what is over a page to the job', async () => {
      const { fastify, stored, listUnannounced, warn } = setup(
        many(ANNOUNCEMENT_PAGE_SIZE + 20)
      );

      // Of two trees, and the first has more than a page.
      await announceOwnEnds(fastify, [
        ...own,
        { tree: { ...tree, treeId: USER } },
      ]);

      // The second look finds that the first page was not all.
      expect(listUnannounced.mock.calls.map(([page]) => page.tree)).toEqual([
        tree,
        tree,
      ]);
      expect(stored).toHaveLength(ANNOUNCEMENT_PAGE_SIZE);
      expect(warn).not.toHaveBeenCalled();
    });

    it('begins with no other end after a second, in any tree', async () => {
      const { fastify, stored, listUnannounced } = setup(many(10), () => {
        vi.mocked(Date.now).mockReturnValue(NOW + 1000);
      });
      await announceOwnEnds(fastify, [...own, ...own]);
      expect(stored).toHaveLength(1);
      expect(listUnannounced).toHaveBeenCalledOnce();
    });

    it('is not waited for longer than a second, and finishes the end it is at', async () => {
      vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
      let store = (): void => undefined;
      const slow = new Promise<void>((resolve) => {
        store = resolve;
      });
      const { fastify, marked, stored } = setup(many(1), () => slow);
      const answered = vi.fn();
      void announceOwnEnds(fastify, own).then(answered);

      await vi.advanceTimersByTimeAsync(999);
      expect(answered).not.toHaveBeenCalled();
      await vi.advanceTimersByTimeAsync(1);
      expect(answered).toHaveBeenCalledOnce();
      expect(marked.size).toBe(0);

      store();
      await vi.waitFor(() => {
        expect(marked.size).toBe(1);
      });
      expect(stored).toHaveLength(1);
    });

    it('does not fail it when nobody can be told', async () => {
      const { fastify, listUnannounced, warn } = setup(many(1));
      const err = new Error('unreachable');
      listUnannounced.mockRejectedValue(err);

      await expect(announceOwnEnds(fastify, own)).resolves.toBeUndefined();

      expect(warn).toHaveBeenCalledWith(
        { err },
        expect.stringContaining('agent-end-announcement')
      );
    });
  });
});
