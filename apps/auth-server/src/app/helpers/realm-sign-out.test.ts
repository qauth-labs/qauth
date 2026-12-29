import { SESSION_CLOCK_SKEW_ALLOWANCE_MS } from '@qauth-labs/fastify-plugin-sessions';
import { beforeEach, describe, expect, it, vi } from 'vitest';

const { tombstoneEndedSessions } = vi.hoisted(() => ({
  tombstoneEndedSessions: vi.fn(),
}));
vi.mock('@qauth-labs/fastify-plugin-sessions', async (importOriginal) => ({
  ...(await importOriginal<
    typeof import('@qauth-labs/fastify-plugin-sessions')
  >()),
  tombstoneEndedSessions,
}));

import {
  type RealmSignOut,
  type RealmSignOutServer,
  runRealmSignOut,
  type RunRealmSignOutOptions,
  signedOutSinceApproval,
} from './realm-sign-out';

/**
 * The run of a realm-wide sign-out (#1510), over a realm held in memory: how
 * it walks the sessions, what it records, and how it stops and goes on. That
 * the SQL below it selects and ends what it says is proved against Postgres
 * (`realm-session-revocations.integration.test.ts` in `infra-db`), and the
 * whole of it in `admin-realm-sessions.integration.test.ts`.
 */

const REALM = '0190f0a0-0000-7000-8000-0000000000aa';
const RUN = '0190f0a0-0000-7000-8000-0000000000bb';
const ADMIN = '0190f0a0-0000-7000-8000-0000000000cc';
const STARTED = 1_800_000_000_000;

const run = (overrides: Partial<RealmSignOut> = {}): RealmSignOut => ({
  id: RUN,
  realmId: REALM,
  reason: 'admin',
  retiredKid: null,
  activeSince: null,
  createdThrough: STARTED + SESSION_CLOCK_SKEW_ALLOWANCE_MS,
  requestedBy: { type: 'user', id: ADMIN },
  state: 'running',
  total: 0,
  ended: 0,
  families: 2,
  cursor: null,
  createdAt: STARTED,
  updatedAt: STARTED,
  finishedAt: null,
  ...overrides,
});

interface Batch {
  readonly after?: string;
  readonly createdThrough: number;
  readonly activeSince?: number;
  readonly limit: number;
}

/** A realm of sessions named by their id, and the record of one sign-out of it. */
function realm(ids: readonly string[], record: RealmSignOut = run()) {
  const live = new Set(ids);
  const state = {
    record,
    completed: undefined as { families: number } | undefined,
  };
  const batches: Batch[] = [];
  const events: {
    type: string;
    data: unknown;
    actor: unknown;
    subject: unknown;
  }[] = [];
  const isolation: unknown[] = [];
  const redisDeleted: string[] = [];
  const warn = vi.fn();
  const revokeFamiliesOpenedDuringSignOut = vi.fn(async () => ({
    families: 1,
    tokens: 1,
  }));
  const revokeRealmBatch = vi.fn(
    async (_realmId: string, _reason: string, batch: Batch, _tx: unknown) => {
      batches.push(batch);
      const page = [...live]
        .sort()
        .filter((id) => batch.after === undefined || id > batch.after)
        .slice(0, batch.limit);
      for (const id of page) live.delete(id);
      return {
        selected: page.length,
        last: page.at(-1) ?? null,
        ended: page.map((id) => ({ session: { id, userId: `user-of-${id}` } })),
      };
    }
  );
  const server = {
    db: {
      transaction: async (
        work: (tx: unknown) => Promise<unknown>,
        options: unknown
      ) => {
        isolation.push(options);
        return work({ the: 'transaction' });
      },
    },
    redis: {
      del: async (...keys: string[]) => {
        redisDeleted.push(...keys);
        return keys.length;
      },
    },
    log: { warn, info: vi.fn() },
    repositories: {
      realmSessionRevocations: {
        lockRunning: async () =>
          state.completed === undefined ? state.record : undefined,
        advance: async (
          _realmId: string,
          _id: string,
          batch: { ended: number; cursor: string | null }
        ) => {
          state.record = {
            ...state.record,
            ended: state.record.ended + batch.ended,
            cursor: batch.cursor,
          };
        },
        complete: async (
          _realmId: string,
          _id: string,
          last: { families: number }
        ) => {
          state.completed = last;
        },
      },
      sessions: { revokeRealmBatch },
      refreshTokens: { revokeFamiliesOpenedDuringSignOut },
      events: {
        emit: async (_tx: unknown, event: (typeof events)[number]) =>
          events.push(event),
      },
    },
  } as unknown as RealmSignOutServer;
  return {
    server,
    live,
    state,
    batches,
    events,
    isolation,
    warn,
    revokeRealmBatch,
    revokeFamiliesOpenedDuringSignOut,
  };
}

const options = (
  overrides: Partial<RunRealmSignOutOptions> = {}
): RunRealmSignOutOptions => ({
  lastSeenIntervalSeconds: 60,
  stopping: () => false,
  batchSize: 2,
  retryDelayMs: 0,
  ...overrides,
});

const target = { realmId: REALM, id: RUN };

beforeEach(() => {
  tombstoneEndedSessions.mockReset().mockResolvedValue(0);
});

describe('runRealmSignOut (#1510)', () => {
  it('ends every session in batches, moves the cursor, and completes after a pass that finds none', async () => {
    const world = realm(['a', 'b', 'c', 'd', 'e']);

    await expect(
      runRealmSignOut(world.server, target, options())
    ).resolves.toBe(true);

    expect(world.live.size).toBe(0);
    expect(world.batches.map(({ after }) => after)).toEqual([
      undefined,
      'b',
      'd',
      undefined,
    ]);
    expect(world.state.record.ended).toBe(5);
    expect(world.state.completed).toEqual({ families: 1 });
    // Each step in a transaction of its own, which waits for a sign-in rather than failing on it.
    expect(world.isolation).toHaveLength(5);
    expect(
      new Set(world.isolation.map((option) => JSON.stringify(option)))
    ).toEqual(new Set([JSON.stringify({ isolationLevel: 'read committed' })]));
  });

  it('starts over when a session came in behind the cursor', async () => {
    const world = realm(['b', 'c', 'd']);
    const original = world.revokeRealmBatch.getMockImplementation();
    world.revokeRealmBatch.mockImplementation(async (...args) => {
      const answer = await original?.(...args);
      // Created on another node meanwhile, with an id before the cursor.
      if (world.batches.length === 1) world.live.add('a');
      return answer as NonNullable<typeof answer>;
    });

    await runRealmSignOut(world.server, target, options());

    expect(world.live.size).toBe(0);
    expect(world.state.record.ended).toBe(4);
  });

  it('records the end of each session with the admin as its actor', async () => {
    const world = realm(['a']);

    await runRealmSignOut(world.server, target, options());

    expect(world.events).toEqual([
      {
        type: 'urn:qauth:event:user.session_revoked:v1-rc.0',
        realm: REALM,
        actor: { type: 'user', id: ADMIN },
        subject: { type: 'user', id: 'user-of-a' },
        data: { sid: 'a', reason: 'realm_signed_out' },
      },
    ]);
  });

  it('records no end per session for a retired key, whose own event says it', async () => {
    const world = realm(
      ['a', 'b'],
      run({ reason: 'key_retired', retiredKid: 'kid-1' })
    );

    await runRealmSignOut(world.server, target, options());

    expect(world.events).toEqual([]);
    expect(world.revokeRealmBatch.mock.calls[0]?.[1]).toBe('key_retired');
  });

  it('passes the bounds on, the last use earlier by the interval it is written at', async () => {
    const activeSince = STARTED - 3_600_000;
    const world = realm(['a'], run({ activeSince }));

    await runRealmSignOut(world.server, target, options());

    expect(world.batches[0]).toEqual({
      createdThrough: STARTED + SESSION_CLOCK_SKEW_ALLOWANCE_MS,
      activeSince: activeSince - 60_000,
      limit: 2,
    });
  });

  it('revokes as it completes the refresh families the sessions opened meanwhile, since the call began', async () => {
    // Written 20 s after the call began: it waited for the realm's token lock.
    const world = realm(
      [],
      run({ createdAt: STARTED + 20_000, updatedAt: STARTED + 20_000 })
    );

    await runRealmSignOut(world.server, target, options());

    expect(
      world.revokeFamiliesOpenedDuringSignOut
    ).toHaveBeenCalledExactlyOnceWith(
      REALM,
      {
        startedSince: STARTED - SESSION_CLOCK_SKEW_ALLOWANCE_MS,
        signedInThrough: STARTED + SESSION_CLOCK_SKEW_ALLOWANCE_MS,
      },
      'realm_signed_out',
      expect.anything()
    );
  });

  it('tells the session cache of each batch once it committed, and goes on when it cannot', async () => {
    const world = realm(['a', 'b', 'c']);
    tombstoneEndedSessions.mockResolvedValueOnce(2);

    await expect(
      runRealmSignOut(world.server, target, options())
    ).resolves.toBe(true);

    expect(tombstoneEndedSessions.mock.calls.map(([, ended]) => ended)).toEqual(
      [
        [
          { realmId: REALM, sid: 'a' },
          { realmId: REALM, sid: 'b' },
        ],
        [{ realmId: REALM, sid: 'c' }],
      ]
    );
    expect(world.warn).toHaveBeenCalledExactlyOnceWith(
      { realmId: REALM, tombstones: 2, sideRecords: 0 },
      expect.any(String)
    );
  });

  it('tries a batch that failed again', async () => {
    const world = realm(['a']);
    world.revokeRealmBatch.mockRejectedValueOnce(
      new Error('deadlock detected')
    );

    await expect(
      runRealmSignOut(world.server, target, options())
    ).resolves.toBe(true);

    expect(world.live.size).toBe(0);
    expect(world.state.completed).toBeDefined();
  });

  it('gives up on a batch that keeps failing, with the record still running', async () => {
    const world = realm(['a']);
    world.revokeRealmBatch.mockRejectedValue(new Error('no connection'));

    await expect(
      runRealmSignOut(world.server, target, options())
    ).rejects.toThrow('no connection');

    expect(world.revokeRealmBatch).toHaveBeenCalledTimes(5);
    expect(world.state.completed).toBeUndefined();
  });

  it('stops between two batches when told to, and goes on from the cursor', async () => {
    const world = realm(['a', 'b', 'c']);

    await expect(
      runRealmSignOut(
        world.server,
        target,
        options({ stopping: () => world.batches.length === 1 })
      )
    ).resolves.toBe(false);
    expect([...world.live]).toEqual(['c']);
    expect(world.state.completed).toBeUndefined();

    await expect(
      runRealmSignOut(world.server, target, options())
    ).resolves.toBe(true);
    expect(world.batches[1]?.after).toBe('b');
    expect(world.live.size).toBe(0);
  });

  it('does nothing for a sign-out another run completed', async () => {
    const world = realm(['a']);
    world.state.completed = { families: 0 };

    await expect(
      runRealmSignOut(world.server, target, options())
    ).resolves.toBe(true);

    expect(world.revokeRealmBatch).not.toHaveBeenCalled();
  });
});

describe('signedOutSinceApproval (#1510)', () => {
  it('asks the records with the clock skew the nodes are allowed', async () => {
    const coversSignIn = vi.fn(async () => true);
    const approval = { signedInAt: STARTED, usedAt: STARTED + 1 };

    await expect(
      signedOutSinceApproval(
        {
          repositories: { realmSessionRevocations: { coversSignIn } as never },
        },
        REALM,
        approval
      )
    ).resolves.toBe(true);
    expect(coversSignIn).toHaveBeenCalledExactlyOnceWith(
      REALM,
      approval,
      SESSION_CLOCK_SKEW_ALLOWANCE_MS,
      undefined
    );
  });
});
