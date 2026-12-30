/**
 * Real-Postgres integration tests for the delivery queue (issue #460).
 *
 * What only a database can prove: the fan-out writes one row per matching
 * destination and event, never skips an event an older transaction held
 * back, and starts a new realm at the horizon; two claims at once never take
 * the same row (`FOR UPDATE SKIP LOCKED`); a lease that runs out makes a row
 * due again; an outcome from a claim that lost its row writes nothing;
 * `minOffered` stops before the oldest unfinished event; deleting an event
 * deletes its rows; and a role holding only the delivery grants can do all of
 * it and nothing more.
 *
 * Requires Docker; self-skips without it, same as the sibling suites.
 */
import { randomUUID } from 'node:crypto';

import { requireDockerOrSkip } from '@qauth-labs/shared-testing';
import { defined } from '@qauth-labs/shared-testing/defined';
import { drizzle } from 'drizzle-orm/node-postgres';
import { Pool } from 'pg';
import {
  afterAll,
  assert,
  beforeAll,
  beforeEach,
  describe,
  expect,
  it,
} from 'vitest';

import type {
  Database,
  EmitEvent,
  EventDeliveriesRepository,
  EventDeliveryDestination,
  EventsRepository,
} from '../../types';
import { FUNCTION_GRANTS, TABLE_GRANTS } from '../database-users/grants-map';
import { eventDeliveryGrantStatements } from '../events/delivery-grants';
import { decodeEventPosition } from '../events/position';
import { createBackchannelLogoutClientsRepository } from './backchannel-logout-clients.repository';
import {
  ATTEMPT_INTERRUPTED,
  createEventDeliveriesRepository,
  offeredPosition,
} from './event-deliveries.repository';
import { createEventsRepository } from './events.repository';
import { type IntegrationDb, setupIntegrationDb } from './integration-setup';
import { createWebhookDestinationsRepository } from './webhook-destinations.repository';
import {
  createWebhookSubscriptionsRepository,
  WEBHOOK_DELIVERY_WINDOW,
  type WebhookSubscriptionsRepository,
} from './webhook-subscriptions.repository';

const SIGNED_IN = 'urn:qauth:event:user.signed_in:v1-rc.0';
const SIGNED_OUT = 'urn:qauth:event:user.signed_out:v1-rc.0';
const NOW = 1_800_000_000_000;
const LEASE = 60_000;
const CLIENT_SESSION_ENDED =
  'urn:qauth:event:user.client_session_ended:v1-rc.0';
/** The route kinds the suite's fan-outs serve. */
const KINDS = ['test', 'other'];

function signedIn(
  realm: string
): EmitEvent<'urn:qauth:event:user.signed_in:v1-rc.0'> {
  const userId = randomUUID();
  return {
    type: SIGNED_IN,
    realm,
    actor: { type: 'user', id: userId },
    subject: { type: 'user', id: userId },
    data: { method: 'password' },
  };
}

function signedOut(
  realm: string
): EmitEvent<'urn:qauth:event:user.signed_out:v1-rc.0'> {
  const userId = randomUUID();
  return {
    type: SIGNED_OUT,
    realm,
    actor: { type: 'user', id: userId },
    subject: { type: 'user', id: userId },
    data: {},
  };
}

function destination(
  realmId: string,
  id: string,
  filters: Partial<EventDeliveryDestination> = {}
): EventDeliveryDestination {
  return { kind: 'test', id, realmId, ...filters };
}

/** A promise with its resolve function, to order steps across transactions. */
function gate(): { promise: Promise<void>; open: () => void } {
  let open: () => void = () => undefined;
  const promise = new Promise<void>((resolve) => {
    open = resolve;
  });
  return { promise, open };
}

async function sqlState(
  promise: Promise<unknown>
): Promise<string | undefined> {
  try {
    await promise;
  } catch (error) {
    let current: unknown = error;
    while (current && typeof current === 'object') {
      const candidate = current as { code?: unknown; cause?: unknown };
      if (
        typeof candidate.code === 'string' &&
        /^[0-9A-Z]{5}$/.test(candidate.code)
      ) {
        return candidate.code;
      }
      current = candidate.cause;
    }
  }
  return undefined;
}

describe('event deliveries integration (real Postgres)', () => {
  let ctx: IntegrationDb | undefined;
  let dockerUp = false;
  let store: EventsRepository;
  let queue: EventDeliveriesRepository;

  beforeAll(async () => {
    dockerUp = await requireDockerOrSkip();
    if (!dockerUp) return;
    // A container of its own: a case below creates roles, which are
    // cluster-wide and outlive the database, so on a shared server their
    // fixed names would meet the next suite's.
    ctx = await setupIntegrationDb({ privateContainer: true });
    store = createEventsRepository(ctx.database.db);
    queue = createEventDeliveriesRepository(ctx.database.db);
  }, 180_000);

  afterAll(async () => {
    await ctx?.teardown();
  });

  beforeEach(async (testCtx) => {
    if (!dockerUp || !ctx) {
      testCtx.skip();
      return;
    }
    await ctx.reset();
  });

  function pool(): Pool {
    if (!ctx) throw new Error('no ctx');
    return ctx.database.pool;
  }

  function db(): Database {
    if (!ctx) throw new Error('no ctx');
    return ctx.database.db;
  }

  /** Fan out once so each realm has a position, as a running role would have. */
  async function start(
    destinations: EventDeliveryDestination[]
  ): Promise<void> {
    await queue.fanOut({ kinds: KINDS, destinations, now: NOW });
  }

  async function rows(): Promise<
    Array<{
      destination_id: string;
      event_id: string;
      status: string;
      attempt_count: number;
    }>
  > {
    const { rows: found } = await pool().query(
      `SELECT destination_id, event_id::text, status, attempt_count
         FROM event_deliveries ORDER BY event_xid, event_seq, destination_id`
    );
    return found;
  }

  describe('the fan-out', () => {
    it('starts a new realm at the horizon, then writes one row per matching destination and event', async () => {
      const realm = randomUUID();
      const before = await store.emitInOwnTransaction(signedIn(realm));
      const destinations = [
        destination(realm, 'all'),
        destination(realm, 'sign-ins', { types: [SIGNED_IN] }),
        destination(realm, 'admin-only', { categories: ['admin'] }),
        destination(realm, 'none', { types: [] }),
      ];

      expect(
        await queue.fanOut({ kinds: KINDS, destinations, now: NOW })
      ).toMatchObject({
        realms: 1,
        events: 0,
        deliveries: 0,
      });
      const signIn = await store.emitInOwnTransaction(signedIn(realm));
      const signOut = await store.emitInOwnTransaction(signedOut(realm));
      expect(
        await queue.fanOut({ kinds: KINDS, destinations, now: NOW })
      ).toMatchObject({
        realms: 1,
        events: 2,
        deliveries: 3,
      });

      expect(await rows()).toEqual([
        {
          destination_id: 'all',
          event_id: signIn,
          status: 'pending',
          attempt_count: 0,
        },
        {
          destination_id: 'sign-ins',
          event_id: signIn,
          status: 'pending',
          attempt_count: 0,
        },
        {
          destination_id: 'all',
          event_id: signOut,
          status: 'pending',
          attempt_count: 0,
        },
      ]);
      // The event before the realm's first fan-out is not delivered.
      expect((await rows()).map((row) => row.event_id)).not.toContain(before);
    });

    it('starts a kind with a backfill window before the first event inside it, and writes no row twice (#624)', async () => {
      const realm = randomUUID();
      const now = Date.now();
      const destinations = [destination(realm, 'a', { types: [SIGNED_IN] })];
      // An event two minutes old, then one 30 seconds old.
      const old = await createEventsRepository(db(), {
        now: () => now - 120_000,
      }).emitInOwnTransaction(signedIn(realm));
      const early = await createEventsRepository(db(), {
        now: () => now - 30_000,
      }).emitInOwnTransaction(signedIn(realm));
      const backfillMs = { [defined(KINDS[0])]: 60_000 };

      // The first fan-out starts the position before `early`, which is inside
      // the window; `old` is not.
      await queue.fanOut({ kinds: KINDS, destinations, now, backfillMs });
      await queue.fanOut({ kinds: KINDS, destinations, now, backfillMs });
      expect((await rows()).map((row) => row.event_id)).toEqual([early]);
      expect((await rows()).map((row) => row.event_id)).not.toContain(old);

      // Forgotten and started again: `early` is read again and not written twice.
      await queue.fanOut({ kinds: KINDS, destinations: [], now, backfillMs });
      await queue.fanOut({ kinds: KINDS, destinations, now, backfillMs });
      await queue.fanOut({ kinds: KINDS, destinations, now, backfillMs });
      expect((await rows()).map((row) => row.event_id)).toEqual([early]);
    });

    it('writes no row twice, even when the position is moved back', async () => {
      const realm = randomUUID();
      const destinations = [destination(realm, 'a')];
      await start(destinations);
      await store.emitInOwnTransaction(signedIn(realm));
      await queue.fanOut({ kinds: KINDS, destinations, now: NOW });
      await pool().query(
        `UPDATE event_delivery_positions SET xid = '0', seq = 0`
      );

      expect(
        await queue.fanOut({ kinds: KINDS, destinations, now: NOW })
      ).toMatchObject({
        events: 1,
        deliveries: 0,
      });
      expect(await rows()).toHaveLength(1);
    });

    it('never skips an event an older open transaction held back', async () => {
      const realm = randomUUID();
      const destinations = [destination(realm, 'a')];
      await start(destinations);

      const started = gate();
      const release = gate();
      let late = '';
      const open = db().transaction(async (tx) => {
        late = await store.emit(tx, signedIn(realm));
        started.open();
        await release.promise;
      });
      await started.promise;
      let after: string;
      try {
        // Committed after the open transaction began: not final until it ends.
        after = await store.emitInOwnTransaction(signedIn(realm));
        await queue.fanOut({ kinds: KINDS, destinations, now: NOW });
        expect(await rows()).toEqual([]);
      } finally {
        release.open();
        await open;
      }
      await queue.fanOut({ kinds: KINDS, destinations, now: NOW });
      expect(new Set((await rows()).map((row) => row.event_id))).toEqual(
        new Set([late, after])
      );
    });

    it('reads in pages, and keeps realms apart', async () => {
      const realm = randomUUID();
      const other = randomUUID();
      const destinations = [destination(realm, 'a'), destination(other, 'b')];
      await start(destinations);
      for (let i = 0; i < 5; i += 1)
        await store.emitInOwnTransaction(signedIn(realm));
      await store.emitInOwnTransaction(signedIn(other));

      expect(
        await queue.fanOut({
          kinds: KINDS,
          destinations,
          now: NOW,
          pageSize: 2,
          maxPagesPerRealm: 2,
        })
      ).toMatchObject({ realms: 2, events: 5, more: true });
      expect(
        await queue.fanOut({
          kinds: KINDS,
          destinations,
          now: NOW,
          pageSize: 2,
        })
      ).toMatchObject({
        events: 1,
        more: false,
      });
      const byDestination = await pool().query(
        `SELECT destination_id, realm_id::text, count(*)::int AS n FROM event_deliveries
          GROUP BY 1, 2 ORDER BY 1`
      );
      expect(byDestination.rows).toEqual([
        { destination_id: 'a', realm_id: realm, n: 5 },
        { destination_id: 'b', realm_id: other, n: 1 },
      ]);
    });

    it('forgets the position of a realm whose last destination went', async () => {
      const realm = randomUUID();
      await start([destination(realm, 'a')]);
      await store.emitInOwnTransaction(signedIn(realm));
      await queue.fanOut({ kinds: KINDS, destinations: [], now: NOW });
      expect(
        (await pool().query('SELECT * FROM event_delivery_positions')).rows
      ).toEqual([]);

      // Back with a destination: it starts at the horizon, not at the old position.
      await start([destination(realm, 'a')]);
      await queue.fanOut({
        kinds: KINDS,
        destinations: [destination(realm, 'a')],
        now: NOW,
      });
      expect(await rows()).toEqual([]);
    });

    it('keeps one position per route kind, and touches only the kinds a node serves', async () => {
      const realm = randomUUID();
      const both = [
        destination(realm, 'w'),
        { ...destination(realm, 's'), kind: 'other' },
      ];
      await queue.fanOut({ kinds: KINDS, destinations: both, now: NOW });
      const positions = async () =>
        (
          await pool().query(
            `SELECT destination_kind, xid::text, seq::text FROM event_delivery_positions
              ORDER BY destination_kind`
          )
        ).rows;
      expect((await positions()).map((row) => row.destination_kind)).toEqual([
        'other',
        'test',
      ]);

      // A node that serves only `test`, with no destination of it, as an
      // older release during a rollout might: it forgets its own kind only.
      await queue.fanOut({ kinds: ['test'], destinations: [], now: NOW });
      expect((await positions()).map((row) => row.destination_kind)).toEqual([
        'other',
      ]);
      // And a node with no route touches nothing.
      await queue.fanOut({ kinds: [], destinations: [], now: NOW });
      expect((await positions()).map((row) => row.destination_kind)).toEqual([
        'other',
      ]);

      // A node that serves only `test` moves the `test` position, never the other one.
      await queue.fanOut({
        kinds: ['test'],
        destinations: [defined(both[0])],
        now: NOW,
      });
      const before = await positions();
      const signIn = await store.emitInOwnTransaction(signedIn(realm));
      await queue.fanOut({
        kinds: ['test'],
        destinations: [defined(both[0])],
        now: NOW,
      });
      const after = await positions();
      expect(after.find((row) => row.destination_kind === 'other')).toEqual(
        before.find((row) => row.destination_kind === 'other')
      );
      expect(await rows()).toEqual([
        {
          destination_id: 'w',
          event_id: signIn,
          status: 'pending',
          attempt_count: 0,
        },
      ]);
      // The other kind's node still delivers the event to its destination.
      await queue.fanOut({
        kinds: ['other'],
        destinations: [defined(both[1])],
        now: NOW,
      });
      expect((await rows()).map((row) => row.destination_id).sort()).toEqual([
        's',
        'w',
      ]);
    });

    it('refuses a destination of a kind the request does not serve', async () => {
      await expect(
        queue.fanOut({
          kinds: ['test'],
          destinations: [{ ...destination(randomUUID(), 'x'), kind: 'other' }],
          now: NOW,
        })
      ).rejects.toThrow(TypeError);
    });

    it('leaves a realm another worker is fanning out to that worker', async () => {
      const realm = randomUUID();
      await start([destination(realm, 'a')]);
      await store.emitInOwnTransaction(signedIn(realm));
      const holder = await pool().connect();
      try {
        await holder.query('BEGIN');
        await holder.query(
          `SELECT pg_advisory_xact_lock(hashtextextended('qauth:events:fan-out:' || $1::uuid::text || ':test', 0))`,
          [realm]
        );
        expect(
          await queue.fanOut({
            kinds: KINDS,
            destinations: [destination(realm, 'a')],
            now: NOW,
          })
        ).toMatchObject({ realms: 0, skippedRealms: 1, deliveries: 0 });
        await holder.query('ROLLBACK');
      } finally {
        holder.release();
      }
      expect(
        await queue.fanOut({
          kinds: KINDS,
          destinations: [destination(realm, 'a')],
          now: NOW,
        })
      ).toMatchObject({ realms: 1, deliveries: 1 });
    });
  });

  describe('claims', () => {
    async function queued(
      destinations: string[],
      count: number
    ): Promise<string> {
      const realm = randomUUID();
      const list = destinations.map((id) => destination(realm, id));
      await start(list);
      for (let i = 0; i < count; i += 1)
        await store.emitInOwnTransaction(signedIn(realm));
      await queue.fanOut({ kinds: KINDS, destinations: list, now: NOW });
      return realm;
    }

    it('finds the destinations with work due', async () => {
      await queued(['a', 'b', 'c'], 1);
      await pool().query(
        `UPDATE event_deliveries SET next_attempt_at = $1 WHERE destination_id = 'b'`,
        [NOW + 1]
      );
      expect(await queue.dueDestinations(['test', 'other'], NOW)).toEqual([
        { kind: 'test', id: 'a' },
        { kind: 'test', id: 'c' },
      ]);
    });

    it('takes each row once when two claims run at the same time', async () => {
      await queued(['a'], 20);
      const request = {
        picks: [{ kind: 'test', id: 'a', limit: 15 }],
        now: NOW,
        leaseMs: LEASE,
        maxAttempts: 5,
      };
      const [first, second] = await Promise.all([
        queue.claim(request),
        queue.claim(request),
      ]);

      const ids = [...first, ...second].map((claim) => claim.id);
      expect(ids).toHaveLength(20);
      expect(new Set(ids).size).toBe(20);
      expect(
        first.every(
          (claim) => claim.attempt === 1 && claim.lockedUntil === NOW + LEASE
        )
      ).toBe(true);
    });

    it('hands over the event with its stable id', async () => {
      const realm = await queued(['a'], 1);
      const [claim] = await queue.claim({
        picks: [{ kind: 'test', id: 'a', limit: 1 }],
        now: NOW,
        leaseMs: LEASE,
        maxAttempts: 5,
      });
      assert.isDefined(claim);
      expect(claim.event).toMatchObject({
        id: claim.eventId,
        realm,
        type: SIGNED_IN,
      });
      expect(claim.realmId).toBe(realm);
    });

    it('makes a row due again when its lease runs out, and refuses the old claim its outcome', async () => {
      await queued(['a'], 1);
      const pick = {
        picks: [{ kind: 'test', id: 'a', limit: 5 }],
        leaseMs: LEASE,
        maxAttempts: 5,
      };
      const [first] = await queue.claim({ ...pick, now: NOW });
      assert.isDefined(first);
      expect(await queue.claim({ ...pick, now: NOW + LEASE - 1 })).toEqual([]);
      expect(await queue.dueDestinations(['test'], NOW + LEASE - 1)).toEqual(
        []
      );

      const [second] = await queue.claim({ ...pick, now: NOW + LEASE });
      assert.isDefined(second);
      expect(second).toMatchObject({
        id: first.id,
        eventId: first.eventId,
        attempt: 2,
      });

      expect(
        await queue.record(
          first,
          { result: 'delivered', statusCode: 200 },
          NOW + LEASE
        )
      ).toBe(false);
      expect(
        await queue.record(
          second,
          { result: 'delivered', statusCode: 204 },
          NOW + LEASE
        )
      ).toBe(true);
      const [row] = await queue.listForEvent(first.eventId);
      expect(row).toMatchObject({
        status: 'delivered',
        attemptCount: 2,
        lastStatusCode: 204,
        lockedUntil: null,
        finishedAt: NOW + LEASE,
      });
    });

    it('refuses a claim of the run before a redelivery, whose attempt number the new run reuses (#538)', async () => {
      await queued(['a'], 1);
      const pick = {
        picks: [{ kind: 'test', id: 'a', limit: 5 }],
        leaseMs: LEASE,
        maxAttempts: 5,
      };
      // Attempt 1 stalls past its lease; attempt 2 delivers.
      const [stalled] = await queue.claim({ ...pick, now: NOW });
      assert.isDefined(stalled);
      const [second] = await queue.claim({ ...pick, now: NOW + LEASE });
      assert.isDefined(second);
      expect(
        await queue.record(
          second,
          { result: 'delivered', statusCode: 204 },
          NOW + LEASE
        )
      ).toBe(true);
      // Sent again as `event_deliveries_redeliver` does: its attempts start at 1.
      await pool().query(
        `UPDATE event_deliveries
            SET status = 'pending', attempt_count = 0, next_attempt_at = $2,
                locked_until = NULL, finished_at = NULL, updated_at = $2
          WHERE id = $1`,
        [stalled.id, NOW + LEASE + 1]
      );
      const [fresh] = await queue.claim({ ...pick, now: NOW + LEASE + 1 });
      assert.isDefined(fresh);
      expect(fresh).toMatchObject({ id: stalled.id, attempt: 1 });
      expect(fresh.lockedUntil).not.toBe(stalled.lockedUntil);

      // The stalled claim names attempt 1 too, but not the new lease.
      expect(
        await queue.record(
          stalled,
          { result: 'failed', errorClass: 'http_status' },
          NOW + LEASE + 2
        )
      ).toBe(false);
      expect(await queue.release([stalled], NOW + LEASE + 2)).toBe(0);
      expect(
        await queue.record(
          fresh,
          { result: 'delivered', statusCode: 200 },
          NOW + LEASE + 2
        )
      ).toBe(true);
      const [row] = await queue.listForEvent(stalled.eventId);
      expect(row).toMatchObject({
        status: 'delivered',
        attemptCount: 1,
        lastStatusCode: 200,
      });
      const { rows: history } = await pool().query(
        `SELECT attempt, result FROM event_delivery_attempts WHERE delivery_id = $1 ORDER BY id`,
        [stalled.id]
      );
      expect(history).toEqual([
        { attempt: 2, result: 'delivered' },
        { attempt: 1, result: 'delivered' },
      ]);
    });

    it('schedules a retry, and ends failed with the error class', async () => {
      await queued(['a'], 1);
      const pick = {
        picks: [{ kind: 'test', id: 'a', limit: 5 }],
        leaseMs: LEASE,
        maxAttempts: 5,
      };
      const [first] = await queue.claim({ ...pick, now: NOW });
      assert.isDefined(first);
      await queue.record(
        first,
        {
          result: 'retry',
          nextAttemptAt: NOW + 30_000,
          statusCode: 503,
          errorClass: 'http_status',
        },
        NOW + 10
      );
      expect(await queue.claim({ ...pick, now: NOW + 29_999 })).toEqual([]);
      const [second] = await queue.claim({ ...pick, now: NOW + 30_000 });
      assert.isDefined(second);
      await queue.record(
        second,
        { result: 'failed', errorClass: 'destination_gone' },
        NOW + 30_001
      );

      expect((await queue.listForEvent(first.eventId))[0]).toMatchObject({
        status: 'failed',
        attemptCount: 2,
        lastStatusCode: null,
        lastErrorClass: 'destination_gone',
        finishedAt: NOW + 30_001,
      });
      expect(await queue.claim({ ...pick, now: NOW + 10 * LEASE })).toEqual([]);
    });

    it('gives back the attempt of a held row, keeps its last failure, and makes it due again', async () => {
      await queued(['a'], 1);
      const pick = {
        picks: [{ kind: 'test', id: 'a', limit: 5 }],
        leaseMs: LEASE,
        maxAttempts: 2,
      };
      const [first] = await queue.claim({ ...pick, now: NOW });
      assert.isDefined(first);
      await queue.record(
        first,
        {
          result: 'retry',
          nextAttemptAt: NOW + 10,
          statusCode: 503,
          errorClass: 'http_status',
        },
        NOW + 1
      );
      // Held on its last attempt, again and again: never used up.
      let at = NOW + 10;
      for (let hold = 0; hold < 3; hold += 1) {
        const [claim] = await queue.claim({ ...pick, now: at });
        assert.isDefined(claim);
        expect(claim.attempt).toBe(2);
        expect(
          await queue.record(
            claim,
            { result: 'hold', nextAttemptAt: at + 30_000 },
            at
          )
        ).toBe(true);
        expect((await queue.listForEvent(first.eventId))[0]).toMatchObject({
          status: 'pending',
          attemptCount: 1,
          lastStatusCode: 503,
          lastErrorClass: 'http_status',
          lockedUntil: null,
          nextAttemptAt: at + 30_000,
        });
        expect(await queue.claim({ ...pick, now: at + 29_999 })).toEqual([]);
        // A claim that lost its row holds nothing.
        expect(
          await queue.record(claim, { result: 'hold', nextAttemptAt: at }, at)
        ).toBe(false);
        at += 30_000;
      }

      const [last] = await queue.claim({ ...pick, now: at });
      assert.isDefined(last);
      expect(last.attempt).toBe(2);
      await queue.record(last, { result: 'delivered', statusCode: 202 }, at);
      expect((await queue.listForEvent(first.eventId))[0]).toMatchObject({
        status: 'delivered',
        attemptCount: 2,
        lastErrorClass: null,
      });
    });

    it('gives a released row back at once, the attempt counted', async () => {
      await queued(['a'], 1);
      const pick = {
        picks: [{ kind: 'test', id: 'a', limit: 5 }],
        leaseMs: LEASE,
        maxAttempts: 5,
      };
      const [first] = await queue.claim({ ...pick, now: NOW });
      assert.isDefined(first);
      expect(await queue.release([first], NOW + 5)).toBe(1);
      expect(await queue.record(first, { result: 'delivered' }, NOW + 6)).toBe(
        false
      );

      const [second] = await queue.claim({ ...pick, now: NOW + 5 });
      assert.isDefined(second);
      expect(second.attempt).toBe(2);
      expect((await queue.listForEvent(first.eventId))[0]?.lastErrorClass).toBe(
        ATTEMPT_INTERRUPTED
      );
    });

    it('ends a row failed when its last attempt was interrupted', async () => {
      await queued(['a'], 1);
      const pick = {
        picks: [{ kind: 'test', id: 'a', limit: 5 }],
        leaseMs: LEASE,
        maxAttempts: 2,
      };
      await queue.claim({ ...pick, now: NOW });
      const [second] = await queue.claim({ ...pick, now: NOW + LEASE });
      assert.isDefined(second);
      expect(second.attempt).toBe(2);

      expect(await queue.claim({ ...pick, now: NOW + 2 * LEASE })).toEqual([]);
      expect((await queue.listForEvent(second.eventId))[0]).toMatchObject({
        status: 'failed',
        attemptCount: 2,
        lastErrorClass: ATTEMPT_INTERRUPTED,
        lockedUntil: null,
        finishedAt: NOW + 2 * LEASE,
      });
    });

    it('leaves an event stored in a later layout to a node that reads it', async () => {
      await queued(['a'], 1);
      await pool().query('ALTER TABLE events DISABLE TRIGGER events_no_update');
      try {
        await pool().query('UPDATE events SET schema_version = 2');
      } finally {
        await pool().query(
          'ALTER TABLE events ENABLE TRIGGER events_no_update'
        );
      }
      expect(
        await queue.claim({
          picks: [{ kind: 'test', id: 'a', limit: 1 }],
          now: NOW,
          leaseMs: LEASE,
          maxAttempts: 5,
        })
      ).toEqual([]);
      expect(await rows()).toEqual([
        expect.objectContaining({ status: 'pending', attempt_count: 0 }),
      ]);
    });

    it('lives as long as its event', async () => {
      await queued(['a', 'b'], 1);
      expect(await rows()).toHaveLength(2);
      await pool().query('DELETE FROM events');
      expect(await rows()).toEqual([]);
    });
  });

  describe('minOffered, the pending count and the lag', () => {
    it('stops before the oldest unfinished event, and moves on when it finishes', async () => {
      const realm = randomUUID();
      const destinations = [destination(realm, 'a')];
      await start(destinations);
      const initial = decodeEventPosition(await queue.minOffered(realm));

      await store.emitInOwnTransaction(signedIn(realm));
      await store.emitInOwnTransaction(signedIn(realm));
      await queue.fanOut({ kinds: KINDS, destinations, now: NOW });
      const [oldest] = (
        await pool().query(
          `SELECT xid::text, seq::text FROM events WHERE realm_id = $1 ORDER BY xid, seq LIMIT 1`,
          [realm]
        )
      ).rows;
      expect(decodeEventPosition(await queue.minOffered(realm))).toEqual({
        realmId: realm,
        xid: BigInt(oldest.xid),
        seq: BigInt(oldest.seq) - 1n,
      });
      expect(BigInt(oldest.xid)).toBeGreaterThanOrEqual(initial.xid);

      const claims = await queue.claim({
        picks: [{ kind: 'test', id: 'a', limit: 5 }],
        now: NOW,
        leaseMs: LEASE,
        maxAttempts: 5,
      });
      for (const claim of claims)
        await queue.record(claim, { result: 'delivered' }, NOW);
      const position = (
        await pool().query(
          `SELECT xid::text, seq::text FROM event_delivery_positions`
        )
      ).rows[0];
      expect(decodeEventPosition(await queue.minOffered(realm))).toEqual({
        realmId: realm,
        xid: BigInt(position.xid),
        seq: BigInt(position.seq),
      });
    });

    it("is at most the lowest position of the realm's kinds", async () => {
      const realm = randomUUID();
      const other = { ...destination(realm, 's'), kind: 'other' };
      await queue.fanOut({
        kinds: KINDS,
        destinations: [destination(realm, 'w'), other],
        now: NOW,
      });
      await store.emitInOwnTransaction(signedIn(realm));
      // Only `test` reads on; `other` stays behind.
      await queue.fanOut({
        kinds: ['test'],
        destinations: [destination(realm, 'w')],
        now: NOW,
      });
      const claims = await queue.claim({
        picks: [{ kind: 'test', id: 'w', limit: 5 }],
        now: NOW,
        leaseMs: LEASE,
        maxAttempts: 5,
      });
      for (const claim of claims)
        await queue.record(claim, { result: 'delivered' }, NOW);
      const { rows: behind } = await pool().query(
        `SELECT xid::text, seq::text FROM event_delivery_positions WHERE destination_kind = 'other'`
      );
      expect(decodeEventPosition(await queue.minOffered(realm))).toEqual({
        realmId: realm,
        xid: BigInt(behind[0].xid),
        seq: BigInt(behind[0].seq),
      });
    });

    it('is the horizon for a realm without destinations', async () => {
      const realm = randomUUID();
      await store.emitInOwnTransaction(signedIn(realm));
      const { rows: found } = await pool().query(
        `SELECT pg_snapshot_xmin(pg_current_snapshot())::text AS horizon,
                (SELECT max(xid)::text FROM events) AS last`
      );
      const offered = decodeEventPosition(await queue.minOffered(realm));
      expect(offered.seq).toBe(0n);
      expect(offered.xid).toBeGreaterThan(BigInt(found[0].last));
      expect(offered.xid).toBeLessThanOrEqual(BigInt(found[0].horizon));
    });

    it('counts pending deliveries by kind and measures the oldest one waiting', async () => {
      const realm = randomUUID();
      const destinations = [
        destination(realm, 'a'),
        { ...destination(realm, 'b'), kind: 'other' },
      ];
      await start(destinations);
      expect(await queue.pendingByKind()).toEqual({});
      expect(await queue.deliveryLagSeconds(NOW)).toBe(0);

      await store.emitInOwnTransaction(signedIn(realm));
      const [{ time }] = (await pool().query('SELECT time::text FROM events'))
        .rows;
      // Not fanned out yet: the lag counts it already.
      expect(await queue.deliveryLagSeconds(Number(time) + 1500)).toBe(1.5);

      await queue.fanOut({ kinds: KINDS, destinations, now: NOW });
      expect(await queue.pendingByKind()).toEqual({ test: 1, other: 1 });
      expect(await queue.deliveryLagSeconds(Number(time) + 2500)).toBe(2.5);
    });
  });

  describe('the delivery history, as the admin role (#1509)', () => {
    const ROLE = 'qauth_webhook_history_1509';
    const READ_HISTORY =
      '"event_deliveries_read_history"(uuid, uuid, bigint, uuid, integer, text, text[])';
    let reader: Pool | undefined;
    let history: WebhookSubscriptionsRepository;

    beforeAll(async () => {
      if (!dockerUp || !ctx) return;
      await pool().query(`CREATE ROLE ${ROLE} LOGIN PASSWORD '${ROLE}'`);
      await pool().query(`GRANT USAGE ON SCHEMA public TO ${ROLE}`);
      // What the grants map gives `admin` on the deliveries.
      expect(FUNCTION_GRANTS[READ_HISTORY]).toEqual(['admin']);
      await pool().query(
        `GRANT EXECUTE ON FUNCTION ${READ_HISTORY} TO ${ROLE}`
      );
      for (const table of ['event_deliveries', 'event_delivery_attempts']) {
        expect(TABLE_GRANTS[table]?.admin).toContain('SELECT');
        await pool().query(`GRANT SELECT ON TABLE ${table} TO ${ROLE}`);
      }
      const url = new URL(ctx.connectionString);
      url.username = ROLE;
      url.password = ROLE;
      reader = new Pool({ connectionString: url.toString(), max: 2 });
      history = createWebhookSubscriptionsRepository(
        drizzle(reader) as unknown as Database
      );
    });

    afterAll(async () => {
      await reader?.end();
    });

    /** Queue an event of `type` for the subscription `subscriptionId`, `at` and standing as `status`. */
    async function queued(
      realm: string,
      subscriptionId: string,
      type: typeof SIGNED_IN | typeof SIGNED_OUT,
      at: number,
      status: 'pending' | 'delivered' | 'failed' = 'delivered'
    ): Promise<{ id: string; eventId: string }> {
      const eventId = await (type === SIGNED_OUT
        ? store.emitInOwnTransaction(signedOut(realm))
        : store.emitInOwnTransaction(signedIn(realm)));
      const { rows: written } = await pool().query<{ id: string }>(
        `INSERT INTO event_deliveries (destination_kind, destination_id, event_id, realm_id,
             event_xid, event_seq, event_time, status, attempt_count, next_attempt_at,
             last_status_code, last_error_class, created_at, updated_at, finished_at)
           SELECT 'webhook', $1, e.id, e.realm_id, e.xid, e.seq, e.time, $3::varchar, 1, $4,
             CASE $3::text WHEN 'delivered' THEN 204 WHEN 'failed' THEN 500 END,
             CASE $3::text WHEN 'failed' THEN 'http_status' END,
             $4, $4, CASE WHEN $3::text <> 'pending' THEN $4::bigint END
             FROM events e WHERE e.id = $2
         RETURNING id::text`,
        [subscriptionId, eventId, status, at]
      );
      return { id: defined(written[0]).id, eventId };
    }

    it('answers each event’s type, newest first, and narrows by result and by type', async () => {
      const realm = randomUUID();
      const subscriptionId = randomUUID();
      const first = await queued(
        realm,
        subscriptionId,
        SIGNED_IN,
        NOW,
        'failed'
      );
      const second = await queued(realm, subscriptionId, SIGNED_OUT, NOW + 1);
      const third = await queued(realm, subscriptionId, SIGNED_IN, NOW + 2);
      const waiting = await queued(
        realm,
        subscriptionId,
        SIGNED_IN,
        NOW + 3,
        'pending'
      );
      // Another subscription's delivery, and one of another realm, are never in it.
      await queued(realm, randomUUID(), SIGNED_IN, NOW + 4);
      const elsewhere = randomUUID();
      await queued(elsewhere, subscriptionId, SIGNED_IN, NOW + 5);

      const ids = async (
        filters: Parameters<typeof history.pageDeliveries>[3]
      ) => {
        const page = await history.pageDeliveries(
          realm,
          subscriptionId,
          { limit: 10 },
          filters
        );
        expect(page.scannedTo).toBeNull();
        return page.deliveries.map((delivery) => delivery.id);
      };
      const whole = await history.pageDeliveries(realm, subscriptionId, {
        limit: 10,
      });
      expect(
        whole.deliveries.map(({ id, eventId, eventType }) => [
          id,
          eventId,
          eventType,
        ])
      ).toEqual([
        [waiting.id, waiting.eventId, SIGNED_IN],
        [third.id, third.eventId, SIGNED_IN],
        [second.id, second.eventId, SIGNED_OUT],
        [first.id, first.eventId, SIGNED_IN],
      ]);
      expect(whole.deliveries.at(-1)).toMatchObject({
        status: 'failed',
        attemptCount: 1,
        lastStatusCode: 500,
        lastErrorClass: 'http_status',
        createdAt: NOW,
        finishedAt: NOW,
        attempts: [],
      });
      expect(await ids({ status: 'failed' })).toEqual([first.id]);
      expect(await ids({ status: 'pending' })).toEqual([waiting.id]);
      expect(await ids({ eventTypes: [SIGNED_OUT] })).toEqual([second.id]);
      expect(
        await ids({ eventTypes: [SIGNED_IN], status: 'delivered' })
      ).toEqual([third.id]);
      expect(await ids({ eventTypes: [SIGNED_OUT], status: 'failed' })).toEqual(
        []
      );

      // The same position reads on, whatever the filters.
      const next = await history.pageDeliveries(
        realm,
        subscriptionId,
        { limit: 10, after: { at: NOW + 2, id: third.id } },
        { eventTypes: [SIGNED_IN] }
      );
      expect(next.deliveries.map((delivery) => delivery.id)).toEqual([
        first.id,
      ]);

      // The newest delivery of each subscription; one with none is left out.
      expect(
        await history.latestDeliveries(realm, [
          subscriptionId,
          randomUUID(),
          'not-a-uuid',
        ])
      ).toEqual(
        new Map([
          [
            subscriptionId,
            {
              status: 'pending',
              statusCode: null,
              errorClass: null,
              updatedAt: NOW + 3,
            },
          ],
        ])
      );
      // The function is the role's only way to an event.
      expect(
        await sqlState(
          reader?.query('SELECT type FROM events') ?? Promise.resolve()
        )
      ).toBe('42501');
    });

    it('looks at one window of deliveries, and says where to read on', async () => {
      const realm = randomUUID();
      const subscriptionId = randomUUID();
      const oldest = await queued(realm, subscriptionId, SIGNED_OUT, NOW);
      const last = await queued(realm, subscriptionId, SIGNED_IN, NOW + 1);
      await pool().query(
        `WITH written AS (
             INSERT INTO events (id, realm_id, category, type, time, data, schema_version)
             SELECT uuidv7(), $1, 'user', $2, $4, '{}', 1 FROM generate_series(1, $5::int)
             RETURNING id, realm_id, xid, seq, time)
           INSERT INTO event_deliveries (destination_kind, destination_id, event_id, realm_id,
             event_xid, event_seq, event_time, status, next_attempt_at, created_at, updated_at,
             finished_at)
           SELECT 'webhook', $3, id, realm_id, xid, seq, time, 'delivered', $4, $4, $4, $4
             FROM written`,
        [realm, SIGNED_IN, subscriptionId, NOW + 2, WEBHOOK_DELIVERY_WINDOW - 1]
      );

      // Nothing in the window matches: the page is empty and names the window's last row.
      const filters = { eventTypes: [SIGNED_OUT] };
      const empty = await history.pageDeliveries(
        realm,
        subscriptionId,
        { limit: 5 },
        filters
      );
      expect(empty).toEqual({
        deliveries: [],
        scannedTo: { at: NOW + 1, id: last.id },
      });
      const rest = await history.pageDeliveries(
        realm,
        subscriptionId,
        { limit: 5, after: { at: NOW + 1, id: last.id } },
        filters
      );
      expect(rest.deliveries.map((delivery) => delivery.id)).toEqual([
        oldest.id,
      ]);
      expect(rest.scannedTo).toBeNull();
      // A page its limit ends names no such row.
      const full = await history.pageDeliveries(realm, subscriptionId, {
        limit: 5,
      });
      expect(full.deliveries).toHaveLength(5);
      expect(full.scannedTo).toBeNull();
    });
  });

  describe('destinations that stand for every client (back-channel logout)', () => {
    async function realmRow(): Promise<string> {
      const realm = randomUUID();
      await pool().query(`INSERT INTO realms (id, name) VALUES ($1, $2)`, [
        realm,
        `r-${realm}`,
      ]);
      return realm;
    }

    /** `count` clients `<prefix>1`…, as a registration writes them. */
    async function clients(
      realm: string,
      prefix: string,
      count = 1,
      state: { uri?: boolean; enabled?: boolean; suspended?: boolean } = {}
    ): Promise<void> {
      await pool().query(
        `INSERT INTO oauth_clients (realm_id, client_id, client_secret_hash, name, redirect_uris,
           backchannel_logout_uri, backchannel_logout_uri_source, enabled, suspended)
         SELECT $1::uuid, $2 || i, 'unused', 'c', '["https://a.example/cb"]'::jsonb,
           CASE WHEN $4 THEN 'https://rp.example/logout' END, CASE WHEN $4 THEN 'client' END, $5, $6
         FROM generate_series(1, $3::int) i`,
        [
          realm,
          prefix,
          count,
          state.uri ?? true,
          state.enabled ?? true,
          state.suspended ?? false,
        ]
      );
    }

    async function rowId(realm: string, clientId: string): Promise<string> {
      const { rows: found } = await pool().query(
        `SELECT id::text FROM oauth_clients WHERE realm_id = $1 AND client_id = $2`,
        [realm, clientId]
      );
      return found[0].id;
    }

    const ended = (
      realm: string,
      clientId: string
    ): EmitEvent<'urn:qauth:event:user.client_session_ended:v1-rc.0'> => {
      const userId = randomUUID();
      return {
        type: CLIENT_SESSION_ENDED,
        realm,
        actor: { type: 'user', id: userId },
        subject: { type: 'user', id: userId },
        client: { id: clientId },
        data: { sid: randomUUID(), reason: 'sign_out' },
      };
    };

    const eachClient = (realm: string): EventDeliveryDestination =>
      destination(realm, realm, {
        types: [CLIENT_SESSION_ENDED],
        eachClient: 'backchannel_logout',
      });

    it('names the owner of a due notice whose client set its own URI, and none for an admin’s', async () => {
      const realm = await realmRow();
      await clients(realm, 'own');
      await clients(realm, 'admin');
      await pool().query(
        `UPDATE oauth_clients SET backchannel_logout_uri_source = 'admin'
         WHERE realm_id = $1 AND client_id = 'admin1'`,
        [realm]
      );
      const kinds = ['backchannel_logout'];
      const destinations = [
        { ...eachClient(realm), kind: 'backchannel_logout' },
      ];
      await queue.fanOut({ kinds, destinations, now: NOW });
      const notice = ended(realm, 'own1');
      await store.emitInOwnTransaction(notice);
      await store.emitInOwnTransaction(ended(realm, 'admin1'));
      await queue.fanOut({ kinds, destinations, now: NOW });

      const due = await queue.dueDestinations(kinds, NOW);
      expect(new Set(due)).toEqual(
        new Set([
          {
            kind: 'backchannel_logout',
            id: await rowId(realm, 'own1'),
            owner: notice.subject?.id,
          },
          { kind: 'backchannel_logout', id: await rowId(realm, 'admin1') },
        ])
      );
    });

    it('lists a client once for each user with a notice due there, and claims by user', async () => {
      const realm = await realmRow();
      await clients(realm, 'own');
      const id = await rowId(realm, 'own1');
      const kinds = ['backchannel_logout'];
      const kind = 'backchannel_logout';
      const destinations = [{ ...eachClient(realm), kind }];
      await queue.fanOut({ kinds, destinations, now: NOW });
      const [first, second] = [ended(realm, 'own1'), ended(realm, 'own1')];
      const about = (notice: typeof first): string =>
        notice.subject?.id as string;
      await store.emitInOwnTransaction(first);
      await store.emitInOwnTransaction(first);
      await store.emitInOwnTransaction(second);
      await queue.fanOut({ kinds, destinations, now: NOW });

      expect(new Set(await queue.dueDestinations(kinds, NOW))).toEqual(
        new Set([
          { kind, id, owner: about(first) },
          { kind, id, owner: about(second) },
        ])
      );
      const claims = await queue.claim({
        picks: [
          { kind, id, limit: 1, owner: about(second) },
          { kind, id, limit: 1, owner: about(first) },
        ],
        now: NOW,
        leaseMs: 60_000,
        maxAttempts: 3,
      });
      expect(
        claims.map((claim) => [claim.owner, claim.event?.subject?.id]).sort()
      ).toEqual(
        [about(first), about(second)].sort().map((user) => [user, user])
      );
    });

    it('lists a realm once, however many of its clients have a URI', async () => {
      const source = createBackchannelLogoutClientsRepository(db());
      const [many, one, none, off] = [
        await realmRow(),
        await realmRow(),
        await realmRow(),
        await realmRow(),
      ];
      await clients(many, 'rp', 500);
      await clients(one, 'rp');
      await clients(none, 'rp', 3, { uri: false });
      await clients(off, 'disabled', 1, { enabled: false });
      await clients(off, 'suspended', 1, { suspended: true });

      expect(await source.listRealms()).toEqual([many, one].sort());
    });

    it('reads one entry of the partial index per realm', async () => {
      await clients(await realmRow(), 'rp', 5_000);
      await clients(await realmRow(), 'plain', 5_000, { uri: false });
      await clients(await realmRow(), 'rp', 5_000);
      await pool().query('ANALYZE oauth_clients');
      const queries: string[] = [];
      const recording = drizzle(pool(), {
        logger: { logQuery: (query) => void queries.push(query) },
      }) as unknown as Database;
      await createBackchannelLogoutClientsRepository(recording).listRealms();

      const { rows: plan } = await pool().query(
        `EXPLAIN (ANALYZE) ${defined(queries[0])}`
      );
      const text = plan.map((row) => row['QUERY PLAN']).join('\n');
      expect(text).toContain('idx_oauth_clients_backchannel_logout_realm');
      expect(text).not.toContain('Seq Scan on oauth_clients');
      // The first realm, then one descent after each of the two found.
      const read = [
        ...text.matchAll(
          /backchannel_logout_realm on .*actual time=\S+ rows=([\d.]+) loops=(\d+)/g
        ),
      ];
      expect(read).toHaveLength(2);
      for (const [, perLoop] of read)
        expect(Number(perLoop)).toBeLessThanOrEqual(1);
    });

    it('writes one delivery, to the client the event names, and none to the others', async () => {
      const [realm, other] = [await realmRow(), await realmRow()];
      await clients(realm, 'rp', 300);
      await clients(realm, 'plain', 1, { uri: false });
      await clients(realm, 'disabled', 1, { enabled: false });
      await clients(realm, 'suspended', 1, { suspended: true });
      await clients(other, 'elsewhere');
      const destinations = [eachClient(realm)];
      await start(destinations);

      const first = await store.emitInOwnTransaction(ended(realm, 'rp7'));
      const second = await store.emitInOwnTransaction(ended(realm, 'rp7'));
      for (const name of [
        'plain1',
        'disabled1',
        'suspended1',
        'elsewhere1',
        'unknown',
      ]) {
        await store.emitInOwnTransaction(ended(realm, name));
      }
      await store.emitInOwnTransaction(signedIn(realm));

      expect(
        await queue.fanOut({ kinds: KINDS, destinations, now: NOW })
      ).toMatchObject({
        events: 8,
        deliveries: 2,
      });
      const target = await rowId(realm, 'rp7');
      expect(
        (await rows()).map((row) => [row.destination_id, row.event_id])
      ).toEqual([
        [target, first],
        [target, second],
      ]);
    });

    it('holds an event back for retention while its client has not finished it', async () => {
      const realm = await realmRow();
      await clients(realm, 'rp');
      const destinations = [eachClient(realm)];
      await start(destinations);
      const event = await store.emitInOwnTransaction(ended(realm, 'rp1'));
      await queue.fanOut({ kinds: KINDS, destinations, now: NOW });
      const served = { kinds: ['test'], destinations };

      const held = decodeEventPosition(await queue.minOffered(realm));
      expect(await offeredPosition(db(), realm, served)).toEqual(held);
      const { rows: at } = await pool().query(
        `SELECT xid::text, seq::text FROM events WHERE id = $1`,
        [event]
      );
      expect(held).toMatchObject({
        xid: BigInt(at[0].xid),
        seq: BigInt(at[0].seq) - 1n,
      });
    });
  });

  describe('a role holding only the delivery grants', () => {
    const ROLE = 'qauth_event_delivery';
    let delivery: Pool | undefined;
    let deliveryQueue: EventDeliveriesRepository;

    beforeAll(async () => {
      if (!dockerUp || !ctx) return;
      await pool().query(`CREATE ROLE ${ROLE} LOGIN PASSWORD '${ROLE}'`);
      await pool().query(`GRANT USAGE ON SCHEMA public TO ${ROLE}`);
      for (let i = 0; i < 2; i += 1) {
        for (const statement of eventDeliveryGrantStatements(ROLE))
          await pool().query(statement);
      }
      const url = new URL(ctx.connectionString);
      url.username = ROLE;
      url.password = ROLE;
      delivery = new Pool({ connectionString: url.toString(), max: 4 });
      deliveryQueue = createEventDeliveriesRepository(
        drizzle(delivery) as unknown as Database
      );
    });

    afterAll(async () => {
      await delivery?.end();
    });

    it('fans out, claims, records, releases and reads its metrics', async () => {
      const realm = randomUUID();
      const destinations = [destination(realm, 'a')];
      await deliveryQueue.fanOut({ kinds: KINDS, destinations, now: NOW });
      await store.emitInOwnTransaction(signedIn(realm));
      expect(
        await deliveryQueue.fanOut({ kinds: KINDS, destinations, now: NOW })
      ).toMatchObject({
        deliveries: 1,
      });

      expect(await deliveryQueue.dueDestinations(['test'], NOW)).toEqual([
        { kind: 'test', id: 'a' },
      ]);
      const pick = {
        picks: [{ kind: 'test', id: 'a', limit: 1 }],
        leaseMs: LEASE,
        maxAttempts: 5,
      };
      const [first] = await deliveryQueue.claim({ ...pick, now: NOW });
      assert.isDefined(first);
      expect(await deliveryQueue.release([first], NOW)).toBe(1);
      const [second] = await deliveryQueue.claim({ ...pick, now: NOW });
      assert.isDefined(second);
      expect(
        await deliveryQueue.record(second, { result: 'delivered' }, NOW)
      ).toBe(true);

      expect(await deliveryQueue.pendingByKind()).toEqual({});
      expect(
        await deliveryQueue.deliveryLagSeconds(NOW)
      ).toBeGreaterThanOrEqual(0);
      expect(
        decodeEventPosition(await deliveryQueue.minOffered(realm)).realmId
      ).toBe(realm);
      expect(await deliveryQueue.listForEvent(first.eventId)).toHaveLength(1);

      // The clients an event names, and the realms that have such a client.
      await deliveryQueue.fanOut({
        kinds: KINDS,
        destinations: [
          ...destinations,
          {
            kind: 'other',
            id: realm,
            realmId: realm,
            eachClient: 'backchannel_logout',
          },
        ],
        now: NOW,
      });
      await store.emitInOwnTransaction({
        ...signedIn(realm),
        client: { id: 'rp' },
      });
      expect(
        await deliveryQueue.fanOut({
          kinds: KINDS,
          destinations: [
            {
              kind: 'other',
              id: realm,
              realmId: realm,
              eachClient: 'backchannel_logout',
            },
          ],
          now: NOW,
        })
      ).toMatchObject({ events: 1, deliveries: 0 });
      expect(
        await createBackchannelLogoutClientsRepository(
          drizzle(defined(delivery)) as unknown as Database
        ).listRealms()
      ).toEqual([]);
      await deliveryQueue.fanOut({ kinds: KINDS, destinations: [], now: NOW });
    });

    /** A realm and a webhook subscription of it, enabled, written as the owner. */
    async function subscription(): Promise<{ realm: string; id: string }> {
      const realm = randomUUID();
      const id = randomUUID();
      await pool().query(`INSERT INTO realms (id, name) VALUES ($1, $2)`, [
        realm,
        `r-${realm}`,
      ]);
      await pool().query(
        `INSERT INTO webhook_subscriptions (id, realm_id, url, categories, secret_ref)
           VALUES ($1, $2, 'https://hooks.example/in', '["user"]', 'kid-1')`,
        [id, realm]
      );
      return { realm, id };
    }

    it('disables a webhook subscription after its failed events, and writes its admin event through the function alone (#538)', async () => {
      const { realm, id } = await subscription();
      const destinations = createWebhookDestinationsRepository(
        drizzle(delivery as Pool) as unknown as Database
      );
      const finished = {
        realmId: realm,
        subscriptionId: id,
        delivered: false,
        disableAfter: 2,
      };
      expect(
        await destinations.recordFinished({ ...finished, at: NOW })
      ).toEqual({
        disabled: false,
        consecutiveFailures: 1,
      });
      expect(
        await destinations.recordFinished({ ...finished, at: NOW + 1 })
      ).toEqual({
        disabled: true,
        consecutiveFailures: 2,
      });

      const { rows: written } = await pool().query(
        `SELECT type, category, actor_type, actor_id, subject_type, subject_id, data
           FROM events WHERE realm_id = $1`,
        [realm]
      );
      expect(written).toEqual([
        {
          type: 'urn:qauth:event:webhook.subscription_disabled:v1-rc.0',
          category: 'admin',
          actor_type: 'system',
          actor_id: null,
          subject_type: 'webhook_subscription',
          subject_id: id,
          data: { reason: 'consecutive_failures', consecutiveFailures: 2 },
        },
      ]);
      expect(await store.verifyChain(realm)).toMatchObject({
        ok: true,
        rowsChecked: 1,
      });
      const { rows: after } = await pool().query(
        `SELECT enabled, disabled_reason, consecutive_failures FROM webhook_subscriptions WHERE id = $1`,
        [id]
      );
      expect(after).toEqual([
        {
          enabled: false,
          disabled_reason: 'consecutive_failures',
          consecutive_failures: 2,
        },
      ]);
    });

    it('cannot append the disable event for a subscription its own transaction did not disable, or any other event (#538)', async () => {
      const APPEND = `SELECT "events_append_webhook_subscription_disabled"(
         uuidv7(), $1::uuid, 'admin', $2, 0, 'system', NULL, NULL, 'webhook_subscription',
         $3, NULL, NULL, NULL, NULL, $4::jsonb, 1::smallint, NULL, NULL)`;
      const DISABLED = 'urn:qauth:event:webhook.subscription_disabled:v1-rc.0';
      const role = delivery as Pool;

      // Disabled for failures by an earlier transaction: not this one's to report.
      const earlier = await subscription();
      await pool().query(
        `UPDATE webhook_subscriptions
            SET enabled = false, disabled_reason = 'consecutive_failures', consecutive_failures = 3
          WHERE id = $1`,
        [earlier.id]
      );
      const data = { reason: 'consecutive_failures', consecutiveFailures: 3 };
      expect(
        await sqlState(
          role.query(APPEND, [
            earlier.realm,
            DISABLED,
            earlier.id,
            JSON.stringify(data),
          ])
        )
      ).toBe('42501');

      // In the transaction that disabled it: that event alone, with the count it left.
      const fresh = await subscription();
      for (const [type, body] of [
        [
          'urn:qauth:event:user.signed_in:v1-rc.0',
          { reason: 'consecutive_failures', consecutiveFailures: 1 },
        ],
        [DISABLED, { reason: 'consecutive_failures', consecutiveFailures: 7 }],
        [
          DISABLED,
          {
            reason: 'consecutive_failures',
            consecutiveFailures: 1,
            extra: true,
          },
        ],
      ] as const) {
        const client = await role.connect();
        try {
          await client.query('BEGIN');
          await client.query(
            `SELECT * FROM "webhook_subscriptions_record_delivery"($1, $2, false, $3, 1)`,
            [fresh.realm, fresh.id, NOW]
          );
          expect(
            await sqlState(
              client.query(APPEND, [
                fresh.realm,
                type,
                fresh.id,
                JSON.stringify(body),
              ])
            ),
            `${type} ${JSON.stringify(body)}`
          ).toBe('42501');
        } finally {
          await client.query('ROLLBACK');
          client.release();
        }
      }
      const { rows } = await pool().query(
        `SELECT count(*)::int AS n FROM events WHERE realm_id = ANY($1::uuid[])`,
        [[earlier.realm, fresh.realm]]
      );
      expect(rows).toEqual([{ n: 0 }]);
    });

    it('cannot write or delete events, delete deliveries, or read another table', async () => {
      const realm = randomUUID();
      await store.emitInOwnTransaction(signedIn(realm));
      for (const statement of [
        `INSERT INTO events (id, realm_id, category, type, time, data, schema_version)
           VALUES (uuidv7(), '${realm}', 'user', 'x', 0, '{}', 1)`,
        `DELETE FROM events`,
        `DELETE FROM event_deliveries`,
        `SELECT * FROM realm_keys`,
        `SELECT * FROM sessions`,
        `SELECT * FROM users`,
      ]) {
        expect(
          await sqlState(delivery?.query(statement) ?? Promise.resolve()),
          statement
        ).toBe('42501');
      }
    });
  });
});
