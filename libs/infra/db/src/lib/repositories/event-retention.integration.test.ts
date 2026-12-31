/**
 * Real-Postgres integration tests for event retention (issue #536).
 *
 * What only a database can prove: a realm's events past its retention are
 * deleted, oldest first and in batches, and the younger ones stay; an event
 * stays while an enabled destination has not finished it, and a disabled one
 * does not hold it; the admin chain loses only its start, never its head,
 * and verifies from the anchor retention keeps, which breaks when changed;
 * a row that breaks the chain is never pruned away; two job instances at
 * once delete each row once; no role can delete from `events` or write an
 * anchor, while the delivery role does all of the job's work through
 * `events_delete_expired` (#1866), which deletes nothing before the realm's
 * retention has ended, whatever it is asked.
 *
 * Requires Docker; self-skips without it, same as the sibling suites.
 */
import { randomUUID } from 'node:crypto';

import type { EventCategory } from '@qauth-labs/shared-events';
import { requireDockerOrSkip } from '@qauth-labs/shared-testing';
import { defined } from '@qauth-labs/shared-testing/defined';
import {
  DAY_MS,
  type EventRetentionPolicy,
} from '@qauth-labs/shared-validation';
import { drizzle } from 'drizzle-orm/node-postgres';
import { Pool, type PoolClient } from 'pg';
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
  AdminEventInput,
  Database,
  DbTransaction,
  EmitEvent,
  EventDeliveriesRepository,
  EventRetentionRepository,
  EventsRepository,
  OfferedDestinations,
} from '../../types';
import { applyDatabaseUserGrants } from '../database-users/apply';
import type { DatabaseUserAssignment } from '../database-users/roles';
import { eventDeliveryGrantStatements } from '../events/delivery-grants';
import { eventsWriterGrantStatements } from '../events/grants';
import { eventRetentionGrantStatements } from '../events/retention-grants';
import { createEventDeliveriesRepository } from './event-deliveries.repository';
import { createEventRetentionRepository } from './event-retention.repository';
import { createEventsRepository } from './events.repository';
import { type IntegrationDb, setupIntegrationDb } from './integration-setup';

const LEASE = 60_000;
/** Each service role's database user, with the grants the map gives it (#498). */
const USERS: DatabaseUserAssignment = {
  web: 'qauth_web',
  api: 'qauth_api',
  admin: 'qauth_admin',
  signer: 'qauth_signer',
  delivery: 'qauth_delivery',
};
const ADMIN_ID = '0192f1c4-4444-7000-8000-000000000004';
const POLICY: EventRetentionPolicy = {
  userEventRetentionDays: 90,
  adminEventRetentionDays: 365,
};

function signedIn(
  realm: string
): EmitEvent<'urn:qauth:event:user.signed_in:v1-rc.0'> {
  const userId = randomUUID();
  return {
    type: 'urn:qauth:event:user.signed_in:v1-rc.0',
    realm,
    actor: { type: 'user', id: userId },
    subject: { type: 'user', id: userId },
    data: { method: 'password' },
  };
}

function change(realm: string): AdminEventInput {
  return {
    realm,
    actor: { type: 'user', id: ADMIN_ID },
    operation: 'realms.mail.write',
    target: { type: 'realm', id: realm },
    before: { fromName: 'QAuth' },
    after: { fromName: `Ops ${randomUUID()}` },
  };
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

describe('event retention integration (real Postgres)', () => {
  let ctx: IntegrationDb | undefined;
  let dockerUp = false;
  /**
   * The database's clock when the case began, which decides what is old
   * enough to go (`events_delete_expired`): every time is counted from it.
   */
  let databaseNow = 0;
  /** The time the next event is written at. */
  let at = 0;
  let store: EventsRepository;
  let queue: EventDeliveriesRepository;
  let retention: EventRetentionRepository;
  const userPools = new Map<string, Pool>();

  beforeAll(async () => {
    dockerUp = await requireDockerOrSkip();
    if (!dockerUp) return;
    // A container of its own: a case below creates roles, which are
    // cluster-wide and outlive the database, so on a shared server their
    // fixed names would meet the next suite's.
    ctx = await setupIntegrationDb({ privateContainer: true });
    store = createEventsRepository(ctx.database.db, { now: () => at });
    queue = createEventDeliveriesRepository(ctx.database.db);
    retention = createEventRetentionRepository(ctx.database.db);
    for (const user of Object.values(USERS))
      await ctx.database.pool.query(
        `CREATE ROLE ${user} LOGIN PASSWORD '${user}'`
      );
    await applyDatabaseUserGrants(
      { connectionString: ctx.connectionString },
      USERS
    );
  }, 180_000);

  afterAll(async () => {
    await Promise.all([...userPools.values()].map((p) => p.end()));
    await ctx?.teardown();
  });

  beforeEach(async (testCtx) => {
    if (!dockerUp || !ctx) {
      testCtx.skip();
      return;
    }
    await ctx.reset();
    const {
      rows: [clock],
    } = await ctx.database.pool.query<{ now: string }>(
      'SELECT (extract(epoch FROM now()) * 1000)::bigint::text AS now'
    );
    databaseNow = Number(defined(clock).now);
    at = databaseNow;
  });

  function pool(): Pool {
    if (!ctx) throw new Error('no ctx');
    return ctx.database.pool;
  }

  function db(): Database {
    if (!ctx) throw new Error('no ctx');
    return ctx.database.db;
  }

  /** A pool that connects as the database user `user`. */
  function asUser(user: string): Pool {
    let found = userPools.get(user);
    if (found === undefined) {
      if (!ctx) throw new Error('no ctx');
      const url = new URL(ctx.connectionString);
      url.username = user;
      url.password = user;
      found = new Pool({ connectionString: url.toString(), max: 2 });
      userPools.set(user, found);
    }
    return found;
  }

  async function userEventAt(realm: string, daysAgo: number): Promise<string> {
    at = databaseNow - daysAgo * DAY_MS;
    return store.emitInOwnTransaction(signedIn(realm));
  }

  async function adminEventAt(realm: string, daysAgo: number): Promise<string> {
    at = databaseNow - daysAgo * DAY_MS;
    return db().transaction((tx: DbTransaction) =>
      store.emitAdminEvent(tx, change(realm))
    );
  }

  async function eventIds(
    realm: string,
    category?: EventCategory
  ): Promise<string[]> {
    const { rows } = await pool().query<{ id: string }>(
      `SELECT id::text FROM events WHERE realm_id = $1 AND ($2::text IS NULL OR category = $2)
        ORDER BY events.seq`,
      [realm, category ?? null]
    );
    return rows.map((row) => row.id);
  }

  /**
   * What one job run does for one realm: every category, batch by batch,
   * until a batch is not full. Returns the rows deleted, or `busy`.
   */
  async function prune(
    realm: string,
    options: {
      policy?: EventRetentionPolicy;
      served?: OfferedDestinations;
      limit?: number;
      repo?: EventRetentionRepository;
    } = {}
  ): Promise<number | 'busy'> {
    const repo = options.repo ?? retention;
    const policy = options.policy ?? POLICY;
    const through = await repo.offeredThrough(realm, options.served);
    let deleted = 0;
    for (const [category, days] of [
      ['user', policy.userEventRetentionDays],
      ['admin', policy.adminEventRetentionDays],
    ] as const) {
      for (;;) {
        const batch = await repo.deleteBatch({
          realmId: realm,
          category,
          before: databaseNow - days * DAY_MS,
          through,
          limit: options.limit ?? 100,
        });
        if (batch.status === 'busy') return 'busy';
        deleted += batch.deleted;
        if (!batch.more) break;
      }
    }
    return deleted;
  }

  describe('the retention rule', () => {
    it('with 90 days set, deletes a user event 91 days old and keeps one 89 days old', async () => {
      const realm = randomUUID();
      await userEventAt(realm, 91);
      const young = await userEventAt(realm, 89);

      expect(await prune(realm)).toBe(1);
      expect(await eventIds(realm)).toEqual([young]);
    });

    it('deletes the oldest first, in batches', async () => {
      const realm = randomUUID();
      const byAge = new Map<number, string>();
      for (const days of [97, 100, 96, 99, 98])
        byAge.set(days, await userEventAt(realm, days));
      const through = await retention.offeredThrough(realm);
      const batch = (limit: number) =>
        retention.deleteBatch({
          realmId: realm,
          category: 'user',
          before: databaseNow - 90 * DAY_MS,
          through,
          limit,
        });

      expect(await batch(2)).toEqual({
        status: 'done',
        deleted: 2,
        more: true,
        anchor: null,
        chainBreak: null,
      });
      expect(new Set(await eventIds(realm))).toEqual(
        new Set([byAge.get(98), byAge.get(97), byAge.get(96)])
      );
      expect(await batch(2)).toMatchObject({ deleted: 2, more: true });
      expect(await eventIds(realm)).toEqual([byAge.get(96)]);
      expect(await batch(2)).toMatchObject({ deleted: 1, more: false });
      expect(await eventIds(realm)).toEqual([]);
    });

    it('keeps admin events past the user retention until their own retention', async () => {
      const realm = randomUUID();
      await userEventAt(realm, 100);
      const recentAdmin = await adminEventAt(realm, 100);
      const head = await adminEventAt(realm, 1);

      expect(await prune(realm)).toBe(1);
      expect(await eventIds(realm)).toEqual([recentAdmin, head]);
    });

    it("reads each realm's retention, and the fallback for a realm whose row is gone", async () => {
      const {
        rows: [own],
      } = await pool().query<{ id: string }>(
        `INSERT INTO realms (name, user_event_retention_days, admin_event_retention_days)
         VALUES ('own', 30, 120) RETURNING id::text`
      );
      const gone = randomUUID();
      await userEventAt(defined(own).id, 1);
      await userEventAt(gone, 1);

      const fallback = {
        userEventRetentionDays: 7,
        adminEventRetentionDays: 100,
      };
      expect(await retention.realms(fallback)).toEqual(
        expect.arrayContaining([
          {
            realmId: defined(own).id,
            realmExists: true,
            userEventRetentionDays: 30,
            adminEventRetentionDays: 120,
          },
          { realmId: gone, realmExists: false, ...fallback },
        ])
      );
      expect(await retention.realms(fallback)).toHaveLength(2);
      await expect(
        retention.realms({
          userEventRetentionDays: 7,
          adminEventRetentionDays: 89,
        })
      ).rejects.toThrow(TypeError);
    });

    it("reports the time of each category's oldest event, over every realm", async () => {
      expect(await retention.oldestEventTimes()).toEqual({
        user: null,
        admin: null,
      });
      const [a, b] = [randomUUID(), randomUUID()];
      await userEventAt(a, 10);
      await userEventAt(b, 20);
      await adminEventAt(b, 5);

      expect(await retention.oldestEventTimes()).toEqual({
        user: databaseNow - 20 * DAY_MS,
        admin: databaseNow - 5 * DAY_MS,
      });
    });
  });

  describe('the offered rule', () => {
    const webhooks = (realm: string, ...ids: string[]) =>
      ids.map((id) => ({ kind: 'webhook', id, realmId: realm }));

    /** Fan out, and claim and record the one due delivery of a destination. */
    async function attempt(
      destination: string,
      result: 'delivered' | 'retry' | 'failed',
      now: number
    ): Promise<void> {
      const [claim] = await queue.claim({
        picks: [{ kind: 'webhook', id: destination, limit: 1 }],
        now,
        leaseMs: LEASE,
        maxAttempts: 5,
      });
      assert.isDefined(claim);
      expect(claim).toBeDefined();
      await queue.record(
        claim,
        result === 'delivered'
          ? { result }
          : result === 'retry'
            ? { result, errorClass: 'timeout', nextAttemptAt: now + 1 }
            : { result, errorClass: 'http_status', statusCode: 410 },
        now
      );
    }

    it.each(['delivered', 'failed'] as const)(
      'keeps an expired event with a pending webhook delivery until it is %s',
      async (outcome) => {
        const realm = randomUUID();
        const destinations = webhooks(realm, 'a');
        const served = { kinds: ['webhook'], destinations };
        await queue.fanOut({
          kinds: ['webhook'],
          destinations,
          now: databaseNow,
        });
        const old = await userEventAt(realm, 91);
        await queue.fanOut({
          kinds: ['webhook'],
          destinations,
          now: databaseNow,
        });

        expect(await prune(realm, { served })).toBe(0);
        await attempt('a', 'retry', databaseNow);
        expect(await prune(realm, { served })).toBe(0);
        expect(await eventIds(realm)).toEqual([old]);

        await attempt('a', outcome, databaseNow + 1);
        expect(await prune(realm, { served })).toBe(1);
        expect(await eventIds(realm)).toEqual([]);
        // The delivery history goes with the event, through the foreign key.
        expect(await queue.listForEvent(old)).toEqual([]);
      }
    );

    it('keeps an event the fan-out has not read yet', async () => {
      const realm = randomUUID();
      const destinations = webhooks(realm, 'a');
      await queue.fanOut({
        kinds: ['webhook'],
        destinations,
        now: databaseNow,
      });
      const old = await userEventAt(realm, 91);

      expect(
        await prune(realm, { served: { kinds: ['webhook'], destinations } })
      ).toBe(0);
      expect(await eventIds(realm)).toEqual([old]);
    });

    it('lets no disabled destination of a listed route hold an event back', async () => {
      const realm = randomUUID();
      await queue.fanOut({
        kinds: ['webhook'],
        destinations: webhooks(realm, 'a', 'b'),
        now: databaseNow,
      });
      const old = await userEventAt(realm, 91);
      await queue.fanOut({
        kinds: ['webhook'],
        destinations: webhooks(realm, 'a', 'b'),
        now: databaseNow,
      });
      await attempt('a', 'delivered', databaseNow);

      // Without the route's listing, b's pending delivery counts.
      expect(await prune(realm)).toBe(0);
      // A route that lists only `a`: b is disabled.
      expect(
        await prune(realm, {
          served: { kinds: ['webhook'], destinations: webhooks(realm, 'a') },
        })
      ).toBe(1);
      expect(await eventIds(realm)).toEqual([]);
      expect(await queue.listForEvent(old)).toEqual([]);
    });

    it("lets no route kind without an enabled destination hold the realm's events back", async () => {
      const realm = randomUUID();
      await queue.fanOut({
        kinds: ['webhook'],
        destinations: webhooks(realm, 'a'),
        now: databaseNow,
      });
      await userEventAt(realm, 91);

      expect(await prune(realm)).toBe(0);
      expect(
        await prune(realm, { served: { kinds: ['webhook'], destinations: [] } })
      ).toBe(1);
    });

    it('stops the admin chain at its oldest row not offered yet', async () => {
      const realm = randomUUID();
      const destinations = webhooks(realm, 'a');
      const served = { kinds: ['webhook'], destinations };
      await adminEventAt(realm, 400);
      await queue.fanOut({
        kinds: ['webhook'],
        destinations,
        now: databaseNow,
      });
      const second = await adminEventAt(realm, 399);
      const third = await adminEventAt(realm, 398);
      const head = await adminEventAt(realm, 1);
      await queue.fanOut({
        kinds: ['webhook'],
        destinations,
        now: databaseNow,
      });
      // The third is delivered; the second is still being retried.
      const claims = await queue.claim({
        picks: [{ kind: 'webhook', id: 'a', limit: 3 }],
        now: databaseNow,
        leaseMs: LEASE,
        maxAttempts: 5,
      });
      for (const claim of claims) {
        await queue.record(
          claim,
          claim.eventId === second
            ? {
                result: 'retry',
                errorClass: 'timeout',
                nextAttemptAt: databaseNow + 1,
              }
            : { result: 'delivered' },
          databaseNow
        );
      }

      expect(await prune(realm, { served })).toBe(1);
      // The first is deleted; the third, offered, waits behind the second.
      expect(await eventIds(realm)).toEqual([second, third, head]);
    });
  });

  describe('the admin chain', () => {
    it('verifies from the anchor after its oldest rows are deleted, and fails once the anchor is changed', async () => {
      const realm = randomUUID();
      const old = [
        await adminEventAt(realm, 400),
        await adminEventAt(realm, 390),
        await adminEventAt(realm, 380),
      ];
      const kept = [
        await adminEventAt(realm, 10),
        await adminEventAt(realm, 1),
      ];
      const before = await store.verifyChain(realm);
      expect(before).toMatchObject({ ok: true, rowsChecked: 5 });
      const { rows: oldRows } = await pool().query<{
        seq: string;
        hash: Buffer;
      }>(
        'SELECT seq::text, hash FROM events WHERE id = ANY($1::uuid[]) ORDER BY events.seq',
        [old]
      );

      expect(await prune(realm)).toBe(3);
      expect(await eventIds(realm)).toEqual(kept);
      const anchor = {
        seq: BigInt(defined(oldRows[2]).seq),
        hash: defined(oldRows[2]).hash.toString('hex'),
      };
      const { rows: stored } = await pool().query(
        'SELECT seq::text, encode(hash, $2) AS hash FROM event_chain_anchors WHERE realm_id = $1',
        [realm, 'hex']
      );
      expect(stored).toEqual([
        { seq: defined(oldRows[2]).seq, hash: anchor.hash },
      ]);

      // From the anchor, by default, and from any point retention has passed.
      const after = await store.verifyChain(realm);
      expect(after).toEqual({
        ok: true,
        realmId: realm,
        from: anchor,
        rowsChecked: 2,
        head: before.ok ? before.head : null,
      });
      const fromOldPoint = await store.verifyChain(realm, {
        seq: BigInt(defined(oldRows[0]).seq),
        hash: defined(oldRows[0]).hash.toString('hex'),
      });
      expect(fromOldPoint).toMatchObject({
        ok: true,
        from: anchor,
        rowsChecked: 2,
      });
      expect(
        await store.verifyChain(realm, {
          seq: anchor.seq,
          hash: 'ab'.repeat(32),
        })
      ).toMatchObject({
        ok: false,
        break: { id: null, seq: anchor.seq, reason: 'anchor_mismatch' },
      });

      await pool().query(
        `UPDATE event_chain_anchors SET hash = decode(repeat('ab', 32), 'hex') WHERE realm_id = $1`,
        [realm]
      );
      expect(await store.verifyChain(realm)).toMatchObject({
        ok: false,
        rowsChecked: 0,
        break: { id: kept[0], reason: 'prev_hash_mismatch' },
      });
    });

    it('never deletes the head, so the next admin event still follows the chain', async () => {
      const realm = randomUUID();
      await adminEventAt(realm, 400);
      await adminEventAt(realm, 399);
      const head = await adminEventAt(realm, 398);

      expect(await prune(realm)).toBe(2);
      expect(await eventIds(realm)).toEqual([head]);
      // The old head is the start of the chain once a new admin event follows it.
      const next = await adminEventAt(realm, 0);
      expect(await prune(realm)).toBe(1);
      expect(await eventIds(realm)).toEqual([next]);
      expect(await store.verifyChain(realm)).toMatchObject({
        ok: true,
        rowsChecked: 1,
        head: { id: next },
      });
    });

    it('stops at a row that breaks the chain, and leaves it for verifyChain to report', async () => {
      const realm = randomUUID();
      const first = await adminEventAt(realm, 400);
      const changed = await adminEventAt(realm, 399);
      await adminEventAt(realm, 398);
      await adminEventAt(realm, 1);
      const client: PoolClient = await pool().connect();
      try {
        await client.query('BEGIN');
        await client.query('SET LOCAL session_replication_role = replica');
        await client.query(
          `UPDATE events SET data = jsonb_set(data, '{operation}', '"realms.keys.write"') WHERE id = $1`,
          [changed]
        );
        await client.query('COMMIT');
      } finally {
        client.release();
      }

      const through = await retention.offeredThrough(realm);
      const batch = await retention.deleteBatch({
        realmId: realm,
        category: 'admin',
        before: databaseNow - 365 * DAY_MS,
        through,
        limit: 100,
      });
      expect(batch).toMatchObject({
        status: 'done',
        deleted: 1,
        more: false,
        chainBreak: { id: changed, reason: 'hash_mismatch' },
      });
      expect(await eventIds(realm)).not.toContain(first);
      expect(await store.verifyChain(realm)).toMatchObject({
        ok: false,
        break: { id: changed, reason: 'hash_mismatch' },
      });
      expect(await prune(realm)).toBe(0);
    });

    it('deletes admin rows written before the chain by their time', async () => {
      const realm = randomUUID();
      // A suspension migration 0031 copied from audit_logs: an admin row
      // without a hash, which events_admin_chained (NOT VALID) let stay.
      const client: PoolClient = await pool().connect();
      try {
        await client.query('BEGIN');
        await client.query(
          'ALTER TABLE events DROP CONSTRAINT events_admin_chained'
        );
        await client.query(
          `INSERT INTO events (id, realm_id, category, type, time, data, schema_version)
           VALUES (uuidv7(), $1, 'admin', 'urn:qauth:event:client.suspended:v1-rc.0', $2, '{}', 1)`,
          [realm, databaseNow - 400 * DAY_MS]
        );
        await client.query(
          `ALTER TABLE events ADD CONSTRAINT events_admin_chained
             CHECK ((category = 'admin') = (hash IS NOT NULL)) NOT VALID`
        );
        await client.query('COMMIT');
      } catch (error) {
        await client.query('ROLLBACK');
        throw error;
      } finally {
        client.release();
      }
      const head = await adminEventAt(realm, 1);

      expect(await prune(realm)).toBe(1);
      expect(await eventIds(realm)).toEqual([head]);
    });
  });

  describe('events_delete_expired, called by the delivery user (#1866)', () => {
    const MAX_BIGINT = '9223372036854775807';
    const MAX_XID8 = '18446744073709551615';

    /** The function's arguments after the realm; by default the widest there are. */
    interface Call {
      readonly category?: EventCategory;
      readonly before?: string | null;
      readonly throughXid?: string;
      readonly throughSeq?: string;
      readonly limit?: number;
      readonly chain?: readonly string[];
    }

    async function call(realm: string, options: Call = {}): Promise<number> {
      const { rows } = await asUser(USERS.delivery).query<{ deleted: number }>(
        `SELECT deleted FROM events_delete_expired(
           $1::uuid, $2, $3::bigint, $4::text::xid8, $5::bigint, $6::integer, $7::bigint[])`,
        [
          realm,
          options.category ?? 'admin',
          options.before === undefined ? MAX_BIGINT : options.before,
          options.throughXid ?? MAX_XID8,
          options.throughSeq ?? MAX_BIGINT,
          options.limit ?? 10_000,
          options.chain ?? (await chainOf(realm)),
        ]
      );
      return rows[0]?.deleted ?? 0;
    }

    /** The `seq` of every row of the realm's admin chain, oldest first. */
    async function chainOf(realm: string): Promise<string[]> {
      const { rows } = await pool().query<{ seq: string }>(
        `SELECT e.seq::text AS seq FROM events e
          WHERE e.realm_id = $1 AND e.hash IS NOT NULL ORDER BY e.seq`,
        [realm]
      );
      return rows.map((row) => row.seq);
    }

    async function anchorOf(realm: string): Promise<string | undefined> {
      const { rows } = await pool().query<{ seq: string }>(
        'SELECT seq::text AS seq FROM event_chain_anchors WHERE realm_id = $1',
        [realm]
      );
      return rows[0]?.seq;
    }

    /** A realm that keeps its admin events `days` days, or one that is gone. */
    async function realmKeeping(days: number | 'gone'): Promise<string> {
      if (days === 'gone') return randomUUID();
      const { rows } = await pool().query<{ id: string }>(
        `INSERT INTO realms (name, admin_event_retention_days)
         VALUES ($1, $2) RETURNING id::text`,
        [`realm-${randomUUID()}`, days]
      );
      return defined(rows[0]).id;
    }

    it.each([
      ['a realm that keeps them 90 days', 90],
      ['a realm that no longer exists', 'gone'],
    ] as const)(
      'deletes no admin event 89 days old of %s, whatever it is asked',
      async (_label, days) => {
        const realm = await realmKeeping(days);
        const young = [
          await adminEventAt(realm, 89),
          await adminEventAt(realm, 89),
          await adminEventAt(realm, 0),
        ];
        const chain = await chainOf(realm);
        for (const before of [MAX_BIGINT, String(databaseNow)]) {
          for (const limit of [1, 10_000, 2_147_483_647]) {
            for (const listed of [chain, chain.slice(0, 1), []]) {
              expect(await call(realm, { before, limit, chain: listed })).toBe(
                0
              );
            }
          }
        }
        // Nor as an event of the other category.
        expect(await call(realm, { category: 'user' })).toBe(0);
        expect(await eventIds(realm)).toEqual(young);
        expect(await anchorOf(realm)).toBeUndefined();
      }
    );

    it('keeps admin events of a realm that no longer exists 90 days, and no fewer than its caller asks', async () => {
      const realm = await realmKeeping('gone');
      await adminEventAt(realm, 91);
      const kept = [
        await adminEventAt(realm, 89),
        await adminEventAt(realm, 0),
      ];

      // The job's own cut-off, from its fallback of 365 days, holds it back.
      const fallback = String(databaseNow - 365 * DAY_MS);
      expect(await call(realm, { before: fallback })).toBe(0);
      expect(await call(realm)).toBe(1);
      expect(await eventIds(realm)).toEqual(kept);
    });

    it('takes 365 days from the realm’s row: an admin event of 366 days goes, one of 364 stays', async () => {
      const realm = await realmKeeping(365);
      await adminEventAt(realm, 366);
      const kept = [
        await adminEventAt(realm, 364),
        await adminEventAt(realm, 0),
      ];
      const [first] = await chainOf(realm);

      expect(await call(realm)).toBe(1);
      expect(await eventIds(realm)).toEqual(kept);
      expect(await anchorOf(realm)).toBe(first);
      expect(await store.verifyChain(realm)).toMatchObject({
        ok: true,
        rowsChecked: 2,
      });
    });

    it('keeps user events at least a day, and as long as the realm’s row says', async () => {
      const gone = await realmKeeping('gone');
      await userEventAt(gone, 2);
      const young = await userEventAt(gone, 0.9);
      expect(await call(gone, { category: 'user' })).toBe(1);
      expect(await eventIds(gone)).toEqual([young]);

      // The default of the row, 90 days.
      const realm = await realmKeeping(365);
      await userEventAt(realm, 91);
      const kept = await userEventAt(realm, 89);
      expect(await call(realm, { category: 'user' })).toBe(1);
      expect(await eventIds(realm)).toEqual([kept]);
    });

    it('never deletes the newest admin event, however old it is', async () => {
      const realm = await realmKeeping(90);
      await adminEventAt(realm, 4000);
      const newest = await adminEventAt(realm, 3999);

      expect(await call(realm)).toBe(1);
      expect(await call(realm)).toBe(0);
      expect(await eventIds(realm)).toEqual([newest]);
    });

    it('deletes nothing for a list that skips a row of the chain', async () => {
      const realm = await realmKeeping(90);
      const all = [
        await adminEventAt(realm, 400),
        await adminEventAt(realm, 399),
        await adminEventAt(realm, 398),
        await adminEventAt(realm, 0),
      ];
      const [first, second, third] = (await chainOf(realm)) as [
        string,
        string,
        string,
        string,
      ];
      for (const chain of [
        [first, third],
        [second, third],
        [second, first],
        [first, first],
      ]) {
        expect(await sqlState(call(realm, { chain })), chain.join()).toBe(
          '23514'
        );
      }
      expect(await eventIds(realm)).toEqual(all);
      expect(await anchorOf(realm)).toBeUndefined();
    });

    it('deletes nothing when a row was cut out, or the first does not follow the anchor', async () => {
      const cut = await realmKeeping(90);
      const first = await adminEventAt(cut, 400);
      const removed = await adminEventAt(cut, 399);
      const third = await adminEventAt(cut, 398);
      const head = await adminEventAt(cut, 0);
      await pool().query('DELETE FROM events WHERE id = $1', [removed]);
      expect(await sqlState(call(cut))).toBe('23514');
      expect(await eventIds(cut)).toEqual([first, third, head]);

      const moved = await realmKeeping(90);
      const kept = [
        await adminEventAt(moved, 400),
        await adminEventAt(moved, 0),
      ];
      await pool().query(
        `INSERT INTO event_chain_anchors (realm_id, seq, hash)
         VALUES ($1, 1, decode(repeat('ab', 32), 'hex'))`,
        [moved]
      );
      expect(await sqlState(call(moved))).toBe('23514');
      expect(await eventIds(moved)).toEqual(kept);
      expect(await anchorOf(moved)).toBe('1');
    });

    it('deletes no event after the position it is given, and nothing for an argument left NULL', async () => {
      const realm = await realmKeeping(90);
      await adminEventAt(realm, 400);
      const kept = [
        await adminEventAt(realm, 399),
        await adminEventAt(realm, 0),
      ];
      const {
        rows: [row],
      } = await pool().query<{ xid: string; seq: string }>(
        `SELECT e.xid::text AS xid, e.seq::text AS seq FROM events e
          WHERE e.realm_id = $1 ORDER BY e.seq LIMIT 1`,
        [realm]
      );

      expect(await call(realm, { before: null })).toBe(0);
      expect(await eventIds(realm)).toHaveLength(3);
      expect(
        await call(realm, {
          throughXid: defined(row).xid,
          throughSeq: defined(row).seq,
        })
      ).toBe(1);
      expect(await eventIds(realm)).toEqual(kept);
    });

    it('refuses a category it does not know', async () => {
      expect(
        await sqlState(
          call(randomUUID(), { category: 'system' as EventCategory })
        )
      ).toBe('22023');
    });

    it('refuses a snapshot from before the realm’s retention was lengthened', async () => {
      const realm = await realmKeeping(90);
      const kept = [
        await adminEventAt(realm, 120),
        await adminEventAt(realm, 0),
      ];
      const chain = await chainOf(realm);
      for (const level of ['REPEATABLE READ', 'SERIALIZABLE']) {
        await pool().query(
          'UPDATE realms SET admin_event_retention_days = 90 WHERE id = $1',
          [realm]
        );
        const client = await asUser(USERS.delivery).connect();
        try {
          await client.query(`BEGIN ISOLATION LEVEL ${level}`);
          await client.query('SELECT count(*) FROM events');
          await pool().query(
            'UPDATE realms SET admin_event_retention_days = 365 WHERE id = $1',
            [realm]
          );
          expect(
            await sqlState(
              client.query(
                `SELECT * FROM events_delete_expired($1, 'admin', $2, $3::text::xid8, $2, 100, $4)`,
                [realm, MAX_BIGINT, MAX_XID8, chain]
              )
            ),
            level
          ).toBe('25000');
        } finally {
          await client.query('ROLLBACK');
          client.release();
        }
      }
      expect(await eventIds(realm)).toEqual(kept);
    });

    it('holds a job whose clock runs ahead to the database’s', async () => {
      const realm = await realmKeeping(365);
      await adminEventAt(realm, 366);
      const kept = [
        await adminEventAt(realm, 364),
        await adminEventAt(realm, 363),
        await adminEventAt(realm, 0),
      ];
      const repo = createEventRetentionRepository(
        drizzle(asUser(USERS.delivery)) as unknown as Database
      );
      const batch = await repo.deleteBatch({
        realmId: realm,
        category: 'admin',
        before: databaseNow + 1000 * DAY_MS,
        through: await repo.offeredThrough(realm),
        limit: 100,
      });

      expect(batch).toMatchObject({
        status: 'done',
        deleted: 1,
        more: false,
        chainBreak: null,
      });
      expect(await eventIds(realm)).toEqual(kept);
      expect(await store.verifyChain(realm)).toMatchObject({ ok: true });
    });

    it('is the delivery user’s alone: no other role may execute it, and PUBLIC may not', async () => {
      const {
        rows: [acl],
      } = await pool().query<{ grantees: string[] }>(
        `SELECT array_agg(CASE a.grantee WHEN 0 THEN 'PUBLIC' ELSE a.grantee::regrole::text END) AS grantees
           FROM pg_proc p CROSS JOIN LATERAL aclexplode(p.proacl) a
          WHERE p.proname = 'events_delete_expired' AND a.privilege_type = 'EXECUTE'`
      );
      const users = Object.values(USERS);
      expect(
        defined(acl).grantees.filter((grantee) => users.includes(grantee))
      ).toEqual([USERS.delivery]);
      expect(defined(acl).grantees).not.toContain('PUBLIC');
      for (const role of ['web', 'api', 'admin', 'signer'] as const) {
        expect(
          await sqlState(
            asUser(USERS[role]).query(
              `SELECT * FROM events_delete_expired($1, 'user', 0, '0', 0, 1, '{}')`,
              [randomUUID()]
            )
          ),
          role
        ).toBe('42501');
      }
    });
  });

  describe('two job instances at once', () => {
    it('delete each row once and raise no error, as the delivery user', async () => {
      if (!ctx) throw new Error('no ctx');
      const url = new URL(ctx.connectionString);
      url.username = USERS.delivery;
      url.password = USERS.delivery;
      const realms = [randomUUID(), randomUUID()];
      const expected: string[] = [];
      const kept: string[] = [];
      for (const realm of realms) {
        for (let i = 0; i < 12; i += 1)
          expected.push(await userEventAt(realm, 200 - i));
        for (let i = 0; i < 6; i += 1)
          expected.push(await adminEventAt(realm, 400 - i));
        kept.push(await adminEventAt(realm, 1));
      }
      const pools = [0, 1].map(
        () => new Pool({ connectionString: url.toString(), max: 2 })
      );
      try {
        const repos = pools.map((p) =>
          createEventRetentionRepository(drizzle(p) as unknown as Database)
        );
        // Each instance runs every realm, batch by batch, and tries a batch
        // again when the other holds the realm, as the next run would.
        const run = async (repo: EventRetentionRepository): Promise<number> => {
          let deleted = 0;
          for (const realm of realms) {
            const through = await repo.offeredThrough(realm);
            for (const [category, days] of [
              ['user', 90],
              ['admin', 365],
            ] as const) {
              for (;;) {
                const batch = await repo.deleteBatch({
                  realmId: realm,
                  category,
                  before: databaseNow - days * DAY_MS,
                  through,
                  limit: 2,
                });
                if (batch.status === 'busy') continue;
                deleted += batch.deleted;
                if (!batch.more) break;
              }
            }
          }
          return deleted;
        };
        const counts = await Promise.all(repos.map(run));

        expect(defined(counts[0]) + defined(counts[1])).toBe(expected.length);
        const { rows } = await pool().query<{ id: string }>(
          'SELECT id::text FROM events'
        );
        expect(rows.map((row) => row.id).sort()).toEqual([...kept].sort());
        for (const realm of realms) {
          expect(await store.verifyChain(realm)).toMatchObject({
            ok: true,
            rowsChecked: 1,
          });
        }
      } finally {
        await Promise.all(pools.map((p) => p.end()));
      }
    });
  });

  describe('database roles', () => {
    const roles = {
      retention: 'qauth_event_retention',
      writer: 'qauth_event_writer_536',
      delivery: 'qauth_event_delivery_536',
    } as const;

    beforeAll(async () => {
      if (!dockerUp || !ctx) return;
      const statements = {
        retention: eventRetentionGrantStatements,
        writer: eventsWriterGrantStatements,
        delivery: eventDeliveryGrantStatements,
      };
      for (const [key, role] of Object.entries(roles) as [
        keyof typeof roles,
        string,
      ][]) {
        await pool().query(`CREATE ROLE ${role} LOGIN PASSWORD '${role}'`);
        await pool().query(`GRANT USAGE ON SCHEMA public TO ${role}`);
        for (const statement of statements[key](role))
          await pool().query(statement);
      }
    });

    function as(key: keyof typeof roles): Pool {
      return asUser(roles[key]);
    }

    it('lets a role without the retention grant delete nothing from events', async () => {
      const realm = randomUUID();
      await userEventAt(realm, 100);
      for (const key of ['writer', 'delivery'] as const) {
        expect(await sqlState(as(key).query('DELETE FROM events')), key).toBe(
          '42501'
        );
        expect(
          await sqlState(as(key).query('DELETE FROM event_chain_anchors')),
          key
        ).toBe('42501');
        expect(
          await sqlState(
            as(key).query(
              `SELECT * FROM events_delete_expired($1, 'user', 0, '0', 0, 1, '{}')`,
              [realm]
            )
          ),
          key
        ).toBe('42501');
      }
      expect(await eventIds(realm)).toHaveLength(1);
    });

    it.each([
      ['the role granted by hand', roles.retention],
      ['the delivery role’s user', USERS.delivery],
    ])(
      'lets %s do the whole job, deliveries and anchor included',
      async (_label, user) => {
        const repo = createEventRetentionRepository(
          drizzle(asUser(user)) as unknown as Database
        );
        const realm = randomUUID();
        await pool().query(
          `INSERT INTO realms (id, name) VALUES ($1, 'retained')`,
          [realm]
        );
        const destinations = [{ kind: 'webhook', id: 'a', realmId: realm }];
        await queue.fanOut({
          kinds: ['webhook'],
          destinations,
          now: databaseNow,
        });
        await userEventAt(realm, 100);
        await adminEventAt(realm, 400);
        await adminEventAt(realm, 399);
        const head = await adminEventAt(realm, 1);
        await queue.fanOut({
          kinds: ['webhook'],
          destinations,
          now: databaseNow,
        });
        // One delivery per event: the user event and the three admin events.
        for (let delivered = 0; delivered < 4; delivered += 1) {
          const [claim] = await queue.claim({
            picks: [{ kind: 'webhook', id: 'a', limit: 1 }],
            now: databaseNow,
            leaseMs: LEASE,
            maxAttempts: 5,
          });
          assert.isDefined(claim);
          await queue.record(claim, { result: 'delivered' }, databaseNow);
        }

        expect(await repo.realms(POLICY)).toEqual([
          { realmId: realm, realmExists: true, ...POLICY },
        ]);
        expect(
          await prune(realm, {
            repo,
            served: { kinds: ['webhook'], destinations },
          })
        ).toBe(3);
        expect(await eventIds(realm)).toEqual([head]);
        expect(await repo.oldestEventTimes()).toEqual({
          user: null,
          admin: databaseNow - DAY_MS,
        });
        expect(await store.verifyChain(realm)).toMatchObject({
          ok: true,
          rowsChecked: 1,
        });

        for (const statement of [
          `INSERT INTO events (id, realm_id, category, type, time, data, schema_version)
           VALUES (uuidv7(), '${realm}', 'user', 'x', 0, '{}', 1)`,
          `DELETE FROM events`,
          `DELETE FROM event_deliveries`,
          `INSERT INTO event_chain_anchors (realm_id, seq, hash)
           VALUES (uuidv7(), 1, decode(repeat('ab', 32), 'hex'))`,
          `UPDATE event_chain_anchors SET seq = seq + 1`,
          `DELETE FROM event_chain_anchors`,
          `UPDATE realms SET admin_event_retention_days = 90`,
          `SELECT is_operator FROM realms`,
          `SELECT * FROM users`,
          `SELECT * FROM realm_keys`,
        ]) {
          expect(await sqlState(asUser(user).query(statement)), statement).toBe(
            '42501'
          );
        }
      }
    );
  });
});
