/**
 * Real-DB integration tests for device recognition and the account security
 * log's reads of the event store (#689, migration 0118).
 *
 * Exercises what a recording client cannot: the upsert that tells a new
 * device from a known one, the cap that forgets the device seen longest ago,
 * the realm a device row is held to, and the three SECURITY DEFINER reads:
 * only the account's own user events of the realm, newest first, the
 * allowlist and its data rules applied before the limit, the window and the
 * cursor, one entry by id, and the sessions already reported.
 *
 * Requires Docker; self-skips without it and fails on CI
 * (`requireDockerOrSkip`).
 */
import { createHash, randomUUID } from 'node:crypto';

import { requireDockerOrSkip } from '@qauth-labs/shared-testing';
import { and, eq } from 'drizzle-orm';
import {
  afterAll,
  assert,
  beforeAll,
  beforeEach,
  describe,
  expect,
  it,
} from 'vitest';

import type { EmitEvent, EventsRepository } from '../../types';
import { realms, userDevices, users } from '../schema';
import { USER_DEVICES_MAX_PER_USER } from '../schema/user-devices';
import { createEventsRepository } from './events.repository';
import { type IntegrationDb, setupIntegrationDb } from './integration-setup';
import {
  createUserDevicesRepository,
  type UserDevicesRepository,
} from './user-devices.repository';

const SIGNED_IN = 'urn:qauth:event:user.signed_in:v1-rc.0';
const SIGN_IN_FAILED = 'urn:qauth:event:user.sign_in_failed:v1-rc.0';
const SIGNED_OUT = 'urn:qauth:event:user.signed_out:v1-rc.0';
const REPORTED = 'urn:qauth:event:user.sign_in_reported:v1-rc.0';
const TOTP = 'urn:qauth:ia:totp:v1-rc.0';
const PASSWORD = 'urn:qauth:ia:password:v1-rc.0';

/** Session ids, as a sign-in's events name them: each a UUID. */
const SID_1 = randomUUID();
const SID_ELSEWHERE = randomUUID();
const SID_FREE = randomUUID();
const SID_NEVER = randomUUID();
const SID_OTHER = randomUUID();
const SID_OWN = randomUUID();
const SID_RACED = randomUUID();
const SID_REPORTED = randomUUID();
const SID_SOMEONE_ELSE = randomUUID();
const SID_ANOTHER_REALM = randomUUID();

function hashOf(deviceId: string): string {
  return createHash('sha256').update(deviceId).digest('hex');
}

function signedIn(
  realm: string,
  userId: string,
  sid?: string
): EmitEvent<typeof SIGNED_IN> {
  return {
    type: SIGNED_IN,
    realm,
    actor: { type: 'user', id: userId },
    subject: { type: 'user', id: userId },
    request: {
      ip: '203.0.113.7',
      userAgent: 'Mozilla/5.0 (X11; Linux x86_64) Firefox/140.0',
    },
    data: { method: 'password', ...(sid === undefined ? {} : { sid }) },
  };
}

describe('device records and the security log reads (real Postgres, #689)', () => {
  let ctx: IntegrationDb | undefined;
  let dockerUp = false;
  let devices: UserDevicesRepository;

  beforeAll(async () => {
    dockerUp = await requireDockerOrSkip();
    if (!dockerUp) return;
    ctx = await setupIntegrationDb();
    devices = createUserDevicesRepository(ctx.database.db);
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

  function db() {
    if (!ctx) throw new Error('integration db not initialised');
    return ctx.database.db;
  }

  /** An events repository whose clock reads `at`. */
  function storeAt(at: () => number): EventsRepository {
    return createEventsRepository(db(), { now: at });
  }

  async function seedUser(name: string) {
    const [realm] = await db()
      .insert(realms)
      .values({ name })
      .returning({ id: realms.id });
    assert.isDefined(realm);
    const [user] = await db()
      .insert(users)
      .values({ realmId: realm.id })
      .returning();
    assert.isDefined(user);
    return { realmId: realm.id, userId: user.id };
  }

  describe('the device records', () => {
    it('adds a browser the account has not seen, then knows it and moves its last-seen time', async () => {
      const { realmId, userId } = await seedUser('realm-devices');
      const deviceHash = hashOf(randomUUID());
      await expect(
        devices.recordSignIn({ realmId, userId, deviceHash, at: 1_000 })
      ).resolves.toBe('new');
      await expect(
        devices.recordSignIn({ realmId, userId, deviceHash, at: 5_000 })
      ).resolves.toBe('known');
      // A clock behind the last sign-in keeps the later time.
      await expect(
        devices.recordSignIn({ realmId, userId, deviceHash, at: 3_000 })
      ).resolves.toBe('known');
      const [row] = await db()
        .select()
        .from(userDevices)
        .where(eq(userDevices.userId, userId));
      expect(row).toMatchObject({
        deviceHash,
        firstSeenAt: 1_000,
        lastSeenAt: 5_000,
      });
    });

    it('keeps one browser apart per account: the same browser is new to a second account', async () => {
      const first = await seedUser('realm-first');
      const [second] = await db()
        .insert(users)
        .values({ realmId: first.realmId })
        .returning();
      assert.isDefined(second);
      const deviceHash = hashOf(randomUUID());
      await devices.recordSignIn({ ...first, deviceHash, at: 1_000 });
      await expect(
        devices.recordSignIn({
          realmId: first.realmId,
          userId: second.id,
          deviceHash,
          at: 2_000,
        })
      ).resolves.toBe('new');
    });

    it('refuses another realm’s user, and never touches a row under another realm', async () => {
      const own = await seedUser('realm-own');
      const other = await seedUser('realm-other');
      const deviceHash = hashOf(randomUUID());
      await expect(
        devices.recordSignIn({
          realmId: other.realmId,
          userId: own.userId,
          deviceHash,
          at: 1_000,
        })
      ).rejects.toThrow();
      await devices.recordSignIn({ ...own, deviceHash, at: 1_000 });
      // The conflict's update is held to the realm: the row stays as it was.
      await devices.recordSignIn({
        realmId: other.realmId,
        userId: own.userId,
        deviceHash,
        at: 9_000,
      });
      const [row] = await db()
        .select()
        .from(userDevices)
        .where(
          and(
            eq(userDevices.userId, own.userId),
            eq(userDevices.deviceHash, deviceHash)
          )
        );
      expect(row).toMatchObject({ realmId: own.realmId, lastSeenAt: 1_000 });
    });

    it('forgets the browser seen longest ago past the cap, and keeps the new one', async () => {
      const { realmId, userId } = await seedUser('realm-cap');
      const oldest = hashOf('oldest');
      await devices.recordSignIn({
        realmId,
        userId,
        deviceHash: oldest,
        at: 1,
      });
      for (let i = 1; i < USER_DEVICES_MAX_PER_USER; i++) {
        await devices.recordSignIn({
          realmId,
          userId,
          deviceHash: hashOf(`d-${i}`),
          at: 1 + i,
        });
      }
      const newest = hashOf('newest');
      await devices.recordSignIn({
        realmId,
        userId,
        deviceHash: newest,
        at: 10_000,
      });
      const rows = await db()
        .select()
        .from(userDevices)
        .where(eq(userDevices.userId, userId));
      expect(rows).toHaveLength(USER_DEVICES_MAX_PER_USER);
      expect(rows.map((row) => row.deviceHash)).toContain(newest);
      expect(rows.map((row) => row.deviceHash)).not.toContain(oldest);
    });

    it('goes with the account', async () => {
      const { realmId, userId } = await seedUser('realm-cascade');
      await devices.recordSignIn({
        realmId,
        userId,
        deviceHash: hashOf('gone'),
        at: 1,
      });
      await db().delete(users).where(eq(users.id, userId));
      await expect(db().select().from(userDevices)).resolves.toEqual([]);
    });
  });

  describe('the security log reads', () => {
    it('reads only the account’s own matching user events of the realm, newest first', async () => {
      const realm = randomUUID();
      const userId = randomUUID();
      let at = 1_000;
      const store = storeAt(() => at);
      const first = await store.emitInOwnTransaction(
        signedIn(realm, userId, SID_1)
      );
      at = 2_000;
      await store.emitInOwnTransaction(
        signedIn(realm, randomUUID(), SID_SOMEONE_ELSE)
      );
      await store.emitInOwnTransaction(
        signedIn(randomUUID(), userId, SID_ANOTHER_REALM)
      );
      at = 3_000;
      // A refused password is not listed; a refused TOTP code is.
      await store.emitInOwnTransaction({
        type: SIGN_IN_FAILED,
        realm,
        subject: { type: 'user', id: userId },
        data: {
          method: 'password',
          reason: 'invalid_credentials',
          step: PASSWORD,
        },
      });
      at = 4_000;
      const totp = await store.emitInOwnTransaction({
        type: SIGN_IN_FAILED,
        realm,
        subject: { type: 'user', id: userId },
        data: { method: 'password', reason: 'invalid_credentials', step: TOTP },
      });
      // A type the read does not ask for.
      await store.emitInOwnTransaction({
        type: SIGNED_OUT,
        realm,
        actor: { type: 'user', id: userId },
        subject: { type: 'user', id: userId },
        data: { sid: SID_1 },
      });

      const read = await store.readSecurityLog(realm, userId, {
        matches: [
          { type: SIGNED_IN },
          {
            type: SIGN_IN_FAILED,
            data: { step: TOTP, reason: 'invalid_credentials' },
          },
        ],
        fromTime: 0,
        limit: 10,
      });
      expect(read.map((event) => event.id)).toEqual([totp, first]);
      // The request is read back: the route makes a label and a place of it.
      expect(read[1]?.request?.userAgent).toContain('Firefox');
      expect(read[1]?.data).toEqual({ method: 'password', sid: SID_1 });
    });

    it('reads from the window’s start and on from a cursor, a page at a time', async () => {
      const realm = randomUUID();
      const userId = randomUUID();
      let at = 1_000;
      const store = storeAt(() => at);
      const ids: string[] = [];
      for (const time of [1_000, 2_000, 3_000, 3_000, 4_000]) {
        at = time;
        ids.push(await store.emitInOwnTransaction(signedIn(realm, userId)));
      }
      const matches = [{ type: SIGNED_IN }];
      // Newest first; two at the same time by id, descending. An id embeds its
      // time first, and ids of one millisecond are not ordered among
      // themselves, so the ids sorted give the order the read must keep.
      const newestFirst = [...ids].sort().reverse();
      const page = await store.readSecurityLog(realm, userId, {
        matches,
        fromTime: 2_000,
        limit: 2,
      });
      expect(page.map((event) => event.id)).toEqual(newestFirst.slice(0, 2));
      const last = page[1];
      if (last === undefined) throw new Error('a full page');
      const next = await store.readSecurityLog(realm, userId, {
        matches,
        fromTime: 2_000,
        before: { time: Date.parse(last.time), id: last.id },
        limit: 2,
      });
      expect(next.map((event) => event.id)).toEqual(newestFirst.slice(2, 4));
      // Nothing before the window's start: the event at 1 000 is left out.
      const end = await store.readSecurityLog(realm, userId, {
        matches,
        fromTime: 2_000,
        before: { time: 2_000, id: ids[1] ?? '' },
        limit: 2,
      });
      expect(end).toEqual([]);
      await expect(
        store.readSecurityLog(realm, userId, {
          matches: [],
          fromTime: 0,
          limit: 2,
        })
      ).resolves.toEqual([]);
    });

    it('reads a page without the account’s many events of other types', async () => {
      const realm = randomUUID();
      const userId = randomUUID();
      let at = 1_000;
      const store = storeAt(() => at);
      const listed = await store.emitInOwnTransaction(
        signedIn(realm, userId, SID_1)
      );
      at = 2_000;
      await store.emitInOwnTransaction({
        type: SIGNED_OUT,
        realm,
        actor: { type: 'user', id: userId },
        subject: { type: 'user', id: userId },
        data: { sid: SID_1 },
      });
      const pool = ctx?.database.pool;
      assert.isDefined(pool);
      const { rows: columns } = await pool.query<{ name: string }>(
        `SELECT quote_ident(attname) AS name FROM pg_attribute
          WHERE attrelid = 'events'::regclass AND attnum > 0 AND NOT attisdropped
            AND attname NOT IN ('id', 'xid') AND attgenerated = '' AND attidentity = ''`
      );
      const names = columns.map(({ name }) => name).join(', ');
      await pool.query(
        `INSERT INTO events (id, ${names})
         SELECT (left(id::text, 24) || lpad(to_hex(n), 12, '0'))::uuid, ${names}
           FROM events, generate_series(1, 50000) AS n
          WHERE type = $1 AND realm_id = $2`,
        [SIGNED_OUT, realm]
      );
      await pool.query('VACUUM ANALYZE events');

      const matches = [{ type: SIGNED_IN }];
      const read = await store.readSecurityLog(realm, userId, {
        matches,
        fromTime: 0,
        limit: 50,
      });
      expect(read.map((event) => event.id)).toEqual([listed]);
      // Pages the database touched for it: a handful, not the account's events.
      // On one connection, whose first call also reads the catalog.
      const explain = `EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON)
        SELECT * FROM events_security_log_page($1, $2, $3, 0, NULL, NULL, 50)`;
      const values = [realm, userId, JSON.stringify(matches)];
      const client = await pool.connect();
      const { rows: plan } = await (async () => {
        try {
          await client.query(explain, values);
          return await client.query<{
            'QUERY PLAN': [{ Plan: Record<string, number> }];
          }>(explain, values);
        } finally {
          client.release();
        }
      })();
      const root = plan[0]?.['QUERY PLAN'][0].Plan ?? {};
      const touched =
        (root['Shared Hit Blocks'] ?? 0) + (root['Shared Read Blocks'] ?? 0);
      expect(touched).toBeGreaterThan(0);
      expect(touched).toBeLessThan(100);
    }, 60_000);

    it('lists an event once when two elements of its type match it', async () => {
      const realm = randomUUID();
      const userId = randomUUID();
      const store = storeAt(() => 1_000);
      const id = await store.emitInOwnTransaction(
        signedIn(realm, userId, SID_1)
      );
      const read = await store.readSecurityLog(realm, userId, {
        matches: [
          { type: SIGNED_IN },
          { type: SIGNED_IN, data: { method: 'password' } },
          { type: SIGNED_IN, data: { method: 'passkey' } },
        ],
        fromTime: 0,
        limit: 10,
      });
      expect(read.map((event) => event.id)).toEqual([id]);
    });

    it('finds an entry only among the account’s own events', async () => {
      const realm = randomUUID();
      const userId = randomUUID();
      const store = storeAt(() => 1_000);
      const own = await store.emitInOwnTransaction(
        signedIn(realm, userId, SID_OWN)
      );
      const other = await store.emitInOwnTransaction(
        signedIn(realm, randomUUID(), SID_OTHER)
      );
      await expect(
        store.findSecurityLogEntry(realm, userId, own)
      ).resolves.toMatchObject({
        id: own,
        data: { sid: SID_OWN },
      });
      await expect(
        store.findSecurityLogEntry(realm, userId, other)
      ).resolves.toBeUndefined();
      await expect(
        store.findSecurityLogEntry(randomUUID(), userId, own)
      ).resolves.toBeUndefined();
    });

    it('answers which of the sessions given the account already reported', async () => {
      const realm = randomUUID();
      const userId = randomUUID();
      const store = storeAt(() => 1_000);
      const entry = await store.emitInOwnTransaction(
        signedIn(realm, userId, SID_REPORTED)
      );
      await store.emitInOwnTransaction({
        type: REPORTED,
        realm,
        actor: { type: 'user', id: userId },
        subject: { type: 'user', id: userId },
        data: { entry, sid: SID_REPORTED },
      });
      // Another account's report of the same session id is not this one's.
      await store.emitInOwnTransaction({
        type: REPORTED,
        realm,
        actor: { type: 'user', id: userId },
        subject: { type: 'user', id: randomUUID() },
        data: { entry, sid: SID_ELSEWHERE },
      });
      await expect(
        store.reportedSessions(realm, userId, REPORTED, [
          SID_REPORTED,
          SID_ELSEWHERE,
          SID_NEVER,
        ])
      ).resolves.toEqual(new Set([SID_REPORTED]));
      await expect(
        store.reportedSessions(realm, userId, REPORTED, [])
      ).resolves.toEqual(new Set());
    });

    it('holds a second report of one session until the first commits, and then answers it was reported', async () => {
      const realm = randomUUID();
      const userId = randomUUID();
      const store = storeAt(() => 1_000);
      const entry = await store.emitInOwnTransaction(
        signedIn(realm, userId, SID_RACED)
      );
      let release = (): void => undefined;
      const held = new Promise<void>((resolve) => {
        release = resolve;
      });
      let locked = (): void => undefined;
      const firstLocked = new Promise<void>((resolve) => {
        locked = resolve;
      });
      const first = db().transaction(async (tx) => {
        const already = await store.lockSessionReport(
          realm,
          userId,
          REPORTED,
          SID_RACED,
          tx
        );
        locked();
        await held;
        if (!already) {
          await store.emit(tx, {
            type: REPORTED,
            realm,
            actor: { type: 'user', id: userId },
            subject: { type: 'user', id: userId },
            data: { entry, sid: SID_RACED },
          });
        }
        return already;
      });
      await firstLocked;
      let secondLocked = false;
      const second = db().transaction(async (tx) => {
        const already = await store.lockSessionReport(
          realm,
          userId,
          REPORTED,
          SID_RACED,
          tx
        );
        secondLocked = true;
        return already;
      });
      await new Promise((resolve) => setTimeout(resolve, 300));
      expect(secondLocked).toBe(false);
      release();
      await expect(first).resolves.toBe(false);
      await expect(second).resolves.toBe(true);
      // Another session of the account is not held by it, and not reported.
      await expect(
        db().transaction((tx) =>
          store.lockSessionReport(realm, userId, REPORTED, SID_FREE, tx)
        )
      ).resolves.toBe(false);
    });
  });
});
