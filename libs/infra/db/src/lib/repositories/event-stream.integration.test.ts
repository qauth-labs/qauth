/**
 * Real-Postgres integration tests for the event API's read of a realm's
 * stream (`readStream`, issue #539).
 *
 * What only a database can prove: pages from `earliest` return every event
 * once, in stream order; `latest` starts after every event that can be read;
 * a transaction still open holds back what commits after it began, so no
 * event lands before a cursor already handed out; filters narrow a page and
 * never move a position, and one call scans at most a window of 5000 rows;
 * a trigger moves each category's mark forward with every statement that
 * deletes rows, the retention job's or any other, and a cursor before the
 * mark of a category the read covers is expired, while `earliest` starts
 * after it; and a role holding only the admin role's grants reads pages
 * through the functions of migration 0084 and no row of `events` directly.
 *
 * Requires Docker; self-skips without it, same as the sibling suites.
 */
import { randomUUID } from 'node:crypto';

import { requireDockerOrSkip } from '@qauth-labs/shared-testing';
import {
  DAY_MS,
  type EventRetentionPolicy,
} from '@qauth-labs/shared-validation';
import { drizzle } from 'drizzle-orm/node-postgres';
import { Pool } from 'pg';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import type {
  Database,
  DbTransaction,
  EmitEvent,
  EventReadFilters,
  EventRetentionRepository,
  EventsRepository,
  EventStreamStart,
} from '../../types';
import { FUNCTION_GRANTS, TABLE_GRANTS } from '../database-users/grants-map';
import { eventsWriterGrantStatements } from '../events/grants';
import {
  decodeEventPosition,
  encodeEventPosition,
  type EventPosition,
  EventPositionError,
  eventStreamStart,
} from '../events/position';
import { createEventRetentionRepository } from './event-retention.repository';
import {
  createEventsRepository,
  EVENT_STREAM_WINDOW,
} from './events.repository';
import { type IntegrationDb, setupIntegrationDb } from './integration-setup';

// Retention counts from the database's clock (#1866), so the times here are
// counted from today, not from a fixed one.
const NOW = Date.now();
const ADMIN_ID = '0192f1c4-4444-7000-8000-000000000004';
const POLICY: EventRetentionPolicy = {
  userEventRetentionDays: 90,
  adminEventRetentionDays: 365,
};
const SIGNED_IN = 'urn:qauth:event:user.signed_in:v1-rc.0';
const SIGNED_OUT = 'urn:qauth:event:user.signed_out:v1-rc.0';
const READ_PAGE =
  '"events_read_page"(uuid, xid8, bigint, integer, text[], text, text, text, bigint)';
const WINDOW_END = '"events_read_window_end"(uuid, xid8, bigint)';
const READ_FILTERED_PAGE =
  '"events_read_page"(uuid, xid8, bigint, integer, text[], text, text, text, bigint, text, text, text, bigint)';
const OLDEST_KEPT = '"events_oldest_kept"(uuid)';
const USER_DISABLED = 'urn:qauth:event:user.disabled:v1-rc.0';

function signedIn(
  realm: string,
  userId = randomUUID(),
  clientId?: string
): EmitEvent<typeof SIGNED_IN> {
  return {
    type: SIGNED_IN,
    realm,
    actor: { type: 'user', id: userId },
    subject: { type: 'user', id: userId },
    ...(clientId === undefined ? {} : { client: { id: clientId } }),
    data: { method: 'password' },
  };
}

/** A sign-in from `ip`, by the person themselves. */
function signedInFrom(
  realm: string,
  ip: string,
  userId = randomUUID()
): EmitEvent<typeof SIGNED_IN> {
  return { ...signedIn(realm, userId), request: { ip } };
}

/** An admin's switch of an account: an admin event about the account, with no `data.target`. */
function disabled(
  realm: string,
  adminId: string,
  userId: string
): EmitEvent<typeof USER_DISABLED> {
  return {
    type: USER_DISABLED,
    realm,
    actor: { type: 'user', id: adminId },
    subject: { type: 'user', id: userId },
    data: {},
  };
}

function signedOut(
  realm: string,
  userId = randomUUID()
): EmitEvent<typeof SIGNED_OUT> {
  return {
    type: SIGNED_OUT,
    realm,
    actor: { type: 'user', id: userId },
    subject: { type: 'user', id: userId },
    data: {},
  };
}

/** A promise and the function that settles it. */
function gate(): { promise: Promise<void>; open: () => void } {
  let open: () => void = () => undefined;
  const promise = new Promise<void>((resolve) => {
    open = resolve;
  });
  return { promise, open };
}

class Rollback extends Error {}

describe('the event stream read (#539, real Postgres)', () => {
  let ctx: IntegrationDb | undefined;
  let dockerUp = false;
  /** The time the next event is written at. */
  let at = NOW;
  let store: EventsRepository;
  let retention: EventRetentionRepository;

  beforeAll(async () => {
    dockerUp = await requireDockerOrSkip();
    if (!dockerUp) return;
    // A container of its own: a case below creates a role, which is
    // cluster-wide and outlives the database.
    ctx = await setupIntegrationDb({ privateContainer: true });
    store = createEventsRepository(ctx.database.db, { now: () => at });
    retention = createEventRetentionRepository(ctx.database.db);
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
    at = NOW;
  });

  function pool(): Pool {
    if (!ctx) throw new Error('no ctx');
    return ctx.database.pool;
  }

  function db(): Database {
    if (!ctx) throw new Error('no ctx');
    return ctx.database.db;
  }

  async function userEventAt(realm: string, daysAgo: number): Promise<string> {
    at = NOW - daysAgo * DAY_MS;
    return store.emitInOwnTransaction(signedIn(realm));
  }

  async function adminEventAt(
    realm: string,
    daysAgo: number,
    by: { readonly actorId?: string; readonly targetId?: string } = {}
  ): Promise<string> {
    at = NOW - daysAgo * DAY_MS;
    return db().transaction((tx: DbTransaction) =>
      store.emitAdminEvent(tx, {
        realm,
        actor: { type: 'user', id: by.actorId ?? ADMIN_ID },
        operation: 'realms.mail.write',
        target: { type: 'realm', id: by.targetId ?? realm },
        before: { fromName: 'QAuth' },
        after: { fromName: `Ops ${randomUUID()}` },
      })
    );
  }

  /** The realm's event ids in `(xid, seq)` order, read as the owner. */
  async function idsInStreamOrder(realm: string): Promise<string[]> {
    const { rows } = await pool().query<{ id: string }>(
      'SELECT id FROM events WHERE realm_id = $1 ORDER BY xid, seq',
      [realm]
    );
    return rows.map((row) => row.id);
  }

  async function marks(realm: string): Promise<Record<string, string>> {
    const { rows } = await pool().query<{
      category: string;
      xid: string;
      seq: string;
    }>(
      'SELECT category, xid::text AS xid, seq::text AS seq FROM event_retention_marks WHERE realm_id = $1',
      [realm]
    );
    return Object.fromEntries(
      rows.map((row) => [row.category, `${row.xid}:${row.seq}`])
    );
  }

  /**
   * The position of the realm's row `offset` rows from its oldest, in stream
   * order. ORDER BY names the table's columns: the bare names would sort by
   * the text output columns of the same names.
   */
  async function positionAt(
    realm: string,
    offset: number
  ): Promise<EventPosition> {
    const { rows } = await pool().query<{ xid: string; seq: string }>(
      'SELECT e.xid::text AS xid, e.seq::text AS seq FROM events e WHERE e.realm_id = $1 ORDER BY e.xid, e.seq OFFSET $2 LIMIT 1',
      [realm, offset]
    );
    if (!rows[0]) throw new Error(`no row ${offset} in ${realm}`);
    return encodeEventPosition({
      realmId: realm,
      xid: BigInt(rows[0].xid),
      seq: BigInt(rows[0].seq),
    });
  }

  async function positionOf(id: string): Promise<string> {
    const { rows } = await pool().query<{ position: string }>(
      `SELECT xid::text || ':' || seq::text AS position FROM events WHERE id = $1`,
      [id]
    );
    if (!rows[0]) throw new Error(`no event ${id}`);
    return rows[0].position;
  }

  /** Read on from `from` until a page comes back short. */
  async function drain(
    realm: string,
    from: EventStreamStart,
    limit: number,
    filters: EventReadFilters = {},
    repo: EventsRepository = store
  ): Promise<{ ids: string[]; pages: number; next: EventPosition }> {
    const ids: string[] = [];
    let start = from;
    for (let pages = 1; ; pages += 1) {
      const page = await repo.readStream(realm, start, limit, filters);
      if (page.expired) throw new Error('the read expired');
      ids.push(...page.events.map((stored) => stored.event.id));
      start = page.next;
      if (page.events.length < limit) return { ids, pages, next: page.next };
    }
  }

  /** Run the retention job over the realm until nothing is left to delete. */
  async function prune(realm: string): Promise<number> {
    const through = await retention.offeredThrough(realm);
    let deleted = 0;
    for (const [category, days] of [
      ['user', POLICY.userEventRetentionDays],
      ['admin', POLICY.adminEventRetentionDays],
    ] as const) {
      for (;;) {
        const batch = await retention.deleteBatch({
          realmId: realm,
          category,
          before: NOW - days * DAY_MS,
          through,
          limit: 1000,
        });
        if (batch.status !== 'done') throw new Error('retention is busy');
        deleted += batch.deleted;
        if (!batch.more) break;
      }
    }
    return deleted;
  }

  it('reads every event once, in stream order, page by page from earliest, and then waits at the horizon', async () => {
    const realm = randomUUID();
    const other = randomUUID();
    for (let i = 0; i < 25; i += 1)
      await store.emitInOwnTransaction(signedIn(realm));
    await store.emitInOwnTransaction(signedIn(other));

    const read = await drain(realm, 'earliest', 10);
    expect(read.pages).toBe(3);
    expect(read.ids).toEqual(await idsInStreamOrder(realm));
    expect(decodeEventPosition(read.next).realmId).toBe(realm);

    const again = await store.readStream(realm, read.next, 10);
    expect(again).toMatchObject({ expired: false, events: [] });
    // A later event comes after the position handed out.
    const later = await store.emitInOwnTransaction(signedIn(realm));
    const after = await store.readStream(realm, read.next, 10);
    expect(
      after.expired === false && after.events.map((stored) => stored.event.id)
    ).toEqual([later]);
  });

  it('starts at latest after every event that can be read, and returns the ones written after', async () => {
    const realm = randomUUID();
    await store.emitInOwnTransaction(signedIn(realm));
    const latest = await store.readStream(realm, 'latest', 50);
    expect(latest).toMatchObject({ expired: false, events: [] });
    if (latest.expired) return;
    const written = await store.emitInOwnTransaction(signedIn(realm));
    expect((await drain(realm, latest.next, 50)).ids).toEqual([written]);
  });

  it('never returns, before the cursor it hands back, an event a transaction still open commits later', async () => {
    const realm = randomUUID();
    const before = await store.emitInOwnTransaction(signedIn(realm));
    const wrote = gate();
    const release = gate();
    let held = '';
    const open = db().transaction(async (tx) => {
      held = await store.emit(tx, signedIn(realm));
      wrote.open();
      await release.promise;
    });
    await wrote.promise;
    const after = await store.emitInOwnTransaction(signedIn(realm));

    // The open transaction is older than `after`: neither shows yet.
    const first = await drain(realm, 'earliest', 10);
    expect(first.ids).toEqual([before]);

    release.open();
    await open;
    // Both come after the cursor handed out while it was open, the older first.
    expect((await drain(realm, first.next, 10)).ids).toEqual([held, after]);
  });

  it('narrows by type, category, subject, client and time, and keeps one position for every filter', async () => {
    const realm = randomUUID();
    const alice = randomUUID();
    at = NOW - 10 * DAY_MS;
    const old = await store.emitInOwnTransaction(
      signedIn(realm, alice, 'notes-app')
    );
    at = NOW;
    const viaClient = await store.emitInOwnTransaction(
      signedIn(realm, randomUUID(), 'notes-app')
    );
    const out = await store.emitInOwnTransaction(signedOut(realm, alice));
    const admin = await adminEventAt(realm, 0);

    const ids = async (filters: EventReadFilters) =>
      (await drain(realm, 'earliest', 50, filters)).ids;
    expect(await ids({ types: [SIGNED_OUT] })).toEqual([out]);
    expect(await ids({ types: [] })).toEqual([]);
    expect(await ids({ category: 'admin' })).toEqual([admin]);
    expect(await ids({ subjectId: alice })).toEqual([old, out]);
    expect(await ids({ clientId: 'notes-app' })).toEqual([old, viaClient]);
    expect(await ids({ fromTime: NOW - DAY_MS })).toEqual([
      viaClient,
      out,
      admin,
    ]);
    expect(
      await ids({ category: 'user', subjectId: alice, types: [SIGNED_IN] })
    ).toEqual([old]);

    // A position read with one filter reads on with another.
    const first = await store.readStream(realm, 'earliest', 1, {
      clientId: 'notes-app',
    });
    if (first.expired) throw new Error('the read expired');
    expect((await drain(realm, first.next, 50)).ids).toEqual([
      viaClient,
      out,
      admin,
    ]);
  });

  // #706: the event viewers' filters, by actor, request address, target and
  // end time, each alone and together, on the same position rule.
  it('narrows by actor, request address, target and end time, and keeps one position for every filter', async () => {
    const realm = randomUUID();
    const alice = randomUUID();
    const otherAdmin = randomUUID();
    at = NOW - 3 * DAY_MS;
    const fromV4 = await store.emitInOwnTransaction(
      signedInFrom(realm, '203.0.113.7', alice)
    );
    at = NOW - 2 * DAY_MS;
    const fromV6 = await store.emitInOwnTransaction(
      signedInFrom(realm, '2001:db8::1')
    );
    const change = await adminEventAt(realm, 1, { targetId: 'notes-app' });
    const byOther = await adminEventAt(realm, 1, { actorId: otherAdmin });
    at = NOW;
    const switched = await db().transaction((tx: DbTransaction) =>
      store.emit(tx, disabled(realm, otherAdmin, alice))
    );
    // A user event names no target: one through the client never matches it, and Alice's own
    // sign-in above is no event about her as a target.
    const own = await store.emitInOwnTransaction(
      signedIn(realm, randomUUID(), 'notes-app')
    );
    // Another realm's events never come back.
    await store.emitInOwnTransaction(signedInFrom(randomUUID(), '203.0.113.7'));

    const ids = async (filters: EventReadFilters) =>
      (await drain(realm, 'earliest', 50, filters)).ids;
    expect(await ids({ actorId: alice })).toEqual([fromV4]);
    expect(await ids({ actorId: otherAdmin })).toEqual([byOther, switched]);
    expect(await ids({ requestIp: '203.0.113.7' })).toEqual([fromV4]);
    // Two spellings of one IPv6 address are one address.
    expect(await ids({ requestIp: '2001:0db8:0:0:0:0:0:1' })).toEqual([fromV6]);
    expect(await ids({ requestIp: '198.51.100.1' })).toEqual([]);
    expect(await ids({ targetId: 'notes-app' })).toEqual([change]);
    expect(await ids({ targetId: realm })).toEqual([byOther]);
    expect(await ids({ targetId: alice })).toEqual([switched]);
    expect(await ids({ toTime: NOW - 2 * DAY_MS })).toEqual([fromV4]);
    expect(await ids({ fromTime: NOW - 2 * DAY_MS, toTime: NOW })).toEqual([
      fromV6,
      change,
      byOther,
    ]);
    expect(
      await ids({ category: 'admin', actorId: otherAdmin, targetId: alice })
    ).toEqual([switched]);
    expect(own).toBeDefined();

    // Paged one event at a time, each filter skips none of its matches.
    expect(await ids({ category: 'admin' })).toEqual([
      change,
      byOther,
      switched,
    ]);
    const one = await drain(realm, 'earliest', 1, { category: 'admin' });
    expect(one.ids).toEqual([change, byOther, switched]);

    // A position read with one filter reads on with another, or none.
    const first = await store.readStream(realm, 'earliest', 1, {
      requestIp: '2001:db8::1',
    });
    if (first.expired) throw new Error('the read expired');
    expect(first.events.map((stored) => stored.event.id)).toEqual([fromV6]);
    expect((await drain(realm, first.next, 50)).ids).toEqual([
      change,
      byOther,
      switched,
      own,
    ]);
  });

  it('refuses an end time that is not epoch milliseconds', async () => {
    await expect(
      store.readStream(randomUUID(), 'earliest', 10, { toTime: 1.5 })
    ).rejects.toThrow('toTime must be epoch milliseconds');
  });

  it('answers the oldest event each category keeps, and none for a category that holds none', async () => {
    const realm = randomUUID();
    expect(await store.oldestKept(realm)).toEqual({ user: null, admin: null });
    await userEventAt(realm, 200);
    await userEventAt(realm, 10);
    await adminEventAt(realm, 400);
    await adminEventAt(realm, 5);
    await store.emitInOwnTransaction(signedIn(randomUUID()));
    expect(await store.oldestKept(realm)).toEqual({
      user: NOW - 200 * DAY_MS,
      admin: NOW - 400 * DAY_MS,
    });
    // Retention deletes what is past the realm's days: the oldest kept moves on.
    await prune(realm);
    expect(await store.oldestKept(realm)).toEqual({
      user: NOW - 10 * DAY_MS,
      admin: NOW - 5 * DAY_MS,
    });
  });

  it('moves each category’s mark to the newest row a retention batch deleted, forward only', async () => {
    const realm = randomUUID();
    const oldUser = await userEventAt(realm, 200);
    const newerUser = await userEventAt(realm, 100);
    await userEventAt(realm, 1);
    await adminEventAt(realm, 400);
    const newerAdmin = await adminEventAt(realm, 380);
    await adminEventAt(realm, 1);
    const expected = {
      user: await positionOf(newerUser),
      admin: await positionOf(newerAdmin),
    };
    expect(await positionOf(oldUser)).not.toBe(expected.user);

    expect(await marks(realm)).toEqual({});
    // Two user rows past 90 days, two admin rows past 365; the admin head stays.
    expect(await prune(realm)).toBe(4);
    expect(await marks(realm)).toEqual(expected);

    // A mark put ahead by hand stays when a batch deletes rows behind it.
    await pool().query(
      `UPDATE event_retention_marks SET xid = '99999999'::xid8 WHERE realm_id = $1 AND category = 'user'`,
      [realm]
    );
    await userEventAt(realm, 300);
    expect(await prune(realm)).toBe(1);
    expect((await marks(realm))['user']).toBe(
      `99999999:${expected.user.split(':')[1]}`
    );
    expect((await marks(realm))['admin']).toBe(expected.admin);
  });

  it('moves the mark on a deletion the retention job did not make, as a previous release’s job', async () => {
    const realm = randomUUID();
    const first = await store.emitInOwnTransaction(signedIn(realm));
    const second = await store.emitInOwnTransaction(signedIn(realm));
    const kept = await store.emitInOwnTransaction(signedIn(realm));
    const cursor = await store.readStream(realm, 'earliest', 1);
    if (cursor.expired) throw new Error('the read expired');

    const newestDeleted = await positionOf(second);
    // A plain DELETE, as the job of a release before 0084 runs it.
    await pool().query('DELETE FROM events WHERE id = ANY($1::uuid[])', [
      [first, second],
    ]);
    expect(await marks(realm)).toEqual({ user: newestDeleted });
    expect(await store.readStream(realm, cursor.next, 10)).toEqual({
      expired: true,
    });
    expect((await drain(realm, 'earliest', 10)).ids).toEqual([kept]);
  });

  it('scans at most a window of 5000 rows a call, and reads on from its end when a filtered page is short', async () => {
    const realm = randomUUID();
    await db().transaction(async (tx) => {
      for (let i = 0; i < EVENT_STREAM_WINDOW + 1; i += 1)
        await store.emit(tx, signedIn(realm));
    });
    const out = await store.emitInOwnTransaction(signedOut(realm));

    // The filter matches nothing in the first window: an empty page, and a
    // position at the window's end, not at the horizon.
    const first = await store.readStream(realm, 'earliest', 10, {
      types: [SIGNED_OUT],
    });
    if (first.expired) throw new Error('the read expired');
    expect(first.events).toEqual([]);
    const ids = await idsInStreamOrder(realm);
    expect(first.next).toBe(await positionAt(realm, EVENT_STREAM_WINDOW - 1));
    const second = await store.readStream(realm, first.next, 10, {
      types: [SIGNED_OUT],
    });
    expect(
      second.expired === false && second.events.map((stored) => stored.event.id)
    ).toEqual([out]);
    expect(ids).toHaveLength(EVENT_STREAM_WINDOW + 2);
    // A read without filters fills its page as before.
    const unfiltered = await store.readStream(realm, 'earliest', 10);
    expect(unfiltered.expired === false && unfiltered.events).toHaveLength(10);
  }, 180_000);

  it('answers expired to a position before a deleted row of a category the read covers, and starts earliest after it', async () => {
    const realm = randomUUID();
    const firstUser = await userEventAt(realm, 120);
    const admin = await adminEventAt(realm, 110);
    const lostUser = await userEventAt(realm, 100);
    const kept = await userEventAt(realm, 1);

    const opening = await store.readStream(realm, 'earliest', 1);
    if (opening.expired) throw new Error('the read expired');
    expect(opening.events.map((stored) => stored.event.id)).toEqual([
      firstUser,
    ]);
    const cursor = opening.next;
    const atLost = await store.readStream(realm, 'earliest', 3);
    if (atLost.expired) throw new Error('the read expired');
    const pastLost = atLost.next;

    // User events are kept 90 days, admin events 365.
    expect(await prune(realm)).toBe(2);

    // The user rows after the cursor are gone: a read that covers them is expired.
    expect(await store.readStream(realm, cursor, 10)).toEqual({
      expired: true,
    });
    expect(
      await store.readStream(realm, cursor, 10, { category: 'user' })
    ).toEqual({
      expired: true,
    });
    expect(
      await store.readStream(realm, cursor, 10, { types: [SIGNED_IN] })
    ).toEqual({
      expired: true,
    });
    // A read of admin events lost nothing.
    expect((await drain(realm, cursor, 10, { category: 'admin' })).ids).toEqual(
      [admin]
    );
    // A cursor at the newest deleted row lost nothing either.
    expect((await drain(realm, pastLost, 10)).ids).toEqual([kept]);

    // earliest starts after the newest deleted row the read covers.
    expect((await drain(realm, 'earliest', 10)).ids).toEqual([kept]);
    expect(
      (await drain(realm, 'earliest', 10, { category: 'admin' })).ids
    ).toEqual([admin]);
    expect(await idsInStreamOrder(realm)).not.toContain(lostUser);
  });

  it('refuses a position of another realm, one that does not parse, and a limit out of range', async () => {
    const realm = randomUUID();
    await expect(
      store.readStream(realm, eventStreamStart(randomUUID()), 10)
    ).rejects.toThrow(EventPositionError);
    await expect(
      store.readStream(realm, 'cGFnZQ' as EventPosition, 10)
    ).rejects.toThrow(EventPositionError);
    for (const limit of [0, 1001, 1.5]) {
      await expect(store.readStream(realm, 'earliest', limit)).rejects.toThrow(
        TypeError
      );
    }
    await expect(
      store.readStream('not-a-uuid', 'earliest', 10)
    ).rejects.toThrow(TypeError);
  });

  // The plain form of a cursor that releases before 0.4.2 answered (#1868).
  it('accepts a plain position up to the transaction of migration 0146, and none after it', async () => {
    const realm = randomUUID();
    await store.emitInOwnTransaction(signedIn(realm));
    const { rows } = await pool().query<{ xid: string }>(
      'SELECT xid::text FROM event_plain_cursor_limits'
    );
    expect(rows).toHaveLength(1);
    const limit = BigInt(rows[0]?.xid ?? 0);
    const at = (xid: bigint, seq: bigint) =>
      encodeEventPosition({ realmId: realm, xid, seq });

    for (const position of [
      eventStreamStart(realm),
      at(limit, 0n),
      at(limit, 2n ** 63n - 1n),
    ])
      expect(await store.acceptsPlainPosition(position)).toBe(true);
    const horizon = await store.readStream(realm, 'latest', 1);
    for (const position of [
      at(limit + 1n, 0n),
      await positionAt(realm, 0),
      horizon.expired === false ? horizon.next : '',
      at(2n ** 64n - 1n, 0n),
      'not-a-position',
      '',
    ])
      expect(await store.acceptsPlainPosition(position), position).toBe(false);

    // Without the row nothing says how far one may lie: none is accepted.
    await db()
      .transaction(async (tx) => {
        await tx.execute('DELETE FROM event_plain_cursor_limits');
        expect(
          await store.acceptsPlainPosition(eventStreamStart(realm), tx)
        ).toBe(false);
        throw new Rollback();
      })
      .catch((error: unknown) => {
        if (!(error instanceof Rollback)) throw error;
      });
  });

  it('reads in the caller’s transaction when it is handed one', async () => {
    const realm = randomUUID();
    const committed = await store.emitInOwnTransaction(signedIn(realm));
    await db()
      .transaction(async (tx) => {
        // The transaction's own event is above the horizon its reads see.
        await store.emit(tx, signedIn(realm));
        const page = await store.readStream(realm, 'earliest', 10, {}, tx);
        expect(
          page.expired === false && page.events.map((stored) => stored.event.id)
        ).toEqual([committed]);
        throw new Rollback();
      })
      .catch((error: unknown) => {
        if (!(error instanceof Rollback)) throw error;
      });
  });

  describe('as the admin role', () => {
    const role = 'qauth_event_reader_539';
    let reader: Pool | undefined;

    beforeAll(async () => {
      if (!dockerUp || !ctx) return;
      await pool().query(`CREATE ROLE ${role} LOGIN PASSWORD '${role}'`);
      await pool().query(`GRANT USAGE ON SCHEMA public TO ${role}`);
      // What the grants map gives `admin` on the event store.
      for (const statement of eventsWriterGrantStatements(role))
        await pool().query(statement);
      for (const fn of [
        READ_PAGE,
        WINDOW_END,
        READ_FILTERED_PAGE,
        OLDEST_KEPT,
      ]) {
        expect(FUNCTION_GRANTS[fn]).toContain('admin');
        await pool().query(`GRANT EXECUTE ON FUNCTION ${fn} TO ${role}`);
      }
      expect(TABLE_GRANTS['event_retention_marks']?.admin).toEqual(['SELECT']);
      await pool().query(
        `GRANT SELECT ON TABLE event_retention_marks TO ${role}`
      );
      expect(TABLE_GRANTS['event_plain_cursor_limits']?.admin).toEqual([
        'SELECT',
      ]);
      await pool().query(
        `GRANT SELECT ON TABLE event_plain_cursor_limits TO ${role}`
      );
      const url = new URL(ctx.connectionString);
      url.username = role;
      url.password = role;
      reader = new Pool({ connectionString: url.toString(), max: 2 });
    });

    afterAll(async () => {
      await reader?.end();
    });

    it('reads pages through the functions of 0084 and 0115, and no row of events directly', async () => {
      if (!reader) throw new Error('no reader pool');
      const realm = randomUUID();
      const written = [
        await store.emitInOwnTransaction(signedIn(realm)),
        await adminEventAt(realm, 0),
      ];
      const asAdmin = createEventsRepository(
        drizzle(reader) as unknown as Database
      );
      expect((await drain(realm, 'earliest', 1, {}, asAdmin)).ids).toEqual(
        written
      );
      expect(
        (await drain(realm, 'earliest', 1, { category: 'admin' }, asAdmin)).ids
      ).toEqual([written[1]]);
      // The event viewers' filters (0115) and the oldest event kept.
      expect(
        (
          await drain(
            realm,
            'earliest',
            1,
            { actorId: ADMIN_ID, toTime: NOW + 1 },
            asAdmin
          )
        ).ids
      ).toEqual([written[1]]);
      expect(await asAdmin.oldestKept(realm)).toEqual({
        user: NOW,
        admin: NOW,
      });
      // How far a plain cursor may lie (0146), which it cannot move.
      expect(await asAdmin.acceptsPlainPosition(eventStreamStart(realm))).toBe(
        true
      );

      await expect(reader.query('SELECT id FROM events')).rejects.toMatchObject(
        { code: '42501' }
      );
      for (const write of [
        'UPDATE event_retention_marks SET seq = 1',
        `INSERT INTO event_retention_marks (realm_id, category, xid, seq) VALUES ('${realm}', 'user', '1', 1)`,
        'SELECT events_move_retention_marks()',
        `UPDATE event_plain_cursor_limits SET xid = '99999999'::xid8`,
      ]) {
        await expect(reader.query(write), write).rejects.toMatchObject({
          code: '42501',
        });
      }
      await expect(
        reader.query(
          `SELECT * FROM events_read_page($1, '0'::xid8, 0, 5000, NULL, NULL, NULL, NULL, NULL)`,
          [realm]
        )
      ).resolves.toMatchObject({ rowCount: 2 });
      // The function holds a page to 1000 rows whatever it is asked.
      const { rows } = await reader.query<{ n: string }>(
        `SELECT count(*)::text AS n FROM events_read_page($1, '0'::xid8, 0, -1, NULL, NULL, NULL, NULL, NULL)`,
        [realm]
      );
      expect(rows[0]?.n).toBe('0');
    });
  });
});
