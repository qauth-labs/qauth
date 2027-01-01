/**
 * Seed-then-migrate test for migration 0146: how far a cursor in the plain
 * form of releases before 0.4.2 may lie (#1868).
 *
 * Every plain cursor the event API answered before the migration committed is
 * still accepted, one answered while it was open included. A position of an
 * event written after it is not.
 *
 * Requires Docker; self-skips without it. The schema is rebuilt from scratch
 * and upgraded through 0145, then 0146, so a later migration cannot change
 * what this test sees.
 */
import { randomUUID } from 'node:crypto';
import { readFileSync, rmSync } from 'node:fs';
import path from 'node:path';

import {
  applyQauthMigrations,
  QAUTH_MIGRATIONS_FOLDER,
  qauthMigrationsFolderWithFirst,
  requireDockerOrSkip,
  type StartedPostgres,
  startPostgresContainer,
} from '@qauth-labs/shared-testing';
import { defined } from '@qauth-labs/shared-testing/defined';
import { drizzle } from 'drizzle-orm/node-postgres';
import { Pool } from 'pg';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import type { Database, EventsRepository, EventStreamStart } from '../../types';
import type { EventPosition } from '../events/position';
import { createEventsRepository } from '../repositories/events.repository';

const MIGRATION_IDX = 146;
const MIGRATION_TAG = '0146_event_plain_cursor_limits';

describe('migration 0146 — how far a plain event cursor may lie (seed-then-migrate)', () => {
  let container: StartedPostgres | undefined;
  let pool: Pool | undefined;
  let store: EventsRepository;
  let dockerUp = false;
  const before = qauthMigrationsFolderWithFirst(MIGRATION_IDX);
  const through = qauthMigrationsFolderWithFirst(MIGRATION_IDX + 1);

  beforeAll(async () => {
    dockerUp = await requireDockerOrSkip();
    if (!dockerUp) return;
    container = await startPostgresContainer();
    pool = new Pool({ connectionString: container.connectionString, max: 4 });
    store = createEventsRepository(drizzle(pool) as unknown as Database);
  }, 180_000);

  afterAll(async () => {
    await pool?.end();
    await container?.stop();
    rmSync(before, { recursive: true, force: true });
    rmSync(through, { recursive: true, force: true });
  });

  beforeEach(async (testCtx) => {
    if (!dockerUp || !pool || !container) {
      testCtx.skip();
      return;
    }
    await pool.query(
      'DROP SCHEMA public CASCADE; CREATE SCHEMA public; DROP SCHEMA IF EXISTS drizzle CASCADE;'
    );
    await applyQauthMigrations(container.connectionString, before);
  });

  /** The pool; only called from a test that was not skipped. */
  function db(): Pool {
    if (!pool) throw new Error('no pool');
    return pool;
  }

  function signIn(realm: string): Promise<string> {
    const user = { type: 'user', id: randomUUID() } as const;
    return store.emitInOwnTransaction({
      type: 'urn:qauth:event:user.signed_in:v1-rc.0',
      realm,
      actor: user,
      subject: user,
      data: { method: 'password' },
    });
  }

  /** The place a read answers, which a release before 0.4.2 gave out as the cursor. */
  async function plainCursor(
    realm: string,
    from: EventStreamStart,
    limit = 1
  ): Promise<EventPosition> {
    const page = await store.readStream(realm, from, limit);
    if (page.expired) throw new Error('the realm lost no event');
    return page.next;
  }

  it('accepts every plain cursor answered before it, and none of an event written after it', async () => {
    const realm = randomUUID();
    await signIn(realm);
    const second = await signIn(realm);
    const stored = [
      await plainCursor(realm, 'earliest'),
      await plainCursor(realm, 'earliest', 10),
      await plainCursor(realm, 'latest'),
    ];

    await applyQauthMigrations(defined(container).connectionString, through);

    for (const cursor of stored)
      expect(await store.acceptsPlainPosition(cursor)).toBe(true);
    const next = await signIn(realm);
    // The one after the first event reads on where it stood.
    const page = await store.readStream(realm, defined(stored[0]), 10);
    expect(
      page.expired === false && page.events.map((read) => read.event.id)
    ).toEqual([second, next]);

    for (const cursor of [
      await plainCursor(realm, 'latest'),
      await plainCursor(realm, 'earliest', 3),
    ])
      expect(await store.acceptsPlainPosition(cursor)).toBe(false);
  });

  it('accepts a plain cursor answered while the migration was still open, after other transactions', async () => {
    const realm = randomUUID();
    const migration = await db().connect();
    let during: EventPosition[];
    try {
      await migration.query('BEGIN');
      await migration.query(
        readFileSync(
          path.join(QAUTH_MIGRATIONS_FOLDER, `${MIGRATION_TAG}.sql`),
          'utf8'
        )
      );
      // Transactions that began after the migration's own end before it does.
      await signIn(realm);
      await signIn(realm);
      during = [
        await plainCursor(realm, 'latest'),
        await plainCursor(realm, 'earliest', 10),
      ];
      await migration.query('COMMIT');
    } finally {
      migration.release();
    }

    for (const cursor of during)
      expect(await store.acceptsPlainPosition(cursor)).toBe(true);
    // Neither has passed an event: both sign-ins come after them.
    const page = await store.readStream(realm, defined(during[0]), 10);
    expect(page.expired === false && page.events).toHaveLength(2);
  });

  it('holds one row and takes no second one', async () => {
    await applyQauthMigrations(defined(container).connectionString, through);
    const { rows } = await db().query(
      `SELECT only_row, xid > '0'::xid8 AS recorded FROM event_plain_cursor_limits`
    );
    expect(rows).toEqual([{ only_row: true, recorded: true }]);
    for (const [row, code] of [
      ['true', '23505'],
      ['false', '23514'],
    ])
      await expect(
        db().query(
          `INSERT INTO event_plain_cursor_limits (only_row, xid) VALUES (${row}, pg_current_xact_id())`
        ),
        row
      ).rejects.toMatchObject({ code });
  });
});
