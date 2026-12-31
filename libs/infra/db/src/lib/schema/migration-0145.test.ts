/**
 * Migration 0145 adds `events_delete_expired` (#1866): the retention job's
 * delete, with the retention rule and the admin chain's rules inside it, so
 * the delivery role holds no `DELETE` on `events` and no write on
 * `event_chain_anchors`. A new function, which the release before this one
 * never names, so nothing is rewritten. What it deletes and refuses is held by
 * `repositories/event-retention.integration.test.ts`.
 */
import { readFileSync } from 'node:fs';
import path from 'node:path';

import {
  ADMIN_EVENT_RETENTION_MIN_DAYS,
  DAY_MS,
  USER_EVENT_RETENTION_MIN_DAYS,
} from '@qauth-labs/shared-validation';
import { describe, expect, it } from 'vitest';

import { FUNCTION_GRANTS, TABLE_GRANTS } from '../database-users/grants-map';
import {
  EVENT_RETENTION_BATCH_MAX,
  EVENT_RETENTION_LOCK_PREFIX,
} from '../repositories/event-retention.repository';

const DRIZZLE_DIR = path.resolve(__dirname, '..', '..', '..', 'drizzle');
const MIGRATION_TAG = '0145_events_delete_expired';
const MIGRATION_IDX = 145;
const SIGNATURE =
  '"events_delete_expired"(uuid, text, bigint, xid8, bigint, integer, bigint[])';

const journal: { entries: { idx: number; tag: string }[] } = JSON.parse(
  readFileSync(path.join(DRIZZLE_DIR, 'meta/_journal.json'), 'utf8')
);

/** The migration's statements, split where drizzle-kit splits them, without comments. */
const statements = readFileSync(
  path.join(DRIZZLE_DIR, `${MIGRATION_TAG}.sql`),
  'utf8'
)
  .split('--> statement-breakpoint')
  .map((chunk) =>
    chunk
      .split('\n')
      .filter((line) => !line.trim().startsWith('--'))
      .join('\n')
      .replace(/\s+/g, ' ')
      .trim()
  )
  .filter((statement) => statement !== '');

describe('migration 0145 (the retention job’s delete)', () => {
  const create = statements[0] ?? '';

  it('is in the journal at its number', () => {
    expect(journal.entries[MIGRATION_IDX]).toMatchObject({
      idx: MIGRATION_IDX,
      tag: MIGRATION_TAG,
    });
  });

  it('adds one function, which PUBLIC cannot run, and nothing else', () => {
    expect(statements).toHaveLength(2);
    expect(create).toMatch(/^CREATE FUNCTION "events_delete_expired"\(/);
    expect(statements[1]).toBe(
      `REVOKE ALL ON FUNCTION ${SIGNATURE} FROM PUBLIC;`
    );
  });

  it('runs as the owner, with a pinned search path and every table by its schema, and does nothing for a NULL argument', () => {
    expect(create).toContain(
      'VOLATILE STRICT SECURITY DEFINER SET search_path = pg_catalog, pg_temp'
    );
    const tables = [
      ...create.matchAll(/(?:DELETE FROM|INSERT INTO|FROM) (\w+\.)?"(\w+)"/g),
    ];
    expect(new Set(tables.map(([, , table]) => table))).toEqual(
      new Set(['realms', 'events', 'event_chain_anchors'])
    );
    for (const [, schema, table] of tables)
      expect(schema, table).toBe('public.');
  });

  it('holds the fewest days, the batch size and the lock the code holds', () => {
    expect(create).toContain(
      `greatest(v_days, CASE p_category WHEN 'admin' THEN ${ADMIN_EVENT_RETENTION_MIN_DAYS} ELSE ${USER_EVENT_RETENTION_MIN_DAYS} END)`
    );
    // The database's clock, and the caller's cut-off only where it is earlier.
    expect(create).toContain(
      `v_before := least(p_before, (EXTRACT(EPOCH FROM now()) * 1000)::bigint - v_days::bigint * ${DAY_MS});`
    );
    expect(create).toContain(
      `least(greatest(p_limit, 0), ${EVENT_RETENTION_BATCH_MAX})`
    );
    expect(create).toContain(
      `pg_advisory_xact_lock(hashtextextended('${EVENT_RETENTION_LOCK_PREFIX}' || p_realm_id::text, 0))`
    );
  });

  it('refuses a transaction whose snapshot may be older than the realm’s retention', () => {
    expect(create).toContain(
      `IF current_setting('transaction_isolation') IN ('repeatable read', 'serializable') THEN RAISE EXCEPTION`
    );
  });

  it('is granted to delivery alone, which only reads events and anchors', () => {
    expect(FUNCTION_GRANTS[SIGNATURE]).toEqual(['delivery']);
    expect(TABLE_GRANTS['events']?.delivery).toEqual(['SELECT']);
    expect(TABLE_GRANTS['event_chain_anchors']).toEqual({
      delivery: ['SELECT'],
    });
  });
});
