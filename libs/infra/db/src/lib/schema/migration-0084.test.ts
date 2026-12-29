/**
 * Migration 0084 adds what the event API (#539) reads: `event_retention_marks`,
 * where each realm's stream is whole again after a deletion, per category,
 * moved by a trigger on `events` in every deleting statement; and
 * `events_read_page` with `events_read_window_end`, one page of a realm's
 * events read as the table's owner, so `admin` reads events without `SELECT`
 * on `events`. A new, empty table, new functions and a trigger that writes
 * only that table, which a release before this one never names, so nothing
 * is rewritten and a rolling upgrade is safe. Their behaviour against a real
 * Postgres is held by `repositories/event-stream.integration.test.ts`.
 */
import { readFileSync } from 'node:fs';
import path from 'node:path';

import { getTableConfig } from 'drizzle-orm/pg-core';
import { describe, expect, it } from 'vitest';

import { FUNCTION_GRANTS, TABLE_GRANTS } from '../database-users/grants-map';
import { eventRetentionMarks } from './events';

const DRIZZLE_DIR = path.resolve(__dirname, '..', '..', '..', 'drizzle');
const MIGRATION_TAG = '0084_event_stream_reads';
const MIGRATION_IDX = 84;
const READ_PAGE =
  '"events_read_page"(uuid, xid8, bigint, integer, text[], text, text, text, bigint)';
const WINDOW_END = '"events_read_window_end"(uuid, xid8, bigint)';
const MOVE_MARKS = '"events_move_retention_marks"()';

interface JournalEntry {
  idx: number;
  tag: string;
}

const journal: { entries: JournalEntry[] } = JSON.parse(
  readFileSync(path.join(DRIZZLE_DIR, 'meta/_journal.json'), 'utf8')
);

/** A migration's statements, split where drizzle-kit splits them, without comments. */
function statementsOf(tag: string): string[] {
  return readFileSync(path.join(DRIZZLE_DIR, `${tag}.sql`), 'utf8')
    .split('--> statement-breakpoint')
    .map((chunk) =>
      chunk
        .split('\n')
        .filter((line) => !line.trim().startsWith('--'))
        .join('\n')
        .trim()
    )
    .filter((statement) => statement !== '');
}

describe('migration 0084 (the event API reads)', () => {
  const statements = statementsOf(MIGRATION_TAG);

  it('is in the journal, after 0083', () => {
    const entry = journal.entries.find(
      (candidate) => candidate.tag === MIGRATION_TAG
    );
    expect(entry?.idx).toBe(MIGRATION_IDX);
    expect(journal.entries[MIGRATION_IDX - 1]?.tag).toBe(
      '0083_webhook_subscriptions'
    );
  });

  it('creates one table, three functions PUBLIC cannot run and one trigger, and touches nothing else', () => {
    expect(statements).toHaveLength(8);
    expect(statements[0]).toMatch(/^CREATE TABLE "event_retention_marks" \(/);
    expect(statements[1]).toMatch(/^CREATE FUNCTION "events_read_page"\(/);
    expect(statements[2]).toBe(
      `REVOKE ALL ON FUNCTION ${READ_PAGE} FROM PUBLIC;`
    );
    expect(statements[3]).toMatch(
      /^CREATE FUNCTION "events_read_window_end"\(/
    );
    expect(statements[4]).toBe(
      `REVOKE ALL ON FUNCTION ${WINDOW_END} FROM PUBLIC;`
    );
    expect(statements[5]).toMatch(
      /^CREATE FUNCTION "events_move_retention_marks"\(\)/
    );
    expect(statements[6]).toBe(
      `REVOKE ALL ON FUNCTION ${MOVE_MARKS} FROM PUBLIC;`
    );
    expect(statements[7]).toMatch(
      /^CREATE TRIGGER "events_move_retention_marks"/
    );
    expect(statements.join('\n')).not.toMatch(
      /\b(DROP|DELETE FROM|RENAME|ALTER TABLE)\b|^UPDATE\b|INSERT INTO (?!public\."event_retention_marks")/m
    );
  });

  it('keeps one mark per realm and category, of a known category, at a real row', () => {
    const config = getTableConfig(eventRetentionMarks);
    expect(config.primaryKeys[0]?.columns.map((column) => column.name)).toEqual(
      ['realm_id', 'category']
    );
    expect(config.foreignKeys).toEqual([]);
    expect(statements[0]).toContain(
      `CONSTRAINT "event_retention_marks_category_known" CHECK ("event_retention_marks"."category" in ('user', 'admin'))`
    );
    expect(statements[0]).toContain(
      `CONSTRAINT "event_retention_marks_seq_positive" CHECK ("event_retention_marks"."seq" >= 1)`
    );
  });

  it('reads one realm below its own horizon, in (xid, seq) order, in a window of 5000 rows, as the owner', () => {
    for (const create of [statements[1], statements[3]]) {
      expect(create).toMatch(/\bSTABLE\b/);
      expect(create).toContain('SECURITY DEFINER');
      expect(create).toContain('SET search_path = pg_catalog, pg_temp');
      expect(create).toContain('w."realm_id" = p_realm_id');
      expect(create).toContain(
        'AND (w."xid", w."seq") > (p_after_xid, p_after_seq)'
      );
      // The horizon is the function's own snapshot's: no caller reads past it.
      expect(create).toContain(
        'AND w."xid" < pg_snapshot_xmin(pg_current_snapshot())'
      );
      expect(create).toContain('ORDER BY w."xid", w."seq"');
    }
    const page = statements[1];
    expect(page).toContain('RETURNS SETOF public."events"');
    expect(page).not.toContain('p_before_xid');
    expect(page).toContain('LIMIT 5000');
    expect(page).toContain('ORDER BY e."xid", e."seq"');
    expect(page).toContain(
      'LIMIT least(greatest(coalesce(p_limit, 0), 0), 1000)'
    );
    const end = statements[3];
    expect(end).toContain('RETURNS TABLE ("xid" xid8, "seq" bigint)');
    expect(end).toMatch(/OFFSET 4999\s+LIMIT 1/);
  });

  it('moves the marks after every deleting statement, forward only, as the owner', () => {
    const move = statements[5];
    expect(move).toContain('RETURNS trigger');
    expect(move).toContain('SECURITY DEFINER');
    expect(move).toContain('SET search_path = pg_catalog, pg_temp');
    expect(move).toContain(
      'ORDER BY g."realm_id", g."category", g."xid" DESC, g."seq" DESC'
    );
    expect(move).toContain(
      'WHERE (m."xid", m."seq") < (excluded."xid", excluded."seq")'
    );
    expect(statements[7]).toMatch(
      /AFTER DELETE ON "events"\s+REFERENCING OLD TABLE AS gone\s+FOR EACH STATEMENT\s+EXECUTE FUNCTION "events_move_retention_marks"\(\);$/
    );
  });

  it('is granted to admin alone, which reads the marks and still holds only INSERT on events', () => {
    expect(FUNCTION_GRANTS[READ_PAGE]).toEqual(['admin']);
    expect(FUNCTION_GRANTS[WINDOW_END]).toEqual(['admin']);
    // The trigger function is granted to no role: only the trigger runs it.
    expect(FUNCTION_GRANTS[MOVE_MARKS]).toBeUndefined();
    expect(TABLE_GRANTS['events']?.admin).toEqual(['INSERT']);
    expect(TABLE_GRANTS['event_retention_marks']).toEqual({
      admin: ['SELECT'],
    });
  });
});
