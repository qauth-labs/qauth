/**
 * Migration 0084 adds what the event API (#539) reads: `event_retention_marks`,
 * where each realm's stream is whole again after retention, per category, and
 * `events_read_page`, one page of a realm's events read as the table's owner,
 * so `admin` reads events without `SELECT` on `events`. A new, empty table and
 * a new function that a release before this one never names, so nothing is
 * rewritten and a rolling upgrade is safe. Their behaviour against a real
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
  '"events_read_page"(uuid, xid8, bigint, xid8, integer, text[], text, text, text, bigint)';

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
    const entry = journal.entries.find((candidate) => candidate.tag === MIGRATION_TAG);
    expect(entry?.idx).toBe(MIGRATION_IDX);
    expect(journal.entries[MIGRATION_IDX - 1]?.tag).toBe('0083_webhook_subscriptions');
  });

  it('creates one table and one function that PUBLIC cannot run, and touches nothing else', () => {
    expect(statements).toHaveLength(3);
    expect(statements[0]).toMatch(/^CREATE TABLE "event_retention_marks" \(/);
    expect(statements[1]).toMatch(/^CREATE FUNCTION "events_read_page"\(/);
    expect(statements[2]).toBe(`REVOKE ALL ON FUNCTION ${READ_PAGE} FROM PUBLIC;`);
    expect(statements.join('\n')).not.toMatch(
      /\b(DROP|DELETE FROM|INSERT INTO|RENAME|ALTER TABLE)\b|^UPDATE\b/m
    );
  });

  it('keeps one mark per realm and category, of a known category, at a real row', () => {
    const config = getTableConfig(eventRetentionMarks);
    expect(config.primaryKeys[0]?.columns.map((column) => column.name)).toEqual([
      'realm_id',
      'category',
    ]);
    expect(config.foreignKeys).toEqual([]);
    expect(statements[0]).toContain(
      `CONSTRAINT "event_retention_marks_category_known" CHECK ("event_retention_marks"."category" in ('user', 'admin'))`
    );
    expect(statements[0]).toContain(
      `CONSTRAINT "event_retention_marks_seq_positive" CHECK ("event_retention_marks"."seq" >= 1)`
    );
  });

  it('reads one realm below the caller’s horizon, in (xid, seq) order, in the caller’s snapshot, as the owner', () => {
    const create = statements[1];
    expect(create).toContain('RETURNS SETOF public."events"');
    expect(create).toMatch(/\bSTABLE\b/);
    expect(create).toContain('SECURITY DEFINER');
    expect(create).toContain('SET search_path = pg_catalog, pg_temp');
    expect(create).toContain('WHERE e."realm_id" = p_realm_id');
    expect(create).toContain('AND (e."xid", e."seq") > (p_after_xid, p_after_seq)');
    expect(create).toContain('AND e."xid" < p_before_xid');
    expect(create).toContain('ORDER BY e."xid", e."seq"');
    expect(create).toContain('LIMIT least(greatest(coalesce(p_limit, 0), 0), 1000)');
  });

  it('is granted to admin alone, which reads the marks and still holds only INSERT on events', () => {
    expect(FUNCTION_GRANTS[READ_PAGE]).toEqual(['admin']);
    expect(TABLE_GRANTS['events']?.admin).toEqual(['INSERT']);
    expect(TABLE_GRANTS['event_retention_marks']).toEqual({
      admin: ['SELECT'],
      delivery: ['SELECT', 'INSERT', 'UPDATE'],
    });
  });
});
