/**
 * Migration 0131 lets the SSF subject sweep (#540) mark a subject ended: a
 * nullable column, which the previous release can leave alone, and the one read
 * it needs from the event store as a `SECURITY DEFINER` function. What the
 * function answers is held by the sweep's container suites.
 */
import { readFileSync } from 'node:fs';
import path from 'node:path';

import { describe, expect, it } from 'vitest';

const DRIZZLE_DIR = path.resolve(__dirname, '..', '..', '..', 'drizzle');
const MIGRATION_TAG = '0131_ssf_stream_subjects_ended_at';
const MIGRATION_IDX = 131;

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
    .filter((statement) => statement !== '')
    .map((statement) => statement.replace(/\s+/g, ' '));
}

describe('migration 0131 (an SSF user subject can end before its deliveries do)', () => {
  const statements = statementsOf(MIGRATION_TAG);
  const [column = '', create = '', revoke = ''] = statements;

  it('is in the journal at its number', () => {
    expect(journal.entries[MIGRATION_IDX]).toMatchObject({
      idx: MIGRATION_IDX,
      tag: MIGRATION_TAG,
    });
  });

  it('adds a nullable column, creates the function and takes it from PUBLIC, and nothing else', () => {
    expect(statements).toHaveLength(3);
    expect(column).toBe(
      'ALTER TABLE "ssf_stream_subjects" ADD COLUMN "ended_at" bigint;'
    );
    expect(revoke).toBe(
      'REVOKE ALL ON FUNCTION "ssf_subject_fan_out_pending"(uuid, text) FROM PUBLIC;'
    );
  });

  it('answers a boolean as the owner, with a pinned search path and every table by its schema', () => {
    expect(create).toMatch(
      /^CREATE FUNCTION "ssf_subject_fan_out_pending"\(p_stream_id uuid, p_subject_id text\) RETURNS boolean /
    );
    expect(create).toContain(
      ' STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp '
    );
    const tables = [...create.matchAll(/(?:FROM|JOIN) (\S+)/g)].map(
      (match) => match[1]
    );
    expect(tables).toEqual([
      'public."ssf_streams"',
      'public."events"',
      'public."event_delivery_positions"',
    ]);
  });
});
