/**
 * Migration 0146 adds `event_plain_cursor_limits` and writes its one row: the
 * number of the migration's own transaction, up to which the event API still
 * reads a cursor in the plain form of releases before 0.4.2 (#1868). A new
 * table that no earlier release names, so a rolling upgrade is safe. What it
 * records on a real Postgres is held by `migration-0146.integration.test.ts`.
 */
import { readFileSync } from 'node:fs';
import path from 'node:path';

import { getTableConfig } from 'drizzle-orm/pg-core';
import { describe, expect, it } from 'vitest';

import { TABLE_GRANTS } from '../database-users/grants-map';
import { eventPlainCursorLimits } from './events';

const DRIZZLE_DIR = path.resolve(__dirname, '..', '..', '..', 'drizzle');
const MIGRATION_TAG = '0146_event_plain_cursor_limits';
const MIGRATION_IDX = 146;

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
      .trim()
  );

describe('migration 0146 (how far a plain event cursor may lie)', () => {
  it('is in the journal at its number', () => {
    expect(journal.entries[MIGRATION_IDX]).toMatchObject({
      idx: MIGRATION_IDX,
      tag: MIGRATION_TAG,
    });
  });

  it('creates one table and records its own transaction, and touches nothing else', () => {
    expect(statements).toHaveLength(2);
    expect(statements[0]).toMatch(
      /^CREATE TABLE "event_plain_cursor_limits" \(/
    );
    expect(statements[1]).toBe(
      'INSERT INTO "event_plain_cursor_limits" ("xid") VALUES (pg_current_xact_id());'
    );
  });

  it('keeps the table to one row, and names no other table', () => {
    const { columns, foreignKeys } = getTableConfig(eventPlainCursorLimits);
    expect(
      columns.filter((column) => column.primary).map((column) => column.name)
    ).toEqual(['only_row']);
    expect(statements[0]).toContain(
      'CONSTRAINT "event_plain_cursor_limits_one_row" CHECK ("event_plain_cursor_limits"."only_row")'
    );
    expect(foreignKeys).toEqual([]);
  });

  it('is read by admin alone, and written by no role', () => {
    expect(TABLE_GRANTS['event_plain_cursor_limits']).toEqual({
      admin: ['SELECT'],
    });
  });
});
