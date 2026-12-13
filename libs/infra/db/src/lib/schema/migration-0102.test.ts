/**
 * Migration 0102 (#1224): QAuth 1.0 drops `audit_logs`, which nothing has
 * written since #458, and its column type `audit_event_type`, which no other
 * column uses. It is the 1.0 exception to the non-destructive migration rule
 * (ADR-018 §5), listed in `drizzle/policy-exceptions.json`. The drop has no
 * CASCADE, so an object of the operator's own that depends on the table stops
 * the migration instead of going with it; the seed-then-migrate suite proves
 * that, and the drop itself, against a real Postgres.
 */
import { readFileSync } from 'node:fs';
import path from 'node:path';

import { is } from 'drizzle-orm';
import { getTableConfig, isPgEnum, PgTable } from 'drizzle-orm/pg-core';
import { describe, expect, it } from 'vitest';

import * as schema from '.';

const DRIZZLE_DIR = path.resolve(__dirname, '..', '..', '..', 'drizzle');
const MIGRATION_TAG = '0102_drop_audit_logs';
const MIGRATION_IDX = 102;

interface JournalEntry {
  idx: number;
  tag: string;
}

interface Snapshot {
  id: string;
  prevId: string;
  tables: Record<string, unknown>;
  enums: Record<string, unknown>;
  [member: string]: unknown;
}

const journal: { entries: JournalEntry[] } = JSON.parse(
  readFileSync(path.join(DRIZZLE_DIR, 'meta/_journal.json'), 'utf8')
);

function snapshot(idx: number): Snapshot {
  const file = `${String(idx).padStart(4, '0')}_snapshot.json`;
  return JSON.parse(readFileSync(path.join(DRIZZLE_DIR, 'meta', file), 'utf8'));
}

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

/** `record` without `key`. */
function without(record: Record<string, unknown>, key: string): Record<string, unknown> {
  return Object.fromEntries(Object.entries(record).filter(([name]) => name !== key));
}

describe('migration 0102 (audit_logs dropped in 1.0)', () => {
  it('is in the journal, after 0101', () => {
    const entry = journal.entries.find((candidate) => candidate.tag === MIGRATION_TAG);
    expect(entry?.idx).toBe(MIGRATION_IDX);
    expect(journal.entries[MIGRATION_IDX - 1]?.tag).toBe('0101_user_invitations_redeem');
  });

  it('drops the table, without CASCADE, then its column type, and nothing else', () => {
    expect(statementsOf(MIGRATION_TAG)).toEqual([
      'DROP TABLE "audit_logs";',
      'DROP TYPE "public"."audit_event_type";',
    ]);
  });

  it('leaves the schema as it was but for the table and its type', () => {
    const before = snapshot(MIGRATION_IDX - 1);
    const after = snapshot(MIGRATION_IDX);
    expect(after.prevId).toBe(before.id);
    expect(Object.keys(before.tables)).toContain('public.audit_logs');
    expect(Object.keys(before.enums)).toContain('public.audit_event_type');
    expect(after.tables).toEqual(without(before.tables, 'public.audit_logs'));
    expect(after.enums).toEqual(without(before.enums, 'public.audit_event_type'));
    const rest = (snap: Snapshot) =>
      without(without(without(without(snap, 'id'), 'prevId'), 'tables'), 'enums');
    expect(rest(after)).toEqual(rest(before));
  });

  it('defines neither in the schema any more', () => {
    const values = Object.values(schema) as unknown[];
    const tables = values
      .filter((value): value is PgTable => is(value, PgTable))
      .map((table) => getTableConfig(table).name);
    const enums = values.filter(isPgEnum).map((pgEnum) => pgEnum.enumName);
    expect(tables).toContain('events');
    expect(tables).not.toContain('audit_logs');
    expect(enums).toContain('agent_mode');
    expect(enums).not.toContain('audit_event_type');
  });

  it('is listed as the one exception for its dropped table', () => {
    const { exceptions } = JSON.parse(
      readFileSync(path.join(DRIZZLE_DIR, 'policy-exceptions.json'), 'utf8')
    ) as { exceptions: { migration: string; statement: string; issue: string }[] };
    expect(
      exceptions.filter((exception) => exception.migration === `${MIGRATION_TAG}.sql`)
    ).toEqual([expect.objectContaining({ statement: 'drop-table', issue: '#1224' })]);
  });
});
