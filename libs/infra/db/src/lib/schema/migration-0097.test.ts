/**
 * Migration 0097 (#913): `sessions.revoked_reason` takes `account_disabled`,
 * the reason of a session ended because its account was disabled or deleted,
 * and `sessions` gets an index for the lapsed-session sweep and one for the
 * purge. The CHECK is dropped and added again NOT VALID with a superset of
 * its values, in one transaction; the migration policy lists the dropped
 * constraint as an exception (`drizzle/policy-exceptions.json`). No row is
 * rewritten. That the sweep and the purge run on their indexes is proven
 * against a real Postgres, with EXPLAIN, by the sessions repository's
 * integration suite.
 */
import { readFileSync } from 'node:fs';
import path from 'node:path';

import { getTableConfig, PgDialect } from 'drizzle-orm/pg-core';
import { describe, expect, it } from 'vitest';

import { SESSION_REVOKED_REASONS, sessions } from './sessions';

const DRIZZLE_DIR = path.resolve(__dirname, '..', '..', '..', 'drizzle');
const MIGRATION_TAG = '0097_sessions_account_disabled_indexes';
const MIGRATION_IDX = 97;

const OLD_REASONS = [
  'sign_out',
  'sign_out_everywhere',
  'admin',
  'reset',
  'key_retired',
  'browser_limit',
  'idle',
  'expired',
];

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

/** The schema's index `name` on `sessions`: its columns and its predicate as SQL. */
function sessionsIndex(name: string): {
  columns: string[];
  where: string | undefined;
} {
  const index = getTableConfig(sessions).indexes.find(
    (candidate) => candidate.config.name === name
  );
  if (index === undefined) throw new Error(`no index ${name}`);
  const where = index.config.where;
  return {
    columns: index.config.columns.map((column) =>
      'name' in column ? (column.name ?? '') : ''
    ),
    where:
      where === undefined ? undefined : new PgDialect().sqlToQuery(where).sql,
  };
}

describe('migration 0097 (account_disabled, the sweep and purge indexes)', () => {
  const statements = statementsOf(MIGRATION_TAG);

  it('is in the journal, after 0096', () => {
    const entry = journal.entries.find(
      (candidate) => candidate.tag === MIGRATION_TAG
    );
    expect(entry?.idx).toBe(MIGRATION_IDX);
    expect(journal.entries[MIGRATION_IDX - 1]?.tag).toBe(
      '0096_admin_administration_functions'
    );
  });

  it('widens the reason CHECK first, NOT VALID, then builds the two partial indexes, and writes no row', () => {
    expect(statements).toEqual([
      'ALTER TABLE "sessions" DROP CONSTRAINT "sessions_revoked_reason_valid";',
      `ALTER TABLE "sessions" ADD CONSTRAINT "sessions_revoked_reason_valid" CHECK ("sessions"."revoked_reason" IN (${[
        ...OLD_REASONS,
        'account_disabled',
      ]
        .map((reason) => `'${reason}'`)
        .join(', ')})) NOT VALID;`,
      'CREATE INDEX "idx_sessions_active_id" ON "sessions" USING btree ("id") WHERE "sessions"."revoked_at" IS NULL;',
      'CREATE INDEX "idx_sessions_revoked_at" ON "sessions" USING btree ("revoked_at") WHERE "sessions"."revoked_at" IS NOT NULL;',
    ]);
  });

  it('keeps every reason a release before this one writes, and adds account_disabled last', () => {
    expect(SESSION_REVOKED_REASONS).toEqual([
      ...OLD_REASONS,
      'account_disabled',
    ]);
    expect(
      getTableConfig(sessions).checks.map((check) => check.name)
    ).toContain('sessions_revoked_reason_valid');
  });

  it('declares the indexes the migration builds', () => {
    expect(sessionsIndex('idx_sessions_active_id')).toEqual({
      columns: ['id'],
      where: '"sessions"."revoked_at" IS NULL',
    });
    expect(sessionsIndex('idx_sessions_revoked_at')).toEqual({
      columns: ['revoked_at'],
      where: '"sessions"."revoked_at" IS NOT NULL',
    });
  });

  it('is listed as the one exception for its dropped constraint', () => {
    const { exceptions } = JSON.parse(
      readFileSync(path.join(DRIZZLE_DIR, 'policy-exceptions.json'), 'utf8')
    ) as {
      exceptions: { migration: string; statement: string; issue: string }[];
    };
    expect(
      exceptions.filter(
        (exception) => exception.migration === `${MIGRATION_TAG}.sql`
      )
    ).toEqual([
      expect.objectContaining({ statement: 'drop-constraint', issue: '#913' }),
    ]);
  });
});
