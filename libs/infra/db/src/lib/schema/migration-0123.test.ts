/**
 * Migration 0123 replaces the function an edit of an account's profile values
 * writes through (#697, migration 0113), so that an edit also replaces the
 * value an import brought under `imported` (#1343). Its behaviour against a
 * real Postgres is held by `database-users.integration.test.ts`.
 */
import { readFileSync } from 'node:fs';
import path from 'node:path';

import {
  IMPORTED_PROFILE_SOURCE,
  PROFILE_SOURCES,
} from '@qauth-labs/shared-user-profile';
import { describe, expect, it } from 'vitest';

const DRIZZLE_DIR = path.resolve(__dirname, '..', '..', '..', 'drizzle');
const MIGRATION_TAG = '0123_user_attributes_imported_profile_values';
const MIGRATION_IDX = 123;

interface JournalEntry {
  idx: number;
  tag: string;
  when: number;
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

describe('migration 0123 (an edit replaces an imported profile value)', () => {
  const statements = statementsOf(MIGRATION_TAG);
  const body = statements[0] ?? '';

  it('is in the journal, after 0122', () => {
    const entry = journal.entries.find(
      (candidate) => candidate.tag === MIGRATION_TAG
    );
    expect(entry?.idx).toBe(MIGRATION_IDX);
    expect(journal.entries[MIGRATION_IDX - 1]?.tag).toBe(
      '0122_user_credentials_imported_hash_formats'
    );
  });

  it('chains its snapshot from the one before, and comes after it in time', () => {
    const snapshotOf = (idx: number): { id: string; prevId: string } =>
      JSON.parse(
        readFileSync(
          path.join(
            DRIZZLE_DIR,
            `meta/${String(idx).padStart(4, '0')}_snapshot.json`
          ),
          'utf8'
        )
      );
    expect(snapshotOf(MIGRATION_IDX).prevId).toBe(
      snapshotOf(MIGRATION_IDX - 1).id
    );
    const when = (idx: number) => journal.entries[idx]?.when ?? 0;
    expect(when(MIGRATION_IDX)).toBeGreaterThan(when(MIGRATION_IDX - 1));
  });

  it('only replaces the function: no statement changes a table, a row or a grant', () => {
    expect(statements).toHaveLength(1);
    expect(body).toMatch(
      /^CREATE OR REPLACE FUNCTION "user_attributes_set_profile_value"/
    );
  });

  it('is the function of 0113, except that its deletes take the imported row too', () => {
    const editors = Object.values(PROFILE_SOURCES).map(
      (source) => `'${source}'`
    );
    const deleted = (sources: readonly string[]) =>
      `a."source" IN (${sources.join(', ')})`;
    const before = (
      statementsOf('0113_user_attributes_profile_values')[0] ?? ''
    )
      .replace('CREATE FUNCTION', 'CREATE OR REPLACE FUNCTION')
      .replaceAll(
        deleted(editors),
        deleted([...editors, `'${IMPORTED_PROFILE_SOURCE}'`])
      );
    expect(body.split('DELETE FROM').slice(1)).toHaveLength(2);
    expect(body).toBe(before);
    // No caller writes a value as an imported one.
    expect(body).toContain(`p_source NOT IN (${editors.join(', ')})`);
  });
});
