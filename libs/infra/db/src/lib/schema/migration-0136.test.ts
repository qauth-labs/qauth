/**
 * Migration 0136 records which protected resources an operator or an admin
 * vouched for (#605), and indexes the scopes they define. Its behaviour
 * against a real Postgres is held by `protected-resources.integration.test.ts`.
 */
import { readFileSync } from 'node:fs';
import path from 'node:path';

import { describe, expect, it } from 'vitest';

const DRIZZLE_DIR = path.resolve(__dirname, '..', '..', '..', 'drizzle');
const MIGRATION_TAG = '0136_protected_resources_vouched';
const MIGRATION_IDX = 136;

interface JournalEntry {
  idx: number;
  tag: string;
}

const journal: { entries: JournalEntry[] } = JSON.parse(
  readFileSync(path.join(DRIZZLE_DIR, 'meta/_journal.json'), 'utf8')
);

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
      .replace(/\s+/g, ' ')
  )
  .filter((statement) => statement !== '');

describe('migration 0136 (the protected resources someone vouched for)', () => {
  it('is in the journal at its number', () => {
    expect(journal.entries[MIGRATION_IDX]).toMatchObject({
      idx: MIGRATION_IDX,
      tag: MIGRATION_TAG,
    });
  });

  it('adds the column with a default an insert of the previous release takes', () => {
    expect(statements[0]).toBe(
      'ALTER TABLE "protected_resources" ADD COLUMN "vouched" boolean DEFAULT true NOT NULL;'
    );
  });

  it('takes it from the registrations of developers no admin approved, and no other', () => {
    expect(statements[1]).toBe(
      `UPDATE "protected_resources" SET "vouched" = false WHERE "owner_user_id" IS NOT NULL AND "status" IN ('pending', 'rejected');`
    );
  });

  it('indexes the names of the scopes, and does nothing else', () => {
    expect(statements).toHaveLength(3);
    expect(statements[2]).toMatch(
      /^CREATE INDEX "idx_protected_resources_scope_names" .* USING gin /
    );
  });
});
