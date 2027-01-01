/**
 * Migration 0151 (#1701) adds the most an agent type may ever hold to
 * `oauth_clients`. Expand only: every existing client gets `{}`, no right at
 * all, and the previous release goes on writing clients without naming the
 * column. How the database holds it is proved by
 * `repositories/repositories.integration.test.ts`, and what an upgrade does to
 * the last release's database by `apps/upgrade-test`.
 */
import { readFileSync } from 'node:fs';
import path from 'node:path';

import { describe, expect, it } from 'vitest';

const DRIZZLE_DIR = path.resolve(__dirname, '..', '..', '..', 'drizzle');
const MIGRATION_TAG = '0151_registered_rights';
const MIGRATION_IDX = 151;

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

describe('migration 0151 (the most an agent type may ever hold)', () => {
  it('is in the journal at its number', () => {
    expect(journal.entries[MIGRATION_IDX]).toMatchObject({
      idx: MIGRATION_IDX,
      tag: MIGRATION_TAG,
    });
  });

  it('adds the column with a constant default, and the CHECK that it is an object', () => {
    expect(statements).toEqual([
      `ALTER TABLE "oauth_clients" ADD COLUMN "registered_rights" jsonb DEFAULT '{}'::jsonb NOT NULL;`,
      `ALTER TABLE "oauth_clients" ADD CONSTRAINT "oauth_clients_registered_rights_is_object" CHECK (jsonb_typeof("oauth_clients"."registered_rights") = 'object');`,
    ]);
  });
});
