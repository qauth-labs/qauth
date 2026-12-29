/**
 * Migration 0086 adds `protected_resources.access_token_signing_alg` (#1177):
 * one nullable column with no default, NULL on every row, and the CHECK that
 * holds it to NULL (the realm's own access-token algorithm) or `RS256`. No
 * row is rewritten, and a release before this one names no such column, so a
 * rolling upgrade reads and writes the table as before. Its behaviour against
 * a real Postgres is held by
 * `repositories/protected-resources.integration.test.ts`.
 */
import { readFileSync } from 'node:fs';
import path from 'node:path';

import { getTableConfig } from 'drizzle-orm/pg-core';
import { describe, expect, it } from 'vitest';

import { TABLE_GRANTS } from '../database-users/grants-map';
import { protectedResources } from './protected-resources';

const DRIZZLE_DIR = path.resolve(__dirname, '..', '..', '..', 'drizzle');
const MIGRATION_TAG = '0086_protected_resources_access_token_signing_alg';
const MIGRATION_IDX = 86;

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

describe('migration 0086 (protected_resources.access_token_signing_alg)', () => {
  const statements = statementsOf(MIGRATION_TAG);

  it('is in the journal, after 0085', () => {
    const entry = journal.entries.find(
      (candidate) => candidate.tag === MIGRATION_TAG
    );
    expect(entry?.idx).toBe(MIGRATION_IDX);
    expect(journal.entries[MIGRATION_IDX - 1]?.tag).toBe(
      '0085_oauth_clients_not_valid_before'
    );
  });

  it('adds one nullable column with no default and its CHECK, and writes no row', () => {
    expect(statements).toEqual([
      'ALTER TABLE "protected_resources" ADD COLUMN "access_token_signing_alg" varchar(16);',
      'ALTER TABLE "protected_resources" ADD CONSTRAINT "protected_resources_access_token_signing_alg" CHECK ("protected_resources"."access_token_signing_alg" IS NULL OR "protected_resources"."access_token_signing_alg" IN (\'RS256\'));',
    ]);
  });

  it('is the column the schema declares, nullable, with the same CHECK', () => {
    const config = getTableConfig(protectedResources);
    const column = config.columns.find(
      (candidate) => candidate.name === 'access_token_signing_alg'
    );
    expect(column?.notNull).toBe(false);
    expect(column?.hasDefault).toBe(false);
    expect(config.checks.map((check) => check.name)).toContain(
      'protected_resources_access_token_signing_alg'
    );
  });

  it('needs no grant of its own: the roles that read and write the table reach the column', () => {
    // #605 let `api` write the table too, for the developer API.
    expect(TABLE_GRANTS['protected_resources']).toEqual({
      web: ['SELECT'],
      api: ['SELECT', 'INSERT', 'UPDATE', 'DELETE'],
      admin: ['SELECT', 'INSERT', 'UPDATE', 'DELETE'],
    });
  });
});
