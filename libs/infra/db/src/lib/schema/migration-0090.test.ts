/**
 * Migration 0090 adds `realm_public_keys.pair_id` (#1248): the key row's
 * `pair_id`, copied by a trigger, so a role that cannot read `realm_keys`
 * finds the hybrid set of a token's `kid`. The column is nullable with no
 * default, so the statement rewrites no row; the backfill and the trigger are
 * checked against a database by `migration-0090.integration.test.ts`.
 */
import { readFileSync } from 'node:fs';
import path from 'node:path';

import { getTableConfig } from 'drizzle-orm/pg-core';
import { describe, expect, it } from 'vitest';

import { TABLE_GRANTS } from '../database-users/grants-map';
import { realmPublicKeys } from './keys';

const DRIZZLE_DIR = path.resolve(__dirname, '..', '..', '..', 'drizzle');
const MIGRATION_TAG = '0090_realm_public_keys_pair_id';
const MIGRATION_IDX = 90;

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

describe('migration 0090 (realm_public_keys.pair_id)', () => {
  const statements = statementsOf(MIGRATION_TAG);

  it('is in the journal, after 0089', () => {
    const entry = journal.entries.find(
      (candidate) => candidate.tag === MIGRATION_TAG
    );
    expect(entry?.idx).toBe(MIGRATION_IDX);
    expect(journal.entries[MIGRATION_IDX - 1]?.tag).toBe(
      '0089_authorization_code_remembered'
    );
  });

  it('adds a nullable column with no default, then backfills it from the key rows', () => {
    expect(statements[0]).toBe(
      'ALTER TABLE "realm_public_keys" ADD COLUMN "pair_id" uuid;'
    );
    expect(statements[1]).toMatch(
      /^UPDATE "realm_public_keys" AS p SET "pair_id" = k\."pair_id"/
    );
  });

  it('creates the copying trigger after the backfill, which it would otherwise undo', () => {
    expect(statements).toHaveLength(4);
    expect(statements[2]).toMatch(
      /^CREATE FUNCTION "realm_public_keys_pair_id"\(\) RETURNS trigger /
    );
    expect(statements[2]).toContain('SET search_path = pg_catalog, pg_temp');
    expect(statements[3]).toBe(
      'CREATE TRIGGER "realm_public_keys_pair_id" BEFORE INSERT OR UPDATE ON "realm_public_keys" FOR EACH ROW EXECUTE FUNCTION "realm_public_keys_pair_id"();'
    );
  });

  it('declares the column in the schema, nullable with no default', () => {
    const column = getTableConfig(realmPublicKeys).columns.find(
      (candidate) => candidate.name === 'pair_id'
    );
    expect(column?.notNull).toBe(false);
    expect(column?.hasDefault).toBe(false);
  });

  it('needs no grant of its own: the signer, which inserts the rows, reads realm_keys', () => {
    expect(TABLE_GRANTS['realm_public_keys']?.signer).toContain('INSERT');
    expect(TABLE_GRANTS['realm_keys']?.signer).toContain('SELECT');
  });
});
