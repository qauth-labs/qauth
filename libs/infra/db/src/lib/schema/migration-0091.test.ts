/**
 * Migration 0091 counts a hybrid set's post-quantum partners per set (#1235):
 * every classical token or event key leads a set of its own, so a realm's
 * ES384 and RS256 token keys each hold an active ML-DSA key of the same
 * algorithm. The indexes are checked against a database by
 * `realm-keys.integration.test.ts`.
 */
import { readFileSync } from 'node:fs';
import path from 'node:path';

import { getTableConfig, PgDialect } from 'drizzle-orm/pg-core';
import { describe, expect, it } from 'vitest';

import { realmKeys } from './keys';

const DRIZZLE_DIR = path.resolve(__dirname, '..', '..', '..', 'drizzle');
const MIGRATION_TAG = '0091_realm_keys_one_active_per_set';
const MIGRATION_IDX = 91;
const PARTNERS = "('ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87', 'SLH-DSA-SHA2-128f')";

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

/** An index's `WHERE` clause as the schema declares it. */
function whereOf(name: string): string {
  const index = getTableConfig(realmKeys).indexes.find(
    (candidate) => candidate.config.name === name
  );
  if (index?.config.where === undefined)
    throw new Error(`no partial index ${name}`);
  return new PgDialect().sqlToQuery(index.config.where).sql;
}

describe('migration 0091 (one active set partner per set)', () => {
  const statements = statementsOf(MIGRATION_TAG);

  it('is in the journal, after 0090', () => {
    const entry = journal.entries.find(
      (candidate) => candidate.tag === MIGRATION_TAG
    );
    expect(entry?.idx).toBe(MIGRATION_IDX);
    expect(journal.entries[MIGRATION_IDX - 1]?.tag).toBe(
      '0090_realm_public_keys_pair_id'
    );
  });

  it('builds the partner index and the one-active index without the partners, in one run', () => {
    expect(statements).toEqual([
      'DROP INDEX "idx_realm_keys_one_active";',
      'CREATE UNIQUE INDEX "idx_realm_keys_one_active_partner" ON "realm_keys" USING btree ("pair_id","algorithm") ' +
        `WHERE "realm_keys"."status" = 'active' and "realm_keys"."pair_id" is not null and "realm_keys"."algorithm" in ${PARTNERS};`,
      'CREATE UNIQUE INDEX "idx_realm_keys_one_active" ON "realm_keys" USING btree ("realm_id","purpose",coalesce("scope_id", \'\'),"algorithm") ' +
        `WHERE "realm_keys"."status" = 'active' and not ("realm_keys"."pair_id" is not null and "realm_keys"."algorithm" in ${PARTNERS});`,
    ]);
  });

  it('declares both indexes in the schema, the partners in one and only there', () => {
    expect(whereOf('idx_realm_keys_one_active')).toBe(
      `"realm_keys"."status" = 'active' and not ("realm_keys"."pair_id" is not null and "realm_keys"."algorithm" in ${PARTNERS})`
    );
    expect(whereOf('idx_realm_keys_one_active_partner')).toBe(
      `"realm_keys"."status" = 'active' and "realm_keys"."pair_id" is not null and "realm_keys"."algorithm" in ${PARTNERS}`
    );
  });
});
