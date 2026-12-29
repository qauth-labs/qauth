/**
 * Migration 0121 adds `upstream_provider_mappers` (#713): the claim mappers
 * of a realm's upstream identity providers, each attached to a generic
 * OpenID Connect provider or to an AuthMethod plugin, never both, and
 * deleted with it. A new table, so no row is rewritten and the previous
 * release neither reads nor writes it.
 */
import { readFileSync } from 'node:fs';
import path from 'node:path';

import { getTableConfig } from 'drizzle-orm/pg-core';
import { describe, expect, it } from 'vitest';

import { TABLE_GRANTS } from '../database-users/grants-map';
import { upstreamProviderMappers } from './upstream-provider-mappers';
import { realmUpstreamProviders } from './upstream-providers';

const DRIZZLE_DIR = path.resolve(__dirname, '..', '..', '..', 'drizzle');
const MIGRATION_TAG = '0121_upstream_provider_mappers';
const MIGRATION_IDX = 121;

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

describe('migration 0121 (upstream_provider_mappers)', () => {
  const statements = statementsOf(MIGRATION_TAG);
  const create = statements[0];

  it('is in the journal, after 0120', () => {
    const entry = journal.entries.find(
      (candidate) => candidate.tag === MIGRATION_TAG
    );
    expect(entry?.idx).toBe(MIGRATION_IDX);
    expect(journal.entries[MIGRATION_IDX - 1]?.tag).toBe(
      '0120_users_delete_own_account'
    );
  });

  it('attaches a mapper to one generic provider or one plugin, and names it once there', () => {
    expect(create).toMatch(/^CREATE TABLE "upstream_provider_mappers"/);
    expect(create).toContain(
      'CONSTRAINT "upstream_provider_mappers_one_provider" CHECK (num_nonnulls("upstream_provider_mappers"."provider_type", "upstream_provider_mappers"."plugin_id") = 1)'
    );
    expect(statements).toContain(
      'CREATE UNIQUE INDEX "idx_upstream_provider_mappers_provider_name_unique" ON "upstream_provider_mappers" USING btree ("realm_id","provider_type","name") WHERE "upstream_provider_mappers"."provider_type" IS NOT NULL;'
    );
    expect(statements).toContain(
      'CREATE UNIQUE INDEX "idx_upstream_provider_mappers_plugin_name_unique" ON "upstream_provider_mappers" USING btree ("realm_id","plugin_id","name") WHERE "upstream_provider_mappers"."plugin_id" IS NOT NULL;'
    );
  });

  it('keeps a mapper in the realm of its provider and deletes it with the provider', () => {
    expect(statements).toContain(
      'ALTER TABLE "upstream_provider_mappers" ADD CONSTRAINT "upstream_provider_mappers_provider_fk" FOREIGN KEY ("realm_id","provider_type") REFERENCES "public"."realm_upstream_providers"("realm_id","type") ON DELETE cascade ON UPDATE no action;'
    );
    expect(statements).toContain(
      'ALTER TABLE "upstream_provider_mappers" ADD CONSTRAINT "upstream_provider_mappers_plugin_fk" FOREIGN KEY ("realm_id","plugin_id") REFERENCES "public"."realm_auth_method_plugins"("realm_id","plugin_id") ON DELETE cascade ON UPDATE no action;'
    );
    // The key the first one points at: a unique index with no predicate.
    const key = getTableConfig(realmUpstreamProviders).indexes.find(
      (index) =>
        index.config.name === 'idx_realm_upstream_providers_realm_type_unique'
    );
    expect(key?.config.unique).toBe(true);
    expect(key?.config.where).toBeUndefined();
    expect(
      key?.config.columns.map((column) => (column as { name?: string }).name)
    ).toEqual(['realm_id', 'type']);
  });

  it('checks the stored form of a mapper', () => {
    expect(
      getTableConfig(upstreamProviderMappers)
        .checks.map((check) => check.name)
        .sort()
    ).toEqual([
      'upstream_provider_mappers_definition_object',
      'upstream_provider_mappers_name_not_empty',
      'upstream_provider_mappers_one_provider',
      'upstream_provider_mappers_version_positive',
    ]);
  });

  it('changes no other table, drops nothing and rewrites no row', () => {
    for (const statement of statements) {
      expect(statement).toContain('"upstream_provider_mappers"');
      expect(statement).not.toMatch(/\bDROP\b|\bUPDATE "|\bDELETE FROM\b/);
    }
  });

  it('lets the upstream sign-in, on web, read it, and only the admin API write it', () => {
    expect(TABLE_GRANTS['upstream_provider_mappers']).toEqual({
      web: ['SELECT'],
      admin: ['SELECT', 'INSERT', 'UPDATE', 'DELETE'],
    });
  });
});
