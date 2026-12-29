/**
 * Migration 0117 adds `token_mappers` (#703): a realm's token mappers, each
 * attached to a client or to a scope of the catalog, never both, and the
 * unique `(id, realm_id)` of `realm_scopes` its composite foreign key needs.
 * A new table, so no row is rewritten and the previous release neither
 * reads nor writes it.
 */
import { readFileSync } from 'node:fs';
import path from 'node:path';

import { TOKEN_MAPPER_TYPES } from '@qauth-labs/shared-claim-mappers';
import { getTableConfig } from 'drizzle-orm/pg-core';
import { describe, expect, it } from 'vitest';

import { TABLE_GRANTS } from '../database-users/grants-map';
import { realmScopes } from './realm-scopes';
import { tokenMappers } from './token-mappers';

const DRIZZLE_DIR = path.resolve(__dirname, '..', '..', '..', 'drizzle');
const MIGRATION_TAG = '0117_token_mappers';
const MIGRATION_IDX = 117;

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

describe('migration 0117 (token_mappers)', () => {
  const statements = statementsOf(MIGRATION_TAG);

  it('is in the journal, after 0116', () => {
    const entry = journal.entries.find(
      (candidate) => candidate.tag === MIGRATION_TAG
    );
    expect(entry?.idx).toBe(MIGRATION_IDX);
    expect(journal.entries[MIGRATION_IDX - 1]?.tag).toBe(
      '0116_protected_resources_registration'
    );
  });

  it("adds the scope catalog's unique (id, realm_id) before the key that needs it", () => {
    expect(statements[0]).toBe(
      'ALTER TABLE "realm_scopes" ADD CONSTRAINT "realm_scopes_id_realm_id_unique" UNIQUE("id","realm_id");'
    );
    const scopeKey = statements.findIndex((statement) =>
      statement.includes('"token_mappers_scope_realm_fk"')
    );
    expect(scopeKey).toBeGreaterThan(0);
    expect(statements[scopeKey]).toBe(
      'ALTER TABLE "token_mappers" ADD CONSTRAINT "token_mappers_scope_realm_fk" FOREIGN KEY ("realm_scope_id","realm_id") REFERENCES "public"."realm_scopes"("id","realm_id") ON DELETE cascade ON UPDATE no action;'
    );
    expect(
      getTableConfig(realmScopes).uniqueConstraints.map(
        (constraint) => constraint.name
      )
    ).toContain('realm_scopes_id_realm_id_unique');
  });

  it('keeps a client mapper in its realm and deletes it with the client', () => {
    expect(statements).toContain(
      'ALTER TABLE "token_mappers" ADD CONSTRAINT "token_mappers_client_realm_fk" FOREIGN KEY ("oauth_client_id","realm_id") REFERENCES "public"."oauth_clients"("id","realm_id") ON DELETE cascade ON UPDATE no action;'
    );
  });

  it('attaches a mapper to one client or one scope, and names it once there', () => {
    const create = statements.find((statement) =>
      statement.startsWith('CREATE TABLE "token_mappers"')
    );
    expect(create).toContain(
      'CONSTRAINT "token_mappers_one_attachment" CHECK (num_nonnulls("token_mappers"."oauth_client_id", "token_mappers"."realm_scope_id") = 1)'
    );
    expect(statements).toContain(
      'CREATE UNIQUE INDEX "idx_token_mappers_client_name_unique" ON "token_mappers" USING btree ("oauth_client_id","name") WHERE "token_mappers"."oauth_client_id" IS NOT NULL;'
    );
    expect(statements).toContain(
      'CREATE UNIQUE INDEX "idx_token_mappers_scope_name_unique" ON "token_mappers" USING btree ("realm_scope_id","name") WHERE "token_mappers"."realm_scope_id" IS NOT NULL;'
    );
  });

  it('holds the same mapper types as the mapper language', () => {
    const create = statements.find((statement) =>
      statement.startsWith('CREATE TABLE "token_mappers"')
    );
    const listed = TOKEN_MAPPER_TYPES.map((type) => `'${type}'`).join(', ');
    expect(create).toContain(
      `"token_mappers"."definition" ->> 'type' IN (${listed})`
    );
    const config = getTableConfig(tokenMappers);
    expect(config.checks.map((check) => check.name)).toEqual(
      expect.arrayContaining([
        'token_mappers_one_attachment',
        'token_mappers_name_not_empty',
        'token_mappers_definition_typed',
        'token_mappers_version_positive',
      ])
    );
  });

  it('drops nothing and rewrites no row', () => {
    for (const statement of statements) {
      expect(statement).not.toMatch(/\bDROP\b|\bUPDATE "|\bDELETE FROM\b/);
    }
  });

  it('lets the claim step, on api, and the consent pages, on web, read it, and only the admin API write it (#704)', () => {
    expect(TABLE_GRANTS['token_mappers']).toEqual({
      web: ['SELECT'],
      api: ['SELECT'],
      admin: ['SELECT', 'INSERT', 'UPDATE', 'DELETE'],
    });
  });
});
