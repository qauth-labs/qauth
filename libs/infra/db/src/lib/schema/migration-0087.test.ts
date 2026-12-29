/**
 * Migration 0087 (#1241): `oauth_clients.id_token_signed_response_alg`, one
 * nullable column with no default and its CHECK, added NOT VALID; and the
 * CHECK of `protected_resources.access_token_signing_alg` (#1177) dropped and
 * added again with the ML-DSA parameter sets beside RS256. No row is
 * rewritten, and every value a release before this one writes (NULL, RS256)
 * passes both CHECKs. The migration policy lists the dropped constraint as
 * an exception (`drizzle/policy-exceptions.json`).
 */
import { readFileSync } from 'node:fs';
import path from 'node:path';

import { getTableConfig } from 'drizzle-orm/pg-core';
import { describe, expect, it } from 'vitest';

import { COLUMN_GRANTS, TABLE_GRANTS } from '../database-users/grants-map';
import { EVENT_DELIVERY_COLUMNS } from '../events/delivery-grants';
import { oauthClients } from './core';
import { protectedResources } from './protected-resources';

const DRIZZLE_DIR = path.resolve(__dirname, '..', '..', '..', 'drizzle');
const MIGRATION_TAG = '0087_oauth_clients_id_token_signed_response_alg';
const MIGRATION_IDX = 87;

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

describe('migration 0087 (id_token_signed_response_alg, ML-DSA resource algorithms)', () => {
  const statements = statementsOf(MIGRATION_TAG);

  it('is in the journal, after 0086', () => {
    const entry = journal.entries.find(
      (candidate) => candidate.tag === MIGRATION_TAG
    );
    expect(entry?.idx).toBe(MIGRATION_IDX);
    expect(journal.entries[MIGRATION_IDX - 1]?.tag).toBe(
      '0086_protected_resources_access_token_signing_alg'
    );
  });

  it('adds one nullable column with its CHECK, widens the resource CHECK, and writes no row', () => {
    expect(statements).toEqual([
      'ALTER TABLE "oauth_clients" ADD COLUMN "id_token_signed_response_alg" varchar(16);',
      'ALTER TABLE "oauth_clients" ADD CONSTRAINT "oauth_clients_id_token_signed_response_alg" CHECK ("oauth_clients"."id_token_signed_response_alg" IS NULL OR "oauth_clients"."id_token_signed_response_alg" IN (\'RS256\', \'ES384\', \'EdDSA\', \'ML-DSA-44\', \'ML-DSA-65\', \'ML-DSA-87\')) NOT VALID;',
      'ALTER TABLE "protected_resources" DROP CONSTRAINT "protected_resources_access_token_signing_alg";',
      'ALTER TABLE "protected_resources" ADD CONSTRAINT "protected_resources_access_token_signing_alg" CHECK ("protected_resources"."access_token_signing_alg" IS NULL OR "protected_resources"."access_token_signing_alg" IN (\'RS256\', \'ML-DSA-44\', \'ML-DSA-65\', \'ML-DSA-87\'));',
    ]);
  });

  it('is the column and the CHECKs the schema declares', () => {
    const clients = getTableConfig(oauthClients);
    const column = clients.columns.find(
      (candidate) => candidate.name === 'id_token_signed_response_alg'
    );
    expect(column?.notNull).toBe(false);
    expect(column?.hasDefault).toBe(false);
    expect(clients.checks.map((check) => check.name)).toContain(
      'oauth_clients_id_token_signed_response_alg'
    );
    expect(
      getTableConfig(protectedResources).checks.map((check) => check.name)
    ).toContain('protected_resources_access_token_signing_alg');
  });

  it('lets the delivery role read the column, to sign a logout token in it', () => {
    expect(EVENT_DELIVERY_COLUMNS['oauth_clients']).toContain(
      'id_token_signed_response_alg'
    );
    expect(COLUMN_GRANTS['oauth_clients']?.delivery).toContain(
      'id_token_signed_response_alg'
    );
    // The roles that read and write the whole table reach it already.
    expect(TABLE_GRANTS['oauth_clients']).toMatchObject({
      web: expect.arrayContaining(['SELECT']),
      api: expect.arrayContaining(['SELECT']),
      admin: expect.arrayContaining(['SELECT', 'UPDATE']),
    });
  });
});
