/**
 * Migration 0095 records what authorized each authorization code and the
 * refresh-token family its exchange starts (#958, ADR-017 Decision 9):
 * `consent_basis`, `user` or `administrative`. Both columns come with a
 * constant default, so no row is rewritten and every row already stored reads
 * `user`. On `refresh_tokens` the default is dropped at once and a trigger
 * fills the column for the previous release instead: a rotation that omits it
 * keeps a user family's basis, and is refused for an administrative family,
 * whose bounds that release does not check, as is a family that release
 * starts from a code the administrative consent let through. The refresh
 * grant's lookup of such a family's session link gets an index by family.
 */
import { readFileSync } from 'node:fs';
import path from 'node:path';

import { getTableConfig } from 'drizzle-orm/pg-core';
import { describe, expect, it } from 'vitest';

import { TABLE_GRANTS } from '../database-users/grants-map';
import { CONSENT_BASES, consentBasisEnum } from './enums';
import { sessionRefreshFamilies } from './sessions';
import { authorizationCodes, refreshTokens } from './tokens';

const DRIZZLE_DIR = path.resolve(__dirname, '..', '..', '..', 'drizzle');
const MIGRATION_TAG = '0095_consent_basis';
const MIGRATION_IDX = 95;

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

function columnOf(table: Parameters<typeof getTableConfig>[0], name: string) {
  return getTableConfig(table).columns.find(
    (candidate) => candidate.name === name
  );
}

describe('migration 0095 (consent_basis on codes and refresh tokens)', () => {
  const statements = statementsOf(MIGRATION_TAG);

  it('is in the journal, after 0094', () => {
    const entry = journal.entries.find(
      (candidate) => candidate.tag === MIGRATION_TAG
    );
    expect(entry?.idx).toBe(MIGRATION_IDX);
    expect(journal.entries[MIGRATION_IDX - 1]?.tag).toBe(
      '0094_event_delivery_attempts'
    );
  });

  it('locks the code table before the refresh-token table, the order every redemption takes', () => {
    expect(statements.slice(0, 2)).toEqual([
      'LOCK TABLE "authorization_codes" IN ACCESS EXCLUSIVE MODE;',
      'LOCK TABLE "refresh_tokens" IN ACCESS EXCLUSIVE MODE;',
    ]);
  });

  it('adds both columns with a constant default, so no row is rewritten', () => {
    expect(statements.slice(2, 6)).toEqual([
      `CREATE TYPE "public"."consent_basis" AS ENUM('user', 'administrative');`,
      'ALTER TABLE "authorization_codes" ADD COLUMN "consent_basis" "consent_basis" DEFAULT \'user\' NOT NULL;',
      'ALTER TABLE "refresh_tokens" ADD COLUMN "consent_basis" "consent_basis" DEFAULT \'user\' NOT NULL;',
      'ALTER TABLE "refresh_tokens" ALTER COLUMN "consent_basis" DROP DEFAULT;',
    ]);
  });

  it('indexes the session links by family, after the two locks', () => {
    expect(statements[6]).toBe(
      'CREATE INDEX "idx_session_refresh_families_family_id" ON "session_refresh_families" USING btree ("family_id");'
    );
    const index = getTableConfig(sessionRefreshFamilies).indexes.find(
      (candidate) =>
        candidate.config.name === 'idx_session_refresh_families_family_id'
    );
    expect(
      index?.config.columns.map((column) =>
        'name' in column ? column.name : ''
      )
    ).toEqual(['family_id']);
  });

  it('fills a refresh token inserted without a basis from its family, and refuses one for an administrative family', () => {
    const fill = statements.find((statement) =>
      statement.startsWith(
        'CREATE FUNCTION "refresh_tokens_consent_basis_fill"()'
      )
    );
    expect(fill).toContain('SET search_path = pg_catalog, pg_temp');
    expect(fill).toContain(
      'FROM public."refresh_tokens" t WHERE t."family_id" = NEW."family_id"'
    );
    expect(fill).toContain(
      `IF NEW."consent_basis" = 'administrative'::public."consent_basis" THEN RAISE EXCEPTION`
    );
    expect(fill).toContain(
      "USING ERRCODE = 'object_not_in_prerequisite_state'"
    );
    expect(fill).toContain('cannot rotate it (#958)');
    expect(fill).toContain(
      `IF NEW."consent_basis" IS NULL AND NEW."authorization_code_id" IS NOT NULL THEN SELECT c."consent_basis" INTO NEW."consent_basis" FROM public."authorization_codes" c WHERE c."id" = NEW."authorization_code_id";`
    );
    expect(fill).toContain('cannot start its refresh family (#958)');
    expect(fill).toContain(
      `NEW."consent_basis" := COALESCE(NEW."consent_basis", 'user'::public."consent_basis");`
    );
    expect(statements.at(-1)).toBe(
      'CREATE TRIGGER "refresh_tokens_consent_basis_fill" BEFORE INSERT ON "refresh_tokens" FOR EACH ROW WHEN (NEW."consent_basis" IS NULL) EXECUTE FUNCTION "refresh_tokens_consent_basis_fill"();'
    );
  });

  it('declares the enum with the values the migration creates', () => {
    expect(consentBasisEnum.enumName).toBe('consent_basis');
    expect([...CONSENT_BASES]).toEqual(['user', 'administrative']);
  });

  it("declares the code's column NOT NULL with the default user", () => {
    const column = columnOf(authorizationCodes, 'consent_basis');
    expect(column?.notNull).toBe(true);
    expect(column?.default).toBe('user');
  });

  it("declares the refresh token's column NOT NULL with no default", () => {
    const column = columnOf(refreshTokens, 'consent_basis');
    expect(column?.notNull).toBe(true);
    expect(column?.hasDefault).toBe(false);
  });

  it('needs no grant of its own: the roles that write and read both tables reach the columns', () => {
    expect(TABLE_GRANTS['authorization_codes']).toEqual({
      web: ['SELECT', 'INSERT', 'UPDATE'],
      api: ['SELECT', 'INSERT', 'UPDATE', 'DELETE'],
      admin: ['SELECT', 'UPDATE'],
    });
    expect(TABLE_GRANTS['refresh_tokens']).toEqual({
      web: ['SELECT', 'INSERT', 'UPDATE'],
      api: ['SELECT', 'INSERT', 'UPDATE', 'DELETE'],
      admin: ['SELECT', 'UPDATE'],
    });
  });
});
