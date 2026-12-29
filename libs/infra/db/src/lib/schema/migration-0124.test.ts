/**
 * Migration 0124 gives the admin API what it administers a realm's upstream
 * identity providers with (#714): the providers' uploaded icons, a version
 * for a generic provider and the display fields of a plugin's, and the
 * function that ends every link to a provider it deletes or points at
 * another issuer. Its behaviour against a real Postgres is held by
 * `realm-upstream-providers.integration.test.ts`.
 */
import { readFileSync } from 'node:fs';
import path from 'node:path';

import { getTableConfig } from 'drizzle-orm/pg-core';
import { describe, expect, it } from 'vitest';

import {
  COLUMN_GRANTS,
  FUNCTION_GRANTS,
  TABLE_GRANTS,
} from '../database-users/grants-map';
import { realmAuthMethodPlugins } from './auth-method-plugins';
import { upstreamProviderIcons } from './upstream-provider-icons';
import { realmUpstreamProviders } from './upstream-providers';

const DRIZZLE_DIR = path.resolve(__dirname, '..', '..', '..', 'drizzle');
const MIGRATION_TAG = '0124_upstream_provider_administration';
const MIGRATION_IDX = 124;
const END_LINKS = '"upstream_provider_end_links"(uuid, text)';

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
    .filter((statement) => statement !== '')
    .map((statement) => statement.replace(/\s+/g, ' '));
}

describe('migration 0124 (the administration of upstream providers)', () => {
  const statements = statementsOf(MIGRATION_TAG);
  const endLinks =
    statements.find((statement) =>
      statement.startsWith('CREATE FUNCTION "upstream_provider_end_links"')
    ) ?? '';

  it('is in the journal, after 0123, and chains its snapshot from it', () => {
    const entry = journal.entries.find(
      (candidate) => candidate.tag === MIGRATION_TAG
    );
    expect(entry?.idx).toBe(MIGRATION_IDX);
    expect(journal.entries[MIGRATION_IDX - 1]?.tag).toBe(
      '0123_user_attributes_imported_profile_values'
    );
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
    expect(entry?.when).toBeGreaterThan(
      journal.entries[MIGRATION_IDX - 1]?.when ?? Infinity
    );
  });

  it('adds a table, columns with a default or none, checks and one function: nothing is dropped or rewritten', () => {
    for (const statement of statements) {
      expect(statement, statement.slice(0, 80)).toMatch(
        /^(CREATE TABLE "upstream_provider_icons"|CREATE UNIQUE INDEX "idx_upstream_provider_icons_|ALTER TABLE "(realm_auth_method_plugins|realm_upstream_providers)" ADD (COLUMN|CONSTRAINT)|ALTER TABLE "upstream_provider_icons" ADD CONSTRAINT|CREATE FUNCTION "upstream_provider_end_links"|REVOKE ALL ON FUNCTION)/
      );
      if (statement.includes('ADD COLUMN') && statement.includes('NOT NULL')) {
        expect(statement).toContain('DEFAULT');
      }
    }
    expect(statements).toContain(
      'ALTER TABLE "realm_upstream_providers" ADD COLUMN "version" integer DEFAULT 1 NOT NULL;'
    );
    expect(statements).toContain(
      'ALTER TABLE "realm_auth_method_plugins" ADD COLUMN "marks_verified" boolean DEFAULT true NOT NULL;'
    );
  });

  it('keeps one icon per provider, a bounded PNG, and deletes it with the provider', () => {
    const create = statements[0];
    expect(create).toContain(
      'CHECK (num_nonnulls("upstream_provider_icons"."provider_type", "upstream_provider_icons"."plugin_id") = 1)'
    );
    expect(create).toContain('between 1 and 512');
    expect(create).toContain(
      'CHECK (octet_length("upstream_provider_icons"."image") between 1 and 262144)'
    );
    for (const name of ['provider', 'plugin']) {
      expect(
        statements.some(
          (statement) =>
            statement.includes(`"upstream_provider_icons_${name}_fk"`) &&
            statement.includes('ON DELETE cascade')
        ),
        name
      ).toBe(true);
    }
    expect(
      getTableConfig(upstreamProviderIcons)
        .indexes.filter((index) => index.config.unique)
        .map((index) => index.config.name)
        .sort()
    ).toEqual([
      'idx_upstream_provider_icons_plugin_unique',
      'idx_upstream_provider_icons_provider_unique',
    ]);
  });

  it('lets a provider of either kind name a built-in icon or an uploaded one, never both', () => {
    for (const [table, name] of [
      [realmUpstreamProviders, 'realm_upstream_providers_icon_form'],
      [realmAuthMethodPlugins, 'realm_auth_method_plugins_icon_form'],
    ] as const) {
      expect(getTableConfig(table).checks.map((check) => check.name)).toContain(
        name
      );
      expect(
        statements.find((statement) => statement.includes(`"${name}"`))
      ).toContain('"icon_sha256") <= 1');
    }
  });

  it('ends the links of one provider the realm has, and deletes upstream identities alone', () => {
    expect(endLinks).toContain('SECURITY DEFINER');
    expect(endLinks).toContain('SET search_path = pg_catalog, pg_temp');
    for (const rule of [
      'c."realm_id" = p_realm_id',
      'c."provider_type" = p_provider_type',
      `c."credential_data" ->> 'kind' = 'upstream'`,
      `c."provider_type" NOT IN ('password', 'webauthn', 'totp', 'wallet')`,
      'p."realm_id" = p_realm_id AND p."type" = p_provider_type',
      'm."realm_id" = p_realm_id AND m."plugin_type" = p_provider_type',
    ]) {
      expect(endLinks).toContain(rule);
    }
    // Every table it names is schema-qualified.
    expect(endLinks.match(/\b(?:FROM|JOIN) (?!public\.)/g)).toBeNull();
    expect(statements).toContain(
      `REVOKE ALL ON FUNCTION ${END_LINKS} FROM PUBLIC;`
    );
  });

  it('lets the admin role alone write icons and end links, and the sign-in page read an icon', () => {
    expect(FUNCTION_GRANTS[END_LINKS]).toEqual(['admin']);
    expect(TABLE_GRANTS['upstream_provider_icons']).toEqual({
      web: ['SELECT'],
      admin: ['SELECT', 'INSERT', 'UPDATE', 'DELETE'],
    });
    expect(TABLE_GRANTS['realm_auth_method_plugins']?.admin).toContain(
      'DELETE'
    );
    // It reads no `credential_data`, and writes no credential, itself.
    expect(TABLE_GRANTS['user_credentials']?.admin).toBeUndefined();
    expect(COLUMN_GRANTS['user_credentials']?.admin).not.toContain(
      'credential_data'
    );
  });
});
