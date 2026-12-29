/**
 * Migration 0126 gives a client the settings the admin console still lacked
 * (#1511): an uploaded logo, the roles its service account holds, and a
 * sign-in policy of its own. Its behaviour against a real Postgres is held by
 * the admin API's client integration suites.
 */
import { readFileSync } from 'node:fs';
import path from 'node:path';

import { getTableConfig } from 'drizzle-orm/pg-core';
import { describe, expect, it } from 'vitest';

import { TABLE_GRANTS } from '../database-users/grants-map';
import { oauthClients } from './core';
import { oauthClientLogos } from './oauth-client-logos';
import { oauthClientRoles } from './roles';

const DRIZZLE_DIR = path.resolve(__dirname, '..', '..', '..', 'drizzle');
const MIGRATION_TAG = '0126_client_logos_roles_and_sign_in_policy';
const MIGRATION_IDX = 126;

interface JournalEntry {
  idx: number;
  tag: string;
  when: number;
}

const journal: { entries: JournalEntry[] } = JSON.parse(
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
  )
  .filter((statement) => statement !== '')
  .map((statement) => statement.replace(/\s+/g, ' '));

/** The statement that adds the constraint `name`. */
const constraintOf = (name: string): string =>
  statements.find((statement) =>
    statement.includes(`ADD CONSTRAINT "${name}"`)
  ) ?? '';

describe('migration 0126 (a client’s logo, service-account roles and sign-in policy)', () => {
  it('is in the journal, after 0125, and chains its snapshot from it', () => {
    const entry = journal.entries.find(
      (candidate) => candidate.tag === MIGRATION_TAG
    );
    expect(entry?.idx).toBe(MIGRATION_IDX);
    expect(journal.entries[MIGRATION_IDX - 1]?.tag).toBe(
      '0125_webhook_delivery_history'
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

  it('adds two tables and one nullable column: nothing is dropped or rewritten', () => {
    for (const statement of statements) {
      expect(statement, statement.slice(0, 80)).toMatch(
        /^(CREATE TABLE "oauth_client_(logos|roles)"|CREATE INDEX "idx_oauth_client_roles_|ALTER TABLE "oauth_client_(logos|roles)" ADD CONSTRAINT|ALTER TABLE "oauth_clients" ADD (COLUMN|CONSTRAINT))/
      );
    }
    expect(statements).toContain(
      'ALTER TABLE "oauth_clients" ADD COLUMN "sign_in_policy" jsonb;'
    );
  });

  it('keeps one bounded PNG per client, of the client’s realm, and deletes it with the client', () => {
    const create = statements.find((statement) =>
      statement.startsWith('CREATE TABLE "oauth_client_logos"')
    );
    expect(create).toContain('"oauth_client_id" uuid PRIMARY KEY NOT NULL');
    expect(create).toContain('between 1 and 1024');
    expect(create).toContain(
      'CHECK (octet_length("oauth_client_logos"."image") between 1 and 524288)'
    );
    expect(constraintOf('oauth_client_logos_client_realm_fk')).toContain(
      'FOREIGN KEY ("oauth_client_id","realm_id") REFERENCES "public"."oauth_clients"("id","realm_id") ON DELETE cascade'
    );
    expect(
      getTableConfig(oauthClientLogos)
        .checks.map((check) => check.name)
        .sort()
    ).toEqual([
      'oauth_client_logos_dimensions',
      'oauth_client_logos_image_size',
      'oauth_client_logos_sha256_hex',
    ]);
  });

  it('gives a role once, to a client of the role’s realm, and takes it with either', () => {
    expect(constraintOf('oauth_client_roles_client_realm_fk')).toContain(
      'REFERENCES "public"."oauth_clients"("id","realm_id") ON DELETE cascade'
    );
    expect(constraintOf('oauth_client_roles_role_realm_fk')).toContain(
      'FOREIGN KEY ("role_id","realm_id") REFERENCES "public"."roles"("id","realm_id") ON DELETE cascade'
    );
    expect(
      getTableConfig(oauthClientRoles).primaryKeys.map((key) =>
        key.columns.map((c) => c.name)
      )
    ).toEqual([['oauth_client_id', 'role_id']]);
  });

  it('refuses a sign-in policy that is no object', () => {
    expect(constraintOf('oauth_clients_sign_in_policy_object')).toContain(
      `jsonb_typeof("oauth_clients"."sign_in_policy") = 'object'`
    );
    const column = getTableConfig(oauthClients).columns.find(
      (c) => c.name === 'sign_in_policy'
    );
    expect(column?.notNull).toBe(false);
    expect(column?.hasDefault).toBe(false);
  });

  it('lets the admin role alone write them, the pages read a logo and tokens read the roles', () => {
    expect(TABLE_GRANTS['oauth_client_logos']).toEqual({
      web: ['SELECT'],
      admin: ['SELECT', 'INSERT', 'UPDATE', 'DELETE'],
    });
    expect(TABLE_GRANTS['oauth_client_roles']).toEqual({
      api: ['SELECT'],
      admin: ['SELECT', 'INSERT', 'DELETE'],
    });
  });
});
