/**
 * Migration 0116 adds the registration columns of `protected_resources`
 * (#605): `name`, `owner_user_id` (the developer who registered the resource
 * through the developer API, SET NULL with the account) and `status`
 * (`approved` by default, so every existing row, an operator's, stays in
 * force, and so does an insert of the previous release). No row is
 * rewritten. Its behaviour against a real Postgres is held by
 * `repositories/protected-resources.integration.test.ts`.
 */
import { readFileSync } from 'node:fs';
import path from 'node:path';

import { getTableConfig } from 'drizzle-orm/pg-core';
import { describe, expect, it } from 'vitest';

import { TABLE_GRANTS } from '../database-users/grants-map';
import {
  PROTECTED_RESOURCE_STATUSES,
  protectedResources,
} from './protected-resources';

const DRIZZLE_DIR = path.resolve(__dirname, '..', '..', '..', 'drizzle');
const MIGRATION_TAG = '0116_protected_resources_registration';
const MIGRATION_IDX = 116;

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

describe('migration 0116 (protected_resources registration)', () => {
  const statements = statementsOf(MIGRATION_TAG);

  it('is in the journal, after 0115', () => {
    const entry = journal.entries.find(
      (candidate) => candidate.tag === MIGRATION_TAG
    );
    expect(entry?.idx).toBe(MIGRATION_IDX);
    expect(journal.entries[MIGRATION_IDX - 1]?.tag).toBe(
      '0115_event_viewer_reads'
    );
  });

  it('adds three columns, the owner key and index, and two CHECKs, and rewrites no row', () => {
    expect(statements).toEqual([
      'ALTER TABLE "protected_resources" ADD COLUMN "name" varchar(200);',
      'ALTER TABLE "protected_resources" ADD COLUMN "owner_user_id" uuid;',
      'ALTER TABLE "protected_resources" ADD COLUMN "status" varchar(16) DEFAULT \'approved\' NOT NULL;',
      'ALTER TABLE "protected_resources" ADD CONSTRAINT "protected_resources_owner_user_id_users_id_fk" FOREIGN KEY ("owner_user_id") REFERENCES "public"."users"("id") ON DELETE set null ON UPDATE no action;',
      'CREATE INDEX "idx_protected_resources_owner" ON "protected_resources" USING btree ("realm_id","owner_user_id","created_at","id");',
      'ALTER TABLE "protected_resources" ADD CONSTRAINT "protected_resources_status" CHECK ("protected_resources"."status" IN (\'pending\', \'approved\', \'rejected\', \'disabled\'));',
      'ALTER TABLE "protected_resources" ADD CONSTRAINT "protected_resources_name_form" CHECK ("protected_resources"."name" IS NULL OR "protected_resources"."name" <> \'\');',
    ]);
  });

  it('is the columns the schema declares: status in force by default, name and owner nullable', () => {
    const config = getTableConfig(protectedResources);
    const column = (name: string) =>
      config.columns.find((candidate) => candidate.name === name);
    expect(column('name')?.notNull).toBe(false);
    expect(column('owner_user_id')?.notNull).toBe(false);
    expect(column('status')?.notNull).toBe(true);
    expect(column('status')?.default).toBe('approved');
    expect(config.checks.map((check) => check.name)).toEqual(
      expect.arrayContaining([
        'protected_resources_status',
        'protected_resources_name_form',
      ])
    );
  });

  it('holds the same statuses as the schema', () => {
    expect(statements.join('\n')).toContain(
      PROTECTED_RESOURCE_STATUSES.map((status) => `'${status}'`).join(', ')
    );
  });

  it('lets the api role write the table, for the developer API', () => {
    expect(TABLE_GRANTS['protected_resources']).toEqual({
      web: ['SELECT'],
      api: ['SELECT', 'INSERT', 'UPDATE', 'DELETE'],
      admin: ['SELECT', 'INSERT', 'UPDATE', 'DELETE'],
    });
  });
});
