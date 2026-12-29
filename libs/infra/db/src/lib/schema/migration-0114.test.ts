/**
 * Migration 0114 adds `realm_scopes` (ADR-020 §3, #702): each realm's scope
 * catalog, seeded with the system scopes for every realm that exists and, by
 * the trigger `realms_seed_system_scopes`, for every realm created after it.
 * One new table and an insert-only trigger, which the previous release never
 * reads. Its behaviour against a real Postgres is held by the auth server's
 * `scope-catalog.integration.test.ts`.
 */
import { readFileSync } from 'node:fs';
import path from 'node:path';

import { defined } from '@qauth-labs/shared-testing/defined';
import { SYSTEM_SCOPES } from '@qauth-labs/shared-validation';
import { getTableConfig } from 'drizzle-orm/pg-core';
import { describe, expect, it } from 'vitest';

import { FUNCTION_GRANTS, TABLE_GRANTS } from '../database-users/grants-map';
import { realmScopes } from './realm-scopes';

const DRIZZLE_DIR = path.resolve(__dirname, '..', '..', '..', 'drizzle');
const MIGRATION_TAG = '0114_realm_scopes';
const MIGRATION_IDX = 114;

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
    .filter((statement) => statement !== '');
}

/** The `(scope, text)` pairs a statement seeds, in its order. */
function seededPairs(
  statement: string
): Array<[string, Record<string, string>]> {
  return [...statement.matchAll(/'([^']+)', '(\{[^']*\})'::jsonb/g)].map(
    (match) => [
      defined(match[1]),
      JSON.parse(defined(match[2])) as Record<string, string>,
    ]
  );
}

const SYSTEM_PAIRS = SYSTEM_SCOPES.map(({ scope, text }) => [
  scope,
  { ...text },
]);

describe('migration 0114 (the scope catalog)', () => {
  const statements = statementsOf(MIGRATION_TAG);
  const functionNamed = (name: string) =>
    statements.find((statement) =>
      statement.startsWith(`CREATE FUNCTION "${name}"`)
    ) ?? '';

  it('is in the journal, after 0113', () => {
    const entry = journal.entries.find(
      (candidate) => candidate.tag === MIGRATION_TAG
    );
    expect(entry?.idx).toBe(MIGRATION_IDX);
    expect(journal.entries[MIGRATION_IDX - 1]?.tag).toBe(
      '0113_user_attributes_profile_values'
    );
  });

  it('chains its snapshot from the one before, and comes after it in time', () => {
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
    const when = (idx: number) => journal.entries[idx]?.when ?? 0;
    expect(when(MIGRATION_IDX)).toBeGreaterThan(when(MIGRATION_IDX - 1));
  });

  it('adds its table, its realm foreign key, the seed and the seeding trigger, and drops nothing', () => {
    expect(statements[0]).toMatch(/^CREATE TABLE "realm_scopes"/);
    expect(statements[1]).toMatch(
      /^ALTER TABLE "realm_scopes" ADD CONSTRAINT "realm_scopes_realm_id_realms_id_fk" FOREIGN KEY \("realm_id"\) REFERENCES "public"\."realms"\("id"\) ON DELETE cascade/
    );
    for (const statement of statements) {
      expect(statement).not.toMatch(/\bDROP\b/i);
      expect(statement).not.toMatch(/^ALTER TABLE "(?!realm_scopes")/);
    }
  });

  it('keeps one row per realm and scope, and no scope of the qauth: namespace', () => {
    const config = getTableConfig(realmScopes);
    // `realm_scopes_id_realm_id_unique` came with migration 0117 (#703), the
    // target of a token mapper's composite foreign key.
    expect(config.uniqueConstraints.map((unique) => unique.name)).toEqual([
      'realm_scopes_realm_scope',
      'realm_scopes_id_realm_id_unique',
    ]);
    const checks = config.checks.map((check) => check.name);
    expect(checks).toEqual(
      expect.arrayContaining([
        'realm_scopes_scope_not_qauth',
        'realm_scopes_text_english',
        'realm_scopes_any_client_lists_none',
        'realm_scopes_system_names',
        'realm_scopes_system_meaning',
      ])
    );
    expect(statements[0]).toContain(
      `CHECK ("realm_scopes"."scope" !~ '^[qQ][aA][uU][tT][hH]:')`
    );
  });

  it('names exactly the system scopes of the validation rules as system', () => {
    const names = SYSTEM_SCOPES.map(({ scope }) => `'${scope}'`).join(', ');
    expect(statements[0]).toContain(
      `CHECK ("realm_scopes"."system" = ("realm_scopes"."scope" IN (${names})))`
    );
    expect(statements[0]).toContain(
      'CHECK (NOT "realm_scopes"."system" OR (NOT "realm_scopes"."sensitive" AND "realm_scopes"."any_client"))'
    );
  });

  it('seeds every realm that exists with the system scopes and their texts', () => {
    const seed = statements.find((statement) =>
      statement.startsWith('INSERT INTO "realm_scopes"')
    );
    expect(seed).toBeDefined();
    expect(seed).toContain('FROM "realms" r');
    expect(seed).toContain('ON CONFLICT ("realm_id", "scope") DO NOTHING');
    expect(seededPairs(seed ?? '')).toEqual(SYSTEM_PAIRS);
  });

  it('seeds every realm created after it, whoever creates it, with the same scopes', () => {
    const body = functionNamed('realms_seed_system_scopes');
    expect(body).toContain('SECURITY DEFINER');
    expect(body).toContain('SET search_path = pg_catalog, pg_temp');
    expect(body).toContain('INSERT INTO public."realm_scopes"');
    expect(body).toContain('ON CONFLICT ("realm_id", "scope") DO NOTHING');
    expect(seededPairs(body)).toEqual(SYSTEM_PAIRS);
    expect(statements).toContainEqual(
      expect.stringMatching(
        /^CREATE TRIGGER "realms_seed_system_scopes"\s+AFTER INSERT ON "realms"/
      )
    );
  });

  it('lets no role call its trigger function', () => {
    expect(statements).toContain(
      'REVOKE ALL ON FUNCTION "realms_seed_system_scopes"() FROM PUBLIC;'
    );
    expect(FUNCTION_GRANTS).not.toHaveProperty('"realms_seed_system_scopes"()');
  });

  it('lets the roles that grant scopes read the catalog, and only the admin API write it', () => {
    expect(TABLE_GRANTS['realm_scopes']).toEqual({
      web: ['SELECT'],
      api: ['SELECT'],
      admin: ['SELECT', 'INSERT', 'UPDATE', 'DELETE'],
    });
  });
});
