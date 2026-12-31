/**
 * Migration 0145 holds the four older list columns of `oauth_clients` to a
 * JSON list (#1865): it looks for a row that breaks the rule first, then adds
 * one CHECK per column. What it does to a database is held by
 * `migration-0145.integration.test.ts`.
 */
import { readFileSync } from 'node:fs';
import path from 'node:path';

import { describe, expect, it } from 'vitest';

const DRIZZLE_DIR = path.resolve(__dirname, '..', '..', '..', 'drizzle');
const MIGRATION_TAG = '0145_client_list_columns_are_lists';
const MIGRATION_IDX = 145;

const journal: { entries: { idx: number; tag: string }[] } = JSON.parse(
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
  );

describe('migration 0145 (the client list columns hold lists)', () => {
  it('is in the journal at its number', () => {
    expect(journal.entries[MIGRATION_IDX]).toMatchObject({
      idx: MIGRATION_IDX,
      tag: MIGRATION_TAG,
    });
  });

  it('looks for a broken row, then adds the four checks, validated, and writes no row', () => {
    const [look, ...checks] = statements;
    expect(look).toMatch(/^DO \$\$[\s\S]*RAISE EXCEPTION 'migration 0145: /);
    expect(look).not.toMatch(/^\s*(UPDATE|DELETE|INSERT|ALTER)\b/m);
    expect(checks).toEqual(
      ['redirect_uris', 'scopes', 'grant_types', 'response_types'].map(
        (column) =>
          `ALTER TABLE "oauth_clients" ADD CONSTRAINT "oauth_clients_${column}_is_array" CHECK (jsonb_typeof("oauth_clients"."${column}") = 'array');`
      )
    );
  });
});
