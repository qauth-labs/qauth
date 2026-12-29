/**
 * Migration 0135 marks an upstream address proved by an emailed code, and ends
 * what rests on a distrusted provider alone as its links end. Its behaviour
 * against a real Postgres is held by `realm-upstream-providers.integration.test.ts`.
 */
import { readFileSync } from 'node:fs';
import path from 'node:path';

import { describe, expect, it } from 'vitest';

const DRIZZLE_DIR = path.resolve(__dirname, '..', '..', '..', 'drizzle');
const MIGRATION_TAG = '0135_upstream_address_proof';
const MIGRATION_IDX = 135;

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

describe('migration 0135 (what an upstream address rests on)', () => {
  const statements = statementsOf(MIGRATION_TAG);

  it('is in the journal at its number', () => {
    expect(journal.entries[MIGRATION_IDX]).toMatchObject({
      idx: MIGRATION_IDX,
      tag: MIGRATION_TAG,
    });
  });

  it('marks rows and replaces one function in place, nothing else', () => {
    expect(statements).toHaveLength(2);
    expect(statements[0]).toMatch(
      /^UPDATE "user_attributes" SET "provenance" = /
    );
    expect(statements[1]).toMatch(
      /^CREATE OR REPLACE FUNCTION "upstream_provider_end_links"\(p_realm_id uuid, p_provider_type text\) RETURNS TABLE \("credential_id" uuid, "user_id" uuid\)/
    );
  });

  it('keeps the function a definer with a pinned path, every table with its schema', () => {
    expect(statements[1]).toContain(
      'SECURITY DEFINER SET search_path = pg_catalog, pg_temp'
    );
    expect(
      statements[1]?.match(/\b(?:FROM|JOIN|UPDATE) (?!public\.|now\(\))/g)
    ).toBeNull();
  });

  it('deletes the links as migration 0124 did', () => {
    const linksOf = (tag: string) =>
      statementsOf(tag)
        .find((statement) =>
          statement.includes('FUNCTION "upstream_provider_end_links"(')
        )
        ?.match(/DELETE FROM .*/)?.[0]
        .replace(/;$/, '');
    expect(linksOf(MIGRATION_TAG)).toBeDefined();
    expect(linksOf(MIGRATION_TAG)).toBe(
      linksOf('0124_upstream_provider_administration')
    );
  });
});
