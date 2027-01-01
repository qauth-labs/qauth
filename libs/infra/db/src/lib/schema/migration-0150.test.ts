/**
 * Migration 0150 (#1695) adds what an agent asked to do to authorization codes
 * and refresh tokens. Expand only: the previous release goes on writing both
 * without naming the columns. How the database holds them is proved by
 * `migration-0150.integration.test.ts`.
 */
import { readFileSync } from 'node:fs';
import path from 'node:path';

import { describe, expect, it } from 'vitest';

const DRIZZLE_DIR = path.resolve(__dirname, '..', '..', '..', 'drizzle');
const MIGRATION_TAG = '0150_agent_task_details';
const MIGRATION_IDX = 150;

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
      .replace(/\s+/g, ' ')
      .trim()
  );

describe('migration 0150 (what an agent asked to do)', () => {
  it('is in the journal at its number', () => {
    expect(journal.entries[MIGRATION_IDX]).toMatchObject({
      idx: MIGRATION_IDX,
      tag: MIGRATION_TAG,
    });
  });

  it('adds three nullable columns and CHECKs no scan validates, to authorization_codes first', () => {
    const check = (table: string, name: string) =>
      expect.stringMatching(
        new RegExp(
          `^ALTER TABLE "${table}" ADD CONSTRAINT "${name}" CHECK .* NOT VALID;$`
        )
      );
    expect(statements).toEqual([
      'ALTER TABLE "authorization_codes" ADD COLUMN "authorization_details" jsonb;',
      'ALTER TABLE "authorization_codes" ADD COLUMN "session_ref" text;',
      check('authorization_codes', 'authorization_codes_agent_task_of_agent'),
      check(
        'authorization_codes',
        'authorization_codes_authorization_details_is_list'
      ),
      check('authorization_codes', 'authorization_codes_session_ref_format'),
      'ALTER TABLE "refresh_tokens" ADD COLUMN "authorization_details" jsonb;',
      check('refresh_tokens', 'refresh_tokens_authorization_details_of_tree'),
    ]);
  });
});
