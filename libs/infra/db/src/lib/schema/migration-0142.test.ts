/**
 * Migration 0142 gives an authorization code and a refresh token
 * `silent_sign_in`, as a session has it. The columns are nullable with no
 * default, so the previous release keeps writing rows during a rollout, and a
 * row that says nothing is read from its provider and `amr`.
 */
import { readFileSync } from 'node:fs';
import path from 'node:path';

import { describe, expect, it } from 'vitest';

const DRIZZLE_DIR = path.resolve(__dirname, '..', '..', '..', 'drizzle');
const MIGRATION_TAG = '0142_silent_sign_in_tokens';
const MIGRATION_IDX = 142;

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

describe('migration 0142 (a code and a refresh token say whether their sign-in was silent)', () => {
  it('is in the journal at its number', () => {
    expect(journal.entries[MIGRATION_IDX]).toMatchObject({
      idx: MIGRATION_IDX,
      tag: MIGRATION_TAG,
    });
  });

  it('adds one nullable column to each table and nothing else', () => {
    expect(statementsOf(MIGRATION_TAG)).toEqual([
      'ALTER TABLE "authorization_codes" ADD COLUMN "silent_sign_in" boolean;',
      'ALTER TABLE "refresh_tokens" ADD COLUMN "silent_sign_in" boolean;',
    ]);
  });
});
