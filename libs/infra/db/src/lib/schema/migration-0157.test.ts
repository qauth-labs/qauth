/**
 * Migration 0157 (#1727) adds when a person last ended every agent session of
 * theirs. What writes and reads it is proved by
 * `repositories/agent-trees-end.integration.test.ts`.
 */
import { readFileSync } from 'node:fs';
import path from 'node:path';

import { describe, expect, it } from 'vitest';

const DRIZZLE_DIR = path.resolve(__dirname, '..', '..', '..', 'drizzle');
const MIGRATION_TAG = '0157_agent_sessions_revoked_at';
const MIGRATION_IDX = 157;

const journal: { entries: { idx: number; tag: string }[] } = JSON.parse(
  readFileSync(path.join(DRIZZLE_DIR, 'meta/_journal.json'), 'utf8')
);

/** The migration without its comments. */
const migration = readFileSync(
  path.join(DRIZZLE_DIR, `${MIGRATION_TAG}.sql`),
  'utf8'
)
  .split('\n')
  .filter((line) => !line.startsWith('--'))
  .join('\n')
  .trim();

describe('migration 0157 (when a person ended all of their agent sessions)', () => {
  it('is in the journal at its number', () => {
    expect(journal.entries[MIGRATION_IDX]).toMatchObject({
      idx: MIGRATION_IDX,
      tag: MIGRATION_TAG,
    });
  });

  it('adds one nullable column without a default, so that no row is written', () => {
    expect(migration).toBe(
      'ALTER TABLE "users" ADD COLUMN "agent_sessions_revoked_at" bigint;'
    );
  });
});
