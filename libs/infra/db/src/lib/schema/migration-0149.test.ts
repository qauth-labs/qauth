/**
 * Migration 0149 (#1687) adds the agent types an agent type may start to
 * `oauth_clients`. Expand only: every existing client gets the empty list, and
 * the previous release goes on writing clients without naming the column. How
 * the database holds the list is proved by
 * `repositories/repositories.integration.test.ts`, and what an upgrade does to
 * the last release's database by `apps/upgrade-test`.
 */
import { readFileSync } from 'node:fs';
import path from 'node:path';

import { SPAWN_ALLOWLIST_MAX_ENTRIES } from '@qauth-labs/shared-validation';
import { describe, expect, it } from 'vitest';

const DRIZZLE_DIR = path.resolve(__dirname, '..', '..', '..', 'drizzle');
const MIGRATION_TAG = '0149_oauth_client_spawn_allowlist';
const MIGRATION_IDX = 149;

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

describe('migration 0149 (the agent types an agent type may start)', () => {
  it('is in the journal at its number', () => {
    expect(journal.entries[MIGRATION_IDX]).toMatchObject({
      idx: MIGRATION_IDX,
      tag: MIGRATION_TAG,
    });
  });

  it('adds one column with a constant default, and the CHECK that bounds it', () => {
    expect(statements).toEqual([
      `ALTER TABLE "oauth_clients" ADD COLUMN "spawn_allowlist" jsonb DEFAULT '[]'::jsonb NOT NULL;`,
      expect.stringMatching(
        new RegExp(
          `^ALTER TABLE "oauth_clients" ADD CONSTRAINT "oauth_clients_spawn_allowlist_is_list" CHECK .* <= ${SPAWN_ALLOWLIST_MAX_ENTRIES}\\);$`
        )
      ),
    ]);
  });
});
