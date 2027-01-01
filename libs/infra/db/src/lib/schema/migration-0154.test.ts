/**
 * Migration 0154 (#1713) adds the indexes that a person's reads of their own
 * Authority Trees use, and drops one that another now serves. What the reads
 * answer is proved by `repositories/agent-tree-reads.integration.test.ts`.
 */
import { readFileSync } from 'node:fs';
import path from 'node:path';

import { describe, expect, it } from 'vitest';

const DRIZZLE_DIR = path.resolve(__dirname, '..', '..', '..', 'drizzle');
const MIGRATION_TAG = '0154_agent_session_reads';
const MIGRATION_IDX = 154;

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

describe('migration 0154 (the reads of a person’s Authority Trees)', () => {
  it('is in the journal at its number', () => {
    expect(journal.entries[MIGRATION_IDX]).toMatchObject({
      idx: MIGRATION_IDX,
      tag: MIGRATION_TAG,
    });
  });

  it('touches the indexes of the ledger alone, and drops one only once another starts with its column', () => {
    expect(statements).toEqual([
      'CREATE INDEX "idx_agent_token_ledger_tree_expires_at" ON "agent_token_ledger" USING btree ("tree_id","expires_at");',
      'CREATE INDEX "idx_agent_token_ledger_node" ON "agent_token_ledger" USING btree ("tree_id","node_id","issued_at" DESC NULLS FIRST,"jti" DESC NULLS FIRST);',
      `CREATE INDEX "idx_agent_token_ledger_owner_roots" ON "agent_token_ledger" USING btree ("realm_id","user_id") WHERE "agent_token_ledger"."kind" = 'root';`,
      'DROP INDEX "idx_agent_token_ledger_tree_id";',
    ]);
  });
});
