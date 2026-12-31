/**
 * Migration 0146 (#1672) adds the agent token ledger and the two tree columns
 * of a refresh token. Expand only: the previous release goes on writing
 * refresh tokens without naming the columns. How the database holds them is
 * proved by `migration-0146.integration.test.ts` and
 * `repositories/agent-token-ledger.integration.test.ts`.
 */
import { readFileSync } from 'node:fs';
import path from 'node:path';

import { getTableConfig } from 'drizzle-orm/pg-core';
import { describe, expect, it } from 'vitest';

import { agentTokenLedger } from './agent-token-ledger';

const DRIZZLE_DIR = path.resolve(__dirname, '..', '..', '..', 'drizzle');
const MIGRATION_TAG = '0146_agent_token_ledger';
const MIGRATION_IDX = 146;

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
  )
  .filter((statement) => statement !== '');

describe('migration 0146 (the agent token ledger and a refresh family’s tree)', () => {
  it('is in the journal at its number', () => {
    expect(journal.entries[MIGRATION_IDX]).toMatchObject({
      idx: MIGRATION_IDX,
      tag: MIGRATION_TAG,
    });
  });

  it('changes no existing table but refresh_tokens, which gains two nullable columns, a CHECK no scan validates and a partial index, last', () => {
    const onLedger = statements.slice(0, -4);
    expect(onLedger[0]).toMatch(/^CREATE TYPE "public"\."agent_token_kind" /);
    expect(onLedger[1]).toMatch(/^CREATE TABLE "agent_token_ledger" \(/);
    for (const statement of onLedger.slice(2)) {
      expect(statement).toMatch(
        /^(ALTER TABLE "agent_token_ledger" ADD CONSTRAINT|CREATE (UNIQUE )?INDEX "\w+" ON "agent_token_ledger") /
      );
    }
    expect(statements.slice(-4)).toEqual([
      'ALTER TABLE "refresh_tokens" ADD COLUMN "tree_id" uuid;',
      'ALTER TABLE "refresh_tokens" ADD COLUMN "granted_aud" jsonb;',
      expect.stringMatching(
        /^ALTER TABLE "refresh_tokens" ADD CONSTRAINT "refresh_tokens_tree_granted_aud_paired" CHECK .* NOT VALID;$/
      ),
      'CREATE INDEX "idx_refresh_tokens_tree_id" ON "refresh_tokens" USING btree ("tree_id") WHERE "refresh_tokens"."tree_id" IS NOT NULL;',
    ]);
  });

  it('ties a row to its realm alone, so it outlives the account and the client', () => {
    const { foreignKeys } = getTableConfig(agentTokenLedger);
    expect(
      foreignKeys.map((key) => [
        key.reference().columns.map((column) => column.name),
        key.onDelete,
      ])
    ).toEqual([[['realm_id'], 'cascade']]);
  });
});
