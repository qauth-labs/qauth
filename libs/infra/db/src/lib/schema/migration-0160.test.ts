/**
 * Migration 0160 (#1696) adds the agent a tree roots in to authorization codes and
 * refresh tokens. Expand only: the previous release goes on writing both without
 * naming the column. How the database holds it is proved by
 * `migration-0160.integration.test.ts`.
 */
import { readFileSync } from 'node:fs';
import path from 'node:path';

import { describe, expect, it } from 'vitest';

const DRIZZLE_DIR = path.resolve(__dirname, '..', '..', '..', 'drizzle');
const MIGRATION_TAG = '0160_root_agent';
const MIGRATION_IDX = 160;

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

describe('migration 0160 (the agent a tree roots in)', () => {
  it('is in the journal at its number', () => {
    expect(journal.entries[MIGRATION_IDX]).toMatchObject({
      idx: MIGRATION_IDX,
      tag: MIGRATION_TAG,
    });
  });

  it('adds two nullable columns and CHECKs no scan validates, to authorization_codes first', () => {
    expect(statements).toEqual([
      'ALTER TABLE "authorization_codes" ADD COLUMN "agent_id" uuid;',
      'ALTER TABLE "authorization_codes" ADD CONSTRAINT "authorization_codes_agent_id_of_agent" CHECK ("authorization_codes"."agent_client" OR "authorization_codes"."agent_id" IS NULL) NOT VALID;',
      'ALTER TABLE "refresh_tokens" ADD COLUMN "agent_id" uuid;',
      'ALTER TABLE "refresh_tokens" ADD CONSTRAINT "refresh_tokens_agent_id_of_tree" CHECK ("refresh_tokens"."agent_id" IS NULL OR "refresh_tokens"."tree_id" IS NOT NULL) NOT VALID;',
    ]);
  });
});
