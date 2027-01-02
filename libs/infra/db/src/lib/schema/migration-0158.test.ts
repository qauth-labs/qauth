/**
 * Migration 0158 (#1736) adds the index a job finds the ends in the Authority Trees
 * by that nobody was told of yet. What reads and marks them is proved by
 * `repositories/agent-tree-announcements.integration.test.ts`.
 */
import { readFileSync } from 'node:fs';
import path from 'node:path';

import { AGENT_END_REASONS } from '@qauth-labs/shared-events';
import { describe, expect, it } from 'vitest';

import { AGENT_TREE_END_REASONS } from './agent-tree-ends';

const DRIZZLE_DIR = path.resolve(__dirname, '..', '..', '..', 'drizzle');
const MIGRATION_TAG = '0158_agent_tree_ends_unannounced';
const MIGRATION_IDX = 158;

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

describe('migration 0158 (the ends nobody was told of yet)', () => {
  it('is in the journal at its number', () => {
    expect(journal.entries[MIGRATION_IDX]).toMatchObject({
      idx: MIGRATION_IDX,
      tag: MIGRATION_TAG,
    });
  });

  it('adds one index, of the rows without a mark alone, oldest first', () => {
    expect(migration).toBe(
      'CREATE INDEX "idx_agent_tree_ends_unannounced" ON "agent_tree_ends" USING btree ("ended_at","id") WHERE "agent_tree_ends"."announced_at" IS NULL;'
    );
  });
});

describe('why an end is told of', () => {
  it('has every reason the database holds, and no other', () => {
    expect([...AGENT_END_REASONS].sort()).toEqual(
      [...AGENT_TREE_END_REASONS].sort()
    );
  });
});
