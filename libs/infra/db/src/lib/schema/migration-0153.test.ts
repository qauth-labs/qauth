/**
 * Migration 0153 (#1702) adds `agent_tree_end`, which ends a node of an Authority
 * Tree with everything below it or the whole tree, the table of what ended, and
 * the index the denylist is repaired from. Expand only: the previous release names
 * none of them. What the function ends and leaves is proved by
 * `repositories/agent-tree-ends.integration.test.ts`.
 */
import { readFileSync } from 'node:fs';
import path from 'node:path';

import { getTableConfig } from 'drizzle-orm/pg-core';
import { describe, expect, it } from 'vitest';

import { FUNCTION_GRANTS } from '../database-users/grants-map';
import { agentTreeEnds } from './agent-tree-ends';

const DRIZZLE_DIR = path.resolve(__dirname, '..', '..', '..', 'drizzle');
const MIGRATION_TAG = '0153_agent_tree_ends';
const MIGRATION_IDX = 153;
const SIGNATURE =
  '"agent_tree_end"(uuid, uuid, uuid, uuid, text, text, bigint)';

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

describe('migration 0153 (the end of authority in an Authority Tree)', () => {
  const create =
    statements.find((statement) => statement.startsWith('CREATE FUNCTION')) ??
    '';

  it('is in the journal at its number', () => {
    expect(journal.entries[MIGRATION_IDX]).toMatchObject({
      idx: MIGRATION_IDX,
      tag: MIGRATION_TAG,
    });
  });

  it('adds a table, a partial index on the ledger and one function, and changes nothing that is there', () => {
    expect(
      statements.map((statement) => statement.split(' (')[0]?.split('(')[0])
    ).toEqual([
      'CREATE TABLE "agent_tree_ends"',
      'ALTER TABLE "agent_tree_ends" ADD CONSTRAINT "agent_tree_ends_realm_id_realms_id_fk" FOREIGN KEY',
      'CREATE INDEX "idx_agent_tree_ends_realm_id" ON "agent_tree_ends" USING btree',
      'CREATE INDEX "idx_agent_tree_ends_ended_at" ON "agent_tree_ends" USING btree',
      'CREATE INDEX "idx_agent_token_ledger_revoked_expires_at" ON "agent_token_ledger" USING btree',
      'CREATE FUNCTION "agent_tree_end"',
      'REVOKE ALL ON FUNCTION "agent_tree_end"',
    ]);
    expect(statements[4]).toContain(
      '("expires_at") WHERE "agent_token_ledger"."revoked_at" IS NOT NULL;'
    );
  });

  it('runs as the owner, with a pinned search path and every table by its schema, for the roles that end grants alone', () => {
    expect(create).toContain(
      'VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp'
    );
    const tables = [
      ...create.matchAll(/(?:FROM|UPDATE|INTO) (\w+\.)?"(\w+)"/g),
    ].filter(([, , name]) => !['ended', 'children'].includes(name ?? ''));
    expect(new Set(tables.map(([, , table]) => table))).toEqual(
      new Set(['agent_token_ledger', 'refresh_tokens', 'agent_tree_ends'])
    );
    for (const [, schema, table] of tables)
      expect(schema, table).toBe('public.');
    expect(statements).toContain(
      `REVOKE ALL ON FUNCTION ${SIGNATURE} FROM PUBLIC;`
    );
    expect(FUNCTION_GRANTS[SIGNATURE]).toEqual(['web', 'api', 'admin']);
  });

  it('locks the refresh tokens before the root row, takes no advisory lock, and refuses a snapshot from before it waited', () => {
    const locks = [
      ...create.matchAll(/FROM public\."(\w+)"[^;]*?FOR UPDATE;/g),
    ];
    expect(locks.map(([, table]) => table)).toEqual([
      'refresh_tokens',
      'agent_token_ledger',
    ]);
    expect(create).not.toMatch(/advisory/i);
    expect(create).toContain(
      `IF current_setting('transaction_isolation') IN ('repeatable read', 'serializable') THEN RAISE EXCEPTION`
    );
  });

  it('ties a record to its realm alone, so it outlives the account', () => {
    const { foreignKeys } = getTableConfig(agentTreeEnds);
    expect(
      foreignKeys.map((key) => [
        key.reference().columns.map((column) => column.name),
        key.onDelete,
      ])
    ).toEqual([[['realm_id'], 'cascade']]);
  });
});
