/**
 * Migration 0158 (#1704) adds the functions that end and count the live Authority
 * Trees of one agent, and the index they start from. Expand only: the previous release
 * names none of them. What they end, leave and count is proved by
 * `repositories/agent-revocation.integration.test.ts`.
 */
import { readFileSync } from 'node:fs';
import path from 'node:path';

import { describe, expect, it } from 'vitest';

import { FUNCTION_GRANTS } from '../database-users/grants-map';

const DRIZZLE_DIR = path.resolve(__dirname, '..', '..', '..', 'drizzle');
const MIGRATION_TAG = '0158_agent_end';
const MIGRATION_IDX = 158;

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

/** Each function a role may execute, with the roles. */
const GRANTED = {
  '"agents_lock"(uuid, uuid)': ['web', 'api', 'admin'],
  '"agent_trees_end"(uuid, uuid, text, text, bigint)': ['api', 'admin'],
  '"agent_trees_count"(uuid, uuid[], bigint, bigint)': ['api', 'admin'],
  '"agent_tokens_revoked"(uuid, uuid, bigint, bigint, uuid, integer)': [
    'api',
    'admin',
  ],
};
/** What two of them share, which no role executes. */
const SHARED = '"agent_trees_live"(uuid, uuid[], bigint, bigint, bigint)';

const nameOf = (signature: string) => signature.split('(')[0] ?? '';
const create = (signature: string) =>
  statements.find((statement) =>
    statement.startsWith(`CREATE FUNCTION ${nameOf(signature)}(`)
  ) ?? '';

describe('migration 0158 (the end of every live tree of an agent)', () => {
  it('is in the journal at its number', () => {
    expect(journal.entries[MIGRATION_IDX]).toMatchObject({
      idx: MIGRATION_IDX,
      tag: MIGRATION_TAG,
    });
  });

  it('adds a partial index and five functions, and changes nothing that is there', () => {
    expect(statements[0]).toBe(
      `CREATE INDEX "idx_agent_token_ledger_agent_roots" ON "agent_token_ledger" USING btree ("agent_id") WHERE "agent_token_ledger"."kind" = 'root' AND "agent_token_ledger"."agent_id" IS NOT NULL AND "agent_token_ledger"."revoked_at" IS NULL;`
    );
    expect(
      statements.slice(1).map((statement) => statement.split('(')[0])
    ).toEqual(
      [
        '"agents_lock"',
        '"agent_trees_live"',
        '"agent_trees_end"',
        '"agent_trees_count"',
        '"agent_tokens_revoked"',
      ].flatMap((name) => [
        `CREATE FUNCTION ${name}`,
        `REVOKE ALL ON FUNCTION ${name}`,
      ])
    );
  });

  it.each(Object.entries(GRANTED))(
    'runs %s as the owner, with a pinned search path, for its roles alone',
    (signature, roles) => {
      expect(create(signature)).toContain(
        'SECURITY DEFINER SET search_path = pg_catalog, pg_temp'
      );
      expect(statements).toContain(
        `REVOKE ALL ON FUNCTION ${signature} FROM PUBLIC;`
      );
      expect(FUNCTION_GRANTS[signature]).toEqual(roles);
    }
  );

  it('lets no role execute what the end and the count share', () => {
    expect(create(SHARED)).toContain('SET search_path = pg_catalog, pg_temp');
    expect(create(SHARED)).not.toContain('SECURITY DEFINER');
    expect(statements).toContain(
      `REVOKE ALL ON FUNCTION ${SHARED} FROM PUBLIC;`
    );
    expect(FUNCTION_GRANTS).not.toHaveProperty([SHARED]);
  });

  it('names every table and function by its schema', () => {
    for (const signature of [...Object.keys(GRANTED), SHARED]) {
      const named = [
        ...create(signature).matchAll(/(?:FROM|JOIN|WHEN) (\w+\.)?"(\w+)"/g),
      ];
      expect(named.length, signature).toBeGreaterThan(0);
      for (const [, schema, name] of named)
        expect(schema, `${signature}: ${name}`).toBe('public.');
    }
  });

  it('ends the trees one after the other by their id, each through the walk, and takes no lock of its own', () => {
    const end = create('"agent_trees_end"(');
    expect(end).toContain('ORDER BY t."tree_id" LOOP');
    expect(end).toContain('CONTINUE WHEN public."agent_tree_end"(');
    expect(end).not.toMatch(/advisory|FOR UPDATE/i);
  });
});
