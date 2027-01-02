/**
 * Migration 0158 (#1725) adds the triggers that end the nodes of a client which is
 * deleted, suspended or lowered, and the trees of an account that is deleted, with
 * the count the admin API's previews ask for and the index both read. Expand only:
 * the previous release names none of it. What the triggers end and leave is proved by
 * `repositories/agent-client-end.integration.test.ts`.
 */
import { readFileSync } from 'node:fs';
import path from 'node:path';

import { AGENT_MODES } from '@qauth-labs/shared-validation';
import { describe, expect, it } from 'vitest';

import { FUNCTION_GRANTS } from '../database-users/grants-map';
import { AGENT_TREE_END_REASONS } from './agent-tree-ends';

const DRIZZLE_DIR = path.resolve(__dirname, '..', '..', '..', 'drizzle');
const MIGRATION_TAG = '0158_agent_client_end';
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

/** The statement that creates the function `name`. */
const functionOf = (name: string): string =>
  statements.find((statement) =>
    statement.startsWith(`CREATE FUNCTION "${name}"(`)
  ) ?? '';

const DEFINERS = [
  'agent_nodes_ending',
  'oauth_clients_end_agent_nodes',
  'users_end_agent_trees',
];

describe('migration 0158 (the end of a client’s and an account’s nodes)', () => {
  it('is in the journal at its number', () => {
    expect(journal.entries[MIGRATION_IDX]).toMatchObject({
      idx: MIGRATION_IDX,
      tag: MIGRATION_TAG,
    });
  });

  it('indexes the live tokens of a client first, and plans the read of them for its values', () => {
    expect(statements[0]).toBe(
      'CREATE INDEX "idx_agent_token_ledger_client_live" ON "agent_token_ledger" USING btree ("realm_id","client_id","expires_at") WHERE "agent_token_ledger"."revoked_at" IS NULL;'
    );
    // A plan for any values reads the whole ledger for each client of a purge.
    expect(functionOf('agent_nodes_above')).toContain(
      'SET plan_cache_mode = force_custom_plan'
    );
  });

  it('adds functions no role but admin runs one of, and the triggers last', () => {
    const functions = statements.flatMap(
      (statement) => /^CREATE FUNCTION ("\w+")\(/.exec(statement)?.[1] ?? []
    );
    expect(statements).toHaveLength(1 + 2 * functions.length + 3);
    for (const name of functions)
      expect(
        statements.some(
          (statement) =>
            statement.startsWith(`REVOKE ALL ON FUNCTION ${name}(`) &&
            statement.endsWith(') FROM PUBLIC;')
        ),
        name
      ).toBe(true);
    expect(
      Object.entries(FUNCTION_GRANTS).filter(([signature]) =>
        functions.some((name) => signature.startsWith(`${name}(`))
      )
    ).toEqual([['"agent_nodes_ending"(uuid, text[], text[])', ['admin']]]);
  });

  it('ends nodes before a client or an account goes, and after a mode, a flag or a suspension is written', () => {
    expect(statements.slice(-3)).toEqual([
      'CREATE TRIGGER "oauth_clients_end_agent_nodes_on_delete" BEFORE DELETE ON "oauth_clients" FOR EACH ROW EXECUTE FUNCTION "oauth_clients_end_agent_nodes"();',
      'CREATE TRIGGER "oauth_clients_end_agent_nodes_on_update" AFTER UPDATE OF "is_agent", "max_agent_mode", "suspended" ON "oauth_clients" FOR EACH ROW WHEN ( (NEW."suspended" AND NOT OLD."suspended") OR OLD."is_agent" IS DISTINCT FROM NEW."is_agent" OR OLD."max_agent_mode" IS DISTINCT FROM NEW."max_agent_mode" ) EXECUTE FUNCTION "oauth_clients_end_agent_nodes"();',
      'CREATE TRIGGER "users_end_agent_trees" BEFORE DELETE ON "users" FOR EACH ROW EXECUTE FUNCTION "users_end_agent_trees"();',
    ]);
  });

  it.each(DEFINERS)(
    'runs %s as the owner, with a pinned search path, and takes no advisory lock',
    (name) => {
      const create = functionOf(name);
      expect(create).toContain(
        'SECURITY DEFINER SET search_path = pg_catalog, pg_temp'
      );
      expect(create).not.toMatch(/advisory/i);
    }
  );

  it('names every table by its schema', () => {
    for (const statement of statements.filter((one) =>
      one.startsWith('CREATE FUNCTION')
    )) {
      // What a statement names for itself: its common table expressions.
      const own = new Set(
        [...statement.matchAll(/"(\w+)" AS (?:MATERIALIZED )?\(/g)].map(
          ([, name]) => name
        )
      );
      for (const [, schema, name] of statement.matchAll(
        /(?:FROM|JOIN|PERFORM) (\w+\.)?"(\w+)"/g
      ))
        expect(schema, name).toBe(own.has(name) ? undefined : 'public.');
    }
  });

  it('records each end for a reason of the list', () => {
    const reasons = [
      'oauth_clients_end_agent_nodes',
      'users_end_agent_trees',
    ].flatMap((name) =>
      [...functionOf(name).matchAll(/(?:v_reason := |'system', )'(\w+)'/g)].map(
        ([, reason]) => reason
      )
    );
    expect(reasons).toEqual([
      'client_deleted',
      'client_suspended',
      'agent_mode_lowered',
      'account_deleted',
    ]);
    for (const reason of reasons)
      expect(AGENT_TREE_END_REASONS).toContain(reason);
  });

  it('ranks every mode, lowest first', () => {
    const ranked = [
      ...functionOf('agent_mode_rank').matchAll(/WHEN '(\w+)' THEN (\d)/g),
    ].map(([, mode, rank]) => [mode, Number(rank)]);
    expect(ranked).toEqual(AGENT_MODES.map((mode, index) => [mode, index + 1]));
  });
});
