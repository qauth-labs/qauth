/**
 * Migration 0149 (#1654) adds the tables of the agent principal, the rules of
 * an agent's handle, and a `realms_delete` that deletes a realm's agents before
 * its users. No release reads or writes the tables yet. How the database holds
 * all of it is proved by `repositories/agents.integration.test.ts` and
 * `repositories/realm-lifecycle-functions.integration.test.ts`.
 */
import { readFileSync } from 'node:fs';
import path from 'node:path';

import { getTableConfig } from 'drizzle-orm/pg-core';
import { describe, expect, it } from 'vitest';

import {
  agentAvatars,
  agentBindings,
  agentHandlesRetired,
  agents,
} from './agents';

const DRIZZLE_DIR = path.resolve(__dirname, '..', '..', '..', 'drizzle');
const MIGRATION_TAG = '0149_agents';
const MIGRATION_IDX = 149;

const journal: { entries: { idx: number; tag: string }[] } = JSON.parse(
  readFileSync(path.join(DRIZZLE_DIR, 'meta/_journal.json'), 'utf8')
);

/** A migration's statements, split where drizzle-kit splits them, without comments. */
const statementsOf = (tag: string): string[] =>
  readFileSync(path.join(DRIZZLE_DIR, `${tag}.sql`), 'utf8')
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

const statements = statementsOf(MIGRATION_TAG);

/** What a realm must be for `realms_delete` to delete it. */
const guardOf = (tag: string): string | undefined =>
  statementsOf(tag)
    .find((statement) => statement.includes('FUNCTION "realms_delete"'))
    ?.match(/WHERE (r\."id" = p_realm_id AND NOT .*?\) \))/)?.[1];

describe('migration 0149 (the agent principal)', () => {
  it('is in the journal at its number', () => {
    expect(journal.entries[MIGRATION_IDX]).toMatchObject({
      idx: MIGRATION_IDX,
      tag: MIGRATION_TAG,
    });
  });

  it('changes no table that was there before it', () => {
    const own = '"(agents|agent_avatars|agent_bindings|agent_handles_retired)"';
    const allowed = [
      /^CREATE TYPE "public"\."agent_profile_visibility" /,
      new RegExp(`^CREATE TABLE ${own} `),
      new RegExp(`^ALTER TABLE ${own} ADD CONSTRAINT `),
      new RegExp(`^CREATE INDEX "\\w+" ON ${own} `),
      /^CREATE FUNCTION "(agents_handle_(fixed|not_retired)|agent_bindings_fix_handle)"\(\) RETURNS trigger /,
      /^REVOKE ALL ON FUNCTION "(agents_handle_(fixed|not_retired)|agent_bindings_fix_handle)"\(\) FROM PUBLIC;$/,
      new RegExp(
        `^CREATE TRIGGER "\\w+" (BEFORE|AFTER) (INSERT|UPDATE OF "handle", "\\w+") ON ${own} `
      ),
      /^CREATE OR REPLACE FUNCTION "realms_delete"\(p_realm_id uuid\) /,
    ];
    for (const statement of statements) {
      expect(
        allowed.some((pattern) => pattern.test(statement)),
        statement
      ).toBe(true);
    }
  });

  it('runs each function as the owner, with a pinned search path', () => {
    const functions = statements.filter((statement) =>
      /^CREATE (OR REPLACE )?FUNCTION /.test(statement)
    );
    expect(functions).toHaveLength(4);
    for (const body of functions) {
      expect(body).toContain(
        'SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$'
      );
    }
  });

  it('deletes the agents of the realm it locked, then the realm, behind the guard of migration 0088', () => {
    const guard = guardOf('0088_realm_lifecycle_functions');
    expect(guard).toContain('NOT r."is_operator"');
    expect(guardOf(MIGRATION_TAG)).toBe(guard);

    const body = statements.at(-1) ?? '';
    const steps = [
      'FOR UPDATE OF r; IF NOT FOUND THEN RETURN; END IF;',
      'DELETE FROM public."agents" a WHERE a."realm_id" = p_realm_id;',
      'DELETE FROM public."realms" r WHERE r."id" = p_realm_id RETURNING r."id";',
    ].map((step) => body.indexOf(step));
    expect(steps).not.toContain(-1);
    expect(steps).toEqual([...steps].sort((a, b) => a - b));
  });

  it('keeps an owner while an agent is there, and lets a retired handle name its realm alone', () => {
    const keysOf = (table: Parameters<typeof getTableConfig>[0]) =>
      getTableConfig(table)
        .foreignKeys.map((key) => [
          key
            .reference()
            .columns.map((column) => column.name)
            .join(),
          key.onDelete,
        ])
        .sort();
    expect(keysOf(agents)).toEqual([
      ['owner_user_id,realm_id', 'restrict'],
      ['realm_id', 'cascade'],
    ]);
    expect(keysOf(agentAvatars)).toEqual([['agent_id,realm_id', 'cascade']]);
    expect(keysOf(agentBindings)).toEqual([['agent_id,realm_id', 'cascade']]);
    expect(keysOf(agentHandlesRetired)).toEqual([['realm_id', 'cascade']]);
    expect(
      getTableConfig(agentHandlesRetired).columns.map((column) => column.name)
    ).toEqual(['realm_id', 'handle', 'retired_at']);
  });
});
