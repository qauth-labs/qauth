/**
 * Migration 0163 (#1715) deletes the agents of an account with it: a function that
 * deletes them and retires their handles, and the two functions that delete an account,
 * which call it. What they delete, refuse and keep against a real Postgres is held by
 * `repositories/agent-owner-deletion.integration.test.ts`.
 */
import { readFileSync } from 'node:fs';
import path from 'node:path';

import { describe, expect, it } from 'vitest';

import { FUNCTION_GRANTS } from '../database-users/grants-map';

const DRIZZLE_DIR = path.resolve(__dirname, '..', '..', '..', 'drizzle');
const MIGRATION_TAG = '0163_agents_go_with_account';
const MIGRATION_IDX = 163;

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

const REMOVAL = '"agents_delete_of_owner"(uuid, uuid)';
/** The functions that delete an account, each with the roles that execute it. */
const DELETIONS = {
  '"users_delete_own_account"(uuid, uuid)': ['api'],
  '"users_delete_account"(uuid, uuid)': ['admin'],
};

const bodyOf = (signature: string) =>
  statements.find((statement) =>
    statement.includes(`FUNCTION ${signature.split('(')[0] ?? ''}(p_realm_id`)
  ) ?? '';

/** Where each of `steps` stands in `body`, all of them there. */
const placesOf = (body: string, steps: readonly string[]) => {
  for (const step of steps) expect(body, step).toContain(step);
  return steps.map((step) => body.indexOf(step));
};

describe('migration 0163 (the agents of an account go with it)', () => {
  it('is in the journal at its number', () => {
    expect(journal.entries[MIGRATION_IDX]).toMatchObject({
      idx: MIGRATION_IDX,
      tag: MIGRATION_TAG,
    });
  });

  it('adds one function and replaces two, and reads and changes no row', () => {
    expect(statements.map((statement) => statement.split('(')[0])).toEqual([
      'CREATE FUNCTION "agents_delete_of_owner"',
      'REVOKE ALL ON FUNCTION "agents_delete_of_owner"',
      'CREATE OR REPLACE FUNCTION "users_delete_own_account"',
      'CREATE OR REPLACE FUNCTION "users_delete_account"',
    ]);
  });

  it('lets no role execute what deletes the agents, which runs as its caller', () => {
    expect(bodyOf(REMOVAL)).toContain(
      'SET search_path = pg_catalog, pg_temp AS'
    );
    expect(bodyOf(REMOVAL)).not.toContain('SECURITY DEFINER');
    expect(statements).toContain(
      `REVOKE ALL ON FUNCTION ${REMOVAL} FROM PUBLIC;`
    );
    expect(FUNCTION_GRANTS).not.toHaveProperty([REMOVAL]);
  });

  it('retires each handle in the statement that deletes the agent, and says nothing more of it', () => {
    expect(bodyOf(REMOVAL)).toContain(
      'RETURNING a."realm_id", a."handle" ) INSERT INTO public."agent_handles_retired" ("realm_id", "handle") SELECT g."realm_id", g."handle" FROM "gone" g ON CONFLICT ("realm_id", "handle") DO NOTHING'
    );
  });

  it.each(Object.entries(DELETIONS))(
    'keeps %s a definer with a pinned search path, for its role alone',
    (signature, roles) => {
      expect(bodyOf(signature)).toContain(
        'SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS'
      );
      expect(FUNCTION_GRANTS[signature]).toEqual(roles);
    }
  );

  it('names every table and function by its schema', () => {
    for (const signature of [REMOVAL, ...Object.keys(DELETIONS)]) {
      const named = [
        ...bodyOf(signature).matchAll(
          /(?:FROM|INTO|PERFORM|IF NOT) (\w+\.)?"(\w+)"/g
        ),
      ].filter(([, , name]) => name !== 'gone');
      expect(named.length, signature).toBeGreaterThan(0);
      for (const [, schema, name] of named)
        expect(schema, `${signature}: ${name}`).toBe('public.');
    }
  });

  it('reads the rule of a person’s own deletion after both locks, each in a statement of its own, before it deletes anything', () => {
    const order = placesOf(bodyOf('"users_delete_own_account"('), [
      'FROM public."users" u WHERE u."realm_id" = p_realm_id AND u."id" = p_user_id FOR UPDATE;',
      'FROM public."agents" a WHERE a."realm_id" = p_realm_id AND a."owner_user_id" = p_user_id ORDER BY a."id" FOR UPDATE;',
      'IF NOT public."users_self_deletion_allowed"(p_realm_id, p_user_id) THEN RETURN;',
      'IF EXISTS ( SELECT 1 FROM public."agents" a WHERE a."realm_id" = p_realm_id AND a."owner_user_id" = p_user_id AND a."active" ) THEN RETURN;',
      'DELETE FROM public."api_keys"',
      'DELETE FROM public."oauth_clients"',
      'PERFORM public."agents_delete_of_owner"(p_realm_id, p_user_id);',
      'DELETE FROM public."users"',
    ]);
    expect(order).toEqual([...order].sort((a, b) => a - b));
  });

  it('keeps the guard of an admin’s deletion, and deletes no agent of an account it keeps', () => {
    const order = placesOf(bodyOf('"users_delete_account"('), [
      'AND NOT u."is_service_account" FOR UPDATE; IF NOT FOUND THEN RETURN;',
      'FROM public."service_accounts" s WHERE s."user_id" = p_user_id',
      'g."user_id" = p_user_id AND g."revoked_at" IS NULL ) THEN RETURN;',
      'PERFORM public."agents_delete_of_owner"(p_realm_id, p_user_id);',
      'DELETE FROM public."users"',
    ]);
    expect(order).toEqual([...order].sort((a, b) => a - b));
    expect(bodyOf('"users_delete_account"(')).not.toContain('"active"');
  });
});
