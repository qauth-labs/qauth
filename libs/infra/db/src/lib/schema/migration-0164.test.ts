/**
 * Migration 0164 (#1730) adds the two functions through which the admin API reads the
 * live Authority Trees of one agent. Expand only: the previous release names neither.
 * What they answer is proved by `repositories/agent-revocation.integration.test.ts`.
 */
import { readFileSync } from 'node:fs';
import path from 'node:path';

import { describe, expect, it } from 'vitest';

import { FUNCTION_GRANTS } from '../database-users/grants-map';

const DRIZZLE_DIR = path.resolve(__dirname, '..', '..', '..', 'drizzle');
const MIGRATION_TAG = '0164_agent_live_sessions';
const MIGRATION_IDX = 164;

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

const SESSIONS =
  '"agent_live_sessions"(uuid, uuid, bigint, bigint, bigint, uuid, integer)';
const TOTALS = '"agent_live_totals"(uuid, uuid, bigint, bigint)';

const create = (signature: string) =>
  statements.find((statement) =>
    statement.startsWith(`CREATE FUNCTION ${signature.split('(')[0]}(`)
  ) ?? '';

describe('migration 0164 (what an admin sees of the live sessions of an agent)', () => {
  it('is in the journal at its number', () => {
    expect(journal.entries[MIGRATION_IDX]).toMatchObject({
      idx: MIGRATION_IDX,
      tag: MIGRATION_TAG,
    });
  });

  it('adds two functions, and changes nothing that is there', () => {
    expect(statements.map((statement) => statement.split('(')[0])).toEqual([
      'CREATE FUNCTION "agent_live_sessions"',
      'REVOKE ALL ON FUNCTION "agent_live_sessions"',
      'CREATE FUNCTION "agent_live_totals"',
      'REVOKE ALL ON FUNCTION "agent_live_totals"',
    ]);
  });

  it.each([SESSIONS, TOTALS])(
    'runs %s as the owner, reading alone, with a pinned search path, for admin alone',
    (signature) => {
      expect(create(signature)).toContain(
        'LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp'
      );
      expect(statements).toContain(
        `REVOKE ALL ON FUNCTION ${signature} FROM PUBLIC;`
      );
      expect(FUNCTION_GRANTS[signature]).toEqual(['admin']);
    }
  );

  it('names every table and function by its schema', () => {
    for (const signature of [SESSIONS, TOTALS]) {
      const named = [
        ...create(signature).matchAll(/(?:FROM|JOIN) (\w+\.)?"(\w+)"/g),
      ].filter(([, , name]) => name !== 'page');
      expect(named.length, signature).toBeGreaterThan(1);
      for (const [, schema, name] of named)
        expect(schema, `${signature}: ${name}`).toBe('public.');
    }
  });

  it('reads none of what is the owner’s alone: a key, a scope, a purpose, an agent’s own session id', () => {
    for (const signature of [SESSIONS, TOTALS])
      for (const column of [
        'instance_jkt',
        'scope',
        'authorization_details',
        'session_ref',
        'spawn_receipt',
        'approval_receipt',
        'jti',
      ])
        expect(create(signature), column).not.toContain(`"${column}"`);
  });
});
