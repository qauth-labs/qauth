/**
 * Migration 0089 adds `authorization_codes.remembered` and
 * `authorization_codes.agent_client` (#916): two boolean columns, NOT NULL
 * with the constant default `false`, so no row is rewritten, every code
 * already stored reads false, and the inserts of a release before this one,
 * which names neither column, still succeed during a rolling upgrade.
 */
import { readFileSync } from 'node:fs';
import path from 'node:path';

import { getTableConfig } from 'drizzle-orm/pg-core';
import { describe, expect, it } from 'vitest';

import { TABLE_GRANTS } from '../database-users/grants-map';
import { authorizationCodes } from './tokens';

const DRIZZLE_DIR = path.resolve(__dirname, '..', '..', '..', 'drizzle');
const MIGRATION_TAG = '0089_authorization_code_remembered';
const MIGRATION_IDX = 89;

interface JournalEntry {
  idx: number;
  tag: string;
}

const journal: { entries: JournalEntry[] } = JSON.parse(
  readFileSync(path.join(DRIZZLE_DIR, 'meta/_journal.json'), 'utf8')
);

/** A migration's statements, split where drizzle-kit splits them, without comments. */
function statementsOf(tag: string): string[] {
  return readFileSync(path.join(DRIZZLE_DIR, `${tag}.sql`), 'utf8')
    .split('--> statement-breakpoint')
    .map((chunk) =>
      chunk
        .split('\n')
        .filter((line) => !line.trim().startsWith('--'))
        .join('\n')
        .trim()
    )
    .filter((statement) => statement !== '')
    .map((statement) => statement.replace(/\s+/g, ' '));
}

describe('migration 0089 (authorization_codes.remembered and agent_client)', () => {
  const statements = statementsOf(MIGRATION_TAG);

  it('is in the journal, after 0088', () => {
    const entry = journal.entries.find(
      (candidate) => candidate.tag === MIGRATION_TAG
    );
    expect(entry?.idx).toBe(MIGRATION_IDX);
    expect(journal.entries[MIGRATION_IDX - 1]?.tag).toBe(
      '0088_realm_lifecycle_functions'
    );
  });

  it('adds two columns with a constant default and writes no row', () => {
    expect(statements).toEqual([
      'ALTER TABLE "authorization_codes" ADD COLUMN "remembered" boolean DEFAULT false NOT NULL;',
      'ALTER TABLE "authorization_codes" ADD COLUMN "agent_client" boolean DEFAULT false NOT NULL;',
    ]);
  });

  it.each(['remembered', 'agent_client'])(
    'declares %s in the schema, NOT NULL with the default false',
    (name) => {
      const column = getTableConfig(authorizationCodes).columns.find(
        (candidate) => candidate.name === name
      );
      expect(column?.notNull).toBe(true);
      expect(column?.hasDefault).toBe(true);
      expect(column?.default).toBe(false);
    }
  );

  it('needs no grant of its own: the roles that write and read codes reach the columns', () => {
    expect(TABLE_GRANTS['authorization_codes']).toEqual({
      web: ['SELECT', 'INSERT', 'UPDATE'],
      api: ['SELECT', 'INSERT', 'UPDATE', 'DELETE'],
      admin: ['SELECT', 'UPDATE'],
    });
  });
});
