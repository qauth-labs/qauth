/**
 * Migration 0161 (#1716) adds the record of the credential service. How the database
 * holds its rules is proved by `repositories/credential-vends.integration.test.ts`.
 */
import { readFileSync } from 'node:fs';
import path from 'node:path';

import { getTableConfig } from 'drizzle-orm/pg-core';
import { describe, expect, it } from 'vitest';

import { credentialVends } from './credential-vends';

const DRIZZLE_DIR = path.resolve(__dirname, '..', '..', '..', 'drizzle');
const TAG = '0161_credential_vends';

const journal: { entries: { idx: number; tag: string }[] } = JSON.parse(
  readFileSync(path.join(DRIZZLE_DIR, 'meta/_journal.json'), 'utf8')
);
const statements = readFileSync(path.join(DRIZZLE_DIR, `${TAG}.sql`), 'utf8')
  .split('\n')
  .filter((line) => !line.startsWith('--'))
  .join('\n')
  .split('--> statement-breakpoint');

describe('migration 0161 (the record of the credential service)', () => {
  it('is in the journal at its number', () => {
    expect(journal.entries[161]).toMatchObject({ idx: 161, tag: TAG });
  });

  it('changes no table that was there before it', () => {
    for (const statement of statements)
      expect(statement.trim()).toMatch(
        /^(?:CREATE TABLE|ALTER TABLE|CREATE INDEX "\w+" ON) "credential_vends"/
      );
  });

  // The one column that says "credential" holds an id of QAuth's own.
  it('has the columns of the record, and none for a credential', () => {
    const { columns, foreignKeys } = getTableConfig(credentialVends);
    expect(columns.map(({ name }) => name)).toEqual([
      'id',
      'jti',
      'tree_id',
      'realm_id',
      'client_id',
      'jkt',
      'agent_id',
      'adapter',
      'resources',
      'permissions',
      'decision',
      'reason',
      'credential_id',
      'upstream_grant_id',
      'issued_at',
      'expires_at',
      'deleted_at',
    ]);
    expect(
      foreignKeys.map((key) => [
        key.reference().columns.map((column) => column.name),
        key.onDelete,
      ])
    ).toEqual([[['realm_id'], 'cascade']]);
  });
});
