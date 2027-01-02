/**
 * Migration 0161 (#1665) adds a person's approvals of their own account
 * operations, and the three functions the approval page decides them through.
 * Expand only: the previous release names none of it. What the functions let
 * through is proved by `repositories/account-approvals.integration.test.ts`.
 */
import { readFileSync } from 'node:fs';
import path from 'node:path';

import { describe, expect, it } from 'vitest';

import { FUNCTION_GRANTS, TABLE_GRANTS } from '../database-users/grants-map';
import { ACCOUNT_APPROVAL_STATUSES } from './account-approvals';

const DRIZZLE_DIR = path.resolve(__dirname, '..', '..', '..', 'drizzle');
const MIGRATION_TAG = '0161_account_approvals';
const MIGRATION_IDX = 161;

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

const functions = statements.filter((statement) =>
  statement.startsWith('CREATE FUNCTION')
);
const SIGNATURES = [
  '"account_approval_for_person"(uuid, uuid, uuid)',
  '"account_approval_approve"(uuid, uuid, uuid, text, bigint)',
  '"account_approval_decline"(uuid, uuid, uuid, bigint)',
];

describe('migration 0161 (the approvals of account operations)', () => {
  it('is in the journal at its number', () => {
    expect(journal.entries[MIGRATION_IDX]).toMatchObject({
      idx: MIGRATION_IDX,
      tag: MIGRATION_TAG,
    });
  });

  it('locks the tables it references first, in the order their writers take them, and changes no other', () => {
    expect(statements.slice(0, 2)).toEqual([
      'LOCK TABLE "realms" IN SHARE ROW EXCLUSIVE MODE;',
      'LOCK TABLE "users" IN SHARE ROW EXCLUSIVE MODE;',
    ]);
    for (const statement of statements.slice(2))
      expect(statement).toMatch(
        /^(?:CREATE TABLE "account_approvals"|ALTER TABLE "account_approvals" ADD|CREATE INDEX "\w+" ON "account_approvals"|CREATE FUNCTION "account_approval_|REVOKE ALL ON FUNCTION "account_approval_)/
      );
  });

  it('keeps the hash and the text, and no part of the request', () => {
    const [table = ''] = statements.filter((statement) =>
      statement.startsWith('CREATE TABLE')
    );
    const columns = [
      ...table.matchAll(
        /(?:\(|,) "(\w+)" (?:uuid|varchar|jsonb|"bytea"|bigint)/g
      ),
    ].map(([, name]) => name);
    expect(columns).toEqual([
      'id',
      'realm_id',
      'user_id',
      'operation_id',
      'display',
      'op_hash',
      'nonce',
      'status',
      'credential_id',
      'approved_at',
      'created_at',
      'expires_at',
      'used_at',
    ]);
    expect(table).toContain(
      `"status" in (${ACCOUNT_APPROVAL_STATUSES.map((status) => `'${status}'`).join(', ')})`
    );
  });

  it('gives web the three functions alone, api the table, and no other role anything', () => {
    expect(
      functions.map(
        (statement) => /^CREATE FUNCTION ("\w+")/.exec(statement)?.[1]
      )
    ).toEqual(SIGNATURES.map((signature) => signature.split('(')[0]));
    for (const signature of SIGNATURES) {
      expect(statements, signature).toContain(
        `REVOKE ALL ON FUNCTION ${signature} FROM PUBLIC;`
      );
      expect(FUNCTION_GRANTS[signature], signature).toEqual(['web']);
    }
    expect(TABLE_GRANTS['account_approvals']).toEqual({
      api: ['SELECT', 'INSERT', 'UPDATE', 'DELETE'],
    });
  });

  it('runs each function as the owner with a pinned search path, for the person it is handed', () => {
    for (const statement of functions) {
      expect(statement).toContain(
        'SECURITY DEFINER SET search_path = pg_catalog, pg_temp'
      );
      for (const [, schema, name] of statement.matchAll(
        /(?:FROM|UPDATE) (public\.)?"(\w+)"/g
      ))
        expect(schema, name).toBe('public.');
      // Every read and write of an approval names its person.
      const reads = statement.match(/public\."account_approvals"/g) ?? [];
      const persons = statement.match(/[al]\."user_id" = p_user_id/g) ?? [];
      expect(persons).toHaveLength(reads.length);
      // It never answers the nonce.
      expect(statement).not.toMatch(/"nonce" bytea|a\."nonce"/);
    }
  });
});
