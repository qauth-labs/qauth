/**
 * Migration 0104 lets the web role end an unclaimed account at the first
 * mailbox proof (#641; ADR-017 Decision 8): a lock on the account and its
 * password credential while the account is unclaimed, and its deletion with
 * the API keys and clients it owns as a developer, through two functions,
 * since the web role holds no DELETE on `users`. It also drops the foreign
 * key that set `audit_logs.user_id` null when a user was deleted. Their
 * behaviour against a real Postgres is held by `unclaimed-end.integration.test.ts`
 * and the auth server's `unclaimed-account.integration.test.ts`.
 */
import { readFileSync } from 'node:fs';
import path from 'node:path';

import { getTableConfig } from 'drizzle-orm/pg-core';
import { describe, expect, it } from 'vitest';

import { FUNCTION_GRANTS } from '../database-users/grants-map';
import { auditLogs } from './audit';

const DRIZZLE_DIR = path.resolve(__dirname, '..', '..', '..', 'drizzle');
const MIGRATION_TAG = '0104_users_end_unclaimed';
const MIGRATION_IDX = 104;

const SIGNATURES = {
  users_lock_unclaimed: '"users_lock_unclaimed"(uuid, uuid, varchar)',
  users_end_unclaimed: '"users_end_unclaimed"(uuid, uuid, varchar)',
} as const;

/** What makes an account unclaimed and endable: both functions read all of it. */
const UNCLAIMED = [
  'u."realm_id" = p_realm_id',
  'u."id" = p_user_id',
  'AND u."enabled"',
  'u."operator_verified_at" IS NULL',
  'NOT u."is_service_account"',
  'c."realm_id" = p_realm_id',
  `c."provider_type" = 'password'`,
  'c."external_sub" = p_identifier',
  'AND c."is_primary"',
  `c."credential_data" -> 'email_verified' IS DISTINCT FROM 'true'::jsonb`,
  'NOT EXISTS (SELECT 1 FROM public."service_accounts" s WHERE s."user_id" = u."id")',
  'g."user_id" = u."id" AND g."revoked_at" IS NULL',
  'JOIN public."service_accounts" s ON s."client_id" = o."id"',
] as const;

interface JournalEntry {
  idx: number;
  tag: string;
  when: number;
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
    .filter((statement) => statement !== '');
}

describe('migration 0104 (the end of an unclaimed account)', () => {
  const statements = statementsOf(MIGRATION_TAG);
  const functionNamed = (name: string) =>
    statements.find((statement) =>
      statement.startsWith(`CREATE FUNCTION "${name}"`)
    ) ?? '';

  it('is in the journal, after 0103', () => {
    const entry = journal.entries.find(
      (candidate) => candidate.tag === MIGRATION_TAG
    );
    expect(entry?.idx).toBe(MIGRATION_IDX);
    expect(journal.entries[MIGRATION_IDX - 1]?.tag).toBe(
      '0103_upstream_sign_in'
    );
  });

  it('chains its snapshot from the one before, and comes after it in time', () => {
    const snapshotOf = (idx: number): { id: string; prevId: string } =>
      JSON.parse(
        readFileSync(
          path.join(
            DRIZZLE_DIR,
            `meta/${String(idx).padStart(4, '0')}_snapshot.json`
          ),
          'utf8'
        )
      );
    expect(snapshotOf(MIGRATION_IDX).prevId).toBe(
      snapshotOf(MIGRATION_IDX - 1).id
    );
    const when = (idx: number) => journal.entries[idx]?.when ?? 0;
    expect(when(MIGRATION_IDX)).toBeGreaterThan(when(MIGRATION_IDX - 1));
  });

  it('drops the audit log’s user key and adds the two functions, changing no row now', () => {
    expect(statements[0]).toBe(
      'ALTER TABLE "audit_logs" DROP CONSTRAINT "audit_logs_user_id_users_id_fk";'
    );
    for (const statement of statements.slice(1)) {
      expect(statement, statement.slice(0, 80)).toMatch(
        /^(CREATE FUNCTION|REVOKE ALL ON FUNCTION)/
      );
    }
    expect(
      statements.filter((statement) => statement.startsWith('REVOKE'))
    ).toEqual(
      Object.values(SIGNATURES).map(
        (signature) => `REVOKE ALL ON FUNCTION ${signature} FROM PUBLIC;`
      )
    );
  });

  it('keeps no foreign key on audit_logs.user_id in the schema', () => {
    const { foreignKeys } = getTableConfig(auditLogs);
    const columns = foreignKeys.flatMap((key) =>
      key.reference().columns.map((column) => column.name)
    );
    expect(columns).not.toContain('user_id');
  });

  it("runs each function as a definer with a pinned search path, the sign-in engines' roles alone executing it (web, and api for the authorization challenge endpoint, #665)", () => {
    for (const [name, signature] of Object.entries(SIGNATURES)) {
      const body = functionNamed(name);
      expect(body, name).toContain('SECURITY DEFINER');
      expect(body, name).toContain('SET search_path = pg_catalog, pg_temp');
      const unqualified = [
        ...body.matchAll(
          // `INTO v_…` stores a row in a PL/pgSQL variable: no table.
          /\b(?<!DISTINCT )(?:FROM|INTO|UPDATE|JOIN)\s+(?!public\.)(?!v_)("?[a-z_]+"?)\b(?!\s*\()/g
        ),
      ].map((match) => match[1]);
      expect(unqualified, name).toEqual([]);
      expect(FUNCTION_GRANTS[signature], name).toEqual(['web', 'api']);
    }
  });

  it('locks the account and its password credential while the account is unclaimed', () => {
    const lock = functionNamed('users_lock_unclaimed');
    for (const condition of UNCLAIMED)
      expect(lock, condition).toContain(condition);
    expect(lock).toContain('FOR UPDATE OF u, c');
  });

  it('reads the same conditions again, under their lock, before it deletes anything, and deletes in the realm alone', () => {
    const end = functionNamed('users_end_unclaimed');
    const check = end.indexOf(
      'PERFORM 1 FROM public."users_lock_unclaimed"(p_realm_id, p_user_id, p_identifier);'
    );
    expect(check).toBeGreaterThan(-1);
    expect(end.indexOf('IF NOT FOUND THEN')).toBeGreaterThan(check);
    const deletes = [...end.matchAll(/DELETE FROM public\."([a-z_]+)"/g)];
    expect(deletes.map((match) => match[1])).toEqual([
      'api_keys',
      'oauth_clients',
      'users',
    ]);
    for (const match of deletes) expect(match.index).toBeGreaterThan(check);
    expect(end).toContain(
      'k."realm_id" = p_realm_id AND k."developer_id" = p_user_id'
    );
    expect(end).toContain(
      'o."realm_id" = p_realm_id AND o."developer_id" = p_user_id'
    );
    expect(end).toContain('u."realm_id" = p_realm_id AND u."id" = p_user_id');
    // The successor's id is the database's, as every account's is.
    expect(end).toContain('RETURNS TABLE ("id" uuid, "successor" uuid)');
    expect(end).toContain('"successor" := uuidv7();');
  });
});
