/**
 * Migration 0120 gives the account API what a person's deletion of their own
 * account does through as the api role (#692), which holds no `DELETE` on
 * `users`: whether the account is one its person may delete, and the
 * deletion, which reads that again under the account's lock and takes the API
 * keys and clients the account owns as a developer with it. Their behaviour
 * against a real Postgres is held by
 * `repositories/self-deletion.integration.test.ts`.
 */
import { readFileSync } from 'node:fs';
import path from 'node:path';

import { describe, expect, it } from 'vitest';

import { FUNCTION_GRANTS } from '../database-users/grants-map';

const DRIZZLE_DIR = path.resolve(__dirname, '..', '..', '..', 'drizzle');
const MIGRATION_TAG = '0120_users_delete_own_account';
const MIGRATION_IDX = 120;
const ALLOWED_SIGNATURE = '"users_self_deletion_allowed"(uuid, uuid)';
const DELETE_SIGNATURE = '"users_delete_own_account"(uuid, uuid)';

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

/** The tables a function body names without a schema. */
function unqualifiedTables(body: string): string[] {
  return [
    ...body.matchAll(
      /\b(?:FROM|INTO|UPDATE(?!;)|JOIN)\s+(?!public\.)("?[a-z_]+"?)/g
    ),
  ].map((match) => match[1] ?? '');
}

describe('migration 0120 (a person’s own deletion)', () => {
  const statements = statementsOf(MIGRATION_TAG);
  const allowed = statements[0] ?? '';
  const deletion = statements[2] ?? '';

  it('is in the journal, after 0119', () => {
    const entry = journal.entries.find(
      (candidate) => candidate.tag === MIGRATION_TAG
    );
    expect(entry?.idx).toBe(MIGRATION_IDX);
    expect(journal.entries[MIGRATION_IDX - 1]?.tag).toBe(
      '0119_users_own_addresses'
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

  it('only adds functions: no statement changes a table or a row', () => {
    expect(statements).toHaveLength(4);
    expect(allowed).toMatch(/^CREATE FUNCTION "users_self_deletion_allowed"/);
    expect(statements[1]).toBe(
      `REVOKE ALL ON FUNCTION ${ALLOWED_SIGNATURE} FROM PUBLIC;`
    );
    expect(deletion).toMatch(/^CREATE FUNCTION "users_delete_own_account"/);
    expect(statements[3]).toBe(
      `REVOKE ALL ON FUNCTION ${DELETE_SIGNATURE} FROM PUBLIC;`
    );
  });

  it('runs each as a definer with a pinned search path, the api role alone executing it', () => {
    for (const [body, signature] of [
      [allowed, ALLOWED_SIGNATURE],
      [deletion, DELETE_SIGNATURE],
    ] as const) {
      expect(body, signature).toContain('SECURITY DEFINER');
      expect(body, signature).toContain(
        'SET search_path = pg_catalog, pg_temp'
      );
      // Every table it names is schema-qualified: the search path holds none of ours.
      expect(unqualifiedTables(body), signature).toEqual([]);
      expect(FUNCTION_GRANTS[signature], signature).toEqual(['api']);
    }
    expect(allowed).toContain('STABLE');
  });

  it('lets a person delete an enabled person’s account of the realm, never an admin’s or a service account’s', () => {
    for (const guard of [
      'u."realm_id" = p_realm_id',
      'u."id" = p_user_id',
      'u."enabled"',
      'NOT u."is_service_account"',
      'NOT EXISTS (SELECT 1 FROM public."service_accounts" s WHERE s."user_id" = u."id")',
      'g."user_id" = u."id" AND g."revoked_at" IS NULL',
      'JOIN public."service_accounts" s ON s."client_id" = o."id"',
      'o."developer_id" = u."id"',
    ]) {
      expect(allowed, guard).toContain(guard);
    }
  });

  it('reads the rule in a statement of its own after the lock, and before it deletes anything', () => {
    const locked = deletion.indexOf('FOR UPDATE;');
    const asked = deletion.indexOf(
      'IF NOT public."users_self_deletion_allowed"(p_realm_id, p_user_id) THEN'
    );
    expect(locked).toBeGreaterThan(0);
    expect(asked).toBeGreaterThan(locked);
    expect(deletion.indexOf('DELETE FROM')).toBeGreaterThan(asked);
  });

  it('deletes what the account owns as a developer in the realm, then the account', () => {
    const order = [
      'DELETE FROM public."api_keys" k\n   WHERE k."realm_id" = p_realm_id AND k."developer_id" = p_user_id;',
      'DELETE FROM public."oauth_clients" o\n   WHERE o."realm_id" = p_realm_id AND o."developer_id" = p_user_id;',
      'DELETE FROM public."users" u\n     WHERE u."realm_id" = p_realm_id AND u."id" = p_user_id',
    ].map((statement) => deletion.indexOf(statement));
    expect(order.every((at) => at > 0)).toBe(true);
    expect(order).toEqual([...order].sort((a, b) => a - b));
    expect(deletion.match(/DELETE FROM/g)).toHaveLength(3);
  });
});
