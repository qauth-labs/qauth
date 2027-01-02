/**
 * Migration 0098 gives the admin API what its account operations write
 * through as the admin role (#1322), which holds no INSERT or UPDATE on
 * `users`: the invitations table and its use-once trigger, an account
 * created by invitation, its names changed, and the account disabled or
 * enabled, plus the index the user list pages by. Their behaviour against a
 * real Postgres is held by `user-admin.integration.test.ts`, the roles'
 * `database-users.integration.test.ts` and the auth server's
 * `admin-users.integration.test.ts`.
 */
import { readFileSync } from 'node:fs';
import path from 'node:path';

import { describe, expect, it } from 'vitest';

import { FUNCTION_GRANTS, TABLE_GRANTS } from '../database-users/grants-map';

const DRIZZLE_DIR = path.resolve(__dirname, '..', '..', '..', 'drizzle');
const MIGRATION_TAG = '0098_user_invitations';
const MIGRATION_IDX = 98;

const SIGNATURES = {
  users_invite:
    '"users_invite"(uuid, varchar, varchar, varchar, bytea, bigint, bigint)',
  users_update_profile:
    '"users_update_profile"(uuid, uuid, varchar, varchar, bigint)',
  users_lock_for_change: '"users_lock_for_change"(uuid, uuid)',
  users_set_enabled: '"users_set_enabled"(uuid, uuid, boolean)',
} as const;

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

describe('migration 0098 (the admin API’s account operations)', () => {
  const statements = statementsOf(MIGRATION_TAG);
  const functionNamed = (name: string) =>
    statements.find((statement) =>
      statement.startsWith(`CREATE FUNCTION "${name}"`)
    ) ?? '';

  it('is in the journal, after 0097', () => {
    const entry = journal.entries.find(
      (candidate) => candidate.tag === MIGRATION_TAG
    );
    expect(entry?.idx).toBe(MIGRATION_IDX);
    expect(journal.entries[MIGRATION_IDX - 1]?.tag).toBe(
      '0097_sessions_account_disabled_indexes'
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

  it('creates and adds only: no statement drops, rewrites or deletes', () => {
    for (const statement of statements) {
      expect(statement, statement.slice(0, 80)).toMatch(
        /^(CREATE TABLE|ALTER TABLE "user_invitations" ADD CONSTRAINT|CREATE INDEX|CREATE FUNCTION|CREATE TRIGGER|REVOKE ALL ON FUNCTION)/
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

  it('runs each function as a definer with a pinned search path, the admin role alone executing it, but for the lock an account’s deletion takes too (#1725)', () => {
    for (const [name, signature] of Object.entries(SIGNATURES)) {
      const body = functionNamed(name);
      expect(body, name).toContain('SECURITY DEFINER');
      expect(body, name).toContain('VOLATILE');
      expect(body, name).toContain('SET search_path = pg_catalog, pg_temp');
      // Every table it names is schema-qualified: the search path holds none of ours.
      // A plpgsql `INTO v_…` names a variable, not a table, and `IS DISTINCT
      // FROM p_…` a parameter.
      const unqualified = [
        ...body.matchAll(
          /\b(?<!DISTINCT )(?:FROM|INTO|UPDATE|JOIN)\s+(?!public\.)(?!v_)("?[a-z_]+"?)\b(?!\s*\()/g
        ),
      ].map((match) => match[1]);
      expect(unqualified, name).toEqual([]);
      expect(FUNCTION_GRANTS[signature], name).toEqual(
        name === 'users_lock_for_change' ? ['web', 'api', 'admin'] : ['admin']
      );
    }
  });

  it('leaves the admin role no table grant to write an account, a credential or an invitation', () => {
    for (const table of ['users', 'user_invitations', 'user_attributes']) {
      for (const privilege of ['INSERT', 'UPDATE', 'DELETE'] as const) {
        expect(TABLE_GRANTS[table]?.['admin'] ?? [], table).not.toContain(
          privilege
        );
      }
    }
    expect(TABLE_GRANTS['user_credentials']).not.toHaveProperty('admin');
  });

  it('invites with no credential, and a set-up token that lasts at most 7 days', () => {
    const invite = functionNamed('users_invite');
    expect(invite).not.toContain('user_credentials');
    expect(invite).toContain('p_expires_at <= p_created_at');
    expect(invite).toContain('p_expires_at > p_created_at + 604800000');
    // Against the database's clock too, so a creation time in the future
    // cannot stretch the token's life (review of #1322).
    expect(invite).toContain(
      'v_now bigint := (EXTRACT(EPOCH FROM clock_timestamp()) * 1000)::bigint'
    );
    expect(invite).toContain('p_created_at > v_now + 60000');
    expect(invite).toContain('p_expires_at > v_now + 604800000 + 60000');
    // Nothing of the account's other marks: a service account's or an operator's.
    expect(invite).not.toMatch(/is_service_account|operator_verified/);
  });

  it("changes the names or the switch only of a person's account of the realm, never an admin's switch", () => {
    for (const name of ['users_update_profile', 'users_set_enabled']) {
      const body = functionNamed(name);
      expect(body, name).toContain('u."realm_id" = p_realm_id');
      expect(body, name).toContain('NOT u."is_service_account"');
      expect(body, name).toContain(
        'NOT EXISTS (SELECT 1 FROM public."service_accounts" s WHERE s."user_id" = u."id")'
      );
    }
    const setEnabled = functionNamed('users_set_enabled');
    expect(setEnabled).toMatch(
      /g\."user_id" = u\."id" AND g\."revoked_at" IS NULL/
    );
    expect(setEnabled).toContain('u."enabled" IS DISTINCT FROM p_enabled');
    // The switch alone: not_valid_before is the triggers' of migration 0044.
    expect(setEnabled).not.toContain('not_valid_before');
  });

  it('locks an account of the realm alone, and never against a key-share lock', () => {
    const lock = functionNamed('users_lock_for_change');
    expect(lock).toContain('u."realm_id" = p_realm_id');
    expect(lock).toContain('FOR NO KEY UPDATE');
    expect(lock).not.toMatch(/FOR UPDATE/);
  });

  it('lets an invitation change only by its redemption, once, before it expires', () => {
    const trigger = statements.find((statement) =>
      statement.startsWith('CREATE FUNCTION "user_invitations_use_once"')
    );
    expect(trigger).toContain('OLD."used_at" IS NOT NULL');
    expect(trigger).toContain('clock_timestamp()');
    for (const column of [
      'realm_id',
      'user_id',
      'address',
      'token_hash',
      'expires_at',
    ]) {
      expect(trigger, column).toContain(
        `NEW."${column}" IS DISTINCT FROM OLD."${column}"`
      );
    }
    expect(statements).toContainEqual(
      expect.stringMatching(
        /^CREATE TRIGGER "user_invitations_use_once"\s+BEFORE UPDATE ON "user_invitations"/
      )
    );
  });
});
