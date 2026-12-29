/**
 * Migration 0096 adds the functions the admin API administers admins through
 * as the admin role (#1320), which writes no account, enrolment, credential,
 * admin grant, custom admin role or service account through a table grant: an
 * admin account with its enrolment, a new enrolment for one, the removal of
 * one of its credentials, a grant written and one revoked, a custom role
 * created, changed and deleted, and a service account bound, switched and
 * deleted. It only creates them: nothing runs now, nothing is rewritten, and a
 * release before this one never names them. Their behaviour against a real
 * Postgres is held by the repositories' integration suites and the auth
 * server's `admin-administration.integration.test.ts`.
 */
import { readFileSync } from 'node:fs';
import path from 'node:path';

import { describe, expect, it } from 'vitest';

import { FUNCTION_GRANTS, TABLE_GRANTS } from '../database-users/grants-map';

const DRIZZLE_DIR = path.resolve(__dirname, '..', '..', '..', 'drizzle');
const MIGRATION_TAG = '0096_admin_administration_functions';
const MIGRATION_IDX = 96;

const SIGNATURES = {
  admin_enrolments_issue:
    '"admin_enrolments_issue"(uuid, uuid, bytea, bigint, bigint)',
  admin_enrolments_reissue:
    '"admin_enrolments_reissue"(uuid, uuid, bytea, bigint, bigint)',
  admin_grants_insert:
    '"admin_grants_insert"(uuid, uuid, text, uuid, uuid, uuid)',
  admin_grants_revoke: '"admin_grants_revoke"(uuid, uuid)',
  admin_credentials_remove: '"admin_credentials_remove"(uuid, uuid, uuid)',
  service_accounts_bind: '"service_accounts_bind"(uuid, text, uuid, uuid)',
  service_accounts_set_enabled:
    '"service_accounts_set_enabled"(uuid, uuid, boolean)',
  service_accounts_delete: '"service_accounts_delete"(uuid, uuid)',
  admin_roles_create: '"admin_roles_create"(uuid, text, jsonb)',
  admin_roles_update:
    '"admin_roles_update"(uuid, uuid, jsonb, boolean, jsonb, boolean)',
  admin_roles_delete: '"admin_roles_delete"(uuid, uuid)',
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

describe('migration 0096 (the administration of admins)', () => {
  const statements = statementsOf(MIGRATION_TAG);
  const functionNamed = (name: string) =>
    statements.find((statement) =>
      statement.startsWith(`CREATE FUNCTION "${name}"`)
    ) ?? '';

  it('is in the journal, after 0095', () => {
    const entry = journal.entries.find(
      (candidate) => candidate.tag === MIGRATION_TAG
    );
    expect(entry?.idx).toBe(MIGRATION_IDX);
    expect(journal.entries[MIGRATION_IDX - 1]?.tag).toBe('0095_consent_basis');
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

  it('only creates its functions and takes EXECUTE on them from PUBLIC', () => {
    const names = Object.keys(SIGNATURES);
    expect(statements).toHaveLength(names.length * 2);
    expect(
      statements.filter((statement) => statement.startsWith('REVOKE'))
    ).toEqual(
      Object.values(SIGNATURES).map(
        (signature) => `REVOKE ALL ON FUNCTION ${signature} FROM PUBLIC;`
      )
    );
    expect(
      statements.filter(
        (statement) =>
          !statement.startsWith('REVOKE') &&
          !statement.startsWith('CREATE FUNCTION')
      )
    ).toEqual([]);
  });

  it('runs each function as a definer with a pinned search path, the admin role alone executing it', () => {
    for (const [name, signature] of Object.entries(SIGNATURES)) {
      const body = functionNamed(name);
      expect(body, name).toContain('SECURITY DEFINER');
      expect(body, name).toContain('VOLATILE');
      expect(body, name).toContain('SET search_path = pg_catalog, pg_temp');
      // Every table it names is schema-qualified: the search path holds none of ours.
      // A plpgsql `INTO v_…` names a variable, not a table.
      const unqualified = [
        ...body.matchAll(
          /\b(?:FROM|INTO|UPDATE|JOIN)\s+(?!public\.)(?!v_)("?[a-z_]+"?)\b(?!\s*\()/g
        ),
      ].map((match) => match[1]);
      expect(unqualified, name).toEqual([]);
      expect(FUNCTION_GRANTS[signature], name).toEqual(['admin']);
    }
  });

  it('leaves the admin role no table grant to write who administers, an account or a credential', () => {
    for (const table of [
      'admin_grants',
      'admin_roles',
      'admin_enrolments',
      'service_accounts',
      'users',
    ]) {
      for (const privilege of ['INSERT', 'UPDATE', 'DELETE'] as const) {
        expect(TABLE_GRANTS[table]?.['admin'] ?? [], table).not.toContain(
          privilege
        );
      }
    }
    expect(TABLE_GRANTS['user_credentials']).not.toHaveProperty('admin');
  });

  it('issues an enrolment that lasts at most a day, and a new one only to a person who administers', () => {
    for (const name of ['admin_enrolments_issue', 'admin_enrolments_reissue']) {
      const body = functionNamed(name);
      expect(body, name).toContain('p_expires_at <= p_created_at');
      expect(body, name).toContain('p_expires_at > p_created_at + 86400000');
    }
    const reissue = functionNamed('admin_enrolments_reissue');
    expect(reissue).toContain('NOT u."is_service_account"');
    expect(reissue).toContain(
      'SELECT 1 FROM public."service_accounts" s WHERE s."user_id" = u."id"'
    );
    expect(reissue).toContain(
      'g."user_id" = u."id" AND g."revoked_at" IS NULL'
    );
  });

  it("removes a credential only of a person's account of the realm that administers", () => {
    const remove = functionNamed('admin_credentials_remove');
    expect(remove).toContain('c."realm_id" = p_realm_id');
    expect(remove).toContain('c."user_id" = p_user_id');
    expect(remove).toContain('NOT u."is_service_account"');
    expect(remove).toContain('g."user_id" = u."id" AND g."revoked_at" IS NULL');
    // A passkey or an authenticator app only: a password holds the address.
    expect(remove).toContain(`c."provider_type" IN ('webauthn', 'totp')`);
    // Nothing secret leaves it: of a passkey, its transports and backup flag.
    expect(remove).not.toMatch(/'public_key'|'secret'/);
  });

  it('writes a grant only for an account of the realm the call names', () => {
    const insert = functionNamed('admin_grants_insert');
    expect(insert).toContain(
      'WHERE u."id" = p_user_id AND u."realm_id" = p_realm_id'
    );
  });

  it('revokes only a grant of an account of the realm, at the times a revocation sets', () => {
    const revoke = functionNamed('admin_grants_revoke');
    expect(revoke).toContain('g."revoked_at" IS NULL');
    expect(revoke).toContain(
      'g."user_id" IN (SELECT u."id" FROM public."users" u WHERE u."realm_id" = p_realm_id)'
    );
    expect(revoke).toContain('greatest(');
  });

  it("moves a role's live grants when what it gives changes, and deletes only a role no grant names", () => {
    const update = functionNamed('admin_roles_update');
    expect(update).toContain('FOR UPDATE');
    // Nothing changes when the role moved since the caller read it.
    expect(update).toContain(
      'p_expected_permission_ids IS DISTINCT FROM v_current."permission_ids"'
    );
    expect(update).toContain(
      'p_expected_disabled IS DISTINCT FROM (v_current."disabled_at" IS NOT NULL)'
    );
    expect(update).toMatch(
      /UPDATE public\."admin_grants" g\s+SET "last_security_change_at" = greatest\(v_now, g\."last_security_change_at"\)\s+WHERE g\."role_id" = p_role_id AND g\."revoked_at" IS NULL/
    );
    const remove = functionNamed('admin_roles_delete');
    expect(remove).toContain(
      'NOT EXISTS (SELECT 1 FROM public."admin_grants" g WHERE g."role_id" = ar."id")'
    );
  });

  it('binds a service account only to an operator-made private_key_jwt client of the operator realm', () => {
    const bind = functionNamed('service_accounts_bind');
    expect(bind).toContain('r."is_operator"');
    expect(bind).toContain('c."provisioned_by_operator"');
    expect(bind).toContain(
      `c."token_endpoint_auth_method" = 'private_key_jwt'`
    );
    expect(bind).toContain(`c."grant_types" = '["client_credentials"]'::jsonb`);
    expect(bind).toContain('VALUES (p_realm_id, true)');
    const remove = functionNamed('service_accounts_delete');
    expect(remove).toContain('u."is_service_account"');
  });
});
