/**
 * Migration 0088 adds the three functions the admin API's realm lifecycle
 * operations run through (#694) as the admin role, which deletes no realm and
 * writes no account, enrolment or admin grant through a table grant: a
 * realm's deletion, never the operator realm's; after the operator-realm
 * split, the revocation of the grants that no longer grant anything; and the
 * new operator realm's first admin. It only creates them: nothing runs now,
 * nothing is rewritten, and a release before this one never names them.
 * Their behaviour against a real Postgres is held by
 * `repositories/realm-lifecycle-functions.integration.test.ts` and the auth
 * server's `admin-realm-lifecycle.integration.test.ts`.
 */
import { readFileSync } from 'node:fs';
import path from 'node:path';

import { describe, expect, it } from 'vitest';

import { FUNCTION_GRANTS } from '../database-users/grants-map';

const DRIZZLE_DIR = path.resolve(__dirname, '..', '..', '..', 'drizzle');
const MIGRATION_TAG = '0088_realm_lifecycle_functions';
const MIGRATION_IDX = 88;

const SIGNATURES = {
  realms_delete: '"realms_delete"(uuid)',
  realm_hosts_remove_endpoint: '"realm_hosts_remove_endpoint"(uuid, text)',
  admin_grants_revoke_void: '"admin_grants_revoke_void"(uuid)',
  admin_enrolments_issue_first_operator_admin:
    '"admin_enrolments_issue_first_operator_admin"(uuid, uuid, bytea, bigint, bigint, uuid)',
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

describe('migration 0088 (the realm lifecycle functions)', () => {
  const statements = statementsOf(MIGRATION_TAG);
  const functionNamed = (name: string) =>
    statements.find((statement) => statement.startsWith(`CREATE FUNCTION "${name}"`)) ?? '';

  it('is in the journal, after 0087', () => {
    const entry = journal.entries.find((candidate) => candidate.tag === MIGRATION_TAG);
    expect(entry?.idx).toBe(MIGRATION_IDX);
    expect(journal.entries[MIGRATION_IDX - 1]?.tag).toBe(
      '0087_oauth_clients_id_token_signed_response_alg'
    );
  });

  it('chains its snapshot from the one before, and comes after it in time', () => {
    const snapshotOf = (idx: number): { id: string; prevId: string } =>
      JSON.parse(
        readFileSync(
          path.join(DRIZZLE_DIR, `meta/${String(idx).padStart(4, '0')}_snapshot.json`),
          'utf8'
        )
      );
    expect(snapshotOf(MIGRATION_IDX).prevId).toBe(snapshotOf(MIGRATION_IDX - 1).id);
    // The migrator runs a migration only when it is newer than the last one applied.
    const when = (idx: number) => journal.entries[idx]?.when ?? 0;
    expect(when(MIGRATION_IDX)).toBeGreaterThan(when(MIGRATION_IDX - 1));
  });

  it('only creates four functions and takes EXECUTE on them from PUBLIC', () => {
    expect(statements).toHaveLength(8);
    const revokes = statements.filter((statement) => !statement.startsWith('CREATE FUNCTION'));
    expect(revokes).toEqual(
      Object.values(SIGNATURES).map(
        (signature) => `REVOKE ALL ON FUNCTION ${signature} FROM PUBLIC;`
      )
    );
    // Nothing runs now that rewrites or removes a row: every DELETE, UPDATE
    // and INSERT is the body of a function a caller runs later.
    expect(revokes.join('\n')).not.toMatch(
      /\b(DROP|DELETE FROM|INSERT INTO|RENAME|TRUNCATE|ALTER)\b|^UPDATE\b/m
    );
  });

  it('runs each as a definer with a pinned search path, the admin role alone executing it', () => {
    for (const [name, signature] of Object.entries(SIGNATURES)) {
      const body = functionNamed(name);
      expect(body, name).toContain('SECURITY DEFINER');
      expect(body, name).toContain('VOLATILE');
      expect(body, name).toContain('SET search_path = pg_catalog, pg_temp');
      // Every table it names is schema-qualified: the search path holds none of ours.
      expect(body.match(/\b(?:FROM|INTO|UPDATE|JOIN)\s+(?!public\.)"?[a-z_]/g) ?? [], name).toEqual(
        []
      );
      expect(FUNCTION_GRANTS[signature], name).toEqual(['admin']);
    }
  });

  it('deletes a realm, never the operator realm', () => {
    const remove = functionNamed('realms_delete');
    expect(remove).toContain('DELETE FROM public."realms" r');
    expect(remove).toContain('r."id" = p_realm_id');
    expect(remove).toContain('NOT r."is_operator"');
    expect(remove).toContain('RETURNING r."id"');
  });

  it("removes only a realm's endpoint host, never its issuer host", () => {
    const remove = functionNamed('realm_hosts_remove_endpoint');
    expect(remove).toContain('DELETE FROM public."realm_hosts" h');
    expect(remove).toContain('h."realm_id" = p_realm_id');
    expect(remove).toContain('h."host" = p_host');
    expect(remove).toContain(`h."kind" = 'endpoint'`);
    expect(remove).toContain('RETURNING h."host"::text');
  });

  it('revokes only the grants on other realms of a realm that is not the operator realm', () => {
    const revoke = functionNamed('admin_grants_revoke_void');
    expect(revoke).toContain('UPDATE public."admin_grants" g');
    expect(revoke).toContain('g."revoked_at" IS NULL');
    expect(revoke).toContain('(g."target_realm_id" IS NULL OR g."target_realm_id" <> p_realm_id)');
    expect(revoke).toContain('SELECT u."id" FROM public."users" u WHERE u."realm_id" = p_realm_id');
    expect(revoke).toMatch(
      /NOT EXISTS \(\s*SELECT 1 FROM public\."realms" r WHERE r\."id" = p_realm_id AND r\."is_operator"/
    );
    // As a revocation sets them: never before the grant's last change.
    expect(revoke).toContain(
      '"revoked_at" = greatest((EXTRACT(EPOCH FROM NOW())::bigint * 1000), g."last_security_change_at")'
    );
    expect(revoke).toContain('RETURNING g."id"');
  });

  it('enrols a security-admin on every realm, only in the operator realm while it holds no account', () => {
    const enrol = functionNamed('admin_enrolments_issue_first_operator_admin');
    expect(enrol).toMatch(
      /IF NOT EXISTS \(\s*SELECT 1 FROM public\."realms" r WHERE r\."id" = p_realm_id AND r\."is_operator"\s*\) OR EXISTS \(\s*SELECT 1 FROM public\."users" u WHERE u\."realm_id" = p_realm_id\s*\) THEN\s*RAISE EXCEPTION/
    );
    expect(enrol).toContain("USING ERRCODE = 'check_violation'");
    expect(enrol).toContain(
      'INSERT INTO public."users" ("id", "realm_id", "created_at", "updated_at")'
    );
    expect(enrol).toContain(
      'INSERT INTO public."admin_enrolments" ("realm_id", "user_id", "token_hash", "created_at", "expires_at")'
    );
    // The role and the target are fixed: no caller names another.
    expect(enrol).toContain("VALUES (p_account_id, 'security-admin', NULL, p_created_by)");
  });
});
