/**
 * Migration 0088 adds the three functions the admin API's realm lifecycle
 * operations run through (#694) as the admin role, which deletes no realm or
 * realm host and writes no account, enrolment or admin grant through a table
 * grant: a realm's deletion, never the operator realm's; an endpoint host's
 * removal, never an issuer host's; and the operator-realm split, which moves
 * the operator flag, revokes the grants that no longer grant anything and
 * enrols the new operator realm's first admin. A trigger keeps every role but
 * the tables' owner from clearing the operator flag. It only creates them:
 * nothing runs now, nothing is rewritten, and a release before this one never
 * names them.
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
  realms_split_operator:
    '"realms_split_operator"(uuid, uuid, uuid, bytea, bigint, bigint, uuid)',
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
    statements.find((statement) =>
      statement.startsWith(`CREATE FUNCTION "${name}"`)
    ) ?? '';

  it('is in the journal, after 0087', () => {
    const entry = journal.entries.find(
      (candidate) => candidate.tag === MIGRATION_TAG
    );
    expect(entry?.idx).toBe(MIGRATION_IDX);
    expect(journal.entries[MIGRATION_IDX - 1]?.tag).toBe(
      '0087_oauth_clients_id_token_signed_response_alg'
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
    // The migrator runs a migration only when it is newer than the last one applied.
    const when = (idx: number) => journal.entries[idx]?.when ?? 0;
    expect(when(MIGRATION_IDX)).toBeGreaterThan(when(MIGRATION_IDX - 1));
  });

  it('only creates three functions and a trigger, takes EXECUTE on the functions from PUBLIC, and pins one search path', () => {
    expect(statements).toHaveLength(9);
    const revokes = statements.filter((statement) =>
      statement.startsWith('REVOKE')
    );
    expect(revokes).toEqual(
      Object.values(SIGNATURES).map(
        (signature) => `REVOKE ALL ON FUNCTION ${signature} FROM PUBLIC;`
      )
    );
    expect(
      statements.filter(
        (statement) =>
          !statement.startsWith('REVOKE') &&
          !statement.startsWith('CREATE FUNCTION') &&
          !statement.startsWith('CREATE TRIGGER') &&
          !statement.startsWith('ALTER FUNCTION')
      )
    ).toEqual([]);
    // The one ALTER sets the path of 0025's realm_hosts_primary_permanent,
    // which names "realms" unqualified: run by realms_delete's cascade, under
    // the definer's pinned path, it found no such table.
    expect(
      statements.filter((statement) => statement.startsWith('ALTER'))
    ).toEqual([
      'ALTER FUNCTION "realm_hosts_primary_permanent"() SET search_path = pg_catalog, public, pg_temp;',
    ]);
    // Nothing runs now that rewrites or removes a row: every DELETE, UPDATE
    // and INSERT is the body of a function a caller runs later.
    expect(revokes.join('\n')).not.toMatch(
      /\b(DROP|DELETE FROM|INSERT INTO|RENAME|TRUNCATE|ALTER)\b|^UPDATE\b/m
    );
  });

  it('runs each function as a definer with a pinned search path, the admin role alone executing it', () => {
    for (const [name, signature] of Object.entries(SIGNATURES)) {
      const body = functionNamed(name);
      expect(body, name).toContain('SECURITY DEFINER');
      expect(body, name).toContain('VOLATILE');
      expect(body, name).toContain('SET search_path = pg_catalog, pg_temp');
      // Every table it names is schema-qualified: the search path holds none
      // of ours. A plpgsql variable and a CTE are named bare.
      const unqualified = [
        ...body.matchAll(
          /\b(?:FROM|INTO|UPDATE|JOIN)\s+(?!public\.)("?[a-z_]+"?)/g
        ),
      ]
        .map((match) => match[1])
        .filter((target) => target !== 'v_revoked' && target !== 'revoked');
      expect(unqualified, name).toEqual([]);
      expect(FUNCTION_GRANTS[signature], name).toEqual(['admin']);
    }
  });

  it('deletes a realm, never the operator realm or the only realm beside it', () => {
    const remove = functionNamed('realms_delete');
    expect(remove).toContain('DELETE FROM public."realms" r');
    expect(remove).toContain('r."id" = p_realm_id');
    expect(remove).toContain('NOT r."is_operator"');
    expect(remove).toMatch(
      /AND \(\s*NOT EXISTS \(SELECT 1 FROM public\."realms" o WHERE o\."is_operator"\)\s*OR EXISTS \(\s*SELECT 1 FROM public\."realms" o WHERE o\."id" <> p_realm_id AND NOT o\."is_operator"\s*\)\s*\)/
    );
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

  it("splits only the deployment's only realm onto a new realm with no account, then writes", () => {
    const split = functionNamed('realms_split_operator');
    const guard = split.slice(
      split.indexOf('IF p_former_id'),
      split.indexOf('RAISE EXCEPTION')
    );
    expect(guard).toContain('p_former_id = p_new_id');
    expect(guard).toMatch(
      /NOT EXISTS \(\s*SELECT 1 FROM public\."realms" r WHERE r\."id" = p_former_id AND r\."is_operator"/
    );
    expect(guard).toMatch(
      /WHERE r\."id" = p_new_id AND NOT r\."is_operator" AND r\."sandbox_of_realm_id" IS NULL/
    );
    expect(guard).toContain(
      'WHERE r."id" <> p_former_id AND r."id" <> p_new_id'
    );
    expect(guard).toContain(
      'SELECT 1 FROM public."users" u WHERE u."realm_id" = p_new_id'
    );
    expect(guard).toContain('p_expires_at <= p_created_at');
    expect(guard).toContain('p_expires_at > p_created_at + 86400000');
    expect(guard).toContain(
      'u."id" = p_created_by AND u."realm_id" = p_former_id'
    );
    expect(split).toContain("USING ERRCODE = 'check_violation'");
    // Both rows are locked before they are read.
    expect(split.indexOf('FOR UPDATE')).toBeLessThan(
      split.indexOf('IF p_former_id')
    );
    // The flag is cleared, then set; then the void grants go, then the admin comes.
    const order = [
      'SET "is_operator" = false',
      'SET "is_operator" = true',
      'UPDATE public."admin_grants" g',
      'INSERT INTO public."users"',
      'INSERT INTO public."admin_enrolments"',
      'INSERT INTO public."admin_grants"',
    ].map((part) => split.indexOf(part));
    expect(order.every((at) => at > split.indexOf('RAISE EXCEPTION'))).toBe(
      true
    );
    expect([...order].sort((a, b) => a - b)).toEqual(order);
  });

  it("revokes only the grants on other realms of the former realm's accounts, as a revocation does", () => {
    const split = functionNamed('realms_split_operator');
    expect(split).toContain('g."revoked_at" IS NULL');
    expect(split).toContain(
      '(g."target_realm_id" IS NULL OR g."target_realm_id" <> p_former_id)'
    );
    expect(split).toContain(
      'SELECT u."id" FROM public."users" u WHERE u."realm_id" = p_former_id'
    );
    // Never before the grant's last change.
    expect(split).toContain(
      '"revoked_at" = greatest(v_now, g."last_security_change_at")'
    );
  });

  it('enrols a security-admin on every realm in the new realm, whatever the caller passes', () => {
    const split = functionNamed('realms_split_operator');
    expect(split).toContain(
      'VALUES (p_account_id, p_new_id, p_created_at, p_created_at)'
    );
    expect(split).toContain(
      'VALUES (p_new_id, p_account_id, p_token_hash, p_created_at, p_expires_at)'
    );
    // The role and the target are fixed: no caller names another.
    expect(split).toContain(
      "VALUES (p_account_id, 'security-admin', NULL, p_created_by)"
    );
  });

  it("keeps every role but the tables' owner from clearing the operator flag", () => {
    const guard = functionNamed('realms_operator_flag_kept');
    expect(guard).toContain('RETURNS trigger');
    expect(guard).not.toContain('SECURITY DEFINER');
    expect(guard).toContain('SET search_path = pg_catalog, pg_temp');
    expect(guard).toContain('IF OLD."is_operator" AND NOT NEW."is_operator"');
    expect(guard).toMatch(
      /NOT pg_catalog\.pg_has_role\(\s*current_user,\s*\(SELECT c\."relowner" FROM pg_catalog\.pg_class c WHERE c\."oid" = 'public\.realms'::regclass\),\s*'MEMBER'\s*\)/
    );
    const trigger =
      statements.find((statement) => statement.startsWith('CREATE TRIGGER')) ??
      '';
    expect(trigger).toMatch(
      /CREATE TRIGGER "realms_operator_flag_kept"\s+BEFORE UPDATE OF "is_operator" ON "realms"\s+FOR EACH ROW\s+EXECUTE FUNCTION "realms_operator_flag_kept"\(\);/
    );
  });
});
