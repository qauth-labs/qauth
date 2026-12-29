/**
 * Migration 0099 holds a realm's roles and flat groups (ADR-020 §2 D,
 * #1324): the groups, their members and their roles, each kept in one realm;
 * a role's name unique in its realm or its client; a client role going with
 * its client; an account holding only a role of its realm; and the default
 * groups every new account but a service account's joins. Their behaviour
 * against a real Postgres is held by the auth server's
 * `admin-roles-groups.integration.test.ts`.
 */
import { readFileSync } from 'node:fs';
import path from 'node:path';

import { getTableConfig } from 'drizzle-orm/pg-core';
import { describe, expect, it } from 'vitest';

import { FUNCTION_GRANTS } from '../database-users/grants-map';
import { groupMembers, groupRoles, groups, roles, userRoles } from './roles';

const DRIZZLE_DIR = path.resolve(__dirname, '..', '..', '..', 'drizzle');
const MIGRATION_TAG = '0099_roles_and_groups';
const MIGRATION_IDX = 99;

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

describe('migration 0099 (realm roles, client roles and flat groups)', () => {
  const statements = statementsOf(MIGRATION_TAG);
  const functionNamed = (name: string) =>
    statements.find((statement) =>
      statement.startsWith(`CREATE FUNCTION "${name}"`)
    ) ?? '';

  it('is in the journal, after 0098', () => {
    const entry = journal.entries.find(
      (candidate) => candidate.tag === MIGRATION_TAG
    );
    expect(entry?.idx).toBe(MIGRATION_IDX);
    expect(journal.entries[MIGRATION_IDX - 1]?.tag).toBe(
      '0098_user_invitations'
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

  it('drops only the role uniqueness and the client foreign key it replaces', () => {
    const drops = statements.filter((statement) => /\bDROP\b/.test(statement));
    expect(drops).toEqual([
      'ALTER TABLE "roles" DROP CONSTRAINT "roles_oauth_client_id_oauth_clients_id_fk";',
      'DROP INDEX "idx_roles_realm_name_unique";',
    ]);
    for (const statement of statements) {
      expect(statement, statement.slice(0, 80)).not.toMatch(
        /\b(DELETE FROM|UPDATE "|TRUNCATE)\b/
      );
    }
  });

  it("keeps a realm role's name unique in its realm and a client role's in its client", () => {
    expect(statements).toContain(
      'CREATE UNIQUE INDEX "idx_roles_realm_name_unique" ON "roles" USING btree ("realm_id","name") WHERE "roles"."oauth_client_id" IS NULL;'
    );
    expect(statements).toContain(
      'CREATE UNIQUE INDEX "idx_roles_client_name_unique" ON "roles" USING btree ("oauth_client_id","name") WHERE "roles"."oauth_client_id" IS NOT NULL;'
    );
  });

  it("keeps a client role's client in its realm, and deletes the role with the client", () => {
    expect(statements).toContain(
      'ALTER TABLE "roles" ADD CONSTRAINT "roles_client_realm_fk" FOREIGN KEY ("oauth_client_id","realm_id") REFERENCES "public"."oauth_clients"("id","realm_id") ON DELETE cascade ON UPDATE no action;'
    );
    const [clientFk] = getTableConfig(roles).foreignKeys.filter(
      (fk) => fk.getName() === 'roles_client_realm_fk'
    );
    expect(clientFk?.onDelete).toBe('cascade');
    // No other foreign key on the client column: no SET NULL left behind.
    expect(
      getTableConfig(roles).foreignKeys.filter((fk) =>
        fk
          .reference()
          .columns.some((column) => column.name === 'oauth_client_id')
      )
    ).toHaveLength(1);
  });

  it("keeps a group's members and roles in the group's realm", () => {
    for (const [table, fks] of [
      [
        groupMembers,
        ['group_members_group_realm_fk', 'group_members_user_realm_fk'],
      ],
      [groupRoles, ['group_roles_group_realm_fk', 'group_roles_role_realm_fk']],
    ] as const) {
      const config = getTableConfig(table);
      expect(config.foreignKeys.map((fk) => fk.getName()).sort()).toEqual(
        [...fks].sort()
      );
      for (const fk of config.foreignKeys) {
        const columns = fk.reference().columns.map((column) => column.name);
        expect(columns, fk.getName()).toContain('realm_id');
        expect(fk.onDelete, fk.getName()).toBe('cascade');
      }
    }
  });

  it('has no column that nests a group or a role', () => {
    for (const table of [roles, userRoles, groups, groupMembers, groupRoles]) {
      const config = getTableConfig(table);
      for (const column of config.columns) {
        expect(column.name, `${config.name}.${column.name}`).not.toMatch(
          /parent|composite|child|nested|subgroup|path/
        );
      }
    }
    // A group's roles name roles, a group's members accounts: no group in either.
    expect(
      getTableConfig(groupRoles).columns.map((column) => column.name)
    ).not.toContain('member_group_id');
    const roleTargets = getTableConfig(roles).foreignKeys.map(
      (fk) => fk.reference().foreignTable
    );
    expect(roleTargets).not.toContain(roles);
    const groupTargets = getTableConfig(groups).foreignKeys.map(
      (fk) => fk.reference().foreignTable
    );
    expect(groupTargets).not.toContain(groups);
  });

  it('refuses an account a role of another realm, whoever writes the row', () => {
    const body = functionNamed('user_roles_same_realm');
    expect(body).toContain('SECURITY DEFINER');
    expect(body).toContain('SET search_path = pg_catalog, pg_temp');
    expect(body).toContain(
      'JOIN public."roles" r ON r."realm_id" = u."realm_id"'
    );
    expect(body).toContain("CONSTRAINT = 'user_roles_same_realm'");
    expect(statements).toContainEqual(
      expect.stringMatching(
        /^CREATE TRIGGER "user_roles_same_realm"\s+BEFORE INSERT OR UPDATE ON "user_roles"/
      )
    );
  });

  it("puts every new account in its realm's default groups, on every path that creates one", () => {
    const body = functionNamed('users_join_default_groups');
    // A service account's joins none: an operator grants it its roles alone.
    expect(body).toMatch(
      /IF NEW\."is_service_account" THEN\s+RETURN NULL;\s+END IF;/
    );
    expect(body.indexOf('is_service_account')).toBeLessThan(
      body.indexOf('INSERT INTO')
    );
    expect(body).toContain('SECURITY DEFINER');
    expect(body).toContain('SET search_path = pg_catalog, pg_temp');
    expect(body).toContain('INSERT INTO public."group_members"');
    expect(body).toContain('g."realm_id" = NEW."realm_id"');
    expect(body).toContain('g."is_default"');
    expect(statements).toContainEqual(
      expect.stringMatching(
        /^CREATE TRIGGER "users_join_default_groups"\s+AFTER INSERT ON "users"/
      )
    );
  });

  it('lets no role call its trigger functions', () => {
    for (const signature of [
      '"user_roles_same_realm"()',
      '"users_join_default_groups"()',
    ]) {
      expect(statements).toContain(
        `REVOKE ALL ON FUNCTION ${signature} FROM PUBLIC;`
      );
      expect(FUNCTION_GRANTS).not.toHaveProperty(signature);
    }
  });
});
