/**
 * Migration 0101 gives the web role what the set-up step a set-up link opens
 * reads and writes (#1388): whether a token may still be redeemed, and its
 * one redemption, through two functions, since no role but the admin role
 * holds a grant on `user_invitations`, and that one only reads. Their
 * behaviour against a real Postgres is held by the roles'
 * `database-users.integration.test.ts` and the auth server's
 * `account-setup.integration.test.ts`.
 */
import { readFileSync } from 'node:fs';
import path from 'node:path';

import { describe, expect, it } from 'vitest';

import { FUNCTION_GRANTS, TABLE_GRANTS } from '../database-users/grants-map';
import { DATABASE_ROLES } from '../database-users/roles';

const DRIZZLE_DIR = path.resolve(__dirname, '..', '..', '..', 'drizzle');
const MIGRATION_TAG = '0101_user_invitations_redeem';
const MIGRATION_IDX = 101;

const SIGNATURES = {
  user_invitations_find_redeemable:
    '"user_invitations_find_redeemable"(uuid, bytea, bigint)',
  user_invitations_redeem:
    '"user_invitations_redeem"(uuid, uuid, uuid, bigint, uuid)',
  user_invitations_redeem_reset:
    '"user_invitations_redeem_reset"(uuid, uuid, uuid, bigint, uuid)',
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

describe('migration 0101 (the redemption of a set-up link)', () => {
  const statements = statementsOf(MIGRATION_TAG);
  const functionNamed = (name: string) =>
    statements.find((statement) =>
      statement.startsWith(`CREATE FUNCTION "${name}"`)
    ) ?? '';

  it('is in the journal, after 0100', () => {
    const entry = journal.entries.find(
      (candidate) => candidate.tag === MIGRATION_TAG
    );
    expect(entry?.idx).toBe(MIGRATION_IDX);
    expect(journal.entries[MIGRATION_IDX - 1]?.tag).toBe(
      '0100_admin_user_credentials'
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

  it('only adds functions: no statement changes a table or a row now', () => {
    for (const statement of statements) {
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

  it('runs each function as a definer with a pinned search path, the web role alone executing it', () => {
    for (const [name, signature] of Object.entries(SIGNATURES)) {
      const body = functionNamed(name);
      expect(body, name).toContain('SECURITY DEFINER');
      expect(body, name).toContain('SET search_path = pg_catalog, pg_temp');
      const unqualified = [
        ...body.matchAll(
          /\b(?<!DISTINCT )(?:FROM|INTO|UPDATE|JOIN)\s+(?!public\.)("?[a-z_]+"?)\b(?!\s*\()/g
        ),
      ].map((match) => match[1]);
      expect(unqualified, name).toEqual([]);
      expect(FUNCTION_GRANTS[signature], name).toEqual(['web']);
    }
  });

  it('reads a link of the realm while it may be redeemed, never its hash, and changes nothing', () => {
    const find = functionNamed('user_invitations_find_redeemable');
    expect(find).toContain('STABLE');
    // The columns it answers: the select list of its outer query.
    const body = find.slice(find.indexOf('AS $$'));
    expect(
      body.slice(body.indexOf('SELECT'), body.indexOf('FROM'))
    ).not.toContain('token_hash');
    for (const condition of [
      'i."token_hash" = p_token_hash',
      'i."realm_id" = p_realm_id',
      'i."used_at" IS NULL',
      'i."created_at" <= p_now',
      'i."expires_at" > p_now',
      // The redemption's account conditions: a link it would refuse opens nothing.
      'AND u."enabled"',
      'NOT u."is_service_account"',
      'NOT EXISTS (SELECT 1 FROM public."service_accounts" s WHERE s."user_id" = u."id")',
      'g."user_id" = u."id" AND g."revoked_at" IS NULL',
    ]) {
      expect(find, condition).toContain(condition);
    }
  });

  it('redeems once, an enabled person’s account with no password, and a mailed link only with no credential', () => {
    const redeem = functionNamed('user_invitations_redeem');
    for (const condition of [
      'i."id" = p_link_id',
      'i."realm_id" = p_realm_id',
      'i."user_id" = p_user_id',
      'i."used_at" IS NULL',
      'i."expires_at" > p_now',
      'AND u."enabled"',
      'NOT u."is_service_account"',
      'NOT EXISTS (SELECT 1 FROM public."service_accounts" s WHERE s."user_id" = u."id")',
      'g."user_id" = u."id" AND g."revoked_at" IS NULL',
      'c."id" IS DISTINCT FROM p_new_credential_id',
      `(c."provider_type" = 'password' OR i."delivery" = 'mail')`,
    ]) {
      expect(redeem, condition).toContain(condition);
    }
    expect(redeem).toContain('SET "used_at" = p_now');
  });

  it('redeems a reset once, an enabled person’s account, with the password the caller replaced', () => {
    const redeem = functionNamed('user_invitations_redeem_reset');
    for (const condition of [
      'i."id" = p_link_id',
      'i."realm_id" = p_realm_id',
      'i."user_id" = p_user_id',
      'i."used_at" IS NULL',
      'i."expires_at" > p_now',
      'AND u."enabled"',
      'NOT u."is_service_account"',
      'g."user_id" = u."id" AND g."revoked_at" IS NULL',
      'c."id" = p_password_credential_id',
      `c."provider_type" = 'password'`,
    ]) {
      expect(redeem, condition).toContain(condition);
    }
    expect(redeem).toContain('SET "used_at" = p_now');
  });

  it('leaves every role but admin without a grant on the link table', () => {
    for (const role of DATABASE_ROLES) {
      if (role === 'admin') continue;
      expect(TABLE_GRANTS['user_invitations']?.[role] ?? [], role).toEqual([]);
    }
  });
});
