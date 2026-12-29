/**
 * Migration 0100 gives the admin API what its operations on a user's
 * credentials read and write through as the admin role (#1323), which holds
 * no write on `user_credentials`, `user_recovery_codes` or
 * `user_invitations` and reads no `credential_data`: the account's one live
 * set-up or reset link, its credentials as a removal reads them, a removal, a
 * deletion of its recovery codes, and a change of its password's address.
 * Their behaviour against a real Postgres is held by the roles'
 * `database-users.integration.test.ts` and the auth server's
 * `admin-user-credentials.integration.test.ts`.
 */
import { readFileSync } from 'node:fs';
import path from 'node:path';

import { describe, expect, it } from 'vitest';

import {
  COLUMN_GRANTS,
  FUNCTION_GRANTS,
  TABLE_GRANTS,
} from '../database-users/grants-map';

const DRIZZLE_DIR = path.resolve(__dirname, '..', '..', '..', 'drizzle');
const MIGRATION_TAG = '0100_admin_user_credentials';
const MIGRATION_IDX = 100;

const SIGNATURES = {
  users_issue_setup_link:
    '"users_issue_setup_link"(uuid, uuid, varchar, varchar, bytea, bigint, bigint)',
  user_credentials_for_removal: '"user_credentials_for_removal"(uuid, uuid)',
  users_remove_credential: '"users_remove_credential"(uuid, uuid, uuid)',
  users_delete_recovery_codes: '"users_delete_recovery_codes"(uuid, uuid)',
  users_change_password_identifier:
    '"users_change_password_identifier"(uuid, uuid, varchar)',
} as const;

/** The guard every write keeps: a person's account of the realm, no admin's. */
const PERSON_GUARD = [
  'u."realm_id" = p_realm_id',
  'NOT u."is_service_account"',
  'NOT EXISTS (SELECT 1 FROM public."service_accounts" s WHERE s."user_id" = u."id")',
  'g."user_id" = u."id" AND g."revoked_at" IS NULL',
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

describe('migration 0100 (the admin API’s operations on a user’s credentials)', () => {
  const statements = statementsOf(MIGRATION_TAG);
  const functionNamed = (name: string) =>
    statements.find((statement) =>
      statement.startsWith(`CREATE FUNCTION "${name}"`)
    ) ?? '';

  it('is in the journal, after 0099', () => {
    const entry = journal.entries.find(
      (candidate) => candidate.tag === MIGRATION_TAG
    );
    expect(entry?.idx).toBe(MIGRATION_IDX);
    expect(journal.entries[MIGRATION_IDX - 1]?.tag).toBe(
      '0099_roles_and_groups'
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

  it('widens the link table and adds functions: no statement drops a table, a column or a row', () => {
    for (const statement of statements) {
      expect(statement, statement.slice(0, 80)).toMatch(
        /^(ALTER TABLE "user_invitations" (ALTER COLUMN "address" DROP NOT NULL|ADD COLUMN "delivery"|ADD CONSTRAINT)|CREATE FUNCTION|CREATE OR REPLACE FUNCTION "user_invitations_use_once"\(\)|REVOKE ALL ON FUNCTION)/
      );
    }
    expect(statements).toContain(
      `ALTER TABLE "user_invitations" ADD COLUMN "delivery" varchar(8) DEFAULT 'mail' NOT NULL;`
    );
    expect(
      statements.filter((statement) => statement.startsWith('REVOKE'))
    ).toEqual(
      Object.values(SIGNATURES).map(
        (signature) => `REVOKE ALL ON FUNCTION ${signature} FROM PUBLIC;`
      )
    );
  });

  it('runs each function as a definer with a pinned search path, the admin role alone executing it', () => {
    for (const [name, signature] of Object.entries(SIGNATURES)) {
      const body = functionNamed(name);
      expect(body, name).toContain('SECURITY DEFINER');
      expect(body, name).toContain('SET search_path = pg_catalog, pg_temp');
      // Every table it names is schema-qualified: the search path holds none of ours.
      // A plpgsql `INTO v_…` names a variable, not a table, `IS DISTINCT
      // FROM p_…` a parameter, and `FROM deleted` the function's own CTE.
      const unqualified = [
        ...body.matchAll(
          /\b(?<!DISTINCT )(?:FROM|INTO|UPDATE|JOIN)\s+(?!public\.)(?!v_)(?!deleted\b)("?[a-z_]+"?)\b(?!\s*\()/g
        ),
      ].map((match) => match[1]);
      expect(unqualified, name).toEqual([]);
      expect(FUNCTION_GRANTS[signature], name).toEqual(['admin']);
    }
  });

  it('writes only an enabled person’s account of the realm that holds no live admin grant', () => {
    for (const name of [
      'users_issue_setup_link',
      'users_remove_credential',
      'users_delete_recovery_codes',
      'users_change_password_identifier',
    ]) {
      const body = functionNamed(name);
      for (const guard of PERSON_GUARD)
        expect(body, `${name}: ${guard}`).toContain(guard);
    }
    expect(functionNamed('users_issue_setup_link')).toContain(
      'AND u."enabled"'
    );
  });

  it('issues a link that expires within 7 days mailed and a day copied, against the database clock', () => {
    const issue = functionNamed('users_issue_setup_link');
    expect(issue).toContain(
      "v_max_life bigint := CASE p_delivery WHEN 'copy' THEN 86400000 ELSE 604800000 END"
    );
    expect(issue).toContain('p_expires_at <= p_created_at');
    expect(issue).toContain('p_expires_at > p_created_at + v_max_life');
    expect(issue).toContain('p_expires_at > v_now + v_max_life + 60000');
    expect(issue).toContain('p_created_at > v_now + 60000');
    expect(issue).toContain("p_delivery NOT IN ('mail', 'copy')");
    // The send reaches a proved address alone, or repeats an invitation.
    expect(issue).toContain(
      "(c.\"credential_data\" ->> 'email_verified') = 'true'"
    );
    expect(issue).toContain("CONSTRAINT = 'users_issue_setup_link_address'");
    // One live link: the old one goes before the new one is written.
    expect(issue).toMatch(
      /DELETE FROM public\."user_invitations" i WHERE i\."user_id" = p_user_id;\s+RETURN QUERY\s+INSERT INTO public\."user_invitations"/
    );
  });

  it('reads no secret of a credential: the passkey’s transports and backup flag alone', () => {
    const read = functionNamed('user_credentials_for_removal');
    expect(read).toContain('STABLE');
    expect(read).not.toMatch(
      /'(password_hash|secret|public_key|credential_id|counter)'/
    );
    expect(read).toContain(
      "'transports', c.\"credential_data\" -> 'transports'"
    );
    expect(read).toContain(
      "'backup_eligible', c.\"credential_data\" -> 'backup_eligible'"
    );
    expect(read).toContain('c."realm_id" = p_realm_id');
  });

  it('removes a passkey, an authenticator app, a wallet or an upstream identity, never a password', () => {
    const remove = functionNamed('users_remove_credential');
    expect(remove).toContain(
      `c."provider_type" IN ('webauthn', 'totp', 'wallet')`
    );
    expect(remove).toContain(
      `(c."provider_type" <> 'password' AND c."credential_data" ->> 'kind' = 'upstream')`
    );
    expect(remove).toContain('c."realm_id" = p_realm_id');
  });

  it('changes a password’s address to an unconfirmed one, and ends what went to the old one', () => {
    const change = functionNamed('users_change_password_identifier');
    expect(change).toContain(`c."provider_type" = 'password'`);
    expect(change).toContain(
      `jsonb_set(c."credential_data", '{email_verified}', 'false'::jsonb)`
    );
    expect(change).toContain(`'self_reported', 'email', p_identifier, false`);
    expect(change).toContain(
      'DELETE FROM public."email_verification_tokens" t WHERE t."credential_id" = v_credential_id'
    );
    expect(change).toContain(
      'DELETE FROM public."user_invitations" i WHERE i."user_id" = p_user_id'
    );
    expect(change).toContain('p_identifier <> lower(btrim(p_identifier))');
  });

  it('keeps a link changing only by its redemption, its delivery included', () => {
    const trigger = statements.find((statement) =>
      statement.startsWith(
        'CREATE OR REPLACE FUNCTION "user_invitations_use_once"'
      )
    );
    expect(trigger).toContain('OLD."used_at" IS NOT NULL');
    expect(trigger).toContain('clock_timestamp()');
    for (const column of [
      'id',
      'realm_id',
      'user_id',
      'address',
      'delivery',
      'token_hash',
      'created_at',
      'expires_at',
    ]) {
      expect(trigger, column).toContain(
        `NEW."${column}" IS DISTINCT FROM OLD."${column}"`
      );
    }
  });

  it('leaves the admin role no table write, and of recovery codes their count and dates alone', () => {
    for (const table of [
      'user_credentials',
      'user_recovery_codes',
      'user_invitations',
    ]) {
      for (const privilege of ['INSERT', 'UPDATE', 'DELETE'] as const) {
        expect(TABLE_GRANTS[table]?.['admin'] ?? [], table).not.toContain(
          privilege
        );
      }
    }
    expect(COLUMN_GRANTS['user_recovery_codes']?.admin).not.toContain(
      'code_hash'
    );
    expect(COLUMN_GRANTS['user_recovery_codes']?.admin).not.toContain(
      'lookup_digest'
    );
  });
});
