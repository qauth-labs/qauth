/**
 * Migration 0119 gives the account API what a person's own change of an
 * address reads and writes through as the api role (#690), which holds no
 * grant on `user_invitations`: a new sign-in address, verified, with the old
 * one's verification tokens and the account's set-up or reset link deleted;
 * the contact address by the admin API's rule; and a new contact address of
 * an account without a password, verified, with that link deleted. Their
 * behaviour against a real Postgres is held by the auth server's
 * `account-addresses.integration.test.ts`.
 */
import { readFileSync } from 'node:fs';
import path from 'node:path';

import { describe, expect, it } from 'vitest';

import { FUNCTION_GRANTS, TABLE_GRANTS } from '../database-users/grants-map';

const DRIZZLE_DIR = path.resolve(__dirname, '..', '..', '..', 'drizzle');
const MIGRATION_TAG = '0119_users_own_addresses';
const MIGRATION_IDX = 119;
const SIGNATURE =
  '"users_change_own_password_identifier"(uuid, uuid, varchar, varchar)';
const READ_SIGNATURE = '"users_own_contact_address"(uuid, uuid)';
const CONTACT_SIGNATURE =
  '"users_change_own_contact_address"(uuid, uuid, varchar, varchar)';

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

/** The tables a function body names without a schema, other than its variables and parameters. */
function unqualifiedTables(body: string): string[] {
  return [
    ...body.matchAll(
      /\b(?:FROM|INTO|UPDATE|JOIN)\s+(?!public\.|v_|p_)("?[a-z_]+"?)\b(?!\s*\()/g
    ),
  ].map((match) => match[1] ?? '');
}

describe('migration 0119 (a person’s own address change)', () => {
  const statements = statementsOf(MIGRATION_TAG);
  const body = statements[0] ?? '';
  const read = statements[2] ?? '';
  const contact = statements[4] ?? '';

  it('is in the journal, after 0118', () => {
    const entry = journal.entries.find(
      (candidate) => candidate.tag === MIGRATION_TAG
    );
    expect(entry?.idx).toBe(MIGRATION_IDX);
    expect(journal.entries[MIGRATION_IDX - 1]?.tag).toBe(
      '0118_user_devices_security_log'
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
    expect(statements).toHaveLength(6);
    expect(body).toMatch(
      /^CREATE FUNCTION "users_change_own_password_identifier"/
    );
    expect(statements[1]).toBe(
      `REVOKE ALL ON FUNCTION ${SIGNATURE} FROM PUBLIC;`
    );
    expect(read).toMatch(/^CREATE FUNCTION "users_own_contact_address"/);
    expect(statements[3]).toBe(
      `REVOKE ALL ON FUNCTION ${READ_SIGNATURE} FROM PUBLIC;`
    );
    expect(contact).toMatch(
      /^CREATE FUNCTION "users_change_own_contact_address"/
    );
    expect(statements[5]).toBe(
      `REVOKE ALL ON FUNCTION ${CONTACT_SIGNATURE} FROM PUBLIC;`
    );
  });

  it('runs each as a definer with a pinned search path, the api role alone executing the changes and web too the read (#693)', () => {
    for (const [function_, signature, roles] of [
      [body, SIGNATURE, ['api']],
      [read, READ_SIGNATURE, ['web', 'api']],
      [contact, CONTACT_SIGNATURE, ['api']],
    ] as const) {
      expect(function_, signature).toContain('SECURITY DEFINER');
      expect(function_, signature).toContain(
        'SET search_path = pg_catalog, pg_temp'
      );
      // Every table it names is schema-qualified: the search path holds none
      // of ours. `INTO v_credential_id` and `IS DISTINCT FROM p_to` name a
      // variable and a parameter, not tables.
      expect(unqualifiedTables(function_), signature).toEqual([]);
      expect(FUNCTION_GRANTS[signature], signature).toEqual(roles);
    }
    expect(read).toContain('STABLE');
  });

  it('reads the contact address by the admin API’s rule: the password’s, the link’s, then the proved one', () => {
    const password = read.indexOf(`c."provider_type" = 'password'`);
    const link = read.indexOf('FROM public."user_invitations" i');
    const proved = read.indexOf(`a."source" = 'self_reported'`);
    expect(password).toBeGreaterThan(0);
    expect(link).toBeGreaterThan(password);
    expect(proved).toBeGreaterThan(link);
    for (const guard of [
      'c."realm_id" = p_realm_id',
      'i."realm_id" = p_realm_id',
      'u."realm_id" = p_realm_id',
      `a."attr_key" = 'email'`,
      'AND a."verified"',
    ]) {
      expect(read, guard).toContain(guard);
    }
  });

  it('changes the contact address of an enabled person’s account without a password alone, from the one the change started on', () => {
    for (const guard of [
      'IF p_from IS NOT DISTINCT FROM p_to THEN',
      'u."realm_id" = p_realm_id',
      'u."enabled"',
      'NOT u."is_service_account"',
      'NOT EXISTS (SELECT 1 FROM public."service_accounts" s WHERE s."user_id" = u."id")',
      `c."provider_type" = 'password'`,
      'FOR UPDATE OF u',
      'IF public."users_own_contact_address"(p_realm_id, p_user_id) IS DISTINCT FROM p_from THEN',
    ]) {
      expect(contact, guard).toContain(guard);
    }
    // A password committed while the lock waited is seen by a statement of its own.
    const locked = contact.indexOf('FOR UPDATE OF u');
    const recheck = contact.indexOf(
      `IF EXISTS (\n    SELECT 1 FROM public."user_credentials" c\n     WHERE c."user_id" = p_user_id\n       AND c."provider_type" = 'password'\n  ) THEN\n    RETURN false;`
    );
    expect(recheck).toBeGreaterThan(locked);
    expect(recheck).toBeLessThan(
      contact.indexOf('INSERT INTO public."user_attributes"')
    );
    expect(contact).toMatch(
      /VALUES \(p_user_id, 'self_reported', 'email', p_to, true,/
    );
    // The link that went to the old address stops with the change.
    expect(contact).toContain(
      'DELETE FROM public."user_invitations" i WHERE i."user_id" = p_user_id;'
    );
    expect(contact).not.toContain('admin_grants');
  });

  it('changes an enabled person’s password of the realm alone, from the address the change started on', () => {
    for (const guard of [
      'c."realm_id" = p_realm_id',
      'c."user_id" = p_user_id',
      `c."provider_type" = 'password'`,
      'c."external_sub" = p_from',
      'p_from IS DISTINCT FROM p_to',
      'u."realm_id" = p_realm_id',
      'u."enabled"',
      'NOT u."is_service_account"',
      'NOT EXISTS (SELECT 1 FROM public."service_accounts" s WHERE s."user_id" = u."id")',
    ]) {
      expect(body, guard).toContain(guard);
    }
    // An admin's own change takes one admin (ADR-020 §4): no grant check.
    expect(body).not.toContain('admin_grants');
  });

  it('marks the new address proved, on the password and on its email attribute', () => {
    expect(body).toContain(
      `jsonb_set(c."credential_data", '{email_verified}', 'true'::jsonb)`
    );
    expect(body).toMatch(
      /VALUES \(p_user_id, 'self_reported', 'email', p_to, true,/
    );
    expect(body).toContain('"verified" = true');
  });

  it('ends the old address’s verification tokens and the account’s link', () => {
    expect(body).toContain(
      'DELETE FROM public."email_verification_tokens" t WHERE t."credential_id" = v_credential_id;'
    );
    expect(body).toContain(
      'DELETE FROM public."user_invitations" i WHERE i."user_id" = p_user_id;'
    );
  });

  it('leaves the api role no grant on user_invitations', () => {
    expect(TABLE_GRANTS['user_invitations']?.['api']).toBeUndefined();
  });
});
