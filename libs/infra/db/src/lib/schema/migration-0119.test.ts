/**
 * Migration 0119 gives the account API what a person's own change of the
 * address their password signs in with writes through as the api role
 * (#690), which holds no grant on `user_invitations`: the new address,
 * verified, and the old one's verification tokens and the account's set-up
 * or reset link deleted. Its behaviour against a real Postgres is held by the
 * auth server's `account-addresses.integration.test.ts`.
 */
import { readFileSync } from 'node:fs';
import path from 'node:path';

import { describe, expect, it } from 'vitest';

import { FUNCTION_GRANTS, TABLE_GRANTS } from '../database-users/grants-map';

const DRIZZLE_DIR = path.resolve(__dirname, '..', '..', '..', 'drizzle');
const MIGRATION_TAG = '0119_users_change_own_password_identifier';
const MIGRATION_IDX = 119;
const SIGNATURE = '"users_change_own_password_identifier"(uuid, uuid, varchar, varchar)';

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

describe('migration 0119 (a person’s own sign-in address change)', () => {
  const statements = statementsOf(MIGRATION_TAG);
  const body = statements[0] ?? '';

  it('is in the journal, after 0118', () => {
    const entry = journal.entries.find((candidate) => candidate.tag === MIGRATION_TAG);
    expect(entry?.idx).toBe(MIGRATION_IDX);
    expect(journal.entries[MIGRATION_IDX - 1]?.tag).toBe('0118_user_devices_security_log');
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
    const when = (idx: number) => journal.entries[idx]?.when ?? 0;
    expect(when(MIGRATION_IDX)).toBeGreaterThan(when(MIGRATION_IDX - 1));
  });

  it('only adds a function: no statement changes a table or a row', () => {
    expect(statements).toHaveLength(2);
    expect(body).toMatch(/^CREATE FUNCTION "users_change_own_password_identifier"/);
    expect(statements[1]).toBe(`REVOKE ALL ON FUNCTION ${SIGNATURE} FROM PUBLIC;`);
  });

  it('runs as a definer with a pinned search path, the api role alone executing it', () => {
    expect(body).toContain('SECURITY DEFINER');
    expect(body).toContain('SET search_path = pg_catalog, pg_temp');
    // Every table it names is schema-qualified: the search path holds none of
    // ours. `INTO v_credential_id` and `IS DISTINCT FROM p_to` name a variable
    // and a parameter, not tables.
    const unqualified = [
      ...body.matchAll(/\b(?:FROM|INTO|UPDATE|JOIN)\s+(?!public\.|v_|p_)("?[a-z_]+"?)\b(?!\s*\()/g),
    ].map((match) => match[1]);
    expect(unqualified).toEqual([]);
    expect(FUNCTION_GRANTS[SIGNATURE]).toEqual(['api']);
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
    expect(body).toContain(`jsonb_set(c."credential_data", '{email_verified}', 'true'::jsonb)`);
    expect(body).toMatch(/VALUES \(p_user_id, 'self_reported', 'email', p_to, true,/);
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
