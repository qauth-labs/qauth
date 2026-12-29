/**
 * Migration 0105 gives the admin API what its link of an enterprise ID-JAG
 * subject to an account writes through as the admin role (#432; ADR-011
 * gate 14), which holds no write on `user_credentials` and reads no
 * `credential_data`: the link, and its removal. Their behaviour against a
 * real Postgres is held by the auth server's
 * `admin-id-jag-subjects.integration.test.ts`.
 */
import { readFileSync } from 'node:fs';
import path from 'node:path';

import { describe, expect, it } from 'vitest';

import { FUNCTION_GRANTS, TABLE_GRANTS } from '../database-users/grants-map';

const DRIZZLE_DIR = path.resolve(__dirname, '..', '..', '..', 'drizzle');
const MIGRATION_TAG = '0105_id_jag_subject_links';
const MIGRATION_IDX = 105;

const SIGNATURES = {
  users_link_id_jag_subject:
    '"users_link_id_jag_subject"(uuid, uuid, text, text)',
  users_unlink_id_jag_subject:
    '"users_unlink_id_jag_subject"(uuid, uuid, uuid)',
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

describe('migration 0105 (an enterprise ID-JAG subject linked to an account)', () => {
  const statements = statementsOf(MIGRATION_TAG);
  const functionNamed = (name: string) =>
    statements.find((statement) =>
      statement.startsWith(`CREATE FUNCTION "${name}"`)
    ) ?? '';

  it('is in the journal, after 0104', () => {
    const entry = journal.entries.find(
      (candidate) => candidate.tag === MIGRATION_TAG
    );
    expect(entry?.idx).toBe(MIGRATION_IDX);
    expect(journal.entries[MIGRATION_IDX - 1]?.tag).toBe(
      '0104_users_end_unclaimed'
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

  it('runs each function as a definer with a pinned search path, the admin role alone executing it', () => {
    for (const [name, signature] of Object.entries(SIGNATURES)) {
      const body = functionNamed(name);
      expect(body, name).toContain('SECURITY DEFINER');
      expect(body, name).toContain('SET search_path = pg_catalog, pg_temp');
      // Every table it names is schema-qualified: the search path holds none
      // of ours. A plpgsql `INTO v_…` names a variable, not a table.
      const unqualified = [
        ...body.matchAll(
          /\b(?<!DISTINCT )(?:FROM|INTO|UPDATE|JOIN)\s+(?!public\.)(?!v_)("?[a-z_]+"?)\b(?!\s*\()/g
        ),
      ].map((match) => match[1]);
      expect(unqualified, name).toEqual([]);
      expect(FUNCTION_GRANTS[signature], name).toEqual(['admin']);
    }
  });

  it('writes and removes only for a person’s account of the realm that holds no live admin grant', () => {
    for (const name of Object.keys(SIGNATURES)) {
      const body = functionNamed(name);
      for (const guard of PERSON_GUARD)
        expect(body, `${name}: ${guard}`).toContain(guard);
    }
  });

  it('links an enterprise subject’s row alone, never the primary identity', () => {
    const link = functionNamed('users_link_id_jag_subject');
    // The type is built from an http(s) issuer: no upstream alias holds a
    // `:` (0060), so no upstream identity or wallet binding is written here.
    expect(link).toContain(`p_issuer !~ '^https?://[^[:space:][:cntrl:]]+$'`);
    expect(link).toContain(`'oidc_' || p_issuer`);
    expect(link).toContain('length(p_subject) > 255');
    expect(link).toContain(`p_subject ~ '[[:cntrl:]]'`);
    expect(link).toContain(`'{"kind": "id_jag"}'::jsonb, false`);
    expect(link).toMatch(/IF v_primary THEN\s+RAISE EXCEPTION/);
    expect(link).not.toMatch(/ON CONFLICT/);
  });

  it('removes an enterprise subject’s row alone, whatever its issuer', () => {
    const unlink = functionNamed('users_unlink_id_jag_subject');
    expect(unlink).toContain(`c."provider_type" ~ '^oidc_https?://'`);
    expect(unlink).toContain('c."realm_id" = p_realm_id');
    expect(unlink).toContain('c."user_id" = p_user_id');
    // Neither the issuer's trust nor the row's data is asked: a link the
    // allowlist no longer holds, or one written by hand, goes too.
    expect(unlink).not.toContain('credential_data');
  });

  it('leaves the admin role no table write on user_credentials', () => {
    for (const privilege of ['INSERT', 'UPDATE', 'DELETE'] as const) {
      expect(TABLE_GRANTS['user_credentials']?.['admin'] ?? []).not.toContain(
        privilege
      );
    }
  });
});
