/**
 * Migration 0127 adds what the admin API needs to show a realm's keys and to
 * sign a whole realm out (#1510): one table, `realm_session_revocations`, two
 * partial indexes on `sessions`, and two functions for the admin role,
 * `realm_keys_metadata` and `session_logout_deliveries`. Nothing is rewritten,
 * and the release before this one names none of them, so a rolling upgrade is
 * safe. Their behaviour against a real Postgres is held by
 * `repositories/realm-session-revocations.integration.test.ts`.
 */
import { readFileSync } from 'node:fs';
import path from 'node:path';

import { getTableConfig } from 'drizzle-orm/pg-core';
import { describe, expect, it } from 'vitest';

import { FUNCTION_GRANTS, TABLE_GRANTS } from '../database-users/grants-map';
import { realmKeys } from './keys';
import {
  REALM_SESSION_REVOCATION_REASONS,
  REALM_SESSION_REVOCATION_STATES,
} from './realm-session-revocations';
import { SESSION_REVOKED_REASONS } from './sessions';

const DRIZZLE_DIR = path.resolve(__dirname, '..', '..', '..', 'drizzle');
const MIGRATION_TAG = '0127_realm_keys_and_sessions';
const MIGRATION_IDX = 127;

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
    .filter((statement) => statement !== '')
    .map((statement) => statement.replace(/\s+/g, ' '));
}

const list = (values: readonly string[]) =>
  values.map((value) => `'${value}'`).join(', ');

describe('migration 0127 (a realm’s keys, and its sign-out)', () => {
  const statements = statementsOf(MIGRATION_TAG);
  const starting = (text: string) =>
    statements.find((statement) => statement.startsWith(text)) ?? '';
  const metadata = starting('CREATE FUNCTION "realm_keys_metadata"');
  const deliveries = starting('CREATE FUNCTION "session_logout_deliveries"');

  it('is in the journal, after 0126, and chains its snapshot from it', () => {
    const entry = journal.entries.find(
      (candidate) => candidate.tag === MIGRATION_TAG
    );
    expect(entry?.idx).toBe(MIGRATION_IDX);
    expect(journal.entries[MIGRATION_IDX - 1]?.tag).toBe(
      '0126_client_logos_roles_and_sign_in_policy'
    );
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
    expect(entry?.when).toBeGreaterThan(
      journal.entries[MIGRATION_IDX - 1]?.when ?? Infinity
    );
  });

  it('only adds: its own table, two indexes on sessions and two functions PUBLIC cannot run', () => {
    for (const statement of statements) {
      expect(statement, statement.slice(0, 80)).toMatch(
        /^(CREATE TABLE "realm_session_revocations"|ALTER TABLE "realm_session_revocations" ADD CONSTRAINT|CREATE INDEX "idx_(realm_session_revocations|sessions_realm)_\w+" ON "(realm_session_revocations|sessions)"|CREATE FUNCTION "(realm_keys_metadata|session_logout_deliveries)"|REVOKE ALL ON FUNCTION)/
      );
    }
    expect(statements).toContain(
      'REVOKE ALL ON FUNCTION "realm_keys_metadata"(uuid) FROM PUBLIC;'
    );
    expect(statements).toContain(
      'REVOKE ALL ON FUNCTION "session_logout_deliveries"(uuid, uuid[]) FROM PUBLIC;'
    );
  });

  it('closes the reason and the state of a sign-out, and names a key exactly for a retirement', () => {
    const create = starting('CREATE TABLE "realm_session_revocations"');
    expect(create).toContain(
      `CHECK ("realm_session_revocations"."reason" in (${list(REALM_SESSION_REVOCATION_REASONS)}))`
    );
    expect(create).toContain(
      `CHECK ("realm_session_revocations"."state" in (${list(REALM_SESSION_REVOCATION_STATES)}))`
    );
    expect(create).toContain(
      `CHECK (("realm_session_revocations"."reason" = 'key_retired') = ("realm_session_revocations"."retired_kid" is not null))`
    );
    // Each reason is one a session it ends may carry.
    for (const reason of REALM_SESSION_REVOCATION_REASONS) {
      expect(SESSION_REVOKED_REASONS).toContain(reason);
    }
  });

  it('indexes a realm’s live sessions by when they began and its ended ones by when they ended', () => {
    expect(statements).toContain(
      'CREATE INDEX "idx_sessions_realm_created_active" ON "sessions" USING btree ("realm_id","created_at","id") WHERE "sessions"."revoked_at" IS NULL;'
    );
    expect(statements).toContain(
      'CREATE INDEX "idx_sessions_realm_revoked" ON "sessions" USING btree ("realm_id","revoked_at","id") WHERE "sessions"."revoked_at" IS NOT NULL;'
    );
  });

  it('runs both functions as the owner, with a pinned search_path, for the admin role alone', () => {
    for (const statement of [metadata, deliveries]) {
      expect(statement).toContain('SECURITY DEFINER');
      expect(statement).toContain('SET search_path = pg_catalog, pg_temp');
      expect(statement).toMatch(/\bSTABLE\b/);
    }
    expect(FUNCTION_GRANTS['"realm_keys_metadata"(uuid)']).toEqual(['admin']);
    expect(
      FUNCTION_GRANTS['"session_logout_deliveries"(uuid, uuid[])']
    ).toEqual(['admin']);
  });

  it('answers every column of a key but its material and what wraps it, for one realm', () => {
    // Every column of the table is either answered or named here as withheld,
    // so a column added later is not shown to an admin by accident.
    const withheld = [
      'id',
      'realm_id',
      'ciphertext',
      'iv',
      'wrapped_dek',
      'kek_ref',
      'aad_version',
    ];
    const columns = getTableConfig(realmKeys).columns.map(
      (column) => column.name
    );
    for (const column of columns) {
      const named = metadata.includes(`k."${column}"`);
      if (column === 'realm_id') continue;
      expect(named, column).toBe(!withheld.includes(column));
    }
    expect(metadata).not.toContain('k.*');
    expect(metadata).toContain('WHERE k."realm_id" = p_realm_id');
  });

  it('answers the logout notices of the named ended sessions of one realm, a page at most', () => {
    for (const rule of [
      's."realm_id" = p_realm_id',
      's."revoked_at" IS NOT NULL',
      's."id" = ANY (p_session_ids[1:200])',
      'e."realm_id" = s."realm_id"',
      `e."type" = 'urn:qauth:event:user.client_session_ended:v1-rc.0'`,
      `(e."data" ->> 'sid') = s."id"::text`,
      `d."destination_kind" = 'backchannel_logout'`,
    ]) {
      expect(deliveries).toContain(rule);
    }
    // The admin role still holds no SELECT on the event store.
    expect(TABLE_GRANTS['events']?.admin).toEqual(['INSERT']);
  });
});
