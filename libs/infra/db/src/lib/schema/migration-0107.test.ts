/**
 * Migration 0107 adds `oauth_clients.management_api_access` (ADR-017
 * Decision 12 and question 8, #656): the management API's allowlist, which
 * lets `assertManagementToken` take an operator-listed client's tokens beside
 * the system client's. A new nullable column with no default, so every
 * existing row reads NULL (listed nowhere) and the previous release, which
 * never names the column, keeps working during a rolling upgrade; and a CHECK
 * that refuses the flag on a row no operator wrote. The CHECK is held against
 * a real Postgres by `management-cli-client.integration.test.ts` in the auth
 * server.
 */
import { readFileSync } from 'node:fs';
import path from 'node:path';

import { describe, expect, it } from 'vitest';

const DRIZZLE_DIR = path.resolve(__dirname, '..', '..', '..', 'drizzle');
const MIGRATION_TAG = '0107_client_management_api_access';
const MIGRATION_IDX = 107;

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

describe('migration 0107 (the management API allowlist)', () => {
  const statements = statementsOf(MIGRATION_TAG);

  it('is in the journal, after 0106', () => {
    const entry = journal.entries.find(
      (candidate) => candidate.tag === MIGRATION_TAG
    );
    expect(entry?.idx).toBe(MIGRATION_IDX);
    expect(journal.entries[MIGRATION_IDX - 1]?.tag).toBe(
      '0106_required_action_jobs'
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

  it('adds a nullable column with no default and its CHECK, and nothing else', () => {
    expect(statements).toEqual([
      'ALTER TABLE "oauth_clients" ADD COLUMN "management_api_access" boolean;',
      'ALTER TABLE "oauth_clients" ADD CONSTRAINT "oauth_clients_management_api_access_operator_only" ' +
        'CHECK ("oauth_clients"."management_api_access" IS NOT TRUE OR ' +
        '("oauth_clients"."dynamic_registered_at" IS NULL AND "oauth_clients"."developer_id" IS NULL ' +
        'AND "oauth_clients"."is_agent" = false AND ' +
        `coalesce("oauth_clients"."metadata"->>'registrationType', '') NOT IN ('dynamic', 'cimd') AND ` +
        '"oauth_clients"."first_party_profile" IS NULL AND ' +
        `"oauth_clients"."grant_types" ? 'authorization_code' AND ` +
        `"oauth_clients"."grant_types" <@ '["authorization_code", "refresh_token"]'::jsonb));`,
    ]);
    expect(statements.join('\n')).not.toMatch(
      /\b(DROP|UPDATE|DELETE|INSERT|RENAME|DEFAULT|NOT NULL)\b/
    );
  });

  it('refuses the flag on every kind of row the first-party CHECK refuses a profile on', () => {
    // The same four conditions as `oauth_clients_first_party_operator_only`
    // (migration 0048): what an operator did not write never joins the list.
    const check = statements[1];
    for (const condition of [
      '"oauth_clients"."dynamic_registered_at" IS NULL',
      '"oauth_clients"."developer_id" IS NULL',
      '"oauth_clients"."is_agent" = false',
      `NOT IN ('dynamic', 'cimd')`,
    ]) {
      expect(check).toContain(condition);
    }
  });

  it('keeps the flag on the CLI client of ADR-017 question 8', () => {
    // No first-party profile, so the ordinary consent rules apply; the code
    // grant, which a realm file's entry needs with the flag; and only the
    // grants a sign-in at the browser gives.
    const check = statements[1];
    expect(check).toContain('"oauth_clients"."first_party_profile" IS NULL');
    expect(check).toContain(
      `"oauth_clients"."grant_types" ? 'authorization_code'`
    );
    expect(check).toContain(
      `"oauth_clients"."grant_types" <@ '["authorization_code", "refresh_token"]'::jsonb`
    );
  });
});
