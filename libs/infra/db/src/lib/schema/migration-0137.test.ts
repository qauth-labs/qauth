/**
 * Migration 0137 adds the functions a change of an admin's credentials ends
 * its unused enrolment link and its recovery codes through. Their behaviour
 * against a real Postgres is held by the auth server's
 * `admin-administration.integration.test.ts`.
 */
import { readFileSync } from 'node:fs';
import path from 'node:path';

import { describe, expect, it } from 'vitest';

import { FUNCTION_GRANTS } from '../database-users/grants-map';

const DRIZZLE_DIR = path.resolve(__dirname, '..', '..', '..', 'drizzle');
const MIGRATION_TAG = '0137_admin_credentials_endings';
const MIGRATION_IDX = 137;

const journal: { entries: { idx: number; tag: string }[] } = JSON.parse(
  readFileSync(path.join(DRIZZLE_DIR, 'meta/_journal.json'), 'utf8')
);
const statements = readFileSync(
  path.join(DRIZZLE_DIR, `${MIGRATION_TAG}.sql`),
  'utf8'
)
  .split('--> statement-breakpoint')
  .map((statement) =>
    statement
      .replace(/^--.*$/gm, '')
      .replace(/\s+/g, ' ')
      .trim()
  );

describe("migration 0137 (what a change of an admin's credentials ends)", () => {
  it('is in the journal at its number', () => {
    expect(journal.entries[MIGRATION_IDX]).toMatchObject({
      idx: MIGRATION_IDX,
      tag: MIGRATION_TAG,
    });
  });

  it.each(['admin_enrolments_withdraw', 'admin_recovery_codes_delete'])(
    'keeps %s to a person of the realm who holds a live admin grant, and to the admin role',
    (name) => {
      const created = statements.find((text) =>
        text.startsWith(`CREATE FUNCTION "${name}"`)
      );
      expect(created).toContain(
        'SECURITY DEFINER SET search_path = pg_catalog, pg_temp'
      );
      expect(created).toContain('NOT u."is_service_account"');
      expect(created).toContain(
        'AND EXISTS ( SELECT 1 FROM public."admin_grants" g'
      );
      expect(statements).toContain(
        `REVOKE ALL ON FUNCTION "${name}"(uuid, uuid) FROM PUBLIC;`
      );
      expect(FUNCTION_GRANTS[`"${name}"(uuid, uuid)`]).toEqual(['admin']);
    }
  );

  it('leaves a used enrolment, and does nothing else', () => {
    expect(statements).toHaveLength(4);
    expect(statements[0]).toContain('AND e."used_at" IS NULL');
  });
});
