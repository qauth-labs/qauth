/**
 * Migration 0111 makes the realm policies' counter watch the four columns
 * that became policy fields in #695: the session limits and the event
 * retention. It replaces the function and the trigger of migration 0046 in
 * place, with the same rules and four more columns, and writes no row. The
 * behaviour is held by `migration-0111.integration.test.ts` against a real
 * Postgres.
 */
import { readFileSync } from 'node:fs';
import path from 'node:path';

import { describe, expect, it } from 'vitest';

const DRIZZLE_DIR = path.resolve(__dirname, '..', '..', '..', 'drizzle');
const MIGRATION_TAG = '0111_realm_policy_session_retention_columns';
const MIGRATION_IDX = 111;

/** The columns the counter watches: 0046's, then the four of #695. */
const WATCHED = [
  'policies',
  'policy_schema_version',
  'access_token_lifespan',
  'refresh_token_lifespan',
  'dynamic_registration_allowed_scopes',
  'max_environment_laxity',
  'sso_max_lifespan',
  'sso_idle_timeout',
  'user_event_retention_days',
  'admin_event_retention_days',
];

const journal: { entries: { idx: number; tag: string }[] } = JSON.parse(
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

describe('migration 0111 (the session and retention policy columns)', () => {
  const statements = statementsOf(MIGRATION_TAG);

  it('is in the journal, after 0110', () => {
    const entry = journal.entries.find(
      (candidate) => candidate.tag === MIGRATION_TAG
    );
    expect(entry?.idx).toBe(MIGRATION_IDX);
    expect(journal.entries[MIGRATION_IDX - 1]?.tag).toBe(
      '0110_app_sign_in_sessions'
    );
  });

  it('replaces the function and the trigger in place, and writes no row', () => {
    expect(statements).toHaveLength(2);
    expect(statements[0]).toMatch(
      /^CREATE OR REPLACE FUNCTION "realms_policies_version"\(\) RETURNS trigger /
    );
    expect(statements[1]).toMatch(
      /^CREATE OR REPLACE TRIGGER "realms_policies_version" /
    );
    expect(
      statements.filter((statement) =>
        /\b(UPDATE realms|INSERT|DELETE|DROP|TRUNCATE)\b/.test(statement)
      )
    ).toEqual([]);
  });

  it('keeps the rules of 0046 and watches the four columns of #695', () => {
    const [fn, trigger] = statements;
    expect(fn).toContain('SET search_path = pg_catalog, pg_temp');
    expect(fn).toContain(
      'IF NEW."policies_version" < OLD."policies_version" THEN'
    );
    expect(fn).toContain("CONSTRAINT = 'realms_policies_version_forward_only'");
    expect(fn).toContain(
      'IF OLD."policies_version" > 0 AND NEW."policies_version" = OLD."policies_version" AND'
    );
    for (const column of WATCHED) {
      expect(fn).toContain(`NEW."${column}" IS DISTINCT FROM OLD."${column}"`);
    }
    expect(fn).toContain(
      'NEW."policies_version" := OLD."policies_version" + 1;'
    );
    expect(trigger).toBe(
      `CREATE OR REPLACE TRIGGER "realms_policies_version" BEFORE UPDATE OF ${['policies', 'policy_schema_version', 'policies_version', ...WATCHED.slice(2)].map((column) => `"${column}"`).join(', ')} ON "realms" FOR EACH ROW EXECUTE FUNCTION "realms_policies_version"();`
    );
  });
});
