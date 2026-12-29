/**
 * Migration 0085 adds `oauth_clients.not_valid_before` (#1111): one nullable
 * column, the time for every client already suspended, the trigger that sets
 * it when a client is suspended and keeps it from moving back, and the
 * deferred one that moves it to the commit of the suspending transaction, as
 * migration 0044 does for `users.not_valid_before`. Their behaviour is held
 * by `migration-0085.integration.test.ts` against a real Postgres.
 */
import { readFileSync } from 'node:fs';
import path from 'node:path';

import { describe, expect, it } from 'vitest';

const DRIZZLE_DIR = path.resolve(__dirname, '..', '..', '..', 'drizzle');
const MIGRATION_TAG = '0085_oauth_clients_not_valid_before';
const MIGRATION_IDX = 85;

interface JournalEntry {
  idx: number;
  tag: string;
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

describe('migration 0085 (oauth_clients.not_valid_before)', () => {
  const statements = statementsOf(MIGRATION_TAG);

  it('is in the journal, after 0084', () => {
    const entry = journal.entries.find(
      (candidate) => candidate.tag === MIGRATION_TAG
    );
    expect(entry?.idx).toBe(MIGRATION_IDX);
    expect(journal.entries[MIGRATION_IDX - 1]?.tag).toBe(
      '0084_event_stream_reads'
    );
  });

  it('adds one nullable column with no default, fills it for suspended clients, and adds the two triggers', () => {
    expect(statements).toHaveLength(6);
    expect(statements[0]).toBe(
      'ALTER TABLE "oauth_clients" ADD COLUMN "not_valid_before" bigint;'
    );
    // The one row write: clients suspended before the column existed.
    expect(statements[1]).toBe(
      'UPDATE "oauth_clients" SET "not_valid_before" = floor(EXTRACT(EPOCH FROM clock_timestamp()) * 1000)::bigint WHERE "suspended";'
    );
    expect(
      statements.filter((statement) =>
        /^(UPDATE|INSERT|DELETE)\b/.test(statement)
      )
    ).toHaveLength(1);
    expect(statements[2]).toMatch(
      /^CREATE FUNCTION "oauth_clients_not_valid_before"\(\) RETURNS trigger /
    );
    expect(statements[3]).toBe(
      'CREATE TRIGGER "oauth_clients_not_valid_before" BEFORE UPDATE OF "suspended", "not_valid_before" ON "oauth_clients" FOR EACH ROW EXECUTE FUNCTION "oauth_clients_not_valid_before"();'
    );
    expect(statements[4]).toMatch(
      /^CREATE FUNCTION "oauth_clients_not_valid_before_at_commit"\(\) RETURNS trigger /
    );
    expect(statements[5]).toBe(
      'CREATE CONSTRAINT TRIGGER "oauth_clients_not_valid_before_at_commit" AFTER UPDATE OF "suspended" ON "oauth_clients" DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN (NOT OLD."suspended" AND NEW."suspended") EXECUTE FUNCTION "oauth_clients_not_valid_before_at_commit"();'
    );
  });

  it('sets the time from the clock of the change on suspension, and never lets it move back', () => {
    const fn = statements[2];
    expect(fn).toContain('SET search_path = pg_catalog, pg_temp');
    expect(fn).toContain('IF NOT OLD."suspended" AND NEW."suspended" THEN');
    expect(fn).toContain(
      'NEW."not_valid_before" := GREATEST( NEW."not_valid_before", floor(EXTRACT(EPOCH FROM clock_timestamp()) * 1000)::bigint );'
    );
    expect(fn).toContain(
      'IF OLD."not_valid_before" IS NOT NULL AND (NEW."not_valid_before" IS NULL OR NEW."not_valid_before" < OLD."not_valid_before") THEN'
    );
    expect(fn).toContain(
      "CONSTRAINT = 'oauth_clients_not_valid_before_forward_only'"
    );
    // The owner's switch is no suspension: it moves nothing.
    expect(fn).not.toContain('"enabled"');
  });

  it('moves the time to the commit with an update that names no "suspended", on a still-suspended row only', () => {
    const fn = statements[4];
    expect(fn).toContain('SET search_path = pg_catalog, pg_temp');
    expect(fn).toContain(
      'UPDATE public."oauth_clients" SET "not_valid_before" = GREATEST( "not_valid_before", floor(EXTRACT(EPOCH FROM clock_timestamp()) * 1000)::bigint ) WHERE "id" = NEW."id" AND "suspended";'
    );
    expect(fn).toContain('RETURN NULL;');
  });
});
