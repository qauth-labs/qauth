/**
 * Migration 0115 adds what the admin console's event viewers read (#706):
 * `events_read_page` with thirteen arguments, 0084's read with the filters
 * by actor, request address, target and end time, and `events_oldest_kept`,
 * the oldest event each category of a realm keeps. Two new functions that a
 * release before this one never names, beside 0084's read, which it leaves
 * as it is for that release's nodes: nothing is rewritten, and a rolling
 * upgrade is safe. Their behaviour against a real Postgres is held by
 * `repositories/event-stream.integration.test.ts`.
 */
import { readFileSync } from 'node:fs';
import path from 'node:path';

import { describe, expect, it } from 'vitest';

import { FUNCTION_GRANTS, TABLE_GRANTS } from '../database-users/grants-map';

const DRIZZLE_DIR = path.resolve(__dirname, '..', '..', '..', 'drizzle');
const MIGRATION_TAG = '0115_event_viewer_reads';
const MIGRATION_IDX = 115;
const READ_PAGE =
  '"events_read_page"(uuid, xid8, bigint, integer, text[], text, text, text, bigint, text, text, text, bigint)';
const READ_PAGE_0084 =
  '"events_read_page"(uuid, xid8, bigint, integer, text[], text, text, text, bigint)';
const OLDEST_KEPT = '"events_oldest_kept"(uuid)';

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
    .filter((statement) => statement !== '');
}

describe('migration 0115 (the event viewers’ reads)', () => {
  const statements = statementsOf(MIGRATION_TAG);

  it('is in the journal, after 0114', () => {
    const entry = journal.entries.find(
      (candidate) => candidate.tag === MIGRATION_TAG
    );
    expect(entry?.idx).toBe(MIGRATION_IDX);
    expect(journal.entries[MIGRATION_IDX - 1]?.tag).toBe('0114_realm_scopes');
  });

  it('creates two functions PUBLIC cannot run, and touches nothing else', () => {
    expect(statements).toHaveLength(4);
    expect(statements[0]).toMatch(/^CREATE FUNCTION "events_read_page"\(/);
    expect(statements[1]).toBe(
      `REVOKE ALL ON FUNCTION ${READ_PAGE} FROM PUBLIC;`
    );
    expect(statements[2]).toMatch(
      /^CREATE FUNCTION "events_oldest_kept"\(p_realm_id uuid\)/
    );
    expect(statements[3]).toBe(
      `REVOKE ALL ON FUNCTION ${OLDEST_KEPT} FROM PUBLIC;`
    );
    // 0084's read stays for the release before this one: nothing is replaced or dropped.
    expect(statements.join('\n')).not.toMatch(
      /\b(DROP|DELETE FROM|RENAME|ALTER|INSERT INTO|OR REPLACE)\b|^UPDATE\b/m
    );
  });

  it('reads as 0084 does: one realm below its own horizon, in a window of 5000 rows, as the owner', () => {
    const page = statements[0];
    expect(page).toMatch(/\bSTABLE\b/);
    expect(page).toContain('SECURITY DEFINER');
    expect(page).toContain('SET search_path = pg_catalog, pg_temp');
    expect(page).toContain('RETURNS SETOF public."events"');
    expect(page).toContain('w."realm_id" = p_realm_id');
    expect(page).toContain(
      'AND (w."xid", w."seq") > (p_after_xid, p_after_seq)'
    );
    expect(page).toContain(
      'AND w."xid" < pg_snapshot_xmin(pg_current_snapshot())'
    );
    expect(page).toContain('LIMIT 5000');
    expect(page).toContain('ORDER BY e."xid", e."seq"');
    expect(page).toContain(
      'LIMIT least(greatest(coalesce(p_limit, 0), 0), 1000)'
    );
    // Every filter of 0084, then the four new ones, each skipped when NULL.
    for (const filter of [
      '(p_types IS NULL OR e."type" = ANY (p_types))',
      '(p_category IS NULL OR e."category" = p_category)',
      '(p_subject_id IS NULL OR e."subject_id" = p_subject_id)',
      '(p_client_id IS NULL OR e."client_id" = p_client_id)',
      '(p_from_time IS NULL OR e."time" >= p_from_time)',
      '(p_actor_id IS NULL OR e."actor_id" = p_actor_id)',
      '(p_to_time IS NULL OR e."time" < p_to_time)',
    ]) {
      expect(page).toContain(filter);
    }
    // An address is compared as one, and a stored value that is none matches nothing.
    expect(page).toMatch(
      /WHEN pg_input_is_valid\(e\."request_ip", 'inet'\)\s+THEN e\."request_ip"::inet = p_request_ip::inet\s+ELSE false/
    );
    // A target is an admin event's alone.
    expect(page).toContain(
      `e."category" = 'admin'\n         AND ((e."data" -> 'target' ->> 'id') = p_target_id OR e."subject_id" = p_target_id)`
    );
  });

  it('answers the oldest event of each category of one realm, as the owner', () => {
    const oldest = statements[2];
    expect(oldest).toMatch(/\bSTABLE\b/);
    expect(oldest).toContain('SECURITY DEFINER');
    expect(oldest).toContain('SET search_path = pg_catalog, pg_temp');
    expect(oldest).toContain('RETURNS TABLE ("category" text, "time" bigint)');
    expect(oldest).toContain('min(e."time")');
    expect(oldest).toContain('e."realm_id" = p_realm_id');
    expect(oldest).toContain(
      `FROM (VALUES ('user'::text), ('admin'::text)) AS c("category")`
    );
  });

  it('is granted to admin alone, which still holds only INSERT on events', () => {
    expect(FUNCTION_GRANTS[READ_PAGE]).toEqual(['admin']);
    expect(FUNCTION_GRANTS[OLDEST_KEPT]).toEqual(['admin']);
    expect(FUNCTION_GRANTS[READ_PAGE_0084]).toEqual(['admin']);
    expect(TABLE_GRANTS['events']?.admin).toEqual(['INSERT']);
  });
});
