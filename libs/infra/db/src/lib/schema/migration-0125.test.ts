/**
 * Migration 0125 adds the read behind the admin console's delivery history
 * (#1509): `event_deliveries_read_history`, a page of one webhook
 * subscription's deliveries with the type of each event, filtered by result
 * and by type. One new function that a release before this one never names, so
 * a rolling upgrade is safe. Its behaviour against a real Postgres is held by
 * `repositories/event-deliveries.integration.test.ts`.
 */
import { readFileSync } from 'node:fs';
import path from 'node:path';

import { describe, expect, it } from 'vitest';

import { FUNCTION_GRANTS, TABLE_GRANTS } from '../database-users/grants-map';
import { WEBHOOK_DELIVERY_WINDOW } from '../repositories/webhook-subscriptions.repository';

const DRIZZLE_DIR = path.resolve(__dirname, '..', '..', '..', 'drizzle');
const MIGRATION_TAG = '0125_webhook_delivery_history';
const MIGRATION_IDX = 125;
const READ_HISTORY =
  '"event_deliveries_read_history"(uuid, uuid, bigint, uuid, integer, text, text[])';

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

describe('migration 0125 (the webhook delivery history)', () => {
  const statements = statementsOf(MIGRATION_TAG);

  it('is in the journal, after 0124', () => {
    const entry = journal.entries.find(
      (candidate) => candidate.tag === MIGRATION_TAG
    );
    expect(entry?.idx).toBe(MIGRATION_IDX);
    expect(journal.entries[MIGRATION_IDX - 1]?.tag).toBe(
      '0124_upstream_provider_administration'
    );
  });

  it('creates one function PUBLIC cannot run, and touches nothing else', () => {
    expect(statements).toHaveLength(2);
    expect(statements[0]).toMatch(
      /^CREATE FUNCTION "event_deliveries_read_history"\(/
    );
    expect(statements[1]).toBe(
      `REVOKE ALL ON FUNCTION ${READ_HISTORY} FROM PUBLIC;`
    );
    expect(statements.join('\n')).not.toMatch(
      /\b(DROP|DELETE FROM|RENAME|ALTER|INSERT INTO|OR REPLACE)\b|^UPDATE\b/m
    );
  });

  it('reads the webhook deliveries of one subscription in one realm, as the owner', () => {
    const [read] = statements;
    expect(read).toMatch(/\bSTABLE\b/);
    expect(read).toContain('SECURITY DEFINER');
    expect(read).toContain('SET search_path = pg_catalog, pg_temp');
    expect(read).toContain(`d."destination_kind" = 'webhook'`);
    expect(read).toContain('d."destination_id" = p_subscription_id::text');
    expect(read).toContain('d."realm_id" = p_realm_id');
  });

  it('answers the type of each event and nothing else of it', () => {
    expect(statements[0]?.match(/\be\.(?:"\w+"|\*)/g)).toEqual([
      'e."type"',
      'e."type"',
      'e."id"',
    ]);
  });

  it('looks at one window of deliveries, and answers its last row whatever the filters say', () => {
    const [read] = statements;
    expect(read).toContain(`LIMIT ${WEBHOOK_DELIVERY_WINDOW}`);
    expect(read).toContain(
      `WHERE h."matches" OR h."place" = ${WEBHOOK_DELIVERY_WINDOW}`
    );
    expect(read).toContain(
      'LIMIT least(greatest(coalesce(p_limit, 0), 0), 1000)'
    );
    for (const filter of [
      '(p_status IS NULL OR w."status" = p_status)',
      '(p_event_types IS NULL OR e."type" = ANY (p_event_types))',
    ]) {
      expect(read).toContain(filter);
    }
  });

  it('is granted to admin alone, which still holds only INSERT on events', () => {
    expect(FUNCTION_GRANTS[READ_HISTORY]).toEqual(['admin']);
    expect(TABLE_GRANTS['events']?.admin).toEqual(['INSERT']);
  });
});
