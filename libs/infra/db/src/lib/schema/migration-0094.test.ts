/**
 * Migration 0094 adds the delivery history (#538): `event_delivery_attempts`,
 * one row per attempt of a delivery, an index on `event_deliveries` for a
 * destination's history, `webhook_subscriptions_record_delivery`, through
 * which the delivery role counts a webhook subscription's failed events and
 * disables it, without an UPDATE grant on the table,
 * `event_deliveries_redeliver`, through which an admin sends a finished
 * webhook delivery again, without one either, and
 * `events_append_webhook_subscription_disabled`, through which the delivery
 * role writes the event of a subscription it disabled, without an INSERT
 * grant on `events`. A new, empty table, an index
 * and functions a release before this one never names, so nothing is
 * rewritten and a rolling upgrade is safe. Their behaviour against a real
 * Postgres is held by `repositories/event-deliveries.integration.test.ts` and
 * the auth server's webhook suites.
 */
import { readFileSync } from 'node:fs';
import path from 'node:path';

import { defined } from '@qauth-labs/shared-testing/defined';
import { getTableConfig } from 'drizzle-orm/pg-core';
import { describe, expect, it } from 'vitest';

import { eventDeliveryAttempts } from './event-deliveries';

const DRIZZLE_DIR = path.resolve(__dirname, '..', '..', '..', 'drizzle');
const MIGRATION_TAG = '0094_event_delivery_attempts';
const MIGRATION_IDX = 94;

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

describe('migration 0094 (the delivery history and the sender’s failure count)', () => {
  const statements = statementsOf(MIGRATION_TAG);

  it('is in the journal, after 0093', () => {
    const entry = journal.entries.find(
      (candidate) => candidate.tag === MIGRATION_TAG
    );
    expect(entry?.idx).toBe(MIGRATION_IDX);
    expect(journal.entries[MIGRATION_IDX - 1]?.tag).toBe(
      '0093_admin_approver_functions'
    );
  });

  it('creates one table, its foreign key, two indexes and two functions, and rewrites nothing', () => {
    expect(statements).toHaveLength(10);
    expect(statements[0]).toMatch(/^CREATE TABLE "event_delivery_attempts" \(/);
    expect(statements[1]).toMatch(
      /^ALTER TABLE "event_delivery_attempts" ADD CONSTRAINT "event_delivery_attempts_delivery_id_event_deliveries_id_fk" FOREIGN KEY \("delivery_id"\) REFERENCES "public"\."event_deliveries"\("id"\) ON DELETE cascade/
    );
    expect(statements[2]).toMatch(
      /^CREATE INDEX "idx_event_delivery_attempts_delivery"/
    );
    expect(statements[3]).toMatch(
      /^CREATE INDEX "idx_event_deliveries_destination_history" ON "event_deliveries"/
    );
    expect(statements[4]).toMatch(
      /^CREATE FUNCTION "webhook_subscriptions_record_delivery"\(/
    );
    expect(statements[5]).toBe(
      'REVOKE ALL ON FUNCTION "webhook_subscriptions_record_delivery"(uuid, uuid, boolean, bigint, integer) FROM PUBLIC;'
    );
    expect(statements[6]).toMatch(
      /^CREATE FUNCTION "event_deliveries_redeliver"\(/
    );
    expect(statements[7]).toBe(
      'REVOKE ALL ON FUNCTION "event_deliveries_redeliver"(uuid, uuid, uuid, bigint) FROM PUBLIC;'
    );
    expect(statements[8]).toMatch(
      /^CREATE FUNCTION "events_append_webhook_subscription_disabled"\(/
    );
    expect(statements[9]).toBe(
      'REVOKE ALL ON FUNCTION "events_append_webhook_subscription_disabled"(uuid, uuid, varchar, varchar, bigint, varchar, varchar, jsonb, varchar, varchar, varchar, varchar, varchar, varchar, jsonb, smallint, bytea, bytea) FROM PUBLIC;'
    );
    const outsideTheFunctions = statements
      .filter((_statement, index) => index !== 4 && index !== 6 && index !== 8)
      .join('\n');
    expect(outsideTheFunctions).not.toMatch(
      /\b(DROP|DELETE FROM|INSERT INTO|RENAME|TRUNCATE)\b|^UPDATE\b/m
    );
  });

  it('runs the function as its owner, with a pinned search path, writing only the sender’s columns', () => {
    const fn = defined(statements[4]);
    expect(fn).toContain('SECURITY DEFINER');
    expect(fn).toContain('SET search_path = pg_catalog, pg_temp');
    const written = [...fn.matchAll(/"([a-z_]+)" = /g)].map(
      (match) => match[1]
    );
    expect(new Set(written)).toEqual(
      new Set([
        'consecutive_failures',
        'failure_count',
        'last_failure_at',
        'enabled',
        'disabled_reason',
        'version',
        'updated_at',
        // The WHERE clauses: which row, never a write.
        'realm_id',
        'id',
      ])
    );
    expect(fn).not.toMatch(/"url"|"secret_ref"|"event_types"|"categories"/);
    expect(fn).not.toMatch(/"enabled" = true/);
  });

  it('moves only a finished webhook delivery of the named realm and subscription back to pending', () => {
    const fn = defined(statements[6]);
    expect(fn).toContain('SECURITY DEFINER');
    expect(fn).toContain('SET search_path = pg_catalog, pg_temp');
    expect(fn).toContain(`d."destination_kind" = 'webhook'`);
    expect(fn).toContain('d."realm_id" = p_realm_id');
    expect(fn).toContain('d."destination_id" = p_subscription_id::text');
    expect(fn).toContain(`d."status" IN ('delivered', 'failed')`);
    const set = fn.slice(fn.indexOf(' SET '), fn.indexOf(' WHERE '));
    expect(
      [...set.matchAll(/"([a-z_]+)" = /g)].map((match) => match[1])
    ).toEqual([
      'status',
      'attempt_count',
      'next_attempt_at',
      'locked_until',
      'finished_at',
      'updated_at',
    ]);
  });

  it('appends only the disable event of a subscription the calling transaction disabled', () => {
    const fn = statements[8];
    expect(fn).toContain('SECURITY DEFINER');
    expect(fn).toContain('SET search_path = pg_catalog, pg_temp');
    // The subscription: of the event's realm, disabled for failures, by this transaction.
    expect(fn).toContain('s."realm_id" = p_realm_id');
    expect(fn).toContain(`s."disabled_reason" = 'consecutive_failures'`);
    expect(fn).toContain(
      `s."xmin"::text = (pg_current_xact_id()::text::bigint % 4294967296)::text`
    );
    // The event: this one type, a system actor, no request, the data the count left.
    expect(fn).toContain(
      `p_type IS DISTINCT FROM 'urn:qauth:event:webhook.subscription_disabled:v1-rc.0'`
    );
    expect(fn).toContain(`p_category IS DISTINCT FROM 'admin'`);
    expect(fn).toContain(`p_actor_type IS DISTINCT FROM 'system'`);
    for (const column of [
      'p_actor_id',
      'p_actor_delegation_chain',
      'p_client_id',
      'p_request_id',
      'p_request_ip',
      'p_request_user_agent',
    ]) {
      expect(fn, column).toContain(`${column} IS NOT NULL`);
    }
    expect(fn).toContain(
      `jsonb_build_object('reason', 'consecutive_failures', 'consecutiveFailures', v_failures)`
    );
    expect(fn).toMatch(/INSERT INTO public\."events" \(/);
    expect(fn).not.toMatch(/"xid"|"seq"/);
  });

  it('keeps no request, header, signature or whole answer: only an excerpt of the answer', () => {
    const columns = getTableConfig(eventDeliveryAttempts).columns.map(
      (column) => column.name
    );
    expect(columns).toEqual([
      'id',
      'delivery_id',
      'attempt',
      'result',
      'status_code',
      'error_class',
      'response_excerpt',
      'started_at',
      'finished_at',
    ]);
    expect(statements[0]).toContain('"response_excerpt" varchar(256)');
  });
});
