/**
 * Migration 0118 (#689): the `user_devices` table of device recognition, and
 * the three SECURITY DEFINER reads the account security log makes of the
 * event store on `api`, which holds no `SELECT` on `events`. A new table and
 * three new functions: nothing is rewritten. Their behaviour against a real
 * Postgres is held by `repositories/security-log.integration.test.ts`.
 */
import { readFileSync } from 'node:fs';
import path from 'node:path';

import { getTableConfig } from 'drizzle-orm/pg-core';
import { describe, expect, it } from 'vitest';

import { FUNCTION_GRANTS, TABLE_GRANTS } from '../database-users/grants-map';
import { USER_DEVICES_MAX_PER_USER, userDevices } from './user-devices';

const DRIZZLE_DIR = path.resolve(__dirname, '..', '..', '..', 'drizzle');
const MIGRATION_TAG = '0118_user_devices_security_log';
const MIGRATION_IDX = 118;

const PAGE =
  '"events_security_log_page"(uuid, text, jsonb, bigint, bigint, uuid, integer)';
const ENTRY = '"events_security_log_entry"(uuid, text, uuid)';
const REPORTED = '"events_security_log_reported"(uuid, text, text, text[])';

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

describe('migration 0118 (device records and the security log reads)', () => {
  const statements = statementsOf(MIGRATION_TAG);
  const functionOf = (name: string) =>
    statements.find((statement) =>
      statement.startsWith(`CREATE FUNCTION "${name}"(`)
    ) ?? '';

  it('is in the journal, after 0117', () => {
    const entry = journal.entries.find(
      (candidate) => candidate.tag === MIGRATION_TAG
    );
    expect(entry?.idx).toBe(MIGRATION_IDX);
    expect(journal.entries[MIGRATION_IDX - 1]?.tag).toBe('0117_token_mappers');
  });

  it('creates a table, its keys and indexes, and three functions PUBLIC cannot run', () => {
    expect(statements[0]).toMatch(/^CREATE TABLE "user_devices" \(/);
    expect(statements).toContain(`REVOKE ALL ON FUNCTION ${PAGE} FROM PUBLIC;`);
    expect(statements).toContain(
      `REVOKE ALL ON FUNCTION ${ENTRY} FROM PUBLIC;`
    );
    expect(statements).toContain(
      `REVOKE ALL ON FUNCTION ${REPORTED} FROM PUBLIC;`
    );
    expect(statements).toHaveLength(12);
    // Nothing that exists is changed, replaced or dropped.
    expect(statements.join('\n')).not.toMatch(
      /\b(DROP|DELETE FROM|RENAME|INSERT INTO|OR REPLACE)\b|^UPDATE\b/m
    );
    for (const statement of statements.filter((candidate) =>
      candidate.startsWith('ALTER')
    )) {
      expect(statement).toMatch(/^ALTER TABLE "user_devices" ADD CONSTRAINT /);
    }
  });

  it('keys a device by its hash per account, under the account’s realm, deleted with it', () => {
    const config = getTableConfig(userDevices);
    expect(config.foreignKeys.map((key) => key.getName())).toEqual(
      expect.arrayContaining(['user_devices_user_realm_fk'])
    );
    expect(config.indexes.map((index) => index.config.name)).toEqual(
      expect.arrayContaining([
        'idx_user_devices_user_device_unique',
        'idx_user_devices_user_last_seen',
        'idx_user_devices_realm_id',
      ])
    );
    expect(config.checks.map((check) => check.name)).toEqual(
      expect.arrayContaining([
        'user_devices_device_hash_sha256',
        'user_devices_seen_in_order',
      ])
    );
    expect(statements).toContain(
      'ALTER TABLE "user_devices" ADD CONSTRAINT "user_devices_user_realm_fk" FOREIGN KEY ("user_id","realm_id") REFERENCES "public"."users"("id","realm_id") ON DELETE cascade ON UPDATE no action;'
    );
    expect(USER_DEVICES_MAX_PER_USER).toBeGreaterThan(0);
  });

  it('reads one account’s own user events of one realm, newest first, at most 1000, as the owner', () => {
    const page = functionOf('events_security_log_page');
    expect(page).toMatch(/\bSTABLE\b/);
    expect(page).toContain('SECURITY DEFINER');
    expect(page).toContain('SET search_path = pg_catalog, pg_temp');
    expect(page).toContain('RETURNS SETOF public."events"');
    for (const condition of [
      'e."subject_id" = p_user_id',
      `e."subject_type" = 'user'`,
      'e."realm_id" = p_realm_id',
      `e."category" = 'user'`,
      'e."time" >= p_from_time',
      'OR (e."time", e."id") < (p_before_time, p_before_id)',
      `e."type" = m."match" ->> 'type'`,
      `OR e."data" @> (m."match" -> 'data')`,
      'ORDER BY e."time" DESC, e."id" DESC',
      'LIMIT least(greatest(coalesce(p_limit, 0), 0), 1000)',
    ]) {
      expect(page).toContain(condition);
    }
  });

  it('finds an entry only among the account’s own user events', () => {
    const entry = functionOf('events_security_log_entry');
    expect(entry).toContain('SECURITY DEFINER');
    expect(entry).toContain('SET search_path = pg_catalog, pg_temp');
    for (const condition of [
      'e."id" = p_event_id',
      'e."realm_id" = p_realm_id',
      `e."subject_type" = 'user'`,
      'e."subject_id" = p_user_id',
      `e."category" = 'user'`,
    ]) {
      expect(entry).toContain(condition);
    }
  });

  it('answers only which of the given sessions the account reported', () => {
    const reported = functionOf('events_security_log_reported');
    expect(reported).toContain('SECURITY DEFINER');
    expect(reported).toContain('SET search_path = pg_catalog, pg_temp');
    expect(reported).toContain('RETURNS TABLE ("sid" text)');
    expect(reported).toContain('e."subject_id" = p_user_id');
    expect(reported).toContain('e."type" = p_report_type');
    expect(reported).toContain(`(e."data" ->> 'sid') = ANY (p_sids)`);
  });

  it('gives the reads to api alone, which still holds only INSERT on events, and the table to web', () => {
    expect(FUNCTION_GRANTS[PAGE]).toEqual(['api']);
    expect(FUNCTION_GRANTS[ENTRY]).toEqual(['api']);
    expect(FUNCTION_GRANTS[REPORTED]).toEqual(['api']);
    expect(TABLE_GRANTS['events']?.api).toEqual(['INSERT']);
    expect(TABLE_GRANTS['user_devices']).toEqual({
      web: ['SELECT', 'INSERT', 'UPDATE', 'DELETE'],
    });
  });
});
