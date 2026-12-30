/**
 * Migration 0128 (#903): the two indexes `admin_approvals` rows are removed
 * by, one for the purge of closed approvals and one for the cascade of a
 * realm's deletion to the approvals its accounts filed. It adds nothing else
 * and rewrites no row. That Postgres uses them is proven against a real
 * database by `repositories/admin-approvals.integration.test.ts`.
 */
import { readFileSync } from 'node:fs';
import path from 'node:path';

import { defined } from '@qauth-labs/shared-testing/defined';
import { getTableConfig, PgDialect } from 'drizzle-orm/pg-core';
import { describe, expect, it } from 'vitest';

import {
  ADMIN_APPROVAL_CLOSED_STATUSES,
  ADMIN_APPROVAL_OPEN_STATUSES,
  ADMIN_APPROVAL_STATUSES,
  adminApprovals,
} from './admin-approvals';

const DRIZZLE_DIR = path.resolve(__dirname, '..', '..', '..', 'drizzle');
const MIGRATION_TAG = '0128_admin_approvals_retention_indexes';
const MIGRATION_IDX = 128;

interface JournalEntry {
  idx: number;
  tag: string;
  when: number;
}

const journal: { entries: JournalEntry[] } = JSON.parse(
  readFileSync(path.join(DRIZZLE_DIR, 'meta/_journal.json'), 'utf8')
);

/** The migration's statements, split where drizzle-kit splits them, without comments. */
const statements = readFileSync(
  path.join(DRIZZLE_DIR, `${MIGRATION_TAG}.sql`),
  'utf8'
)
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

const list = (values: readonly string[]) =>
  values.map((value) => `'${value}'`).join(', ');

describe('migration 0128 (the indexes admin approvals are removed by)', () => {
  it('is in the journal, after 0127, and chains its snapshot from it', () => {
    const entry = journal.entries.find(
      (candidate) => candidate.tag === MIGRATION_TAG
    );
    expect(entry?.idx).toBe(MIGRATION_IDX);
    expect(journal.entries[MIGRATION_IDX - 1]?.tag).toBe(
      '0127_realm_keys_and_sessions'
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

  it('adds the two indexes and nothing else', () => {
    expect(statements).toEqual([
      'CREATE INDEX "idx_admin_approvals_requester_realm" ON "admin_approvals" USING btree ("requester_realm_id");',
      `CREATE INDEX "idx_admin_approvals_closed_expiry" ON "admin_approvals" USING btree ("expires_at") WHERE "admin_approvals"."status" in (${list(ADMIN_APPROVAL_CLOSED_STATUSES)});`,
    ]);
  });

  it('holds each approval in exactly one of the two expiry indexes, by its status', () => {
    expect(
      [
        ...ADMIN_APPROVAL_OPEN_STATUSES,
        ...ADMIN_APPROVAL_CLOSED_STATUSES,
      ].sort()
    ).toEqual([...ADMIN_APPROVAL_STATUSES].sort());
    const predicateOf = (name: string) => {
      const where = getTableConfig(adminApprovals).indexes.find(
        (index) => index.config.name === name
      )?.config.where;
      return where === undefined
        ? undefined
        : new PgDialect().sqlToQuery(where).sql;
    };
    expect(predicateOf('idx_admin_approvals_open_expiry')).toBe(
      `"admin_approvals"."status" in (${list(ADMIN_APPROVAL_OPEN_STATUSES)})`
    );
    expect(predicateOf('idx_admin_approvals_closed_expiry')).toBe(
      `"admin_approvals"."status" in (${list(ADMIN_APPROVAL_CLOSED_STATUSES)})`
    );
  });

  it('gives every foreign key of the table an index that starts with it', () => {
    const { foreignKeys, indexes } = getTableConfig(adminApprovals);
    const leading = indexes.map((index) => {
      const [first] = index.config.columns;
      return first !== undefined && 'name' in first ? first.name : undefined;
    });
    for (const key of foreignKeys) {
      expect(leading).toContain(defined(key.reference().columns[0]).name);
    }
  });
});
