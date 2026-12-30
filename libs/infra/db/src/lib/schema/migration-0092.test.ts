/**
 * Migration 0092 gives a client its own introspection budget (#750):
 * `oauth_clients.introspection_rate_limit`, a nullable column with no
 * default, so Postgres adds it without rewriting the table, every existing
 * client takes the deployment's `INTROSPECT_CLIENT_RATE_LIMIT`, and a release
 * before this one keeps writing clients during a rolling upgrade. The admin
 * API writes it, and `/oauth/introspect` counts an authenticated client's
 * calls against it.
 */
import { readFileSync } from 'node:fs';
import path from 'node:path';

import { defined } from '@qauth-labs/shared-testing/defined';
import { getTableConfig } from 'drizzle-orm/pg-core';
import { describe, expect, it } from 'vitest';

import { oauthClients } from './core';

const DRIZZLE_DIR = path.resolve(__dirname, '..', '..', '..', 'drizzle');
const MIGRATION_TAG = '0092_oauth_clients_introspection_rate_limit';
const MIGRATION_IDX = 92;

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

describe('migration 0092 (a client’s own introspection budget)', () => {
  const statements = statementsOf(MIGRATION_TAG);

  it('is in the journal, after 0091', () => {
    const entry = journal.entries.find(
      (candidate) => candidate.tag === MIGRATION_TAG
    );
    expect(entry?.idx).toBe(MIGRATION_IDX);
    expect(journal.entries[MIGRATION_IDX - 1]?.tag).toBe(
      '0091_realm_keys_one_active_per_set'
    );
  });

  it('adds one nullable column with no default, and touches no row', () => {
    expect(statements[0]).toBe(
      'ALTER TABLE "oauth_clients" ADD COLUMN "introspection_rate_limit" integer;'
    );
    expect(statements.join('\n')).not.toMatch(
      /\b(DROP|UPDATE|DELETE|INSERT|RENAME|DEFAULT)\b/
    );
    expect(statements.join('\n')).not.toContain('NOT NULL');
  });

  it('bounds it with a CHECK the schema holds, not validated against the rows already there', () => {
    expect(statements).toHaveLength(2);
    const name =
      /^ALTER TABLE "oauth_clients" ADD CONSTRAINT "([a-z_]+)" CHECK \(/.exec(
        defined(statements[1])
      )?.[1];
    expect(name).toBe('oauth_clients_introspection_rate_limit_bounds');
    expect(
      getTableConfig(oauthClients).checks.map((check) => check.name)
    ).toContain(name);
    expect(statements[1]).toContain('BETWEEN 1 AND 1000000');
    // Every row already there reads NULL: no scan holds the table's lock.
    expect(statements[1]).toMatch(/\) NOT VALID;$/);
  });
});
