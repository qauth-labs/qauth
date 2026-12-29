/**
 * Migration 0110 lets a sign-in at the authorization challenge endpoint leave
 * a logout-only session (#665; ADR-017 Decision 10, amended 2026-12-18):
 * `sessions_kind_valid` takes `app_sign_in`. Postgres cannot widen a CHECK in
 * place, so it is dropped and added again, not validated, with a superset of
 * its values in the same transaction; nothing is rewritten, and a release
 * before this one, which never writes the new kind, keeps working during a
 * rolling upgrade.
 */
import { readFileSync } from 'node:fs';
import path from 'node:path';

import { getTableConfig } from 'drizzle-orm/pg-core';
import { describe, expect, it } from 'vitest';

import { SESSION_KINDS, sessions } from './sessions';

const DRIZZLE_DIR = path.resolve(__dirname, '..', '..', '..', 'drizzle');
const MIGRATION_TAG = '0110_app_sign_in_sessions';
const MIGRATION_IDX = 110;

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

describe('migration 0110 (the logout-only session of an app sign-in)', () => {
  const statements = statementsOf(MIGRATION_TAG);

  it('is in the journal, after 0109', () => {
    const entry = journal.entries.find(
      (candidate) => candidate.tag === MIGRATION_TAG
    );
    expect(entry?.idx).toBe(MIGRATION_IDX);
    expect(journal.entries[MIGRATION_IDX - 1]?.tag).toBe(
      '0109_authorization_code_issued_via'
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

  it('widens the kind CHECK, not validated, with a superset of its values, and does nothing else', () => {
    expect(statements).toEqual([
      `ALTER TABLE "sessions" DROP CONSTRAINT "sessions_kind_valid";`,
      `ALTER TABLE "sessions" ADD CONSTRAINT "sessions_kind_valid" CHECK ("sessions"."kind" IN ('browser', 'registration', 'reset', 'app_sign_in')) NOT VALID;`,
    ]);
    expect(statements.join('\n')).not.toMatch(
      /\b(UPDATE|DELETE|INSERT|RENAME)\b/
    );
  });

  it('is what the schema declares', () => {
    expect(SESSION_KINDS).toEqual([
      'browser',
      'registration',
      'reset',
      'app_sign_in',
    ]);
    const check = getTableConfig(sessions).checks.find(
      (candidate) => candidate.name === 'sessions_kind_valid'
    );
    expect(check).toBeDefined();
  });
});
