/**
 * Migration 0103 adds the upstream provider a sign-in went through to the
 * browser session, the authorization code and the refresh family (#1176;
 * ADR-017, the `upstream` step): `sessions.upstream`,
 * `authorization_codes.upstream` and `refresh_tokens.upstream`. Three
 * nullable columns with no default and their CHECKs, not validated, after
 * the locks in the mint's order, so every existing row reads NULL and an
 * earlier release, which never names the columns, keeps working during a
 * rolling upgrade.
 */
import { readFileSync } from 'node:fs';
import path from 'node:path';

import { getTableConfig } from 'drizzle-orm/pg-core';
import { describe, expect, it } from 'vitest';

import { sessions } from './sessions';
import { authorizationCodes, refreshTokens } from './tokens';

const DRIZZLE_DIR = path.resolve(__dirname, '..', '..', '..', 'drizzle');
const MIGRATION_TAG = '0103_upstream_sign_in';
const MIGRATION_IDX = 103;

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

describe('migration 0103 (the upstream provider of a sign-in)', () => {
  const statements = statementsOf(MIGRATION_TAG);

  it('is in the journal, after 0102', () => {
    const entry = journal.entries.find(
      (candidate) => candidate.tag === MIGRATION_TAG
    );
    expect(entry?.idx).toBe(MIGRATION_IDX);
    expect(journal.entries[MIGRATION_IDX - 1]?.tag).toBe('0102_client_secrets');
  });

  it('locks sessions, then codes, then refresh tokens: the order the code mint and a redemption write them', () => {
    expect(statements.slice(0, 3)).toEqual([
      'LOCK TABLE "sessions" IN ACCESS EXCLUSIVE MODE;',
      'LOCK TABLE "authorization_codes" IN ACCESS EXCLUSIVE MODE;',
      'LOCK TABLE "refresh_tokens" IN ACCESS EXCLUSIVE MODE;',
    ]);
  });

  it('adds three nullable columns with no default, and their CHECKs not validated, and nothing else', () => {
    expect(statements.slice(3)).toEqual([
      'ALTER TABLE "sessions" ADD COLUMN "upstream" text;',
      'ALTER TABLE "authorization_codes" ADD COLUMN "upstream" text;',
      'ALTER TABLE "refresh_tokens" ADD COLUMN "upstream" text;',
      `ALTER TABLE "sessions" ADD CONSTRAINT "sessions_upstream_form" CHECK ("sessions"."upstream" IS NULL OR "sessions"."upstream" ~ '^[a-z][a-z0-9_]{0,62}$') NOT VALID;`,
      `ALTER TABLE "authorization_codes" ADD CONSTRAINT "authorization_codes_upstream_valid" CHECK ("authorization_codes"."upstream" IS NULL OR ("authorization_codes"."auth_time" IS NOT NULL AND "authorization_codes"."upstream" ~ '^[a-z][a-z0-9_]{0,62}$')) NOT VALID;`,
      `ALTER TABLE "refresh_tokens" ADD CONSTRAINT "refresh_tokens_upstream_valid" CHECK ("refresh_tokens"."upstream" IS NULL OR ("refresh_tokens"."auth_time" IS NOT NULL AND "refresh_tokens"."upstream" ~ '^[a-z][a-z0-9_]{0,62}$')) NOT VALID;`,
    ]);
    expect(statements.join('\n')).not.toMatch(
      /\b(DROP|UPDATE|DELETE|INSERT|RENAME|DEFAULT)\b/
    );
  });

  it('is what the schema declares', () => {
    for (const [table, check] of [
      [sessions, 'sessions_upstream_form'],
      [authorizationCodes, 'authorization_codes_upstream_valid'],
      [refreshTokens, 'refresh_tokens_upstream_valid'],
    ] as const) {
      const config = getTableConfig(table);
      const column = config.columns.find(
        (candidate) => candidate.name === 'upstream'
      );
      expect(column?.notNull).toBe(false);
      expect(column?.hasDefault).toBe(false);
      expect(config.checks.map((candidate) => candidate.name)).toContain(check);
    }
  });
});
