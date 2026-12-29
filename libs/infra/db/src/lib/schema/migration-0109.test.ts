/**
 * Migration 0109 marks where each authorization code was issued (#664;
 * ADR-017 Decision 10): `authorization_codes.issued_via`, `authorize` by
 * default, and `challenge_redirect_uri`. A code of the authorization challenge
 * endpoint names no redirect URI, and may carry no PKCE challenge when its
 * client's operator switched PKCE off, so both columns lose NOT NULL; three
 * CHECKs, not validated, keep every browser code naming its redirect URI and
 * PKCE-bound. Nothing is rewritten, and the previous release, which never
 * names the new columns, keeps working during a rolling upgrade.
 */
import { readFileSync } from 'node:fs';
import path from 'node:path';

import { getTableConfig } from 'drizzle-orm/pg-core';
import { describe, expect, it } from 'vitest';

import { authorizationCodes } from './tokens';

const DRIZZLE_DIR = path.resolve(__dirname, '..', '..', '..', 'drizzle');
const MIGRATION_TAG = '0109_authorization_code_issued_via';
const MIGRATION_IDX = 109;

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

describe('migration 0109 (where an authorization code was issued)', () => {
  const statements = statementsOf(MIGRATION_TAG);

  it('is in the journal, after 0108', () => {
    const entry = journal.entries.find(
      (candidate) => candidate.tag === MIGRATION_TAG
    );
    expect(entry?.idx).toBe(MIGRATION_IDX);
    expect(journal.entries[MIGRATION_IDX - 1]?.tag).toBe(
      '0108_device_code_grant'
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

  it('adds the type, two columns, relaxes two, and adds three CHECKs not validated, and nothing else', () => {
    expect(statements).toEqual([
      `CREATE TYPE "public"."authorization_code_issued_via" AS ENUM('authorize', 'authorization_challenge');`,
      `ALTER TABLE "authorization_codes" ADD COLUMN "issued_via" "authorization_code_issued_via" DEFAULT 'authorize' NOT NULL;`,
      `ALTER TABLE "authorization_codes" ADD COLUMN "challenge_redirect_uri" text;`,
      `ALTER TABLE "authorization_codes" ALTER COLUMN "redirect_uri" DROP NOT NULL;`,
      `ALTER TABLE "authorization_codes" ALTER COLUMN "code_challenge" DROP NOT NULL;`,
      `ALTER TABLE "authorization_codes" ALTER COLUMN "code_challenge_method" DROP NOT NULL;`,
      `ALTER TABLE "authorization_codes" ADD CONSTRAINT "authorization_codes_redirect_uri_issued_via" CHECK (("authorization_codes"."issued_via" = 'authorization_challenge') = ("authorization_codes"."redirect_uri" IS NULL)) NOT VALID;`,
      `ALTER TABLE "authorization_codes" ADD CONSTRAINT "authorization_codes_challenge_redirect_uri_challenge_only" CHECK ("authorization_codes"."challenge_redirect_uri" IS NULL OR "authorization_codes"."issued_via" = 'authorization_challenge') NOT VALID;`,
      `ALTER TABLE "authorization_codes" ADD CONSTRAINT "authorization_codes_browser_code_pkce" CHECK ("authorization_codes"."code_challenge" IS NOT NULL OR "authorization_codes"."issued_via" = 'authorization_challenge') NOT VALID;`,
      `ALTER TABLE "authorization_codes" ADD CONSTRAINT "authorization_codes_code_challenge_method_paired" CHECK (("authorization_codes"."code_challenge" IS NULL) = ("authorization_codes"."code_challenge_method" IS NULL)) NOT VALID;`,
    ]);
    expect(statements.join('\n')).not.toMatch(
      /\b(DROP (?!NOT NULL)|UPDATE|DELETE|INSERT|RENAME)/
    );
  });

  it('is what the schema declares', () => {
    const config = getTableConfig(authorizationCodes);
    const column = (name: string) =>
      config.columns.find((candidate) => candidate.name === name);
    expect(column('issued_via')).toMatchObject({
      notNull: true,
      default: 'authorize',
    });
    expect(column('challenge_redirect_uri')).toMatchObject({
      notNull: false,
      hasDefault: false,
    });
    expect(column('redirect_uri')?.notNull).toBe(false);
    expect(column('code_challenge')?.notNull).toBe(false);
    expect(column('code_challenge_method')).toMatchObject({
      notNull: false,
      default: 'S256',
    });
    expect(config.checks.map((candidate) => candidate.name)).toEqual(
      expect.arrayContaining([
        'authorization_codes_redirect_uri_issued_via',
        'authorization_codes_challenge_redirect_uri_challenge_only',
        'authorization_codes_browser_code_pkce',
        'authorization_codes_code_challenge_method_paired',
      ])
    );
  });
});
