/**
 * Migration 0112 adds `realm_brand_logos` (#695): a realm's brand logos, at
 * most one per colour scheme, as the admin API stores them after it
 * re-encodes an upload. One new table, which the previous release never
 * reads or writes, with CHECKs that close its scheme and media type to the
 * lists the code exports and bound its dimensions, size and digest. The
 * rules are held against a real Postgres by
 * `realm-brand-logos.integration.test.ts`.
 */
import { readFileSync } from 'node:fs';
import path from 'node:path';

import { describe, expect, it } from 'vitest';

import { TABLE_GRANTS } from '../database-users/grants-map';
import {
  BRAND_LOGO_MAX_DIMENSION,
  BRAND_LOGO_MAX_STORED_BYTES,
  BRAND_LOGO_MEDIA_TYPES,
  BRAND_LOGO_SCHEMES,
} from './realm-brand-logos';

const DRIZZLE_DIR = path.resolve(__dirname, '..', '..', '..', 'drizzle');
const MIGRATION_TAG = '0112_realm_brand_logos';
const MIGRATION_IDX = 112;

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

const list = (values: readonly string[]) =>
  values.map((value) => `'${value}'`).join(', ');

describe('migration 0112 (the realm brand logos)', () => {
  const statements = statementsOf(MIGRATION_TAG);
  const create = statements[0] ?? '';

  it('is in the journal, after 0111', () => {
    const entry = journal.entries.find(
      (candidate) => candidate.tag === MIGRATION_TAG
    );
    expect(entry?.idx).toBe(MIGRATION_IDX);
    expect(journal.entries[MIGRATION_IDX - 1]?.tag).toBe(
      '0111_realm_policy_session_retention_columns'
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

  it('only adds its own table and the foreign key to its realm, which cascades', () => {
    expect(statements).toHaveLength(2);
    expect(create).toMatch(/^CREATE TABLE "realm_brand_logos" \(/);
    expect(statements[1]).toBe(
      'ALTER TABLE "realm_brand_logos" ADD CONSTRAINT "realm_brand_logos_realm_id_realms_id_fk" FOREIGN KEY ("realm_id") REFERENCES "public"."realms"("id") ON DELETE cascade ON UPDATE no action;'
    );
    expect(statements.join('\n')).not.toMatch(
      /^(DROP|UPDATE|DELETE|INSERT|TRUNCATE)\b|\bRENAME\b/m
    );
  });

  it('keeps one logo per realm and scheme, with its bytes, digest and time', () => {
    expect(create).toContain(
      'CONSTRAINT "realm_brand_logos_pk" PRIMARY KEY("realm_id","scheme")'
    );
    expect(create).toContain('"image" "bytea" NOT NULL');
    expect(create).toContain('"sha256" varchar(64) NOT NULL');
    expect(create).toContain(
      '"updated_at" bigint DEFAULT (EXTRACT(EPOCH FROM NOW())::bigint * 1000) NOT NULL'
    );
  });

  it('closes the scheme and the media type to the lists the code exports', () => {
    expect(create).toContain(
      `CONSTRAINT "realm_brand_logos_scheme_known" CHECK ("realm_brand_logos"."scheme" in (${list(BRAND_LOGO_SCHEMES)}))`
    );
    expect(create).toContain(
      `CONSTRAINT "realm_brand_logos_media_type_known" CHECK ("realm_brand_logos"."media_type" in (${list(BRAND_LOGO_MEDIA_TYPES)}))`
    );
    expect(BRAND_LOGO_SCHEMES).toEqual(['light', 'dark']);
    expect(BRAND_LOGO_MEDIA_TYPES).toEqual(['image/png']);
  });

  it('bounds the dimensions as the Interaction API’s Asset does, and the stored size at 1 MiB', () => {
    expect(BRAND_LOGO_MAX_DIMENSION).toBe(2048);
    expect(BRAND_LOGO_MAX_STORED_BYTES).toBe(1_048_576);
    expect(create).toContain(
      'CONSTRAINT "realm_brand_logos_dimensions" CHECK ("realm_brand_logos"."width" between 1 and 2048 and "realm_brand_logos"."height" between 1 and 2048)'
    );
    expect(create).toContain(
      'CONSTRAINT "realm_brand_logos_image_size" CHECK (octet_length("realm_brand_logos"."image") between 1 and 1048576)'
    );
    expect(create).toContain(
      `CONSTRAINT "realm_brand_logos_sha256_hex" CHECK ("realm_brand_logos"."sha256" ~ '^[0-9a-f]{64}$')`
    );
  });

  it('lets the admin role alone write the table', () => {
    expect(TABLE_GRANTS['realm_brand_logos']).toEqual({
      web: ['SELECT'],
      api: ['SELECT'],
      admin: ['SELECT', 'INSERT', 'UPDATE', 'DELETE'],
    });
  });
});
