/**
 * Migration 0122 gives the admin API's user list and read the format of a
 * password hash an import took over (#1342), as the admin role, which reads no
 * `credential_data`: the format's name and nothing else of the hash. Its
 * behaviour against a real Postgres is held by
 * `repositories/imported-password-hashes.integration.test.ts`.
 */
import { readFileSync } from 'node:fs';
import path from 'node:path';

import { describe, expect, it } from 'vitest';

import { COLUMN_GRANTS, FUNCTION_GRANTS } from '../database-users/grants-map';

const DRIZZLE_DIR = path.resolve(__dirname, '..', '..', '..', 'drizzle');
const MIGRATION_TAG = '0122_user_credentials_imported_hash_formats';
const MIGRATION_IDX = 122;
const SIGNATURE = '"user_credentials_imported_hash_formats"(uuid, uuid[])';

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
  .filter((statement) => statement !== '');

describe('migration 0122 (the format of an imported password hash)', () => {
  const read = statements[0] ?? '';

  it('is in the journal, after 0121', () => {
    const entry = journal.entries.find(
      (candidate) => candidate.tag === MIGRATION_TAG
    );
    expect(entry?.idx).toBe(MIGRATION_IDX);
    expect(journal.entries[MIGRATION_IDX - 1]?.tag).toBe(
      '0121_upstream_provider_mappers'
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

  it('only adds the function: no statement changes a table or a row', () => {
    expect(statements).toHaveLength(2);
    expect(read).toMatch(
      /^CREATE FUNCTION "user_credentials_imported_hash_formats"/
    );
    expect(statements[1]).toBe(
      `REVOKE ALL ON FUNCTION ${SIGNATURE} FROM PUBLIC;`
    );
  });

  it('runs as a definer with a pinned search path, the admin role alone executing it', () => {
    expect(read).toContain('STABLE');
    expect(read).toContain('SECURITY DEFINER');
    expect(read).toContain('SET search_path = pg_catalog, pg_temp');
    expect(read).toContain('FROM public."user_credentials" c');
    expect(FUNCTION_GRANTS[SIGNATURE]).toEqual(['admin']);
  });

  it('answers a password’s format by name, of the realm’s listed accounts, and no more of its hash', () => {
    expect(read).toContain('c."realm_id" = p_realm_id');
    expect(read).toContain('c."user_id" = ANY (p_user_ids)');
    expect(read).toContain(`c."provider_type" = 'password'`);
    expect(read).toContain('RETURNS TABLE ("id" uuid, "format" text)');
    // The one thing it takes from the hash is what the group matches: a name.
    const group = /FROM '\^\\\$\((.+)\)\\\$'\)/.exec(read)?.[1];
    expect(group).toBe('pbkdf2-sha(?:1|256|512)');
    // The role still reads no credential data through a grant of its own.
    expect(COLUMN_GRANTS['user_credentials']?.admin).not.toContain(
      'credential_data'
    );
  });
});
