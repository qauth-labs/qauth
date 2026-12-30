/**
 * Migration 0113 gives the admin API what its edit of an account's profile
 * values writes through as the admin role (#697), which holds only SELECT on
 * `user_attributes`: one field's value under its editor's profile source,
 * and the other profile source's row of the field deleted. Its behaviour
 * against a real Postgres is held by the auth server's
 * `admin-user-profile.integration.test.ts`.
 */
import { readFileSync } from 'node:fs';
import path from 'node:path';

import {
  PROFILE_FIELD_NAME_PATTERN,
  PROFILE_SOURCES,
  PROFILE_VALUE_MAX_LENGTH,
  SERVER_SET_CLAIMS,
} from '@qauth-labs/shared-user-profile';
import { describe, expect, it } from 'vitest';

import { FUNCTION_GRANTS, TABLE_GRANTS } from '../database-users/grants-map';

const DRIZZLE_DIR = path.resolve(__dirname, '..', '..', '..', 'drizzle');
const MIGRATION_TAG = '0113_user_attributes_profile_values';
const MIGRATION_IDX = 113;
const SIGNATURE =
  '"user_attributes_set_profile_value"(uuid, uuid, text, text, text, bigint)';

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
    .filter((statement) => statement !== '');
}

describe('migration 0113 (an account’s profile values)', () => {
  const statements = statementsOf(MIGRATION_TAG);
  const body = statements[0] ?? '';

  it('is in the journal, after 0112', () => {
    const entry = journal.entries.find(
      (candidate) => candidate.tag === MIGRATION_TAG
    );
    expect(entry?.idx).toBe(MIGRATION_IDX);
    expect(journal.entries[MIGRATION_IDX - 1]?.tag).toBe(
      '0112_realm_brand_logos'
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

  it('only adds a function: no statement changes a table or a row', () => {
    expect(statements).toHaveLength(2);
    expect(body).toMatch(
      /^CREATE FUNCTION "user_attributes_set_profile_value"/
    );
    expect(statements[1]).toBe(
      `REVOKE ALL ON FUNCTION ${SIGNATURE} FROM PUBLIC;`
    );
  });

  it('runs as a definer with a pinned search path, only the admin, web and api roles executing it', () => {
    expect(body).toContain('SECURITY DEFINER');
    expect(body).toContain('SET search_path = pg_catalog, pg_temp');
    // Every table it names is schema-qualified: the search path holds none of ours.
    const unqualified = [
      ...body.matchAll(
        /\b(?:FROM|INTO|UPDATE|JOIN)\s+(?!public\.)("?[a-z_]+"?)\b(?!\s*\()/g
      ),
    ].map((match) => match[1]);
    expect(unqualified).toEqual([]);
    // For the person's own values: `web` in the sign-in's `profile` step (#1506), `api` in the
    // account API's edit (#698).
    expect(FUNCTION_GRANTS[SIGNATURE]).toEqual(['admin', 'web', 'api']);
  });

  it('writes for a person’s account of the realm alone', () => {
    for (const guard of [
      'u."realm_id" = p_realm_id',
      'u."id" = p_user_id',
      'NOT u."is_service_account"',
      'NOT EXISTS (SELECT 1 FROM public."service_accounts" s WHERE s."user_id" = u."id")',
    ]) {
      expect(body, guard).toContain(guard);
    }
  });

  it('takes the profile sources alone, and touches no other source’s row', () => {
    const sources = Object.values(PROFILE_SOURCES)
      .map((source) => `'${source}'`)
      .join(', ');
    expect(body).toContain(`p_source NOT IN (${sources})`);
    // Each DELETE is held to the profile sources.
    const deletes = body.split('DELETE FROM').slice(1);
    expect(deletes).toHaveLength(2);
    for (const statement of deletes) {
      expect(statement).toContain(`a."source" IN (${sources})`);
    }
    // A value it writes is never verified: claim resolution reads none of them.
    expect(body).toContain('"verified" = false');
    expect(body).toMatch(
      /VALUES \(p_user_id, p_source, p_attr_key, p_value, false,/
    );
  });

  it('refuses the key shapes and the server-set claims the schema refuses', () => {
    expect(body).toContain(
      `p_attr_key !~ '${PROFILE_FIELD_NAME_PATTERN.source}'`
    );
    const folded = /lower\(p_attr_key\) IN \(([^)]*)\)/.exec(body)?.[1] ?? '';
    const names = folded
      .split(',')
      .map((name) => name.trim().replace(/^'|'$/g, ''))
      .sort();
    expect(names).toEqual(
      [
        ...new Set(
          SERVER_SET_CLAIMS.map((claim) =>
            claim.toLowerCase().replaceAll('_', '')
          )
        ),
      ].sort()
    );
    expect(body).toContain(
      `char_length(p_value) > ${PROFILE_VALUE_MAX_LENGTH}`
    );
  });

  it('leaves the admin role no table write on user_attributes', () => {
    for (const privilege of ['INSERT', 'UPDATE', 'DELETE'] as const) {
      expect(TABLE_GRANTS['user_attributes']?.['admin'] ?? []).not.toContain(
        privilege
      );
    }
  });
});
