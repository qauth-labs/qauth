import { defined } from '@qauth-labs/shared-testing/defined';
import { drizzle } from 'drizzle-orm/node-postgres';
import type { Pool } from 'pg';
import { assert, describe, expect, it } from 'vitest';

import type { DbClient } from '../db';
import { createUserCredentialsRepository } from './user-credentials.repository';

/**
 * What the replacement of a stored password hash (#1342) sends: one
 * compare-and-swap UPDATE that touches the hash and its marker alone, the
 * walk of the imported hashes, and the admin role's read of their formats.
 * Against PostgreSQL they run in `imported-password-hashes.integration.test.ts`.
 */

interface CapturedQuery {
  readonly text: string;
  readonly values: readonly unknown[];
}

function createRecordingDb(rows: unknown[] = []): {
  db: DbClient;
  queries: CapturedQuery[];
} {
  const queries: CapturedQuery[] = [];
  const client = {
    query: (
      config: { text?: string; values?: unknown[] } | string,
      values?: unknown[]
    ) => {
      const text = typeof config === 'string' ? config : (config.text ?? '');
      const params =
        typeof config === 'string'
          ? (values ?? [])
          : (config.values ?? values ?? []);
      queries.push({ text, values: params });
      return Promise.resolve({
        rows,
        rowCount: rows.length,
        fields: [],
        command: '',
        oid: 0,
      });
    },
  };
  return {
    db: drizzle(client as unknown as Pool) as unknown as DbClient,
    queries,
  };
}

const REALM_ID = '0190f5a8-7c3e-7d10-8a4b-3c2d1e0f9a8b';
const USER_ID = '0190f5a8-7c3e-7d10-8a4b-3c2d1e0f0001';
const CREDENTIAL_ID = '0190f5a8-7c3e-7d10-8a4b-3c2d1e0f0002';
const OLD_HASH = '$pbkdf2-sha256$i=27500$c2FsdA$aGFzaA';
const REPLACEMENT = {
  password_hash: '$argon2id$new',
  password_normalization: 'nfc',
};

describe('userCredentials.replacePasswordHash (#1342)', () => {
  it('writes in one UPDATE of the password whose hash is still the expected one', async () => {
    const { db, queries } = createRecordingDb([[CREDENTIAL_ID]]);
    await createUserCredentialsRepository(db).replacePasswordHash(
      REALM_ID,
      USER_ID,
      OLD_HASH,
      REPLACEMENT
    );
    expect(queries).toHaveLength(1);
    const [query] = queries;
    assert.isDefined(query);
    expect(query.text).toMatch(/^update "user_credentials"/);
    expect(query.text).toMatch(
      /"user_credentials"\."credential_data" ->> 'password_hash' = \$\d+/
    );
    expect(query.values).toEqual(
      expect.arrayContaining([
        REALM_ID,
        USER_ID,
        'password',
        OLD_HASH,
        JSON.stringify(REPLACEMENT),
      ])
    );
  });

  it('merges over the data and leaves the disabled mark as it is', async () => {
    const { db, queries } = createRecordingDb();
    await createUserCredentialsRepository(db).replacePasswordHash(
      REALM_ID,
      USER_ID,
      OLD_HASH,
      REPLACEMENT
    );
    const set = defined(queries[0]).text.slice(
      0,
      defined(queries[0]).text.indexOf(' where ')
    );
    expect(set).toMatch(
      /"credential_data" = "user_credentials"\."credential_data" \|\| \$\d+::jsonb/
    );
    expect(set).not.toContain('disabled_at');
  });

  it('says whether this call replaced it', async () => {
    const replaced = (rows: unknown[]) =>
      createUserCredentialsRepository(
        createRecordingDb(rows).db
      ).replacePasswordHash(REALM_ID, USER_ID, OLD_HASH, REPLACEMENT);
    await expect(replaced([[CREDENTIAL_ID]])).resolves.toBe(true);
    await expect(replaced([])).resolves.toBe(false);
  });
});

describe('userCredentials.listImportedPasswordHashes (#1342)', () => {
  it('walks the realm’s imported hashes by credential id, a page at a time', async () => {
    const { db, queries } = createRecordingDb();
    const credentials = createUserCredentialsRepository(db);
    await credentials.listImportedPasswordHashes(REALM_ID, { limit: 500 });
    await credentials.listImportedPasswordHashes(REALM_ID, {
      after: CREDENTIAL_ID,
      limit: 500,
    });
    const [first, next] = queries;
    assert.isDefined(first);
    assert.isDefined(next);
    expect(first.text).toMatch(
      /order by "user_credentials"\."id" asc limit \$\d+$/
    );
    expect(first.text).not.toMatch(/"id" > /);
    expect(first.values).toEqual([
      REALM_ID,
      'password',
      String.raw`^\$pbkdf2-sha(?:1|256|512)\$`,
      500,
    ]);
    expect(next.text).toMatch(/"user_credentials"\."id" > \$\d+/);
    expect(next.values).toContain(CREDENTIAL_ID);
  });
});

describe('userCredentials.findImportedHashFormats (#1342)', () => {
  it('asks the function for the listed accounts, and maps a credential to its format', async () => {
    const { db, queries } = createRecordingDb([
      { id: CREDENTIAL_ID, format: 'pbkdf2-sha256' },
    ]);
    const formats = await createUserCredentialsRepository(
      db
    ).findImportedHashFormats(REALM_ID, [USER_ID, 'not-a-uuid']);
    expect(formats).toEqual(new Map([[CREDENTIAL_ID, 'pbkdf2-sha256']]));
    expect(queries).toHaveLength(1);
    expect(queries[0]?.text).toContain(
      'from "user_credentials_imported_hash_formats"('
    );
    expect(queries[0]?.values).toEqual([REALM_ID, [USER_ID]]);
  });

  it('asks nothing for no account', async () => {
    const { db, queries } = createRecordingDb();
    const credentials = createUserCredentialsRepository(db);
    await expect(
      credentials.findImportedHashFormats(REALM_ID, [])
    ).resolves.toEqual(new Map());
    await expect(
      credentials.findImportedHashFormats(REALM_ID, ['x'])
    ).resolves.toEqual(new Map());
    expect(queries).toEqual([]);
  });
});
