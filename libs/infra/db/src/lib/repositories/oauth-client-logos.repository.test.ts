import { defined } from '@qauth-labs/shared-testing/defined';
import { drizzle } from 'drizzle-orm/node-postgres';
import type { Pool } from 'pg';
import { describe, expect, it } from 'vitest';

import type { DbClient } from '../db';
import { createOAuthClientLogosRepository } from './oauth-client-logos.repository';

/** The statements of the client logo repository (#1511), against a recording client. */

interface CapturedQuery {
  readonly text: string;
  readonly values: readonly unknown[];
}

/** A `pg` client that records its queries and answers each with no row. */
function createRecordingDb(): { db: DbClient; queries: CapturedQuery[] } {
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
        rows: [],
        rowCount: 0,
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
const CLIENT_ID = '0190f5a8-7c3e-7d10-8a4b-3c2d1e0f0001';
const SHA256 = 'a'.repeat(64);
const LOGO = {
  width: 10,
  height: 20,
  image: Buffer.from('png'),
  sha256: 'b'.repeat(64),
};

/** What a statement selects or returns, before its `from`, or after `returning`. */
const readOf = (text: string): string =>
  text.startsWith('select ')
    ? text.slice(0, text.indexOf(' from '))
    : text.slice(text.lastIndexOf('returning '));

describe('oauthClientLogos (#1511)', () => {
  it('reads what a logo is, with the image’s length and never its bytes', async () => {
    const { db, queries } = createRecordingDb();

    await createOAuthClientLogosRepository(db).find(REALM_ID, CLIENT_ID);

    expect(readOf(defined(queries[0]).text)).toContain('octet_length("image")');
    expect(
      readOf(defined(queries[0]).text).replace('octet_length("image")', '')
    ).not.toContain('"image"');
    expect(queries[0]?.values).toEqual(
      expect.arrayContaining([REALM_ID, CLIENT_ID])
    );
  });

  it('reads the image only under the digest it has now', async () => {
    const { db, queries } = createRecordingDb();

    await createOAuthClientLogosRepository(db).findImage(
      REALM_ID,
      CLIENT_ID,
      SHA256
    );

    expect(queries[0]?.text).toMatch(/"sha256" = \$\d+/);
    expect(queries[0]?.values).toEqual(
      expect.arrayContaining([REALM_ID, CLIENT_ID, SHA256])
    );
  });

  it('replaces whatever is stored when it is given no condition, in the realm alone', async () => {
    const { db, queries } = createRecordingDb();

    await createOAuthClientLogosRepository(db).put(REALM_ID, CLIENT_ID, LOGO);

    expect(queries).toHaveLength(1);
    expect(queries[0]?.text).toMatch(/^insert into "oauth_client_logos"/i);
    expect(queries[0]?.text).toMatch(
      /on conflict \("oauth_client_id"\) do update set .*"updated_at" = .* where "oauth_client_logos"\."realm_id" = \$\d+/i
    );
  });

  it('stores only into an empty place when it expects none', async () => {
    const { db, queries } = createRecordingDb();

    await expect(
      createOAuthClientLogosRepository(db).put(REALM_ID, CLIENT_ID, LOGO, {
        expectedSha256: null,
      })
    ).resolves.toBeUndefined();

    expect(queries[0]?.text).toMatch(
      /on conflict \("oauth_client_id"\) do nothing/i
    );
  });

  it('replaces only the logo of the digest it expects, in one update', async () => {
    const { db, queries } = createRecordingDb();

    await createOAuthClientLogosRepository(db).put(REALM_ID, CLIENT_ID, LOGO, {
      expectedSha256: SHA256,
    });

    expect(queries).toHaveLength(1);
    expect(queries[0]?.text).toMatch(/^update "oauth_client_logos" set /i);
    expect(queries[0]?.values).toEqual(
      expect.arrayContaining([REALM_ID, CLIENT_ID, SHA256])
    );
  });

  it.each([
    ['a realm id', 'default', CLIENT_ID],
    ['a client id', REALM_ID, 'my-client'],
  ])(
    'asks nothing for %s that is no UUID',
    async (_name, realmId, clientId) => {
      const { db, queries } = createRecordingDb();
      const logos = createOAuthClientLogosRepository(db);

      await expect(logos.find(realmId, clientId)).resolves.toBeUndefined();
      await expect(
        logos.findImage(realmId, clientId, SHA256)
      ).resolves.toBeUndefined();
      await expect(logos.put(realmId, clientId, LOGO)).resolves.toBeUndefined();
      await expect(logos.delete(realmId, clientId)).resolves.toBeUndefined();

      expect(queries).toEqual([]);
    }
  );
});
