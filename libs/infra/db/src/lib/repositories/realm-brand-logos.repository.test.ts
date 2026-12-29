import { defined } from '@qauth-labs/shared-testing/defined';
import { drizzle } from 'drizzle-orm/node-postgres';
import type { Pool } from 'pg';
import { assert, describe, expect, it } from 'vitest';

import type { DbClient } from '../db';
import { createRealmBrandLogosRepository } from './realm-brand-logos.repository';

/**
 * The statements of the brand logo repository (#695), against a recording
 * client. The behaviour on a real database is held by
 * `realm-brand-logos.integration.test.ts`.
 */

interface CapturedQuery {
  readonly text: string;
  readonly values: readonly unknown[];
}

/** A `pg` client that records its queries and answers each with `rows`. */
function createRecordingDb(rows: unknown[][] = []): {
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
      const answer = rows.shift() ?? [];
      return Promise.resolve({
        rows: answer,
        rowCount: answer.length,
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
const SHA256 = 'a'.repeat(64);

const LOGO = {
  realmId: REALM_ID,
  scheme: 'light',
  mediaType: 'image/png',
  width: 10,
  height: 20,
  sha256: 'b'.repeat(64),
} as const;

/** The columns a statement selects or returns, as drizzle writes them. */
const columnsOf = (text: string): string[] => {
  const lower = text.toLowerCase();
  const start = lower.startsWith('select ')
    ? 'select '.length
    : lower.lastIndexOf('returning ') + 'returning '.length;
  const end = lower.startsWith('select ')
    ? lower.indexOf(' from ')
    : text.length;
  return text
    .slice(start, end)
    .split(', ')
    .map((column) => column.trim());
};

/** What a summary selects or returns: every column but the image, and the image's length. */
const SUMMARY_COLUMNS = [
  '"realm_id"',
  '"scheme"',
  '"media_type"',
  '"width"',
  '"height"',
  'octet_length("image")',
  '"sha256"',
  '"updated_at"',
];

describe('realmBrandLogos (#695)', () => {
  it('lists a realm’s logos light first, with each image’s length and never its bytes', async () => {
    const { db, queries } = createRecordingDb();

    await createRealmBrandLogosRepository(db).listByRealm(REALM_ID);

    expect(queries).toHaveLength(1);
    expect(columnsOf(defined(queries[0]).text)).toEqual(SUMMARY_COLUMNS);
    expect(queries[0]?.text).toMatch(/"realm_id" = \$1/);
    expect(queries[0]?.text).toMatch(
      /order by "realm_brand_logos"\."scheme" desc/i
    );
    expect(queries[0]?.values).toEqual([REALM_ID]);
  });

  it('reads the image only when it finds one logo, by realm and scheme', async () => {
    const { db, queries } = createRecordingDb();

    await createRealmBrandLogosRepository(db).find(REALM_ID, 'dark');

    expect(columnsOf(defined(queries[0]).text)).toEqual([
      ...SUMMARY_COLUMNS,
      '"image"',
    ]);
    expect(queries[0]?.text).toMatch(
      /"realm_id" = \$\d+ and "realm_brand_logos"\."scheme" = \$\d+/
    );
    expect(queries[0]?.values).toEqual(
      expect.arrayContaining([REALM_ID, 'dark'])
    );
  });

  it('reads an image alone, by realm and digest', async () => {
    const { db, queries } = createRecordingDb();

    await createRealmBrandLogosRepository(db).findImage(REALM_ID, SHA256);

    expect(columnsOf(defined(queries[0]).text)).toEqual(['"image"']);
    expect(queries[0]?.text).toMatch(
      /"realm_id" = \$\d+ and "realm_brand_logos"\."sha256" = \$\d+/
    );
    expect(queries[0]?.values).toEqual(
      expect.arrayContaining([REALM_ID, SHA256])
    );
  });

  it('upserts on the realm and the scheme, stamps updated_at, and returns no bytes', async () => {
    const { db, queries } = createRecordingDb();
    const image = Buffer.from('png');

    await createRealmBrandLogosRepository(db).put({
      realmId: REALM_ID,
      scheme: 'light',
      mediaType: 'image/png',
      width: 10,
      height: 20,
      image,
      sha256: SHA256,
    });

    const [query] = queries;
    assert.isDefined(query);
    expect(query.text).toMatch(/^insert into "realm_brand_logos"/i);
    expect(query.text).toMatch(
      /on conflict \("realm_id","scheme"\) do update set .*"updated_at" = \(EXTRACT\(EPOCH FROM NOW\(\)\)::bigint \* 1000\)/i
    );
    expect(columnsOf(query.text)).toEqual(SUMMARY_COLUMNS);
    expect(query.values).toEqual(
      expect.arrayContaining([REALM_ID, 'light', 10, 20, SHA256])
    );
    expect(query.values.filter((value) => value === image)).toHaveLength(2);
  });

  it('stores only into an empty place when it expects none', async () => {
    const { db, queries } = createRecordingDb();

    await expect(
      createRealmBrandLogosRepository(db).put(
        { ...LOGO, image: Buffer.from('png') },
        { expectedSha256: null }
      )
    ).resolves.toBeUndefined();

    expect(queries[0]?.text).toMatch(/^insert into "realm_brand_logos"/i);
    expect(queries[0]?.text).toMatch(
      /on conflict \("realm_id","scheme"\) do nothing/i
    );
  });

  it('replaces only the logo of the digest it expects, in one update', async () => {
    const { db, queries } = createRecordingDb();

    await createRealmBrandLogosRepository(db).put(
      { ...LOGO, image: Buffer.from('png') },
      { expectedSha256: SHA256 }
    );

    expect(queries).toHaveLength(1);
    expect(queries[0]?.text).toMatch(
      /^update "realm_brand_logos" set .*"updated_at" = /i
    );
    expect(queries[0]?.text).toMatch(
      /"realm_id" = \$\d+ and "realm_brand_logos"\."scheme" = \$\d+\) and "realm_brand_logos"\."sha256" = \$\d+/
    );
    expect(queries[0]?.values).toEqual(
      expect.arrayContaining([REALM_ID, 'light', SHA256])
    );
    expect(columnsOf(defined(queries[0]).text)).toEqual(SUMMARY_COLUMNS);
  });

  it('answers what a delete removed, without its bytes', async () => {
    // drizzle reads a selection's rows as arrays, in the order it names the columns.
    const summary = [
      REALM_ID,
      'light',
      'image/png',
      10,
      20,
      '3',
      SHA256,
      '1700000000000',
    ];
    const { db, queries } = createRecordingDb([[summary], []]);
    const repo = createRealmBrandLogosRepository(db);

    await expect(repo.delete(REALM_ID, 'light')).resolves.toEqual({
      realmId: REALM_ID,
      scheme: 'light',
      mediaType: 'image/png',
      width: 10,
      height: 20,
      size: 3,
      sha256: SHA256,
      updatedAt: 1700000000000,
    });
    await expect(repo.delete(REALM_ID, 'light')).resolves.toBeUndefined();
    expect(queries[0]?.text).toMatch(/^delete from "realm_brand_logos"/i);
    expect(columnsOf(defined(queries[0]).text)).toEqual(SUMMARY_COLUMNS);
  });

  it('answers a realm id that is not a UUID without a statement', async () => {
    const { db, queries } = createRecordingDb();
    const repo = createRealmBrandLogosRepository(db);

    await expect(repo.listByRealm('nope')).resolves.toEqual([]);
    await expect(repo.find('nope', 'light')).resolves.toBeUndefined();
    await expect(repo.findImage('nope', SHA256)).resolves.toBeUndefined();
    await expect(repo.delete('nope', 'light')).resolves.toBeUndefined();
    await expect(
      repo.put(
        { ...LOGO, realmId: 'nope', image: Buffer.from('x') },
        { expectedSha256: SHA256 }
      )
    ).resolves.toBeUndefined();

    expect(queries).toEqual([]);
  });
});
