import { defined } from '@qauth-labs/shared-testing/defined';
import { drizzle } from 'drizzle-orm/node-postgres';
import type { Pool } from 'pg';
import { describe, expect, it } from 'vitest';

import { COLUMN_GRANTS } from '../database-users/grants-map';
import type { DbClient } from '../db';
import { createRealmUpstreamProvidersRepository } from './realm-upstream-providers.repository';

/**
 * The statements of the upstream provider repository (#639), against a
 * recording client. The behaviour on a real database is held by
 * `realm-upstream-providers.integration.test.ts`.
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

describe('realmUpstreamProviders (#639)', () => {
  it('lists a realm by display order, then type', async () => {
    const { db, queries } = createRecordingDb();

    await createRealmUpstreamProvidersRepository(db).listByRealm(REALM_ID);

    expect(queries).toHaveLength(1);
    expect(queries[0]?.text).toMatch(/"realm_id" = \$1/);
    expect(queries[0]?.text).toMatch(
      /order by "realm_upstream_providers"."display_order" asc, "realm_upstream_providers"."type" asc/i
    );
  });

  it('reads a summary with the columns the api role may read alone, and never the config (#1507)', async () => {
    const { db, queries } = createRecordingDb();
    const repo = createRealmUpstreamProvidersRepository(db);

    await repo.listSummaries(REALM_ID);
    await repo.findSummary(REALM_ID, 'oidc_corp');

    expect(queries).toHaveLength(2);
    for (const { text } of queries) {
      expect(text).toMatch(/"realm_id" = \$1/);
      const read = [...text.matchAll(/"([a-z_]+)"/g)].map(([, name]) => name);
      expect(COLUMN_GRANTS['realm_upstream_providers']?.api).toEqual(
        expect.arrayContaining(
          read.filter((name) => name !== 'realm_upstream_providers')
        )
      );
    }
    expect(queries[0]?.text).toMatch(
      /order by "realm_upstream_providers"."display_order" asc, "realm_upstream_providers"."type" asc/i
    );
  });

  it('stamps updated_at on an update, and filters it on the realm and the type', async () => {
    const { db, queries } = createRecordingDb();

    await createRealmUpstreamProvidersRepository(db).update(
      REALM_ID,
      'oidc_corp',
      {
        enabled: false,
      }
    );

    expect(queries[0]?.text).toMatch(
      /^update "realm_upstream_providers" set .*"updated_at" = /i
    );
    expect(queries[0]?.text).toMatch(
      /"realm_id" = \$\d+ and "realm_upstream_providers"\."type" = /i
    );
    expect(queries[0]?.values).toContain(REALM_ID);
    expect(queries[0]?.values).toContain('oidc_corp');
  });

  it('answers a realm id that is not a UUID without a statement', async () => {
    const { db, queries } = createRecordingDb();
    const repo = createRealmUpstreamProvidersRepository(db);

    await expect(repo.listByRealm('nope')).resolves.toEqual([]);
    await expect(repo.find('nope', 'oidc_corp')).resolves.toBeUndefined();
    await expect(repo.listSummaries('nope')).resolves.toEqual([]);
    await expect(
      repo.findSummary('nope', 'oidc_corp')
    ).resolves.toBeUndefined();
    await expect(
      repo.update('nope', 'oidc_corp', { enabled: false })
    ).resolves.toBeUndefined();
    await expect(repo.delete('nope', 'oidc_corp')).resolves.toBe(false);
    await expect(repo.countLinks('nope', 'oidc_corp')).resolves.toBe(0);
    await expect(repo.endLinks('nope', 'oidc_corp', db)).resolves.toEqual([]);

    expect(queries).toEqual([]);
  });

  it('raises the version with every update, and writes only the version it expects (#714)', async () => {
    const { db, queries } = createRecordingDb();
    const repo = createRealmUpstreamProvidersRepository(db);

    await repo.update(REALM_ID, 'oidc_corp', { hidden: true });
    await repo.update(
      REALM_ID,
      'oidc_corp',
      { hidden: true },
      { expectedVersion: 7 }
    );
    await repo.delete(REALM_ID, 'oidc_corp', { expectedVersion: 8 });

    expect(queries[0]?.text).toMatch(
      /"version" = "realm_upstream_providers"\."version" \+ 1/
    );
    expect(defined(queries[0]).text).not.toMatch(/where .*"version" = \$/);
    expect(queries[1]?.text).toMatch(
      /where .*"realm_upstream_providers"\."version" = \$\d+/
    );
    expect(queries[1]?.values).toContain(7);
    expect(queries[2]?.text).toMatch(
      /^delete .*"realm_upstream_providers"\."version" = \$\d+/
    );
    expect(queries[2]?.values).toContain(8);
  });

  it('locks a provider’s trust per realm and type, shared to use it and alone to change it (#714)', async () => {
    const { db, queries } = createRecordingDb();
    const repo = createRealmUpstreamProvidersRepository(db);

    await repo.lockTrust(REALM_ID, 'oidc_corp', 'use', db);
    await repo.lockTrust(REALM_ID.toUpperCase(), 'oidc_corp', 'change', db);
    await repo.lockTrust(REALM_ID, 'oidc_other', 'change', db);

    expect(queries.map(({ text }) => text)).toEqual([
      'select pg_advisory_xact_lock_shared(hashtextextended($1::text, 0))',
      'select pg_advisory_xact_lock(hashtextextended($1::text, 0))',
      'select pg_advisory_xact_lock(hashtextextended($1::text, 0))',
    ]);
    expect(queries[0]?.values).toEqual(defined(queries[1]).values);
    expect(defined(queries[2]).values).not.toEqual(defined(queries[1]).values);
  });

  it('ends a provider’s links through the definer function, and answers them (#714)', async () => {
    const { db, queries } = createRecordingDb([
      [],
      [
        { credential_id: 'credential', user_id: 'user' },
      ] as unknown as unknown[][],
    ]);

    await expect(
      createRealmUpstreamProvidersRepository(db).endLinks(
        REALM_ID,
        'oidc_corp',
        db
      )
    ).resolves.toEqual([{ credentialId: 'credential', userId: 'user' }]);
    // Every account's link at once, so its time limits are raised first (#1548).
    expect(queries[0]?.text).toContain('set_config(name');
    expect(queries[1]?.text).toContain(
      '"upstream_provider_end_links"($1::uuid, $2::text)'
    );
    expect(queries[1]?.values).toEqual([REALM_ID, 'oidc_corp']);
  });

  it('says whether a delete removed a row', async () => {
    const { db } = createRecordingDb([[{ id: 'x' }], []]);
    const repo = createRealmUpstreamProvidersRepository(db);

    await expect(repo.delete(REALM_ID, 'oidc_corp')).resolves.toBe(true);
    await expect(repo.delete(REALM_ID, 'oidc_corp')).resolves.toBe(false);
  });
});
