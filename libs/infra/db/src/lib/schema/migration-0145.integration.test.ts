/**
 * Seed-then-migrate test for migration 0145: `redirect_uris`, `scopes`,
 * `grant_types` and `response_types` of a client hold a JSON list (#1865).
 *
 * A row written by hand that holds another value stops the migration, which
 * names the client and the column and changes nothing. The upgrade guide's
 * query finds such a row before the upgrade. Once the row is corrected the
 * migration adds one CHECK per column.
 *
 * Requires Docker; self-skips without it. The schema is rebuilt from scratch
 * and upgraded through 0144, then 0145, so a later migration cannot change
 * what this test sees.
 */
import { rmSync } from 'node:fs';

import {
  applyQauthMigrations,
  qauthMigrationsFolderWithFirst,
  requireDockerOrSkip,
  type StartedPostgres,
  startPostgresContainer,
} from '@qauth-labs/shared-testing';
import { defined } from '@qauth-labs/shared-testing/defined';
import { Pool } from 'pg';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

const MIGRATION_IDX = 145;

const COLUMNS = [
  'redirect_uris',
  'scopes',
  'grant_types',
  'response_types',
] as const;
type ListColumn = (typeof COLUMNS)[number];

/** The four columns of a client as JSON text. */
type ListsJson = Record<ListColumn, string>;

const LISTS: ListsJson = {
  redirect_uris: '["https://notes.example.com/cb"]',
  scopes: '["openid", "email"]',
  grant_types: '["authorization_code", "refresh_token"]',
  response_types: '["code"]',
};

/**
 * The upgrade guide's query for the clients to correct, as the page shows it:
 * docs-checks (`client-lists-query.test.ts`) fails once the two differ.
 */
const GUIDE_QUERY = `
SELECT r.name AS realm, c.client_id, list.column_name, list.value
FROM oauth_clients c
JOIN realms r ON r.id = c.realm_id
CROSS JOIN LATERAL (VALUES
  ('redirect_uris', c.redirect_uris),
  ('scopes', c.scopes),
  ('grant_types', c.grant_types),
  ('response_types', c.response_types)
) AS list (column_name, value)
WHERE jsonb_typeof(list.value) <> 'array'
ORDER BY realm, client_id, column_name;
`;

describe('migration 0145 — the client list columns hold lists (seed-then-migrate)', () => {
  let container: StartedPostgres | undefined;
  let pool: Pool | undefined;
  let dockerUp = false;
  const before = qauthMigrationsFolderWithFirst(MIGRATION_IDX);
  const through = qauthMigrationsFolderWithFirst(MIGRATION_IDX + 1);

  beforeAll(async () => {
    dockerUp = await requireDockerOrSkip();
    if (!dockerUp) return;
    container = await startPostgresContainer();
    pool = new Pool({ connectionString: container.connectionString, max: 2 });
  }, 180_000);

  afterAll(async () => {
    await pool?.end();
    await container?.stop();
    rmSync(before, { recursive: true, force: true });
    rmSync(through, { recursive: true, force: true });
  });

  beforeEach(async (testCtx) => {
    if (!dockerUp || !pool || !container) {
      testCtx.skip();
      return;
    }
    await pool.query(
      'DROP SCHEMA public CASCADE; CREATE SCHEMA public; DROP SCHEMA IF EXISTS drizzle CASCADE;'
    );
    await applyQauthMigrations(container.connectionString, before);
  });

  /** The pool; only called from a test that was not skipped. */
  function db(): Pool {
    if (!pool) throw new Error('no pool');
    return pool;
  }

  /** Apply every migration through 0145. */
  async function migrate(): Promise<void> {
    if (!container) throw new Error('no container');
    await applyQauthMigrations(container.connectionString, through);
  }

  /** The message of a failed run, from Postgres, under drizzle's wrapper if any. */
  async function migrationFailure(): Promise<string> {
    const error = await migrate().then(
      () => undefined,
      (err: unknown) => err
    );
    expect(error, 'the migration ran').toBeInstanceOf(Error);
    const { cause, message } = error as Error;
    return cause instanceof Error ? cause.message : message;
  }

  async function seedRealm(name: string): Promise<string> {
    const {
      rows: [realm],
    } = await db().query<{ id: string }>(
      'INSERT INTO realms (name) VALUES ($1) RETURNING id',
      [name]
    );
    return defined(realm).id;
  }

  async function insertClient(
    realmId: string,
    clientId: string,
    lists: Partial<ListsJson> = {}
  ): Promise<void> {
    const stored = { ...LISTS, ...lists };
    await db().query(
      `INSERT INTO oauth_clients (realm_id, client_id, client_secret_hash, name, ${COLUMNS.join(', ')})
       VALUES ($1, $2, 'hash', 'Notes', $3::jsonb, $4::jsonb, $5::jsonb, $6::jsonb)`,
      [realmId, clientId, ...COLUMNS.map((column) => stored[column])]
    );
  }

  async function setList(
    clientId: string,
    column: ListColumn,
    json: string
  ): Promise<void> {
    const { rowCount } = await db().query(
      `UPDATE oauth_clients SET ${column} = $2::jsonb WHERE client_id = $1`,
      [clientId, json]
    );
    expect(rowCount).toBe(1);
  }

  async function clientRow(clientId: string): Promise<unknown> {
    const {
      rows: [row],
    } = await db().query('SELECT * FROM oauth_clients WHERE client_id = $1', [
      clientId,
    ]);
    return defined(row);
  }

  /** Which of the four checks the table has. */
  async function checksInPlace(): Promise<string[]> {
    const { rows } = await db().query<{ conname: string }>(
      `SELECT conname FROM pg_constraint
        WHERE conrelid = 'oauth_clients'::regclass AND conname = ANY($1)
        ORDER BY conname`,
      [COLUMNS.map((column) => `oauth_clients_${column}_is_array`)]
    );
    return rows.map((row) => row.conname);
  }

  it.each(COLUMNS)(
    'refuses a string, an object and a JSON null in %s, on insert and on update',
    async (column) => {
      await migrate();
      const realmId = await seedRealm('r');
      await insertClient(realmId, 'stored');

      const refusal = {
        code: '23514',
        constraint: `oauth_clients_${column}_is_array`,
      };
      for (const json of ['"openid email"', '{"0": "openid"}', 'null']) {
        await expect(
          insertClient(realmId, 'new', { [column]: json }),
          `insert ${json}`
        ).rejects.toMatchObject(refusal);
        await expect(
          setList('stored', column, json),
          `update ${json}`
        ).rejects.toMatchObject(refusal);
      }
    }
  );

  it.each(COLUMNS)('accepts a list and an empty list in %s', async (column) => {
    await migrate();
    const realmId = await seedRealm('r');
    await insertClient(realmId, 'list');
    await insertClient(realmId, 'empty', { [column]: '[]' });
    await setList('list', column, '[]');
    await setList('empty', column, LISTS[column]);
  });

  it('stops at a client whose scopes are a string, by name, and runs once the row is corrected', async () => {
    const realmId = await seedRealm('acme');
    await insertClient(realmId, 'healthy');
    await insertClient(realmId, 'by-hand', { scopes: '"openid email"' });
    const healthy = await clientRow('healthy');
    const byHand = await clientRow('by-hand');

    const message = await migrationFailure();
    expect(message).toMatch(/^migration 0145: /);
    expect(message).toContain('scopes of client "by-hand" in realm "acme"');
    expect(message).not.toContain('healthy');
    expect(await checksInPlace()).toEqual([]);
    expect(await clientRow('by-hand')).toEqual(byHand);

    expect((await db().query(GUIDE_QUERY)).rows).toEqual([
      {
        realm: 'acme',
        client_id: 'by-hand',
        column_name: 'scopes',
        value: 'openid email',
      },
    ]);

    await setList('by-hand', 'scopes', '["openid", "email"]');
    expect((await db().query(GUIDE_QUERY)).rows).toEqual([]);
    await migrate();
    expect(await checksInPlace()).toHaveLength(COLUMNS.length);
    expect(await clientRow('healthy')).toEqual(healthy);
  });

  it('names every client and column to correct, in every realm', async () => {
    const acme = await seedRealm('acme');
    const beta = await seedRealm('beta');
    await insertClient(acme, 'app', {
      redirect_uris: 'null',
      response_types: '"code"',
    });
    await insertClient(beta, 'app', { grant_types: '{}' });

    expect(await migrationFailure()).toContain(
      'redirect_uris of client "app" in realm "acme", ' +
        'response_types of client "app" in realm "acme", ' +
        'grant_types of client "app" in realm "beta"'
    );
    expect((await db().query(GUIDE_QUERY)).rows).toEqual([
      {
        realm: 'acme',
        client_id: 'app',
        column_name: 'redirect_uris',
        value: null,
      },
      {
        realm: 'acme',
        client_id: 'app',
        column_name: 'response_types',
        value: 'code',
      },
      {
        realm: 'beta',
        client_id: 'app',
        column_name: 'grant_types',
        value: {},
      },
    ]);
  });
});
