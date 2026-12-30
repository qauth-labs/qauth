/**
 * Migration 0130 against a real Postgres: it bounds the size of a consent's
 * `resource_scopes`, empties a record already past the bound, and leaves every
 * other row, and the consent and scopes of that one, as they were.
 *
 * Locally the suite skips when no Docker daemon is reachable; on CI it fails
 * (`requireDockerOrSkip`).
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
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

const MIGRATION_IDX = 130;

describe('migration 0130 — the size of a consent', () => {
  let container: StartedPostgres | undefined;
  let pool: Pool | undefined;
  const before = qauthMigrationsFolderWithFirst(MIGRATION_IDX);
  const through = qauthMigrationsFolderWithFirst(MIGRATION_IDX + 1);

  beforeAll(async () => {
    if (!(await requireDockerOrSkip())) return;
    container = await startPostgresContainer();
    pool = new Pool({ connectionString: container.connectionString, max: 2 });
    await applyQauthMigrations(container.connectionString, before);
  }, 180_000);

  afterAll(async () => {
    await pool?.end();
    await container?.stop();
    rmSync(before, { recursive: true, force: true });
    rmSync(through, { recursive: true, force: true });
  });

  it('empties only the resources of a record past the size, then refuses one', async (testCtx) => {
    if (!pool || !container) return testCtx.skip();
    const id = async (query: string, values: unknown[] = []): Promise<string> =>
      defined(
        (await defined(pool).query<{ id: string }>(query, values)).rows[0]
      ).id;
    const realm = await id(
      `INSERT INTO realms (name) VALUES ('r') RETURNING id`
    );
    const user = await id(
      `INSERT INTO users (realm_id) VALUES ($1) RETURNING id`,
      [realm]
    );
    const consent = async (name: string, entries: number): Promise<string> => {
      const client = await id(
        `INSERT INTO oauth_clients (realm_id, client_id, client_secret_hash, name, redirect_uris)
         VALUES ($1, $2, 'unused', $2, '["https://a.example/cb"]') RETURNING id`,
        [realm, name]
      );
      return id(
        `INSERT INTO oauth_consents (user_id, oauth_client_id, realm_id, scopes, resource_scopes)
         SELECT $1, $2, $3, '["openid"]', jsonb_object_agg(i || repeat('p', 1000), '["openid"]'::jsonb)
         FROM generate_series(1, $4::int) i RETURNING id`,
        [user, client, realm, entries]
      );
    };
    const small = await consent('small', 100);
    const large = await consent('large', 1_100);
    const row = async (rowId: string) =>
      defined(
        (
          await defined(pool).query(
            `SELECT * FROM oauth_consents WHERE id = $1`,
            [rowId]
          )
        ).rows[0]
      );
    const [smallBefore, largeBefore] = [await row(small), await row(large)];

    await applyQauthMigrations(container.connectionString, through);

    expect(await row(small)).toEqual(smallBefore);
    expect(await row(large)).toEqual({ ...largeBefore, resource_scopes: {} });
    await expect(consent('later', 1_100)).rejects.toMatchObject({
      constraint: 'oauth_consents_resource_scopes_size',
    });
  });
});
