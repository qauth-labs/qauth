/**
 * Seed-then-migrate test for migration 0139: `oauth_clients.unused_since`.
 *
 * A CIMD client stored before it that nothing names or configures gets the
 * time the migration ran; one a person consented to, one an operator granted
 * scopes and every client of another kind stay NULL. An insert without the
 * column, as the previous release makes, still works.
 *
 * Requires Docker; self-skips without it.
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

const MIGRATION_IDX = 139;

describe('migration 0139 — oauth_clients.unused_since (seed-then-migrate)', () => {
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

  function db(): Pool {
    if (!pool) throw new Error('no pool');
    return pool;
  }

  async function migrate(): Promise<void> {
    if (!container) throw new Error('no container');
    await applyQauthMigrations(container.connectionString, through);
  }

  async function seedRealm(): Promise<string> {
    const {
      rows: [realm],
    } = await db().query<{ id: string }>(
      `INSERT INTO realms (name) VALUES ('r') RETURNING id`
    );
    return defined(realm).id;
  }

  async function seedClient(
    realmId: string,
    clientId: string,
    registrationType: string | null,
    scopes: string[] = []
  ): Promise<string> {
    const {
      rows: [client],
    } = await db().query<{ id: string }>(
      `INSERT INTO oauth_clients (realm_id, client_id, client_secret_hash, name, redirect_uris, scopes, metadata)
       VALUES ($1, $2, 'hash', 'App', '[]', $3, $4) RETURNING id`,
      [
        realmId,
        clientId,
        JSON.stringify(scopes),
        registrationType === null ? null : JSON.stringify({ registrationType }),
      ]
    );
    return defined(client).id;
  }

  it('gives the time only to the CIMD clients nothing names or configures', async () => {
    const realm = await seedRealm();
    await seedClient(realm, 'unused', 'cimd');
    await seedClient(realm, 'granted', 'cimd', ['read:foo']);
    await seedClient(realm, 'dynamic', 'dynamic');
    await seedClient(realm, 'manual', null);
    const consented = await seedClient(realm, 'consented', 'cimd');
    const {
      rows: [user],
    } = await db().query<{ id: string }>(
      `INSERT INTO users (realm_id) VALUES ($1) RETURNING id`,
      [realm]
    );
    await db().query(
      `INSERT INTO oauth_consents (user_id, oauth_client_id, realm_id) VALUES ($1, $2, $3)`,
      [defined(user).id, consented, realm]
    );

    await migrate();
    await seedClient(realm, 'stored by the previous release', 'cimd');

    const { rows } = await db().query<{ client_id: string }>(
      `SELECT client_id FROM oauth_clients WHERE unused_since IS NOT NULL`
    );
    expect(rows).toEqual([{ client_id: 'unused' }]);
  });
});
