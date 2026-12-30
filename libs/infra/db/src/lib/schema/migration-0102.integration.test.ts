/**
 * Seed-then-migrate test for migration 0102: a client's secrets, at most two
 * (#606, ADR-020 §3).
 *
 * A client that authenticates with a secret before the upgrade keeps it, as
 * its first secret, and the secret still verifies; a public or
 * `private_key_jwt` client gets none. After the upgrade, the trigger keeps
 * the table in step with a writer of `oauth_clients.client_secret_hash` that
 * does not know it, as the previous release during a rolling upgrade: an
 * insert gets its secret, and a change to a new hash replaces the client's
 * secrets, as the column's one-step rotation did; a change to a hash the
 * client already holds, as this release writes it, changes nothing. The table
 * holds no third secret of a client, and no secret of a client of another
 * realm.
 *
 * Requires Docker; self-skips without it. The schema is rebuilt from scratch
 * and upgraded through 0101, then 0102, so a later migration cannot change
 * what this test sees.
 */
import { rmSync } from 'node:fs';

import { hash, verify } from '@node-rs/argon2';
import {
  applyQauthMigrations,
  qauthMigrationsFolderWithFirst,
  requireDockerOrSkip,
  type StartedPostgres,
  startPostgresContainer,
} from '@qauth-labs/shared-testing';
import { defined } from '@qauth-labs/shared-testing/defined';
import { Pool } from 'pg';
import {
  afterAll,
  assert,
  beforeAll,
  beforeEach,
  describe,
  expect,
  it,
} from 'vitest';

const MIGRATION_IDX = 102;

/** 2026-10-01T12:00:00Z, in epoch ms. */
const CREATED_AT = 1790856000000;

interface SecretRow {
  client_id: string;
  slot: number;
  secret_hash: string;
  label: string;
  created_at: string;
  last_used_at: string | null;
}

describe('migration 0102 — client secrets (seed-then-migrate)', () => {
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

  async function seedRealm(name = 'r'): Promise<string> {
    const {
      rows: [realm],
    } = await db().query<{ id: string }>(
      `INSERT INTO realms (name) VALUES ($1) RETURNING id`,
      [name]
    );
    return defined(realm).id;
  }

  /** A client, as every release before 0102 inserts it: its one hash in the column. */
  async function seedClient(
    realmId: string,
    clientId: string,
    secretHash: string,
    method:
      | 'client_secret_basic'
      | 'client_secret_post'
      | 'none'
      | 'private_key_jwt'
  ): Promise<string> {
    const {
      rows: [client],
    } = await db().query<{ id: string }>(
      `INSERT INTO oauth_clients
         (realm_id, client_id, client_secret_hash, name, redirect_uris, token_endpoint_auth_method, created_at)
       VALUES ($1, $2, $3, 'App', '["https://app.example.com/cb"]', $4, $5) RETURNING id`,
      [realmId, clientId, secretHash, method, CREATED_AT]
    );
    return defined(client).id;
  }

  async function secretsOf(clientRowId: string): Promise<SecretRow[]> {
    const { rows } = await db().query<SecretRow>(
      `SELECT client_id, slot, secret_hash, label, created_at, last_used_at
         FROM oauth_client_secrets WHERE client_id = $1 ORDER BY slot`,
      [clientRowId]
    );
    return rows;
  }

  async function columnOf(clientRowId: string): Promise<string> {
    const {
      rows: [row],
    } = await db().query<{ client_secret_hash: string }>(
      'SELECT client_secret_hash FROM oauth_clients WHERE id = $1',
      [clientRowId]
    );
    return defined(row).client_secret_hash;
  }

  it('keeps the secret of every client that authenticates with one, and it still verifies', async () => {
    const realmId = await seedRealm();
    const oldHash = await hash('the-old-secret');
    const basic = await seedClient(
      realmId,
      'basic',
      oldHash,
      'client_secret_basic'
    );
    const post = await seedClient(
      realmId,
      'post',
      await hash('post-secret'),
      'client_secret_post'
    );
    const publicClient = await seedClient(
      realmId,
      'spa',
      await hash('nobody'),
      'none'
    );
    const keyClient = await seedClient(
      realmId,
      'agent',
      await hash('nobody'),
      'private_key_jwt'
    );

    await migrate();

    const [secret] = await secretsOf(basic);
    assert.isDefined(secret);
    expect(secret).toMatchObject({
      client_id: basic,
      slot: 1,
      secret_hash: oldHash,
      label: 'Secret 2026-10-01',
      created_at: String(CREATED_AT),
      last_used_at: null,
    });
    expect(await verify(secret.secret_hash, 'the-old-secret')).toBe(true);
    expect(await secretsOf(post)).toHaveLength(1);
    expect(await secretsOf(publicClient)).toEqual([]);
    expect(await secretsOf(keyClient)).toEqual([]);
    // The column stays, for the previous release (ADR-018 §5: contract later).
    expect(await columnOf(basic)).toBe(oldHash);
  });

  it('gives a client the previous release inserts its secret, and a public client none', async () => {
    await migrate();
    const realmId = await seedRealm();
    const confidential = await seedClient(
      realmId,
      'new',
      'hash-new',
      'client_secret_basic'
    );
    const publicClient = await seedClient(realmId, 'spa', 'hash-spa', 'none');

    expect(await secretsOf(confidential)).toEqual([
      expect.objectContaining({
        slot: 1,
        secret_hash: 'hash-new',
        label: 'Secret 2026-10-01',
      }),
    ]);
    expect(await secretsOf(publicClient)).toEqual([]);
  });

  it("never stamps a new client's secret after the clock, so a secret added next sorts newer", async () => {
    await migrate();
    const realmId = await seedRealm();
    const ahead = Date.now() + 60_000;
    const {
      rows: [client],
    } = await db().query<{ id: string }>(
      `INSERT INTO oauth_clients
         (realm_id, client_id, client_secret_hash, name, redirect_uris, token_endpoint_auth_method, created_at)
       VALUES ($1, 'ahead', 'hash-a', 'App', '["https://app.example.com/cb"]', 'client_secret_basic', $2)
       RETURNING id`,
      [realmId, ahead]
    );
    const after = Date.now();

    const [secret] = await secretsOf(defined(client).id);
    assert.isDefined(secret);
    expect(Number(secret.created_at)).toBeLessThanOrEqual(after);
    await db().query(
      `INSERT INTO oauth_client_secrets (realm_id, client_id, slot, secret_hash, label)
       VALUES ($1, $2, 2, 'hash-b', 'Second')`,
      [realmId, defined(client).id]
    );
    const [first, second] = await secretsOf(defined(client).id);
    assert.isDefined(first);
    assert.isDefined(second);
    expect(Number(second.created_at)).toBeGreaterThanOrEqual(
      Number(first.created_at)
    );
  });

  it('gives a client whose method comes to take a secret the one it kept, and leaves held secrets', async () => {
    await migrate();
    const realmId = await seedRealm();
    // Left a secret method before the migration, which skipped it: its column
    // keeps the secret it authenticated with.
    const client = await seedClient(
      realmId,
      'back',
      'hash-kept',
      'private_key_jwt'
    );
    expect(await secretsOf(client)).toEqual([]);

    await db().query(
      `UPDATE oauth_clients SET token_endpoint_auth_method = 'client_secret_post' WHERE id = $1`,
      [client]
    );
    expect(await secretsOf(client)).toEqual([
      expect.objectContaining({ slot: 1, secret_hash: 'hash-kept' }),
    ]);

    // A client that holds secrets keeps them through a method change.
    await db().query(
      `INSERT INTO oauth_client_secrets (realm_id, client_id, slot, secret_hash, label)
       VALUES ($1, $2, 2, 'hash-b', 'Second')`,
      [realmId, client]
    );
    for (const method of ['none', 'client_secret_basic']) {
      await db().query(
        `UPDATE oauth_clients SET token_endpoint_auth_method = $2 WHERE id = $1`,
        [client, method]
      );
      expect(
        (await secretsOf(client)).map((secret) => secret.secret_hash)
      ).toEqual(['hash-kept', 'hash-b']);
    }
  });

  it("replaces a client's secrets when the previous release rotates its secret in one step", async () => {
    await migrate();
    const realmId = await seedRealm();
    const client = await seedClient(
      realmId,
      'app',
      'hash-a',
      'client_secret_basic'
    );
    await db().query(
      `INSERT INTO oauth_client_secrets (realm_id, client_id, slot, secret_hash, label)
       VALUES ($1, $2, 2, 'hash-b', 'Second')`,
      [realmId, client]
    );

    await db().query(
      `UPDATE oauth_clients SET client_secret_hash = 'hash-c' WHERE id = $1`,
      [client]
    );

    const secrets = await secretsOf(client);
    expect(secrets.map((secret) => [secret.slot, secret.secret_hash])).toEqual([
      [1, 'hash-c'],
    ]);
  });

  it('changes nothing when the column is set to a secret the client holds, as this release sets it', async () => {
    await migrate();
    const realmId = await seedRealm();
    const client = await seedClient(
      realmId,
      'app',
      'hash-a',
      'client_secret_basic'
    );
    await db().query(
      `INSERT INTO oauth_client_secrets (realm_id, client_id, slot, secret_hash, label)
       VALUES ($1, $2, 2, 'hash-b', 'Second')`,
      [realmId, client]
    );

    await db().query(
      `UPDATE oauth_clients SET client_secret_hash = 'hash-b' WHERE id = $1`,
      [client]
    );
    // Naming the column with the value it has is no change either.
    await db().query(
      `UPDATE oauth_clients SET client_secret_hash = client_secret_hash, name = 'Renamed' WHERE id = $1`,
      [client]
    );

    const secrets = await secretsOf(client);
    expect(secrets.map((secret) => [secret.slot, secret.secret_hash])).toEqual([
      [1, 'hash-a'],
      [2, 'hash-b'],
    ]);
  });

  it("removes a client's secrets when a new hash comes with a method that takes none", async () => {
    await migrate();
    const realmId = await seedRealm();
    const client = await seedClient(
      realmId,
      'app',
      'hash-a',
      'client_secret_basic'
    );

    await db().query(
      `UPDATE oauth_clients
          SET client_secret_hash = 'unusable', token_endpoint_auth_method = 'private_key_jwt'
        WHERE id = $1`,
      [client]
    );

    expect(await secretsOf(client)).toEqual([]);
  });

  it('holds no third secret of a client', async () => {
    await migrate();
    const realmId = await seedRealm();
    const client = await seedClient(
      realmId,
      'app',
      'hash-a',
      'client_secret_basic'
    );
    await db().query(
      `INSERT INTO oauth_client_secrets (realm_id, client_id, slot, secret_hash, label)
       VALUES ($1, $2, 2, 'hash-b', 'Second')`,
      [realmId, client]
    );

    await expect(
      db().query(
        `INSERT INTO oauth_client_secrets (realm_id, client_id, slot, secret_hash, label)
         VALUES ($1, $2, 2, 'hash-c', 'Third')`,
        [realmId, client]
      )
    ).rejects.toMatchObject({
      constraint: 'oauth_client_secrets_client_slot_unique',
    });
    await expect(
      db().query(
        `INSERT INTO oauth_client_secrets (realm_id, client_id, slot, secret_hash, label)
         VALUES ($1, $2, 3, 'hash-c', 'Third')`,
        [realmId, client]
      )
    ).rejects.toMatchObject({ constraint: 'oauth_client_secrets_slot' });
  });

  it('holds a secret only in its client’s realm, and deletes it with the client', async () => {
    await migrate();
    const realmId = await seedRealm('one');
    const otherRealmId = await seedRealm('two');
    const client = await seedClient(
      realmId,
      'app',
      'hash-a',
      'client_secret_basic'
    );

    await expect(
      db().query(
        `INSERT INTO oauth_client_secrets (realm_id, client_id, slot, secret_hash, label)
         VALUES ($1, $2, 2, 'hash-b', 'Elsewhere')`,
        [otherRealmId, client]
      )
    ).rejects.toMatchObject({
      constraint: 'oauth_client_secrets_client_realm_fk',
    });

    await db().query('DELETE FROM oauth_clients WHERE id = $1', [client]);
    expect(await secretsOf(client)).toEqual([]);
  });

  it('refuses a blank label, and one with a control or an invisible formatting character', async () => {
    await migrate();
    const realmId = await seedRealm();
    const client = await seedClient(
      realmId,
      'app',
      'hash-a',
      'client_secret_basic'
    );

    for (const label of [
      '',
      'line\nbreak',
      'prod\u202Eved',
      'zero\u200Bwidth',
      'bom\uFEFF',
    ]) {
      await expect(
        db().query(
          `INSERT INTO oauth_client_secrets (realm_id, client_id, slot, secret_hash, label)
           VALUES ($1, $2, 2, 'hash-b', $3)`,
          [realmId, client, label]
        )
      ).rejects.toMatchObject({ constraint: 'oauth_client_secrets_label' });
    }
  });
});
