/**
 * Seed-then-migrate test for migration 0085: `oauth_clients.not_valid_before`
 * (#1111).
 *
 * The migration applies to a schema that holds clients, suspended and not: a
 * client not suspended keeps its row with no time, a suspended one gets the
 * time the migration ran, and an insert without the column, as the previous
 * release makes during a rolling upgrade, still works. From then on
 * suspending a client, by any `UPDATE`, records the time its transaction
 * commits; lifting the suspension leaves the time as it is, suspending it
 * again moves it forward, the owner's switch (`enabled`) moves nothing, and
 * no update moves the time back or clears it.
 *
 * Requires Docker; self-skips without it. The schema is rebuilt from scratch
 * and upgraded through 0084, then 0085, so a later migration cannot change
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

const MIGRATION_IDX = 85;

describe('migration 0085 — oauth_clients.not_valid_before (seed-then-migrate)', () => {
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

  /** A client as 0084 and the previous release insert it: no `not_valid_before`. */
  async function seedClient(
    realmId: string,
    clientId: string,
    suspended = false
  ): Promise<string> {
    const {
      rows: [client],
    } = await db().query<{ id: string }>(
      `INSERT INTO oauth_clients (realm_id, client_id, client_secret_hash, name, redirect_uris, suspended)
       VALUES ($1, $2, 'hash', 'App', '["https://app.example.com/cb"]', $3) RETURNING id`,
      [realmId, clientId, suspended]
    );
    return defined(client).id;
  }

  async function notValidBefore(clientId: string): Promise<number | null> {
    const { rows } = await db().query<{ not_valid_before: string | null }>(
      `SELECT not_valid_before FROM oauth_clients WHERE id = $1`,
      [clientId]
    );
    const value = rows[0]?.not_valid_before;
    return value === null || value === undefined ? null : Number(value);
  }

  /**
   * The database's clock, in epoch milliseconds, as the triggers read it: the
   * bounds of a recorded time, which the host's clock may disagree with.
   */
  async function dbNow(): Promise<number> {
    const {
      rows: [now],
    } = await db().query<{ now: string }>(
      `SELECT floor(EXTRACT(EPOCH FROM clock_timestamp()) * 1000)::bigint AS now`
    );
    return Number(defined(now).now);
  }

  async function setSuspended(
    clientId: string,
    suspended: boolean
  ): Promise<void> {
    await db().query(`UPDATE oauth_clients SET suspended = $1 WHERE id = $2`, [
      suspended,
      clientId,
    ]);
  }

  it('keeps a client not suspended with no time, and gives one already suspended the time of the migration', async () => {
    const realm = await seedRealm();
    const active = await seedClient(realm, 'active');
    const suspended = await seedClient(realm, 'suspended', true);
    const start = await dbNow();
    await migrate();
    const end = await dbNow();

    expect(await notValidBefore(active)).toBeNull();
    // Suspended at a time that may not be recorded: what it holds was issued before now.
    const recorded = await notValidBefore(suspended);
    expect(recorded).toBeGreaterThanOrEqual(start);
    expect(recorded).toBeLessThanOrEqual(end);
  });

  it('lets the previous release insert a client without the column', async () => {
    const realm = await seedRealm();
    await migrate();

    const client = await seedClient(realm, 'later');

    expect(await notValidBefore(client)).toBeNull();
  });

  it('records the time of the change when a client is suspended by a plain UPDATE', async () => {
    const realm = await seedRealm();
    const client = await seedClient(realm, 'app');
    await migrate();

    const start = await dbNow();
    await setSuspended(client, true);
    const end = await dbNow();

    const recorded = await notValidBefore(client);
    expect(recorded).not.toBeNull();
    expect(recorded).toBeGreaterThanOrEqual(start);
    expect(recorded).toBeLessThanOrEqual(end);
  });

  it('records the time the suspending transaction commits, not when it began or changed the row', async () => {
    const realm = await seedRealm();
    const client = await seedClient(realm, 'app');
    await migrate();

    const connection = await db().connect();
    try {
      await connection.query('BEGIN');
      await connection.query(
        `UPDATE oauth_clients SET suspended = true WHERE id = $1`,
        [client]
      );
      const {
        rows: [inside],
      } = await connection.query<{ not_valid_before: string }>(
        `SELECT not_valid_before FROM oauth_clients WHERE id = $1`,
        [client]
      );
      // Other transactions read the client as not suspended until the
      // commit, and may issue it a code or a token meanwhile.
      await connection.query(`SELECT pg_sleep(0.3)`);
      const beforeCommit = await dbNow();
      await connection.query('COMMIT');

      const committed = await notValidBefore(client);
      expect(committed).toBeGreaterThanOrEqual(beforeCommit);
      expect(committed).toBeGreaterThanOrEqual(
        Number(defined(inside).not_valid_before) + 300
      );
    } finally {
      connection.release();
    }
  });

  it('moves nothing at commit for a client suspended and lifted again in one transaction', async () => {
    const realm = await seedRealm();
    const client = await seedClient(realm, 'app');
    await migrate();

    const connection = await db().connect();
    try {
      await connection.query('BEGIN');
      await connection.query(
        `UPDATE oauth_clients SET suspended = true WHERE id = $1`,
        [client]
      );
      const {
        rows: [inside],
      } = await connection.query<{ not_valid_before: string }>(
        `SELECT not_valid_before FROM oauth_clients WHERE id = $1`,
        [client]
      );
      await connection.query(
        `UPDATE oauth_clients SET suspended = false WHERE id = $1`,
        [client]
      );
      await connection.query(`SELECT pg_sleep(0.05)`);
      await connection.query('COMMIT');

      expect(await notValidBefore(client)).toBe(
        Number(defined(inside).not_valid_before)
      );
    } finally {
      connection.release();
    }
  });

  it('keeps the time when the suspension lifts, and moves it forward when the client is suspended again', async () => {
    const realm = await seedRealm();
    const client = await seedClient(realm, 'app');
    await migrate();

    await setSuspended(client, true);
    const first = await notValidBefore(client);
    await setSuspended(client, false);
    expect(await notValidBefore(client)).toBe(first);

    await db().query(`SELECT pg_sleep(0.01)`);
    await setSuspended(client, true);
    const second = await notValidBefore(client);
    expect(second).toBeGreaterThan(first as number);
  });

  it('does not move the time for a client that was already suspended', async () => {
    const realm = await seedRealm();
    const client = await seedClient(realm, 'app');
    await migrate();
    await setSuspended(client, true);
    const first = await notValidBefore(client);

    await db().query(`SELECT pg_sleep(0.01)`);
    await setSuspended(client, true);

    expect(await notValidBefore(client)).toBe(first);
  });

  it('keeps the time of the migration for a client the previous release left suspended, once it is lifted', async () => {
    const realm = await seedRealm();
    const client = await seedClient(realm, 'app', true);
    await migrate();
    const recorded = await notValidBefore(client);

    await setSuspended(client, false);

    expect(recorded).not.toBeNull();
    expect(await notValidBefore(client)).toBe(recorded);
  });

  it('records nothing when the owner switches the client off or on: that is a pause', async () => {
    const realm = await seedRealm();
    const client = await seedClient(realm, 'app');
    await migrate();

    await db().query(`UPDATE oauth_clients SET enabled = false WHERE id = $1`, [
      client,
    ]);
    await db().query(`UPDATE oauth_clients SET enabled = true WHERE id = $1`, [
      client,
    ]);

    expect(await notValidBefore(client)).toBeNull();
  });

  it('refuses an update that clears the time or moves it back, also together with lifting the suspension', async () => {
    const realm = await seedRealm();
    const client = await seedClient(realm, 'app');
    await migrate();
    await setSuspended(client, true);
    const recorded = await notValidBefore(client);

    const refused = {
      code: '23514',
      constraint: 'oauth_clients_not_valid_before_forward_only',
      table: 'oauth_clients',
    };
    await expect(
      db().query(
        `UPDATE oauth_clients SET suspended = false, not_valid_before = NULL WHERE id = $1`,
        [client]
      )
    ).rejects.toMatchObject(refused);
    await expect(
      db().query(
        `UPDATE oauth_clients SET not_valid_before = not_valid_before - 1 WHERE id = $1`,
        [client]
      )
    ).rejects.toMatchObject(refused);

    expect(await notValidBefore(client)).toBe(recorded);
  });

  it('lets an update move the time forward, and keeps the later of that and the suspension', async () => {
    const realm = await seedRealm();
    const client = await seedClient(realm, 'app');
    await migrate();
    const later = Date.now() + 3_600_000;

    await db().query(
      `UPDATE oauth_clients SET not_valid_before = $1 WHERE id = $2`,
      [later, client]
    );
    expect(await notValidBefore(client)).toBe(later);

    await setSuspended(client, true);
    expect(await notValidBefore(client)).toBe(later);
  });

  it('leaves the time alone on an update of other columns', async () => {
    const realm = await seedRealm();
    const client = await seedClient(realm, 'app');
    await migrate();
    await setSuspended(client, true);
    const recorded = await notValidBefore(client);

    await db().query(
      `UPDATE oauth_clients SET name = 'Renamed', last_used_at = 1 WHERE id = $1`,
      [client]
    );

    expect(await notValidBefore(client)).toBe(recorded);
  });
});
