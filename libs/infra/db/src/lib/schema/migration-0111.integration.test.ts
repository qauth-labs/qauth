/**
 * Migration 0111 (#695) against a real Postgres: the realm policies' counter
 * now rises when an UPDATE changes a session limit or an event retention and
 * leaves the counter, as it did for the four columns of migration 0046, and
 * keeps every rule it had.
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
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

const MIGRATION_IDX = 111;

describe('migration 0111 — the session and retention policy columns', () => {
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

  /** A realm with policies (counter 1), as the policy store leaves one. */
  async function realmWithPolicies(name: string): Promise<string> {
    const {
      rows: [realm],
    } = await db().query<{ id: string }>(
      `INSERT INTO realms (name, policies, policy_schema_version, policies_version)
       VALUES ($1, '{"password": {"minScore": 2}}'::jsonb, '1-rc.3', 1) RETURNING id`,
      [name]
    );
    return defined(realm).id;
  }

  async function counter(realmId: string): Promise<number> {
    const {
      rows: [row],
    } = await db().query<{ policies_version: number }>(
      'SELECT policies_version FROM realms WHERE id = $1',
      [realmId]
    );
    return defined(row).policies_version;
  }

  it('leaves every row as it was', async () => {
    const realmId = await realmWithPolicies('kept');
    const {
      rows: [beforeRow],
    } = await db().query('SELECT * FROM realms WHERE id = $1', [realmId]);

    await migrate();

    const {
      rows: [afterRow],
    } = await db().query('SELECT * FROM realms WHERE id = $1', [realmId]);
    expect(afterRow).toEqual(beforeRow);
  });

  it('raises the counter on a change of a session limit or an event retention', async () => {
    const realmId = await realmWithPolicies('watched');
    // Before the migration, the session limit was no policy column.
    await db().query(
      'UPDATE realms SET sso_max_lifespan = 3600 WHERE id = $1',
      [realmId]
    );
    expect(await counter(realmId)).toBe(1);

    await migrate();

    await db().query(
      'UPDATE realms SET sso_max_lifespan = 7200 WHERE id = $1',
      [realmId]
    );
    expect(await counter(realmId)).toBe(2);
    await db().query('UPDATE realms SET sso_idle_timeout = 900 WHERE id = $1', [
      realmId,
    ]);
    await db().query(
      'UPDATE realms SET user_event_retention_days = 30 WHERE id = $1',
      [realmId]
    );
    await db().query(
      'UPDATE realms SET admin_event_retention_days = 120 WHERE id = $1',
      [realmId]
    );
    expect(await counter(realmId)).toBe(5);
    // A column of 0046 still counts.
    await db().query(
      'UPDATE realms SET access_token_lifespan = 300 WHERE id = $1',
      [realmId]
    );
    expect(await counter(realmId)).toBe(6);
  });

  it('keeps the rules of 0046: a write that sets the counter, no change, no policies yet, never back', async () => {
    const realmId = await realmWithPolicies('rules');
    const {
      rows: [bare],
    } = await db().query<{ id: string }>(
      `INSERT INTO realms (name) VALUES ('bare') RETURNING id`
    );
    await migrate();

    // The policy store's write sets the counter itself, once.
    await db().query(
      'UPDATE realms SET admin_event_retention_days = 400, policies_version = 2 WHERE id = $1',
      [realmId]
    );
    expect(await counter(realmId)).toBe(2);
    // The same value again, and a column that is no policy.
    await db().query(
      'UPDATE realms SET admin_event_retention_days = 400 WHERE id = $1',
      [realmId]
    );
    await db().query('UPDATE realms SET updated_at = 5 WHERE id = $1', [
      realmId,
    ]);
    expect(await counter(realmId)).toBe(2);
    // A realm with no policies keeps 0: the boot step fills it.
    await db().query('UPDATE realms SET sso_idle_timeout = 900 WHERE id = $1', [
      defined(bare).id,
    ]);
    expect(await counter(defined(bare).id)).toBe(0);
    // The counter never moves back.
    await expect(
      db().query('UPDATE realms SET policies_version = 1 WHERE id = $1', [
        realmId,
      ])
    ).rejects.toMatchObject({
      code: '23514',
      constraint: 'realms_policies_version_forward_only',
    });
  });

  it('still refuses admin event retention under 90 days (#536)', async () => {
    const realmId = await realmWithPolicies('short');
    await migrate();

    await expect(
      db().query(
        'UPDATE realms SET admin_event_retention_days = 89 WHERE id = $1',
        [realmId]
      )
    ).rejects.toMatchObject({ code: '23514' });
  });
});
