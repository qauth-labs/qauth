/**
 * Migration 0138 against a real Postgres: it marks the accounts whose address
 * an admin changed and nobody proved since, and from then on a change of a
 * proved address marks the account, which `users_lock_unclaimed` then keeps.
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

const MIGRATION_IDX = 138;

describe('migration 0138 — an account claimed before its address changed', () => {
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

  it('marks the accounts changed before it, and each proved one changed after it', async (testCtx) => {
    if (!pool || !container) return testCtx.skip();
    const query = async <Row extends object>(
      sql: string,
      values: unknown[] = []
    ) => (await defined(pool).query<Row>(sql, values)).rows;
    const [realm] = await query<{ id: string }>(
      `INSERT INTO realms (name) VALUES ('r') RETURNING id`
    );
    const realmId = defined(realm).id;
    // The account and its primary credential in one transaction, as every
    // account-creation path writes them: both take its time as `created_at`,
    // which the database asks of a primary credential (migration 0068).
    const account = async (
      address: string,
      proved: boolean
    ): Promise<string> => {
      const client = await defined(pool).connect();
      try {
        await client.query('BEGIN');
        const { rows } = await client.query<{ id: string }>(
          `INSERT INTO users (realm_id) VALUES ($1) RETURNING id`,
          [realmId]
        );
        const userId = defined(rows[0]).id;
        await client.query(
          `INSERT INTO user_credentials
             (realm_id, user_id, provider_type, external_sub, is_primary, credential_data)
           VALUES ($1, $2, 'password', $3, true,
                   jsonb_build_object('password_hash', 'hash', 'email_verified', $4::boolean))`,
          [realmId, userId, address, proved]
        );
        await client.query('COMMIT');
        return userId;
      } catch (error) {
        await client.query('ROLLBACK');
        throw error;
      } finally {
        client.release();
      }
    };
    const changedEvent = (userId: string) =>
      query(
        `INSERT INTO events (id, realm_id, category, type, time, subject_type, subject_id, data, schema_version)
         VALUES (uuidv7(), $1, 'user', 'urn:qauth:event:user.identifier_changed:v1-rc.0', 1700,
                 'user', $2, '{}', 1)`,
        [realmId, userId]
      );
    const change = (userId: string, address: string) =>
      query('SELECT * FROM users_change_password_identifier($1, $2, $3)', [
        realmId,
        userId,
        address,
      ]);
    const claimedAt = async (userId: string) =>
      (
        await query<{ claimed_at: string | null }>(
          'SELECT claimed_at FROM users WHERE id = $1',
          [userId]
        )
      )[0]?.claimed_at;
    const endable = async (userId: string, address: string) =>
      (
        await query('SELECT * FROM users_lock_unclaimed($1, $2, $3)', [
          realmId,
          userId,
          address,
        ])
      ).length === 1;

    const changed = await account('changed@example.com', false);
    await changedEvent(changed);
    const provedSince = await account('proved-since@example.com', true);
    await changedEvent(provedSince);
    const never = await account('never@example.com', false);

    await applyQauthMigrations(container.connectionString, through);

    expect(await claimedAt(changed)).toBe('1700');
    expect(await claimedAt(provedSince)).toBeNull();
    expect(await claimedAt(never)).toBeNull();
    expect(await endable(changed, 'changed@example.com')).toBe(false);
    expect(await endable(never, 'never@example.com')).toBe(true);

    // An address nobody proved, changed: still unclaimed.
    expect(await change(never, 'never-2@example.com')).toHaveLength(1);
    expect(await claimedAt(never)).toBeNull();
    expect(await endable(never, 'never-2@example.com')).toBe(true);

    // A proved one, changed: claimed, once and for good.
    expect(await change(provedSince, 'moved@example.com')).toHaveLength(1);
    const first = await claimedAt(provedSince);
    expect(Number(first)).toBeGreaterThan(1700);
    expect(await change(provedSince, 'moved-2@example.com')).toHaveLength(1);
    expect(await claimedAt(provedSince)).toBe(first);
    expect(await endable(provedSince, 'moved-2@example.com')).toBe(false);
  });
});
