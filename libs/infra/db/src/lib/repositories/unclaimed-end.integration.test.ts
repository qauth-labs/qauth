/**
 * The two functions through which the web role ends an unclaimed account at
 * the first mailbox proof (migration 0104, #641; ADR-017 Decision 8), against
 * real Postgres: the lock, which holds the account and its password
 * credential while the account is unclaimed, and the end, which deletes the
 * account with every row keyed to it, the API keys and clients it owns as a
 * developer included, and refuses every account that is not unclaimed. The
 * audit log and the event store keep the ended account's id.
 *
 * Requires Docker; skips locally without it, fails on CI (requireDockerOrSkip).
 */
import { randomUUID } from 'node:crypto';

import { requireDockerOrSkip } from '@qauth-labs/shared-testing';
import { defined } from '@qauth-labs/shared-testing/defined';
import {
  afterAll,
  assert,
  beforeAll,
  beforeEach,
  describe,
  expect,
  it,
} from 'vitest';

import type { DbClient } from '../db';
import { realms } from '../schema/core';
import { createAdminGrantsRepository } from './admin-grants.repository';
import type { AdminRoleCatalog } from './admin-roles.repository';
import { type IntegrationDb, setupIntegrationDb } from './integration-setup';
import { createUsersRepository } from './users.repository';

/** The tables whose rows of an account the end removes. */
const ACCOUNT_TABLES = [
  'user_credentials',
  'user_recovery_codes',
  'oauth_consents',
  'sessions',
  'refresh_tokens',
] as const;

const BUILT_IN = ['viewer'];

/** The built-in roles alone, as the grant below names. */
const catalog: AdminRoleCatalog = {
  builtInRoleNames: BUILT_IN,
  isBuiltInRoleName: (name) => BUILT_IN.includes(name),
  validatePermissionIds: (ids) => ({ valid: true, permissionIds: [...ids] }),
};

describe("the end of an unclaimed account's functions (real Postgres, #641)", () => {
  let ctx: IntegrationDb | undefined;
  let dockerUp = false;

  beforeAll(async () => {
    dockerUp = await requireDockerOrSkip();
    if (!dockerUp) return;
    ctx = await setupIntegrationDb();
  }, 180_000);

  afterAll(async () => {
    await ctx?.teardown();
  });

  beforeEach(async (testCtx) => {
    if (!dockerUp || !ctx) {
      testCtx.skip();
      return;
    }
    await ctx.reset();
  });

  function context(): IntegrationDb {
    if (!ctx) throw new Error('integration db not initialised');
    return ctx;
  }

  const db = () => context().database.db;
  const pool = () => context().database.pool;

  async function realm(name: string): Promise<string> {
    const [row] = await db()
      .insert(realms)
      .values({ name })
      .returning({ id: realms.id });
    assert.isDefined(row);
    return row.id;
  }

  /** An account a password registration created: its address proved or not. */
  async function passwordAccount(realmId: string, proved = false) {
    const address = `${randomUUID()}@example.com`;
    const user = await createUsersRepository(db()).create(
      { realmId },
      {
        providerType: 'password',
        externalSub: address,
        credentialData: {
          password_hash: '$argon2id$hash',
          email_verified: proved,
        },
      }
    );
    return { id: user.id, address };
  }

  async function client(
    realmId: string,
    developerId: string | null
  ): Promise<string> {
    const { rows } = await pool().query<{ id: string }>(
      `INSERT INTO oauth_clients (realm_id, client_id, client_secret_hash, name, redirect_uris, developer_id)
       VALUES ($1, $2, 'h', 'App', '["https://app.example/cb"]', $3) RETURNING id::text AS id`,
      [realmId, `app-${randomUUID()}`, developerId]
    );
    return defined(rows[0]).id;
  }

  /**
   * What the account holds: a consent, a session and a refresh token at
   * another app, a recovery code, a passkey, a client it owns as a developer
   * with an API key, and an audit row.
   */
  async function holdings(realmId: string, userId: string) {
    const app = await client(realmId, null);
    await pool().query(
      `INSERT INTO oauth_consents (user_id, oauth_client_id, realm_id, scopes)
       VALUES ($1, $2, $3, '["openid"]')`,
      [userId, app, realmId]
    );
    const session = await pool().query<{ id: string }>(
      `INSERT INTO sessions (realm_id, user_id, auth_time, expires_at)
       VALUES ($1, $2, $3, $4) RETURNING id::text AS id`,
      [realmId, userId, Date.now(), Date.now() + 3_600_000]
    );
    await pool().query(
      'INSERT INTO session_clients (session_id, oauth_client_id) VALUES ($1, $2)',
      [defined(session.rows[0]).id, app]
    );
    await pool().query(
      `INSERT INTO refresh_tokens (token_hash, user_id, oauth_client_id, expires_at)
       VALUES (md5(random()::text) || md5(random()::text), $1, $2, $3)`,
      [userId, app, Date.now() + 3_600_000]
    );
    await pool().query(
      `INSERT INTO user_recovery_codes (realm_id, user_id, code_hash, created_at)
       VALUES ($1, $2, '$argon2id$code', $3)`,
      [realmId, userId, Date.now()]
    );
    await pool().query(
      `INSERT INTO user_credentials (realm_id, user_id, provider_type, external_sub, credential_data)
       VALUES ($1, $2, 'webauthn', $3, '{}'::jsonb)`,
      [realmId, userId, randomUUID()]
    );
    const owned = await client(realmId, userId);
    await pool().query(
      `INSERT INTO api_keys (realm_id, client_id, developer_id, name, key_hash, prefix, last4)
       VALUES ($1, $2, $3, 'laptop', '$argon2id$key', $4, 'abcd')`,
      [realmId, owned, userId, `qk_${randomUUID().slice(0, 8)}`]
    );
    await pool().query(
      `INSERT INTO audit_logs (user_id, event, event_type, success)
       VALUES ($1, 'user.login', 'auth', true)`,
      [userId]
    );
    return { app, owned };
  }

  async function countOf(
    table: string,
    column: string,
    id: string
  ): Promise<number> {
    const { rows } = await pool().query<{ count: number }>(
      `SELECT count(*)::int AS count FROM ${table} WHERE ${column} = $1`,
      [id]
    );
    return rows[0]?.count ?? 0;
  }

  async function inTransaction<T>(
    work: (tx: DbClient) => Promise<T>
  ): Promise<T> {
    return db().transaction(async (tx) => work(tx));
  }

  /** Lock, then end, in one transaction, as the hosted pages' adapter runs them: whether each did. */
  async function end(
    realmId: string,
    id: string,
    address: string
  ): Promise<[boolean, boolean]> {
    const users = createUsersRepository(db());
    return inTransaction(async (tx) => {
      const locked = await users.lockUnclaimed(realmId, id, address, tx);
      const successor = await users.endUnclaimed(realmId, id, address, tx);
      if (successor !== null) {
        // The database's own uuidv7(), never the ended account's id.
        expect(successor).toMatch(
          /^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/
        );
        expect(successor).not.toBe(id);
      }
      return [locked, successor !== null];
    });
  }

  it('ends an unclaimed account with every row keyed to it but its audit rows, and nothing of another', async () => {
    const realmId = await realm('unclaimed-1');
    const squatter = await passwordAccount(realmId);
    const neighbour = await passwordAccount(realmId);
    const { app, owned } = await holdings(realmId, squatter.id);
    await holdings(realmId, neighbour.id);

    expect(await end(realmId, squatter.id, squatter.address)).toEqual([
      true,
      true,
    ]);

    const users = createUsersRepository(db());
    expect(await users.findById(realmId, squatter.id)).toBeUndefined();
    for (const table of ACCOUNT_TABLES) {
      expect(await countOf(table, 'user_id', squatter.id), table).toBe(0);
    }
    // The client and the key it owned as a developer are gone; the app it
    // signed in to stays.
    expect(await countOf('oauth_clients', 'id', owned)).toBe(0);
    expect(await countOf('api_keys', 'developer_id', squatter.id)).toBe(0);
    expect(await countOf('oauth_clients', 'id', app)).toBe(1);
    // The audit row keeps the old id.
    expect(await countOf('audit_logs', 'user_id', squatter.id)).toBe(1);

    expect(await users.findById(realmId, neighbour.id)).toBeDefined();
    expect(await countOf('user_credentials', 'user_id', neighbour.id)).toBe(2);
    expect(await countOf('api_keys', 'developer_id', neighbour.id)).toBe(1);
  });

  it('ends nothing of an account that is not unclaimed, nor by another address, realm or id', async () => {
    const realmId = await realm('unclaimed-2');
    const other = await realm('unclaimed-2-other');
    const proved = await passwordAccount(realmId, true);
    const unclaimed = await passwordAccount(realmId);
    const users = createUsersRepository(db());

    expect(await end(realmId, proved.id, proved.address)).toEqual([
      false,
      false,
    ]);
    expect(await end(realmId, unclaimed.id, `x${unclaimed.address}`)).toEqual([
      false,
      false,
    ]);
    expect(await end(other, unclaimed.id, unclaimed.address)).toEqual([
      false,
      false,
    ]);
    expect(await end(realmId, randomUUID(), unclaimed.address)).toEqual([
      false,
      false,
    ]);
    expect(await users.findById(realmId, proved.id)).toBeDefined();
    expect(await users.findById(realmId, unclaimed.id)).toBeDefined();
  });

  it('never ends an account a wallet created, nor one an admin made, whose password is not its primary credential', async () => {
    const realmId = await realm('unclaimed-3');
    const users = createUsersRepository(db());
    const address = `${randomUUID()}@example.com`;
    const wallet = await users.create(
      { realmId },
      {
        providerType: 'wallet',
        externalSub: `did:jwk:${randomUUID()}`,
        credentialData: {},
      }
    );
    const walletPassword = await pool().query<{ is_primary: boolean }>(
      `INSERT INTO user_credentials (realm_id, user_id, provider_type, external_sub, credential_data)
       VALUES ($1, $2, 'password', $3, '{"password_hash":"h","email_verified":false}'::jsonb)
       RETURNING is_primary`,
      [realmId, wallet.id, address]
    );
    expect(walletPassword.rows[0]?.is_primary).toBe(false);
    expect(await end(realmId, wallet.id, address)).toEqual([false, false]);

    // An admin's account: created with no credential, its password set later.
    // Both `created_at` defaults count whole seconds: the account is a minute
    // older, so its password is not the credential written with it.
    const invited = await pool().query<{ id: string }>(
      `INSERT INTO users (realm_id, created_at)
       VALUES ($1, EXTRACT(EPOCH FROM NOW())::bigint * 1000 - 60000) RETURNING id::text AS id`,
      [realmId]
    );
    const invitedAddress = `${randomUUID()}@example.com`;
    const invitedPassword = await pool().query<{ is_primary: boolean }>(
      `INSERT INTO user_credentials (realm_id, user_id, provider_type, external_sub, credential_data)
       VALUES ($1, $2, 'password', $3, '{"password_hash":"h","email_verified":false}'::jsonb)
       RETURNING is_primary`,
      [realmId, defined(invited.rows[0]).id, invitedAddress]
    );
    expect(invitedPassword.rows[0]?.is_primary).toBe(false);
    expect(
      await end(realmId, defined(invited.rows[0]).id, invitedAddress)
    ).toEqual([false, false]);
    expect(await users.findById(realmId, wallet.id)).toBeDefined();
    expect(
      await users.findById(realmId, defined(invited.rows[0]).id)
    ).toBeDefined();
  });

  it('never ends an account an operator verified, a disabled one, an admin’s, or one owning a service account’s client', async () => {
    const realmId = await realm('unclaimed-4');
    const users = createUsersRepository(db());

    const attested = await passwordAccount(realmId);
    await pool().query(
      `UPDATE users SET operator_verified_at = $2, operator_verified_by = 'operator_cli'
        WHERE id = $1`,
      [attested.id, Date.now()]
    );
    expect(await end(realmId, attested.id, attested.address)).toEqual([
      false,
      false,
    ]);

    const disabled = await passwordAccount(realmId);
    await pool().query('UPDATE users SET enabled = false WHERE id = $1', [
      disabled.id,
    ]);
    expect(await end(realmId, disabled.id, disabled.address)).toEqual([
      false,
      false,
    ]);

    const admin = await passwordAccount(realmId);
    await createAdminGrantsRepository(db(), { catalog }).create({
      userId: admin.id,
      role: { kind: 'built-in', name: 'viewer' },
      targetRealmId: realmId,
      createdBy: null,
    });
    expect(await end(realmId, admin.id, admin.address)).toEqual([false, false]);

    const developer = await passwordAccount(realmId);
    const bound = await client(realmId, developer.id);
    const machine = await pool().query<{ id: string }>(
      `INSERT INTO users (realm_id, is_service_account) VALUES ($1, true) RETURNING id::text AS id`,
      [realmId]
    );
    await pool().query(
      `INSERT INTO service_accounts (realm_id, user_id, client_id, name)
       VALUES ($1, $2, $3, 'machine')`,
      [realmId, defined(machine.rows[0]).id, bound]
    );
    expect(await end(realmId, developer.id, developer.address)).toEqual([
      false,
      false,
    ]);

    for (const kept of [attested, disabled, admin, developer]) {
      expect(await users.findById(realmId, kept.id)).toBeDefined();
    }
  });

  it('ends nothing when the end runs without the lock and the address was proved meanwhile', async () => {
    const realmId = await realm('unclaimed-5');
    const account = await passwordAccount(realmId);
    const users = createUsersRepository(db());
    await pool().query(
      `UPDATE user_credentials
          SET credential_data = credential_data || '{"email_verified":true}'::jsonb
        WHERE user_id = $1 AND provider_type = 'password'`,
      [account.id]
    );
    expect(
      await inTransaction(async (tx) =>
        users.endUnclaimed(realmId, account.id, account.address, tx)
      )
    ).toBeNull();
    expect(await users.findById(realmId, account.id)).toBeDefined();
  });

  it('holds a verification of the address until the end commits, which then changes nothing', async () => {
    const realmId = await realm('unclaimed-6');
    const account = await passwordAccount(realmId);
    const locker = await pool().connect();
    const verifier = await pool().connect();
    try {
      await locker.query('BEGIN');
      const locked = await locker.query(
        'SELECT "id" FROM "users_lock_unclaimed"($1::uuid, $2::uuid, $3::varchar)',
        [realmId, account.id, account.address]
      );
      expect(locked.rows).toHaveLength(1);

      // A sign-in that proves the address meanwhile: its update waits for
      // the credential's lock.
      let settled = false;
      const verified = verifier
        .query(
          `UPDATE user_credentials
              SET credential_data = credential_data || '{"email_verified":true}'::jsonb
            WHERE user_id = $1 AND provider_type = 'password'`,
          [account.id]
        )
        .finally(() => {
          settled = true;
        });
      verified.catch(() => undefined);
      await new Promise((resolve) => setTimeout(resolve, 300));
      expect(settled).toBe(false);

      const ended = await locker.query(
        'SELECT "id", "successor" FROM "users_end_unclaimed"($1::uuid, $2::uuid, $3::varchar)',
        [realmId, account.id, account.address]
      );
      expect(ended.rows).toHaveLength(1);
      await locker.query('COMMIT');

      // The credential is gone: the waiting update changes no row.
      await expect(verified).resolves.toMatchObject({ rowCount: 0 });
      expect(
        await createUsersRepository(db()).findById(realmId, account.id)
      ).toBeUndefined();
    } finally {
      await locker.query('ROLLBACK').catch(() => undefined);
      locker.release();
      verifier.release();
    }
  });
});
