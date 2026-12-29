/**
 * The functions through which the account API deletes an account at its
 * person's own request (migration 0120, #692; ADR-020 §3), against real
 * Postgres: whether the account is one its person may delete, and the
 * deletion, which leaves no row that names the account but the audit rows,
 * and refuses an admin's account, a service account's, a disabled one and
 * one whose client a service account is bound to, whoever calls it.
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
import { createApiKeysRepository } from './api-keys.repository';
import { type IntegrationDb, setupIntegrationDb } from './integration-setup';
import { createOAuthConsentsRepository } from './oauth-consents.repository';
import { createUsersRepository } from './users.repository';

const BUILT_IN = ['viewer'];

/** The built-in roles alone, as the grant below names. */
const catalog: AdminRoleCatalog = {
  builtInRoleNames: BUILT_IN,
  isBuiltInRoleName: (name) => BUILT_IN.includes(name),
  validatePermissionIds: (ids) => ({ valid: true, permissionIds: [...ids] }),
};

describe("a person's own deletion's functions (real Postgres, #692)", () => {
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

  async function account(realmId: string): Promise<string> {
    const user = await createUsersRepository(db()).create(
      { realmId },
      {
        providerType: 'password',
        externalSub: `${randomUUID()}@example.com`,
        credentialData: {
          password_hash: '$argon2id$hash',
          email_verified: true,
        },
      }
    );
    return user.id;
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
   * another app, a recovery code, a passkey, a device, a client it owns as a
   * developer with an API key, a resource server it registered, and an audit
   * row.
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
    await pool().query(
      `INSERT INTO user_devices (realm_id, user_id, device_hash, first_seen_at, last_seen_at)
       VALUES ($1, $2, md5(random()::text) || md5(random()::text), $3, $3)`,
      [realmId, userId, Date.now()]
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

  /**
   * Every column of every table that holds `id`, as `table.column`: found
   * from the catalog, so a table added later is searched too.
   */
  async function columnsNaming(id: string): Promise<string[]> {
    const { rows: columns } = await pool().query<{
      table: string;
      column: string;
    }>(
      `SELECT c.table_name AS "table", c.column_name AS "column"
         FROM information_schema.columns c
         JOIN information_schema.tables t
           ON t.table_schema = c.table_schema AND t.table_name = c.table_name
        WHERE c.table_schema = 'public' AND t.table_type = 'BASE TABLE'
          AND c.data_type IN ('uuid', 'text', 'character varying', 'jsonb')
        ORDER BY 1, 2`
    );
    expect(columns.length).toBeGreaterThan(100);
    const found: string[] = [];
    for (const { table, column } of columns) {
      const { rows } = await pool().query(
        `SELECT 1 FROM "${table}" WHERE "${column}"::text LIKE '%' || $1 || '%' LIMIT 1`,
        [id]
      );
      if (rows.length > 0) found.push(`${table}.${column}`);
    }
    return found;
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

  /** Lock, then delete, in one transaction, as the account API runs them. */
  async function remove(realmId: string, id: string): Promise<boolean> {
    const users = createUsersRepository(db());
    return db().transaction(async (tx) => {
      const client_ = tx as unknown as DbClient;
      await users.lockForDeletion(realmId, id, client_);
      return users.deleteOwnAccount(realmId, id, client_);
    });
  }

  it('leaves no row that names the account but its audit rows, and nothing of another account changed', async () => {
    const realmId = await realm('self-deletion-1');
    const person = await account(realmId);
    const neighbour = await account(realmId);
    const { app, owned } = await holdings(realmId, person);
    await holdings(realmId, neighbour);
    const before = await columnsNaming(neighbour);
    expect(await columnsNaming(person)).toEqual(before);
    const users = createUsersRepository(db());
    expect(await users.selfDeletionAllowed(realmId, person)).toBe(true);

    expect(await remove(realmId, person)).toBe(true);

    expect(await columnsNaming(person)).toEqual(['audit_logs.user_id']);
    expect(await countOf('oauth_clients', 'id', owned)).toBe(0);
    // The app it signed in to is another's, and stays.
    expect(await countOf('oauth_clients', 'id', app)).toBe(1);
    expect(await columnsNaming(neighbour)).toEqual(before);

    // Once more: there is nothing left to delete.
    expect(await users.selfDeletionAllowed(realmId, person)).toBe(false);
    expect(await remove(realmId, person)).toBe(false);
  });

  it('counts what a deletion takes: the consents and the keys that still work', async () => {
    const realmId = await realm('self-deletion-counts');
    const other = await realm('self-deletion-counts-other');
    const person = await account(realmId);
    const consents = createOAuthConsentsRepository(db());
    const apiKeys = createApiKeysRepository(db());
    expect(await consents.countActiveForUser(realmId, person)).toBe(0);
    expect(await apiKeys.countActiveByDeveloper(realmId, person)).toBe(0);

    await holdings(realmId, person);
    await holdings(realmId, person);
    expect(await consents.countActiveForUser(realmId, person)).toBe(2);
    expect(await apiKeys.countActiveByDeveloper(realmId, person)).toBe(2);
    expect(await consents.countActiveForUser(other, person)).toBe(0);
    expect(await apiKeys.countActiveByDeveloper(other, person)).toBe(0);

    // One of each revoked: the count leaves it out.
    for (const table of ['oauth_consents', 'api_keys']) {
      const column = table === 'api_keys' ? 'developer_id' : 'user_id';
      await pool().query(
        `UPDATE ${table} SET revoked_at = $2
          WHERE id = (SELECT id FROM ${table} WHERE ${column} = $1 ORDER BY id LIMIT 1)`,
        [person, Date.now()]
      );
    }
    expect(await consents.countActiveForUser(realmId, person)).toBe(1);
    expect(await apiKeys.countActiveByDeveloper(realmId, person)).toBe(1);
  });

  it('deletes nothing for an unknown id, or another realm’s account', async () => {
    const realmId = await realm('self-deletion-2');
    const other = await realm('self-deletion-2-other');
    const person = await account(realmId);
    const users = createUsersRepository(db());

    expect(await users.selfDeletionAllowed(other, person)).toBe(false);
    expect(await remove(other, person)).toBe(false);
    expect(await remove(realmId, randomUUID())).toBe(false);
    expect(await users.findById(realmId, person)).toBeDefined();
  });

  it('never deletes a disabled account, an admin’s, a service account’s, or one owning a service account’s client', async () => {
    const realmId = await realm('self-deletion-3');
    const users = createUsersRepository(db());

    const disabled = await account(realmId);
    await pool().query('UPDATE users SET enabled = false WHERE id = $1', [
      disabled,
    ]);

    const admin = await account(realmId);
    const grants = createAdminGrantsRepository(db(), { catalog });
    const grant = await grants.create({
      userId: admin,
      role: { kind: 'built-in', name: 'viewer' },
      targetRealmId: realmId,
      createdBy: null,
    });

    const developer = await account(realmId);
    const bound = await client(realmId, developer);
    const machine = await pool().query<{ id: string }>(
      `INSERT INTO users (realm_id, is_service_account) VALUES ($1, true) RETURNING id::text AS id`,
      [realmId]
    );
    await pool().query(
      `INSERT INTO service_accounts (realm_id, user_id, client_id, name)
       VALUES ($1, $2, $3, 'machine')`,
      [realmId, defined(machine.rows[0]).id, bound]
    );

    for (const kept of [
      disabled,
      admin,
      developer,
      defined(machine.rows[0]).id,
    ]) {
      expect(await users.selfDeletionAllowed(realmId, kept), kept).toBe(false);
      expect(await remove(realmId, kept), kept).toBe(false);
      expect(await users.findById(realmId, kept), kept).toBeDefined();
    }
    // The developer's client is untouched too: the refusal comes first.
    expect(await countOf('oauth_clients', 'id', bound)).toBe(1);

    // Once its grants are revoked, the account is a person's again.
    await grants.revoke(realmId, grant.id);
    expect(await users.selfDeletionAllowed(realmId, admin)).toBe(true);
    expect(await remove(realmId, admin)).toBe(true);
  });

  it('refuses an account made an admin while the deletion waited for its lock', async () => {
    const realmId = await realm('self-deletion-4');
    const person = await account(realmId);
    const users = createUsersRepository(db());
    const granter = await pool().connect();
    try {
      // The grant's foreign key holds the account's key-share lock until it commits.
      await granter.query('BEGIN');
      await granter.query(
        `INSERT INTO admin_grants (user_id, built_in_role, target_realm_id) VALUES ($1, 'viewer', $2)`,
        [person, realmId]
      );
      let settled = false;
      const deletion = db()
        .transaction((tx) =>
          users.deleteOwnAccount(realmId, person, tx as unknown as DbClient)
        )
        .finally(() => {
          settled = true;
        });
      await new Promise((resolve) => setTimeout(resolve, 300));
      expect(settled).toBe(false);
      await granter.query('COMMIT');
      expect(await deletion).toBe(false);
    } finally {
      granter.release();
    }
    expect(await users.findById(realmId, person)).toBeDefined();
  });
});
