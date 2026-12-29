/**
 * What the admin API's account operations read and write (#1322), against
 * real Postgres: the user list, realm-scoped, filtered and paged by cursor;
 * an account created by invitation, with no credential; the invitation's
 * use-once trigger; the names changed; and the switch, which leaves a
 * service account's and an admin's account as they are and moves
 * `not_valid_before` when it disables.
 *
 * Requires Docker; skips locally without it, fails on CI (requireDockerOrSkip).
 */
import { createHash, randomBytes, randomUUID } from 'node:crypto';

import { requireDockerOrSkip } from '@qauth-labs/shared-testing';
import { defined } from '@qauth-labs/shared-testing/defined';
import { sql } from 'drizzle-orm';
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
import { createServiceAccountsRepository } from './service-accounts.repository';
import { createUserAttributesRepository } from './user-attributes.repository';
import { createUserCredentialsRepository } from './user-credentials.repository';
import { createUsersRepository } from './users.repository';

const BUILT_IN = ['viewer', 'editor', 'security-admin'];

/** The auth server's role catalog, as far as writing a grant needs it. */
const catalog: AdminRoleCatalog = {
  builtInRoleNames: BUILT_IN,
  isBuiltInRoleName: (name) => BUILT_IN.includes(name),
  validatePermissionIds: (ids) => ({ valid: true, permissionIds: [...ids] }),
};

const DAY_MS = 86_400_000;

describe("the admin API's account operations (real Postgres, #1322)", () => {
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
  const users = () => createUsersRepository(db());

  async function realm(name: string, isOperator = false): Promise<string> {
    const [row] = await db()
      .insert(realms)
      .values({ name, isOperator })
      .returning({ id: realms.id });
    assert.isDefined(row);
    return row.id;
  }

  /**
   * A password account of the realm, created at `createdAt`. The primary
   * credential takes the database's clock and must share the account's
   * creation time (0068), so both are back-dated together after the insert.
   */
  async function account(
    realmId: string,
    address: string,
    createdAt = Date.now()
  ) {
    const created = await users().create(
      { realmId },
      {
        providerType: 'password',
        externalSub: address,
        credentialData: {
          password_hash: '$argon2id$hash',
          email_verified: true,
        },
      }
    );
    await inTransaction(async (tx) => {
      await tx.execute(
        sql`UPDATE users SET created_at = ${createdAt}, updated_at = ${createdAt} WHERE id = ${created.id}`
      );
      await tx.execute(
        sql`UPDATE user_credentials SET created_at = ${createdAt} WHERE user_id = ${created.id}`
      );
    });
    return { ...created, createdAt, updatedAt: createdAt };
  }

  async function inTransaction<T>(
    work: (tx: DbClient) => Promise<T>
  ): Promise<T> {
    return db().transaction(async (tx) => work(tx));
  }

  function tokenHash(): Buffer {
    return createHash('sha256').update(randomBytes(32)).digest();
  }

  async function invite(
    realmId: string,
    address: string | null,
    createdAt = Date.now()
  ) {
    return inTransaction((tx) =>
      users().invite(
        realmId,
        {
          firstName: 'Ada',
          lastName: 'Lovelace',
          createdAt,
          invitation:
            address === null
              ? null
              : {
                  address,
                  tokenHash: tokenHash(),
                  expiresAt: createdAt + DAY_MS,
                },
        },
        tx
      )
    );
  }

  it('lists the realm’s accounts alone, newest first, and pages them by cursor', async () => {
    const realmId = await realm('list-1');
    const other = await realm('list-2');
    const base = Date.now() - 10_000;
    const made = [];
    for (let index = 0; index < 5; index += 1) {
      made.push(
        await account(realmId, `person${index}@example.com`, base + index)
      );
    }
    // Two of the same instant: the id breaks the tie.
    made.push(await account(realmId, 'twin@example.com', base + 4));
    await account(other, 'elsewhere@example.com', base + 100);

    const seen: string[] = [];
    let after: { at: number; id: string } | undefined;
    for (;;) {
      const page = await users().pageForAdmin(realmId, { limit: 2, after });
      if (page.length === 0) break;
      for (const row of page) {
        expect(row.realmId).toBe(realmId);
        seen.push(row.id);
      }
      const last = defined(page[page.length - 1]);
      after = { at: last.createdAt, id: last.id };
    }
    const expected = [...made]
      .sort((a, b) => b.createdAt - a.createdAt || (a.id < b.id ? 1 : -1))
      .map((row) => row.id);
    expect(seen).toEqual(expected);
  });

  it('filters by search, switch, attribute, role, credential type, creation and last sign-in', async () => {
    const realmId = await realm('filter-1');
    const now = Date.now();
    const alice = await account(realmId, 'alice@example.com', now - 5 * DAY_MS);
    const bob = await account(realmId, 'bob_100%@example.com', now - DAY_MS);
    const invited = await invite(
      realmId,
      'carol@example.org',
      now - 2 * DAY_MS
    );
    await pool().query(
      'UPDATE users SET last_login_at = $1, first_name = $2 WHERE id = $3',
      [now - 1000, 'Alicia', alice.id]
    );
    await pool().query('UPDATE users SET enabled = false WHERE id = $1', [
      bob.id,
    ]);
    await createUserAttributesRepository(db()).upsertMany(alice.id, [
      {
        source: 'idp',
        attrKey: 'department',
        attrValue: 'research',
        verified: true,
      },
    ]);
    const { rows: roleRows } = await pool().query<{ id: string }>(
      `INSERT INTO roles (realm_id, name) VALUES ($1, 'auditor') RETURNING id::text AS id`,
      [realmId]
    );
    await pool().query(
      'INSERT INTO user_roles (user_id, role_id) VALUES ($1, $2)',
      [bob.id, defined(roleRows[0]).id]
    );

    const ids = async (
      filter: Parameters<ReturnType<typeof users>['pageForAdmin']>[2]
    ) =>
      (await users().pageForAdmin(realmId, { limit: 50 }, filter))
        .map((row) => row.id)
        .sort();
    const sorted = (...list: string[]) => [...list].sort();

    expect(await ids({ search: 'ALICIA' })).toEqual([alice.id]);
    expect(await ids({ search: 'carol@' })).toEqual([invited.id]);
    expect(await ids({ search: '100%' })).toEqual([bob.id]);
    // `%` and `_` match themselves.
    expect(await ids({ search: '_' })).toEqual([bob.id]);
    expect(await ids({ search: bob.id })).toEqual([bob.id]);
    expect(await ids({ enabled: false })).toEqual([bob.id]);
    expect(await ids({ attribute: { key: 'department' } })).toEqual([alice.id]);
    expect(
      await ids({ attribute: { key: 'department', value: 'sales' } })
    ).toEqual([]);
    expect(await ids({ roleId: defined(roleRows[0]).id })).toEqual([bob.id]);
    expect(await ids({ roleId: 'not-a-uuid' })).toEqual([]);
    expect(await ids({ credentialType: 'password' })).toEqual(
      sorted(alice.id, bob.id)
    );
    expect(await ids({ createdAfter: now - 3 * DAY_MS })).toEqual(
      sorted(bob.id, invited.id)
    );
    expect(await ids({ createdBefore: now - 3 * DAY_MS })).toEqual([alice.id]);
    expect(await ids({ lastSignInAfter: now - DAY_MS })).toEqual([alice.id]);
    expect(await ids({ lastSignInBefore: now })).toEqual([alice.id]);
  });

  it('invites an account with no credential, its address normalized and its token hashed', async () => {
    const realmId = await realm('invite-1');
    const created = await invite(realmId, 'dora@example.com');

    expect(await users().findById(realmId, created.id)).toMatchObject({
      firstName: 'Ada',
      lastName: 'Lovelace',
      enabled: true,
      isServiceAccount: false,
      operatorVerifiedAt: null,
    });
    const { rows } = await pool().query(
      'SELECT 1 FROM user_credentials WHERE user_id = $1',
      [created.id]
    );
    expect(rows).toEqual([]);
    expect(await users().findInvitations(realmId, [created.id])).toEqual([
      expect.objectContaining({
        userId: created.id,
        address: 'dora@example.com',
        usedAt: null,
      }),
    ]);
    // Another realm sees none of it.
    const other = await realm('invite-2');
    expect(await users().findInvitations(other, [created.id])).toEqual([]);
    // And an account with no address holds no invitation.
    const passkeyOnly = await invite(realmId, null);
    expect(await users().findInvitations(realmId, [passkeyOnly.id])).toEqual(
      []
    );
  });

  it('refuses an invitation past 7 days, an address not normalized, or a realm that is not there', async () => {
    const realmId = await realm('invite-3');
    const createdAt = Date.now();
    const call = (input: {
      realm?: string;
      address?: string;
      expiresAt?: number;
    }) =>
      inTransaction((tx) =>
        users().invite(
          input.realm ?? realmId,
          {
            firstName: null,
            lastName: null,
            createdAt,
            invitation: {
              address: input.address ?? 'eve@example.com',
              tokenHash: tokenHash(),
              expiresAt: input.expiresAt ?? createdAt + DAY_MS,
            },
          },
          tx
        )
      );
    await expect(
      call({ expiresAt: createdAt + 7 * DAY_MS + 1 })
    ).rejects.toThrow();
    await expect(call({ expiresAt: createdAt })).rejects.toThrow();
    await expect(call({ address: 'Eve@Example.com' })).rejects.toThrow();
    await expect(call({ realm: randomUUID() })).rejects.toThrow();
    // A creation time ahead of the database's clock would stretch the
    // token's life past 7 days from now: refused.
    const ahead = Date.now() + 30 * DAY_MS;
    await expect(
      inTransaction((tx) =>
        users().invite(
          realmId,
          {
            firstName: null,
            lastName: null,
            createdAt: ahead,
            invitation: {
              address: 'eve@example.com',
              tokenHash: tokenHash(),
              expiresAt: ahead + DAY_MS,
            },
          },
          tx
        )
      )
    ).rejects.toThrow();
    const { rows } = await pool().query<{ count: number }>(
      'SELECT count(*)::int AS count FROM users WHERE realm_id = $1',
      [realmId]
    );
    expect(rows[0]?.count).toBe(0);
  });

  it('lets an invitation be redeemed once, before it expires, and changed in no other way', async () => {
    const realmId = await realm('invite-4');
    const created = await invite(realmId, 'finn@example.com');
    const update = (statement: string) =>
      pool().query(
        `UPDATE user_invitations SET ${statement} WHERE user_id = $1`,
        [created.id]
      );

    await expect(update(`address = 'other@example.com'`)).rejects.toMatchObject(
      {
        code: '23514',
      }
    );
    await expect(update('expires_at = expires_at + 1')).rejects.toMatchObject({
      code: '23514',
    });
    await expect(update('used_at = created_at')).resolves.toBeDefined();
    await expect(update('used_at = NULL')).rejects.toMatchObject({
      code: '23514',
    });

    const expired = await invite(
      realmId,
      'gail@example.com',
      Date.now() - 2 * DAY_MS
    );
    await expect(
      pool().query(
        'UPDATE user_invitations SET used_at = created_at + 1 WHERE user_id = $1',
        [expired.id]
      )
    ).rejects.toMatchObject({ code: '23514' });
  });

  it("changes a person's names, never a service account's, nor another realm's account", async () => {
    const realmId = await realm('names-1');
    const person = await account(realmId, 'hana@example.com');
    const operator = await realm('operator', true);
    const service = await createServiceAccountsRepository(db()).create({
      realmId: operator,
      name: 'rp-reporting',
      clientId: 'rp-reporting',
      jwks: { keys: [{ kty: 'EC', crv: 'P-256', x: 'x', y: 'y', kid: 'k1' }] },
      createdBy: null,
    });
    const rename = (realm: string, id: string) =>
      inTransaction((tx) =>
        users().updateProfile(
          realm,
          id,
          { firstName: 'Hana', lastName: null },
          tx
        )
      );

    expect(await rename(realmId, person.id)).toBe(true);
    expect(await users().findById(realmId, person.id)).toMatchObject({
      firstName: 'Hana',
      lastName: null,
    });
    expect(await rename(operator, service.userId)).toBe(false);
    expect(await rename(operator, person.id)).toBe(false);
    expect(await rename(realmId, 'not-a-uuid')).toBe(false);
  });

  it("disables and enables a person's account, never an admin's or a service account's", async () => {
    const realmId = await realm('switch-1');
    const person = await account(realmId, 'ivan@example.com');
    const admin = await account(realmId, 'jo@example.com');
    const grants = createAdminGrantsRepository(db(), { catalog });
    const grant = await grants.create({
      userId: admin.id,
      role: { kind: 'built-in', name: 'viewer' },
      targetRealmId: realmId,
      createdBy: null,
    });
    const set = (id: string, enabled: boolean) =>
      inTransaction((tx) => users().setEnabled(realmId, id, enabled, tx));

    expect(
      await inTransaction((tx) => users().lockForChange(realmId, person.id, tx))
    ).toBe(true);
    expect(
      await inTransaction((tx) =>
        users().lockForChange(realmId, randomUUID(), tx)
      )
    ).toBe(false);
    expect(await set(person.id, false)).toBe(true);
    const disabled = await users().findById(realmId, person.id);
    expect(disabled).toMatchObject({ enabled: false });
    expect(disabled?.notValidBefore).toEqual(expect.any(Number));
    // Already disabled: left as it is.
    expect(await set(person.id, false)).toBe(false);
    expect(await set(person.id, true)).toBe(true);
    expect(await users().findById(realmId, person.id)).toMatchObject({
      enabled: true,
    });

    expect(await set(admin.id, false)).toBe(false);
    await grants.revoke(realmId, grant.id);
    expect(await set(admin.id, false)).toBe(true);
    // Another realm's call reaches nothing.
    const other = await realm('switch-2');
    expect(
      await inTransaction((tx) =>
        users().setEnabled(other, person.id, false, tx)
      )
    ).toBe(false);
  });

  it('reads credential summaries without their data, and attributes of the realm’s account alone', async () => {
    const realmId = await realm('read-1');
    const person = await account(realmId, 'kim@example.com');
    await createUserCredentialsRepository(db()).create({
      userId: person.id,
      realmId,
      providerType: 'webauthn',
      externalSub: 'credential-id-1',
      credentialData: { public_key: 'secret-ish' },
    });
    await createUserAttributesRepository(db()).upsertMany(person.id, [
      { source: 'idp', attrKey: 'locale', attrValue: 'tr-TR', verified: false },
    ]);

    const summaries = await createUserCredentialsRepository(
      db()
    ).listSummariesByUserIds(realmId, [person.id]);
    expect(summaries).toHaveLength(2);
    expect(
      summaries.find((row) => row.providerType === 'password')?.identifier
    ).toBe('kim@example.com');
    expect(
      summaries.find((row) => row.providerType === 'webauthn')?.identifier
    ).toBeNull();
    expect(JSON.stringify(summaries)).not.toContain('secret-ish');
    expect(JSON.stringify(summaries)).not.toContain('argon2id');

    const attributes = createUserAttributesRepository(db());
    expect(await attributes.listForAccount(realmId, person.id)).toEqual([
      {
        key: 'locale',
        value: 'tr-TR',
        source: 'idp',
        verified: false,
        expiresAt: null,
      },
    ]);
    const other = await realm('read-2');
    expect(await attributes.listForAccount(other, person.id)).toEqual([]);
    expect(
      await createUserCredentialsRepository(db()).listSummariesByUserIds(
        other,
        [person.id]
      )
    ).toEqual([]);
  });
});
