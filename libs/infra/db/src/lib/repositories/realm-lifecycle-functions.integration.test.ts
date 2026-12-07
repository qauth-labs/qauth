/**
 * The three functions the admin API's realm lifecycle operations run through
 * as the admin role (migration 0088, #694), against real Postgres, through
 * the repository methods that call them: a realm's deletion, never the
 * operator realm's; after the operator-realm split, the revocation of the
 * grants on other realms that the former operator realm's accounts hold; and
 * the new operator realm's first admin, only while that realm holds no
 * account.
 *
 * Requires Docker; skips locally without it, fails on CI (requireDockerOrSkip).
 */
import { randomUUID } from 'node:crypto';

import { requireDockerOrSkip } from '@qauth-labs/shared-testing';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import { realms } from '../schema/core';
import {
  adminEnrolmentTokenHash,
  createAdminEnrolmentsRepository,
} from './admin-enrolments.repository';
import { createAdminGrantsRepository } from './admin-grants.repository';
import type { AdminRoleCatalog } from './admin-roles.repository';
import { type IntegrationDb, setupIntegrationDb } from './integration-setup';
import { createRealmsRepository } from './realms.repository';
import { createUsersRepository } from './users.repository';

const BUILT_IN = ['viewer', 'editor', 'security-admin'];

/** A stand-in for the auth server's role catalog: the built-in roles alone. */
const catalog: AdminRoleCatalog = {
  builtInRoleNames: BUILT_IN,
  isBuiltInRoleName: (name) => BUILT_IN.includes(name),
  validatePermissionIds: (ids) => ({ valid: true, permissionIds: [...ids] }),
};

describe("the realm lifecycle's functions (real Postgres, #694)", () => {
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

  async function realm(name: string, isOperator = false): Promise<string> {
    const [row] = await db()
      .insert(realms)
      .values({ name, isOperator })
      .returning({ id: realms.id });
    return row.id;
  }

  async function account(realmId: string): Promise<string> {
    const created = await createUsersRepository(db()).create(
      { realmId },
      {
        providerType: 'password',
        externalSub: `${randomUUID()}@example.com`,
        credentialData: { password_hash: '$argon2id$hash', email_verified: true },
      }
    );
    return created.id;
  }

  async function grant(userId: string, targetRealmId: string | null): Promise<string> {
    const created = await createAdminGrantsRepository(db(), { catalog }).create({
      userId,
      role: { kind: 'built-in', name: 'security-admin' },
      targetRealmId,
      createdBy: null,
    });
    return created.id;
  }

  async function revokedAt(grantId: string): Promise<number | null> {
    const { rows } = await pool().query<{ revoked_at: string | null }>(
      'SELECT revoked_at FROM admin_grants WHERE id = $1',
      [grantId]
    );
    const value = rows[0]?.revoked_at ?? null;
    return value === null ? null : Number(value);
  }

  /** Move the operator flag from `from` to `to`, as the split does. */
  async function moveOperator(from: string, to: string): Promise<void> {
    const repository = createRealmsRepository(db());
    await db().transaction(async (tx) => {
      await repository.setOperator(from, false, tx);
      await repository.setOperator(to, true, tx);
    });
  }

  it('deletes a realm with what is in it, and never the operator realm', async () => {
    const operator = await realm('ops-delete', true);
    const tenant = await realm('tenant-delete');
    const user = await account(tenant);
    const repository = createRealmsRepository(db());

    await expect(repository.delete(operator)).resolves.toBe(false);
    await expect(repository.findById(operator)).resolves.toMatchObject({ id: operator });

    await expect(repository.delete(tenant)).resolves.toBe(true);
    await expect(repository.findById(tenant)).resolves.toBeUndefined();
    const { rows } = await pool().query('SELECT 1 FROM users WHERE id = $1', [user]);
    expect(rows).toEqual([]);

    // An id of no realm, and a value that is no id, delete nothing.
    await expect(repository.delete(randomUUID())).resolves.toBe(false);
    await expect(repository.delete('not-a-realm')).resolves.toBe(false);
  });

  it("removes a realm's endpoint host, never its issuer host or another realm's", async () => {
    const repository = createRealmsRepository(db());
    const suffix = randomUUID().slice(0, 8);
    const issuerHost = `hosts-${suffix}.example.com`;
    const { realm: owner } = await repository.createWithPrimaryHost(
      { name: `hosts-${suffix}`, issuer: `https://${issuerHost}`, enabled: true },
      issuerHost
    );
    const other = await realm(`hosts-other-${suffix}`);
    const endpoint = `api-${suffix}.internal`;
    await repository.addEndpointHost(owner.id, endpoint);
    const hostsOf = async (realmId: string) =>
      (await repository.listHosts(realmId)).map(({ host }) => host);

    // The issuer host stays, and another realm removes nothing of this one's.
    await expect(repository.removeEndpointHost(owner.id, issuerHost)).resolves.toBe(false);
    await expect(repository.removeEndpointHost(other, endpoint)).resolves.toBe(false);
    await expect(repository.removeEndpointHost('not-a-realm', endpoint)).resolves.toBe(false);
    expect(await hostsOf(owner.id)).toEqual([issuerHost, endpoint]);

    // The endpoint host goes, once.
    await expect(repository.removeEndpointHost(owner.id, endpoint.toUpperCase())).resolves.toBe(
      true
    );
    await expect(repository.removeEndpointHost(owner.id, endpoint)).resolves.toBe(false);
    expect(await hostsOf(owner.id)).toEqual([issuerHost]);
  });

  it('revokes only the void grants, and nothing while the realm is the operator realm', async () => {
    const former = await realm('former-operator', true);
    const fresh = await realm('new-operator');
    const admin = await account(former);
    const everyRealm = await grant(admin, null);
    const own = await grant(admin, former);
    const onOther = await grant(admin, fresh);
    const grants = createAdminGrantsRepository(db(), { catalog });

    // Still the operator realm: every grant fits, and none is revoked.
    await expect(grants.revokeVoid(former)).resolves.toEqual([]);
    expect(await revokedAt(everyRealm)).toBeNull();

    await moveOperator(former, fresh);
    const revoked = await grants.revokeVoid(former);
    expect([...revoked].sort()).toEqual([everyRealm, onOther].sort());
    expect(await revokedAt(everyRealm)).toBeTypeOf('number');
    expect(await revokedAt(onOther)).toBeTypeOf('number');
    // A grant on the realm itself still grants: it stays.
    expect(await revokedAt(own)).toBeNull();
    // Run again, it finds nothing left to revoke.
    await expect(grants.revokeVoid(former)).resolves.toEqual([]);
  });

  it("enrols the operator realm's first admin on every realm, once, and only there", async () => {
    const former = await realm('former-enrol', true);
    const fresh = await realm('fresh-enrol');
    const creator = await account(former);
    const enrolments = createAdminEnrolmentsRepository(db());
    const createdAt = Date.now();
    const expiresAt = createdAt + 3_600_000;

    // Not the operator realm yet: refused, and nothing is written.
    await expect(
      enrolments.issueFirstOperatorAdmin({
        realmId: fresh,
        createdAt,
        expiresAt,
        createdBy: creator,
      })
    ).rejects.toThrow();
    const none = await pool().query('SELECT 1 FROM users WHERE realm_id = $1', [fresh]);
    expect(none.rows).toEqual([]);

    await moveOperator(former, fresh);
    const issued = await enrolments.issueFirstOperatorAdmin({
      realmId: fresh,
      createdAt,
      expiresAt,
      createdBy: creator,
    });

    const { rows: accounts } = await pool().query<{ id: string; realm_id: string }>(
      'SELECT id::text AS id, realm_id::text AS realm_id FROM users WHERE realm_id = $1',
      [fresh]
    );
    expect(accounts).toEqual([{ id: issued.accountId, realm_id: fresh }]);
    const { rows: grants } = await pool().query(
      `SELECT built_in_role, target_realm_id, created_by::text AS created_by, revoked_at
         FROM admin_grants WHERE id = $1`,
      [issued.grantId]
    );
    expect(grants).toEqual([
      {
        built_in_role: 'security-admin',
        target_realm_id: null,
        created_by: creator,
        revoked_at: null,
      },
    ]);
    // Only the token's hash is stored, and the token redeems the enrolment.
    const { rows: stored } = await pool().query<{ token_hash: Buffer }>(
      'SELECT token_hash FROM admin_enrolments WHERE user_id = $1',
      [issued.accountId]
    );
    expect(
      stored[0]?.token_hash.equals(adminEnrolmentTokenHash(issued.token) ?? Buffer.alloc(0))
    ).toBe(true);
    await expect(enrolments.redeem(fresh, issued.token, createdAt + 1)).resolves.toMatchObject({
      userId: issued.accountId,
    });

    // The realm now holds an account: a second first admin is refused.
    await expect(
      enrolments.issueFirstOperatorAdmin({ realmId: fresh, createdAt, expiresAt, createdBy: null })
    ).rejects.toThrow();
    const { rows: count } = await pool().query<{ n: number }>(
      'SELECT count(*)::int AS n FROM users WHERE realm_id = $1',
      [fresh]
    );
    expect(count).toEqual([{ n: 1 }]);
  });
});
