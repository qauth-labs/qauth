/**
 * The functions the admin API's realm lifecycle operations run through as the
 * admin role (migration 0088, #694), against real Postgres, through the
 * repository methods that call them: a realm's deletion, never the operator
 * realm's; an endpoint host's removal, never an issuer host's; and the
 * operator-realm split, only from the deployment's only realm onto a new
 * realm with no account, which moves the flag, revokes the grants on other
 * realms that the former operator realm's accounts hold and enrols the new
 * operator realm's first admin. And the trigger that keeps a role other than
 * the tables' owner from clearing the operator flag.
 *
 * Requires Docker; skips locally without it, fails on CI (requireDockerOrSkip).
 */
import { randomUUID } from 'node:crypto';

import { requireDockerOrSkip } from '@qauth-labs/shared-testing';
import {
  afterAll,
  assert,
  beforeAll,
  beforeEach,
  describe,
  expect,
  it,
} from 'vitest';

import { realms } from '../schema/core';
import {
  adminEnrolmentTokenHash,
  createAdminEnrolmentsRepository,
} from './admin-enrolments.repository';
import { createAdminGrantsRepository } from './admin-grants.repository';
import type { AdminRoleCatalog } from './admin-roles.repository';
import { createAgentAvatarsRepository } from './agent-avatars.repository';
import { createAgentBindingsRepository } from './agent-bindings.repository';
import { createAgentsRepository } from './agents.repository';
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
    assert.isDefined(row);
    return row.id;
  }

  async function account(realmId: string): Promise<string> {
    const created = await createUsersRepository(db()).create(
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
    return created.id;
  }

  async function grant(
    userId: string,
    targetRealmId: string | null
  ): Promise<string> {
    const created = await createAdminGrantsRepository(db(), { catalog }).create(
      {
        userId,
        role: { kind: 'built-in', name: 'security-admin' },
        targetRealmId,
        createdBy: null,
      }
    );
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

  async function isOperator(realmId: string): Promise<boolean | undefined> {
    const { rows } = await pool().query<{ is_operator: boolean }>(
      'SELECT is_operator FROM realms WHERE id = $1',
      [realmId]
    );
    return rows[0]?.is_operator;
  }

  async function accountsIn(realmId: string): Promise<string[]> {
    const { rows } = await pool().query<{ id: string }>(
      'SELECT id::text AS id FROM users WHERE realm_id = $1',
      [realmId]
    );
    return rows.map((row) => row.id);
  }

  it('deletes a realm with what is in it, never the operator realm or the only realm beside it', async () => {
    const operator = await realm('ops-delete', true);
    const kept = await realm('default-delete');
    const tenant = await realm('tenant-delete');
    const user = await account(tenant);
    // Its primary host goes with it: the cascade runs 0025's trigger on it
    // under the definer's pinned search path.
    await pool().query(
      `INSERT INTO realm_hosts (host, realm_id, kind) VALUES ('tenant-delete.example.com', $1, 'primary')`,
      [tenant]
    );
    const repository = createRealmsRepository(db());

    await expect(repository.delete(operator)).resolves.toBe(false);
    await expect(repository.findById(operator)).resolves.toMatchObject({
      id: operator,
    });

    await expect(repository.delete(tenant)).resolves.toBe(true);
    await expect(repository.findById(tenant)).resolves.toBeUndefined();
    const { rows } = await pool().query('SELECT 1 FROM users WHERE id = $1', [
      user,
    ]);
    expect(rows).toEqual([]);
    const { rows: hosts } = await pool().query(
      'SELECT 1 FROM realm_hosts WHERE realm_id = $1',
      [tenant]
    );
    expect(hosts).toEqual([]);

    // The only realm beside the operator realm stays: the split is never undone.
    await expect(repository.delete(kept)).resolves.toBe(false);
    await expect(repository.findById(kept)).resolves.toMatchObject({
      id: kept,
    });

    // An id of no realm, and a value that is no id, delete nothing.
    await expect(repository.delete(randomUUID())).resolves.toBe(false);
    await expect(repository.delete('not-a-realm')).resolves.toBe(false);
  });

  it('deletes the agents of a realm with it, and touches none when it deletes no realm (#1654)', async () => {
    const operator = await realm('ops-agents', true);
    const kept = await realm('kept-agents');
    const tenant = await realm('tenant-agents');

    /** An agent with everything that hangs on it, and a retired handle beside it. */
    async function populate(realmId: string): Promise<void> {
      const ownerUserId = await account(realmId);
      const agent = await createAgentsRepository(db()).create(realmId, {
        handle: 'release-bot',
        displayName: 'Release bot',
        ownerUserId,
      });
      assert(agent !== 'handle_taken');
      await createAgentAvatarsRepository(db()).put(
        realmId,
        agent.id,
        {
          width: 1,
          height: 1,
          image: Buffer.from('png'),
          sha256: 'a'.repeat(64),
        },
        null
      );
      await createAgentBindingsRepository(db()).create(realmId, agent.id, {
        platform: 'github',
        externalId: agent.id,
        upstreamId: null,
        externalLogin: null,
        externalEmail: null,
        adapterRef: 'main',
        proof: {},
      });
      await pool().query(
        `INSERT INTO agent_handles_retired (realm_id, handle) VALUES ($1, 'gone')`,
        [realmId]
      );
    }

    /** How many rows each table holds of the realm. */
    async function rowsOf(realmId: string): Promise<Record<string, number>> {
      const counts: Record<string, number> = {};
      for (const table of [
        'users',
        'agents',
        'agent_avatars',
        'agent_bindings',
        'agent_handles_retired',
      ]) {
        const { rows } = await pool().query<{ count: number }>(
          `SELECT count(*)::int AS count FROM ${table} WHERE realm_id = $1`,
          [realmId]
        );
        counts[table] = rows[0]?.count ?? -1;
      }
      return counts;
    }

    const each = (count: number) => ({
      users: count,
      agents: count,
      agent_avatars: count,
      agent_bindings: count,
      agent_handles_retired: count,
    });
    for (const id of [operator, kept, tenant]) await populate(id);
    const repository = createRealmsRepository(db());

    await expect(repository.delete(operator)).resolves.toBe(false);
    expect(await rowsOf(operator)).toEqual(each(1));

    await expect(repository.delete(tenant)).resolves.toBe(true);
    expect(await rowsOf(tenant)).toEqual(each(0));
    expect(await rowsOf(kept)).toEqual(each(1));

    // The only realm beside the operator realm is refused before its agents go.
    await expect(repository.delete(kept)).resolves.toBe(false);
    expect(await rowsOf(kept)).toEqual(each(1));
  });

  it("removes a realm's endpoint host, never its issuer host or another realm's", async () => {
    const repository = createRealmsRepository(db());
    const suffix = randomUUID().slice(0, 8);
    const issuerHost = `hosts-${suffix}.example.com`;
    const { realm: owner } = await repository.createWithPrimaryHost(
      {
        name: `hosts-${suffix}`,
        issuer: `https://${issuerHost}`,
        enabled: true,
      },
      issuerHost
    );
    const other = await realm(`hosts-other-${suffix}`);
    const endpoint = `api-${suffix}.internal`;
    await repository.addEndpointHost(owner.id, endpoint);
    const hostsOf = async (realmId: string) =>
      (await repository.listHosts(realmId)).map(({ host }) => host);

    // The issuer host stays, and another realm removes nothing of this one's.
    await expect(
      repository.removeEndpointHost(owner.id, issuerHost)
    ).resolves.toBe(false);
    await expect(repository.removeEndpointHost(other, endpoint)).resolves.toBe(
      false
    );
    await expect(
      repository.removeEndpointHost('not-a-realm', endpoint)
    ).resolves.toBe(false);
    expect(await hostsOf(owner.id)).toEqual([issuerHost, endpoint]);

    // The endpoint host goes, once.
    await expect(
      repository.removeEndpointHost(owner.id, endpoint.toUpperCase())
    ).resolves.toBe(true);
    await expect(
      repository.removeEndpointHost(owner.id, endpoint)
    ).resolves.toBe(false);
    expect(await hostsOf(owner.id)).toEqual([issuerHost]);
  });

  it('splits the only realm onto a new one: the flag, the void grants and the first admin', async () => {
    const former = await realm('former-operator', true);
    const fresh = await realm('new-operator');
    const admin = await account(former);
    const everyRealm = await grant(admin, null);
    const own = await grant(admin, former);
    const onOther = await grant(admin, fresh);
    const enrolments = createAdminEnrolmentsRepository(db());
    const createdAt = Date.now();
    const expiresAt = createdAt + 3_600_000;

    const split = await enrolments.splitOperatorRealm({
      formerRealmId: former,
      newRealmId: fresh,
      createdAt,
      expiresAt,
      createdBy: admin,
    });

    // The flag moved.
    expect(await isOperator(former)).toBe(false);
    expect(await isOperator(fresh)).toBe(true);
    // The grants on every realm and on another realm grant nothing now: revoked.
    expect([...split.revokedGrants].sort()).toEqual(
      [everyRealm, onOther].sort()
    );
    expect(await revokedAt(everyRealm)).toBeTypeOf('number');
    expect(await revokedAt(onOther)).toBeTypeOf('number');
    // A grant on the realm itself still grants: it stays.
    expect(await revokedAt(own)).toBeNull();

    // The first admin: an account of the new operator realm, its grant of
    // security-admin on every realm, by the admin who split.
    expect(await accountsIn(fresh)).toEqual([split.accountId]);
    const { rows: grants } = await pool().query(
      `SELECT id::text AS id, built_in_role, target_realm_id, created_by::text AS created_by,
              revoked_at, created_at
         FROM admin_grants WHERE user_id = $1`,
      [split.accountId]
    );
    expect(grants).toEqual([
      {
        id: split.grantId,
        built_in_role: 'security-admin',
        target_realm_id: null,
        created_by: admin,
        revoked_at: null,
        created_at: String(split.grantCreatedAt),
      },
    ]);
    // Only the token's hash is stored, and the token redeems the enrolment.
    const { rows: stored } = await pool().query<{
      token_hash: Buffer;
      expires_at: string;
    }>(
      'SELECT token_hash, expires_at FROM admin_enrolments WHERE user_id = $1',
      [split.accountId]
    );
    expect(
      stored[0]?.token_hash.equals(
        adminEnrolmentTokenHash(split.token) ?? Buffer.alloc(0)
      )
    ).toBe(true);
    expect(stored[0]?.expires_at).toBe(String(expiresAt));
    await expect(
      enrolments.redeem(fresh, split.token, createdAt + 1)
    ).resolves.toMatchObject({
      userId: split.accountId,
    });

    // It runs once: the former realm is no longer the operator realm, and
    // the new operator realm holds an account.
    await expect(
      enrolments.splitOperatorRealm({
        formerRealmId: former,
        newRealmId: fresh,
        createdAt,
        expiresAt,
        createdBy: null,
      })
    ).rejects.toThrow();
    const third = await realm('third');
    await expect(
      enrolments.splitOperatorRealm({
        formerRealmId: fresh,
        newRealmId: third,
        createdAt,
        expiresAt,
        createdBy: null,
      })
    ).rejects.toThrow();
    expect(await isOperator(fresh)).toBe(true);
    expect(await accountsIn(third)).toEqual([]);
  });

  it('refuses a split outside simple mode, onto a realm with an account, or past its bounds, and writes nothing', async () => {
    const former = await realm('former-refused', true);
    const fresh = await realm('fresh-refused');
    const admin = await account(former);
    const everyRealm = await grant(admin, null);
    const enrolments = createAdminEnrolmentsRepository(db());
    const createdAt = Date.now();
    const split = (
      overrides: Partial<Parameters<typeof enrolments.splitOperatorRealm>[0]>
    ) =>
      enrolments.splitOperatorRealm({
        formerRealmId: former,
        newRealmId: fresh,
        createdAt,
        expiresAt: createdAt + 3_600_000,
        createdBy: admin,
        ...overrides,
      });

    // An enrolment that outlives a day, a creator who is no account of the
    // former realm, a realm split onto itself, and a former realm that is
    // not the operator realm.
    await expect(
      split({ expiresAt: createdAt + 86_400_001 })
    ).rejects.toThrow();
    await expect(split({ createdBy: randomUUID() })).rejects.toThrow();
    await expect(split({ newRealmId: former })).rejects.toThrow();
    await expect(
      split({ formerRealmId: fresh, newRealmId: former })
    ).rejects.toThrow();
    // A third realm: the deployment is not in simple mode.
    const third = await realm('third-refused');
    await expect(split({})).rejects.toThrow();
    await pool().query('DELETE FROM realms WHERE id = $1', [third]);
    // A new realm that holds an account already.
    const squatter = await account(fresh);
    await expect(split({})).rejects.toThrow();
    await pool().query('DELETE FROM users WHERE id = $1', [squatter]);

    // Nothing moved, nothing was revoked, nobody was enrolled.
    expect(await isOperator(former)).toBe(true);
    expect(await isOperator(fresh)).toBe(false);
    expect(await revokedAt(everyRealm)).toBeNull();
    expect(await accountsIn(fresh)).toEqual([]);
    // And the call it was built for still runs.
    await expect(split({})).resolves.toMatchObject({
      revokedGrants: [everyRealm],
    });
  });

  it('keeps a role other than the owner from clearing the operator flag, and lets it set one', async () => {
    const operator = await realm('flag-operator', true);
    const other = await realm('flag-other');
    const role = `flag_probe_${randomUUID().replaceAll('-', '').slice(0, 12)}`;
    await pool().query(`CREATE ROLE "${role}" NOLOGIN`);
    await pool().query(`GRANT USAGE ON SCHEMA public TO "${role}"`);
    await pool().query(`GRANT SELECT, UPDATE ON TABLE realms TO "${role}"`);
    const client = await pool().connect();
    const asRole = async (statement: string, values: unknown[]) => {
      await client.query('BEGIN');
      try {
        await client.query(`SET LOCAL ROLE "${role}"`);
        await client.query(statement, values);
        await client.query('COMMIT');
      } catch (error) {
        await client.query('ROLLBACK');
        throw error;
      }
    };
    try {
      // Clearing it, as a role with the UPDATE grant: refused.
      await expect(
        asRole('UPDATE realms SET is_operator = false WHERE id = $1', [
          operator,
        ])
      ).rejects.toMatchObject({ code: '42501' });
      expect(await isOperator(operator)).toBe(true);
      // Its other columns stay open to the grant.
      await asRole('UPDATE realms SET enabled = enabled WHERE id = $1', [
        operator,
      ]);
      // Setting it while no realm has it, as the default realm's boot does: allowed.
      await pool().query(
        'UPDATE realms SET is_operator = false WHERE id = $1',
        [operator]
      );
      await asRole('UPDATE realms SET is_operator = true WHERE id = $1', [
        other,
      ]);
      expect(await isOperator(other)).toBe(true);
    } finally {
      client.release();
      await pool().query(`DROP OWNED BY "${role}"`);
      await pool().query(`DROP ROLE "${role}"`);
    }
  });
});
