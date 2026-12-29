/**
 * Real-Postgres integration tests for admin roles and grants (issue #510,
 * ADR-019 Decision 7).
 *
 * The realm rule is held twice: by the repository before it writes, and by
 * the trigger `admin_grants_realm_rule` for a row written any other way. Each
 * refusal is checked both ways, the trigger with raw SQL. The other DDL rules
 * (one role per grant, one live grant per account, role and target, the name
 * grammar, the restricting foreign key) and the repository reads are
 * exercised on top.
 *
 * The catalog is a fixture: the auth server's permission catalog lives in the
 * app, which hands its own to the database plugin.
 *
 * Requires Docker; self-skips without it, same as the sibling suites.
 */
import {
  BadRequestError,
  UniqueConstraintError,
} from '@qauth-labs/shared-errors';
import {
  requireDockerOrSkip,
  testPrimaryCredential,
} from '@qauth-labs/shared-testing';
import { defined } from '@qauth-labs/shared-testing/defined';
import type { Pool } from 'pg';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import {
  type AdminGrantsRepository,
  createAdminGrantsRepository,
} from './admin-grants.repository';
import {
  type AdminRoleCatalog,
  type AdminRolesRepository,
  createAdminRolesRepository,
} from './admin-roles.repository';
import { type IntegrationDb, setupIntegrationDb } from './integration-setup';
import {
  createRealmsRepository,
  type RealmsRepository,
} from './realms.repository';
import {
  createUsersRepository,
  type UsersRepository,
} from './users.repository';

const CATALOG_ORDER = [
  'realms.read',
  'realms.policies.write',
  'realms.policies.security',
  'approvals.approve',
];
const RETIRED = ['realms.legacy.read'];
const BUILT_IN = ['viewer', 'editor', 'security-admin'];

/** A stand-in for the auth server's catalog: the same shape and outcomes. */
const catalog: AdminRoleCatalog = {
  builtInRoleNames: BUILT_IN,
  isBuiltInRoleName: (name) =>
    BUILT_IN.includes(
      name
        .trim()
        .toLowerCase()
        .replace(/[\s_]+/g, '-')
    ),
  validatePermissionIds(ids) {
    const unknownIds = ids.filter(
      (id) => !CATALOG_ORDER.includes(id) && !RETIRED.includes(id)
    );
    const retiredIds = ids.filter((id) => RETIRED.includes(id));
    if (unknownIds.length > 0 || retiredIds.length > 0) {
      return { valid: false, unknownIds, retiredIds };
    }
    return {
      valid: true,
      permissionIds: CATALOG_ORDER.filter((id) => ids.includes(id)),
    };
  },
};

describe('admin roles and grants (real Postgres)', () => {
  let ctx: IntegrationDb | undefined;
  let dockerUp = false;
  let roles: AdminRolesRepository;
  let grants: AdminGrantsRepository;
  let realms: RealmsRepository;
  let users: UsersRepository;

  beforeAll(async () => {
    dockerUp = await requireDockerOrSkip();
    if (!dockerUp) return;
    ctx = await setupIntegrationDb();
    roles = createAdminRolesRepository(ctx.database.db, { catalog });
    grants = createAdminGrantsRepository(ctx.database.db, { catalog });
    realms = createRealmsRepository(ctx.database.db);
    users = createUsersRepository(ctx.database.db);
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

  function pool(): Pool {
    if (!ctx) throw new Error('no ctx');
    return ctx.database.pool;
  }

  async function realm(name: string, isOperator = false): Promise<string> {
    const row = await realms.create({ name, isOperator });
    return row.id;
  }

  async function account(realmId: string): Promise<string> {
    const row = await users.create({ realmId }, testPrimaryCredential());
    return row.id;
  }

  /** The Postgres error behind a rejected promise: `code` and `constraint`. */
  async function pgError(
    promise: Promise<unknown>
  ): Promise<{ code?: string; constraint?: string }> {
    try {
      await promise;
    } catch (error) {
      const { code, constraint } = error as {
        code?: string;
        constraint?: string;
      };
      return { code, constraint };
    }
    throw new Error('expected the statement to fail');
  }

  /** Insert a grant by hand, past the repository. */
  function rawGrant(
    userId: string,
    target: string | null,
    role: { builtIn: string } | { roleId: string } = { builtIn: 'viewer' }
  ) {
    return pool().query(
      `INSERT INTO admin_grants (user_id, built_in_role, role_id, target_realm_id)
       VALUES ($1, $2, $3, $4)`,
      [
        userId,
        'builtIn' in role ? role.builtIn : null,
        'roleId' in role ? role.roleId : null,
        target,
      ]
    );
  }

  /** A setup with an operator realm, two tenant realms and an account in each. */
  async function deployment() {
    const operator = await realm('operator', true);
    const a = await realm('tenant-a');
    const b = await realm('tenant-b');
    return {
      operator,
      a,
      b,
      operatorAdmin: await account(operator),
      adminOfA: await account(a),
    };
  }

  describe('the realm rule', () => {
    it('lets an operator-realm account hold a grant on every realm and on any one realm', async () => {
      const d = await deployment();
      const all = await grants.create({
        userId: d.operatorAdmin,
        role: { kind: 'built-in', name: 'viewer' },
        targetRealmId: null,
        createdBy: null,
      });
      expect(all).toMatchObject({
        targetRealmId: null,
        builtInRole: 'viewer',
        revokedAt: null,
      });
      for (const target of [d.a, d.b, d.operator]) {
        await expect(
          grants.create({
            userId: d.operatorAdmin,
            role: { kind: 'built-in', name: 'editor' },
            targetRealmId: target,
            createdBy: d.operatorAdmin,
          })
        ).resolves.toMatchObject({
          targetRealmId: target,
          createdBy: d.operatorAdmin,
        });
      }
    });

    it('refuses a grant on every realm for a non-operator account, in the repository and in the trigger', async () => {
      const d = await deployment();
      await expect(
        grants.create({
          userId: d.adminOfA,
          role: { kind: 'built-in', name: 'viewer' },
          targetRealmId: null,
          createdBy: null,
        })
      ).rejects.toThrow(BadRequestError);
      await expect(pgError(rawGrant(d.adminOfA, null))).resolves.toEqual({
        code: '23514',
        constraint: 'admin_grants_all_realms_operator_only',
      });
      expect(await grants.listByUser(d.a, d.adminOfA)).toEqual([]);
    });

    it("keeps a realm-local account's grants on its own realm, in the repository and in the trigger", async () => {
      const d = await deployment();
      await expect(
        grants.create({
          userId: d.adminOfA,
          role: { kind: 'built-in', name: 'viewer' },
          targetRealmId: d.a,
          createdBy: null,
        })
      ).resolves.toMatchObject({ targetRealmId: d.a });
      for (const target of [d.b, d.operator]) {
        await expect(
          grants.create({
            userId: d.adminOfA,
            role: { kind: 'built-in', name: 'editor' },
            targetRealmId: target,
            createdBy: null,
          })
        ).rejects.toThrow(/own realm only/);
        await expect(pgError(rawGrant(d.adminOfA, target))).resolves.toEqual({
          code: '23514',
          constraint: 'admin_grants_target_own_realm',
        });
      }
      // An UPDATE that moves a grant to another realm meets the trigger too.
      await expect(
        pgError(
          pool().query(
            `UPDATE admin_grants SET target_realm_id = $1 WHERE user_id = $2`,
            [d.b, d.adminOfA]
          )
        )
      ).resolves.toEqual({
        code: '23514',
        constraint: 'admin_grants_target_own_realm',
      });
    });

    it('names a custom role only for an account of its realm or a grant on its realm', async () => {
      const d = await deployment();
      const roleOfA = await roles.create({
        realmId: d.a,
        name: 'helpdesk',
        permissionIds: ['realms.read'],
      });
      const roleOfB = await roles.create({
        realmId: d.b,
        name: 'helpdesk',
        permissionIds: ['realms.read'],
      });
      const operatorRole = await roles.create({
        realmId: d.operator,
        name: 'support',
        permissionIds: ['realms.read'],
      });

      // Realm A's account with realm A's role; an operator with realm A's
      // role on realm A, or the operator realm's role on any target.
      const allowed = [
        { userId: d.adminOfA, roleId: roleOfA.id, target: d.a },
        { userId: d.operatorAdmin, roleId: roleOfA.id, target: d.a },
        { userId: d.operatorAdmin, roleId: operatorRole.id, target: d.b },
        { userId: d.operatorAdmin, roleId: operatorRole.id, target: null },
      ];
      for (const { userId, roleId, target } of allowed) {
        await expect(
          grants.create({
            userId,
            role: { kind: 'custom', roleId },
            targetRealmId: target,
            createdBy: null,
          })
        ).resolves.toMatchObject({ roleId, targetRealmId: target });
      }

      const refused = [
        { userId: d.adminOfA, roleId: roleOfB.id, target: d.a },
        { userId: d.operatorAdmin, roleId: roleOfB.id, target: d.a },
        { userId: d.operatorAdmin, roleId: roleOfA.id, target: null },
      ];
      for (const { userId, roleId, target } of refused) {
        await expect(
          grants.create({
            userId,
            role: { kind: 'custom', roleId },
            targetRealmId: target,
            createdBy: null,
          })
        ).rejects.toThrow(/its realm/);
        await expect(
          pgError(rawGrant(userId, target, { roleId }))
        ).resolves.toEqual({
          code: '23514',
          constraint: 'admin_grants_role_realm',
        });
      }
    });

    it('refuses an account, a target or a role that does not exist, and a malformed id', async () => {
      const d = await deployment();
      const missing = '01900000-0000-7000-8000-000000000000';
      const cases = [
        { userId: missing, targetRealmId: d.a },
        { userId: d.operatorAdmin, targetRealmId: missing },
        { userId: 'not-a-uuid', targetRealmId: d.a },
        { userId: d.operatorAdmin, targetRealmId: 'not-a-uuid' },
      ];
      for (const { userId, targetRealmId } of cases) {
        await expect(
          grants.create({
            userId,
            role: { kind: 'built-in', name: 'viewer' },
            targetRealmId,
            createdBy: null,
          })
        ).rejects.toThrow(BadRequestError);
      }
      await expect(
        grants.create({
          userId: d.operatorAdmin,
          role: { kind: 'custom', roleId: missing },
          targetRealmId: d.a,
          createdBy: null,
        })
      ).rejects.toThrow(/custom role that exists/);
    });
  });

  describe('one operator realm', () => {
    it('refuses a second is_operator realm in the database', async () => {
      await realm('operator', true);
      await expect(
        pgError(
          pool().query(
            `INSERT INTO realms (name, is_operator) VALUES ('second', true)`
          )
        )
      ).resolves.toEqual({
        code: '23505',
        constraint: 'idx_realms_one_operator',
      });
    });
  });

  describe('the role a grant names', () => {
    it('takes a built-in role only by its exact catalog name', async () => {
      const d = await deployment();
      for (const name of ['Viewer', 'admin', 'security_admin']) {
        await expect(
          grants.create({
            userId: d.operatorAdmin,
            role: { kind: 'built-in', name },
            targetRealmId: d.a,
            createdBy: null,
          })
        ).rejects.toThrow(/not a built-in admin role/);
      }
    });

    it('holds exactly one role, by the CHECK', async () => {
      const d = await deployment();
      const role = await roles.create({
        realmId: d.a,
        name: 'ops',
        permissionIds: [],
      });
      await expect(
        pgError(
          pool().query(
            `INSERT INTO admin_grants (user_id, built_in_role, role_id, target_realm_id)
             VALUES ($1, 'viewer', $2, $3)`,
            [d.adminOfA, role.id, d.a]
          )
        )
      ).resolves.toEqual({
        code: '23514',
        constraint: 'admin_grants_one_role',
      });
      await expect(
        pgError(
          pool().query(
            `INSERT INTO admin_grants (user_id, target_realm_id) VALUES ($1, $2)`,
            [d.adminOfA, d.a]
          )
        )
      ).resolves.toEqual({
        code: '23514',
        constraint: 'admin_grants_one_role',
      });
    });

    it('refuses a disabled custom role, and keeps a granted role from being deleted', async () => {
      const d = await deployment();
      const role = await roles.create({
        realmId: d.a,
        name: 'ops',
        permissionIds: ['realms.read'],
      });
      await grants.create({
        userId: d.adminOfA,
        role: { kind: 'custom', roleId: role.id },
        targetRealmId: d.a,
        createdBy: null,
      });
      await expect(
        pgError(
          pool().query(`DELETE FROM admin_roles WHERE id = $1`, [role.id])
        )
      ).resolves.toEqual({
        code: '23503',
        constraint: 'admin_grants_role_id_admin_roles_id_fk',
      });

      await roles.update(d.a, role.id, { disabled: true });
      await expect(
        grants.create({
          userId: d.operatorAdmin,
          role: { kind: 'custom', roleId: role.id },
          targetRealmId: d.a,
          createdBy: null,
        })
      ).rejects.toThrow(/disabled/);
    });
  });

  describe('a grant is written live, at the time of its writing', () => {
    it('refuses a revoked row and takes its times from the database', async () => {
      const d = await deployment();
      await expect(
        pgError(
          pool().query(
            `INSERT INTO admin_grants (user_id, built_in_role, target_realm_id, created_at, revoked_at, last_security_change_at)
             VALUES ($1, 'viewer', $2, 1000, 1000, 1000)`,
            [d.adminOfA, d.a]
          )
        )
      ).resolves.toEqual({
        code: '23514',
        constraint: 'admin_grants_insert_live',
      });

      const before = Math.floor(Date.now() / 1000) * 1000;
      const { rows } = await pool().query<{
        created_at: string;
        last_security_change_at: string;
      }>(
        `INSERT INTO admin_grants (user_id, built_in_role, target_realm_id, created_at, last_security_change_at)
         VALUES ($1, 'viewer', $2, 1000, 1000)
         RETURNING created_at, last_security_change_at`,
        [d.adminOfA, d.a]
      );
      expect(Number(defined(rows[0]).created_at)).toBeGreaterThanOrEqual(
        before
      );
      expect(rows[0]?.last_security_change_at).toBe(
        defined(rows[0]).created_at
      );
    });

    it('refuses a revocation that leaves the security-change time before it', async () => {
      const d = await deployment();
      const created = await grants.create({
        userId: d.adminOfA,
        role: { kind: 'built-in', name: 'viewer' },
        targetRealmId: d.a,
        createdBy: null,
      });
      await expect(
        pgError(
          pool().query(
            `UPDATE admin_grants SET revoked_at = last_security_change_at + 1000 WHERE id = $1`,
            [created.id]
          )
        )
      ).resolves.toEqual({
        code: '23514',
        constraint: 'admin_grants_revoke_only',
      });
      await expect(grants.revoke(d.a, created.id)).resolves.toMatchObject({
        id: created.id,
      });
    });
  });

  describe('a grant is revoked, never changed', () => {
    it('refuses every other change by hand, and lets a revocation and a deleted creator through', async () => {
      const d = await deployment();
      const created = await grants.create({
        userId: d.operatorAdmin,
        role: { kind: 'built-in', name: 'viewer' },
        targetRealmId: d.a,
        createdBy: d.operatorAdmin,
      });
      const refused = [
        `UPDATE admin_grants SET built_in_role = 'security-admin' WHERE id = $1`,
        `UPDATE admin_grants SET target_realm_id = NULL WHERE id = $1`,
        `UPDATE admin_grants SET created_at = created_at - 1 WHERE id = $1`,
        `UPDATE admin_grants SET created_by = '${d.adminOfA}' WHERE id = $1`,
        `UPDATE admin_grants SET last_security_change_at = last_security_change_at - 1 WHERE id = $1`,
      ];
      for (const statement of refused) {
        await expect(
          pgError(pool().query(statement, [created.id]))
        ).resolves.toEqual({
          code: '23514',
          constraint: 'admin_grants_revoke_only',
        });
      }

      const revoked = await grants.revoke(d.operator, created.id);
      for (const statement of [
        `UPDATE admin_grants SET revoked_at = NULL WHERE id = $1`,
        `UPDATE admin_grants SET revoked_at = revoked_at + 1 WHERE id = $1`,
      ]) {
        await expect(
          pgError(pool().query(statement, [created.id]))
        ).resolves.toEqual({
          code: '23514',
          constraint: 'admin_grants_revoke_only',
        });
      }
      await pool().query(
        `UPDATE admin_grants SET created_by = NULL WHERE id = $1`,
        [created.id]
      );
      expect(await grants.findById(d.operator, created.id)).toEqual({
        ...revoked,
        createdBy: null,
      });
    });
  });

  describe('deleting', () => {
    it('removes a realm with its roles and every grant that names them or targets it', async () => {
      const d = await deployment();
      const role = await roles.create({
        realmId: d.a,
        name: 'ops',
        permissionIds: ['realms.read'],
      });
      await grants.create({
        userId: d.operatorAdmin,
        role: { kind: 'custom', roleId: role.id },
        targetRealmId: d.a,
        createdBy: null,
      });
      const kept = await grants.create({
        userId: d.operatorAdmin,
        role: { kind: 'built-in', name: 'viewer' },
        targetRealmId: d.b,
        createdBy: d.adminOfA,
      });

      await expect(realms.delete(d.a)).resolves.toBe(true);
      expect(await grants.listByUser(d.operator, d.operatorAdmin)).toEqual([
        { ...kept, createdBy: null },
      ]);
      const { rows } = await pool().query(
        `SELECT count(*)::int AS n FROM admin_roles`
      );
      expect(rows).toEqual([{ n: 0 }]);
    });
  });

  describe('live grants', () => {
    it('refuses a second live grant of the same role and target, and allows it again once revoked', async () => {
      const d = await deployment();
      const input = {
        userId: d.operatorAdmin,
        role: { kind: 'built-in', name: 'viewer' } as const,
        targetRealmId: d.a,
        createdBy: null,
      };
      const first = await grants.create(input);
      const again = grants.create(input);
      await expect(again).rejects.toBeInstanceOf(UniqueConstraintError);
      await expect(again).rejects.toMatchObject({
        constraint: 'idx_admin_grants_live_unique',
      });
      // The same role on every realm is another grant.
      await grants.create({ ...input, targetRealmId: null });

      const revoked = await grants.revoke(d.operator, first.id);
      expect(revoked?.revokedAt).toEqual(expect.any(Number));
      expect(revoked?.lastSecurityChangeAt).toBe(revoked?.revokedAt);
      expect(await grants.revoke(d.operator, first.id)).toBeUndefined();
      await expect(grants.create(input)).resolves.toMatchObject({
        revokedAt: null,
      });
      expect(await grants.listByUser(d.operator, d.operatorAdmin)).toHaveLength(
        3
      );
    });

    it('lists only grants that give their role now: not revoked, and the custom role enabled', async () => {
      const d = await deployment();
      const ops = await roles.create({
        realmId: d.a,
        name: 'ops',
        permissionIds: ['realms.policies.write', 'realms.read'],
      });
      const builtIn = await grants.create({
        userId: d.adminOfA,
        role: { kind: 'built-in', name: 'viewer' },
        targetRealmId: d.a,
        createdBy: null,
      });
      const custom = await grants.create({
        userId: d.adminOfA,
        role: { kind: 'custom', roleId: ops.id },
        targetRealmId: d.a,
        createdBy: null,
      });

      const live = await grants.listLive(d.a, d.adminOfA);
      expect(
        live.map(({ grant, role }) => [grant.id, role?.id ?? null])
      ).toEqual([
        [builtIn.id, null],
        [custom.id, ops.id],
      ]);
      expect(live[1]?.role?.permissionIds).toEqual([
        'realms.read',
        'realms.policies.write',
      ]);

      await roles.update(d.a, ops.id, { disabled: true });
      expect(
        (await grants.listLive(d.a, d.adminOfA)).map(({ grant }) => grant.id)
      ).toEqual([builtIn.id]);
      await roles.update(d.a, ops.id, { disabled: false });
      await grants.revoke(d.a, builtIn.id);
      expect(
        (await grants.listLive(d.a, d.adminOfA)).map(({ grant }) => grant.id)
      ).toEqual([custom.id]);
      expect(await grants.listLive(d.a, 'not-a-uuid')).toEqual([]);
    });

    it("finds a grant only in the realm it covers or its account's realm (#489)", async () => {
      const d = await deployment();
      const ofA = await grants.create({
        userId: d.adminOfA,
        role: { kind: 'built-in', name: 'viewer' },
        targetRealmId: d.a,
        createdBy: null,
      });
      const onA = await grants.create({
        userId: d.operatorAdmin,
        role: { kind: 'built-in', name: 'viewer' },
        targetRealmId: d.a,
        createdBy: null,
      });
      const onAll = await grants.create({
        userId: d.operatorAdmin,
        role: { kind: 'built-in', name: 'editor' },
        targetRealmId: null,
        createdBy: null,
      });

      // A realm a grant neither covers nor holds finds nothing.
      for (const [realmId, grantId, userId] of [
        [d.b, ofA.id, d.adminOfA],
        [d.operator, ofA.id, d.adminOfA],
        [d.b, onA.id, d.operatorAdmin],
        [d.a, onAll.id, d.operatorAdmin],
        [d.b, onAll.id, d.operatorAdmin],
      ]) {
        expect(
          await grants.findById(defined(realmId), defined(grantId))
        ).toBeUndefined();
        expect(
          await grants.revoke(defined(realmId), defined(grantId))
        ).toBeUndefined();
        expect(
          (await grants.listByUser(defined(realmId), defined(userId))).map(
            ({ id }) => id
          )
        ).not.toContain(grantId);
        expect(
          (await grants.listLive(defined(realmId), defined(userId))).map(
            ({ grant }) => grant.id
          )
        ).not.toContain(grantId);
      }
      expect(await grants.findById('not-a-uuid', ofA.id)).toBeUndefined();

      // The operator admin's grant on A: in A, which it covers, and in the
      // operator realm, which holds the account; the grant on every realm
      // only there.
      expect(
        (await grants.listLive(d.a, d.operatorAdmin)).map(
          ({ grant }) => grant.id
        )
      ).toEqual([onA.id]);
      expect(
        (await grants.listLive(d.operator, d.operatorAdmin)).map(
          ({ grant }) => grant.id
        )
      ).toEqual([onA.id, onAll.id]);
      expect(await grants.findById(d.a, onA.id)).toMatchObject({ id: onA.id });
      expect(await grants.findById(d.a, ofA.id)).toMatchObject({ id: ofA.id });
      // A revocation only from the account's realm: A sees the operator
      // admin's grant on A but cannot revoke it; the operator realm can.
      expect(await grants.revoke(d.a, onA.id)).toBeUndefined();
      expect(await grants.findById(d.a, onA.id)).toMatchObject({
        revokedAt: null,
      });
      expect(await grants.revoke(d.operator, onA.id)).toMatchObject({
        id: onA.id,
      });
      expect(await grants.revoke(d.a, ofA.id)).toMatchObject({ id: ofA.id });
    });
  });

  describe('live grants on a target (#589)', () => {
    it("lists every account's live grant on the realm, with the account's state, as the realm sees them", async () => {
      const d = await deployment();
      const ops = await roles.create({
        realmId: d.a,
        name: 'ops',
        permissionIds: ['approvals.approve', 'realms.read'],
      });
      const ofA = await grants.create({
        userId: d.adminOfA,
        role: { kind: 'built-in', name: 'security-admin' },
        targetRealmId: d.a,
        createdBy: null,
      });
      const customOfA = await grants.create({
        userId: d.adminOfA,
        role: { kind: 'custom', roleId: ops.id },
        targetRealmId: d.a,
        createdBy: null,
      });
      const onA = await grants.create({
        userId: d.operatorAdmin,
        role: { kind: 'built-in', name: 'viewer' },
        targetRealmId: d.a,
        createdBy: null,
      });
      const onAll = await grants.create({
        userId: d.operatorAdmin,
        role: { kind: 'built-in', name: 'editor' },
        targetRealmId: null,
        createdBy: null,
      });
      const onB = await grants.create({
        userId: d.operatorAdmin,
        role: { kind: 'built-in', name: 'viewer' },
        targetRealmId: d.b,
        createdBy: null,
      });

      const onTarget = await grants.listLiveOnTarget(d.a, d.a);
      expect(
        onTarget.map(({ grant, role }) => [grant.id, role?.id ?? null])
      ).toEqual([
        [ofA.id, null],
        [customOfA.id, ops.id],
        [onA.id, null],
      ]);
      expect(
        onTarget.map(({ account: { createdAt: _, ...state } }) => state)
      ).toEqual([
        // No account here is a service account's (#522).
        {
          realmId: d.a,
          enabled: true,
          notValidBefore: null,
          isServiceAccount: false,
        },
        {
          realmId: d.a,
          enabled: true,
          notValidBefore: null,
          isServiceAccount: false,
        },
        {
          realmId: d.operator,
          enabled: true,
          notValidBefore: null,
          isServiceAccount: false,
        },
      ]);
      // When each account was created, which the two-admin rule reads (#521).
      const created = await users.findById(d.a, d.adminOfA);
      expect(onTarget[0]?.account.createdAt).toBe(created?.createdAt);
      expect(
        onTarget.every(({ account }) => Number.isSafeInteger(account.createdAt))
      ).toBe(true);
      expect(onTarget.map(({ grant }) => grant.id)).not.toContain(onB.id);

      // A grant on every realm, only from the operator realm (#489).
      expect(
        (await grants.listLiveOnTarget(d.a, null)).map(({ grant }) => grant.id)
      ).toEqual([]);
      expect(
        (await grants.listLiveOnTarget(d.operator, null)).map(
          ({ grant }) => grant.id
        )
      ).toEqual([onAll.id]);
      // Another realm sees only its own accounts' grants on A: none here.
      expect(await grants.listLiveOnTarget(d.b, d.a)).toEqual([]);

      // A revoked grant and a disabled custom role give nothing.
      await grants.revoke(d.a, ofA.id);
      await roles.update(d.a, ops.id, { disabled: true });
      expect(
        (await grants.listLiveOnTarget(d.a, d.a)).map(({ grant }) => grant.id)
      ).toEqual([onA.id]);
      expect(await grants.listLiveOnTarget('not-a-uuid', d.a)).toEqual([]);
      expect(await grants.listLiveOnTarget(d.a, 'not-a-uuid')).toEqual([]);
    });
  });

  describe('a security change of the account (#521)', () => {
    /** Set the account's grants' times far back, past the trigger, as only the table owner can. */
    const setOld = (userId: string) =>
      pool().query(
        `BEGIN;
         ALTER TABLE admin_grants DISABLE TRIGGER admin_grants_revoke_only;
         UPDATE admin_grants SET created_at = 1000, last_security_change_at = 1000,
           revoked_at = CASE WHEN revoked_at IS NULL THEN NULL ELSE 1000 END
         WHERE user_id = '${userId}';
         ALTER TABLE admin_grants ENABLE TRIGGER admin_grants_revoke_only;
         COMMIT;`
      );

    it("moves last_security_change_at of the account's live grants to now, and nothing else", async () => {
      const d = await deployment();
      const onA = await grants.create({
        userId: d.operatorAdmin,
        role: { kind: 'built-in', name: 'security-admin' },
        targetRealmId: d.a,
        createdBy: null,
      });
      const onAll = await grants.create({
        userId: d.operatorAdmin,
        role: { kind: 'built-in', name: 'viewer' },
        targetRealmId: null,
        createdBy: null,
      });
      const revoked = await grants.create({
        userId: d.operatorAdmin,
        role: { kind: 'built-in', name: 'editor' },
        targetRealmId: d.b,
        createdBy: null,
      });
      await grants.revoke(d.operator, revoked.id);
      const other = await grants.create({
        userId: d.adminOfA,
        role: { kind: 'built-in', name: 'security-admin' },
        targetRealmId: d.a,
        createdBy: null,
      });
      await setOld(d.operatorAdmin);
      await setOld(d.adminOfA);

      const before = Math.floor(Date.now() / 1000) * 1000;
      expect(
        await grants.recordSecurityChange(d.operator, d.operatorAdmin)
      ).toBe(2);
      const read = (grantId: string) => grants.findById(d.operator, grantId);
      for (const id of [onA.id, onAll.id]) {
        const row = await read(id);
        expect(row?.lastSecurityChangeAt).toBeGreaterThanOrEqual(before);
        // What the grant gives, and when it was made, stay as they were.
        expect(row?.createdAt).toBe(1000);
        expect(row?.revokedAt).toBeNull();
      }
      // A revoked grant, and another account's grant, are left alone.
      expect((await read(revoked.id))?.lastSecurityChangeAt).toBe(1000);
      expect((await grants.findById(d.a, other.id))?.lastSecurityChangeAt).toBe(
        1000
      );
    });

    it('acts only on an account of the realm it names, and never moves the time back', async () => {
      const d = await deployment();
      const grant = await grants.create({
        userId: d.adminOfA,
        role: { kind: 'built-in', name: 'security-admin' },
        targetRealmId: d.a,
        createdBy: null,
      });
      await setOld(d.adminOfA);
      expect(await grants.recordSecurityChange(d.b, d.adminOfA)).toBe(0);
      expect(await grants.recordSecurityChange(d.operator, d.adminOfA)).toBe(0);
      expect((await grants.findById(d.a, grant.id))?.lastSecurityChangeAt).toBe(
        1000
      );

      // A time ahead of the database's clock stays where it is.
      const ahead = Date.now() + 3_600_000;
      await pool().query(
        `UPDATE admin_grants SET last_security_change_at = ${ahead} WHERE id = '${grant.id}'`
      );
      expect(await grants.recordSecurityChange(d.a, d.adminOfA)).toBe(1);
      expect((await grants.findById(d.a, grant.id))?.lastSecurityChangeAt).toBe(
        ahead
      );

      // An account that administers nothing, and ids that are no UUID.
      expect(
        await grants.recordSecurityChange(d.operator, d.operatorAdmin)
      ).toBe(0);
      expect(await grants.recordSecurityChange('not-a-uuid', d.adminOfA)).toBe(
        0
      );
      expect(await grants.recordSecurityChange(d.a, 'not-a-uuid')).toBe(0);
    });
  });

  describe('custom roles', () => {
    it('stores the permission ids once each, in catalog order', async () => {
      const realmId = await realm('tenant');
      const role = await roles.create({
        realmId,
        name: 'realm-auditor',
        permissionIds: [
          'approvals.approve',
          'realms.read',
          'approvals.approve',
        ],
      });
      expect(role).toMatchObject({
        name: 'realm-auditor',
        permissionIds: ['realms.read', 'approvals.approve'],
        disabledAt: null,
      });
      expect(await roles.findById(realmId, role.id)).toEqual(role);
      expect(await roles.listByRealm(realmId)).toEqual([role]);
    });

    it('refuses unknown and retired permission ids, and writes nothing', async () => {
      const realmId = await realm('tenant');
      for (const permissionIds of [['realms.read', 'nope.read'], RETIRED]) {
        await expect(
          roles.create({ realmId, name: 'ops', permissionIds })
        ).rejects.toThrow(BadRequestError);
      }
      expect(await roles.listByRealm(realmId)).toEqual([]);
    });

    it('refuses a name outside the grammar or one that reads as a built-in role', async () => {
      const realmId = await realm('tenant');
      for (const name of [
        'Ops',
        'ops team',
        '-ops',
        'ops--team',
        'ops_team',
        'ops-',
        '1ops',
        'öps',
        'a'.repeat(65),
        '',
      ]) {
        await expect(
          roles.create({ realmId, name, permissionIds: [] })
        ).rejects.toThrow(/lower-case ASCII/);
      }
      for (const name of BUILT_IN) {
        await expect(
          roles.create({ realmId, name, permissionIds: [] })
        ).rejects.toThrow(/built-in admin role/);
      }
      // The CHECK holds the grammar for a row written by hand.
      await expect(
        pgError(
          pool().query(
            `INSERT INTO admin_roles (realm_id, name) VALUES ($1, 'Ops')`,
            [realmId]
          )
        )
      ).resolves.toEqual({
        code: '23514',
        constraint: 'admin_roles_name_grammar',
      });
      await expect(
        pgError(
          pool().query(
            `INSERT INTO admin_roles (realm_id, name, permission_ids) VALUES ($1, 'ops', '[1]')`,
            [realmId]
          )
        )
      ).resolves.toEqual({
        code: '23514',
        constraint: 'admin_roles_permission_ids_strings',
      });
    });

    it('keeps names unique per realm, not across realms', async () => {
      const a = await realm('tenant-a');
      const b = await realm('tenant-b');
      await roles.create({ realmId: a, name: 'ops', permissionIds: [] });
      await expect(
        roles.create({ realmId: b, name: 'ops', permissionIds: [] })
      ).resolves.toBeTruthy();
      await expect(
        roles.create({ realmId: a, name: 'ops', permissionIds: [] })
      ).rejects.toMatchObject({ constraint: 'admin_roles_realm_name_unique' });
    });

    it("finds and changes a role only through its own realm's id", async () => {
      const a = await realm('tenant-a');
      const b = await realm('tenant-b');
      const role = await roles.create({
        realmId: a,
        name: 'ops',
        permissionIds: [],
      });
      expect(await roles.findById(b, role.id)).toBeUndefined();
      expect(
        await roles.update(b, role.id, { disabled: true })
      ).toBeUndefined();
      expect((await roles.findById(a, role.id))?.disabledAt).toBeNull();
    });

    it('moves last_security_change_at of its live grants when what it gives changes', async () => {
      const d = await deployment();
      const role = await roles.create({
        realmId: d.a,
        name: 'ops',
        permissionIds: ['realms.read'],
      });
      const live = await grants.create({
        userId: d.adminOfA,
        role: { kind: 'custom', roleId: role.id },
        targetRealmId: d.a,
        createdBy: null,
      });
      const revoked = await grants.create({
        userId: d.operatorAdmin,
        role: { kind: 'custom', roleId: role.id },
        targetRealmId: d.a,
        createdBy: null,
      });
      await grants.revoke(d.operator, revoked.id);
      // Moving the times back is what `admin_grants_revoke_only` refuses, so
      // the fixture steps past it, as only the table owner can.
      const setOld = () =>
        pool().query(
          `BEGIN;
           ALTER TABLE admin_grants DISABLE TRIGGER admin_grants_revoke_only;
           UPDATE admin_grants SET created_at = 1000, last_security_change_at = 1000
           WHERE role_id = '${role.id}' AND revoked_at IS NULL;
           ALTER TABLE admin_grants ENABLE TRIGGER admin_grants_revoke_only;
           COMMIT;`
        );
      const changedAt = async (grantId: string) =>
        (await grants.findById(d.a, grantId))?.lastSecurityChangeAt;

      // No change: same ids in another order, the state it already has.
      await setOld();
      await roles.update(d.a, role.id, {
        permissionIds: ['realms.read'],
        disabled: false,
      });
      expect(await changedAt(live.id)).toBe(1000);

      for (const changes of [
        { permissionIds: ['realms.read', 'approvals.approve'] },
        { disabled: true },
        { disabled: false },
      ]) {
        await setOld();
        const before = Date.now();
        await roles.update(d.a, role.id, changes);
        expect(await changedAt(live.id)).toBeGreaterThanOrEqual(
          Math.floor(before / 1000) * 1000
        );
      }
      // A revoked grant keeps the time of its revocation.
      const revokedRow = await grants.findById(d.operator, revoked.id);
      expect(revokedRow?.lastSecurityChangeAt).toBe(revokedRow?.revokedAt);
    });

    it('refuses to write without a catalog, and still reads', async () => {
      if (!ctx) throw new Error('no ctx');
      const bare = createAdminRolesRepository(ctx.database.db);
      const bareGrants = createAdminGrantsRepository(ctx.database.db);
      const d = await deployment();
      await expect(
        bare.create({ realmId: d.a, name: 'ops', permissionIds: [] })
      ).rejects.toThrow(/No admin role catalog/);
      await expect(
        bareGrants.create({
          userId: d.adminOfA,
          role: { kind: 'built-in', name: 'viewer' },
          targetRealmId: d.a,
          createdBy: null,
        })
      ).rejects.toThrow(/No admin role catalog/);
      const role = await roles.create({
        realmId: d.a,
        name: 'ops',
        permissionIds: [],
      });
      expect(await bare.findById(d.a, role.id)).toEqual(role);
      await expect(
        bare.update(d.a, role.id, { disabled: true })
      ).rejects.toThrow(/No admin role catalog/);
    });
  });
});
