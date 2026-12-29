import {
  BadRequestError,
  extractConstraintName,
  isUniqueConstraintError,
  UniqueConstraintError,
} from '@qauth-labs/shared-errors';
import {
  and,
  asc,
  eq,
  getTableColumns,
  inArray,
  type InferSelectModel,
  isNull,
  or,
  sql,
} from 'drizzle-orm';

import type { DbClient } from '../../types';
import { adminGrants, adminRoles } from '../schema/admin-grants';
import { realms, users } from '../schema/core';
import {
  type AdminRole,
  type AdminRolesRepositoryOptions,
  isAdminRecordId,
  requireAdminRoleCatalog,
} from './admin-roles.repository';

/** A stored admin grant (issue #510). */
export type AdminGrant = InferSelectModel<typeof adminGrants>;

/** The role a grant names: a built-in role by name, or a custom role by id. */
export type AdminGrantRole =
  | { readonly kind: 'built-in'; readonly name: string }
  | { readonly kind: 'custom'; readonly roleId: string };

/** A new grant. */
export interface NewAdminGrant {
  /** The account the grant is for. */
  readonly userId: string;
  readonly role: AdminGrantRole;
  /** The realm the grant covers, or `null` for every realm (operator-realm accounts only). */
  readonly targetRealmId: string | null;
  /** The admin who creates it; `null` for the operator CLI or QAuth itself. */
  readonly createdBy: string | null;
  /**
   * The realm the caller acts in (#1320): the account must live in it, or
   * nothing is written. Absent, the account's own realm.
   */
  readonly realmId?: string;
}

/** A grant that gives its role's permissions now, with the custom role it names. */
export interface LiveAdminGrant {
  readonly grant: AdminGrant;
  /** The custom role, enabled; `null` when the grant names a built-in role. */
  readonly role: AdminRole | null;
}

/** A live grant on a target, with the state of the account that holds it (#589). */
export interface TargetAdminGrant extends LiveAdminGrant {
  readonly account: {
    /** The realm the account lives in. */
    readonly realmId: string;
    readonly enabled: boolean;
    /** When the account was last disabled, in epoch ms; `null` when it never was. */
    readonly notValidBefore: number | null;
    /** When the account was created, in epoch ms: the two-admin rule reads it (#521). */
    readonly createdAt: number;
    /**
     * Whether the account is a service account's (#522): one never approves,
     * so the two-admin rule never counts it.
     */
    readonly isServiceAccount: boolean;
  };
}

/**
 * Admin grants (ADR-019 Decision 7, issue #510). A grant is created and
 * revoked, never changed. Every refusal of the realm rule below is also made
 * by the trigger `admin_grants_realm_rule` for a row written any other way.
 */
export interface AdminGrantsRepository {
  /**
   * Grant an account a role on one realm or on every realm.
   *
   * - Only an account of the operator realm gets a grant on every realm.
   * - An account of any other realm gets grants on its own realm only.
   * - A built-in role is named exactly as the catalog names it. A custom role
   *   must be enabled, and be defined in the account's realm or in the target
   *   realm.
   *
   * @throws BadRequestError when the account, the target realm or the role
   *   does not exist, when the grant breaks the realm rule, when the custom
   *   role is disabled, or when a built-in role is named and the repository
   *   has no catalog
   * @throws UniqueConstraintError when the account already holds a live grant
   *   of that role on that target
   */
  create(grant: NewAdminGrant, tx?: DbClient): Promise<AdminGrant>;

  /**
   * The grant with this id, live or revoked, as `realmId` sees it (#489): a
   * grant covering `realmId` or of an account of `realmId`. Any other grant
   * is not found.
   */
  findById(
    realmId: string,
    grantId: string,
    tx?: DbClient
  ): Promise<AdminGrant | undefined>;

  /**
   * Every grant of the account, revoked ones included, oldest first, as
   * `realmId` sees them (#489): all of them for the account's own realm, those
   * covering `realmId` for another.
   */
  listByUser(
    realmId: string,
    userId: string,
    tx?: DbClient
  ): Promise<AdminGrant[]>;

  /**
   * The account's grants that give their role's permissions now: not revoked,
   * and naming a built-in role or an enabled custom role. Read on every admin
   * request, so a revocation or a disabled role counts from the next one. The
   * account's own state and the realm rule are the caller's to check
   * (`resolveAdminAuthority`). Only those `realmId` sees (#489): all of them
   * for the account's own realm.
   */
  listLive(
    realmId: string,
    userId: string,
    tx?: DbClient
  ): Promise<LiveAdminGrant[]>;

  /**
   * The live grants on one target, of every account, oldest first (#589):
   * as {@link listLive} reads them, for each account that holds one, with the
   * account's realm and state. `target` is a realm id, or `null` for the
   * grants on every realm. Only those `realmId` sees (#489): on its own id,
   * the grants on that realm, its own admins' and the operator realm's; a
   * grant on every realm only from the operator realm, which holds its
   * account. The realm rule and the account's state are the caller's to
   * check, as for {@link listLive}. Who may approve a request on a realm is
   * counted from these (`admin/approvals/eligibility.ts`).
   */
  listLiveOnTarget(
    realmId: string,
    target: string | null,
    tx?: DbClient
  ): Promise<TargetAdminGrant[]>;

  /**
   * Revoke a live grant. Its `revoked_at` and `last_security_change_at` are
   * set to now.
   *
   * Only from the realm of the grant's account (#489, ADR-019 Decision 7): a
   * grant belongs to the administration of its holder's realm, so the realm it
   * covers sees an operator-realm admin's grant but cannot revoke it; the
   * operator realm does.
   *
   * @returns the revoked grant, or `undefined` when no live grant of an
   *   account of `realmId` has this id
   */
  revoke(
    realmId: string,
    grantId: string,
    tx?: DbClient
  ): Promise<AdminGrant | undefined>;

  /**
   * The grants not revoked that the accounts of `realmId` hold, on any
   * target, oldest first, each with its custom role and the account's state
   * (#1320): the realm's admins, as the admin API lists them. A grant naming
   * a disabled custom role is one of them, its role's `disabledAt` set: it
   * gives nothing while the role is disabled, and gives again once it is
   * enabled. A grant another realm's account holds on `realmId` is not.
   */
  listHeldInRealm(realmId: string, tx?: DbClient): Promise<TargetAdminGrant[]>;

  /**
   * How many grants name the custom role `roleId`, live and revoked (#1320):
   * a role a grant names, a revoked one included, is kept, since the
   * two-admin rule reads every grant an account held.
   */
  countByRole(
    roleId: string,
    tx?: DbClient
  ): Promise<{ readonly live: number; readonly revoked: number }>;

  /**
   * Record that the account's credentials, identifier or contact address
   * changed (ADR-019 Decision 7, #521): `last_security_change_at` of each of
   * its live grants moves to now, by the database's clock, never back. The
   * two-admin rule refuses an approver whose grants moved in the 7 days
   * before a request.
   *
   * It runs through `admin_grants_record_security_change` (migration 0074),
   * since no role holds `UPDATE` on the table: the function touches that one
   * column alone. Call it in the transaction of the change, so the window and
   * the change commit together.
   *
   * @param realmId - the realm the account lives in: an account of another
   *   realm is not touched
   * @returns how many grants moved: zero for an account that administers nothing
   */
  recordSecurityChange(
    realmId: string,
    userId: string,
    tx?: DbClient
  ): Promise<number>;
}

/**
 * The grants a realm sees (#489): those whose target is `realmId`, and those
 * of an account of `realmId`. A grant has two realms, the one it covers and
 * its account's, and is found through either, never through a third:
 *
 * - a realm-local admin's grant covers its own realm only (the realm rule),
 *   so its two realms are one;
 * - an operator-realm admin's grant on realm B is found in B, which it
 *   covers, and in the operator realm, which holds the account;
 * - a grant on every realm (`target_realm_id` NULL) is found only in the
 *   operator realm.
 *
 * A grant id or an account id that a request carries is then looked up within
 * the realm the request was resolved to, and a grant of a realm it neither
 * covers nor holds is no grant: the answer an unknown id gets. This is the
 * rule for reads; a revocation takes {@link heldInRealm}.
 */
function seenFromRealm(db: DbClient, realmId: string) {
  return or(eq(adminGrants.targetRealmId, realmId), heldInRealm(db, realmId));
}

/**
 * The grants of the accounts of `realmId` (#489): those a realm administers,
 * and so may revoke. The realm a grant covers does not count, so a
 * realm-local admin never revokes an operator-realm admin's grant on its
 * realm (ADR-019 Decision 7).
 */
function heldInRealm(db: DbClient, realmId: string) {
  return inArray(
    adminGrants.userId,
    db.select({ id: users.id }).from(users).where(eq(users.realmId, realmId))
  );
}

/**
 * Factory for admin grants (issue #510). See {@link AdminGrantsRepository}
 * for the guarantees.
 *
 * @param defaultDb - the server's database
 * @param options - the auth server's admin role catalog, for built-in roles
 */
export function createAdminGrantsRepository(
  defaultDb: DbClient,
  options: AdminRolesRepositoryOptions = {}
): AdminGrantsRepository {
  return {
    async create(grant, tx) {
      const db = tx ?? defaultDb;
      if (!isAdminRecordId(grant.userId)) {
        throw new BadRequestError('An admin grant needs the id of an account');
      }
      if (
        grant.targetRealmId !== null &&
        !isAdminRecordId(grant.targetRealmId)
      ) {
        throw new BadRequestError(
          'An admin grant targets a realm id, or null for every realm'
        );
      }
      if (grant.createdBy !== null && !isAdminRecordId(grant.createdBy)) {
        throw new BadRequestError(
          'An admin grant is created by an account id, or null'
        );
      }

      const [account] = await db
        .select({ realmId: users.realmId, isOperator: realms.isOperator })
        .from(users)
        .innerJoin(realms, eq(realms.id, users.realmId))
        .where(eq(users.id, grant.userId));
      if (account === undefined) {
        throw new BadRequestError(
          'An admin grant is for an account that exists'
        );
      }
      if (
        grant.realmId !== undefined &&
        grant.realmId.toLowerCase() !== account.realmId
      ) {
        throw new BadRequestError(
          'An admin grant is for an account of the realm it is written in'
        );
      }
      if (grant.targetRealmId === null) {
        if (!account.isOperator) {
          throw new BadRequestError(
            'Only an account of the operator realm can hold an admin grant on every realm'
          );
        }
      } else {
        if (grant.targetRealmId !== account.realmId && !account.isOperator) {
          throw new BadRequestError(
            'An account outside the operator realm can hold admin grants on its own realm only'
          );
        }
        const [target] = await db
          .select({ id: realms.id })
          .from(realms)
          .where(eq(realms.id, grant.targetRealmId));
        if (target === undefined) {
          throw new BadRequestError(
            'An admin grant targets a realm that exists'
          );
        }
      }

      let role:
        | { builtInRole: string; roleId: null }
        | { builtInRole: null; roleId: string };
      if (grant.role.kind === 'built-in') {
        const catalog = requireAdminRoleCatalog(options.catalog);
        if (!catalog.builtInRoleNames.includes(grant.role.name)) {
          throw new BadRequestError(
            `"${String(grant.role.name)}" is not a built-in admin role`
          );
        }
        role = { builtInRole: grant.role.name, roleId: null };
      } else {
        const roleId = grant.role.roleId;
        const [custom] = isAdminRecordId(roleId)
          ? await db
              .select({
                realmId: adminRoles.realmId,
                disabledAt: adminRoles.disabledAt,
              })
              .from(adminRoles)
              .where(eq(adminRoles.id, roleId))
          : [];
        if (custom === undefined) {
          throw new BadRequestError(
            'An admin grant names a custom role that exists'
          );
        }
        if (
          custom.realmId !== account.realmId &&
          custom.realmId !== grant.targetRealmId
        ) {
          throw new BadRequestError(
            'A custom admin role is granted only to an account of its realm or for its realm'
          );
        }
        if (custom.disabledAt !== null) {
          throw new BadRequestError('A disabled admin role cannot be granted');
        }
        role = { builtInRole: null, roleId };
      }

      try {
        // Through the function of migration 0096: the admin role writes no
        // grant through a table grant. The triggers of migration 0043 keep
        // the realm rule and the times whoever writes.
        const { rows } = await db.execute<{ id: string }>(
          sql`select "id" from "admin_grants_insert"(${account.realmId}::uuid, ${grant.userId}::uuid, ${role.builtInRole}::text, ${role.roleId}::uuid, ${grant.targetRealmId}::uuid, ${grant.createdBy}::uuid)`
        );
        const id = rows[0]?.id;
        const [row] =
          id === undefined
            ? []
            : await db.select().from(adminGrants).where(eq(adminGrants.id, id));
        if (row === undefined)
          throw new Error('The admin grant was not written');
        return row;
      } catch (error) {
        if (isUniqueConstraintError(error)) {
          throw new UniqueConstraintError(
            extractConstraintName(error) || 'idx_admin_grants_live_unique',
            error
          );
        }
        throw error;
      }
    },

    async findById(realmId, grantId, tx) {
      if (!isAdminRecordId(realmId) || !isAdminRecordId(grantId))
        return undefined;
      const db = tx ?? defaultDb;
      const [row] = await db
        .select()
        .from(adminGrants)
        .where(and(eq(adminGrants.id, grantId), seenFromRealm(db, realmId)));
      return row;
    },

    async listByUser(realmId, userId, tx) {
      if (!isAdminRecordId(realmId) || !isAdminRecordId(userId)) return [];
      const db = tx ?? defaultDb;
      return db
        .select()
        .from(adminGrants)
        .where(and(eq(adminGrants.userId, userId), seenFromRealm(db, realmId)))
        .orderBy(asc(adminGrants.createdAt), asc(adminGrants.id));
    },

    async listLive(realmId, userId, tx) {
      if (!isAdminRecordId(realmId) || !isAdminRecordId(userId)) return [];
      const db = tx ?? defaultDb;
      const rows = await db
        .select({
          grant: getTableColumns(adminGrants),
          role: getTableColumns(adminRoles),
        })
        .from(adminGrants)
        .leftJoin(adminRoles, eq(adminRoles.id, adminGrants.roleId))
        .where(
          and(
            eq(adminGrants.userId, userId),
            seenFromRealm(db, realmId),
            isNull(adminGrants.revokedAt),
            or(isNull(adminGrants.roleId), isNull(adminRoles.disabledAt))
          )
        )
        .orderBy(asc(adminGrants.createdAt), asc(adminGrants.id));
      return rows.map((row) => ({
        grant: row.grant,
        role: row.grant.roleId === null ? null : row.role,
      }));
    },

    async listLiveOnTarget(realmId, target, tx) {
      if (
        !isAdminRecordId(realmId) ||
        (target !== null && !isAdminRecordId(target))
      )
        return [];
      const db = tx ?? defaultDb;
      const rows = await db
        .select({
          grant: getTableColumns(adminGrants),
          role: getTableColumns(adminRoles),
          account: {
            realmId: users.realmId,
            enabled: users.enabled,
            notValidBefore: users.notValidBefore,
            createdAt: users.createdAt,
            isServiceAccount: users.isServiceAccount,
          },
        })
        .from(adminGrants)
        .innerJoin(users, eq(users.id, adminGrants.userId))
        .leftJoin(adminRoles, eq(adminRoles.id, adminGrants.roleId))
        .where(
          and(
            target === null
              ? isNull(adminGrants.targetRealmId)
              : eq(adminGrants.targetRealmId, target),
            seenFromRealm(db, realmId),
            isNull(adminGrants.revokedAt),
            or(isNull(adminGrants.roleId), isNull(adminRoles.disabledAt))
          )
        )
        .orderBy(asc(adminGrants.createdAt), asc(adminGrants.id));
      return rows.map((row) => ({
        grant: row.grant,
        role: row.grant.roleId === null ? null : row.role,
        account: row.account,
      }));
    },

    async revoke(realmId, grantId, tx) {
      if (!isAdminRecordId(realmId) || !isAdminRecordId(grantId))
        return undefined;
      const db = tx ?? defaultDb;
      // Through the function of migration 0096, which sets both times to
      // `greatest(now, last_security_change_at)`, at or after the last change:
      // the trigger `admin_grants_revoke_only` refuses a time that moves back.
      // Only a grant of an account of `realmId`.
      const { rows } = await db.execute<{ id: string }>(
        sql`select "id" from "admin_grants_revoke"(${realmId}::uuid, ${grantId}::uuid)`
      );
      const id = rows[0]?.id;
      if (id === undefined) return undefined;
      const [row] = await db
        .select()
        .from(adminGrants)
        .where(eq(adminGrants.id, id));
      return row;
    },

    async listHeldInRealm(realmId, tx) {
      if (!isAdminRecordId(realmId)) return [];
      const db = tx ?? defaultDb;
      const rows = await db
        .select({
          grant: getTableColumns(adminGrants),
          role: getTableColumns(adminRoles),
          account: {
            realmId: users.realmId,
            enabled: users.enabled,
            notValidBefore: users.notValidBefore,
            createdAt: users.createdAt,
            isServiceAccount: users.isServiceAccount,
          },
        })
        .from(adminGrants)
        .innerJoin(users, eq(users.id, adminGrants.userId))
        .leftJoin(adminRoles, eq(adminRoles.id, adminGrants.roleId))
        .where(and(eq(users.realmId, realmId), isNull(adminGrants.revokedAt)))
        .orderBy(asc(adminGrants.createdAt), asc(adminGrants.id));
      return rows.map((row) => ({
        grant: row.grant,
        role: row.grant.roleId === null ? null : row.role,
        account: row.account,
      }));
    },

    async countByRole(roleId, tx) {
      if (!isAdminRecordId(roleId)) return { live: 0, revoked: 0 };
      const rows = await (tx ?? defaultDb)
        .select({ revokedAt: adminGrants.revokedAt })
        .from(adminGrants)
        .where(eq(adminGrants.roleId, roleId));
      const live = rows.filter((row) => row.revokedAt === null).length;
      return { live, revoked: rows.length - live };
    },

    async recordSecurityChange(realmId, userId, tx) {
      if (!isAdminRecordId(realmId) || !isAdminRecordId(userId)) return 0;
      const db = tx ?? defaultDb;
      const { rows } = await db.execute<{ moved: number | string }>(
        sql`select "admin_grants_record_security_change"(${realmId}::uuid, ${userId}::uuid) as moved`
      );
      return Number(rows[0]?.moved ?? 0);
    },
  };
}
