import { and, asc, desc, eq, inArray, lt, or, sql } from 'drizzle-orm';

import type { DbClient } from '../../types';
import type { KeysetPage } from '../../types/repository';
import { oauthClients } from '../schema/core';
import {
  groupMembers,
  groupRoles,
  groups,
  oauthClientRoles,
  roles,
  userRoles,
} from '../schema/roles';
import { EPOCH_MS_NOW } from '../schema/sql-helpers';

/**
 * A realm's roles (ADR-020 §2 D, #1324): `roles` and the direct assignments
 * of `user_roles`, the read of what an account holds, directly and through
 * its groups, which the mapper engine (#703) builds its claims from, and the
 * roles a client's service account holds (`oauth_client_roles`, #1511).
 *
 * A realm role names no client; a client role names a client of its realm.
 * No role holds another: there are no composite roles. The repository stores
 * what it is given: the admin API checks a name and a description before it
 * calls it, and the database keeps a role, its client and every assignment
 * in one realm.
 */

/** One role of a realm. */
export interface RealmRole {
  readonly id: string;
  readonly realmId: string;
  readonly name: string;
  readonly description: string | null;
  /** The row id of a client role's client, or `null` for a realm role. */
  readonly oauthClientId: string | null;
  /** The `client_id` of a client role's client, or `null` for a realm role. */
  readonly clientId: string | null;
  /** Raised by one with every change. */
  readonly version: number;
  readonly createdAt: number;
  readonly updatedAt: number;
}

/** What creating a role sets. */
export interface NewRealmRole {
  readonly name: string;
  readonly description: string | null;
  /** The row id of the client of a client role, or `null` for a realm role. */
  readonly oauthClientId: string | null;
}

/** What changing a role sets: its client never changes. */
export interface RealmRoleSettings {
  readonly name: string;
  readonly description: string | null;
}

/**
 * How many accounts hold a role directly, how many groups carry it, and how
 * many clients' service accounts hold it (#1511).
 */
export interface RoleAssignmentCounts {
  readonly users: number;
  readonly groups: number;
  readonly clients: number;
}

/** One role of one client's service account (#1511), by their row ids. */
export interface ClientRoleAssignment {
  readonly oauthClientId: string;
  readonly roleId: string;
}

/** A group an account belongs to, as {@link EffectiveAccess} lists it. */
export interface EffectiveGroup {
  readonly id: string;
  readonly name: string;
  readonly attributes: Readonly<Record<string, string>>;
}

/** A role an account holds, and where from. */
export interface EffectiveRole extends RealmRole {
  /** Whether the account holds it directly. */
  readonly direct: boolean;
  /** The groups of the account that carry it, by id, in id order. */
  readonly groupIds: readonly string[];
}

/**
 * What an account holds in its realm: its groups, and every role it holds
 * directly or through one of them, once each. The read the mapper engine
 * (#703) builds role and group claims from.
 */
export interface EffectiveAccess {
  /** By name. */
  readonly groups: readonly EffectiveGroup[];
  /** Realm roles first, then client roles by `client_id`; each by name. */
  readonly roles: readonly EffectiveRole[];
}

/** The page filter of {@link RolesRepository.pageByRealm}. */
export interface RoleFilter {
  /** Only the roles of this client (its row id); none for every role. */
  readonly oauthClientId?: string;
}

/** The roles repository (#1324). Every method takes the realm first. */
export interface RolesRepository {
  /** Every role of the realm: realm roles first, then client roles by `client_id`; each by name. */
  listByRealm(realmId: string, tx?: DbClient): Promise<RealmRole[]>;
  /** One page of the realm's roles, newest first by `created_at` and then `id`. */
  pageByRealm(
    realmId: string,
    page: KeysetPage,
    filter?: RoleFilter,
    tx?: DbClient
  ): Promise<RealmRole[]>;
  /** The role `id` of the realm, or `undefined`. */
  findById(
    realmId: string,
    id: string,
    tx?: DbClient
  ): Promise<RealmRole | undefined>;
  /**
   * The role `id` of the realm, locked `FOR NO KEY UPDATE` in `tx` until it
   * commits, or `undefined`.
   */
  findByIdForUpdate(
    realmId: string,
    id: string,
    tx: DbClient
  ): Promise<RealmRole | undefined>;
  /**
   * Create a role at version 1. Answers the new role, or `undefined` when
   * the realm (a realm role) or the client (a client role) already holds one
   * of that name.
   */
  create(
    realmId: string,
    role: NewRealmRole,
    tx?: DbClient
  ): Promise<RealmRole | undefined>;
  /**
   * Replace the name and description of the role `id` while it is at
   * `expectedVersion`, raising its version by one. Answers the written role;
   * `undefined` when it is gone or at another version; `'name_taken'` when
   * another role of its realm or client holds the name, after which `tx`
   * holds a failed statement and must be rolled back.
   */
  update(
    realmId: string,
    id: string,
    settings: RealmRoleSettings,
    expectedVersion: number,
    tx?: DbClient
  ): Promise<RealmRole | undefined | 'name_taken'>;
  /**
   * Delete the role `id` while it is at `expectedVersion`, with every
   * assignment of it, raising the version of every group that carried it.
   * Answers whether it was deleted.
   */
  delete(
    realmId: string,
    id: string,
    expectedVersion: number,
    tx?: DbClient
  ): Promise<boolean>;
  /**
   * How many accounts hold the role `id` directly, how many groups carry it
   * and how many clients' service accounts hold it.
   */
  countAssignments(
    realmId: string,
    id: string,
    tx?: DbClient
  ): Promise<RoleAssignmentCounts>;
  /** Whether the account `userId` of the realm holds the role `roleId` directly. */
  userHolds(
    realmId: string,
    userId: string,
    roleId: string,
    tx?: DbClient
  ): Promise<boolean>;
  /**
   * Give the account `userId` the role `roleId`, both of the realm. Answers
   * whether it did; `false` when the account already held it.
   */
  assignToUser(
    realmId: string,
    userId: string,
    roleId: string,
    tx?: DbClient
  ): Promise<boolean>;
  /** Take the role `roleId` from the account `userId`. Answers whether it held it. */
  removeFromUser(
    realmId: string,
    userId: string,
    roleId: string,
    tx?: DbClient
  ): Promise<boolean>;
  /** What the account `userId` of the realm holds: {@link EffectiveAccess}. */
  effectiveAccessOf(
    realmId: string,
    userId: string,
    tx?: DbClient
  ): Promise<EffectiveAccess>;
  /**
   * The roles the service account of the client `oauthClientId` (its row id)
   * holds (#1511): realm roles first, then client roles by `client_id`; each
   * by name.
   */
  listOfClient(
    realmId: string,
    oauthClientId: string,
    tx?: DbClient
  ): Promise<RealmRole[]>;
  /** Every role of every client's service account in the realm, by client and then role. */
  listClientAssignments(
    realmId: string,
    tx?: DbClient
  ): Promise<ClientRoleAssignment[]>;
  /** Whether the service account of the client `oauthClientId` holds the role `roleId`. */
  clientHolds(
    realmId: string,
    oauthClientId: string,
    roleId: string,
    tx?: DbClient
  ): Promise<boolean>;
  /**
   * Give the service account of the client `oauthClientId` the role `roleId`,
   * both of the realm: the table's foreign keys refuse one of another. Answers
   * whether it did; `false` when it already held it.
   */
  assignToClient(
    realmId: string,
    oauthClientId: string,
    roleId: string,
    tx?: DbClient
  ): Promise<boolean>;
  /** Take the role `roleId` from the service account of the client. Answers whether it held it. */
  removeFromClient(
    realmId: string,
    oauthClientId: string,
    roleId: string,
    tx?: DbClient
  ): Promise<boolean>;
}

const UUID_PATTERN =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** Refuse an id Postgres would refuse with an error (22P02) before it reaches it. */
const isUuid = (value: unknown): value is string =>
  typeof value === 'string' && UUID_PATTERN.test(value);

const isVersion = (value: unknown): value is number =>
  typeof value === 'number' && Number.isSafeInteger(value) && value >= 1;

/** The columns of a {@link RealmRole}: the role, and its client's `client_id`. */
export const REALM_ROLE_COLUMNS = {
  id: roles.id,
  realmId: roles.realmId,
  name: roles.name,
  description: roles.description,
  oauthClientId: roles.oauthClientId,
  clientId: oauthClients.clientId,
  version: roles.version,
  createdAt: roles.createdAt,
  updatedAt: roles.updatedAt,
} as const;

/** Realm roles first, then client roles by `client_id`; each by name. */
export const REALM_ROLE_ORDER = [
  sql`${oauthClients.clientId} asc nulls first`,
  asc(roles.name),
  asc(roles.id),
] as const;

/** Whether `error` is a unique violation, as drizzle wraps the driver's error. */
function isUniqueViolation(error: unknown): boolean {
  const cause = (error as { cause?: { code?: unknown } } | null)?.cause;
  const code = cause?.code ?? (error as { code?: unknown } | null)?.code;
  return code === '23505';
}

/**
 * Factory for the roles repository (#1324).
 *
 * @param defaultDb - The database a call without a transaction runs on.
 */
export function createRolesRepository(defaultDb: DbClient): RolesRepository {
  const ofRealm = (realmId: string, id: string) =>
    and(eq(roles.realmId, realmId), eq(roles.id, id));

  /** One role of one client's service account (#1511). */
  const ofClient = (realmId: string, oauthClientId: string, roleId: string) =>
    and(
      eq(oauthClientRoles.realmId, realmId),
      eq(oauthClientRoles.oauthClientId, oauthClientId),
      eq(oauthClientRoles.roleId, roleId)
    );

  const selectRoles = (db: DbClient) =>
    db
      .select(REALM_ROLE_COLUMNS)
      .from(roles)
      .leftJoin(oauthClients, eq(oauthClients.id, roles.oauthClientId));

  const findById = async (
    realmId: string,
    id: string,
    tx?: DbClient
  ): Promise<RealmRole | undefined> => {
    if (!isUuid(realmId) || !isUuid(id)) return undefined;
    const [row] = await selectRoles(tx ?? defaultDb)
      .where(ofRealm(realmId, id))
      .limit(1);
    return row;
  };

  return {
    async listByRealm(realmId, tx) {
      if (!isUuid(realmId)) return [];
      return selectRoles(tx ?? defaultDb)
        .where(eq(roles.realmId, realmId))
        .orderBy(...REALM_ROLE_ORDER);
    },

    async pageByRealm(realmId, page, filter, tx) {
      if (!isUuid(realmId)) return [];
      if (filter?.oauthClientId !== undefined && !isUuid(filter.oauthClientId))
        return [];
      const after = page.after;
      return selectRoles(tx ?? defaultDb)
        .where(
          and(
            eq(roles.realmId, realmId),
            filter?.oauthClientId === undefined
              ? undefined
              : eq(roles.oauthClientId, filter.oauthClientId),
            after === undefined
              ? undefined
              : or(
                  lt(roles.createdAt, after.at),
                  and(eq(roles.createdAt, after.at), lt(roles.id, after.id))
                )
          )
        )
        .orderBy(desc(roles.createdAt), desc(roles.id))
        .limit(page.limit);
    },

    findById,

    async findByIdForUpdate(realmId, id, tx) {
      if (!isUuid(realmId) || !isUuid(id)) return undefined;
      // The lock is on the role's row alone: its client's is only read.
      const [row] = await tx
        .select({ id: roles.id })
        .from(roles)
        .where(ofRealm(realmId, id))
        .limit(1)
        .for('no key update');
      if (row === undefined) return undefined;
      return findById(realmId, id, tx);
    },

    async create(realmId, role, tx) {
      if (!isUuid(realmId)) return undefined;
      if (role.oauthClientId !== null && !isUuid(role.oauthClientId))
        return undefined;
      const db = tx ?? defaultDb;
      const [row] = await db
        .insert(roles)
        .values({
          realmId,
          name: role.name,
          description: role.description,
          oauthClientId: role.oauthClientId,
        })
        .onConflictDoNothing()
        .returning({ id: roles.id });
      if (row === undefined) return undefined;
      return findById(realmId, row.id, db);
    },

    async update(realmId, id, settings, expectedVersion, tx) {
      if (!isUuid(realmId) || !isUuid(id) || !isVersion(expectedVersion))
        return undefined;
      const db = tx ?? defaultDb;
      let written: { id: string } | undefined;
      try {
        [written] = await db
          .update(roles)
          .set({
            name: settings.name,
            description: settings.description,
            version: sql`${roles.version} + 1`,
            updatedAt: EPOCH_MS_NOW,
          })
          .where(and(ofRealm(realmId, id), eq(roles.version, expectedVersion)))
          .returning({ id: roles.id });
      } catch (error) {
        if (isUniqueViolation(error)) return 'name_taken';
        throw error;
      }
      if (written === undefined) return undefined;
      return findById(realmId, id, db);
    },

    async delete(realmId, id, expectedVersion, tx) {
      if (!isUuid(realmId) || !isUuid(id) || !isVersion(expectedVersion))
        return false;
      const db = tx ?? defaultDb;
      // The groups that carry it, read before the delete takes their hold of
      // it with it (`group_roles`' foreign key cascades).
      const carriers = await db
        .select({ groupId: groupRoles.groupId })
        .from(groupRoles)
        .where(and(eq(groupRoles.realmId, realmId), eq(groupRoles.roleId, id)));
      const removed = await db
        .delete(roles)
        .where(and(ofRealm(realmId, id), eq(roles.version, expectedVersion)))
        .returning({ id: roles.id });
      if (removed.length === 0) return false;
      if (carriers.length > 0) {
        await db
          .update(groups)
          .set({ version: sql`${groups.version} + 1`, updatedAt: EPOCH_MS_NOW })
          .where(
            and(
              eq(groups.realmId, realmId),
              inArray(
                groups.id,
                carriers.map((carrier) => carrier.groupId)
              )
            )
          );
      }
      return true;
    },

    async countAssignments(realmId, id, tx) {
      if (!isUuid(realmId) || !isUuid(id))
        return { users: 0, groups: 0, clients: 0 };
      const db = tx ?? defaultDb;
      const [users] = await db
        .select({ count: sql<number>`count(*)::int` })
        .from(userRoles)
        .innerJoin(roles, eq(roles.id, userRoles.roleId))
        .where(and(eq(roles.realmId, realmId), eq(userRoles.roleId, id)));
      const [carried] = await db
        .select({ count: sql<number>`count(*)::int` })
        .from(groupRoles)
        .where(and(eq(groupRoles.realmId, realmId), eq(groupRoles.roleId, id)));
      const [held] = await db
        .select({ count: sql<number>`count(*)::int` })
        .from(oauthClientRoles)
        .where(
          and(
            eq(oauthClientRoles.realmId, realmId),
            eq(oauthClientRoles.roleId, id)
          )
        );
      return {
        users: users?.count ?? 0,
        groups: carried?.count ?? 0,
        clients: held?.count ?? 0,
      };
    },

    async userHolds(realmId, userId, roleId, tx) {
      if (!isUuid(realmId) || !isUuid(userId) || !isUuid(roleId)) return false;
      const [row] = await (tx ?? defaultDb)
        .select({ roleId: userRoles.roleId })
        .from(userRoles)
        .innerJoin(roles, eq(roles.id, userRoles.roleId))
        .where(
          and(
            eq(roles.realmId, realmId),
            eq(userRoles.userId, userId),
            eq(userRoles.roleId, roleId)
          )
        )
        .limit(1);
      return row !== undefined;
    },

    async assignToUser(realmId, userId, roleId, tx) {
      if (!isUuid(realmId) || !isUuid(userId) || !isUuid(roleId)) return false;
      const db = tx ?? defaultDb;
      // `user_roles_same_realm` (migration 0099) refuses an account a role
      // of another realm whoever writes the row; reading the role in the
      // realm first keeps the statement from reaching it with one.
      const [role] = await db
        .select({ id: roles.id })
        .from(roles)
        .where(ofRealm(realmId, roleId))
        .limit(1);
      if (role === undefined) return false;
      const inserted = await db
        .insert(userRoles)
        .values({ userId, roleId })
        .onConflictDoNothing()
        .returning({ roleId: userRoles.roleId });
      return inserted.length > 0;
    },

    async removeFromUser(realmId, userId, roleId, tx) {
      if (!isUuid(realmId) || !isUuid(userId) || !isUuid(roleId)) return false;
      const removed = await (tx ?? defaultDb)
        .delete(userRoles)
        .where(
          and(
            eq(userRoles.userId, userId),
            eq(userRoles.roleId, roleId),
            sql`exists (select 1 from ${roles} where ${roles.id} = ${userRoles.roleId} and ${roles.realmId} = ${realmId}::uuid)`
          )
        )
        .returning({ roleId: userRoles.roleId });
      return removed.length > 0;
    },

    async effectiveAccessOf(realmId, userId, tx) {
      if (!isUuid(realmId) || !isUuid(userId)) return { groups: [], roles: [] };
      const db = tx ?? defaultDb;
      const memberOf = await db
        .select({
          id: groups.id,
          name: groups.name,
          attributes: groups.attributes,
        })
        .from(groupMembers)
        .innerJoin(
          groups,
          and(
            eq(groups.id, groupMembers.groupId),
            eq(groups.realmId, groupMembers.realmId)
          )
        )
        .where(
          and(
            eq(groupMembers.realmId, realmId),
            eq(groupMembers.userId, userId)
          )
        )
        .orderBy(asc(groups.name));
      const direct = await selectRoles(db)
        .innerJoin(userRoles, eq(userRoles.roleId, roles.id))
        .where(and(eq(roles.realmId, realmId), eq(userRoles.userId, userId)))
        .orderBy(...REALM_ROLE_ORDER);
      const throughGroups = await db
        .select({ ...REALM_ROLE_COLUMNS, groupId: groupRoles.groupId })
        .from(groupMembers)
        .innerJoin(
          groupRoles,
          and(
            eq(groupRoles.groupId, groupMembers.groupId),
            eq(groupRoles.realmId, groupMembers.realmId)
          )
        )
        .innerJoin(
          roles,
          and(eq(roles.id, groupRoles.roleId), eq(roles.realmId, realmId))
        )
        .leftJoin(oauthClients, eq(oauthClients.id, roles.oauthClientId))
        .where(
          and(
            eq(groupMembers.realmId, realmId),
            eq(groupMembers.userId, userId)
          )
        )
        .orderBy(...REALM_ROLE_ORDER, asc(groupRoles.groupId));

      // One entry a role, in the order of the two reads merged.
      const held = new Map<
        string,
        { role: RealmRole; direct: boolean; groupIds: string[] }
      >();
      for (const role of direct)
        held.set(role.id, { role, direct: true, groupIds: [] });
      for (const { groupId, ...role } of throughGroups) {
        const entry = held.get(role.id) ?? {
          role,
          direct: false,
          groupIds: [],
        };
        entry.groupIds.push(groupId);
        held.set(role.id, entry);
      }
      const effective = [...held.values()]
        .map(({ role, direct: isDirect, groupIds }): EffectiveRole => ({
          ...role,
          direct: isDirect,
          groupIds: [...new Set(groupIds)].sort(),
        }))
        .sort(compareRoles);
      return {
        groups: memberOf.map((group) => ({
          id: group.id,
          name: group.name,
          attributes: { ...group.attributes },
        })),
        roles: effective,
      };
    },

    async listOfClient(realmId, oauthClientId, tx) {
      if (!isUuid(realmId) || !isUuid(oauthClientId)) return [];
      return selectRoles(tx ?? defaultDb)
        .innerJoin(
          oauthClientRoles,
          and(
            eq(oauthClientRoles.roleId, roles.id),
            eq(oauthClientRoles.realmId, roles.realmId)
          )
        )
        .where(
          and(
            eq(roles.realmId, realmId),
            eq(oauthClientRoles.oauthClientId, oauthClientId)
          )
        )
        .orderBy(...REALM_ROLE_ORDER);
    },

    async listClientAssignments(realmId, tx) {
      if (!isUuid(realmId)) return [];
      return (tx ?? defaultDb)
        .select({
          oauthClientId: oauthClientRoles.oauthClientId,
          roleId: oauthClientRoles.roleId,
        })
        .from(oauthClientRoles)
        .where(eq(oauthClientRoles.realmId, realmId))
        .orderBy(
          asc(oauthClientRoles.oauthClientId),
          asc(oauthClientRoles.roleId)
        );
    },

    async clientHolds(realmId, oauthClientId, roleId, tx) {
      if (!isUuid(realmId) || !isUuid(oauthClientId) || !isUuid(roleId))
        return false;
      const [row] = await (tx ?? defaultDb)
        .select({ roleId: oauthClientRoles.roleId })
        .from(oauthClientRoles)
        .where(ofClient(realmId, oauthClientId, roleId))
        .limit(1);
      return row !== undefined;
    },

    async assignToClient(realmId, oauthClientId, roleId, tx) {
      if (!isUuid(realmId) || !isUuid(oauthClientId) || !isUuid(roleId))
        return false;
      const inserted = await (tx ?? defaultDb)
        .insert(oauthClientRoles)
        .values({ realmId, oauthClientId, roleId })
        .onConflictDoNothing()
        .returning({ roleId: oauthClientRoles.roleId });
      return inserted.length > 0;
    },

    async removeFromClient(realmId, oauthClientId, roleId, tx) {
      if (!isUuid(realmId) || !isUuid(oauthClientId) || !isUuid(roleId))
        return false;
      const removed = await (tx ?? defaultDb)
        .delete(oauthClientRoles)
        .where(ofClient(realmId, oauthClientId, roleId))
        .returning({ roleId: oauthClientRoles.roleId });
      return removed.length > 0;
    },
  };
}

/** Realm roles first, then client roles by `client_id`; each by name, then id. */
export function compareRoles(a: RealmRole, b: RealmRole): number {
  if (a.clientId !== b.clientId) {
    if (a.clientId === null) return -1;
    if (b.clientId === null) return 1;
    return a.clientId < b.clientId ? -1 : 1;
  }
  if (a.name !== b.name) return a.name < b.name ? -1 : 1;
  return a.id < b.id ? -1 : a.id > b.id ? 1 : 0;
}
