import { and, asc, desc, eq, lt, or, sql } from 'drizzle-orm';

import type { DbClient } from '../../types';
import type { KeysetPage } from '../../types/repository';
import { oauthClients } from '../schema/core';
import { groupMembers, groupRoles, groups, roles } from '../schema/roles';
import { EPOCH_MS_NOW } from '../schema/sql-helpers';
import {
  REALM_ROLE_COLUMNS,
  REALM_ROLE_ORDER,
  type RealmRole,
} from './roles.repository';

/**
 * A realm's flat groups (ADR-020 §2 D, #1324): `groups`, their accounts
 * (`group_members`) and the roles they carry (`group_roles`). No group holds
 * another: there is no group hierarchy. Every account created in a realm
 * joins its default groups through the trigger of migration 0099, whichever
 * path creates it.
 *
 * The repository stores what it is given: the admin API checks a name, a
 * description and the attributes before it calls it, and the database keeps
 * a group, its members and its roles in one realm.
 */

/** One group of a realm. */
export interface RealmGroup {
  readonly id: string;
  readonly realmId: string;
  readonly name: string;
  readonly description: string | null;
  /** Each a name and one string. */
  readonly attributes: Readonly<Record<string, string>>;
  /** Whether every account created in the realm, a service account's aside, joins it. */
  readonly isDefault: boolean;
  /** Raised by one with every change of the group's settings or of the roles it carries. */
  readonly version: number;
  readonly createdAt: number;
  readonly updatedAt: number;
}

/** What creating or changing a group sets. */
export interface RealmGroupSettings {
  readonly name: string;
  readonly description: string | null;
  readonly attributes: Readonly<Record<string, string>>;
  readonly isDefault: boolean;
}

/** An account of a group. */
export interface GroupMember {
  readonly userId: string;
  /** When it joined, epoch milliseconds. */
  readonly addedAt: number;
}

/** A group an account belongs to, as its person sees it (#698). */
export interface AccountGroup {
  readonly id: string;
  readonly name: string;
}

/** A role a group carries, by the ids of both. */
export interface GroupRoleLink {
  readonly groupId: string;
  readonly roleId: string;
}

/** The groups repository (#1324). Every method takes the realm first. */
export interface GroupsRepository {
  /** Every group of the realm, by name. */
  listByRealm(realmId: string, tx?: DbClient): Promise<RealmGroup[]>;
  /** One page of the realm's groups, newest first by `created_at` and then `id`. */
  pageByRealm(
    realmId: string,
    page: KeysetPage,
    tx?: DbClient
  ): Promise<RealmGroup[]>;
  /** The group `id` of the realm, or `undefined`. */
  findById(
    realmId: string,
    id: string,
    tx?: DbClient
  ): Promise<RealmGroup | undefined>;
  /**
   * The group `id` of the realm, locked `FOR NO KEY UPDATE` in `tx` until it
   * commits, or `undefined`. A change of its members or its roles holds it,
   * so two of one group's changes run one after the other.
   */
  findByIdForUpdate(
    realmId: string,
    id: string,
    tx: DbClient
  ): Promise<RealmGroup | undefined>;
  /** Create a group at version 1, or answer `undefined` when the realm holds one of that name. */
  create(
    realmId: string,
    settings: RealmGroupSettings,
    tx?: DbClient
  ): Promise<RealmGroup | undefined>;
  /**
   * Replace the settings of the group `id` while it is at `expectedVersion`,
   * raising its version by one. Answers the written group; `undefined` when
   * it is gone or at another version; `'name_taken'` when another group of
   * the realm holds the name, after which `tx` holds a failed statement and
   * must be rolled back.
   */
  update(
    realmId: string,
    id: string,
    settings: RealmGroupSettings,
    expectedVersion: number,
    tx?: DbClient
  ): Promise<RealmGroup | undefined | 'name_taken'>;
  /**
   * Delete the group `id` while it is at `expectedVersion`, with its
   * memberships and its roles. Answers whether it was deleted.
   */
  delete(
    realmId: string,
    id: string,
    expectedVersion: number,
    tx?: DbClient
  ): Promise<boolean>;
  /** How many accounts belong to the group `id`. */
  countMembers(realmId: string, id: string, tx?: DbClient): Promise<number>;
  /** The roles the group `id` carries: realm roles first, then client roles; each by name. */
  rolesOf(realmId: string, id: string, tx?: DbClient): Promise<RealmRole[]>;
  /** Which group of the realm carries which role, by group and then role id. */
  listRoleLinks(realmId: string, tx?: DbClient): Promise<GroupRoleLink[]>;
  /** Whether the group `groupId` carries the role `roleId`. */
  carries(
    realmId: string,
    groupId: string,
    roleId: string,
    tx?: DbClient
  ): Promise<boolean>;
  /**
   * Make the group carry the role, both of the realm, raising the group's
   * version: the roles it carries are part of it. Answers whether it did not
   * already.
   */
  addRole(
    realmId: string,
    groupId: string,
    roleId: string,
    tx?: DbClient
  ): Promise<boolean>;
  /**
   * Make the group stop carrying the role, raising the group's version.
   * Answers whether it carried it.
   */
  removeRole(
    realmId: string,
    groupId: string,
    roleId: string,
    tx?: DbClient
  ): Promise<boolean>;
  /** One page of the group's accounts, newest member first by `added_at` and then account id. */
  pageMembers(
    realmId: string,
    groupId: string,
    page: KeysetPage,
    tx?: DbClient
  ): Promise<GroupMember[]>;
  /**
   * The groups the account `userId` of the realm belongs to, by name, `limit`
   * of them at most: the account API's profile (#698).
   */
  listOfAccount(
    realmId: string,
    userId: string,
    limit: number,
    tx?: DbClient
  ): Promise<AccountGroup[]>;
  /** Whether the account `userId` belongs to the group `groupId`. */
  isMember(
    realmId: string,
    groupId: string,
    userId: string,
    tx?: DbClient
  ): Promise<boolean>;
  /** Add the account to the group, both of the realm. Answers whether it was not a member. */
  addMember(
    realmId: string,
    groupId: string,
    userId: string,
    tx?: DbClient
  ): Promise<boolean>;
  /** Take the account out of the group. Answers whether it was a member. */
  removeMember(
    realmId: string,
    groupId: string,
    userId: string,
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

/** Whether `error` is a unique violation, as drizzle wraps the driver's error. */
function isUniqueViolation(error: unknown): boolean {
  const cause = (error as { cause?: { code?: unknown } } | null)?.cause;
  const code = cause?.code ?? (error as { code?: unknown } | null)?.code;
  return code === '23505';
}

/** The stored columns of `settings`: plain copies, never the caller's objects. */
function columnsOf(settings: RealmGroupSettings) {
  return {
    name: settings.name,
    description: settings.description,
    attributes: { ...settings.attributes },
    isDefault: settings.isDefault === true,
  };
}

const GROUP_COLUMNS = {
  id: groups.id,
  realmId: groups.realmId,
  name: groups.name,
  description: groups.description,
  attributes: groups.attributes,
  isDefault: groups.isDefault,
  version: groups.version,
  createdAt: groups.createdAt,
  updatedAt: groups.updatedAt,
} as const;

/**
 * Raise the version of the group `groupId` of the realm by one: what it
 * carries changed, and an approval or an `If-Match` bound to the group as it
 * was must not pass against it (#1324).
 */
async function raiseVersion(
  db: DbClient,
  realmId: string,
  groupId: string
): Promise<void> {
  await db
    .update(groups)
    .set({ version: sql`${groups.version} + 1`, updatedAt: EPOCH_MS_NOW })
    .where(and(eq(groups.realmId, realmId), eq(groups.id, groupId)));
}

/**
 * Factory for the groups repository (#1324).
 *
 * @param defaultDb - The database a call without a transaction runs on.
 */
export function createGroupsRepository(defaultDb: DbClient): GroupsRepository {
  const ofRealm = (realmId: string, id: string) =>
    and(eq(groups.realmId, realmId), eq(groups.id, id));

  const ids = (...values: unknown[]) => values.every(isUuid);

  return {
    async listByRealm(realmId, tx) {
      if (!isUuid(realmId)) return [];
      return (tx ?? defaultDb)
        .select(GROUP_COLUMNS)
        .from(groups)
        .where(eq(groups.realmId, realmId))
        .orderBy(asc(groups.name));
    },

    async pageByRealm(realmId, page, tx) {
      if (!isUuid(realmId)) return [];
      const after = page.after;
      return (tx ?? defaultDb)
        .select(GROUP_COLUMNS)
        .from(groups)
        .where(
          and(
            eq(groups.realmId, realmId),
            after === undefined
              ? undefined
              : or(
                  lt(groups.createdAt, after.at),
                  and(eq(groups.createdAt, after.at), lt(groups.id, after.id))
                )
          )
        )
        .orderBy(desc(groups.createdAt), desc(groups.id))
        .limit(page.limit);
    },

    async findById(realmId, id, tx) {
      if (!ids(realmId, id)) return undefined;
      const [row] = await (tx ?? defaultDb)
        .select(GROUP_COLUMNS)
        .from(groups)
        .where(ofRealm(realmId, id))
        .limit(1);
      return row;
    },

    async findByIdForUpdate(realmId, id, tx) {
      if (!ids(realmId, id)) return undefined;
      const [row] = await tx
        .select(GROUP_COLUMNS)
        .from(groups)
        .where(ofRealm(realmId, id))
        .limit(1)
        .for('no key update');
      return row;
    },

    async create(realmId, settings, tx) {
      if (!isUuid(realmId)) return undefined;
      const [row] = await (tx ?? defaultDb)
        .insert(groups)
        .values({ realmId, ...columnsOf(settings) })
        .onConflictDoNothing()
        .returning(GROUP_COLUMNS);
      return row;
    },

    async update(realmId, id, settings, expectedVersion, tx) {
      if (!ids(realmId, id) || !isVersion(expectedVersion)) return undefined;
      try {
        const [row] = await (tx ?? defaultDb)
          .update(groups)
          .set({
            ...columnsOf(settings),
            version: sql`${groups.version} + 1`,
            updatedAt: EPOCH_MS_NOW,
          })
          .where(and(ofRealm(realmId, id), eq(groups.version, expectedVersion)))
          .returning(GROUP_COLUMNS);
        return row;
      } catch (error) {
        if (isUniqueViolation(error)) return 'name_taken';
        throw error;
      }
    },

    async delete(realmId, id, expectedVersion, tx) {
      if (!ids(realmId, id) || !isVersion(expectedVersion)) return false;
      const removed = await (tx ?? defaultDb)
        .delete(groups)
        .where(and(ofRealm(realmId, id), eq(groups.version, expectedVersion)))
        .returning({ id: groups.id });
      return removed.length > 0;
    },

    async countMembers(realmId, id, tx) {
      if (!ids(realmId, id)) return 0;
      const [row] = await (tx ?? defaultDb)
        .select({ count: sql<number>`count(*)::int` })
        .from(groupMembers)
        .where(
          and(eq(groupMembers.realmId, realmId), eq(groupMembers.groupId, id))
        );
      return row?.count ?? 0;
    },

    async rolesOf(realmId, id, tx) {
      if (!ids(realmId, id)) return [];
      return (tx ?? defaultDb)
        .select(REALM_ROLE_COLUMNS)
        .from(groupRoles)
        .innerJoin(
          roles,
          and(eq(roles.id, groupRoles.roleId), eq(roles.realmId, realmId))
        )
        .leftJoin(oauthClients, eq(oauthClients.id, roles.oauthClientId))
        .where(and(eq(groupRoles.realmId, realmId), eq(groupRoles.groupId, id)))
        .orderBy(...REALM_ROLE_ORDER);
    },

    async listRoleLinks(realmId, tx) {
      if (!isUuid(realmId)) return [];
      return (tx ?? defaultDb)
        .select({ groupId: groupRoles.groupId, roleId: groupRoles.roleId })
        .from(groupRoles)
        .where(eq(groupRoles.realmId, realmId))
        .orderBy(asc(groupRoles.groupId), asc(groupRoles.roleId));
    },

    async carries(realmId, groupId, roleId, tx) {
      if (!ids(realmId, groupId, roleId)) return false;
      const [row] = await (tx ?? defaultDb)
        .select({ roleId: groupRoles.roleId })
        .from(groupRoles)
        .where(
          and(
            eq(groupRoles.realmId, realmId),
            eq(groupRoles.groupId, groupId),
            eq(groupRoles.roleId, roleId)
          )
        )
        .limit(1);
      return row !== undefined;
    },

    async addRole(realmId, groupId, roleId, tx) {
      if (!ids(realmId, groupId, roleId)) return false;
      const db = tx ?? defaultDb;
      // The composite foreign keys refuse a group or a role of another realm.
      const inserted = await db
        .insert(groupRoles)
        .values({ realmId, groupId, roleId })
        .onConflictDoNothing()
        .returning({ roleId: groupRoles.roleId });
      if (inserted.length === 0) return false;
      await raiseVersion(db, realmId, groupId);
      return true;
    },

    async removeRole(realmId, groupId, roleId, tx) {
      if (!ids(realmId, groupId, roleId)) return false;
      const db = tx ?? defaultDb;
      const removed = await db
        .delete(groupRoles)
        .where(
          and(
            eq(groupRoles.realmId, realmId),
            eq(groupRoles.groupId, groupId),
            eq(groupRoles.roleId, roleId)
          )
        )
        .returning({ roleId: groupRoles.roleId });
      if (removed.length === 0) return false;
      await raiseVersion(db, realmId, groupId);
      return true;
    },

    async pageMembers(realmId, groupId, page, tx) {
      if (!ids(realmId, groupId)) return [];
      const after = page.after;
      return (tx ?? defaultDb)
        .select({ userId: groupMembers.userId, addedAt: groupMembers.addedAt })
        .from(groupMembers)
        .where(
          and(
            eq(groupMembers.realmId, realmId),
            eq(groupMembers.groupId, groupId),
            after === undefined
              ? undefined
              : or(
                  lt(groupMembers.addedAt, after.at),
                  and(
                    eq(groupMembers.addedAt, after.at),
                    lt(groupMembers.userId, after.id)
                  )
                )
          )
        )
        .orderBy(desc(groupMembers.addedAt), desc(groupMembers.userId))
        .limit(page.limit);
    },

    async listOfAccount(realmId, userId, limit, tx) {
      if (!ids(realmId, userId)) return [];
      return (tx ?? defaultDb)
        .select({ id: groups.id, name: groups.name })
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
        .orderBy(asc(groups.name))
        .limit(limit);
    },

    async isMember(realmId, groupId, userId, tx) {
      if (!ids(realmId, groupId, userId)) return false;
      const [row] = await (tx ?? defaultDb)
        .select({ userId: groupMembers.userId })
        .from(groupMembers)
        .where(
          and(
            eq(groupMembers.realmId, realmId),
            eq(groupMembers.groupId, groupId),
            eq(groupMembers.userId, userId)
          )
        )
        .limit(1);
      return row !== undefined;
    },

    async addMember(realmId, groupId, userId, tx) {
      if (!ids(realmId, groupId, userId)) return false;
      // The composite foreign keys refuse a group or an account of another realm.
      const inserted = await (tx ?? defaultDb)
        .insert(groupMembers)
        .values({ realmId, groupId, userId })
        .onConflictDoNothing()
        .returning({ userId: groupMembers.userId });
      return inserted.length > 0;
    },

    async removeMember(realmId, groupId, userId, tx) {
      if (!ids(realmId, groupId, userId)) return false;
      const removed = await (tx ?? defaultDb)
        .delete(groupMembers)
        .where(
          and(
            eq(groupMembers.realmId, realmId),
            eq(groupMembers.groupId, groupId),
            eq(groupMembers.userId, userId)
          )
        )
        .returning({ userId: groupMembers.userId });
      return removed.length > 0;
    },
  };
}
