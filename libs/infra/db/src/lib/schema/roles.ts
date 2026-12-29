import { relations, sql } from 'drizzle-orm';
import {
  bigint,
  boolean,
  check,
  foreignKey,
  index,
  integer,
  jsonb,
  pgTable,
  primaryKey,
  text,
  unique,
  uniqueIndex,
  uuid,
  varchar,
} from 'drizzle-orm/pg-core';

import { oauthClients, realms, users } from './core';
import { EPOCH_MS_NOW } from './sql-helpers';

/**
 * REALM ROLES, CLIENT ROLES AND FLAT GROUPS (ADR-020 §2 D, issue #1324).
 *
 * - `roles`: a realm role (`oauth_client_id` NULL), whose name is unique in
 *   its realm, or a client role, whose name is unique in its client. A client
 *   role's client is a client of the role's realm (`roles_client_realm_fk`),
 *   and deleting the client deletes its roles, with every assignment of them.
 *   No role holds another: there are no composite roles.
 * - `user_roles`: which account holds which role directly. The trigger
 *   `user_roles_same_realm` (migration 0099) refuses a role of another realm.
 * - `groups`: a flat group of a realm, with its attributes and whether it is a
 *   default group, which every account created in the realm joins as it is
 *   created (the trigger `users_join_default_groups`, migration 0099). No
 *   group holds another: there is no group hierarchy.
 * - `group_members` and `group_roles`: a group's accounts and the roles it
 *   carries, each of the group's realm (composite foreign keys).
 * - `oauth_client_roles`: the roles a client's service account holds (#1511),
 *   the client acting as itself through the `client_credentials` grant: each
 *   of the client's realm (composite foreign keys).
 *
 * Roles and groups reach tokens only through mappers (#703). The admin API
 * manages them (`apps/auth-server/src/app/admin/roles-groups`, and for a
 * client's service account `admin/clients`), and the realm file describes the
 * roles and groups and the roles a client's service account holds, never
 * which account holds or joins one.
 * `enabled` and `metadata` of `roles` predate #1324: no operation reads or
 * writes them.
 */
export const roles = pgTable(
  'roles',
  {
    id: uuid('id')
      .primaryKey()
      .default(sql`uuidv7()`),
    realmId: uuid('realm_id')
      .notNull()
      .references(() => realms.id, { onDelete: 'cascade' }),
    name: varchar('name', { length: 255 }).notNull(),
    description: text('description'),
    /** The client of a client role, of the role's realm; NULL for a realm role. */
    oauthClientId: uuid('oauth_client_id'),
    enabled: boolean('enabled').notNull().default(true),
    metadata: jsonb('metadata').$type<Record<string, unknown> | null>(),
    /** Raised by one with every change: the role's `ETag` in the admin API. */
    version: integer('version').notNull().default(1),
    createdAt: bigint('created_at', { mode: 'number' })
      .notNull()
      .default(EPOCH_MS_NOW),
    updatedAt: bigint('updated_at', { mode: 'number' })
      .notNull()
      .default(EPOCH_MS_NOW),
  },
  (t) => [
    // A realm role's name is unique in its realm, a client role's in its
    // client: two partial indexes, since a NULL client is distinct in one.
    uniqueIndex('idx_roles_realm_name_unique')
      .on(t.realmId, t.name)
      .where(sql`${t.oauthClientId} IS NULL`),
    uniqueIndex('idx_roles_client_name_unique')
      .on(t.oauthClientId, t.name)
      .where(sql`${t.oauthClientId} IS NOT NULL`),
    // The target of the composite foreign keys that keep an assignment of
    // the role in its realm.
    unique('roles_id_realm_id_unique').on(t.id, t.realmId),
    // A client role's client is of the role's realm; deleting the client
    // deletes its roles.
    foreignKey({
      columns: [t.oauthClientId, t.realmId],
      foreignColumns: [oauthClients.id, oauthClients.realmId],
      name: 'roles_client_realm_fk',
    }).onDelete('cascade'),
    index('idx_roles_name').on(t.name),
    index('idx_roles_realm_id').on(t.realmId),
    index('idx_roles_oauth_client_id').on(t.oauthClientId),
  ]
);

export const userRoles = pgTable(
  'user_roles',
  {
    userId: uuid('user_id')
      .notNull()
      .references(() => users.id, { onDelete: 'cascade' }),
    roleId: uuid('role_id')
      .notNull()
      .references(() => roles.id, { onDelete: 'cascade' }),
    assignedAt: bigint('assigned_at', { mode: 'number' })
      .notNull()
      .default(EPOCH_MS_NOW),
    assignedBy: uuid('assigned_by').references(() => users.id, {
      onDelete: 'set null',
    }),
  },
  (t) => [
    primaryKey({ columns: [t.userId, t.roleId], name: 'user_roles_pk' }),
    index('idx_user_roles_user_id').on(t.userId),
    index('idx_user_roles_role_id').on(t.roleId),
  ]
);

/** A group's attributes: each a name and one string. */
export type GroupAttributesColumn = Record<string, string>;

export const groups = pgTable(
  'groups',
  {
    id: uuid('id')
      .primaryKey()
      .default(sql`uuidv7()`),
    realmId: uuid('realm_id')
      .notNull()
      .references(() => realms.id, { onDelete: 'cascade' }),
    name: varchar('name', { length: 100 }).notNull(),
    description: varchar('description', { length: 500 }),
    attributes: jsonb('attributes')
      .$type<GroupAttributesColumn>()
      .notNull()
      .default(sql`'{}'::jsonb`),
    /** Every account created in the realm joins it as it is created. */
    isDefault: boolean('is_default').notNull().default(false),
    /** Raised by one with every change of the group itself: its `ETag` in the admin API. */
    version: integer('version').notNull().default(1),
    createdAt: bigint('created_at', { mode: 'number' })
      .notNull()
      .default(EPOCH_MS_NOW),
    updatedAt: bigint('updated_at', { mode: 'number' })
      .notNull()
      .default(EPOCH_MS_NOW),
  },
  (t) => [
    unique('groups_realm_name_unique').on(t.realmId, t.name),
    // The target of the composite foreign keys that keep a member and a role
    // of the group in its realm.
    unique('groups_id_realm_id_unique').on(t.id, t.realmId),
    check(
      'groups_attributes_object',
      sql`jsonb_typeof(${t.attributes}) = 'object'`
    ),
    // The default groups a new account of the realm joins.
    index('idx_groups_realm_default')
      .on(t.realmId)
      .where(sql`${t.isDefault}`),
  ]
);

export const groupMembers = pgTable(
  'group_members',
  {
    realmId: uuid('realm_id').notNull(),
    groupId: uuid('group_id').notNull(),
    userId: uuid('user_id').notNull(),
    addedAt: bigint('added_at', { mode: 'number' })
      .notNull()
      .default(EPOCH_MS_NOW),
  },
  (t) => [
    primaryKey({ columns: [t.groupId, t.userId], name: 'group_members_pk' }),
    foreignKey({
      columns: [t.groupId, t.realmId],
      foreignColumns: [groups.id, groups.realmId],
      name: 'group_members_group_realm_fk',
    }).onDelete('cascade'),
    foreignKey({
      columns: [t.userId, t.realmId],
      foreignColumns: [users.id, users.realmId],
      name: 'group_members_user_realm_fk',
    }).onDelete('cascade'),
    index('idx_group_members_user_id').on(t.userId),
  ]
);

export const groupRoles = pgTable(
  'group_roles',
  {
    realmId: uuid('realm_id').notNull(),
    groupId: uuid('group_id').notNull(),
    roleId: uuid('role_id').notNull(),
    addedAt: bigint('added_at', { mode: 'number' })
      .notNull()
      .default(EPOCH_MS_NOW),
  },
  (t) => [
    primaryKey({ columns: [t.groupId, t.roleId], name: 'group_roles_pk' }),
    foreignKey({
      columns: [t.groupId, t.realmId],
      foreignColumns: [groups.id, groups.realmId],
      name: 'group_roles_group_realm_fk',
    }).onDelete('cascade'),
    foreignKey({
      columns: [t.roleId, t.realmId],
      foreignColumns: [roles.id, roles.realmId],
      name: 'group_roles_role_realm_fk',
    }).onDelete('cascade'),
    index('idx_group_roles_role_id').on(t.roleId),
  ]
);

/**
 * The roles a client's service account holds (ADR-020 Appendix "Clients",
 * issue #1511). A token of the client's `client_credentials` grant names no
 * user, so the claim step reads these in an account's place, through the
 * realm's role mappers. Deleting the client or the role takes its rows with it.
 */
export const oauthClientRoles = pgTable(
  'oauth_client_roles',
  {
    realmId: uuid('realm_id').notNull(),
    /** The client whose service account holds the role. */
    oauthClientId: uuid('oauth_client_id').notNull(),
    roleId: uuid('role_id').notNull(),
    assignedAt: bigint('assigned_at', { mode: 'number' })
      .notNull()
      .default(EPOCH_MS_NOW),
  },
  (t) => [
    primaryKey({
      columns: [t.oauthClientId, t.roleId],
      name: 'oauth_client_roles_pk',
    }),
    foreignKey({
      columns: [t.oauthClientId, t.realmId],
      foreignColumns: [oauthClients.id, oauthClients.realmId],
      name: 'oauth_client_roles_client_realm_fk',
    }).onDelete('cascade'),
    foreignKey({
      columns: [t.roleId, t.realmId],
      foreignColumns: [roles.id, roles.realmId],
      name: 'oauth_client_roles_role_realm_fk',
    }).onDelete('cascade'),
    index('idx_oauth_client_roles_role_id').on(t.roleId),
  ]
);

export const rolesRelations = relations(roles, ({ one, many }) => ({
  realm: one(realms, { fields: [roles.realmId], references: [realms.id] }),
  oauthClient: one(oauthClients, {
    fields: [roles.oauthClientId],
    references: [oauthClients.id],
  }),
  userRoles: many(userRoles),
}));

export const userRolesRelations = relations(userRoles, ({ one }) => ({
  user: one(users, { fields: [userRoles.userId], references: [users.id] }),
  role: one(roles, { fields: [userRoles.roleId], references: [roles.id] }),
  assignedByUser: one(users, {
    fields: [userRoles.assignedBy],
    references: [users.id],
  }),
}));
