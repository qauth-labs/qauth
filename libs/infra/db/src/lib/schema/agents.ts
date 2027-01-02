import {
  AGENT_HANDLE_PATTERN,
  AGENT_HANDLE_UUID_PATTERN,
  type AgentRootCeiling,
  CREDENTIAL_ADAPTER_NAME_PATTERN,
} from '@qauth-labs/shared-validation';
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
  unique,
  uuid,
  varchar,
} from 'drizzle-orm/pg-core';

import { realms, users } from './core';
import { agentProfileVisibilityEnum } from './enums';
import { bytea, EPOCH_MS_NOW } from './sql-helpers';

/** The largest width or height of a stored agent avatar, in pixels. */
export const AGENT_AVATAR_MAX_DIMENSION = 1024;

/** The most bytes a stored agent avatar holds: the re-encoded PNG, at most 512 KiB. */
export const AGENT_AVATAR_MAX_STORED_BYTES = 512 * 1024;

/**
 * THE AGENTS OF A REALM (ADR-014 §13, issue #1654): each a durable record a
 * person owns, which a tree can root in and a platform identity can be bound
 * to. An agent is neither a user nor a client, and it has no email address and
 * no credential: it acts through the clients and keys of its trees.
 *
 * - `handle` is its name in the realm, and part of what other people write
 *   down: `handle@issuer-host`. It is unique in the realm, and never one of
 *   `agent_handles_retired` (the trigger function
 *   `agents_handle_not_retired`). The owner may change it until the agent is
 *   bound for the first time, which sets `handle_fixed`; the trigger
 *   `agents_handle_fixed` refuses it from then on, also when the binding is
 *   gone, since what the agent did under that name is not.
 * - `active` is how an agent is retired. Nothing deletes one while its owner's
 *   account and its realm exist, so its id and handle stay taken. The handle stays
 *   taken after that account is gone too ({@link agentHandlesRetired}).
 * - `root_ceiling` is the most a new root that names the agent may ask for.
 *   The default names nothing, which lets no root name the agent.
 * - `owner_user_id` is a user of the agent's realm (`agents_owner_realm_fk`).
 *   The key is RESTRICT: deleting an owner fails while the agent is there, so
 *   whatever deletes accounts deals with their agents first:
 *   `users_delete_own_account`, which takes inactive ones alone, and
 *   `users_delete_account` (migration 0163, #1715). So does `realms_delete`.
 */
export const agents = pgTable(
  'agents',
  {
    id: uuid('id')
      .primaryKey()
      .default(sql`uuidv7()`),
    realmId: uuid('realm_id')
      .notNull()
      .references(() => realms.id, { onDelete: 'cascade' }),
    handle: varchar('handle', { length: 63 }).notNull(),
    /** Whether the handle can change no more. Set by the first binding, and never undone. */
    handleFixed: boolean('handle_fixed').notNull().default(false),
    displayName: varchar('display_name', { length: 100 }).notNull(),
    description: varchar('description', { length: 500 }),
    /** Whether a new tree may root in it. */
    active: boolean('active').notNull().default(true),
    profileVisibility: agentProfileVisibilityEnum('profile_visibility')
      .notNull()
      .default('public'),
    rootCeiling: jsonb('root_ceiling')
      .$type<AgentRootCeiling>()
      .notNull()
      .default(sql`'{"scopes": [], "rights": {}}'::jsonb`),
    ownerUserId: uuid('owner_user_id').notNull(),
    /** Raised by one with every change the repository makes; a binding raises none. */
    version: integer('version').notNull().default(1),
    createdAt: bigint('created_at', { mode: 'number' })
      .notNull()
      .default(EPOCH_MS_NOW),
    updatedAt: bigint('updated_at', { mode: 'number' })
      .notNull()
      .default(EPOCH_MS_NOW),
  },
  (t) => [
    unique('agents_realm_handle_unique').on(t.realmId, t.handle),
    // The target of the keys that hold an agent and its realm together.
    unique('agents_id_realm_id_unique').on(t.id, t.realmId),
    foreignKey({
      columns: [t.ownerUserId, t.realmId],
      foreignColumns: [users.id, users.realmId],
      name: 'agents_owner_realm_fk',
    }).onDelete('restrict'),
    // An owner's agents, newest first; the delete of a user looks here too.
    index('idx_agents_owner').on(t.ownerUserId, t.createdAt),
    check(
      'agents_handle_format',
      sql`${t.handle} ~ ${sql.raw(`'${AGENT_HANDLE_PATTERN.source}'`)}`
    ),
    check(
      'agents_handle_not_uuid',
      sql`${t.handle} !~ ${sql.raw(`'${AGENT_HANDLE_UUID_PATTERN.source}'`)}`
    ),
    check('agents_display_name_not_empty', sql`${t.displayName} <> ''`),
    // The outline alone: `agentRootCeilingSchema` holds the sets in it. A
    // member that is missing has no type, and a CHECK takes NULL for a yes.
    check(
      'agents_root_ceiling_shape',
      sql`jsonb_typeof(${t.rootCeiling}) = 'object' AND jsonb_typeof(${t.rootCeiling} -> 'scopes') IS NOT DISTINCT FROM 'array' AND jsonb_typeof(${t.rootCeiling} -> 'rights') IS NOT DISTINCT FROM 'object'`
    ),
    check('agents_version_positive', sql`${t.version} > 0`),
  ]
);

/**
 * THE AVATARS OF A REALM'S AGENTS (ADR-014 §13, issue #1654): at most one per
 * agent, in the shape of `oauth_client_logos`. `image` is a re-encoded PNG,
 * never the bytes that were uploaded, `width` and `height` its pixels, and
 * `sha256` the lower-case hex SHA-256 of it. Deleting the agent deletes it.
 */
export const agentAvatars = pgTable(
  'agent_avatars',
  {
    /** The agent the avatar is of: at most one row each. */
    agentId: uuid('agent_id').primaryKey(),
    realmId: uuid('realm_id').notNull(),
    width: integer('width').notNull(),
    height: integer('height').notNull(),
    /** The re-encoded PNG. */
    image: bytea('image').notNull(),
    sha256: varchar('sha256', { length: 64 }).notNull(),
    updatedAt: bigint('updated_at', { mode: 'number' })
      .notNull()
      .default(EPOCH_MS_NOW),
  },
  (t) => [
    foreignKey({
      columns: [t.agentId, t.realmId],
      foreignColumns: [agents.id, agents.realmId],
      name: 'agent_avatars_agent_realm_fk',
    }).onDelete('cascade'),
    check(
      'agent_avatars_dimensions',
      sql`${t.width} between 1 and ${sql.raw(String(AGENT_AVATAR_MAX_DIMENSION))} and ${t.height} between 1 and ${sql.raw(String(AGENT_AVATAR_MAX_DIMENSION))}`
    ),
    check(
      'agent_avatars_image_size',
      sql`octet_length(${t.image}) between 1 and ${sql.raw(String(AGENT_AVATAR_MAX_STORED_BYTES))}`
    ),
    check('agent_avatars_sha256_hex', sql`${t.sha256} ~ '^[0-9a-f]{64}$'`),
  ]
);

/**
 * THE PLATFORM IDENTITIES OF A REALM'S AGENTS (ADR-014 §13, ADR-016 §1, issue
 * #1654): one row says that an agent acts on a platform as one identity there.
 * The credential adapter of the platform says what each column holds; one it
 * has no use for stays NULL. A binding is made and removed, never changed.
 *
 * One upstream identity serves one agent. `adapter_ref` names an entry of one
 * realm's configuration, so it is unique in the realm; `external_id` is the
 * platform's own, so it is unique in the deployment.
 */
export const agentBindings = pgTable(
  'agent_bindings',
  {
    id: uuid('id')
      .primaryKey()
      .default(sql`uuidv7()`),
    agentId: uuid('agent_id').notNull(),
    realmId: uuid('realm_id').notNull(),
    /** The name of the credential adapter. */
    platform: varchar('platform', { length: 32 }).notNull(),
    /** The platform's id of the identity that acts, as text: some exceed a safe integer. */
    externalId: varchar('external_id', { length: 255 }).notNull(),
    /** The platform's id of the application the identity belongs to. */
    upstreamId: varchar('upstream_id', { length: 255 }),
    /** What the platform calls the identity: the agent's public name there. */
    externalLogin: varchar('external_login', { length: 255 }),
    /** The address the platform attributes the agent's work to. */
    externalEmail: varchar('external_email', { length: 320 }),
    /** Which upstream identity and key the adapter mints from. Never the key. */
    adapterRef: varchar('adapter_ref', { length: 255 }).notNull(),
    /** What the platform answered when the binding was made, without a secret. */
    proof: jsonb('proof').$type<Record<string, unknown>>().notNull(),
    boundAt: bigint('bound_at', { mode: 'number' })
      .notNull()
      .default(EPOCH_MS_NOW),
  },
  (t) => [
    foreignKey({
      columns: [t.agentId, t.realmId],
      foreignColumns: [agents.id, agents.realmId],
      name: 'agent_bindings_agent_realm_fk',
    }).onDelete('cascade'),
    unique('agent_bindings_agent_platform_unique').on(t.agentId, t.platform),
    unique('agent_bindings_realm_adapter_ref_unique').on(
      t.realmId,
      t.platform,
      t.adapterRef
    ),
    unique('agent_bindings_external_id_unique').on(t.platform, t.externalId),
    // `externalId` is unique per platform, so a platform has one spelling.
    check(
      'agent_bindings_platform_format',
      sql`${t.platform} ~ ${sql.raw(`'${CREDENTIAL_ADAPTER_NAME_PATTERN.source}'`)}`
    ),
    check(
      'agent_bindings_ids_not_empty',
      sql`${t.externalId} <> '' AND ${t.adapterRef} <> ''`
    ),
    check(
      'agent_bindings_proof_object',
      sql`jsonb_typeof(${t.proof}) = 'object'`
    ),
  ]
);

/**
 * THE HANDLES NO AGENT OF A REALM GETS AGAIN (ADR-014 §13, issue #1654): those
 * of the agents that went with their owner's account (#1715). Old commits and
 * links still name them. The function that deletes the agents writes them
 * (`agents_delete_of_owner`, migration 0163), and nothing else does. A row names no
 * person and no agent, so it can stay when both are gone; only the realm takes it
 * along.
 */
export const agentHandlesRetired = pgTable(
  'agent_handles_retired',
  {
    realmId: uuid('realm_id')
      .notNull()
      .references(() => realms.id, { onDelete: 'cascade' }),
    handle: varchar('handle', { length: 63 }).notNull(),
    retiredAt: bigint('retired_at', { mode: 'number' })
      .notNull()
      .default(EPOCH_MS_NOW),
  },
  (t) => [
    primaryKey({
      name: 'agent_handles_retired_pk',
      columns: [t.realmId, t.handle],
    }),
  ]
);

export const agentsRelations = relations(agents, ({ one, many }) => ({
  realm: one(realms, { fields: [agents.realmId], references: [realms.id] }),
  owner: one(users, { fields: [agents.ownerUserId], references: [users.id] }),
  avatar: one(agentAvatars),
  bindings: many(agentBindings),
}));

export const agentAvatarsRelations = relations(agentAvatars, ({ one }) => ({
  agent: one(agents, {
    fields: [agentAvatars.agentId],
    references: [agents.id],
  }),
}));

export const agentBindingsRelations = relations(agentBindings, ({ one }) => ({
  agent: one(agents, {
    fields: [agentBindings.agentId],
    references: [agents.id],
  }),
}));
