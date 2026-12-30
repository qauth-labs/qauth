import { sql } from 'drizzle-orm';
import {
  bigint,
  check,
  foreignKey,
  index,
  integer,
  jsonb,
  pgTable,
  text,
  uniqueIndex,
  uuid,
  varchar,
} from 'drizzle-orm/pg-core';

import { realmAuthMethodPlugins } from './auth-method-plugins';
import { realms } from './core';
import { EPOCH_MS_NOW } from './sql-helpers';
import { realmUpstreamProviders } from './upstream-providers';

/**
 * THE MAPPERS OF EACH UPSTREAM IDENTITY PROVIDER (ADR-020 fork E, issue
 * #713): what copies a claim the provider sends into an attribute of the
 * account, at each sign-in through it. Each row is one mapper of the mapper
 * language (`UpstreamClaimMapper` of `@qauth-labs/shared-claim-mappers`),
 * stored with the one provider it is attached to:
 *
 * - `provider_type`: a generic OpenID Connect provider of the realm, by its
 *   type (`oidc_corp`), the name the realm knows it by
 *   (`upstream_provider_mappers_provider_fk`).
 * - `plugin_id`: an AuthMethod plugin the realm has a state of, by the
 *   plugin's id (`upstream_provider_mappers_plugin_fk`). A state written
 *   again for another package or type drops the mappers of the one before
 *   (`realm-auth-method-plugins.repository.ts`), as it drops its secrets.
 *
 * Exactly one of the two. Deleting the provider or the realm deletes them.
 *
 * - `definition`: the mapper, in the canonical form
 *   `checkUpstreamClaimMapper` gives. The repository writes only a mapper
 *   that passed that check, its attribute a field of the realm's user profile
 *   schema; the sign-in checks both again before it applies one.
 * - `name`: what an admin calls it, unique among the provider's mappers.
 * - `version` rises by one with every write: the admin API's entity tag.
 *
 * No row says anything of an account, and what a mapper writes never finds
 * one: the account is found by the provider's type and the upstream subject.
 */
export const upstreamProviderMappers = pgTable(
  'upstream_provider_mappers',
  {
    id: uuid('id')
      .primaryKey()
      .default(sql`uuidv7()`),
    realmId: uuid('realm_id')
      .notNull()
      .references(() => realms.id, { onDelete: 'cascade' }),
    /** The type of the generic provider it is attached to; NULL for a plugin's mapper. */
    providerType: text('provider_type'),
    /** The id of the plugin it is attached to; NULL for a generic provider's mapper. */
    pluginId: varchar('plugin_id', { length: 63 }),
    /** What an admin calls it, unique among the provider's mappers. */
    name: varchar('name', { length: 100 }).notNull(),
    /** The mapper, in the canonical form of the mapper language. */
    definition: jsonb('definition').$type<Record<string, unknown>>().notNull(),
    /** Raised by one with every write. */
    version: integer('version').notNull().default(1),
    createdAt: bigint('created_at', { mode: 'number' })
      .notNull()
      .default(EPOCH_MS_NOW),
    updatedAt: bigint('updated_at', { mode: 'number' })
      .notNull()
      .default(EPOCH_MS_NOW),
  },
  (t) => [
    // Attached to a generic provider or to a plugin, never both, never neither.
    check(
      'upstream_provider_mappers_one_provider',
      sql`num_nonnulls(${t.providerType}, ${t.pluginId}) = 1`
    ),
    // The key of a provider is its realm and its type, which
    // `idx_realm_upstream_providers_realm_type_unique` holds.
    foreignKey({
      columns: [t.realmId, t.providerType],
      foreignColumns: [
        realmUpstreamProviders.realmId,
        realmUpstreamProviders.type,
      ],
      name: 'upstream_provider_mappers_provider_fk',
    }).onDelete('cascade'),
    foreignKey({
      columns: [t.realmId, t.pluginId],
      foreignColumns: [
        realmAuthMethodPlugins.realmId,
        realmAuthMethodPlugins.pluginId,
      ],
      name: 'upstream_provider_mappers_plugin_fk',
    }).onDelete('cascade'),
    // A name is unique among the mappers of its provider: two partial
    // indexes, since a NULL is distinct in one. They are also the indexes of
    // a provider's list and of the cascades.
    uniqueIndex('idx_upstream_provider_mappers_provider_name_unique')
      .on(t.realmId, t.providerType, t.name)
      .where(sql`${t.providerType} IS NOT NULL`),
    uniqueIndex('idx_upstream_provider_mappers_plugin_name_unique')
      .on(t.realmId, t.pluginId, t.name)
      .where(sql`${t.pluginId} IS NOT NULL`),
    index('idx_upstream_provider_mappers_realm_id').on(t.realmId),
    check('upstream_provider_mappers_name_not_empty', sql`${t.name} <> ''`),
    check(
      'upstream_provider_mappers_definition_object',
      sql`jsonb_typeof(${t.definition}) = 'object'`
    ),
    check('upstream_provider_mappers_version_positive', sql`${t.version} > 0`),
  ]
);
