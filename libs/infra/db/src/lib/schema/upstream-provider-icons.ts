import { sql } from 'drizzle-orm';
import {
  bigint,
  check,
  foreignKey,
  integer,
  pgTable,
  text,
  uniqueIndex,
  uuid,
  varchar,
} from 'drizzle-orm/pg-core';

import { realmAuthMethodPlugins } from './auth-method-plugins';
import { realms } from './core';
import { bytea, EPOCH_MS_NOW } from './sql-helpers';
import { realmUpstreamProviders } from './upstream-providers';

/** The largest width or height of a stored provider icon, in pixels. */
export const UPSTREAM_PROVIDER_ICON_MAX_DIMENSION = 512;

/** The most bytes a stored provider icon holds: the re-encoded PNG, at most 256 KiB. */
export const UPSTREAM_PROVIDER_ICON_MAX_STORED_BYTES = 256 * 1024;

/**
 * THE UPLOADED ICONS OF THE UPSTREAM IDENTITY PROVIDERS (ADR-020 §3, issue
 * #714): at most one per provider. The admin API checks an uploaded PNG,
 * re-encodes it with no ancillary chunk and stores only the re-encoded bytes;
 * the realm's origin serves them to the sign-in page by their SHA-256.
 *
 * - `provider_type` or `plugin_id` names the provider, as a mapper's row does
 *   (`upstream_provider_mappers`): a generic OpenID Connect provider by its
 *   type, or an AuthMethod plugin by its id. Exactly one of the two.
 * - `image` is the stored PNG, `width` and `height` its pixels, and `sha256`
 *   the lower-case hex SHA-256 of it: what the provider's `icon_sha256` and
 *   the icon's URL name it by.
 *
 * Deleting the provider or the realm deletes its icon. A realm file holds no
 * uploaded icon.
 */
export const upstreamProviderIcons = pgTable(
  'upstream_provider_icons',
  {
    id: uuid('id')
      .primaryKey()
      .default(sql`uuidv7()`),
    realmId: uuid('realm_id')
      .notNull()
      .references(() => realms.id, { onDelete: 'cascade' }),
    /** The type of the generic provider it belongs to; NULL for a plugin's icon. */
    providerType: text('provider_type'),
    /** The id of the plugin it belongs to; NULL for a generic provider's icon. */
    pluginId: varchar('plugin_id', { length: 63 }),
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
    check(
      'upstream_provider_icons_one_provider',
      sql`num_nonnulls(${t.providerType}, ${t.pluginId}) = 1`
    ),
    foreignKey({
      columns: [t.realmId, t.providerType],
      foreignColumns: [
        realmUpstreamProviders.realmId,
        realmUpstreamProviders.type,
      ],
      name: 'upstream_provider_icons_provider_fk',
    }).onDelete('cascade'),
    foreignKey({
      columns: [t.realmId, t.pluginId],
      foreignColumns: [
        realmAuthMethodPlugins.realmId,
        realmAuthMethodPlugins.pluginId,
      ],
      name: 'upstream_provider_icons_plugin_fk',
    }).onDelete('cascade'),
    // One icon per provider. A NULL is distinct in a unique index, so each of
    // the two holds the rows of its own kind alone; they serve the cascades
    // of the providers, and the first the realm's.
    uniqueIndex('idx_upstream_provider_icons_provider_unique').on(
      t.realmId,
      t.providerType
    ),
    uniqueIndex('idx_upstream_provider_icons_plugin_unique').on(
      t.realmId,
      t.pluginId
    ),
    check(
      'upstream_provider_icons_dimensions',
      sql`${t.width} between 1 and ${sql.raw(String(UPSTREAM_PROVIDER_ICON_MAX_DIMENSION))} and ${t.height} between 1 and ${sql.raw(String(UPSTREAM_PROVIDER_ICON_MAX_DIMENSION))}`
    ),
    check(
      'upstream_provider_icons_image_size',
      sql`octet_length(${t.image}) between 1 and ${sql.raw(String(UPSTREAM_PROVIDER_ICON_MAX_STORED_BYTES))}`
    ),
    check(
      'upstream_provider_icons_sha256_hex',
      sql`${t.sha256} ~ '^[0-9a-f]{64}$'`
    ),
  ]
);
