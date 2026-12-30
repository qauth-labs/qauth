import { sql } from 'drizzle-orm';
import {
  bigint,
  boolean,
  check,
  integer,
  jsonb,
  pgTable,
  primaryKey,
  text,
  uuid,
  varchar,
} from 'drizzle-orm/pg-core';

import { realms } from './core';
import { EPOCH_MS_NOW, JSONB_EMPTY_OBJECT } from './sql-helpers';

/**
 * Each realm's state of each installed AuthMethod plugin (ADR-019 Decisions
 * 10 and 12, issue #600): whether the realm has it on, and its config. One
 * row per realm and plugin, written by the admin API; a plugin a realm never
 * configured has no row, and is off there.
 *
 * - `plugin_id` is the plugin's AuthMethod `id`, the stable name of its
 *   implementation, not the package it came from: a new version of the
 *   package keeps the row.
 * - `plugin_package` and `plugin_type` are the npm package and the
 *   AuthMethod `type` of the plugin that wrote the state (#949). A state
 *   whose package or type is not the installed plugin's is off, and its
 *   secrets do not open, until a configure under the installed plugin
 *   writes it again: a deployment that puts another package behind the same
 *   id inherits neither the realm's switch, its config nor its secrets. Both
 *   are `NULL` on a row written before they were recorded (by 0.2, or by a
 *   node of it during a rolling upgrade), which counts as another package's.
 * - `config` holds the config's plain members, never a secret one.
 * - `secrets` maps the path of each secret member that holds a value
 *   (`clientSecret`, `mtls.keyPassword`) to its ciphertext, encrypted with
 *   the realm's `data_at_rest` key (`v1.<kid>.<iv>.<ciphertext>`), never in
 *   the clear. A cleared secret has no entry.
 * - `version` rises by one with every write: the admin API's entity tag, so
 *   two admins cannot overwrite each other's change unseen.
 * - `assertion_client_id`, `assertion_issuer` and `assertion_algorithm` are
 *   whose client the signer role signs the plugin's client assertions for
 *   (#1073): the client id QAuth is registered under at the provider, the
 *   `iss` of a signed client secret when that is not the client id (Sign in
 *   with Apple's Team ID), and the algorithm of the key registered there. A
 *   preset makes them from its config with its own code, which the signer's
 *   process never loads, so the admin API derives them at each configure and
 *   enable and stores them here, where the signer reads them (with the
 *   switch and the type, the only columns it may read). All `NULL` for a
 *   plugin that signs no client assertion, and on a row no configure or
 *   enable wrote since they were added.
 * - `display_name`, `display_order`, `hidden`, `marks_verified`, `icon_name`
 *   and `icon_sha256` are what the realm's admin sets of the plugin as an
 *   identity provider of the sign-in page (#714), as the columns of the same
 *   names of `realm_upstream_providers` are for a generic one. A `NULL`
 *   name shows the one the plugin declares. A configure keeps them.
 *
 * Deleting the realm deletes its rows. A plugin removed from the deployment
 * keeps its rows. Its config and its secrets are not read until it is
 * installed again. Its switches still are, by its type: whether an account it
 * created counts as verified (`enabled` and `marks_verified`), and an address
 * it verified (`marks_verified`). So are those of a state that is off for the
 * installed plugin because another package or type wrote it.
 */
export const realmAuthMethodPlugins = pgTable(
  'realm_auth_method_plugins',
  {
    realmId: uuid('realm_id')
      .notNull()
      .references(() => realms.id, { onDelete: 'cascade' }),
    /** The plugin's AuthMethod `id`. */
    pluginId: varchar('plugin_id', { length: 63 }).notNull(),
    /**
     * The npm package of the plugin that wrote the state (#949), or `NULL`
     * on a row written before it was recorded.
     */
    pluginPackage: varchar('plugin_package', { length: 214 }),
    /**
     * The AuthMethod `type` of the plugin that wrote the state (#949), or
     * `NULL` on a row written before it was recorded.
     */
    pluginType: varchar('plugin_type', { length: 63 }),
    /** Whether the realm offers the plugin. */
    enabled: boolean('enabled').notNull().default(false),
    /** The config's plain members, as the plugin's schema takes them. */
    config: jsonb('config')
      .$type<Record<string, unknown>>()
      .notNull()
      .default(JSONB_EMPTY_OBJECT),
    /** The ciphertext of each secret member that holds a value, by its path. */
    secrets: jsonb('secrets')
      .$type<Record<string, string>>()
      .notNull()
      .default(JSONB_EMPTY_OBJECT),
    /**
     * The client id the signer signs the plugin's client assertions for, or
     * `NULL` when it signs none (#1073).
     */
    assertionClientId: varchar('assertion_client_id', { length: 255 }),
    /** The `iss` of its signed client secret when that is not the client id, or `NULL`. */
    assertionIssuer: varchar('assertion_issuer', { length: 255 }),
    /** The algorithm of the key registered with the provider, set with the client id. */
    assertionAlgorithm: varchar('assertion_algorithm', { length: 16 }),
    /** What its button shows (#714); NULL for the name the plugin declares. */
    displayName: text('display_name'),
    /** Its place in the sign-in page's list, lowest first (#714). */
    displayOrder: integer('display_order').notNull().default(0),
    /** Left off the sign-in page's list; still reachable by direct routing (#714). */
    hidden: boolean('hidden').notNull().default(false),
    /** Whether an account created through it counts as verified (#714). */
    marksVerified: boolean('marks_verified').notNull().default(true),
    /** The built-in icon of its button, by name (#714); NULL for none or an uploaded one. */
    iconName: varchar('icon_name', { length: 32 }),
    /** The SHA-256 of its uploaded icon (#714); NULL for none or a built-in one. */
    iconSha256: varchar('icon_sha256', { length: 64 }),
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
    primaryKey({
      columns: [t.realmId, t.pluginId],
      name: 'realm_auth_method_plugins_pkey',
    }),
    // The AuthMethod id rule of the contract (`AUTH_METHOD_ID_PATTERN`).
    check(
      'realm_auth_method_plugins_plugin_id_form',
      sql`${t.pluginId} ~ '^[a-z][a-z0-9_-]{0,62}$'`
    ),
    // The package and the type are recorded together, or neither is (#949).
    check(
      'realm_auth_method_plugins_binding_pair',
      sql`(${t.pluginPackage} IS NULL) = (${t.pluginType} IS NULL)`
    ),
    check(
      'realm_auth_method_plugins_plugin_package_form',
      sql`${t.pluginPackage} <> ''`
    ),
    // The AuthMethod type rule of the contract (`AUTH_METHOD_TYPE_PATTERN`).
    check(
      'realm_auth_method_plugins_plugin_type_form',
      sql`${t.pluginType} ~ '^[a-z][a-z0-9_]{0,62}$'`
    ),
    check(
      'realm_auth_method_plugins_config_object',
      sql`jsonb_typeof(${t.config}) = 'object'`
    ),
    check(
      'realm_auth_method_plugins_secrets_object',
      sql`jsonb_typeof(${t.secrets}) = 'object'`
    ),
    // Every secret is a data-at-rest ciphertext, `v1.<kid>.<iv>.<ciphertext>`:
    // a value of any other form would be one stored in the clear. A `secrets`
    // that is no object passes here and fails `secrets_object`: the strict
    // `$.*` would raise a jsonpath error on an array or a scalar, and
    // Postgres runs the CHECKs in name order, this one first.
    check(
      'realm_auth_method_plugins_secrets_ciphertext',
      sql`jsonb_typeof(${t.secrets}) <> 'object' OR NOT jsonb_path_exists(${t.secrets}, 'strict $.* ? (@.type() != "string" || !(@ like_regex "^v1[.][^.]+[.][^.]+[.][^.]+$"))')`
    ),
    check('realm_auth_method_plugins_version_positive', sql`${t.version} > 0`),
    // The assertion client (#1073): a client id and its algorithm together,
    // an assertion issuer only beside them, no empty value, and an algorithm
    // the signer signs client assertions with.
    check(
      'realm_auth_method_plugins_assertion_client_pair',
      sql`(${t.assertionClientId} IS NULL) = (${t.assertionAlgorithm} IS NULL)`
    ),
    check(
      'realm_auth_method_plugins_assertion_issuer_client',
      sql`${t.assertionIssuer} IS NULL OR ${t.assertionClientId} IS NOT NULL`
    ),
    check(
      'realm_auth_method_plugins_assertion_client_id_form',
      sql`${t.assertionClientId} <> ''`
    ),
    check(
      'realm_auth_method_plugins_assertion_issuer_form',
      sql`${t.assertionIssuer} <> ''`
    ),
    check(
      'realm_auth_method_plugins_assertion_algorithm_form',
      sql`${t.assertionAlgorithm} IN ('RS256', 'ES256', 'EdDSA')`
    ),
    check(
      'realm_auth_method_plugins_display_name_length',
      sql`char_length(${t.displayName}) BETWEEN 1 AND 64`
    ),
    check(
      'realm_auth_method_plugins_icon_form',
      sql`num_nonnulls(${t.iconName}, ${t.iconSha256}) <= 1 AND (${t.iconName} IS NULL OR ${t.iconName} ~ '^[a-z][a-z0-9-]{0,31}$') AND (${t.iconSha256} IS NULL OR ${t.iconSha256} ~ '^[0-9a-f]{64}$')`
    ),
  ]
);
