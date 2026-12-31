import { and, asc, eq, exists, isNotNull, or, sql } from 'drizzle-orm';

import type { DbClient } from '../../types';
import { realmAuthMethodPlugins } from '../schema/auth-method-plugins';
import { EPOCH_MS_NOW } from '../schema/sql-helpers';
import { upstreamProviderMappers } from '../schema/upstream-provider-mappers';

/**
 * Each realm's state of each installed AuthMethod plugin (ADR-019 Decisions
 * 10 and 12, issue #600): `realm_auth_method_plugins`. The admin API writes
 * it; the plugin runtime reads it to tell whether a realm has a plugin on and
 * to build the plugin's context from its config.
 *
 * Secrets are stored as the caller hands them: ciphertexts the signer made
 * with the realm's `data_at_rest` key. The table refuses any other form, so
 * a plaintext value fails the write.
 *
 * Every write names the package and the type of the plugin it writes the
 * state for (#949), and the row records them: the plugin runtime treats a
 * state whose package or type is not the installed plugin's as off. A write
 * that changes either also removes the plugin's claim mappers (#713): they
 * were approved for the provider the earlier package spoke to, and another
 * package behind the same id inherits none of them.
 */

/**
 * The plugin a realm's state was written for (#949): its npm package and its
 * AuthMethod `type`.
 */
export interface RealmAuthMethodPluginBinding {
  readonly package: string;
  readonly type: string;
}

/** One realm's state of one plugin. */
export interface RealmAuthMethodPlugin {
  readonly realmId: string;
  readonly pluginId: string;
  /**
   * The npm package of the plugin that wrote the state, or `null` for a
   * state written before it was recorded (#949). Set together with
   * {@link pluginType}.
   */
  readonly pluginPackage: string | null;
  /** The AuthMethod `type` of the plugin that wrote the state, or `null` (#949). */
  readonly pluginType: string | null;
  readonly enabled: boolean;
  /** The config's plain members. */
  readonly config: Record<string, unknown>;
  /** The ciphertext of each secret member that holds a value, by path. */
  readonly secrets: Record<string, string>;
  /**
   * The client id the signer signs the plugin's client assertions for, or
   * `null` when it signs none (#1073). Set with {@link assertionAlgorithm}.
   */
  readonly assertionClientId: string | null;
  /** The `iss` of its signed client secret when that is not the client id, or `null`. */
  readonly assertionIssuer: string | null;
  /** The algorithm of the key registered with the provider, or `null`. */
  readonly assertionAlgorithm: string | null;
  /** The name of its button the realm set; `null` for the plugin's own (#714). */
  readonly displayName: string | null;
  /** Its place in the sign-in page's list, lowest first (#714). */
  readonly displayOrder: number;
  /** Whether the sign-in page leaves it out (#714). */
  readonly hidden: boolean;
  /** Whether an account created through it counts as verified (#714). */
  readonly marksVerified: boolean;
  /** Its built-in icon, by name (#714); `null` for none or an uploaded one. */
  readonly iconName: string | null;
  /** The SHA-256 of its uploaded icon (#714); `null` for none or a built-in one. */
  readonly iconSha256: string | null;
  /** Raised by one with every write. */
  readonly version: number;
  readonly createdAt: number;
  readonly updatedAt: number;
}

/**
 * What the realm sets of a plugin as a provider of its sign-in page (#714):
 * a write of the plugin's state keeps them, and a write of them keeps the
 * state.
 */
export type RealmAuthMethodPluginDisplayChanges = Partial<
  Pick<
    RealmAuthMethodPlugin,
    | 'displayName'
    | 'displayOrder'
    | 'hidden'
    | 'marksVerified'
    | 'iconName'
    | 'iconSha256'
  >
>;

/**
 * Whose client the signer signs a plugin's client assertions for (#1073):
 * what the admin API derives from the plugin's config at a configure or an
 * enable, and the signer reads.
 */
export interface RealmAuthMethodPluginAssertionClient {
  /** The client id at the provider: the assertion's `sub`, and its `iss` unless {@link assertionIssuer} is set. */
  readonly clientId: string;
  /** The `iss` of a signed client secret that is not the client id, such as a Team ID. */
  readonly assertionIssuer?: string | undefined;
  /** The algorithm of the key registered with the provider: `RS256`, `ES256` or `EdDSA`. */
  readonly algorithm: string;
}

/** What a write sets: the whole state. */
export interface RealmAuthMethodPluginState {
  readonly enabled: boolean;
  readonly config: Readonly<Record<string, unknown>>;
  readonly secrets: Readonly<Record<string, string>>;
  /**
   * The plugin the state is written for (#949): the installed plugin's
   * package and type, or, for a write that keeps the row's own, the row's
   * (`null` for a row written before they were recorded).
   */
  readonly binding: RealmAuthMethodPluginBinding | null;
  /**
   * Whose client the signer signs the plugin's client assertions for, or
   * `null` when it signs none (#1073). Left out, a new row has none and an
   * update keeps the row's: the admin API names it at every configure and
   * enable.
   */
  readonly assertionClient?: RealmAuthMethodPluginAssertionClient | null;
}

/**
 * The version a write expects to replace: the row's `version`, or `null` for
 * a plugin the realm has no row for yet.
 */
export type RealmAuthMethodPluginExpectedVersion = number | null;

/** The realm plugin repository (#600). */
export interface RealmAuthMethodPluginsRepository {
  /** Every row of the realm, by plugin id. `[]` for an id that is not a UUID. */
  listByRealm(realmId: string, tx?: DbClient): Promise<RealmAuthMethodPlugin[]>;
  /** The realm's row for the plugin, or `undefined`. */
  find(
    realmId: string,
    pluginId: string,
    tx?: DbClient
  ): Promise<RealmAuthMethodPlugin | undefined>;
  /**
   * Write the realm's state of the plugin, when its row is still at
   * `expectedVersion`: a new row at version 1 for `null` (when none exists
   * yet), otherwise the row at that version, raised by one. Answers the
   * written row, or `undefined` when the row is at another version or (for
   * `null`) already exists: the caller answers 412.
   *
   * A write under another package or type than the row's removes the
   * plugin's claim mappers (`upstream_provider_mappers`, #713) first: call it
   * in a transaction, as the admin API does.
   */
  save(
    realmId: string,
    pluginId: string,
    state: RealmAuthMethodPluginState,
    expectedVersion: RealmAuthMethodPluginExpectedVersion,
    tx?: DbClient
  ): Promise<RealmAuthMethodPlugin | undefined>;
  /**
   * Change what the realm shows of the plugin and its verified switch (#714),
   * and raise the row's version by one, while the row is at
   * `expectedVersion`. Answers the written row, or `undefined` when the row
   * is at another version or does not exist.
   */
  updateDisplay(
    realmId: string,
    pluginId: string,
    changes: RealmAuthMethodPluginDisplayChanges,
    expectedVersion: number,
    tx?: DbClient
  ): Promise<RealmAuthMethodPlugin | undefined>;
  /**
   * Delete the realm's state of the plugin, its config and secrets, its claim
   * mappers and its icon (#714), while the row is at `expectedVersion`. The
   * plugin stays installed, off in the realm. Its links stay: end them first,
   * in the same transaction (`RealmUpstreamProvidersRepository.endLinks`).
   *
   * @returns whether a row was deleted
   */
  delete(
    realmId: string,
    pluginId: string,
    expectedVersion: number,
    tx?: DbClient
  ): Promise<boolean>;
  /**
   * The assertion clients of the realm's enabled plugin states of the
   * AuthMethod `type` (#1073): what the signer signs a plugin's client
   * assertions as. It reads the realm id, the type, the switch and the three
   * assertion columns alone, the only columns of the table the signer's
   * database user may read. `[]` when none is enabled or none signs; more
   * than one when states of two plugin ids name the type, which the caller
   * must refuse rather than pick from.
   */
  listAssertionClients(
    realmId: string,
    type: string,
    tx?: DbClient
  ): Promise<RealmAuthMethodPluginAssertionClient[]>;
  /**
   * The verified switch (#714) of the realm's plugin state of the AuthMethod
   * `type`, on or off in the realm, or `undefined` when the realm holds no
   * state of the type. When states of two plugin ids name the type, it is on
   * only while it is on in each. It reads the realm id, the type and the
   * switch alone, which the `api` role's database user may read.
   */
  findVerifiedSwitch(
    realmId: string,
    type: string,
    tx?: DbClient
  ): Promise<boolean | undefined>;
  /**
   * Whether the realm's plugin state of the AuthMethod `type` vouches for the
   * accounts the plugin created (#1656): the realm has the plugin on, and its
   * verified switch (#714) is on. `false` when the realm holds no state of the
   * type. When states of two plugin ids name the type, each must be on with
   * its switch on: an admin cannot turn off the state of a plugin that is no
   * longer installed, so turning off the one that is has to be enough. A state
   * left off by a removed plugin therefore holds back its successor's accounts
   * too. It reads the realm id, the type and the two switches alone, the only
   * columns of the table the `api` role's database user may read.
   */
  vouchesForAccounts(
    realmId: string,
    type: string,
    tx?: DbClient
  ): Promise<boolean>;
}

const UUID_PATTERN =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** The AuthMethod id rule (`AUTH_METHOD_ID_PATTERN`), which the table's CHECK holds too. */
const PLUGIN_ID_PATTERN = /^[a-z][a-z0-9_-]{0,62}$/;

/** The AuthMethod type rule (`AUTH_METHOD_TYPE_PATTERN`), which the table's CHECK holds too. */
const PLUGIN_TYPE_PATTERN = /^[a-z][a-z0-9_]{0,62}$/;

/** Refuse a key Postgres would refuse with an error (22P02) before it reaches it. */
const isKey = (realmId: string, pluginId: string) =>
  typeof realmId === 'string' &&
  UUID_PATTERN.test(realmId) &&
  typeof pluginId === 'string' &&
  PLUGIN_ID_PATTERN.test(pluginId);

/** The same for a read by AuthMethod type. */
const isTypeKey = (realmId: string, type: string) =>
  typeof realmId === 'string' &&
  UUID_PATTERN.test(realmId) &&
  typeof type === 'string' &&
  PLUGIN_TYPE_PATTERN.test(type);

/** A plain copy of a state's objects, so the caller's are never stored by reference. */
const plain = <T>(value: T): T => structuredClone(value);

/**
 * Factory for the realm plugin repository (#600).
 *
 * @param defaultDb - The database a call without a transaction runs on.
 */
export function createRealmAuthMethodPluginsRepository(
  defaultDb: DbClient
): RealmAuthMethodPluginsRepository {
  return {
    async listByRealm(realmId, tx) {
      if (typeof realmId !== 'string' || !UUID_PATTERN.test(realmId)) return [];
      return (tx ?? defaultDb)
        .select()
        .from(realmAuthMethodPlugins)
        .where(eq(realmAuthMethodPlugins.realmId, realmId))
        .orderBy(asc(realmAuthMethodPlugins.pluginId));
    },

    async find(realmId, pluginId, tx) {
      if (!isKey(realmId, pluginId)) return undefined;
      const [row] = await (tx ?? defaultDb)
        .select()
        .from(realmAuthMethodPlugins)
        .where(
          and(
            eq(realmAuthMethodPlugins.realmId, realmId),
            eq(realmAuthMethodPlugins.pluginId, pluginId)
          )
        )
        .limit(1);
      return row;
    },

    async save(realmId, pluginId, state, expectedVersion, tx) {
      if (!isKey(realmId, pluginId)) return undefined;
      const invoker = tx ?? defaultDb;
      const assertion =
        state.assertionClient === undefined
          ? {}
          : {
              assertionClientId: state.assertionClient?.clientId ?? null,
              assertionIssuer: state.assertionClient?.assertionIssuer ?? null,
              assertionAlgorithm: state.assertionClient?.algorithm ?? null,
            };
      const values = {
        enabled: state.enabled === true,
        config: plain({ ...state.config }),
        secrets: plain({ ...state.secrets }),
        pluginPackage: state.binding?.package ?? null,
        pluginType: state.binding?.type ?? null,
        ...assertion,
      };
      if (expectedVersion === null) {
        const [created] = await invoker
          .insert(realmAuthMethodPlugins)
          .values({ realmId, pluginId, ...values })
          .onConflictDoNothing()
          .returning();
        return created;
      }
      if (!Number.isSafeInteger(expectedVersion) || expectedVersion < 1)
        return undefined;
      await invoker.delete(upstreamProviderMappers).where(
        and(
          eq(upstreamProviderMappers.realmId, realmId),
          eq(upstreamProviderMappers.pluginId, pluginId),
          exists(
            invoker
              .select({ pluginId: realmAuthMethodPlugins.pluginId })
              .from(realmAuthMethodPlugins)
              .where(
                and(
                  eq(realmAuthMethodPlugins.realmId, realmId),
                  eq(realmAuthMethodPlugins.pluginId, pluginId),
                  eq(realmAuthMethodPlugins.version, expectedVersion),
                  or(
                    sql`${realmAuthMethodPlugins.pluginPackage} IS DISTINCT FROM ${values.pluginPackage}`,
                    sql`${realmAuthMethodPlugins.pluginType} IS DISTINCT FROM ${values.pluginType}`
                  )
                )
              )
          )
        )
      );
      const [updated] = await invoker
        .update(realmAuthMethodPlugins)
        .set({
          ...values,
          version: sql`${realmAuthMethodPlugins.version} + 1`,
          updatedAt: EPOCH_MS_NOW,
        })
        .where(
          and(
            eq(realmAuthMethodPlugins.realmId, realmId),
            eq(realmAuthMethodPlugins.pluginId, pluginId),
            eq(realmAuthMethodPlugins.version, expectedVersion)
          )
        )
        .returning();
      return updated;
    },

    async updateDisplay(realmId, pluginId, changes, expectedVersion, tx) {
      if (!isKey(realmId, pluginId)) return undefined;
      const [updated] = await (tx ?? defaultDb)
        .update(realmAuthMethodPlugins)
        .set({
          ...changes,
          version: sql`${realmAuthMethodPlugins.version} + 1`,
          updatedAt: EPOCH_MS_NOW,
        })
        .where(
          and(
            eq(realmAuthMethodPlugins.realmId, realmId),
            eq(realmAuthMethodPlugins.pluginId, pluginId),
            eq(realmAuthMethodPlugins.version, expectedVersion)
          )
        )
        .returning();
      return updated;
    },

    async delete(realmId, pluginId, expectedVersion, tx) {
      if (!isKey(realmId, pluginId)) return false;
      const deleted = await (tx ?? defaultDb)
        .delete(realmAuthMethodPlugins)
        .where(
          and(
            eq(realmAuthMethodPlugins.realmId, realmId),
            eq(realmAuthMethodPlugins.pluginId, pluginId),
            eq(realmAuthMethodPlugins.version, expectedVersion)
          )
        )
        .returning({ pluginId: realmAuthMethodPlugins.pluginId });
      return deleted.length > 0;
    },

    async listAssertionClients(realmId, type, tx) {
      if (!isTypeKey(realmId, type)) return [];
      const rows = await (tx ?? defaultDb)
        .select({
          clientId: realmAuthMethodPlugins.assertionClientId,
          assertionIssuer: realmAuthMethodPlugins.assertionIssuer,
          algorithm: realmAuthMethodPlugins.assertionAlgorithm,
        })
        .from(realmAuthMethodPlugins)
        .where(
          and(
            eq(realmAuthMethodPlugins.realmId, realmId),
            eq(realmAuthMethodPlugins.pluginType, type),
            eq(realmAuthMethodPlugins.enabled, true),
            isNotNull(realmAuthMethodPlugins.assertionClientId)
          )
        );
      return rows.flatMap((row) =>
        row.clientId === null || row.algorithm === null
          ? []
          : [
              {
                clientId: row.clientId,
                ...(row.assertionIssuer === null
                  ? {}
                  : { assertionIssuer: row.assertionIssuer }),
                algorithm: row.algorithm,
              },
            ]
      );
    },

    async findVerifiedSwitch(realmId, type, tx) {
      if (!isTypeKey(realmId, type)) return undefined;
      const rows = await (tx ?? defaultDb)
        .select({ marksVerified: realmAuthMethodPlugins.marksVerified })
        .from(realmAuthMethodPlugins)
        .where(
          and(
            eq(realmAuthMethodPlugins.realmId, realmId),
            eq(realmAuthMethodPlugins.pluginType, type)
          )
        );
      return rows.length === 0
        ? undefined
        : rows.every((row) => row.marksVerified);
    },

    async vouchesForAccounts(realmId, type, tx) {
      if (!isTypeKey(realmId, type)) return false;
      const rows = await (tx ?? defaultDb)
        .select({
          enabled: realmAuthMethodPlugins.enabled,
          marksVerified: realmAuthMethodPlugins.marksVerified,
        })
        .from(realmAuthMethodPlugins)
        .where(
          and(
            eq(realmAuthMethodPlugins.realmId, realmId),
            eq(realmAuthMethodPlugins.pluginType, type)
          )
        );
      return (
        rows.length > 0 && rows.every((row) => row.enabled && row.marksVerified)
      );
    },
  };
}
