import {
  extractConstraintName,
  isUniqueConstraintError,
  UniqueConstraintError,
} from '@qauth-labs/shared-errors';
import {
  and,
  asc,
  count,
  eq,
  type InferInsertModel,
  type InferSelectModel,
  sql,
} from 'drizzle-orm';

import type { DbClient } from '../../types';
import { userCredentials } from '../schema/identity';
import { EPOCH_MS_NOW } from '../schema/sql-helpers';
import { realmUpstreamProviders } from '../schema/upstream-providers';
import { allowLongStatement } from './long-statement';
import { returnedRow } from './returned-row';

/**
 * The generic upstream OpenID Connect providers of each realm
 * (`realm_upstream_providers`, ADR-020, issue #639). The admin API writes
 * them (#714); the sign-in pages and the upstream callback read them, and the
 * account API reads what names them (#1507).
 *
 * The repository stores what it is given: the config's client secret is
 * sealed by the caller with the realm's `data_at_rest` key, and its shape is
 * the upstream OIDC package's to check. The table's CHECKs refuse a type, a
 * display name or a config of the wrong form.
 *
 * A provider's links (the accounts whose `user_credentials` name its type)
 * stand on what it trusts: its issuer and, set by hand, its keys and token
 * endpoint. {@link RealmUpstreamProvidersRepository.lockTrust} keeps a link
 * written by a sign-in apart from a change of that trust, and
 * {@link RealmUpstreamProvidersRepository.endLinks} ends the links with it.
 */

/** One provider of a realm. */
export type RealmUpstreamProvider = InferSelectModel<
  typeof realmUpstreamProviders
>;

/**
 * What names one provider of a realm and says whether it is on (#1507): never
 * its config, which holds its client and that client's sealed secret.
 */
export type RealmUpstreamProviderSummary = Pick<
  RealmUpstreamProvider,
  | 'type'
  | 'displayName'
  | 'displayOrder'
  | 'hidden'
  | 'enabled'
  | 'marksVerified'
>;

/** What {@link RealmUpstreamProvidersRepository.create} writes. */
export type NewRealmUpstreamProvider = InferInsertModel<
  typeof realmUpstreamProviders
>;

/** What {@link RealmUpstreamProvidersRepository.update} may change: all but the key. */
export type RealmUpstreamProviderChanges = Partial<
  Pick<
    NewRealmUpstreamProvider,
    | 'displayName'
    | 'displayOrder'
    | 'hidden'
    | 'enabled'
    | 'marksVerified'
    | 'config'
    | 'iconName'
    | 'iconSha256'
  >
>;

/** The version a write replaces: left out, the row at any version. */
export interface RealmUpstreamProviderWriteOptions {
  readonly expectedVersion?: number;
}

/** One link {@link RealmUpstreamProvidersRepository.endLinks} ended. */
export interface EndedUpstreamLink {
  readonly credentialId: string;
  readonly userId: string;
}

/** The upstream provider repository (#639). */
export interface RealmUpstreamProvidersRepository {
  /** Every provider of the realm, by display order, then type. `[]` for an id that is not a UUID. */
  listByRealm(realmId: string, tx?: DbClient): Promise<RealmUpstreamProvider[]>;
  /** The realm's provider of the type, or `undefined`. */
  find(
    realmId: string,
    type: string,
    tx?: DbClient
  ): Promise<RealmUpstreamProvider | undefined>;
  /**
   * {@link listByRealm} without the configs (#1507), in the same order. It
   * and {@link findSummary} read only the columns the `api` role's database
   * user may read.
   */
  listSummaries(
    realmId: string,
    tx?: DbClient
  ): Promise<RealmUpstreamProviderSummary[]>;
  /** {@link find} without the config (#1507). */
  findSummary(
    realmId: string,
    type: string,
    tx?: DbClient
  ): Promise<RealmUpstreamProviderSummary | undefined>;
  /**
   * Add a provider to its realm.
   *
   * @throws UniqueConstraintError when the realm already has a provider of
   *   the type.
   */
  create(
    data: NewRealmUpstreamProvider,
    tx?: DbClient
  ): Promise<RealmUpstreamProvider>;
  /**
   * Change the realm's provider of the type, raise its version by one and
   * stamp `updated_at`.
   *
   * @returns the row as written, or `undefined` when the realm has none, or
   *   has it at another version than `expectedVersion`: the admin API answers
   *   412.
   */
  update(
    realmId: string,
    type: string,
    changes: RealmUpstreamProviderChanges,
    options?: RealmUpstreamProviderWriteOptions,
    tx?: DbClient
  ): Promise<RealmUpstreamProvider | undefined>;
  /**
   * Delete the realm's provider of the type, with its claim mappers and its
   * icon. Its links stay: call {@link endLinks} before it, in the same
   * transaction, or a later provider of the type signs their accounts in.
   *
   * @returns whether a row was deleted: `false` when the realm has none, or
   *   has it at another version than `expectedVersion`.
   */
  delete(
    realmId: string,
    type: string,
    options?: RealmUpstreamProviderWriteOptions,
    tx?: DbClient
  ): Promise<boolean>;
  /**
   * Hold the trust of the realm's provider of the type until the transaction
   * ends (#714): `use`, shared, for a sign-in that is about to write a link
   * on what the provider proved; `change`, alone, for a write that changes
   * what the provider trusts or deletes it. The sign-in reads the provider
   * again once it holds the lock, so it never writes a link under a trust
   * that ended, and a change ends every link a sign-in wrote before it.
   *
   * Take it before any row lock, so the two cannot deadlock. The type is an
   * AuthMethod plugin's as well as a generic provider's.
   */
  lockTrust(
    realmId: string,
    type: string,
    mode: 'use' | 'change',
    tx: DbClient
  ): Promise<void>;
  /** How many accounts of the realm are linked to its provider of the type (#714). */
  countLinks(realmId: string, type: string, tx?: DbClient): Promise<number>;
  /**
   * Delete every link to the realm's provider of the type (#714), through
   * `upstream_provider_end_links` (migration 0124): the admin role holds no
   * `DELETE` on `user_credentials`. Upstream identities alone, and only of a
   * provider, generic or a plugin, the realm still has.
   *
   * @returns the links it deleted
   */
  endLinks(
    realmId: string,
    type: string,
    tx: DbClient
  ): Promise<EndedUpstreamLink[]>;
  /**
   * Whose client the signer signs the realm's provider's client assertions
   * for (#1073): the client id and the algorithm its config names when it
   * authenticates with `private_key_jwt`, read from the realm id, the type,
   * the switch and the config alone, the only columns of the table the
   * signer's database user may read. `undefined` when the realm has no such
   * provider, it is off, or it authenticates with a client secret.
   */
  findAssertionClient(
    realmId: string,
    type: string,
    tx?: DbClient
  ): Promise<UpstreamProviderAssertionClient | undefined>;
}

/** The client a generic provider's client assertions are signed for (#1073). */
export interface UpstreamProviderAssertionClient {
  readonly clientId: string;
  /** The algorithm of the key registered with the provider. */
  readonly algorithm: string;
}

/** The columns of a {@link RealmUpstreamProviderSummary}. */
const SUMMARY_COLUMNS = {
  type: realmUpstreamProviders.type,
  displayName: realmUpstreamProviders.displayName,
  displayOrder: realmUpstreamProviders.displayOrder,
  hidden: realmUpstreamProviders.hidden,
  enabled: realmUpstreamProviders.enabled,
  marksVerified: realmUpstreamProviders.marksVerified,
};

const UUID_PATTERN =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** Refuse a realm id Postgres would refuse with an error (22P02) before it reaches it. */
const isRealmId = (realmId: string) =>
  typeof realmId === 'string' && UUID_PATTERN.test(realmId);

/**
 * Factory for the upstream provider repository (#639).
 *
 * @param defaultDb - The database a call without a transaction runs on.
 */
export function createRealmUpstreamProvidersRepository(
  defaultDb: DbClient
): RealmUpstreamProvidersRepository {
  const inRealm = (realmId: string, type: string) =>
    and(
      eq(realmUpstreamProviders.realmId, realmId),
      eq(realmUpstreamProviders.type, type)
    );
  const atVersion = (
    realmId: string,
    type: string,
    { expectedVersion }: RealmUpstreamProviderWriteOptions
  ) =>
    and(
      inRealm(realmId, type),
      expectedVersion === undefined
        ? undefined
        : eq(realmUpstreamProviders.version, expectedVersion)
    );

  return {
    async listByRealm(realmId, tx) {
      if (!isRealmId(realmId)) return [];
      return (tx ?? defaultDb)
        .select()
        .from(realmUpstreamProviders)
        .where(eq(realmUpstreamProviders.realmId, realmId))
        .orderBy(
          asc(realmUpstreamProviders.displayOrder),
          asc(realmUpstreamProviders.type)
        );
    },

    async findAssertionClient(realmId, type, tx) {
      if (!isRealmId(realmId) || typeof type !== 'string') return undefined;
      const [row] = await (tx ?? defaultDb)
        .select({ config: realmUpstreamProviders.config })
        .from(realmUpstreamProviders)
        .where(
          and(inRealm(realmId, type), eq(realmUpstreamProviders.enabled, true))
        )
        .limit(1);
      const config: unknown = row?.config;
      if (typeof config !== 'object' || config === null) return undefined;
      const { clientId, clientAuthentication } = config as Record<
        string,
        unknown
      >;
      if (
        typeof clientAuthentication !== 'object' ||
        clientAuthentication === null
      ) {
        return undefined;
      }
      const { method, signingAlgorithm } = clientAuthentication as Record<
        string,
        unknown
      >;
      if (
        method !== 'private_key_jwt' ||
        typeof clientId !== 'string' ||
        clientId === '' ||
        typeof signingAlgorithm !== 'string'
      ) {
        return undefined;
      }
      return { clientId, algorithm: signingAlgorithm };
    },

    async find(realmId, type, tx) {
      if (!isRealmId(realmId)) return undefined;
      const [row] = await (tx ?? defaultDb)
        .select()
        .from(realmUpstreamProviders)
        .where(inRealm(realmId, type))
        .limit(1);
      return row;
    },

    async listSummaries(realmId, tx) {
      if (!isRealmId(realmId)) return [];
      return (tx ?? defaultDb)
        .select(SUMMARY_COLUMNS)
        .from(realmUpstreamProviders)
        .where(eq(realmUpstreamProviders.realmId, realmId))
        .orderBy(
          asc(realmUpstreamProviders.displayOrder),
          asc(realmUpstreamProviders.type)
        );
    },

    async findSummary(realmId, type, tx) {
      if (!isRealmId(realmId)) return undefined;
      const [row] = await (tx ?? defaultDb)
        .select(SUMMARY_COLUMNS)
        .from(realmUpstreamProviders)
        .where(inRealm(realmId, type))
        .limit(1);
      return row;
    },

    async create(data, tx) {
      try {
        const rows = await (tx ?? defaultDb)
          .insert(realmUpstreamProviders)
          .values(data)
          .returning();
        return returnedRow(rows, 'realmUpstreamProviders.create');
      } catch (error) {
        if (isUniqueConstraintError(error)) {
          const constraint =
            extractConstraintName(error) ||
            'idx_realm_upstream_providers_realm_type_unique';
          throw new UniqueConstraintError(constraint, error);
        }
        throw error;
      }
    },

    async update(realmId, type, changes, options = {}, tx) {
      if (!isRealmId(realmId)) return undefined;
      const [row] = await (tx ?? defaultDb)
        .update(realmUpstreamProviders)
        .set({
          ...changes,
          version: sql`${realmUpstreamProviders.version} + 1`,
          updatedAt: EPOCH_MS_NOW,
        })
        .where(atVersion(realmId, type, options))
        .returning();
      return row;
    },

    async delete(realmId, type, options = {}, tx) {
      if (!isRealmId(realmId)) return false;
      const deleted = await (tx ?? defaultDb)
        .delete(realmUpstreamProviders)
        .where(atVersion(realmId, type, options))
        .returning({ id: realmUpstreamProviders.id });
      return deleted.length > 0;
    },

    async lockTrust(realmId, type, mode, tx) {
      const key = sql`hashtextextended(${`upstream-provider:${realmId.toLowerCase()}:${type}`}::text, 0)`;
      await tx.execute(
        mode === 'use'
          ? sql`select pg_advisory_xact_lock_shared(${key})`
          : sql`select pg_advisory_xact_lock(${key})`
      );
    },

    async countLinks(realmId, type, tx) {
      if (!isRealmId(realmId)) return 0;
      const [row] = await (tx ?? defaultDb)
        .select({ links: count() })
        .from(userCredentials)
        .where(
          and(
            eq(userCredentials.realmId, realmId),
            eq(userCredentials.providerType, type)
          )
        );
      return row?.links ?? 0;
    },

    async endLinks(realmId, type, tx) {
      if (!isRealmId(realmId)) return [];
      await allowLongStatement(tx);
      const { rows } = await tx.execute<{
        credential_id: string;
        user_id: string;
      }>(
        sql`select "credential_id", "user_id" from "upstream_provider_end_links"(${realmId}::uuid, ${type}::text)`
      );
      return rows.map((row) => ({
        credentialId: row.credential_id,
        userId: row.user_id,
      }));
    },
  };
}
