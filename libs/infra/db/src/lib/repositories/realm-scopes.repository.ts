import { and, asc, desc, eq, lt, or, sql } from 'drizzle-orm';

import type { DbClient } from '../../types';
import type { KeysetPage } from '../../types/repository';
import { realmScopes } from '../schema/realm-scopes';
import { EPOCH_MS_NOW } from '../schema/sql-helpers';

/**
 * The scope catalog of a realm (ADR-020 §3, #702): `realm_scopes`. The admin
 * API and the realm-file import write it; every path that grants scopes, the
 * discovery documents and the consent step read the realm's list.
 *
 * The repository stores what it is given: the writers check the scope's name,
 * its texts and the clients before they call it. The table's CHECKs hold the
 * shapes besides, and that a system scope keeps its meaning. No method
 * deletes a system scope, and none adds one: the realm has them from the
 * migration and its trigger.
 */

/** One scope of a realm's catalog. */
export interface RealmScope {
  readonly id: string;
  readonly realmId: string;
  /** The scope value, matched exactly. */
  readonly scope: string;
  /** The consent text by BCP 47 locale; `en` is always among them. */
  readonly text: Readonly<Record<string, string>>;
  readonly sensitive: boolean;
  /** Whether every client of the realm may get the scope (when its own list holds it). */
  readonly anyClient: boolean;
  /** The `client_id`s that may, when {@link anyClient} is false. */
  readonly clientIds: readonly string[];
  /** Whether it is one of QAuth's own scopes, which keep their meaning. */
  readonly system: boolean;
  /** Raised by one with every write. */
  readonly version: number;
  readonly createdAt: number;
  readonly updatedAt: number;
}

/** What a write sets: everything but the scope's name, which never changes. */
export interface RealmScopeSettings {
  readonly text: Readonly<Record<string, string>>;
  readonly sensitive: boolean;
  readonly anyClient: boolean;
  /** Empty when {@link anyClient} is true. */
  readonly clientIds: readonly string[];
}

/** The scope catalog repository (#702). Every method takes the realm first. */
export interface RealmScopesRepository {
  /** Every scope of the realm's catalog, by scope. `[]` for an id that is not a UUID. */
  listByRealm(realmId: string, tx?: DbClient): Promise<RealmScope[]>;
  /** One page of the realm's catalog, newest first by `created_at` and then `id`. */
  pageByRealm(
    realmId: string,
    page: KeysetPage,
    tx?: DbClient
  ): Promise<RealmScope[]>;
  /** The scope `id` of the realm's catalog, or `undefined`. */
  findById(
    realmId: string,
    id: string,
    tx?: DbClient
  ): Promise<RealmScope | undefined>;
  /**
   * The scope `id` of the realm's catalog, locked `FOR NO KEY UPDATE` in
   * `tx` until it ends: the admin handler that changes or removes it reads it
   * so, and writes it only at the version it read.
   */
  findByIdForUpdate(
    realmId: string,
    id: string,
    tx: DbClient
  ): Promise<RealmScope | undefined>;
  /** The realm's catalog entry for `scope`, or `undefined`. */
  findByScope(
    realmId: string,
    scope: string,
    tx?: DbClient
  ): Promise<RealmScope | undefined>;
  /**
   * Add `scope` to the realm's catalog at version 1, never as a system scope.
   * Answers the new row, or `undefined` when the catalog holds the scope.
   */
  create(
    realmId: string,
    scope: string,
    settings: RealmScopeSettings,
    tx?: DbClient
  ): Promise<RealmScope | undefined>;
  /**
   * Replace the settings of the scope `id` while it is at `expectedVersion`,
   * raising its version by one. Answers the written row, or `undefined` when
   * it is gone or at another version. A system scope's sensitivity and
   * clients are kept as they are: only its text is written.
   */
  update(
    realmId: string,
    id: string,
    settings: RealmScopeSettings,
    expectedVersion: number,
    tx?: DbClient
  ): Promise<RealmScope | undefined>;
  /**
   * Remove the scope `id` while it is at `expectedVersion`, unless it is a
   * system scope. Answers whether a row was removed.
   */
  delete(
    realmId: string,
    id: string,
    expectedVersion: number,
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

/** The stored columns of `settings`: plain copies, so the caller's objects are never stored by reference. */
function columnsOf(settings: RealmScopeSettings) {
  return {
    text: { ...settings.text },
    sensitive: settings.sensitive === true,
    anyClient: settings.anyClient === true,
    clientIds: settings.anyClient === true ? [] : [...settings.clientIds],
  };
}

/**
 * Factory for the scope catalog repository (#702).
 *
 * @param defaultDb - The database a call without a transaction runs on.
 */
export function createRealmScopesRepository(
  defaultDb: DbClient
): RealmScopesRepository {
  const ofRealm = (realmId: string, id: string) =>
    and(eq(realmScopes.realmId, realmId), eq(realmScopes.id, id));

  return {
    async listByRealm(realmId, tx) {
      if (!isUuid(realmId)) return [];
      return (tx ?? defaultDb)
        .select()
        .from(realmScopes)
        .where(eq(realmScopes.realmId, realmId))
        .orderBy(asc(realmScopes.scope));
    },

    async pageByRealm(realmId, page, tx) {
      if (!isUuid(realmId)) return [];
      const after = page.after;
      return (tx ?? defaultDb)
        .select()
        .from(realmScopes)
        .where(
          and(
            eq(realmScopes.realmId, realmId),
            after === undefined
              ? undefined
              : or(
                  lt(realmScopes.createdAt, after.at),
                  and(
                    eq(realmScopes.createdAt, after.at),
                    lt(realmScopes.id, after.id)
                  )
                )
          )
        )
        .orderBy(desc(realmScopes.createdAt), desc(realmScopes.id))
        .limit(page.limit);
    },

    async findById(realmId, id, tx) {
      if (!isUuid(realmId) || !isUuid(id)) return undefined;
      const [row] = await (tx ?? defaultDb)
        .select()
        .from(realmScopes)
        .where(ofRealm(realmId, id))
        .limit(1);
      return row;
    },

    async findByIdForUpdate(realmId, id, tx) {
      if (!isUuid(realmId) || !isUuid(id)) return undefined;
      const [row] = await tx
        .select()
        .from(realmScopes)
        .where(ofRealm(realmId, id))
        .limit(1)
        .for('no key update');
      return row;
    },

    async findByScope(realmId, scope, tx) {
      if (!isUuid(realmId) || typeof scope !== 'string') return undefined;
      const [row] = await (tx ?? defaultDb)
        .select()
        .from(realmScopes)
        .where(
          and(eq(realmScopes.realmId, realmId), eq(realmScopes.scope, scope))
        )
        .limit(1);
      return row;
    },

    async create(realmId, scope, settings, tx) {
      if (!isUuid(realmId)) return undefined;
      const [row] = await (tx ?? defaultDb)
        .insert(realmScopes)
        .values({ realmId, scope, ...columnsOf(settings), system: false })
        .onConflictDoNothing({
          target: [realmScopes.realmId, realmScopes.scope],
        })
        .returning();
      return row;
    },

    async update(realmId, id, settings, expectedVersion, tx) {
      if (!isUuid(realmId) || !isUuid(id) || !isVersion(expectedVersion))
        return undefined;
      const columns = columnsOf(settings);
      const [row] = await (tx ?? defaultDb)
        .update(realmScopes)
        .set({
          text: columns.text,
          // A system scope keeps its meaning: only its text is written.
          sensitive: sql`CASE WHEN ${realmScopes.system} THEN ${realmScopes.sensitive} ELSE ${columns.sensitive} END`,
          anyClient: sql`CASE WHEN ${realmScopes.system} THEN ${realmScopes.anyClient} ELSE ${columns.anyClient} END`,
          clientIds: sql`CASE WHEN ${realmScopes.system} THEN ${realmScopes.clientIds} ELSE ${JSON.stringify(columns.clientIds)}::jsonb END`,
          version: sql`${realmScopes.version} + 1`,
          updatedAt: EPOCH_MS_NOW,
        })
        .where(
          and(ofRealm(realmId, id), eq(realmScopes.version, expectedVersion))
        )
        .returning();
      return row;
    },

    async delete(realmId, id, expectedVersion, tx) {
      if (!isUuid(realmId) || !isUuid(id) || !isVersion(expectedVersion))
        return false;
      const removed = await (tx ?? defaultDb)
        .delete(realmScopes)
        .where(
          and(
            ofRealm(realmId, id),
            eq(realmScopes.version, expectedVersion),
            eq(realmScopes.system, false)
          )
        )
        .returning({ id: realmScopes.id });
      return removed.length > 0;
    },
  };
}
