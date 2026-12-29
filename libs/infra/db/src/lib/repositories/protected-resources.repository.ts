import { and, asc, desc, eq, inArray, lt, or, sql } from 'drizzle-orm';

import type { DbClient } from '../../types';
import type { KeysetPage } from '../../types/repository';
import {
  protectedResources,
  type ProtectedResourceScope,
  type ProtectedResourceStatus,
} from '../schema/protected-resources';
import { EPOCH_MS_NOW } from '../schema/sql-helpers';

/**
 * The protected resources of a realm (#1087): `protected_resources`. The
 * admin API and the seed manifest write them; every path that grants a
 * user's scopes reads the ones its request names or takes a scope of, the
 * authorization endpoint, the consent step and the token endpoint's grants.
 *
 * The repository stores what it is given: the writers check the resource
 * indicator, the scopes and their texts before they call it. The table's
 * CHECKs hold the shapes besides.
 *
 * A developer's own resources (#605) are read and written through the
 * `owner_user_id = $owner` methods alone ({@link ProtectedResourcesRepository.pageByOwner},
 * {@link ProtectedResourcesRepository.findOwned}): the equality is the only
 * tenant boundary between developers, and it is never widened (ADR-012).
 */

/** One protected resource of a realm. */
export interface ProtectedResource {
  readonly id: string;
  readonly realmId: string;
  /** The RFC 8707 resource indicator, matched exactly. */
  readonly resource: string;
  readonly scopes: readonly ProtectedResourceScope[];
  /** Whether every client of the realm may ask for the scopes. */
  readonly anyClient: boolean;
  /** The `client_id`s that may, when {@link anyClient} is false. */
  readonly clientIds: readonly string[];
  /**
   * The algorithm the resource's access tokens are signed with (#1177):
   * `RS256`, an ML-DSA parameter set (#1241), or `null` for the realm's own
   * access-token algorithm.
   */
  readonly accessTokenSigningAlg: ProtectedResourceAccessTokenAlg | null;
  /** What it is called where it is listed (#605), or `null`. */
  readonly name: string | null;
  /** The developer who registered it through the developer API (#605), or `null` for an operator's. */
  readonly ownerUserId: string | null;
  /** Where it stands (#605): only `approved` is in force. */
  readonly status: ProtectedResourceStatus;
  /** Whether an operator registered it or an admin has approved it. */
  readonly vouched: boolean;
  /** Raised by one with every write. */
  readonly version: number;
  readonly createdAt: number;
  readonly updatedAt: number;
}

/**
 * The algorithms a protected resource may have its access tokens signed with
 * in place of the realm's own (#1177; the ML-DSA sets since #1241): the
 * column's CHECK holds the same.
 */
export const PROTECTED_RESOURCE_ACCESS_TOKEN_ALG_VALUES = Object.freeze([
  'RS256',
  'ML-DSA-44',
  'ML-DSA-65',
  'ML-DSA-87',
] as const);

/** An algorithm of {@link PROTECTED_RESOURCE_ACCESS_TOKEN_ALG_VALUES}. */
export type ProtectedResourceAccessTokenAlg =
  (typeof PROTECTED_RESOURCE_ACCESS_TOKEN_ALG_VALUES)[number];

function isProtectedResourceAccessTokenAlg(
  value: unknown
): value is ProtectedResourceAccessTokenAlg {
  return PROTECTED_RESOURCE_ACCESS_TOKEN_ALG_VALUES.some(
    (candidate) => candidate === value
  );
}

/** What a write sets: everything but the resource indicator, which never changes. */
export interface ProtectedResourceSettings {
  readonly scopes: readonly ProtectedResourceScope[];
  readonly anyClient: boolean;
  /** Empty when {@link anyClient} is true. */
  readonly clientIds: readonly string[];
  /** `RS256`, an ML-DSA set (#1241), or `null` for the realm's own access-token algorithm (#1177). */
  readonly accessTokenSigningAlg: ProtectedResourceAccessTokenAlg | null;
  /**
   * What it is called (#605). Left out, a registration stores none and a
   * change keeps the stored name; `null` removes it.
   */
  readonly name?: string | null;
  /**
   * Where it stands (#605). Left out, a registration is `approved`, as every
   * operator's is, and a change keeps the stored status.
   */
  readonly status?: ProtectedResourceStatus;
  /**
   * Whether an operator or an admin stands behind the resource. Left out, a
   * registration without an owner is vouched for and a developer's is not, and
   * a change keeps what is stored. A change never takes it back.
   */
  readonly vouched?: true;
}

/** What a registration sets: the settings, and the developer it belongs to (#605). */
export interface ProtectedResourceRegistration extends ProtectedResourceSettings {
  /** The developer who registers it through the developer API; left out for an operator's. */
  readonly ownerUserId?: string;
}

/** What a page of a realm's protected resources keeps (#705). */
export interface ProtectedResourceFilter {
  /** Only the protected resources of this status. */
  readonly status?: ProtectedResourceStatus;
}

/** Which protected resources a request for a token reads. */
export interface ProtectedResourceLookup {
  /** The resource indicators the request names. */
  readonly resources: readonly string[];
  /** The scopes it asks for. */
  readonly scopes: readonly string[];
}

/** The protected resource repository (#1087). Every method takes the realm first. */
export interface ProtectedResourcesRepository {
  /** Every protected resource of the realm, by resource indicator. `[]` for an id that is not a UUID. */
  listByRealm(realmId: string, tx?: DbClient): Promise<ProtectedResource[]>;
  /**
   * The protected resources of the realm that decide one request: those it
   * names, whatever their status, and those in force (`approved`) that define a
   * scope it asks for. By resource indicator, never the whole list.
   */
  listForRequest(
    realmId: string,
    lookup: ProtectedResourceLookup,
    tx?: DbClient
  ): Promise<ProtectedResource[]>;
  /**
   * The scopes of `scopes` that a protected resource of the realm
   * `ownerUserId` does not own defines, whatever its status, each once.
   */
  scopesDefinedByOthers(
    realmId: string,
    ownerUserId: string,
    scopes: readonly string[],
    tx?: DbClient
  ): Promise<string[]>;
  /** How many protected resources of the realm are `pending`, those with no owner left included. */
  countPending(realmId: string, tx?: DbClient): Promise<number>;
  /**
   * One page of the realm's protected resources, newest first by `created_at`
   * and then `id`; with `filter.status`, only those of that status, such as
   * the queue of the pending ones an admin reviews (#705).
   */
  pageByRealm(
    realmId: string,
    page: KeysetPage,
    tx?: DbClient,
    filter?: ProtectedResourceFilter
  ): Promise<ProtectedResource[]>;
  /** The protected resource `id` of the realm, or `undefined`. */
  findById(
    realmId: string,
    id: string,
    tx?: DbClient
  ): Promise<ProtectedResource | undefined>;
  /**
   * The protected resource `id` of the realm, locked `FOR NO KEY UPDATE` in
   * `tx` until it commits, or `undefined`.
   */
  findByIdForUpdate(
    realmId: string,
    id: string,
    tx: DbClient
  ): Promise<ProtectedResource | undefined>;
  /** The realm's protected resource with this resource indicator, or `undefined`. */
  findByResource(
    realmId: string,
    resource: string,
    tx?: DbClient
  ): Promise<ProtectedResource | undefined>;
  /**
   * One page of the protected resources `ownerUserId` registered in the
   * realm (#605), newest first by `created_at` and then `id`: never one of
   * another developer's, and never an operator's.
   */
  pageByOwner(
    realmId: string,
    ownerUserId: string,
    page: KeysetPage,
    tx?: DbClient
  ): Promise<ProtectedResource[]>;
  /** How many protected resources `ownerUserId` registered in the realm (#605). */
  countByOwner(
    realmId: string,
    ownerUserId: string,
    tx?: DbClient
  ): Promise<number>;
  /**
   * The protected resource `id` of the realm when `ownerUserId` registered
   * it (#605), or `undefined`: one of another developer, or an operator's,
   * is not found. With `forUpdate`, locked `FOR NO KEY UPDATE` in `tx` until
   * it commits.
   */
  findOwned(
    realmId: string,
    ownerUserId: string,
    id: string,
    tx?: DbClient,
    options?: { readonly forUpdate?: boolean }
  ): Promise<ProtectedResource | undefined>;
  /**
   * Register `resource` in the realm at version 1. Answers the new row, or
   * `undefined` when the realm already registered the resource.
   */
  create(
    realmId: string,
    resource: string,
    settings: ProtectedResourceRegistration,
    tx?: DbClient
  ): Promise<ProtectedResource | undefined>;
  /**
   * Replace the settings of the protected resource `id` while it is at
   * `expectedVersion`, raising its version by one. Answers the written row,
   * or `undefined` when it is gone or at another version.
   */
  update(
    realmId: string,
    id: string,
    settings: ProtectedResourceSettings,
    expectedVersion: number,
    tx?: DbClient
  ): Promise<ProtectedResource | undefined>;
  /**
   * Remove the protected resource `id` while it is at `expectedVersion`.
   * Answers whether a row was removed.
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

/** The names of the scopes a row defines, as `idx_protected_resources_scope_names` holds them. */
const SCOPE_NAMES = sql`jsonb_path_query_array(${protectedResources.scopes}, '$[*].scope'::jsonpath)`;

/** `values`, each once, without those Postgres holds in no text (a NUL), which match nothing. */
const textsOf = (values: readonly string[]): string[] =>
  [...new Set(values)].filter(
    (value) => typeof value === 'string' && !value.includes('\0')
  );

/** The stored columns of `settings`: plain copies, so the caller's objects are never stored by reference. */
function columnsOf(settings: ProtectedResourceSettings) {
  return {
    scopes: settings.scopes.map((entry) => ({
      scope: entry.scope,
      text: { ...entry.text },
      sensitive: entry.sensitive === true,
    })),
    anyClient: settings.anyClient === true,
    clientIds: settings.anyClient === true ? [] : [...settings.clientIds],
    // Anything but a value the column takes is the realm's own algorithm.
    accessTokenSigningAlg: isProtectedResourceAccessTokenAlg(
      settings.accessTokenSigningAlg
    )
      ? settings.accessTokenSigningAlg
      : null,
    // Left out, kept (an update) or the column's default (a registration).
    ...(settings.name === undefined ? {} : { name: settings.name }),
    ...(settings.status === undefined ? {} : { status: settings.status }),
    ...(settings.vouched === true ? { vouched: true } : {}),
  };
}

/**
 * Factory for the protected resource repository (#1087).
 *
 * @param defaultDb - The database a call without a transaction runs on.
 */
export function createProtectedResourcesRepository(
  defaultDb: DbClient
): ProtectedResourcesRepository {
  const ofRealm = (realmId: string, id: string) =>
    and(eq(protectedResources.realmId, realmId), eq(protectedResources.id, id));

  return {
    async listByRealm(realmId, tx) {
      if (!isUuid(realmId)) return [];
      return (tx ?? defaultDb)
        .select()
        .from(protectedResources)
        .where(eq(protectedResources.realmId, realmId))
        .orderBy(asc(protectedResources.resource));
    },

    async listForRequest(realmId, lookup, tx) {
      if (!isUuid(realmId)) return [];
      const resources = textsOf(lookup.resources);
      const scopes = textsOf(lookup.scopes);
      const wanted = [
        ...(resources.length === 0
          ? []
          : [inArray(protectedResources.resource, resources)]),
        ...(scopes.length === 0
          ? []
          : [
              and(
                eq(protectedResources.status, 'approved'),
                sql`${SCOPE_NAMES} ?| ${sql.param(scopes)}::text[]`
              ),
            ]),
      ];
      if (wanted.length === 0) return [];
      return (tx ?? defaultDb)
        .select()
        .from(protectedResources)
        .where(and(eq(protectedResources.realmId, realmId), or(...wanted)))
        .orderBy(asc(protectedResources.resource));
    },

    async scopesDefinedByOthers(realmId, ownerUserId, scopes, tx) {
      const wanted = textsOf(scopes);
      if (!isUuid(realmId) || !isUuid(ownerUserId) || wanted.length === 0)
        return [];
      const { rows } = await (tx ?? defaultDb).execute<{ scope: string }>(sql`
        SELECT DISTINCT defined.scope
        FROM ${protectedResources}
        CROSS JOIN LATERAL jsonb_array_elements_text(${SCOPE_NAMES}) AS defined(scope)
        WHERE ${protectedResources.realmId} = ${realmId}
          AND ${protectedResources.ownerUserId} IS DISTINCT FROM ${ownerUserId}
          AND ${SCOPE_NAMES} ?| ${sql.param(wanted)}::text[]
          AND defined.scope = ANY(${sql.param(wanted)}::text[])
      `);
      return rows.map((row) => row.scope);
    },

    async countPending(realmId, tx) {
      if (!isUuid(realmId)) return 0;
      const [row] = await (tx ?? defaultDb)
        .select({ count: sql<number>`count(*)::int` })
        .from(protectedResources)
        .where(
          and(
            eq(protectedResources.realmId, realmId),
            eq(protectedResources.status, 'pending')
          )
        );
      return row?.count ?? 0;
    },

    async pageByRealm(realmId, page, tx, filter) {
      if (!isUuid(realmId)) return [];
      const after = page.after;
      return (tx ?? defaultDb)
        .select()
        .from(protectedResources)
        .where(
          and(
            eq(protectedResources.realmId, realmId),
            filter?.status === undefined
              ? undefined
              : eq(protectedResources.status, filter.status),
            after === undefined
              ? undefined
              : or(
                  lt(protectedResources.createdAt, after.at),
                  and(
                    eq(protectedResources.createdAt, after.at),
                    lt(protectedResources.id, after.id)
                  )
                )
          )
        )
        .orderBy(
          desc(protectedResources.createdAt),
          desc(protectedResources.id)
        )
        .limit(page.limit);
    },

    async findById(realmId, id, tx) {
      if (!isUuid(realmId) || !isUuid(id)) return undefined;
      const [row] = await (tx ?? defaultDb)
        .select()
        .from(protectedResources)
        .where(ofRealm(realmId, id))
        .limit(1);
      return row;
    },

    async findByIdForUpdate(realmId, id, tx) {
      if (!isUuid(realmId) || !isUuid(id)) return undefined;
      const [row] = await tx
        .select()
        .from(protectedResources)
        .where(ofRealm(realmId, id))
        .limit(1)
        .for('no key update');
      return row;
    },

    async findByResource(realmId, resource, tx) {
      if (!isUuid(realmId) || typeof resource !== 'string') return undefined;
      const [row] = await (tx ?? defaultDb)
        .select()
        .from(protectedResources)
        .where(
          and(
            eq(protectedResources.realmId, realmId),
            eq(protectedResources.resource, resource)
          )
        )
        .limit(1);
      return row;
    },

    async pageByOwner(realmId, ownerUserId, page, tx) {
      if (!isUuid(realmId) || !isUuid(ownerUserId)) return [];
      const after = page.after;
      return (tx ?? defaultDb)
        .select()
        .from(protectedResources)
        .where(
          and(
            eq(protectedResources.realmId, realmId),
            // The owner's own rows: never `OR owner_user_id IS NULL` (ADR-012).
            eq(protectedResources.ownerUserId, ownerUserId),
            after === undefined
              ? undefined
              : or(
                  lt(protectedResources.createdAt, after.at),
                  and(
                    eq(protectedResources.createdAt, after.at),
                    lt(protectedResources.id, after.id)
                  )
                )
          )
        )
        .orderBy(
          desc(protectedResources.createdAt),
          desc(protectedResources.id)
        )
        .limit(page.limit);
    },

    async countByOwner(realmId, ownerUserId, tx) {
      if (!isUuid(realmId) || !isUuid(ownerUserId)) return 0;
      const [row] = await (tx ?? defaultDb)
        .select({ count: sql<number>`count(*)::int` })
        .from(protectedResources)
        .where(
          and(
            eq(protectedResources.realmId, realmId),
            eq(protectedResources.ownerUserId, ownerUserId)
          )
        );
      return row?.count ?? 0;
    },

    async findOwned(realmId, ownerUserId, id, tx, options) {
      if (!isUuid(realmId) || !isUuid(ownerUserId) || !isUuid(id))
        return undefined;
      const query = (tx ?? defaultDb)
        .select()
        .from(protectedResources)
        .where(
          and(
            ofRealm(realmId, id),
            eq(protectedResources.ownerUserId, ownerUserId)
          )
        )
        .limit(1);
      const [row] = await (options?.forUpdate === true
        ? query.for('no key update')
        : query);
      return row;
    },

    async create(realmId, resource, settings, tx) {
      if (!isUuid(realmId)) return undefined;
      const ownerUserId = isUuid(settings.ownerUserId)
        ? settings.ownerUserId
        : null;
      const [row] = await (tx ?? defaultDb)
        .insert(protectedResources)
        .values({
          realmId,
          resource,
          vouched: ownerUserId === null,
          ...columnsOf(settings),
          ownerUserId,
        })
        .onConflictDoNothing({
          target: [protectedResources.realmId, protectedResources.resource],
        })
        .returning();
      return row;
    },

    async update(realmId, id, settings, expectedVersion, tx) {
      if (!isUuid(realmId) || !isUuid(id) || !isVersion(expectedVersion))
        return undefined;
      const [row] = await (tx ?? defaultDb)
        .update(protectedResources)
        .set({
          ...columnsOf(settings),
          version: sql`${protectedResources.version} + 1`,
          updatedAt: EPOCH_MS_NOW,
        })
        .where(
          and(
            ofRealm(realmId, id),
            eq(protectedResources.version, expectedVersion)
          )
        )
        .returning();
      return row;
    },

    async delete(realmId, id, expectedVersion, tx) {
      if (!isUuid(realmId) || !isUuid(id) || !isVersion(expectedVersion))
        return false;
      const removed = await (tx ?? defaultDb)
        .delete(protectedResources)
        .where(
          and(
            ofRealm(realmId, id),
            eq(protectedResources.version, expectedVersion)
          )
        )
        .returning({ id: protectedResources.id });
      return removed.length > 0;
    },
  };
}
