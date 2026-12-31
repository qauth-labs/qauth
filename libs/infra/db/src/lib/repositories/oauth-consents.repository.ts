import { NotFoundError } from '@qauth-labs/shared-errors';
import {
  and,
  count,
  desc,
  eq,
  getTableColumns,
  inArray,
  isNull,
  lt,
  sql,
} from 'drizzle-orm';

import type {
  KeysetPage,
  NewOAuthConsent,
  OAuthConsent,
  OAuthConsentsRepository,
} from '../../types/repository';
import type { DbClient } from '../db';
import {
  CONSENT_MAX_RESOURCES,
  CONSENT_RESOURCE_SCOPES_TARGET_BYTES,
  oauthConsents,
} from '../schema/consents';
import { oauthClients } from '../schema/core';
import { returnedRow } from './returned-row';

/**
 * The active consent of one (user, client) pair in one realm. The realm is
 * part of every read (#489): a consent of another realm is no consent.
 */
function activeConsentOf(
  realmId: string,
  userId: string,
  oauthClientId: string
) {
  return and(
    eq(oauthConsents.realmId, realmId),
    eq(oauthConsents.userId, userId),
    eq(oauthConsents.oauthClientId, oauthClientId),
    isNull(oauthConsents.revokedAt)
  );
}

/** The active consents a user of the realm holds. */
function activeConsentsOf(realmId: string, userId: string) {
  return and(
    eq(oauthConsents.realmId, realmId),
    eq(oauthConsents.userId, userId),
    isNull(oauthConsents.revokedAt)
  );
}

/**
 * The columns of a consent's client the consent lists read: its `client_id`
 * and declared name, and what the auth server's client display rules read
 * (#915) to say who the client is from its own records.
 */
const CONSENT_CLIENT_COLUMNS = {
  clientClientId: oauthClients.clientId,
  clientName: oauthClients.name,
  clientMetadata: oauthClients.metadata,
  clientDynamicRegisteredAt: oauthClients.dynamicRegisteredAt,
  clientCreatedAt: oauthClients.createdAt,
  clientProvisionedByOperator: oauthClients.provisionedByOperator,
  clientVerifiedDomain: oauthClients.verifiedDomain,
};

const { resourceScopes: _resourceScopes, ...CONSENT_SUMMARY_COLUMNS } =
  getTableColumns(oauthConsents);

/**
 * The active record's `resource_scopes` as a grant for `resources` reads it:
 * whole, or only those resources' entries when it is far past its bound, as a
 * record of an earlier release may be, so that it is never loaded whole.
 */
function boundedResourceScopes(resources: readonly string[]) {
  const column = oauthConsents.resourceScopes;
  return sql<Record<string, string[]>>`
    case when octet_length(${column}::text) <= ${2 * CONSENT_RESOURCE_SCOPES_TARGET_BYTES} then ${column}
    else (
      select coalesce(jsonb_object_agg("asked"."uri", ${column} -> "asked"."uri"), '{}'::jsonb)
      from unnest(${sql.param([...new Set(resources)])}::text[]) as "asked"("uri")
      where ${column} ? "asked"."uri"
    ) end`;
}

const jsonBytes = (value: unknown) => Buffer.byteLength(JSON.stringify(value));

/**
 * `prior` with `scopes` added at each of `resources` (RFC 8707: a union per
 * resource, never across them), within the record's bounds. The resources
 * granted now are always kept; the others stay while there is room, in the
 * order the database holds them, which is not by age.
 */
function mergeResourceScopes(
  prior: Readonly<Record<string, string[]>>,
  resources: readonly string[],
  scopes: readonly string[]
): Record<string, string[]> {
  const before = new Map(Object.entries(prior));
  const merged = new Map<string, string[]>();
  let bytes = 2;
  const keep = (resource: string, granted: string[]) => {
    merged.set(resource, granted);
    bytes += jsonBytes(resource) + jsonBytes(granted) + 2;
  };
  for (const resource of new Set(resources)) {
    keep(
      resource,
      [...new Set([...(before.get(resource) ?? []), ...scopes])].sort()
    );
  }
  for (const [resource, granted] of before) {
    if (merged.has(resource)) continue;
    if (merged.size >= CONSENT_MAX_RESOURCES) break;
    if (
      bytes + jsonBytes(resource) + jsonBytes(granted) + 2 >
      CONSENT_RESOURCE_SCOPES_TARGET_BYTES
    ) {
      continue;
    }
    keep(resource, granted);
  }
  return Object.fromEntries(merged);
}

/**
 * Factory for the oauth_consents repository.
 *
 * Consent rows are write-once from the user's perspective: a grant creates a
 * row, a revoke sets `revokedAt`, and subsequent consent for the same
 * (user, client) pair inserts a new active row rather than resurrecting the
 * revoked one. This preserves history for audit while keeping a partial
 * unique index enforceable on the active row.
 */
export function createOAuthConsentsRepository(
  defaultDb: DbClient
): OAuthConsentsRepository {
  return {
    async create(data: NewOAuthConsent, tx?: DbClient): Promise<OAuthConsent> {
      const invoker = tx ?? defaultDb;
      const rows = await invoker.insert(oauthConsents).values(data).returning();
      return returnedRow(rows, 'oauthConsents.create');
    },

    async findActive(
      realmId: string,
      userId: string,
      oauthClientId: string,
      tx?: DbClient
    ): Promise<OAuthConsent | undefined> {
      const invoker = tx ?? defaultDb;
      const [row] = await invoker
        .select()
        .from(oauthConsents)
        .where(activeConsentOf(realmId, userId, oauthClientId))
        .limit(1);
      return row;
    },

    async listUsersGranting(
      realmId: string,
      oauthClientId: string,
      userIds: readonly string[],
      scope: string,
      tx?: DbClient
    ): Promise<string[]> {
      if (userIds.length === 0) return [];
      const invoker = tx ?? defaultDb;
      const rows = await invoker
        .select({ userId: oauthConsents.userId })
        .from(oauthConsents)
        .where(
          and(
            eq(oauthConsents.realmId, realmId),
            eq(oauthConsents.oauthClientId, oauthClientId),
            isNull(oauthConsents.revokedAt),
            inArray(oauthConsents.userId, [...new Set(userIds)]),
            sql`${oauthConsents.scopes} @> ${JSON.stringify([scope])}::jsonb`
          )
        );
      return rows.map((row) => row.userId);
    },

    async findActiveForShare(
      realmId: string,
      userId: string,
      oauthClientId: string,
      tx: DbClient
    ): Promise<OAuthConsent | undefined> {
      // `FOR SHARE` blocks a concurrent `revoke` (an UPDATE of this row)
      // until `tx` ends; one that committed first makes PostgreSQL re-check
      // `revoked_at IS NULL` on the new row version, which drops the row.
      const [row] = await tx
        .select()
        .from(oauthConsents)
        .where(activeConsentOf(realmId, userId, oauthClientId))
        .limit(1)
        .for('share');
      return row;
    },

    async listActiveForUser(
      realmId: string,
      userId: string,
      tx?: DbClient
    ): Promise<OAuthConsent[]> {
      const invoker = tx ?? defaultDb;
      return invoker
        .select()
        .from(oauthConsents)
        .where(activeConsentsOf(realmId, userId))
        .orderBy(desc(oauthConsents.grantedAt));
    },

    async listActiveForUserWithClient(
      realmId: string,
      userId: string,
      tx?: DbClient
    ) {
      const invoker = tx ?? defaultDb;
      const rows = await invoker
        .select({ consent: oauthConsents, ...CONSENT_CLIENT_COLUMNS })
        .from(oauthConsents)
        .innerJoin(
          oauthClients,
          eq(oauthConsents.oauthClientId, oauthClients.id)
        )
        .where(activeConsentsOf(realmId, userId))
        .orderBy(desc(oauthConsents.grantedAt));

      return rows.map(({ consent, ...client }) => ({ ...consent, ...client }));
    },

    async countActiveForUser(
      realmId: string,
      userId: string,
      tx?: DbClient
    ): Promise<number> {
      const [row] = await (tx ?? defaultDb)
        .select({ value: count() })
        .from(oauthConsents)
        .where(activeConsentsOf(realmId, userId));
      return row?.value ?? 0;
    },

    /**
     * One page of the active consents a user of the realm holds, with each
     * one's client, by when each consent was first given, newest first
     * (#524): ordered by `id` alone, descending, starting after
     * `page.after.id`. The id is a UUIDv7 the row keeps for its life, while a
     * new grant to the same client rewrites `granted_at`, so a page keyed on
     * that column would skip a consent re-granted between two reads.
     * `page.after.at` is not read.
     */
    async pageActiveForUserWithClient(
      realmId: string,
      userId: string,
      page: KeysetPage,
      tx?: DbClient
    ) {
      const invoker = tx ?? defaultDb;
      const after = page.after;
      const rows = await invoker
        .select({ consent: oauthConsents, ...CONSENT_CLIENT_COLUMNS })
        .from(oauthConsents)
        .innerJoin(
          oauthClients,
          eq(oauthConsents.oauthClientId, oauthClients.id)
        )
        .where(
          and(
            activeConsentsOf(realmId, userId),
            after === undefined ? undefined : lt(oauthConsents.id, after.id)
          )
        )
        .orderBy(desc(oauthConsents.id))
        .limit(page.limit);

      return rows.map(({ consent, ...client }) => ({ ...consent, ...client }));
    },

    async pageActiveSummariesForUser(
      realmId: string,
      userId: string,
      page: KeysetPage,
      tx?: DbClient
    ) {
      const after = page.after;
      return (tx ?? defaultDb)
        .select({ ...CONSENT_SUMMARY_COLUMNS, ...CONSENT_CLIENT_COLUMNS })
        .from(oauthConsents)
        .innerJoin(
          oauthClients,
          eq(oauthConsents.oauthClientId, oauthClients.id)
        )
        .where(
          and(
            activeConsentsOf(realmId, userId),
            after === undefined ? undefined : lt(oauthConsents.id, after.id)
          )
        )
        .orderBy(desc(oauthConsents.id))
        .limit(page.limit);
    },

    async findActiveSummaryForUser(
      realmId: string,
      userId: string,
      id: string,
      tx?: DbClient
    ) {
      const [row] = await (tx ?? defaultDb)
        .select({ ...CONSENT_SUMMARY_COLUMNS, ...CONSENT_CLIENT_COLUMNS })
        .from(oauthConsents)
        .innerJoin(
          oauthClients,
          eq(oauthConsents.oauthClientId, oauthClients.id)
        )
        .where(
          and(activeConsentsOf(realmId, userId), eq(oauthConsents.id, id))
        );
      return row;
    },

    async upsertGrant(
      realmId: string,
      userId: string,
      oauthClientId: string,
      scopes: string[],
      resources: readonly string[] = [],
      tx?: DbClient
    ): Promise<OAuthConsent> {
      // Read-then-update/insert MUST be atomic — two concurrent "allow
      // forever" clicks with overlapping-but-distinct scope sets would
      // otherwise race and silently drop one side's union. Caller may
      // supply a `tx` (participates); otherwise we open one here.
      const run = async (invoker: DbClient): Promise<OAuthConsent> => {
        const now = Date.now();

        const [existing] = await invoker
          .select({
            id: oauthConsents.id,
            scopes: oauthConsents.scopes,
            resourceScopes: boundedResourceScopes(resources),
          })
          .from(oauthConsents)
          .where(activeConsentOf(realmId, userId, oauthClientId))
          .limit(1)
          .for('update');

        if (existing) {
          // Union the scope sets so a narrower subsequent grant cannot silently
          // remove previously-granted scopes. Callers rely on this to detect
          // "already consented" for scope-subset checks.
          const union = Array.from(
            new Set([...existing.scopes, ...scopes])
          ).sort();
          const resourceScopes = mergeResourceScopes(
            existing.resourceScopes,
            resources,
            scopes
          );
          const updated = await invoker
            .update(oauthConsents)
            .set({ scopes: union, resourceScopes, grantedAt: now })
            .where(eq(oauthConsents.id, existing.id))
            .returning();
          return returnedRow(updated, 'oauthConsents.upsert');
        }

        const created = await invoker
          .insert(oauthConsents)
          .values({
            userId,
            oauthClientId,
            realmId,
            scopes: [...scopes].sort(),
            resourceScopes: mergeResourceScopes({}, resources, scopes),
            grantedAt: now,
          })
          .returning();
        return returnedRow(created, 'oauthConsents.upsert');
      };

      return tx ? run(tx) : defaultDb.transaction((innerTx) => run(innerTx));
    },

    async revoke(
      realmId: string,
      id: string,
      tx?: DbClient
    ): Promise<OAuthConsent> {
      const invoker = tx ?? defaultDb;
      const now = Date.now();

      const [row] = await invoker
        .update(oauthConsents)
        .set({ revokedAt: now })
        .where(
          and(
            eq(oauthConsents.realmId, realmId),
            eq(oauthConsents.id, id),
            isNull(oauthConsents.revokedAt)
          )
        )
        .returning();

      if (!row) {
        throw new NotFoundError('OAuthConsent', id);
      }
      return row;
    },
  };
}
