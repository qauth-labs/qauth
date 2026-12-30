import {
  extractConstraintName,
  isUniqueConstraintError,
  UniqueConstraintError,
} from '@qauth-labs/shared-errors';
import { and, count, desc, eq, isNull, lt, or } from 'drizzle-orm';

import type {
  ApiKey,
  ApiKeysRepository,
  KeysetPage,
  NewApiKey,
} from '../../types/repository';
import type { DbClient } from '../db';
import { apiKeys } from '../schema/core';
import { returnedRow } from './returned-row';

/** The key row `id` names in `realmId`: a key of another realm matches nothing (#489). */
function keyOfRealm(realmId: string, id: string) {
  return and(eq(apiKeys.realmId, realmId), eq(apiKeys.id, id));
}

/**
 * Factory for the static developer API keys repository (ADR-008 §6, issue #97).
 *
 * Storage only — the environment gate that decides whether a key may be issued
 * or may authenticate (`resolveEnvironmentPolicy(...).staticApiKeysAllowed`)
 * lives at the route/helper layer. The plaintext key is never passed here: the
 * caller supplies a pre-computed argon2id `keyHash` and the non-secret `prefix`
 * / `last4` display handles, mirroring how client secrets are stored.
 *
 * Every lookup takes the realm the request was resolved to (#489): a key, a
 * prefix or a client of another realm is answered as an unknown one.
 *
 * @param defaultDb - Database client to use for queries
 * @returns Repository implementing {@link ApiKeysRepository}
 */
export function createApiKeysRepository(
  defaultDb: DbClient
): ApiKeysRepository {
  return {
    async create(data: NewApiKey, tx?: DbClient): Promise<ApiKey> {
      const invoker = tx ?? defaultDb;
      try {
        const rows = await invoker.insert(apiKeys).values(data).returning();
        return returnedRow(rows, 'apiKeys.create');
      } catch (error) {
        if (isUniqueConstraintError(error)) {
          const constraint =
            extractConstraintName(error) || 'idx_api_keys_prefix_unique';
          throw new UniqueConstraintError(constraint, error);
        }
        throw error;
      }
    },

    async findByPrefix(
      realmId: string,
      prefix: string,
      tx?: DbClient
    ): Promise<ApiKey | undefined> {
      const invoker = tx ?? defaultDb;
      const [apiKey] = await invoker
        .select()
        .from(apiKeys)
        .where(and(eq(apiKeys.realmId, realmId), eq(apiKeys.prefix, prefix)))
        .limit(1);
      return apiKey;
    },

    async findById(
      realmId: string,
      id: string,
      tx?: DbClient
    ): Promise<ApiKey | undefined> {
      const invoker = tx ?? defaultDb;
      const [apiKey] = await invoker
        .select()
        .from(apiKeys)
        .where(keyOfRealm(realmId, id))
        .limit(1);
      return apiKey;
    },

    async listByClient(
      realmId: string,
      clientId: string,
      limit: number,
      tx?: DbClient
    ): Promise<ApiKey[]> {
      const invoker = tx ?? defaultDb;
      // The keys that work first, so the limit never leaves one of them out.
      const rows = await invoker
        .select()
        .from(apiKeys)
        .where(
          and(eq(apiKeys.realmId, realmId), eq(apiKeys.clientId, clientId))
        )
        .orderBy(
          desc(isNull(apiKeys.revokedAt)),
          desc(apiKeys.createdAt),
          desc(apiKeys.id)
        )
        .limit(limit);
      return rows.sort((a, b) => b.createdAt - a.createdAt);
    },

    async countActiveByClient(
      realmId: string,
      clientId: string,
      tx?: DbClient
    ): Promise<number> {
      const [row] = await (tx ?? defaultDb)
        .select({ value: count() })
        .from(apiKeys)
        .where(
          and(
            eq(apiKeys.realmId, realmId),
            eq(apiKeys.clientId, clientId),
            isNull(apiKeys.revokedAt)
          )
        );
      return row?.value ?? 0;
    },

    async countActiveByDeveloper(
      realmId: string,
      developerId: string,
      tx?: DbClient
    ): Promise<number> {
      const [row] = await (tx ?? defaultDb)
        .select({ value: count() })
        .from(apiKeys)
        .where(
          and(
            eq(apiKeys.realmId, realmId),
            eq(apiKeys.developerId, developerId),
            isNull(apiKeys.revokedAt)
          )
        );
      return row?.value ?? 0;
    },

    /**
     * One page of a client's keys, newest first (#524): ordered by
     * `created_at` and then `id`, both descending, starting after
     * `page.after`.
     */
    async pageByClient(
      realmId: string,
      clientId: string,
      page: KeysetPage,
      tx?: DbClient
    ): Promise<ApiKey[]> {
      const invoker = tx ?? defaultDb;
      const after = page.after;
      return invoker
        .select()
        .from(apiKeys)
        .where(
          and(
            eq(apiKeys.realmId, realmId),
            eq(apiKeys.clientId, clientId),
            after === undefined
              ? undefined
              : or(
                  lt(apiKeys.createdAt, after.at),
                  and(eq(apiKeys.createdAt, after.at), lt(apiKeys.id, after.id))
                )
          )
        )
        .orderBy(desc(apiKeys.createdAt), desc(apiKeys.id))
        .limit(page.limit);
    },

    async revoke(
      realmId: string,
      id: string,
      tx?: DbClient
    ): Promise<ApiKey | undefined> {
      const invoker = tx ?? defaultDb;
      // Idempotent: only stamp `revokedAt` on a row that is still live. A
      // second revoke matches no row (already revoked) and returns the existing
      // state via the findById fallback so the route stays idempotent.
      const [updated] = await invoker
        .update(apiKeys)
        .set({ revokedAt: Date.now() })
        .where(and(keyOfRealm(realmId, id), isNull(apiKeys.revokedAt)))
        .returning();
      if (updated) {
        return updated;
      }
      return this.findById(realmId, id, tx);
    },

    async touchLastUsed(id: string, tx?: DbClient): Promise<void> {
      const invoker = tx ?? defaultDb;
      await invoker
        .update(apiKeys)
        .set({ lastUsedAt: Date.now() })
        .where(eq(apiKeys.id, id));
    },
  };
}
