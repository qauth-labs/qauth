import { NotFoundError } from '@qauth-labs/shared-errors';
import {
  and,
  eq,
  getTableColumns,
  gt,
  gte,
  inArray,
  lt,
  ne,
  sql,
} from 'drizzle-orm';

import type {
  AuthorizationCode,
  AuthorizationCodesRepository,
  NewAuthorizationCode,
} from '../../types';
import type { DbClient } from '../db';
import { oauthClients } from '../schema/core';
import { authorizationCodes } from '../schema/tokens';
import { withLongStatement } from './long-statement';
import { returnedRow } from './returned-row';

/**
 * Factory function that creates an authorization codes repository
 *
 * @param defaultDb - Database client to use for queries
 * @returns Repository object with authorization code methods
 */
export function createAuthorizationCodesRepository(
  defaultDb: DbClient
): AuthorizationCodesRepository {
  return {
    /**
     * Create a new authorization code
     *
     * @param data - Authorization code data to create
     * @param tx - Optional transaction client
     * @returns Created authorization code
     */
    async create(
      data: NewAuthorizationCode,
      tx?: DbClient
    ): Promise<AuthorizationCode> {
      const invoker = tx ?? defaultDb;
      const rows = await invoker
        .insert(authorizationCodes)
        .values(data)
        .returning();
      return returnedRow(rows, 'authorizationCodes.create');
    },

    /**
     * Find an authorization code by its code value
     * Only returns codes that are not used and not expired
     *
     * `authorization_codes` has no realm column (#489): the client the code
     * was issued to pins the realm, so the read joins it and filters on its
     * realm. A code of another realm is then no row at all, from the same
     * single query an unknown code gets. Neither is a device's approval
     * (`device_authorization`), which is no code of this grant.
     *
     * @param realmId - Realm the request was resolved to
     * @param code - Authorization code value
     * @param tx - Optional transaction client
     * @returns Authorization code if found and valid, undefined otherwise
     */
    async findByCode(
      realmId: string,
      code: string,
      tx?: DbClient
    ): Promise<AuthorizationCode | undefined> {
      const invoker = tx ?? defaultDb;
      const now = Date.now();

      const [result] = await invoker
        .select(getTableColumns(authorizationCodes))
        .from(authorizationCodes)
        .innerJoin(
          oauthClients,
          eq(authorizationCodes.oauthClientId, oauthClients.id)
        )
        .where(
          and(
            eq(oauthClients.realmId, realmId),
            eq(authorizationCodes.code, code),
            ne(authorizationCodes.issuedVia, 'device_authorization'),
            eq(authorizationCodes.used, false),
            gt(authorizationCodes.expiresAt, now)
          )
        )
        .limit(1);

      return result;
    },

    /**
     * Find an authorization code by its code value, used or expired as well.
     *
     * The token endpoint reads codes through this so that a second redemption
     * of a spent code is recognised as a replay (OAuth 2.1 §4.1.3, ADR-017
     * Decision 10) rather than looking like an unknown code. Callers MUST
     * check `used` and `expiresAt` themselves before trusting the row.
     *
     * Scoped to the realm as {@link findByCode} is (#489): the read joins the
     * client the code was issued to and filters on its realm, so a code of
     * another realm, spent or not, is no row at all and its replay revokes
     * nothing there.
     *
     * @param realmId - Realm the request was resolved to
     * @param code - Authorization code value
     * @param tx - Optional transaction client
     * @returns Authorization code if a row with this value exists in the realm, undefined otherwise
     */
    async findByCodeIncludingUsed(
      realmId: string,
      code: string,
      tx?: DbClient
    ): Promise<AuthorizationCode | undefined> {
      const invoker = tx ?? defaultDb;

      const [result] = await invoker
        .select(getTableColumns(authorizationCodes))
        .from(authorizationCodes)
        .innerJoin(
          oauthClients,
          eq(authorizationCodes.oauthClientId, oauthClients.id)
        )
        .where(
          and(
            eq(oauthClients.realmId, realmId),
            eq(authorizationCodes.code, code),
            ne(authorizationCodes.issuedVia, 'device_authorization')
          )
        )
        .limit(1);

      return result;
    },

    /**
     * Mark a code as used (atomic operation)
     * Sets used=true and usedAt=now only if not already used.
     * Prevents race conditions where two concurrent requests could both use the same code.
     *
     * @param id - Authorization code ID to mark as used
     * @param tx - Optional transaction client
     * @returns Updated authorization code
     * @throws NotFoundError if authorization code is not found or already used
     */
    async markUsed(id: string, tx?: DbClient): Promise<AuthorizationCode> {
      const invoker = tx ?? defaultDb;
      const now = Date.now();

      const [authCode] = await invoker
        .update(authorizationCodes)
        .set({
          used: true,
          usedAt: now,
        })
        .where(
          and(eq(authorizationCodes.id, id), eq(authorizationCodes.used, false))
        )
        .returning();

      if (!authCode) {
        throw new NotFoundError('AuthorizationCode', id);
      }

      return authCode;
    },

    /**
     * Invalidate all unredeemed codes for a user
     * Useful for security events (logout, password change, account compromise)
     *
     * Expiry is not part of the predicate: a redemption checks it only on its
     * read (the token endpoint's `handleAuthorizationCode`, through
     * `findByCodeIncludingUsed`), so a code that expired right after that read
     * is still spent by the `markUsed` that follows and must be caught here
     * too.
     *
     * @param userId - User ID whose codes should be invalidated
     * @param tx - Optional transaction client
     * @returns Number of invalidated codes
     */
    async invalidateForUser(userId: string, tx?: DbClient): Promise<number> {
      const invoker = tx ?? defaultDb;

      const result = await invoker
        .update(authorizationCodes)
        .set({
          used: true,
          usedAt: Date.now(),
        })
        .where(
          and(
            eq(authorizationCodes.userId, userId),
            eq(authorizationCodes.used, false)
          )
        )
        .returning();

      return result.length;
    },

    /**
     * Invalidate every unredeemed code a user holds that one of the given
     * browser sessions minted (#1064): removing a factor while it is new ends
     * the sessions it opened, and a code they minted must not open a refresh
     * family after them.
     *
     * @returns Count of invalidated codes
     */
    async invalidateForSessions(
      userId: string,
      sessionIds: readonly string[],
      tx?: DbClient
    ): Promise<number> {
      if (sessionIds.length === 0) return 0;
      const invoker = tx ?? defaultDb;
      const result = await invoker
        .update(authorizationCodes)
        .set({ used: true, usedAt: Date.now() })
        .where(
          and(
            eq(authorizationCodes.userId, userId),
            eq(authorizationCodes.used, false),
            // One array, not a parameter for each: the protocol takes 65,535.
            sql`${authorizationCodes.sessionId} = any(${sql.param([...sessionIds])}::uuid[])`
          )
        )
        .returning({ id: authorizationCodes.id });
      return result.length;
    },

    /**
     * Invalidate every unredeemed code of one client, for every user (#893:
     * a suspension ends them). Same predicate as `invalidateForUser`, on the
     * client instead: expiry is not part of it, for the same reason.
     *
     * @param oauthClientId - Client (internal id) the codes were issued to
     * @param tx - Optional transaction client
     * @returns Number of invalidated codes
     */
    async invalidateForClient(
      oauthClientId: string,
      tx?: DbClient
    ): Promise<number> {
      const result = await withLongStatement(defaultDb, tx, (invoker) =>
        invoker
          .update(authorizationCodes)
          .set({ used: true, usedAt: Date.now() })
          .where(
            and(
              eq(authorizationCodes.oauthClientId, oauthClientId),
              eq(authorizationCodes.used, false)
            )
          )
          .returning({ id: authorizationCodes.id })
      );
      return result.length;
    },

    /**
     * Invalidate every unredeemed code of a realm's clients, or only those
     * minted at or after `since` (#1510: a realm-wide sign-out starts with
     * them). A code has no realm of its own: its client pins it.
     *
     * @param realmId - Realm whose clients the codes were issued to
     * @param since - Epoch ms; `null` for every one
     * @param tx - Optional transaction client
     * @returns Number of invalidated codes
     */
    async invalidateForRealm(
      realmId: string,
      since: number | null,
      tx?: DbClient
    ): Promise<number> {
      const result = await withLongStatement(defaultDb, tx, (invoker) =>
        invoker
          .update(authorizationCodes)
          .set({ used: true, usedAt: Date.now() })
          .where(
            and(
              inArray(
                authorizationCodes.oauthClientId,
                invoker
                  .select({ id: oauthClients.id })
                  .from(oauthClients)
                  .where(eq(oauthClients.realmId, realmId))
              ),
              eq(authorizationCodes.used, false),
              since === null
                ? undefined
                : gte(authorizationCodes.createdAt, since)
            )
          )
          .returning({ id: authorizationCodes.id })
      );
      return result.length;
    },

    /**
     * Invalidate all unredeemed codes a user holds from sign-ins through one
     * upstream provider. Same predicate as `invalidateForUser`, narrowed to
     * the provider.
     *
     * @param userId - User ID whose codes should be invalidated
     * @param upstream - The provider's type, as the code records it
     * @param tx - Optional transaction client
     * @returns Number of invalidated codes
     */
    async invalidateForUserAndUpstream(
      userId: string,
      upstream: string,
      tx?: DbClient
    ): Promise<number> {
      const result = await (tx ?? defaultDb)
        .update(authorizationCodes)
        .set({ used: true, usedAt: Date.now() })
        .where(
          and(
            eq(authorizationCodes.userId, userId),
            eq(authorizationCodes.upstream, upstream),
            eq(authorizationCodes.used, false)
          )
        )
        .returning({ id: authorizationCodes.id });
      return result.length;
    },

    /**
     * Invalidate all unredeemed codes a user holds for an Authority Tree that
     * roots in one agent (#1704). Same predicate as `invalidateForUser`,
     * narrowed to the agent. Lock the agent's row first, as the issue of a code and
     * its redemption do.
     *
     * @param userId - User ID whose codes should be invalidated
     * @param agentId - The agent the codes name
     * @param tx - Optional transaction client
     * @returns Number of invalidated codes that had not expired: what they could still
     *   have started
     */
    async invalidateForUserAndAgent(
      userId: string,
      agentId: string,
      tx?: DbClient
    ): Promise<number> {
      const now = Date.now();
      const result = await (tx ?? defaultDb)
        .update(authorizationCodes)
        .set({ used: true, usedAt: now })
        .where(
          and(
            eq(authorizationCodes.userId, userId),
            eq(authorizationCodes.agentId, agentId),
            eq(authorizationCodes.used, false)
          )
        )
        .returning({ expiresAt: authorizationCodes.expiresAt });
      return result.filter(({ expiresAt }) => expiresAt > now).length;
    },

    /**
     * Invalidate all unredeemed codes a user holds for one client
     * (consent revocation). Same predicate as `invalidateForUser`, narrowed
     * to the client.
     *
     * @param userId - User ID whose codes should be invalidated
     * @param oauthClientId - Client (internal id) the codes were issued to
     * @param tx - Optional transaction client
     * @returns Number of invalidated codes
     */
    async invalidateForUserAndClient(
      userId: string,
      oauthClientId: string,
      tx?: DbClient
    ): Promise<number> {
      const invoker = tx ?? defaultDb;

      const result = await invoker
        .update(authorizationCodes)
        .set({
          used: true,
          usedAt: Date.now(),
        })
        .where(
          and(
            eq(authorizationCodes.userId, userId),
            eq(authorizationCodes.oauthClientId, oauthClientId),
            eq(authorizationCodes.used, false)
          )
        )
        .returning({ id: authorizationCodes.id });

      return result.length;
    },

    /**
     * Delete expired codes
     * Useful for cleanup operations
     *
     * @param tx - Optional transaction client
     * @returns Count of deleted codes
     */
    async deleteExpired(tx?: DbClient): Promise<number> {
      const now = Date.now();

      const deleted = await withLongStatement(defaultDb, tx, (invoker) =>
        invoker
          .delete(authorizationCodes)
          .where(lt(authorizationCodes.expiresAt, now))
          .returning({ id: authorizationCodes.id })
      );

      return deleted.length;
    },
  };
}
