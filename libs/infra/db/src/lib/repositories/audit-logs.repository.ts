import {
  and,
  desc,
  eq,
  type InferInsertModel,
  type InferSelectModel,
} from 'drizzle-orm';

import type { DbClient } from '../db';
import { auditLogs } from '../schema/audit';
import { oauthClients, users } from '../schema/core';
import { returnedRow } from './returned-row';

export type AuditLog = InferSelectModel<typeof auditLogs>;
export type NewAuditLog = InferInsertModel<typeof auditLogs>;

/**
 * Audit event type enum values
 */
export type AuditEventType =
  | 'auth'
  | 'token'
  | 'client'
  | 'security'
  | 'user'
  | 'realm'
  | 'agent';

/**
 * Options for querying audit logs
 */
export interface FindAuditLogsOptions {
  /**
   * Maximum number of logs to return
   * @default 50
   */
  limit?: number;
  /**
   * Number of logs to skip (for pagination)
   * @default 0
   */
  offset?: number;
  /**
   * Whether to return logs in descending order (newest first)
   * @default true
   */
  descending?: boolean;
  /**
   * Filter by event type
   */
  eventType?: AuditEventType;
  /**
   * Filter by success status
   */
  success?: boolean;
}

/**
 * Factory function that creates an audit logs repository
 *
 * `audit_logs` is read-only since #458: the auth server records events in the
 * event store (`emitUserEvent`), and migration 0031 copied the table's rows
 * there. The table stays, and with it this repository, until a contract
 * migration drops it after one release. `create` remains for tests that seed
 * old rows; no application code calls it (`audit-log-writes.test.ts` in the
 * auth server holds to that).
 *
 * @param defaultDb - Database client to use for queries
 * @returns Repository object with audit log methods
 */
export function createAuditLogsRepository(defaultDb: DbClient) {
  return {
    /**
     * Create a new audit log entry
     *
     * @param data - Audit log data to create
     * @param tx - Optional transaction client
     * @returns Created audit log
     */
    async create(data: NewAuditLog, tx?: DbClient): Promise<AuditLog> {
      const invoker = tx ?? defaultDb;
      const rows = await invoker.insert(auditLogs).values(data).returning();
      return returnedRow(rows, 'auditLogs.create');
    },

    /**
     * Find audit logs by user ID with pagination
     *
     * @param userId - User ID
     * @param options - Query options (pagination, filters)
     * @param tx - Optional transaction client
     * @returns Array of audit logs
     */
    async findByUserId(
      userId: string,
      options: FindAuditLogsOptions = {},
      tx?: DbClient
    ): Promise<AuditLog[]> {
      const invoker = tx ?? defaultDb;
      const {
        limit = 50,
        offset = 0,
        descending = true,
        eventType,
        success,
      } = options;

      const conditions = [eq(auditLogs.userId, userId)];
      if (eventType !== undefined) {
        conditions.push(eq(auditLogs.eventType, eventType));
      }
      if (success !== undefined) {
        conditions.push(eq(auditLogs.success, success));
      }

      const baseQuery = invoker
        .select()
        .from(auditLogs)
        .where(and(...conditions))
        .limit(limit)
        .offset(offset);

      if (descending) {
        return baseQuery.orderBy(desc(auditLogs.createdAt));
      }

      return baseQuery;
    },

    /**
     * Find audit logs by realm ID with pagination
     * Security: This ensures users can only access audit logs from their own realm
     *
     * @param realmId - Realm ID
     * @param options - Query options (pagination, filters)
     * @param tx - Optional transaction client
     * @returns Array of audit logs
     */
    async findByRealmId(
      realmId: string,
      options: FindAuditLogsOptions = {},
      tx?: DbClient
    ): Promise<AuditLog[]> {
      const invoker = tx ?? defaultDb;
      const {
        limit = 50,
        offset = 0,
        descending = true,
        eventType,
        success,
      } = options;

      const conditions = [eq(users.realmId, realmId)];
      if (eventType !== undefined) {
        conditions.push(eq(auditLogs.eventType, eventType));
      }
      if (success !== undefined) {
        conditions.push(eq(auditLogs.success, success));
      }

      const baseQuery = invoker
        .select({ auditLog: auditLogs })
        .from(auditLogs)
        .innerJoin(users, eq(auditLogs.userId, users.id))
        .where(and(...conditions))
        .limit(limit)
        .offset(offset);

      if (descending) {
        const result = await baseQuery.orderBy(desc(auditLogs.createdAt));
        return result.map((row) => row.auditLog);
      }

      const result = await baseQuery;
      return result.map((row) => row.auditLog);
    },

    /**
     * Find audit logs by user ID within a specific realm
     * Security: This ensures users can only access audit logs from their own realm
     *
     * @param realmId - Realm ID
     * @param userId - User ID
     * @param options - Query options (pagination, filters)
     * @param tx - Optional transaction client
     * @returns Array of audit logs
     */
    async findByRealmAndUserId(
      realmId: string,
      userId: string,
      options: FindAuditLogsOptions = {},
      tx?: DbClient
    ): Promise<AuditLog[]> {
      const invoker = tx ?? defaultDb;
      const {
        limit = 50,
        offset = 0,
        descending = true,
        eventType,
        success,
      } = options;

      const conditions = [
        eq(auditLogs.userId, userId),
        eq(users.realmId, realmId),
      ];
      if (eventType !== undefined) {
        conditions.push(eq(auditLogs.eventType, eventType));
      }
      if (success !== undefined) {
        conditions.push(eq(auditLogs.success, success));
      }

      const baseQuery = invoker
        .select({ auditLog: auditLogs })
        .from(auditLogs)
        .innerJoin(users, eq(auditLogs.userId, users.id))
        .where(and(...conditions))
        .limit(limit)
        .offset(offset);

      if (descending) {
        const result = await baseQuery.orderBy(desc(auditLogs.createdAt));
        return result.map((row) => row.auditLog);
      }

      const result = await baseQuery;
      return result.map((row) => row.auditLog);
    },

    /**
     * Find audit logs attributed to a specific agent WITHIN a realm, newest
     * first. This is the query foundation for the future developer-portal
     * "agent activity" view (ADR-007 §2, #186): every entry an agent produced
     * acting on behalf of a user, with the subject (`userId`), delegation chain
     * (`delegationChain`), and scope mode (`scopeMode`) available on each row.
     *
     * Security: REALM-ISOLATED. `client_id` is unique only PER realm
     * (`idx_oauth_clients_realm_client_id_unique` on `(realm_id, client_id)`;
     * the standalone `idx_oauth_clients_client_id` is non-unique), so two
     * realms can each own a client called `agent-a`. Matching the denormalized
     * `actor_client_id` string ALONE would return rows from every realm that
     * owns that `client_id` — a cross-tenant leak. We therefore inner-join
     * `oauth_clients` on the FK and require `realm_id = $realmId`, mirroring the
     * realm guard on `findByRealmId` / `findByRealmAndUserId`.
     *
     * Trade-off: the join is on the `set null` FK (`oauthClientId`), so rows
     * whose client row was later deleted are NOT returned (they have no realm
     * to scope to). For a tenant-scoped activity view excluding such orphaned
     * rows is the safe default — never leak them across realms. The
     * denormalized `actorClientId` column still preserves the attribution on
     * the row itself for any non-realm-scoped administrative query.
     *
     * @param realmId - Realm ID the agent belongs to (isolation boundary)
     * @param actorClientId - The agent's `client_id` string
     * @param options - Query options (pagination, filters)
     * @param tx - Optional transaction client
     * @returns Array of audit logs attributed to the agent in this realm
     */
    async findByRealmAndActorClientId(
      realmId: string,
      actorClientId: string,
      options: FindAuditLogsOptions = {},
      tx?: DbClient
    ): Promise<AuditLog[]> {
      const invoker = tx ?? defaultDb;
      const {
        limit = 50,
        offset = 0,
        descending = true,
        eventType,
        success,
      } = options;

      const conditions = [
        eq(auditLogs.actorClientId, actorClientId),
        eq(oauthClients.realmId, realmId),
      ];
      if (eventType !== undefined) {
        conditions.push(eq(auditLogs.eventType, eventType));
      }
      if (success !== undefined) {
        conditions.push(eq(auditLogs.success, success));
      }

      const baseQuery = invoker
        .select({ auditLog: auditLogs })
        .from(auditLogs)
        .innerJoin(oauthClients, eq(auditLogs.oauthClientId, oauthClients.id))
        .where(and(...conditions))
        .limit(limit)
        .offset(offset);

      if (descending) {
        const result = await baseQuery.orderBy(desc(auditLogs.createdAt));
        return result.map((row) => row.auditLog);
      }

      const result = await baseQuery;
      return result.map((row) => row.auditLog);
    },
  };
}
