import {
  and,
  desc,
  eq,
  gt,
  gte,
  inArray,
  type InferInsertModel,
  type InferSelectModel,
  lt,
  ne,
  notExists,
  type SQL,
  sql,
} from 'drizzle-orm';
import { alias } from 'drizzle-orm/pg-core';

import type { DbClient } from '../../types';
import { agentTokenLedger } from '../schema/agent-token-ledger';
import { refreshTokens } from '../schema/tokens';
import { withLongStatement } from './long-statement';
import { returnedRow } from './returned-row';

/** A row of the agent token ledger. */
export type AgentTokenLedgerRow = InferSelectModel<typeof agentTokenLedger>;

/** A new row of the agent token ledger. */
export type NewAgentTokenLedgerRow = InferInsertModel<typeof agentTokenLedger>;

/** What names a node: the key that holds its tokens, in one tree, for one client. */
export interface AgentNodeKey {
  readonly treeId: string;
  /** The thumbprint of the key. A token bound to no key is a node by itself, and is not found by one. */
  readonly instanceJkt: string;
  /** The OAuth `client_id`: a node is joined only by its own client. */
  readonly clientId: string;
}

/** What one batch of a purge of the ledger takes. */
export interface AgentLedgerPurge {
  /** A row whose token expired before this, in epoch ms, is past the retention. */
  readonly expiredBefore: number;
  /** The time to judge by whether a token is still unexpired, in epoch ms. */
  readonly now: number;
  /** The most trees, or rows, one batch deletes. */
  readonly limit: number;
}

/**
 * The agent token ledger (ADR-014 §2, #1672): `agent_token_ledger`.
 *
 * A mint locks its tree's root row first ({@link lockRoot}), then its parent's
 * row ({@link lockByJti}), and inserts in the same transaction. The purges
 * take the root rows' locks too, so none deletes under a mint.
 */
export interface AgentTokenLedgerRepository {
  /**
   * Record a token.
   *
   * @throws Error from the database when the row breaks a rule of the table,
   *   such as a second root of one tree.
   */
  insert(
    row: NewAgentTokenLedgerRow,
    tx?: DbClient
  ): Promise<AgentTokenLedgerRow>;

  /** The realm's row of a token, revoked and expired ones included; `undefined` when the ledger has none. */
  findByJti(
    realmId: string,
    jti: string,
    tx?: DbClient
  ): Promise<AgentTokenLedgerRow | undefined>;

  /** {@link findByJti}, with the row locked until `tx` ends. Lock the tree's root row first. */
  lockByJti(
    realmId: string,
    jti: string,
    tx: DbClient
  ): Promise<AgentTokenLedgerRow | undefined>;

  /** Lock the root row of a tree of the realm until `tx` ends; `undefined` when there is none. */
  lockRoot(
    realmId: string,
    treeId: string,
    tx: DbClient
  ): Promise<AgentTokenLedgerRow | undefined>;

  /**
   * The newest row of the node a key has in a tree, revoked and expired ones
   * included; `undefined` when the key has no node there. Whether to join it
   * or to start a node is safe to decide only under the root's lock.
   */
  findNode(
    realmId: string,
    node: AgentNodeKey,
    tx?: DbClient
  ): Promise<AgentTokenLedgerRow | undefined>;

  /**
   * Delete one batch of the trees that ended: every token of the tree expired
   * before `expiredBefore`, and no unexpired, unrevoked refresh token names it.
   * The rows of a tree go together. `limit` counts trees.
   *
   * @returns how many rows it deleted: 0 when none is left to delete.
   */
  deleteEndedTrees(purge: AgentLedgerPurge): Promise<number>;

  /**
   * Delete one batch of the rows whose token expired before `expiredBefore` in
   * the trees that go on, but no root row, and no row an unexpired one descends
   * from. Every later mint locks the root, and the path above a live token is
   * read for as long as it lives. `limit` counts rows.
   *
   * @returns how many rows it deleted: 0 when none is left to delete.
   */
  deleteOldRows(purge: AgentLedgerPurge): Promise<number>;
}

/** Whether no unexpired token descends from the row's. */
function noUnexpiredDescendant(now: number): SQL {
  return sql`not exists (
    with recursive "below" as (
      select "child"."jti", "child"."expires_at"
        from ${agentTokenLedger} as "child"
       where "child"."parent_jti" = ${agentTokenLedger.jti}
      union
      select "child"."jti", "child"."expires_at"
        from ${agentTokenLedger} as "child"
        join "below" on "child"."parent_jti" = "below"."jti"
    )
    select 1 from "below" where "below"."expires_at" > ${now}
  )`;
}

/**
 * Factory for the repository of the agent token ledger (#1672).
 *
 * @param defaultDb - The database a call without a transaction runs on.
 */
export function createAgentTokenLedgerRepository(
  defaultDb: DbClient
): AgentTokenLedgerRepository {
  const rowOf = (realmId: string, jti: string) =>
    and(eq(agentTokenLedger.realmId, realmId), eq(agentTokenLedger.jti, jti));

  return {
    async insert(row, tx = defaultDb) {
      return returnedRow(
        await tx.insert(agentTokenLedger).values(row).returning(),
        'agentTokenLedger.insert'
      );
    },

    async findByJti(realmId, jti, tx = defaultDb) {
      const [row] = await tx
        .select()
        .from(agentTokenLedger)
        .where(rowOf(realmId, jti));
      return row;
    },

    async lockByJti(realmId, jti, tx) {
      const [row] = await tx
        .select()
        .from(agentTokenLedger)
        .where(rowOf(realmId, jti))
        .for('update');
      return row;
    },

    async lockRoot(realmId, treeId, tx) {
      const [row] = await tx
        .select()
        .from(agentTokenLedger)
        .where(
          and(
            eq(agentTokenLedger.realmId, realmId),
            eq(agentTokenLedger.treeId, treeId),
            eq(agentTokenLedger.kind, 'root')
          )
        )
        .for('update');
      return row;
    },

    async findNode(realmId, { treeId, instanceJkt, clientId }, tx = defaultDb) {
      const [row] = await tx
        .select()
        .from(agentTokenLedger)
        .where(
          and(
            eq(agentTokenLedger.realmId, realmId),
            eq(agentTokenLedger.treeId, treeId),
            eq(agentTokenLedger.instanceJkt, instanceJkt),
            eq(agentTokenLedger.clientId, clientId)
          )
        )
        .orderBy(desc(agentTokenLedger.issuedAt), desc(agentTokenLedger.jti))
        .limit(1);
      return row;
    },

    async deleteEndedTrees({ expiredBefore, now, limit }) {
      // A tree may hold many rows, and they go in one statement.
      return withLongStatement(defaultDb, undefined, async (tx) => {
        const newer = alias(agentTokenLedger, 'newer');
        const ended = and(
          notExists(
            tx
              .select({ one: sql`1` })
              .from(newer)
              .where(
                and(
                  eq(newer.treeId, agentTokenLedger.treeId),
                  gte(newer.expiresAt, expiredBefore)
                )
              )
          ),
          notExists(
            tx
              .select({ one: sql`1` })
              .from(refreshTokens)
              .where(
                and(
                  eq(refreshTokens.treeId, agentTokenLedger.treeId),
                  eq(refreshTokens.revoked, false),
                  gt(refreshTokens.expiresAt, now)
                )
              )
          )
        );
        // SKIP LOCKED: a tree with a mint under way has not ended.
        const roots = await tx
          .select({ treeId: agentTokenLedger.treeId })
          .from(agentTokenLedger)
          .where(
            and(
              eq(agentTokenLedger.kind, 'root'),
              lt(agentTokenLedger.expiresAt, expiredBefore),
              ended
            )
          )
          .orderBy(agentTokenLedger.expiresAt)
          .limit(limit)
          .for('update', { skipLocked: true });
        if (roots.length === 0) return 0;
        // Asked again under the locks: a mint may have committed between the
        // read and its lock.
        const deleted = await tx.delete(agentTokenLedger).where(
          and(
            inArray(
              agentTokenLedger.treeId,
              roots.map(({ treeId }) => treeId)
            ),
            ended
          )
        );
        return deleted.rowCount ?? 0;
      });
    },

    async deleteOldRows({ expiredBefore, now, limit }) {
      return defaultDb.transaction(async (tx) => {
        const root = alias(agentTokenLedger, 'root');
        const old = await tx
          .select({ jti: agentTokenLedger.jti })
          .from(agentTokenLedger)
          .innerJoin(
            root,
            and(eq(root.treeId, agentTokenLedger.treeId), eq(root.kind, 'root'))
          )
          .where(
            and(
              ne(agentTokenLedger.kind, 'root'),
              lt(agentTokenLedger.expiresAt, expiredBefore),
              noUnexpiredDescendant(now)
            )
          )
          .orderBy(agentTokenLedger.expiresAt)
          .limit(limit)
          .for('update', { of: root, skipLocked: true });
        if (old.length === 0) return 0;
        // Asked again under the roots' locks, as above.
        const deleted = await tx.delete(agentTokenLedger).where(
          and(
            inArray(
              agentTokenLedger.jti,
              old.map(({ jti }) => jti)
            ),
            noUnexpiredDescendant(now)
          )
        );
        return deleted.rowCount ?? 0;
      });
    },
  };
}
