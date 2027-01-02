import {
  and,
  desc,
  eq,
  inArray,
  type InferInsertModel,
  type InferSelectModel,
  lt,
  type SQL,
  sql,
} from 'drizzle-orm';

import type { DbClient } from '../../types';
import { agentActions } from '../schema/agent-actions';
import { agentTokenLedger } from '../schema/agent-token-ledger';
import { withLongStatement } from './long-statement';

/** An action of an agent, as somebody reported it. */
export type AgentActionRow = InferSelectModel<typeof agentActions>;

/**
 * A report to store. What QAuth says itself is left out: the tree, the agent and
 * the person come from the ledger, and the time it was received from the database.
 */
export type NewAgentAction = Omit<
  InferInsertModel<typeof agentActions>,
  'id' | 'treeId' | 'agentId' | 'userId' | 'receivedAt'
>;

/**
 * What became of a report: stored, there already, or about a token that the realm's
 * ledger does not have, and then not stored.
 */
export type AgentActionInsertion = 'stored' | 'duplicate' | 'unknown_subject';

/** A page of actions, those received last first. */
export interface AgentActionPage {
  readonly limit: number;
  /** The last action of the page before. */
  readonly after?: Pick<AgentActionRow, 'receivedAt' | 'id'>;
}

/**
 * What agents did, as others report it (`agent_actions`, ADR-014 §7, #1678).
 *
 * It takes a report as it is: whether who sent it may report on the token, and
 * whether the event keeps its own rules, is for the caller to check before. The
 * actions of a tree are deleted with the tree, by the ledger's `deleteEndedTrees`.
 */
export interface AgentActionsRepository {
  /**
   * Store a report, once for each transmitter, signer and `setJti` of the realm. The
   * token may have expired or been revoked.
   *
   * It waits for no mint, end or purge of the tree, and holds none up. So a report
   * that comes in the moment its tree is purged may stay behind the tree, until
   * {@link deleteOld} takes it.
   */
  insert(report: NewAgentAction, tx?: DbClient): Promise<AgentActionInsertion>;

  /** A page of what was done in a tree of the realm. */
  pageByTree(
    realmId: string,
    treeId: string,
    page: AgentActionPage,
    tx?: DbClient
  ): Promise<AgentActionRow[]>;

  /** A page of what was done in the realm. */
  pageByRealm(
    realmId: string,
    page: AgentActionPage,
    tx?: DbClient
  ): Promise<AgentActionRow[]>;

  /**
   * Delete one batch of the actions received before `receivedBefore`, in epoch ms,
   * whether their tree goes on or not.
   *
   * @returns how many it deleted: 0 when none is left to delete.
   */
  deleteOld(purge: {
    readonly receivedBefore: number;
    readonly limit: number;
  }): Promise<number>;
}

const UUID_PATTERN =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** The database's clock, one for every node that stores a report. */
const NOW_MS = sql<number>`(extract(epoch from clock_timestamp()) * 1000)::bigint`;

/**
 * Factory for the repository of the agents' actions (#1678).
 *
 * @param defaultDb - The database a call without a transaction runs on.
 */
export function createAgentActionsRepository(
  defaultDb: DbClient
): AgentActionsRepository {
  const { realmId, treeId, receivedAt, id } = agentActions;

  const pageOf = (
    of: SQL | undefined,
    { limit, after }: AgentActionPage,
    invoker: DbClient
  ) =>
    invoker
      .select()
      .from(agentActions)
      .where(
        and(
          of,
          after &&
            sql`(${receivedAt}, ${id}) < (${after.receivedAt}::bigint, ${after.id}::uuid)`
        )
      )
      .orderBy(desc(receivedAt), desc(id))
      .limit(limit);

  return {
    async insert(report, tx = defaultDb) {
      // The `jti` of an event is any text, and a token's is a UUID.
      if (!UUID_PATTERN.test(report.subjectJti)) return 'unknown_subject';
      // Without a lock: the root's row is what every mint and every end of the tree
      // locks, and whoever sends reports one after another could hold them off.
      const [subject] = await tx
        .select({
          treeId: agentTokenLedger.treeId,
          agentId: agentTokenLedger.agentId,
          userId: agentTokenLedger.userId,
        })
        .from(agentTokenLedger)
        .where(
          and(
            eq(agentTokenLedger.realmId, report.realmId),
            eq(agentTokenLedger.jti, report.subjectJti)
          )
        );
      if (subject === undefined) return 'unknown_subject';
      const { rowCount } = await tx
        .insert(agentActions)
        // The ledger's last, so that nothing a caller adds stands before it.
        .values({ ...report, ...subject, receivedAt: NOW_MS })
        .onConflictDoNothing({
          target: [
            realmId,
            agentActions.transmitterClientId,
            agentActions.signerJkt,
            agentActions.setJti,
          ],
        });
      return rowCount === 1 ? 'stored' : 'duplicate';
    },

    pageByTree: (ofRealm, ofTree, page, tx = defaultDb) =>
      pageOf(and(eq(realmId, ofRealm), eq(treeId, ofTree)), page, tx),

    pageByRealm: (ofRealm, page, tx = defaultDb) =>
      pageOf(eq(realmId, ofRealm), page, tx),

    async deleteOld({ receivedBefore, limit }) {
      return withLongStatement(defaultDb, undefined, async (tx) => {
        const old = tx
          .select({ id })
          .from(agentActions)
          .where(lt(receivedAt, receivedBefore))
          .orderBy(receivedAt)
          .limit(limit);
        const { rowCount } = await tx
          .delete(agentActions)
          .where(inArray(id, old));
        return rowCount ?? 0;
      });
    },
  };
}
