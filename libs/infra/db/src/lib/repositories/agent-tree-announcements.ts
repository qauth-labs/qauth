import {
  and,
  asc,
  desc,
  eq,
  gt,
  type InferSelectModel,
  isNull,
  ne,
  sql,
} from 'drizzle-orm';

import type { DbClient } from '../../types';
import { agentTokenLedger } from '../schema/agent-token-ledger';
import { agentTreeEnds } from '../schema/agent-tree-ends';

/**
 * Who has been told of the ends in the Authority Trees (ADR-014 §6, #1736): the
 * rows of `agent_tree_ends` that have no `announced_at` yet. Part of
 * `AgentTokenLedgerRepository`.
 */

type EndRow = InferSelectModel<typeof agentTreeEnds>;

/**
 * The most tokens of an ended node that are named. An agent decides how often it is
 * renewed, and each token is an event for every receiver of the person: no agent may
 * flood them with one end. One that renews as it should has two.
 */
export const ANNOUNCED_NODE_TOKENS = 20;

/** An end nobody was told of yet, by its place in the order of the page. */
export type UnannouncedEnd = Pick<EndRow, 'id' | 'endedAt'>;

/** Which ends to list, a page at a time. */
export interface UnannouncedEndsPage {
  /** One tree of a realm; every tree without it. */
  readonly tree?: { readonly realmId: string; readonly treeId: string };
  /** The trees of one person of a realm; everyone's without it. */
  readonly person?: { readonly realmId: string; readonly userId: string };
  /** The last end of the page before. */
  readonly after?: UnannouncedEnd;
  readonly limit: number;
}

/** An end, as what is told of it needs it. */
export interface AnnouncedEnd extends Pick<
  EndRow,
  | 'realmId'
  | 'treeId'
  | 'userId'
  | 'wholeTree'
  | 'endedBy'
  | 'reason'
  | 'endedAt'
> {
  /**
   * Where a node ended and its tree did not, the `jti` of each token the node was
   * started or renewed with that had not expired, newest first and
   * {@link ANNOUNCED_NODE_TOKENS} at most. Each names the node in the `chain` of what
   * was made from it. The tokens it narrowed for itself are left out: their `chain`
   * names one of these.
   */
  readonly nodeTokens: readonly string[];
}

export interface AgentTreeAnnouncements {
  /** The ends nobody was told of yet, a page at a time, the oldest first. Nothing is locked. */
  listUnannounced(
    page: UnannouncedEndsPage,
    tx?: DbClient
  ): Promise<UnannouncedEnd[]>;

  /**
   * Mark an end as told of `at` a time, in epoch ms, and say what it was. Store its
   * events in the same `tx`: they and the mark commit together, or neither does.
   *
   * @returns `undefined` when another call has marked it, one under way at the same
   *   moment included, or the purge has deleted it
   */
  markAnnounced(
    id: string,
    at: number,
    tx: DbClient
  ): Promise<AnnouncedEnd | undefined>;
}

/** The part of `AgentTokenLedgerRepository` that says who was told of an end. */
export function createAgentTreeAnnouncements(
  defaultDb: DbClient
): AgentTreeAnnouncements {
  return {
    async listUnannounced({ tree, person, after, limit }, tx = defaultDb) {
      const { id, endedAt, announcedAt, realmId, treeId, userId } =
        agentTreeEnds;
      return tx
        .select({ id, endedAt })
        .from(agentTreeEnds)
        .where(
          and(
            isNull(announcedAt),
            tree && and(eq(realmId, tree.realmId), eq(treeId, tree.treeId)),
            person &&
              and(eq(realmId, person.realmId), eq(userId, person.userId)),
            after &&
              sql`(${endedAt}, ${id}) > (${after.endedAt}::bigint, ${after.id}::uuid)`
          )
        )
        .orderBy(asc(endedAt), asc(id))
        .limit(limit);
    },

    async markAnnounced(id, at, tx) {
      // It waits for a call that marks the same end, and then finds it marked.
      const [end] = await tx
        .update(agentTreeEnds)
        .set({ announcedAt: at })
        .where(and(eq(agentTreeEnds.id, id), isNull(agentTreeEnds.announcedAt)))
        .returning();
      if (end === undefined) return undefined;
      const { realmId, treeId, nodeId, endedAt } = end;
      const nodeTokens =
        end.wholeTree || nodeId === null
          ? []
          : await tx
              .select({ jti: agentTokenLedger.jti })
              .from(agentTokenLedger)
              .where(
                and(
                  eq(agentTokenLedger.realmId, realmId),
                  eq(agentTokenLedger.treeId, treeId),
                  eq(agentTokenLedger.nodeId, nodeId),
                  ne(agentTokenLedger.kind, 'narrow'),
                  gt(agentTokenLedger.expiresAt, endedAt)
                )
              )
              .orderBy(
                desc(agentTokenLedger.issuedAt),
                desc(agentTokenLedger.jti)
              )
              .limit(ANNOUNCED_NODE_TOKENS);
      return {
        realmId,
        treeId,
        userId: end.userId,
        wholeTree: end.wholeTree,
        endedBy: end.endedBy,
        reason: end.reason,
        endedAt,
        nodeTokens: nodeTokens.map(({ jti }) => jti),
      };
    },
  };
}
