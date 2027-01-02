import type { AgentTaskDetail } from '@qauth-labs/shared-validation';
import { and, desc, eq, type InferSelectModel, sql } from 'drizzle-orm';

import type { DbClient } from '../../types';
import type { KeysetPage } from '../../types/repository';
import { agentTokenLedger } from '../schema/agent-token-ledger';
import {
  type AgentNodeEndReason,
  type AgentTreeEndedBy,
  REPLACED_TOKEN_REASON,
} from '../schema/agent-tree-ends';
import { agents } from '../schema/agents';
import { refreshTokens } from '../schema/tokens';

/**
 * What a person reads of their own Authority Trees (ADR-014 §2, ADR-015 Decision 3,
 * #1713), from the ledger. Part of `AgentTokenLedgerRepository`.
 *
 * They give the keys and the scopes of a tree's nodes, for the person whose tree it is
 * and for no log. Beside them only `findPath` does, for a node of the tree (#1724).
 */

type LedgerRow = InferSelectModel<typeof agentTokenLedger>;

/**
 * Where a tree or a node stands: `live` while it can act, `expired` once the last of
 * its tokens has expired, and `ended` when it was revoked.
 */
export type AgentTreeState = 'live' | 'expired' | 'ended';

/** Whose trees to read, and when. */
export interface AgentTreesOf {
  readonly realmId: string;
  readonly userId: string;
  /** The time to judge by what has expired, in epoch ms. */
  readonly now: number;
  /** The realm's `sso_max_lifespan` in seconds, which bounds a refresh family; NULL without one. */
  readonly ssoMaxLifespan: number | null;
}

/** A page of trees: the live ones first, then the newest first. */
export interface AgentTreePage {
  readonly limit: number;
  /** The last tree of the page before. */
  readonly after?: {
    readonly live: boolean;
    readonly startedAt: number;
    readonly treeId: string;
  };
}

/** One tree, as its person sees it. */
export interface AgentTree extends Pick<
  LedgerRow,
  'treeId' | 'clientId' | 'sessionRef'
> {
  /** The agent it is rooted in, when its grant names one. */
  readonly agent: {
    readonly id: string;
    readonly handle: string;
    readonly displayName: string;
  } | null;
  /** `live` also while no token of it works, as long as its refresh token gets a new one. */
  readonly state: AgentTreeState;
  /** As `countLiveNodes` counts them. */
  readonly liveNodes: number;
  /** In epoch ms. */
  readonly startedAt: number;
  /** When it was ended, or the last of its tokens expired, in epoch ms; NULL while it is live. */
  readonly endedAt: number | null;
  /** What the end of its refresh family is reckoned from; NULL without a refresh token that works. */
  readonly refreshFamily: {
    readonly createdAt: number;
    readonly sessionExpiresAt: number | null;
    /** When the refresh token it has now expires. */
    readonly tokenExpiresAt: number;
  } | null;
}

/** The live trees that root in one agent, and when to judge what has expired. */
export interface AgentLiveTreesOf extends Omit<AgentTreesOf, 'userId'> {
  readonly agentId: string;
}

/**
 * One live tree of an agent, as an admin of the realm sees it: what
 * {@link AgentTree} says of it, without the id the agent gave its own session, which is
 * the owner's alone to read, as the keys, scopes and purposes of its nodes are
 * (ADR-014 §2, #1730).
 */
export type AgentLiveTree = Pick<
  AgentTree,
  'treeId' | 'clientId' | 'startedAt' | 'liveNodes' | 'refreshFamily'
>;

/** A token of a node, as the person whose tree it is sees it. */
export type AgentNodeToken = Pick<
  LedgerRow,
  'jti' | 'kind' | 'aud' | 'issuedAt' | 'expiresAt'
>;

/** One node of a tree, as the person whose tree it is sees it. */
export interface AgentTreeNode extends Pick<
  LedgerRow,
  'nodeId' | 'clientId' | 'instanceJkt' | 'scope' | 'depth'
> {
  /** The node that started it; NULL for the root's. Old rows are purged, so it may be a node the tree has no more. */
  readonly parentNodeId: string | null;
  readonly authorizationDetails: readonly AgentTaskDetail[] | null;
  readonly state: AgentTreeState;
  /** In epoch ms. */
  readonly startedAt: number;
  /** When it was ended, or the last of its tokens expired, in epoch ms; NULL while it is live. */
  readonly endedAt: number | null;
  /** By whose hand and why it was ended; NULL when nothing but time did. */
  readonly endedBy: AgentTreeEndedBy | null;
  readonly endReason: AgentNodeEndReason | null;
  /** Its newest tokens, newest first. */
  readonly tokens: readonly AgentNodeToken[];
  /** How many tokens it has in the ledger. */
  readonly tokenCount: number;
}

/** A page of nodes: by depth, then by start. */
export interface AgentNodePage {
  /** The time to judge by what has expired, in epoch ms. */
  readonly now: number;
  readonly limit: number;
  /** How many tokens of each node to read. */
  readonly tokens: number;
  /** The last node of the page before. */
  readonly after?: {
    readonly depth: number;
    readonly startedAt: number;
    readonly nodeId: string;
  };
}

/** A page of a node's tokens, newest first. */
export interface AgentNodeTokenPage {
  readonly limit: number;
  /** The last token of the page before. */
  readonly after?: { readonly issuedAt: number; readonly jti: string };
}

/** Which call of `endTree` or `endTreesOf` to ask about. */
export interface AgentTreeEnded {
  readonly realmId: string;
  readonly treeIds: readonly string[];
  readonly endedBy: AgentTreeEndedBy;
  /** What the call had as `at`. */
  readonly at: number;
}

export interface AgentTreeReads {
  /** A page of the person's trees. */
  pageTrees(
    of: AgentTreesOf,
    page: AgentTreePage,
    tx?: DbClient
  ): Promise<AgentTree[]>;

  /** One tree of the person; `undefined` when they have none by that id. */
  findTree(
    of: AgentTreesOf,
    treeId: string,
    tx?: DbClient
  ): Promise<AgentTree | undefined>;

  /**
   * How many live trees root in each of `agentIds` (#1704), as {@link pageTrees} has
   * a tree live; 0 for one with none. Through the database function
   * `agent_trees_count`, which the admin API may call too.
   */
  countLiveTreesOfAgents(
    of: Omit<AgentTreesOf, 'userId'>,
    agentIds: readonly string[],
    tx?: DbClient
  ): Promise<ReadonlyMap<string, number>>;

  /**
   * A page of the live trees that root in the agent, newest first (#1730), each live as
   * {@link pageTrees} has it. Through the database function `agent_live_sessions`, which
   * the admin API alone may call.
   */
  pageLiveTreesOfAgent(
    of: AgentLiveTreesOf,
    page: KeysetPage,
    tx?: DbClient
  ): Promise<AgentLiveTree[]>;

  /**
   * How many live trees root in the agent, and how many live nodes they have together
   * (#1730). Through `agent_live_totals`, which the admin API alone may call.
   */
  countLiveOfAgent(
    of: AgentLiveTreesOf,
    tx?: DbClient
  ): Promise<{ readonly trees: number; readonly nodes: number }>;

  /** A page of the nodes of a tree of the realm, ID-JAGs among them, and how many it has in all. */
  pageNodes(
    realmId: string,
    treeId: string,
    page: AgentNodePage,
    tx?: DbClient
  ): Promise<{ readonly nodes: AgentTreeNode[]; readonly total: number }>;

  /** A page of the tokens of one node of a tree of the realm. */
  pageNodeTokens(
    realmId: string,
    node: { readonly treeId: string; readonly nodeId: string },
    page: AgentNodeTokenPage,
    tx?: DbClient
  ): Promise<AgentNodeToken[]>;

  /**
   * What a call of `endTree` or `endTreesOf` ended: how many nodes, and when the
   * last of their tokens expires, in epoch ms. Ask it in the transaction of that call.
   */
  describeEnd(
    ended: AgentTreeEnded,
    tx: DbClient
  ): Promise<{
    readonly nodes: number;
    readonly lastExpiresAt: number | null;
  }>;
}

const numberOrNull = (value: string | null): number | null =>
  value === null ? null : Number(value);

/** The realm's `sso_max_lifespan` as the functions of the database take it, in ms. */
const familyLimitOf = (ssoMaxLifespan: number | null): number | null =>
  ssoMaxLifespan === null ? null : ssoMaxLifespan * 1000;

const stateOf = (live: boolean, revokedAt: string | null): AgentTreeState => {
  if (revokedAt !== null) return 'ended';
  return live ? 'live' : 'expired';
};

/** The refresh family a row of a tree tells of; `null` when no refresh token of the tree works. */
const refreshFamilyOf = (row: {
  readonly family_created_at: string | null;
  readonly family_session_expires_at: string | null;
  readonly refresh_expires_at: string;
}): AgentTree['refreshFamily'] =>
  row.family_created_at === null
    ? null
    : {
        createdAt: Number(row.family_created_at),
        sessionExpiresAt: numberOrNull(row.family_session_expires_at),
        tokenExpiresAt: Number(row.refresh_expires_at),
      };

/** The reads of `AgentTokenLedgerRepository` that are its owner's. */
export function createAgentTreeReads(defaultDb: DbClient): AgentTreeReads {
  /**
   * The person's trees: one of them, or a page. Which are live comes from what has
   * not expired yet, which is little, and no row of a tree but its root is read to
   * find or to order them.
   */
  async function readTrees(
    { realmId, userId, now, ssoMaxLifespan }: AgentTreesOf,
    { limit, after, only }: AgentTreePage & { readonly only?: string },
    tx: DbClient
  ): Promise<AgentTree[]> {
    const familyLimit = familyLimitOf(ssoMaxLifespan);
    const ofTree = only === undefined ? sql`` : sql`and "tree_id" = ${only}`;
    const { rows } = await tx.execute<{
      tree_id: string;
      client_id: string;
      session_ref: string | null;
      agent_id: string | null;
      handle: string | null;
      display_name: string | null;
      issued_at: string;
      revoked_at: string | null;
      live: boolean;
      live_nodes: number;
      last_expires_at: string | null;
      family_created_at: string | null;
      family_session_expires_at: string | null;
      refresh_expires_at: string;
    }>(sql`
      with "working" as materialized (
        select "tree_id", "node_id", "kind"
          from ${agentTokenLedger}
         where "realm_id" = ${realmId} and "user_id" = ${userId}
           and "expires_at" > ${now} and "revoked_at" is null ${ofTree}
      ), "family" as materialized (
        -- A family past its end under the realm's limit of today is refused at its next use.
        select "tree_id", max("family_created_at") as "created_at",
               max("family_session_expires_at") as "session_expires_at",
               max("expires_at") as "token_expires_at"
          from ${refreshTokens}
         where "user_id" = ${userId} and "tree_id" is not null
           and not "revoked" and "expires_at" > ${now} ${ofTree}
           and (${familyLimit}::bigint is null
                or least("family_created_at" + ${familyLimit}::bigint, "family_session_expires_at") > ${now})
         group by "tree_id"
      ), "root" as (
        select "tree_id", "client_id", "session_ref", "agent_id", "issued_at", "revoked_at",
               "revoked_at" is null
                 and ("tree_id" in (select "tree_id" from "working")
                      or "tree_id" in (select "tree_id" from "family")) as "live"
          from ${agentTokenLedger}
         where "realm_id" = ${realmId} and "user_id" = ${userId} and "kind" = 'root' ${ofTree}
      ), "page" as (
        select * from "root"
        ${
          after === undefined
            ? sql``
            : sql`where ("live", "issued_at", "tree_id")
                      < (${after.live}::boolean, ${after.startedAt}::bigint, ${after.treeId}::uuid)`
        }
         order by "live" desc, "issued_at" desc, "tree_id" desc
         limit ${limit}
      )
      select "page".*, "agent"."handle", "agent"."display_name",
             "family"."created_at" as "family_created_at",
             "family"."session_expires_at" as "family_session_expires_at",
             "family"."token_expires_at" as "refresh_expires_at",
             (select count(distinct "working"."node_id")::int from "working"
               where "working"."tree_id" = "page"."tree_id" and "working"."kind" <> 'id-jag') as "live_nodes",
             case when not "page"."live" and "page"."revoked_at" is null then
               (select max("token"."expires_at") from ${agentTokenLedger} as "token"
                 where "token"."tree_id" = "page"."tree_id")
             end as "last_expires_at"
        from "page"
        left join "family" on "family"."tree_id" = "page"."tree_id"
        left join ${agents} as "agent"
          on "agent"."id" = "page"."agent_id" and "agent"."realm_id" = ${realmId}
       order by "page"."live" desc, "page"."issued_at" desc, "page"."tree_id" desc
    `);
    return rows.map((row) => ({
      treeId: row.tree_id,
      clientId: row.client_id,
      sessionRef: row.session_ref,
      agent:
        row.agent_id === null ||
        row.handle === null ||
        row.display_name === null
          ? null
          : {
              id: row.agent_id,
              handle: row.handle,
              displayName: row.display_name,
            },
      state: stateOf(row.live, row.revoked_at),
      liveNodes: row.live_nodes,
      startedAt: Number(row.issued_at),
      endedAt: numberOrNull(row.revoked_at ?? row.last_expires_at),
      refreshFamily: refreshFamilyOf(row),
    }));
  }

  return {
    pageTrees: (of, page, tx = defaultDb) => readTrees(of, page, tx),

    async findTree(of, treeId, tx = defaultDb) {
      const [tree] = await readTrees(of, { limit: 1, only: treeId }, tx);
      return tree;
    },

    async countLiveTreesOfAgents(
      { realmId, now, ssoMaxLifespan },
      agentIds,
      tx = defaultDb
    ) {
      const counts = new Map(agentIds.map((id) => [id, 0]));
      if (agentIds.length === 0) return counts;
      const { rows } = await tx.execute<{ agent_id: string; trees: number }>(
        sql`
          select "agent_id", "trees"
            from "agent_trees_count"(
              ${realmId}::uuid, ${sql.param([...agentIds])}::uuid[], ${now}::bigint,
              ${familyLimitOf(ssoMaxLifespan)}::bigint
            )
        `
      );
      for (const { agent_id, trees } of rows) counts.set(agent_id, trees);
      return counts;
    },

    async pageLiveTreesOfAgent(
      { realmId, agentId, now, ssoMaxLifespan },
      { limit, after },
      tx = defaultDb
    ) {
      const { rows } = await tx.execute<{
        tree_id: string;
        client_id: string;
        started_at: string;
        live_nodes: number;
        family_created_at: string | null;
        family_session_expires_at: string | null;
        refresh_expires_at: string;
      }>(sql`
        select * from "agent_live_sessions"(
          ${realmId}::uuid, ${agentId}::uuid, ${now}::bigint,
          ${familyLimitOf(ssoMaxLifespan)}::bigint,
          ${after?.at ?? null}::bigint, ${after?.id ?? null}::uuid, ${limit}::integer
        )
      `);
      return rows.map((row) => ({
        treeId: row.tree_id,
        clientId: row.client_id,
        startedAt: Number(row.started_at),
        liveNodes: row.live_nodes,
        refreshFamily: refreshFamilyOf(row),
      }));
    },

    async countLiveOfAgent(
      { realmId, agentId, now, ssoMaxLifespan },
      tx = defaultDb
    ) {
      const { rows } = await tx.execute<{ trees: number; nodes: number }>(sql`
        select "trees", "nodes" from "agent_live_totals"(
          ${realmId}::uuid, ${agentId}::uuid, ${now}::bigint,
          ${familyLimitOf(ssoMaxLifespan)}::bigint
        )
      `);
      return { trees: rows[0]?.trees ?? 0, nodes: rows[0]?.nodes ?? 0 };
    },

    async pageNodes(
      realmId,
      treeId,
      { now, limit, tokens, after },
      tx = defaultDb
    ) {
      const ofNode = sql`"token"."tree_id" = ${treeId} and "token"."node_id" = "page"."node_id"`;
      // What a node says of itself is in its newest row that is no narrow, as findNode has
      // it: a narrow names its own node as the parent, and may hold less. Once that row is
      // purged, the newest one stands in. An agent narrows as often as it likes, so each
      // is found in the index, and no sort reads every row of the node. A token that the
      // repeat of a refresh replaced says nothing: it is revoked, and its node goes on. The
      // one that replaced it may be of the same second.
      const saysOfNode = sql`${ofNode} and "token"."revoke_reason" is distinct from ${REPLACED_TOKEN_REASON}`;
      const held = sql`"client_id", nullif("parent_node_id", "node_id") as "parent_node_id", "instance_jkt",
                       "scope", "authorization_details", "revoked_at", "revoked_by", "revoke_reason"
                  from ${agentTokenLedger} as "token"`;
      const { rows } = await tx.execute<{
        total: number;
        node_id: string | null;
        depth: number;
        started_at: string;
        last_expires_at: string;
        token_count: number;
        live: boolean;
        client_id: string;
        parent_node_id: string | null;
        instance_jkt: string | null;
        scope: string[];
        authorization_details: AgentTaskDetail[] | null;
        revoked_at: string | null;
        revoked_by: AgentTreeEndedBy | null;
        revoke_reason: AgentNodeEndReason | null;
        tokens: AgentNodeToken[];
      }>(sql`
        with "node" as materialized (
          select "node_id", min("depth") as "depth", min("issued_at") as "started_at",
                 max("expires_at") as "last_expires_at", count(*)::int as "token_count",
                 bool_or("revoked_at" is null and "expires_at" > ${now}) as "live"
            from ${agentTokenLedger}
           where "realm_id" = ${realmId} and "tree_id" = ${treeId}
           group by "node_id"
        ), "page" as (
          select * from "node"
          ${
            after === undefined
              ? sql``
              : sql`where ("depth", "started_at", "node_id")
                        > (${after.depth}::bigint, ${after.startedAt}::bigint, ${after.nodeId}::uuid)`
          }
           order by "depth", "started_at", "node_id"
           limit ${limit}
        )
        select (select count(*)::int from "node") as "total", "page".*, "named".*, "newest"."tokens"
          from (values (1)) as "always" ("one")
          left join "page" on true
          left join lateral (
            (select 0 as "rank", ${held} where ${saysOfNode} and "token"."kind" <> 'narrow'
              order by "token"."issued_at" desc, "token"."jti" desc limit 1)
            union all
            (select 1 as "rank", ${held} where ${saysOfNode}
              order by "token"."issued_at" desc, "token"."jti" desc limit 1)
            order by "rank" limit 1
          ) as "named" on true
          left join lateral (
            select jsonb_agg(
                     jsonb_build_object('jti', "jti", 'kind', "kind", 'aud', "aud",
                                        'issuedAt', "issued_at", 'expiresAt', "expires_at")
                     order by "issued_at" desc, "jti" desc) as "tokens"
              from (
                select "jti", "kind", "aud", "issued_at", "expires_at"
                  from ${agentTokenLedger} as "token"
                 where ${ofNode}
                 order by "token"."issued_at" desc, "token"."jti" desc
                 limit ${tokens}
              ) as "token"
          ) as "newest" on true
         order by "page"."depth", "page"."started_at", "page"."node_id"
      `);
      const nodes: AgentTreeNode[] = [];
      for (const row of rows) {
        // The one row of an empty page has the total alone.
        if (row.node_id === null) continue;
        const state = stateOf(row.live, row.revoked_at);
        nodes.push({
          nodeId: row.node_id,
          parentNodeId: row.parent_node_id,
          clientId: row.client_id,
          instanceJkt: row.instance_jkt,
          depth: row.depth,
          scope: row.scope,
          authorizationDetails: row.authorization_details,
          state,
          startedAt: Number(row.started_at),
          endedAt:
            state === 'live'
              ? null
              : Number(row.revoked_at ?? row.last_expires_at),
          endedBy: row.revoked_by,
          endReason: row.revoke_reason,
          tokens: row.tokens,
          tokenCount: row.token_count,
        });
      }
      return { nodes, total: rows[0]?.total ?? 0 };
    },

    async pageNodeTokens(
      realmId,
      { treeId, nodeId },
      { limit, after },
      tx = defaultDb
    ) {
      const { jti, kind, aud, issuedAt, expiresAt } = agentTokenLedger;
      return tx
        .select({ jti, kind, aud, issuedAt, expiresAt })
        .from(agentTokenLedger)
        .where(
          and(
            eq(agentTokenLedger.realmId, realmId),
            eq(agentTokenLedger.treeId, treeId),
            eq(agentTokenLedger.nodeId, nodeId),
            after &&
              sql`(${issuedAt}, ${jti}) < (${after.issuedAt}::bigint, ${after.jti}::uuid)`
          )
        )
        .orderBy(desc(issuedAt), desc(jti))
        .limit(limit);
    },

    async describeEnd({ realmId, treeIds, endedBy, at }, tx) {
      const { nodeId, expiresAt } = agentTokenLedger;
      const [ended] = await tx
        .select({
          nodes: sql<number>`count(distinct ${nodeId})::int`,
          lastExpiresAt: sql<string | null>`max(${expiresAt})`,
        })
        .from(agentTokenLedger)
        .where(
          and(
            eq(agentTokenLedger.realmId, realmId),
            // One array, not a parameter for each: the protocol takes 65,535.
            sql`${agentTokenLedger.treeId} = any(${sql.param([...treeIds])}::uuid[])`,
            eq(agentTokenLedger.revokedAt, at),
            eq(agentTokenLedger.revokedBy, endedBy)
          )
        );
      return {
        nodes: ended?.nodes ?? 0,
        lastExpiresAt: numberOrNull(ended?.lastExpiresAt ?? null),
      };
    },
  };
}
