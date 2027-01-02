import {
  and,
  asc,
  countDistinct,
  desc,
  eq,
  gt,
  gte,
  inArray,
  type InferInsertModel,
  type InferSelectModel,
  isNotNull,
  isNull,
  lt,
  ne,
  notExists,
  type SQL,
  sql,
} from 'drizzle-orm';
import { alias } from 'drizzle-orm/pg-core';

import type { DbClient } from '../../types';
import { agentActions } from '../schema/agent-actions';
import { agentTokenLedger } from '../schema/agent-token-ledger';
import {
  type AgentNodeEndReason,
  type AgentTreeEndedBy,
  agentTreeEnds,
  REPLACED_TOKEN_REASON,
} from '../schema/agent-tree-ends';
import type { AgentMode } from '../schema/enums';
import { refreshTokens } from '../schema/tokens';
import {
  type AgentTreeAnnouncements,
  createAgentTreeAnnouncements,
} from './agent-tree-announcements';
import { type AgentTreeReads, createAgentTreeReads } from './agent-tree-reads';
import { allowLongStatement, withLongStatement } from './long-statement';
import { returnedRow } from './returned-row';

/** A row of the agent token ledger. */
export type AgentTokenLedgerRow = InferSelectModel<typeof agentTokenLedger>;

/** A new row of the agent token ledger. */
export type NewAgentTokenLedgerRow = InferInsertModel<typeof agentTokenLedger>;

/** What names a node: the key that holds its tokens, in one tree. */
export interface AgentNodeKey {
  readonly treeId: string;
  /** The thumbprint of the key. A token bound to no key is a node by itself, and is not found by one. */
  readonly instanceJkt: string;
}

/** The node a key has in a tree, as the rows of its tokens say. */
export interface AgentNode extends Pick<
  AgentTokenLedgerRow,
  'nodeId' | 'clientId' | 'parentNodeId' | 'depth'
> {
  /**
   * Whether any of its tokens was revoked: revoking a node revokes all it has
   * (ADR-014 §6). One that the repeat of a refresh replaced does not count (#1729).
   */
  readonly revoked: boolean;
  /** When the last of its tokens expires, in epoch ms. */
  readonly expiresAt: number;
}

/** A token that another one comes from. */
export interface AgentTokenAncestor extends Pick<
  AgentTokenLedgerRow,
  'jti' | 'clientId' | 'instanceJkt' | 'scope'
> {
  /** In epoch ms. */
  readonly issuedAt: number;
}

/** Where a token stands in its tree: what its row says, and the tokens it comes from. */
export interface AgentTokenPath extends Pick<
  AgentTokenLedgerRow,
  'nodeId' | 'parentJti' | 'depth' | 'revokedAt' | 'agentId'
> {
  /** Root first, without the token itself: none for a root or a refresh, which have no parent. */
  readonly ancestors: readonly AgentTokenAncestor[];
  /** The nodes the token is in or below, each once: the root's first, its own last (#1712). */
  readonly nodeIds: readonly string[];
  /**
   * How many times in a row its node narrowed to get it, this token included: 0
   * for one the node was started, renewed or refreshed with (ADR-014 §4, #1700).
   */
  readonly narrows: number;
}

/** What ends in a tree, by whose hand and why (ADR-014 §6, #1702). */
export interface AgentTreeEnding {
  readonly realmId: string;
  readonly treeId: string;
  /** The node that ends with everything below it. Without one, or with the root's, the whole tree ends. */
  readonly nodeId?: string;
  /** The token the caller named, for the record. */
  readonly jti?: string;
  readonly endedBy: AgentTreeEndedBy;
  readonly reason: AgentNodeEndReason;
  /** When it ends, in epoch ms; now unless it says otherwise. */
  readonly at?: number;
}

/** A client whose change would end nodes of its own (ADR-015 Decision 2, #1725), and which of them. */
export interface AgentClientEnding {
  readonly clientId: string;
  /**
   * The highest agent mode the client keeps, `'none'` when it keeps none: the nodes
   * that hold a higher one would end. NULL when the client goes: every node would.
   */
  readonly keeps: AgentMode | 'none' | null;
}

/** The end of several trees at once, by whose hand and why. */
interface TreesEnding extends Pick<
  AgentTreeEnding,
  'realmId' | 'endedBy' | 'reason'
> {
  /** When they end, in epoch ms, and what has expired by then. */
  readonly at: number;
}

/** The end of every tree of one person (ADR-014 §6, #1727). */
export interface AgentTreesEnding extends TreesEnding {
  readonly userId: string;
}

/** The end of every live tree that roots in one agent (ADR-014 §13, #1704). */
export interface TreesOfAgentEnding extends TreesEnding {
  readonly agentId: string;
}

/** What the end of several trees at once ended. */
export interface EndedAgentTrees {
  readonly trees: number;
  readonly nodes: number;
  /** When the last of their tokens expires, in epoch ms; `null` when nothing ended. */
  readonly lastExpiresAt: number | null;
}

/** A revoked token that has not expired: what the denylist needs of it. */
export type RevokedAgentToken = Pick<
  AgentTokenLedgerRow,
  'jti' | 'realmId' | 'clientId' | 'expiresAt'
>;

/** Which revoked tokens to read, a page at a time. */
export interface RevokedAgentTokensPage {
  /** The time to judge by whether a token is still unexpired, in epoch ms. */
  readonly now: number;
  /** One tree of a realm; every tree without it. */
  readonly tree?: { readonly realmId: string; readonly treeId: string };
  /** The trees of one person of a realm; everyone's without it. */
  readonly person?: { readonly realmId: string; readonly userId: string };
  /** The last token of the page before. */
  readonly after?: Pick<RevokedAgentToken, 'expiresAt' | 'jti'>;
  readonly limit: number;
}

/** Which revoked tokens of one agent to read, a page at a time. */
export interface RevokedTokensOfAgentPage extends Pick<
  RevokedAgentTokensPage,
  'now' | 'after' | 'limit'
> {
  readonly agent: { readonly realmId: string; readonly agentId: string };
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
 * The agent token ledger (ADR-014 §2, #1672): `agent_token_ledger`, and the
 * record of what ended in it, `agent_tree_ends` (#1702).
 *
 * A mint locks its tree's root row first ({@link lockRoot}), then its parent's
 * row ({@link lockByJti}), and inserts in the same transaction. The repeat of a
 * refresh revokes the token it replaces there ({@link revokeUnusedRefresh}). An end
 * ({@link endTree}) and the purges take the root rows' locks too, so none ends or
 * deletes under a mint. What a person reads of their own trees is in
 * `agent-tree-reads.ts`, and who was told of an end in `agent-tree-announcements.ts`.
 */
export interface AgentTokenLedgerRepository
  extends AgentTreeReads, AgentTreeAnnouncements {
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

  /**
   * Where the realm's token stands in its tree, revoked and expired ones
   * included, read in one query; `undefined` when the ledger has no row of it.
   *
   * It follows `parent_jti` up to the token with no parent and cuts nothing:
   * how long the path may get is for the mints to say.
   *
   * The keys and the scopes of the tokens above are for a node of the tree alone
   * (ADR-014 §2, #1724): whoever answers somebody else leaves them out.
   */
  findPath(
    realmId: string,
    jti: string,
    tx?: DbClient
  ): Promise<AgentTokenPath | undefined>;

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

  /** The root row of a tree of the realm, not locked; `undefined` when there is none. */
  findRoot(
    realmId: string,
    treeId: string,
    tx?: DbClient
  ): Promise<AgentTokenLedgerRow | undefined>;

  /**
   * The node a key has in a tree, whoever its client is, revoked and expired
   * ones included; `undefined` when the key has none there. Whether to join it
   * or to start a node is safe to decide only under the root's lock. An ID-JAG
   * is no token of a node: it is a leaf of its own, whatever key its request
   * proved.
   */
  findNode(
    realmId: string,
    node: AgentNodeKey,
    tx?: DbClient
  ): Promise<AgentNode | undefined>;

  /**
   * How many nodes of a tree of the realm have a token that is neither revoked
   * nor expired at `now` (epoch ms), the root's among them. ID-JAGs are left
   * out, as in {@link findNode}. Exact only under the root's lock.
   */
  countLiveNodes(
    realmId: string,
    treeId: string,
    now: number,
    tx?: DbClient
  ): Promise<number>;

  /**
   * End a node with everything below it, or the whole tree, whose refresh tokens
   * end with it (ADR-014 §6, #1702): the database function `agent_tree_end`. It
   * records the end in `agent_tree_ends`.
   *
   * Hold the person's token lock exclusively first
   * (`refreshTokens.lockForRevocation`), in a READ COMMITTED transaction. The
   * denylist is the caller's to write, after `tx` has committed.
   *
   * @returns how many tokens it marked revoked: 0 when all of it had ended
   *   before, or the realm has no such tree or node.
   */
  endTree(ending: AgentTreeEnding, tx: DbClient): Promise<number>;

  /**
   * How many live nodes of the realm the changes of `clients` would end together,
   * each with what is below it (#1725): the database function `agent_nodes_ending`,
   * which the admin role may ask, and which finds them as the triggers that end
   * them do. ID-JAGs are left out, as in {@link countLiveNodes}.
   */
  countNodesEnding(
    realmId: string,
    clients: readonly AgentClientEnding[],
    tx?: DbClient
  ): Promise<number>;

  /**
   * {@link endTree} for every tree of a person that is live (ADR-014 §6, #1727), one
   * after the other by `tree_id`, so that two such ends do not wait for each other.
   * Hold the same lock. A tree that ran out before is left as it is.
   */
  endTreesOf(ending: AgentTreesEnding, tx: DbClient): Promise<EndedAgentTrees>;

  /**
   * {@link endTree} for every live tree that roots in one agent, one after the other
   * by `tree_id` (ADR-014 §13, #1704): the database function `agent_trees_end`, since
   * the admin API calls it too and reads nothing of the ledger.
   *
   * Hold the agent's row first (`agents.lockOwned`, `agents.lock`), so that no root of
   * it starts meanwhile; then the token lock of its owner, exclusively
   * (`refreshTokens.lockForRevocation`), and those of the clients
   * (`refreshTokens.lockClientsOfAgentForRevocation`). A READ COMMITTED transaction, as there.
   */
  endTreesOfAgent(
    ending: TreesOfAgentEnding,
    tx: DbClient
  ): Promise<EndedAgentTrees>;

  /**
   * The realm's row of a token that a refresh issued and that nothing has come of
   * (ADR-015 Decision 2, #1729): it is not revoked, and no token was made from it.
   * `undefined` for every other token. Whether the client or anyone else called a
   * resource with it is not known here.
   */
  findUnusedRefresh(
    realmId: string,
    jti: string,
    tx?: DbClient
  ): Promise<AgentTokenLedgerRow | undefined>;

  /**
   * Revoke the token that {@link findUnusedRefresh} finds, as the one that the
   * repeat of its refresh replaces: its row alone, with no record in
   * `agent_tree_ends`, since its node goes on.
   *
   * Lock the tree's root row first ({@link lockRoot}): no mint can then make a
   * token from it between the question and the write.
   *
   * @returns whether it did; `false` when the token is not such a one any more.
   */
  revokeUnusedRefresh(
    realmId: string,
    jti: string,
    tx: DbClient
  ): Promise<boolean>;

  /**
   * The revoked tokens that have not expired, a page at a time, the first to
   * expire first: those that belong on the denylist.
   */
  listRevoked(
    page: RevokedAgentTokensPage,
    tx?: DbClient
  ): Promise<RevokedAgentToken[]>;

  /**
   * {@link listRevoked} for the trees of one agent (#1704), through the database
   * function `agent_tokens_revoked`, which the admin API may call.
   */
  listRevokedOfAgent(
    page: RevokedTokensOfAgentPage,
    tx?: DbClient
  ): Promise<RevokedAgentToken[]>;

  /**
   * Delete one batch of the trees that ended: every token of the tree expired
   * before `expiredBefore`, and no unexpired, unrevoked refresh token names it.
   * The rows of a tree go together, and with them what was reported of it
   * (`agent_actions`, #1678). `limit` counts trees.
   *
   * @returns how many rows of the ledger it deleted: 0 when none is left to delete.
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

  /**
   * Delete one batch of the records in `agent_tree_ends` from before
   * `expiredBefore`, announced or not.
   *
   * @returns how many it deleted: 0 when none is left to delete.
   */
  deleteOldEnds(
    purge: Pick<AgentLedgerPurge, 'expiredBefore' | 'limit'>
  ): Promise<number>;
}

/**
 * How long a refresh may still be under way with a token that has expired by now, in
 * milliseconds: it checks that before it signs, and then uses whatever is not revoked.
 */
const REFRESH_UNDER_WAY_MS = 60_000;

/**
 * The CTE `kept`: the `jti` of every row past the retention that an unexpired
 * one descends from, in `trees` or in every tree. `needed`, the path above
 * each unexpired row, is walked up once: a client may narrow its token over and
 * over, and a walk down from each old row would read the same long chain for
 * every row of it. Of that path `kept` holds the few old rows, materialized, so
 * that no plan compares each old row with every live one.
 */
function withKeptRows(
  { expiredBefore, now }: Pick<AgentLedgerPurge, 'expiredBefore' | 'now'>,
  trees?: readonly string[]
): SQL {
  const inTrees =
    trees === undefined
      ? sql``
      : sql`and "tree_id" = any(${sql.param(trees)}::uuid[])`;
  return sql`with recursive "needed" as (
    select "parent_jti" as "jti" from ${agentTokenLedger}
     where "expires_at" > ${now} and "parent_jti" is not null ${inTrees}
    union
    select "above"."parent_jti"
      from "needed" join ${agentTokenLedger} as "above" on "above"."jti" = "needed"."jti"
     where "above"."parent_jti" is not null
  ), "kept" as materialized (
    select "row"."jti"
      from "needed" join ${agentTokenLedger} as "row" on "row"."jti" = "needed"."jti"
     where "row"."expires_at" < ${expiredBefore}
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
  const ofTree = (realmId: string, treeId: string) =>
    and(
      eq(agentTokenLedger.realmId, realmId),
      eq(agentTokenLedger.treeId, treeId)
    );
  const rootOf = (realmId: string, treeId: string) =>
    and(ofTree(realmId, treeId), eq(agentTokenLedger.kind, 'root'));
  const ofPerson = (realmId: string, userId: string) =>
    and(
      eq(agentTokenLedger.realmId, realmId),
      eq(agentTokenLedger.userId, userId)
    );
  const unusedRefreshOf = (realmId: string, jti: string, invoker: DbClient) => {
    const made = alias(agentTokenLedger, 'made');
    return and(
      rowOf(realmId, jti),
      eq(agentTokenLedger.kind, 'refresh'),
      isNull(agentTokenLedger.revokedAt),
      notExists(
        invoker
          .select({ one: sql`1` })
          .from(made)
          .where(eq(made.parentJti, jti))
      )
    );
  };

  const reads = createAgentTreeReads(defaultDb);

  return {
    ...reads,
    ...createAgentTreeAnnouncements(defaultDb),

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

    async findPath(realmId, jti, tx = defaultDb) {
      const { rows } = await tx.execute<{
        jti: string;
        node_id: string;
        parent_jti: string | null;
        kind: AgentTokenLedgerRow['kind'];
        client_id: string;
        instance_jkt: string | null;
        scope: string[];
        depth: number;
        issued_at: string;
        revoked_at: string | null;
        agent_id: string | null;
      }>(sql`
        with recursive "path" as (
          select "jti", "node_id", "parent_jti", "kind", "client_id", "instance_jkt", "scope",
                 "depth", "issued_at", "revoked_at", "agent_id", 0 as "above"
            from ${agentTokenLedger}
           where "realm_id" = ${realmId} and "jti" = ${jti}
          union all
          select "parent"."jti", "parent"."node_id", "parent"."parent_jti", "parent"."kind",
                 "parent"."client_id", "parent"."instance_jkt", "parent"."scope",
                 "parent"."depth", "parent"."issued_at", "parent"."revoked_at",
                 "parent"."agent_id", "path"."above" + 1
            from "path" join ${agentTokenLedger} as "parent" on "parent"."jti" = "path"."parent_jti"
           where "parent"."realm_id" = ${realmId}
        )
        select "jti", "node_id", "parent_jti", "kind", "client_id", "instance_jkt", "scope",
               "depth", "issued_at", "revoked_at", "agent_id"
          from "path" order by "above" desc
      `);
      const token = rows.at(-1);
      if (token === undefined) return undefined;
      const started = rows
        .map(({ kind }) => kind === 'narrow')
        .lastIndexOf(false);
      return {
        nodeId: token.node_id,
        parentJti: token.parent_jti,
        depth: token.depth,
        revokedAt: token.revoked_at === null ? null : Number(token.revoked_at),
        agentId: token.agent_id,
        ancestors: rows.slice(0, -1).map((row) => ({
          jti: row.jti,
          clientId: row.client_id,
          instanceJkt: row.instance_jkt,
          scope: row.scope,
          issuedAt: Number(row.issued_at),
        })),
        nodeIds: [...new Set(rows.map((row) => row.node_id))],
        narrows: rows.length - 1 - started,
      };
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
        .where(rootOf(realmId, treeId))
        .for('update');
      return row;
    },

    async findRoot(realmId, treeId, tx = defaultDb) {
      const [row] = await tx
        .select()
        .from(agentTokenLedger)
        .where(rootOf(realmId, treeId));
      return row;
    },

    async findNode(realmId, { treeId, instanceJkt }, tx = defaultDb) {
      const { revokedAt, revokeReason, expiresAt, kind } = agentTokenLedger;
      const [node] = await tx
        .select({
          nodeId: agentTokenLedger.nodeId,
          clientId: agentTokenLedger.clientId,
          parentNodeId: agentTokenLedger.parentNodeId,
          depth: agentTokenLedger.depth,
          // Of every token of the key, though one row is returned.
          revoked: sql<boolean>`bool_or(${revokedAt} is not null
            and ${revokeReason} is distinct from ${REPLACED_TOKEN_REASON}) over ()`,
          expiresAt: sql`max(${expiresAt}) over ()`.mapWith(Number),
        })
        .from(agentTokenLedger)
        .where(
          and(
            ofTree(realmId, treeId),
            eq(agentTokenLedger.instanceJkt, instanceJkt),
            ne(kind, 'id-jag')
          )
        )
        // A narrow's parent is in its own node, so its row does not say whose
        // child the node is: one that came into the node from above does.
        .orderBy(
          sql`${kind} = 'narrow'`,
          desc(agentTokenLedger.issuedAt),
          desc(agentTokenLedger.jti)
        )
        .limit(1);
      return node;
    },

    async countLiveNodes(realmId, treeId, now, tx = defaultDb) {
      const [row] = await tx
        .select({ nodes: countDistinct(agentTokenLedger.nodeId) })
        .from(agentTokenLedger)
        .where(
          and(
            ofTree(realmId, treeId),
            isNull(agentTokenLedger.revokedAt),
            gt(agentTokenLedger.expiresAt, now),
            ne(agentTokenLedger.kind, 'id-jag')
          )
        );
      return row?.nodes ?? 0;
    },

    async endTree(
      { realmId, treeId, nodeId, jti, endedBy, reason, at = Date.now() },
      tx
    ) {
      // An agent decides how many rows its tree has: nothing counts its narrows.
      // So no limit meant for a request may keep the tree from ending, nor a purge
      // that holds its root.
      await allowLongStatement(tx);
      const { rows } = await tx.execute<{ marked: number }>(sql`
        select "agent_tree_end"(
          ${realmId}::uuid, ${treeId}::uuid, ${nodeId ?? null}::uuid, ${jti ?? null}::uuid,
          ${endedBy}::text, ${reason}::text, ${at}::bigint
        ) as "marked"
      `);
      return returnedRow(rows, 'agentTokenLedger.endTree').marked;
    },

    async countNodesEnding(realmId, clients, tx = defaultDb) {
      if (clients.length === 0) return 0;
      const { rows } = await tx.execute<{ nodes: number }>(
        sql`select "agent_nodes_ending"(${realmId}::uuid,
              ${sql.param(clients.map(({ clientId }) => clientId))}::text[],
              ${sql.param(clients.map(({ keeps }) => keeps))}::text[]) as "nodes"`
      );
      return returnedRow(rows, 'agentTokenLedger.countNodesEnding').nodes;
    },

    async endTreesOf({ realmId, userId, endedBy, reason, at }, tx) {
      await allowLongStatement(tx);
      // A materialized CTE is read in its order, and the function is called for each
      // row as it is read.
      const { rows } = await tx.execute<{
        tree_id: string;
        marked: number;
      }>(sql`
        with "live" as materialized (
          select "tree_id" from ${agentTokenLedger}
           where "realm_id" = ${realmId} and "user_id" = ${userId}
             and "expires_at" > ${at} and "revoked_at" is null
          union
          select "tree_id" from ${refreshTokens}
           where "user_id" = ${userId} and "tree_id" is not null
             and not "revoked" and "expires_at" > ${at - REFRESH_UNDER_WAY_MS}
           order by "tree_id"
        )
        select "tree_id",
               "agent_tree_end"(
                 ${realmId}::uuid, "tree_id", null, null,
                 ${endedBy}::text, ${reason}::text, ${at}::bigint
               ) as "marked"
          from "live"
      `);
      const treeIds = rows
        .filter(({ marked }) => marked > 0)
        .map((row) => row.tree_id);
      return {
        trees: treeIds.length,
        ...(await reads.describeEnd({ realmId, treeIds, endedBy, at }, tx)),
      };
    },

    async endTreesOfAgent({ realmId, agentId, endedBy, reason, at }, tx) {
      await allowLongStatement(tx);
      const { rows } = await tx.execute<{
        trees: number;
        nodes: number;
        last_expires_at: string | null;
      }>(sql`
        select "trees", "nodes", "last_expires_at"
          from "agent_trees_end"(
            ${realmId}::uuid, ${agentId}::uuid, ${endedBy}::text, ${reason}::text, ${at}::bigint
          )
      `);
      const { trees, nodes, last_expires_at } = returnedRow(
        rows,
        'agentTokenLedger.endTreesOfAgent'
      );
      return {
        trees,
        nodes,
        lastExpiresAt:
          last_expires_at === null ? null : Number(last_expires_at),
      };
    },

    async findUnusedRefresh(realmId, jti, tx = defaultDb) {
      const [row] = await tx
        .select()
        .from(agentTokenLedger)
        .where(unusedRefreshOf(realmId, jti, tx));
      return row;
    },

    async revokeUnusedRefresh(realmId, jti, tx) {
      const { rowCount } = await tx
        .update(agentTokenLedger)
        .set({
          revokedAt: Date.now(),
          revokedBy: 'system',
          revokeReason: REPLACED_TOKEN_REASON,
        })
        .where(unusedRefreshOf(realmId, jti, tx));
      return rowCount === 1;
    },

    async listRevoked({ now, tree, person, after, limit }, tx = defaultDb) {
      const { jti, realmId, clientId, expiresAt, revokedAt } = agentTokenLedger;
      return tx
        .select({ jti, realmId, clientId, expiresAt })
        .from(agentTokenLedger)
        .where(
          and(
            isNotNull(revokedAt),
            gt(expiresAt, now),
            tree && ofTree(tree.realmId, tree.treeId),
            person && ofPerson(person.realmId, person.userId),
            after &&
              sql`(${expiresAt}, ${jti}) > (${after.expiresAt}::bigint, ${after.jti}::uuid)`
          )
        )
        .orderBy(asc(expiresAt), asc(jti))
        .limit(limit);
    },

    async listRevokedOfAgent(
      { now, agent: { realmId, agentId }, after, limit },
      tx = defaultDb
    ) {
      const { rows } = await tx.execute<{
        jti: string;
        client_id: string;
        expires_at: string;
      }>(sql`
        select "jti", "client_id", "expires_at"
          from "agent_tokens_revoked"(
            ${realmId}::uuid, ${agentId}::uuid, ${now}::bigint,
            ${after?.expiresAt ?? null}::bigint, ${after?.jti ?? null}::uuid, ${limit}::integer
          )
         order by "expires_at", "jti"
      `);
      return rows.map((row) => ({
        jti: row.jti,
        realmId,
        clientId: row.client_id,
        expiresAt: Number(row.expires_at),
      }));
    },

    async deleteEndedTrees({ expiredBefore, now, limit }) {
      // A tree may hold many rows, and they go in one statement.
      return withLongStatement(defaultDb, undefined, async (tx) => {
        const newer = alias(agentTokenLedger, 'newer');
        // Asked of a root row alone: it reads every row of an ended tree.
        const rootOfEnded = and(
          eq(agentTokenLedger.kind, 'root'),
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
        const locked = await tx
          .select({ treeId: agentTokenLedger.treeId })
          .from(agentTokenLedger)
          .where(
            and(lt(agentTokenLedger.expiresAt, expiredBefore), rootOfEnded)
          )
          .orderBy(agentTokenLedger.expiresAt)
          .limit(limit)
          .for('update', { skipLocked: true });
        if (locked.length === 0) return 0;
        // Asked again under the locks: a mint may have committed between the
        // read and its lock. In a statement of its own, so that no plan asks
        // it of each row the next one deletes.
        const ended = await tx
          .select({ treeId: agentTokenLedger.treeId })
          .from(agentTokenLedger)
          .where(
            and(
              inArray(
                agentTokenLedger.treeId,
                locked.map(({ treeId }) => treeId)
              ),
              rootOfEnded
            )
          );
        const trees = ended.map(({ treeId }) => treeId);
        const deleted = await tx
          .delete(agentTokenLedger)
          .where(inArray(agentTokenLedger.treeId, trees));
        // After the tokens, without which no later report is stored. One that had
        // found its token before may be missed here, and goes by its own age.
        await tx
          .delete(agentActions)
          .where(inArray(agentActions.treeId, trees));
        return deleted.rowCount ?? 0;
      });
    },

    async deleteOldRows({ expiredBefore, now, limit }) {
      return withLongStatement(defaultDb, undefined, async (tx) => {
        const { rows: old } = await tx.execute<{
          jti: string;
          tree_id: string;
        }>(sql`
          ${withKeptRows({ expiredBefore, now })}
          select "old"."jti", "old"."tree_id"
            from ${agentTokenLedger} as "old"
            join ${agentTokenLedger} as "root"
              on "root"."tree_id" = "old"."tree_id" and "root"."kind" = 'root'
           where "old"."kind" <> 'root' and "old"."expires_at" < ${expiredBefore}
             and not exists (select 1 from "kept" where "kept"."jti" = "old"."jti")
           order by "old"."expires_at"
           limit ${limit}
             for update of "root" skip locked
        `);
        if (old.length === 0) return 0;
        // Asked again under the roots' locks, as above.
        const trees = [...new Set(old.map((row) => row.tree_id))];
        const { rowCount } = await tx.execute(sql`
          ${withKeptRows({ expiredBefore, now }, trees)}
          delete from ${agentTokenLedger} as "old"
           where "old"."jti" = any(${sql.param(old.map((row) => row.jti))}::uuid[])
             and not exists (select 1 from "kept" where "kept"."jti" = "old"."jti")
        `);
        return rowCount ?? 0;
      });
    },

    async deleteOldEnds({ expiredBefore, limit }) {
      return withLongStatement(defaultDb, undefined, async (tx) => {
        const old = tx
          .select({ id: agentTreeEnds.id })
          .from(agentTreeEnds)
          .where(lt(agentTreeEnds.endedAt, expiredBefore))
          .orderBy(agentTreeEnds.endedAt)
          .limit(limit);
        const { rowCount } = await tx
          .delete(agentTreeEnds)
          .where(inArray(agentTreeEnds.id, old));
        return rowCount ?? 0;
      });
    },
  };
}
