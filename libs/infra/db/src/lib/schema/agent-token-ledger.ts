import type { AgentTaskDetail } from '@qauth-labs/shared-validation';
import { relations, sql } from 'drizzle-orm';
import {
  bigint,
  check,
  index,
  integer,
  jsonb,
  pgTable,
  text,
  uniqueIndex,
  uuid,
} from 'drizzle-orm/pg-core';

import type { AgentTreeEndedBy, AgentTreeEndReason } from './agent-tree-ends';
import { realms } from './core';
import { agentTokenKindEnum } from './enums';
import { isListOfStrings } from './sql-helpers';

/**
 * The agent token ledger (ADR-014 §2, #1672): one row for every token minted
 * in an Authority Tree, the ID-JAGs minted in one included.
 *
 * A tree starts at a person's consent. `tree_id` names it, and its one row of
 * kind `root` is what every later mint of the tree locks first. A node is the
 * holder of a key, not a token: the tokens a key gets in one tree share a
 * `node_id`. `parent_jti` names the token a token was made from.
 *
 * No foreign key to users, clients or agents, as the event store has none: the
 * ledger records what was done, so it outlives the account and the client. It
 * holds identifiers and what a program wrote about its task, never a token, a
 * key or a secret. Deleting the realm deletes its rows.
 *
 * A row outlives its token by `AGENT_LEDGER_RETENTION_DAYS`. The purge job
 * keeps what a tree that goes on still needs: its root row, and every row an
 * unexpired one descends from.
 */
export const agentTokenLedger = pgTable(
  'agent_token_ledger',
  {
    /** The `jti` of the token, or of the ID-JAG. */
    jti: uuid('jti').primaryKey(),
    treeId: uuid('tree_id').notNull(),
    nodeId: uuid('node_id').notNull(),
    realmId: uuid('realm_id')
      .notNull()
      .references(() => realms.id, { onDelete: 'cascade' }),
    /** The person whose consent the tree starts at. */
    userId: uuid('user_id').notNull(),
    /** The agent the tree is rooted in; NULL when its grant names none. */
    agentId: uuid('agent_id'),
    /** The node of the token this one was made from; NULL on a root and a refresh. */
    parentNodeId: uuid('parent_node_id'),
    /** The `jti` of the token this one was made from; NULL on a root and a refresh. */
    parentJti: uuid('parent_jti'),
    kind: agentTokenKindEnum('kind').notNull(),
    /**
     * The `jti` and the client of the subject token that carried no tree, on
     * the root row its exchange started. NULL on every other row.
     */
    originJti: uuid('origin_jti'),
    originClientId: text('origin_client_id'),
    /**
     * The program's own id for its session, as it named it: 1 to 128 printable
     * ASCII characters. On a root row alone; NULL when the program gave none.
     */
    sessionRef: text('session_ref'),
    /** The OAuth `client_id` the token was issued to, not the client's row id. */
    clientId: text('client_id').notNull(),
    /**
     * The RFC 7638 thumbprint of the key the token's request proved, also where
     * the token is not bound to it, such as an ID-JAG; NULL when it proved none.
     */
    instanceJkt: text('instance_jkt'),
    scope: jsonb('scope').notNull().$type<string[]>(),
    aud: jsonb('aud').notNull().$type<string[]>(),
    /** The token's RFC 9396 `authorization_details`; NULL when it has none. */
    authorizationDetails: jsonb('authorization_details').$type<
      AgentTaskDetail[]
    >(),
    /** The verified claims of the spawn assertion, never the signed text; NULL without one. */
    spawnReceipt: jsonb('spawn_receipt').$type<Record<string, unknown>>(),
    /** The owner's approval of an elevation; NULL on every other row. */
    approvalReceipt: jsonb('approval_receipt').$type<Record<string, unknown>>(),
    /** How many nodes are above the token's: 0 for the root's node. */
    depth: integer('depth').notNull(),
    /** When the token was issued and when it expires, in epoch ms. */
    issuedAt: bigint('issued_at', { mode: 'number' }).notNull(),
    expiresAt: bigint('expires_at', { mode: 'number' }).notNull(),
    /**
     * When it was revoked, in epoch ms, by whom and why; NULL while it is not.
     * The function `agent_tree_end` writes them (#1702), and the repeat of a
     * refresh on the one token it replaces (#1729).
     */
    revokedAt: bigint('revoked_at', { mode: 'number' }),
    revokedBy: text('revoked_by').$type<AgentTreeEndedBy>(),
    revokeReason: text('revoke_reason').$type<AgentTreeEndReason>(),
  },
  (t) => [
    // A tree's rows, and when the last of its tokens expires.
    index('idx_agent_token_ledger_tree_expires_at').on(t.treeId, t.expiresAt),
    // The tokens of one node, newest first.
    index('idx_agent_token_ledger_node').on(
      t.treeId,
      t.nodeId,
      t.issuedAt.desc().nullsFirst(),
      t.jti.desc().nullsFirst()
    ),
    // One root per tree: the row each mint of the tree locks.
    uniqueIndex('idx_agent_token_ledger_root_unique')
      .on(t.treeId)
      .where(sql`${t.kind} = 'root'`),
    // From a token to those made from it: the purge follows it.
    index('idx_agent_token_ledger_parent_jti').on(t.parentJti),
    // The owner's tokens, newest first; also serves the realm's cascade. NULLS
    // FIRST is what `order by … desc` asks for: drizzle's own default is not.
    index('idx_agent_token_ledger_owner').on(
      t.realmId,
      t.userId,
      t.issuedAt.desc().nullsFirst()
    ),
    // The owner's trees. An agent decides how many tokens it gets, so the list
    // of them reads no other row (#1713).
    index('idx_agent_token_ledger_owner_roots')
      .on(t.realmId, t.userId)
      .where(sql`${t.kind} = 'root'`),
    // The trees of an agent that nobody has ended (#1704). Most trees name no agent.
    index('idx_agent_token_ledger_agent_roots')
      .on(t.agentId)
      .where(
        sql`${t.kind} = 'root' AND ${t.agentId} IS NOT NULL AND ${t.revokedAt} IS NULL`
      ),
    // The node a key has in a tree.
    index('idx_agent_token_ledger_tree_instance').on(t.treeId, t.instanceJkt),
    // The purge reads the rows past the retention alone.
    index('idx_agent_token_ledger_expires_at').on(t.expiresAt),
    // The live tokens of one client: what its deletion, its suspension or a lower
    // mode may end (#1725). A purge of unused clients asks for each of hundreds.
    index('idx_agent_token_ledger_client_live')
      .on(t.realmId, t.clientId, t.expiresAt)
      .where(sql`${t.revokedAt} IS NULL`),
    // The revoked tokens that have not expired, which belong on the denylist.
    index('idx_agent_token_ledger_revoked_expires_at')
      .on(t.expiresAt)
      .where(sql`${t.revokedAt} IS NOT NULL`),
    check(
      'agent_token_ledger_parent_of_derived',
      sql`${t.kind} NOT IN ('root', 'refresh') OR (${t.parentNodeId} IS NULL AND ${t.parentJti} IS NULL)`
    ),
    check(
      'agent_token_ledger_origin_of_root',
      sql`(${t.originJti} IS NULL) = (${t.originClientId} IS NULL) AND (${t.originJti} IS NULL OR ${t.kind} = 'root')`
    ),
    check(
      'agent_token_ledger_session_ref_of_root',
      sql`${t.sessionRef} IS NULL OR (${t.kind} = 'root' AND ${t.sessionRef} ~ '^[ -~]{1,128}$')`
    ),
    // A SHA-256 thumbprint, as `refresh_tokens_cnf_jkt_format` holds one.
    check(
      'agent_token_ledger_instance_jkt_format',
      sql`${t.instanceJkt} IS NULL OR ${t.instanceJkt} ~ '^[A-Za-z0-9_-]{43}$'`
    ),
    check(
      'agent_token_ledger_scope_and_aud_are_lists',
      sql`${isListOfStrings(t.scope)} AND ${isListOfStrings(t.aud)}`
    ),
    check('agent_token_ledger_depth_not_negative', sql`${t.depth} >= 0`),
  ]
);

export const agentTokenLedgerRelations = relations(
  agentTokenLedger,
  ({ one }) => ({
    realm: one(realms, {
      fields: [agentTokenLedger.realmId],
      references: [realms.id],
    }),
  })
);
