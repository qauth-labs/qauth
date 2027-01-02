import { relations, sql } from 'drizzle-orm';
import {
  bigint,
  boolean,
  index,
  pgTable,
  text,
  uuid,
} from 'drizzle-orm/pg-core';

import { realms } from './core';

/**
 * Why authority in an Authority Tree ended (ADR-014 §6, #1702): what
 * `agent_token_ledger.revoke_reason`, `agent_tree_ends.reason` and, where the
 * whole tree ended, `refresh_tokens.revoked_reason` hold. The list is closed: a
 * rule that ends something for a new reason adds it here.
 *
 * - `client_revocation` — the client of a token revoked it (RFC 7009).
 * - `node_revocation` — a node ended itself, one below it or its tree (#1712).
 * - `owner_revocation` — the person whose tree it is ended it in the account API (#1713).
 */
export const AGENT_TREE_END_REASONS = [
  'client_revocation',
  'node_revocation',
  'owner_revocation',
] as const;

export type AgentTreeEndReason = (typeof AGENT_TREE_END_REASONS)[number];

/**
 * Who ended it: a person, a client by its `client_id`, a node of the tree by its
 * `node_id`, an admin, or QAuth itself. What `agent_token_ledger.revoked_by` and
 * `agent_tree_ends.ended_by` hold.
 */
export type AgentTreeEndedBy =
  | `user:${string}`
  | `client:${string}`
  | `node:${string}`
  | `admin:${string}`
  | 'system';

/**
 * The ends of authority in the Authority Trees (ADR-014 §6, #1702): one row for
 * each call of the function `agent_tree_end` that marked a token of the ledger,
 * written in the same transaction. Nothing else writes one.
 *
 * No foreign key to users, as the ledger has none. Deleting the realm deletes its
 * rows, and the ledger's purge job those past `AGENT_LEDGER_RETENTION_DAYS`.
 */
export const agentTreeEnds = pgTable(
  'agent_tree_ends',
  {
    id: uuid('id')
      .primaryKey()
      .default(sql`uuidv7()`),
    treeId: uuid('tree_id').notNull(),
    realmId: uuid('realm_id')
      .notNull()
      .references(() => realms.id, { onDelete: 'cascade' }),
    /** The person whose consent the tree started at. */
    userId: uuid('user_id').notNull(),
    /** The node that was named; NULL when the tree was. */
    nodeId: uuid('node_id'),
    /** The `jti` of the token that was named; NULL when none was. */
    jti: uuid('jti'),
    /** Whether the whole tree ended, or the named node with those below it. */
    wholeTree: boolean('whole_tree').notNull(),
    endedBy: text('ended_by').notNull().$type<AgentTreeEndedBy>(),
    reason: text('reason').notNull().$type<AgentTreeEndReason>(),
    /** When it ended, in epoch ms. */
    endedAt: bigint('ended_at', { mode: 'number' }).notNull(),
    /** When its security events were sent (#1736), in epoch ms; NULL until then. */
    announcedAt: bigint('announced_at', { mode: 'number' }),
  },
  (t) => [
    // The realm's cascade.
    index('idx_agent_tree_ends_realm_id').on(t.realmId),
    // The purge reads the rows past the retention alone.
    index('idx_agent_tree_ends_ended_at').on(t.endedAt),
  ]
);

export const agentTreeEndsRelations = relations(agentTreeEnds, ({ one }) => ({
  realm: one(realms, {
    fields: [agentTreeEnds.realmId],
    references: [realms.id],
  }),
}));
