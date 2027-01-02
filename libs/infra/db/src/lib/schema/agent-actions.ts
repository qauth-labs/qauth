import type { AgentAction } from '@qauth-labs/shared-events';
import { relations, sql } from 'drizzle-orm';
import {
  bigint,
  check,
  index,
  jsonb,
  pgTable,
  text,
  unique,
  uuid,
} from 'drizzle-orm/pg-core';

import { realms } from './core';
import { agentActionSourceEnum } from './enums';
import { isListOfStrings } from './sql-helpers';

/**
 * What agents did, as resource servers and the agents' own side report it
 * (ADR-014 §7, #1678): one row for each event that QAuth took.
 *
 * Every row is somebody's claim. QAuth knows who signed it and which token it is
 * about, and nothing else in it. So it is no event of the event store, and neither
 * a webhook nor the telemetry export gets one: who reads those trusts what QAuth
 * itself saw.
 *
 * No foreign key to users, clients or agents, as the ledger has none: a row
 * outlives them. Deleting the realm deletes its rows. The ledger's purge deletes
 * those of a tree with the tree, and in a tree that goes on those received more
 * than `AGENT_LEDGER_RETENTION_DAYS` ago.
 */
export const agentActions = pgTable(
  'agent_actions',
  {
    id: uuid('id')
      .primaryKey()
      .default(sql`uuidv7()`),
    realmId: uuid('realm_id')
      .notNull()
      .references(() => realms.id, { onDelete: 'cascade' }),
    /** The OAuth `client_id` of who reported it, not the client's row id. */
    transmitterClientId: text('transmitter_client_id').notNull(),
    /**
     * The RFC 7638 thumbprint of the node's key that signed the event. NULL for a
     * resource, whose client registered its keys.
     */
    signerJkt: text('signer_jkt'),
    /** The `jti` of the event itself, which its sender chose. */
    setJti: text('set_jti').notNull(),
    source: agentActionSourceEnum('source').notNull(),
    /** The `jti` of the token the agent acted with. */
    subjectJti: uuid('subject_jti').notNull(),
    /** These three are the ledger's, from the row of that token, and never the sender's. */
    treeId: uuid('tree_id').notNull(),
    /** NULL when the tree is rooted in no agent. */
    agentId: uuid('agent_id'),
    userId: uuid('user_id').notNull(),
    /** From here on the members of the event, and what the sender says of them. */
    action: text('action').notNull(),
    resource: text('resource').notNull(),
    decision: text('decision').notNull().$type<AgentAction['decision']>(),
    tool: text('tool'),
    argumentsDigest: text('arguments_digest'),
    outcome: text('outcome').$type<NonNullable<AgentAction['outcome']>>(),
    /** The commits of a push. */
    commits: jsonb('commits').$type<string[]>(),
    model: text('model'),
    /** The one free text. */
    reason: text('reason'),
    /** What joins the reports of one call. */
    txn: text('txn'),
    /** When it happened, by the event's `toe`, or else its `iat`, in epoch ms. */
    occurredAt: bigint('occurred_at', { mode: 'number' }).notNull(),
    /** When QAuth took it, by the database's clock, in epoch ms. */
    receivedAt: bigint('received_at', { mode: 'number' }).notNull(),
  },
  (t) => [
    // An event that comes twice is stored once. The signer is in the key since all
    // machines of a type share its client_id: two of them may choose one `jti`. NULLS
    // NOT DISTINCT, or a resource, which has no signer here, would repeat itself.
    unique('agent_actions_event_unique')
      .on(t.realmId, t.transmitterClientId, t.signerJkt, t.setJti)
      .nullsNotDistinct(),
    index('idx_agent_actions_subject_jti').on(t.subjectJti),
    // What a tree, a realm and a person's agents did, newest first. NULLS FIRST is
    // what `order by … desc` asks for: drizzle's own default is not.
    index('idx_agent_actions_tree').on(
      t.treeId,
      t.receivedAt.desc().nullsFirst(),
      t.id.desc().nullsFirst()
    ),
    index('idx_agent_actions_realm').on(
      t.realmId,
      t.receivedAt.desc().nullsFirst(),
      t.id.desc().nullsFirst()
    ),
    index('idx_agent_actions_user').on(
      t.userId,
      t.receivedAt.desc().nullsFirst(),
      t.id.desc().nullsFirst()
    ),
    // The purge reads the rows past the retention alone.
    index('idx_agent_actions_received_at').on(t.receivedAt),
    // Without its key a node's event would share its `jti` with every other node.
    check(
      'agent_actions_signer_of_source',
      sql`(${t.source} <> 'resource' OR ${t.signerJkt} IS NULL) AND (${t.source} <> 'broker' OR ${t.signerJkt} IS NOT NULL)`
    ),
    // A SHA-256 thumbprint, as the ledger's `instance_jkt`.
    check(
      'agent_actions_signer_jkt_format',
      sql`${t.signerJkt} IS NULL OR ${t.signerJkt} ~ '^[A-Za-z0-9_-]{43}$'`
    ),
    // As long as a `jti` may be elsewhere. An index takes no text of any length.
    check(
      'agent_actions_set_jti_length',
      sql`char_length(${t.setJti}) BETWEEN 1 AND 255`
    ),
    check(
      'agent_actions_commits_is_list',
      sql`${t.commits} IS NULL OR ${isListOfStrings(t.commits)}`
    ),
  ]
);

export const agentActionsRelations = relations(agentActions, ({ one }) => ({
  realm: one(realms, {
    fields: [agentActions.realmId],
    references: [realms.id],
  }),
}));
