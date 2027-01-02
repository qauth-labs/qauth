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
 * rule that ends something for a new reason adds it here. Only
 * {@link REPLACED_TOKEN_REASON} ends neither a node nor a tree.
 *
 * A tree ends with the refresh tokens of its root, for the reason they were
 * revoked for (ADR-015 Decision 1, #1711). So the list has every
 * `revoked_reason` that QAuth writes, and no tree ends for a reason it lacks but
 * by an `UPDATE` by hand.
 *
 * A deleted, suspended or lowered client ends its nodes, and a deleted account its
 * trees, by triggers of the database (#1725).
 */
export const AGENT_TREE_END_REASONS = [
  // The client of a token revoked it (RFC 7009).
  'client_revocation',
  // A node ended itself, one below it or its tree (#1712).
  'node_revocation',
  // The person whose tree it is ended it in the account API (#1713).
  'owner_revocation',
  // An admin of the realm ended every tree of an agent, and an agent was
  // deactivated, which ends its trees (#1704).
  'admin_revocation',
  'agent_deactivated',
  // A code or a refresh token was used a second time.
  'code_replay',
  'device_code_replay',
  'replay_detected',
  // The person, or an admin for them, took the client's access away.
  'consent_revoked',
  'client_access_revoked',
  // A sign-out: of one session, of all the person's, and of the whole realm.
  'session_ended',
  'logout',
  'admin_signed_out',
  'realm_signed_out',
  // A change of what the person signs in with.
  'password_changed',
  'password_reset',
  'identifier_changed',
  'new_credential_removed',
  'credentials_removed',
  'linked_account_removed',
  // The account was disabled, and what a refresh found of it after that.
  'account_disabled',
  'user_disabled',
  'issued_before_disablement',
  // The client was suspended, and what a refresh found of it after that.
  'client_suspended',
  'issued_before_client_suspension',
  // The client was deleted, or may no longer have the mode a node holds (#1725).
  'client_deleted',
  'agent_mode_lowered',
  // The account was deleted (#1725).
  'account_deleted',
  // The client is no longer what the grant was given to.
  'cimd_client_id_mismatch',
  'first_party_profile_removed',
  'administrative_consent_lapsed',
  // A signing key of the realm was retired in an emergency.
  'key_retired',
  // A refresh came after the end of its family, or while the Authority Tree was off.
  'family_expired',
  'authority_tree_off',
  // A process of an earlier release rotated the token and named no tree.
  'rotated',
  // An `UPDATE` by hand that gave no reason.
  'unknown',
  // One unused token of the root's node, which the repeat of a refresh replaced.
  'refresh_repeated',
] as const;

export type AgentTreeEndReason = (typeof AGENT_TREE_END_REASONS)[number];

/**
 * Why one access token of a root was revoked while its node and its tree go on
 * (ADR-015 Decision 2, #1729): its answer was lost, and the repeat of the refresh
 * got another. `agent_token_ledger.revoke_reason` alone holds it. Whatever reads
 * from a token's row whether its node has ended leaves such a row out.
 */
export const REPLACED_TOKEN_REASON =
  'refresh_repeated' satisfies AgentTreeEndReason;

/** Why a node or a tree ended: every reason but {@link REPLACED_TOKEN_REASON}. */
export type AgentNodeEndReason = Exclude<
  AgentTreeEndReason,
  typeof REPLACED_TOKEN_REASON
>;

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
 * written in the same transaction. Nothing else writes one. Where the tree ended
 * with its root's refresh tokens (#1711), or a node with its client's rights or its
 * person's account (#1725), `system` ended it, and the reason says for what. Whoever
 * withdraws a consent for its person is named (#1736).
 *
 * Each row becomes security events once, and `announced_at` says when (#1736).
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
    reason: text('reason').notNull().$type<AgentNodeEndReason>(),
    /** When it ended, in epoch ms. */
    endedAt: bigint('ended_at', { mode: 'number' }).notNull(),
    /** When its security events were stored (#1736), in epoch ms; NULL until then. */
    announcedAt: bigint('announced_at', { mode: 'number' }),
  },
  (t) => [
    // The realm's cascade.
    index('idx_agent_tree_ends_realm_id').on(t.realmId),
    // The purge reads the rows past the retention alone.
    index('idx_agent_tree_ends_ended_at').on(t.endedAt),
    // What nobody was told of yet, oldest first: a job asks every second (#1736).
    index('idx_agent_tree_ends_unannounced')
      .on(t.endedAt, t.id)
      .where(sql`${t.announcedAt} IS NULL`),
  ]
);

export const agentTreeEndsRelations = relations(agentTreeEnds, ({ one }) => ({
  realm: one(realms, {
    fields: [agentTreeEnds.realmId],
    references: [realms.id],
  }),
}));
