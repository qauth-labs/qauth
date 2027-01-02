import type { CredentialRefusalReason } from '@qauth-labs/shared-validation';
import { relations, sql } from 'drizzle-orm';
import {
  bigint,
  check,
  index,
  jsonb,
  pgTable,
  text,
  uuid,
} from 'drizzle-orm/pg-core';

import { realms } from './core';
import { isListOfStrings } from './sql-helpers';

/**
 * The record of the credential service (ADR-014 §2 and §9, #1716): one row for every
 * request of an agent for a credential of an outside platform, granted or refused,
 * that showed a token of the realm and the proof of its key. A granted row is there
 * before the agent has the credential.
 *
 * It holds identifiers and what was asked for, and never a credential. No foreign key
 * to the ledger, a client or an agent: a refused token may have no row there, and the
 * record outlives all three. Deleting the realm deletes its rows, and the ledger's
 * purge job those past `AGENT_LEDGER_RETENTION_DAYS`.
 */
export const credentialVends = pgTable(
  'credential_vends',
  {
    id: uuid('id')
      .primaryKey()
      .default(sql`uuidv7()`),
    /** The `jti` of the access token that was shown. */
    jti: uuid('jti').notNull(),
    /** The token's `tree_id`; NULL for a token of no Authority Tree, which is refused. */
    treeId: uuid('tree_id'),
    realmId: uuid('realm_id')
      .notNull()
      .references(() => realms.id, { onDelete: 'cascade' }),
    /** The OAuth `client_id` the token was issued to, not the client's row id. */
    clientId: text('client_id').notNull(),
    /** The RFC 7638 thumbprint of the key whose proof came with the token. */
    jkt: text('jkt').notNull(),
    /** The agent the tree is rooted in; NULL when it names none, or the ledger does not know the token. */
    agentId: uuid('agent_id'),
    /** The name of the credential adapter. */
    adapter: text('adapter').notNull(),
    /**
     * What was asked for, as it was sent, but for an entry that looks like a secret. Empty
     * for a token that is not for the service alone or that the ledger does not know.
     */
    resources: jsonb('resources').notNull().$type<string[]>(),
    permissions: jsonb('permissions').notNull().$type<string[]>(),
    decision: text('decision').notNull().$type<'granted' | 'refused'>(),
    /** Why it was refused; NULL when it was granted. */
    reason: text('reason').$type<CredentialRefusalReason>(),
    /**
     * The credential the platform gave, by an id of QAuth's own, and the platform's id
     * of the grant it came from. On a refused row they are set when the platform gave
     * one that was not handed out; NULL otherwise.
     */
    credentialId: uuid('credential_id'),
    upstreamGrantId: text('upstream_grant_id'),
    /** When the request was decided, in epoch ms. */
    issuedAt: bigint('issued_at', { mode: 'number' }).notNull(),
    /**
     * When the platform stops taking the credential, in epoch ms. NULL without one, and for
     * one that came in an answer which cannot be read.
     */
    expiresAt: bigint('expires_at', { mode: 'number' }),
    /**
     * When the service deleted the credential at the platform, in epoch ms. NULL when
     * it did not: it handed the credential out, or could not delete one it withheld.
     */
    deletedAt: bigint('deleted_at', { mode: 'number' }),
  },
  (t) => [
    // The realm's cascade.
    index('idx_credential_vends_realm_id').on(t.realmId),
    // The purge reads the rows past the retention alone.
    index('idx_credential_vends_ended_at').on(
      sql`(coalesce(${t.expiresAt}, ${t.issuedAt}))`
    ),
    check(
      'credential_vends_decision',
      sql`(${t.decision} = 'granted' AND ${t.reason} IS NULL AND ${t.credentialId} IS NOT NULL AND ${t.expiresAt} IS NOT NULL AND ${t.treeId} IS NOT NULL AND ${t.deletedAt} IS NULL) OR (${t.decision} = 'refused' AND ${t.reason} IS NOT NULL)`
    ),
    check(
      'credential_vends_credential',
      sql`(${t.credentialId} IS NULL) = (${t.upstreamGrantId} IS NULL) AND (${t.expiresAt} IS NULL OR ${t.credentialId} IS NOT NULL) AND (${t.deletedAt} IS NULL OR ${t.credentialId} IS NOT NULL)`
    ),
    check('credential_vends_jkt_format', sql`${t.jkt} ~ '^[A-Za-z0-9_-]{43}$'`),
    check(
      'credential_vends_asked_are_lists',
      sql`${isListOfStrings(t.resources)} AND ${isListOfStrings(t.permissions)}`
    ),
  ]
);

export const credentialVendsRelations = relations(
  credentialVends,
  ({ one }) => ({
    realm: one(realms, {
      fields: [credentialVends.realmId],
      references: [realms.id],
    }),
  })
);
