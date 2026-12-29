import { relations, sql } from 'drizzle-orm';
import {
  bigint,
  check,
  index,
  integer,
  pgTable,
  uuid,
  varchar,
} from 'drizzle-orm/pg-core';

import { realms } from './core';
import { EPOCH_MS_NOW } from './sql-helpers';
import {
  REQUIRED_ACTION_REQUESTER_TYPES,
  type RequiredActionRequesterType,
} from './user-required-actions';

/**
 * Where a realm-wide sign-out stands (`realm_session_revocations.state`,
 * #1510):
 *
 * - `running` — sessions are still being ended, one batch at a time. A run
 *   whose process stopped stays `running`, and the sweep job of the `admin`
 *   role takes it over from its cursor;
 * - `completed` — no session the sign-out covers is left, and the counts are
 *   final.
 *
 * There is no `failed`: a sign-out that stopped half way would leave a stolen
 * session signed in, so a batch that failed is tried again until none is left.
 */
export const REALM_SESSION_REVOCATION_STATES = [
  'running',
  'completed',
] as const;

export type RealmSessionRevocationState =
  (typeof REALM_SESSION_REVOCATION_STATES)[number];

/**
 * Why a whole realm is signed out, as each session it ends keeps it
 * (`sessions.revoked_reason`): an admin asked for it, or a token-signing key
 * was retired in an emergency (#551).
 */
export const REALM_SESSION_REVOCATION_REASONS = [
  'admin',
  'key_retired',
] as const;

export type RealmSessionRevocationReason =
  (typeof REALM_SESSION_REVOCATION_REASONS)[number];

const inList = (values: readonly string[]) =>
  sql.raw(values.map((value) => `'${value}'`).join(', '));

/**
 * One realm-wide sign-out through the admin API (ADR-019 Decision 7, ADR-020
 * Appendix, issue #1510): `realms.sessions.revokeAll`, or the sessions an
 * emergency key retirement ends (`keys.retire`). The admin call's transaction
 * revokes the realm's refresh tokens and unredeemed codes at once and writes
 * this row; the sessions are ended after it, by id, one batch per transaction
 * that also moves the row's count and cursor, so no transaction holds more
 * than a batch of a large realm's sessions, and an admin reads how far it is.
 *
 * What it covers is fixed when it starts: the sessions created by
 * `created_through`, and, with `active_since`, only those used since then. A
 * person who signs in again while it runs stays signed in.
 *
 * Several may run in one realm at once: each ends sessions not yet revoked, so
 * they never end one twice. Deleting the realm deletes its rows.
 */
export const realmSessionRevocations = pgTable(
  'realm_session_revocations',
  {
    id: uuid('id')
      .primaryKey()
      .default(sql`uuidv7()`),
    realmId: uuid('realm_id')
      .notNull()
      .references(() => realms.id, { onDelete: 'cascade' }),
    reason: varchar('reason', { length: 16 })
      .$type<RealmSessionRevocationReason>()
      .notNull(),
    /** The `kid` whose retirement started it; NULL for one an admin asked for. */
    retiredKid: varchar('retired_kid', { length: 255 }),
    /**
     * Only the sessions used at or after this time are ended, in epoch ms, as
     * it was asked for; NULL ends every one.
     */
    activeSince: bigint('active_since', { mode: 'number' }),
    /** Only the sessions created by this time are ended, in epoch ms. */
    createdThrough: bigint('created_through', { mode: 'number' }).notNull(),
    /** The kind of the admin who asked: `user` or `client`. */
    requestedByType: varchar('requested_by_type', { length: 8 })
      .$type<RequiredActionRequesterType>()
      .notNull(),
    /** The admin who asked: its account's id, or its service account's `client_id`. */
    requestedById: varchar('requested_by_id', { length: 255 }).notNull(),
    state: varchar('state', { length: 16 })
      .$type<RealmSessionRevocationState>()
      .notNull()
      .default('running'),
    /** The sessions it covered when it started. */
    total: integer('total').notNull(),
    /** The sessions it ended so far. */
    ended: integer('ended').notNull().default(0),
    /** The refresh-token families it revoked. */
    families: integer('families').notNull().default(0),
    /** The last session a batch read, by id; NULL before a pass's first batch. */
    cursor: uuid('cursor'),
    createdAt: bigint('created_at', { mode: 'number' })
      .notNull()
      .default(EPOCH_MS_NOW),
    /** When a batch last moved it, or the sweep job took it over, in epoch ms. */
    updatedAt: bigint('updated_at', { mode: 'number' })
      .notNull()
      .default(EPOCH_MS_NOW),
    /** When it completed, in epoch ms. */
    finishedAt: bigint('finished_at', { mode: 'number' }),
  },
  (t) => [
    // Serves the realm foreign key's cascade.
    index('idx_realm_session_revocations_realm_id').on(t.realmId),
    // What the sweep job reads: the runs that stopped moving.
    index('idx_realm_session_revocations_running')
      .on(t.updatedAt)
      .where(sql`${t.state} = 'running'`),
    check(
      'realm_session_revocations_reason_known',
      sql`${t.reason} in (${inList(REALM_SESSION_REVOCATION_REASONS)})`
    ),
    // A retirement names its key, and nothing else does.
    check(
      'realm_session_revocations_retired_kid',
      sql`(${t.reason} = 'key_retired') = (${t.retiredKid} is not null)`
    ),
    check(
      'realm_session_revocations_requester_known',
      sql`${t.requestedByType} in (${inList(REQUIRED_ACTION_REQUESTER_TYPES)})`
    ),
    check(
      'realm_session_revocations_state_known',
      sql`${t.state} in (${inList(REALM_SESSION_REVOCATION_STATES)})`
    ),
    check(
      'realm_session_revocations_finished',
      sql`(${t.state} = 'completed') = (${t.finishedAt} is not null)`
    ),
    check(
      'realm_session_revocations_counts',
      sql`${t.total} >= 0 and ${t.ended} >= 0 and ${t.families} >= 0`
    ),
  ]
);

export const realmSessionRevocationsRelations = relations(
  realmSessionRevocations,
  ({ one }) => ({
    realm: one(realms, {
      fields: [realmSessionRevocations.realmId],
      references: [realms.id],
    }),
  })
);
