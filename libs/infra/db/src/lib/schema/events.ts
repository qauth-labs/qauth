import { sql } from 'drizzle-orm';
import {
  bigint,
  boolean,
  check,
  customType,
  index,
  jsonb,
  pgTable,
  primaryKey,
  smallint,
  unique,
  uniqueIndex,
  uuid,
  varchar,
} from 'drizzle-orm/pg-core';

import { bytea, EPOCH_MS_NOW } from './sql-helpers';

/**
 * Postgres `xid8`, the 64-bit transaction id that never wraps around, read and
 * written as a `bigint`. node-postgres hands an `xid8` back as text, and
 * drizzle-orm has no built-in column for it.
 */
export const xid8 = customType<{ data: bigint; driverData: string }>({
  dataType() {
    return 'xid8';
  },
  fromDriver(value) {
    return BigInt(value);
  },
  toDriver(value) {
    return value.toString();
  },
});

/**
 * The event store (ADR-019 Decision 8, ADR-018 §3, issue #457): one
 * append-only table that is both the transactional outbox and the event log.
 *
 * An event is written in the transaction of the change it records
 * (`emit(tx, event)`), so the change and its event commit together, or
 * neither does. Each row is one envelope of the event contract
 * (`@qauth-labs/shared-events`), split into columns.
 *
 * ## Reading in order
 *
 * `seq` alone cannot order a reader: two transactions can commit in the
 * opposite order of their `seq` values, and a reader that had passed the later
 * one would skip the earlier. `xid` is the writing transaction's id. A row
 * whose `xid` is below the reader's snapshot xmin
 * (`pg_snapshot_xmin(pg_current_snapshot())`) was written by a transaction
 * that has ended, so no row can still appear before it. Readers take only
 * those rows, in `(xid, seq)` order (`readAfter`).
 *
 * ## No foreign keys
 *
 * `realm_id`, the actor, the subject and the client reference no table: an
 * event outlives the realm, user or client it names.
 *
 * ## Expand only
 *
 * The migration that creates the table holds only `CREATE TABLE` and
 * `CREATE INDEX`. The per-role grants belong to the topology area; this
 * library ships the statements (`eventsWriterGrantStatements`).
 *
 * ## The admin chain (#459)
 *
 * A realm's admin events form one hash chain. Each admin row stores the
 * `hash` of the realm's admin row before it as `prev_hash`, 32 zero bytes for
 * the first, and its own `hash` is SHA-256 over the chain format's id
 * (`EVENT_CHAIN_FORMAT`), `prev_hash`, the row's `xid` and the RFC 8785
 * canonical JSON of the envelope the row holds
 * (`eventChainHash`). `xid` is hashed because it decides where a reader finds
 * the row (#827). Only admin
 * rows carry the two columns, and every admin row written since migration
 * 0032 does. The chain runs in `seq` order: `emitAdminEvent` holds a per-realm
 * advisory lock from reading the chain head to the end of its transaction,
 * and the identity's `CACHE 1` hands out `seq` values in the order the inserts
 * run. `idx_events_chain_link` lets no two rows of a realm follow the same
 * hash, so even a writer that skipped the lock cannot fork the chain, and the
 * trigger `events_admin_follows_head` refuses an admin row whose `prev_hash`
 * is not the head's, or whose `seq` was not the identity's or is not past the
 * head's.
 *
 * ## No updates
 *
 * A trigger refuses every `UPDATE` on the table, for every role whose
 * statements fire it, the owner included. Deletes are the retention job's
 * (#536), through the function `events_delete_expired` (migration 0147,
 * #1866), and no role holds `DELETE`: a writer holds `INSERT` only, and reads the chain head
 * and its own row through two functions (migration 0033, #827).
 *
 * ## Retention (#536)
 *
 * The retention job deletes a realm's oldest rows once they are older than
 * the realm's retention (`realms.user_event_retention_days`,
 * `realms.admin_event_retention_days`) and every enabled delivery
 * destination has finished them. It deletes admin rows only from the start
 * of the chain, never the head, and stores the last one it deleted in
 * {@link eventChainAnchors}, in the same transaction, so the chain still
 * verifies from there. The function that deletes holds these rules, and never
 * takes fewer than 90 days for admin events, whatever the job asks (#1866).
 */
export const events = pgTable(
  'events',
  {
    /** Insertion order within a transaction; the tie-breaker of `(xid, seq)`. */
    seq: bigint('seq', { mode: 'bigint' })
      .primaryKey()
      .generatedAlwaysAsIdentity(),
    /**
     * The writing transaction's id, set by the database, never by the writer:
     * the trigger `events_xid_from_transaction` refuses any other value (#827).
     */
    xid: xid8('xid')
      .notNull()
      .default(sql`pg_current_xact_id()`),
    /** The envelope `id`, a UUIDv7: one event keeps it on every route and retry. */
    id: uuid('id').notNull(),
    /** The envelope `realm`. */
    realmId: uuid('realm_id').notNull(),
    /** The envelope `category`, fixed by the type: `user` or `admin`. */
    category: varchar('category', { length: 16 }).notNull(),
    /** The envelope `type`: `urn:qauth:event:<name>:v<N>[-rc.<M>]`. */
    type: varchar('type', { length: 255 }).notNull(),
    /** The envelope `time`, in epoch milliseconds. */
    time: bigint('time', { mode: 'number' }).notNull(),
    /** `actor.type`; `null` when the event names no actor. */
    actorType: varchar('actor_type', { length: 32 }),
    /** `actor.id`; `null` for a `system` actor, or when there is no actor. */
    actorId: varchar('actor_id', { length: 255 }),
    /** `actor.delegationChain`: `client_id` values, the acting agent first. */
    actorDelegationChain: jsonb('actor_delegation_chain').$type<
      string[] | null
    >(),
    /** `subject.type`; `null` when the event has no subject. */
    subjectType: varchar('subject_type', { length: 32 }),
    /** `subject.id`: a plain id, never a foreign key. */
    subjectId: varchar('subject_id', { length: 255 }),
    /** `client.id`, the `client_id` of the client the request came through. */
    clientId: varchar('client_id', { length: 255 }),
    /** `request.traceId`, the id under which QAuth logged the request. */
    requestId: varchar('request_id', { length: 128 }),
    /** `request.ip`, personal data, present only where the contract allows it. */
    requestIp: varchar('request_ip', { length: 45 }),
    /** `request.userAgent`, cut to 1024 characters by the contract. */
    requestUserAgent: varchar('request_user_agent', { length: 1024 }),
    /** The envelope `data`, the type's own payload, as the registry validated it. */
    data: jsonb('data').$type<Record<string, unknown>>().notNull(),
    /**
     * The layout of this row: how its columns are read back into an envelope.
     * 1 for every row this release writes; a reader refuses a later one.
     */
    schemaVersion: smallint('schema_version').notNull(),
    /**
     * The `hash` of the realm's admin row before this one in the chain, or 32
     * zero bytes for the first. Set on admin rows only.
     */
    prevHash: bytea('prev_hash'),
    /** SHA-256 over the format id, `prev_hash`, `xid` and the envelope's canonical JSON. Admin rows only. */
    hash: bytea('hash'),
  },
  (t) => [
    unique('events_id_unique').on(t.id),
    check('events_id_uuidv7', sql`uuid_extract_version(${t.id}) = 7`),
    check('events_category_known', sql`${t.category} in ('user', 'admin')`),
    check('events_type_not_empty', sql`${t.type} <> ''`),
    check('events_data_is_object', sql`jsonb_typeof(${t.data}) = 'object'`),
    check(
      'events_actor_delegation_chain_is_array',
      sql`${t.actorDelegationChain} is null or jsonb_typeof(${t.actorDelegationChain}) = 'array'`
    ),
    check(
      'events_actor_has_type',
      sql`${t.actorType} is not null or (${t.actorId} is null and ${t.actorDelegationChain} is null)`
    ),
    check(
      'events_subject_complete',
      sql`(${t.subjectType} is null) = (${t.subjectId} is null)`
    ),
    check('events_schema_version_positive', sql`${t.schemaVersion} >= 1`),
    check(
      'events_chain_hashes_paired',
      sql`(${t.prevHash} is null) = (${t.hash} is null)`
    ),
    check(
      'events_prev_hash_sha256',
      sql`${t.prevHash} is null or octet_length(${t.prevHash}) = 32`
    ),
    check(
      'events_hash_sha256',
      sql`${t.hash} is null or octet_length(${t.hash}) = 32`
    ),
    // Added NOT VALID by migration 0032: rows written before it are not
    // checked, every row written since is.
    check(
      'events_admin_chained',
      sql`(${t.category} = 'admin') = (${t.hash} is not null)`
    ),
    // Readers: a realm's rows in (xid, seq) order, from a position.
    index('idx_events_realm_position').on(t.realmId, t.xid, t.seq),
    index('idx_events_realm_type').on(t.realmId, t.type),
    index('idx_events_subject_id').on(t.subjectId),
    // The account security log (migration 0140): an account's newest user
    // events of one type, so a page reads only the types it lists.
    index('idx_events_user_log')
      .on(t.realmId, t.subjectId, t.type, t.time, t.id)
      .where(sql`${t.category} = 'user' and ${t.subjectType} = 'user'`),
    // Retention (#536): a realm's rows of one category, oldest first, so a
    // batch reads only rows past their retention, and the oldest row of each
    // category is one descent per realm.
    index('idx_events_retention').on(t.realmId, t.category, t.time),
    // The admin chain: no two rows of a realm follow the same hash, and the
    // head and the verifier read a realm's admin rows in seq order.
    uniqueIndex('idx_events_chain_link')
      .on(t.realmId, t.prevHash)
      .where(sql`${t.prevHash} is not null`),
    index('idx_events_chain_order')
      .on(t.realmId, t.seq)
      .where(sql`${t.hash} is not null`),
  ]
);

/**
 * Where each realm's admin chain starts after retention (ADR-019 Decision 7,
 * issue #536): the `seq` and `hash` of the last admin row the retention job
 * deleted.
 *
 * The job writes the anchor in the transaction that deletes the rows, so the
 * oldest admin row left carries the anchor's `hash` as its `prev_hash`, and
 * `verifyChain` starts there instead of at the genesis hash. A changed
 * anchor breaks the chain at that row. The job moves an anchor only forward
 * (a larger `seq`).
 *
 * Only `events_delete_expired` (migration 0147) writes it, as the table's
 * owner: no role holds a write grant (#1866). Like `events`, it references no realm: the anchor outlives the realm row.
 */
export const eventChainAnchors = pgTable(
  'event_chain_anchors',
  {
    realmId: uuid('realm_id').primaryKey(),
    /** The `seq` of the last admin row retention deleted. */
    seq: bigint('seq', { mode: 'bigint' }).notNull(),
    /** That row's `hash`: the `prev_hash` of the realm's oldest admin row left. */
    hash: bytea('hash').notNull(),
    /** When the job last moved the anchor, in epoch milliseconds. */
    updatedAt: bigint('updated_at', { mode: 'number' })
      .notNull()
      .default(EPOCH_MS_NOW),
  },
  (t) => [
    check('event_chain_anchors_seq_positive', sql`${t.seq} >= 1`),
    check('event_chain_anchors_hash_sha256', sql`octet_length(${t.hash}) = 32`),
  ]
);

/**
 * Where each realm's event stream is whole again after retention, per
 * category (ADR-018 §3, issue #539): the `(xid, seq)` position of the newest
 * row of the category that has been deleted.
 *
 * The retention job deletes rows by age, so a reader that stopped before a
 * deleted row would skip it without knowing. A trigger on `events`
 * (`events_move_retention_marks`, migration 0084) moves a realm's mark of a
 * category forward, never back, in every statement that deletes rows, and
 * the event API compares a cursor with it in the statement that reads the
 * page: a cursor before the mark of a category the read covers has missed
 * an event (410 `cursor_expired`), and the start `earliest` is the newest
 * mark of those categories. The categories retain for different times, so
 * each has its own mark.
 *
 * The trigger writes it as the table's owner, so no role holds a write
 * grant; the admin API reads it. It holds positions only, no event. Like
 * `events`, it references no realm.
 */
export const eventRetentionMarks = pgTable(
  'event_retention_marks',
  {
    realmId: uuid('realm_id').notNull(),
    /** `user` or `admin`: the category whose rows the mark covers. */
    category: varchar('category', { length: 16 }).notNull(),
    /** The `xid` of the newest row of the category retention deleted. */
    xid: xid8('xid').notNull(),
    /** That row's `seq`. */
    seq: bigint('seq', { mode: 'bigint' }).notNull(),
    /** When the job last moved the mark, in epoch milliseconds. */
    updatedAt: bigint('updated_at', { mode: 'number' })
      .notNull()
      .default(EPOCH_MS_NOW),
  },
  (t) => [
    primaryKey({
      name: 'event_retention_marks_pkey',
      columns: [t.realmId, t.category],
    }),
    check(
      'event_retention_marks_category_known',
      sql`${t.category} in ('user', 'admin')`
    ),
    check('event_retention_marks_seq_positive', sql`${t.seq} >= 1`),
  ]
);

/**
 * The newest place a cursor in the plain form may name (issue #1868).
 *
 * Releases before 0.4.2 answered the position of the event API as plain text,
 * and a reader may have stored one. Nothing authenticates that form, so a
 * reader could make positions up and find by trial where the database's
 * counters stand. Migration 0146 therefore records its own transaction id
 * here, once, and the event API refuses a plain position after it. While the
 * migration is open, no read's horizon lies after its transaction, so every
 * plain cursor answered before it committed is at or before the limit.
 *
 * One row, which only the migration writes; the admin API reads it. Without
 * the row, every plain cursor is refused.
 */
export const eventPlainCursorLimits = pgTable(
  'event_plain_cursor_limits',
  {
    /** Always true: as the primary key, it keeps the table to one row. */
    onlyRow: boolean('only_row').primaryKey().default(true),
    /** The transaction of the migration: a plain position with a greater `xid` is refused. */
    xid: xid8('xid').notNull(),
    /** When the migration recorded it, in epoch milliseconds. */
    createdAt: bigint('created_at', { mode: 'number' })
      .notNull()
      .default(EPOCH_MS_NOW),
  },
  (t) => [check('event_plain_cursor_limits_one_row', sql`${t.onlyRow}`)]
);
