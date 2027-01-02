import {
  type AdminApproval,
  adminChangeApplied,
  EVENT_CATEGORIES,
  type EventCategory,
  type EventEnvelope,
  EventValidationError,
  getEventType,
  parseEvent,
  shortenedAdminDiff,
} from '@qauth-labs/shared-events';
import { and, eq, gte, inArray, lt, type SQL, sql } from 'drizzle-orm';

import type {
  AdminEventInput,
  Database,
  DbClient,
  DbTransaction,
  EmitEvent,
  EmitOptions,
  EventChainBreakReason,
  EventChainPoint,
  EventChainReport,
  EventPage,
  EventReadFilters,
  EventRowToWrite,
  EventsRepository,
  EventsRepositoryOptions,
  EventStreamPage,
  EventStreamStart,
  EventTelemetrySink,
  OldestEventsKept,
  StoredEvent,
} from '../../types';
import { afterCommit, trackCommits } from '../events/after-commit';
import {
  EVENT_CHAIN_GENESIS_HASH,
  EVENT_CHAIN_LOCK_PREFIX,
  eventChainHash,
} from '../events/chain';
import {
  compareEventPositions,
  decodeEventPosition,
  encodeEventPosition,
  type EventPosition,
  EventPositionError,
  type EventPositionParts,
} from '../events/position';
import { uuidv7 } from '../events/uuidv7';
import {
  eventChainAnchors,
  eventPlainCursorLimits,
  eventRetentionMarks,
  events,
} from '../schema/events';
import { returnedRow } from './returned-row';

/**
 * The layout of the rows this release writes (`events.schema_version`): how
 * the columns are read back into an envelope. A reader refuses a row with a
 * later layout rather than guess at it.
 */
export const EVENT_ROW_SCHEMA_VERSION = 1;

/** The most events one {@link EventsRepository.readAfter} returns. */
export const EVENT_READ_LIMIT_MAX = 1000;

/**
 * The most events one read of an account's security log returns (#689), as
 * `events_security_log_page` (migration 0118) caps it.
 */
export const SECURITY_LOG_READ_LIMIT_MAX = 1000;

/** The prefix of the lock of one account's report of one session (#689). */
const SESSION_REPORT_LOCK_PREFIX = 'qauth:security-log-report:';

/**
 * The most rows one {@link EventsRepository.readStream} scans after its
 * start, whatever its filters match: the window of `events_read_page`
 * (migration 0084), fixed there.
 */
export const EVENT_STREAM_WINDOW = 5000;

/** The event of an account `db:import-users` created (#648). */
const USER_IMPORTED_EVENT: EmitEvent['type'] =
  'urn:qauth:event:user.imported:v1-rc.0';

const UUID_PATTERN =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

const DEFAULT_VERIFY_BATCH_SIZE = 500;

const SHA256_HEX = /^[0-9a-f]{64}$/i;

type NewEventRow = typeof events.$inferInsert;

/** A checked event: the row that stores it and the envelope it is. */
interface BuiltEvent {
  row: NewEventRow & { id: string; realmId: string };
  envelope: EventEnvelope;
}

/** An emitted event of any type, before it is checked: what `emit` sees at run time. */
type UncheckedEvent = Omit<EmitEvent, 'type' | 'data'> & {
  type: string;
  data: unknown;
};

/** The JSON-pointer-like paths of every string under `value` that holds U+0000. */
function nulPaths(value: unknown, path: string): string[] {
  if (typeof value === 'string') return value.includes('\u0000') ? [path] : [];
  if (Array.isArray(value))
    return value.flatMap((item, i) => nulPaths(item, `${path}/${i}`));
  if (value !== null && typeof value === 'object') {
    return Object.entries(value).flatMap(([key, item]) => [
      ...(key.includes('\u0000') ? [`${path}/${key}`] : []),
      ...nulPaths(item, `${path}/${key}`),
    ]);
  }
  return [];
}

/** Whether a value is an object with no own member. */
function isEmptyObject(value: unknown): boolean {
  return (
    typeof value === 'object' &&
    value !== null &&
    Object.keys(value).length === 0
  );
}

/**
 * `party` with a user's id in lower case, as Postgres prints a UUID and the
 * security log compares it; any other party as it is.
 */
function asStored<
  Party extends { readonly type: string; readonly id?: string },
>(party: Party): Party {
  return party.type === 'user' && typeof party.id === 'string'
    ? { ...party, id: party.id.toLowerCase() }
    : party;
}

/**
 * The envelope an emitted event becomes, checked against the registry, and
 * the row that stores it.
 *
 * @throws {EventValidationError} on an unknown type or an event that fails
 *   `parseEvent`, or one Postgres could not store
 */
function buildEvent(event: UncheckedEvent, at: number): BuiltEvent {
  const definition = getEventType(event.type);
  if (!definition) {
    throw new EventValidationError('unknown event type', [
      `${event.type} is not in the registry`,
    ]);
  }
  // Postgres prints a UUID in lower case; the realm is stored and read back so.
  const realm =
    typeof event.realm === 'string' ? event.realm.toLowerCase() : event.realm;
  const envelope = parseEvent({
    id: uuidv7(at),
    type: event.type,
    time: new Date(at).toISOString(),
    realm,
    category: definition.category,
    ...(event.actor === undefined ? {} : { actor: asStored(event.actor) }),
    ...(event.subject === undefined
      ? {}
      : { subject: asStored(event.subject) }),
    ...(event.client === undefined ? {} : { client: event.client }),
    // An empty `request` is left out: a row stores it as three NULL columns,
    // which read back as no `request`, so an admin event's hash covers what a
    // reader gets.
    ...(event.request === undefined || isEmptyObject(event.request)
      ? {}
      : { request: event.request }),
    data: event.data,
  });
  // Neither `text` nor `jsonb` can hold U+0000, and a failed insert would
  // abort the caller's transaction with a less useful error.
  const unstorable = nulPaths(envelope, '');
  if (unstorable.length > 0) {
    throw new EventValidationError(
      `not a storable ${envelope.type} event`,
      unstorable.map(
        (path) => `${path}: holds a NUL character, which Postgres cannot store`
      )
    );
  }
  const row = {
    id: envelope.id,
    realmId: envelope.realm,
    category: envelope.category,
    type: envelope.type,
    time: at,
    actorType: envelope.actor?.type ?? null,
    actorId: envelope.actor?.id ?? null,
    actorDelegationChain: envelope.actor?.delegationChain ?? null,
    subjectType: envelope.subject?.type ?? null,
    subjectId: envelope.subject?.id ?? null,
    clientId: envelope.client?.id ?? null,
    requestId: envelope.request?.traceId ?? null,
    requestIp: envelope.request?.ip ?? null,
    requestUserAgent: envelope.request?.userAgent ?? null,
    data: envelope.data,
    schemaVersion: EVENT_ROW_SCHEMA_VERSION,
  };
  return { row, envelope };
}

/** The row as an {@link EmitOptions} writer receives it. */
function rowToWrite(row: BuiltEvent['row']): EventRowToWrite {
  return {
    id: row.id,
    realmId: row.realmId,
    category: row.category as EventRowToWrite['category'],
    type: row.type,
    time: row.time,
    actorType: row.actorType ?? null,
    actorId: row.actorId ?? null,
    actorDelegationChain: row.actorDelegationChain ?? null,
    subjectType: row.subjectType ?? null,
    subjectId: row.subjectId ?? null,
    clientId: row.clientId ?? null,
    requestId: row.requestId ?? null,
    requestIp: row.requestIp ?? null,
    requestUserAgent: row.requestUserAgent ?? null,
    data: row.data,
    schemaVersion: row.schemaVersion,
  };
}

async function insertEvent(
  client: DbClient,
  row: NewEventRow
): Promise<string> {
  // No RETURNING: a writer granted only INSERT may not read the row back.
  await client.insert(events).values(row);
  return row.id;
}

/**
 * The columns a reader turns back into an envelope, named as {@link EnvelopeRow}
 * names them: `bigint` and `xid8` as text. The delivery queue (#460) reads
 * them too, from `events` in the statement that claims a delivery.
 *
 * @internal
 */
export const ENVELOPE_COLUMNS = sql`${events.seq}::text as "seq", ${events.xid}::text as "xid",
  ${events.id} as "id", ${events.realmId} as "realm_id", ${events.category} as "category",
  ${events.type} as "type", ${events.time}::text as "time",
  ${events.actorType} as "actor_type", ${events.actorId} as "actor_id",
  ${events.actorDelegationChain} as "actor_delegation_chain",
  ${events.subjectType} as "subject_type", ${events.subjectId} as "subject_id",
  ${events.clientId} as "client_id", ${events.requestId} as "request_id",
  ${events.requestIp} as "request_ip", ${events.requestUserAgent} as "request_user_agent",
  ${events.data} as "data", ${events.schemaVersion} as "schema_version"`;

/**
 * A stored row, as {@link ENVELOPE_COLUMNS} reads it.
 *
 * @internal
 */
export interface EnvelopeRow extends Record<string, unknown> {
  seq: string;
  xid: string;
  id: string;
  realm_id: string;
  category: EventEnvelope['category'];
  type: string;
  time: string;
  actor_type: string | null;
  actor_id: string | null;
  actor_delegation_chain: string[] | null;
  subject_type: string | null;
  subject_id: string | null;
  client_id: string | null;
  request_id: string | null;
  request_ip: string | null;
  request_user_agent: string | null;
  data: Record<string, unknown>;
  schema_version: number;
}

/** A row of the read: the horizon, and a row's columns, all `null` when none qualified. */
type ReadRow = Record<string, unknown> & {
  horizon: string;
  seq: string | null;
};

/**
 * An admin row with its chain columns.
 *
 * @internal
 */
export interface ChainRow extends EnvelopeRow {
  prev_hash: Buffer;
  hash: Buffer;
}

/**
 * The envelope a stored row holds, with every member the row has and none it
 * lacks: the envelope the row's writer emitted.
 *
 * @throws {Error} on a row written in a later layout than this release reads
 * @internal
 */
export function envelopeOf(row: EnvelopeRow): EventEnvelope {
  if (row.schema_version !== EVENT_ROW_SCHEMA_VERSION) {
    throw new Error(
      `events: event ${row.id} is stored in layout ${row.schema_version}, which this release cannot read`
    );
  }
  const request = {
    ...(row.request_id === null ? {} : { traceId: row.request_id }),
    ...(row.request_ip === null ? {} : { ip: row.request_ip }),
    ...(row.request_user_agent === null
      ? {}
      : { userAgent: row.request_user_agent }),
  };
  const event = {
    id: row.id,
    type: row.type,
    time: new Date(Number(row.time)).toISOString(),
    realm: row.realm_id,
    category: row.category,
    ...(row.actor_type === null
      ? {}
      : {
          actor: {
            type: row.actor_type,
            ...(row.actor_id === null ? {} : { id: row.actor_id }),
            ...(row.actor_delegation_chain === null
              ? {}
              : { delegationChain: row.actor_delegation_chain }),
          },
        }),
    ...(row.subject_type === null || row.subject_id === null
      ? {}
      : { subject: { type: row.subject_type, id: row.subject_id } }),
    ...(row.client_id === null ? {} : { client: { id: row.client_id } }),
    ...(Object.keys(request).length === 0 ? {} : { request }),
    data: row.data,
  } as EventEnvelope;
  return event;
}

/** A stored row, as a reader of the stream gets it. */
function toStoredEvent(row: EnvelopeRow): StoredEvent {
  return {
    position: encodeEventPosition({
      realmId: row.realm_id,
      xid: BigInt(row.xid),
      seq: BigInt(row.seq),
    }),
    event: envelopeOf(row),
  };
}

/**
 * Write an admin event as the next link of its realm's chain, in the
 * caller's transaction. See {@link EventsRepository.emit}.
 *
 * It reads the table only through the two functions of migration 0033, so a
 * writer needs no `SELECT` on `events`: `events_admin_chain_head` for the
 * realm's head, and `events_own_row` for the row it inserted.
 *
 * @throws {Error} when the stored row does not hash as written; nothing is
 *   then committed, since the error rolls back the caller's transaction
 */
async function appendToChain(
  tx: DbTransaction,
  { row, envelope }: BuiltEvent,
  write?: EmitOptions['write']
): Promise<string> {
  await tx.execute(
    sql`select pg_advisory_xact_lock(hashtextextended(${EVENT_CHAIN_LOCK_PREFIX}::text || (${row.realmId})::uuid::text, 0))`
  );
  // The xid the insert's default will store: the top-level transaction's,
  // also inside the savepoint below.
  const {
    rows: [head],
  } = await tx.execute<{ hash: Buffer | null; xid: string }>(
    sql`select "events_admin_chain_head"(${row.realmId}::uuid) as "hash", pg_current_xact_id()::text as "xid"`
  );
  if (!head) throw new Error('events: reading the chain head returned no row');
  const prevHash = head.hash ?? EVENT_CHAIN_GENESIS_HASH;
  const hash = eventChainHash(prevHash, BigInt(head.xid), envelope);

  // In a savepoint: when the row as Postgres stores it does not hash to its
  // hash, the chain would break at this row for good, so the insert is
  // undone even when the caller catches the error and commits.
  await tx.transaction(async (savepoint) => {
    if (write === undefined)
      await savepoint.insert(events).values({ ...row, prevHash, hash });
    else await write(savepoint, { ...rowToWrite(row), prevHash, hash });
    // The function's rows are named as the table, so the columns read as they do from it.
    const { rows } = await savepoint.execute<ChainRow>(sql`
      select ${ENVELOPE_COLUMNS}, ${events.prevHash} as "prev_hash", ${events.hash} as "hash"
      from "events_own_row"(${row.id}::uuid) as ${events}
    `);
    const [stored] = rows;
    if (
      stored === undefined ||
      rows.length !== 1 ||
      checkChainRow(stored, prevHash) !== undefined
    ) {
      throw new Error(
        `events: admin event ${row.id} does not hash as it was written; nothing was emitted`
      );
    }
  });
  return row.id;
}

/**
 * Why an admin row does not continue the chain after `expectedPrev`, if it
 * does not. The retention job (#536) checks each row it deletes with it.
 *
 * @internal
 */
export function checkChainRow(
  row: ChainRow,
  expectedPrev: Buffer
): EventChainBreakReason | undefined {
  if (!Buffer.isBuffer(row.prev_hash) || !row.prev_hash.equals(expectedPrev)) {
    return 'prev_hash_mismatch';
  }
  let computed: Buffer;
  try {
    computed = eventChainHash(row.prev_hash, BigInt(row.xid), envelopeOf(row));
  } catch {
    return 'unreadable_row';
  }
  return Buffer.isBuffer(row.hash) && computed.equals(row.hash)
    ? undefined
    : 'hash_mismatch';
}

/** The stored form of an approval: the members its schema names, nothing else. */
function storedApproval(approval: AdminApproval): AdminApproval {
  return {
    approverId: approval.approverId,
    credentialId: approval.credentialId,
    approverCreatedBy: {
      type: approval.approverCreatedBy.type,
      ...(approval.approverCreatedBy.id === undefined
        ? {}
        : { id: approval.approverCreatedBy.id }),
    },
    ...(approval.approvedAt === undefined
      ? {}
      : { approvedAt: approval.approvedAt }),
  };
}

function checkChainPoint(point: EventChainPoint): EventChainPoint {
  if (typeof point.seq !== 'bigint' || point.seq < 0n) {
    throw new TypeError(
      'events: a chain point needs a seq, a bigint of 0 or more'
    );
  }
  if (typeof point.hash !== 'string' || !SHA256_HEX.test(point.hash)) {
    throw new TypeError(
      'events: a chain point needs its hash as 64 hex digits'
    );
  }
  return { seq: point.seq, hash: point.hash.toLowerCase() };
}

function checkRealmId(realmId: string): string {
  if (typeof realmId !== 'string' || !UUID_PATTERN.test(realmId)) {
    throw new TypeError(
      'events: a read needs the id of the realm it reads, a UUID'
    );
  }
  return realmId.toLowerCase();
}

/**
 * Of `sids`, those an event of `reportType` about the account names in its
 * data's `sid`, through `events_security_log_reported` (migration 0118).
 */
async function reportedSessionsOf(
  client: DbClient,
  realm: string,
  user: string,
  reportType: string,
  sids: readonly string[]
): Promise<Set<string>> {
  if (sids.length === 0) return new Set();
  const { rows } = await client.execute<{ sid: string | null }>(sql`
    select "reported"."sid" from "events_security_log_reported"(${realm}::uuid, ${user},
      ${reportType}, ${sql.param([...sids])}::text[]) as "reported"
  `);
  return new Set(rows.flatMap((row) => (row.sid === null ? [] : [row.sid])));
}

/** A user id, as the store keeps a subject's: lowercase. */
function checkUserId(userId: string): string {
  if (typeof userId !== 'string' || !UUID_PATTERN.test(userId)) {
    throw new TypeError(
      'events: a security log read needs the id of its account, a UUID'
    );
  }
  return userId.toLowerCase();
}

/** Refuse a time filter that is not epoch milliseconds. */
function checkTimeFilters(filters: EventReadFilters): void {
  for (const name of ['fromTime', 'toTime'] as const) {
    const value = filters[name];
    if (value !== undefined && !Number.isSafeInteger(value)) {
      throw new TypeError(`events: ${name} must be epoch milliseconds`);
    }
  }
}

function filterConditions(filters: EventReadFilters): SQL[] {
  checkTimeFilters(filters);
  const conditions: SQL[] = [];
  if (filters.types !== undefined)
    conditions.push(inArray(events.type, [...filters.types]));
  if (filters.category !== undefined)
    conditions.push(eq(events.category, filters.category));
  if (filters.subjectId !== undefined)
    conditions.push(eq(events.subjectId, filters.subjectId));
  if (filters.clientId !== undefined)
    conditions.push(eq(events.clientId, filters.clientId));
  if (filters.fromTime !== undefined)
    conditions.push(gte(events.time, filters.fromTime));
  if (filters.toTime !== undefined)
    conditions.push(lt(events.time, filters.toTime));
  if (filters.actorId !== undefined)
    conditions.push(eq(events.actorId, filters.actorId));
  if (filters.requestIp !== undefined) {
    // As events_read_page compares them (migration 0115): as addresses.
    conditions.push(
      sql`case when pg_input_is_valid(${events.requestIp}, 'inet') then ${events.requestIp}::inet = ${filters.requestIp}::inet else false end`
    );
  }
  if (filters.targetId !== undefined) {
    conditions.push(
      sql`(${events.category} = 'admin' and ((${events.data} -> 'target' ->> 'id') = ${filters.targetId} or ${events.subjectId} = ${filters.targetId}))`
    );
  }
  return conditions;
}

function checkLimit(limit: number): number {
  if (
    !Number.isSafeInteger(limit) ||
    limit < 1 ||
    limit > EVENT_READ_LIMIT_MAX
  ) {
    throw new TypeError(
      `events: the limit must be an integer from 1 to ${EVENT_READ_LIMIT_MAX}`
    );
  }
  return limit;
}

/**
 * The categories a read with `filters` can return: its `category`, and the
 * categories of its `types` (a type the registry does not know may be of
 * either). An empty list of types covers none.
 */
function coveredCategories(filters: EventReadFilters): EventCategory[] {
  let covered: EventCategory[] =
    filters.category === undefined ? [...EVENT_CATEGORIES] : [filters.category];
  // A target is a member of admin events alone: a read by target covers no user event.
  if (filters.targetId !== undefined)
    covered = covered.filter((category) => category === 'admin');
  if (filters.types !== undefined) {
    const ofTypes = new Set<EventCategory>(
      filters.types.flatMap((type) => {
        const category = getEventType(type)?.category;
        return category === undefined ? [...EVENT_CATEGORIES] : [category];
      })
    );
    covered = covered.filter((category) => ofTypes.has(category));
  }
  return covered;
}

/**
 * The filter arguments of `events_read_page` with thirteen arguments
 * (migration 0115), in its order; `NULL` for a filter not set.
 */
function pageFilterArguments(filters: EventReadFilters): SQL {
  checkTimeFilters(filters);
  const text = (value: string | undefined) =>
    value === undefined ? sql`null::text` : sql`${value}::text`;
  const time = (value: number | undefined) =>
    value === undefined ? sql`null::bigint` : sql`${value}::bigint`;
  return sql.join(
    [
      filters.types === undefined
        ? sql`null::text[]`
        : sql`${sql.param([...filters.types])}::text[]`,
      text(filters.category),
      text(filters.subjectId),
      text(filters.clientId),
      time(filters.fromTime),
      text(filters.actorId),
      text(filters.requestIp),
      text(filters.targetId),
      time(filters.toTime),
    ],
    sql`, `
  );
}

/** Whether a read sets any filter, so a page may skip rows of the window it scans. */
function filtersSet(filters: EventReadFilters): boolean {
  return (
    filters.types !== undefined ||
    filters.category !== undefined ||
    filters.subjectId !== undefined ||
    filters.clientId !== undefined ||
    filters.fromTime !== undefined ||
    filters.toTime !== undefined ||
    filters.actorId !== undefined ||
    filters.requestIp !== undefined ||
    filters.targetId !== undefined
  );
}

/**
 * A row of a stream read: the horizon, the newest covered mark, the end of
 * the window the page scanned, and a row's columns.
 */
type StreamRow = ReadRow & {
  mark_xid: string | null;
  mark_seq: string | null;
  window_xid: string | null;
  window_seq: string | null;
};

/** Hand a committed event to the sink, which must never fail the write that made it. */
function handOver(telemetry: EventTelemetrySink, event: EventEnvelope): void {
  try {
    telemetry.record(event);
  } catch {
    // The event is stored; telemetry carries no guarantee (EventTelemetrySink).
  }
}

/**
 * Factory for the event store repository (ADR-019 Decision 8, issue #457).
 * See {@link EventsRepository} for the write rule, the read rule, the lag and
 * the telemetry.
 *
 * @param defaultDb - The root database: reads, and the writes of
 *   `emitInOwnTransaction`, run on it. With a telemetry sink, its
 *   transactions are made to report their commits (`trackCommits`).
 * @param options - The clock, and the telemetry sink (issue #541).
 * @returns Repository implementing {@link EventsRepository}
 */
export function createEventsRepository(
  defaultDb: Database,
  options: EventsRepositoryOptions = {}
): EventsRepository {
  const now = options.now ?? Date.now;
  const batchSize = options.verifyBatchSize ?? DEFAULT_VERIFY_BATCH_SIZE;
  if (!Number.isSafeInteger(batchSize) || batchSize < 1) {
    throw new TypeError(
      'createEventsRepository: verifyBatchSize must be a positive integer'
    );
  }

  const telemetry = options.telemetry;
  if (telemetry !== undefined) trackCommits(defaultDb);

  async function emit(
    tx: DbTransaction,
    event: UncheckedEvent,
    options: EmitOptions = {}
  ): Promise<string> {
    const { write, at = now() } = options;
    const built = buildEvent(event, at);
    let id: string;
    if (built.row.category === 'admin')
      id = await appendToChain(tx, built, write);
    else if (write === undefined) id = await insertEvent(tx, built.row);
    else {
      await write(tx, rowToWrite(built.row));
      id = built.row.id;
    }
    // A transaction opened elsewhere cannot report its commit, and the
    // event is then not handed over (see EventsRepository).
    if (telemetry !== undefined)
      afterCommit(tx, () => handOver(telemetry, built.envelope));
    return id;
  }

  return {
    emit,

    async emitInOwnTransaction(event) {
      const built = buildEvent(event, now());
      // Once either write returns, the event has committed: the admin
      // event's transaction, or the one INSERT on the root database, which
      // is a transaction of its own.
      const id =
        built.row.category === 'admin'
          ? // READ COMMITTED whatever the server's default, so the head is
            // read after the lock is taken, not from a snapshot taken while
            // waiting.
            await defaultDb.transaction((tx) => appendToChain(tx, built), {
              isolationLevel: 'read committed',
            })
          : await insertEvent(defaultDb, built.row);
      if (telemetry !== undefined) handOver(telemetry, built.envelope);
      return id;
    },

    async emitAdminEvent(tx, input: AdminEventInput) {
      if (!input.actor) {
        throw new TypeError(
          'emitAdminEvent: an admin change needs the actor who made it'
        );
      }
      const diff = shortenedAdminDiff(input.before, input.after, {
        secretFields: input.secretFields,
      });
      const data = {
        operation: input.operation,
        target: { type: input.target.type, id: input.target.id },
        diff: diff.changes,
        ...(diff.omitted === 0 ? {} : { omittedChanges: diff.omitted }),
        approvals: (input.approvals ?? []).map(storedApproval),
      };
      return emit(tx, {
        type: adminChangeApplied.type,
        realm: input.realm,
        actor: input.actor,
        ...(input.client === undefined ? {} : { client: input.client }),
        ...(input.request === undefined ? {} : { request: input.request }),
        data,
      });
    },

    async verifyChain(realmId, from): Promise<EventChainReport> {
      const realm = checkRealmId(realmId);
      const asked = from === undefined ? undefined : checkChainPoint(from);
      return defaultDb.transaction(
        async (tx) => {
          // Where retention left the chain (#536): the last admin row it
          // deleted, read in the snapshot the rows are read in.
          const [stored] = await tx
            .select({
              seq: eventChainAnchors.seq,
              hash: eventChainAnchors.hash,
            })
            .from(eventChainAnchors)
            .where(eq(eventChainAnchors.realmId, realm));
          const anchor: EventChainPoint | undefined = stored && {
            seq: stored.seq,
            hash: stored.hash.toString('hex'),
          };

          // The start: the point asked for, unless retention has deleted it,
          // and then the anchor, which the oldest row left must follow.
          let start: EventChainPoint = asked ??
            anchor ?? {
              seq: 0n,
              hash: EVENT_CHAIN_GENESIS_HASH.toString('hex'),
            };
          let pruned = asked === undefined && anchor !== undefined;
          if (
            asked !== undefined &&
            anchor !== undefined &&
            asked.seq <= anchor.seq
          ) {
            if (asked.seq === anchor.seq && asked.hash !== anchor.hash) {
              return {
                ok: false,
                realmId: realm,
                from: asked,
                rowsChecked: 0,
                break: { id: null, seq: asked.seq, reason: 'anchor_mismatch' },
              };
            }
            start = anchor;
            pruned = true;
          }

          let expectedPrev: Buffer = Buffer.from(start.hash, 'hex');
          let after = start.seq;
          let rowsChecked = 0;
          let head: (EventChainPoint & { id: string }) | null = null;

          // A point after the start is a row the caller saw: it must still be
          // there, unchanged, or cutting the chain back to before it, or
          // rewriting it, would verify. Retention's anchor names a row it
          // deleted, so that row may be gone; a row still there must match.
          if (start.seq > 0n) {
            const { rows: anchorRows } = await tx.execute<ChainRow>(sql`
              select ${ENVELOPE_COLUMNS}, ${events.prevHash} as "prev_hash", ${events.hash} as "hash"
              from ${events}
              where ${events.realmId} = ${realm} and ${events.seq} = ${start.seq.toString()}::bigint
            `);
            const [point] = anchorRows;
            const reason: EventChainBreakReason | undefined = !point
              ? pruned
                ? undefined
                : 'anchor_missing'
              : !Buffer.isBuffer(point.hash) || !point.hash.equals(expectedPrev)
                ? 'anchor_mismatch'
                : checkChainRow(point, point.prev_hash) && 'anchor_mismatch';
            if (reason) {
              return {
                ok: false,
                realmId: realm,
                from: start,
                rowsChecked,
                break: { id: point?.id ?? null, seq: start.seq, reason },
              };
            }
          }

          for (;;) {
            const { rows } = await tx.execute<ChainRow>(sql`
              select ${ENVELOPE_COLUMNS}, ${events.prevHash} as "prev_hash", ${events.hash} as "hash"
              from ${events}
              where ${events.realmId} = ${realm} and ${events.hash} is not null
                and ${events.seq} > ${after.toString()}::bigint
              order by ${events.seq}
              limit ${batchSize}
            `);
            for (const row of rows) {
              const seq = BigInt(row.seq);
              const reason = checkChainRow(row, expectedPrev);
              if (reason) {
                return {
                  ok: false,
                  realmId: realm,
                  from: start,
                  rowsChecked,
                  break: { id: row.id, seq, reason },
                };
              }
              rowsChecked += 1;
              expectedPrev = row.hash;
              head = { id: row.id, seq, hash: row.hash.toString('hex') };
            }
            const last = rows.at(-1);
            if (last === undefined || rows.length < batchSize) break;
            after = BigInt(last.seq);
          }
          return { ok: true, realmId: realm, from: start, rowsChecked, head };
        },
        { isolationLevel: 'repeatable read', accessMode: 'read only' }
      );
    },

    async readAfter(
      realmId,
      position,
      limit,
      filters = {}
    ): Promise<EventPage> {
      const realm = checkRealmId(realmId);
      const from = decodeEventPosition(position);
      if (from.realmId !== realm) {
        throw new EventPositionError(
          'event position: the position belongs to another realm'
        );
      }
      if (
        !Number.isSafeInteger(limit) ||
        limit < 1 ||
        limit > EVENT_READ_LIMIT_MAX
      ) {
        throw new TypeError(
          `events: the limit must be an integer from 1 to ${EVENT_READ_LIMIT_MAX}`
        );
      }

      // One statement, so the horizon and the rows come from one snapshot.
      // The horizon is that snapshot's xmin: every transaction below it has
      // ended, so the rows below it are final. The left join returns the
      // horizon even when no row qualifies.
      const where = and(
        eq(events.realmId, realm),
        sql`(${events.xid}, ${events.seq}) > (${from.xid.toString()}::xid8, ${from.seq.toString()}::bigint)`,
        sql`${events.xid} < "horizon"."xmin"`,
        ...filterConditions(filters)
      );
      const { rows } = await defaultDb.execute<ReadRow>(sql`
        select "horizon"."xmin"::text as "horizon", "page".*
        from (select pg_snapshot_xmin(pg_current_snapshot()) as "xmin") as "horizon"
        left join lateral (
          select ${ENVELOPE_COLUMNS}
          from ${events}
          where ${where}
          order by ${events.xid}, ${events.seq}
          limit ${limit}
        ) as "page" on true
      `);

      const page = rows
        .filter((row): row is ReadRow & EnvelopeRow => row.seq !== null)
        .map(toStoredEvent);
      let next: EventPosition;
      const last = page.length === limit ? page.at(-1) : undefined;
      if (last !== undefined) {
        next = last.position;
      } else {
        // Fewer rows than asked: every matching row below the horizon has been
        // returned, so reading on can start at the horizon itself. Rows of the
        // transaction at the horizon have seq >= 1 and still come after it.
        const horizon: EventPositionParts = {
          realmId: realm,
          xid: BigInt(returnedRow(rows, 'events: reading the horizon').horizon),
          seq: 0n,
        };
        next = encodeEventPosition(
          compareEventPositions(horizon, from) > 0 ? horizon : from
        );
      }
      return { events: page, next };
    },

    async readStream(
      realmId: string,
      from: EventStreamStart,
      limit: number,
      filters: EventReadFilters = {},
      client: DbClient = defaultDb
    ): Promise<EventStreamPage> {
      const realm = checkRealmId(realmId);
      checkLimit(limit);
      const filterArguments = pageFilterArguments(filters);

      if (from === 'latest') {
        // Every event of a transaction below the horizon can be read now, and
        // every later one comes after it.
        const { rows } = await client.execute<{ horizon: string }>(
          sql`select pg_snapshot_xmin(pg_current_snapshot())::text as "horizon"`
        );
        const horizon = rows[0]?.horizon;
        if (horizon === undefined)
          throw new Error('events: reading the horizon returned no row');
        return {
          expired: false,
          events: [],
          next: encodeEventPosition({
            realmId: realm,
            xid: BigInt(horizon),
            seq: 0n,
          }),
        };
      }

      let after: EventPositionParts | undefined;
      if (from !== 'earliest') {
        after = decodeEventPosition(from);
        if (after.realmId !== realm) {
          throw new EventPositionError(
            'event position: the position belongs to another realm'
          );
        }
      }
      const categories = coveredCategories(filters);

      // From `earliest`, the page starts at the newest covered mark. From a
      // position, it starts there, and reads no row (a limit of 0) when the
      // position is before that mark: the read is expired.
      const start =
        after === undefined
          ? sql`coalesce("mark"."xid", '0'::xid8), coalesce("mark"."seq", 0::bigint)`
          : sql`${after.xid.toString()}::xid8, ${after.seq.toString()}::bigint`;
      const pageLimit =
        after === undefined
          ? sql`${limit}::integer`
          : sql`case when ("mark"."xid", "mark"."seq") > (${after.xid.toString()}::xid8, ${after.seq.toString()}::bigint) then 0 else ${limit}::integer end`;

      // The end of the window the page scans. A read without filters takes
      // every row of the window up to its limit, which is below the window's
      // size, so a short page has reached the horizon and needs no end.
      const windowEnd = filtersSet(filters)
        ? sql`select "end"."xid", "end"."seq" from "events_read_window_end"(${realm}::uuid, ${start}) as "end"`
        : sql`select null::xid8 as "xid", null::bigint as "seq"`;

      // One statement, so the horizon, the marks, the window and the rows come
      // from one snapshot: the functions are STABLE and run in it, and read
      // below the same horizon.
      const { rows } = await client.execute<StreamRow>(sql`
        select "horizon"."xmin"::text as "horizon",
          "mark"."xid"::text as "mark_xid", "mark"."seq"::text as "mark_seq",
          "window_end"."xid"::text as "window_xid", "window_end"."seq"::text as "window_seq",
          "page".*
        from (select pg_snapshot_xmin(pg_current_snapshot()) as "xmin") as "horizon"
        left join lateral (
          select ${eventRetentionMarks.xid} as "xid", ${eventRetentionMarks.seq} as "seq"
          from ${eventRetentionMarks}
          where ${eventRetentionMarks.realmId} = ${realm}::uuid
            and ${eventRetentionMarks.category} = any(${sql.param(categories)}::text[])
          order by ${eventRetentionMarks.xid} desc, ${eventRetentionMarks.seq} desc
          limit 1
        ) as "mark" on true
        left join lateral (${windowEnd}) as "window_end" on true
        left join lateral (
          select ${ENVELOPE_COLUMNS}
          from "events_read_page"(${realm}::uuid, ${start}, ${pageLimit}, ${filterArguments}) as ${events}
          order by ${events.xid}, ${events.seq}
        ) as "page" on true
      `);

      const [first] = rows;
      if (!first) throw new Error('events: reading the stream returned no row');
      const mark: EventPositionParts | undefined =
        first.mark_xid === null || first.mark_seq === null
          ? undefined
          : {
              realmId: realm,
              xid: BigInt(first.mark_xid),
              seq: BigInt(first.mark_seq),
            };
      if (
        after !== undefined &&
        mark !== undefined &&
        compareEventPositions(after, mark) < 0
      ) {
        return { expired: true };
      }

      const page = rows
        .filter((row): row is StreamRow & EnvelopeRow => row.seq !== null)
        .map(toStoredEvent);
      const last = page.length === limit ? page.at(-1) : undefined;
      if (last !== undefined) {
        return { expired: false, events: page, next: last.position };
      }
      // Fewer rows than asked, of a full window: every row of the window the
      // filters match has been returned, so reading on starts after it.
      if (first.window_xid !== null && first.window_seq !== null) {
        return {
          expired: false,
          events: page,
          next: encodeEventPosition({
            realmId: realm,
            xid: BigInt(first.window_xid),
            seq: BigInt(first.window_seq),
          }),
        };
      }
      // Fewer rows than asked, and the window reached the horizon: every row
      // the read covers below it has been returned, so reading on starts at
      // the horizon, as readAfter's.
      const begin: EventPositionParts = after ??
        mark ?? { realmId: realm, xid: 0n, seq: 0n };
      const horizon: EventPositionParts = {
        realmId: realm,
        xid: BigInt(first.horizon),
        seq: 0n,
      };
      return {
        expired: false,
        events: page,
        next: encodeEventPosition(
          compareEventPositions(horizon, begin) > 0 ? horizon : begin
        ),
      };
    },

    async acceptsPlainPosition(
      position: string,
      client: DbClient = defaultDb
    ): Promise<boolean> {
      let from: EventPositionParts;
      try {
        from = decodeEventPosition(position);
      } catch (error) {
        if (error instanceof EventPositionError) return false;
        throw error;
      }
      const [limit] = await client
        .select({ xid: eventPlainCursorLimits.xid })
        .from(eventPlainCursorLimits)
        .limit(1);
      return limit !== undefined && from.xid <= limit.xid;
    },

    async oldestKept(
      realmId: string,
      client: DbClient = defaultDb
    ): Promise<OldestEventsKept> {
      const realm = checkRealmId(realmId);
      // Through a function (migration 0115), as the stream's reads are: the
      // admin role holds no SELECT on events.
      const { rows } = await client.execute<{
        category: string;
        time: string | null;
      }>(
        sql`select "kept"."category", "kept"."time"::text as "time" from "events_oldest_kept"(${realm}::uuid) as "kept"`
      );
      const kept: Record<EventCategory, number | null> = {
        user: null,
        admin: null,
      };
      for (const row of rows) {
        if ((EVENT_CATEGORIES as readonly string[]).includes(row.category)) {
          kept[row.category as EventCategory] =
            row.time === null ? null : Number(row.time);
        }
      }
      return kept;
    },

    async readSecurityLog(realmId, userId, read) {
      const realm = checkRealmId(realmId);
      const user = checkUserId(userId);
      if (!Number.isSafeInteger(read.fromTime)) {
        throw new TypeError('events: fromTime must be epoch milliseconds');
      }
      if (
        !Number.isSafeInteger(read.limit) ||
        read.limit < 1 ||
        read.limit > SECURITY_LOG_READ_LIMIT_MAX
      ) {
        throw new TypeError(
          `events: a security log read takes from 1 to ${SECURITY_LOG_READ_LIMIT_MAX} events`
        );
      }
      if (read.before !== undefined) {
        if (
          !Number.isSafeInteger(read.before.time) ||
          !UUID_PATTERN.test(read.before.id)
        ) {
          throw new TypeError(
            'events: a security log cursor is a time and an event id'
          );
        }
      }
      if (read.matches.length === 0) return [];
      const matches = JSON.stringify(
        read.matches.map((match) => ({
          type: match.type,
          ...(match.data === undefined ? {} : { data: match.data }),
        }))
      );
      // Through a function (migration 0118): `api` holds no SELECT on events.
      const { rows } = await defaultDb.execute<EnvelopeRow>(sql`
        select ${ENVELOPE_COLUMNS}
        from "events_security_log_page"(${realm}::uuid, ${user}, ${matches}::jsonb,
          ${read.fromTime}::bigint, ${read.before?.time ?? null}::bigint,
          ${read.before?.id ?? null}::uuid, ${read.limit}::integer) as ${events}
        order by ${events.time} desc, ${events.id} desc
      `);
      return rows.map(envelopeOf);
    },

    async findSecurityLogEntry(realmId, userId, eventId) {
      const realm = checkRealmId(realmId);
      const user = checkUserId(userId);
      if (!UUID_PATTERN.test(eventId))
        throw new TypeError('events: an event id is a UUID');
      const { rows } = await defaultDb.execute<EnvelopeRow>(sql`
        select ${ENVELOPE_COLUMNS}
        from "events_security_log_entry"(${realm}::uuid, ${user}, ${eventId}::uuid) as ${events}
      `);
      const [row] = rows;
      return row === undefined ? undefined : envelopeOf(row);
    },

    async reportedSessions(
      realmId,
      userId,
      reportType,
      sids,
      client = defaultDb
    ) {
      return reportedSessionsOf(
        client,
        checkRealmId(realmId),
        checkUserId(userId),
        reportType,
        sids
      );
    },

    async lockSessionReport(realmId, userId, reportType, sid, tx) {
      const realm = checkRealmId(realmId);
      const user = checkUserId(userId);
      await tx.execute(
        sql`select pg_advisory_xact_lock(hashtextextended(${SESSION_REPORT_LOCK_PREFIX}::text || ${user}::text || ':' || ${sid}::text, 0))`
      );
      const reported = await reportedSessionsOf(tx, realm, user, reportType, [
        sid,
      ]);
      return reported.has(sid);
    },

    async oldestUnreadEventAge() {
      // Through a function (migration 0033), so a role that holds only the
      // writer's grants, as the auth server may, reads the lag without SELECT.
      const { rows } = await defaultDb.execute<{ oldest: string | null }>(
        sql`select "events_oldest_unread_time"()::text as "oldest"`
      );
      const oldest = rows[0]?.oldest;
      if (oldest === null || oldest === undefined) return 0;
      return Math.max(0, now() - Number(oldest)) / 1000;
    },

    async importedAccounts(realmId) {
      const realm = checkRealmId(realmId);
      const rows = await defaultDb
        .select({
          userId: events.subjectId,
          sourceSubject: sql<string | null>`${events.data} ->> 'sourceSubject'`,
          identityProved: sql<
            string | null
          >`${events.data} ->> 'identityProved'`,
        })
        .from(events)
        .where(
          and(eq(events.realmId, realm), eq(events.type, USER_IMPORTED_EVENT))
        );
      return new Map(
        rows.flatMap(({ userId, sourceSubject, identityProved }) =>
          userId === null
            ? []
            : [
                [
                  userId,
                  { sourceSubject, identityProved: identityProved === 'true' },
                ] as const,
              ]
        )
      );
    },
  };
}
