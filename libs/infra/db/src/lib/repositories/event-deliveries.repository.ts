import type { EventCategory } from '@qauth-labs/shared-events';
import { and, asc, eq, inArray, isNotNull, sql } from 'drizzle-orm';

import type {
  ClaimedEventDelivery,
  Database,
  DbClient,
  DueEventDestination,
  EventDeliveriesRepository,
  EventDeliveryAttemptRecord,
  EventDeliveryClaimRef,
  EventDeliveryDestination,
  EventFanOutResult,
  OfferedDestinations,
} from '../../types';
import {
  encodeEventPosition,
  type EventPosition,
  type EventPositionParts,
} from '../events/position';
import { oauthClients } from '../schema/core';
import {
  EVENT_DELIVERY_RESPONSE_EXCERPT_MAX_LENGTH,
  eventDeliveries,
  eventDeliveryAttempts,
  eventDeliveryPositions,
} from '../schema/event-deliveries';
import { events } from '../schema/events';
import { receivesBackchannelLogout } from './backchannel-logout-clients.repository';
import {
  ENVELOPE_COLUMNS,
  envelopeOf,
  type EnvelopeRow,
  EVENT_READ_LIMIT_MAX,
  EVENT_ROW_SCHEMA_VERSION,
} from './events.repository';
import { returnedRow } from './returned-row';

/**
 * The prefix of the fan-out lock key of one realm and route kind. The lock is
 * `pg_try_advisory_xact_lock(hashtextextended(prefix || realm_id || ':' ||
 * kind, 0))`, a key no other lock of QAuth uses.
 */
export const EVENT_FAN_OUT_LOCK_PREFIX = 'qauth:events:fan-out:';

/** The events one fan-out page reads, unless the caller says otherwise. */
export const DEFAULT_FAN_OUT_PAGE_SIZE = 500;

/** The pages one fan-out reads of a realm, unless the caller says otherwise. */
export const DEFAULT_FAN_OUT_PAGES_PER_REALM = 10;

/**
 * The error class of an attempt that reported no outcome: its worker died or
 * was stopped while it ran, and the lease ran out or was given back.
 */
export const ATTEMPT_INTERRUPTED = 'attempt_interrupted';

/** An error class: a short machine-readable word, never a message. */
const ERROR_CLASS_PATTERN = /^[a-z][a-z0-9_]{0,63}$/;

const UUID_PATTERN =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** The back-channel logout route's kind: its destinations are clients (`eachClient`). */
const BACKCHANNEL_LOGOUT_KIND = 'backchannel_logout';

const KIND_MAX_LENGTH = 32;
const DESTINATION_ID_MAX_LENGTH = 255;

/** An event as the fan-out reads it: what the filters match on, and its place. */
interface FanOutEventRow extends Record<string, unknown> {
  horizon: string;
  id: string | null;
  xid: string;
  seq: string;
  time: string;
  type: string;
  category: EventCategory;
  subject_type: string | null;
  subject_id: string | null;
  client_id: string | null;
}

/** A claimed row, with its event's columns. */
interface ClaimRow extends EnvelopeRow {
  delivery_id: string;
  destination_kind: string;
  destination_id: string;
  attempt: number;
  locked_until: string | null;
  status: string;
  pick_owner: string | null;
}

/** The earliest due notices of a client that are read for the users they are about. */
const OWNER_SCAN_LIMIT = 1000;

/** What one page of a realm's fan-out did. */
type PageOutcome =
  | { readonly kind: 'busy' }
  | { readonly kind: 'started' }
  | {
      readonly kind: 'read';
      readonly events: number;
      readonly deliveries: number;
      readonly full: boolean;
    };

function checkRealmId(realmId: string, caller: string): string {
  if (typeof realmId !== 'string' || !UUID_PATTERN.test(realmId)) {
    throw new TypeError(`eventDeliveries.${caller}: a realm id must be a UUID`);
  }
  return realmId.toLowerCase();
}

function checkKind(kind: string, caller: string): void {
  if (
    typeof kind !== 'string' ||
    kind === '' ||
    kind.length > KIND_MAX_LENGTH
  ) {
    throw new TypeError(
      `eventDeliveries.${caller}: a route kind must be 1 to ${KIND_MAX_LENGTH} characters`
    );
  }
}

function checkDestination(
  destination: EventDeliveryDestination,
  kinds: ReadonlySet<string>
): void {
  checkKind(destination.kind, 'fanOut');
  if (!kinds.has(destination.kind)) {
    throw new TypeError(
      `eventDeliveries.fanOut: a destination of kind "${destination.kind}", which the request does not serve`
    );
  }
  if (
    typeof destination.id !== 'string' ||
    destination.id === '' ||
    destination.id.length > DESTINATION_ID_MAX_LENGTH
  ) {
    throw new TypeError(
      `eventDeliveries.fanOut: a destination id must be 1 to ${DESTINATION_ID_MAX_LENGTH} characters`
    );
  }
  checkRealmId(destination.realmId, 'fanOut');
}

/** The longest backfill window of a fan-out (`EventFanOutRequest.backfillMs`): 30 days. */
export const FAN_OUT_BACKFILL_MAX_MS = 30 * 24 * 60 * 60 * 1000;

/**
 * The event types a backfilled position may start at: every type the
 * destinations take, or `null` when one of them takes every type.
 */
function backfillTypes(
  destinations: readonly EventDeliveryDestination[]
): string[] | null {
  const types = new Set<string>();
  for (const destination of destinations) {
    if (destination.types === undefined) return null;
    destination.types.forEach((type) => types.add(type));
  }
  return [...types];
}

function checkCount(
  value: number,
  min: number,
  max: number,
  what: string
): number {
  if (!Number.isSafeInteger(value) || value < min || value > max) {
    throw new TypeError(
      `eventDeliveries: ${what} must be an integer from ${min} to ${max}`
    );
  }
  return value;
}

function checkTime(value: number, what: string): number {
  if (!Number.isSafeInteger(value) || value < 0) {
    throw new TypeError(`eventDeliveries: ${what} must be epoch milliseconds`);
  }
  return value;
}

function checkOutcome(outcome: EventDeliveryAttemptRecord): void {
  if (outcome.result === 'hold') {
    checkTime(outcome.nextAttemptAt, 'nextAttemptAt');
    return;
  }
  const code = outcome.statusCode;
  if (
    code !== undefined &&
    (!Number.isInteger(code) || code < 100 || code > 599)
  ) {
    throw new TypeError(
      'eventDeliveries.record: a status code must be an integer from 100 to 599'
    );
  }
  if (
    outcome.result !== 'delivered' &&
    !ERROR_CLASS_PATTERN.test(outcome.errorClass)
  ) {
    throw new TypeError(
      'eventDeliveries.record: an error class must be lower-case letters, digits and _, at most 64'
    );
  }
  if (outcome.result === 'retry')
    checkTime(outcome.nextAttemptAt, 'nextAttemptAt');
  if (outcome.startedAt !== undefined)
    checkTime(outcome.startedAt, 'startedAt');
  const excerpt = outcome.responseExcerpt;
  if (
    excerpt !== undefined &&
    (typeof excerpt !== 'string' ||
      excerpt.length === 0 ||
      excerpt.length > EVENT_DELIVERY_RESPONSE_EXCERPT_MAX_LENGTH ||
      excerpt.includes('\u0000'))
  ) {
    throw new TypeError(
      `eventDeliveries.record: a response excerpt must be 1 to ${EVENT_DELIVERY_RESPONSE_EXCERPT_MAX_LENGTH} characters, without NUL`
    );
  }
}

/** A subject as one string, for a set lookup: its type and id joined by a NUL. */
const subjectKey = (type: string, id: string) => `${type}\u0000${id}`;

/** A destination with its subject filter as a set, built once per fan-out page. */
interface FanOutFilter {
  readonly destination: EventDeliveryDestination;
  /** The subjects, by {@link subjectKey}; `undefined` when the destination takes any. */
  readonly subjects: ReadonlySet<string> | undefined;
}

function fanOutFilter(destination: EventDeliveryDestination): FanOutFilter {
  return {
    destination,
    subjects:
      destination.subjects === undefined
        ? undefined
        : new Set(
            destination.subjects.map((subject) =>
              subjectKey(subject.type, subject.id)
            )
          ),
  };
}

/**
 * Whether a destination's filters take an event of this type, category,
 * subject and client. A type rule may make the subject filter read the
 * event's client instead, or nothing, and may take only one client's events.
 */
function matches(filter: FanOutFilter, event: FanOutEventRow): boolean {
  const { destination, subjects } = filter;
  const rules = destination.typeRules;
  const rule =
    rules !== undefined && Object.hasOwn(rules, event.type)
      ? rules[event.type]
      : undefined;
  if (rule?.clientId !== undefined && event.client_id !== rule.clientId)
    return false;
  const from = rule?.subjectFrom ?? 'subject';
  const about =
    from === 'client'
      ? event.client_id === null
        ? null
        : subjectKey('client', event.client_id)
      : event.subject_type === null || event.subject_id === null
        ? null
        : subjectKey(event.subject_type, event.subject_id);
  return (
    (destination.types === undefined ||
      destination.types.includes(event.type)) &&
    (destination.categories === undefined ||
      destination.categories.includes(event.category)) &&
    (subjects === undefined ||
      from === 'none' ||
      (about !== null && subjects.has(about)))
  );
}

/**
 * The latest position of a realm's stream that every destination has
 * finished: {@link EventDeliveriesRepository.minOffered}, and the bound of the
 * retention job (#536), which deletes only events at or before it.
 *
 * It is the lowest of:
 *
 * - each route kind's fan-out position in the realm: the events after it are
 *   not fanned out yet;
 * - the position just before the realm's oldest event with an unfinished
 *   delivery (`pending`): `delivered` and `failed` both count as finished,
 *   so a destination that is down for good blocks only until its retries
 *   run out;
 * - the read horizon, when the realm has no position: nothing below it is
 *   fanned out any more, and the events at or past it are not final.
 *
 * A destination listed with `eachClient` stands for clients it does not name,
 * so every pending delivery of its kind in the realm counts; the delivery
 * role ends one to a client that is disabled now at its next attempt.
 *
 * With `served`, a disabled destination does not block. For a route kind in
 * `served.kinds`, only the listed destinations count: a pending delivery to
 * any other destination of that kind is ignored, and so is the kind's
 * position when it has no listed destination in the realm (the fan-out
 * forgets such a position on its next run). A kind left out of
 * `served.kinds` counts in full, so a caller that lists no route, or whose
 * route could not be listed, never deletes ahead of a destination.
 *
 * One statement: the positions, the oldest unfinished delivery and the
 * horizon come from one snapshot, so a fan-out that commits between them
 * cannot be half seen. No later fan-out writes a row for an event at or
 * before the answer: a position only moves forward, and a new one starts at
 * the horizon.
 *
 * @internal
 */
export async function offeredPosition(
  db: DbClient,
  realmId: string,
  served?: OfferedDestinations
): Promise<EventPositionParts> {
  const servedKinds = [...new Set(served?.kinds ?? [])];
  const listed = (served?.destinations ?? []).filter(
    (destination) =>
      destination.realmId.toLowerCase() === realmId &&
      servedKinds.includes(destination.kind)
  );
  const wholeKinds = sql.param(
    listed.flatMap((destination) =>
      destination.eachClient === undefined ? [] : [destination.kind]
    )
  );
  const listedKinds = sql.param(listed.map((destination) => destination.kind));
  const listedIds = sql.param(listed.map((destination) => destination.id));
  const { rows } = await db.execute<{
    horizon: string;
    position_xid: string | null;
    position_seq: string | null;
    waiting_xid: string | null;
    waiting_seq: string | null;
  }>(sql`
    select pg_snapshot_xmin(pg_current_snapshot())::text as "horizon",
      "position"."xid"::text as "position_xid", "position"."seq"::text as "position_seq",
      "waiting"."xid"::text as "waiting_xid", "waiting"."seq"::text as "waiting_seq"
    from (select 1) as "one"
    left join lateral (
      select ${eventDeliveryPositions.xid} as "xid", ${eventDeliveryPositions.seq} as "seq"
      from ${eventDeliveryPositions}
      where ${eventDeliveryPositions.realmId} = ${realmId}
        and (not (${eventDeliveryPositions.destinationKind} = any(${sql.param(servedKinds)}::text[]))
          or ${eventDeliveryPositions.destinationKind} = any(${listedKinds}::text[]))
      order by ${eventDeliveryPositions.xid}, ${eventDeliveryPositions.seq}
      limit 1
    ) as "position" on true
    left join lateral (
      select ${eventDeliveries.eventXid} as "xid", ${eventDeliveries.eventSeq} as "seq"
      from ${eventDeliveries}
      where ${eventDeliveries.realmId} = ${realmId} and ${eventDeliveries.status} = 'pending'
        and (not (${eventDeliveries.destinationKind} = any(${sql.param(servedKinds)}::text[]))
          or ${eventDeliveries.destinationKind} = any(${wholeKinds}::text[])
          or exists (
            select 1 from unnest(${listedKinds}::text[], ${listedIds}::text[]) as "listed"("kind", "id")
            where "listed"."kind" = ${eventDeliveries.destinationKind}
              and "listed"."id" = ${eventDeliveries.destinationId}
          ))
      order by ${eventDeliveries.eventXid}, ${eventDeliveries.eventSeq}
      limit 1
    ) as "waiting" on true
  `);
  const row = returnedRow(
    rows,
    'eventDeliveries: reading the offered position'
  );
  // The lowest position of the realm's route kinds. Without one the realm
  // has no destination: nothing below the horizon is fanned out any more.
  let xid = BigInt(row.position_xid ?? row.horizon);
  let seq = BigInt(row.position_seq ?? '0');
  if (row.waiting_xid !== null && row.waiting_seq !== null) {
    // Everything before the oldest unfinished event is finished.
    const waitingXid = BigInt(row.waiting_xid);
    const before = BigInt(row.waiting_seq) - 1n;
    if (waitingXid < xid || (waitingXid === xid && before < seq)) {
      xid = waitingXid;
      seq = before;
    }
  }
  return { realmId, xid, seq };
}

/**
 * Factory for the delivery queue of the delivery role (ADR-019 Decision 8,
 * issue #460). See {@link EventDeliveriesRepository} for the guarantees.
 *
 * @param db - The database the delivery role connects to, as its own user
 *   (`eventDeliveryGrantStatements`).
 * @returns Repository implementing {@link EventDeliveriesRepository}
 */
export function createEventDeliveriesRepository(
  db: Database
): EventDeliveriesRepository {
  /**
   * One page of one realm for one route kind, in one transaction: read the
   * events after the position and below the horizon, write their delivery
   * rows, and move the position. The page's events, rows and new position
   * commit together, or none of them does.
   */
  async function fanOutPage(
    realmId: string,
    kind: string,
    destinations: readonly EventDeliveryDestination[],
    pageSize: number,
    now: number,
    backfillMs: number | undefined
  ): Promise<PageOutcome> {
    return db.transaction(
      async (tx): Promise<PageOutcome> => {
        const { rows: lock } = await tx.execute<{ locked: boolean }>(sql`
          select pg_try_advisory_xact_lock(hashtextextended(${EVENT_FAN_OUT_LOCK_PREFIX}::text || (${realmId})::uuid::text || ':' || ${kind}::text, 0)) as "locked"
        `);
        if (lock[0]?.locked !== true) return { kind: 'busy' };

        const [position] = await tx
          .select({
            xid: sql<string>`${eventDeliveryPositions.xid}::text`,
            seq: sql<string>`${eventDeliveryPositions.seq}::text`,
          })
          .from(eventDeliveryPositions)
          .where(
            and(
              eq(eventDeliveryPositions.realmId, realmId),
              eq(eventDeliveryPositions.destinationKind, kind)
            )
          );

        // A realm seen for the first time starts at the horizon: its
        // destinations receive what is committed from now on. A kind with a
        // backfill window starts just before the realm's first event of its
        // destinations' types inside the window instead. That event is below
        // the horizon, so every transaction still open, whose events may
        // commit later, is above the start and is read in turn.
        if (!position) {
          if (backfillMs === undefined) {
            await tx.execute(sql`
              insert into ${eventDeliveryPositions} (realm_id, destination_kind, xid, seq, updated_at)
              select ${realmId}::uuid, ${kind}, pg_snapshot_xmin(pg_current_snapshot()), 0, ${now}
              on conflict (realm_id, destination_kind) do nothing
            `);
          } else {
            const types = backfillTypes(destinations);
            await tx.execute(sql`
              insert into ${eventDeliveryPositions} (realm_id, destination_kind, xid, seq, updated_at)
              select ${realmId}::uuid, ${kind},
                coalesce("first"."xid", "horizon"."xmin"),
                coalesce("first"."seq" - 1, 0), ${now}
              from (select pg_snapshot_xmin(pg_current_snapshot()) as "xmin") as "horizon"
              left join lateral (
                select ${events.xid} as "xid", ${events.seq} as "seq"
                from ${events}
                where ${events.realmId} = ${realmId}
                  and ${events.time} >= ${now - backfillMs}
                  and ${events.xid} < "horizon"."xmin"
                  ${types === null ? sql`` : sql`and ${events.type} = any(${sql.param(types)}::text[])`}
                order by ${events.xid}, ${events.seq}
                limit 1
              ) as "first" on true
              on conflict (realm_id, destination_kind) do nothing
            `);
          }
          return { kind: 'started' };
        }

        // One statement, so the horizon and the rows come from one snapshot,
        // as in the event store's readAfter: every row below the horizon is
        // final, and none can still appear before the last one read.
        const { rows } = await tx.execute<FanOutEventRow>(sql`
          select "horizon"."xmin"::text as "horizon", "page".*
          from (select pg_snapshot_xmin(pg_current_snapshot()) as "xmin") as "horizon"
          left join lateral (
            select ${events.id} as "id", ${events.xid}::text as "xid", ${events.seq}::text as "seq",
              ${events.time}::text as "time", ${events.type} as "type", ${events.category} as "category",
              ${events.subjectType} as "subject_type", ${events.subjectId} as "subject_id",
              ${events.clientId} as "client_id"
            from ${events}
            where ${events.realmId} = ${realmId}
              and (${events.xid}, ${events.seq}) > (${position.xid}::xid8, ${position.seq}::bigint)
              and ${events.xid} < "horizon"."xmin"
            order by ${events.xid}, ${events.seq}
            limit ${pageSize}
          ) as "page" on true
        `);
        const read = rows.filter(
          (row): row is FanOutEventRow & { id: string } => row.id !== null
        );

        const kinds: string[] = [];
        const ids: string[] = [];
        const eventIds: string[] = [];
        const xids: string[] = [];
        const seqs: string[] = [];
        const times: string[] = [];
        const add = (
          destinationId: string,
          event: FanOutEventRow & { id: string }
        ): void => {
          kinds.push(kind);
          ids.push(destinationId);
          eventIds.push(event.id);
          xids.push(event.xid);
          seqs.push(event.seq);
          times.push(event.time);
        };
        const filters = destinations.map(fanOutFilter);
        const listed = filters.filter(
          ({ destination }) => destination.eachClient === undefined
        );
        const eachClient = filters.filter(
          ({ destination }) => destination.eachClient !== undefined
        );
        const named: Array<{
          clientId: string;
          event: FanOutEventRow & { id: string };
        }> = [];
        for (const event of read) {
          for (const filter of listed) {
            if (matches(filter, event)) add(filter.destination.id, event);
          }
          if (
            event.client_id !== null &&
            eachClient.some((filter) => matches(filter, event))
          ) {
            named.push({ clientId: event.client_id, event });
          }
        }
        if (named.length > 0) {
          // Only the clients this page names, by the unique (realm_id,
          // client_id) index: at most one page of them.
          const receivers = await tx
            .select({ id: oauthClients.id, clientId: oauthClients.clientId })
            .from(oauthClients)
            .where(
              and(
                eq(oauthClients.realmId, realmId),
                inArray(oauthClients.clientId, [
                  ...new Set(named.map(({ clientId }) => clientId)),
                ]),
                receivesBackchannelLogout
              )
            );
          const rowIds = new Map(
            receivers.map((client) => [client.clientId, client.id])
          );
          for (const { clientId, event } of named) {
            const id = rowIds.get(clientId);
            if (id !== undefined) add(id, event);
          }
        }
        let deliveries = 0;
        if (kinds.length > 0) {
          const inserted = await tx.execute(sql`
            insert into ${eventDeliveries} (destination_kind, destination_id, event_id, realm_id,
              event_xid, event_seq, event_time, next_attempt_at, created_at, updated_at)
            select "row"."kind", "row"."id", "row"."event_id", ${realmId}::uuid,
              "row"."xid"::xid8, "row"."seq"::bigint, "row"."time"::bigint, ${now}, ${now}, ${now}
            from unnest(${sql.param(kinds)}::text[], ${sql.param(ids)}::text[],
              ${sql.param(eventIds)}::uuid[], ${sql.param(xids)}::text[],
              ${sql.param(seqs)}::text[], ${sql.param(times)}::text[])
              as "row"("kind", "id", "event_id", "xid", "seq", "time")
            on conflict on constraint event_deliveries_event_destination_unique do nothing
          `);
          deliveries = inserted.rowCount ?? 0;
        }

        // A full page moves the position to its last event. A short one has
        // read every row below the horizon, so the position moves to the
        // horizon itself, as readAfter's `next` does; never backwards.
        const full = read.length === pageSize;
        let next = { xid: BigInt(position.xid), seq: BigInt(position.seq) };
        const last = full ? read.at(-1) : undefined;
        if (last !== undefined) {
          next = { xid: BigInt(last.xid), seq: BigInt(last.seq) };
        } else {
          const horizon = BigInt(
            returnedRow(rows, 'eventDeliveries: reading the events to fan out')
              .horizon
          );
          if (horizon > next.xid) next = { xid: horizon, seq: 0n };
        }
        await tx
          .update(eventDeliveryPositions)
          .set({ xid: next.xid, seq: next.seq, updatedAt: now })
          .where(
            and(
              eq(eventDeliveryPositions.realmId, realmId),
              eq(eventDeliveryPositions.destinationKind, kind)
            )
          );
        return { kind: 'read', events: read.length, deliveries, full };
      },
      { isolationLevel: 'read committed' }
    );
  }

  return {
    async fanOut(request): Promise<EventFanOutResult> {
      const now = checkTime(request.now, 'now');
      const pageSize = checkCount(
        request.pageSize ?? DEFAULT_FAN_OUT_PAGE_SIZE,
        1,
        EVENT_READ_LIMIT_MAX,
        'pageSize'
      );
      const maxPages = checkCount(
        request.maxPagesPerRealm ?? DEFAULT_FAN_OUT_PAGES_PER_REALM,
        1,
        1000,
        'maxPagesPerRealm'
      );
      const kinds = new Set<string>();
      for (const kind of request.kinds) {
        checkKind(kind, 'fanOut');
        kinds.add(kind);
      }
      const backfill = new Map<string, number>();
      for (const [kind, ms] of Object.entries(request.backfillMs ?? {})) {
        checkKind(kind, 'fanOut');
        backfill.set(
          kind,
          checkCount(ms, 0, FAN_OUT_BACKFILL_MAX_MS, `backfillMs.${kind}`)
        );
      }
      // One stream per realm and kind: its destinations and its position.
      const streams = new Map<
        string,
        {
          realmId: string;
          kind: string;
          destinations: EventDeliveryDestination[];
        }
      >();
      for (const destination of request.destinations) {
        checkDestination(destination, kinds);
        const realmId = destination.realmId.toLowerCase();
        const key = `${realmId}:${destination.kind}`;
        const stream = streams.get(key) ?? {
          realmId,
          kind: destination.kind,
          destinations: [],
        };
        stream.destinations.push(destination);
        streams.set(key, stream);
      }
      const result = {
        realms: 0,
        skippedRealms: 0,
        events: 0,
        deliveries: 0,
        more: false,
      };
      // A node that serves no kind touches no position: another node may.
      if (kinds.size === 0) return result;
      const pairs = [...streams.values()];
      const pairRealms = sql.param(pairs.map((pair) => pair.realmId));
      const pairKinds = sql.param(pairs.map((pair) => pair.kind));

      // A realm without a destination of a kind keeps no position for it: a
      // destination added later starts from its own time, not from where an
      // earlier one stopped. Only the kinds this node serves are touched.
      await db.execute(sql`
        delete from ${eventDeliveryPositions}
        where ${eventDeliveryPositions.destinationKind} = any(${sql.param([...kinds])}::text[])
          and not exists (
            select 1 from unnest(${pairRealms}::uuid[], ${pairKinds}::text[]) as "pair"("realm", "kind")
            where "pair"."realm" = ${eventDeliveryPositions.realmId}
              and "pair"."kind" = ${eventDeliveryPositions.destinationKind}
          )
      `);
      if (pairs.length === 0) return result;

      // Only the streams with work: no position yet, or a final event after it.
      const { rows: waiting } = await db.execute<{
        realm_id: string;
        kind: string;
      }>(sql`
        select "pair"."realm"::text as "realm_id", "pair"."kind" as "kind"
        from unnest(${pairRealms}::uuid[], ${pairKinds}::text[]) as "pair"("realm", "kind")
        left join ${eventDeliveryPositions}
          on ${eventDeliveryPositions.realmId} = "pair"."realm"
          and ${eventDeliveryPositions.destinationKind} = "pair"."kind"
        where ${eventDeliveryPositions.realmId} is null or exists (
          select 1 from ${events}
          where ${events.realmId} = "pair"."realm"
            and (${events.xid}, ${events.seq}) > (${eventDeliveryPositions.xid}, ${eventDeliveryPositions.seq})
            and ${events.xid} < pg_snapshot_xmin(pg_current_snapshot())
        )
      `);

      for (const { realm_id: realmId, kind } of waiting) {
        const destinations =
          streams.get(`${realmId}:${kind}`)?.destinations ?? [];
        let pages = 0;
        for (;;) {
          const page = await fanOutPage(
            realmId,
            kind,
            destinations,
            pageSize,
            now,
            backfill.get(kind)
          );
          if (page.kind === 'busy') {
            result.skippedRealms += 1;
            break;
          }
          if (pages === 0) result.realms += 1;
          pages += 1;
          if (page.kind === 'started') break;
          result.events += page.events;
          result.deliveries += page.deliveries;
          if (!page.full) break;
          if (pages >= maxPages) {
            result.more = true;
            break;
          }
        }
      }
      return result;
    },

    async dueDestinations(kinds, now): Promise<DueEventDestination[]> {
      checkTime(now, 'now');
      const due: DueEventDestination[] = [];
      for (const kind of new Set(kinds)) {
        checkKind(kind, 'dueDestinations');
        // A loose index scan of idx_event_deliveries_due: one descent per
        // destination with a pending row, to its earliest due row.
        // A back-channel logout destination is a client. One that set its
        // address itself is listed once for each user with a notice due there,
        // its owners, whose slots the role bounds.
        const owners =
          kind === BACKCHANNEL_LOGOUT_KIND
            ? sql`left join ${oauthClients} on ${oauthClients.id} = "heads"."id"::uuid
              left join lateral (
                select distinct coalesce(${events.subjectId}, "heads"."id") as "owner"
                from (
                  select ${eventDeliveries.eventId} as "event_id" from ${eventDeliveries}
                  where ${eventDeliveries.status} = 'pending'
                    and ${eventDeliveries.destinationKind} = ${kind}
                    and ${eventDeliveries.destinationId} = "heads"."id"
                    and ${eventDeliveries.nextAttemptAt} <= ${now}
                  order by ${eventDeliveries.nextAttemptAt}
                  limit ${OWNER_SCAN_LIMIT}
                ) as "due_row"
                left join ${events} on ${events.id} = "due_row"."event_id"
                where ${oauthClients.id} is not null
                  and ${oauthClients.backchannelLogoutUriSource} is distinct from 'admin'
              ) as "owners" on true`
            : sql`cross join (select null::text as "owner") as "owners"`;
        const { rows } = await db.execute<{
          id: string;
          owner: string | null;
        }>(sql`
          with recursive "heads" as (
            (select ${eventDeliveries.destinationId} as "id", ${eventDeliveries.nextAttemptAt} as "due",
               ${eventDeliveries.eventId} as "event_id"
             from ${eventDeliveries}
             where ${eventDeliveries.status} = 'pending' and ${eventDeliveries.destinationKind} = ${kind}
             order by ${eventDeliveries.destinationId}, ${eventDeliveries.nextAttemptAt}
             limit 1)
            union all
            select "next"."id", "next"."due", "next"."event_id"
            from "heads" cross join lateral (
              select ${eventDeliveries.destinationId} as "id", ${eventDeliveries.nextAttemptAt} as "due",
                ${eventDeliveries.eventId} as "event_id"
              from ${eventDeliveries}
              where ${eventDeliveries.status} = 'pending' and ${eventDeliveries.destinationKind} = ${kind}
                and ${eventDeliveries.destinationId} > "heads"."id"
              order by ${eventDeliveries.destinationId}, ${eventDeliveries.nextAttemptAt}
              limit 1
            ) as "next"
          )
          select "heads"."id", "owners"."owner" from "heads" ${owners} where "heads"."due" <= ${now}
        `);
        for (const row of rows) {
          due.push({
            kind,
            id: row.id,
            ...(row.owner === null ? {} : { owner: row.owner }),
          });
        }
      }
      return due;
    },

    async claim(request): Promise<ClaimedEventDelivery[]> {
      const now = checkTime(request.now, 'now');
      const leaseMs = checkCount(
        request.leaseMs,
        1,
        24 * 60 * 60_000,
        'leaseMs'
      );
      const maxAttempts = checkCount(
        request.maxAttempts,
        1,
        1000,
        'maxAttempts'
      );
      const picks = request.picks.filter((pick) => pick.limit > 0);
      if (picks.length === 0) return [];
      for (const pick of picks) {
        checkKind(pick.kind, 'claim');
        checkCount(pick.limit, 1, 1000, 'a pick limit');
      }
      const leaseEnd = now + leaseMs;

      // The claim counts the attempt and leases the row: `next_attempt_at`
      // becomes the lease's end, so the row comes due again only when the
      // lease runs out. A row whose attempts are used up was interrupted on
      // its last one; it ends `failed` here instead of being attempted again.
      const { rows } = await db.execute<ClaimRow>(sql`
        with "pick" as (
          select * from unnest(${sql.param(picks.map((pick) => pick.kind))}::text[],
            ${sql.param(picks.map((pick) => pick.id))}::text[],
            ${sql.param(picks.map((pick) => pick.limit))}::int[],
            ${sql.param(picks.map((pick) => pick.owner ?? null))}::text[]) as "pick"("kind", "id", "n", "owner")
        ), "picked" as (
          select "row"."id", "pick"."owner" from "pick" cross join lateral (
            select ${eventDeliveries.id} as "id" from ${eventDeliveries}
            where ${eventDeliveries.destinationKind} = "pick"."kind"
              and ${eventDeliveries.destinationId} = "pick"."id"
              and ${eventDeliveries.status} = 'pending'
              and ${eventDeliveries.nextAttemptAt} <= ${now}
              -- An event stored in a later layout waits for a node that reads it.
              and exists (
                select 1 from ${events}
                where ${events.id} = ${eventDeliveries.eventId}
                  and ${events.schemaVersion} <= ${EVENT_ROW_SCHEMA_VERSION}
                  and ("pick"."owner" is null
                    or coalesce(${events.subjectId}, ${eventDeliveries.destinationId}) = "pick"."owner")
              )
            order by ${eventDeliveries.nextAttemptAt}
            limit "pick"."n"
            for update skip locked
          ) as "row"
        )
        update ${eventDeliveries} set
          attempt_count = case when attempt_count < ${maxAttempts} then attempt_count + 1 else attempt_count end,
          status = case when attempt_count < ${maxAttempts} then 'pending' else 'failed' end,
          locked_until = case when attempt_count < ${maxAttempts} then ${leaseEnd}::bigint end,
          next_attempt_at = case when attempt_count < ${maxAttempts} then ${leaseEnd} else next_attempt_at end,
          last_error_class = case when attempt_count < ${maxAttempts} then last_error_class else ${ATTEMPT_INTERRUPTED} end,
          finished_at = case when attempt_count < ${maxAttempts} then null else ${now}::bigint end,
          updated_at = ${now}
        from "picked", ${events}
        where ${eventDeliveries.id} = "picked"."id" and ${events.id} = ${eventDeliveries.eventId}
        returning ${eventDeliveries.id} as "delivery_id",
          ${eventDeliveries.destinationKind} as "destination_kind",
          ${eventDeliveries.destinationId} as "destination_id",
          ${eventDeliveries.attemptCount} as "attempt",
          ${eventDeliveries.lockedUntil}::text as "locked_until",
          ${eventDeliveries.status} as "status",
          "picked"."owner" as "pick_owner",
          ${ENVELOPE_COLUMNS}
      `);

      return rows
        .filter((row) => row.status === 'pending' && row.locked_until !== null)
        .map((row) => {
          let event: ClaimedEventDelivery['event'];
          try {
            event = envelopeOf(row);
          } catch {
            event = null;
          }
          return {
            id: row.delivery_id,
            attempt: row.attempt,
            destinationKind: row.destination_kind,
            destinationId: row.destination_id,
            realmId: row.realm_id,
            eventId: row.id,
            lockedUntil: Number(row.locked_until),
            event,
            ...(row.pick_owner === null ? {} : { owner: row.pick_owner }),
          };
        });
    },

    async record(claim, outcome, now): Promise<boolean> {
      checkTime(now, 'now');
      checkOutcome(outcome);
      if (outcome.result === 'hold') {
        // No attempt was made: give back the one the claim counted, and keep
        // the last failure as it was.
        const held = await db
          .update(eventDeliveries)
          .set({
            attemptCount: sql`${eventDeliveries.attemptCount} - 1`,
            lockedUntil: null,
            nextAttemptAt: outcome.nextAttemptAt,
            updatedAt: now,
          })
          .where(claimed(claim));
        return (held.rowCount ?? 0) > 0;
      }
      const done = outcome.result !== 'retry';
      const statusCode = outcome.statusCode ?? null;
      const errorClass =
        outcome.result === 'delivered' ? null : outcome.errorClass;
      // The outcome and its row of the delivery history, in one statement:
      // the history row is written exactly when the claim still held the
      // delivery and the outcome was stored (#538).
      const result = await db.execute(sql`
        with "recorded" as (
          update ${eventDeliveries} set
            status = ${outcome.result === 'retry' ? 'pending' : outcome.result},
            locked_until = null,
            next_attempt_at = ${outcome.result === 'retry' ? outcome.nextAttemptAt : sql`${eventDeliveries.nextAttemptAt}`},
            last_status_code = ${statusCode},
            last_error_class = ${errorClass},
            finished_at = ${done ? now : null}::bigint,
            updated_at = ${now}
          where ${eventDeliveries.id} = ${claim.id}
            and ${eventDeliveries.attemptCount} = ${claim.attempt}
            and ${eventDeliveries.status} = 'pending'
            and ${eventDeliveries.lockedUntil} is not null
            and (${claim.lockedUntil ?? null}::bigint is null
              or ${eventDeliveries.lockedUntil} = ${claim.lockedUntil ?? null}::bigint)
          returning ${eventDeliveries.id} as "id"
        )
        insert into ${eventDeliveryAttempts} (delivery_id, attempt, result, status_code,
          error_class, response_excerpt, started_at, finished_at)
        select "recorded"."id", ${claim.attempt}::int, ${outcome.result}::varchar,
          ${statusCode}::smallint, ${errorClass}::varchar,
          ${outcome.responseExcerpt ?? null}::varchar, ${outcome.startedAt ?? now}::bigint,
          ${now}::bigint
        from "recorded"
      `);
      return (result.rowCount ?? 0) > 0;
    },

    async release(claims, now): Promise<number> {
      checkTime(now, 'now');
      if (claims.length === 0) return 0;
      const result = await db.execute(sql`
        update ${eventDeliveries} set locked_until = null, next_attempt_at = ${now},
          last_error_class = ${ATTEMPT_INTERRUPTED}, updated_at = ${now}
        from unnest(${sql.param(claims.map((claim) => claim.id))}::uuid[],
          ${sql.param(claims.map((claim) => claim.attempt))}::int[],
          ${sql.param(claims.map((claim) => claim.lockedUntil ?? null))}::bigint[])
          as "claim"("id", "attempt", "locked_until")
        where ${eventDeliveries.id} = "claim"."id"
          and ${eventDeliveries.attemptCount} = "claim"."attempt"
          and ${eventDeliveries.status} = 'pending'
          and ${eventDeliveries.lockedUntil} is not null
          and ("claim"."locked_until" is null
            or ${eventDeliveries.lockedUntil} = "claim"."locked_until")
      `);
      return result.rowCount ?? 0;
    },

    async minOffered(realmId): Promise<EventPosition> {
      const realm = checkRealmId(realmId, 'minOffered');
      return encodeEventPosition(await offeredPosition(db, realm));
    },

    async pendingByKind(): Promise<Record<string, number>> {
      const rows = await db
        .select({
          kind: eventDeliveries.destinationKind,
          count: sql<number>`count(*)::int`,
        })
        .from(eventDeliveries)
        .where(eq(eventDeliveries.status, 'pending'))
        .groupBy(eventDeliveries.destinationKind);
      return Object.fromEntries(rows.map((row) => [row.kind, row.count]));
    },

    async deliveryLagSeconds(now): Promise<number> {
      checkTime(now, 'now');
      // The oldest event an unfinished row waits on, and the oldest event the
      // fan-out has not read yet (the first after each position).
      const { rows } = await db.execute<{ oldest: string | null }>(sql`
        select least(
          (select min(${eventDeliveries.eventTime}) from ${eventDeliveries}
           where ${eventDeliveries.status} = 'pending'),
          (select min("unread"."time") from ${eventDeliveryPositions} cross join lateral (
             select ${events.time} as "time" from ${events}
             where ${events.realmId} = ${eventDeliveryPositions.realmId}
               and (${events.xid}, ${events.seq}) > (${eventDeliveryPositions.xid}, ${eventDeliveryPositions.seq})
             order by ${events.xid}, ${events.seq}
             limit 1
           ) as "unread")
        )::text as "oldest"
      `);
      const oldest = rows[0]?.oldest;
      if (oldest === null || oldest === undefined) return 0;
      return Math.max(0, now - Number(oldest)) / 1000;
    },

    async listForEvent(eventId) {
      if (typeof eventId !== 'string' || !UUID_PATTERN.test(eventId)) {
        throw new TypeError(
          'eventDeliveries.listForEvent: an event id must be a UUID'
        );
      }
      return db
        .select()
        .from(eventDeliveries)
        .where(eq(eventDeliveries.eventId, eventId))
        .orderBy(asc(eventDeliveries.createdAt), asc(eventDeliveries.id));
    },
  };
}

/**
 * The row a claim still holds: the attempt it made is the row's latest, the
 * row is not finished, and its lease was not given back, nor taken by a
 * later claim (the lease end, when the claim names it).
 */
function claimed(claim: EventDeliveryClaimRef) {
  return and(
    eq(eventDeliveries.id, claim.id),
    eq(eventDeliveries.attemptCount, claim.attempt),
    eq(eventDeliveries.status, 'pending'),
    isNotNull(eventDeliveries.lockedUntil),
    claim.lockedUntil === undefined
      ? undefined
      : eq(eventDeliveries.lockedUntil, claim.lockedUntil)
  );
}
