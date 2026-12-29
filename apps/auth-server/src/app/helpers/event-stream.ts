import type { EventEnvelope } from '@qauth-labs/shared-events';
import type { FastifyInstance } from 'fastify';

import { CursorExpiredError, InvalidCursorError } from './api-request-errors';

/**
 * THE EVENT STREAM READ (ADR-018 §3, ADR-019 Decision 8, issue #539): one
 * page of a realm's events from a cursor, and the cursor to read on from.
 * The admin API's `events.list` answers it, and the account API's security
 * log is to read it too, narrowed to the person's own subject; one read, so
 * both keep the same order, cursor and refusals.
 *
 * - The events come oldest first, in the order the event store's read rule
 *   gives (`readStream`): only rows whose transaction has ended, so a cursor
 *   never passes an event that commits later.
 * - The cursor is the event store's position, opaque, and the same whatever
 *   the filters: a reader may change its filters and read on from it. It is
 *   never `null`: a page with no event still answers where to read on from.
 * - `earliest` starts after the newest event deleted of the categories the
 *   read covers, or at the stream's start when none has been; `latest` after
 *   every event that can be read now. No cursor is `earliest`.
 * - One read looks at no more than 5000 events after its start, so a page
 *   with filters may be short, or empty, while more events follow.
 * - A cursor that does not parse, or that another realm's read answered, is
 *   `invalid_cursor` (400). One older than an event retention has deleted, of
 *   a category the read covers, is `cursor_expired` (410): the reader starts
 *   again from `earliest` and accepts the gap.
 *
 * Delivery is at least once: a reader that loses the cursor of a page reads
 * the page again. Each event keeps its `id`, so it drops what it has seen.
 */

type EventsRepository = FastifyInstance['repositories']['events'];
type ReadStream = EventsRepository['readStream'];
type StreamStart = Parameters<ReadStream>[1];
type StreamClient = Parameters<ReadStream>[4];

/** The filters of a read: they combine with AND, and none of them moves the cursor. */
export type EventStreamFilters = NonNullable<Parameters<ReadStream>[3]>;

/** The two starts a reader names instead of a cursor. */
export const EVENT_STREAM_STARTS = Object.freeze([
  'earliest',
  'latest',
] as const);

/** What one read asks for. */
export interface EventStreamRequest {
  readonly realmId: string;
  /** A cursor a read of this realm answered, `earliest` or `latest`; `earliest` when absent. */
  readonly cursor?: string;
  /** The most events to answer. */
  readonly limit: number;
  readonly filters?: EventStreamFilters;
}

/** One page of the stream: the list shape of #506, with a cursor that is never `null`. */
export interface EventStreamPage {
  readonly items: EventEnvelope[];
  readonly nextCursor: string;
}

/**
 * Read one page of `request.realmId`'s stream.
 *
 * @param events - the event store, or a view of it that answers `readStream`
 * @param client - the transaction to read in, such as an admin handler's
 * @throws {InvalidCursorError} on a cursor that does not parse, or another realm's
 * @throws {CursorExpiredError} on a cursor before an event deleted of a category the read covers
 */
export async function readEventStream(
  events: Pick<EventsRepository, 'readStream'>,
  request: EventStreamRequest,
  client?: StreamClient
): Promise<EventStreamPage> {
  // A cursor is checked by the store: `earliest` and `latest` are no position's text.
  const start = (request.cursor ?? 'earliest') as StreamStart;
  let page: Awaited<ReturnType<ReadStream>>;
  try {
    page = await events.readStream(
      request.realmId,
      start,
      request.limit,
      request.filters ?? {},
      client
    );
  } catch (error) {
    // The store's EventPositionError, matched by name: the auth server does
    // not import the database library.
    if (error instanceof Error && error.name === 'EventPositionError') {
      throw new InvalidCursorError(
        "The cursor is not one this realm's event stream answered."
      );
    }
    throw error;
  }
  if (page.expired) throw new CursorExpiredError();
  return {
    items: page.events.map((stored) => stored.event),
    nextCursor: page.next,
  };
}
