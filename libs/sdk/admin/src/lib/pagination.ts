import type { AdminResult, CallInit } from './types.js';

/**
 * Cursor pagination over a list operation of the admin API (ADR-019
 * Decision 7): each page is `{ items, nextCursor }`, and the next page is the
 * same request with `query.cursor` set to `nextCursor`. The last page's
 * `nextCursor` is `null`; a page before it may hold fewer items than asked,
 * or none, and still name a cursor (a list that filters what it scans).
 *
 * A stream (`STREAM_OPERATIONS`: `events.list`) has no last page: its
 * `nextCursor` is never null, so a walk over the client's own stream
 * operation ends at the first empty page, which says no more events are
 * there yet, or that a filtered read found none in what it looked at. Read
 * it again later from the last cursor to follow the stream.
 */

/** The client's stream operations, which {@link markStream} marks. */
const streams = new WeakSet<object>();

/**
 * Mark `list` as a stream's operation: {@link pages} ends its walk at the
 * first empty page. The client marks its own; not part of the package's API.
 */
export function markStream(list: object): void {
  streams.add(list);
}

/** One page of a list operation. */
export interface Page<T> {
  readonly items: readonly T[];
  readonly nextCursor: string | null;
}

/** A request of a list operation: its query takes a cursor and a page size. */
export interface ListRequest {
  readonly query?: { readonly cursor?: string; readonly limit?: number };
}

/** A list operation of the client, such as `admin.realms.list`. */
export type ListOperation<R extends ListRequest, T> = (
  request: R,
  init?: CallInit
) => Promise<AdminResult<Page<T>>>;

/**
 * Every page of `list`, from the cursor `request` names (the first page when
 * none), until the last: a `null` cursor, or, for the client's own stream
 * operation, an empty page.
 *
 * @throws TypeError when the server answers the cursor it was given with items again, which would never end
 */
export async function* pages<R extends ListRequest, T>(
  list: ListOperation<R, T>,
  request: R,
  init?: CallInit
): AsyncGenerator<Page<T>, void, undefined> {
  const stream = streams.has(list);
  let cursor = request.query?.cursor;
  for (;;) {
    const query = {
      ...request.query,
      ...(cursor === undefined ? {} : { cursor }),
    };
    const { data } = await list({ ...request, query }, init);
    yield data;
    if (data.nextCursor === null || (stream && data.items.length === 0)) return;
    if (data.nextCursor === cursor) {
      throw new TypeError(
        'the list answered the cursor it was given: its pages would never end'
      );
    }
    cursor = data.nextCursor;
  }
}

/** Every item of `list`, page after page; see {@link pages}. */
export async function* paginate<R extends ListRequest, T>(
  list: ListOperation<R, T>,
  request: R,
  init?: CallInit
): AsyncGenerator<T, void, undefined> {
  for await (const page of pages(list, request, init)) yield* page.items;
}
