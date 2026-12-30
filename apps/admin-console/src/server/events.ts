import { AdminApiError, type AdminSchemas } from '@qauth-labs/admin';
import { isRedirect } from '@tanstack/react-router';

import { failureOf, type ListFailure } from './administration';
import {
  isRealmRefused,
  isSignedOut,
  loadConsoleView,
  logged,
  type RealmSummary,
  requireSignedIn,
} from './console-data';
import { currentRequest } from './request-context';

/**
 * WHAT THE EVENT VIEWERS LOAD (#706, ADR-020 §3, ADR-019 Decision 7), on the
 * server only, as the other signed-in pages do (`console-data.ts`): a page of
 * the realm's user events or admin events (`events.list`), the event types
 * with the readable title each shows (`eventTypes.list`), and how long the
 * realm keeps its events and the oldest it holds (`eventRetention.get`).
 *
 * The events come oldest first from a cursor, as the admin API answers them:
 * one cursor model, which the page's address carries (`?cursor=`). A
 * filtered call of the admin API looks at no more than 5,000 events, so its
 * page may be short, or empty, while more follow: a page reads on, a bounded
 * number of calls ({@link readEventPage}). It reads nothing else, and changes
 * nothing: no operation of the admin API changes or deletes an event.
 *
 * What the page shows of an event is narrowed here from the envelope the
 * admin API answered, which the SDK types as an open object: a member of
 * another shape is left out, never trusted. An admin event's diff comes
 * masked from the admin API, every secret value as `***`: the page shows it
 * as it came, and marks the masked values.
 */

/** Which events a viewer shows: an end user's own activity, or an administrator's changes. */
export type EventCategory = 'user' | 'admin';

/** The most events one page shows. */
export const EVENTS_PAGE_SIZE = 50;

/**
 * The most calls of `events.list` one page makes while a filtered read comes
 * back short: each counts against the admin's own rate limit, which every
 * other admin call shares.
 */
export const EVENT_READS_MAX = 3;

/** The most pages of `eventTypes.list` a page reads: 600 types. */
const EVENT_TYPE_PAGES = 3;

/** The filters of the event viewers, as their query parameters. */
export type EventFilterName =
  | 'user'
  | 'client'
  | 'ip'
  | 'actor'
  | 'target'
  | 'type'
  | 'from'
  | 'to';

/**
 * The filters each viewer offers (#706): user events by the user, the client,
 * the IP address, the type and the days; admin events by the admin who acted,
 * the target, the type and the days.
 */
export const EVENT_FILTERS: Readonly<
  Record<EventCategory, readonly EventFilterName[]>
> = {
  user: ['user', 'client', 'ip', 'type', 'from', 'to'],
  admin: ['actor', 'target', 'type', 'from', 'to'],
};

/** The filters as the page's form holds them: each one the admin typed, as typed. */
export type EventFilters = Partial<Record<EventFilterName, string>>;

/** An actor, a subject or a target, as an event names it. */
export interface EventParty {
  readonly type: string;
  /** Its identifier; `null` when the event names none, as for QAuth itself. */
  readonly id: string | null;
}

/** A value of a diff, as the page shows it. */
export interface ShownValue {
  /** The value as JSON, or the masked marker `***`. */
  readonly text: string;
  /** Whether it is a secret's value, which the admin API masked. */
  readonly masked: boolean;
}

/** One changed field of an admin event's diff. */
export interface ShownChange {
  /** The field, as a JSON Pointer into the target, such as `/smtp/host`. */
  readonly path: string;
  /** The value before; `null` when the field did not exist. */
  readonly before: ShownValue | null;
  /** The value after; `null` when the field no longer exists. */
  readonly after: ShownValue | null;
}

/** One approval an admin change ran on (ADR-019 Decision 7, two-admin approval). */
export interface ShownApproval {
  /** The account of the admin who approved. */
  readonly approverId: string;
  /** The passkey credential the approval was given with. */
  readonly credentialId: string;
  /** Who created the approver's account: the two-admin rule binds accounts, not people. */
  readonly approverCreatedBy: EventParty | null;
  readonly approvedAt: string | null;
  /** Whether the approver is the admin who made the change: the requester's own step-up. */
  readonly requester: boolean;
}

/** One event as the viewers show it. */
export interface ShownEvent {
  readonly id: string;
  /** The raw type, such as `urn:qauth:event:user.signed_in:v1-rc.0`. */
  readonly type: string;
  readonly time: string;
  readonly category: EventCategory;
  readonly actor: EventParty | null;
  readonly subject: EventParty | null;
  /** The `client_id` the request came through. */
  readonly clientId: string | null;
  readonly ip: string | null;
  readonly userAgent: string | null;
  readonly traceId: string | null;
  /** An admin change's operation, such as `clients.update`. */
  readonly operation: string | null;
  /** What an admin change changed. */
  readonly target: EventParty | null;
  /** An admin change's diff, every secret masked; `null` for an event that carries none. */
  readonly diff: readonly ShownChange[] | null;
  /** The approvals an admin change ran on; `null` for an event that records none. */
  readonly approvals: readonly ShownApproval[] | null;
  /**
   * The whole event as indented JSON, as the admin API answered it: every
   * member the page shows and those it does not, such as the actor's
   * delegation chain.
   */
  readonly recorded: string;
}

/** How long the realm keeps one category of its events, and how far back they reach. */
export interface CategoryRetention {
  readonly retentionDays: number;
  /** The oldest event of the category the realm holds; `null` when it holds none. */
  readonly oldestEventTime: string | null;
}

/** The viewer of the realm's user events or admin events. */
export type EventsView =
  | {
      readonly kind: 'shown';
      readonly realm: RealmSummary;
      readonly category: EventCategory;
      /** The filters in force, as typed. */
      readonly filters: EventFilters;
      /** The filters typed that the admin API does not take; no event is read while one is. */
      readonly invalid: readonly EventFilterName[];
      readonly events: readonly ShownEvent[];
      /** The cursor this page read from; `null` for the start of what the realm keeps. */
      readonly cursor: string | null;
      /** The cursor of the next page; `null` when the stream holds no more for now. */
      readonly nextCursor: string | null;
      /** The event types of the category, with their titles; `null` when they could not be read. */
      readonly types: readonly AdminSchemas.AdminEventType[] | null;
      /** How long the realm keeps the category's events; `null` when it could not be read. */
      readonly retention: CategoryRetention | null;
      /** The event the page opens in its drawer (`?event=`); `null` for none. */
      readonly selected: ShownEvent | null;
      /** Whether `?event=` named an event this page does not show. */
      readonly selectedMissing: boolean;
      /**
       * Why the page's cursor could not be read from: `expired` when the
       * events after it were deleted under the realm's retention, `invalid`
       * when the realm never handed it out; `null` when it was read.
       */
      readonly cursorLost: 'expired' | 'invalid' | null;
    }
  | ListFailure;

type Admin = Awaited<ReturnType<typeof requireSignedIn>>['admin'];

/** The query `events.list` takes. */
export type EventListQuery = NonNullable<
  Parameters<Admin['events']['list']>[0]['query']
>;

/** The filters of an `events.list` query: all of it but the page. */
export type EventFilterQuery = Omit<EventListQuery, 'limit' | 'cursor'>;

const UUID_PATTERN =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const DATE_PATTERN = /^(\d{4})-(\d{2})-(\d{2})$/;
/** An event type, as the registry names it (`EVENT_TYPE_PATTERN` of the event contract). */
export const EVENT_TYPE_PATTERN =
  /^urn:qauth:event:[a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*)+:v[1-9][0-9]*(?:-rc\.(?:0|[1-9][0-9]*))?$/;
/** An IPv4 address as the admin API takes one: four decimal parts, none with a leading zero. */
const IPV4_PATTERN =
  /^(?:(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9][0-9]|[0-9])\.){3}(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9][0-9]|[0-9])$/;
/** The characters an IPv6 address is written with. */
const IPV6_CHARACTERS = /^[0-9A-Fa-f:.]{2,45}$/;
/** The last day a "to" filter takes: the day after it must still have a four-digit year. */
const LAST_DAY = '9999-12-30';
/** A character no admin types in a filter: a control character. */
// oxlint-disable-next-line no-control-regex -- the control characters are what it finds
const CONTROL = /[\u0000-\u001f\u007f]/;
/** The masked value of a secret, as the admin API answers it in a diff. */
const MASKED = '***';

/** A cursor as the admin API takes one, or `undefined`. */
export function cursorOf(value: string | null | undefined): string | undefined {
  return value !== null &&
    value !== undefined &&
    /^[\x21-\x7e]{1,512}$/.test(value)
    ? value
    : undefined;
}

/** Whether `value` is a day typed `YYYY-MM-DD` that the calendar holds. */
function isDay(value: string): boolean {
  const match = DATE_PATTERN.exec(value);
  if (match === null) return false;
  const [, year, month, day] = match;
  const date = new Date(Date.UTC(Number(year), Number(month) - 1, Number(day)));
  return date.toISOString().slice(0, 10) === value;
}

/**
 * Whether `value` is an IP address the admin API takes: an IPv4 one, or an
 * IPv6 one, which it takes when a URL's host in brackets parses, as here.
 */
function isAddress(value: string): boolean {
  if (IPV4_PATTERN.test(value)) return true;
  if (!IPV6_CHARACTERS.test(value) || !value.includes(':')) return false;
  try {
    new URL(`http://[${value}]/`);
    return true;
  } catch {
    return false;
  }
}

/** Whether a filter's typed value is one the admin API takes. */
function filterAccepts(name: EventFilterName, value: string): boolean {
  switch (name) {
    case 'ip':
      return isAddress(value);
    case 'type':
      return EVENT_TYPE_PATTERN.test(value);
    case 'from':
      return isDay(value);
    case 'to':
      return isDay(value) && value <= LAST_DAY;
    default:
      return value.length <= 255 && !CONTROL.test(value);
  }
}

/**
 * The viewer's filters in a page's query: each one typed, trimmed, and the
 * names of those the admin API would refuse, which the page marks.
 */
export function filtersOf(
  category: EventCategory,
  params: URLSearchParams
): { readonly filters: EventFilters; readonly invalid: EventFilterName[] } {
  const filters: EventFilters = {};
  const invalid: EventFilterName[] = [];
  for (const name of EVENT_FILTERS[category]) {
    const value = params.get(name)?.trim().slice(0, 1024);
    if (value === undefined || value === '') continue;
    filters[name] = value;
    if (!filterAccepts(name, value)) invalid.push(name);
  }
  if (
    filters.from !== undefined &&
    filters.to !== undefined &&
    !invalid.includes('from') &&
    !invalid.includes('to') &&
    filters.to < filters.from
  ) {
    invalid.push('to');
  }
  return { filters, invalid };
}

/** The start of `day` in UTC, as the admin API takes a time. */
const startOf = (day: string) => `${day}T00:00:00.000Z`;

/** The start of the day after `day` in UTC: "on or before `day`" is "before" it. */
function dayAfter(day: string): string {
  const date = new Date(startOf(day));
  date.setUTCDate(date.getUTCDate() + 1);
  return date.toISOString();
}

/**
 * A user's id as events record it: an account's UUID in lower case, as an
 * admin may paste one in upper case. The actor and the target may name a
 * client, whose id keeps its case, so they are sent as typed.
 */
const userIdOf = (value: string) =>
  UUID_PATTERN.test(value) ? value.toLowerCase() : value;

/** The query `events.list` takes for a viewer's valid `filters`. */
export function eventQueryOf(
  category: EventCategory,
  filters: EventFilters
): EventFilterQuery {
  return {
    category,
    ...(filters.user === undefined ? {} : { subject: userIdOf(filters.user) }),
    ...(filters.client === undefined ? {} : { client: filters.client }),
    ...(filters.ip === undefined ? {} : { ip: filters.ip }),
    ...(filters.actor === undefined ? {} : { actor: filters.actor }),
    ...(filters.target === undefined ? {} : { target: filters.target }),
    ...(filters.type === undefined ? {} : { type: [filters.type] }),
    ...(filters.from === undefined ? {} : { from: startOf(filters.from) }),
    ...(filters.to === undefined ? {} : { to: dayAfter(filters.to) }),
  };
}

/**
 * A page of the realm's events from `cursor`. A filtered call looks at no
 * more than 5,000 events, so its answer may be short, or empty, while more
 * follow: the page reads on, up to {@link EVENT_READS_MAX} calls, and stops
 * once it holds {@link EVENTS_PAGE_SIZE} events; at the first empty answer
 * once it holds one, which is the newest events or a stretch the filters do
 * not match, and the next page reads on from there; or when a call answers
 * the cursor it was given, as nothing further can be read now. Each call
 * asks for no more than the page still lacks, so the next page starts right
 * after its last event.
 *
 * The cursor of a read that reached the newest events still moves on every
 * call (every admin call writes an audit row, which moves the database's
 * horizon): an unchanged cursor alone never ends a page, so a page with no
 * event reads all {@link EVENT_READS_MAX} calls.
 */
export async function readEventPage(
  list: (query: EventListQuery) => Promise<{
    readonly items: readonly AdminSchemas.AdminEvent[];
    readonly nextCursor: string;
  }>,
  query: EventFilterQuery,
  cursor: string | undefined
): Promise<{
  readonly events: AdminSchemas.AdminEvent[];
  readonly nextCursor: string | null;
}> {
  const events: AdminSchemas.AdminEvent[] = [];
  let at = cursor;
  for (let read = 0; read < EVENT_READS_MAX; read += 1) {
    const page = await list({
      ...query,
      limit: EVENTS_PAGE_SIZE - events.length,
      ...(at === undefined ? {} : { cursor: at }),
    });
    events.push(...page.items);
    const moved = page.nextCursor !== at;
    at = page.nextCursor;
    if (events.length >= EVENTS_PAGE_SIZE) return { events, nextCursor: at };
    if (!moved) return { events, nextCursor: null };
    if (page.items.length === 0 && events.length > 0)
      return { events, nextCursor: at };
  }
  return { events, nextCursor: at ?? null };
}

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value);

const textMember = (value: unknown): string | null =>
  typeof value === 'string' && value !== '' ? value : null;

/** An actor, a subject or a target, from its member of the envelope. */
function partyOf(value: unknown): EventParty | null {
  if (!isRecord(value)) return null;
  const type = textMember(value['type']);
  if (type === null) return null;
  return { type, id: textMember(value['id']) };
}

/** A value of a diff, as JSON, the masked marker as itself. */
function shownValue(value: unknown): ShownValue {
  if (value === MASKED) return { text: MASKED, masked: true };
  return { text: JSON.stringify(value) ?? 'null', masked: false };
}

/** An admin change's diff, or `null` when the event carries none. */
function diffOf(data: Record<string, unknown>): ShownChange[] | null {
  const diff = data['diff'];
  if (!Array.isArray(diff)) return null;
  return diff.filter(isRecord).flatMap((change) => {
    const path = textMember(change['path']);
    if (path === null) return [];
    return [
      {
        path,
        before: Object.hasOwn(change, 'before')
          ? shownValue(change['before'])
          : null,
        after: Object.hasOwn(change, 'after')
          ? shownValue(change['after'])
          : null,
      },
    ];
  });
}

/** An admin change's approvals, or `null` when the event records none. */
function approvalsOf(
  data: Record<string, unknown>,
  actor: EventParty | null
): ShownApproval[] | null {
  const approvals = data['approvals'];
  if (!Array.isArray(approvals)) return null;
  return approvals.filter(isRecord).flatMap((approval) => {
    const approverId = textMember(approval['approverId']);
    const credentialId = textMember(approval['credentialId']);
    if (approverId === null || credentialId === null) return [];
    return [
      {
        approverId,
        credentialId,
        approverCreatedBy: partyOf(approval['approverCreatedBy']),
        approvedAt: textMember(approval['approvedAt']),
        requester: actor?.type === 'user' && actor.id === approverId,
      },
    ];
  });
}

/** What the page shows of an event the admin API answered; `null` for one it cannot show. */
export function shownEventOf(
  event: AdminSchemas.AdminEvent
): ShownEvent | null {
  const id = textMember(event['id']);
  const type = textMember(event['type']);
  const time = textMember(event['time']);
  const category = event['category'];
  if (id === null || type === null || time === null) return null;
  if (category !== 'user' && category !== 'admin') return null;
  const actor = partyOf(event['actor']);
  const request = isRecord(event['request']) ? event['request'] : {};
  const client = isRecord(event['client']) ? event['client'] : {};
  const data = isRecord(event['data']) ? event['data'] : {};
  const subject = partyOf(event['subject']);
  const changeTarget = partyOf(data['target']);
  return {
    id,
    type,
    time,
    category,
    actor,
    subject,
    clientId: textMember(client['id']),
    ip: textMember(request['ip']),
    userAgent: textMember(request['userAgent']),
    traceId: textMember(request['traceId']),
    operation: textMember(data['operation']),
    // An admin change names what it changed; another admin event, such as an account
    // disabled, is about its subject.
    target: category === 'admin' ? (changeTarget ?? subject) : null,
    diff: diffOf(data),
    approvals: approvalsOf(data, actor),
    recorded: JSON.stringify(event, null, 2),
  };
}

/**
 * The event types of `category`, or of both, with their titles; `null` when the admin API refuses
 * or fails.
 */
export async function eventTypesOf(
  admin: Admin,
  realmId: string,
  category?: EventCategory
): Promise<AdminSchemas.AdminEventType[] | null> {
  try {
    const types: AdminSchemas.AdminEventType[] = [];
    let cursor: string | undefined;
    for (let read = 0; read < EVENT_TYPE_PAGES; read += 1) {
      const page = await admin.eventTypes.list({
        path: { realmId },
        query: {
          ...(category === undefined ? {} : { category }),
          limit: 200,
          ...(cursor === undefined ? {} : { cursor }),
        },
      });
      types.push(...page.data.items);
      if (page.data.nextCursor === null) break;
      cursor = page.data.nextCursor;
    }
    return types;
  } catch (error) {
    // Signed out: the page's own catch sends the admin to the signed-out page.
    if (isSignedOut(error)) throw error;
    if (!isRealmRefused(error))
      logged(error, 'the console could not read the event types');
    return null;
  }
}

/** How long the realm keeps the events of `category`; `null` when the admin API refuses or fails. */
async function retentionOf(
  admin: Admin,
  realmId: string,
  category: EventCategory
): Promise<CategoryRetention | null> {
  try {
    const answer = await admin.eventRetention.get({ path: { realmId } });
    return answer.data[category];
  } catch (error) {
    if (isSignedOut(error)) throw error;
    if (!isRealmRefused(error))
      logged(error, 'the console could not read the event retention');
    return null;
  }
}

/** Why the admin API would not read from a cursor, or `null` when `error` is another. */
export function cursorLostBy(error: unknown): 'expired' | 'invalid' | null {
  if (!(error instanceof AdminApiError)) return null;
  if (error.status === 410 && error.code === 'cursor_expired') return 'expired';
  if (error.status === 400 && error.code === 'invalid_cursor') return 'invalid';
  return null;
}

/**
 * A page of the realm's events of `category` (`events.list`), oldest first,
 * from the page's cursor and with its filters; the event types with their
 * titles, and the category's retention. While a filter is one the admin API
 * would refuse, no event is read: the page marks the filter instead. A
 * cursor the admin API no longer reads from (an old address) shows why, with
 * the way back to the oldest events.
 */
export async function loadEvents(category: EventCategory): Promise<EventsView> {
  const view = await loadConsoleView();
  const { admin } = await requireSignedIn();
  const { url } = currentRequest();
  const realmId = view.selected.id;
  const params = url?.searchParams ?? new URLSearchParams();
  const { filters, invalid } = filtersOf(category, params);
  const cursor = cursorOf(params.get('cursor'));
  const eventId = params.get('event');
  try {
    const readPage = async () => {
      if (invalid.length > 0)
        return { events: [], nextCursor: null, cursorLost: null };
      try {
        const read = await readEventPage(
          async (query) =>
            (await admin.events.list({ path: { realmId }, query })).data,
          eventQueryOf(category, filters),
          cursor
        );
        return { ...read, cursorLost: null };
      } catch (error) {
        const cursorLost = cursor === undefined ? null : cursorLostBy(error);
        if (cursorLost === null) throw error;
        return { events: [], nextCursor: null, cursorLost };
      }
    };
    const [page, types, retention] = await Promise.all([
      readPage(),
      eventTypesOf(admin, realmId, category),
      retentionOf(admin, realmId, category),
    ]);
    const events = page.events.flatMap((event) => {
      const shown = shownEventOf(event);
      return shown === null ? [] : [shown];
    });
    const wanted =
      eventId !== null && UUID_PATTERN.test(eventId)
        ? eventId.toLowerCase()
        : null;
    const selected =
      wanted === null
        ? null
        : (events.find((event) => event.id === wanted) ?? null);
    return {
      kind: 'shown',
      realm: view.selected,
      category,
      filters,
      invalid,
      events,
      cursor: cursor ?? null,
      nextCursor: page.nextCursor,
      types,
      retention,
      selected,
      selectedMissing: eventId !== null && selected === null,
      cursorLost: page.cursorLost,
    };
  } catch (error) {
    if (isRedirect(error)) throw error;
    return failureOf(
      error,
      `the console could not read the ${category} events`
    );
  }
}
