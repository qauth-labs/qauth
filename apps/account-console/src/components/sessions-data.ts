/**
 * WHAT THE SESSIONS SECTION SHOWS AND SENDS (#688, ACC-06), for the page and
 * the console's server alike: the person's sessions as the page reads them
 * from the account API's answer, the states the checks' build shows, and the
 * inputs of its three actions. No server code: the page's own bundle imports
 * it.
 */

/** Where a session started, approximately: the account API's `Location`. */
export interface SessionLocation {
  /** ISO 3166-1 alpha-2. */
  readonly country: string;
  readonly region?: string;
}

/** One session, as the page shows it: what the account API answered, read. */
export interface ConsoleSession {
  readonly id: string;
  /**
   * Whether it is this browser's: the one the console's sign-in came through
   * (the account API's `current`, or the `sid` of the console's ID token).
   */
  readonly current: boolean;
  /** When it started, as RFC 3339. */
  readonly createdAt: string;
  /** When it was last used, as RFC 3339. */
  readonly lastSeenAt: string;
  /** A label from the user agent, such as `Firefox on Linux`. */
  readonly device: string;
  /** Absent when unknown: the page says so. */
  readonly location?: SessionLocation;
}

/** The sessions, as the page shows them. */
export interface ConsoleSessions {
  /** The most recently used first, as the account API lists them. */
  readonly items: readonly ConsoleSession[];
  /** Whether the person has more sessions than the page shows: the API had another page. */
  readonly more: boolean;
}

/** The most sessions the page shows: one page of the account API's list. */
export const SESSIONS_SHOWN = 100;

/** The longest device label the contract's `Device.label` holds. */
const DEVICE_LABEL_MAX = 96;

/** The longest region the contract's `Location.region` holds. */
const REGION_MAX = 64;

/** A session's id: a UUID, as the account API names one. */
export const SESSION_ID =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value);

/** An RFC 3339 date-time, at most 64 characters, that `Date` reads. */
const isDateTime = (value: unknown): value is string =>
  typeof value === 'string' &&
  value.length <= 64 &&
  /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/.test(
    value
  ) &&
  !Number.isNaN(Date.parse(value));

/** A short text the contract bounds: one character to `max`. */
const isText = (value: unknown, max: number): value is string =>
  typeof value === 'string' && value.length >= 1 && value.length <= max;

/** The location in `value`, `undefined` for none, `null` for one the contract would refuse. */
function locationOf(value: unknown): SessionLocation | undefined | null {
  if (value === undefined) return undefined;
  if (!isRecord(value)) return null;
  const { country, region } = value;
  if (typeof country !== 'string' || !/^[A-Z]{2}$/.test(country)) return null;
  if (region !== undefined && !isText(region, REGION_MAX)) return null;
  return { country, ...(region === undefined ? {} : { region }) };
}

/** One session of the API's answer, or `undefined` when it is not what the contract states. */
function sessionOf(value: unknown): ConsoleSession | undefined {
  if (!isRecord(value)) return undefined;
  const { id, current, createdAt, lastSeenAt, device } = value;
  if (
    typeof id !== 'string' ||
    !SESSION_ID.test(id) ||
    typeof current !== 'boolean'
  ) {
    return undefined;
  }
  if (!isDateTime(createdAt) || !isDateTime(lastSeenAt)) return undefined;
  if (!isRecord(device) || !isText(device['label'], DEVICE_LABEL_MAX))
    return undefined;
  const location = locationOf(value['location']);
  if (location === null) return undefined;
  return {
    id,
    current,
    createdAt,
    lastSeenAt,
    device: device['label'],
    ...(location === undefined ? {} : { location }),
  };
}

/**
 * The sessions in `value`, the account API's answer to `GET /sessions`, or
 * `undefined` when it is not what the contract states: the page shows nothing
 * it cannot read. Only the members the page shows are kept.
 *
 * "This session" is the one the account API marks `current`: the one the
 * console's access token came through. A refreshed access token names no
 * session, and the API then marks none; the session the console's sign-in
 * came through, `ownSid` (its ID token's `sid`), is this browser's then.
 */
export function sessionsOf(
  value: unknown,
  ownSid?: string
): ConsoleSessions | undefined {
  if (!isRecord(value) || !Array.isArray(value['items'])) return undefined;
  const { items, nextCursor } = value;
  if (nextCursor !== null && typeof nextCursor !== 'string') return undefined;
  if ((items as unknown[]).length > SESSIONS_SHOWN) return undefined;
  const sessions: ConsoleSession[] = [];
  for (const item of items as unknown[]) {
    const session = sessionOf(item);
    if (session === undefined) return undefined;
    sessions.push(session);
  }
  if (sessions.filter((session) => session.current).length > 1)
    return undefined;
  const marked = sessions.some((session) => session.current);
  const own = ownSid?.toLowerCase();
  return {
    items: marked
      ? sessions
      : sessions.map((session) =>
          session.id === own ? { ...session, current: true } : session
        ),
    more: nextCursor !== null,
  };
}

/** This browser's session, and the others of the account. */
const THIS_BROWSER: ConsoleSession = {
  id: '3f2a9c1e-7b4d-4e8f-9a6b-1c2d3e4f5a6b',
  current: true,
  createdAt: '2026-12-21T08:14:05Z',
  lastSeenAt: '2026-12-21T08:31:40Z',
  device: 'Firefox on Linux',
  location: { country: 'DE', region: 'Berlin' },
};

/**
 * The sessions the checks' build shows by `?state=` on `/sessions`
 * (`components/section-route.tsx`, `STATE_PREVIEW`): this browser's session
 * alone. Every other build drops them with the code that reads them.
 */
export const SESSIONS_PREVIEWS = {
  'only-this': { items: [THIS_BROWSER], more: false },
} as const satisfies Record<string, ConsoleSessions>;

export type SessionsPreview = keyof typeof SESSIONS_PREVIEWS;

/** The action that ends one session: the account API's `account.sessions.delete`. */
export const SESSION_END_ACTION = 'sessions.end';

/**
 * The action that signs out everywhere but this browser:
 * `account.sessions.endAll` with `keepCurrent`.
 */
export const SESSIONS_END_OTHERS_ACTION = 'sessions.endOthers';

/** The action that signs out everywhere, this browser too: `account.sessions.endAll`. */
export const SESSIONS_END_ALL_ACTION = 'sessions.endAll';

/** The page's input of ending one session, checked: its id and nothing else. */
export function sessionEndInputOf(
  value: unknown
): { readonly sessionId: string } | undefined {
  if (!isRecord(value) || Object.keys(value).length !== 1) return undefined;
  const { sessionId } = value;
  return typeof sessionId === 'string' && SESSION_ID.test(sessionId)
    ? { sessionId }
    : undefined;
}
