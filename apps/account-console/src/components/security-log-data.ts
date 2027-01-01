/**
 * WHAT THE SECURITY LOG SHOWS AND SENDS (#689, ACC-06), for the page and the
 * console's server alike: the account's security log as the page reads it
 * from the account API's answer (`account.securityLog.list`), the states the
 * checks' build shows, and the input of its one action, "This wasn't me"
 * (`account.securityLog.report`). No server code: the page's own bundle
 * imports it.
 */

/**
 * Every kind of entry, in the order the account API's contract lists them
 * (`SECURITY_LOG_KIND_NAMES` of `@qauth-labs/shared-account-contract`), which
 * the page's filter offers. The console reaches no contract library, only the
 * design system and the plain profile checks (ADR-019 Decision 5), so it
 * holds its own copy; a test keeps it equal to the published contract's `SecurityLogKind`.
 */
export const SECURITY_LOG_KINDS = [
  'signed_in',
  'new_device',
  'second_factor_failed',
  'session_ended',
  'password_changed',
  'credential_added',
  'credential_removed',
  'credential_disabled',
  'recovery_code_used',
  'recovery_codes_regenerated',
  'recovery_codes_failed',
  'send_ceiling_reached',
  'identifier_changed',
  'setup_link_issued',
  'account_linked',
  'account_unlinked',
  'consent_granted',
  'consent_revoked',
] as const;

export type SecurityLogKind = (typeof SECURITY_LOG_KINDS)[number];

/** The kinds whose entry names a credential (`credentialType`), as the contract requires. */
const CREDENTIAL_KINDS: ReadonlySet<SecurityLogKind> = new Set([
  'credential_added',
  'credential_removed',
  'credential_disabled',
]);

/** Who caused an entry, as CAEP names it: the person, an admin, a realm policy, or QAuth itself. */
export type SecurityLogInitiator = 'user' | 'admin' | 'policy' | 'system';

const INITIATORS: ReadonlySet<string> = new Set([
  'user',
  'admin',
  'policy',
  'system',
]);

/**
 * The credentials a credential entry names, as the contract lists them:
 * `recovery_codes` is the set of recovery codes an admin removed.
 */
export const SECURITY_LOG_CREDENTIALS = [
  'password',
  'passkey',
  'totp',
  'recovery_codes',
] as const;

/** The credential a credential entry names. */
export type SecurityLogCredential = (typeof SECURITY_LOG_CREDENTIALS)[number];

const CREDENTIALS: ReadonlySet<string> = new Set(SECURITY_LOG_CREDENTIALS);

/** Where an entry happened, approximately: the account API's `Location`. Never an address. */
export interface SecurityLogLocation {
  /** ISO 3166-1 alpha-2. */
  readonly country: string;
  readonly region?: string;
  readonly city?: string;
}

/** The app an entry concerns: its `client_id`, and the name it declared about itself. */
export interface SecurityLogClient {
  /** Absent for an id the contract would not give: the page then says it cannot show it. */
  readonly id?: string;
  readonly name?: string;
}

/** One entry of the log, as the page shows it: what the account API answered, read. */
export interface SecurityLogEntry {
  /** The entry's id: the id of the event it was built from. */
  readonly id: string;
  readonly kind: SecurityLogKind;
  /** When it happened, as RFC 3339 in UTC. */
  readonly occurredAt: string;
  readonly initiator: SecurityLogInitiator;
  /** Whether it came through an act-chain token: an admin or an agent acting for the person. */
  readonly delegated: boolean;
  /** Whether "This wasn't me" may be reported on it: a sign-in not yet reported. */
  readonly reportable: boolean;
  /** A label from the user agent, such as `Firefox on Linux`, when the event recorded one. */
  readonly device?: string;
  readonly location?: SecurityLogLocation;
  readonly client?: SecurityLogClient;
  /** For the credential kinds: which credential. */
  readonly credentialType?: SecurityLogCredential;
  /** On a `consent_granted`: an AI agent's new grant (#1688). Absent for any other app. */
  readonly newAgentGrant?: true;
}

/** One page of the log, as the page shows it. */
export interface ConsoleSecurityLog {
  /** The newest first, as the account API lists them. */
  readonly items: readonly SecurityLogEntry[];
  /** How many entries of the page it could not read, when there are any: the page says so. */
  readonly unreadable?: number;
  /** The cursor of the next, older page; `null` on the last page. */
  readonly nextCursor: string | null;
}

/** The log as the section shows it: one page, the kind it is filtered by, and whether it is the first. */
export interface SecurityLogView {
  readonly log: ConsoleSecurityLog;
  /** The one kind the page lists, as the person chose it; absent for every kind. */
  readonly kind?: SecurityLogKind;
  /** Whether the page is an older one, which the person reached by "Show older". */
  readonly older: boolean;
}

/** How many entries a page of the log shows: one page of the account API's list. */
export const SECURITY_LOG_PAGE_SIZE = 20;

/** The most entries a page of the API's answer holds (`SecurityLogPage.items`). */
const ITEMS_MAX = 200;

/** The longest device label the contract's `Device.label` holds. */
const DEVICE_LABEL_MAX = 96;

/** The longest region or city the contract's `Location` holds. */
const PLACE_MAX = 64;

/** The longest name an app declares (`ClientReference.client_name`). */
const CLIENT_NAME_MAX = 255;

/** An app's `client_id`, as the contract bounds it: printable ASCII, no space, quote, `<`, `>` or `\`. */
const CLIENT_ID = /^[\x21\x23-\x3b\x3d\x3f-\x5b\x5d-\x7e]{1,2048}$/;

/** An entry's id: a UUID, as the account API names one. */
export const ENTRY_ID =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

/** A page's cursor, as the contract bounds it: opaque, base64url. */
export const CURSOR = /^[A-Za-z0-9_-]{1,512}$/;

/** An RFC 3339 date-time in UTC, as the contract's `occurredAt` is, that `Date` reads. */
const isDateTime = (value: unknown): value is string =>
  typeof value === 'string' &&
  value.length <= 30 &&
  /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z$/.test(value) &&
  !Number.isNaN(Date.parse(value));

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value);

/** A short text the contract bounds: one character to `max`. */
const isText = (value: unknown, max: number): value is string =>
  typeof value === 'string' && value.length >= 1 && value.length <= max;

/** Whether `value` is one of the log's kinds. */
export const isSecurityLogKind = (value: unknown): value is SecurityLogKind =>
  typeof value === 'string' &&
  (SECURITY_LOG_KINDS as readonly string[]).includes(value);

/** The location in `value`, `undefined` for none, and for one the contract would refuse. */
function locationOf(value: unknown): SecurityLogLocation | undefined {
  if (!isRecord(value)) return undefined;
  const { country, region, city } = value;
  if (typeof country !== 'string' || !/^[A-Z]{2}$/.test(country))
    return undefined;
  if (region !== undefined && !isText(region, PLACE_MAX)) return undefined;
  if (city !== undefined && !isText(city, PLACE_MAX)) return undefined;
  return {
    country,
    ...(region === undefined ? {} : { region }),
    ...(city === undefined ? {} : { city }),
  };
}

/** The app in `value`, `undefined` for none; without the id or the name the contract would refuse. */
function clientOf(value: unknown): SecurityLogClient | undefined {
  if (value === undefined) return undefined;
  const { client_id: id, client_name: name } = isRecord(value) ? value : {};
  return {
    ...(typeof id === 'string' && CLIENT_ID.test(id) ? { id } : {}),
    ...(isText(name, CLIENT_NAME_MAX) ? { name } : {}),
  };
}

/**
 * One entry of the API's answer, or `undefined` when the page could not say
 * what it is or when it happened. What an app or a browser chose about itself
 * (the app, the device) and the place never cost the entry: the part that the
 * contract would refuse is left out, and the sign-in it is about stays listed,
 * to be reported.
 */
function entryOf(value: unknown): SecurityLogEntry | undefined {
  if (!isRecord(value)) return undefined;
  const {
    id,
    kind,
    occurredAt,
    initiator,
    delegated,
    reportable,
    credentialType,
  } = value;
  if (typeof id !== 'string' || !ENTRY_ID.test(id) || !isSecurityLogKind(kind))
    return undefined;
  if (!isDateTime(occurredAt)) return undefined;
  if (typeof initiator !== 'string' || !INITIATORS.has(initiator))
    return undefined;
  if (typeof delegated !== 'boolean' || typeof reportable !== 'boolean')
    return undefined;
  const device = value['device'];
  const label = isRecord(device) ? device['label'] : undefined;
  const location = locationOf(value['location']);
  const client = clientOf(value['client']);
  if (credentialType !== undefined) {
    if (typeof credentialType !== 'string' || !CREDENTIALS.has(credentialType))
      return undefined;
  } else if (CREDENTIAL_KINDS.has(kind)) {
    return undefined;
  }
  return {
    id,
    kind,
    occurredAt,
    initiator: initiator as SecurityLogInitiator,
    delegated,
    reportable,
    ...(isText(label, DEVICE_LABEL_MAX) ? { device: label } : {}),
    ...(location === undefined ? {} : { location }),
    ...(client === undefined ? {} : { client }),
    ...(credentialType === undefined
      ? {}
      : { credentialType: credentialType as SecurityLogCredential }),
    ...(kind === 'consent_granted' && value['newAgentGrant'] === true
      ? { newAgentGrant: true }
      : {}),
  };
}

/**
 * The log in `value`, the account API's answer to `GET /security-log`, or
 * `undefined` when it is not what the contract states: the page shows nothing
 * it cannot read. An entry it cannot read costs that entry alone, which is
 * counted, unless it can read none of them. Only the members the page shows are kept; the API never
 * sends an IP address, and the page has no place for one.
 */
export function securityLogOf(value: unknown): ConsoleSecurityLog | undefined {
  if (!isRecord(value) || !Array.isArray(value['items'])) return undefined;
  const { items, nextCursor } = value;
  if (
    nextCursor !== null &&
    (typeof nextCursor !== 'string' || !CURSOR.test(nextCursor))
  ) {
    return undefined;
  }
  if ((items as unknown[]).length > ITEMS_MAX) return undefined;
  const entries: SecurityLogEntry[] = [];
  for (const item of items as unknown[]) {
    const entry = entryOf(item);
    if (entry !== undefined) entries.push(entry);
  }
  const unreadable = items.length - entries.length;
  if (unreadable > 0 && entries.length === 0) return undefined;
  return {
    items: entries,
    ...(unreadable === 0 ? {} : { unreadable }),
    nextCursor,
  };
}

/**
 * A sign-in from this browser, the newest entry of the checks' previews: the
 * session the console runs through, which the account API never offers to
 * report.
 */
const THIS_SIGN_IN: SecurityLogEntry = {
  id: '0f8e7d6c-5b4a-4392-8170-6f5e4d3c2b1a',
  kind: 'signed_in',
  occurredAt: '2026-12-21T08:14:05Z',
  initiator: 'user',
  delegated: false,
  reportable: false,
  device: 'Firefox on Linux',
  location: { country: 'DE', region: 'Berlin', city: 'Berlin' },
};

/** A sign-in from a phone the account had not seen before. */
const PHONE_SIGN_IN: SecurityLogEntry = {
  id: '6a5b4c3d-2e1f-4a0b-9c8d-7e6f5a4b3c2d',
  kind: 'new_device',
  occurredAt: '2026-12-18T22:05:10Z',
  initiator: 'user',
  delegated: false,
  reportable: true,
  device: 'Safari on iPhone',
  location: { country: 'JP', region: 'Tokyo', city: 'Shibuya' },
};

/** A passkey the person added. */
const PASSKEY_ADDED: SecurityLogEntry = {
  id: '2b3c4d5e-6f7a-4b8c-9d0e-1f2a3b4c5d6e',
  kind: 'credential_added',
  occurredAt: '2026-12-18T22:07:45Z',
  initiator: 'user',
  delegated: false,
  reportable: false,
  device: 'Safari on iPhone',
  location: { country: 'JP', region: 'Tokyo', city: 'Shibuya' },
  credentialType: 'passkey',
};

/** An address an admin changed. */
const ADDRESS_CHANGED: SecurityLogEntry = {
  id: '9e8d7c6b-5a4f-4e3d-8c2b-1a0f9e8d7c6b',
  kind: 'identifier_changed',
  occurredAt: '2026-12-03T16:40:00Z',
  initiator: 'admin',
  delegated: false,
  reportable: false,
};

/** A short log: a few entries of several kinds, one of them a sign-in the person may report. */
const FEW: ConsoleSecurityLog = {
  items: [THIS_SIGN_IN, PASSKEY_ADDED, PHONE_SIGN_IN, ADDRESS_CHANGED],
  nextCursor: null,
};

/**
 * The logs the checks' build shows by `?state=` on `/security-log`
 * (`components/section-route.tsx`, `STATE_PREVIEW`): a log with nothing in
 * it, one with nothing of the chosen kind, and a few entries, under which the
 * outcomes of a report show with nothing sent. Every other build drops them
 * with the code that reads them.
 */
export const SECURITY_LOG_PREVIEWS = {
  empty: { log: { items: [], nextCursor: null }, older: false },
  'empty-kind': {
    log: { items: [], nextCursor: null },
    kind: 'recovery_codes_failed',
    older: false,
  },
  few: { log: FEW, older: false },
} as const satisfies Record<string, SecurityLogView>;

export type SecurityLogPreview = keyof typeof SECURITY_LOG_PREVIEWS;

/** The entry the outcomes of a report show about in the checks' previews: the phone's sign-in. */
export const PREVIEW_REPORTED: SecurityLogEntry = PHONE_SIGN_IN;

/** The action that reports "This wasn't me" on an entry: the account API's `account.securityLog.report`. */
export const SECURITY_LOG_REPORT_ACTION = 'securityLog.report';

/** The page's input of a report, checked: the entry's id and nothing else. */
export function securityLogReportInputOf(
  value: unknown
): { readonly entryId: string } | undefined {
  if (!isRecord(value) || Object.keys(value).length !== 1) return undefined;
  const { entryId } = value;
  return typeof entryId === 'string' && ENTRY_ID.test(entryId)
    ? { entryId }
    : undefined;
}
