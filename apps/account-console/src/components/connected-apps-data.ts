/**
 * WHAT THE CONNECTED APPS PAGE SHOWS AND SENDS (#691, ACC-11), for the page
 * and the console's server alike: the person's active consents as the page
 * reads them from the account API's answer (`account.consents.list`), the
 * states the checks' build shows, and the input of its one action, the
 * removal of an app's access (`account.consents.delete`). No server code:
 * the page's own bundle imports it.
 */

/**
 * What the server verified about an app (ADR-019 Decision 6): its host, and
 * how the server knows it is the app's. An app without one is shown as
 * unverified.
 */
export interface VerifiedApp {
  /**
   * `published`: the app's details are published at the host (a Client ID
   * Metadata Document client); `operator`: an admin of the realm set it.
   */
  readonly how: 'published' | 'operator';
  /** The host, in its ASCII form, where a homograph shows as its `xn--` label. */
  readonly host: string;
  /** The part of the host the page highlights. */
  readonly registrableDomain: string;
  /** Whether the host is under a suffix many people publish on. */
  readonly sharedHosting: boolean;
}

/** One connected app: an active consent of the person, as the page shows it. */
export interface ConnectedApp {
  /** The consent's id, which its removal names. */
  readonly id: string;
  /** The app's OAuth `client_id`: for a published app, the whole address of its details. */
  readonly clientId: string;
  /** What the server verified about the app; absent for an unverified one. */
  readonly verified?: VerifiedApp;
  /** The name the app declared about itself, which nobody checked. */
  readonly declaredName?: string;
  /** Whether the app is new to the realm, as the auth server's display rules say. */
  readonly newClient: boolean;
  /** The scopes the person granted, as the app asked for them. */
  readonly scopes: readonly string[];
  /** When the person last gave the consent, as RFC 3339 in UTC. */
  readonly grantedAt: string;
}

/** One page of the person's connected apps. */
export interface ConnectedApps {
  /** By when each was first allowed, the newest first, as the account API lists them. */
  readonly items: readonly ConnectedApp[];
  /** The cursor of the next page; `null` on the last one. */
  readonly nextCursor: string | null;
}

/** The apps as the page shows them: one page, and whether it is the first. */
export interface ConnectedAppsView {
  readonly apps: ConnectedApps;
  /** Whether the page is a later one, which the person reached by "Show more". */
  readonly later: boolean;
}

/** How many apps a page shows: one page of the account API's list. */
export const CONNECTED_APPS_PAGE_SIZE = 50;

/** The most items a page of the API's answer holds. */
const ITEMS_MAX = 200;

/** A consent's id: a UUID, as the account API names one. */
const CONSENT_ID =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

/** A page's cursor, as the contract bounds it: opaque, base64url. */
export const CONNECTED_APPS_CURSOR = /^[A-Za-z0-9_-]{1,512}$/;

/** A DNS host in its ASCII form, lower case, as the contract states a verified host. */
const HOST =
  /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value);

const isHost = (value: unknown): value is string =>
  typeof value === 'string' && HOST.test(value);

/** An RFC 3339 date-time in UTC, as the contract's `grantedAt` is, that `Date` reads. */
const isDateTime = (value: unknown): value is string =>
  typeof value === 'string' &&
  value.length <= 30 &&
  /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z$/.test(value) &&
  !Number.isNaN(Date.parse(value));

/**
 * What the server verified about the app `client` describes, or `undefined`:
 * an unverified app, a kind the page does not know, and a verified kind
 * whose domain is missing or is no host claim nothing.
 */
function verifiedOf(client: Record<string, unknown>): VerifiedApp | undefined {
  const { kind, verifiedDomain } = client;
  if (
    (kind !== 'cimd' && kind !== 'admin_registered') ||
    !isRecord(verifiedDomain)
  ) {
    return undefined;
  }
  const { host, registrableDomain, sharedHosting } = verifiedDomain;
  if (!isHost(host) || !isHost(registrableDomain)) return undefined;
  return {
    how: kind === 'cimd' ? 'published' : 'operator',
    host,
    registrableDomain,
    // A host whose flag is missing is flagged: the warning claims less than its absence.
    sharedHosting: sharedHosting !== false,
  };
}

/** One consent of the API's answer, or `undefined` when the page could not list or remove it. */
function appOf(value: unknown): ConnectedApp | undefined {
  if (!isRecord(value)) return undefined;
  const { id, client_id: clientId, scopes, grantedAt } = value;
  if (
    typeof id !== 'string' ||
    !CONSENT_ID.test(id) ||
    typeof clientId !== 'string'
  ) {
    return undefined;
  }
  if (
    !Array.isArray(scopes) ||
    !scopes.every((scope) => typeof scope === 'string')
  ) {
    return undefined;
  }
  if (!isDateTime(grantedAt)) return undefined;
  const client = isRecord(value['client']) ? value['client'] : {};
  const verified = verifiedOf(client);
  const { declaredName, newClient } = client;
  return {
    id,
    clientId,
    ...(verified === undefined ? {} : { verified }),
    ...(typeof declaredName === 'string' && declaredName !== ''
      ? { declaredName }
      : {}),
    newClient: newClient === true,
    scopes: scopes as string[],
    grantedAt,
  };
}

/**
 * The connected apps in `value`, the account API's answer to `GET /consents`,
 * or `undefined` when it is not a page of consents. Only the members the page
 * shows are kept: the raw `client_name` is not one of them.
 *
 * What an app chose about itself never fails the page: a name or a scope of
 * any length is shown, and an app whose `client` says nothing the page can
 * read is shown as unverified. An app could otherwise keep the person from
 * the one page that removes it.
 */
export function connectedAppsOf(value: unknown): ConnectedApps | undefined {
  if (!isRecord(value) || !Array.isArray(value['items'])) return undefined;
  const { items, nextCursor } = value;
  if (
    nextCursor !== null &&
    (typeof nextCursor !== 'string' || !CONNECTED_APPS_CURSOR.test(nextCursor))
  ) {
    return undefined;
  }
  if ((items as unknown[]).length > ITEMS_MAX) return undefined;
  const apps: ConnectedApp[] = [];
  for (const item of items as unknown[]) {
    const app = appOf(item);
    if (app === undefined) return undefined;
    apps.push(app);
  }
  return { items: apps, nextCursor };
}

/**
 * The characters a value may not show as they are: controls, format
 * characters (the bidirectional overrides and isolates, zero-width joiners),
 * private-use and unassigned code points, and the line and paragraph
 * separators.
 */
const NOT_SHOWN_AS_IS = /[\p{Cc}\p{Cf}\p{Co}\p{Cn}\p{Zl}\p{Zp}]/gu;

/**
 * `value`, which an app chose, as plain text: each character it may not show
 * as it is is written out as `\u{XXXX}`, so none can reorder the line or
 * hide. The API already strips a declared name; the page holds to it whatever
 * it is sent, as the consent screen does.
 */
export function plainText(value: string): string {
  return value.replace(
    NOT_SHOWN_AS_IS,
    (character) =>
      `\\u{${(character.codePointAt(0) ?? 0).toString(16).toUpperCase().padStart(4, '0')}}`
  );
}

/** A host split for the page: what comes before its registrable domain, and the domain. */
export interface HostParts {
  /** The labels before the domain, their last dot included; empty when there are none. */
  readonly prefix: string;
  /** The registrable domain, highlighted; empty when the host does not end in it. */
  readonly registrable: string;
}

/**
 * `host` split at its registrable domain. The domain is highlighted only when
 * it is the whole host or the host ends in `.` and the domain, so
 * `evilexample.com` highlights nothing of `example.com`.
 */
export function hostParts({ host, registrableDomain }: VerifiedApp): HostParts {
  if (host === registrableDomain) return { prefix: '', registrable: host };
  return host.endsWith(`.${registrableDomain}`)
    ? {
        prefix: host.slice(0, -registrableDomain.length),
        registrable: registrableDomain,
      }
    : { prefix: host, registrable: '' };
}

/** An app whose details are published at its own host. */
const NOTES: ConnectedApp = {
  id: '4c0e1d2f-3a4b-4c5d-8e6f-7a8b9c0d1e2f',
  clientId: 'https://notes.example.com/oauth/client.json',
  verified: {
    how: 'published',
    host: 'notes.example.com',
    registrableDomain: 'example.com',
    sharedHosting: false,
  },
  declaredName: 'Example Notes',
  newClient: false,
  scopes: ['openid', 'profile', 'email', 'offline_access'],
  grantedAt: '2026-12-12T15:03:27Z',
};

/** An app the server verified nothing about, and that gave no name. */
const NAMELESS: ConnectedApp = {
  id: '5d1f2e30-4b5c-4d6e-9f70-8b9c0d1e2f3a',
  clientId: 'dcr-7f3a9c1e2b4d',
  newClient: false,
  scopes: [],
  grantedAt: '2026-10-02T06:20:00Z',
};

/**
 * The apps the checks' build shows by `?state=` on `/connected-apps`
 * (`components/section-route.tsx`, `STATE_PREVIEW`): none, one, beside which
 * the outcomes of a removal show with nothing sent, and a page between two
 * others, with an app that gave no name. Every other build drops them with
 * the code that reads them.
 */
export const CONNECTED_APPS_PREVIEWS = {
  empty: { apps: { items: [], nextCursor: null }, later: false },
  one: { apps: { items: [NOTES], nextCursor: null }, later: false },
  later: { apps: { items: [NAMELESS], nextCursor: 'bmV4dA' }, later: true },
} as const satisfies Record<string, ConnectedAppsView>;

export type ConnectedAppsPreview = keyof typeof CONNECTED_APPS_PREVIEWS;

/** The app the outcomes of a removal show about in the checks' previews: an unverified one with a name. */
export const PREVIEW_REMOVED: ConnectedApp = {
  id: '6e203f41-5c6d-4e7f-8a81-9c0d1e2f3a4b',
  clientId: 'dcr-1a2b3c4d5e6f',
  declaredName: 'Photo Printer',
  newClient: true,
  scopes: ['openid', 'photos:read'],
  grantedAt: '2026-11-20T19:41:10Z',
};

/** The action that removes an app's access: the account API's `account.consents.delete`. */
export const CONNECTED_APP_REMOVE_ACTION = 'connectedApps.remove';

/** The page's input of a removal, checked: the consent's id and nothing else. */
export function connectedAppRemoveInputOf(
  value: unknown
): { readonly consentId: string } | undefined {
  if (!isRecord(value) || Object.keys(value).length !== 1) return undefined;
  const { consentId } = value;
  return typeof consentId === 'string' && CONSENT_ID.test(consentId)
    ? { consentId }
    : undefined;
}
