import { AdminApiError, type AdminSchemas } from '@qauth-labs/admin';
import { redirect } from '@tanstack/react-router';

import {
  failureOf,
  LIST_LIMIT,
  type ListFailure,
  type SecurityMap,
  securityOf,
} from './administration';
import { SIGNED_OUT_PATH } from './console-auth';
import {
  isRealmRefused,
  isSignedOut,
  loadConsoleView,
  logged,
  type RealmSummary,
  requireSignedIn,
} from './console-data';
import { loadMappersPanel, type MappersPanel } from './mappers';
import { currentRequest } from './request-context';

/**
 * WHAT THE SCOPE CATALOG SCREENS LOAD (#702, ADR-020 §3), on the server only,
 * as the other signed-in pages do (`console-data.ts`): the realm's catalog
 * (`scopes.list`), one scope with its version (`scopes.get` and its ETag),
 * the realm's clients the client picker offers (`clients.list`), and, on a
 * scope's Mappers tab, its token mappers (#704, `mappers.ts`).
 *
 * A scope's change and its deletion name its version as the page read it
 * (`If-Match`), so a change made since is refused, never overwritten. Every
 * write of the catalog is a security operation: its approval binds the
 * scope as it was filed against.
 */

/** The operations of the scope catalog screens: whether each is a security operation is the admin API document's word. */
export const SCOPES_OPERATIONS = [
  'scopes.create',
  'scopes.update',
  'scopes.delete',
] as const;

/** A UUID, as the admin API names a scope. */
const UUID_PATTERN =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** The most pages of clients the client picker reads: 1,000 clients. */
const CLIENT_PAGES = 5;

/** What a change on the scope catalog screens did, as a page loaded after it says (`?done=`). */
export type ScopesDone = 'created' | 'updated' | 'deleted';

const SCOPES_DONE: ReadonlySet<string> = new Set<ScopesDone>([
  'created',
  'updated',
  'deleted',
]);

/** The tabs of a scope's page, in their order. */
export const SCOPE_TABS = ['settings', 'mappers'] as const;

export type ScopeTab = (typeof SCOPE_TABS)[number];

/** The tab `?tab=` names, Settings by default. */
export function scopeTabOf(url: URL | undefined): ScopeTab {
  const tab = url?.searchParams.get('tab');
  return tab !== null &&
    tab !== undefined &&
    (SCOPE_TABS as readonly string[]).includes(tab)
    ? (tab as ScopeTab)
    : 'settings';
}

/**
 * Who registered a client, and so who chose its name: an operator, a developer, the client itself
 * (RFC 7591), its Client ID Metadata Document, or nobody on record.
 */
export type ClientOrigin =
  | 'operator'
  | 'developer'
  | 'self'
  | 'document'
  | 'none';

/** Who registered `client`, as its own page says it. */
export function clientOriginOf(
  client: Pick<
    AdminSchemas.AdminClient,
    | 'developerId'
    | 'metadataDocument'
    | 'dynamicallyRegistered'
    | 'provisionedByOperator'
  >
): ClientOrigin {
  if (client.developerId !== null) return 'developer';
  if (client.metadataDocument !== null) return 'document';
  if (client.dynamicallyRegistered) return 'self';
  return client.provisionedByOperator ? 'operator' : 'none';
}

/** A client the client picker offers: its client_id, its name, and who registered it. */
export interface ClientChoice {
  readonly clientId: string;
  readonly name: string;
  readonly origin: ClientOrigin;
}

/** The realm's clients, as the client picker offers them. */
export interface ClientChoices {
  /** The clients an operator registered first; the others chose their names themselves. */
  readonly clients: readonly ClientChoice[];
  /** Whether the realm holds more clients than the picker read: another is typed by its client_id. */
  readonly more: boolean;
}

/** The admin's view of the realm's scope catalog. */
export type ScopesView =
  | {
      readonly kind: 'shown';
      readonly realm: RealmSummary;
      readonly scopes: readonly AdminSchemas.AdminScope[];
      readonly nextCursor: string | null;
      readonly firstPage: boolean;
      /** What the change before this page load did: a scope deleted. */
      readonly done: 'deleted' | null;
      /** The realm's clients for a new scope's client picker; `null` when the admin cannot read them. */
      readonly clients: ClientChoices | null;
      readonly security: SecurityMap;
    }
  | ListFailure;

/** The admin's view of one scope of the catalog. */
export type ScopeView =
  | {
      readonly kind: 'shown';
      readonly realm: RealmSummary;
      readonly scope: AdminSchemas.AdminScope;
      /** The scope's version, which a change and a deletion name; `null` when the admin API gave none. */
      readonly etag: string | null;
      readonly done: Exclude<ScopesDone, 'deleted'> | null;
      readonly tab: ScopeTab;
      /**
       * The realm's clients for the client picker; `null` when the admin cannot read them, for
       * a system scope, which stays open to any client, and on the Mappers tab, which has no picker.
       */
      readonly clients: ClientChoices | null;
      /** The scope's token mappers, on its Mappers tab; `null` on its Settings tab. */
      readonly mappers: MappersPanel | null;
      readonly security: SecurityMap;
    }
  /** The realm's catalog holds no scope with this id: unknown, deleted, or another realm's. */
  | { readonly kind: 'not-found' }
  | ListFailure;

/** The admin API client of the signed-in admin. */
export type Admin = Awaited<ReturnType<typeof requireSignedIn>>['admin'];

/** A cursor as the admin API takes one, or `undefined`. */
function cursorOf(value: string | null | undefined): string | undefined {
  return value !== null &&
    value !== undefined &&
    /^[\x21-\x7e]{1,512}$/.test(value)
    ? value
    : undefined;
}

/** What `?done=` says, or `null`. */
function doneOf(url: URL | undefined): ScopesDone | null {
  const done = url?.searchParams.get('done');
  return done !== null && done !== undefined && SCOPES_DONE.has(done)
    ? (done as ScopesDone)
    : null;
}

/** The clients an operator registered before the rest, each part in the order it came. */
function operatorsFirst(clients: readonly ClientChoice[]): ClientChoice[] {
  const byOperator = (client: ClientChoice) => client.origin === 'operator';
  return [
    ...clients.filter(byOperator),
    ...clients.filter((client) => !byOperator(client)),
  ];
}

/**
 * The realm's clients (`clients.list`), page by page, up to {@link CLIENT_PAGES} pages, for the
 * client picker; `null` when the admin API refuses them or fails: the picker then takes a typed
 * client_id alone.
 */
export async function clientChoices(
  admin: Admin,
  realmId: string
): Promise<ClientChoices | null> {
  try {
    const clients: ClientChoice[] = [];
    let cursor: string | undefined;
    for (let read = 0; read < CLIENT_PAGES; read += 1) {
      const page = await admin.clients.list({
        path: { realmId },
        query: {
          limit: LIST_LIMIT,
          ...(cursor === undefined ? {} : { cursor }),
        },
      });
      clients.push(
        ...page.data.items.map((client) => ({
          clientId: client.client_id,
          name: client.name,
          origin: clientOriginOf(client),
        }))
      );
      if (page.data.nextCursor === null)
        return { clients: operatorsFirst(clients), more: false };
      cursor = page.data.nextCursor;
    }
    return { clients: operatorsFirst(clients), more: true };
  } catch (error) {
    if (isSignedOut(error)) throw redirect({ to: SIGNED_OUT_PATH });
    if (!isRealmRefused(error))
      logged(error, 'the console could not read the clients');
    return null;
  }
}

/** The realm's catalog (`scopes.list`), newest first, a page at a time, and the clients a new scope may be opened to. */
export async function loadScopes(): Promise<ScopesView> {
  const view = await loadConsoleView();
  const { admin } = await requireSignedIn();
  const { url } = currentRequest();
  const realmId = view.selected.id;
  try {
    const cursor = cursorOf(url?.searchParams.get('cursor'));
    const [page, clients] = await Promise.all([
      admin.scopes.list({
        path: { realmId },
        query: {
          limit: LIST_LIMIT,
          ...(cursor === undefined ? {} : { cursor }),
        },
      }),
      clientChoices(admin, realmId),
    ]);
    return {
      kind: 'shown',
      realm: view.selected,
      scopes: page.data.items,
      nextCursor: page.data.nextCursor,
      firstPage: cursor === undefined,
      done: doneOf(url) === 'deleted' ? 'deleted' : null,
      clients,
      security: securityOf(SCOPES_OPERATIONS),
    };
  } catch (error) {
    return failureOf(error, 'the console could not read the scope catalog');
  }
}

/**
 * One scope of the realm's catalog (`scopes.get`) with its version, and what its tab shows: for a
 * scope that is not a system scope, the clients the client picker offers on its Settings tab, and
 * its token mappers on its Mappers tab. Another realm's scope is not found.
 */
export async function loadScope(scopeId: string): Promise<ScopeView> {
  const view = await loadConsoleView();
  if (!UUID_PATTERN.test(scopeId)) return { kind: 'not-found' };
  const { admin } = await requireSignedIn();
  const { url } = currentRequest();
  const realmId = view.selected.id;
  try {
    const answer = await admin.scopes.get({
      path: { realmId, scopeId: scopeId.toLowerCase() },
    });
    const tab = scopeTabOf(url);
    // A system scope stays open to any client: its page offers no client picker.
    const clients =
      tab !== 'settings' || answer.data.system
        ? null
        : await clientChoices(admin, realmId);
    const mappers =
      tab === 'mappers'
        ? await loadMappersPanel(
            admin,
            realmId,
            { scope: answer.data.scope },
            url
          )
        : null;
    const done = doneOf(url);
    return {
      kind: 'shown',
      realm: view.selected,
      scope: answer.data,
      etag: answer.etag ?? null,
      done: done === 'deleted' ? null : done,
      tab,
      clients,
      mappers,
      security: securityOf(SCOPES_OPERATIONS),
    };
  } catch (error) {
    // The realm selector offers only realms the admin reaches: a 404 here is the scope's.
    if (error instanceof AdminApiError && error.status === 404)
      return { kind: 'not-found' };
    return failureOf(error, 'the console could not read the scope');
  }
}
