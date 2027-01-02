import { AdminApiError, type AdminSchemas } from '@qauth-labs/admin';

import {
  failureOf,
  LIST_LIMIT,
  type ListFailure,
  type SecurityMap,
  securityOf,
} from './administration';
import { type ClientLogoView, loadClientLogo } from './client-logo';
import {
  isRealmRefused,
  loadConsoleView,
  logged,
  type RealmSummary,
  requireSignedIn,
  throwIfSignedOut,
} from './console-data';
import { loadMappersPanel, type MappersPanel } from './mappers';
import { currentRequest } from './request-context';
import { offeredRoles } from './roles-groups';

/**
 * WHAT THE CLIENT SCREENS LOAD (#701, ADR-020 §3), on the server only, as the
 * other signed-in pages do (`console-data.ts`): the realm's clients
 * (`clients.list`), one client with its version (`clients.get` and its ETag)
 * and what its tab shows: its logo (#1511, `client-logo.ts`), its secrets, its
 * sessions and refresh families, its client roles with the roles its service
 * account holds (#1511), its token mappers (#704, `mappers.ts`), or the
 * realm's agent types it may be let start (#1741). Beside a
 * client, the realm's own limits its settings stay within: the environment
 * ceiling, the token lifetimes and the sign-in policy (`realms.get`), and the
 * grants the deployment advertises in its discovery document, so a screen
 * offers the device grant and ID-JAG only where they exist.
 *
 * A change, a suspension, a deletion and a secret's addition or retirement
 * name the client's version as the page read it (`If-Match`), so a change
 * made since is refused, never overwritten.
 */

/** The operations of the client screens: whether each is a security operation is the admin API document's word. */
export const CLIENTS_OPERATIONS = [
  'clients.create',
  'clients.update',
  'clients.delete',
  'clients.enable',
  'clients.disable',
  'clients.secrets.create',
  'clients.secrets.delete',
  'clients.refreshFamilies.delete',
  'clients.sessions.delete',
  'clients.sessions.revokeAll',
  'clients.serviceAccountRoles.assign',
  'clients.serviceAccountRoles.remove',
  'roles.create',
] as const;

/** The tabs of a client's page, in their order. */
export const CLIENT_TABS = [
  'settings',
  'access',
  'agent',
  'credentials',
  'sessions',
  'roles',
  'mappers',
  'danger',
] as const;

export type ClientTab = (typeof CLIENT_TABS)[number];

/** A client's environment (ADR-008). */
export type ClientEnvironment = AdminSchemas.AdminClient['environment'];

/** The environments, the laxest first: a later one is stricter. */
export const ENVIRONMENTS: readonly ClientEnvironment[] = [
  'development',
  'staging',
  'production',
];

/** The stricter of two environments: what a realm's ceiling makes of a client's (ADR-008 §2). */
export function stricterEnvironment(
  a: ClientEnvironment,
  b: ClientEnvironment
): ClientEnvironment {
  return ENVIRONMENTS.indexOf(a) >= ENVIRONMENTS.indexOf(b) ? a : b;
}

/** What kind of client it is, as the list shows and filters it. */
export type ClientKind =
  | 'confidential'
  | 'public'
  | 'machine'
  | 'agent'
  | 'cimd';

export const CLIENT_KINDS: readonly ClientKind[] = [
  'confidential',
  'public',
  'machine',
  'agent',
  'cimd',
];

/**
 * A client's kind: a client registered from a Client ID Metadata Document first, since its
 * document governs it, then an agent, then a public client (no client authentication), a machine
 * client (`client_credentials` and no user grant) and a confidential one.
 */
export function clientKindOf(client: AdminSchemas.AdminClient): ClientKind {
  if (client.metadataDocument !== null) return 'cimd';
  if (client.isAgent) return 'agent';
  if (client.tokenEndpointAuthMethod === 'none') return 'public';
  if (
    client.grantTypes.includes('client_credentials') &&
    !client.grantTypes.includes('authorization_code')
  ) {
    return 'machine';
  }
  return 'confidential';
}

/** Whether a client obtains tokens: suspended by an operator, switched off by its owner, or enabled. */
export type ClientStatus = 'enabled' | 'disabled' | 'suspended';

export const CLIENT_STATUSES: readonly ClientStatus[] = [
  'enabled',
  'disabled',
  'suspended',
];

export function clientStatusOf(client: AdminSchemas.AdminClient): ClientStatus {
  if (client.suspended) return 'suspended';
  return client.enabled ? 'enabled' : 'disabled';
}

/** The list's search and filters, as its query holds them: `q`, `kind` and `status`. */
export interface ClientFilters {
  readonly q?: string;
  readonly kind?: ClientKind;
  readonly status?: ClientStatus;
}

/** The longest search the list sends: the admin API's own bound is wider. */
const SEARCH_MAX = 200;

/** The search and filters `url` asks for; a value the list does not know is dropped. */
export function clientFiltersOf(url: URL | undefined): ClientFilters {
  const q = url?.searchParams.get('q')?.trim();
  const kind = url?.searchParams.get('kind');
  const status = url?.searchParams.get('status');
  return {
    ...(q === undefined || q === '' ? {} : { q: q.slice(0, SEARCH_MAX) }),
    ...(kind !== null &&
    kind !== undefined &&
    (CLIENT_KINDS as readonly string[]).includes(kind)
      ? { kind: kind as ClientKind }
      : {}),
    ...(status !== null &&
    status !== undefined &&
    (CLIENT_STATUSES as readonly string[]).includes(status)
      ? { status: status as ClientStatus }
      : {}),
  };
}

/** Whether `client` passes the kind and status filters; the search is the admin API's (`q`). */
export function clientMatches(
  client: AdminSchemas.AdminClient,
  filters: ClientFilters
): boolean {
  return (
    (filters.kind === undefined || clientKindOf(client) === filters.kind) &&
    (filters.status === undefined || clientStatusOf(client) === filters.status)
  );
}

/** The realm's sign-in policy, which a client's own is never looser than (#1511). */
export type RealmSignIn = AdminSchemas.AdminRealm['policies']['signIn'];

/**
 * What the realm holds a client to (ADR-008, ADR-020 Appendix): its environment ceiling, its token
 * lifetimes and its sign-in policy.
 */
export interface RealmClientLimits {
  /** The laxest environment a client of the realm runs in: `posture.maxEnvironmentLaxity`. */
  readonly ceiling: ClientEnvironment;
  /** The access token lifetime of a staging or production client. */
  readonly accessTokenLifespanSeconds: number;
  /** The access token lifetime of a development client. */
  readonly developmentAccessTokenLifespanSeconds: number;
  readonly refreshTokenLifespanSeconds: number;
  readonly signIn: RealmSignIn;
}

/**
 * The realm's access token lifetime a client of `environment` may not exceed: the development
 * one for a client that runs as development, after the ceiling, else the realm's own (the auth
 * server's `clientCheckContext`).
 */
export function realmAccessLifetime(
  limits: RealmClientLimits,
  environment: ClientEnvironment
): number {
  return stricterEnvironment(environment, limits.ceiling) === 'development'
    ? limits.developmentAccessTokenLifespanSeconds
    : limits.accessTokenLifespanSeconds;
}

/** The grants a screen offers only where the deployment advertises them. */
export interface AdvertisedGrants {
  /** The device authorization grant (RFC 8628): `urn:ietf:params:oauth:grant-type:device_code`. */
  readonly deviceCode: boolean;
  /** ID-JAG, the RFC 7523 JWT bearer grant (ADR-011), which the deployment turns on. */
  readonly idJag: boolean;
}

export const DEVICE_CODE_GRANT = 'urn:ietf:params:oauth:grant-type:device_code';
export const JWT_BEARER_GRANT = 'urn:ietf:params:oauth:grant-type:jwt-bearer';
export const TOKEN_EXCHANGE_GRANT =
  'urn:ietf:params:oauth:grant-type:token-exchange';

/** What a change on the client screens did, as a page loaded after it says (`?done=`). */
export type ClientsDone =
  | 'created'
  | 'updated'
  | 'deleted'
  | 'enabled'
  | 'disabled'
  | 'secret-added'
  | 'secret-retired'
  | 'access-revoked'
  | 'role-created'
  | 'service-role-assigned'
  | 'service-role-removed';

const CLIENTS_DONE: ReadonlySet<string> = new Set<ClientsDone>([
  'created',
  'updated',
  'deleted',
  'enabled',
  'disabled',
  'secret-added',
  'secret-retired',
  'access-revoked',
  'role-created',
  'service-role-assigned',
  'service-role-removed',
]);

/** The admin's view of the realm's clients. */
export type ClientsView =
  | {
      readonly kind: 'shown';
      readonly realm: RealmSummary;
      /** The page's clients the filters keep, newest first. */
      readonly clients: readonly AdminSchemas.AdminClient[];
      /** How many clients the page read before the filters. */
      readonly read: number;
      readonly nextCursor: string | null;
      readonly firstPage: boolean;
      readonly filters: ClientFilters;
      /**
       * The realm's environment ceiling, each row showing the stricter of it and the client's
       * own; `null` when the realm could not be read, and each row shows the client's own.
       */
      readonly ceiling: ClientEnvironment | null;
      /** What the change before this page load did: a client deleted. */
      readonly done: 'deleted' | null;
      readonly security: SecurityMap;
    }
  | ListFailure;

/** A list of a client's tab, a page at a time: shown, or refused or failed. */
export type ClientTabPage<Item> =
  | {
      readonly kind: 'shown';
      readonly items: readonly Item[];
      readonly nextCursor: string | null;
    }
  | ListFailure;

/** What a client's tab shows beside the client. */
export type ClientTabData =
  | { readonly tab: 'access' | 'danger' }
  | {
      readonly tab: 'settings';
      /** The client's logo (#1511); `null` for a metadata document's client, which holds none. */
      readonly logo: ClientLogoView | null;
    }
  | {
      readonly tab: 'agent';
      /**
       * The realm's agent types, which the client may be let start (#1741), by name; `null` when
       * the admin API did not answer them.
       */
      readonly agentTypes: readonly AgentTypeChoice[] | null;
    }
  | {
      readonly tab: 'credentials';
      /** The secrets of a client that authenticates with one; `null` for any other. */
      readonly secrets: ClientTabPage<SecretItem> | null;
    }
  | {
      readonly tab: 'sessions';
      readonly sessions: ClientTabPage<SessionItem>;
      readonly families: ClientTabPage<FamilyItem>;
      /** Whether the page shows a later page of each list than its first. */
      readonly sessionsCursor: string | null;
      readonly familiesCursor: string | null;
    }
  | {
      readonly tab: 'roles';
      readonly roles: ClientTabPage<AdminSchemas.AdminRealmRole>;
      readonly serviceAccount: ServiceAccountRoles;
    }
  /** The client's token mappers, in the order they apply, and what their editor offers (#704). */
  | { readonly tab: 'mappers'; readonly mappers: MappersPanel };

/** An agent type of the realm, as the Agent tab offers it. */
export type AgentTypeChoice = Pick<
  AdminSchemas.AdminClient,
  'client_id' | 'name'
>;

/**
 * The roles a client holds as itself (#1511, `clients.serviceAccountRoles.list`), and what the
 * page offers to assign.
 */
export interface ServiceAccountRoles {
  readonly held:
    | {
        readonly kind: 'shown';
        readonly roles: readonly AdminSchemas.AdminRealmRoleReference[];
      }
    | ListFailure;
  /**
   * The realm's roles, for a client that may be given one ({@link takesServiceRoles}); `null` when
   * the admin cannot read them, or the client takes none.
   */
  readonly offered: readonly AdminSchemas.AdminRealmRole[] | null;
}

/** One secret of a client, as `clients.secrets.list` answers it. */
export interface SecretItem {
  readonly id: string;
  readonly label: string;
  readonly createdAt: string;
  readonly lastUsedAt: string | null;
}

/** One session signed in to a client, as `clients.sessions.list` answers it. */
export interface SessionItem {
  readonly sessionId: string;
  readonly user: { readonly id: string; readonly displayName: string | null };
  readonly signedInAt: string;
  readonly firstSeenAt: string;
  readonly expiresAt: string;
}

/** One refresh family of a client, as `clients.refreshFamilies.list` answers it. */
export interface FamilyItem {
  readonly familyId: string;
  readonly user: { readonly id: string; readonly displayName: string | null };
  readonly scopes: readonly string[];
  readonly createdAt: string;
  readonly lastUsedAt: string | null;
  readonly expiresAt: string;
}

/** The admin's view of one client of the realm. */
export type ClientView =
  | {
      readonly kind: 'shown';
      readonly realm: RealmSummary;
      readonly client: AdminSchemas.AdminClient;
      /** The client's version, which a change names; `null` when the admin API gave none. */
      readonly etag: string | null;
      readonly tab: ClientTab;
      readonly data: ClientTabData;
      /** The realm's limits; `null` when the admin cannot read the realm. */
      readonly limits: RealmClientLimits | null;
      readonly grants: AdvertisedGrants;
      readonly done: Exclude<ClientsDone, 'deleted'> | null;
      readonly security: SecurityMap;
    }
  /** The realm holds no client with this id: unknown, deleted, or another realm's. */
  | { readonly kind: 'not-found' }
  | ListFailure;

/** The admin's view of the new-client page: the realm's limits and the advertised grants. */
export interface NewClientView {
  readonly realm: RealmSummary;
  readonly limits: RealmClientLimits | null;
  readonly grants: AdvertisedGrants;
  readonly security: SecurityMap;
}

type Admin = Awaited<ReturnType<typeof requireSignedIn>>['admin'];

/** A UUID, as the admin API names a client. */
const UUID_PATTERN =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** A cursor as the admin API takes one, or `undefined`. */
function cursorOf(value: string | null | undefined): string | undefined {
  return value !== null &&
    value !== undefined &&
    /^[\x21-\x7e]{1,512}$/.test(value)
    ? value
    : undefined;
}

/** What `?done=` says, or `null`. */
function doneOf(url: URL | undefined): ClientsDone | null {
  const done = url?.searchParams.get('done');
  return done !== null && done !== undefined && CLIENTS_DONE.has(done)
    ? (done as ClientsDone)
    : null;
}

/** The tab `?tab=` names, Settings by default. */
export function clientTabOf(url: URL | undefined): ClientTab {
  const tab = url?.searchParams.get('tab');
  return tab !== null &&
    tab !== undefined &&
    (CLIENT_TABS as readonly string[]).includes(tab)
    ? (tab as ClientTab)
    : 'settings';
}

/** The realm's limits (`realms.get`), or `null` when the admin API refuses the realm to this admin. */
async function limitsOf(
  admin: Admin,
  realmId: string
): Promise<RealmClientLimits | null> {
  try {
    const { policies } = (await admin.realms.get({ path: { realmId } })).data;
    return {
      ceiling: policies.posture.maxEnvironmentLaxity,
      accessTokenLifespanSeconds: policies.tokens.accessTokenLifespanSeconds,
      developmentAccessTokenLifespanSeconds:
        policies.tokens.developmentAccessTokenLifespanSeconds,
      refreshTokenLifespanSeconds: policies.tokens.refreshTokenLifespanSeconds,
      signIn: policies.signIn,
    };
  } catch (error) {
    throwIfSignedOut(error);
    if (!isRealmRefused(error))
      logged(error, 'the console could not read the realm’s limits');
    return null;
  }
}

/** The grants the deployment advertises: none of the two when its discovery cannot be read. */
async function grantsOf(signedIn: Awaited<ReturnType<typeof requireSignedIn>>) {
  const listed = (await signedIn.grantTypesSupported()) ?? [];
  return {
    deviceCode: listed.includes(DEVICE_CODE_GRANT),
    idJag: listed.includes(JWT_BEARER_GRANT),
  };
}

/** A tab's list, or why not. */
async function tabPage<Item>(
  read: () => Promise<{
    readonly items: readonly Item[];
    readonly nextCursor: string | null;
  }>,
  what: string
): Promise<ClientTabPage<Item>> {
  try {
    const page = await read();
    return { kind: 'shown', items: page.items, nextCursor: page.nextCursor };
  } catch (error) {
    return failureOf(error, what);
  }
}

/** Whether a client authenticates with a secret, and so holds one or two. */
export function takesSecret(client: AdminSchemas.AdminClient): boolean {
  return (
    client.tokenEndpointAuthMethod === 'client_secret_basic' ||
    client.tokenEndpointAuthMethod === 'client_secret_post'
  );
}

/**
 * Whether a client may be given a service-account role (#1511): only one with the
 * `client_credentials` grant obtains a token that carries it, and a metadata document's client
 * changes with its document alone. The admin API also refuses an admin service account.
 */
export function takesServiceRoles(
  client: Pick<AdminSchemas.AdminClient, 'grantTypes' | 'metadataDocument'>
): boolean {
  return (
    client.metadataDocument === null &&
    client.grantTypes.includes('client_credentials')
  );
}

/** The roles a client holds as itself, or why the admin API did not answer them. */
async function heldServiceRoles(
  admin: Admin,
  path: { readonly realmId: string; readonly clientId: string }
): Promise<ServiceAccountRoles['held']> {
  try {
    const { roles } = (await admin.clients.serviceAccountRoles.list({ path }))
      .data;
    return { kind: 'shown', roles };
  } catch (error) {
    return failureOf(
      error,
      'the console could not read the client’s service-account roles'
    );
  }
}

/** The most pages of agent types the Agent tab reads: more than a person picks from. */
const AGENT_TYPE_PAGES = 5;

/**
 * The realm's agent types (`clients.list` with `agentType=true`), by name, or `null` when the admin
 * API refuses or fails: the tab then still shows what the client may start, by client_id.
 */
async function offeredAgentTypes(
  admin: Admin,
  realmId: string
): Promise<readonly AgentTypeChoice[] | null> {
  const types: AgentTypeChoice[] = [];
  try {
    let cursor: string | undefined;
    for (let read = 0; read < AGENT_TYPE_PAGES; read += 1) {
      const { items, nextCursor } = (
        await admin.clients.list({
          path: { realmId },
          query: {
            agentType: 'true',
            limit: LIST_LIMIT,
            ...(cursor === undefined ? {} : { cursor }),
          },
        })
      ).data;
      types.push(...items.map(({ client_id, name }) => ({ client_id, name })));
      if (nextCursor === null) break;
      cursor = nextCursor;
    }
  } catch (error) {
    throwIfSignedOut(error);
    if (!isRealmRefused(error))
      logged(error, 'the console could not read the realm’s agent types');
    return null;
  }
  return types.sort((a, b) => a.name.localeCompare(b.name, 'en'));
}

/** The realm's clients (`clients.list`), newest first, a page at a time, searched and filtered. */
export async function loadClients(): Promise<ClientsView> {
  const view = await loadConsoleView();
  const { admin } = await requireSignedIn();
  const { url } = currentRequest();
  const realmId = view.selected.id;
  const filters = clientFiltersOf(url);
  const limits = await limitsOf(admin, realmId);
  try {
    const cursor = cursorOf(url?.searchParams.get('cursor'));
    const page = await admin.clients.list({
      path: { realmId },
      query: {
        limit: LIST_LIMIT,
        ...(cursor === undefined ? {} : { cursor }),
        ...(filters.q === undefined ? {} : { q: filters.q }),
      },
    });
    return {
      kind: 'shown',
      realm: view.selected,
      clients: page.data.items.filter((client) =>
        clientMatches(client, filters)
      ),
      read: page.data.items.length,
      nextCursor: page.data.nextCursor,
      firstPage: cursor === undefined,
      filters,
      ceiling: limits?.ceiling ?? null,
      done: doneOf(url) === 'deleted' ? 'deleted' : null,
      security: securityOf(CLIENTS_OPERATIONS),
    };
  } catch (error) {
    return failureOf(error, 'the console could not read the clients');
  }
}

/** What the new-client page needs: the realm's limits and the advertised grants. */
export async function loadNewClient(): Promise<NewClientView> {
  const view = await loadConsoleView();
  const signedIn = await requireSignedIn();
  const realmId = view.selected.id;
  const [limits, grants] = await Promise.all([
    limitsOf(signedIn.admin, realmId),
    grantsOf(signedIn),
  ]);
  return {
    realm: view.selected,
    limits,
    grants,
    security: securityOf(CLIENTS_OPERATIONS),
  };
}

/** What `tab` shows of `client`. */
async function tabDataOf(
  admin: Admin,
  realmId: string,
  client: AdminSchemas.AdminClient,
  tab: ClientTab,
  url: URL | undefined
): Promise<ClientTabData> {
  const path = { realmId, clientId: client.id };
  switch (tab) {
    case 'settings':
      return {
        tab,
        logo:
          client.metadataDocument === null
            ? await loadClientLogo(admin, realmId, client.id)
            : null,
      };
    case 'agent':
      return { tab, agentTypes: await offeredAgentTypes(admin, realmId) };
    case 'credentials':
      return {
        tab,
        secrets: takesSecret(client)
          ? await tabPage(
              async () => (await admin.clients.secrets.list({ path })).data,
              'the console could not read the client’s secrets'
            )
          : null,
      };
    case 'sessions': {
      const sessionsCursor =
        cursorOf(url?.searchParams.get('sessions')) ?? null;
      const familiesCursor =
        cursorOf(url?.searchParams.get('families')) ?? null;
      const [sessions, families] = await Promise.all([
        tabPage(
          async () =>
            (
              await admin.clients.sessions.list({
                path,
                query: {
                  limit: LIST_LIMIT,
                  ...(sessionsCursor === null
                    ? {}
                    : { cursor: sessionsCursor }),
                },
              })
            ).data,
          'the console could not read the client’s sessions'
        ),
        tabPage(
          async () =>
            (
              await admin.clients.refreshFamilies.list({
                path,
                query: {
                  limit: LIST_LIMIT,
                  ...(familiesCursor === null
                    ? {}
                    : { cursor: familiesCursor }),
                },
              })
            ).data,
          'the console could not read the client’s refresh families'
        ),
      ]);
      return { tab, sessions, families, sessionsCursor, familiesCursor };
    }
    case 'roles': {
      const [roles, held, offered] = await Promise.all([
        tabPage(
          async () =>
            (
              await admin.roles.list({
                path: { realmId },
                query: { limit: LIST_LIMIT, client_id: client.client_id },
              })
            ).data,
          'the console could not read the client’s roles'
        ),
        heldServiceRoles(admin, path),
        takesServiceRoles(client) ? offeredRoles(admin, realmId) : null,
      ]);
      return { tab, roles, serviceAccount: { held, offered } };
    }
    case 'mappers':
      return {
        tab,
        mappers: await loadMappersPanel(
          admin,
          realmId,
          { client_id: client.client_id },
          url
        ),
      };
    default:
      return { tab };
  }
}

/**
 * One client of the realm (`clients.get`) with its version, what its tab shows, the realm's
 * limits and the grants the deployment advertises. Another realm's client is not found.
 */
export async function loadClient(clientId: string): Promise<ClientView> {
  const view = await loadConsoleView();
  if (!UUID_PATTERN.test(clientId)) return { kind: 'not-found' };
  const signedIn = await requireSignedIn();
  const { admin } = signedIn;
  const { url } = currentRequest();
  const realmId = view.selected.id;
  const tab = clientTabOf(url);
  try {
    const answer = await admin.clients.get({
      path: { realmId, clientId: clientId.toLowerCase() },
    });
    const [data, limits, grants] = await Promise.all([
      tabDataOf(admin, realmId, answer.data, tab, url),
      limitsOf(admin, realmId),
      grantsOf(signedIn),
    ]);
    const done = doneOf(url);
    return {
      kind: 'shown',
      realm: view.selected,
      client: answer.data,
      etag: answer.etag ?? null,
      tab,
      data,
      limits,
      grants,
      done: done === 'deleted' ? null : done,
      security: securityOf(CLIENTS_OPERATIONS),
    };
  } catch (error) {
    // The realm selector offers only realms the admin reaches: a 404 here is the client's.
    if (error instanceof AdminApiError && error.status === 404)
      return { kind: 'not-found' };
    return failureOf(error, 'the console could not read the client');
  }
}
