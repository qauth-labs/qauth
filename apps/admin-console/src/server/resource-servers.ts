import { AdminApiError, type AdminSchemas } from '@qauth-labs/admin';

import {
  failureOf,
  LIST_LIMIT,
  type ListFailure,
  type SecurityMap,
  securityOf,
} from './administration';
import {
  isRealmRefused,
  isSignedOut,
  loadConsoleView,
  logged,
  type RealmSummary,
  requireSignedIn,
} from './console-data';
import { currentRequest } from './request-context';
import { type Admin, type ClientChoices, clientChoices } from './scopes';

/**
 * WHAT THE RESOURCE SERVER SCREENS LOAD (#705, ADR-020 §3), on the server
 * only, as the other signed-in pages do (`console-data.ts`): the queue of
 * the realm's resource servers that wait for an admin (`resourceServers.list`
 * with `status=pending`), the realm's list of them, one with its version
 * (`resourceServers.get` and its ETag), the account of the developer who
 * registered each (`users.get`), the realm's clients the client picker
 * offers (`clients.list`), and whether the realm asks an admin to approve a
 * new one (`resourceServers.approvalRequired`, from `realms.get`).
 *
 * A change and a deletion name the resource server's version as the page
 * read it (`If-Match`), so a change made since is refused, never
 * overwritten. Every write of a resource server is a security operation:
 * its approval binds the resource server as it was filed against. The admin
 * API tells the developer by mail when an admin approves or rejects theirs.
 */

/** The operations of the resource server screens: whether each is a security operation is the admin API document's word. */
export const RESOURCE_SERVER_OPERATIONS = [
  'resourceServers.update',
  'resourceServers.delete',
] as const;

/** Where a resource server's registration stands, in the admin API's order. */
export const RESOURCE_SERVER_STATUSES = [
  'pending',
  'approved',
  'rejected',
  'disabled',
] as const;

/** A status of {@link RESOURCE_SERVER_STATUSES}. */
export type ResourceServerStatus = (typeof RESOURCE_SERVER_STATUSES)[number];

/** A UUID, as the admin API names a resource server. */
const UUID_PATTERN =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** The most developer accounts one page looks up by name: the others show by their id. */
const OWNER_LOOKUPS = 50;

/** What a change on the resource server screens did, as a page loaded after it says (`?done=`). */
export type ResourceServersDone =
  | 'approved'
  | 'rejected'
  | 'disabled'
  | 'updated'
  | 'deleted';

const DONE: ReadonlySet<string> = new Set<ResourceServersDone>([
  'approved',
  'rejected',
  'disabled',
  'updated',
  'deleted',
]);

/** The accounts of the developers who registered resource servers, by id: `null` for one the console could not read. */
export type ResourceServerOwners = Readonly<
  Record<string, AdminSchemas.AdminUserDetail | null>
>;

/** The admin's view of the realm's resource servers. */
export type ResourceServersView =
  | {
      readonly kind: 'shown';
      readonly realm: RealmSummary;
      /** The ones that wait for an admin, newest first: the queue. */
      readonly queue: readonly AdminSchemas.AdminResourceServer[];
      /** Whether more wait than the queue shows. */
      readonly queueMore: boolean;
      /** A page of the realm's list, of the status the filter names, or of every status. */
      readonly servers: readonly AdminSchemas.AdminResourceServer[];
      readonly nextCursor: string | null;
      readonly firstPage: boolean;
      /** The status the list is filtered by (`?status=`), or `null` for every status. */
      readonly status: ResourceServerStatus | null;
      readonly owners: ResourceServerOwners;
      /** Whether the realm asks an admin to approve a developer's new one; `null` when unread. */
      readonly approvalRequired: boolean | null;
      /** What the change before this page load did: a resource server deleted. */
      readonly done: 'deleted' | null;
    }
  | ListFailure;

/** The admin's view of one resource server. */
export type ResourceServerView =
  | {
      readonly kind: 'shown';
      readonly realm: RealmSummary;
      readonly server: AdminSchemas.AdminResourceServer;
      /** Its version, which a change and a deletion name; `null` when the admin API gave none. */
      readonly etag: string | null;
      /**
       * The account of the developer who registered it: `undefined` for one an operator
       * registered, `null` for one the console could not read.
       */
      readonly owner: AdminSchemas.AdminUserDetail | null | undefined;
      /** The realm's clients for the client picker; `null` when the admin cannot read them. */
      readonly clients: ClientChoices | null;
      readonly done: Exclude<ResourceServersDone, 'deleted'> | null;
      readonly security: SecurityMap;
    }
  /** The realm holds no resource server with this id: unknown, deleted, or another realm's. */
  | { readonly kind: 'not-found' }
  | ListFailure;

/** A cursor as the admin API takes one, or `undefined`. */
function cursorOf(value: string | null | undefined): string | undefined {
  return value !== null &&
    value !== undefined &&
    /^[\x21-\x7e]{1,512}$/.test(value)
    ? value
    : undefined;
}

/** The status `?status=` names, or `null`. */
function statusOf(url: URL | undefined): ResourceServerStatus | null {
  const status = url?.searchParams.get('status');
  return (
    RESOURCE_SERVER_STATUSES as readonly (string | null | undefined)[]
  ).includes(status)
    ? (status as ResourceServerStatus)
    : null;
}

/** What `?done=` says, or `null`. */
function doneOf(url: URL | undefined): ResourceServersDone | null {
  const done = url?.searchParams.get('done');
  return done !== null && done !== undefined && DONE.has(done)
    ? (done as ResourceServersDone)
    : null;
}

/** An account of the realm (`users.get`), or `null` when the admin API refuses or fails it. */
async function accountOf(
  admin: Admin,
  realmId: string,
  userId: string
): Promise<AdminSchemas.AdminUserDetail | null> {
  try {
    return (await admin.users.get({ path: { realmId, userId } })).data;
  } catch (error) {
    if (isSignedOut(error)) throw error;
    if (!isRealmRefused(error))
      logged(error, 'the console could not read a developer account');
    return null;
  }
}

/** The accounts of the developers who registered `servers`, up to {@link OWNER_LOOKUPS} of them. */
async function ownersOf(
  admin: Admin,
  realmId: string,
  servers: readonly AdminSchemas.AdminResourceServer[]
): Promise<ResourceServerOwners> {
  const ids = [
    ...new Set(
      servers
        .map((server) => server.owner)
        .filter((owner): owner is string => owner !== null)
    ),
  ].slice(0, OWNER_LOOKUPS);
  const accounts = await Promise.all(
    ids.map((id) => accountOf(admin, realmId, id))
  );
  return Object.fromEntries(
    ids.map((id, index) => [id, accounts[index] ?? null])
  );
}

/** Whether the realm asks an admin to approve a developer's new resource server, or `null`. */
async function approvalRequiredOf(
  admin: Admin,
  realmId: string
): Promise<boolean | null> {
  try {
    const realm = await admin.realms.get({ path: { realmId } });
    const policies: unknown = realm.data.policies;
    const group =
      typeof policies === 'object' && policies !== null
        ? (policies as Record<string, unknown>)['resourceServers']
        : undefined;
    const value =
      typeof group === 'object' && group !== null
        ? (group as Record<string, unknown>)['approvalRequired']
        : undefined;
    return typeof value === 'boolean' ? value : null;
  } catch (error) {
    if (isSignedOut(error)) throw error;
    if (!isRealmRefused(error))
      logged(error, 'the console could not read the realm policies');
    return null;
  }
}

/**
 * The realm's resource servers: the queue of the pending ones, and a page of
 * the list, newest first, of the status `?status=` names, with the account
 * of each one's developer.
 */
export async function loadResourceServers(): Promise<ResourceServersView> {
  const view = await loadConsoleView();
  const { admin } = await requireSignedIn();
  const { url } = currentRequest();
  const realmId = view.selected.id;
  try {
    const cursor = cursorOf(url?.searchParams.get('cursor'));
    const status = statusOf(url);
    const [queue, page, approvalRequired] = await Promise.all([
      admin.resourceServers.list({
        path: { realmId },
        query: { limit: LIST_LIMIT, status: 'pending' },
      }),
      admin.resourceServers.list({
        path: { realmId },
        query: {
          limit: LIST_LIMIT,
          ...(status === null ? {} : { status }),
          ...(cursor === undefined ? {} : { cursor }),
        },
      }),
      approvalRequiredOf(admin, realmId),
    ]);
    const owners = await ownersOf(admin, realmId, [
      ...queue.data.items,
      ...page.data.items,
    ]);
    return {
      kind: 'shown',
      realm: view.selected,
      queue: queue.data.items,
      queueMore: queue.data.nextCursor !== null,
      servers: page.data.items,
      nextCursor: page.data.nextCursor,
      firstPage: cursor === undefined,
      status,
      owners,
      approvalRequired,
      done: doneOf(url) === 'deleted' ? 'deleted' : null,
    };
  } catch (error) {
    return failureOf(error, 'the console could not read the resource servers');
  }
}

/**
 * One resource server of the realm (`resourceServers.get`) with its version,
 * the account of the developer who registered it, and the clients the client
 * picker offers. Another realm's resource server is not found.
 */
export async function loadResourceServer(
  resourceServerId: string
): Promise<ResourceServerView> {
  const view = await loadConsoleView();
  if (!UUID_PATTERN.test(resourceServerId)) return { kind: 'not-found' };
  const { admin } = await requireSignedIn();
  const { url } = currentRequest();
  const realmId = view.selected.id;
  try {
    const answer = await admin.resourceServers.get({
      path: { realmId, resourceServerId: resourceServerId.toLowerCase() },
    });
    const server = answer.data;
    const [owner, clients] = await Promise.all([
      server.owner === null
        ? undefined
        : accountOf(admin, realmId, server.owner),
      clientChoices(admin, realmId),
    ]);
    const done = doneOf(url);
    return {
      kind: 'shown',
      realm: view.selected,
      server,
      etag: answer.etag ?? null,
      owner,
      clients,
      done: done === 'deleted' ? null : done,
      security: securityOf(RESOURCE_SERVER_OPERATIONS),
    };
  } catch (error) {
    // The realm selector offers only realms the admin reaches: a 404 here is the resource server's.
    if (error instanceof AdminApiError && error.status === 404)
      return { kind: 'not-found' };
    return failureOf(error, 'the console could not read the resource server');
  }
}
