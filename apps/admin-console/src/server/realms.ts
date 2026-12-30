import { AdminApiError, type AdminSchemas } from '@qauth-labs/admin';

import {
  failureOf,
  LIST_LIMIT,
  type ListFailure,
  readable,
  type SecurityMap,
  securityOf,
} from './administration';
import {
  loadConsoleView,
  type RealmSummary,
  requireSignedIn,
} from './console-data';
import { currentRequest } from './request-context';

/**
 * WHAT THE REALM SCREENS LOAD (#1505, ADR-019 Decisions 1 and 11, ADR-020 §3),
 * on the server only, as the other signed-in pages do (`console-data.ts`): the
 * deployment's realms (`realms.list`), and one realm with its version, its
 * hosts and the pair it belongs to (`realms.get`, `realms.sandbox.get`).
 *
 * The realms are the operator realm's to manage: a realm-local admin gets
 * `operator-only` from every loader here, and the admin API is not asked. It
 * would refuse them too.
 *
 * `realms.list` takes no search, so a search reads page after page, up to
 * {@link SEARCHED_PAGES}, and keeps what matches; the next page's link searches
 * on from there.
 */

/** The operations of the realm screens: whether each is a security operation is the admin API document's word. */
export const REALMS_OPERATIONS = [
  'realms.create',
  'realms.disable',
  'realms.enable',
  'realms.delete',
  'realms.hosts.add',
  'realms.hosts.remove',
  'realms.sandbox.create',
] as const;

/** A UUID, as the admin API names a realm. */
const UUID_PATTERN =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** The most pages of realms one search reads: 1,000 realms. */
const SEARCHED_PAGES = 5;

/** The longest search the page takes: no realm name, issuer or host is longer than an issuer may be. */
const MAX_SEARCH_LENGTH = 2048;

/** The states the realm list filters by (`?state=`). */
export const REALM_STATES = ['enabled', 'disabled'] as const;

export type RealmState = (typeof REALM_STATES)[number];

/** What a change on the realm screens did, as a page loaded after it says (`?done=`). */
export type RealmsDone =
  | 'created'
  | 'sandbox-created'
  | 'host-added'
  | 'host-removed'
  | 'disabled'
  | 'enabled'
  | 'deleted';

const REALMS_DONE: ReadonlySet<string> = new Set<RealmsDone>([
  'created',
  'sandbox-created',
  'host-added',
  'host-removed',
  'disabled',
  'enabled',
  'deleted',
]);

/** Another realm a realm is paired with, by its id, and its name when the admin's realms hold it. */
export interface PairedRealmName {
  readonly id: string;
  readonly name: string | null;
}

/** A realm of the list. */
export interface RealmRow {
  readonly id: string;
  readonly name: string;
  readonly operator: boolean;
  readonly enabled: boolean;
  readonly issuer: string | null;
  /** The hosts it is addressed by besides its issuer host. */
  readonly endpointHosts: readonly string[];
  /** The live realm it is the sandbox of, or `null`. */
  readonly sandboxOf: PairedRealmName | null;
  readonly createdAt: string;
}

/** What the realm list is narrowed by. */
export interface RealmFilters {
  /** Part of a realm's name, id, issuer or host. */
  readonly q?: string;
  readonly state?: RealmState;
}

/** The admin's view of the deployment's realms. */
export type RealmsView =
  | {
      readonly kind: 'shown';
      readonly realms: readonly RealmRow[];
      readonly filters: RealmFilters;
      /** The cursor of the realms not read yet: the next page, or where a search goes on. */
      readonly nextCursor: string | null;
      readonly firstPage: boolean;
      /**
       * Whether the operator realm is the only realm the admin API lists: simple mode, or an
       * admin whose grants name the operator realm alone, which the list cannot tell apart.
       */
      readonly operatorAlone: boolean;
      /** What the change before this page load did: a realm deleted. */
      readonly done: 'deleted' | null;
    }
  /** A realm-local admin: the realms are the operator realm's to manage (ADR-020 §3). */
  | { readonly kind: 'operator-only' }
  | ListFailure;

/** The admin's view of the page that creates a realm. */
export type NewRealmView =
  | {
      readonly kind: 'shown';
      /** As {@link RealmsView}'s: the page explains the operator-realm split in place of the form. */
      readonly operatorAlone: boolean;
      /** Whether the admin asked for the form all the same (`?form=open`): a realm they cannot see exists. */
      readonly formAsked: boolean;
      readonly security: SecurityMap;
    }
  | { readonly kind: 'operator-only' }
  | ListFailure;

/** The admin's view of one realm. */
export type RealmView =
  | {
      readonly kind: 'shown';
      readonly realm: Pick<
        AdminSchemas.AdminRealm,
        | 'id'
        | 'name'
        | 'enabled'
        | 'operator'
        | 'createdAt'
        | 'updatedAt'
        | 'issuer'
        | 'hosts'
      >;
      /** The realm's version, which its deletion names; `null` when the admin API gave none. */
      readonly etag: string | null;
      /** The live realm this realm is the sandbox of, or `null`. */
      readonly live: AdminSchemas.AdminPairedRealm | null;
      /** This realm's sandbox, or `null`. */
      readonly sandbox: AdminSchemas.AdminPairedRealm | null;
      readonly done: Exclude<RealmsDone, 'deleted'> | null;
      readonly security: SecurityMap;
    }
  /** No realm with this id that the admin's grants cover. */
  | { readonly kind: 'not-found' }
  | { readonly kind: 'operator-only' }
  | ListFailure;

/** A cursor as the admin API takes one, or `undefined`. */
function cursorOf(url: URL | undefined): string | undefined {
  const cursor = url?.searchParams.get('cursor');
  return cursor !== null &&
    cursor !== undefined &&
    /^[\x21-\x7e]{1,512}$/.test(cursor)
    ? cursor
    : undefined;
}

/** What `?done=` says, or `null`. */
function doneOf(url: URL | undefined): RealmsDone | null {
  const done = url?.searchParams.get('done');
  return done !== null && done !== undefined && REALMS_DONE.has(done)
    ? (done as RealmsDone)
    : null;
}

/** What the list's query narrows it by; a filter the page does not know is left out. */
export function realmFiltersOf(url: URL | undefined): RealmFilters {
  const q =
    url?.searchParams.get('q')?.trim().slice(0, MAX_SEARCH_LENGTH) ?? '';
  const state = REALM_STATES.find(
    (known) => known === url?.searchParams.get('state')
  );
  return {
    ...(q === '' ? {} : { q }),
    ...(state === undefined ? {} : { state }),
  };
}

/** Whether a listed realm matches the filters: its name, id, issuer or a host holds the search, in any case. */
export function realmMatches(
  realm: Pick<
    AdminSchemas.AdminRealmSummary,
    'id' | 'name' | 'enabled' | 'issuer' | 'hosts'
  >,
  { q, state }: RealmFilters
): boolean {
  if (state !== undefined && realm.enabled !== (state === 'enabled'))
    return false;
  if (q === undefined) return true;
  const wanted = q.toLowerCase();
  return [
    realm.name,
    realm.id,
    realm.issuer ?? '',
    ...realm.hosts.map(({ host }) => host),
  ].some((text) => text.toLowerCase().includes(wanted));
}

function rowOf(
  realm: AdminSchemas.AdminRealmSummary,
  names: ReadonlyMap<string, string>
): RealmRow {
  return {
    id: realm.id,
    name: realm.name,
    operator: realm.operator,
    enabled: realm.enabled,
    issuer: realm.issuer,
    endpointHosts: realm.hosts
      .filter(({ kind }) => kind === 'endpoint')
      .map(({ host }) => host),
    sandboxOf:
      realm.sandboxOf === null
        ? null
        : { id: realm.sandboxOf, name: names.get(realm.sandboxOf) ?? null },
    createdAt: realm.createdAt,
  };
}

/**
 * The deployment's realms (`realms.list`), newest first, a page at a time; with a filter, the
 * ones that match among the next {@link SEARCHED_PAGES} pages.
 */
export async function loadRealms(): Promise<RealmsView> {
  const view = await loadConsoleView();
  if (!view.operator) return { kind: 'operator-only' };
  const { admin } = await requireSignedIn();
  const { url } = currentRequest();
  const filters = realmFiltersOf(url);
  const filtered = Object.keys(filters).length > 0;
  const start = cursorOf(url);
  try {
    const read: AdminSchemas.AdminRealmSummary[] = [];
    let next: string | null | undefined = start;
    for (
      let pages = 0;
      pages < (filtered ? SEARCHED_PAGES : 1) && next !== null;
      pages += 1
    ) {
      const page = await admin.realms.list({
        path: { realmId: view.realm.id },
        query: {
          limit: LIST_LIMIT,
          ...(next === undefined ? {} : { cursor: next }),
        },
      });
      read.push(...page.data.items);
      next = page.data.nextCursor;
    }
    const names = new Map<string, string>(
      [...view.realms, ...read].map(
        (realm: Pick<RealmSummary, 'id' | 'name'>) => [realm.id, realm.name]
      )
    );
    return {
      kind: 'shown',
      realms: read
        .filter((realm) => realmMatches(realm, filters))
        .map((r) => rowOf(r, names)),
      filters,
      nextCursor: next ?? null,
      firstPage: start === undefined,
      operatorAlone: start === undefined && next === null && aloneIn(read),
      done: doneOf(url) === 'deleted' ? 'deleted' : null,
    };
  } catch (error) {
    return failureOf(error, 'the console could not read the realms');
  }
}

/** Whether `realms` holds the operator realm and no other. */
function aloneIn(
  realms: readonly Pick<AdminSchemas.AdminRealmSummary, 'operator'>[]
): boolean {
  return realms.length === 1 && realms[0]?.operator === true;
}

/**
 * What the page that creates a realm needs: whether a realm beside the operator realm exists. The
 * admin API takes no second realm before the operator-realm split (ADR-019 Decision 1).
 */
export async function loadNewRealm(): Promise<NewRealmView> {
  const view = await loadConsoleView();
  if (!view.operator) return { kind: 'operator-only' };
  const { admin } = await requireSignedIn();
  const { url } = currentRequest();
  try {
    // Two realms are enough to see that one is not the operator realm.
    const page = await admin.realms.list({
      path: { realmId: view.realm.id },
      query: { limit: 2 },
    });
    return {
      kind: 'shown',
      operatorAlone: page.data.nextCursor === null && aloneIn(page.data.items),
      formAsked: url?.searchParams.get('form') === 'open',
      security: securityOf(REALMS_OPERATIONS),
    };
  } catch (error) {
    return failureOf(error, 'the console could not read the realms');
  }
}

/** One realm (`realms.get`) with its version, and the pair it belongs to (`realms.sandbox.get`). */
export async function loadRealm(id: string): Promise<RealmView> {
  const view = await loadConsoleView();
  if (!view.operator) return { kind: 'operator-only' };
  if (!UUID_PATTERN.test(id)) return { kind: 'not-found' };
  const { admin } = await requireSignedIn();
  const { url } = currentRequest();
  const path = { realmId: id.toLowerCase() };
  try {
    const answer = await admin.realms.get({ path });
    const { data } = answer;
    // The operator realm is no sandbox and has none.
    const pairing = data.operator
      ? null
      : await readable(
          async () => (await admin.realms.sandbox.get({ path })).data
        );
    const done = doneOf(url);
    return {
      kind: 'shown',
      realm: {
        id: data.id,
        name: data.name,
        enabled: data.enabled,
        operator: data.operator,
        createdAt: data.createdAt,
        updatedAt: data.updatedAt,
        issuer: data.issuer,
        hosts: data.hosts,
      },
      etag: answer.etag ?? null,
      live:
        pairing !== null && pairing.live.id !== data.id ? pairing.live : null,
      sandbox:
        pairing !== null && pairing.live.id === data.id
          ? pairing.sandbox
          : null,
      done: done === 'deleted' ? null : done,
      security: securityOf(REALMS_OPERATIONS),
    };
  } catch (error) {
    // Unknown, deleted, or outside the admin's grants, which the admin API does not tell apart.
    if (error instanceof AdminApiError && error.status === 404)
      return { kind: 'not-found' };
    return failureOf(error, 'the console could not read the realm');
  }
}
