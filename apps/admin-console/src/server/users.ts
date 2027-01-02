import { AdminApiError, type AdminSchemas } from '@qauth-labs/admin';

import {
  failureOf,
  LIST_LIMIT,
  type ListFailure,
  readable,
  type SecurityMap,
  securityOf,
} from './administration';
import { AGENTS_PAGE, loadUserAgents } from './agents';
import {
  loadConsoleView,
  logged,
  type RealmSummary,
  requireSignedIn,
  throwIfSignedOut,
} from './console-data';
import { currentRequest } from './request-context';
import { ACCESS_OPERATIONS, type AccessView, loadAccess } from './roles-groups';

/**
 * WHAT THE USERS SCREENS LOAD (#681, ADR-020 §3), on the server only, as the
 * other signed-in pages do (`console-data.ts`): a page of the accounts of the
 * realm the pages act on, as the filters in the page's address narrow it
 * (`users.list`), and one account with its version (`users.get` and its
 * ETag), which an edit, a disable and an enable name in `If-Match`.
 *
 * Every filter comes from the query of a `GET` form, so the list is searched
 * and filtered without JavaScript, and a value the admin API would refuse is
 * left out rather than sent. No account is looked up by an address: the
 * search box finds an account for an admin, as the admin API's `q` does, and
 * nothing the server decides reads it.
 */

/** The operations of the users screens: whether each is a security operation is the admin API document's word. */
export const USERS_OPERATIONS = [
  'users.create',
  'users.update',
  'users.disable',
  'users.enable',
  'users.delete',
  // The credentials tab (#682).
  'users.links.send',
  'users.links.copy',
  'users.identifiers.update',
  'users.passkeys.delete',
  'users.totp.delete',
  'users.recoveryCodes.delete',
  'users.linkedAccounts.delete',
  'users.idJagSubjects.create',
  'users.idJagSubjects.delete',
  // The Sessions and Consents tabs (#699).
  'users.sessions.delete',
  'users.sessions.revokeAll',
  'users.consents.delete',
  // The Required actions tab (#700).
  'users.requiredActions.add',
  'users.requiredActions.delete',
  // The Roles and Groups tabs (#683).
  ...ACCESS_OPERATIONS,
] as const;

/** A UUID, as the admin API names an account and a role. */
const UUID_PATTERN =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** A day as the day filters take it: `YYYY-MM-DD`. */
const DATE_PATTERN = /^(\d{4})-(\d{2})-(\d{2})$/;

/** A character Postgres refuses in a text parameter, or that no admin types: a control character. */
// oxlint-disable-next-line no-control-regex -- the control characters are what it finds
const CONTROL = /[\u0000-\u001f\u007f]/;

/** The list's filters, as the page's form holds them: each one the admin set, checked. */
export interface UserFilters {
  /** Text in a name, the password's identifier or the invitation's address, or an account id. */
  readonly q?: string;
  /** Only enabled (`true`) or only disabled (`false`) accounts. */
  readonly enabled?: 'true' | 'false';
  /** Only accounts holding a credential of this type, such as `webauthn`. */
  readonly credentialType?: string;
  /** Only accounts holding this realm role, by its id. */
  readonly role?: string;
  /** Only accounts holding an attribute of this key. */
  readonly attribute?: string;
  /** With {@link attribute}: only those whose attribute holds this value. */
  readonly attributeValue?: string;
  /** Created on or after this day (`YYYY-MM-DD`, UTC). */
  readonly createdFrom?: string;
  /** Created on or before this day. */
  readonly createdTo?: string;
  /** Last signed in on or after this day. */
  readonly signedInFrom?: string;
  /** Last signed in on or before this day. */
  readonly signedInTo?: string;
}

/** The names of the list's filters, as the form's fields and the page's query name them. */
export const FILTER_NAMES = [
  'q',
  'enabled',
  'credentialType',
  'role',
  'attribute',
  'attributeValue',
  'createdFrom',
  'createdTo',
  'signedInFrom',
  'signedInTo',
] as const satisfies readonly (keyof UserFilters)[];

/** What a change on the users screens did, as a page loaded after it says (`?done=`). */
export type UsersDone = (typeof DONE_VALUES)[number];

/** Every `?done=` the pages say something for: what the overview's and the credentials tab's changes did. */
const DONE_VALUES = [
  'updated',
  'disabled',
  'enabled',
  'deleted',
  // The credentials tab (#682).
  'link-sent',
  'link-copied',
  'address-changed',
  'passkey-removed',
  'totp-removed',
  'recovery-codes-removed',
  'account-unlinked',
  'subject-linked',
  'subject-unlinked',
  // The Sessions and Consents tabs (#699).
  'session-ended',
  'signed-out',
  'consent-revoked',
  // The Required actions tab (#700): an action required, one the account owed already, one cleared.
  'required-action-added',
  'required-action-owed',
  'required-action-cleared',
  // The Roles and Groups tabs (#683).
  'role-assigned',
  'role-removed',
  'group-joined',
  'group-left',
] as const;

const DONE_SET: ReadonlySet<string> = new Set(DONE_VALUES);

/**
 * The tabs of an account's page (#682, #683, #699, #700, #1730): the overview
 * (`/users/<id>`), with its facts, attributes, names, switch, export and
 * deletion; the credentials tab (`?tab=credentials`), with its sign-in
 * methods, recovery codes, set-up or reset link, address and enterprise
 * subjects, and the changes of each; the Required actions tab
 * (`?tab=required-actions`), what its next sign-in asks of the person, and
 * an action required or cleared; the Sessions tab (`?tab=sessions`), its
 * live sessions, the end of one and the sign-out everywhere; the Consents tab
 * (`?tab=consents`), the clients it consented to, and the revocation of one;
 * the Linked accounts tab (`?tab=linked-accounts`), its upstream and wallet
 * accounts, read only; the Agents tab (`?tab=agents`, #1730), the agents the
 * account owns, each linked to its page, while the server's Authority Tree is
 * on; the Roles tab (`?tab=roles`), every role it holds, directly or through a
 * group, and its direct roles' assignment and removal; and the Groups tab
 * (`?tab=groups`), the groups it belongs to, and joining and leaving one.
 */
export type UserTab =
  | 'overview'
  | 'credentials'
  | 'required-actions'
  | 'sessions'
  | 'consents'
  | 'linked-accounts'
  | 'agents'
  | 'roles'
  | 'groups';

/** The tabs, in the page's order. The Agents tab is there while the Authority Tree is on. */
export const USER_TABS: readonly UserTab[] = [
  'overview',
  'credentials',
  'required-actions',
  'sessions',
  'consents',
  'linked-accounts',
  'agents',
  'roles',
  'groups',
];

const TAB_SET: ReadonlySet<string> = new Set(USER_TABS);

/** The tab `?tab=` names: the overview unless it names another tab. */
export function userTabOf(url: URL | undefined): UserTab {
  const tab = url?.searchParams.get('tab');
  return tab !== null && tab !== undefined && TAB_SET.has(tab)
    ? (tab as UserTab)
    : 'overview';
}

/**
 * A page of one of the account's lists (#699, #700, #1730): its sessions, its
 * consents, its linked accounts, its agents or its required actions, as the admin API answers them. A refusal or a failure
 * is the tab's alone: the rest of the page is shown.
 */
export type TabList<T> =
  | {
      readonly kind: 'shown';
      readonly items: readonly T[];
      /** The cursor of the next page, or `null` on the last. */
      readonly nextCursor: string | null;
      /** Whether this is the list's first page: no cursor read on from another. */
      readonly firstPage: boolean;
    }
  | ListFailure;

/** A realm role the role filter offers. */
export interface RoleOption {
  readonly id: string;
  readonly name: string;
}

/** The admin's view of the realm's accounts. */
export type UsersView =
  | {
      readonly kind: 'shown';
      /** The realm the list is of: the one the pages act on. */
      readonly realm: RealmSummary;
      readonly users: readonly AdminSchemas.AdminUser[];
      /** The cursor of the next page, or `null` on the last. */
      readonly nextCursor: string | null;
      /** The filters the list was read with. */
      readonly filters: UserFilters;
      /** Whether this is the list's first page: no cursor read on from another. */
      readonly firstPage: boolean;
      /** The realm roles the role filter offers; `null` when the admin cannot read them. */
      readonly roles: readonly RoleOption[] | null;
      /** What the change before this page load did: an account deleted. */
      readonly done: 'deleted' | null;
      readonly security: SecurityMap;
    }
  | ListFailure;

/** The admin's view of one account. */
export type UserView =
  | {
      readonly kind: 'shown';
      readonly realm: RealmSummary;
      readonly user: AdminSchemas.AdminUserDetail;
      /** The account's version, which an edit, a disable, an enable and a credential change name; `null` when the admin API gave none. */
      readonly etag: string | null;
      /** The tab the page shows. */
      readonly tab: UserTab;
      /** What the account holds, on the Roles and Groups tabs; `null` on the others. */
      readonly access: AccessView | null;
      /** The account's live sessions, on the Sessions tab; `null` on the others. */
      readonly sessions: TabList<AdminSchemas.AdminUserSession> | null;
      /** The account's consents, on the Consents tab; `null` on the others. */
      readonly consents: TabList<AdminSchemas.AdminUserConsent> | null;
      /** The account's upstream and wallet accounts, on the Linked accounts tab; `null` on the others. */
      readonly linkedAccounts: TabList<AdminSchemas.AdminUserLinkedAccount> | null;
      /** Whether the page has an Agents tab: the admin API serves agents while the Authority Tree is on. */
      readonly hasAgents: boolean;
      /** The agents the account owns, on the Agents tab; `null` on the others. */
      readonly agents: TabList<AdminSchemas.AdminUserAgent> | null;
      /** The actions the account's next sign-in asks of the person, on the Required actions tab; `null` on the others. */
      readonly requiredActions: TabList<AdminSchemas.AdminUserRequiredAction> | null;
      /** What the change before this page load did. */
      readonly done: Exclude<UsersDone, 'deleted'> | null;
      readonly security: SecurityMap;
    }
  /** The realm holds no account with this id: unknown, deleted, or another realm's. */
  | { readonly kind: 'not-found' }
  | ListFailure;

/** `value` as one line of text of at most `max` characters, trimmed; `undefined` for anything else. */
function textOf(
  value: string | null | undefined,
  max: number
): string | undefined {
  const text = value?.trim();
  if (
    text === undefined ||
    text === '' ||
    text.length > max ||
    CONTROL.test(text)
  ) {
    return undefined;
  }
  return text;
}

/** `value` as a day typed `YYYY-MM-DD`, that the calendar holds; `undefined` for anything else. */
function dayOf(value: string | null | undefined): string | undefined {
  const match = DATE_PATTERN.exec(value ?? '');
  if (match === null) return undefined;
  const [, year, month, day] = match;
  const date = new Date(Date.UTC(Number(year), Number(month) - 1, Number(day)));
  return date.toISOString().slice(0, 10) === value ? value : undefined;
}

/** The list's filters in a page's query, each checked as the admin API takes it; the others left out. */
export function filtersOf(params: URLSearchParams): UserFilters {
  const enabled = params.get('enabled');
  const role = params.get('role');
  const attribute = textOf(params.get('attribute'), 255);
  const attributeValue =
    attribute === undefined
      ? undefined
      : textOf(params.get('attributeValue'), 1024);
  const entries: [keyof UserFilters, string | undefined][] = [
    ['q', textOf(params.get('q'), 255)],
    [
      'enabled',
      enabled === 'true' || enabled === 'false' ? enabled : undefined,
    ],
    ['credentialType', textOf(params.get('credentialType'), 64)],
    [
      'role',
      role !== null && UUID_PATTERN.test(role) ? role.toLowerCase() : undefined,
    ],
    ['attribute', attribute],
    ['attributeValue', attributeValue],
    ['createdFrom', dayOf(params.get('createdFrom'))],
    ['createdTo', dayOf(params.get('createdTo'))],
    ['signedInFrom', dayOf(params.get('signedInFrom'))],
    ['signedInTo', dayOf(params.get('signedInTo'))],
  ];
  return Object.fromEntries(
    entries.filter(([, value]) => value !== undefined)
  ) as UserFilters;
}

/** The start of `day` in UTC, as the admin API takes a time. */
const startOf = (day: string) => `${day}T00:00:00.000Z`;

/** The start of the day after `day` in UTC: a bound "on or before `day`" is "before" it. */
function dayAfter(day: string): string {
  const date = new Date(startOf(day));
  date.setUTCDate(date.getUTCDate() + 1);
  return date.toISOString();
}

/** The query `users.list` takes for `filters`. */
export function listQueryOf(filters: UserFilters): Record<string, string> {
  const query: Record<string, string> = {};
  if (filters.q !== undefined) query['q'] = filters.q;
  if (filters.enabled !== undefined) query['enabled'] = filters.enabled;
  if (filters.credentialType !== undefined)
    query['credentialType'] = filters.credentialType;
  if (filters.role !== undefined) query['role'] = filters.role;
  if (filters.attribute !== undefined) query['attribute'] = filters.attribute;
  if (filters.attributeValue !== undefined)
    query['attributeValue'] = filters.attributeValue;
  if (filters.createdFrom !== undefined)
    query['createdAfter'] = startOf(filters.createdFrom);
  if (filters.createdTo !== undefined)
    query['createdBefore'] = dayAfter(filters.createdTo);
  if (filters.signedInFrom !== undefined) {
    query['lastSignInAfter'] = startOf(filters.signedInFrom);
  }
  if (filters.signedInTo !== undefined)
    query['lastSignInBefore'] = dayAfter(filters.signedInTo);
  return query;
}

/** A cursor as the admin API takes one, or `undefined`. */
function cursorOf(url: URL | undefined): string | undefined {
  const cursor = url?.searchParams.get('cursor');
  return cursor !== null &&
    cursor !== undefined &&
    /^[\x21-\x7e]{1,512}$/.test(cursor)
    ? cursor
    : undefined;
}

/** What `?done=` says the change before this page load did, or `null`. */
function doneOf(url: URL | undefined): UsersDone | null {
  const done = url?.searchParams.get('done');
  return done !== null && done !== undefined && DONE_SET.has(done)
    ? (done as UsersDone)
    : null;
}

/** The most pages of roles the role filter reads: 1,000 roles of a realm and its clients. */
const ROLE_PAGES = 5;

/**
 * The realm roles the role filter offers (`roles.list`): realm roles alone, never a client's,
 * read page by page, since the realm's and its clients' roles come mixed. `null` when the admin
 * cannot read them, or the read fails: the list is shown without the role filter, never failed
 * for it.
 */
async function realmRoles(
  admin: Awaited<ReturnType<typeof requireSignedIn>>['admin'],
  realmId: string
): Promise<readonly RoleOption[] | null> {
  try {
    return await readable(async () => {
      const options: RoleOption[] = [];
      let cursor: string | undefined;
      for (let read = 0; read < ROLE_PAGES; read += 1) {
        const page = await admin.roles.list({
          path: { realmId },
          query: {
            limit: LIST_LIMIT,
            ...(cursor === undefined ? {} : { cursor }),
          },
        });
        for (const role of page.data.items) {
          if (role.client_id === null)
            options.push({ id: role.id, name: role.name });
        }
        if (page.data.nextCursor === null) break;
        cursor = page.data.nextCursor;
      }
      return options;
    });
  } catch (error) {
    throwIfSignedOut(error);
    logged(error, 'the console could not read the realm roles');
    return null;
  }
}

/** A page of one of the account's lists, read with `read`, starting at `cursor`. */
async function tabList<T>(
  read: (query: { limit: number; cursor?: string }) => Promise<{
    readonly data: {
      readonly items: readonly T[];
      readonly nextCursor: string | null;
    };
  }>,
  cursor: string | undefined,
  what: string
): Promise<TabList<T>> {
  try {
    const page = await read({
      limit: LIST_LIMIT,
      ...(cursor === undefined ? {} : { cursor }),
    });
    return {
      kind: 'shown',
      items: page.data.items,
      nextCursor: page.data.nextCursor,
      firstPage: cursor === undefined,
    };
  } catch (error) {
    return failureOf(error, what);
  }
}

/** The realm's accounts (`users.list`), newest first, as the page's filters narrow them. */
export async function loadUsers(): Promise<UsersView> {
  const view = await loadConsoleView();
  const { admin } = await requireSignedIn();
  const { url } = currentRequest();
  const realmId = view.selected.id;
  const filters = filtersOf(url?.searchParams ?? new URLSearchParams());
  try {
    const cursor = cursorOf(url);
    const page = await admin.users.list({
      path: { realmId },
      query: {
        limit: LIST_LIMIT,
        ...listQueryOf(filters),
        ...(cursor === undefined ? {} : { cursor }),
      },
    });
    const roles = await realmRoles(admin, realmId);
    return {
      kind: 'shown',
      realm: view.selected,
      users: page.data.items,
      nextCursor: page.data.nextCursor,
      filters,
      firstPage: cursor === undefined,
      roles,
      done: doneOf(url) === 'deleted' ? 'deleted' : null,
      security: securityOf(USERS_OPERATIONS),
    };
  } catch (error) {
    return failureOf(error, 'the console could not read the accounts');
  }
}

/**
 * One account of the realm (`users.get`) with its version, the ETag an edit,
 * a disable, an enable and a change of its credentials name in `If-Match`, so
 * a change made since the page loaded is refused, never overwritten, and the
 * tab `?tab=` names. An id the realm does not hold is not found, as the admin
 * API answers it: another realm's account included.
 *
 * Whether the page has an Agents tab is the admin API's answer for the account's
 * agents, so each tab asks for one, and the Agents tab for its page (#1730). With
 * none, `?tab=agents` is the overview.
 */
export async function loadUser(userId: string): Promise<UserView> {
  const view = await loadConsoleView();
  if (!UUID_PATTERN.test(userId)) return { kind: 'not-found' };
  const { admin } = await requireSignedIn();
  const { url } = currentRequest();
  try {
    const answer = await admin.users.get({
      path: { realmId: view.selected.id, userId: userId.toLowerCase() },
    });
    const done = doneOf(url);
    const path = { realmId: view.selected.id, userId: answer.data.id };
    const cursor = cursorOf(url);
    const asked = userTabOf(url);
    const agents = await loadUserAgents(
      admin,
      path,
      asked === 'agents'
        ? { limit: AGENTS_PAGE, ...(cursor === undefined ? {} : { cursor }) }
        : { limit: 1 }
    );
    const tab = asked === 'agents' && agents === null ? 'overview' : asked;
    const access =
      tab === 'roles' || tab === 'groups'
        ? await loadAccess(admin, view.selected.id, answer.data.id, tab)
        : null;
    return {
      kind: 'shown',
      realm: view.selected,
      user: answer.data,
      etag: answer.etag ?? null,
      tab,
      access,
      sessions:
        tab === 'sessions'
          ? await tabList(
              (query) => admin.users.sessions.list({ path, query }),
              cursor,
              'the console could not read the account’s sessions'
            )
          : null,
      consents:
        tab === 'consents'
          ? await tabList(
              (query) => admin.users.consents.list({ path, query }),
              cursor,
              'the console could not read the account’s consents'
            )
          : null,
      linkedAccounts:
        tab === 'linked-accounts'
          ? await tabList(
              (query) => admin.users.linkedAccounts.list({ path, query }),
              cursor,
              'the console could not read the account’s linked accounts'
            )
          : null,
      hasAgents: agents !== null,
      agents: tab === 'agents' ? agents : null,
      requiredActions:
        tab === 'required-actions'
          ? await tabList(
              (query) => admin.users.requiredActions.list({ path, query }),
              cursor,
              'the console could not read the account’s required actions'
            )
          : null,
      done: done === 'deleted' ? null : done,
      security: securityOf(USERS_OPERATIONS),
    };
  } catch (error) {
    // The admin API answers 404 for an account the realm does not hold, and for a realm no
    // grant of the admin's covers: the realm selector offers only realms the admin reaches, so
    // a 404 here is the account's.
    if (error instanceof AdminApiError && error.status === 404)
      return { kind: 'not-found' };
    return failureOf(error, 'the console could not read the account');
  }
}
