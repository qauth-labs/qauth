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
import { currentRequest } from './request-context';

/**
 * WHAT THE ROLES AND GROUPS SCREENS LOAD (#683, ADR-020 §2 D), on the server
 * only, as the other signed-in pages do (`console-data.ts`): the realm's roles
 * (`roles.list`), one role with its version (`roles.get` and its ETag), the
 * realm's flat groups (`groups.list`), one group with its version, its members
 * (`groups.members.list`, each named from `users.get`) and the accounts the
 * member picker found (`users.list`), and, for the Roles and Groups tabs of an
 * account's page, what the account holds (`users.roles.list`). A group's page
 * also reads the job that requires an action of every member (#700,
 * `groups.requiredActionJobs.get`), which `?job=` names.
 *
 * A role's and a group's change, and its deletion, name its version as the
 * page read it (`If-Match`), so a change made since is refused, never
 * overwritten. An assignment names its state as it is (`*`): its approval
 * binds the state it was filed against, which the approver is shown.
 */

/** The operations of the roles screens: whether each is a security operation is the admin API document's word. */
export const ROLES_OPERATIONS = [
  'roles.create',
  'roles.update',
  'roles.delete',
] as const;

/** The operations of the groups screens. */
export const GROUPS_OPERATIONS = [
  'groups.create',
  'groups.update',
  'groups.delete',
  'groups.roles.assign',
  'groups.roles.remove',
  'groups.members.add',
  'groups.members.remove',
  // An action required of every member, as a job (#700).
  'groups.requiredActionJobs.create',
] as const;

/** The operations of the Roles and Groups tabs of an account's page. */
export const ACCESS_OPERATIONS = [
  'users.roles.assign',
  'users.roles.remove',
  'groups.members.add',
  'groups.members.remove',
] as const;

/** A UUID, as the admin API names a role, a group and an account. */
const UUID_PATTERN =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** A client_id as the role list's filter takes it: one line of at most 255 characters. */
// oxlint-disable-next-line no-control-regex -- the control characters are what it refuses
const CLIENT_ID_PATTERN = /^[^\u0000-\u001f\u007f]{1,255}$/;

/** The most pages of roles or groups a picker reads: 1,000 of each. */
const OPTION_PAGES = 5;

/** The members one page of a group shows, each named from `users.get`. */
export const MEMBER_PAGE = 25;

/** The accounts the member picker shows for one search. */
export const PICKER_LIMIT = 10;

/** What a change on the roles screens did, as a page loaded after it says (`?done=`). */
export type RolesDone = 'created' | 'updated' | 'deleted';

/** What a change on the groups screens did. */
export type GroupsDone =
  | 'created'
  | 'updated'
  | 'deleted'
  | 'role-added'
  | 'role-removed'
  | 'member-added'
  | 'member-removed'
  /** An action required of every member: a job started, or the one running answered (#700). */
  | 'job-started';

const ROLES_DONE: ReadonlySet<string> = new Set<RolesDone>([
  'created',
  'updated',
  'deleted',
]);
const GROUPS_DONE: ReadonlySet<string> = new Set<GroupsDone>([
  'created',
  'updated',
  'deleted',
  'role-added',
  'role-removed',
  'member-added',
  'member-removed',
  'job-started',
]);

/** The admin's view of the realm's roles. */
export type RolesView =
  | {
      readonly kind: 'shown';
      readonly realm: RealmSummary;
      readonly roles: readonly AdminSchemas.AdminRealmRole[];
      readonly nextCursor: string | null;
      readonly firstPage: boolean;
      /** The client whose roles alone the list shows (`?client_id=`), or `null` for every role. */
      readonly clientId: string | null;
      /** What the change before this page load did: a role deleted. */
      readonly done: 'deleted' | null;
      readonly security: SecurityMap;
    }
  | ListFailure;

/** The admin's view of one role. */
export type RoleView =
  | {
      readonly kind: 'shown';
      readonly realm: RealmSummary;
      readonly role: AdminSchemas.AdminRealmRole;
      /** The role's version, which a change and a deletion name; `null` when the admin API gave none. */
      readonly etag: string | null;
      readonly done: Exclude<RolesDone, 'deleted'> | null;
      readonly security: SecurityMap;
    }
  /** The realm holds no role with this id: unknown, deleted, or another realm's. */
  | { readonly kind: 'not-found' }
  | ListFailure;

/** The admin's view of the realm's groups. */
export type GroupsView =
  | {
      readonly kind: 'shown';
      readonly realm: RealmSummary;
      readonly groups: readonly AdminSchemas.AdminGroup[];
      readonly nextCursor: string | null;
      readonly firstPage: boolean;
      readonly done: 'deleted' | null;
      readonly security: SecurityMap;
    }
  | ListFailure;

/** A member of a group, as its page lists it. */
export interface MemberRow {
  readonly userId: string;
  readonly addedAt: string;
  /** The account, read to name it; `null` when it could not be read. */
  readonly account: AdminSchemas.AdminUserDetail | null;
}

/** An account the member picker found. */
export interface PickedAccount {
  readonly account: AdminSchemas.AdminUser;
  /** Whether it belongs to the group already; `null` when what it holds could not be read. */
  readonly member: boolean | null;
}

/** The member picker's search: what was searched for, and the accounts found. */
export interface MemberSearch {
  readonly q: string;
  readonly results: readonly PickedAccount[];
  /** Whether more accounts matched than the picker shows. */
  readonly more: boolean;
  /** Whether the search failed: no account is shown, and none is said to match. */
  readonly failed: boolean;
}

/**
 * The job that requires an action of every member of a group (#700), as the
 * group's page shows it (`?job=`): its state and its counts, read once per
 * page load; a link reads it again.
 */
export type RequiredActionJobView =
  | {
      readonly kind: 'shown';
      readonly job: AdminSchemas.AdminRequiredActionJob;
    }
  /** The group has no such job: unknown, another group's, or another realm's. */
  | { readonly kind: 'not-found' }
  | ListFailure;

/** The admin's view of one group. */
export type GroupView =
  | {
      readonly kind: 'shown';
      readonly realm: RealmSummary;
      readonly group: AdminSchemas.AdminGroup;
      /** The group's version, which a change of its settings and its deletion name. */
      readonly etag: string | null;
      /** A page of the group's members, newest first; `null` when the admin cannot read them. */
      readonly members: readonly MemberRow[] | null;
      readonly membersNext: string | null;
      readonly membersFirstPage: boolean;
      /** The realm's roles the role picker offers; `null` when the admin cannot read them. */
      readonly roles: readonly AdminSchemas.AdminRealmRole[] | null;
      /** The member picker's search (`?q=`), or `null` before one. */
      readonly search: MemberSearch | null;
      /** The id of the required-action job `?job=` names (#700), or `null` when it names none. */
      readonly jobId: string | null;
      /** That job as the admin API answered it, or `null` when `?job=` names none. */
      readonly job: RequiredActionJobView | null;
      readonly done: Exclude<GroupsDone, 'deleted'> | null;
      readonly security: SecurityMap;
    }
  | { readonly kind: 'not-found' }
  | ListFailure;

/**
 * What an account holds, for the Roles and Groups tabs of its page: its
 * groups and every role it holds, directly or through a group
 * (`users.roles.list`), and what a tab offers to add: the realm's roles or its
 * groups. Each offer is `null` when the admin cannot read it.
 */
export type AccessView =
  | {
      readonly kind: 'shown';
      readonly access: AdminSchemas.AdminAccountAccess;
      readonly roles: readonly AdminSchemas.AdminRealmRole[] | null;
      readonly groups: readonly AdminSchemas.AdminGroup[] | null;
    }
  | ListFailure;

type Admin = Awaited<ReturnType<typeof requireSignedIn>>['admin'];

/** A cursor as the admin API takes one, or `undefined`. */
function cursorOf(value: string | null | undefined): string | undefined {
  return value !== null &&
    value !== undefined &&
    /^[\x21-\x7e]{1,512}$/.test(value)
    ? value
    : undefined;
}

/** What `?done=` says, among `values`, or `null`. */
function doneOf<T extends string>(
  url: URL | undefined,
  values: ReadonlySet<string>
): T | null {
  const done = url?.searchParams.get('done');
  return done !== null && done !== undefined && values.has(done)
    ? (done as T)
    : null;
}

/** `read()`, or `null` when the admin API refuses it or fails: the page shows the rest. */
async function optional<T>(
  read: () => Promise<T>,
  what: string
): Promise<T | null> {
  try {
    return await read();
  } catch (error) {
    if (isSignedOut(error)) throw redirect({ to: SIGNED_OUT_PATH });
    if (!isRealmRefused(error)) logged(error, what);
    return null;
  }
}

/** The realm's roles a picker offers ({@link allRoles}), or `null` when the admin cannot read them. */
export function offeredRoles(
  admin: Admin,
  realmId: string
): Promise<readonly AdminSchemas.AdminRealmRole[] | null> {
  return optional(
    () => allRoles(admin, realmId),
    'the console could not read the roles'
  );
}

/** Every role of the realm, page by page, up to {@link OPTION_PAGES} pages. */
async function allRoles(
  admin: Admin,
  realmId: string
): Promise<readonly AdminSchemas.AdminRealmRole[]> {
  const roles: AdminSchemas.AdminRealmRole[] = [];
  let cursor: string | undefined;
  for (let read = 0; read < OPTION_PAGES; read += 1) {
    const page = await admin.roles.list({
      path: { realmId },
      query: { limit: LIST_LIMIT, ...(cursor === undefined ? {} : { cursor }) },
    });
    roles.push(...page.data.items);
    if (page.data.nextCursor === null) break;
    cursor = page.data.nextCursor;
  }
  return roles;
}

/** Every group of the realm, page by page, up to {@link OPTION_PAGES} pages. */
async function allGroups(
  admin: Admin,
  realmId: string
): Promise<readonly AdminSchemas.AdminGroup[]> {
  const groups: AdminSchemas.AdminGroup[] = [];
  let cursor: string | undefined;
  for (let read = 0; read < OPTION_PAGES; read += 1) {
    const page = await admin.groups.list({
      path: { realmId },
      query: { limit: LIST_LIMIT, ...(cursor === undefined ? {} : { cursor }) },
    });
    groups.push(...page.data.items);
    if (page.data.nextCursor === null) break;
    cursor = page.data.nextCursor;
  }
  return groups;
}

/** The client filter of the role list: a client_id, checked as the admin API takes it. */
export function clientFilterOf(params: URLSearchParams): string | null {
  const value = params.get('client_id')?.trim();
  return value !== undefined && CLIENT_ID_PATTERN.test(value) ? value : null;
}

/** The member picker's search: one line of at most 255 characters, trimmed. */
export function memberQueryOf(params: URLSearchParams): string | null {
  const value = params.get('q')?.trim();
  return value !== undefined && CLIENT_ID_PATTERN.test(value) ? value : null;
}

/** The realm's roles (`roles.list`), newest first, as `?client_id=` narrows them. */
export async function loadRoles(): Promise<RolesView> {
  const view = await loadConsoleView();
  const { admin } = await requireSignedIn();
  const { url } = currentRequest();
  const params = url?.searchParams ?? new URLSearchParams();
  const clientId = clientFilterOf(params);
  try {
    const cursor = cursorOf(params.get('cursor'));
    const page = await admin.roles.list({
      path: { realmId: view.selected.id },
      query: {
        limit: LIST_LIMIT,
        ...(clientId === null ? {} : { client_id: clientId }),
        ...(cursor === undefined ? {} : { cursor }),
      },
    });
    return {
      kind: 'shown',
      realm: view.selected,
      roles: page.data.items,
      nextCursor: page.data.nextCursor,
      firstPage: cursor === undefined,
      clientId,
      done: doneOf<RolesDone>(url, ROLES_DONE) === 'deleted' ? 'deleted' : null,
      security: securityOf(ROLES_OPERATIONS),
    };
  } catch (error) {
    return failureOf(error, 'the console could not read the roles');
  }
}

/** One role of the realm (`roles.get`) with its version. Another realm's role is not found. */
export async function loadRole(roleId: string): Promise<RoleView> {
  const view = await loadConsoleView();
  if (!UUID_PATTERN.test(roleId)) return { kind: 'not-found' };
  const { admin } = await requireSignedIn();
  const { url } = currentRequest();
  try {
    const answer = await admin.roles.get({
      path: { realmId: view.selected.id, roleId: roleId.toLowerCase() },
    });
    const done = doneOf<RolesDone>(url, ROLES_DONE);
    return {
      kind: 'shown',
      realm: view.selected,
      role: answer.data,
      etag: answer.etag ?? null,
      done: done === 'deleted' ? null : done,
      security: securityOf(ROLES_OPERATIONS),
    };
  } catch (error) {
    // The realm selector offers only realms the admin reaches: a 404 here is the role's.
    if (error instanceof AdminApiError && error.status === 404)
      return { kind: 'not-found' };
    return failureOf(error, 'the console could not read the role');
  }
}

/** The realm's groups (`groups.list`), newest first. */
export async function loadGroups(): Promise<GroupsView> {
  const view = await loadConsoleView();
  const { admin } = await requireSignedIn();
  const { url } = currentRequest();
  try {
    const cursor = cursorOf(url?.searchParams.get('cursor'));
    const page = await admin.groups.list({
      path: { realmId: view.selected.id },
      query: { limit: LIST_LIMIT, ...(cursor === undefined ? {} : { cursor }) },
    });
    return {
      kind: 'shown',
      realm: view.selected,
      groups: page.data.items,
      nextCursor: page.data.nextCursor,
      firstPage: cursor === undefined,
      done:
        doneOf<GroupsDone>(url, GROUPS_DONE) === 'deleted' ? 'deleted' : null,
      security: securityOf(GROUPS_OPERATIONS),
    };
  } catch (error) {
    return failureOf(error, 'the console could not read the groups');
  }
}

/** A page of the group's members, each named from `users.get`: one it cannot read has no account. */
async function membersOf(
  admin: Admin,
  realmId: string,
  groupId: string,
  cursor: string | undefined
): Promise<{
  readonly rows: readonly MemberRow[];
  readonly next: string | null;
}> {
  const page = await admin.groups.members.list({
    path: { realmId, groupId },
    query: { limit: MEMBER_PAGE, ...(cursor === undefined ? {} : { cursor }) },
  });
  const rows = await Promise.all(
    page.data.items.map(async (member) => {
      let account: AdminSchemas.AdminUserDetail | null = null;
      try {
        account = (
          await admin.users.get({ path: { realmId, userId: member.userId } })
        ).data;
      } catch (error) {
        if (isSignedOut(error)) throw error;
        if (!isRealmRefused(error))
          logged(error, 'the console could not read a member');
      }
      return { userId: member.userId, addedAt: member.addedAt, account };
    })
  );
  return { rows, next: page.data.nextCursor };
}

/**
 * The member picker's search (`users.list` with `q`): at most {@link PICKER_LIMIT}
 * accounts, each with whether it belongs to the group (`users.roles.list`), so
 * the diff says what an addition changes.
 */
async function searchMembers(
  admin: Admin,
  realmId: string,
  groupId: string,
  q: string
): Promise<MemberSearch> {
  const page = await admin.users.list({
    path: { realmId },
    query: { limit: PICKER_LIMIT + 1, q },
  });
  const found = page.data.items.slice(0, PICKER_LIMIT);
  const results = await Promise.all(
    found.map(async (account) => {
      let member: boolean | null = null;
      try {
        const access = await admin.users.roles.list({
          path: { realmId, userId: account.id },
        });
        member = access.data.groups.some((group) => group.id === groupId);
      } catch (error) {
        if (isSignedOut(error)) throw error;
        if (!isRealmRefused(error))
          logged(error, 'the console could not read an account’s groups');
      }
      return { account, member };
    })
  );
  return {
    q,
    results,
    more:
      page.data.items.length > PICKER_LIMIT || page.data.nextCursor !== null,
    failed: false,
  };
}

/** The required-action job `?job=` names: a UUID, lowercased, or `null`. */
export function jobIdOf(params: URLSearchParams): string | null {
  const value = params.get('job');
  return value !== null && UUID_PATTERN.test(value)
    ? value.toLowerCase()
    : null;
}

/**
 * The group's required-action job (`groups.requiredActionJobs.get`, #700). A
 * job the group does not hold is not found; a refusal or a failure is the
 * job's alone: the rest of the page is shown.
 */
async function requiredActionJob(
  admin: Admin,
  realmId: string,
  groupId: string,
  jobId: string
): Promise<RequiredActionJobView> {
  try {
    const answer = await admin.groups.requiredActionJobs.get({
      path: { realmId, groupId, jobId },
    });
    return { kind: 'shown', job: answer.data };
  } catch (error) {
    // The group was read already: a 404 here is the job's.
    if (error instanceof AdminApiError && error.status === 404)
      return { kind: 'not-found' };
    return failureOf(
      error,
      'the console could not read the required-action job'
    );
  }
}

/**
 * One group of the realm (`groups.get`) with its version, a page of its
 * members (`?cursor=`), the realm's roles for the role picker, the member
 * picker's search (`?q=`) and the required-action job `?job=` names (#700).
 * Another realm's group is not found.
 */
export async function loadGroup(groupId: string): Promise<GroupView> {
  const view = await loadConsoleView();
  if (!UUID_PATTERN.test(groupId)) return { kind: 'not-found' };
  const { admin } = await requireSignedIn();
  const { url } = currentRequest();
  const params = url?.searchParams ?? new URLSearchParams();
  const realmId = view.selected.id;
  const id = groupId.toLowerCase();
  try {
    const answer = await admin.groups.get({ path: { realmId, groupId: id } });
    const cursor = cursorOf(params.get('cursor'));
    const q = memberQueryOf(params);
    const jobId = jobIdOf(params);
    const [members, roles, search, job] = await Promise.all([
      optional(
        () => membersOf(admin, realmId, id, cursor),
        'the console could not read the members'
      ),
      offeredRoles(admin, realmId),
      q === null
        ? Promise.resolve(null)
        : optional(
            () => searchMembers(admin, realmId, id, q),
            'the console could not search the accounts'
          ),
      jobId === null
        ? Promise.resolve(null)
        : requiredActionJob(admin, realmId, id, jobId),
    ]);
    const done = doneOf<GroupsDone>(url, GROUPS_DONE);
    return {
      kind: 'shown',
      realm: view.selected,
      group: answer.data,
      etag: answer.etag ?? null,
      members: members?.rows ?? null,
      membersNext: members?.next ?? null,
      membersFirstPage: cursor === undefined,
      roles,
      search:
        q === null
          ? null
          : (search ?? { q, results: [], more: false, failed: true }),
      jobId,
      job,
      done: done === 'deleted' ? null : done,
      security: securityOf(GROUPS_OPERATIONS),
    };
  } catch (error) {
    if (error instanceof AdminApiError && error.status === 404)
      return { kind: 'not-found' };
    return failureOf(error, 'the console could not read the group');
  }
}

/**
 * What the account holds (`users.roles.list`), for its Roles or Groups tab,
 * with what that tab offers to add: the realm's roles, or its groups. A
 * refusal or a failure is the tab's alone: the rest of the page is shown.
 */
export async function loadAccess(
  admin: Admin,
  realmId: string,
  userId: string,
  tab: 'roles' | 'groups'
): Promise<AccessView> {
  try {
    const [access, roles, groups] = await Promise.all([
      admin.users.roles.list({ path: { realmId, userId } }),
      tab === 'roles' ? offeredRoles(admin, realmId) : Promise.resolve(null),
      tab === 'groups'
        ? optional(
            () => allGroups(admin, realmId),
            'the console could not read the groups'
          )
        : Promise.resolve(null),
    ]);
    return { kind: 'shown', access: access.data, roles, groups };
  } catch (error) {
    return failureOf(
      error,
      'the console could not read what the account holds'
    );
  }
}
