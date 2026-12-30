/**
 * TEST SUPPORT: a realm's roles and flat groups (#1324) as the fake operator
 * realm (`fake-operator-realm.ts`, through `fake-administration.ts`) answers
 * them, for the console's roles and groups screens (#683): `roles.*`, which
 * account holds which role (`users.roles.*`), and `groups.*` with the roles a
 * group carries and its members, and the job that requires an action of every
 * member of a group (`groups.requiredActionJobs.*`, #700), which the fake runs
 * at once, asking each member through the accounts (`fake-users.ts`). It
 * holds a few roles and groups per realm,
 * with fixed dates, so a screen reads the same on every run.
 *
 * The rules are the admin API's, kept to what a screen shows: creating a role
 * is a write, every other change a security operation. As the admin API does,
 * a security operation refuses what its classification reads before it asks
 * an approval (`check`: a role, a group or an account the realm does not
 * hold, If-Match missing or naming an old version, a name another role or
 * group holds), and again once approved; what only its handler reads (a
 * group's name taken at its creation, the most roles a group carries) only
 * once approved. A role, a group or an account of another realm is 404, as
 * one that does not exist. Erasable TypeScript only, for Node's type
 * stripping. Never shipped.
 */

import type { AdministrationRoute } from './fake-administration.ts';
import type { FakeRequester } from './fake-users.ts';

interface FakeRole {
  readonly id: string;
  readonly realmId: string;
  name: string;
  description: string | null;
  readonly client_id: string | null;
  /** Raised by one with every change: its ETag names it. */
  version: number;
  readonly createdAt: string;
  updatedAt: string;
}

interface FakeMember {
  readonly userId: string;
  readonly addedAt: string;
}

/** A job that requires an action of every member of a group (#700). */
interface FakeJob {
  readonly id: string;
  readonly realmId: string;
  readonly groupId: string;
  readonly action: string;
  state: 'running' | 'completed' | 'failed';
  readonly requestedBy: FakeRequester;
  total: number;
  processed: number;
  added: number;
  alreadyPending: number;
  skipped: number;
  readonly createdAt: string;
  updatedAt: string;
  finishedAt: string | null;
}

interface FakeGroup {
  readonly id: string;
  readonly realmId: string;
  name: string;
  description: string | null;
  attributes: Record<string, string>;
  isDefault: boolean;
  /** The roles it carries, by id. */
  roleIds: string[];
  members: FakeMember[];
  /** Raised by one with every change of the group and of the roles it carries; not by its members. */
  version: number;
  readonly createdAt: string;
  updatedAt: string;
}

export interface FakeRolesGroups {
  /** The role or group request `method` `rest` is, on `realmId`, or `undefined`. */
  route(
    method: string,
    rest: readonly string[],
    realmId: string,
    body: unknown,
    headers: Headers,
    query: URLSearchParams
  ): AdministrationRoute | undefined;
  /** Whether the account holds the role directly, as `users.list`'s role filter reads it. */
  holdsDirectly(userId: string, roleId: string): boolean;
  /** A new account of the realm joins its default groups, as the admin API adds it. */
  joinDefaultGroups(realmId: string, userId: string): void;
  /** An account deleted: its roles and memberships with it. */
  forget(userId: string): void;
  /** The names of the groups of the realm the account belongs to, as a group mapper reads them (#704). */
  groupsOf(realmId: string, userId: string): readonly string[];
  /**
   * The names of the account's realm roles, or of its roles of the client `clientId`, held
   * directly or through a group, as a role mapper reads them (#704).
   */
  rolesOf(
    realmId: string,
    userId: string,
    clientId: string | null
  ): readonly string[];
  /** The role of the realm as an assignment names it, or `undefined` (#1511). */
  referenceOf(realmId: string, roleId: string): FakeRoleReference | undefined;
}

/** A role as an assignment names it: `AdminRealmRoleReference`. */
export interface FakeRoleReference {
  readonly id: string;
  readonly name: string;
  readonly client_id: string | null;
}

export interface FakeRolesGroupsOptions {
  /** Whether the realm's profile schema has a field the person edits (#1506). */
  readonly asksProfileOfPeople: (realmId: string) => boolean;
  readonly operatorRealmId: string;
  readonly tenantRealmId: string;
  /** Whether the realm holds the account. */
  readonly accountExists: (realmId: string, userId: string) => boolean;
  /** The signed-in admin's account, who starts a required-action job (#700). */
  readonly adminSubject: string;
  /** Require an action of one member, as a required-action job asks it (#700). */
  readonly requireAction: (
    realmId: string,
    userId: string,
    action: string,
    requestedBy: FakeRequester
  ) => 'added' | 'pending' | 'skipped';
}

/** The operator realm's realm role `support`, which Grace Hopper holds directly. */
export const SUPPORT_ROLE_ID = 'f1000000-0000-4000-8000-000000000001';
/** The operator realm's realm role `billing`, which the support team carries. */
export const BILLING_ROLE_ID = 'f1000000-0000-4000-8000-000000000002';
/** The client role `editor` of the operator realm's client `docs-app`. */
export const EDITOR_ROLE_ID = 'f1000000-0000-4000-8000-000000000003';
/** Acme's realm role `analyst`, which no account holds; Acme's group `Auditors` carries it. */
export const ANALYST_ROLE_ID = 'f1000000-0000-4000-8000-000000000011';
/** The operator realm's group `Support team`: Grace is its member, and it carries two roles. */
export const SUPPORT_GROUP_ID = 'f2000000-0000-4000-8000-000000000001';
/** The operator realm's default group `Everyone`, which every new account joins. */
export const EVERYONE_GROUP_ID = 'f2000000-0000-4000-8000-000000000002';
/**
 * Acme's group `Auditors`, which carries `analyst`, and whose one member is Mary Jackson, whom a
 * token mapper's preview reads (#704). Its name sorts before every group a check creates on Acme,
 * so the group picker of an Acme account's Groups tab shows it first, whatever the checks created
 * since.
 */
export const AUDITORS_GROUP_ID = 'f2000000-0000-4000-8000-000000000011';

/**
 * The support team's required-action jobs (#700): one that still runs, asking every member to set
 * up an authenticator app, and one that completed, which found Grace owing a new password already.
 */
export const SUPPORT_RUNNING_JOB_ID = 'f3000000-0000-4000-8000-000000000001';
export const SUPPORT_COMPLETED_JOB_ID = 'f3000000-0000-4000-8000-000000000002';

/** The actions a required-action job asks; `complete_profile` needs a profile field the person edits (#1506). */
const JOB_ACTIONS: ReadonlySet<string> = new Set([
  'update_password',
  'setup_mfa',
  'setup_passkey',
  'complete_profile',
]);

/** The clients of each realm a client role may name, by the realm's place. */
const CLIENTS = {
  operator: ['docs-app', 'nightly-export'],
  tenant: ['acme-portal'],
} as const;

/** The admin API's rules on names and values (`@qauth-labs/shared-validation`). */
const ROLE_NAME = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,99}$/;
const GROUP_NAME = /^[A-Za-z0-9][A-Za-z0-9._:-]*(?: [A-Za-z0-9._:-]+)*$/;
const ATTRIBUTE_NAME = /^[A-Za-z][A-Za-z0-9._:-]{0,63}$/;
const MAX_NAME = 100;
const MAX_DESCRIPTION = 500;
const MAX_ATTRIBUTES = 20;
const MAX_ATTRIBUTE_VALUE = 255;
/** The most roles one group carries. */
const GROUP_ROLES_MAX = 100;

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

/** What the approval page calls each security operation of roles and groups. */
const SECURITY_TITLES: Readonly<Record<string, string>> = {
  'roles.update': 'Change a role',
  'roles.delete': 'Delete a role',
  'users.roles.assign': 'Assign a role to an account',
  'users.roles.remove': 'Remove a role from an account',
  'groups.create': 'Create a group',
  'groups.update': 'Change a group',
  'groups.delete': 'Delete a group',
  'groups.roles.assign': 'Make a group carry a role',
  'groups.roles.remove': 'Make a group stop carrying a role',
  'groups.members.add': 'Add an account to a group',
  'groups.members.remove': 'Take an account out of a group',
};

/** The approval page's title of a role or group operation, or `undefined`. */
export function rolesGroupsTitleOf(operation: string): string | undefined {
  return Object.hasOwn(SECURITY_TITLES, operation)
    ? SECURITY_TITLES[operation]
    : undefined;
}

const problem = (status: number, code: string, title: string): Response =>
  new Response(
    JSON.stringify({
      type: 'about:blank',
      title,
      status,
      code,
      traceId: 'fake-trace-0004',
    }),
    { status, headers: { 'content-type': 'application/problem+json' } }
  );

const json = (
  status: number,
  body: unknown,
  headers: Record<string, string> = {}
): Response =>
  new Response(JSON.stringify(body), {
    status,
    headers: {
      'content-type': 'application/json',
      'cache-control': 'no-store',
      ...headers,
    },
  });

const missing = () => problem(404, 'not_found', 'Not Found');
const badRequest = () => problem(400, 'invalid_request', 'Bad Request');
const taken = () => problem(409, 'already_exists', 'Conflict');

/** A description as the admin API takes one: one line, no space at either end. */
function descriptionOk(value: unknown, nullable: boolean): boolean {
  if (value === undefined) return true;
  if (value === null) return nullable;
  return (
    typeof value === 'string' &&
    value.length >= 1 &&
    value.length <= MAX_DESCRIPTION &&
    value.trim() === value &&
    // oxlint-disable-next-line no-control-regex -- the control characters are what it refuses
    !/[\u0000-\u001f\u007f-\u009f]/.test(value)
  );
}

/** Attributes as the admin API takes them: each a name and one string, at most 20. */
function attributesOk(value: unknown, nullable: boolean): boolean {
  if (value === undefined) return true;
  if (value === null) return nullable;
  if (typeof value !== 'object' || Array.isArray(value)) return false;
  const entries = Object.entries(value as Record<string, unknown>);
  return (
    entries.length <= MAX_ATTRIBUTES &&
    entries.every(
      ([name, held]) =>
        ATTRIBUTE_NAME.test(name) &&
        typeof held === 'string' &&
        held.length <= MAX_ATTRIBUTE_VALUE
    )
  );
}

/** The roles and groups, seeded with fixed dates. */
export function createFakeRolesGroups(
  options: FakeRolesGroupsOptions
): FakeRolesGroups {
  const { operatorRealmId, tenantRealmId, accountExists } = options;
  const SEEDED = '2026-11-01T00:00:00.000Z';
  const GRACE = 'e1000000-0000-4000-8000-000000000001';
  const MARY = 'e1000000-0000-4000-8000-000000000011';
  const role = (
    fields: Pick<FakeRole, 'id' | 'realmId' | 'name' | 'client_id'> &
      Partial<FakeRole>
  ) => ({
    description: null,
    version: 1,
    createdAt: SEEDED,
    updatedAt: SEEDED,
    ...fields,
  });
  const roles: FakeRole[] = [
    role({
      id: SUPPORT_ROLE_ID,
      realmId: operatorRealmId,
      name: 'support',
      client_id: null,
      description: 'Answers the help desk',
      createdAt: '2026-11-03T08:00:00.000Z',
      updatedAt: '2026-11-03T08:00:00.000Z',
    }),
    role({
      id: BILLING_ROLE_ID,
      realmId: operatorRealmId,
      name: 'billing',
      client_id: null,
      createdAt: '2026-11-02T08:00:00.000Z',
      updatedAt: '2026-11-02T08:00:00.000Z',
    }),
    role({
      id: EDITOR_ROLE_ID,
      realmId: operatorRealmId,
      name: 'editor',
      client_id: 'docs-app',
      description: 'Edits the documentation',
    }),
    role({
      id: ANALYST_ROLE_ID,
      realmId: tenantRealmId,
      name: 'analyst',
      client_id: null,
    }),
  ];
  /** Which account holds which role directly: `userId role id` pairs. */
  const assignments = new Set<string>([`${GRACE} ${SUPPORT_ROLE_ID}`]);
  const groups: FakeGroup[] = [
    {
      id: SUPPORT_GROUP_ID,
      realmId: operatorRealmId,
      name: 'Support team',
      description: 'The people who answer the help desk',
      attributes: { team: 'support' },
      isDefault: false,
      roleIds: [SUPPORT_ROLE_ID, BILLING_ROLE_ID],
      members: [{ userId: GRACE, addedAt: '2026-11-12T08:00:00.000Z' }],
      version: 3,
      createdAt: '2026-11-04T08:00:00.000Z',
      updatedAt: '2026-11-04T08:00:00.000Z',
    },
    {
      id: EVERYONE_GROUP_ID,
      realmId: operatorRealmId,
      name: 'Everyone',
      description: null,
      attributes: {},
      isDefault: true,
      roleIds: [],
      members: [],
      version: 1,
      createdAt: SEEDED,
      updatedAt: SEEDED,
    },
    {
      id: AUDITORS_GROUP_ID,
      realmId: tenantRealmId,
      name: 'Auditors',
      description: null,
      attributes: {},
      isDefault: false,
      roleIds: [ANALYST_ROLE_ID],
      members: [{ userId: MARY, addedAt: '2026-11-12T08:00:00.000Z' }],
      version: 2,
      createdAt: SEEDED,
      updatedAt: SEEDED,
    },
  ];

  const jobs: FakeJob[] = [
    {
      id: SUPPORT_RUNNING_JOB_ID,
      realmId: operatorRealmId,
      groupId: SUPPORT_GROUP_ID,
      action: 'setup_mfa',
      state: 'running',
      requestedBy: { type: 'user', userId: options.adminSubject },
      total: 1,
      processed: 0,
      added: 0,
      alreadyPending: 0,
      skipped: 0,
      createdAt: '2026-11-26T09:00:00.000Z',
      updatedAt: '2026-11-26T09:00:05.000Z',
      finishedAt: null,
    },
    {
      id: SUPPORT_COMPLETED_JOB_ID,
      realmId: operatorRealmId,
      groupId: SUPPORT_GROUP_ID,
      action: 'update_password',
      state: 'completed',
      requestedBy: { type: 'client', client_id: 'ci-deployer' },
      total: 1,
      processed: 1,
      added: 0,
      alreadyPending: 1,
      skipped: 0,
      createdAt: '2026-11-25T14:00:00.000Z',
      updatedAt: '2026-11-25T14:00:02.000Z',
      finishedAt: '2026-11-25T14:00:02.000Z',
    },
  ];

  /** A required-action job as `groups.requiredActionJobs.get` answers it. */
  const jobView = (job: FakeJob): Record<string, unknown> => ({
    id: job.id,
    groupId: job.groupId,
    action: job.action,
    state: job.state,
    requestedBy: job.requestedBy,
    total: job.total,
    processed: job.processed,
    added: job.added,
    alreadyPending: job.alreadyPending,
    skipped: job.skipped,
    createdAt: job.createdAt,
    updatedAt: job.updatedAt,
    finishedAt: job.finishedAt,
  });

  const roleEtag = (held: FakeRole) => `"role-${held.id}-${held.version}"`;
  const groupEtag = (group: FakeGroup) =>
    `"group-${group.id}-${group.version}"`;
  const clientsOf = (realmId: string): readonly string[] =>
    realmId === operatorRealmId
      ? CLIENTS.operator
      : realmId === tenantRealmId
        ? CLIENTS.tenant
        : [];

  function roleView(held: FakeRole): Record<string, unknown> {
    return {
      id: held.id,
      name: held.name,
      description: held.description,
      client_id: held.client_id,
      version: held.version,
      createdAt: held.createdAt,
      updatedAt: held.updatedAt,
    };
  }

  const reference = (held: FakeRole) => ({
    id: held.id,
    name: held.name,
    client_id: held.client_id,
  });

  /** Realm roles first, then client roles by client_id, each by name: the admin API's order. */
  function byRoleOrder(a: FakeRole, b: FakeRole): number {
    const kindA = a.client_id === null ? '' : `~${a.client_id}`;
    const kindB = b.client_id === null ? '' : `~${b.client_id}`;
    if (kindA !== kindB) return kindA < kindB ? -1 : 1;
    return a.name < b.name ? -1 : a.name > b.name ? 1 : 0;
  }

  function groupView(group: FakeGroup): Record<string, unknown> {
    return {
      id: group.id,
      name: group.name,
      description: group.description,
      attributes: { ...group.attributes },
      default: group.isDefault,
      roles: group.roleIds
        .map((id) => roles.find((held) => held.id === id))
        .filter((held): held is FakeRole => held !== undefined)
        .sort(byRoleOrder)
        .map(reference),
      version: group.version,
      createdAt: group.createdAt,
      updatedAt: group.updatedAt,
    };
  }

  const changed = (entry: { version: number; updatedAt: string }) => {
    entry.version += 1;
    entry.updatedAt = new Date().toISOString();
  };

  /** What `If-Match` names of a versioned role or group: a refusal, or `undefined` when it is its ETag. */
  function versionRefusal(
    headers: Headers,
    etag: string
  ): Response | undefined {
    const value = headers.get('if-match');
    if (value === null)
      return problem(428, 'precondition_required', 'Precondition Required');
    if (value !== etag)
      return problem(412, 'precondition_failed', 'Precondition Failed');
    return undefined;
  }

  /**
   * What `If-Match` names of an assignment's state: the console names `*`, its state as it is,
   * which the approval binds either way. The fake computes no state digest, so any other value
   * reads as a state that moved.
   */
  function stateRefusal(headers: Headers): Response | undefined {
    const value = headers.get('if-match');
    if (value === null)
      return problem(428, 'precondition_required', 'Precondition Required');
    if (value !== '*')
      return problem(412, 'precondition_failed', 'Precondition Failed');
    return undefined;
  }

  /** The realm's groups the account belongs to, in name order. */
  function memberOf(realmId: string, userId: string): FakeGroup[] {
    return groups
      .filter((group) => group.realmId === realmId)
      .filter((group) =>
        group.members.some((member) => member.userId === userId)
      )
      .sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
  }

  /** What `users.roles.list` answers: the account's groups, and every role it holds, with where from. */
  function accessOf(realmId: string, userId: string): Record<string, unknown> {
    const joined = memberOf(realmId, userId);
    const held = roles
      .filter((entry) => entry.realmId === realmId)
      .map((entry) => ({
        entry,
        direct: assignments.has(`${userId} ${entry.id}`),
        groups: joined
          .filter((group) => group.roleIds.includes(entry.id))
          .map((group) => group.id)
          .sort(),
      }))
      .filter(({ direct, groups: through }) => direct || through.length > 0)
      .sort((a, b) => byRoleOrder(a.entry, b.entry));
    return {
      groups: joined.map((group) => ({
        id: group.id,
        name: group.name,
        attributes: { ...group.attributes },
      })),
      roles: held.map(({ entry, direct, groups: through }) => ({
        ...reference(entry),
        direct,
        groups: through,
      })),
    };
  }

  function route(
    method: string,
    rest: readonly string[],
    realmId: string,
    body: unknown,
    headers: Headers,
    query: URLSearchParams
  ): AdministrationRoute | undefined {
    const [resource, id, sub, subId] = rest;
    const read = (
      operation: string,
      run: () => Response
    ): AdministrationRoute => ({
      operation,
      security: false,
      params: {},
      title: operation,
      run,
    });
    /** A security operation: `check` refuses before the approval, and again before `run`. */
    const security = (
      operation: string,
      params: Record<string, string>,
      check: () => Response | undefined,
      run: () => Response
    ): AdministrationRoute => ({
      operation,
      security: true,
      params,
      title: SECURITY_TITLES[operation] ?? operation,
      check,
      run: () => check() ?? run(),
    });
    const roleIn = (roleId: string | undefined) =>
      roles.find((entry) => entry.id === roleId && entry.realmId === realmId);
    const groupIn = (groupId: string | undefined) =>
      groups.find((entry) => entry.id === groupId && entry.realmId === realmId);
    const accountIn = (userId: string | undefined) =>
      userId !== undefined &&
      UUID.test(userId) &&
      accountExists(realmId, userId);

    if (resource === 'roles') {
      if (id === undefined && method === 'GET') {
        return read('roles.list', () => {
          const clientId = query.get('client_id');
          return json(200, {
            items: roles
              .filter((entry) => entry.realmId === realmId)
              .filter(
                (entry) => clientId === null || entry.client_id === clientId
              )
              .sort((a, b) => Date.parse(b.createdAt) - Date.parse(a.createdAt))
              .map(roleView),
            nextCursor: null,
          });
        });
      }
      if (id === undefined && method === 'POST') {
        // A write: a role no account holds asserts nothing in a token.
        return read('roles.create', () => {
          const request = (body ?? {}) as Record<string, unknown>;
          const { name, description, client_id: clientId } = request;
          const known = new Set(['name', 'description', 'client_id']);
          if (
            typeof body !== 'object' ||
            body === null ||
            Object.keys(request).some((member) => !known.has(member)) ||
            typeof name !== 'string' ||
            !ROLE_NAME.test(name) ||
            !descriptionOk(description, false) ||
            (clientId !== undefined &&
              (typeof clientId !== 'string' || clientId === ''))
          ) {
            return badRequest();
          }
          if (
            clientId !== undefined &&
            !clientsOf(realmId).includes(clientId as string)
          ) {
            return problem(
              422,
              'unprocessable_content',
              'Unprocessable Content'
            );
          }
          const client = (clientId as string | undefined) ?? null;
          if (
            roles.some(
              (entry) =>
                entry.realmId === realmId &&
                entry.client_id === client &&
                entry.name === name
            )
          ) {
            return taken();
          }
          const now = new Date().toISOString();
          const created: FakeRole = {
            id: crypto.randomUUID(),
            realmId,
            name,
            description: (description as string | undefined) ?? null,
            client_id: client,
            version: 1,
            createdAt: now,
            updatedAt: now,
          };
          roles.push(created);
          return json(201, roleView(created), { etag: roleEtag(created) });
        });
      }
      if (id === undefined) return undefined;
      const held = roleIn(id);
      if (sub === undefined && method === 'GET') {
        return read('roles.get', () =>
          held === undefined
            ? missing()
            : json(200, roleView(held), { etag: roleEtag(held) })
        );
      }
      if (sub === undefined && method === 'PATCH') {
        const patch = (body ?? {}) as Record<string, unknown>;
        const check = () => {
          if (held === undefined) return missing();
          const refused = versionRefusal(headers, roleEtag(held));
          if (refused !== undefined) return refused;
          const known = new Set(['name', 'description']);
          if (
            typeof body !== 'object' ||
            body === null ||
            Object.keys(patch).some((member) => !known.has(member)) ||
            (patch['name'] !== undefined &&
              (typeof patch['name'] !== 'string' ||
                !ROLE_NAME.test(patch['name']))) ||
            !descriptionOk(patch['description'], true)
          ) {
            return badRequest();
          }
          const name =
            typeof patch['name'] === 'string' ? patch['name'] : held.name;
          const other = roles.some(
            (entry) =>
              entry !== held &&
              entry.realmId === realmId &&
              entry.client_id === held.client_id &&
              entry.name === name
          );
          return other ? taken() : undefined;
        };
        return security('roles.update', { roleId: id }, check, () => {
          const role = held as FakeRole;
          const name =
            typeof patch['name'] === 'string' ? patch['name'] : role.name;
          const description = Object.hasOwn(patch, 'description')
            ? ((patch['description'] as string | null) ?? null)
            : role.description;
          if (name !== role.name || description !== role.description) {
            role.name = name;
            role.description = description;
            changed(role);
          }
          return json(200, roleView(role), { etag: roleEtag(role) });
        });
      }
      if (sub === undefined && method === 'DELETE') {
        const check = () =>
          held === undefined
            ? missing()
            : versionRefusal(headers, roleEtag(held));
        return security('roles.delete', { roleId: id }, check, () => {
          const role = held as FakeRole;
          roles.splice(roles.indexOf(role), 1);
          for (const pair of [...assignments]) {
            if (pair.endsWith(` ${role.id}`)) assignments.delete(pair);
          }
          for (const group of groups) {
            if (!group.roleIds.includes(role.id)) continue;
            group.roleIds = group.roleIds.filter(
              (roleId) => roleId !== role.id
            );
            changed(group);
          }
          return new Response(null, { status: 204 });
        });
      }
      return undefined;
    }

    if (resource === 'users' && id !== undefined && sub === 'roles') {
      if (subId === undefined && method === 'GET') {
        return read('users.roles.list', () =>
          accountIn(id) ? json(200, accessOf(realmId, id)) : missing()
        );
      }
      if (subId !== undefined && (method === 'PUT' || method === 'DELETE')) {
        const assign = method === 'PUT';
        const check = () =>
          !accountIn(id) || roleIn(subId) === undefined
            ? missing()
            : stateRefusal(headers);
        return security(
          assign ? 'users.roles.assign' : 'users.roles.remove',
          { userId: id, roleId: subId },
          check,
          () => {
            const pair = `${id} ${subId}`;
            const had = assignments.has(pair);
            if (assign) assignments.add(pair);
            else assignments.delete(pair);
            return json(200, {
              userId: id,
              roleId: subId,
              held: assign,
              changed: had !== assign,
            });
          }
        );
      }
      return undefined;
    }

    if (resource !== 'groups') return undefined;
    if (id === undefined && method === 'GET') {
      return read('groups.list', () =>
        json(200, {
          items: groups
            .filter((group) => group.realmId === realmId)
            .sort((a, b) => Date.parse(b.createdAt) - Date.parse(a.createdAt))
            .map(groupView),
          nextCursor: null,
        })
      );
    }
    if (id === undefined && method === 'POST') {
      const request = (body ?? {}) as Record<string, unknown>;
      const check = () => {
        const known = new Set(['name', 'description', 'attributes', 'default']);
        const { name } = request;
        return typeof body !== 'object' ||
          body === null ||
          Object.keys(request).some((member) => !known.has(member)) ||
          typeof name !== 'string' ||
          name.length > MAX_NAME ||
          !GROUP_NAME.test(name) ||
          !descriptionOk(request['description'], false) ||
          !attributesOk(request['attributes'], false) ||
          (request['default'] !== undefined &&
            typeof request['default'] !== 'boolean')
          ? badRequest()
          : undefined;
      };
      return security('groups.create', {}, check, () => {
        const name = request['name'] as string;
        // Only its handler reads the name taken: a creation has no state to classify.
        if (
          groups.some(
            (group) => group.realmId === realmId && group.name === name
          )
        ) {
          return taken();
        }
        const now = new Date().toISOString();
        const created: FakeGroup = {
          id: crypto.randomUUID(),
          realmId,
          name,
          description: (request['description'] as string | undefined) ?? null,
          attributes: {
            ...((request['attributes'] as Record<string, string> | undefined) ??
              {}),
          },
          isDefault: request['default'] === true,
          roleIds: [],
          members: [],
          version: 1,
          createdAt: now,
          updatedAt: now,
        };
        groups.push(created);
        return json(201, groupView(created), { etag: groupEtag(created) });
      });
    }
    if (id === undefined) return undefined;
    const group = groupIn(id);
    if (sub === undefined && method === 'GET') {
      return read('groups.get', () =>
        group === undefined
          ? missing()
          : json(200, groupView(group), { etag: groupEtag(group) })
      );
    }
    if (sub === undefined && method === 'PATCH') {
      const patch = (body ?? {}) as Record<string, unknown>;
      const check = () => {
        if (group === undefined) return missing();
        const refused = versionRefusal(headers, groupEtag(group));
        if (refused !== undefined) return refused;
        const known = new Set(['name', 'description', 'attributes', 'default']);
        if (
          typeof body !== 'object' ||
          body === null ||
          Object.keys(patch).some((member) => !known.has(member)) ||
          (patch['name'] !== undefined &&
            (typeof patch['name'] !== 'string' ||
              patch['name'].length > MAX_NAME ||
              !GROUP_NAME.test(patch['name']))) ||
          !descriptionOk(patch['description'], true) ||
          !attributesOk(patch['attributes'], true) ||
          (patch['default'] !== undefined &&
            typeof patch['default'] !== 'boolean')
        ) {
          return badRequest();
        }
        const name =
          typeof patch['name'] === 'string' ? patch['name'] : group.name;
        return groups.some(
          (other) =>
            other !== group && other.realmId === realmId && other.name === name
        )
          ? taken()
          : undefined;
      };
      return security('groups.update', { groupId: id }, check, () => {
        const held = group as FakeGroup;
        const before = JSON.stringify(groupView(held));
        if (typeof patch['name'] === 'string') held.name = patch['name'];
        if (Object.hasOwn(patch, 'description')) {
          held.description = (patch['description'] as string | null) ?? null;
        }
        if (Object.hasOwn(patch, 'attributes')) {
          held.attributes = {
            ...((patch['attributes'] as Record<string, string> | null) ?? {}),
          };
        }
        if (typeof patch['default'] === 'boolean')
          held.isDefault = patch['default'];
        if (JSON.stringify(groupView(held)) !== before) changed(held);
        return json(200, groupView(held), { etag: groupEtag(held) });
      });
    }
    if (sub === undefined && method === 'DELETE') {
      const check = () =>
        group === undefined
          ? missing()
          : versionRefusal(headers, groupEtag(group));
      return security('groups.delete', { groupId: id }, check, () => {
        groups.splice(groups.indexOf(group as FakeGroup), 1);
        return new Response(null, { status: 204 });
      });
    }
    if (
      sub === 'roles' &&
      subId !== undefined &&
      (method === 'PUT' || method === 'DELETE')
    ) {
      const assign = method === 'PUT';
      const check = () =>
        group === undefined || roleIn(subId) === undefined
          ? missing()
          : stateRefusal(headers);
      return security(
        assign ? 'groups.roles.assign' : 'groups.roles.remove',
        { groupId: id, roleId: subId },
        check,
        () => {
          const held = group as FakeGroup;
          const carried = held.roleIds.includes(subId);
          if (assign && !carried) {
            if (held.roleIds.length >= GROUP_ROLES_MAX) {
              return problem(
                422,
                'unprocessable_content',
                'Unprocessable Content'
              );
            }
            held.roleIds.push(subId);
            changed(held);
          }
          if (!assign && carried) {
            held.roleIds = held.roleIds.filter((roleId) => roleId !== subId);
            changed(held);
          }
          return json(200, {
            groupId: id,
            roleId: subId,
            carried: assign,
            changed: carried !== assign,
          });
        }
      );
    }
    if (sub === 'members' && subId === undefined && method === 'GET') {
      return read('groups.members.list', () => {
        if (group === undefined) return missing();
        const limit = Number(query.get('limit') ?? '50');
        const offset = Number(
          /^m:(\d+)$/.exec(query.get('cursor') ?? '')?.[1] ?? '0'
        );
        const found = [...group.members].sort(
          (a, b) => Date.parse(b.addedAt) - Date.parse(a.addedAt)
        );
        return json(200, {
          items: found.slice(offset, offset + limit),
          nextCursor:
            offset + limit < found.length ? `m:${offset + limit}` : null,
        });
      });
    }
    if (
      sub === 'members' &&
      subId !== undefined &&
      (method === 'PUT' || method === 'DELETE')
    ) {
      const add = method === 'PUT';
      const check = () =>
        group === undefined || !accountIn(subId)
          ? missing()
          : stateRefusal(headers);
      return security(
        add ? 'groups.members.add' : 'groups.members.remove',
        { groupId: id, userId: subId },
        check,
        () => {
          const held = group as FakeGroup;
          const member = held.members.some((entry) => entry.userId === subId);
          if (add && !member) {
            held.members.push({
              userId: subId,
              addedAt: new Date().toISOString(),
            });
          }
          if (!add && member) {
            held.members = held.members.filter(
              (entry) => entry.userId !== subId
            );
          }
          return json(200, {
            groupId: id,
            userId: subId,
            member: add,
            changed: member !== add,
          });
        }
      );
    }
    if (
      sub === 'required-action-jobs' &&
      subId === undefined &&
      method === 'POST'
    ) {
      return read('groups.requiredActionJobs.create', () => {
        const request = (body ?? {}) as Record<string, unknown>;
        const action = request['action'];
        if (
          typeof body !== 'object' ||
          body === null ||
          Object.keys(request).some((member) => member !== 'action') ||
          typeof action !== 'string' ||
          !JOB_ACTIONS.has(action)
        ) {
          return badRequest();
        }
        if (
          action === 'complete_profile' &&
          !options.asksProfileOfPeople(realmId)
        ) {
          return problem(409, 'profile_schema_missing', 'Conflict');
        }
        if (group === undefined) return missing();
        const location = (job: FakeJob) => ({
          location: `/admin/v1-rc.0/realms/${realmId}/groups/${id}/required-action-jobs/${job.id}`,
        });
        // A request while the same job runs answers that job, and starts none.
        const running = jobs.find(
          (job) =>
            job.realmId === realmId &&
            job.groupId === id &&
            job.action === action &&
            job.state === 'running'
        );
        if (running !== undefined)
          return json(202, jobView(running), location(running));
        // The fake reads every member at once: the job completes before it answers.
        const now = new Date().toISOString();
        const job: FakeJob = {
          id: crypto.randomUUID(),
          realmId,
          groupId: id,
          action,
          state: 'completed',
          requestedBy: { type: 'user', userId: options.adminSubject },
          total: group.members.length,
          processed: 0,
          added: 0,
          alreadyPending: 0,
          skipped: 0,
          createdAt: now,
          updatedAt: now,
          finishedAt: now,
        };
        for (const member of group.members) {
          const outcome = options.requireAction(
            realmId,
            member.userId,
            action,
            job.requestedBy
          );
          job.processed += 1;
          if (outcome === 'added') job.added += 1;
          else if (outcome === 'pending') job.alreadyPending += 1;
          else job.skipped += 1;
        }
        jobs.push(job);
        return json(202, jobView(job), location(job));
      });
    }
    if (
      sub === 'required-action-jobs' &&
      subId !== undefined &&
      method === 'GET'
    ) {
      return read('groups.requiredActionJobs.get', () => {
        const job = jobs.find(
          (entry) =>
            entry.id === subId &&
            entry.realmId === realmId &&
            entry.groupId === id
        );
        return group === undefined || job === undefined
          ? missing()
          : json(200, jobView(job));
      });
    }
    return undefined;
  }

  return {
    route,
    holdsDirectly: (userId, roleId) => assignments.has(`${userId} ${roleId}`),
    joinDefaultGroups(realmId, userId) {
      const now = new Date().toISOString();
      for (const group of groups) {
        if (group.realmId === realmId && group.isDefault) {
          group.members.push({ userId, addedAt: now });
        }
      }
    },
    forget(userId) {
      for (const pair of [...assignments]) {
        if (pair.startsWith(`${userId} `)) assignments.delete(pair);
      }
      for (const group of groups) {
        group.members = group.members.filter(
          (member) => member.userId !== userId
        );
      }
    },
    groupsOf: (realmId, userId) =>
      memberOf(realmId, userId).map((group) => group.name),
    rolesOf(realmId, userId, clientId) {
      const through = new Set(
        memberOf(realmId, userId).flatMap((group) => group.roleIds)
      );
      return roles
        .filter(
          (held) =>
            held.realmId === realmId &&
            held.client_id === clientId &&
            (assignments.has(`${userId} ${held.id}`) || through.has(held.id))
        )
        .map((held) => held.name)
        .sort();
    },
    referenceOf(realmId, roleId) {
      const held = roles.find(
        (entry) => entry.id === roleId && entry.realmId === realmId
      );
      return held === undefined ? undefined : reference(held);
    },
  };
}
