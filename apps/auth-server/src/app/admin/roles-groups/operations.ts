import { createHash } from 'node:crypto';

import { canonicalizeJson } from '@qauth-labs/fastify-plugin-db';
import {
  NotFoundError,
  UniqueConstraintError,
} from '@qauth-labs/shared-errors';
import type { FastifyInstance, FastifyRequest } from 'fastify';

import type {
  AdminOperationDefinition,
  ClassifyInput,
  RenderedField,
  RenderedOperation,
  RenderInput,
} from '../../helpers/admin-operations';
import {
  type AdminGroup,
  adminGroupOf,
  type AdminRole,
  adminRoleOf,
  type AdminRoleReference,
} from './representation';

/**
 * THE ROLE AND GROUP OPERATIONS OF THE ADMIN API (ADR-020 §2 D, ADR-019
 * Decision 7, issue #1324): a realm's roles, realm roles and client roles, and
 * its flat groups, with their attributes, the roles they carry and their
 * members; which account holds which role; and what an account holds. What a
 * client's service account holds has operations of its own
 * (`../clients/service-account-role-operations.ts`, #1511).
 *
 * No composite roles and no group hierarchy: no operation makes a role hold
 * another role, or a group another group.
 *
 * Roles and groups reach tokens as claims, through mappers (#703). So every
 * operation that changes what an account holds, or what a held role or a
 * group is, is a security operation with the effect `token-content`, reserved
 * in `admin-operations-reserved.ts`: assigning and removing a role, adding
 * and removing a group's member or role, changing or deleting a role, and
 * creating, changing or deleting a group (a default group decides what every
 * new account holds). Each needs `qauth:admin:security` and an approval.
 * Creating a role is a write (`roles.write`, `qauth:admin:write`): a role no
 * account holds asserts nothing in any token (the issue's acceptance
 * criterion).
 *
 * Every operation that acts on stored state reads it (`loadState`) and is
 * approved against it: a role's and a group's change against its version,
 * its `ETag`; an assignment against the account, the role or the group as
 * they stood, which `If-Match: *` accepts as they are. The handler reads the
 * state again under a lock and refuses with 412 when it moved. A role, a
 * group or an account of another realm is 404, as one that does not exist.
 */

/** The ids of the role operations. */
export const ROLE_OPERATION_IDS = Object.freeze({
  list: 'roles.list',
  get: 'roles.get',
  create: 'roles.create',
  update: 'roles.update',
  delete: 'roles.delete',
} as const);

/** The ids of the operations on what an account holds. */
export const USER_ROLE_OPERATION_IDS = Object.freeze({
  list: 'users.roles.list',
  assign: 'users.roles.assign',
  remove: 'users.roles.remove',
} as const);

/** The ids of the group operations. */
export const GROUP_OPERATION_IDS = Object.freeze({
  list: 'groups.list',
  get: 'groups.get',
  create: 'groups.create',
  update: 'groups.update',
  delete: 'groups.delete',
  rolesAssign: 'groups.roles.assign',
  rolesRemove: 'groups.roles.remove',
  membersList: 'groups.members.list',
  membersAdd: 'groups.members.add',
  membersRemove: 'groups.members.remove',
} as const);

/** The repositories the states read, with the transaction they read in. */
type StateServer = Pick<FastifyInstance, 'repositories'>;
type Transaction = Parameters<
  FastifyInstance['repositories']['roles']['findById']
>[2];

/** RFC 9562: the form of the ids the admin API names roles, groups and accounts by. */
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** The entities a missing role, group or account is named as. */
export const ROLE_ENTITY = 'Role';
export const GROUP_ENTITY = 'Group';
export const USER_ENTITY = 'User';

/** The constraints a second role or group of one name meets, as a 409 names them. */
export const ROLE_NAME_CONSTRAINT = 'roles_name_unique';
export const GROUP_NAME_CONSTRAINT = 'groups_realm_name_unique';

/**
 * The most roles a group's member change shows its approver one by one: past
 * it, the approver is shown how many, and reads them on `groups.get`.
 */
export const MAX_SHOWN_GROUP_ROLES = 40;

/** The version of a state read from more than one row: the SHA-256, base64url, of its canonical JSON. */
export function digestStateVersion(state: unknown): string {
  return createHash('sha256')
    .update(canonicalizeJson(state), 'utf8')
    .digest('base64url');
}

/** The role `id` of the realm, as the admin API shows it. @throws NotFoundError */
export async function readRole(
  server: StateServer,
  realmId: string,
  id: string,
  tx?: Transaction
): Promise<AdminRole> {
  if (!UUID.test(id)) throw new NotFoundError(ROLE_ENTITY, id);
  const row = await server.repositories.roles.findById(realmId, id, tx);
  if (row === undefined) throw new NotFoundError(ROLE_ENTITY, id);
  return adminRoleOf(row);
}

/** The group `id` of the realm, with its roles, as the admin API shows it. @throws NotFoundError */
export async function readGroup(
  server: StateServer,
  realmId: string,
  id: string,
  tx?: Transaction
): Promise<AdminGroup> {
  if (!UUID.test(id)) throw new NotFoundError(GROUP_ENTITY, id);
  const row = await server.repositories.groups.findById(realmId, id, tx);
  if (row === undefined) throw new NotFoundError(GROUP_ENTITY, id);
  const roles = await server.repositories.groups.rolesOf(realmId, row.id, tx);
  return adminGroupOf(row, roles);
}

/**
 * An account as an assignment's approver is shown it and its audit row keeps
 * it: its id alone. The audit log outlives the account, and a name is the
 * person's (`users/accounts.ts`), so neither holds one.
 */
export interface AccountSummary {
  readonly id: string;
}

/** The account `id` of the realm, as an assignment shows it. @throws NotFoundError */
export async function readAccountSummary(
  server: StateServer,
  realmId: string,
  id: string,
  tx?: Transaction
): Promise<AccountSummary> {
  if (!UUID.test(id)) throw new NotFoundError(USER_ENTITY, id);
  const row = await server.repositories.users.findById(realmId, id, tx);
  if (row === undefined) throw new NotFoundError(USER_ENTITY, id);
  return { id: row.id };
}

/** What a role's or a group's patch names: its members, untouched. */
const patchOf = (body: unknown): Record<string, unknown> =>
  typeof body === 'object' && body !== null && !Array.isArray(body)
    ? (body as Record<string, unknown>)
    : {};

/** The name and description `body`, a JSON Merge Patch of `role`, gives it. */
export function applyRolePatch(
  role: Pick<AdminRole, 'name' | 'description'>,
  body: unknown
): { readonly name: string; readonly description: string | null } {
  const patch = patchOf(body);
  return {
    name: typeof patch['name'] === 'string' ? patch['name'] : role.name,
    description: Object.hasOwn(patch, 'description')
      ? typeof patch['description'] === 'string'
        ? patch['description']
        : null
      : role.description,
  };
}

/** What a group's settings are, as its patch and its creation set them. */
export interface GroupSettings {
  readonly name: string;
  readonly description: string | null;
  readonly attributes: Readonly<Record<string, string>>;
  readonly isDefault: boolean;
}

/** The settings `body`, a JSON Merge Patch of `group`, gives it. */
export function applyGroupPatch(
  group: AdminGroup,
  body: unknown
): GroupSettings {
  const patch = patchOf(body);
  const attributes = Object.hasOwn(patch, 'attributes')
    ? patch['attributes'] === null
      ? {}
      : { ...(patch['attributes'] as Record<string, string>) }
    : { ...group.attributes };
  return {
    name: typeof patch['name'] === 'string' ? patch['name'] : group.name,
    description: Object.hasOwn(patch, 'description')
      ? typeof patch['description'] === 'string'
        ? patch['description']
        : null
      : group.description,
    attributes,
    isDefault:
      typeof patch['default'] === 'boolean' ? patch['default'] : group.default,
  };
}

/** The caller the authority stage resolved, read off the pipeline's state. */
function pipelineRealmId(request: FastifyRequest, operationId: string): string {
  // Not through the pipeline module, which imports the registry.
  const caller = request.adminPipeline?.authority;
  if (caller === undefined) {
    throw new Error(
      `${operationId} reads its state only behind the admin pipeline`
    );
  }
  return caller.targetRealm.id;
}

/** A path parameter, as a string for the state reads, which refuse what is no UUID. */
function param(input: ClassifyInput, name: string): string {
  const value = (input.params as Record<string, unknown> | null | undefined)?.[
    name
  ];
  return typeof value === 'string' ? value : '';
}

/** `roles.update`'s state: the role, once its new name is checked free. */
async function loadRoleUpdateState(
  request: FastifyRequest,
  input: ClassifyInput
): Promise<AdminRole> {
  const realmId = pipelineRealmId(request, ROLE_OPERATION_IDS.update);
  const tx = request.adminPipeline?.transaction;
  const role = await readRole(
    request.server,
    realmId,
    param(input, 'roleId'),
    tx
  );
  await assertRoleNameFree(
    request.server,
    realmId,
    role,
    applyRolePatch(role, input.body).name,
    tx
  );
  return role;
}

/**
 * Refuse a role's new name another role of its realm (a realm role) or its
 * client (a client role) holds, before the change is filed.
 *
 * @throws UniqueConstraintError (409)
 */
export async function assertRoleNameFree(
  server: StateServer,
  realmId: string,
  role: Pick<AdminRole, 'id' | 'name' | 'client_id'>,
  name: string,
  tx?: Transaction
): Promise<void> {
  if (name === role.name) return;
  const taken = (await server.repositories.roles.listByRealm(realmId, tx)).some(
    (other) =>
      other.id !== role.id &&
      other.clientId === role.client_id &&
      other.name === name
  );
  if (taken) throw new UniqueConstraintError(ROLE_NAME_CONSTRAINT);
}

/** A role's deletion state: the role, and who held it when the deletion was filed. */
export interface RoleDeletionState {
  readonly role: AdminRole;
  readonly heldBy: {
    readonly accounts: number;
    readonly groups: number;
    /** The clients whose service account holds it (#1511). */
    readonly clients: number;
  };
}

/** Read a role's deletion state. @throws NotFoundError */
export async function readRoleDeletionState(
  server: StateServer,
  realmId: string,
  roleId: string,
  tx?: Transaction
): Promise<RoleDeletionState> {
  const role = await readRole(server, realmId, roleId, tx);
  const counts = await server.repositories.roles.countAssignments(
    realmId,
    role.id,
    tx
  );
  return {
    role,
    heldBy: {
      accounts: counts.users,
      groups: counts.groups,
      clients: counts.clients,
    },
  };
}

async function loadRoleDeleteState(
  request: FastifyRequest,
  input: ClassifyInput
): Promise<RoleDeletionState> {
  return readRoleDeletionState(
    request.server,
    pipelineRealmId(request, ROLE_OPERATION_IDS.delete),
    param(input, 'roleId'),
    request.adminPipeline?.transaction
  );
}

/** A role's version: its `ETag`. */
const roleStateVersion = (state: unknown): string =>
  String((state as AdminRole).version);

/** A role deletion's version: the role's. */
const roleDeletionStateVersion = (state: unknown): string =>
  String((state as RoleDeletionState).role.version);

/** What an account's role assignment or removal acts on. */
export interface AccountRoleState {
  readonly account: AccountSummary;
  readonly role: AdminRoleReference;
  /** Whether the account holds the role directly. */
  readonly held: boolean;
}

/** Read an account's role assignment state. @throws NotFoundError */
export async function readAccountRoleState(
  server: StateServer,
  realmId: string,
  userId: string,
  roleId: string,
  tx?: Transaction
): Promise<AccountRoleState> {
  const account = await readAccountSummary(server, realmId, userId, tx);
  const role = await readRole(server, realmId, roleId, tx);
  const held = await server.repositories.roles.userHolds(
    realmId,
    account.id,
    role.id,
    tx
  );
  return {
    account,
    role: { id: role.id, name: role.name, client_id: role.client_id },
    held,
  };
}

const loadAccountRoleState =
  (operationId: string) =>
  (request: FastifyRequest, input: ClassifyInput): Promise<AccountRoleState> =>
    readAccountRoleState(
      request.server,
      pipelineRealmId(request, operationId),
      param(input, 'userId'),
      param(input, 'roleId'),
      request.adminPipeline?.transaction
    );

/** `groups.update`'s state: the group, once its new name is checked free. */
async function loadGroupUpdateState(
  request: FastifyRequest,
  input: ClassifyInput
): Promise<AdminGroup> {
  const realmId = pipelineRealmId(request, GROUP_OPERATION_IDS.update);
  const tx = request.adminPipeline?.transaction;
  const group = await readGroup(
    request.server,
    realmId,
    param(input, 'groupId'),
    tx
  );
  await assertGroupNameFree(
    request.server,
    realmId,
    group,
    applyGroupPatch(group, input.body).name,
    tx
  );
  return group;
}

/**
 * Refuse a group's new name another group of its realm holds.
 *
 * @throws UniqueConstraintError (409)
 */
export async function assertGroupNameFree(
  server: StateServer,
  realmId: string,
  group: Pick<AdminGroup, 'id' | 'name'>,
  name: string,
  tx?: Transaction
): Promise<void> {
  if (name === group.name) return;
  const taken = (
    await server.repositories.groups.listByRealm(realmId, tx)
  ).some((other) => other.id !== group.id && other.name === name);
  if (taken) throw new UniqueConstraintError(GROUP_NAME_CONSTRAINT);
}

/** A group's deletion state: the group, and how many members it had when it was filed. */
export interface GroupDeletionState {
  readonly group: AdminGroup;
  readonly members: number;
}

/** Read a group's deletion state. @throws NotFoundError */
export async function readGroupDeletionState(
  server: StateServer,
  realmId: string,
  groupId: string,
  tx?: Transaction
): Promise<GroupDeletionState> {
  const group = await readGroup(server, realmId, groupId, tx);
  const members = await server.repositories.groups.countMembers(
    realmId,
    group.id,
    tx
  );
  return { group, members };
}

async function loadGroupDeleteState(
  request: FastifyRequest,
  input: ClassifyInput
): Promise<GroupDeletionState> {
  return readGroupDeletionState(
    request.server,
    pipelineRealmId(request, GROUP_OPERATION_IDS.delete),
    param(input, 'groupId'),
    request.adminPipeline?.transaction
  );
}

/** A group's version: its `ETag`. */
const groupStateVersion = (state: unknown): string =>
  String((state as AdminGroup).version);

/** A group deletion's version: the group's. */
const groupDeletionStateVersion = (state: unknown): string =>
  String((state as GroupDeletionState).group.version);

/** A group as a role or member change shows it. */
export interface GroupSummary {
  readonly id: string;
  readonly name: string;
  readonly default: boolean;
}

/** What a group's role change acts on. */
export interface GroupRoleState {
  readonly group: GroupSummary;
  readonly role: AdminRoleReference;
  /** Whether the group carries the role. */
  readonly carried: boolean;
  /** How many accounts belong to the group, when it was filed: not part of its version. */
  readonly members: number;
}

/** Read a group's role change state. @throws NotFoundError */
export async function readGroupRoleState(
  server: StateServer,
  realmId: string,
  groupId: string,
  roleId: string,
  tx?: Transaction
): Promise<GroupRoleState> {
  const group = await readGroup(server, realmId, groupId, tx);
  const role = await readRole(server, realmId, roleId, tx);
  const carried = group.roles.some((carriedRole) => carriedRole.id === role.id);
  const members = await server.repositories.groups.countMembers(
    realmId,
    group.id,
    tx
  );
  return {
    group: { id: group.id, name: group.name, default: group.default },
    role: { id: role.id, name: role.name, client_id: role.client_id },
    carried,
    members,
  };
}

const loadGroupRoleState =
  (operationId: string) =>
  (request: FastifyRequest, input: ClassifyInput): Promise<GroupRoleState> =>
    readGroupRoleState(
      request.server,
      pipelineRealmId(request, operationId),
      param(input, 'groupId'),
      param(input, 'roleId'),
      request.adminPipeline?.transaction
    );

/**
 * A group role change's version: the group, the role and whether the group
 * carries it. The member count is shown, not bound: a default group gains a
 * member with every new account.
 */
export const groupRoleStateVersion = (state: unknown): string => {
  const { group, role, carried } = state as GroupRoleState;
  return digestStateVersion({ group, role, carried });
};

/** What a group's member change acts on. */
export interface GroupMemberState {
  readonly group: GroupSummary;
  readonly account: AccountSummary;
  /** Whether the account belongs to the group. */
  readonly member: boolean;
  /** The roles the group carries, which the account gains or loses through it. */
  readonly roles: readonly AdminRoleReference[];
}

/** Read a group's member change state. @throws NotFoundError */
export async function readGroupMemberState(
  server: StateServer,
  realmId: string,
  groupId: string,
  userId: string,
  tx?: Transaction
): Promise<GroupMemberState> {
  const group = await readGroup(server, realmId, groupId, tx);
  const account = await readAccountSummary(server, realmId, userId, tx);
  const member = await server.repositories.groups.isMember(
    realmId,
    group.id,
    account.id,
    tx
  );
  return {
    group: { id: group.id, name: group.name, default: group.default },
    account,
    member,
    roles: group.roles,
  };
}

const loadGroupMemberState =
  (operationId: string) =>
  (request: FastifyRequest, input: ClassifyInput): Promise<GroupMemberState> =>
    readGroupMemberState(
      request.server,
      pipelineRealmId(request, operationId),
      param(input, 'groupId'),
      param(input, 'userId'),
      request.adminPipeline?.transaction
    );

/** The version of an assignment's state: the digest of all of it. */
const digestOf = (state: unknown): string => digestStateVersion(state);

/** A role as an approver reads it: its name, and its client's `client_id` for a client role. */
export function roleLabel(
  role: Pick<AdminRoleReference, 'name' | 'client_id'>
): string {
  return role.client_id === null
    ? `${role.name} (realm role)`
    : `${role.name} (client role of ${role.client_id})`;
}

/** An account as an approver reads it: its id. */
function accountLabel(account: AccountSummary): string {
  return account.id;
}

/** The state a renderer is shown, or an error: every state-bound render is filed with one. */
function stateOf<T>(input: RenderInput, what: string): T {
  if (input.state === undefined) {
    throw new Error(`${what} is shown against the state it was filed against`);
  }
  return input.state as T;
}

/** A role's settings an approver is shown. */
function roleFields(
  role: Pick<AdminRole, 'name' | 'description' | 'client_id'>
): RenderedField[] {
  return [
    { label: 'role', value: role.name },
    { label: 'client', value: role.client_id ?? '(none: a realm role)' },
    { label: 'description', value: role.description ?? '(none)' },
  ];
}

function renderRoleUpdate(input: RenderInput): RenderedOperation {
  const role = stateOf<AdminRole>(input, 'A role change');
  const after = applyRolePatch(role, input.body);
  const fields: RenderedField[] = [
    { label: 'role', value: role.id },
    { label: 'client', value: role.client_id ?? '(none: a realm role)' },
  ];
  if (after.name !== role.name)
    fields.push({ label: 'name', value: after.name, before: role.name });
  if (after.description !== role.description) {
    fields.push({
      label: 'description',
      value: after.description ?? '(none)',
      before: role.description ?? '(none)',
    });
  }
  fields.push({
    label: 'effect',
    value:
      'A mapper that carries the role into tokens carries its new name from the next token on, for every account and client that holds it.',
  });
  return { title: 'Change a role', fields };
}

function renderRoleDelete(input: RenderInput): RenderedOperation {
  const { role, heldBy } = stateOf<RoleDeletionState>(input, 'A role deletion');
  return {
    title: 'Delete a role',
    fields: [
      ...roleFields(role),
      {
        label: 'held directly by',
        value: `${heldBy.accounts} account(s), when it was filed`,
      },
      {
        label: 'carried by',
        value: `${heldBy.groups} group(s), when it was filed`,
      },
      {
        label: 'held as itself by',
        value: `${heldBy.clients} client(s), when it was filed`,
      },
      {
        label: 'effect',
        value:
          'Every account, group and client loses the role, and no token carries it from the next token on.',
      },
    ],
  };
}

function renderAccountRole(title: string, effect: string) {
  return (input: RenderInput): RenderedOperation => {
    const { account, role, held } = stateOf<AccountRoleState>(input, title);
    return {
      title,
      fields: [
        { label: 'account', value: accountLabel(account) },
        { label: 'role', value: roleLabel(role) },
        { label: 'role id', value: role.id },
        { label: 'held directly now', value: held ? 'yes' : 'no' },
        { label: 'effect', value: effect },
      ],
    };
  };
}

/** A group's settings, as its creation shows them. */
function groupFields(settings: GroupSettings): RenderedField[] {
  return [
    { label: 'group', value: settings.name },
    { label: 'description', value: settings.description ?? '(none)' },
    { label: 'default group', value: settings.isDefault ? 'yes' : 'no' },
    ...Object.entries(settings.attributes)
      .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
      .map(([name, value]) => ({ label: `attribute ${name}`, value })),
  ];
}

/** A group creation's body as settings. */
function groupCreateSettings(body: unknown): GroupSettings {
  const patch = patchOf(body);
  return {
    name: typeof patch['name'] === 'string' ? patch['name'] : '',
    description:
      typeof patch['description'] === 'string' ? patch['description'] : null,
    attributes: {
      ...((patch['attributes'] as Record<string, string> | undefined) ?? {}),
    },
    isDefault: patch['default'] === true,
  };
}

function renderGroupCreate(input: RenderInput): RenderedOperation {
  const settings = groupCreateSettings(input.body);
  return {
    title: 'Create a group',
    fields: [
      ...groupFields(settings),
      {
        label: 'effect',
        value: settings.isDefault
          ? 'Every account created in the realm from now on joins the group as it is created.'
          : 'The group has no members and carries no role until they are added.',
      },
    ],
  };
}

function renderGroupUpdate(input: RenderInput): RenderedOperation {
  const group = stateOf<AdminGroup>(input, 'A group change');
  const after = applyGroupPatch(group, input.body);
  const fields: RenderedField[] = [
    { label: 'group', value: `${group.id} (${group.name})` },
  ];
  if (after.name !== group.name)
    fields.push({ label: 'name', value: after.name, before: group.name });
  if (after.description !== group.description) {
    fields.push({
      label: 'description',
      value: after.description ?? '(none)',
      before: group.description ?? '(none)',
    });
  }
  if (after.isDefault !== group.default) {
    fields.push({
      label: 'default group',
      value: after.isDefault ? 'yes' : 'no',
      before: group.default ? 'yes' : 'no',
    });
    // Every account created from now on holds what the group carries: the
    // approver sees it, and the approval binds it (the group's version is
    // raised with every change of its roles).
    if (after.isDefault) {
      fields.push({
        label: 'effect',
        value:
          'Every account created in the realm from now on, a service account’s aside, joins the group and holds every role it carries.',
      });
      fields.push(...groupRoleFields(group.id, group.roles));
    }
  }
  const names = [
    ...new Set([
      ...Object.keys(group.attributes),
      ...Object.keys(after.attributes),
    ]),
  ];
  for (const name of names.sort()) {
    const before = group.attributes[name];
    const value = after.attributes[name];
    if (before === value) continue;
    fields.push({
      label: `attribute ${name}`,
      value: value ?? '(removed)',
      before: before ?? '(none)',
    });
  }
  return { title: 'Change a group', fields };
}

function renderGroupDelete(input: RenderInput): RenderedOperation {
  const { group, members } = stateOf<GroupDeletionState>(
    input,
    'A group deletion'
  );
  return {
    title: 'Delete a group',
    fields: [
      { label: 'group', value: `${group.id} (${group.name})` },
      { label: 'default group', value: group.default ? 'yes' : 'no' },
      { label: 'members', value: `${members}, when it was filed` },
      { label: 'roles it carries', value: String(group.roles.length) },
      {
        label: 'effect',
        value:
          'Its members lose every role they hold only through it, and no token carries the group from the next token on.',
      },
    ],
  };
}

function renderGroupRole(title: string, effect: string) {
  return (input: RenderInput): RenderedOperation => {
    const { group, role, carried, members } = stateOf<GroupRoleState>(
      input,
      title
    );
    return {
      title,
      fields: [
        { label: 'group', value: `${group.id} (${group.name})` },
        { label: 'default group', value: group.default ? 'yes' : 'no' },
        { label: 'members', value: `${members}, when it was filed` },
        { label: 'role', value: roleLabel(role) },
        { label: 'role id', value: role.id },
        { label: 'carried now', value: carried ? 'yes' : 'no' },
        { label: 'effect', value: effect },
      ],
    };
  };
}

/** The roles a group carries, as an approver reads them: each, or how many past a page's worth. */
function groupRoleFields(
  groupId: string,
  roles: readonly Pick<AdminRoleReference, 'name' | 'client_id'>[]
): RenderedField[] {
  if (roles.length === 0)
    return [{ label: 'roles of the group', value: '(none)' }];
  return roles.length <= MAX_SHOWN_GROUP_ROLES
    ? roles.map((role) => ({
        label: 'role of the group',
        value: roleLabel(role),
      }))
    : [
        {
          label: 'roles of the group',
          value: `${roles.length}: read them on groups.get for ${groupId}`,
        },
      ];
}

function renderGroupMember(title: string, effect: string) {
  return (input: RenderInput): RenderedOperation => {
    const { group, account, member, roles } = stateOf<GroupMemberState>(
      input,
      title
    );
    return {
      title,
      fields: [
        { label: 'group', value: `${group.id} (${group.name})` },
        { label: 'account', value: accountLabel(account) },
        { label: 'member now', value: member ? 'yes' : 'no' },
        { label: 'effect', value: effect },
        ...groupRoleFields(group.id, roles),
      ],
    };
  };
}

/** The definitions, for `ADMIN_OPERATIONS` (`helpers/admin-operations.ts`). */
export const ROLE_GROUP_OPERATION_DEFINITIONS: readonly AdminOperationDefinition[] =
  Object.freeze([
    {
      id: ROLE_OPERATION_IDS.list,
      class: 'read',
      effects: [],
      permissions: ['roles.read'],
      description:
        'List the roles of a realm, realm roles and client roles, newest first, one page at a time; a client_id narrows it to that client’s roles.',
    },
    {
      id: ROLE_OPERATION_IDS.get,
      class: 'read',
      effects: [],
      permissions: ['roles.read'],
      description: 'Read a role of a realm, and its ETag.',
    },
    {
      id: ROLE_OPERATION_IDS.create,
      class: 'write',
      changes: 'role',
      effects: [],
      permissions: ['roles.write'],
      description:
        'Create a role: a realm role, or a client role of a client of the realm the operator manages, as a realm file names it. A role no account holds asserts nothing in a token; assigning it is a security operation. No role holds another: there are no composite roles.',
    },
    {
      id: ROLE_OPERATION_IDS.update,
      class: 'security',
      changes: 'role',
      effects: ['token-content'],
      permissions: ['roles.security'],
      description:
        'Change a role’s name or description, with a JSON Merge Patch against the version it names; the client of a client role never changes. A mapper carries the new name into the tokens of every account and client that holds it.',
      loadState: loadRoleUpdateState,
      stateVersion: roleStateVersion,
      render: renderRoleUpdate,
    } as AdminOperationDefinition,
    {
      id: ROLE_OPERATION_IDS.delete,
      class: 'security',
      changes: 'role',
      effects: ['token-content'],
      permissions: ['roles.security'],
      description:
        'Delete a role against the version it names, with every assignment of it to an account, a group or a client’s service account.',
      loadState: loadRoleDeleteState,
      stateVersion: roleDeletionStateVersion,
      render: renderRoleDelete,
    } as AdminOperationDefinition,
    {
      id: USER_ROLE_OPERATION_IDS.list,
      class: 'read',
      effects: [],
      permissions: ['roles.read', 'groups.read'],
      description:
        'Read what an account holds: the groups it belongs to, and every role it holds, directly or through a group, with where from.',
    },
    {
      id: USER_ROLE_OPERATION_IDS.assign,
      class: 'security',
      changes: 'user',
      effects: ['token-content'],
      permissions: ['roles.security'],
      description:
        'Assign a role of the realm, a realm role or a client role, to an account of the realm. A role of another realm cannot be assigned.',
      loadState: loadAccountRoleState(USER_ROLE_OPERATION_IDS.assign),
      stateVersion: digestOf,
      render: renderAccountRole(
        'Assign a role to an account',
        'The account holds the role from its next token on: a mapper may carry it into the token as a claim.'
      ),
    } as AdminOperationDefinition,
    {
      id: USER_ROLE_OPERATION_IDS.remove,
      class: 'security',
      changes: 'user',
      effects: ['token-content'],
      permissions: ['roles.security'],
      description:
        'Remove a role an account holds directly; a role it holds through a group stays until it leaves the group or the group stops carrying it.',
      loadState: loadAccountRoleState(USER_ROLE_OPERATION_IDS.remove),
      stateVersion: digestOf,
      render: renderAccountRole(
        'Remove a role from an account',
        'The account no longer holds the role directly from its next token on; it still holds it through any group that carries it.'
      ),
    } as AdminOperationDefinition,
    {
      id: GROUP_OPERATION_IDS.list,
      class: 'read',
      effects: [],
      permissions: ['groups.read'],
      description:
        'List the groups of a realm, newest first, one page at a time, each with its attributes, whether it is a default group and the roles it carries.',
    },
    {
      id: GROUP_OPERATION_IDS.get,
      class: 'read',
      effects: [],
      permissions: ['groups.read'],
      description:
        'Read a group of a realm, with the roles it carries, and its ETag.',
    },
    {
      id: GROUP_OPERATION_IDS.create,
      class: 'security',
      changes: 'group',
      effects: ['token-content'],
      permissions: ['groups.security'],
      description:
        'Create a flat group: its name, description, attributes, and whether it is a default group, which every account created in the realm from then on, a service account’s aside, joins. No group holds another: there is no group hierarchy.',
      render: renderGroupCreate,
    },
    {
      id: GROUP_OPERATION_IDS.update,
      class: 'security',
      changes: 'group',
      effects: ['token-content'],
      permissions: ['groups.security'],
      description:
        'Change a group’s name, description, attributes or default flag, with a JSON Merge Patch against the version it names; attributes replace the stored set whole.',
      loadState: loadGroupUpdateState,
      stateVersion: groupStateVersion,
      render: renderGroupUpdate,
    } as AdminOperationDefinition,
    {
      id: GROUP_OPERATION_IDS.delete,
      class: 'security',
      changes: 'group',
      effects: ['token-content'],
      permissions: ['groups.security'],
      description:
        'Delete a group against the version it names, with its memberships and the roles it carries.',
      loadState: loadGroupDeleteState,
      stateVersion: groupDeletionStateVersion,
      render: renderGroupDelete,
    } as AdminOperationDefinition,
    {
      id: GROUP_OPERATION_IDS.rolesAssign,
      class: 'security',
      changes: 'group',
      effects: ['token-content'],
      permissions: ['groups.security'],
      description:
        'Make a group carry a role of the realm, so that every member holds it. A role of another realm cannot be assigned.',
      loadState: loadGroupRoleState(GROUP_OPERATION_IDS.rolesAssign),
      stateVersion: groupRoleStateVersion,
      render: renderGroupRole(
        'Make a group carry a role',
        'Every member of the group, and every account that joins it later, holds the role from its next token on.'
      ),
    } as AdminOperationDefinition,
    {
      id: GROUP_OPERATION_IDS.rolesRemove,
      class: 'security',
      changes: 'group',
      effects: ['token-content'],
      permissions: ['groups.security'],
      description: 'Make a group stop carrying a role.',
      loadState: loadGroupRoleState(GROUP_OPERATION_IDS.rolesRemove),
      stateVersion: groupRoleStateVersion,
      render: renderGroupRole(
        'Make a group stop carrying a role',
        'Members that hold the role only through this group lose it from their next token on.'
      ),
    } as AdminOperationDefinition,
    {
      id: GROUP_OPERATION_IDS.membersList,
      class: 'read',
      effects: [],
      permissions: ['groups.read'],
      description:
        'List the accounts of a group, newest member first, one page at a time.',
    },
    {
      id: GROUP_OPERATION_IDS.membersAdd,
      class: 'security',
      changes: 'group',
      effects: ['token-content'],
      permissions: ['groups.security'],
      description:
        'Add an account of the realm to a group, so that it holds every role the group carries.',
      loadState: loadGroupMemberState(GROUP_OPERATION_IDS.membersAdd),
      stateVersion: digestOf,
      render: renderGroupMember(
        'Add an account to a group',
        'The account holds every role the group carries from its next token on.'
      ),
    } as AdminOperationDefinition,
    {
      id: GROUP_OPERATION_IDS.membersRemove,
      class: 'security',
      changes: 'group',
      effects: ['token-content'],
      permissions: ['groups.security'],
      description: 'Take an account out of a group.',
      loadState: loadGroupMemberState(GROUP_OPERATION_IDS.membersRemove),
      stateVersion: digestOf,
      render: renderGroupMember(
        'Take an account out of a group',
        'The account loses every role it holds only through the group from its next token on.'
      ),
    } as AdminOperationDefinition,
  ]);
