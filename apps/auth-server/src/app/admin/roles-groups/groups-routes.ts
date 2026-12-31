import {
  NotFoundError,
  PreconditionFailedError,
  UniqueConstraintError,
} from '@qauth-labs/shared-errors';
import { GROUP_ROLES_MAX } from '@qauth-labs/shared-validation';
import type {
  FastifyInstance,
  FastifyPluginAsync,
  FastifyRequest,
} from 'fastify';
import type { ZodTypeProvider } from 'fastify-type-provider-zod';
import { z } from 'zod';

import {
  ifMatchHeadersSchema,
  MERGE_PATCH_MEDIA_TYPE,
  requireMergePatch,
} from '../../api-conventions/conditional-requests';
import { readPage } from '../../api-conventions/cursor';
import { pageQuerySchema, pageSchema } from '../../api-conventions/paging';
import { rfc3339 } from '../../api-conventions/time';
import {
  type AdminOperation,
  operationSchemaExtensions,
} from '../../helpers/admin-operations';
import { UnprocessableContentError } from '../../helpers/api-request-errors';
import { requestClassification } from '../../plugins/admin-operations';
import { pathIdSchema } from '../path-id';
import {
  ADMIN_SECURITY_SCHEME,
  type AdminChange,
  adminTransaction,
  recordAdminChange,
  requestAdminCaller,
} from '../pipeline';
import {
  applyGroupPatch,
  assertGroupNameFree,
  digestStateVersion,
  GROUP_ENTITY,
  GROUP_NAME_CONSTRAINT,
  GROUP_OPERATION_IDS,
  groupRoleStateVersion,
  readGroup,
  readGroupDeletionState,
  readGroupMemberState,
  readGroupRoleState,
} from './operations';
import {
  type AdminGroup,
  adminGroupMemberSchema,
  adminGroupOf,
  adminGroupSchema,
  auditJson,
  etagOf,
  groupCreateBodySchema,
  groupPatchBodySchema,
  type GroupRecord,
  stateIfMatchHeaders,
} from './representation';

/** A group's attributes in the order of their names, to compare two sets of them. */
const byName = (
  attributes: Readonly<Record<string, unknown>>
): [string, unknown][] =>
  Object.entries(attributes).sort(([one], [other]) => (one < other ? -1 : 1));

/**
 * THE GROUP ROUTES OF THE ADMIN API (ADR-020 §2 D, issue #1324):
 *
 *   GET    /admin/v1-rc.0/realms/{realmId}/groups                            — groups.list
 *   POST   /admin/v1-rc.0/realms/{realmId}/groups                            — groups.create
 *   GET    /admin/v1-rc.0/realms/{realmId}/groups/{groupId}                  — groups.get, with its ETag
 *   PATCH  /admin/v1-rc.0/realms/{realmId}/groups/{groupId}                  — groups.update, If-Match required
 *   DELETE /admin/v1-rc.0/realms/{realmId}/groups/{groupId}                  — groups.delete, If-Match required
 *   PUT    /admin/v1-rc.0/realms/{realmId}/groups/{groupId}/roles/{roleId}   — groups.roles.assign
 *   DELETE /admin/v1-rc.0/realms/{realmId}/groups/{groupId}/roles/{roleId}   — groups.roles.remove
 *   GET    /admin/v1-rc.0/realms/{realmId}/groups/{groupId}/members          — groups.members.list
 *   PUT    /admin/v1-rc.0/realms/{realmId}/groups/{groupId}/members/{userId} — groups.members.add
 *   DELETE /admin/v1-rc.0/realms/{realmId}/groups/{groupId}/members/{userId} — groups.members.remove
 *
 * Groups are flat: no route makes a group a member of another. A group, a
 * role or an account of another realm is 404, as one that does not exist.
 * A change of a group's roles or members holds the group's row locked, so
 * two of them run one after the other; its `If-Match` names the version of
 * its state or `*`.
 */

const GROUPS_PATH = '/admin/v1-rc.0/realms/:realmId/groups';
const GROUP_PATH = `${GROUPS_PATH}/:groupId`;
const GROUP_ROLE_PATH = `${GROUP_PATH}/roles/:roleId`;
const GROUP_MEMBERS_PATH = `${GROUP_PATH}/members`;
const GROUP_MEMBER_PATH = `${GROUP_MEMBERS_PATH}/:userId`;

/** The cursors of the admin group list carry this name. */
const GROUP_LIST = 'admin.groups';

const realmParams = z.object({ realmId: pathIdSchema });
const groupParams = z.object({ realmId: pathIdSchema, groupId: pathIdSchema });
const groupRoleParams = z.object({
  realmId: pathIdSchema,
  groupId: pathIdSchema,
  roleId: pathIdSchema,
});
const groupMemberParams = z.object({
  realmId: pathIdSchema,
  groupId: pathIdSchema,
  userId: pathIdSchema,
});

const groupPageSchema = pageSchema(adminGroupSchema).meta({
  id: 'AdminGroupPage',
});
const groupMemberPageSchema = pageSchema(adminGroupMemberSchema).meta({
  id: 'AdminGroupMemberPage',
});

/** No body, or an empty object: an approval binds the request as it is sent. */
const noBody = (id: string) =>
  z
    .strictObject({})
    .nullable()
    .optional()
    .meta({ id, description: 'No body, or an empty object.' });

const groupRoleResultSchema = z
  .object({
    groupId: z.uuid(),
    roleId: z.uuid(),
    carried: z
      .boolean()
      .meta({ description: 'Whether the group carries the role now.' }),
    changed: z.boolean().meta({
      description:
        'Whether the call changed it: false when the group already carried it (assign) or did not (remove).',
    }),
  })
  .meta({ id: 'AdminGroupRoleResult' });

const groupMemberResultSchema = z
  .object({
    groupId: z.uuid(),
    userId: z.uuid(),
    member: z
      .boolean()
      .meta({ description: 'Whether the account belongs to the group now.' }),
    changed: z.boolean().meta({
      description:
        'Whether the call changed it: false when the account already belonged to it (add) or did not (remove).',
    }),
  })
  .meta({ id: 'AdminGroupMemberResult' });

/** The message of a role assignment past the roles one group carries. */
const TOO_MANY_ROLES_MESSAGE = `A group carries at most ${GROUP_ROLES_MAX} roles.`;

type GroupOperations = Record<keyof typeof GROUP_OPERATION_IDS, AdminOperation>;

/**
 * The group operations in the pipeline's registry, or `undefined` when it
 * holds none.
 *
 * @throws {Error} when it holds some and not the others
 */
function groupOperations(
  fastify: FastifyInstance
): GroupOperations | undefined {
  const entries = Object.entries(GROUP_OPERATION_IDS).map(
    ([key, id]) => [key, fastify.adminApi.registry.get(id)] as const
  );
  const missing = entries.filter(([, operation]) => operation === undefined);
  if (missing.length === entries.length) return undefined;
  if (missing.length > 0) {
    throw new Error(
      `The admin operation registry holds only some group operations; it lacks ${missing
        .map(
          ([key]) =>
            GROUP_OPERATION_IDS[key as keyof typeof GROUP_OPERATION_IDS]
        )
        .join(', ')}`
    );
  }
  return Object.fromEntries(entries) as GroupOperations;
}

/**
 * The group, locked in the call's transaction, or 404. A change of the group
 * itself is checked against its version by the caller; a change of its roles
 * or members against its whole state.
 */
async function lockedGroup(
  request: FastifyRequest,
  realmId: string,
  groupId: string
): Promise<GroupRecord> {
  const row = await request.server.repositories.groups.findByIdForUpdate(
    realmId,
    groupId,
    adminTransaction(request)
  );
  if (row === undefined) throw new NotFoundError(GROUP_ENTITY, groupId);
  return row;
}

/** The group as the call was classified, and approved, against, read again under the lock. */
async function classifiedGroup(
  request: FastifyRequest,
  operationId: string,
  realmId: string,
  groupId: string
): Promise<AdminGroup> {
  const row = await lockedGroup(request, realmId, groupId);
  if (String(row.version) !== requestClassification(request).stateVersion) {
    throw new PreconditionFailedError({ operation: operationId });
  }
  return readGroup(request.server, realmId, row.id, adminTransaction(request));
}

/** Register the group routes behind the admin pipeline. */
export const groupRoutes: FastifyPluginAsync = async (fastify) => {
  const typed = fastify.withTypeProvider<ZodTypeProvider>();
  const operations = groupOperations(fastify);
  if (operations === undefined) return;
  const common = {
    'x-qauth-stability': 'experimental' as const,
    // A DPoP-bound admin token (#520).
    security: [{ [ADMIN_SECURITY_SCHEME]: [] }],
  };

  typed.get(
    GROUPS_PATH,
    {
      config: { operation: operations.list.id },
      schema: {
        ...operationSchemaExtensions(operations.list),
        ...common,
        summary: 'List the groups of a realm',
        description:
          'Every group of the realm, newest first, one page at a time, each with its attributes, whether it is a default group and the roles it carries.',
        'x-qauth-errors': [400, 401, 403, 404],
        params: realmParams,
        querystring: pageQuerySchema,
        response: { 200: groupPageSchema },
      },
    },
    async (request, reply) => {
      const realmId = requestAdminCaller(request).targetRealm.id;
      const tx = adminTransaction(request);
      const { limit, cursor } = request.query;
      const page = await readPage(
        {
          list: GROUP_LIST,
          limit,
          cursor,
          position: (row: GroupRecord) => ({ at: row.createdAt, id: row.id }),
          item: async (row: GroupRecord) =>
            adminGroupOf(
              row,
              await request.server.repositories.groups.rolesOf(
                realmId,
                row.id,
                tx
              )
            ),
        },
        (keyset) =>
          request.server.repositories.groups.pageByRealm(realmId, keyset, tx)
      );
      reply.header('cache-control', 'no-store');
      return page;
    }
  );

  typed.get(
    GROUP_PATH,
    {
      config: { operation: operations.get.id },
      schema: {
        ...operationSchemaExtensions(operations.get),
        ...common,
        summary: 'Read a group',
        description:
          'The group, with the roles it carries. The ETag is the version of the group itself: a change and a deletion name it in If-Match.',
        'x-qauth-errors': [400, 401, 403, 404],
        params: groupParams,
        response: { 200: adminGroupSchema },
      },
    },
    async (request, reply) => {
      const group = await readGroup(
        request.server,
        requestAdminCaller(request).targetRealm.id,
        request.params.groupId,
        adminTransaction(request)
      );
      reply.header('etag', etagOf(group)).header('cache-control', 'no-store');
      return group;
    }
  );

  typed.post(
    GROUPS_PATH,
    {
      config: { operation: operations.create.id },
      schema: {
        ...operationSchemaExtensions(operations.create),
        ...common,
        summary: 'Create a group',
        description:
          'Creates a flat group: its name, unique in the realm (409), a description, attributes (each a name and one string, at most 20), and default: true for a group every account created in the realm from then on, a service account’s aside, joins as it is created. It starts with no members and no roles. No group holds another. A security operation, since a default group decides what every new account holds: it needs groups.security and an approval, filed for this body.',
        'x-qauth-errors': [400, 401, 403, 404, 409],
        params: realmParams,
        body: groupCreateBodySchema,
        response: { 201: adminGroupSchema },
      },
    },
    async (request, reply) => {
      const realm = requestAdminCaller(request).targetRealm;
      const {
        name,
        description,
        attributes,
        default: isDefault,
      } = request.body;
      const row = await request.server.repositories.groups.create(
        realm.id,
        {
          name,
          description: description ?? null,
          attributes: attributes ?? {},
          isDefault: isDefault === true,
        },
        adminTransaction(request)
      );
      if (row === undefined)
        throw new UniqueConstraintError(GROUP_NAME_CONSTRAINT);
      const group = adminGroupOf(row, []);
      recordAdminChange(request, row.id, {
        change: { before: null, after: group },
        annotations: {},
      } as AdminChange);
      reply
        .code(201)
        .header('etag', etagOf(group))
        .header(
          'location',
          `/admin/v1-rc.0/realms/${realm.id}/groups/${row.id}`
        )
        .header('cache-control', 'no-store');
      return group;
    }
  );

  typed.patch(
    GROUP_PATH,
    {
      config: { operation: operations.update.id },
      preHandler: requireMergePatch,
      schema: {
        ...operationSchemaExtensions(operations.update),
        ...common,
        summary: 'Change a group',
        description:
          'A JSON Merge Patch (RFC 7396) of the group’s name, description, attributes and default flag. attributes replaces the stored set whole; null removes the description, or every attribute. A name another group of the realm holds is 409. Making a group a default group puts every account created from then on in it; accounts that exist already do not join. Every change is a security operation: it needs groups.security and an approval. If-Match names the ETag of the group (428 without it, 412 when it moved).',
        'x-qauth-errors': [400, 401, 403, 404, 409, 412, 415, 428],
        consumes: [MERGE_PATCH_MEDIA_TYPE],
        params: groupParams,
        headers: ifMatchHeadersSchema,
        body: groupPatchBodySchema,
        response: { 200: adminGroupSchema },
      },
    },
    async (request, reply) => {
      const realmId = requestAdminCaller(request).targetRealm.id;
      const tx = adminTransaction(request);
      const before = await classifiedGroup(
        request,
        operations.update.id,
        realmId,
        request.params.groupId
      );
      const settings = applyGroupPatch(before, request.body);
      let after: AdminGroup = before;
      const unchanged =
        settings.name === before.name &&
        settings.description === before.description &&
        settings.isDefault === before.default &&
        JSON.stringify(byName(settings.attributes)) ===
          JSON.stringify(byName(before.attributes));
      if (!unchanged) {
        await assertGroupNameFree(
          request.server,
          realmId,
          before,
          settings.name,
          tx
        );
        const updated = await request.server.repositories.groups.update(
          realmId,
          before.id,
          settings,
          before.version,
          tx
        );
        if (updated === 'name_taken')
          throw new UniqueConstraintError(GROUP_NAME_CONSTRAINT);
        if (updated === undefined) {
          throw new PreconditionFailedError({
            operation: operations.update.id,
          });
        }
        after = await readGroup(request.server, realmId, updated.id, tx);
      }
      recordAdminChange(request, before.id, {
        change: { before: auditJson(before), after: auditJson(after) },
        annotations: {},
      } as AdminChange);
      reply.header('etag', etagOf(after)).header('cache-control', 'no-store');
      return after;
    }
  );

  typed.delete(
    GROUP_PATH,
    {
      config: { operation: operations.delete.id },
      schema: {
        ...operationSchemaExtensions(operations.delete),
        ...common,
        summary: 'Delete a group',
        description:
          'Deletes the group with its memberships and the roles it carries: its members lose every role they hold only through it. A security operation: it needs groups.security and an approval, filed against the group as it stands; If-Match names its ETag (428 without it, 412 when it moved).',
        'x-qauth-errors': [400, 401, 403, 404, 412, 428],
        params: groupParams,
        headers: ifMatchHeadersSchema,
        body: noBody('AdminGroupDeleteRequest'),
        response: {
          204: z.null().meta({ description: 'The group is deleted.' }),
        },
      },
    },
    async (request, reply) => {
      const realmId = requestAdminCaller(request).targetRealm.id;
      const tx = adminTransaction(request);
      const group = await classifiedGroup(
        request,
        operations.delete.id,
        realmId,
        request.params.groupId
      );
      const before = await readGroupDeletionState(
        request.server,
        realmId,
        group.id,
        tx
      );
      const removed = await request.server.repositories.groups.delete(
        realmId,
        group.id,
        group.version,
        tx
      );
      if (!removed)
        throw new PreconditionFailedError({ operation: operations.delete.id });
      recordAdminChange(request, group.id, {
        change: { before: auditJson(before), after: null },
        annotations: {},
      } as AdminChange);
      reply.code(204);
      return undefined;
    }
  );

  /** A group's role change, as the call was classified and approved against. */
  async function changeGroupRole(
    request: FastifyRequest<{ Params: z.infer<typeof groupRoleParams> }>,
    operation: AdminOperation,
    assign: boolean
  ) {
    const realmId = requestAdminCaller(request).targetRealm.id;
    const tx = adminTransaction(request);
    const { groupId, roleId } = request.params;
    await lockedGroup(request, realmId, groupId);
    const before = await readGroupRoleState(
      request.server,
      realmId,
      groupId,
      roleId,
      tx
    );
    if (
      groupRoleStateVersion(before) !==
      requestClassification(request).stateVersion
    ) {
      throw new PreconditionFailedError({ operation: operation.id });
    }
    if (assign && !before.carried) {
      const carried = await request.server.repositories.groups.rolesOf(
        realmId,
        groupId,
        tx
      );
      if (carried.length >= GROUP_ROLES_MAX) {
        throw new UnprocessableContentError(
          [{ pointer: '', message: TOO_MANY_ROLES_MESSAGE }],
          TOO_MANY_ROLES_MESSAGE
        );
      }
    }
    const changed = assign
      ? await request.server.repositories.groups.addRole(
          realmId,
          groupId,
          roleId,
          tx
        )
      : await request.server.repositories.groups.removeRole(
          realmId,
          groupId,
          roleId,
          tx
        );
    const after = { ...before, carried: assign };
    recordAdminChange(request, before.group.id, {
      change: { before: auditJson(before), after: auditJson(after) },
      annotations: {},
    } as AdminChange);
    return { groupId, roleId, carried: assign, changed };
  }

  typed.put(
    GROUP_ROLE_PATH,
    {
      config: { operation: operations.rolesAssign.id },
      schema: {
        ...operationSchemaExtensions(operations.rolesAssign),
        ...common,
        summary: 'Make a group carry a role',
        description: `Makes the group carry a role of its realm, a realm role or a client role, so that every member, and every account that joins later, holds it; a role of another realm is 404. A group carries at most ${GROUP_ROLES_MAX} roles (422). A security operation: it needs groups.security and an approval, filed against the group and the role as they stand; If-Match names that state's version or * (428 without it, 412 when it moved).`,
        'x-qauth-errors': [400, 401, 403, 404, 412, 422, 428],
        params: groupRoleParams,
        headers: stateIfMatchHeaders,
        body: noBody('AdminGroupRoleAssignRequest'),
        response: { 200: groupRoleResultSchema },
      },
    },
    async (request, reply) => {
      const result = await changeGroupRole(
        request,
        operations.rolesAssign,
        true
      );
      reply.header('cache-control', 'no-store');
      return result;
    }
  );

  typed.delete(
    GROUP_ROLE_PATH,
    {
      config: { operation: operations.rolesRemove.id },
      schema: {
        ...operationSchemaExtensions(operations.rolesRemove),
        ...common,
        summary: 'Make a group stop carrying a role',
        description:
          'Members that hold the role only through this group lose it. A security operation: it needs groups.security and an approval, filed against the group and the role as they stand; If-Match names that state’s version or * (428 without it, 412 when it moved).',
        'x-qauth-errors': [400, 401, 403, 404, 412, 428],
        params: groupRoleParams,
        headers: stateIfMatchHeaders,
        body: noBody('AdminGroupRoleRemoveRequest'),
        response: { 200: groupRoleResultSchema },
      },
    },
    async (request, reply) => {
      const result = await changeGroupRole(
        request,
        operations.rolesRemove,
        false
      );
      reply.header('cache-control', 'no-store');
      return result;
    }
  );

  typed.get(
    GROUP_MEMBERS_PATH,
    {
      config: { operation: operations.membersList.id },
      schema: {
        ...operationSchemaExtensions(operations.membersList),
        ...common,
        summary: 'List the members of a group',
        description:
          'The accounts of the group, newest member first, one page at a time; read one on users.get.',
        'x-qauth-errors': [400, 401, 403, 404],
        params: groupParams,
        querystring: pageQuerySchema,
        response: { 200: groupMemberPageSchema },
      },
    },
    async (request, reply) => {
      const realmId = requestAdminCaller(request).targetRealm.id;
      const tx = adminTransaction(request);
      const group = await readGroup(
        request.server,
        realmId,
        request.params.groupId,
        tx
      );
      const { limit, cursor } = request.query;
      const page = await readPage(
        {
          list: `admin.groups.${group.id}.members`,
          limit,
          cursor,
          position: (row: { userId: string; addedAt: number }) => ({
            at: row.addedAt,
            id: row.userId,
          }),
          item: (row: { userId: string; addedAt: number }) => ({
            userId: row.userId,
            addedAt: rfc3339(row.addedAt),
          }),
        },
        (keyset) =>
          request.server.repositories.groups.pageMembers(
            realmId,
            group.id,
            keyset,
            tx
          )
      );
      reply.header('cache-control', 'no-store');
      return page;
    }
  );

  /** A group's member change, as the call was classified and approved against. */
  async function changeGroupMember(
    request: FastifyRequest<{ Params: z.infer<typeof groupMemberParams> }>,
    operation: AdminOperation,
    add: boolean
  ) {
    const realmId = requestAdminCaller(request).targetRealm.id;
    const tx = adminTransaction(request);
    const { groupId, userId } = request.params;
    await lockedGroup(request, realmId, groupId);
    if (
      !(await request.server.repositories.users.lockForChange(
        realmId,
        userId,
        tx
      ))
    ) {
      throw new NotFoundError('User', userId);
    }
    const before = await readGroupMemberState(
      request.server,
      realmId,
      groupId,
      userId,
      tx
    );
    if (
      digestStateVersion(before) !== requestClassification(request).stateVersion
    ) {
      throw new PreconditionFailedError({ operation: operation.id });
    }
    const changed = add
      ? await request.server.repositories.groups.addMember(
          realmId,
          groupId,
          userId,
          tx
        )
      : await request.server.repositories.groups.removeMember(
          realmId,
          groupId,
          userId,
          tx
        );
    const after = { ...before, member: add };
    recordAdminChange(request, before.group.id, {
      change: { before: auditJson(before), after: auditJson(after) },
      annotations: {},
    } as AdminChange);
    return { groupId, userId, member: add, changed };
  }

  typed.put(
    GROUP_MEMBER_PATH,
    {
      config: { operation: operations.membersAdd.id },
      schema: {
        ...operationSchemaExtensions(operations.membersAdd),
        ...common,
        summary: 'Add an account to a group',
        description:
          'Adds an account of the realm to the group, so that it holds every role the group carries; an account or a group of another realm is 404. A security operation: it needs groups.security and an approval, filed against the group, the account and the group’s roles as they stand; If-Match names that state’s version or * (428 without it, 412 when it moved).',
        'x-qauth-errors': [400, 401, 403, 404, 412, 428],
        params: groupMemberParams,
        headers: stateIfMatchHeaders,
        body: noBody('AdminGroupMemberAddRequest'),
        response: { 200: groupMemberResultSchema },
      },
    },
    async (request, reply) => {
      const result = await changeGroupMember(
        request,
        operations.membersAdd,
        true
      );
      reply.header('cache-control', 'no-store');
      return result;
    }
  );

  typed.delete(
    GROUP_MEMBER_PATH,
    {
      config: { operation: operations.membersRemove.id },
      schema: {
        ...operationSchemaExtensions(operations.membersRemove),
        ...common,
        summary: 'Take an account out of a group',
        description:
          'The account loses every role it holds only through the group. A security operation: it needs groups.security and an approval, filed against the group, the account and the group’s roles as they stand; If-Match names that state’s version or * (428 without it, 412 when it moved).',
        'x-qauth-errors': [400, 401, 403, 404, 412, 428],
        params: groupMemberParams,
        headers: stateIfMatchHeaders,
        body: noBody('AdminGroupMemberRemoveRequest'),
        response: { 200: groupMemberResultSchema },
      },
    },
    async (request, reply) => {
      const result = await changeGroupMember(
        request,
        operations.membersRemove,
        false
      );
      reply.header('cache-control', 'no-store');
      return result;
    }
  );
};
