import {
  NotFoundError,
  PreconditionFailedError,
  UniqueConstraintError,
} from '@qauth-labs/shared-errors';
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
import {
  type AdminOperation,
  operationSchemaExtensions,
} from '../../helpers/admin-operations';
import { UnprocessableContentError } from '../../helpers/api-request-errors';
import { requestClassification } from '../../plugins/admin-operations';
import { unmanagedReason } from '../imports/state';
import { pathIdSchema } from '../path-id';
import {
  ADMIN_SECURITY_SCHEME,
  type AdminChange,
  adminTransaction,
  recordAdminChange,
  requestAdminCaller,
} from '../pipeline';
import {
  applyRolePatch,
  assertRoleNameFree,
  digestStateVersion,
  readAccountRoleState,
  readRole,
  readRoleDeletionState,
  ROLE_ENTITY,
  ROLE_NAME_CONSTRAINT,
  ROLE_OPERATION_IDS,
  USER_ROLE_OPERATION_IDS,
} from './operations';
import {
  adminAccountAccessSchema,
  type AdminRole,
  adminRoleOf,
  adminRoleReferenceOf,
  adminRoleSchema,
  auditJson,
  etagOf,
  roleCreateBodySchema,
  rolePatchBodySchema,
  type RoleRecord,
  stateIfMatchHeaders,
} from './representation';

/**
 * THE ROLE ROUTES OF THE ADMIN API (ADR-020 §2 D, issue #1324):
 *
 *   GET    /admin/v1-rc.0/realms/{realmId}/roles                         — roles.list
 *   POST   /admin/v1-rc.0/realms/{realmId}/roles                         — roles.create
 *   GET    /admin/v1-rc.0/realms/{realmId}/roles/{roleId}                — roles.get, with its ETag
 *   PATCH  /admin/v1-rc.0/realms/{realmId}/roles/{roleId}                — roles.update, If-Match required
 *   DELETE /admin/v1-rc.0/realms/{realmId}/roles/{roleId}                — roles.delete, If-Match required
 *   GET    /admin/v1-rc.0/realms/{realmId}/users/{userId}/roles          — users.roles.list
 *   PUT    /admin/v1-rc.0/realms/{realmId}/users/{userId}/roles/{roleId} — users.roles.assign
 *   DELETE /admin/v1-rc.0/realms/{realmId}/users/{userId}/roles/{roleId} — users.roles.remove
 *
 * A role, an account or a client of another realm is 404 (422 for a client
 * a creation names), as one that does not exist: a role of another realm can
 * never be assigned. An assignment's `If-Match` names the version of its
 * state or `*`; its approval binds the state either way. Assigning a role
 * the account already holds, or removing one it does not, changes nothing
 * and records that.
 */

const ROLES_PATH = '/admin/v1-rc.0/realms/:realmId/roles';
const ROLE_PATH = `${ROLES_PATH}/:roleId`;
const USER_ROLES_PATH = '/admin/v1-rc.0/realms/:realmId/users/:userId/roles';
const USER_ROLE_PATH = `${USER_ROLES_PATH}/:roleId`;

/** The cursors of the admin role list carry this name. */
const ROLE_LIST = 'admin.roles';

const realmParams = z.object({ realmId: pathIdSchema });
const roleParams = z.object({ realmId: pathIdSchema, roleId: pathIdSchema });
const userParams = z.object({ realmId: pathIdSchema, userId: pathIdSchema });
const userRoleParams = z.object({
  realmId: pathIdSchema,
  userId: pathIdSchema,
  roleId: pathIdSchema,
});

const roleListQuerySchema = pageQuerySchema.extend({
  client_id: z.string().min(1).max(255).optional().meta({
    description:
      'Only the roles of the client of the realm with this client_id; an unknown one lists none.',
  }),
});

const rolePageSchema = pageSchema(adminRoleSchema).meta({
  id: 'AdminRealmRolePage',
});

/** No body, or an empty object: an approval binds the request as it is sent. */
const noBody = (id: string) =>
  z
    .strictObject({})
    .nullable()
    .optional()
    .meta({ id, description: 'No body, or an empty object.' });

/** The answer of an assignment: what it changed, and what the account holds directly of it now. */
const accountRoleResultSchema = z
  .object({
    userId: z.uuid(),
    roleId: z.uuid(),
    held: z.boolean().meta({
      description: 'Whether the account holds the role directly now.',
    }),
    changed: z.boolean().meta({
      description:
        'Whether the call changed it: false when the account already held it (assign) or did not (remove).',
    }),
  })
  .meta({ id: 'AdminAccountRoleResult' });

/** The message of a role creation that names a client the realm does not hold. */
const UNKNOWN_CLIENT_MESSAGE = 'The realm holds no client with this client_id.';

/** Why a client role is refused on a client the operator does not manage. */
const unmanagedClientMessage = (why: string): string =>
  `client_id names ${why}: a client role belongs to a client the operator manages, as a realm file names it.`;

/** The role operations, by their key. */
type RoleOperations = Record<
  | keyof typeof ROLE_OPERATION_IDS
  | `user${Capitalize<keyof typeof USER_ROLE_OPERATION_IDS>}`,
  AdminOperation
>;

/**
 * The role operations in the pipeline's registry, or `undefined` when it
 * holds none: a test registry built from fixture operations alone serves no
 * role route, and the server's own registry holds them all.
 *
 * @throws {Error} when it holds some and not the others
 */
function roleOperations(fastify: FastifyInstance): RoleOperations | undefined {
  const ids: Record<keyof RoleOperations, string> = {
    ...ROLE_OPERATION_IDS,
    userList: USER_ROLE_OPERATION_IDS.list,
    userAssign: USER_ROLE_OPERATION_IDS.assign,
    userRemove: USER_ROLE_OPERATION_IDS.remove,
  };
  const entries = Object.entries(ids).map(
    ([key, id]) => [key, id, fastify.adminApi.registry.get(id)] as const
  );
  const missing = entries.filter(([, , operation]) => operation === undefined);
  if (missing.length === entries.length) return undefined;
  if (missing.length > 0) {
    throw new Error(
      `The admin operation registry holds only some role operations; it lacks ${missing
        .map(([, id]) => id)
        .join(', ')}`
    );
  }
  return Object.fromEntries(
    entries.map(([key, , operation]) => [key, operation])
  ) as RoleOperations;
}

/**
 * The role as the call was classified, and approved, against: read again
 * under the lock in the call's transaction. A change in between is 412.
 */
async function classifiedRole(
  request: FastifyRequest,
  operationId: string,
  realmId: string,
  roleId: string
): Promise<RoleRecord> {
  const row = await request.server.repositories.roles.findByIdForUpdate(
    realmId,
    roleId,
    adminTransaction(request)
  );
  if (row === undefined) throw new NotFoundError(ROLE_ENTITY, roleId);
  if (String(row.version) !== requestClassification(request).stateVersion) {
    throw new PreconditionFailedError({ operation: operationId });
  }
  return row;
}

/** Register the role routes behind the admin pipeline. */
export const roleRoutes: FastifyPluginAsync = async (fastify) => {
  const typed = fastify.withTypeProvider<ZodTypeProvider>();
  const operations = roleOperations(fastify);
  if (operations === undefined) return;
  const common = {
    'x-qauth-stability': 'experimental' as const,
    // A DPoP-bound admin token (#520).
    security: [{ [ADMIN_SECURITY_SCHEME]: [] }],
  };

  typed.get(
    ROLES_PATH,
    {
      config: { operation: operations.list.id },
      schema: {
        ...operationSchemaExtensions(operations.list),
        ...common,
        summary: 'List the roles of a realm',
        description:
          'Every role of the realm, realm roles and client roles, newest first, one page at a time. client_id narrows the list to the roles of that client of the realm.',
        'x-qauth-errors': [400, 401, 403, 404],
        params: realmParams,
        querystring: roleListQuerySchema,
        response: { 200: rolePageSchema },
      },
    },
    async (request, reply) => {
      const realmId = requestAdminCaller(request).targetRealm.id;
      const tx = adminTransaction(request);
      const { limit, cursor, client_id: clientId } = request.query;
      reply.header('cache-control', 'no-store');
      let oauthClientId: string | undefined;
      if (clientId !== undefined) {
        const client =
          await request.server.repositories.oauthClients.findByClientId(
            realmId,
            clientId,
            tx
          );
        if (client === undefined) return { items: [], nextCursor: null };
        oauthClientId = client.id;
      }
      return readPage(
        {
          list: ROLE_LIST,
          limit,
          cursor,
          position: (row: RoleRecord) => ({ at: row.createdAt, id: row.id }),
          item: adminRoleOf,
        },
        (keyset) =>
          request.server.repositories.roles.pageByRealm(
            realmId,
            keyset,
            oauthClientId === undefined ? {} : { oauthClientId },
            tx
          )
      );
    }
  );

  typed.get(
    ROLE_PATH,
    {
      config: { operation: operations.get.id },
      schema: {
        ...operationSchemaExtensions(operations.get),
        ...common,
        summary: 'Read a role',
        description:
          'The ETag is the version of the role: a change and a deletion name it in If-Match.',
        'x-qauth-errors': [400, 401, 403, 404],
        params: roleParams,
        response: { 200: adminRoleSchema },
      },
    },
    async (request, reply) => {
      const role = await readRole(
        request.server,
        requestAdminCaller(request).targetRealm.id,
        request.params.roleId,
        adminTransaction(request)
      );
      reply.header('etag', etagOf(role)).header('cache-control', 'no-store');
      return role;
    }
  );

  typed.post(
    ROLES_PATH,
    {
      config: { operation: operations.create.id },
      schema: {
        ...operationSchemaExtensions(operations.create),
        ...common,
        summary: 'Create a role',
        description:
          'Creates a realm role, or, with client_id, a client role of that client of the realm. The client must be one the operator manages, as a realm file names it: a client_id the realm does not hold, a developer’s client, a self-registered or CIMD client, the system client and a service account’s are refused (422), so a role never goes with a client deleted outside the admin API, and every role of the realm can be exported and imported. A realm role’s name is unique among the realm roles, a client role’s among its client’s roles (409). No role holds another: there are no composite roles. A role no account holds asserts nothing in a token, so creating one needs roles.write, not an approval; assigning it is a security operation.',
        'x-qauth-errors': [400, 401, 403, 404, 409, 422],
        params: realmParams,
        body: roleCreateBodySchema,
        response: { 201: adminRoleSchema },
      },
    },
    async (request, reply) => {
      const realm = requestAdminCaller(request).targetRealm;
      const tx = adminTransaction(request);
      const { name, description, client_id: clientId } = request.body;
      let oauthClientId: string | null = null;
      if (clientId !== undefined) {
        const client =
          await request.server.repositories.oauthClients.findByClientId(
            realm.id,
            clientId,
            tx
          );
        if (client === undefined) {
          throw new UnprocessableContentError(
            [{ pointer: '/client_id', message: UNKNOWN_CLIENT_MESSAGE }],
            UNKNOWN_CLIENT_MESSAGE
          );
        }
        // Imported here, not with the module: it reads the environment, and
        // the unit tests import the routes without one.
        const { systemClientId } = await import('../../helpers/oauth-client');
        const serviceAccount =
          await request.server.repositories.serviceAccounts.findByClient(
            realm.id,
            client.id,
            tx
          );
        const why = unmanagedReason(client, {
          systemClientId: systemClientId(),
          serviceAccountClients: new Set(
            serviceAccount === undefined ? [] : [client.id]
          ),
        });
        if (why !== undefined) {
          const message = unmanagedClientMessage(why);
          throw new UnprocessableContentError(
            [{ pointer: '/client_id', message }],
            message
          );
        }
        oauthClientId = client.id;
      }
      const row = await request.server.repositories.roles.create(
        realm.id,
        { name, description: description ?? null, oauthClientId },
        tx
      );
      if (row === undefined)
        throw new UniqueConstraintError(ROLE_NAME_CONSTRAINT);
      const role = adminRoleOf(row);
      recordAdminChange(request, row.id, {
        change: { before: null, after: role },
        annotations: {},
      } as AdminChange);
      reply
        .code(201)
        .header('etag', etagOf(role))
        .header('location', `/admin/v1-rc.0/realms/${realm.id}/roles/${row.id}`)
        .header('cache-control', 'no-store');
      return role;
    }
  );

  typed.patch(
    ROLE_PATH,
    {
      config: { operation: operations.update.id },
      // After the pipeline's stages: a route of the admin listener has no
      // early hook of its own.
      preHandler: requireMergePatch,
      schema: {
        ...operationSchemaExtensions(operations.update),
        ...common,
        summary: 'Change a role',
        description:
          'A JSON Merge Patch (RFC 7396) of the role’s name and description; null removes the description. The client of a client role never changes. A name another role of its realm or client holds is 409. A mapper carries a role’s new name into the tokens of every account and client that holds it, so every change is a security operation: it needs roles.security and an approval. If-Match names the ETag of the role (428 without it, 412 when it moved).',
        'x-qauth-errors': [400, 401, 403, 404, 409, 412, 415, 428],
        consumes: [MERGE_PATCH_MEDIA_TYPE],
        params: roleParams,
        headers: ifMatchHeadersSchema,
        body: rolePatchBodySchema,
        response: { 200: adminRoleSchema },
      },
    },
    async (request, reply) => {
      const realmId = requestAdminCaller(request).targetRealm.id;
      const tx = adminTransaction(request);
      const row = await classifiedRole(
        request,
        operations.update.id,
        realmId,
        request.params.roleId
      );
      const before = adminRoleOf(row);
      const settings = applyRolePatch(before, request.body);
      let after: AdminRole = before;
      if (
        settings.name !== before.name ||
        settings.description !== before.description
      ) {
        await assertRoleNameFree(
          request.server,
          realmId,
          before,
          settings.name,
          tx
        );
        const updated = await request.server.repositories.roles.update(
          realmId,
          row.id,
          settings,
          row.version,
          tx
        );
        if (updated === 'name_taken')
          throw new UniqueConstraintError(ROLE_NAME_CONSTRAINT);
        if (updated === undefined) {
          throw new PreconditionFailedError({
            operation: operations.update.id,
          });
        }
        after = adminRoleOf(updated);
      }
      recordAdminChange(request, row.id, {
        change: { before: auditJson(before), after: auditJson(after) },
        annotations: {},
      } as AdminChange);
      reply.header('etag', etagOf(after)).header('cache-control', 'no-store');
      return after;
    }
  );

  typed.delete(
    ROLE_PATH,
    {
      config: { operation: operations.delete.id },
      schema: {
        ...operationSchemaExtensions(operations.delete),
        ...common,
        summary: 'Delete a role',
        description:
          'Deletes the role with every assignment of it: every account that holds it directly, every group that carries it and every client whose service account holds it lose it, and no token carries it from the next one on. A security operation: it needs roles.security and an approval, filed against the role as it stands; If-Match names its ETag (428 without it, 412 when it moved). The audit row records the role and how many accounts, groups and clients held it.',
        'x-qauth-errors': [400, 401, 403, 404, 412, 428],
        params: roleParams,
        headers: ifMatchHeadersSchema,
        body: noBody('AdminRealmRoleDeleteRequest'),
        response: {
          204: z.null().meta({ description: 'The role is deleted.' }),
        },
      },
    },
    async (request, reply) => {
      const realmId = requestAdminCaller(request).targetRealm.id;
      const tx = adminTransaction(request);
      const row = await classifiedRole(
        request,
        operations.delete.id,
        realmId,
        request.params.roleId
      );
      // Who held it, read under the role's lock: what the deletion removes.
      const before = await readRoleDeletionState(
        request.server,
        realmId,
        row.id,
        tx
      );
      const removed = await request.server.repositories.roles.delete(
        realmId,
        row.id,
        row.version,
        tx
      );
      if (!removed)
        throw new PreconditionFailedError({ operation: operations.delete.id });
      recordAdminChange(request, row.id, {
        change: { before: auditJson(before), after: null },
        annotations: {},
      } as AdminChange);
      reply.code(204);
      return undefined;
    }
  );

  typed.get(
    USER_ROLES_PATH,
    {
      config: { operation: operations.userList.id },
      schema: {
        ...operationSchemaExtensions(operations.userList),
        ...common,
        summary: 'Read what an account holds',
        description:
          'The groups the account belongs to, and every role it holds, directly or through a group, once each, with where from: what a mapper builds role and group claims from. An account of another realm is 404.',
        'x-qauth-errors': [400, 401, 403, 404],
        params: userParams,
        response: { 200: adminAccountAccessSchema },
      },
    },
    async (request, reply) => {
      const realmId = requestAdminCaller(request).targetRealm.id;
      const tx = adminTransaction(request);
      const user = await request.server.repositories.users.findById(
        realmId,
        request.params.userId,
        tx
      );
      if (user === undefined)
        throw new NotFoundError('User', request.params.userId);
      const access = await request.server.repositories.roles.effectiveAccessOf(
        realmId,
        user.id,
        tx
      );
      reply.header('cache-control', 'no-store');
      return {
        groups: access.groups.map((group) => ({
          id: group.id,
          name: group.name,
          attributes: { ...group.attributes },
        })),
        roles: access.roles.map((role) => ({
          ...adminRoleReferenceOf(role),
          direct: role.direct,
          groups: [...role.groupIds],
        })),
      };
    }
  );

  /** An assignment or a removal, as the call was classified and approved against. */
  async function changeAccountRole(
    request: FastifyRequest<{ Params: z.infer<typeof userRoleParams> }>,
    operation: AdminOperation,
    assign: boolean
  ) {
    const realmId = requestAdminCaller(request).targetRealm.id;
    const tx = adminTransaction(request);
    const { userId, roleId } = request.params;
    // The account and the role, locked, and the state read again under the
    // locks: a change in between is 412.
    if (
      !(await request.server.repositories.users.lockForChange(
        realmId,
        userId,
        tx
      ))
    ) {
      throw new NotFoundError('User', userId);
    }
    if (
      (await request.server.repositories.roles.findByIdForUpdate(
        realmId,
        roleId,
        tx
      )) === undefined
    ) {
      throw new NotFoundError(ROLE_ENTITY, roleId);
    }
    const before = await readAccountRoleState(
      request.server,
      realmId,
      userId,
      roleId,
      tx
    );
    if (
      digestStateVersion(before) !== requestClassification(request).stateVersion
    ) {
      throw new PreconditionFailedError({ operation: operation.id });
    }
    const changed = assign
      ? await request.server.repositories.roles.assignToUser(
          realmId,
          userId,
          roleId,
          tx
        )
      : await request.server.repositories.roles.removeFromUser(
          realmId,
          userId,
          roleId,
          tx
        );
    const after = { ...before, held: assign ? true : false };
    recordAdminChange(request, userId, {
      change: { before: auditJson(before), after: auditJson(after) },
      annotations: {},
    } as AdminChange);
    return { userId, roleId, held: after.held, changed };
  }

  typed.put(
    USER_ROLE_PATH,
    {
      config: { operation: operations.userAssign.id },
      schema: {
        ...operationSchemaExtensions(operations.userAssign),
        ...common,
        summary: 'Assign a role to an account',
        description:
          'Gives the account the role directly: a realm role or a client role of the account’s realm; a role or an account of another realm is 404, so a role is never assigned across realms. The account holds it from its next token on. A security operation: it needs roles.security and an approval, filed against the account and the role as they stand; If-Match names that state’s version or * (428 without it, 412 when it moved). An account that already holds it is answered changed: false.',
        'x-qauth-errors': [400, 401, 403, 404, 412, 428],
        params: userRoleParams,
        headers: stateIfMatchHeaders,
        body: noBody('AdminAccountRoleAssignRequest'),
        response: { 200: accountRoleResultSchema },
      },
    },
    async (request, reply) => {
      const result = await changeAccountRole(
        request,
        operations.userAssign,
        true
      );
      reply.header('cache-control', 'no-store');
      return result;
    }
  );

  typed.delete(
    USER_ROLE_PATH,
    {
      config: { operation: operations.userRemove.id },
      schema: {
        ...operationSchemaExtensions(operations.userRemove),
        ...common,
        summary: 'Remove a role from an account',
        description:
          'Takes away a role the account holds directly; one it holds through a group stays until it leaves the group or the group stops carrying it. A security operation: it needs roles.security and an approval, filed against the account and the role as they stand; If-Match names that state’s version or * (428 without it, 412 when it moved). An account that does not hold it directly is answered changed: false.',
        'x-qauth-errors': [400, 401, 403, 404, 412, 428],
        params: userRoleParams,
        headers: stateIfMatchHeaders,
        body: noBody('AdminAccountRoleRemoveRequest'),
        response: { 200: accountRoleResultSchema },
      },
    },
    async (request, reply) => {
      const result = await changeAccountRole(
        request,
        operations.userRemove,
        false
      );
      reply.header('cache-control', 'no-store');
      return result;
    }
  );
};
