import { PreconditionFailedError } from '@qauth-labs/shared-errors';
import type { FastifyInstance } from 'fastify';
import type { ZodTypeProvider } from 'fastify-type-provider-zod';
import { z } from 'zod';

import {
  MERGE_PATCH_MEDIA_TYPE,
  requireMergePatch,
} from '../../api-conventions/conditional-requests';
import { readPage } from '../../api-conventions/cursor';
import { pageQuerySchema, pageSchema } from '../../api-conventions/paging';
import {
  type AdminOperation,
  operationSchemaExtensions,
} from '../../helpers/admin-operations';
import { validateCustomRole } from '../../helpers/admin-roles';
import { UnprocessableContentError } from '../../helpers/api-request-errors';
import { requestClassification } from '../../plugins/admin-operations';
import { pathIdSchema } from '../path-id';
import {
  ADMIN_SECURITY_SCHEME,
  type AdminChange,
  adminTransaction,
  recordAdminChange,
  recordUnchanged,
  requestAdminCaller,
} from '../pipeline';
import { stateIfMatchHeaders } from './admins-routes';
import {
  ADMINISTRATION_OPERATION_IDS,
  administrationStateVersion,
  readAdminRoleDeletionState,
  readAdminRoleState,
  refuseRoleBeyondGranter,
  roleDeletionVersion,
} from './operations';
import {
  adminRoleOf,
  adminRoleSchema,
  roleCreateBodySchema,
  rolePatchBodySchema,
} from './representation';

/**
 * THE CUSTOM ADMIN ROLE ROUTES OF THE ADMIN API (ADR-019 Decision 7, issues
 * #510 and #1320):
 *
 *   GET    /admin/v1-rc.0/realms/{realmId}/admin-roles — adminRoles.list
 *   POST   /admin/v1-rc.0/realms/{realmId}/admin-roles — adminRoles.create
 *   PATCH  /admin/v1-rc.0/realms/{realmId}/admin-roles/{roleId} — adminRoles.update
 *   DELETE /admin/v1-rc.0/realms/{realmId}/admin-roles/{roleId} — adminRoles.delete
 *
 * A role lists permissions of the catalog (`validateCustomRole`): an unknown
 * or retired one is refused (422). A security permission it lists is used only
 * with a token that holds `qauth:admin:security`, whatever the role, so a role
 * gives no security operation through `qauth:admin:write`. A change of what a
 * role gives moves every live grant's last security change (migration 0096),
 * so its holders cannot approve another admin's request for 7 days. A role a
 * grant names, a revoked one included, is never deleted: it is disabled.
 *
 * The `ETag` of a role is the version of its state as `adminRoles.update`
 * reads it; `If-Match: *` names it as it is.
 */

const ROLES_PATH = '/admin/v1-rc.0/realms/:realmId/admin-roles';
const ROLE_PATH = `${ROLES_PATH}/:roleId`;

/** The name the cursors of the list carry. */
const ROLE_LIST = 'admin.adminRoles';

const realmParams = z.object({ realmId: pathIdSchema });
const roleParams = z.object({ realmId: pathIdSchema, roleId: pathIdSchema });

const rolePageSchema = pageSchema(adminRoleSchema).meta({
  id: 'AdminRolePage',
});

const common = {
  'x-qauth-stability': 'experimental' as const,
  // A DPoP-bound admin token (#520).
  security: [{ [ADMIN_SECURITY_SCHEME]: [] }],
};

/**
 * Refuse permissions the catalog does not hold, or retired ones, before
 * anything is written: 422, naming each.
 */
function assertCatalogPermissions(permissions: readonly string[]): void {
  const check = validateCustomRole(permissions);
  if (check.valid) return;
  const refused = new Set([...check.unknownIds, ...check.retiredIds]);
  throw new UnprocessableContentError(
    permissions.flatMap((id, index) =>
      refused.has(id)
        ? [
            {
              pointer: `/permissions/${index}`,
              message: check.retiredIds.includes(id)
                ? 'a retired permission grants nothing'
                : 'names no permission of the catalog',
            },
          ]
        : []
    ),
    'The role lists permissions the catalog does not hold.'
  );
}

/** The `ETag` of a role: the version of its state, quoted. */
async function etagOfRole(
  fastify: FastifyInstance,
  realmId: string,
  roleId: string,
  tx: ReturnType<typeof adminTransaction>
): Promise<string> {
  return `"${administrationStateVersion(await readAdminRoleState(fastify, realmId, roleId, tx))}"`;
}

type RoleOperations = Partial<
  Record<
    'listRoles' | 'createRole' | 'updateRole' | 'deleteRole',
    AdminOperation
  >
>;

/** Register the custom admin role routes behind the admin pipeline. */
export function adminRoleRoutes(fastify: FastifyInstance): void {
  const { registry } = fastify.adminApi;
  const ids = ADMINISTRATION_OPERATION_IDS;
  const operations: RoleOperations = {
    listRoles: registry.get(ids.listRoles),
    createRole: registry.get(ids.createRole),
    updateRole: registry.get(ids.updateRole),
    deleteRole: registry.get(ids.deleteRole),
  };
  const typed = fastify.withTypeProvider<ZodTypeProvider>();

  const { listRoles, createRole, updateRole, deleteRole } = operations;
  if (listRoles !== undefined) {
    typed.get(
      ROLES_PATH,
      {
        config: { operation: listRoles.id },
        schema: {
          ...operationSchemaExtensions(listRoles),
          ...common,
          summary: "List the realm's custom admin roles",
          description:
            'Every custom admin role of the realm, oldest first, one page at a time, each with the permissions it lists and whether it is disabled. The built-in roles are not listed: the admin permissions reference lists them.',
          'x-qauth-errors': [400, 401, 403, 404],
          params: realmParams,
          querystring: pageQuerySchema,
          response: { 200: rolePageSchema },
        },
      },
      async (request, reply) => {
        const realmId = requestAdminCaller(request).targetRealm.id;
        const tx = adminTransaction(request);
        const roles = (
          await request.server.repositories.adminRoles.listByRealm(realmId, tx)
        ).sort((a, b) =>
          a.createdAt !== b.createdAt
            ? a.createdAt - b.createdAt
            : a.id < b.id
              ? -1
              : 1
        );
        const { limit, cursor } = request.query;
        const page = await readPage(
          {
            list: ROLE_LIST,
            limit,
            cursor,
            position: (role: (typeof roles)[number]) => ({
              at: role.createdAt,
              id: role.id,
            }),
            item: adminRoleOf,
          },
          async ({ limit: take, after }) =>
            roles
              .filter(
                (role) =>
                  after === undefined ||
                  role.createdAt > after.at ||
                  (role.createdAt === after.at && role.id > after.id)
              )
              .slice(0, take)
        );
        reply.header('cache-control', 'no-store');
        return page;
      }
    );
  }

  if (createRole !== undefined) {
    typed.post(
      ROLES_PATH,
      {
        config: { operation: createRole.id },
        schema: {
          ...operationSchemaExtensions(createRole),
          ...common,
          summary: 'Create a custom admin role',
          description:
            "Creates a custom admin role of the realm, which its admins can then be granted. Its permissions are ids of the catalog: an unknown or retired one is refused (422). A security permission it lists is used only with a token that holds qauth:admin:security. A security operation: it needs adminRoles.security and an approval. A name the realm holds already is 409; a built-in role's name is 400.",
          'x-qauth-errors': [400, 401, 403, 404, 409, 422],
          params: realmParams,
          body: roleCreateBodySchema,
          response: { 201: adminRoleSchema },
        },
      },
      async (request, reply) => {
        const caller = requestAdminCaller(request);
        const realmId = caller.targetRealm.id;
        const tx = adminTransaction(request);
        assertCatalogPermissions(request.body.permissions);
        // No admin writes a role that gives more than it holds on the realm.
        await refuseRoleBeyondGranter(
          request.server,
          caller,
          caller.targetRealm,
          null,
          { permissions: request.body.permissions, disabled: false },
          tx
        );
        const role = await request.server.repositories.adminRoles.create(
          {
            realmId,
            name: request.body.name,
            permissionIds: request.body.permissions,
          },
          tx
        );
        const representation = adminRoleOf(role);
        recordAdminChange(request, role.id, {
          change: { before: null, after: representation },
          annotations: {},
        } as AdminChange);
        reply
          .code(201)
          .header(
            'etag',
            await etagOfRole(request.server, realmId, role.id, tx)
          )
          .header(
            'location',
            `/admin/v1-rc.0/realms/${realmId}/admin-roles/${role.id}`
          )
          .header('cache-control', 'no-store');
        return representation;
      }
    );
  }

  if (updateRole !== undefined) {
    typed.patch(
      ROLE_PATH,
      {
        config: { operation: updateRole.id },
        // After the pipeline's stages: a route of the admin listener has no
        // early hook of its own.
        preHandler: requireMergePatch,
        schema: {
          ...operationSchemaExtensions(updateRole),
          ...common,
          summary: 'Change a custom admin role',
          description:
            "A JSON Merge Patch (RFC 7396) of the role: permissions, when named, replace the stored list whole; disabled: true disables the role, so its grants give nothing, and false enables it again. The name never changes. What every grant of the role gives changes at once, and each account that holds it cannot approve another admin's request for 7 days. A security operation: it needs adminRoles.security and an approval; where the realm makes any operation mandatory, two admins approve. If-Match names the role's ETag, or * (428 without it, 412 when it moved).",
          'x-qauth-errors': [400, 401, 403, 404, 412, 415, 422, 428],
          consumes: [MERGE_PATCH_MEDIA_TYPE],
          params: roleParams,
          headers: stateIfMatchHeaders,
          body: rolePatchBodySchema,
          response: { 200: adminRoleSchema },
        },
      },
      async (request, reply) => {
        const caller = requestAdminCaller(request);
        const realmId = caller.targetRealm.id;
        const tx = adminTransaction(request);
        const state = await readAdminRoleState(
          request.server,
          realmId,
          request.params.roleId,
          tx
        );
        if (
          administrationStateVersion(state) !==
          requestClassification(request).stateVersion
        ) {
          throw new PreconditionFailedError({ operation: updateRole.id });
        }
        const { permissions, disabled } = request.body;
        if (permissions !== undefined) assertCatalogPermissions(permissions);
        await refuseRoleBeyondGranter(
          request.server,
          caller,
          caller.targetRealm,
          state,
          {
            permissions: permissions ?? state.permissions,
            disabled: disabled ?? state.disabled,
          },
          tx
        );
        // The role as read above, under the function's lock: a change made
        // since (the admin role cannot lock the row itself) answers 412.
        const updated = await request.server.repositories.adminRoles.update(
          realmId,
          state.id,
          {
            ...(permissions === undefined
              ? {}
              : { permissionIds: permissions }),
            ...(disabled === undefined ? {} : { disabled }),
            expected: {
              permissionIds: state.permissions,
              disabled: state.disabled,
            },
          },
          tx
        );
        if (updated === undefined) {
          throw new PreconditionFailedError({ operation: updateRole.id });
        }
        const after = adminRoleOf(updated);
        recordAdminChange(request, state.id, {
          change: {
            before: {
              id: state.id,
              name: state.name,
              permissions: [...state.permissions],
              disabled: state.disabled,
            },
            after: {
              id: after.id,
              name: after.name,
              permissions: after.permissions,
              disabled: after.disabled,
            },
          },
          annotations: {},
        } as AdminChange);
        reply
          .header(
            'etag',
            await etagOfRole(request.server, realmId, state.id, tx)
          )
          .header('cache-control', 'no-store');
        return after;
      }
    );
  }

  if (deleteRole !== undefined) {
    typed.delete(
      ROLE_PATH,
      {
        config: { operation: deleteRole.id },
        schema: {
          ...operationSchemaExtensions(deleteRole),
          ...common,
          summary: 'Delete a custom admin role',
          description:
            'Deletes a custom admin role that no grant names, a revoked one included: the two-admin rule reads every grant an account held, so a role a grant names is refused (409) and is disabled instead. A security operation: it needs adminRoles.security and an approval; where the realm makes any operation mandatory, two admins approve. Idempotent by id: an id the realm does not hold answers 204 and changes nothing.',
          'x-qauth-errors': [400, 401, 403, 404, 409, 412, 428],
          params: roleParams,
          headers: stateIfMatchHeaders,
          body: z.strictObject({}).nullable().optional().meta({
            id: 'AdminRoleDeleteRequest',
            description: 'No body, or an empty object.',
          }),
          response: {
            204: z.null().meta({
              description:
                'The role is deleted, or the realm holds no role with this id: the answer is the same.',
            }),
          },
        },
      },
      async (request, reply) => {
        const realmId = requestAdminCaller(request).targetRealm.id;
        const tx = adminTransaction(request);
        const state = await readAdminRoleDeletionState(
          request.server,
          realmId,
          request.params.roleId,
          tx
        );
        if (
          roleDeletionVersion(state) !==
          requestClassification(request).stateVersion
        ) {
          throw new PreconditionFailedError({ operation: deleteRole.id });
        }
        if (state.role !== null) {
          const deleted = await request.server.repositories.adminRoles.delete(
            realmId,
            state.roleId,
            tx
          );
          // A grant named it since the read: the function refuses.
          if (deleted === undefined) {
            throw new PreconditionFailedError({ operation: deleteRole.id });
          }
          recordAdminChange(request, state.role.id, {
            change: {
              before: {
                id: state.role.id,
                name: state.role.name,
                permissions: [...state.role.permissions],
                disabled: state.role.disabled,
              },
              after: null,
            },
            annotations: {},
          } as AdminChange);
        } else {
          recordUnchanged(request);
        }
        reply.code(204);
        return undefined;
      }
    );
  }
}
