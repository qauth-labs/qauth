import {
  NotFoundError,
  PreconditionFailedError,
} from '@qauth-labs/shared-errors';
import { GROUP_ROLES_MAX } from '@qauth-labs/shared-validation';
import type {
  FastifyInstance,
  FastifyPluginAsync,
  FastifyRequest,
} from 'fastify';
import type { ZodTypeProvider } from 'fastify-type-provider-zod';
import { z } from 'zod';

import { ServiceAccountRolesConflictError } from '../../helpers/admin-client-errors';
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
import { ROLE_ENTITY } from '../roles-groups/operations';
import {
  adminRoleReferenceOf,
  adminRoleReferenceSchema,
  auditJson,
  stateIfMatchHeaders,
} from '../roles-groups/representation';
import { readClientState } from './operations';
import {
  CLIENT_ROLE_OPERATION_IDS,
  clientRoleStateVersion,
  readClientRoleState,
} from './service-account-role-operations';

/**
 * THE SERVICE-ACCOUNT ROLE ROUTES OF THE ADMIN API (ADR-020 §2 D, issue
 * #1511), under `/admin/v1-rc.0/realms/{realmId}/clients/{clientId}`:
 *
 *   GET    …/service-account-roles          — clients.serviceAccountRoles.list
 *   PUT    …/service-account-roles/{roleId} — clients.serviceAccountRoles.assign
 *   DELETE …/service-account-roles/{roleId} — clients.serviceAccountRoles.remove
 *
 * A client or a role of another realm is 404, as one that does not exist. An
 * assignment's `If-Match` names the version of its state or `*`, as an
 * account's does; its approval binds the state either way. Assigning a role
 * the client already holds, or removing one it does not, changes nothing and
 * records that.
 */

const CLIENT_ROLES_PATH =
  '/admin/v1-rc.0/realms/:realmId/clients/:clientId/service-account-roles';
const CLIENT_ROLE_PATH = `${CLIENT_ROLES_PATH}/:roleId`;

/**
 * What an assignment past the bound of a realm file's `service_account_roles`
 * is refused with: a client that held more could not be exported, and neither
 * could its realm.
 */
const TOO_MANY_ROLES_MESSAGE = `A client's service account holds at most ${GROUP_ROLES_MAX} roles.`;

const clientParams = z.object({
  realmId: pathIdSchema,
  clientId: pathIdSchema,
});
const clientRoleParams = clientParams.extend({ roleId: pathIdSchema });

/** What a client's service account holds. */
const clientRolesSchema = z
  .object({
    roles: z.array(adminRoleReferenceSchema).meta({
      description:
        'The roles the client holds as itself, realm roles first, then client roles, by name. In a token only while the client may use the client_credentials grant.',
    }),
  })
  .meta({ id: 'AdminClientServiceAccountRoles' });

/** The answer of an assignment: what it changed, and whether the client holds the role now. */
const clientRoleResultSchema = z
  .object({
    clientId: z.uuid(),
    roleId: z.uuid(),
    held: z
      .boolean()
      .meta({ description: 'Whether the client holds the role now.' }),
    changed: z.boolean().meta({
      description:
        'Whether the call changed it: false when the client already held it (assign) or did not (remove).',
    }),
  })
  .meta({ id: 'AdminClientServiceAccountRoleResult' });

/** No body, or an empty object: an approval binds the request as it is sent. */
const noBody = (id: string) =>
  z
    .strictObject({})
    .nullable()
    .optional()
    .meta({ id, description: 'No body, or an empty object.' });

/** The operations, by their key in {@link CLIENT_ROLE_OPERATION_IDS}. */
type ClientRoleOperations = Record<
  keyof typeof CLIENT_ROLE_OPERATION_IDS,
  AdminOperation
>;

/**
 * The operations in the pipeline's registry, or `undefined` when it holds
 * none: a test registry built from fixture operations alone serves none of
 * these routes, and the server's own registry holds them all.
 */
function clientRoleOperations(
  fastify: FastifyInstance
): ClientRoleOperations | undefined {
  const entries = Object.entries(CLIENT_ROLE_OPERATION_IDS).map(
    ([key, id]) => [key, id, fastify.adminApi.registry.get(id)] as const
  );
  const missing = entries.filter(([, , operation]) => operation === undefined);
  if (missing.length === entries.length) return undefined;
  if (missing.length > 0) {
    throw new Error(
      `The admin operation registry holds only some service-account role operations; it lacks ${missing
        .map(([, id]) => id)
        .join(', ')}`
    );
  }
  return Object.fromEntries(
    entries.map(([key, , operation]) => [key, operation])
  ) as ClientRoleOperations;
}

/** Register the service-account role routes behind the admin pipeline. */
export const clientRoleRoutes: FastifyPluginAsync = async (fastify) => {
  const operations = clientRoleOperations(fastify);
  if (operations === undefined) return;
  const typed = fastify.withTypeProvider<ZodTypeProvider>();
  const common = {
    'x-qauth-stability': 'experimental' as const,
    // A DPoP-bound admin token (#520).
    security: [{ [ADMIN_SECURITY_SCHEME]: [] }],
  };

  typed.get(
    CLIENT_ROLES_PATH,
    {
      config: { operation: operations.list.id },
      schema: {
        ...operationSchemaExtensions(operations.list),
        ...common,
        summary: 'Read the roles of a client’s service account',
        description:
          'The roles the client holds as itself: what a role mapper carries into its client_credentials tokens. A client of another realm is 404. Which accounts hold a role of the client is another question: roles.list with its client_id lists the client’s own roles.',
        'x-qauth-errors': [400, 401, 403, 404],
        params: clientParams,
        response: { 200: clientRolesSchema },
      },
    },
    async (request, reply) => {
      const realmId = requestAdminCaller(request).targetRealm.id;
      const tx = adminTransaction(request);
      const client = await readClientState(
        request.server,
        realmId,
        request.params.clientId,
        tx
      );
      const roles = await request.server.repositories.roles.listOfClient(
        realmId,
        client.id,
        tx
      );
      reply.header('cache-control', 'no-store');
      return { roles: roles.map(adminRoleReferenceOf) };
    }
  );

  /** An assignment or a removal, as the call was classified and approved against. */
  async function changeClientRole(
    request: FastifyRequest<{ Params: z.infer<typeof clientRoleParams> }>,
    operation: AdminOperation,
    assign: boolean
  ) {
    const realmId = requestAdminCaller(request).targetRealm.id;
    const tx = adminTransaction(request);
    const { clientId, roleId } = request.params;
    // The client and the role, locked, and the state read again under the
    // locks: a change in between is 412.
    if (
      (await request.server.repositories.oauthClients.findByIdForAdminUpdate(
        realmId,
        clientId,
        tx
      )) === undefined
    ) {
      throw new NotFoundError('OAuthClient', clientId);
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
    const { state: before, refused } = await readClientRoleState(
      request.server,
      realmId,
      clientId,
      roleId,
      tx
    );
    if (
      clientRoleStateVersion(before) !==
      requestClassification(request).stateVersion
    ) {
      throw new PreconditionFailedError({ operation: operation.id });
    }
    if (assign && refused !== undefined)
      throw new ServiceAccountRolesConflictError(refused);
    // Counted under the client's lock, so two assignments never pass it together.
    if (assign && !before.held) {
      const held = await request.server.repositories.roles.listOfClient(
        realmId,
        clientId,
        tx
      );
      if (held.length >= GROUP_ROLES_MAX) {
        throw new UnprocessableContentError(
          [{ pointer: '', message: TOO_MANY_ROLES_MESSAGE }],
          TOO_MANY_ROLES_MESSAGE
        );
      }
    }
    const changed = assign
      ? await request.server.repositories.roles.assignToClient(
          realmId,
          clientId,
          roleId,
          tx
        )
      : await request.server.repositories.roles.removeFromClient(
          realmId,
          clientId,
          roleId,
          tx
        );
    recordAdminChange(request, before.client.client_id, {
      change: {
        before: auditJson(before),
        after: auditJson({ ...before, held: assign }),
      },
      annotations: {},
    } as AdminChange);
    return { clientId, roleId, held: assign, changed };
  }

  typed.put(
    CLIENT_ROLE_PATH,
    {
      config: { operation: operations.assign.id },
      schema: {
        ...operationSchemaExtensions(operations.assign),
        ...common,
        summary: 'Assign a role to a client’s service account',
        description: `Gives the client the role as itself: a realm role or a client role of its realm; a role or a client of another realm is 404. Its client_credentials tokens carry the role through a role mapper from the next one on. A client that may not use the client_credentials grant, a CIMD client and the client of a service account of the admin API are 409: no token of theirs would carry it. A client holds at most ${GROUP_ROLES_MAX} roles (422). A security operation: it needs roles.security and an approval, filed against the client and the role as they stand; If-Match names that state’s version or * (428 without it, 412 when it moved). A client that already holds it is answered changed: false.`,
        'x-qauth-errors': [400, 401, 403, 404, 409, 412, 422, 428],
        params: clientRoleParams,
        headers: stateIfMatchHeaders,
        body: noBody('AdminClientServiceAccountRoleAssignRequest'),
        response: { 200: clientRoleResultSchema },
      },
    },
    async (request, reply) => {
      const result = await changeClientRole(request, operations.assign, true);
      reply.header('cache-control', 'no-store');
      return result;
    }
  );

  typed.delete(
    CLIENT_ROLE_PATH,
    {
      config: { operation: operations.remove.id },
      schema: {
        ...operationSchemaExtensions(operations.remove),
        ...common,
        summary: 'Remove a role from a client’s service account',
        description:
          'Takes the role away from the client, whatever the client is now: one that lost the client_credentials grant too. A security operation: it needs roles.security and an approval, filed against the client and the role as they stand; If-Match names that state’s version or * (428 without it, 412 when it moved). A client that does not hold it is answered changed: false.',
        'x-qauth-errors': [400, 401, 403, 404, 412, 428],
        params: clientRoleParams,
        headers: stateIfMatchHeaders,
        body: noBody('AdminClientServiceAccountRoleRemoveRequest'),
        response: { 200: clientRoleResultSchema },
      },
    },
    async (request, reply) => {
      const result = await changeClientRole(request, operations.remove, false);
      reply.header('cache-control', 'no-store');
      return result;
    }
  );
};
