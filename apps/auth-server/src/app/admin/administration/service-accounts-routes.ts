import {
  NotFoundError,
  PreconditionFailedError,
} from '@qauth-labs/shared-errors';
import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import type { ZodTypeProvider } from 'fastify-type-provider-zod';
import { z } from 'zod';

import { readPage } from '../../api-conventions/cursor';
import { pageQuerySchema, pageSchema } from '../../api-conventions/paging';
import {
  serviceAccountAuditState,
  switchServiceAccount,
} from '../../helpers/admin-administration';
import {
  type AdminOperation,
  operationSchemaExtensions,
} from '../../helpers/admin-operations';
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
  assertOperatorRealm,
  readServiceAccountState,
  refuseTrustedServiceAccountDeletion,
} from './operations';
import {
  serviceAccountCreateBodySchema,
  serviceAccountOf,
  type ServiceAccountRepresentation,
  serviceAccountSchema,
} from './representation';

/**
 * THE SERVICE ACCOUNT ROUTES OF THE ADMIN API (ADR-019 Decision 7, issues
 * #522 and #1320), for operator-realm admins: service accounts live in the
 * operator realm, and any other realm's path answers 404.
 *
 *   GET    /admin/v1-rc.0/realms/{realmId}/service-accounts — serviceAccounts.list
 *   POST   /admin/v1-rc.0/realms/{realmId}/service-accounts — serviceAccounts.create
 *   DELETE /admin/v1-rc.0/realms/{realmId}/service-accounts/{serviceAccountId} — serviceAccounts.delete
 *   POST   /admin/v1-rc.0/realms/{realmId}/service-accounts/{serviceAccountId}/disable — serviceAccounts.disable
 *   POST   /admin/v1-rc.0/realms/{realmId}/service-accounts/{serviceAccountId}/enable — serviceAccounts.enable
 *
 * A service account signs in with `private_key_jwt` and the
 * `client_credentials` grant alone, DPoP-bound, to the admin API's audience.
 * The caller uploads its public keys only: a JWK with a private member is
 * refused before anything is filed. A service account is created with no
 * admin grant; `adminGrants.create` gives it one, under the two-admin rule.
 * The host's `service-accounts` command writes alike
 * (`helpers/admin-administration.ts`).
 */

const SERVICE_ACCOUNTS_PATH = '/admin/v1-rc.0/realms/:realmId/service-accounts';
const SERVICE_ACCOUNT_PATH = `${SERVICE_ACCOUNTS_PATH}/:serviceAccountId`;
const DISABLE_PATH = `${SERVICE_ACCOUNT_PATH}/disable`;
const ENABLE_PATH = `${SERVICE_ACCOUNT_PATH}/enable`;

/** The name the cursors of the list carry. */
const SERVICE_ACCOUNT_LIST = 'admin.serviceAccounts';

const realmParams = z.object({ realmId: pathIdSchema });
const serviceAccountParams = z.object({
  realmId: pathIdSchema,
  serviceAccountId: pathIdSchema,
});

const noBody = (id: string) =>
  z
    .strictObject({})
    .nullable()
    .optional()
    .meta({ id, description: 'No body, or an empty object.' });

const serviceAccountPageSchema = pageSchema(serviceAccountSchema).meta({
  id: 'AdminServiceAccountPage',
});

const common = {
  'x-qauth-stability': 'experimental' as const,
  // A DPoP-bound admin token (#520).
  security: [{ [ADMIN_SECURITY_SCHEME]: [] }],
};

type Transaction = ReturnType<typeof adminTransaction>;

/** The `client_id` of a service account's client. */
async function clientIdOf(
  request: FastifyRequest,
  realmId: string,
  clientRowId: string,
  tx: Transaction
): Promise<string> {
  const client = await request.server.repositories.oauthClients.findById(
    realmId,
    clientRowId,
    tx
  );
  return client?.clientId ?? '';
}

/** A service account of the realm as the API answers it, read in `tx`. */
async function serviceAccountById(
  request: FastifyRequest,
  realmId: string,
  id: string,
  tx: Transaction
): Promise<ServiceAccountRepresentation> {
  const account = await request.server.repositories.serviceAccounts.findById(
    realmId,
    id,
    tx
  );
  if (account === undefined) throw new NotFoundError('ServiceAccount', id);
  return serviceAccountOf(
    account,
    await clientIdOf(request, realmId, account.clientId, tx)
  );
}

type ServiceAccountOperations = Partial<
  Record<'list' | 'create' | 'delete' | 'disable' | 'enable', AdminOperation>
>;

/** Register the service account routes behind the admin pipeline. */
export function serviceAccountRoutes(fastify: FastifyInstance): void {
  const { registry } = fastify.adminApi;
  const ids = ADMINISTRATION_OPERATION_IDS;
  const operations: ServiceAccountOperations = {
    list: registry.get(ids.listServiceAccounts),
    create: registry.get(ids.createServiceAccount),
    delete: registry.get(ids.deleteServiceAccount),
    disable: registry.get(ids.disableServiceAccount),
    enable: registry.get(ids.enableServiceAccount),
  };
  const typed = fastify.withTypeProvider<ZodTypeProvider>();

  if (operations.list !== undefined) {
    const list = operations.list;
    typed.get(
      SERVICE_ACCOUNTS_PATH,
      {
        config: { operation: list.id },
        schema: {
          ...operationSchemaExtensions(list),
          ...common,
          summary: "List the operator realm's service accounts",
          description:
            'Every service account of the operator realm, oldest first, one page at a time, each with its client_id and whether it is enabled; never a key. Its admin grants are listed with the realm’s admins. 404 for any other realm.',
          'x-qauth-errors': [400, 401, 403, 404],
          params: realmParams,
          querystring: pageQuerySchema,
          response: { 200: serviceAccountPageSchema },
        },
      },
      async (request, reply) => {
        const realm = requestAdminCaller(request).targetRealm;
        assertOperatorRealm(realm);
        const tx = adminTransaction(request);
        const accounts = await request.server.repositories.serviceAccounts.list(
          realm.id,
          tx
        );
        const { limit, cursor } = request.query;
        const page = await readPage(
          {
            list: SERVICE_ACCOUNT_LIST,
            limit,
            cursor,
            position: (account: (typeof accounts)[number]) => ({
              at: account.createdAt,
              id: account.id,
            }),
            item: async (account) =>
              serviceAccountOf(
                account,
                await clientIdOf(request, realm.id, account.clientId, tx)
              ),
          },
          async ({ limit: take, after }) =>
            accounts
              .filter(
                (account) =>
                  after === undefined ||
                  account.createdAt > after.at ||
                  (account.createdAt === after.at && account.id > after.id)
              )
              .slice(0, take)
        );
        reply.header('cache-control', 'no-store');
        return page;
      }
    );
  }

  if (operations.create !== undefined) {
    const create = operations.create;
    typed.post(
      SERVICE_ACCOUNTS_PATH,
      {
        config: { operation: create.id },
        schema: {
          ...operationSchemaExtensions(create),
          ...common,
          summary: 'Create a service account',
          description:
            'Creates a service account of the operator realm for the admin API: its OAuth client, which signs in with private_key_jwt from the public keys given (a JWK Set, or an https jwksUri) and the client_credentials grant alone, DPoP-bound, and its account. Send public keys only: a key with a private member (d, p, q, dp, dq, qi, oth, k or priv) is refused (400), and no secret is made. It holds no admin role until adminGrants.create grants one to its account. A security operation: it needs serviceAccounts.security and an approval. A name the realm holds already is 409; a client_id another client of the operator realm holds is 400. 404 for any realm but the operator realm.',
          'x-qauth-errors': [400, 401, 403, 404, 409],
          params: realmParams,
          body: serviceAccountCreateBodySchema,
          response: { 201: serviceAccountSchema },
        },
      },
      async (request, reply) => {
        const caller = requestAdminCaller(request);
        const realm = caller.targetRealm;
        assertOperatorRealm(realm);
        const tx = adminTransaction(request);
        // Imported here, not with the module: it reads the environment, and
        // the unit tests import the routes without one.
        const { systemClientId } = await import('../../helpers/oauth-client');
        const { name, client_id: clientId, jwks, jwksUri } = request.body;
        const created =
          await request.server.repositories.serviceAccounts.create(
            {
              realmId: realm.id,
              name,
              clientId,
              ...(jwks === undefined ? {} : { jwks }),
              ...(jwksUri === undefined ? {} : { jwksUri }),
              createdBy: caller.userId,
              reservedClientIds: [systemClientId()],
            },
            tx
          );
        const representation = serviceAccountOf(
          created.serviceAccount,
          created.client.clientId
        );
        recordAdminChange(request, created.serviceAccount.id, {
          change: {
            before: null,
            after: {
              ...serviceAccountAuditState(
                created.serviceAccount,
                created.serviceAccount.enabled
              ),
              clientId: created.client.clientId,
            },
          },
          annotations: {},
        } as AdminChange);
        reply
          .code(201)
          .header(
            'location',
            `/admin/v1-rc.0/realms/${realm.id}/service-accounts/${created.serviceAccount.id}`
          )
          .header('cache-control', 'no-store');
        return representation;
      }
    );
  }

  if (operations.delete !== undefined) {
    const remove = operations.delete;
    typed.delete(
      SERVICE_ACCOUNT_PATH,
      {
        config: { operation: remove.id },
        schema: {
          ...operationSchemaExtensions(remove),
          ...common,
          summary: 'Delete a service account',
          description:
            'Deletes the service account, its client and its account, with its admin grants: its tokens make no admin call from the next request on. A security operation: it needs serviceAccounts.security and an approval. Idempotent by id: an id the operator realm does not hold answers 204 and changes nothing. 409 while an entry of the realm policy admin.workloadIssuers names the service account: remove the entry first. 404 for any realm but the operator realm.',
          'x-qauth-errors': [400, 401, 403, 404, 409, 412, 428],
          params: serviceAccountParams,
          headers: stateIfMatchHeaders,
          body: noBody('AdminServiceAccountDeleteRequest'),
          response: {
            204: z.null().meta({
              description:
                'The service account is deleted, or the realm holds none with this id: the answer is the same.',
            }),
          },
        },
      },
      async (request, reply) => {
        const realm = requestAdminCaller(request).targetRealm;
        const tx = adminTransaction(request);
        // The realm's row first, as every write of its policies takes it: an
        // entry of `admin.workloadIssuers` saved meanwhile is read below, and
        // one saved after finds the account gone.
        await request.server.repositories.realms.lockPolicyRecord(realm.id, tx);
        const state = await readServiceAccountState(
          request.server,
          realm,
          request.params.serviceAccountId,
          tx
        );
        if (
          administrationStateVersion(state) !==
          requestClassification(request).stateVersion
        ) {
          throw new PreconditionFailedError({ operation: remove.id });
        }
        await refuseTrustedServiceAccountDeletion(
          request.server,
          realm,
          state,
          tx
        );
        if (state.account !== null) {
          // Through `service_accounts_delete` (migration 0096).
          if (
            !(await request.server.repositories.serviceAccounts.delete(
              realm.id,
              state.id,
              tx
            ))
          ) {
            throw new PreconditionFailedError({ operation: remove.id });
          }
          recordAdminChange(request, state.id, {
            change: {
              before: {
                ...serviceAccountAuditState(
                  state.account,
                  state.account.enabled
                ),
                clientId: state.account.clientId,
                liveGrants: state.account.grants.length,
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

  /**
   * `serviceAccounts.disable` and `serviceAccounts.enable`: the same
   * switch, the host's service-accounts command's too, one way or the other.
   */
  const switchOptions = (operation: AdminOperation, enabled: boolean) => ({
    config: { operation: operation.id },
    schema: {
      ...operationSchemaExtensions(operation),
      ...common,
      summary: enabled
        ? 'Enable a service account'
        : 'Disable a service account',
      description: enabled
        ? 'Enables a disabled service account again: it gets tokens again, with the admin roles it holds; no token issued before it was disabled comes back. One enabled already is answered as it is. A security operation: it needs serviceAccounts.security and an approval. 404 for a service account the operator realm does not hold, and for any realm but the operator realm.'
        : 'Disables a service account and its account: it gets no token, and its tokens make no admin call, from the next request on. One disabled already is answered as it is. A security operation: it needs serviceAccounts.security and an approval. 404 for a service account the operator realm does not hold, and for any realm but the operator realm.',
      'x-qauth-errors': [400, 401, 403, 404, 412, 428],
      params: serviceAccountParams,
      headers: stateIfMatchHeaders,
      body: noBody(
        enabled
          ? 'AdminServiceAccountEnableRequest'
          : 'AdminServiceAccountDisableRequest'
      ),
      response: { 200: serviceAccountSchema },
    },
  });

  const switchAccount = async (
    request: FastifyRequest,
    reply: FastifyReply,
    serviceAccountId: string,
    operation: AdminOperation,
    enabled: boolean
  ): Promise<ServiceAccountRepresentation> => {
    const realm = requestAdminCaller(request).targetRealm;
    const tx = adminTransaction(request);
    const state = await readServiceAccountState(
      request.server,
      realm,
      serviceAccountId,
      tx
    );
    if (state.account === null)
      throw new NotFoundError('ServiceAccount', serviceAccountId);
    if (
      administrationStateVersion(state) !==
      requestClassification(request).stateVersion
    ) {
      throw new PreconditionFailedError({ operation: operation.id });
    }
    const { change } = await switchServiceAccount(
      request.server.repositories,
      realm.id,
      state.account,
      enabled,
      tx
    );
    if (change === null) {
      recordUnchanged(request);
    } else {
      recordAdminChange(request, state.id, {
        change,
        annotations: {},
      } as AdminChange);
    }
    reply.header('cache-control', 'no-store');
    return serviceAccountById(request, realm.id, state.id, tx);
  };

  if (operations.disable !== undefined) {
    const disable = operations.disable;
    typed.post(DISABLE_PATH, switchOptions(disable, false), (request, reply) =>
      switchAccount(
        request,
        reply,
        request.params.serviceAccountId,
        disable,
        false
      )
    );
  }

  if (operations.enable !== undefined) {
    const enable = operations.enable;
    typed.post(ENABLE_PATH, switchOptions(enable, true), (request, reply) =>
      switchAccount(
        request,
        reply,
        request.params.serviceAccountId,
        enable,
        true
      )
    );
  }
}
