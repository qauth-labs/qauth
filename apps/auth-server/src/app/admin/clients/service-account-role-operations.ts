import type { FastifyInstance, FastifyRequest } from 'fastify';

import {
  type ServiceAccountRoleRefusal,
  ServiceAccountRolesConflictError,
} from '../../helpers/admin-client-errors';
import type {
  AdminOperationDefinition,
  ClassifyInput,
  RenderedOperation,
  RenderInput,
} from '../../helpers/admin-operations';
import {
  digestStateVersion,
  readRole,
  roleLabel,
} from '../roles-groups/operations';
import type { AdminRoleReference } from '../roles-groups/representation';
import { readClientState } from './operations';
import type { AdminClient } from './representation';

/**
 * THE SERVICE-ACCOUNT ROLES OF A CLIENT IN THE ADMIN API (ADR-020 §2 D, issue
 * #1511): the roles a client holds as itself, which a `client_credentials`
 * token of it carries through the realm's role mappers
 * (`helpers/token-claims.ts`), as a person's token carries theirs. The routes
 * are in `./service-account-role-routes.ts`.
 *
 * It is the assignment of a role to an account, with a client in the
 * account's place, so it needs the same permissions: `roles.read` to read
 * what the client holds, `roles.security` and an approval to assign a role or
 * take it away, both security operations with the effect `token-content`
 * (`admin-operations-reserved.ts`). The approval binds the client, the role
 * and whether the client holds it, as they stood when it was filed.
 *
 * A role is assigned only to a client that may use the `client_credentials`
 * grant: without it, no token carries the role. Not to a CIMD client, whose
 * grant types and keys whoever hosts its metadata document decides, nor to
 * the client of a service account of the admin API (#522), whose tokens are
 * admin tokens and carry no mapped claim. A client that loses the grant keeps
 * its roles, in no token until it has the grant again; any role a client
 * holds can be taken away, whatever the client is now.
 */

/** The ids of the operations on what a client's service account holds. */
export const CLIENT_ROLE_OPERATION_IDS = Object.freeze({
  list: 'clients.serviceAccountRoles.list',
  assign: 'clients.serviceAccountRoles.assign',
  remove: 'clients.serviceAccountRoles.remove',
} as const);

/** The repositories the state reads, with the transaction they read in. */
type StateServer = Pick<FastifyInstance, 'repositories'>;
type Transaction = Parameters<
  FastifyInstance['repositories']['roles']['findById']
>[2];

/** What an assignment to a client's service account, or a removal, acts on. */
export interface ClientRoleState {
  readonly client: Pick<AdminClient, 'id' | 'client_id' | 'name'>;
  readonly role: AdminRoleReference;
  /** Whether the client holds the role. */
  readonly held: boolean;
}

/**
 * Read what an assignment acts on, and why the client may not be given a role,
 * if it may not.
 *
 * @throws NotFoundError when the realm has no such client or role
 */
export async function readClientRoleState(
  server: StateServer,
  realmId: string,
  clientId: string,
  roleId: string,
  tx?: Transaction
): Promise<{
  readonly state: ClientRoleState;
  readonly refused: ServiceAccountRoleRefusal | undefined;
}> {
  const client = await readClientState(server, realmId, clientId, tx);
  const role = await readRole(server, realmId, roleId, tx);
  const held = await server.repositories.roles.clientHolds(
    realmId,
    client.id,
    role.id,
    tx
  );
  return {
    state: {
      client: { id: client.id, client_id: client.client_id, name: client.name },
      role: { id: role.id, name: role.name, client_id: role.client_id },
      held,
    },
    refused: await serviceAccountRoleRefusal(server, realmId, client, tx),
  };
}

/** Why `client` may not be given a service-account role, or `undefined` when it may. */
async function serviceAccountRoleRefusal(
  server: StateServer,
  realmId: string,
  client: Pick<AdminClient, 'id' | 'metadataDocument' | 'grantTypes'>,
  tx?: Transaction
): Promise<ServiceAccountRoleRefusal | undefined> {
  if (client.metadataDocument !== null) return 'metadata_document';
  if (!client.grantTypes.includes('client_credentials'))
    return 'no_client_credentials_grant';
  const bound = await server.repositories.serviceAccounts.findByClient(
    realmId,
    client.id,
    tx
  );
  return bound === undefined ? undefined : 'admin_service_account';
}

/** The version of the state: the digest of all of it. */
export const clientRoleStateVersion = (state: ClientRoleState): string =>
  digestStateVersion(state);

/** The state of the request's client and role, an assignment a client may not take refused first. */
const loadClientRoleState =
  (operationId: string, assign: boolean) =>
  async (
    request: FastifyRequest,
    input: ClassifyInput
  ): Promise<ClientRoleState> => {
    // Not through the pipeline module, which imports the registry.
    const caller = request.adminPipeline?.authority;
    if (caller === undefined) {
      throw new Error(
        `${operationId} reads its state only behind the admin pipeline`
      );
    }
    const params = input.params as Record<string, unknown> | null | undefined;
    const param = (name: string) => {
      const value = params?.[name];
      return typeof value === 'string' ? value : '';
    };
    const { state, refused } = await readClientRoleState(
      request.server,
      caller.targetRealm.id,
      param('clientId'),
      param('roleId'),
      request.adminPipeline?.transaction
    );
    if (assign && refused !== undefined)
      throw new ServiceAccountRolesConflictError(refused);
    return state;
  };

/** What the approver of an assignment or a removal is shown. */
function renderClientRole(title: string, effect: string) {
  return (input: RenderInput): RenderedOperation => {
    if (input.state === undefined) {
      throw new Error(
        `${title} is shown against the state it was filed against`
      );
    }
    const { client, role, held } = input.state as ClientRoleState;
    return {
      title,
      fields: [
        { label: 'client', value: client.client_id },
        { label: 'client name', value: client.name },
        { label: 'role', value: roleLabel(role) },
        { label: 'role id', value: role.id },
        { label: 'held now', value: held ? 'yes' : 'no' },
        { label: 'effect', value: effect },
      ],
    };
  };
}

/** The definitions, for `ADMIN_OPERATIONS` (`helpers/admin-operations.ts`). */
export const CLIENT_ROLE_OPERATION_DEFINITIONS: readonly AdminOperationDefinition[] =
  Object.freeze([
    {
      id: CLIENT_ROLE_OPERATION_IDS.list,
      class: 'read',
      effects: [],
      permissions: ['roles.read'],
      description:
        'Read the roles a client’s service account holds: what a client_credentials token of the client carries through a role mapper.',
    },
    {
      id: CLIENT_ROLE_OPERATION_IDS.assign,
      class: 'security',
      changes: 'client',
      effects: ['token-content'],
      permissions: ['roles.security'],
      description:
        'Assign a role of the realm, a realm role or a client role, to the service account of a client that may use the client_credentials grant. A role of another realm cannot be assigned.',
      loadState: loadClientRoleState(CLIENT_ROLE_OPERATION_IDS.assign, true),
      stateVersion: (state: unknown) =>
        clientRoleStateVersion(state as ClientRoleState),
      render: renderClientRole(
        'Assign a role to a client’s service account',
        'The client holds the role from its next client_credentials token on: a mapper may carry it into the token as a claim.'
      ),
    } as AdminOperationDefinition,
    {
      id: CLIENT_ROLE_OPERATION_IDS.remove,
      class: 'security',
      changes: 'client',
      effects: ['token-content'],
      permissions: ['roles.security'],
      description: 'Remove a role from the service account of a client.',
      loadState: loadClientRoleState(CLIENT_ROLE_OPERATION_IDS.remove, false),
      stateVersion: (state: unknown) =>
        clientRoleStateVersion(state as ClientRoleState),
      render: renderClientRole(
        'Remove a role from a client’s service account',
        'No client_credentials token of the client carries the role from its next one on.'
      ),
    } as AdminOperationDefinition,
  ]);
