import type { FastifyRequest } from 'fastify';
import { describe, expect, it, vi } from 'vitest';

import { ServiceAccountRolesConflictError } from '../../helpers/admin-client-errors';
import { OPERATION_REGISTRY } from '../../helpers/admin-operations';
import {
  CLIENT_ROLE_OPERATION_IDS,
  type ClientRoleState,
  clientRoleStateVersion,
} from './service-account-role-operations';

/**
 * The service-account role operations (#1511): what each needs, which clients
 * are given no role, and what the approver is shown. The routes run in
 * `client-service-account-roles.integration.test.ts`.
 */

const REALM = '018f0000-0000-7000-8000-000000000001';
const CLIENT = '018f0000-0000-7000-8000-000000000002';
const ROLE = '018f0000-0000-7000-8000-000000000003';

const operation = (id: string) => {
  const found = OPERATION_REGISTRY.get(id);
  if (found === undefined) throw new Error(`${id} is not registered`);
  return found;
};

/** A stored client as the state reads it, with what the refusals look at. */
const clientRow = (overrides: Record<string, unknown> = {}) => ({
  spawnAllowlist: [],
  registeredRights: {},
  eventAudiences: null,
  id: CLIENT,
  clientId: 'worker',
  name: 'Report worker',
  metadata: null,
  dynamicRegisteredAt: null,
  grantTypes: ['client_credentials'],
  responseTypes: [],
  redirectUris: [],
  postLogoutRedirectUris: [],
  scopes: ['reports:read'],
  clientCredentialsScopes: null,
  jwks: null,
  signInPolicy: null,
  suspendedAt: null,
  lastUsedAt: null,
  createdAt: 0,
  updatedAt: 0,
  ...overrides,
});

function requestOn(options: {
  readonly client?: Record<string, unknown>;
  readonly held?: boolean;
  readonly serviceAccount?: boolean;
}): FastifyRequest {
  return {
    adminPipeline: { authority: { targetRealm: { id: REALM, name: 'acme' } } },
    server: {
      repositories: {
        oauthClients: {
          findById: vi.fn().mockResolvedValue(clientRow(options.client)),
        },
        roles: {
          findById: vi.fn().mockResolvedValue({
            id: ROLE,
            name: 'reader',
            clientId: null,
            description: null,
            version: 1,
            createdAt: 0,
            updatedAt: 0,
          }),
          clientHolds: vi.fn().mockResolvedValue(options.held ?? false),
        },
        serviceAccounts: {
          findByClient: vi
            .fn()
            .mockResolvedValue(
              options.serviceAccount === true ? { id: 'sa' } : undefined
            ),
        },
      },
    },
  } as unknown as FastifyRequest;
}

const INPUT = {
  method: 'PUT',
  params: { realmId: REALM, clientId: CLIENT, roleId: ROLE },
  query: {},
  body: undefined,
};

const load = (id: string, request: FastifyRequest) =>
  operation(id).loadState?.(request, INPUT) as Promise<ClientRoleState>;

describe('the service-account role operations (#1511)', () => {
  it('reads with roles.read, and assigns and removes as security operations', () => {
    const shape = Object.values(CLIENT_ROLE_OPERATION_IDS).map((id) => {
      const { class: operationClass, effects, permissions } = operation(id);
      return [id, operationClass, effects, permissions];
    });
    expect(shape).toEqual([
      ['clients.serviceAccountRoles.list', 'read', [], ['roles.read']],
      [
        'clients.serviceAccountRoles.assign',
        'security',
        ['token-content'],
        ['roles.security'],
      ],
      [
        'clients.serviceAccountRoles.remove',
        'security',
        ['token-content'],
        ['roles.security'],
      ],
    ]);
  });

  it.each([
    [
      'without the client_credentials grant',
      { client: { grantTypes: ['authorization_code'] } },
      'no_client_credentials_grant',
    ],
    [
      'described by a metadata document',
      {
        client: {
          clientId: 'https://app.example.com/client.json',
          metadata: { registrationType: 'cimd' },
        },
      },
      'metadata_document',
    ],
    [
      'of a service account of the admin API',
      { serviceAccount: true },
      'admin_service_account',
    ],
  ] as const)(
    'gives no role to a client %s, and still takes one away',
    async (_, options, refusal) => {
      const refused = load(
        CLIENT_ROLE_OPERATION_IDS.assign,
        requestOn(options)
      );
      await expect(refused).rejects.toBeInstanceOf(
        ServiceAccountRolesConflictError
      );
      await expect(refused).rejects.toMatchObject({ refusal, statusCode: 409 });
      await expect(
        load(
          CLIENT_ROLE_OPERATION_IDS.remove,
          requestOn({ ...options, held: true })
        )
      ).resolves.toMatchObject({ held: true });
    }
  );

  it('shows the approver the client, the role and whether it is held, and binds all of it', async () => {
    const state = await load(CLIENT_ROLE_OPERATION_IDS.assign, requestOn({}));
    expect(state).toEqual({
      client: { id: CLIENT, client_id: 'worker', name: 'Report worker' },
      role: { id: ROLE, name: 'reader', client_id: null },
      held: false,
    });
    const shown = operation(CLIENT_ROLE_OPERATION_IDS.assign).render?.({
      ...INPUT,
      state,
    } as never);
    expect(shown?.fields).toEqual(
      expect.arrayContaining([
        { label: 'client', value: 'worker' },
        { label: 'role', value: 'reader (realm role)' },
        { label: 'held now', value: 'no' },
      ])
    );
    const version = clientRoleStateVersion(state);
    expect(clientRoleStateVersion({ ...state, held: true })).not.toBe(version);
    expect(
      clientRoleStateVersion({
        ...state,
        role: { ...state.role, name: 'admin' },
      })
    ).not.toBe(version);
  });
});
