import { defaultsFromEnv } from '@qauth-labs/fastify-plugin-realm-policy';
import { parseRealmFile, realmFileClientSchema } from '@qauth-labs/realm-file';
import { describe, expect, it } from 'vitest';

import type { OAuthClientRecord } from '../clients/representation';
import { planImport } from './plan';
import {
  type ImportStateServer,
  normalizedClientOf,
  readImportState,
  realmFileClientOf,
  unmanagedReason,
} from './state';

/**
 * The realm as an import reads it (#518): a stored client becomes the entry a
 * realm file lists for it, which the format accepts and which plans no change
 * against itself, with no secret; and the clients no realm file may name are
 * told apart from those it manages.
 */

const REALM = '018f2d6e-8a8b-7c3d-9e0f-1a2b3c4d5e6f';
const SECRET_HASH =
  '$argon2id$v=19$m=19456,t=2,p=1$c2VjcmV0LXNhbHQ$aGFzaC1vZi10aGUtc2VjcmV0';
const PRIVATE_D = 'nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A';

/** A stored client, as the repository returns it, every column filled as the seed manifest fills it. */
function row(overrides: Record<string, unknown> = {}): OAuthClientRecord {
  return {
    id: '018f2d6e-8a8b-7c3d-9e0f-000000000001',
    realmId: REALM,
    clientId: 'portal',
    clientSecretHash: SECRET_HASH,
    name: 'Portal',
    description: null,
    developerId: null,
    provisionedByOperator: true,
    dynamicRegisteredAt: null,
    metadata: null,
    enabled: true,
    suspended: false,
    suspendedAt: null,
    redirectUris: ['https://portal.example.com/callback'],
    postLogoutRedirectUris: [],
    backchannelLogoutUri: null,
    backchannelLogoutUriSource: null,
    backchannelLogoutSessionRequired: false,
    scopes: ['openid'],
    clientCredentialsScopes: null,
    audience: null,
    grantTypes: ['authorization_code', 'refresh_token'],
    responseTypes: ['code'],
    tokenEndpointAuthMethod: 'client_secret_basic',
    jwks: null,
    jwksUri: null,
    requirePkce: true,
    dpopBoundAccessTokens: false,
    environment: 'production',
    isAgent: false,
    maxAgentMode: null,
    idJagTargets: [],
    spawnAllowlist: [],
    registeredRights: {},
    eventAudiences: null,
    webauthnAllowedOrigins: [],
    verifiedDomain: null,
    firstPartyProfile: null,
    firstPartyPolicy: null,
    firstPartyReason: null,
    hostedFlows: null,
    registrationChallenge: null,
    managementApiAccess: null,
    accessTokenLifespanSeconds: null,
    refreshTokenLifespanSeconds: null,
    introspectionRateLimit: null,
    signInPolicy: null,
    createdAt: Date.UTC(2026, 10, 1),
    updatedAt: Date.UTC(2026, 10, 2),
    lastUsedAt: null,
    ...overrides,
  } as unknown as OAuthClientRecord;
}

const ROWS: readonly [string, OAuthClientRecord][] = [
  ['a confidential web client', row()],
  [
    'a machine client with an audience and key set',
    row({
      clientId: 'worker',
      grantTypes: ['client_credentials'],
      responseTypes: [],
      redirectUris: [],
      scopes: ['reports:read'],
      clientCredentialsScopes: ['reports:read'],
      audience: ['https://api.example.com'],
      tokenEndpointAuthMethod: 'private_key_jwt',
      jwks: {
        keys: [
          {
            kty: 'OKP',
            crv: 'Ed25519',
            x: '11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo',
            d: PRIVATE_D,
          },
        ],
      },
      description: 'Nightly reports',
      eventAudiences: ['urn:example:b', 'https://api.example.com/a'],
    }),
  ],
  [
    'a development agent',
    row({
      clientId: 'agent',
      isAgent: true,
      maxAgentMode: 'readonly',
      tokenEndpointAuthMethod: 'none',
      redirectUris: ['http://127.0.0.1/callback'],
      environment: 'development',
      idJagTargets: ['https://as.example.com'],
      spawnAllowlist: ['agent'],
      registeredRights: {
        linear: { actions: ['issues:read'] },
        github: { actions: ['contents:read'], locations: ['https://g.test/a'] },
      },
    }),
  ],
  [
    'a client with its own sign-in policy (#1511)',
    row({
      clientId: 'payroll',
      signInPolicy: {
        methods: ['password', 'passkey'],
        mfa: 'required',
        passkeyFirst: null,
        stepUp: { freshSignInSeconds: 60 },
      },
    }),
  ],
];

describe('a stored client as a realm file lists it (#518)', () => {
  it.each(ROWS)(
    '%s: the format accepts it, it holds no secret, and it plans no change',
    (_, stored) => {
      const entry = realmFileClientOf(stored);
      expect(realmFileClientSchema.safeParse(entry).success).toBe(true);
      const text = JSON.stringify(entry);
      expect(text).not.toContain(SECRET_HASH);
      expect(text).not.toContain(PRIVATE_D);

      const state = {
        realmId: REALM,
        realmName: 'acme',
        policiesVersion: 1,
        policies: defaultsFromEnv({}) as unknown as Record<string, unknown>,
        setSecrets: [],
        clients: [entry],
        unmanagedClients: new Map<string, string>(),
        agentTypes: new Set<string>(),
        scopes: [],
        roles: [],
        groups: [],
        resources: [],
        unmanagedResources: new Map(),
        approvedResources: new Set<string>(),
        mappers: [],
        identityProviders: [],
        unmanagedIdentityProviders: new Map(),
        reservedClientId: () => undefined,
      };
      const file = parseRealmFile({ realm: 'acme', clients: [entry] });
      expect(planImport(state, file).changes).toEqual([]);
    }
  );
});

describe('a stored value the format normalizes (#518)', () => {
  it('compares as the file holds it, so a file built from the state plans no change', () => {
    // The admin API stores a first-party reason as given; the format trims it.
    const stored = row({
      clientId: 'own-app',
      tokenEndpointAuthMethod: 'private_key_jwt',
      jwksUri: 'https://own.example.com/jwks.json',
      firstPartyProfile: 'web_redirect',
      firstPartyReason: 'Our own app\n',
    });
    const entry = normalizedClientOf(stored);
    expect(entry.first_party_reason).toBe('Our own app');
    const state = {
      realmId: REALM,
      realmName: 'acme',
      policiesVersion: 1,
      policies: defaultsFromEnv({}) as unknown as Record<string, unknown>,
      setSecrets: [],
      clients: [entry],
      unmanagedClients: new Map<string, string>(),
      agentTypes: new Set<string>(),
      scopes: [],
      roles: [],
      groups: [],
      resources: [],
      unmanagedResources: new Map(),
      approvedResources: new Set<string>(),
      mappers: [],
      identityProviders: [],
      unmanagedIdentityProviders: new Map(),
      reservedClientId: () => undefined,
    };
    const file = parseRealmFile({
      realm: 'acme',
      clients: [realmFileClientOf(stored)],
    });
    expect(planImport(state, file).changes).toEqual([]);
  });

  it('keeps a stored value the format cannot hold, so a file that names the client shows the change', () => {
    const stored = row({
      firstPartyProfile: 'web_redirect',
      firstPartyReason: '   ',
    });
    expect(normalizedClientOf(stored)).toEqual(realmFileClientOf(stored));
  });
});

describe('the clients no realm file may name (#518)', () => {
  const context = {
    systemClientId: 'system',
    serviceAccountClients: new Set(['018f2d6e-8a8b-7c3d-9e0f-00000000000a']),
  };

  it('manages an operator-provisioned client no developer owns', () => {
    expect(unmanagedReason(row(), context)).toBeUndefined();
  });

  it.each([
    [
      'a developer’s',
      row({ developerId: '018f2d6e-8a8b-7c3d-9e0f-0000000000d1' }),
      'developer',
    ],
    [
      'a self-registered',
      row({
        dynamicRegisteredAt: Date.UTC(2026, 10, 1),
        provisionedByOperator: false,
      }),
      'registered itself',
    ],
    ['the system', row({ clientId: 'system' }), 'system client'],
    [
      'a service account’s',
      row({ id: '018f2d6e-8a8b-7c3d-9e0f-00000000000a' }),
      'service account',
    ],
    [
      'an unprovisioned',
      row({ provisionedByOperator: false }),
      'no operator provisioned',
    ],
  ])('refuses %s client', (_, stored, why) => {
    expect(unmanagedReason(stored, context)).toContain(why);
  });
});

describe('what an import reads of the realm (#704, #714, #1511)', () => {
  const developers = row({
    id: '018f2d6e-8a8b-7c3d-9e0f-000000000002',
    clientId: 'dev-app',
    developerId: '018f2d6e-8a8b-7c3d-9e0f-0000000000d1',
  });
  const SCOPE_ID = '018f2d6e-8a8b-7c3d-9e0f-000000000005';
  const ROLES = { type: 'role', claim: ['roles'], tokens: ['access_token'] };
  const SEALED = 'v1.kid.iv.ciphertext-of-the-client-secret';
  const mapper = (name: string, attachment: Record<string, string | null>) => ({
    id: `018f2d6e-8a8b-7c3d-9e0f-0000000001${name.length.toString().padStart(2, '0')}`,
    realmId: REALM,
    oauthClientId: null,
    realmScopeId: null,
    ...attachment,
    name,
    definition: ROLES,
    version: 1,
    createdAt: 1,
    updatedAt: 1,
  });

  const server = {
    policyStore: {
      get: async () => ({
        version: 1,
        schemaVersion: '1',
        policies: defaultsFromEnv({}),
      }),
    },
    realmSecretStore: null,
    repositories: {
      oauthClients: { pageByRealm: async () => [row(), developers] },
      serviceAccounts: { list: async () => [] },
      roles: {
        listByRealm: async () => [
          { id: 'r1', name: 'viewer', clientId: null, description: null },
          { id: 'r2', name: 'editor', clientId: 'portal', description: null },
        ],
        listClientAssignments: async () => [
          { oauthClientId: row().id, roleId: 'r1' },
          { oauthClientId: row().id, roleId: 'r2' },
          { oauthClientId: developers.id, roleId: 'r1' },
        ],
      },
      groups: { listByRealm: async () => [], listRoleLinks: async () => [] },
      realmScopes: {
        listByRealm: async () => [
          {
            id: SCOPE_ID,
            scope: 'notes:read',
            text: { en: 'Read your notes' },
            sensitive: false,
            anyClient: true,
            clientIds: [],
          },
        ],
      },
      protectedResources: {
        listByRealm: async () =>
          [
            {
              resource: 'https://ops.example.com/api',
              ownerUserId: null,
              vouched: true,
              status: 'pending',
            },
            {
              resource: 'https://orphan.example.com/api',
              ownerUserId: null,
              vouched: false,
              status: 'pending',
            },
            {
              resource: 'https://dev.example.com/api',
              ownerUserId: 'u1',
              status: 'approved',
            },
          ].map((entry) => ({
            ...entry,
            scopes: [],
            anyClient: true,
            clientIds: [],
            name: null,
            accessTokenSigningAlg: null,
          })),
      },
      tokenMappers: {
        listByRealm: async () => [
          mapper('Scope', { realmScopeId: SCOPE_ID }),
          mapper('Portal', { oauthClientId: row().id }),
          mapper('Developer', { oauthClientId: developers.id }),
        ],
      },
      realmUpstreamProviders: {
        listByRealm: async () => [
          {
            type: 'oidc_corp',
            displayName: 'Corp',
            displayOrder: 2,
            hidden: false,
            enabled: true,
            marksVerified: true,
            iconName: null,
            iconSha256: null,
            version: 4,
            config: {
              issuer: 'https://id.corp.example.com',
              clientId: 'qauth',
              clientAuthentication: {
                method: 'client_secret_basic',
                clientSecretSealed: SEALED,
                clientSecretDestination: '0'.repeat(64),
              },
              scopes: ['openid'],
              responseMode: 'query',
              idTokenSigningAlgorithms: ['RS256'],
              fetchUserinfo: false,
            },
          },
          {
            type: 'oidc_broken',
            config: { issuer: 'https://id.corp.example.com' },
          },
        ],
        countLinks: async (_realmId: string, type: string) =>
          type === 'oidc_corp' ? 3 : 0,
      },
      upstreamProviderMappers: {
        listByProvider: async () => [
          {
            name: 'Title',
            definition: { claim: ['title'], attribute: 'title' },
          },
        ],
      },
    },
  } as unknown as ImportStateServer;

  it("reads the mappers of the operator's clients and the catalog's scopes, by key, and no developer's", async () => {
    const state = await readImportState(
      server,
      { id: REALM, name: 'acme' },
      { systemClientId: 'system', isCimdClientId: () => false },
      undefined
    );
    expect(state.mappers).toEqual([
      { client_id: 'portal', name: 'Portal', definition: ROLES },
      { scope: 'notes:read', name: 'Scope', definition: ROLES },
    ]);
    // Approved, whoever registered it: what an audience mapper may name.
    expect([...state.approvedResources]).toEqual([
      'https://dev.example.com/api',
    ]);
  });

  it('names the agent types of the realm, whoever manages them (#1687)', async () => {
    const agentType = { isAgent: true, maxAgentMode: 'readonly' } as const;
    const clients = [
      row({ ...agentType, clientId: 'reviewer' }),
      row({ ...agentType, clientId: 'dev-agent', developerId: 'd1' }),
      row({ ...agentType, clientId: 'without-a-mode', maxAgentMode: null }),
      row({ ...agentType, clientId: 'no-agent', isAgent: false }),
    ];
    const state = await readImportState(
      {
        ...server,
        repositories: {
          ...server.repositories,
          oauthClients: { pageByRealm: async () => clients },
        },
      } as unknown as ImportStateServer,
      { id: REALM, name: 'acme' },
      { systemClientId: 'system', isCimdClientId: () => false },
      undefined
    );
    expect([...state.agentTypes]).toEqual(['reviewer', 'dev-agent']);
  });

  it('lists the roles a client of the operator’s holds as itself with the client (#1511)', async () => {
    const context = { systemClientId: 'system', isCimdClientId: () => false };
    const realm = { id: REALM, name: 'acme' };
    const state = await readImportState(server, realm, context, undefined);
    expect(state.clients).toMatchObject([
      {
        client_id: 'portal',
        service_account_roles: [
          { role: 'editor', client_id: 'portal' },
          { role: 'viewer' },
        ],
      },
    ]);
  });

  it('reads each generic identity provider with its mappers and never its client secret (#714)', async () => {
    const state = await readImportState(
      server,
      { id: REALM, name: 'acme' },
      { systemClientId: 'system', isCimdClientId: () => false },
      undefined
    );
    expect(state.identityProviders).toEqual([
      {
        entry: {
          alias: 'corp',
          display_name: 'Corp',
          order: 2,
          hidden: false,
          enabled: true,
          marks_verified: true,
          issuer: 'https://id.corp.example.com',
          client_id: 'qauth',
          token_endpoint_auth_method: 'client_secret_basic',
          scopes: ['openid'],
          response_mode: 'query',
          id_token_signing_algorithms: ['RS256'],
          fetch_userinfo: false,
          mappers: [
            {
              name: 'Title',
              definition: { claim: ['title'], attribute: 'title' },
            },
          ],
        },
        uploadedIcon: false,
        clientSecretSet: true,
        linkedCredentials: 3,
      },
    ]);
    expect([...state.unmanagedIdentityProviders.keys()]).toEqual(['broken']);
    expect(JSON.stringify(state)).not.toContain(SEALED);
  });

  it('reads no mapper and no identity provider for the seed, which applies none', async () => {
    const state = await readImportState(
      server,
      { id: REALM, name: 'acme' },
      { systemClientId: 'system', isCimdClientId: () => false },
      undefined,
      []
    );
    expect(state.mappers).toEqual([]);
    expect(state.identityProviders).toEqual([]);
  });
});
