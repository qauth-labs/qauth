import { defaultsFromEnv } from '@qauth-labs/fastify-plugin-realm-policy';
import {
  parseRealmFile,
  realmFileClientSchema,
  serializeRealmFile,
} from '@qauth-labs/realm-file';
import { UniqueConstraintError } from '@qauth-labs/shared-errors';
import { defined } from '@qauth-labs/shared-testing/defined';
import { isAgentType } from '@qauth-labs/shared-validation';
import { assert, describe, expect, it } from 'vitest';

import type { ClientCheckContext } from '../clients/operations';
import type { OAuthClientRecord } from '../clients/representation';
import { exportRealmFile } from '../exports/realm-file';
import {
  applyPlan,
  type ApplyPlanDependencies,
  ImportApplyError,
  type ImportClientEvent,
  type ImportTransaction,
  PlanChangedError,
} from './apply';
import { type ImportPlan, planImport } from './plan';
import type { ImportState } from './section';
import { normalizedClientOf } from './state';

/**
 * Applying an import plan (#531), without a database: an in-memory realm
 * whose writes the test reads back. The policies are written first, through
 * the store at the plan's base version, then each client against the value
 * the plan replaces; a created client is the operator's and gets a secret
 * only when it authenticates with one; and the realm the apply leaves plans
 * no change against the same file.
 */

const REALM = '018f2d6e-8a8b-7c3d-9e0f-1a2b3c4d5e6f';
const TX = { transaction: true } as unknown as ImportTransaction;
const ACTOR = {
  type: 'user',
  id: '018f2d6e-8a8b-7c3d-9e0f-0000000000aa',
} as const;

type Document = Record<string, Record<string, unknown>>;

const APP = {
  client_id: 'app',
  name: 'App',
  grant_types: ['authorization_code', 'refresh_token'],
  redirect_uris: ['https://app.example.com/callback'],
  scopes: ['openid', 'profile'],
};

const WORKER = {
  client_id: 'worker',
  name: 'Report worker',
  grant_types: ['client_credentials'],
  scopes: ['reports:read'],
  client_credentials_scopes: ['reports:read'],
  token_endpoint_auth_method: 'private_key_jwt',
  jwks_uri: 'https://worker.example.com/jwks.json',
};

/** The checks' context of a realm whose production clients get 15 minutes, development ones 8 hours. */
const CLIENT_CHECKS: ClientCheckContext = {
  customSchemes: [],
  realmAccessLifetime: (environment) =>
    environment === 'development' ? 28_800 : 900,
  realmRefreshLifetime: 2_592_000,
  idTokenSigningAlgorithms: ['EdDSA', 'ML-DSA-65'],
  realmSignIn: {
    methods: ['password', 'passkey'],
    mfa: 'optional',
    passkeyFirst: false,
    stepUp: { freshSignInSeconds: 300 },
  },
  authorityTreeEnabled: false,
};

let ids = 0;
const nextId = () =>
  `018f2d6e-8a8b-7c3d-9e0f-${String(++ids).padStart(12, '0')}`;

/** A stored client, every column filled as the seed manifest fills it. */
function row(overrides: Record<string, unknown> = {}): OAuthClientRecord {
  return {
    id: nextId(),
    realmId: REALM,
    clientId: 'portal',
    clientSecretHash: 'stored-hash',
    name: 'Portal',
    description: null,
    developerId: null,
    provisionedByOperator: true,
    dynamicRegisteredAt: null,
    metadata: null,
    enabled: true,
    suspended: false,
    suspendedAt: null,
    redirectUris: [],
    postLogoutRedirectUris: [],
    backchannelLogoutUri: null,
    backchannelLogoutUriSource: null,
    backchannelLogoutSessionRequired: false,
    scopes: [],
    clientCredentialsScopes: null,
    audience: null,
    grantTypes: [],
    responseTypes: [],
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

/** The row the seed manifest would write for a realm file's entry. */
function rowOf(
  entry: Record<string, unknown>,
  overrides: Record<string, unknown> = {}
) {
  const parsed = realmFileClientSchema.parse(entry);
  return row({
    clientId: parsed.client_id,
    name: parsed.name,
    grantTypes: [...parsed.grant_types].sort(),
    responseTypes: parsed.grant_types.includes('authorization_code')
      ? ['code']
      : [],
    scopes: [...(parsed.scopes ?? [])].sort(),
    redirectUris: [...(parsed.redirect_uris ?? [])],
    clientCredentialsScopes: parsed.client_credentials_scopes ?? null,
    tokenEndpointAuthMethod:
      parsed.token_endpoint_auth_method ?? 'client_secret_basic',
    jwksUri: parsed.jwks_uri ?? null,
    ...overrides,
  });
}

/** One write the fake realm saw, in order. */
type Write = readonly [what: string, detail?: unknown];

/** An in-memory realm: its policies, its clients, and every write. */
class FakeRealm {
  readonly writes: Write[] = [];
  readonly events: ImportClientEvent[] = [];
  readonly clients = new Map<string, OAuthClientRecord>();
  policies: Document = structuredClone(
    defaultsFromEnv({})
  ) as unknown as Document;
  version = 7;
  /** What the store reports it would store, when a test makes it lie. */
  storedAfter?: (path: string, after: unknown) => unknown;
  createError?: Error;

  constructor(rows: readonly OAuthClientRecord[]) {
    for (const stored of rows) this.clients.set(stored.clientId, stored);
  }

  state(): ImportState {
    return {
      realmId: REALM,
      realmName: 'acme',
      policiesVersion: this.version,
      policies: this.policies,
      setSecrets: [],
      clients: [...this.clients.values()].map((stored) =>
        normalizedClientOf(stored)
      ),
      unmanagedClients: new Map(),
      agentTypes: new Set(
        [...this.clients.values()]
          .filter(isAgentType)
          .map(({ clientId }) => clientId)
      ),
      scopes: [],
      roles: [],
      groups: [],
      resources: [],
      unmanagedResources: new Map(),
      approvedResources: new Set(),
      mappers: [],
      identityProviders: [],
      unmanagedIdentityProviders: new Map(),
      reservedClientId: () => undefined,
    };
  }

  plan(file: Record<string, unknown>, prune = false): ImportPlan {
    return planImport(
      this.state(),
      parseRealmFile({ realm: 'acme', ...file }),
      { prune }
    );
  }

  private byId(id: string): OAuthClientRecord | undefined {
    return [...this.clients.values()].find((stored) => stored.id === id);
  }

  dependencies(): ApplyPlanDependencies {
    const changesOf = (
      patch: Record<string, unknown>,
      prefix = ''
    ): [string, unknown][] =>
      Object.entries(patch).flatMap(([key, value]) =>
        typeof value === 'object' && value !== null && !Array.isArray(value)
          ? changesOf(value as Record<string, unknown>, `${prefix}${key}.`)
          : [[`${prefix}${key}`, value] as [string, unknown]]
      );
    return {
      repositories: {
        oauthClients: {
          findByClientId: async (
            realmId: string,
            clientId: string,
            tx: unknown
          ) => {
            expect([realmId, tx]).toEqual([REALM, TX]);
            return this.clients.get(clientId);
          },
          findByIdForAdminUpdate: async (
            realmId: string,
            id: string,
            tx: unknown
          ) => {
            expect([realmId, tx]).toEqual([REALM, TX]);
            this.writes.push(['lock', this.byId(id)?.clientId]);
            return this.byId(id);
          },
          lockForNodesEnd: async (
            realmId: string,
            clientIds: readonly string[],
            tx: unknown
          ) => {
            expect([realmId, tx]).toEqual([REALM, TX]);
            this.writes.push(['lock for nodes', clientIds]);
          },
          createByAdmin: async (data: Record<string, unknown>, tx: unknown) => {
            expect(tx).toBe(TX);
            if (this.createError) throw this.createError;
            const created = row({ ...data, id: nextId() });
            this.clients.set(created.clientId, created);
            this.writes.push(['create', data]);
            return created;
          },
          updateByImport: async (
            realmId: string,
            id: string,
            data: Record<string, unknown>,
            tx: unknown
          ) => {
            expect([realmId, tx]).toEqual([REALM, TX]);
            const before = this.byId(id) as OAuthClientRecord;
            const updated = { ...before, ...data } as OAuthClientRecord;
            this.clients.set(updated.clientId, updated);
            this.writes.push([
              'update',
              { clientId: before.clientId, columns: data },
            ]);
            return updated;
          },
          delete: async (realmId: string, id: string, tx: unknown) => {
            expect([realmId, tx]).toEqual([REALM, TX]);
            const stored = this.byId(id) as OAuthClientRecord;
            this.clients.delete(stored.clientId);
            this.writes.push(['delete', stored.clientId]);
          },
        },
        // No client here holds a role as itself: `client-roles.test.ts` gives one.
        roles: { listOfClient: async () => [] },
        refreshTokens: {
          revokeAllForClient: async (
            id: string,
            reason: string,
            tx: unknown
          ) => {
            expect(tx).toBe(TX);
            this.writes.push(['revoke', { id, reason }]);
            return 3;
          },
        },
      } as unknown as ApplyPlanDependencies['repositories'],
      policyStore: {
        update: async (realmId, patch, options) => {
          expect([realmId, options.tx]).toEqual([REALM, TX]);
          if (options.expectedVersion !== this.version) {
            throw new Error('version conflict');
          }
          const changes = changesOf(patch as Record<string, unknown>).map(
            ([path, after]) => ({
              path,
              before: null,
              after: this.storedAfter ? this.storedAfter(path, after) : after,
              direction: 'neutral' as const,
              class: 'write' as const,
              effects: [],
              secret: false,
              environmentBound: false,
            })
          );
          await options.guard?.({
            realmId,
            version: this.version,
            before: this.policies,
            after: this.policies,
            diff: { changes, class: 'write', effects: [] },
          });
          for (const [path, value] of changesOf(
            patch as Record<string, unknown>
          )) {
            const [group, field] = path.split('.');
            assert.isDefined(group);
            assert.isDefined(field);
            this.policies[group] = { ...this.policies[group], [field]: value };
          }
          this.version += 1;
          this.writes.push(['policies', patch]);
          return {} as never;
        },
      },
      profileFields: async () => new Set<string>(),
      hashSecret: async (secret) => `hash:${secret}`,
      emit: async (tx, event, actor) => {
        expect([tx, actor]).toEqual([TX, ACTOR]);
        if ('userId' in event) throw new Error('No provider is deleted here');
        this.events.push(event);
      },
    };
  }

  apply(plan: ImportPlan, clientChecks?: ClientCheckContext) {
    return applyPlan(TX, plan, ACTOR, { ...this.dependencies(), clientChecks });
  }
}

describe('applyPlan (#531)', () => {
  it('gives the file it was exported to, once exported again, with what an agent type may do and who reports on agents (#1741)', async () => {
    const agentType = {
      isAgent: true,
      maxAgentMode: 'exec',
      grantTypes: ['authorization_code', 'refresh_token'],
      responseTypes: ['code'],
      tokenEndpointAuthMethod: 'private_key_jwt',
      jwksUri: 'https://agents.example.com/jwks.json',
      redirectUris: ['https://agents.example.com/callback'],
    };
    // As the admin API stores them: in the order an operator wrote.
    const source = new FakeRealm([
      row({
        ...agentType,
        clientId: 'lead',
        spawnAllowlist: ['reviewer', 'lead'],
        registeredRights: {
          linear: { actions: ['issues:read'] },
          github: {
            locations: [
              'https://git.example.com/b',
              'https://git.example.com/a',
            ],
            actions: ['pulls:write', 'contents:read'],
          },
        },
      }),
      row({ ...agentType, clientId: 'reviewer' }),
      row({
        clientId: 'notes-api',
        grantTypes: ['client_credentials'],
        eventAudiences: ['https://notes.example.com/b', 'urn:example:a'],
      }),
    ]);
    const exported = (realm: FakeRealm) =>
      serializeRealmFile(exportRealmFile(realm.state()));
    const first = exported(source);
    expect(JSON.parse(first)).toMatchObject({
      clients: [
        {
          client_id: 'lead',
          spawn_allowlist: ['lead', 'reviewer'],
          registered_rights: {
            github: {
              actions: ['contents:read', 'pulls:write'],
              locations: [
                'https://git.example.com/a',
                'https://git.example.com/b',
              ],
            },
            linear: { actions: ['issues:read'] },
          },
        },
        {
          client_id: 'notes-api',
          event_audiences: ['https://notes.example.com/b', 'urn:example:a'],
        },
        { client_id: 'reviewer' },
      ],
    });

    // Into the realm it came from it changes nothing, and into an empty one all of it.
    expect(source.plan(JSON.parse(first)).changes).toEqual([]);
    const target = new FakeRealm([]);
    await target.apply(target.plan(JSON.parse(first)), CLIENT_CHECKS);
    expect(exported(target)).toBe(first);
  });

  it('writes the policies, then each client in the plan order, and the realm then plans nothing', async () => {
    const realm = new FakeRealm([rowOf(APP), rowOf(WORKER)]);
    const file = {
      policies: { password: { minLength: 12 } },
      clients: [
        {
          ...APP,
          redirect_uris: [
            ...APP.redirect_uris,
            'https://app.example.com/other',
          ],
        },
        {
          client_id: 'billing',
          name: 'Billing',
          grant_types: ['client_credentials'],
          scopes: ['billing:read'],
          audience: ['https://api.example.com'],
          id_jag_targets: ['https://api.example.com'],
        },
      ],
    };
    const plan = realm.plan(file, true);
    expect(
      plan.changes.map(({ section, key, path, op }) => [section, key, path, op])
    ).toEqual([
      ['policies', null, 'password.minLength', 'update'],
      ['clients', 'app', 'redirect_uris', 'update'],
      ['clients', 'billing', '', 'create'],
      ['clients', 'worker', '', 'delete'],
    ]);

    const applied = await realm.apply(plan);

    expect(realm.writes.map(([what]) => what)).toEqual([
      'lock for nodes',
      'policies',
      'lock',
      'update',
      'create',
      'lock',
      'delete',
    ]);
    // Before every row: the deleted client may end nodes of Authority Trees (#1725).
    expect(realm.writes[0]?.[1]).toEqual(['worker']);
    expect(realm.writes[1]?.[1]).toEqual({ password: { minLength: 12 } });
    // Only the changed column is written.
    expect(realm.writes[3]?.[1]).toEqual({
      clientId: 'app',
      columns: {
        redirectUris: [
          'https://app.example.com/callback',
          'https://app.example.com/other',
        ],
      },
    });
    // The new client is the operator's, with the secret only its hash.
    const [secret] = applied.createdClientSecrets;
    assert.isDefined(secret);
    expect(applied.createdClientSecrets).toEqual([
      {
        id: realm.clients.get('billing')?.id,
        clientId: 'billing',
        clientSecret: secret.clientSecret,
      },
    ]);
    expect(secret.clientSecret).toMatch(/^[0-9a-f]{64}$/);
    expect(realm.writes[4]?.[1]).toMatchObject({
      realmId: REALM,
      clientId: 'billing',
      clientSecretHash: `hash:${secret.clientSecret}`,
      developerId: null,
      provisionedByOperator: true,
      enabled: true,
      suspended: false,
      audience: ['https://api.example.com'],
      idJagTargets: ['https://api.example.com'],
    });
    expect(realm.events.map(({ type, clientId }) => [type, clientId])).toEqual([
      ['urn:qauth:event:client.updated:v1-rc.0', 'app'],
      ['urn:qauth:event:client.created:v1-rc.0', 'billing'],
      ['urn:qauth:event:client.deleted:v1-rc.0', 'worker'],
    ]);
    // Named as clients.update names its fields.
    expect(realm.events[0]?.data).toEqual({ fields: ['redirectUris'] });

    // A second apply of the same file has nothing to do.
    const again = realm.plan(file, true);
    expect(again.changes).toEqual([]);
    expect(again.baseVersion).toBe(8);
  });

  it('locks the clients that may lose agent nodes together, before it writes one (#1725)', async () => {
    const agent = (client_id: string, max_agent_mode: string) => ({
      ...WORKER,
      client_id,
      is_agent: true,
      max_agent_mode,
    });
    const realm = new FakeRealm([]);
    await realm.apply(
      realm.plan({ clients: [agent('one', 'exec'), agent('two', 'exec')] })
    );
    expect(realm.writes.map(([what]) => what)).toEqual(['create', 'create']);
    realm.writes.length = 0;

    await realm.apply(
      realm.plan({
        clients: [
          agent('one', 'readonly'),
          // Left out: no agent any more, and no mode.
          { ...WORKER, client_id: 'two' },
        ],
      })
    );

    expect(realm.writes[0]).toEqual(['lock for nodes', ['one', 'two']]);
    expect(realm.writes.map(([what]) => what)).toEqual([
      'lock for nodes',
      'lock',
      'update',
      'lock',
      'update',
    ]);
  });

  it('gives a client that authenticates without a secret none, and a hash nobody holds', async () => {
    const realm = new FakeRealm([]);
    const applied = await realm.apply(realm.plan({ clients: [WORKER] }));

    expect(applied.createdClientSecrets).toEqual([]);
    const created = realm.writes.find(
      ([what]) => what === 'create'
    )?.[1] as Record<string, unknown>;
    expect(created['clientSecretHash']).toMatch(/^hash:[0-9a-f]{64}$/);
    expect(created).toMatchObject({
      tokenEndpointAuthMethod: 'private_key_jwt',
    });
    expect(realm.plan({ clients: [WORKER] }).changes).toEqual([]);
  });

  it('creates a client the file lists as suspended so, and never moves the suspension of one it holds', async () => {
    const suspended = { ...WORKER, suspended: true };
    const realm = new FakeRealm([]);
    await realm.apply(realm.plan({ clients: [suspended] }));
    const created = realm.writes.find(([what]) => what === 'create')?.[1];
    expect(created).toMatchObject({
      suspended: true,
      suspendedAt: expect.any(Number),
    });
    // An import neither lifts a suspension nor puts one in place.
    expect(realm.plan({ clients: [WORKER] }).changes).toEqual([]);
    const active = new FakeRealm([]);
    await active.apply(active.plan({ clients: [WORKER] }));
    expect(active.plan({ clients: [suspended] }).changes).toEqual([]);
  });

  it('writes the members only a realm file carries and reads them back as written', async () => {
    const entry = {
      ...APP,
      description: 'The customer app',
      post_logout_redirect_uris: ['https://app.example.com/bye'],
      backchannel_logout_uri: 'https://app.example.com/logout',
      backchannel_logout_session_required: true,
      webauthn_allowed_origins: ['https://app.example.com'],
      hosted_flows: ['register'],
      registration_challenge: true,
      // The allowlist needs the developer API's audience (#656).
      audience: ['urn:qauth:aud:developer:v1-rc.1'],
      management_api_access: true,
      dpop_bound_access_tokens: true,
      environment: 'staging',
    };
    const realm = new FakeRealm([]);
    await realm.apply(realm.plan({ clients: [entry] }));

    expect(realm.writes.find(([what]) => what === 'create')?.[1]).toMatchObject(
      {
        backchannelLogoutUri: 'https://app.example.com/logout',
        backchannelLogoutUriSource: 'admin',
        webauthnAllowedOrigins: ['https://app.example.com'],
        hostedFlows: ['register'],
        registrationChallenge: true,
        audience: ['urn:qauth:aud:developer:v1-rc.1'],
        managementApiAccess: true,
        environment: 'staging',
      }
    );
    expect(realm.plan({ clients: [entry] }).changes).toEqual([]);
  });

  it('refuses a client that moved since the plan, before writing it', async () => {
    const realm = new FakeRealm([rowOf(APP)]);
    const plan = realm.plan({ clients: [{ ...APP, name: 'Renamed' }] });
    const stored = realm.clients.get('app') as OAuthClientRecord;
    realm.clients.set('app', { ...stored, name: 'Changed meanwhile' });

    await expect(realm.apply(plan)).rejects.toBeInstanceOf(PlanChangedError);
    expect(realm.writes.map(([what]) => what)).toEqual(['lock']);
  });

  it('refuses a client whose other members moved so that a change needs more than planned', async () => {
    const realm = new FakeRealm([rowOf(APP)]);
    // A rename is a write while the client holds no admin scope.
    const plan = realm.plan({ clients: [{ ...APP, name: 'Renamed' }] });
    expect(plan.changes.map((change) => change.class)).toEqual(['write']);
    const stored = realm.clients.get('app') as OAuthClientRecord;
    realm.clients.set('app', {
      ...stored,
      scopes: [...stored.scopes, 'qauth:admin:security'],
    });

    await expect(realm.apply(plan)).rejects.toThrow('the client app changed');
    expect(realm.writes.map(([what]) => what)).toEqual(['lock']);
  });

  it('refuses a changed client that fails the checks clients.update makes as it will be stored, before writing it', async () => {
    // The client's own lifetime is no realm-file member, so the file cannot
    // show it: moved to production, the client would keep two hours, longer
    // than the realm's 15 minutes for production.
    const realm = new FakeRealm([
      rowOf(APP, {
        environment: 'development',
        accessTokenLifespanSeconds: 7200,
      }),
    ]);
    const plan = realm.plan({
      clients: [{ ...APP, environment: 'production' }],
    });
    expect(plan.changes.map((change) => change.path)).toEqual(['environment']);

    await expect(realm.apply(plan, CLIENT_CHECKS)).rejects.toThrow(
      "The client app fails the checks clients.update makes: accessTokenLifespanSeconds is longer than the realm's access token lifetime for this environment, 900 seconds"
    );
    await expect(realm.apply(plan, CLIENT_CHECKS)).rejects.toBeInstanceOf(
      ImportApplyError
    );
    expect(realm.writes.map(([what]) => what)).toEqual(['lock', 'lock']);

    // Within the production lifetime the same plan applies.
    const stored = realm.clients.get('app') as OAuthClientRecord;
    realm.clients.set('app', { ...stored, accessTokenLifespanSeconds: 600 });
    await realm.apply(plan, CLIENT_CHECKS);
    expect(realm.clients.get('app')?.environment).toBe('production');
  });

  it('stores a client’s own sign-in policy, and refuses one looser than the realm’s (#1511)', async () => {
    const realm = new FakeRealm([rowOf(APP)]);
    const strict = { mfa: 'required', step_up: { fresh_sign_in_seconds: 60 } };
    await realm.apply(
      realm.plan({ clients: [{ ...APP, sign_in_policy: strict }] }),
      CLIENT_CHECKS
    );
    expect(realm.clients.get('app')?.signInPolicy).toEqual({
      methods: null,
      mfa: 'required',
      passkeyFirst: null,
      stepUp: { freshSignInSeconds: 60 },
    });
    expect(
      realm.plan({ clients: [{ ...APP, sign_in_policy: strict }] }).changes
    ).toEqual([]);

    const looser = realm.plan({
      clients: [{ ...APP, sign_in_policy: { mfa: 'off' } }],
    });
    await expect(realm.apply(looser, CLIENT_CHECKS)).rejects.toThrow(
      'The client app fails the checks clients.update makes: signInPolicy.mfa asks for less MFA than the realm does'
    );

    // An entry without one drops it, a change the plan shows as loosening.
    const dropped = realm.plan({ clients: [APP] });
    expect(dropped.changes).toMatchObject([
      {
        path: 'sign_in_policy',
        after: null,
        direction: 'loosening',
        effects: ['credential-path'],
      },
    ]);
    await realm.apply(dropped, CLIENT_CHECKS);
    expect(realm.clients.get('app')?.signInPolicy).toBeNull();
  });

  it('refuses an ID-token algorithm the realm does not sign with, as clients.update does (#1241)', async () => {
    const realm = new FakeRealm([rowOf(APP)]);
    const refused = realm.plan({
      clients: [{ ...APP, id_token_signed_response_alg: 'ML-DSA-87' }],
    });
    expect(refused.changes.map((change) => change.path)).toEqual([
      'id_token_signed_response_alg',
    ]);
    await expect(realm.apply(refused, CLIENT_CHECKS)).rejects.toThrow(
      'The client app fails the checks clients.update makes: idTokenSignedResponseAlg must be one of the algorithms this realm signs ID tokens with: EdDSA, ML-DSA-65'
    );

    const accepted = realm.plan({
      clients: [{ ...APP, id_token_signed_response_alg: 'ML-DSA-65' }],
    });
    await realm.apply(accepted, CLIENT_CHECKS);
    expect(realm.clients.get('app')?.idTokenSignedResponseAlg).toBe(
      'ML-DSA-65'
    );
  });

  it('leaves the checks of clients.update to the caller that gives them: a host tool gives none', async () => {
    const realm = new FakeRealm([
      rowOf(APP, {
        environment: 'development',
        accessTokenLifespanSeconds: 7200,
      }),
    ]);
    await realm.apply(
      realm.plan({ clients: [{ ...APP, environment: 'production' }] })
    );
    expect(realm.clients.get('app')?.environment).toBe('production');
  });

  it('refuses a client the plan deletes that moved, and one that is gone', async () => {
    const realm = new FakeRealm([rowOf(APP)]);
    const plan = realm.plan({ clients: [] }, true);
    const stored = realm.clients.get('app') as OAuthClientRecord;
    realm.clients.set('app', { ...stored, scopes: ['openid'] });
    await expect(realm.apply(plan)).rejects.toBeInstanceOf(PlanChangedError);

    realm.clients.delete('app');
    await expect(realm.apply(plan)).rejects.toThrow('the client app is gone');
    expect(realm.writes.filter(([what]) => what === 'delete')).toEqual([]);
  });

  it('answers a client created meanwhile under the same client_id as a changed plan', async () => {
    const realm = new FakeRealm([]);
    realm.createError = new UniqueConstraintError(
      'oauth_clients_realm_id_client_id_unique'
    );
    await expect(
      realm.apply(realm.plan({ clients: [APP] }))
    ).rejects.toBeInstanceOf(PlanChangedError);
  });

  it('writes the policies at the base version, and only what the plan says', async () => {
    const realm = new FakeRealm([]);
    const plan = realm.plan({ policies: { password: { minLength: 12 } } });

    realm.storedAfter = (_path, after) => (after as number) + 1;
    await expect(realm.apply(plan)).rejects.toBeInstanceOf(PlanChangedError);
    expect(realm.writes).toEqual([]);

    realm.storedAfter = undefined;
    realm.version += 1;
    await expect(realm.apply(plan)).rejects.toThrow('version conflict');
  });

  it('never sets a secret, nor writes a URL with credentials or an item it cannot name', async () => {
    const realm = new FakeRealm([rowOf(APP)]);
    const base = realm.plan({ policies: { password: { minLength: 12 } } });
    const change = defined(base.changes[0]);

    for (const [edited, message] of [
      [{ ...change, secret: true }, 'sets a secret'],
      [{ ...change, path: 'password.__proto__' }, 'names no policy field'],
      [
        { ...change, after: 'https://user:pass@example.com' },
        'user name or password',
      ],
    ] as const) {
      await expect(realm.apply({ ...base, changes: [edited] })).rejects.toThrow(
        message
      );
    }

    const update = realm.plan({ clients: [{ ...APP, name: 'Renamed' }] });
    await expect(
      realm.apply({
        ...update,
        changes: [
          { ...defined(update.changes[0]), path: 'client_secret_hash' },
        ],
      })
    ).rejects.toBeInstanceOf(ImportApplyError);
    expect(realm.writes.filter(([what]) => what !== 'lock')).toEqual([]);
  });

  it('revokes the refresh tokens of a client whose first-party profile it removes', async () => {
    const trusted = {
      client_id: 'shop',
      name: 'Shop',
      grant_types: ['authorization_code'],
      redirect_uris: ['https://shop.example.com/callback'],
      token_endpoint_auth_method: 'private_key_jwt',
      jwks_uri: 'https://shop.example.com/jwks.json',
      first_party_profile: 'web_redirect',
      first_party_reason: 'The operator runs the shop',
    };
    const stored = rowOf(trusted, {
      firstPartyProfile: 'web_redirect',
      firstPartyReason: 'The operator runs the shop',
    });
    const realm = new FakeRealm([stored]);
    const plain = Object.fromEntries(
      Object.entries(trusted).filter(
        ([member]) => !member.startsWith('first_party_')
      )
    );
    await realm.apply(realm.plan({ clients: [plain] }));

    expect(realm.writes).toContainEqual([
      'revoke',
      { id: stored.id, reason: 'first_party_profile_removed' },
    ]);
    expect(realm.events).toContainEqual({
      type: 'urn:qauth:event:client.first_party_changed:v1-rc.0',
      clientId: 'shop',
      data: { from: 'web_redirect', to: null, revokedTokenCount: 3 },
    });
    expect(realm.plan({ clients: [plain] }).changes).toEqual([]);
  });

  // ADR-017 question 24 (#716): a deviation from FiPA §9.5, recorded with the
  // operator's written reason.
  it('records a native_backend client whose DPoP binding it switches off', async () => {
    const backend = {
      client_id: 'notes-backend',
      name: 'Notes',
      grant_types: ['authorization_code'],
      redirect_uris: ['com.example.notes:/callback'],
      token_endpoint_auth_method: 'private_key_jwt',
      jwks_uri: 'https://notes.example.com/jwks.json',
      first_party_profile: 'native_backend',
      first_party_policy: { flows: ['login'] },
      first_party_reason: 'The operator ships the app',
    };
    const created = new FakeRealm([]);
    await created.apply(created.plan({ clients: [backend] }));
    const policy = { flows: ['login'], pkceRequired: true };
    expect(created.events).toContainEqual({
      type: 'urn:qauth:event:client.first_party_changed:v1-rc.0',
      clientId: 'notes-backend',
      data: expect.objectContaining({ ...policy, dpopBound: true }),
    });

    const stored = rowOf(backend, {
      firstPartyProfile: 'native_backend',
      firstPartyPolicy: {
        flows: ['login'],
        email_code_after_password: false,
        pkce_required: true,
      },
      firstPartyReason: 'The operator ships the app',
      dpopBoundAccessTokens: true,
    });
    const realm = new FakeRealm([stored]);
    expect(realm.plan({ clients: [backend] }).changes).toEqual([]);
    await realm.apply(
      realm.plan({ clients: [{ ...backend, dpop_bound_access_tokens: false }] })
    );
    expect(realm.events).toContainEqual({
      type: 'urn:qauth:event:client.first_party_changed:v1-rc.0',
      clientId: 'notes-backend',
      data: expect.objectContaining({
        from: 'native_backend',
        to: 'native_backend',
        dpopBound: false,
        writtenReason: 'The operator ships the app',
      }),
    });
  });

  it('plans the DPoP a client declines as it becomes native_backend, though the value stays false (#716)', async () => {
    const plain = {
      client_id: 'notes-backend',
      name: 'Notes',
      grant_types: ['authorization_code'],
      redirect_uris: ['com.example.notes:/callback'],
      token_endpoint_auth_method: 'private_key_jwt',
      jwks_uri: 'https://notes.example.com/jwks.json',
    };
    const declined = {
      ...plain,
      first_party_profile: 'native_backend',
      first_party_policy: { flows: ['login'] },
      first_party_reason: 'The operator ships the app',
      dpop_bound_access_tokens: false,
    };
    const realm = new FakeRealm([rowOf(plain)]);
    const plan = realm.plan({ clients: [declined] });
    expect(
      plan.changes.find(({ path }) => path === 'dpop_bound_access_tokens')
    ).toMatchObject({
      before: false,
      after: false,
      direction: 'loosening',
      class: 'security',
      effects: ['posture-loosening'],
    });

    await realm.apply(plan);
    const updated = realm.events.find(({ type }) =>
      type.includes(':client.updated:')
    );
    expect(updated?.data).toMatchObject({
      fields: expect.not.arrayContaining(['dpopBoundAccessTokens']),
    });
    expect(realm.plan({ clients: [declined] }).changes).toEqual([]);
  });

  it('applies nothing for an empty plan', async () => {
    const realm = new FakeRealm([rowOf(APP)]);
    const applied = await realm.apply(realm.plan({ clients: [APP] }));
    expect(applied).toEqual({ createdClientSecrets: [] });
    expect(realm.writes).toEqual([]);
    expect(realm.events).toEqual([]);
  });
});
