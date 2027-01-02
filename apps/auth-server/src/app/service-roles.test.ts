/**
 * THE SERVICE ROLES (#495): what each role loads, and what a process without
 * the signer refuses.
 */
import {
  databasePlugin,
  hasRepository,
  REPOSITORY_NAMES,
  type RepositoryName,
} from '@qauth-labs/fastify-plugin-db';
import { internalListenerEnvSchema } from '@qauth-labs/server-config';
import Fastify, { type FastifyInstance } from 'fastify';
import { describe, expect, it } from 'vitest';

import { createUnavailableSigner } from './helpers/unavailable-signer';
import { SERVER_JOBS, serverJobs } from './jobs';
import {
  bootsDefaultRealm,
  checkServiceRoles,
  describeServiceRoles,
  internalListenerPlan,
  isKeyMaterialVariable,
  isLoopbackHost,
  isSingleProcess,
  pluginsFor,
  repositoriesFor,
  routeRolesProblem,
  servesApiDocs,
  servesInternalListener,
  SERVICE_ROLE_NAMES,
  ServiceRoleBootError,
  type ServiceRoleSettings,
  signerClientTlsFiles,
  signerServerSan,
} from './service-roles';

/** INTERNAL_PEER_ROLES as the configuration reads it. */
const PEER_ROLES = internalListenerEnvSchema.parse({
  INTERNAL_PEER_ROLES: JSON.stringify({ 'spiffe://qauth.test/web': 'web' }),
}).INTERNAL_PEER_ROLES;

/** INTERNAL_PEER_ROLES naming a metrics scraper only (#500). */
const METRICS_PEERS = internalListenerEnvSchema.parse({
  INTERNAL_PEER_ROLES: JSON.stringify({
    'spiffe://qauth.test/prometheus': 'metrics',
  }),
}).INTERNAL_PEER_ROLES;

/**
 * The settings of a process with `roles` that reaches the signer service, and
 * serves its metrics to a scraper on the internal listener (#500).
 */
function splitSettings(
  roles: ServiceRoleSettings['SERVICE_ROLES']
): ServiceRoleSettings {
  return {
    SERVICE_ROLES: roles,
    SIGNER_URL: 'https://signer.internal:3443',
    INTERNAL_TLS_CERT_PATH: '/run/secrets/internal.crt',
    INTERNAL_TLS_KEY_PATH: '/run/secrets/internal.key',
    INTERNAL_TLS_CA_PATH: '/run/secrets/internal-ca.crt',
    INTERNAL_PEER_ROLES: METRICS_PEERS,
  };
}

/** A split process holding the signer, with its internal listener's mutual TLS. */
function signerSettings(
  roles: ServiceRoleSettings['SERVICE_ROLES']
): ServiceRoleSettings {
  return {
    SERVICE_ROLES: roles,
    INTERNAL_TLS_CERT_PATH: '/run/secrets/signer.crt',
    INTERNAL_TLS_KEY_PATH: '/run/secrets/signer.key',
    INTERNAL_TLS_CA_PATH: '/run/secrets/internal-ca.crt',
    INTERNAL_PEER_ROLES: PEER_ROLES,
  };
}

describe('the route-to-role check', () => {
  const route = { method: 'GET', url: '/oauth/example' };

  it('passes a route that names a role of the process', () => {
    expect(
      routeRolesProblem(
        { ...route, config: { serviceRoles: ['api'] } },
        SERVICE_ROLE_NAMES
      )
    ).toBeUndefined();
    expect(
      routeRolesProblem(
        { ...route, config: { serviceRoles: ['web', 'api'] } },
        ['api']
      )
    ).toBeUndefined();
    expect(
      routeRolesProblem(
        { ...route, config: { serviceRoles: SERVICE_ROLE_NAMES } },
        ['signer']
      )
    ).toBe(undefined);
  });

  it('fails a route whose roles the process does not hold, naming them', () => {
    const problem = routeRolesProblem(
      { ...route, config: { serviceRoles: ['admin'] } },
      ['web']
    );
    expect(problem).toContain('GET /oauth/example');
    expect(problem).toContain('belongs to admin');
    expect(problem).toContain('SERVICE_ROLES=web');
  });

  it('fails a route with no role, and names the route and the manifest', () => {
    for (const config of [undefined, {}, { serviceRoles: undefined }]) {
      const problem = routeRolesProblem(
        { ...route, config },
        SERVICE_ROLE_NAMES
      );
      expect(problem).toContain('GET /oauth/example');
      expect(problem).toContain('route-manifest.ts');
    }
  });

  it('fails an empty or unknown role list', () => {
    expect(
      routeRolesProblem(
        { ...route, config: { serviceRoles: [] } },
        SERVICE_ROLE_NAMES
      )
    ).toContain('GET /oauth/example');
    expect(
      routeRolesProblem(
        { ...route, config: { serviceRoles: ['frontend'] } },
        SERVICE_ROLE_NAMES
      )
    ).toContain('no known service role');
    expect(
      routeRolesProblem(
        { ...route, config: { serviceRoles: 'api' } },
        SERVICE_ROLE_NAMES
      )
    ).toBeDefined();
  });
});

describe('what each role loads (the boot-time list)', () => {
  /**
   * The repositories no process builds: nothing reads them. Custom admin
   * roles are read only through the grants until the admin API's role routes
   * ship (#679).
   */
  const UNUSED: readonly RepositoryName[] = [
    'auditLogs',
    // No route reads an agent's picture or its bindings yet (#1654).
    'agentAvatars',
    'agentBindings',
  ];

  it('builds every repository but the unused ones in a single process', () => {
    expect(repositoriesFor(SERVICE_ROLE_NAMES)).toEqual(
      REPOSITORY_NAMES.filter((name) => !UNUSED.includes(name))
    );
  });

  it('gives signer the realms the resolver reads, their published keys, their secrets and the event store', () => {
    // The secrets for the boot's seed of the default realm (#529), which only
    // a process that can encrypt runs, and the events the key rotation job
    // writes for its steps (#542).
    expect(repositoriesFor(['signer'])).toEqual([
      'realms',
      'events',
      'realmPublicKeys',
      'realmSecrets',
      // The node list every process registers in (#499).
      'deploymentNodes',
      // The webhook secret rotations whose overlap the signer ends (#537).
      'webhookSubscriptions',
    ]);
    expect([...pluginsFor(['signer'])]).toEqual([]);
  });

  it("gives admin what the admin listener's pipeline reads and writes (#511, #512)", () => {
    expect(repositoriesFor(['admin'])).toEqual([
      'users',
      'realms',
      // The client operations (#632), and the refresh tokens a removed
      // first-party profile revokes.
      'oauthClients',
      // A client's secrets, which the client operations add and retire (#606).
      'oauthClientSecrets',
      // A client's logo, which the client logo operations store (#1511).
      'oauthClientLogos',
      // An account's consents, listed, revoked and exported (#699).
      'oauthConsents',
      'refreshTokens',
      // A disabled account's codes are spent (#1322), as a suspended client's are.
      'authorizationCodes',
      // An operator's verification of an account (#1052) reads its
      // credentials and records `user.verified`.
      'userCredentials',
      // The read of an account shows its attributes (#1322).
      'userAttributes',
      // An account's required actions, listed, added and cleared, and the
      // bulk jobs over a group's members (#700).
      'userRequiredActions',
      // The read of an account shows its recovery codes, which an admin
      // removes (#1323).
      'userRecoveryCodes',
      'events',
      // An admin's deletion of an account ends its sessions first (#681).
      'sessions',
      'adminGrants',
      'adminAuditLog',
      // The operator-realm split enrols the new operator realm's first admin (#694).
      'adminEnrolments',
      'adminApprovals',
      // How many agents a change of a client ends (#1725), and the trees a
      // withdrawn consent ends (#1736).
      'agentTokenLedger',
      // Whether an account an admin deletes owns an agent (#1664).
      'agents',
      'realmPublicKeys',
      'realmSecrets',
      // The realm-wide sign-outs an admin or a key retirement starts (#1510).
      'realmSessionRevocations',
      // The plugin operations (#600).
      'realmAuthMethodPlugins',
      // A realm's brand logos (#695).
      'realmBrandLogos',
      // An admin's unlink of an upstream identity names its provider (#1323).
      'realmUpstreamProviders',
      'deploymentNodes',
      // The resource server operations (#1087).
      'protectedResources',
      // The scope catalog operations (#702).
      'realmScopes',
      // The role and group operations (#1324).
      'roles',
      'groups',
      // The token mapper operations (#704).
      'tokenMappers',
      // The identity-provider mapper operations (#713).
      'upstreamProviderMappers',
      // The icons the upstream provider operations store (#714).
      'upstreamProviderIcons',
      // Whether a caller, or a would-be approver, is a service account (#522).
      'serviceAccounts',
      // The webhook subscription operations (#537).
      'webhookSubscriptions',
    ]);
    // The token guard verifies with the JWT plugin, which reads `fastify.dpop`;
    // a client the admin API registers gets its secret hashed (#632); a
    // webhook subscription's URL is checked through the egress client (#537).
    // The mail sender mails an invited account its set-up link (#1322).
    expect([...pluginsFor(['admin'])]).toEqual([
      'dpop',
      'jwt',
      'password',
      'email',
      'egress',
    ]);
  });

  it('gives delivery the event store, the SSF streams, the back-channel logout clients and the webhook destinations, and no identity data', () => {
    expect(repositoriesFor(['delivery'])).toEqual([
      'realms',
      'events',
      'eventDeliveries',
      'eventRetention',
      'ssfStreams',
      'ssfPollSets',
      'backchannelLogoutClients',
      'webhookDestinations',
      'realmPublicKeys',
      'deploymentNodes',
    ]);
    // The egress client, with the deployment's allowlist, for the logout
    // tokens' POSTs (#624).
    expect([...pluginsFor(['delivery'])]).toEqual([
      'ssf',
      'eventDelivery',
      'egress',
    ]);
  });

  it('keeps the API-only stores out of web', () => {
    const web = repositoriesFor(['web']);
    for (const name of [
      'apiKeys',
      'eventDeliveries',
      'eventRetention',
      'ssfStreams',
      'ssfPollSets',
    ] as const) {
      expect(web).not.toContain(name);
    }
    expect(web).toContain('sessions');
    // It mails the hosted pages' codes, so its sender reads the realm's mail
    // secret (#529): without it, no split deployment can sign anyone up (#711).
    expect(web).toContain('realmSecrets');
    // That mail carries the realm's logo, as the api role's does (#693).
    expect(web).toContain('realmBrandLogos');
    expect(repositoriesFor(['api'])).toContain('realmBrandLogos');
    // No web route reads an access token since the authorization endpoint's
    // Bearer path was retired (#524). The end-session endpoint verifies an
    // id_token_hint with the realm's token keys (#675), so web holds `jwt`.
    expect([...pluginsFor(['web'])]).toEqual([
      'dpop',
      'jwt',
      'password',
      'federation',
      'email',
      'sessions',
      'egress',
      'breachedPasswords',
    ]);
  });

  it('keeps the delivery state out of api, which purges the expired rows', () => {
    const api = repositoriesFor(['api']);
    for (const name of ['eventDeliveries', 'eventRetention'] as const) {
      expect(api).not.toContain(name);
    }
    for (const name of [
      'authorizationCodes',
      'refreshTokens',
      'emailVerificationTokens',
      'oid4vpRequestStates',
      'agentTokenLedger',
      'agentActions',
    ] as const) {
      expect(api).toContain(name);
    }
    expect(pluginsFor(['api']).has('eventDelivery')).toBe(false);
    expect(pluginsFor(['api']).has('pkce')).toBe(true);
  });

  it('loads the failure ladder plugin where a password is checked outside the engine, and nowhere else (#615)', () => {
    // The account API's password change is the one place left (#711): the
    // sign-in engine web runs has the ladder of its own.
    for (const role of SERVICE_ROLE_NAMES) {
      expect(pluginsFor([role]).has('failureLadder'), role).toBe(
        role === 'api'
      );
    }
    // Its hard action writes the password's disabled mark, in the repository
    // the route it serves reads anyway.
    expect(repositoriesFor(['api'])).toContain('userCredentials');
  });

  it('loads the DPoP plugin wherever the JWT plugin loads', () => {
    for (const role of SERVICE_ROLE_NAMES) {
      const plugins = pluginsFor([role]);
      if (plugins.has('jwt')) expect(plugins.has('dpop'), role).toBe(true);
    }
  });

  it('builds the registered resources wherever the JWT plugin loads, which asks them of a plain ML-DSA token (#1850)', () => {
    for (const role of SERVICE_ROLE_NAMES) {
      if (pluginsFor([role]).has('jwt'))
        expect(repositoriesFor([role]), role).toContain('protectedResources');
    }
  });

  it('writes all for every role and the list otherwise', () => {
    expect(describeServiceRoles(SERVICE_ROLE_NAMES)).toBe('all');
    expect(describeServiceRoles(['web', 'api'])).toBe('web,api');
  });
});

describe('the jobs of each role', () => {
  it('places purge-expired, the SSF subject sweep, the expiry of poll streams’ SETs, the purge of the agent token ledger, the repair of the denylist from it, the events of its ends and the sweep of the account approvals on api, event retention on delivery, the approval expiry, the approval purge and the realm sign-out on admin, the interaction sweep and the session expiry and purge on web, and the key rotation and the webhook secret overlap on signer', () => {
    expect(
      Object.fromEntries(SERVER_JOBS.map((job) => [job.name, job.role]))
    ).toEqual({
      'purge-expired': 'api',
      'event-retention': 'delivery',
      'ssf-subject-sweep': 'api',
      'ssf-poll-set-expiry': 'api',
      'agent-ledger-purge': 'api',
      'agent-denylist-repair': 'api',
      'agent-end-announcement': 'api',
      'approval-expiry': 'admin',
      'approval-purge': 'admin',
      'account-approval-sweep': 'api',
      'realm-sign-out': 'admin',
      'interaction-expiry': 'web',
      'session-expiry': 'web',
      'session-purge': 'web',
      'key-rotation': 'signer',
      'webhook-secret-overlap': 'signer',
    });
  });

  it('registers the session service wherever the session jobs run', () => {
    expect(pluginsFor(['web']).has('sessions')).toBe(true);
  });

  it('builds only the jobs of the roles it is given', () => {
    // A process without the event retention repository: building the
    // retention job would read it and throw.
    const fastify = {
      repositories: new Proxy(
        {},
        {
          get(_target, name) {
            throw new Error(`read ${String(name)}`);
          },
        }
      ),
      metrics: {},
    } as unknown as FastifyInstance;
    expect(serverJobs(fastify, {}, [])).toEqual([]);
    // The approval jobs read their repository only when they run.
    expect(serverJobs(fastify, {}, ['admin']).map((job) => job.name)).toEqual([
      'approval-expiry',
      'approval-purge',
      'realm-sign-out',
    ]);
    // The key rotation writes its audit events, and runs through the signer
    // plugin's scheduled rotation, which a process without it lacks (#542).
    expect(() => serverJobs(fastify, {}, ['signer'])).toThrow('read events');
    const withAudit = {
      repositories: { events: {}, realms: {} },
      metrics: {},
    } as unknown as FastifyInstance;
    expect(() => serverJobs(withAudit, {}, ['signer'])).toThrow(
      'fastify.keyRotation'
    );
    const withRotation = {
      ...withAudit,
      keyRotation: { run: async () => undefined },
    };
    // The webhook secret overlap job (#537) runs through the signer plugin's
    // webhook secrets too, and refuses to be built without them.
    expect(() =>
      serverJobs(
        {
          ...withRotation,
          repositories: { ...withAudit.repositories, webhookSubscriptions: {} },
        } as unknown as FastifyInstance,
        {},
        ['signer']
      )
    ).toThrow('fastify.webhookSecrets');
    const withWebhookSecrets = {
      ...withRotation,
      repositories: { ...withAudit.repositories, webhookSubscriptions: {} },
      webhookSecrets: { endOverlap: async () => null },
      db: {},
    };
    expect(
      serverJobs(withWebhookSecrets as unknown as FastifyInstance, {}, [
        'signer',
      ]).map((job) => job.name)
    ).toEqual(['key-rotation', 'webhook-secret-overlap']);
    // The session jobs read no repository: they run through the session
    // service, and refuse to be built without it.
    const withEvents = {
      repositories: { events: {} },
      redis: {},
      metrics: {},
    } as unknown as FastifyInstance;
    expect(() => serverJobs(withEvents, {}, ['web'])).toThrow(
      'fastify.sessionService'
    );
    const withSessions = {
      ...withEvents,
      sessionService: {},
    } as unknown as FastifyInstance;
    expect(
      serverJobs(withSessions, {}, ['web']).map((job) => job.name)
    ).toEqual(['interaction-expiry', 'session-expiry', 'session-purge']);
    expect(serverJobs(fastify, {}, ['api']).map((job) => job.name)).toEqual([
      'purge-expired',
      'ssf-subject-sweep',
      'ssf-poll-set-expiry',
      'agent-ledger-purge',
      'agent-denylist-repair',
      'agent-end-announcement',
      'account-approval-sweep',
    ]);
    expect(() => serverJobs(fastify, {}, ['delivery'])).toThrow(
      'read eventRetention'
    );
    expect(() => serverJobs(fastify, {}, ['web'])).toThrow('read events');
  });
});

describe('bootsDefaultRealm', () => {
  it('runs the default realm boot on every process but a delivery-only one (#498)', () => {
    expect(bootsDefaultRealm(SERVICE_ROLE_NAMES)).toBe(true);
    for (const role of ['web', 'api', 'admin', 'signer'] as const) {
      expect(bootsDefaultRealm([role]), role).toBe(true);
      expect(bootsDefaultRealm([role, 'delivery']), role).toBe(true);
    }
    expect(bootsDefaultRealm(['delivery'])).toBe(false);
  });
});

describe('servesApiDocs', () => {
  it('serves /docs only on a process holding api, and only with ENABLE_SWAGGER', () => {
    expect(servesApiDocs(SERVICE_ROLE_NAMES, true)).toBe(true);
    expect(servesApiDocs(['web', 'api'], true)).toBe(true);
    for (const role of ['web', 'admin', 'signer', 'delivery'] as const) {
      expect(servesApiDocs([role], true), role).toBe(false);
    }
    expect(servesApiDocs(SERVICE_ROLE_NAMES, false)).toBe(false);
  });
});

describe('isKeyMaterialVariable', () => {
  it.each([
    ['KEK', 'a2V5'],
    ['KEK_PATH', '/run/secrets/kek'],
    ['KEK_PREVIOUS', 'a2V5'],
    ['KEK_PREVIOUS_PATH', '/run/secrets/kek-previous'],
    ['KEK_PROVIDER', 'cloud-kms'],
    ['KEK_CLOUD_KMS_KEY_ID', 'key-1'],
    // The Vault adapter's settings (#876): its address names where the KEK
    // lives, its credentials unwrap it.
    ['KEK_PROVIDER', 'vault'],
    ['KEK_VAULT_ADDR', 'https://vault.internal:8200'],
    ['KEK_VAULT_TOKEN_FILE', '/run/secrets/vault-token'],
    ['KEK_VAULT_ROLE_ID', 'role-1'],
    ['KEK_VAULT_SECRET_ID_FILE', '/run/secrets/vault-secret-id'],
    ['JWT_PRIVATE_KEY', 'pem'],
    ['JWT_PRIVATE_KEY_PATH', '/run/secrets/ed25519.pem'],
    ['JWT_RS256_PRIVATE_KEY', 'pem'],
    ['JWT_RS256_PRIVATE_KEY_PATH', '/run/secrets/rs256.pem'],
    ['JWT_MLDSA_PRIVATE_KEY', 'seed'],
    ['JWT_MLDSA_PRIVATE_KEY_PATH', '/run/secrets/mldsa'],
    ['OID4VP_VERIFIER_SIGNING_KEY', 'pem'],
    ['OID4VP_VERIFIER_SIGNING_KEY_PATH', '/run/secrets/verifier.pem'],
  ])('counts %s as key material', (name, value) => {
    expect(isKeyMaterialVariable(name, value)).toBe(true);
  });

  it.each([
    ['KEK_PROVIDER', 'local'],
    ['KEK', ''],
    ['JWT_PRIVATE_KEY', '   '],
    ['JWT_PUBLIC_KEY', 'pem'],
    ['JWT_RS256_PUBLIC_KEY', 'pem'],
    ['JWT_RS256_KID', 'rs-1'],
    ['JWT_MLDSA_KID', 'ml-1'],
    ['OID4VP_VERIFIER_CERTIFICATE_CHAIN', 'pem'],
    ['SESSION_COOKIE_SECRET', 'secret'],
    ['KEKS', 'x'],
    ['EGRESS_ALLOWLIST_PATH', '/etc/qauth/egress.json'],
  ])('does not count %s=%j', (name, value) => {
    expect(isKeyMaterialVariable(name, value)).toBe(false);
  });
});

describe('checkServiceRoles', () => {
  it('accepts a single process as it is, key variables included', () => {
    expect(
      checkServiceRoles(
        { SERVICE_ROLES: SERVICE_ROLE_NAMES },
        { KEK: 'a2V5', JWT_PRIVATE_KEY: 'p' }
      )
    ).toEqual({ problems: [], warnings: [] });
  });

  it('warns that a process with the signer ignores SIGNER_URL and SIGNER_SAN', () => {
    const check = checkServiceRoles(
      {
        ...signerSettings(['api', 'signer']),
        SIGNER_URL: 'https://signer.internal',
        SIGNER_SAN: 'spiffe://qauth.test/signer',
      },
      {}
    );
    expect(check.problems).toEqual([]);
    expect(check.warnings.map((warning) => warning.variable)).toEqual([
      'SIGNER_URL',
      'SIGNER_SAN',
    ]);
  });

  it('refuses each key variable on a process without the signer, by name', () => {
    const check = checkServiceRoles(splitSettings(['api']), {
      KEK: 'a2V5',
      KEK_PROVIDER: 'local',
      JWT_PRIVATE_KEY_PATH: '/run/secrets/ed25519.pem',
      OID4VP_VERIFIER_SIGNING_KEY: 'pem',
      JWT_PUBLIC_KEY: 'pem',
    });
    expect(check.problems.map((problem) => problem.variable)).toEqual([
      'JWT_PRIVATE_KEY_PATH',
      'KEK',
      'OID4VP_VERIFIER_SIGNING_KEY',
    ]);
    expect(check.problems[1]?.message).toMatch(
      /^KEK is set, but SERVICE_ROLES=api/
    );
  });

  it('requires SIGNER_URL and the internal TLS files without the signer', () => {
    const check = checkServiceRoles(
      { SERVICE_ROLES: ['delivery'], METRICS_ENABLED: false },
      {}
    );
    expect(check.problems.map((problem) => problem.variable)).toEqual([
      'SIGNER_URL',
      'INTERNAL_TLS_CERT_PATH',
      'INTERNAL_TLS_KEY_PATH',
      'INTERNAL_TLS_CA_PATH',
    ]);
    // With the metrics on, the internal listener needs the same files and a
    // peer: each file is named once.
    expect(
      checkServiceRoles({ SERVICE_ROLES: ['delivery'] }, {}).problems.map(
        (problem) => problem.variable
      )
    ).toEqual([
      'INTERNAL_TLS_CERT_PATH',
      'INTERNAL_TLS_KEY_PATH',
      'INTERNAL_TLS_CA_PATH',
      'INTERNAL_PEER_ROLES',
      'SIGNER_URL',
    ]);
  });

  it('needs no public key variable where tokens are verified: the published keys verify them (#491)', () => {
    for (const roles of [['api'], ['web'], ['delivery']] as const) {
      expect(
        checkServiceRoles(splitSettings(roles), {}).problems,
        roles.join()
      ).toEqual([]);
    }
  });

  it('signs through the signer service without a warning, one role to a process (#497)', () => {
    for (const roles of [['web'], ['api'], ['delivery'], ['admin']] as const) {
      expect(checkServiceRoles(splitSettings(roles), {}), roles.join()).toEqual(
        {
          problems: [],
          warnings: [],
        }
      );
    }
  });

  it('warns that a process holding two calling roles calls the signer as one of them', () => {
    const check = checkServiceRoles(splitSettings(['web', 'api']), {});
    expect(check.problems).toEqual([]);
    expect(check.warnings).toEqual([
      {
        variable: 'SERVICE_ROLES',
        message: expect.stringContaining(
          'the signer refuses the calls of its other roles (web, api)'
        ),
      },
    ]);
  });

  it("knows the signer's certificate by SIGNER_SAN, or by SIGNER_URL's host name", () => {
    expect(
      signerServerSan({ SIGNER_URL: 'https://signer.internal:3443' })
    ).toBe('signer.internal');
    expect(
      signerServerSan({
        SIGNER_URL: 'https://signer.internal:3443',
        SIGNER_SAN: 'spiffe://qauth.test/signer',
      })
    ).toBe('spiffe://qauth.test/signer');
    expect(signerServerSan({})).toBeUndefined();
    for (const url of ['https://10.0.0.5:3443', 'https://[fd00::5]:3443']) {
      expect(signerServerSan({ SIGNER_URL: url }), url).toBeUndefined();
      const check = checkServiceRoles(
        { ...splitSettings(['api']), SIGNER_URL: url },
        {}
      );
      expect(check.problems.map((problem) => problem.variable)).toEqual([
        'SIGNER_SAN',
      ]);
      expect(
        checkServiceRoles(
          {
            ...splitSettings(['api']),
            SIGNER_URL: url,
            SIGNER_SAN: 'signer.internal',
          },
          {}
        ).problems
      ).toEqual([]);
    }
  });

  it('reads the signer client its TLS files only where it calls the signer with all of them', () => {
    expect(signerClientTlsFiles(splitSettings(['api']))).toEqual({
      certPath: '/run/secrets/internal.crt',
      keyPath: '/run/secrets/internal.key',
      caPath: '/run/secrets/internal-ca.crt',
    });
    expect(
      signerClientTlsFiles(signerSettings(['api', 'signer']))
    ).toBeUndefined();
    expect(
      signerClientTlsFiles({ ...splitSettings(['api']), SIGNER_URL: undefined })
    ).toBeUndefined();
    expect(
      signerClientTlsFiles({
        ...splitSettings(['api']),
        INTERNAL_TLS_CA_PATH: undefined,
      })
    ).toBeUndefined();
  });

  it('refuses the boot with every problem in one error', () => {
    const error = new ServiceRoleBootError(
      checkServiceRoles({ SERVICE_ROLES: ['api'] }, { KEK: 'a2V5' }).problems
    );
    expect(error.message).toContain('KEK is set');
    expect(error.message).toContain('SIGNER_URL is required');
    expect(error.problems.length).toBeGreaterThan(2);
  });
});

describe('the internal listener (#496)', () => {
  it('runs on a process that holds the signer while the roles are split, and only there, with the metrics off', () => {
    expect(isSingleProcess(SERVICE_ROLE_NAMES)).toBe(true);
    expect(isSingleProcess(['web', 'api', 'admin', 'signer'])).toBe(false);
    expect(servesInternalListener(SERVICE_ROLE_NAMES, [])).toBe(false);
    for (const roles of [
      ['signer'],
      ['api', 'signer'],
      ['web', 'api', 'admin', 'signer'],
    ] as const) {
      expect(servesInternalListener(roles, []), roles.join()).toBe(true);
    }
    for (const roles of [
      ['web'],
      ['api'],
      ['admin'],
      ['delivery'],
      ['web', 'api'],
    ] as const) {
      expect(servesInternalListener(roles, []), roles.join()).toBe(false);
    }
    expect(
      internalListenerPlan({
        SERVICE_ROLES: SERVICE_ROLE_NAMES,
        METRICS_ENABLED: false,
      })
    ).toEqual({ serves: false });
    expect(
      internalListenerPlan({
        ...splitSettings(['web']),
        METRICS_ENABLED: false,
      })
    ).toEqual({
      serves: false,
    });
  });

  it('runs on every process while METRICS_ENABLED is on, for the metrics (#500)', () => {
    for (const roles of [
      SERVICE_ROLE_NAMES,
      ['web'],
      ['api'],
      ['admin'],
      ['delivery'],
      ['signer'],
    ] as const) {
      expect(servesInternalListener(roles), roles.join()).toBe(true);
    }
    // A process without the signer serves the metrics over its mutual TLS.
    expect(internalListenerPlan(splitSettings(['web']))).toEqual({
      serves: true,
      problems: [],
      host: '127.0.0.1',
      port: 3443,
      peerRoles: METRICS_PEERS,
      tls: {
        certPath: '/run/secrets/internal.crt',
        keyPath: '/run/secrets/internal.key',
        caPath: '/run/secrets/internal-ca.crt',
      },
    });
    // Without a peer to admit, it names INTERNAL_PEER_ROLES, and the way out.
    const check = checkServiceRoles(
      { ...splitSettings(['web']), INTERNAL_PEER_ROLES: undefined },
      {}
    );
    expect(check.problems.map((problem) => problem.variable)).toEqual([
      'INTERNAL_PEER_ROLES',
    ]);
    expect(check.problems[0]?.message).toContain(
      'serves its metrics on the internal listener'
    );
    expect(check.problems[0]?.message).toContain(
      'or set METRICS_ENABLED=false'
    );
  });

  it('serves the metrics of a single process in plain HTTP on a loopback address without the TLS files (#500)', () => {
    for (const host of [
      undefined,
      '127.0.0.1',
      '127.0.0.2',
      'localhost',
      '::1',
      '[::1]',
    ]) {
      expect(
        internalListenerPlan({
          SERVICE_ROLES: SERVICE_ROLE_NAMES,
          INTERNAL_HOST: host,
        }),
        String(host)
      ).toEqual({
        serves: true,
        problems: [],
        host: host ?? '127.0.0.1',
        port: 3443,
        peerRoles: new Map(),
        plainHttpPeerRole: 'metrics',
      });
    }
    // Any other address needs mutual TLS.
    for (const host of ['0.0.0.0', '::', '10.0.0.5', 'metrics.internal']) {
      const plan = internalListenerPlan({
        SERVICE_ROLES: SERVICE_ROLE_NAMES,
        INTERNAL_HOST: host,
      });
      expect(
        plan.serves && plan.problems.map((problem) => problem.variable),
        host
      ).toEqual(['INTERNAL_HOST']);
    }
    // With the TLS files, mutual TLS on any address, and no plain HTTP.
    const plan = internalListenerPlan({
      SERVICE_ROLES: SERVICE_ROLE_NAMES,
      INTERNAL_HOST: '0.0.0.0',
      INTERNAL_TLS_CERT_PATH: '/run/secrets/internal.crt',
      INTERNAL_TLS_KEY_PATH: '/run/secrets/internal.key',
      INTERNAL_TLS_CA_PATH: '/run/secrets/internal-ca.crt',
      INTERNAL_PEER_ROLES: METRICS_PEERS,
    });
    expect(plan.serves && plan.problems).toEqual([]);
    expect(plan).not.toHaveProperty('plainHttpPeerRole');
    expect(plan).toHaveProperty('tls');
  });

  it('serves mutual TLS with the three files and the peer roles, on loopback by default', () => {
    const plan = internalListenerPlan(signerSettings(['signer']));
    expect(plan).toEqual({
      serves: true,
      problems: [],
      host: '127.0.0.1',
      port: 3443,
      peerRoles: PEER_ROLES,
      tls: {
        certPath: '/run/secrets/signer.crt',
        keyPath: '/run/secrets/signer.key',
        caPath: '/run/secrets/internal-ca.crt',
      },
    });
    expect(checkServiceRoles(signerSettings(['signer']), {}).problems).toEqual(
      []
    );
  });

  it('may bind another address with mutual TLS', () => {
    const plan = internalListenerPlan({
      ...signerSettings(['signer']),
      INTERNAL_HOST: '0.0.0.0',
    });
    expect(plan.serves && plan.problems).toEqual([]);
  });

  it('refuses to serve the signer without mutual TLS while the roles are split, naming each setting', () => {
    const check = checkServiceRoles({ SERVICE_ROLES: ['api', 'signer'] }, {});
    expect(check.problems.map((problem) => problem.variable)).toEqual([
      'INTERNAL_TLS_CERT_PATH',
      'INTERNAL_TLS_KEY_PATH',
      'INTERNAL_TLS_CA_PATH',
      'INTERNAL_PEER_ROLES',
    ]);
    const error = new ServiceRoleBootError(check.problems);
    expect(error.message).toContain(
      'INTERNAL_TLS_CERT_PATH is required: SERVICE_ROLES=api,signer serves the signer to the other roles on the internal listener, over mutual TLS only while the roles are split, so no internal route is registered without it'
    );
  });

  it('refuses plain HTTP on loopback too while the roles are split', () => {
    const check = checkServiceRoles(
      {
        SERVICE_ROLES: ['signer'],
        INTERNAL_HOST: '127.0.0.1',
        INTERNAL_PEER_ROLES: PEER_ROLES,
      },
      {}
    );
    expect(check.problems.map((problem) => problem.variable)).toEqual([
      'INTERNAL_TLS_CERT_PATH',
      'INTERNAL_TLS_KEY_PATH',
      'INTERNAL_TLS_CA_PATH',
    ]);
  });

  it('names the TLS files missing beside the others', () => {
    const settings = {
      ...signerSettings(['signer']),
      INTERNAL_TLS_KEY_PATH: undefined,
    };
    const check = checkServiceRoles(settings, {});
    expect(check.problems.map((problem) => problem.variable)).toEqual([
      'INTERNAL_TLS_KEY_PATH',
    ]);
    expect(check.problems[0]?.message).toContain(
      'needs all three internal TLS files'
    );
    // Every missing setting in one boot.
    expect(
      checkServiceRoles(
        { ...settings, INTERNAL_PEER_ROLES: new Map() },
        {}
      ).problems.map((problem) => problem.variable)
    ).toEqual(['INTERNAL_TLS_KEY_PATH', 'INTERNAL_PEER_ROLES']);
  });

  it('refuses mutual TLS with no peer it could admit', () => {
    const check = checkServiceRoles(
      { ...signerSettings(['signer']), INTERNAL_PEER_ROLES: new Map() },
      {}
    );
    expect(check.problems.map((problem) => problem.variable)).toEqual([
      'INTERNAL_PEER_ROLES',
    ]);
    expect(check.problems[0]?.message).toContain('refuses every peer');
  });

  it('refuses the public port and the admin listener port', () => {
    const settings = {
      ...signerSettings(['admin', 'signer']),
      INTERNAL_PORT: 3000,
      PORT: 3000,
    };
    expect(
      checkServiceRoles(settings, {}).problems.map((problem) => problem.message)
    ).toEqual([
      expect.stringContaining('INTERNAL_PORT must differ from PORT (3000)'),
    ]);
    expect(
      checkServiceRoles(
        {
          ...settings,
          PORT: 3000,
          INTERNAL_PORT: 3002,
          ADMIN_API_ENABLED: true,
          ADMIN_API_PORT: 3002,
        },
        {}
      ).problems.map((problem) => problem.message)
    ).toEqual([
      expect.stringContaining('INTERNAL_PORT must differ from ADMIN_API_PORT'),
    ]);
    // The admin listener off, its port is free.
    expect(
      checkServiceRoles(
        {
          ...settings,
          PORT: 3000,
          INTERNAL_PORT: 3002,
          ADMIN_API_ENABLED: false,
          ADMIN_API_PORT: 3002,
        },
        {}
      ).problems
    ).toEqual([]);
  });

  it('runs no internal listener in a single process for a module of its own roles, only for the metrics', () => {
    // No such module ships until #497; a signer module and an api one stand in.
    const load = async () => ({ default: async () => undefined });
    const modules = [
      {
        module: 'signer',
        prefix: '/internal/signer/v1-rc.0',
        roles: ['signer'] as const,
        peerRoles: ['web'] as const,
        load,
      },
      {
        module: 'api',
        prefix: '/internal/api/v1-rc.0',
        roles: ['api'] as const,
        peerRoles: ['web'] as const,
        load,
      },
    ];
    expect(servesInternalListener(SERVICE_ROLE_NAMES, modules)).toBe(false);
    for (const host of [undefined, '127.0.0.1', '0.0.0.0']) {
      expect(
        internalListenerPlan(
          { SERVICE_ROLES: SERVICE_ROLE_NAMES, INTERNAL_HOST: host },
          modules
        ),
        String(host)
      ).toEqual({ serves: false });
    }
    // Split, a process whose roles serve a module runs it, over mutual TLS only.
    expect(servesInternalListener(['web', 'api'], modules)).toBe(true);
    const plan = internalListenerPlan(
      { SERVICE_ROLES: ['web', 'api'] },
      modules
    );
    expect(
      plan.serves && plan.problems.map((problem) => problem.variable)
    ).toEqual([
      'INTERNAL_TLS_CERT_PATH',
      'INTERNAL_TLS_KEY_PATH',
      'INTERNAL_TLS_CA_PATH',
      'INTERNAL_PEER_ROLES',
    ]);
  });

  it('runs a listener on a process without the signer for its metrics only (#500)', () => {
    expect(checkServiceRoles(splitSettings(['web']), {}).problems).toEqual([]);
    expect(
      internalListenerPlan({
        ...splitSettings(['web']),
        METRICS_ENABLED: false,
      })
    ).toEqual({
      serves: false,
    });
  });
});

describe('isLoopbackHost', () => {
  it('admits localhost, 127.0.0.0/8 and ::1, and nothing else', () => {
    for (const host of [
      'localhost',
      'LocalHost',
      '127.0.0.1',
      '127.1.2.3',
      '::1',
      '[::1]',
      '0:0:0:0:0:0:0:1',
    ]) {
      expect(isLoopbackHost(host), host).toBe(true);
    }
    for (const host of [
      '0.0.0.0',
      '::',
      '10.0.0.1',
      '128.0.0.1',
      '::ffff:127.0.0.1',
      'localhost.',
      'example.com',
      '',
    ]) {
      expect(isLoopbackHost(host), host).toBe(false);
    }
  });
});

describe('the database plugin under a repository list', () => {
  async function databaseWith(repositories?: readonly RepositoryName[]) {
    const app = Fastify({ logger: false });
    // Never dialled: building a repository sends no query.
    await app.register(databasePlugin, {
      config: {
        connectionString: 'postgres://qauth:qauth@127.0.0.1:1/unreachable',
      },
      ...(repositories === undefined ? {} : { repositories }),
    });
    return app;
  }

  it('builds every repository without a list', async () => {
    const app = await databaseWith();
    for (const name of REPOSITORY_NAMES) {
      expect(hasRepository(app.repositories, name), name).toBe(true);
    }
    await app.close();
  });

  it('builds only the listed ones and refuses a read of another, naming it', async () => {
    const app = await databaseWith(['realms', 'events']);
    expect(hasRepository(app.repositories, 'realms')).toBe(true);
    expect(hasRepository(app.repositories, 'users')).toBe(false);
    expect(Object.keys(app.repositories).sort()).toEqual(['events', 'realms']);
    expect(typeof app.repositories.realms.findByHost).toBe('function');
    expect(() => app.repositories.users).toThrow(
      /The users repository is not loaded/
    );
    await app.close();
  });
});

describe('the signer of a process without the signer role', () => {
  it('refuses every operation with a 503', async () => {
    const signer = createUnavailableSigner('https://signer.internal');
    const operations = Object.entries(signer) as [
      string,
      () => Promise<unknown>,
    ][];
    expect(operations).toHaveLength(13);
    for (const [name, operation] of operations) {
      await expect(operation(), name).rejects.toMatchObject({
        statusCode: 503,
        code: 'TEMPORARILY_UNAVAILABLE',
        details: { operation: name, signerUrl: 'https://signer.internal' },
      });
    }
  });
});
