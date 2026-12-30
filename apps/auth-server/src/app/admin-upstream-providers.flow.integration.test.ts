import { randomUUID } from 'node:crypto';

import {
  type LocalHttpsFixture,
  startLocalHttpsFixture,
} from '@qauth-labs/fastify-plugin-egress/src/testing/egress-fixtures';
import {
  createFakeProvider,
  type FakeProvider,
} from '@qauth-labs/fastify-plugin-federation/src/testing/upstream-oidc-fixtures';
import {
  requireDockerOrSkip,
  testPrimaryCredential,
} from '@qauth-labs/shared-testing';
import { defined } from '@qauth-labs/shared-testing/defined';
import { flowWalks, type WalkPath } from '@qauth-labs/shared-testing/flow-walk';
import type { FastifyInstance, LightMyRequestResponse } from 'fastify';
import {
  afterAll,
  afterEach,
  beforeAll,
  beforeEach,
  describe,
  expect,
  it,
  vi,
} from 'vitest';

import { ADMIN_LISTENER_ENVIRONMENT } from '../testing/admin-dpop';
import {
  type AdminWalks,
  adminWalks,
  expectRefusal,
  type WalkedRequest,
} from '../testing/admin-walks';
import {
  fixturePluginMethod,
  fixturePluginPackages,
} from '../testing/auth-method-plugins';
import {
  baseEnvironment,
  bootAuthServer,
  type BootAuthServerOptions,
  type BootedAuthServer,
  type E2eInfrastructure,
  generateJwtPem,
  resetE2eState,
  startE2eInfrastructure,
} from '../testing/e2e-harness';
import { httpAnswer } from '../testing/http-answer';
import type { TestAdmin } from '../testing/realm-admins';

/**
 * The walks of `admin.upstream-providers` (graphs/flows/admin/upstream-providers) on the real server, with
 * Postgres and Redis. The provider is a fake OpenID Provider on a local HTTPS server that only the test's
 * egress client reaches. admin-upstream-providers.integration.test.ts signs people in through what the
 * operations store.
 */

const { id: flowId, walk } = flowWalks('admin/upstream-providers');

type Given = WalkPath['given'];
type Later = 'TEST' | 'TURN_ON' | 'TURN_OFF' | 'CHANGE' | 'REMOVE';

const PROVIDER = 'oidc_corp';
/** A provider of the realm that holds no client secret, as one a realm import made. */
const WITHOUT_SECRET = 'oidc_imported';
/** A provider of the realm whose issuer serves no discovery document. */
const FAULTY = 'oidc_faulty';
/** A provider another realm has. */
const ELSEWHERE = 'oidc_elsewhere';
const PLUGIN = 'corp';
const PLUGIN_TYPE = 'corp_sso';
const PLUGIN_PACKAGE = '@example/qauth-plugin-corp-sso';
const SECRET = 'integration-tests-only-not-a-secret';
const PRIVATE = 'https://10.0.0.1';
const UNLINKED = 'urn:qauth:event:user.upstream_unlinked:v1-rc.0';

/** A request nothing refuses, about a provider no account is linked to. */
const GRANTED: Given = {
  caller: 'securityAdmin',
  approval: 'approved',
  secret: 'enough',
  address: 'public',
  provider: 'current',
  kind: 'oidc',
  linked: false,
  trust: 'kept',
  unlink: false,
  storedSecret: 'set',
  upstream: 'sound',
};

/** A test is a read: who may read the providers may send it, with no approval. */
const READER: Given = { caller: 'noSecurityRole', approval: 'missing' };

/** What tells the 422 exits apart, which carry one problem type: the member they name, or their words. */
const NAMES: Readonly<Record<string, string>> = {
  'validation_error.no_client_secret': '"/clientSecret"',
  'unprocessable_content.address_refused': '"/oidc/issuer"',
  'unprocessable_content.realm_full': 'the most providers one holds, 32',
  'unprocessable_content.alias_still_linked': '"/alias"',
  'unprocessable_content.plugin_not_tested': 'the provider is a plugin',
  'unprocessable_content.cannot_authenticate': 'has no client secret',
  'unprocessable_content.client_secret_needed': '"/clientSecret"',
  'unprocessable_content.still_linked': '"/unlinkCredentials"',
};

// outside replay: the admin API has no page; the console's walks stop at the calls it makes
describe(`${flowId}, on the real server`, () => {
  let infra: E2eInfrastructure | undefined;
  let fixture: LocalHttpsFixture | undefined;
  let booted: BootedAuthServer | undefined;
  let provider: FakeProvider;
  let admins: AdminWalks;
  let realmId: string;
  /** The admin who reads and seals beside the walk's caller. */
  let owner: TestAdmin;

  beforeAll(async () => {
    if (!(await requireDockerOrSkip())) return;
    infra = await startE2eInfrastructure();
    fixture = await startLocalHttpsFixture();
    const { origin } = fixture;
    provider = await createFakeProvider({ issuer: origin });
    fixture.handler = (request, body, response) => {
      if (request.url?.startsWith('/nothing-here/')) {
        response.writeHead(404).end();
        return;
      }
      provider
        .answer({
          method: request.method ?? 'GET',
          url: `${origin}${request.url ?? '/'}`,
          headers: {},
          body: body.toString('utf8'),
        })
        .then(
          (answer) =>
            response
              .writeHead(answer.status, answer.headers)
              .end(Buffer.from(answer.body)),
          () => response.writeHead(500).end()
        );
    };
    // The app tells a refused address by the class of the error: the client comes from the module it loaded.
    let createClient: BootAuthServerOptions['egressClientFactory'];
    booted = await bootAuthServer(
      {
        ...baseEnvironment(infra, await generateJwtPem()),
        ...ADMIN_LISTENER_ENVIRONMENT,
        AUTH_METHOD_PLUGINS: PLUGIN_PACKAGE,
        PLUGIN_API_ENABLED: 'true',
      },
      {
        adminListener: async () => {
          ({ createTestEgressClient: createClient } =
            await import('../testing/test-egress-client'));
          return {};
        },
        egressClientFactory: (options) => defined(createClient)(options),
        authMethodPlugins: {
          ...fixturePluginPackages({
            [PLUGIN_PACKAGE]: {
              authMethod: fixturePluginMethod({
                type: PLUGIN_TYPE,
                id: PLUGIN,
              }),
            },
          }),
        },
      }
    );
    admins = await adminWalks(booted.app, defined(booted.admin));
  }, 240_000);

  afterAll(async () => {
    await booted?.close();
    await fixture?.close();
    await infra?.teardown();
    delete process.env['AUTH_METHOD_PLUGINS'];
    delete process.env['PLUGIN_API_ENABLED'];
  });

  beforeEach(async (context) => {
    if (booted === undefined) {
      context.skip();
      return;
    }
    await resetE2eState(app());
    realmId = (await admins.operator()).id;
    owner = await admins.person();
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  const app = (): FastifyInstance => defined(booted).app;
  const providers = () => app().repositories.realmUpstreamProviders;

  /** The realm's providers and how many accounts are linked to the walk's: what a refusal leaves as it was. */
  const stands = async () => ({
    providers: await providers().listByRealm(realmId),
    links: await providers().countLinks(realmId, PROVIDER),
  });

  async function sealed(operation: 'create' | 'update', type = PROVIDER) {
    const answer = await admins.call(owner, {
      method: 'POST',
      path: `${realmId}/secrets/seal`,
      body: {
        operation: `upstreamProviders.${operation}`,
        member: '/clientSecret',
        params: operation === 'create' ? {} : { provider: type },
        value: SECRET,
      },
    });
    expect(answer.statusCode, answer.body).toBe(200);
    return { sealed: answer.json<{ sealed: string }>().sealed };
  }

  /** A provider's row, as a realm import or an earlier admin left it. */
  const store = (
    type: string,
    { issuer = provider.issuer, on = realmId } = {}
  ) =>
    providers().create({
      realmId: on,
      type,
      displayName: type,
      enabled: false,
      config: {
        issuer,
        clientId: 'qauth-corp',
        clientAuthentication: { method: 'client_secret_basic' },
        scopes: ['openid'],
        responseMode: 'query',
        idTokenSigningAlgorithms: ['ES256'],
        fetchUserinfo: false,
      },
    });

  /** An account of the realm, linked to the provider of the walk. */
  async function link(): Promise<string> {
    const { id: userId } = await app().repositories.users.create(
      { realmId },
      testPrimaryCredential()
    );
    await app().repositories.userCredentials.create({
      userId,
      realmId,
      providerType: PROVIDER,
      externalSub: `corp-${randomUUID()}`,
      // As a sign-in through the provider writes it: the database ends no other credential as a link.
      credentialData: {
        kind: 'upstream',
        iss: provider.issuer,
        verified: true,
      },
    });
    return userId;
  }

  /** The realm as the addition finds it. */
  async function placeOf({ place }: Given): Promise<void> {
    if (place === 'aliasTaken') await store(PROVIDER);
    if (place === 'linksLeft') await link();
    if (place === 'full')
      for (let i = 0; i < 32; i += 1) await store(`oidc_other${i}`);
  }

  /** Asks to add the provider. */
  async function add(
    given: Given,
    { enabled = true } = {}
  ): Promise<LightMyRequestResponse> {
    const body = {
      alias: 'corp',
      displayName: 'Corp',
      enabled,
      oidc: {
        issuer: given['address'] === 'refused' ? PRIVATE : provider.issuer,
        client_id: 'qauth-corp',
        token_endpoint_auth_method: 'client_secret_basic',
      },
      ...(given['secret'] === 'missing'
        ? {}
        : { clientSecret: await sealed('create') }),
    };
    return admins.ask(realmId, given, {
      operation: 'upstreamProviders.create',
      method: 'POST',
      path: 'upstream-providers',
      body,
    });
  }

  /** Adds the provider, which the realm then has. */
  async function added(options?: { enabled: boolean }): Promise<void> {
    const answer = await add(GRANTED, options);
    expect(answer.statusCode, answer.body).toBe(201);
    expect(answer.json()).toMatchObject({
      provider: PROVIDER,
      enabled: options?.enabled ?? true,
      linkedCredentials: 0,
      oidc: { issuer: provider.issuer, clientSecretSet: true },
    });
    expect(answer.body).not.toContain(SECRET);
    expect(await providers().find(realmId, PROVIDER)).toBeDefined();
  }

  /** The provider the later request's path names, made where the realm does not hold it yet. */
  async function named(given: Given): Promise<string> {
    if (given['provider'] === 'unknown') {
      const { id } = await admins.realm();
      await store(ELSEWHERE, { on: id });
      return ELSEWHERE;
    }
    if (given['kind'] === 'plugin') {
      await app().repositories.realmAuthMethodPlugins.save(
        realmId,
        PLUGIN,
        {
          enabled: false,
          config: {},
          secrets: {},
          binding: { package: PLUGIN_PACKAGE, type: PLUGIN_TYPE },
        },
        null
      );
      return PLUGIN_TYPE;
    }
    if (given['storedSecret'] === 'none') {
      await store(WITHOUT_SECRET);
      return WITHOUT_SECRET;
    }
    if (given['upstream'] === 'faulty') {
      await store(FAULTY, { issuer: `${provider.issuer}/nothing-here` });
      return FAULTY;
    }
    return PROVIDER;
  }

  /** The patch of a change, as `given` says it. */
  async function patchOf({ trust, address, secret, unlink }: Given) {
    if (trust === 'kept') return { displayName: 'Corp SSO' };
    return {
      oidc: {
        issuer: address === 'refused' ? PRIVATE : `${provider.issuer}/second`,
      },
      ...(secret === 'missing' ? {} : { clientSecret: await sealed('update') }),
      ...(unlink === true ? { unlinkCredentials: true } : {}),
    };
  }

  async function requestOf(
    event: Later,
    given: Given,
    type: string
  ): Promise<WalkedRequest> {
    const path = `upstream-providers/${type}`;
    const params = { provider: type };
    switch (event) {
      case 'TEST':
        return {
          operation: 'upstreamProviders.test',
          method: 'POST',
          path: `${path}/test`,
          params,
          body: {},
        };
      case 'CHANGE':
        return {
          operation: 'upstreamProviders.update',
          method: 'PATCH',
          path,
          params,
          body: await patchOf(given),
        };
      case 'REMOVE':
        return {
          operation: 'upstreamProviders.delete',
          method: 'DELETE',
          path,
          params,
        };
      default: {
        const verb = event === 'TURN_ON' ? 'enable' : 'disable';
        return {
          operation: `upstreamProviders.${verb}`,
          method: 'POST',
          path: `${path}/${verb}`,
          params,
        };
      }
    }
  }

  /** Another admin renames the provider: its version is another one. */
  async function moves(): Promise<void> {
    const { version } = defined(await providers().find(realmId, PROVIDER));
    expect(
      await providers().update(
        realmId,
        PROVIDER,
        { displayName: 'Renamed' },
        { expectedVersion: version }
      )
    ).toBeDefined();
  }

  /** Sends one later request; whatever does not succeed, and a test, leaves the providers and links as they were. */
  async function later(
    event: Later,
    given: Given
  ): Promise<LightMyRequestResponse> {
    const type = await named(given);
    const read = await admins.call(owner, {
      method: 'GET',
      path: `${realmId}/upstream-providers/${type}`,
    });
    expect(read.statusCode).toBe(given['provider'] === 'unknown' ? 404 : 200);
    const request = await requestOf(event, given, type);
    let before = await stands();
    const response = await admins.ask(realmId, given, {
      ...request,
      ...(event === 'TEST'
        ? {}
        : { etag: String(read.headers['etag'] ?? '"1"') }),
      meanwhile: async () => {
        if (given['provider'] === 'moved') await moves();
        before = await stands();
      },
    });
    if (response.statusCode >= 300 || event === 'TEST')
      expect(await stands()).toEqual(before);
    expect(response.body).not.toContain(SECRET);
    return response;
  }

  const told = (ends: string, response: LightMyRequestResponse) => {
    expectRefusal(ends, response);
    const name = NAMES[ends];
    if (name !== undefined) expect(response.body).toContain(name);
    return httpAnswer(response);
  };

  const start = (given: Given = {}): Given => ({
    ...GRANTED,
    place: 'free',
    ...given,
  });

  it('adds a provider with an approval', () =>
    walk({ given: start(), events: ['ADD'], ends: 'providerStored' }, () =>
      added()
    ));

  it.each([
    [
      'without the client secret its method sends',
      { secret: 'missing', approval: 'missing' },
      'validation_error.no_client_secret',
    ],
    [
      'for a role with no security permission',
      { caller: 'noSecurityRole', approval: 'missing' },
      'forbidden.no_permission',
    ],
    [
      'for a token of the write scope',
      { caller: 'writeScopeOnly', approval: 'missing' },
      'insufficient_scope.no_security_scope',
    ],
    [
      'without an approval, even at a private address',
      { address: 'refused', approval: 'missing' },
      'approval_required.no_approval',
    ],
    [
      'at a private address, though it was approved',
      { address: 'refused' },
      'unprocessable_content.address_refused',
    ],
    [
      'under an alias the realm has',
      { place: 'aliasTaken' },
      'already_exists.alias_taken',
    ],
    [
      'to a realm that holds the most',
      { place: 'full' },
      'unprocessable_content.realm_full',
    ],
    [
      'under an alias accounts are still linked under',
      { place: 'linksLeft' },
      'unprocessable_content.alias_still_linked',
    ],
  ] satisfies [string, Given, string][])(
    'adds no provider %s',
    (_why, given, ends) =>
      walk({ given: start(given), events: ['ADD'], ends }, async (path) => {
        await placeOf(path.given);
        const before = await stands();
        const response = await add(path.given);
        expect(await stands()).toEqual(before);
        return told(ends, response);
      })
  );

  /** One request about the provider the realm was given first. */
  const about = (
    title: string,
    event: Later,
    given: Given,
    ends: string,
    changed: () => Promise<void> = () => Promise.resolve()
  ) => ({ title, event, given, ends, changed });

  const REFUSED = [
    about(
      'for a role with no security permission',
      'CHANGE',
      { caller: 'noSecurityRole', approval: 'missing' },
      'forbidden.no_permission'
    ),
    about(
      'for a token of the write scope',
      'CHANGE',
      { caller: 'writeScopeOnly', approval: 'missing' },
      'insufficient_scope.no_security_scope'
    ),
    about(
      'that another realm has, before it asks for an approval',
      'CHANGE',
      { provider: 'unknown', approval: 'missing' },
      'not_found.no_such_provider'
    ),
    about(
      'that moved since the approval was filed',
      'CHANGE',
      { provider: 'moved' },
      'precondition_failed.provider_moved'
    ),
    about(
      'without an approval',
      'CHANGE',
      { approval: 'missing' },
      'approval_required.no_approval'
    ),
  ];
  const everyWay = (
    ['TURN_ON', 'TURN_OFF', 'CHANGE', 'REMOVE'] as const
  ).flatMap((event) =>
    REFUSED.map((way) => ({
      ...way,
      event,
      title: `refuses ${event} of a provider ${way.title}`,
    }))
  );

  it.each([
    ...everyWay,
    about(
      'tests a provider whose every check passes',
      'TEST',
      READER,
      'tested.passed'
    ),
    about(
      'tests a provider and says the first check that fails',
      'TEST',
      { ...READER, upstream: 'faulty' },
      'tested.finding'
    ),
    about(
      'tests no provider of another realm',
      'TEST',
      { ...READER, provider: 'unknown' },
      'not_found.no_such_provider'
    ),
    about(
      'tests no plugin',
      'TEST',
      { ...READER, kind: 'plugin' },
      'unprocessable_content.plugin_not_tested'
    ),
    about(
      'turns no provider on that holds no client secret',
      'TURN_ON',
      { storedSecret: 'none', approval: 'missing' },
      'unprocessable_content.cannot_authenticate'
    ),
    about('turns a provider on', 'TURN_ON', {}, 'turnedOn', async () =>
      expect(await providers().find(realmId, PROVIDER)).toMatchObject({
        enabled: true,
      })
    ),
    about(
      'turns a provider off and keeps its links',
      'TURN_OFF',
      { linked: true },
      'turnedOff',
      async () => {
        expect(await providers().find(realmId, PROVIDER)).toMatchObject({
          enabled: false,
        });
        expect(await providers().countLinks(realmId, PROVIDER)).toBe(1);
      }
    ),
    about(
      'never sends the stored secret to another issuer',
      'CHANGE',
      { trust: 'changed', secret: 'missing', approval: 'missing' },
      'unprocessable_content.client_secret_needed'
    ),
    about(
      'keeps the issuer while accounts are linked and nothing says they are unlinked',
      'CHANGE',
      { trust: 'changed', linked: true, approval: 'missing' },
      'unprocessable_content.still_linked'
    ),
    about(
      'points no provider at a private address',
      'CHANGE',
      { trust: 'changed', address: 'refused', approval: 'missing' },
      'unprocessable_content.address_refused'
    ),
    about(
      'changes a provider’s name and keeps its links',
      'CHANGE',
      { linked: true },
      'changed',
      async () => {
        expect(await providers().find(realmId, PROVIDER)).toMatchObject({
          displayName: 'Corp SSO',
        });
        expect(await providers().countLinks(realmId, PROVIDER)).toBe(1);
        expect(await unlinked()).toEqual([]);
      }
    ),
    about(
      'changes a provider’s issuer and ends every link to it',
      'CHANGE',
      { trust: 'changed', linked: true, unlink: true },
      'changed',
      async () => {
        expect(await providers().find(realmId, PROVIDER)).toMatchObject({
          config: { issuer: `${provider.issuer}/second` },
        });
        expect(await providers().countLinks(realmId, PROVIDER)).toBe(0);
        expect(await unlinked()).toHaveLength(1);
      }
    ),
    about(
      'deletes a provider and ends every link to it',
      'REMOVE',
      { linked: true },
      'deleted',
      async () => {
        expect(await providers().find(realmId, PROVIDER)).toBeUndefined();
        expect(await providers().countLinks(realmId, PROVIDER)).toBe(0);
        expect(await unlinked()).toHaveLength(1);
      }
    ),
  ])('$title', ({ event, given, ends, changed }) => {
    const asked = { ...GRANTED, ...given };
    return walk(
      { given: start(), events: ['ADD', { event, then: asked }], ends },
      async () => {
        await added({ enabled: event !== 'TURN_ON' });
        if (asked['linked'] === true) await link();
        const response = await later(event, asked);
        await changed();
        return told(ends, response);
      }
    );
  });

  /** The accounts the events say were unlinked. */
  async function unlinked(): Promise<unknown[]> {
    const { rows } = await app().dbPool.query(
      'SELECT subject_id FROM events WHERE realm_id = $1 AND type = $2',
      [realmId, UNLINKED]
    );
    return rows;
  }

  it('asks to try a test again while the server makes the most calls it makes', () => {
    const asked = { ...GRANTED, ...READER, upstream: 'busy' };
    return walk(
      {
        given: start(),
        events: ['ADD', { event: 'TEST', then: asked }],
        ends: 'service_unavailable.checks_busy',
      },
      async () => {
        await added();
        // Only the production client's pool of fetch processes is ever full.
        const request = vi
          .spyOn(defined(booted?.admin).egress, 'request')
          .mockRejectedValueOnce(
            Object.assign(new Error('too many calls in progress'), {
              reason: 'busy',
            })
          );
        const response = await later('TEST', asked);
        expect(request).toHaveBeenCalledOnce();
        return httpAnswer(response);
      }
    );
  });
});
