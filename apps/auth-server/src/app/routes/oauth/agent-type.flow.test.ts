import { randomBytes } from 'node:crypto';

import formbody from '@fastify/formbody';
import {
  createDpopService,
  createHmacDpopNonceSource,
  type DpopRedisClient,
} from '@qauth-labs/fastify-plugin-dpop';
import { JWTInvalidError } from '@qauth-labs/shared-errors';
import { defined } from '@qauth-labs/shared-testing/defined';
import { flowWalks } from '@qauth-labs/shared-testing/flow-walk';
import Fastify, { type FastifyInstance } from 'fastify';
import {
  serializerCompiler,
  validatorCompiler,
} from 'fastify-type-provider-zod';
import {
  afterEach,
  beforeAll,
  beforeEach,
  describe,
  expect,
  it,
  vi,
} from 'vitest';

const { ENV } = vi.hoisted(() => ({
  ENV: {
    AUTHORITY_TREE_ENABLED: true,
    AGENT_BEARER_LEAF_RESOURCES: ['https://mcp.example.com/notes'],
    AGENT_RESOURCE_REVOCATION_WINDOWS: [],
    ID_JAG_ENABLED: true,
    INTROSPECT_RATE_LIMIT: 60,
    INTROSPECT_CLIENT_RATE_LIMIT: 60,
    INTROSPECT_RATE_WINDOW: 60,
    TOKEN_RATE_LIMIT: 60,
    TOKEN_RATE_LIMIT_LENIENT: 60,
    TOKEN_RATE_WINDOW: 60,
    DEVICE_AUTHORIZATION_RATE_LIMIT: 60,
    DEVICE_AUTHORIZATION_CLIENT_RATE_LIMIT: 60,
    DEVICE_AUTHORIZATION_RATE_WINDOW: 60,
    DEVICE_CODE_LIFETIME: 300,
    DEVICE_CODE_INTERVAL: 5,
    FIRST_PARTY_BACKEND_PEERS: [],
  },
}));
vi.mock('../../../config/env', () => ({ env: ENV }));
vi.mock('../../helpers/user-events', async (importOriginal) => {
  const actual =
    await importOriginal<typeof import('../../helpers/user-events')>();
  const { checkedEmitUserEvent } = await import('../../../testing/user-events');
  return {
    ...actual,
    emitUserEvent: vi.fn(checkedEmitUserEvent(actual.userEventFor)),
  };
});
vi.mock('../../helpers/timing', () => ({
  ensureMinimumResponseTime: vi.fn().mockResolvedValue(undefined),
}));
// What an exchange records is held by suites of its own, on a real database.
vi.mock('../../helpers/agent-token-ledger', async (importOriginal) => ({
  ...(await importOriginal<
    typeof import('../../helpers/agent-token-ledger')
  >()),
  assertTreeTakes: vi.fn(async () => undefined),
  recordTreeToken: vi.fn(async () => undefined),
}));
vi.mock('../../helpers/grant-access-tokens', () => ({
  recordDelegatedAccessToken: vi.fn(async () => undefined),
}));

import {
  dpopProof,
  type DpopTestKey,
  dpopTestKey,
} from '../../../testing/admin-dpop';
import {
  CLIENT_AUTHENTICATION_TYP,
  type ClientAssertionClaims,
  clientAssertionFields,
  type ClientAssertionKey,
  clientAssertionKey,
  clientJwks,
} from '../../../testing/client-assertion';
import { clientSecretsStub } from '../../../testing/client-secrets';
import { httpAnswer } from '../../../testing/http-answer';
import { createMemoryInteractionRedis } from '../../../testing/interaction-redis';
import { testPolicyStore } from '../../../testing/realm-policies';
import { supplyRequestRealm, testRealm } from '../../../testing/request-realm';
import { recordTreeToken } from '../../helpers/agent-token-ledger';
import { emitUserEvent } from '../../helpers/user-events';
import errorHandler from '../../plugins/error-handler';
import deviceAuthorizationRoute from './device-authorization';
import introspectRoute from './introspect';
import revokeRoute from './revoke';
import tokenRoute from './token';

/**
 * The walks of `authority-tree.agent-type-request` (#1673, #1691) on the four
 * real routes that authenticate a client, with the stores behind them held in
 * memory: how an agent type authenticates while the Authority Tree is on, which
 * grants it may use, the DPoP proof it owes and the key its tokens are bound to.
 * `agent-types.integration.test.ts` and `agent-type-dpop.integration.test.ts`
 * make the same requests to a booted server.
 */

const { id, walk } = flowWalks('authority-tree/agent-type-request');

const REALM = testRealm({ id: 'realm-1' });
const ISSUER = REALM.issuer as string;
const AGENT = 'build-agent';
const SECRET = 'the-right-secret-of-the-agent-type';
const EXCHANGE = 'urn:ietf:params:oauth:grant-type:token-exchange';
const JWT_BEARER = 'urn:ietf:params:oauth:grant-type:jwt-bearer';
const DEVICE_CODE = 'urn:ietf:params:oauth:grant-type:device_code';
const ID_JAG = 'urn:ietf:params:oauth:token-type:id-jag';
const ACCESS_TOKEN = 'urn:ietf:params:oauth:token-type:access_token';
const STRICT = { typ: CLIENT_AUTHENTICATION_TYP };

const ENDPOINTS = {
  token: '/token',
  revocation: '/revoke',
  introspection: '/introspect',
  deviceAuthorization: '/device_authorization',
} as const;
type Endpoint = keyof typeof ENDPOINTS;

/** A request of each endpoint that its schema accepts, without the client. */
const REQUESTS: Readonly<Record<Endpoint, Readonly<Record<string, string>>>> = {
  token: { grant_type: 'refresh_token', refresh_token: 'a'.repeat(64) },
  revocation: { token: 'some-token' },
  introspection: { token: 'some-token' },
  deviceAuthorization: { scope: 'read:notes' },
};

const LISTED = 'https://mcp.example.com/notes';
const USER = '0199f9a0-11aa-7b22-8c33-4d44e55f6601';
const TREE = '6f1c2a7e-3b4d-4e5f-9a6b-7c8d9e0f1a2b';

let app: FastifyInstance;
let key: ClientAssertionKey;
let proofKey: DpopTestKey;
const nonces = createHmacDpopNonceSource({ secret: randomBytes(32) });
/** The claims of each access token signed. */
const signAccessToken = vi.fn(
  async (_realm: unknown, _claims: Record<string, unknown>) => 'signed.jwt'
);
const verifyOwnAccessToken = vi.fn<() => Promise<unknown>>();
let row: Record<string, unknown>;
const secrets = clientSecretsStub();
const verifyPassword = vi.fn(async () => true);
/** No refresh token is known: a refresh is refused, once its client may ask. */
const findRefreshToken = vi.fn(async () => undefined);
let redis: ReturnType<typeof createMemoryInteractionRedis>;

beforeAll(async () => {
  key = await clientAssertionKey();
  proofKey = await dpopTestKey();
});

beforeEach(async () => {
  vi.clearAllMocks();
  ENV.AUTHORITY_TREE_ENABLED = true;
  redis = createMemoryInteractionRedis({ exists: async () => 0 });
  verifyOwnAccessToken.mockRejectedValue(new JWTInvalidError());
  // Its row lists every grant: what refuses one is the tree, not the row.
  row = {
    id: 'row-1',
    clientId: AGENT,
    enabled: true,
    suspended: false,
    isAgent: true,
    maxAgentMode: 'exec',
    tokenEndpointAuthMethod: 'private_key_jwt',
    jwks: clientJwks(key),
    jwksUri: null,
    audience: null,
    dynamicRegisteredAt: null,
    metadata: null,
    introspectionRateLimit: null,
    grantTypes: [
      'authorization_code',
      'refresh_token',
      'client_credentials',
      EXCHANGE,
      JWT_BEARER,
      DEVICE_CODE,
    ],
    scopes: ['read:notes'],
  };
  app = Fastify({ logger: false });
  app.setValidatorCompiler(validatorCompiler);
  app.setSerializerCompiler(serializerCompiler);
  app.decorate('repositories', {
    oauthClientSecrets: secrets,
    oauthClients: {
      findByClientId: vi.fn(async (_realmId: string, clientId: string) =>
        clientId === AGENT ? row : undefined
      ),
    },
    refreshTokens: { findByTokenHashIncludingRevoked: findRefreshToken },
    protectedResources: { listForRequest: vi.fn(async () => []) },
    realmScopes: { listByRealm: vi.fn(async () => []) },
    tokenMappers: { listForToken: vi.fn(async () => []) },
    users: { findById: vi.fn(async () => ({ id: USER, enabled: true })) },
  } as never);
  app.decorate('db', {
    transaction: async (work: (tx: object) => Promise<unknown>) => work({}),
  } as never);
  app.decorate('metrics', { tokensIssued: { inc: vi.fn() } } as never);
  app.decorate(
    'dpop',
    createDpopService(redis as unknown as DpopRedisClient, {
      baseUrl: ISSUER,
      nonces: () => nonces,
    })
  );
  app.decorate('passwordHasher', { verifyPassword } as never);
  app.decorate('redis', redis as never);
  app.decorate('jwtUtils', {
    verifyOwnAccessToken,
    signAccessToken,
    isHybridSigningEnabled: () => false,
    hashRefreshToken: (token: string) => token,
    getAccessTokenLifespan: () => 900,
    getRefreshTokenLifespan: () => 3600,
  } as never);
  app.decorate('policyStore', testPolicyStore() as never);
  supplyRequestRealm(app, REALM);
  await app.register(errorHandler);
  await app.register(formbody);
  for (const route of [
    tokenRoute,
    revokeRoute,
    introspectRoute,
    deviceAuthorizationRoute,
  ]) {
    await app.register(route);
  }
});

afterEach(async () => {
  await app.close();
});

/** The answer of `endpoint` to `form`. */
async function ask(
  endpoint: Endpoint,
  form: Readonly<Record<string, string>>,
  headers: Record<string, string> = {}
) {
  return httpAnswer(
    await app.inject({
      method: 'POST',
      url: ENDPOINTS[endpoint],
      headers: {
        'content-type': 'application/x-www-form-urlencoded',
        ...headers,
      },
      payload: new URLSearchParams(form).toString(),
    })
  );
}

const assertion = (claims: ClientAssertionClaims = STRICT) =>
  clientAssertionFields(key, AGENT, ISSUER, claims);

/** The header of a proof for a token request, with the nonce of now unless `claims` say otherwise. */
const proof = async (claims: Readonly<Record<string, unknown>> = {}) => ({
  dpop: await dpopProof(proofKey, {
    method: 'POST',
    url: `${ISSUER}${ENDPOINTS.token}`,
    claims: { nonce: nonces.current(), ...claims },
  }),
});

/** A store of used values does not answer from here on: both, or the one whose keys begin with `prefix`. */
function storeIsDown(prefix = ''): void {
  // The memory store's `set` is a mock already: a spy on it is the same one.
  const set = defined(vi.mocked(redis.set).getMockImplementation());
  vi.spyOn(redis, 'set').mockImplementation(async (name, ...args) => {
    if (name.startsWith(prefix)) throw new Error('Connection is closed.');
    return set(name, ...args);
  });
}

/** The events recorded: what each says of the refusal. */
const recorded = () =>
  vi.mocked(emitUserEvent).mock.calls.map(([, , data]) => data);

const REFUSED = { error: 'invalid_client' };

describe(`${id}: how an agent type authenticates`, () => {
  const AUTHENTICATED: Readonly<Record<Endpoint, string>> = {
    token: 'grantAllowed',
    revocation: 'clientAuthenticated',
    introspection: 'clientAuthenticated',
    deviceAuthorization: 'unauthorized_client.device_authorization',
  };

  it.each(Object.keys(ENDPOINTS) as Endpoint[])(
    'takes a strict assertion at %s',
    async (endpoint) => {
      await walk(
        {
          given: { endpoint },
          events: ['ASK', 'DONE'],
          ends: AUTHENTICATED[endpoint],
        },
        async () => {
          const answer = await ask(
            endpoint,
            { ...REQUESTS[endpoint], ...(await assertion()) },
            endpoint === 'token' ? await proof() : {}
          );
          expect(answer.status).not.toBe(401);
          // The refresh reached its handler, which knows no such token.
          if (endpoint === 'token') {
            expect(findRefreshToken).toHaveBeenCalled();
            expect(answer.body).toMatchObject({ error: 'invalid_grant' });
          }
          return answer;
        }
      );
    }
  );

  it.each([
    'application/client-authentication+jwt',
    'Client-Authentication+JWT',
  ])('reads the typ %s as a media type', async (typ) => {
    const answer = await ask('introspection', {
      ...REQUESTS.introspection,
      ...(await assertion({ typ })),
    });
    expect(answer.status).toBe(200);
  });

  const LOOSE: readonly [string, string, string, ClientAssertionClaims][] = [
    ['with no typ', 'otherType', 'assertion_type', {}],
    ['with typ JWT', 'otherType', 'assertion_type', { typ: 'JWT' }],
    [
      'without iat',
      'noIssueTime',
      'assertion_issue_time',
      { ...STRICT, withoutIssuedAt: true },
    ],
    [
      'that lives 61 seconds',
      'tooLong',
      'assertion_lifetime',
      { ...STRICT, lifetimeSeconds: 61 },
    ],
    [
      'for the token endpoint URL',
      'otherAudience',
      'assertion_audience',
      { ...STRICT, audience: `${ISSUER}/oauth/token` },
    ],
    [
      'for a second audience',
      'otherAudience',
      'assertion_audience',
      { ...STRICT, audience: [ISSUER, 'https://other.example.com'] },
    ],
  ];
  it.each(
    LOOSE.flatMap(([what, value, exit, claims]) =>
      (Object.keys(ENDPOINTS) as Endpoint[]).map(
        (endpoint) => [what, endpoint, value, exit, claims] as const
      )
    )
  )(
    'refuses an assertion %s at %s, and records it',
    async (_what, endpoint, value, exit, claims) => {
      await walk(
        {
          given: { endpoint, assertion: value },
          events: ['ASK'],
          ends: `invalid_client.${exit}`,
        },
        async () => {
          const answer = await ask(endpoint, {
            ...REQUESTS[endpoint],
            ...(await assertion(claims)),
          });
          // Bare: the reason is the operator's alone.
          expect(answer.body).toEqual(REFUSED);
          expect(recorded()).toEqual([
            expect.objectContaining({
              ...REFUSED,
              reason: 'client_authentication_failed',
            }),
          ]);
          return answer;
        }
      );
    }
  );

  it.each(['client_secret_basic', 'client_secret_post', 'private_key_jwt'])(
    'refuses the right secret of one registered for %s, and hashes nothing',
    async (tokenEndpointAuthMethod) => {
      row = { ...row, tokenEndpointAuthMethod };
      for (const endpoint of Object.keys(ENDPOINTS) as Endpoint[]) {
        const given = { endpoint };
        await walk(
          {
            given: { ...given, credential: 'secretInBody' },
            events: ['ASK'],
            ends: 'invalid_client.agent_type_secret',
          },
          () =>
            ask(endpoint, {
              ...REQUESTS[endpoint],
              client_id: AGENT,
              client_secret: SECRET,
            })
        );
        await walk(
          {
            given: { ...given, credential: 'secretInHeader' },
            events: ['ASK'],
            ends: 'invalid_client.agent_type_secret_basic',
          },
          () =>
            ask(endpoint, REQUESTS[endpoint], {
              authorization: `Basic ${Buffer.from(`${AGENT}:${SECRET}`).toString('base64')}`,
            })
        );
      }
      expect(secrets.listByClient).not.toHaveBeenCalled();
      expect(verifyPassword).not.toHaveBeenCalled();
    }
  );

  it.each(['none', 'private_key_jwt'])(
    'refuses one registered for %s that sends no credential',
    async (tokenEndpointAuthMethod) => {
      row = { ...row, tokenEndpointAuthMethod };
      for (const endpoint of Object.keys(ENDPOINTS) as Endpoint[]) {
        await walk(
          {
            given: { endpoint, credential: 'none' },
            events: ['ASK'],
            ends: 'invalid_client.agent_type_no_credential',
          },
          () => ask(endpoint, { ...REQUESTS[endpoint], client_id: AGENT })
        );
      }
    }
  );

  it.each(Object.keys(ENDPOINTS) as Endpoint[])(
    'asks to try again at %s while the store of used assertions is down',
    async (endpoint) => {
      await walk(
        {
          given: { endpoint },
          events: ['ASK', 'FAIL.unavailable'],
          ends: 'temporarily_unavailable.assertion_store',
        },
        async () => {
          storeIsDown();
          const answer = await ask(endpoint, {
            ...REQUESTS[endpoint],
            ...(await assertion()),
          });
          expect(findRefreshToken).not.toHaveBeenCalled();
          return answer;
        }
      );
    }
  );

  it('refuses a used assertion as it refuses any other client one', async () => {
    const used = await assertion();
    const form = { ...REQUESTS.introspection, ...used };
    expect((await ask('introspection', form)).status).toBe(200);
    expect(await ask('introspection', form)).toMatchObject({
      status: 401,
      body: REFUSED,
    });
  });
});

describe(`${id}: which grants an agent type may use`, () => {
  const exchange = { subject_token: 'a.b.c', subject_token_type: ACCESS_TOKEN };

  it.each([
    ['client_credentials', { scope: 'read:notes' }],
    [JWT_BEARER, { assertion: 'a.b.c' }],
    [DEVICE_CODE, { device_code: 'a-device-code' }],
  ])(
    'refuses %s though its row lists it, and records it',
    async (grantType, form) => {
      await walk(
        {
          given: { grant: 'other' },
          events: ['ASK', 'DONE'],
          ends: 'unauthorized_client.agent_type_grant',
        },
        async () => {
          const answer = await ask('token', {
            grant_type: grantType,
            ...form,
            ...(await assertion()),
          });
          expect(answer.body).toEqual({ error: 'unauthorized_client' });
          expect(emitUserEvent).toHaveBeenCalledExactlyOnceWith(
            expect.anything(),
            'urn:qauth:event:token.request_failed:v1-rc.0',
            {
              grantType,
              error: 'unauthorized_client',
              reason: 'grant_type_not_allowed',
            },
            { realmId: REALM.id, clientId: AGENT, actor: 'client' }
          );
          return answer;
        }
      );
    }
  );

  it('refuses an ID-JAG in a token exchange, which it may use for an access token', async () => {
    await walk(
      {
        given: { grant: 'idJag' },
        events: ['ASK', 'DONE'],
        ends: 'invalid_request.agent_type_id_jag',
      },
      async () =>
        ask(
          'token',
          {
            grant_type: EXCHANGE,
            ...exchange,
            requested_token_type: ID_JAG,
            audience: 'https://as.partner.example.com',
            ...(await assertion()),
          },
          await proof()
        )
    );

    const forAccessToken = await ask(
      'token',
      { grant_type: EXCHANGE, ...exchange, ...(await assertion()) },
      await proof()
    );
    // Past the types: the subject token itself is what does not verify.
    expect(forAccessToken.body).toMatchObject({
      error: 'invalid_request',
      error_description: expect.stringContaining('subject_token'),
    });
  });
});

describe(`${id}: the key an agent type proves and its tokens are bound to`, () => {
  /** A refresh with `headers`; the client's row does not say that it sends proofs. */
  const refresh = async (headers: Record<string, string>) => {
    row = { ...row, dpopBoundAccessTokens: false };
    return ask('token', { ...REQUESTS.token, ...(await assertion()) }, headers);
  };

  it.each([
    [
      'without a proof',
      'missing',
      'invalid_dpop_proof.agent_type_proof_required',
      async () => ({}),
    ],
    [
      'whose proof is for another URL',
      'refused',
      'invalid_dpop_proof.agent_type_proof_refused',
      () => proof({ htu: `${ISSUER}/elsewhere` }),
    ],
    [
      'whose proof has no nonce',
      'noNonce',
      'use_dpop_nonce.agent_type',
      () => proof({ nonce: undefined }),
    ],
    [
      'whose proof has a nonce the server did not give',
      'noNonce',
      'use_dpop_nonce.agent_type',
      () => proof({ nonce: 'n'.repeat(43) }),
    ],
  ] as const)(
    'refuses a request of an agent type %s, and reads no grant (RFC 9449 §8, §11.3)',
    async (_what, value, ends, headers) => {
      await walk(
        { given: { proof: value }, events: ['ASK', 'DONE'], ends },
        async () => {
          const answer = await refresh(await headers());
          expect(findRefreshToken).not.toHaveBeenCalled();
          expect(recorded()).toEqual([
            expect.objectContaining({
              error: ends.split('.')[0],
              reason: expect.stringMatching(/^dpop_/),
            }),
          ]);
          return answer;
        }
      );
    }
  );

  it('takes the nonce it gave, in a new proof with a new assertion, and gives the next one', async () => {
    const used = await assertion();
    const asked = await ask(
      'token',
      { ...REQUESTS.token, ...used },
      await proof({ nonce: undefined })
    );
    const nonce = asked.headers['DPoP-Nonce'];
    const again = await ask(
      'token',
      { ...REQUESTS.token, ...used },
      await proof({ nonce })
    );
    expect(again).toMatchObject({ status: 401, body: REFUSED });
    expect(findRefreshToken).not.toHaveBeenCalled();

    const taken = await refresh(await proof({ nonce }));
    expect(findRefreshToken).toHaveBeenCalledOnce();
    expect(taken.headers['DPoP-Nonce']).toMatch(/^[A-Za-z0-9_-]{43}$/);
  });

  it('refuses a used proof as it refuses any other client one', async () => {
    await walk(
      {
        given: { proof: 'used' },
        events: ['ASK', 'DONE', 'DONE'],
        ends: 'invalid_dpop_proof.agent_type_proof_refused',
      },
      async () => {
        const used = await proof();
        expect((await refresh(used)).body).toMatchObject({
          error: 'invalid_grant',
        });
        return refresh(used);
      }
    );
  });

  it('asks to try again while the store of used proofs is down, and records why', async () => {
    await walk(
      {
        events: ['ASK', 'DONE', 'FAIL.unavailable'],
        ends: 'temporarily_unavailable.proof_store',
      },
      async () => {
        storeIsDown('dpop-jti:');
        const answer = await refresh(await proof());
        expect(findRefreshToken).not.toHaveBeenCalled();
        expect(recorded()).toEqual([
          {
            grantType: 'refresh_token',
            error: 'temporarily_unavailable',
            reason: 'dpop_replay_store_unavailable',
          },
        ]);
        return answer;
      }
    );
  });

  it('tells a client that is no agent type invalid_dpop_proof then', async () => {
    row = { ...row, maxAgentMode: null };
    storeIsDown('dpop-jti:');
    expect(await refresh(await proof())).toMatchObject({
      status: 400,
      body: { error: 'invalid_dpop_proof' },
    });
  });

  /** What an exchange of the agent type's own token of a tree answers, narrowed to `resource`. */
  async function narrow(...resource: string[]) {
    row = { ...row, audience: [AGENT, LISTED, `${LISTED}/more`] };
    verifyOwnAccessToken.mockResolvedValue({
      sub: USER,
      clientId: AGENT,
      aud: [AGENT, LISTED, `${LISTED}/more`],
      scope: 'read:notes',
      token_use: 'access',
      jti: '0b7c1d2e-3f40-4a51-8b62-9c73ad84be95',
      iat: Math.floor(Date.now() / 1000),
      exp: Math.floor(Date.now() / 1000) + 600,
      treeId: TREE,
      cnf: { jkt: proofKey.thumbprint },
    });
    const form = new URLSearchParams({
      grant_type: EXCHANGE,
      subject_token: 'a.b.c',
      subject_token_type: ACCESS_TOKEN,
      ...(await assertion()),
    });
    for (const target of resource) form.append('resource', target);
    return httpAnswer(
      await app.inject({
        method: 'POST',
        url: ENDPOINTS.token,
        headers: {
          'content-type': 'application/x-www-form-urlencoded',
          ...(await proof()),
        },
        payload: form.toString(),
      })
    );
  }

  /** The claims of the one token signed. */
  const signed = () => {
    expect(signAccessToken).toHaveBeenCalledOnce();
    return signAccessToken.mock.calls[0]?.[1];
  };

  it('binds no key to a token for the one listed resource, and keeps the key in its row', async () => {
    await walk(
      {
        given: { grant: 'listedLeaf' },
        events: ['ASK', 'DONE', 'DONE'],
        ends: 'bearerLeafAllowed',
      },
      async () => {
        const answer = await narrow(LISTED);
        expect(answer.status, JSON.stringify(answer.body)).toBe(200);
        expect(answer.body).toMatchObject({ token_type: 'Bearer' });
        expect(signed()).toMatchObject({ aud: LISTED, treeId: TREE });
        expect(signed()).not.toHaveProperty('cnf');
        expect(recordTreeToken).toHaveBeenCalledExactlyOnceWith(
          expect.anything(),
          expect.objectContaining({ proofKey: proofKey.thumbprint }),
          expect.anything()
        );
        return answer;
      }
    );
  });

  it.each([
    ['a resource that is not listed', [`${LISTED}/more`]],
    ['the listed resource and one more', [LISTED, `${LISTED}/more`]],
  ])('binds a token for %s', async (_what, resource) => {
    const answer = await narrow(...resource);
    expect(answer.status, JSON.stringify(answer.body)).toBe(200);
    expect(answer.body).toMatchObject({ token_type: 'DPoP' });
    expect(signed()).toMatchObject({ cnf: { jkt: proofKey.thumbprint } });
  });
});

describe('whom the rules leave as they are', () => {
  const ordinary: readonly [string, Record<string, unknown>][] = [
    ['an ordinary client', { isAgent: false, maxAgentMode: null }],
    ['an agent client without a mode', { maxAgentMode: null }],
    ['a client with a mode that is no agent', { isAgent: false }],
  ];

  it.each(ordinary)(
    'takes an untyped assertion of %s, and its secret',
    async (_who, change) => {
      row = { ...row, ...change };
      const byAssertion = await ask('introspection', {
        ...REQUESTS.introspection,
        ...(await assertion({ lifetimeSeconds: 300 })),
      });
      expect(byAssertion.status).toBe(200);

      row = { ...row, tokenEndpointAuthMethod: 'client_secret_post' };
      const bySecret = await ask('introspection', {
        ...REQUESTS.introspection,
        client_id: AGENT,
        client_secret: SECRET,
      });
      expect(bySecret.status).toBe(200);
      expect(verifyPassword).toHaveBeenCalledOnce();
    }
  );

  it.each(ordinary)(
    'starts a device authorization for %s',
    async (_who, change) => {
      row = { ...row, ...change };
      const answer = await ask('deviceAuthorization', {
        ...REQUESTS.deviceAuthorization,
        ...(await assertion({})),
      });
      expect(answer.status, JSON.stringify(answer.body)).toBe(200);
    }
  );

  it.each([
    ['an ordinary client', { isAgent: false, maxAgentMode: null }, true],
    ['an agent type while the switch is off', {}, false],
  ])(
    'answers %s invalid_client while the store of used assertions is down',
    async (_who, change, enabled) => {
      ENV.AUTHORITY_TREE_ENABLED = enabled;
      row = { ...row, ...change };
      storeIsDown();
      const answer = await ask('token', {
        ...REQUESTS.token,
        ...(await assertion()),
      });
      expect(answer).toMatchObject({ status: 401, body: REFUSED });
    }
  );

  it.each([
    ['an agent client without a mode', { maxAgentMode: null }, true],
    ['an agent type while the switch is off', {}, false],
  ])('asks %s for no DPoP proof', async (_who, change, enabled) => {
    ENV.AUTHORITY_TREE_ENABLED = enabled;
    row = { ...row, ...change };
    const answer = await ask('token', {
      ...REQUESTS.token,
      ...(await assertion()),
    });
    expect(findRefreshToken).toHaveBeenCalledOnce();
    expect(answer.headers).not.toHaveProperty('DPoP-Nonce');
  });

  it('leaves an agent type as it is while the switch is off', async () => {
    ENV.AUTHORITY_TREE_ENABLED = false;
    const untyped = await ask('introspection', {
      ...REQUESTS.introspection,
      ...(await assertion({ lifetimeSeconds: 300 })),
    });
    expect(untyped.status).toBe(200);
    row = { ...row, tokenEndpointAuthMethod: 'none' };
    const publicly = await ask('deviceAuthorization', {
      ...REQUESTS.deviceAuthorization,
      client_id: AGENT,
    });
    expect(publicly.status, JSON.stringify(publicly.body)).toBe(200);
  });
});
