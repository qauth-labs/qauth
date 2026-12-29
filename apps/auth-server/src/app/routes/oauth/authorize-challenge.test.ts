import { DpopProofError } from '@qauth-labs/fastify-plugin-dpop';
import {
  InvalidClientError,
  InvalidDpopProofError,
  InvalidRequestError,
  TemporarilyUnavailableError,
  UnauthorizedClientError,
  UseDpopNonceError,
} from '@qauth-labs/shared-errors';
import { defined } from '@qauth-labs/shared-testing/defined';
import type { FastifyInstance, FastifyRequest } from 'fastify';
import {
  beforeAll,
  beforeEach,
  describe,
  expect,
  it,
  type Mock,
  vi,
} from 'vitest';

import {
  CLIENT_ASSERTION_TYPE,
  clientAssertionFields,
  type ClientAssertionKey,
  clientAssertionKey,
  clientJwks,
  signClientAssertion,
} from '../../../testing/client-assertion';
import { clientSecretsStub } from '../../../testing/client-secrets';
import { createMemoryInteractionRedis } from '../../../testing/interaction-redis';
import { testRealm } from '../../../testing/request-realm';
import { REDIS_KEYS } from '../../constants';
import {
  authSessionRoundOf,
  bindAuthSession,
  mintAuthSessionHandle,
  startAuthSession,
  takeAuthSession,
} from '../../helpers/auth-session';
import { firstPartyFlowAllowed } from '../../helpers/first-party-gate';
import { emitUserEvent } from '../../helpers/user-events';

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

// The round itself (#665) has its own tests: here it answers what a test
// sets, and records what the route handed it.
const { roundsRun } = vi.hoisted(() => ({ roundsRun: vi.fn() }));
vi.mock(
  '../../helpers/authorization-challenge-round',
  async (importOriginal) => {
    const actual =
      await importOriginal<
        typeof import('../../helpers/authorization-challenge-round')
      >();
    return { ...actual, createChallengeRounds: () => ({ run: roundsRun }) };
  }
);

const { ENV } = vi.hoisted(() => ({
  ENV: {
    FIRST_PARTY_LOGIN_ENABLED: true,
    FIRST_PARTY_BACKEND_PEERS: [] as string[],
    FIRST_PARTY_BACKEND_PEER_RATE_LIMIT: undefined as number | undefined,
    TOKEN_RATE_LIMIT: 20,
    TOKEN_RATE_LIMIT_LENIENT: 100,
    TOKEN_RATE_WINDOW: 60,
  },
}));
vi.mock('../../../config/env', () => ({ env: ENV }));

import authorizeChallengeRoute, {
  AUTHORIZE_CHALLENGE_BODY_LIMIT,
  authorizeChallengeBodySchema,
  firstPartyGateRefusal,
  repeatedParameters,
  requestedFlow,
} from './authorize-challenge';

const emitUserEventMock = vi.mocked(emitUserEvent);

const ISSUER = 'https://auth.example.com';
const REALM = testRealm({ id: 'realm-1', issuer: ISSUER });
const BACKEND_ID = 'notes-backend';
const PUBLIC_IP = '203.0.113.9';

/** What the route registered: its options and its handler. */
interface Registered {
  url?: string;
  options: RouteOptions;
  handler?: (request: unknown, reply: unknown) => Promise<unknown>;
}

/** The route options a test reads or runs. */
interface RouteOptions {
  bodyLimit: number;
  config: unknown;
  schema: Record<string, unknown>;
  preParsing: (request: unknown, reply: unknown) => Promise<unknown>;
  preValidation: (request: unknown, reply: unknown) => Promise<unknown>;
  onError: (
    request: unknown,
    reply: unknown,
    error: unknown
  ) => Promise<unknown>;
  onSend: (
    request: unknown,
    reply: unknown,
    payload: string
  ) => Promise<string>;
}

let key: ClientAssertionKey;

beforeAll(async () => {
  key = await clientAssertionKey();
});

/** What the round answers by default: the app continues in a browser. */
const REDIRECTED = {
  status: 403,
  body: { error: 'redirect_to_web', iss: ISSUER },
  step: 'initial',
  outcome: 'redirect_to_web',
};

beforeEach(() => {
  emitUserEventMock.mockClear();
  ENV.FIRST_PARTY_LOGIN_ENABLED = true;
  roundsRun.mockReset();
  roundsRun.mockResolvedValue(REDIRECTED);
});

/** A stored client: by default an operator-flagged `native_backend` backend. */
function backendClient(overrides: Record<string, unknown> = {}) {
  return {
    id: 'client-row-1',
    clientId: BACKEND_ID,
    enabled: true,
    suspended: false,
    grantTypes: ['authorization_code', 'refresh_token'],
    scopes: ['openid'],
    audience: null,
    tokenEndpointAuthMethod: 'private_key_jwt',
    jwks: clientJwks(key),
    jwksUri: null,
    firstPartyProfile: 'native_backend',
    firstPartyPolicy: { flows: ['login'] },
    developerId: null,
    isAgent: false,
    dynamicRegisteredAt: null,
    metadata: null,
    environment: 'production',
    ...overrides,
  };
}

function createFastifyStub(client: unknown) {
  // Filled when the route registers; reading `options` before that throws.
  const registered = {} as Registered;
  const written = new Map<string, string>();
  const fastify = {
    withTypeProvider: () => ({
      post: (
        url: string,
        options: RouteOptions,
        handler: Registered['handler']
      ): unknown => {
        registered.url = url;
        registered.options = options;
        registered.handler = handler;
        return fastify;
      },
    }),
    repositories: {
      oauthClientSecrets: clientSecretsStub(),
      oauthClients: { findByClientId: vi.fn(async () => client) },
    },
    passwordHasher: { verifyPassword: vi.fn().mockResolvedValue(true) },
    redis: {
      set: vi.fn(async (k: string, value: string, ...options: unknown[]) => {
        if (options.includes('NX') && written.has(k)) return null;
        written.set(k, value);
        return 'OK';
      }),
    },
    metrics: { firstPartySteps: { inc: vi.fn() } },
    log: { debug: vi.fn(), info: vi.fn(), warn: vi.fn(), error: vi.fn() },
  };
  return {
    fastify: fastify as unknown as FastifyInstance & {
      metrics: { firstPartySteps: { inc: Mock } };
    },
    registered,
  };
}

function makeReply() {
  let statusCode = 200;
  let body: unknown;
  const headers: Record<string, string> = {};
  const reply = {
    headers,
    header(name: string, value: string) {
      headers[name.toLowerCase()] = value;
      return reply;
    },
    code(c: number) {
      statusCode = c;
      return reply;
    },
    send(payload: unknown) {
      body = payload;
      return reply;
    },
    get statusCode() {
      return statusCode;
    },
    get body() {
      return body;
    },
  };
  return reply;
}

function requestOf(
  body: Record<string, unknown>,
  headers: Record<string, string> = {}
) {
  return {
    body,
    headers: {
      'user-agent': 'vitest',
      'content-type': 'application/x-www-form-urlencoded',
      ...headers,
    },
    ip: '198.51.100.7',
    realm: REALM,
  };
}

/** Run the route's request guard, its pre-validation guard, then its handler, as Fastify would. */
async function run(
  registered: Registered,
  request: ReturnType<typeof requestOf>
) {
  const reply = makeReply();
  await registered.options.preParsing(request, reply);
  await registered.options.preValidation(request, reply);
  await defined(registered.handler)(request, reply);
  return reply;
}

/** {@link run} on a form request with `body` and `headers`. */
function call(
  registered: Registered,
  body: Record<string, unknown>,
  headers: Record<string, string> = {}
) {
  return run(registered, requestOf(body, headers));
}

async function assertionBody(
  extra: Record<string, unknown> = { qauth_end_user_ip: PUBLIC_IP },
  lifetimeSeconds?: number
) {
  return clientAssertionFields(key, BACKEND_ID, ISSUER, {
    extra,
    ...(lifetimeSeconds === undefined ? {} : { lifetimeSeconds }),
  });
}

describe('POST /oauth/authorize-challenge (ADR-017, #646)', () => {
  it('registers nothing while FIRST_PARTY_LOGIN_ENABLED is off', async () => {
    ENV.FIRST_PARTY_LOGIN_ENABLED = false;
    const { fastify, registered } = createFastifyStub(backendClient());

    await authorizeChallengeRoute(fastify);

    expect(registered.url).toBeUndefined();
  });

  it('registers the route with its bounds, no CORS and the experimental tag', async () => {
    const { fastify, registered } = createFastifyStub(backendClient());

    await authorizeChallengeRoute(fastify);

    expect(registered.url).toBe('/authorize-challenge');
    expect(registered.options.bodyLimit).toBe(16 * 1024);
    expect(AUTHORIZE_CHALLENGE_BODY_LIMIT).toBe(16384);
    expect(registered.options.config).toMatchObject({
      surface: 'api',
      errorFormat: 'oauth',
      cors: false,
    });
    expect(registered.options.schema['x-qauth-stability']).toBe('experimental');
  });

  it('hands a round 0 that passes to the sign-in round, with the asserted address, and sends its answer', async () => {
    const { fastify, registered } = createFastifyStub(backendClient());
    await authorizeChallengeRoute(fastify);
    roundsRun.mockResolvedValueOnce({
      status: 403,
      body: { error: 'insufficient_authorization', iss: ISSUER },
      step: 'initial',
      outcome: 'insufficient_authorization',
    });

    const reply = await call(registered, {
      ...(await assertionBody()),
      response_type: 'code',
      interaction_types_supported: 'urn:qauth:ia:password:v1-rc.0',
    });

    expect(reply.statusCode).toBe(403);
    expect(reply.body).toEqual({
      error: 'insufficient_authorization',
      iss: ISSUER,
    });
    expect(roundsRun).toHaveBeenCalledWith(
      expect.anything(),
      expect.objectContaining({
        endUserIp: PUBLIC_IP,
        peerIp: '198.51.100.7',
        environment: 'production',
        taken: null,
        body: expect.objectContaining({ response_type: 'code' }),
        client: expect.objectContaining({ clientId: BACKEND_ID }),
      })
    );
    expect(fastify.metrics.firstPartySteps.inc).toHaveBeenCalledWith({
      step: 'initial',
      outcome: 'insufficient_authorization',
    });
  });

  it('sends the Retry-After of a throttled round', async () => {
    const { fastify, registered } = createFastifyStub(backendClient());
    await authorizeChallengeRoute(fastify);
    roundsRun.mockResolvedValueOnce({
      status: 429,
      body: { error: 'temporarily_unavailable', iss: ISSUER },
      retryAfter: 30,
      step: 'initial',
      outcome: 'temporarily_unavailable',
    });

    const reply = await call(registered, await assertionBody());

    expect(reply.statusCode).toBe(429);
    expect(reply.headers['retry-after']).toBe('30');
  });

  it.each([
    ['Origin', { origin: 'https://app.example.com' }],
    ['Sec-Fetch-Site', { 'sec-fetch-site': 'same-site' }],
  ])(
    'refuses a request that carries %s, and audits it',
    async (_name, headers) => {
      const { fastify, registered } = createFastifyStub(backendClient());
      await authorizeChallengeRoute(fastify);

      await expect(
        call(registered, await assertionBody(), headers)
      ).rejects.toBeInstanceOf(InvalidRequestError);
      expect(emitUserEventMock).toHaveBeenCalledWith(
        expect.anything(),
        'urn:qauth:event:authorize_challenge.request_rejected:v1-rc.0',
        {
          error: 'invalid_request',
          reason: 'browser_origin',
          ipSource: 'peer',
          peerIp: '198.51.100.7',
        },
        expect.objectContaining({ realmId: REALM.id })
      );
    }
  );

  it.each([
    ['DPoP (while DPOP_ENABLED is off)', { dpop: 'eyJ.proof' }],
    [
      'OAuth-Client-Attestation',
      { 'oauth-client-attestation': 'eyJ.attestation' },
    ],
    [
      'OAuth-Client-Attestation-PoP',
      { 'oauth-client-attestation-pop': 'eyJ.pop' },
    ],
  ])('refuses a %s header it cannot bind', async (_name, headers) => {
    const { fastify, registered } = createFastifyStub(backendClient());
    await authorizeChallengeRoute(fastify);

    await expect(
      call(registered, await assertionBody(), headers)
    ).rejects.toBeInstanceOf(InvalidRequestError);
    expect(emitUserEventMock).toHaveBeenCalledWith(
      expect.anything(),
      'urn:qauth:event:authorize_challenge.request_rejected:v1-rc.0',
      expect.objectContaining({ reason: 'unsupported_header' }),
      expect.anything()
    );
  });

  it.each([
    ['a JSON body', { 'content-type': 'application/json' }],
    ['a text body', { 'content-type': 'text/plain;charset=UTF-8' }],
    ['no content type', { 'content-type': '' }],
  ])('refuses %s before reading it, and audits it', async (_name, headers) => {
    const { fastify, registered } = createFastifyStub(backendClient());
    await authorizeChallengeRoute(fastify);
    const request = requestOf(await assertionBody(), headers);
    if (headers['content-type'] === '')
      delete (request.headers as Record<string, string>)['content-type'];

    await expect(
      registered.options.preParsing(request, makeReply())
    ).rejects.toBeInstanceOf(InvalidRequestError);
    expect(emitUserEventMock).toHaveBeenCalledWith(
      expect.anything(),
      'urn:qauth:event:authorize_challenge.request_rejected:v1-rc.0',
      expect.objectContaining({ reason: 'unsupported_media_type' }),
      expect.anything()
    );
  });

  it('takes a form whatever charset it names', async () => {
    const { fastify, registered } = createFastifyStub(backendClient());
    await authorizeChallengeRoute(fastify);

    const reply = await call(registered, await assertionBody(), {
      'content-type': 'Application/X-WWW-Form-Urlencoded; charset=UTF-8',
    });

    expect(reply.statusCode).toBe(403);
  });

  it('refuses a CIMD client before it authenticates, fetching no document', async () => {
    const { fastify, registered } = createFastifyStub(null);
    await authorizeChallengeRoute(fastify);
    const cimdClientId = 'https://notes.example.com/client.json';
    const assertion = await signClientAssertion(key, cimdClientId, ISSUER, {
      extra: { qauth_end_user_ip: PUBLIC_IP },
    });

    for (const body of [
      { client_id: cimdClientId },
      {
        client_assertion_type: CLIENT_ASSERTION_TYPE,
        client_assertion: assertion,
      },
    ]) {
      emitUserEventMock.mockClear();
      await expect(call(registered, body)).rejects.toBeInstanceOf(
        UnauthorizedClientError
      );
      expect(emitUserEventMock).toHaveBeenCalledWith(
        expect.anything(),
        'urn:qauth:event:authorize_challenge.client_rejected:v1-rc.0',
        expect.objectContaining({ reason: 'cimd_client', profile: null }),
        // Not authenticated: no client is named.
        expect.not.objectContaining({ clientId: expect.anything() })
      );
    }
    expect(
      fastify.repositories.oauthClients.findByClientId
    ).toHaveBeenCalledWith(REALM.id, cimdClientId);
  });

  it('refuses a repeated parameter', async () => {
    const { fastify, registered } = createFastifyStub(backendClient());
    await authorizeChallengeRoute(fastify);

    await expect(
      call(registered, {
        ...(await assertionBody()),
        scope: ['openid', 'email'],
      })
    ).rejects.toBeInstanceOf(InvalidRequestError);
    expect(emitUserEventMock).toHaveBeenCalledWith(
      expect.anything(),
      'urn:qauth:event:authorize_challenge.request_rejected:v1-rc.0',
      expect.objectContaining({ reason: 'repeated_parameter' }),
      expect.anything()
    );
  });

  describe('the refusals the error handler answers (ADR-017 Decision 11)', () => {
    const validationError = () =>
      Object.assign(new Error('body/prompt Too big'), {
        validation: [{ instancePath: '/prompt', message: 'Too big' }],
        validationContext: 'body',
        statusCode: 400,
        code: 'FST_ERR_VALIDATION',
      });
    const parserError = (statusCode: number, code: string) =>
      Object.assign(new Error('The body could not be read'), {
        statusCode,
        code,
      });

    it.each([
      ['a parameter the schema refuses', validationError, 'invalid_parameter'],
      [
        'a body over the limit',
        () => parserError(413, 'FST_ERR_CTP_BODY_TOO_LARGE'),
        'body_too_large',
      ],
      [
        'a body the form parser cannot read',
        () => parserError(400, 'FST_ERR_CTP_INVALID_CONTENT_LENGTH'),
        'malformed_body',
      ],
    ])(
      'audits and counts %s as invalid_request',
      async (_name, makeError, reason) => {
        const { fastify, registered } = createFastifyStub(backendClient());
        await authorizeChallengeRoute(fastify);

        await registered.options.onError(
          requestOf({}),
          makeReply(),
          makeError()
        );

        expect(emitUserEventMock).toHaveBeenCalledWith(
          expect.anything(),
          'urn:qauth:event:authorize_challenge.request_rejected:v1-rc.0',
          {
            error: 'invalid_request',
            reason,
            ipSource: 'peer',
            peerIp: '198.51.100.7',
          },
          { realmId: REALM.id }
        );
        expect(fastify.metrics.firstPartySteps.inc).toHaveBeenCalledWith({
          step: 'initial',
          outcome: 'invalid_request',
        });
      }
    );

    it('does not audit again a refusal the route audited', async () => {
      const { fastify, registered } = createFastifyStub(
        backendClient({ firstPartyProfile: null })
      );
      await authorizeChallengeRoute(fastify);
      const browser = requestOf(await assertionBody(), {
        origin: 'https://notes.example.com',
      });
      const refusedRequest: unknown = await registered.options
        .preParsing(browser, makeReply())
        .catch((error: unknown) => error);
      const gated = requestOf(await assertionBody());
      const refusedClient: unknown = await call(registered, gated.body).catch(
        (error: unknown) => error
      );
      expect(refusedRequest).toBeInstanceOf(InvalidRequestError);
      expect(refusedClient).toBeInstanceOf(UnauthorizedClientError);
      emitUserEventMock.mockClear();
      fastify.metrics.firstPartySteps.inc.mockClear();

      await registered.options.onError(browser, makeReply(), refusedRequest);
      await registered.options.onError(gated, makeReply(), refusedClient);

      expect(emitUserEventMock).not.toHaveBeenCalled();
      expect(fastify.metrics.firstPartySteps.inc).not.toHaveBeenCalled();
    });

    it.each([
      [
        "the rate limiter's 429",
        () =>
          Object.assign(new Error('Rate limit exceeded'), { statusCode: 429 }),
      ],
      ['a server failure', () => new Error('The database is unreachable')],
      [
        'an error the route did not raise as a refusal',
        () => new InvalidRequestError(),
      ],
    ])('records nothing for %s', async (_name, makeError) => {
      const { fastify, registered } = createFastifyStub(backendClient());
      await authorizeChallengeRoute(fastify);

      await registered.options.onError(requestOf({}), makeReply(), makeError());

      expect(emitUserEventMock).not.toHaveBeenCalled();
      expect(fastify.metrics.firstPartySteps.inc).not.toHaveBeenCalled();
    });

    it('records nothing for a request of no realm', async () => {
      const { fastify, registered } = createFastifyStub(backendClient());
      await authorizeChallengeRoute(fastify);

      await registered.options.onError(
        { ...requestOf({}), realm: null },
        makeReply(),
        validationError()
      );

      expect(emitUserEventMock).not.toHaveBeenCalled();
    });

    it('logs an event it cannot write, and leaves the answer to the error handler', async () => {
      const { fastify, registered } = createFastifyStub(backendClient());
      await authorizeChallengeRoute(fastify);
      emitUserEventMock.mockRejectedValueOnce(
        new Error('The event store is unreachable')
      );
      const request = { ...requestOf({}), log: { error: vi.fn() } };

      await expect(
        registered.options.onError(request, makeReply(), validationError())
      ).resolves.toBeUndefined();
      expect(request.log.error).toHaveBeenCalledWith(
        expect.objectContaining({ reason: 'invalid_parameter' }),
        expect.any(String)
      );
    });
  });

  describe('client authentication (FiPA draft-04 §4.1)', () => {
    it.each([
      [
        'an aud set to the token URL',
        async () =>
          clientAssertionFields(key, BACKEND_ID, ISSUER, {
            audience: `${ISSUER}/oauth/token`,
            extra: { qauth_end_user_ip: PUBLIC_IP },
          }),
      ],
      ['a lifetime over 60 seconds', async () => assertionBody(undefined, 61)],
    ])(
      'refuses %s with invalid_client, and audits it',
      async (_case, fields) => {
        const { fastify, registered } = createFastifyStub(backendClient());
        await authorizeChallengeRoute(fastify);

        await expect(call(registered, await fields())).rejects.toBeInstanceOf(
          InvalidClientError
        );
        expect(emitUserEventMock).toHaveBeenCalledWith(
          expect.anything(),
          'urn:qauth:event:authorize_challenge.request_rejected:v1-rc.0',
          expect.objectContaining({
            error: 'invalid_client',
            reason: 'client_authentication_failed',
          }),
          // The caller did not authenticate: no client is named.
          expect.not.objectContaining({ clientId: expect.anything() })
        );
      }
    );

    it('refuses a replayed jti', async () => {
      const { fastify, registered } = createFastifyStub(backendClient());
      await authorizeChallengeRoute(fastify);
      const body = await assertionBody();

      await call(registered, body);
      await expect(call(registered, body)).rejects.toBeInstanceOf(
        InvalidClientError
      );
    });

    it('refuses an assertion without iat', async () => {
      const { fastify, registered } = createFastifyStub(backendClient());
      await authorizeChallengeRoute(fastify);
      const { SignJWT } = await import('jose');
      const now = Math.floor(Date.now() / 1000);
      const assertion = await new SignJWT({ qauth_end_user_ip: PUBLIC_IP })
        .setProtectedHeader({
          alg: 'ES256',
          kid: key.jwk.kid ?? 'client-key-1',
        })
        .setIssuer(BACKEND_ID)
        .setSubject(BACKEND_ID)
        .setAudience(ISSUER)
        .setJti('no-iat')
        .setExpirationTime(now + 30)
        .sign(key.privateKey);

      await expect(
        call(registered, {
          client_assertion_type: CLIENT_ASSERTION_TYPE,
          client_assertion: assertion,
        })
      ).rejects.toBeInstanceOf(InvalidClientError);
    });
  });

  describe('the first-party gate (FiPA draft-04 §5)', () => {
    it.each([
      [
        'a public client',
        {
          tokenEndpointAuthMethod: 'none',
          firstPartyProfile: null,
          firstPartyPolicy: null,
          jwks: null,
        },
        { client_id: BACKEND_ID },
        'not_first_party',
      ],
      [
        'a secret client',
        {
          tokenEndpointAuthMethod: 'client_secret_post',
          firstPartyProfile: null,
          firstPartyPolicy: null,
        },
        { client_id: BACKEND_ID, client_secret: 'secret' },
        'not_first_party',
      ],
      [
        'a dynamically registered client',
        {
          tokenEndpointAuthMethod: 'client_secret_post',
          firstPartyProfile: null,
          firstPartyPolicy: null,
          dynamicRegisteredAt: 1_765_000_000_000,
        },
        { client_id: BACKEND_ID, client_secret: 'secret' },
        'not_first_party',
      ],
    ])(
      'refuses %s with unauthorized_client, and audits it',
      async (_case, overrides, body, reason) => {
        const { fastify, registered } = createFastifyStub(
          backendClient(overrides)
        );
        await authorizeChallengeRoute(fastify);

        await expect(call(registered, body)).rejects.toBeInstanceOf(
          UnauthorizedClientError
        );
        expect(emitUserEventMock).toHaveBeenCalledWith(
          expect.anything(),
          'urn:qauth:event:authorize_challenge.client_rejected:v1-rc.0',
          expect.objectContaining({
            error: 'unauthorized_client',
            reason,
            flow: 'login',
          }),
          expect.objectContaining({ clientId: BACKEND_ID })
        );
        // A public client proved nothing: it is not the event's actor.
        const options = emitUserEventMock.mock.calls.at(-1)?.[3] as Record<
          string,
          unknown
        >;
        expect(options['actor']).toBe(
          (overrides as Record<string, unknown>)['tokenEndpointAuthMethod'] ===
            'none'
            ? undefined
            : 'client'
        );
      }
    );

    it('refuses a web_redirect client that authenticates with its assertion', async () => {
      const { fastify, registered } = createFastifyStub(
        backendClient({
          firstPartyProfile: 'web_redirect',
          firstPartyPolicy: null,
        })
      );
      await authorizeChallengeRoute(fastify);

      await expect(
        call(registered, await assertionBody())
      ).rejects.toBeInstanceOf(UnauthorizedClientError);
      expect(emitUserEventMock).toHaveBeenCalledWith(
        expect.anything(),
        'urn:qauth:event:authorize_challenge.client_rejected:v1-rc.0',
        expect.objectContaining({
          reason: 'profile_not_native_backend',
          profile: 'web_redirect',
        }),
        expect.anything()
      );
    });

    it('checks no flow on a later round: its transaction runs the one round 0 started', async () => {
      const client = backendClient({
        firstPartyPolicy: { flows: ['register'] },
      });
      const { fastify, registered } = createFastifyStub(client);
      const memory = createMemoryInteractionRedis();
      (fastify as unknown as { redis: unknown }).redis = memory;
      await authorizeChallengeRoute(fastify);
      const redis = memory as unknown as FastifyInstance['redis'];
      const sessionRealm = testRealm({
        id: '0199a000-0000-7000-8000-000000000001',
        issuer: ISSUER,
      });
      const { handle } = await startAuthSession(redis, {
        realmId: sessionRealm.id,
        clientId: BACKEND_ID,
        endUserIp: PUBLIC_IP,
        ttlSeconds: 600,
      });

      await run(registered, {
        ...requestOf({ ...(await assertionBody()), auth_session: handle }),
        realm: sessionRealm,
        log: { debug: vi.fn(), info: vi.fn(), warn: vi.fn(), error: vi.fn() },
      } as never);

      expect(roundsRun).toHaveBeenCalledWith(
        expect.anything(),
        expect.objectContaining({
          taken: expect.objectContaining({ clientId: BACKEND_ID }),
        })
      );
    });

    it('refuses a flow the client does not list', async () => {
      const { fastify, registered } = createFastifyStub(backendClient());
      await authorizeChallengeRoute(fastify);

      await expect(
        call(registered, { ...(await assertionBody()), prompt: 'create' })
      ).rejects.toBeInstanceOf(UnauthorizedClientError);
      expect(emitUserEventMock).toHaveBeenCalledWith(
        expect.anything(),
        'urn:qauth:event:authorize_challenge.client_rejected:v1-rc.0',
        expect.objectContaining({
          reason: 'flow_not_allowed',
          flow: 'register',
        }),
        expect.anything()
      );
    });
  });

  describe('the end-user address', () => {
    it('refuses an assertion that carries none with invalid_request', async () => {
      const { fastify, registered } = createFastifyStub(backendClient());
      await authorizeChallengeRoute(fastify);

      await expect(
        call(registered, await assertionBody({}))
      ).rejects.toBeInstanceOf(InvalidRequestError);
      expect(emitUserEventMock).toHaveBeenCalledWith(
        expect.anything(),
        'urn:qauth:event:authorize_challenge.request_rejected:v1-rc.0',
        expect.objectContaining({
          reason: 'end_user_ip_missing',
          ipSource: 'peer',
        }),
        expect.objectContaining({ clientId: BACKEND_ID })
      );
    });

    it('refuses a private address outside development', async () => {
      const { fastify, registered } = createFastifyStub(backendClient());
      await authorizeChallengeRoute(fastify);

      await expect(
        call(
          registered,
          await assertionBody({ qauth_end_user_ip: '192.168.1.20' })
        )
      ).rejects.toBeInstanceOf(InvalidRequestError);
      expect(emitUserEventMock).toHaveBeenCalledWith(
        expect.anything(),
        'urn:qauth:event:authorize_challenge.request_rejected:v1-rc.0',
        expect.objectContaining({ reason: 'end_user_ip_not_public' }),
        expect.anything()
      );
    });

    it('takes a private address in development, canonicalised', async () => {
      const { fastify, registered } = createFastifyStub(
        backendClient({ environment: 'development' })
      );
      const realm = testRealm({
        id: 'realm-1',
        issuer: ISSUER,
        maxEnvironmentLaxity: 'development',
      });
      await authorizeChallengeRoute(fastify);
      const request = {
        ...requestOf(
          await assertionBody({ qauth_end_user_ip: '::ffff:192.168.1.20' })
        ),
        realm,
      };
      const reply = await run(registered, request);

      expect(reply.statusCode).toBe(403);
      expect(roundsRun).toHaveBeenCalledWith(
        expect.anything(),
        expect.objectContaining({
          endUserIp: '192.168.1.20',
          environment: 'development',
        })
      );
    });
  });

  describe('the auth_session of a later round (#647, ADR-017 Decision 6)', () => {
    const SESSION_REALM = testRealm({
      id: '0199a000-0000-7000-8000-000000000001',
      issuer: ISSUER,
    });
    const OTHER_ID = 'other-backend';
    const SESSION_EVENT =
      'urn:qauth:event:authorize_challenge.session_rejected:v1-rc.0';

    /** The stub, with the in-memory Redis the auth_session store writes to. */
    function sessionStub(client: unknown = backendClient()) {
      const stub = createFastifyStub(client);
      const memory = createMemoryInteractionRedis();
      (stub.fastify as unknown as { redis: unknown }).redis = memory;
      return {
        ...stub,
        memory,
        redis: memory as unknown as FastifyInstance['redis'],
      };
    }

    /** A request of the session realm, as Fastify hands it to the route. */
    function sessionRequest(body: Record<string, unknown>) {
      return {
        ...requestOf(body),
        realm: SESSION_REALM,
        log: { debug: vi.fn(), info: vi.fn(), warn: vi.fn(), error: vi.fn() },
      };
    }

    /** The audience of the session realm's assertions. */
    async function sessionAssertion(clientId = BACKEND_ID, ip = PUBLIC_IP) {
      return clientAssertionFields(key, clientId, ISSUER, {
        extra: { qauth_end_user_ip: ip },
      });
    }

    /** A transaction the backend holds, as a later round of #665 binds it. */
    async function liveTransaction(
      redis: FastifyInstance['redis'],
      clientId = BACKEND_ID
    ) {
      return startAuthSession(redis, {
        realmId: SESSION_REALM.id,
        clientId,
        endUserIp: PUBLIC_IP,
        ttlSeconds: 600,
      });
    }

    describe('the DPoP proof of a round (RFC 9449, FiPA draft-04 §9.5.1, §9.6.1, #716)', () => {
      const KEY_A = 'A'.repeat(43);
      const KEY_B = 'B'.repeat(43);
      const REJECTED =
        'urn:qauth:event:authorize_challenge.request_rejected:v1-rc.0';
      const BOUND = { dpopBoundAccessTokens: true };

      /**
       * {@link sessionStub} with DPOP_ENABLED on: the verifier refuses a
       * request without a proof, and answers each proof as `verdict` says, a
       * thumbprint or a refusal.
       */
      async function dpopStub(
        verdict: () => string,
        client: unknown = backendClient(BOUND)
      ) {
        const stub = sessionStub(client);
        const verifyRequest = vi.fn(async (request: FastifyRequest) => {
          if (request.headers['dpop'] === undefined)
            throw new DpopProofError('missing-proof');
          return { thumbprint: verdict(), nextNonce: 'next-1' };
        });
        Object.assign(stub.fastify, {
          dpop: { algorithms: ['ES256'], verifyRequest },
        });
        await authorizeChallengeRoute(stub.fastify);
        return { ...stub, verifyRequest };
      }

      async function proved(
        body: Record<string, unknown> = {},
        proof: string | null = 'eyJ.p'
      ) {
        const request = sessionRequest({
          ...(await sessionAssertion()),
          ...body,
        });
        if (proof !== null) Object.assign(request.headers, { dpop: proof });
        return request;
      }

      function rejections() {
        return emitUserEventMock.mock.calls
          .filter(([, type]) => type === REJECTED)
          .map(([, , data]) => data);
      }

      /** Start a transaction bound to `dpopJkt`, or to no key. */
      function transactionOf(
        redis: FastifyInstance['redis'],
        dpopJkt?: string
      ) {
        return startAuthSession(redis, {
          realmId: SESSION_REALM.id,
          clientId: BACKEND_ID,
          endUserIp: PUBLIC_IP,
          ttlSeconds: 600,
          ...(dpopJkt === undefined ? {} : { dpopJkt }),
        });
      }

      it('checks the proof with a server nonce, binds the round to its key and sends the next nonce', async () => {
        const { registered, verifyRequest } = await dpopStub(() => KEY_A);

        const reply = await run(registered, await proved());

        expect(verifyRequest).toHaveBeenCalledExactlyOnceWith(
          expect.anything(),
          expect.objectContaining({ requireNonce: true })
        );
        expect(roundsRun).toHaveBeenCalledWith(
          expect.anything(),
          expect.objectContaining({ dpopJkt: KEY_A, taken: null })
        );
        expect(reply.headers['dpop-nonce']).toBe('next-1');
      });

      it('answers a proof without a nonce use_dpop_nonce with the nonce to use, audited (RFC 9449 §8)', async () => {
        const { registered } = await dpopStub(() => {
          throw new DpopProofError('nonce-required', 'fresh-1');
        });

        const refused = await run(registered, await proved()).catch(
          (error: unknown) => error
        );

        expect(refused).toBeInstanceOf(UseDpopNonceError);
        expect(refused).toMatchObject({ nonce: 'fresh-1' });
        expect(rejections()).toEqual([
          expect.objectContaining({
            error: 'use_dpop_nonce',
            reason: 'dpop_nonce_required',
          }),
        ]);
        expect(roundsRun).not.toHaveBeenCalled();
      });

      it('refuses a DPoP-bound client that sends no proof, and a proof that fails a check', async () => {
        const missing = await dpopStub(() => KEY_A);
        await expect(
          run(missing.registered, await proved({}, null))
        ).rejects.toBeInstanceOf(InvalidDpopProofError);

        const failed = await dpopStub(() => {
          throw new DpopProofError('signature');
        });
        await expect(
          run(failed.registered, await proved())
        ).rejects.toBeInstanceOf(InvalidDpopProofError);
        expect(rejections()).toEqual([
          expect.objectContaining({
            error: 'invalid_dpop_proof',
            reason: 'dpop_missing_proof',
          }),
          expect.objectContaining({
            error: 'invalid_dpop_proof',
            reason: 'dpop_proof_refused',
          }),
        ]);
        expect(roundsRun).not.toHaveBeenCalled();
      });

      it('lets a client whose operator switched DPoP off go on without a proof', async () => {
        const { registered } = await dpopStub(
          () => KEY_A,
          backendClient({ dpopBoundAccessTokens: false })
        );
        await run(registered, await proved({}, null));
        expect(roundsRun).toHaveBeenCalledWith(
          expect.anything(),
          expect.objectContaining({ dpopJkt: null })
        );
      });

      it('fails closed with 503 when the used proofs or the nonce key cannot be read', async () => {
        for (const failure of [
          new DpopProofError('replay-store-unavailable'),
          new Error('signer unreachable'),
        ]) {
          const { registered } = await dpopStub(() => {
            throw failure;
          });
          await expect(run(registered, await proved())).rejects.toBeInstanceOf(
            TemporarilyUnavailableError
          );
        }
        expect(rejections()).toEqual([
          expect.objectContaining({ reason: 'sign_in_unavailable' }),
          expect.objectContaining({ reason: 'sign_in_unavailable' }),
        ]);
      });

      it('takes a bound auth_session only with a proof of its key, and a refusal leaves it live', async () => {
        let presented = KEY_B;
        const { registered, redis } = await dpopStub(() => presented);
        const owner = await transactionOf(redis, KEY_A);

        await expect(
          run(registered, await proved({ auth_session: owner.handle }))
        ).rejects.toBeInstanceOf(InvalidDpopProofError);
        expect(rejections()).toEqual([
          expect.objectContaining({ reason: 'dpop_key_mismatch' }),
        ]);

        presented = KEY_A;
        await run(registered, await proved({ auth_session: owner.handle }));
        expect(roundsRun).toHaveBeenCalledExactlyOnceWith(
          expect.anything(),
          expect.objectContaining({
            dpopJkt: KEY_A,
            taken: expect.objectContaining({
              transactionId: owner.state.transactionId,
            }),
          })
        );
      });

      it('refuses a bound auth_session without a proof, also of a client with DPoP switched off', async () => {
        const { registered, redis } = await dpopStub(
          () => KEY_A,
          backendClient({ dpopBoundAccessTokens: false })
        );
        const owner = await transactionOf(redis, KEY_A);

        await expect(
          run(registered, await proved({ auth_session: owner.handle }, null))
        ).rejects.toBeInstanceOf(InvalidDpopProofError);
        expect(rejections()).toEqual([
          expect.objectContaining({ reason: 'dpop_missing_proof' }),
        ]);
      });

      it('answers a proof on an unbound auth_session invalid_session: the client starts again', async () => {
        const { registered, redis } = await dpopStub(() => KEY_A);
        const owner = await transactionOf(redis);

        const reply = await run(
          registered,
          await proved({ auth_session: owner.handle })
        );

        expect(reply.statusCode).toBe(400);
        expect(reply.body).toEqual({ error: 'invalid_session', iss: ISSUER });
        expect(emitUserEventMock).toHaveBeenCalledWith(
          expect.anything(),
          SESSION_EVENT,
          expect.objectContaining({ reason: 'dpop_not_bound' }),
          expect.anything()
        );
      });

      it('answers a bound auth_session invalid_session once DPOP_ENABLED is off', async () => {
        const { fastify, registered, redis } = sessionStub(
          backendClient(BOUND)
        );
        await authorizeChallengeRoute(fastify);
        const owner = await transactionOf(redis, KEY_A);

        const reply = await run(
          registered,
          await proved({ auth_session: owner.handle }, null)
        );

        expect(reply.body).toEqual({ error: 'invalid_session', iss: ISSUER });
        expect(emitUserEventMock).toHaveBeenCalledWith(
          expect.anything(),
          SESSION_EVENT,
          expect.objectContaining({ reason: 'dpop_disabled' }),
          expect.anything()
        );
      });
    });

    it('bounds the authorization request in the schema, as /oauth/authorize does', () => {
      const parse = (body: Record<string, string>) =>
        authorizeChallengeBodySchema.safeParse(body).success;
      const urn = (index: number) => `urn:qauth:ia:step${index}:v1-rc.0`;
      const listing = (count: number) =>
        Array.from({ length: count }, (_, i) => urn(i)).join(',');
      // interaction_types_supported: at most 16 entries and 1024 bytes.
      expect(parse({ interaction_types_supported: listing(16) })).toBe(true);
      expect(parse({ interaction_types_supported: listing(17) })).toBe(false);
      expect(parse({ interaction_types_supported: 'a'.repeat(1025) })).toBe(
        false
      );
      expect(parse({ interaction_types_supported: `${'é'.repeat(513)}` })).toBe(
        false
      );
      // max_age: a digit string of at most ten years, kept as sent.
      expect(authorizeChallengeBodySchema.parse({ max_age: '0' }).max_age).toBe(
        '0'
      );
      expect(parse({ max_age: '-1' })).toBe(false);
      expect(parse({ max_age: '315360001' })).toBe(false);
      // code_challenge: RFC 7636 §4.2; resource: an absolute URI without fragment.
      expect(parse({ code_challenge: 'short' })).toBe(false);
      expect(parse({ resource: 'https://api.example.com/#frag' })).toBe(false);
      expect(parse({ login_hint: `${'a'.repeat(250)}@b.co` })).toBe(false);
    });

    it('bounds the handle in the schema: exactly 43 base64url characters', () => {
      const parse = (auth_session: string) =>
        authorizeChallengeBodySchema.safeParse({ auth_session }).success;
      expect(parse(mintAuthSessionHandle())).toBe(true);
      expect(parse('a'.repeat(42))).toBe(false);
      expect(parse('a'.repeat(44))).toBe(false);
      expect(parse(`${'a'.repeat(42)}=`)).toBe(false);
    });

    it('answers a handle QAuth does not hold 400 invalid_session, audited as unknown', async () => {
      const { fastify, registered } = sessionStub();
      await authorizeChallengeRoute(fastify);

      const reply = await run(
        registered,
        sessionRequest({
          ...(await sessionAssertion()),
          auth_session: mintAuthSessionHandle(),
        })
      );

      expect(reply.statusCode).toBe(400);
      expect(reply.body).toEqual({ error: 'invalid_session', iss: ISSUER });
      expect(emitUserEventMock).toHaveBeenCalledWith(
        expect.anything(),
        SESSION_EVENT,
        { reason: 'unknown', ipSource: 'asserted', peerIp: '198.51.100.7' },
        expect.objectContaining({
          clientId: BACKEND_ID,
          actor: 'client',
          ip: PUBLIC_IP,
        })
      );
      expect(fastify.metrics.firstPartySteps.inc).toHaveBeenCalledWith({
        step: 'continued',
        outcome: 'invalid_session',
      });
    });

    it("refuses another client's handle as client_mismatch, and the owner's transaction lives on", async () => {
      const { fastify, registered, redis } = sessionStub(
        backendClient({ clientId: OTHER_ID })
      );
      await authorizeChallengeRoute(fastify);
      const owner = await liveTransaction(redis);

      const reply = await run(
        registered,
        sessionRequest({
          ...(await sessionAssertion(OTHER_ID)),
          auth_session: owner.handle,
        })
      );

      expect(reply.statusCode).toBe(400);
      expect(reply.body).toEqual({ error: 'invalid_session', iss: ISSUER });
      expect(emitUserEventMock).toHaveBeenCalledWith(
        expect.anything(),
        SESSION_EVENT,
        {
          reason: 'client_mismatch',
          transactionId: owner.state.transactionId,
          ipSource: 'asserted',
          peerIp: '198.51.100.7',
        },
        expect.objectContaining({ clientId: OTHER_ID })
      );
      const still = await takeAuthSession(
        redis,
        {
          realmId: SESSION_REALM.id,
          clientId: BACKEND_ID,
          handle: owner.handle,
          endUserIp: PUBLIC_IP,
        },
        fastify.log
      );
      expect(still.taken).toBe(true);
    });

    it('ends the live transaction when its client replays a used handle, audited as a replay', async () => {
      const { fastify, registered, redis } = sessionStub();
      await authorizeChallengeRoute(fastify);
      const owner = await liveTransaction(redis);
      const round = await takeAuthSession(
        redis,
        {
          realmId: SESSION_REALM.id,
          clientId: BACKEND_ID,
          handle: owner.handle,
          endUserIp: PUBLIC_IP,
        },
        fastify.log
      );
      if (!round.taken) throw new Error('expected the handle to be taken');
      const next = await bindAuthSession(redis, round.state);

      const reply = await run(
        registered,
        sessionRequest({
          ...(await sessionAssertion()),
          auth_session: owner.handle,
        })
      );

      expect(reply.body).toEqual({ error: 'invalid_session', iss: ISSUER });
      expect(emitUserEventMock).toHaveBeenCalledWith(
        expect.anything(),
        SESSION_EVENT,
        expect.objectContaining({
          reason: 'replay',
          transactionId: owner.state.transactionId,
        }),
        expect.anything()
      );
      // The transaction ended: its current handle is spent too.
      expect(
        await redis.get(
          REDIS_KEYS.AUTH_SESSION_TRANSACTION(
            SESSION_REALM.id,
            owner.state.transactionId
          )
        )
      ).toBeNull();
      expect(next).not.toBeNull();
    });

    it('takes a live handle once, audits a moved end user and hands its state to the round', async () => {
      const { fastify, registered, redis } = sessionStub();
      await authorizeChallengeRoute(fastify);
      const owner = await liveTransaction(redis);
      const request = sessionRequest({
        ...(await sessionAssertion(BACKEND_ID, '192.0.2.200')),
        auth_session: owner.handle,
      });

      const reply = await run(registered, request);

      expect(reply.statusCode).toBe(403);
      expect(reply.body).toEqual({ error: 'redirect_to_web', iss: ISSUER });
      expect(authSessionRoundOf(request as unknown as FastifyRequest)).toBe(
        owner.state.transactionId
      );
      expect(roundsRun).toHaveBeenCalledWith(
        request,
        expect.objectContaining({
          endUserIp: '192.0.2.200',
          taken: expect.objectContaining({
            transactionId: owner.state.transactionId,
            rounds: 2,
            ipChanges: 1,
          }),
        })
      );
      expect(emitUserEventMock).toHaveBeenCalledWith(
        expect.anything(),
        'urn:qauth:event:authorize_challenge.end_user_ip_changed:v1-rc.0',
        {
          transactionId: owner.state.transactionId,
          previousIp: PUBLIC_IP,
          changes: 1,
          ipSource: 'asserted',
          peerIp: '198.51.100.7',
        },
        expect.objectContaining({ clientId: BACKEND_ID, ip: '192.0.2.200' })
      );
    });

    it.each(['dpop_jkt', 'request', 'request_uri'])(
      'refuses %s on any round, before taking a handle: the transaction stays live',
      async (parameter) => {
        const { fastify, registered, redis } = sessionStub();
        await authorizeChallengeRoute(fastify);
        const owner = await liveTransaction(redis);

        for (const body of [
          { ...(await sessionAssertion()), [parameter]: 'value' },
          {
            ...(await sessionAssertion()),
            auth_session: owner.handle,
            [parameter]: 'value',
          },
        ]) {
          await expect(
            run(registered, sessionRequest(body))
          ).rejects.toBeInstanceOf(InvalidRequestError);
        }
        expect(
          emitUserEventMock.mock.calls.filter(([, type]) =>
            String(type).includes('request_rejected')
          )
        ).toHaveLength(2);
        expect(emitUserEventMock).toHaveBeenCalledWith(
          expect.anything(),
          'urn:qauth:event:authorize_challenge.request_rejected:v1-rc.0',
          expect.objectContaining({ reason: 'unsupported_parameter' }),
          expect.anything()
        );
        expect(roundsRun).not.toHaveBeenCalled();
        const still = await takeAuthSession(
          redis,
          {
            realmId: SESSION_REALM.id,
            clientId: BACKEND_ID,
            handle: owner.handle,
            endUserIp: PUBLIC_IP,
          },
          fastify.log
        );
        expect(still.taken).toBe(true);
      }
    );

    it.each([
      'response_type',
      'code_challenge',
      'scope',
      'prompt',
      'max_age',
      'interaction_types_supported',
    ])(
      'refuses %s on a later round before taking its handle: the transaction stays live',
      async (parameter) => {
        const { fastify, registered, redis } = sessionStub();
        await authorizeChallengeRoute(fastify);
        const owner = await liveTransaction(redis);
        const values: Record<string, string> = {
          response_type: 'code',
          code_challenge: 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM',
          scope: 'openid',
          prompt: 'login',
          max_age: '0',
          interaction_types_supported: 'urn:qauth:ia:password:v1-rc.0',
        };

        await expect(
          run(
            registered,
            sessionRequest({
              ...(await sessionAssertion()),
              auth_session: owner.handle,
              [parameter]: values[parameter],
            })
          )
        ).rejects.toBeInstanceOf(InvalidRequestError);
        expect(emitUserEventMock).toHaveBeenCalledWith(
          expect.anything(),
          'urn:qauth:event:authorize_challenge.request_rejected:v1-rc.0',
          {
            error: 'invalid_request',
            reason: 'frozen_parameter',
            ipSource: 'asserted',
            peerIp: '198.51.100.7',
          },
          expect.objectContaining({ clientId: BACKEND_ID, ip: PUBLIC_IP })
        );
        expect(roundsRun).not.toHaveBeenCalled();
        // The handle was not taken: the transaction goes on with it.
        const still = await takeAuthSession(
          redis,
          {
            realmId: SESSION_REALM.id,
            clientId: BACKEND_ID,
            handle: owner.handle,
            endUserIp: PUBLIC_IP,
          },
          fastify.log
        );
        expect(still.taken).toBe(true);
      }
    );

    it('audits nothing of the end user when the address stays', async () => {
      const { fastify, registered, redis } = sessionStub();
      await authorizeChallengeRoute(fastify);
      const owner = await liveTransaction(redis);

      await run(
        registered,
        sessionRequest({
          ...(await sessionAssertion()),
          auth_session: owner.handle,
        })
      );

      expect(emitUserEventMock).not.toHaveBeenCalledWith(
        expect.anything(),
        'urn:qauth:event:authorize_challenge.end_user_ip_changed:v1-rc.0',
        expect.anything(),
        expect.anything()
      );
    });

    it('refuses the round 503 temporarily_unavailable when the store fails, audited (fail closed)', async () => {
      const { fastify, registered, memory } = sessionStub();
      await authorizeChallengeRoute(fastify);
      vi.mocked(memory.get).mockRejectedValueOnce(new Error('connection lost'));
      const request = sessionRequest({
        ...(await sessionAssertion()),
        auth_session: mintAuthSessionHandle(),
      });

      await expect(run(registered, request)).rejects.toMatchObject({
        statusCode: 503,
        message: 'temporarily_unavailable',
        retryAfterSeconds: 5,
      });
      expect(emitUserEventMock).toHaveBeenCalledWith(
        expect.anything(),
        'urn:qauth:event:authorize_challenge.request_rejected:v1-rc.0',
        {
          error: 'temporarily_unavailable',
          reason: 'session_store_unavailable',
          ipSource: 'asserted',
          peerIp: '198.51.100.7',
        },
        expect.objectContaining({ clientId: BACKEND_ID, ip: PUBLIC_IP })
      );
      expect(request.log.error).toHaveBeenCalled();
    });
  });

  describe('the wire', () => {
    /** Run the route's onSend on `body`, answered with `statusCode`. */
    async function send(statusCode: number, body: Record<string, unknown>) {
      const { fastify, registered } = createFastifyStub(backendClient());
      await authorizeChallengeRoute(fastify);
      const reply = {
        statusCode,
        header: () => reply,
        removeHeader: () => reply,
      };
      return JSON.parse(
        await registered.options.onSend(
          { realm: REALM },
          reply,
          JSON.stringify(body)
        )
      );
    }

    it('sends an auth_session only with a 403 insufficient_authorization or a 429 (#647)', async () => {
      const handle = mintAuthSessionHandle();
      expect(
        await send(403, {
          error: 'insufficient_authorization',
          auth_session: handle,
        })
      ).toEqual({
        error: 'insufficient_authorization',
        auth_session: handle,
        iss: ISSUER,
      });
      expect(
        await send(429, {
          error: 'temporarily_unavailable',
          auth_session: handle,
        })
      ).toEqual({
        error: 'temporarily_unavailable',
        auth_session: handle,
        iss: ISSUER,
      });
      // The code's 200 (FiPA §5.2.1) and every other answer go without one.
      expect(
        await send(200, { authorization_code: 'code-1', auth_session: handle })
      ).toEqual({
        authorization_code: 'code-1',
        iss: ISSUER,
      });
      expect(
        await send(403, { error: 'redirect_to_web', auth_session: handle })
      ).toEqual({
        error: 'redirect_to_web',
        iss: ISSUER,
      });
      expect(
        await send(400, { error: 'invalid_session', auth_session: handle })
      ).toEqual({
        error: 'invalid_session',
        iss: ISSUER,
      });
    });

    it('gives an error body iss, drops error_description and sets no-store and no cookie', async () => {
      const { fastify, registered } = createFastifyStub(backendClient());
      await authorizeChallengeRoute(fastify);
      const headers = new Map<string, string>([['set-cookie', 'a=b']]);
      const reply = {
        header(name: string, value: string) {
          headers.set(name.toLowerCase(), value);
          return reply;
        },
        removeHeader(name: string) {
          headers.delete(name.toLowerCase());
          return reply;
        },
      };

      const payload = await registered.options.onSend(
        { realm: REALM },
        reply,
        JSON.stringify({ error: 'invalid_request', error_description: 'why' })
      );

      expect(JSON.parse(payload)).toEqual({
        error: 'invalid_request',
        iss: ISSUER,
      });
      expect(headers.get('cache-control')).toBe('no-store');
      expect(headers.has('set-cookie')).toBe(false);
    });
  });
});

describe('requestedFlow', () => {
  it('reads registration from prompt=create, reset from its step, and a sign-in otherwise', () => {
    expect(requestedFlow({})).toBe('login');
    expect(requestedFlow({ prompt: 'login' })).toBe('login');
    expect(requestedFlow({ prompt: 'create' })).toBe('register');
    expect(requestedFlow({ prompt: 'login create' })).toBe('register');
    expect(
      requestedFlow({
        qauth_interaction_type: 'urn:qauth:ia:password_reset:v1-rc.0',
      })
    ).toBe('reset');
  });
});

describe('firstPartyGateRefusal', () => {
  it('lets a native_backend client through for a flow it lists', () => {
    expect(firstPartyGateRefusal(backendClient() as never, 'login')).toBeNull();
    expect(
      firstPartyGateRefusal(
        backendClient({
          firstPartyPolicy: { flows: ['login', 'reset'] },
        }) as never,
        'reset'
      )
    ).toBeNull();
  });

  it.each<[string, Record<string, unknown>, string]>([
    ['a disabled client', { enabled: false }, 'client_disabled'],
    ['a suspended client', { suspended: true }, 'client_disabled'],
    ['an agent', { isAgent: true }, 'not_first_party'],
    ['a client a developer owns', { developerId: 'dev-1' }, 'not_first_party'],
    [
      'a CIMD client',
      { metadata: { registrationType: 'cimd' } },
      'not_first_party',
    ],
    [
      'a native_backend client without authorization_code',
      { grantTypes: ['client_credentials'] },
      'authorization_code_grant_missing',
    ],
    [
      'a policy that does not parse',
      { firstPartyPolicy: { flows: [] } },
      'not_first_party',
    ],
    [
      'a native_backend client without the code response type',
      { responseTypes: [] },
      'code_response_type_missing',
    ],
  ])('refuses %s', (_case, overrides, reason) => {
    expect(
      firstPartyGateRefusal(backendClient(overrides) as never, 'login')
    ).toBe(reason);
  });
});

describe('firstPartyFlowAllowed (#665)', () => {
  it('lets a client run only a flow it lists, and checks no flow when none is named', () => {
    const resetter = backendClient({
      firstPartyPolicy: { flows: ['login', 'reset'] },
    }) as never;
    expect(firstPartyFlowAllowed(resetter, 'reset')).toBe(true);
    expect(firstPartyFlowAllowed(resetter, 'register')).toBe(false);
    expect(firstPartyFlowAllowed(null, 'login')).toBe(false);
    expect(
      firstPartyFlowAllowed(backendClient({ enabled: false }) as never, 'login')
    ).toBe(false);
    expect(firstPartyGateRefusal(resetter, null)).toBeNull();
    expect(
      firstPartyGateRefusal(backendClient({ enabled: false }) as never, null)
    ).toBe('client_disabled');
  });
});

describe('repeatedParameters', () => {
  it('names each parameter the form carried more than once', () => {
    expect(
      repeatedParameters({ a: '1', b: ['1', '2'], c: ['x', 'y'] })
    ).toEqual(['b', 'c']);
    expect(repeatedParameters({ a: '1' })).toEqual([]);
    expect(repeatedParameters(undefined)).toEqual([]);
  });
});

describe('the assertion helper', () => {
  it('signs the extra claims it is given', async () => {
    const assertion = await signClientAssertion(key, BACKEND_ID, ISSUER, {
      extra: { qauth_end_user_ip: PUBLIC_IP },
    });
    const { decodeJwt } = await import('jose');
    expect(decodeJwt(assertion)).toMatchObject({
      qauth_end_user_ip: PUBLIC_IP,
    });
  });
});
