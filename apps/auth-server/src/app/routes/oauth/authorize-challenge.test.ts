import {
  InvalidClientError,
  InvalidRequestError,
  UnauthorizedClientError,
} from '@qauth-labs/shared-errors';
import type { FastifyInstance } from 'fastify';
import { beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';

import {
  CLIENT_ASSERTION_TYPE,
  clientAssertionFields,
  type ClientAssertionKey,
  clientAssertionKey,
  clientJwks,
  signClientAssertion,
} from '../../../testing/client-assertion';
import { clientSecretsStub } from '../../../testing/client-secrets';
import { testRealm } from '../../../testing/request-realm';
import { emitUserEvent } from '../../helpers/user-events';

vi.mock('../../helpers/user-events', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../../helpers/user-events')>();
  const { checkedEmitUserEvent } = await import('../../../testing/user-events');
  return { ...actual, emitUserEvent: vi.fn(checkedEmitUserEvent(actual.userEventFor)) };
});

vi.mock('../../helpers/timing', () => ({
  ensureMinimumResponseTime: vi.fn().mockResolvedValue(undefined),
}));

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
  options?: any;
  handler?: (request: any, reply: any) => Promise<unknown>;
}

let key: ClientAssertionKey;

beforeAll(async () => {
  key = await clientAssertionKey();
});

beforeEach(() => {
  emitUserEventMock.mockClear();
  ENV.FIRST_PARTY_LOGIN_ENABLED = true;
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
  const registered: Registered = {};
  const written = new Map<string, string>();
  const fastify: any = {
    withTypeProvider: () => ({
      post: (url: string, options: unknown, handler: Registered['handler']) => {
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
  return { fastify: fastify as FastifyInstance & { metrics: any }, registered };
}

function makeReply() {
  let statusCode = 200;
  let body: unknown;
  const reply = {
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

function requestOf(body: Record<string, unknown>, headers: Record<string, string> = {}) {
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
async function run(registered: Registered, request: ReturnType<typeof requestOf>) {
  const reply = makeReply();
  await registered.options.onRequest(request, reply);
  await registered.options.preValidation(request, reply);
  await registered.handler!(request, reply);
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

  it('answers a native_backend client 403 redirect_to_web with iss, and records the asserted address', async () => {
    const { fastify, registered } = createFastifyStub(backendClient());
    await authorizeChallengeRoute(fastify);

    const reply = await call(registered, await assertionBody());

    expect(reply.statusCode).toBe(403);
    expect(reply.body).toEqual({ error: 'redirect_to_web', iss: ISSUER });
    expect(emitUserEventMock).toHaveBeenCalledWith(
      expect.anything(),
      'urn:qauth:event:authorize_challenge.redirected_to_web:v1-rc.0',
      { flow: 'login', ipSource: 'asserted', peerIp: '198.51.100.7' },
      expect.objectContaining({ clientId: BACKEND_ID, actor: 'client', ip: PUBLIC_IP })
    );
    expect(fastify.metrics.firstPartySteps.inc).toHaveBeenCalledWith({
      step: 'initial',
      outcome: 'redirect_to_web',
    });
  });

  it.each([
    ['Origin', { origin: 'https://app.example.com' }],
    ['Sec-Fetch-Site', { 'sec-fetch-site': 'same-site' }],
  ])('refuses a request that carries %s, and audits it', async (_name, headers) => {
    const { fastify, registered } = createFastifyStub(backendClient());
    await authorizeChallengeRoute(fastify);

    await expect(call(registered, await assertionBody(), headers)).rejects.toBeInstanceOf(
      InvalidRequestError
    );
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
  });

  it.each([
    ['DPoP', { dpop: 'eyJ.proof' }],
    ['OAuth-Client-Attestation', { 'oauth-client-attestation': 'eyJ.attestation' }],
    ['OAuth-Client-Attestation-PoP', { 'oauth-client-attestation-pop': 'eyJ.pop' }],
  ])('refuses a %s header it cannot bind', async (_name, headers) => {
    const { fastify, registered } = createFastifyStub(backendClient());
    await authorizeChallengeRoute(fastify);

    await expect(call(registered, await assertionBody(), headers)).rejects.toBeInstanceOf(
      InvalidRequestError
    );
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

    await expect(registered.options.onRequest(request, makeReply())).rejects.toBeInstanceOf(
      InvalidRequestError
    );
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
      { client_assertion_type: CLIENT_ASSERTION_TYPE, client_assertion: assertion },
    ]) {
      emitUserEventMock.mockClear();
      await expect(call(registered, body)).rejects.toBeInstanceOf(UnauthorizedClientError);
      expect(emitUserEventMock).toHaveBeenCalledWith(
        expect.anything(),
        'urn:qauth:event:authorize_challenge.client_rejected:v1-rc.0',
        expect.objectContaining({ reason: 'cimd_client', profile: null }),
        // Not authenticated: no client is named.
        expect.not.objectContaining({ clientId: expect.anything() })
      );
    }
    expect(fastify.repositories.oauthClients.findByClientId).toHaveBeenCalledWith(
      REALM.id,
      cimdClientId
    );
  });

  it('refuses a repeated parameter', async () => {
    const { fastify, registered } = createFastifyStub(backendClient());
    await authorizeChallengeRoute(fastify);

    await expect(
      call(registered, { ...(await assertionBody()), scope: ['openid', 'email'] })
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
      Object.assign(new Error('The body could not be read'), { statusCode, code });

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
    ])('audits and counts %s as invalid_request', async (_name, makeError, reason) => {
      const { fastify, registered } = createFastifyStub(backendClient());
      await authorizeChallengeRoute(fastify);

      await registered.options.onError(requestOf({}), makeReply(), makeError());

      expect(emitUserEventMock).toHaveBeenCalledWith(
        expect.anything(),
        'urn:qauth:event:authorize_challenge.request_rejected:v1-rc.0',
        { error: 'invalid_request', reason, ipSource: 'peer', peerIp: '198.51.100.7' },
        { realmId: REALM.id }
      );
      expect(fastify.metrics.firstPartySteps.inc).toHaveBeenCalledWith({
        step: 'initial',
        outcome: 'invalid_request',
      });
    });

    it('does not audit again a refusal the route audited', async () => {
      const { fastify, registered } = createFastifyStub(backendClient({ firstPartyProfile: null }));
      await authorizeChallengeRoute(fastify);
      const browser = requestOf(await assertionBody(), { origin: 'https://notes.example.com' });
      const refusedRequest: unknown = await registered.options
        .onRequest(browser, makeReply())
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
        () => Object.assign(new Error('Rate limit exceeded'), { statusCode: 429 }),
      ],
      ['a server failure', () => new Error('The database is unreachable')],
      ['an error the route did not raise as a refusal', () => new InvalidRequestError()],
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
      emitUserEventMock.mockRejectedValueOnce(new Error('The event store is unreachable'));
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

  describe('client authentication', () => {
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
    ])('refuses %s with invalid_client, and audits it', async (_case, fields) => {
      const { fastify, registered } = createFastifyStub(backendClient());
      await authorizeChallengeRoute(fastify);

      await expect(call(registered, await fields())).rejects.toBeInstanceOf(InvalidClientError);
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
    });

    it('refuses a replayed jti', async () => {
      const { fastify, registered } = createFastifyStub(backendClient());
      await authorizeChallengeRoute(fastify);
      const body = await assertionBody();

      await call(registered, body);
      await expect(call(registered, body)).rejects.toBeInstanceOf(InvalidClientError);
    });

    it('refuses an assertion without iat', async () => {
      const { fastify, registered } = createFastifyStub(backendClient());
      await authorizeChallengeRoute(fastify);
      const { SignJWT } = await import('jose');
      const now = Math.floor(Date.now() / 1000);
      const assertion = await new SignJWT({ qauth_end_user_ip: PUBLIC_IP })
        .setProtectedHeader({ alg: 'ES256', kid: key.jwk.kid ?? 'client-key-1' })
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

  describe('the first-party gate', () => {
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
        const { fastify, registered } = createFastifyStub(backendClient(overrides));
        await authorizeChallengeRoute(fastify);

        await expect(call(registered, body)).rejects.toBeInstanceOf(UnauthorizedClientError);
        expect(emitUserEventMock).toHaveBeenCalledWith(
          expect.anything(),
          'urn:qauth:event:authorize_challenge.client_rejected:v1-rc.0',
          expect.objectContaining({ error: 'unauthorized_client', reason, flow: 'login' }),
          expect.objectContaining({ clientId: BACKEND_ID })
        );
        // A public client proved nothing: it is not the event's actor.
        const options = emitUserEventMock.mock.calls.at(-1)?.[3] as Record<string, unknown>;
        expect(options['actor']).toBe(
          (overrides as Record<string, unknown>)['tokenEndpointAuthMethod'] === 'none'
            ? undefined
            : 'client'
        );
      }
    );

    it('refuses a web_redirect client that authenticates with its assertion', async () => {
      const { fastify, registered } = createFastifyStub(
        backendClient({ firstPartyProfile: 'web_redirect', firstPartyPolicy: null })
      );
      await authorizeChallengeRoute(fastify);

      await expect(call(registered, await assertionBody())).rejects.toBeInstanceOf(
        UnauthorizedClientError
      );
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

    it('refuses a flow the client does not list', async () => {
      const { fastify, registered } = createFastifyStub(backendClient());
      await authorizeChallengeRoute(fastify);

      await expect(
        call(registered, { ...(await assertionBody()), prompt: 'create' })
      ).rejects.toBeInstanceOf(UnauthorizedClientError);
      expect(emitUserEventMock).toHaveBeenCalledWith(
        expect.anything(),
        'urn:qauth:event:authorize_challenge.client_rejected:v1-rc.0',
        expect.objectContaining({ reason: 'flow_not_allowed', flow: 'register' }),
        expect.anything()
      );
    });
  });

  describe('the end-user address', () => {
    it('refuses an assertion that carries none with invalid_request', async () => {
      const { fastify, registered } = createFastifyStub(backendClient());
      await authorizeChallengeRoute(fastify);

      await expect(call(registered, await assertionBody({}))).rejects.toBeInstanceOf(
        InvalidRequestError
      );
      expect(emitUserEventMock).toHaveBeenCalledWith(
        expect.anything(),
        'urn:qauth:event:authorize_challenge.request_rejected:v1-rc.0',
        expect.objectContaining({ reason: 'end_user_ip_missing', ipSource: 'peer' }),
        expect.objectContaining({ clientId: BACKEND_ID })
      );
    });

    it('refuses a private address outside development', async () => {
      const { fastify, registered } = createFastifyStub(backendClient());
      await authorizeChallengeRoute(fastify);

      await expect(
        call(registered, await assertionBody({ qauth_end_user_ip: '192.168.1.20' }))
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
        ...requestOf(await assertionBody({ qauth_end_user_ip: '::ffff:192.168.1.20' })),
        realm,
      };
      const reply = await run(registered, request);

      expect(reply.statusCode).toBe(403);
      expect(emitUserEventMock).toHaveBeenCalledWith(
        expect.anything(),
        'urn:qauth:event:authorize_challenge.redirected_to_web:v1-rc.0',
        expect.anything(),
        expect.objectContaining({ ip: '192.168.1.20' })
      );
    });
  });

  describe('the wire', () => {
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

      expect(JSON.parse(payload)).toEqual({ error: 'invalid_request', iss: ISSUER });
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
    expect(requestedFlow({ qauth_interaction_type: 'urn:qauth:ia:password_reset:v1-rc.0' })).toBe(
      'reset'
    );
  });
});

describe('firstPartyGateRefusal', () => {
  it('lets a native_backend client through for a flow it lists', () => {
    expect(firstPartyGateRefusal(backendClient() as never, 'login')).toBeNull();
    expect(
      firstPartyGateRefusal(
        backendClient({ firstPartyPolicy: { flows: ['login', 'reset'] } }) as never,
        'reset'
      )
    ).toBeNull();
  });

  it.each<[string, Record<string, unknown>, string]>([
    ['a disabled client', { enabled: false }, 'client_disabled'],
    ['a suspended client', { suspended: true }, 'client_disabled'],
    ['an agent', { isAgent: true }, 'not_first_party'],
    ['a client a developer owns', { developerId: 'dev-1' }, 'not_first_party'],
    ['a CIMD client', { metadata: { registrationType: 'cimd' } }, 'not_first_party'],
    [
      'a native_backend client without authorization_code',
      { grantTypes: ['client_credentials'] },
      'authorization_code_grant_missing',
    ],
    ['a policy that does not parse', { firstPartyPolicy: { flows: [] } }, 'not_first_party'],
  ])('refuses %s', (_case, overrides, reason) => {
    expect(firstPartyGateRefusal(backendClient(overrides) as never, 'login')).toBe(reason);
  });
});

describe('repeatedParameters', () => {
  it('names each parameter the form carried more than once', () => {
    expect(repeatedParameters({ a: '1', b: ['1', '2'], c: ['x', 'y'] })).toEqual(['b', 'c']);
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
    expect(decodeJwt(assertion)).toMatchObject({ qauth_end_user_ip: PUBLIC_IP });
  });
});
