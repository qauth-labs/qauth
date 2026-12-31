import rateLimit from '@fastify/rate-limit';
import {
  ceremonyPagePath,
  stepUrn,
} from '@qauth-labs/shared-interaction-contract';
import Fastify, {
  type FastifyInstance,
  type LightMyRequestResponse,
} from 'fastify';
import {
  serializerCompiler,
  validatorCompiler,
} from 'fastify-type-provider-zod';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { createBrowserSessionFixture } from '../../../testing/browser-sessions';
import { createMemoryInteractionRedis } from '../../../testing/interaction-redis';
import { testPolicyStore } from '../../../testing/realm-policies';
import { supplyRequestRealm, testRealm } from '../../../testing/request-realm';
import { REDIS_KEYS } from '../../constants';
import {
  interactionIdHash,
  interactionRecordSchema,
} from '../../helpers/interaction-record';
import { emitUserEvent } from '../../helpers/user-events';

/**
 * Routing-level regressions for `/oauth/authorize` (issue #316 follow-up).
 *
 * Every other authorize test drives the handler function directly through a
 * hand-rolled Fastify double, which by construction cannot observe ROUTER
 * behaviour. That blind spot hid a real one: `main.ts` starts Fastify with
 * `routerOptions.ignoreTrailingSlash: true`, so `GET /oauth/authorize/?…`
 * matches the route and `request.url` keeps the trailing slash. Any code that
 * compares `request.url` byte-exactly against `/oauth/authorize` therefore sees
 * a path the router deliberately accepted and rejects it — which turned the
 * unauthenticated entry point of the whole OAuth flow into a 500.
 *
 * These tests boot a REAL Fastify with the same `routerOptions` as `main.ts`
 * and inject real requests, so the router is in the loop.
 */

vi.mock('../../../config/env', () => ({
  env: {
    NODE_ENV: 'test',
    AUTHORIZE_RATE_LIMIT: 60,
    AUTHORIZE_RATE_LIMIT_LENIENT: 600,
    AUTHORIZE_RATE_WINDOW: 60,
    DEFAULT_REALM_NAME: 'master',
    SYSTEM_CLIENT_ID: 'system',
    SESSION_COOKIE_SECRET: 'test-secret-at-least-32-characters-long-padding',
    SESSION_COOKIE_TTL: 3600,
    INTERACTION_TTL: 1800,
    SESSION_COOKIE_SECURE: false,
    DYNAMIC_CLIENT_BADGE_DAYS: 30,
    CIMD_ENABLED: false,
    CIMD_TRUST_POLICY: 'accept-any-https',
    CIMD_TRUSTED_DOMAINS: [],
    CIMD_CACHE_DEFAULT_TTL: 300,
    CIMD_CACHE_MAX_TTL: 3600,
    CIMD_MAX_DOCUMENT_BYTES: 65536,
    CIMD_FETCH_TIMEOUT_MS: 5000,
    REDIRECT_URI_CUSTOM_SCHEMES: [] as string[],
  },
}));

vi.mock('../../helpers/user-events', async (importOriginal) => {
  const actual =
    await importOriginal<typeof import('../../helpers/user-events')>();
  const { checkedEmitUserEvent } = await import('../../../testing/user-events');
  return {
    ...actual,
    emitUserEvent: vi.fn(checkedEmitUserEvent(actual.userEventFor)),
  };
});

const emitUserEventMock = vi.mocked(emitUserEvent);

beforeEach(() => {
  emitUserEventMock.mockClear();
});

import { env } from '../../../config/env';
import errorHandler from '../../plugins/error-handler';
import authorizeRoute from './authorize';

const REALM = testRealm({ id: '22222222-2222-4222-8222-222222222222' });

const CLIENT = {
  id: '44444444-4444-4444-8444-444444444444',
  clientId: 'app-123',
  clientSecretHash: 'h',
  name: 'Test App',
  enabled: true,
  grantTypes: ['authorization_code'],
  responseTypes: ['code'],
  scopes: ['email'],
  audience: null,
  redirectUris: ['https://example.com/cb'],
  dynamicRegisteredAt: null,
  // An operator-provisioned client: the only kind whose redirect URI receives
  // authorization errors by automatic redirect (ANT-2026-O8U3P920).
  provisionedByOperator: true,
  metadata: null,
};

const QUERY = new URLSearchParams({
  response_type: 'code',
  client_id: 'app-123',
  redirect_uri: 'https://example.com/cb',
  code_challenge: 'A'.repeat(43),
  code_challenge_method: 'S256',
  scope: 'email',
  state: 'st-1',
}).toString();

let server: FastifyInstance | undefined;
let sessions: ReturnType<typeof createBrowserSessionFixture>;

/** The id every request of this harness is logged under: the error page's `trace_id`. */
const TRACE_ID = 'req-1374';

async function buildServer(
  options: {
    readonly errorHandler?: boolean;
    /** The realm's `ceremonyApp.errorPage` (#708, #1374): none by default. */
    readonly errorPage?: string | null;
    /** Register the rate limiter, so the route's own limit applies (#1374). */
    readonly rateLimit?: boolean;
  } = {}
): Promise<FastifyInstance> {
  sessions = createBrowserSessionFixture();
  // Same router configuration as apps/auth-server/src/main.ts.
  const fastify = Fastify({
    logger: false,
    routerOptions: { ignoreTrailingSlash: true },
    genReqId: () => TRACE_ID,
  });
  fastify.setValidatorCompiler(validatorCompiler);
  fastify.setSerializerCompiler(serializerCompiler);
  // The server's error handler, for the error body a refused request gets.
  if (options.errorHandler === true) await fastify.register(errorHandler);
  // Before the route: the limiter adds its hook to each route as it is added.
  if (options.rateLimit === true)
    await fastify.register(rateLimit, { global: false });
  fastify.decorate(
    'policyStore',
    testPolicyStore(
      {},
      { ceremonyApp: { errorPage: options.errorPage ?? null } }
    ) as never
  );

  const findActive = vi.fn();
  fastify.decorate('repositories', {
    oauthClients: { findByClientId: vi.fn().mockResolvedValue(CLIENT) },
    // No registered protected resource (#1087): the client's list alone.
    protectedResources: { listForRequest: async () => [] },
    realmScopes: { listByRealm: async () => [] },
    // No audience mapper (#703): the consent shows the client's own audience.
    tokenMappers: { listForToken: async () => [] },
    oauthConsents: {
      findActive,
      // The locked re-read before the code insert sees what the first read saw.
      findActiveForShare: vi.fn((userId: string, oauthClientId: string) =>
        findActive(userId, oauthClientId)
      ),
      upsertGrant: vi.fn(),
    },
    authorizationCodes: { create: vi.fn() },
    // The session path accepts only a user who is still enabled, of this realm.
    users: {
      findById: vi.fn(async (_realmId: string, id: string) => ({
        id,
        enabled: true,
        realmId: REALM.id,
      })),
    },
    // The client registry (#549): the session is live under the code's
    // transaction.
    sessions: { recordClient: vi.fn().mockResolvedValue(true) },
    // No upstream provider beside the first step.
    realmUpstreamProviders: {
      listByRealm: vi.fn(async () => []),
      find: vi.fn(),
    },
  } as never);
  // A nested `transaction()` is a savepoint of the same transaction.
  const tx = {
    transaction: (cb: (inner: unknown) => Promise<unknown>) => cb(tx),
  };
  fastify.decorate('db', {
    transaction: vi.fn(async (cb: (tx: unknown) => Promise<unknown>) => cb(tx)),
  } as never);
  fastify.decorate('jwtUtils', {
    extractFromHeader: vi.fn().mockReturnValue(null),
    verifyAccessToken: vi.fn(),
  } as never);
  fastify.decorate('sessionService', sessions.service as never);
  fastify.decorate('sessionEpochs', sessions.epochs as never);
  // The session cookie is verified with the realm cookie key the signer
  // hands out (#493).
  fastify.decorate('signer', sessions.signer as never);
  // Where an interaction is held.
  fastify.decorate(
    'redis',
    createMemoryInteractionRedis(sessions.redis) as never
  );

  supplyRequestRealm(fastify, REALM);
  await fastify.register(authorizeRoute, { prefix: '/oauth' });
  await fastify.ready();
  return fastify;
}

afterEach(async () => {
  await server?.close();
  server = undefined;
});

/** How many interactions the requests of this test started. */
function interactionsStarted(): number {
  return emitUserEventMock.mock.calls.filter(
    ([, type]) => type === 'urn:qauth:event:interaction.created:v1-rc.0'
  ).length;
}

/**
 * The person is sent to sign in: to the ceremony page of an interaction at the
 * identifier step, which holds the request. Answers the request it holds.
 */
async function expectSignIn(
  response: LightMyRequestResponse
): Promise<unknown> {
  expect(response.statusCode, response.body).toBe(302);
  const location = String(response.headers.location);
  const id = location.split('/').at(-1) as string;
  expect(location).toBe(ceremonyPagePath(id));
  const raw = await (server as FastifyInstance).redis.get(
    REDIS_KEYS.INTERACTION(REALM.id, interactionIdHash(id))
  );
  const record = interactionRecordSchema.parse(JSON.parse(raw as string));
  expect(record).toMatchObject({
    purpose: 'authorization',
    step: { name: stepUrn('identifier') },
  });
  return record.request;
}

/** The request of {@link QUERY}, as an interaction holds it. */
const HELD_REQUEST = Object.fromEntries(new URLSearchParams(QUERY));

/** The error a response sent the browser back to the client with, at its registered redirect URI. */
function clientError(response: LightMyRequestResponse): Record<string, string> {
  expect(response.statusCode, response.body).toBe(302);
  const location = new URL(String(response.headers.location));
  expect(`${location.origin}${location.pathname}`).toBe(
    'https://example.com/cb'
  );
  expect(location.searchParams.has('code')).toBe(false);
  return Object.fromEntries(location.searchParams);
}

describe('GET /oauth/authorize routing', () => {
  it('sends an unauthenticated request to sign in', async () => {
    server = await buildServer();
    const response = await server.inject({
      method: 'GET',
      url: `/oauth/authorize?${QUERY}`,
    });

    expect(await expectSignIn(response)).toMatchObject(HELD_REQUEST);
  });

  it('does the same, for the same request, when the path carries a trailing slash', async () => {
    // `ignoreTrailingSlash: true` routes this to the same handler with
    // `request.url === '/oauth/authorize/?…'`: an unauthenticated 500 there is
    // one on the most common path in the whole server.
    server = await buildServer();
    const response = await server.inject({
      method: 'GET',
      url: `/oauth/authorize/?${QUERY}`,
    });

    expect(await expectSignIn(response)).toMatchObject(HELD_REQUEST);
  });

  it('returns login_required for an unauthenticated prompt=none instead of showing UI', async () => {
    // OIDC Core §3.1.2.1: `prompt=none` forbids any user-facing UI. These
    // requests come from a hidden silent-renewal iframe, where a redirect to
    // the ceremony page renders a form nobody can see and the client just
    // hangs. Nor may a logged-out client's renewal polling start an
    // interaction on every poll.
    server = await buildServer();
    const response = await server.inject({
      method: 'GET',
      url: `/oauth/authorize?${QUERY}&prompt=none`,
    });

    expect(response.statusCode).toBe(302);
    const location = response.headers.location as string;
    expect(location.startsWith('https://example.com/cb')).toBe(true);
    expect(location).toContain('error=login_required');
    expect(location).toContain('state=st-1');
    expect(interactionsStarted()).toBe(0);
  });

  it('never redirects a self-registered client automatically from prompt=none (RFC 9700 §4.11.2)', async () => {
    // One anonymous POST /oauth/register used to turn this link into an open
    // redirector on the issuer's origin.
    server = await buildServer();
    const clients = (
      server as unknown as {
        repositories: {
          oauthClients: { findByClientId: ReturnType<typeof vi.fn> };
        };
      }
    ).repositories.oauthClients;
    clients.findByClientId.mockResolvedValue({
      ...CLIENT,
      provisionedByOperator: false,
      dynamicRegisteredAt: Date.now(),
      metadata: { registrationType: 'dynamic' },
    });

    const response = await server.inject({
      method: 'GET',
      url: `/oauth/authorize?${QUERY}&prompt=none`,
    });

    expect(response.statusCode).toBe(400);
    expect(response.headers.location).toBeUndefined();
    expect(response.headers['content-type']).toContain('text/html');
    expect(response.body).toContain('<code>login_required</code>');
  });
});

/** A browser signed in to the account whose consent, if any, the test's `findActive` gives. */
async function signedInCookie(): Promise<string> {
  const { cookie } = await sessions.signIn({
    realmId: REALM.id,
    userId: '0190a5c8-0000-7000-8000-000000000001',
  });
  return cookie;
}

describe('/oauth/authorize — no redirect is cached (#1847)', () => {
  it.each([
    [
      'with a code',
      { consented: true, signedIn: true, extra: '' },
      /^https:\/\/example\.com\/cb\?code=/,
    ],
    [
      'with an error',
      { consented: false, signedIn: false, extra: '&prompt=none' },
      /^https:\/\/example\.com\/cb\?error=login_required&/,
    ],
    [
      'with the error of a request the schema refuses',
      { consented: false, signedIn: false, extra: '&prompt=sometimes' },
      /^https:\/\/example\.com\/cb\?error=invalid_request&/,
    ],
    [
      'to the sign-in page',
      { consented: false, signedIn: false, extra: '' },
      /^\/ui\/interaction\/[\w-]{43}$/,
    ],
    [
      'to the consent page',
      { consented: false, signedIn: true, extra: '' },
      /^\/ui\/interaction\/[\w-]{43}$/,
    ],
  ])(
    'answers a redirect %s with Cache-Control: no-store',
    async (_what, { consented, signedIn, extra }, location) => {
      server = await buildServer({ errorHandler: true });
      if (consented) {
        (
          server as unknown as {
            repositories: {
              oauthConsents: { findActive: ReturnType<typeof vi.fn> };
            };
          }
        ).repositories.oauthConsents.findActive.mockResolvedValue({
          scopes: ['email'],
          revokedAt: null,
        });
      }

      const response = await server.inject({
        method: 'GET',
        url: `/oauth/authorize?${QUERY}${extra}`,
        headers: signedIn ? { cookie: await signedInCookie() } : {},
      });

      expect(response.statusCode, response.body).toBe(302);
      expect(response.headers.location).toMatch(location);
      expect(response.headers['cache-control']).toBe('no-store');
    }
  );

  it('answers a redirect of the POST form with it too', async () => {
    server = await buildServer({ errorHandler: true });
    const response = await server.inject({
      method: 'POST',
      url: '/oauth/authorize',
      headers: { 'content-type': 'application/json' },
      payload: Object.fromEntries(new URLSearchParams(QUERY)),
    });

    await expectSignIn(response);
    expect(response.headers['cache-control']).toBe('no-store');
  });
});

describe('/oauth/authorize — a session cookie that is not percent-encoding (#1847)', () => {
  const COOKIE = '__Host-qauth_session=%zz';

  /** The answer takes the cookie from the browser, as it takes one with a wrong signature. */
  function expectCleared(response: LightMyRequestResponse): void {
    expect([response.headers['set-cookie']].flat()).toContain(
      '__Host-qauth_session=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0'
    );
  }

  it('sends the browser to sign in, and clears the cookie', async () => {
    server = await buildServer({ errorHandler: true });
    const response = await server.inject({
      method: 'GET',
      url: `/oauth/authorize?${QUERY}`,
      headers: { cookie: COOKIE },
    });

    expect(await expectSignIn(response)).toMatchObject(HELD_REQUEST);
    expectCleared(response);
  });

  it('answers prompt=none with login_required, and clears the cookie', async () => {
    server = await buildServer({ errorHandler: true });
    const response = await server.inject({
      method: 'GET',
      url: `/oauth/authorize?${QUERY}&prompt=none`,
      headers: { cookie: COOKIE },
    });

    expect(clientError(response)).toMatchObject({ error: 'login_required' });
    expectCleared(response);
  });
});

describe('GET /oauth/authorize — a passkey set-up (qauth_action, #1108)', () => {
  const SET_UP = `${QUERY}&qauth_action=setup_passkey`;

  function clients(): ReturnType<typeof vi.fn> {
    return (
      server as unknown as {
        repositories: {
          oauthClients: { findByClientId: ReturnType<typeof vi.fn> };
        };
      }
    ).repositories.oauthClients.findByClientId;
  }

  /** The `authorization.failed` events the request recorded, by their data. */
  function failures(): unknown[] {
    return emitUserEventMock.mock.calls
      .filter(
        ([, type]) => type === 'urn:qauth:event:authorization.failed:v1-rc.0'
      )
      .map(([, , data]) => data);
  }

  it('refuses a client whose audience does not list the account API, on its redirect URI', async () => {
    server = await buildServer();

    const response = await server.inject({
      method: 'GET',
      url: `/oauth/authorize?${SET_UP}`,
    });

    expect(response.statusCode).toBe(302);
    const location = new URL(response.headers.location as string);
    expect(location.origin + location.pathname).toBe('https://example.com/cb');
    expect(location.searchParams.get('error')).toBe('unauthorized_client');
    expect(location.searchParams.get('state')).toBe('st-1');
    expect(failures()).toEqual([
      { error: 'unauthorized_client', reason: 'action_not_allowed_for_client' },
    ]);
    // Refused before any sign-in: no interaction was started for one.
    expect(interactionsStarted()).toBe(0);
  });

  it('refuses it while passkeys are off, even for a client of the account API', async () => {
    server = await buildServer();
    clients().mockResolvedValue({
      ...CLIENT,
      audience: ['urn:qauth:aud:account:v1-rc.1'],
    });

    const response = await server.inject({
      method: 'GET',
      url: `/oauth/authorize?${SET_UP}`,
    });

    expect(response.statusCode).toBe(302);
    const location = new URL(response.headers.location as string);
    expect(location.searchParams.get('error')).toBe('invalid_request');
    expect(failures()).toEqual([
      { error: 'invalid_request', reason: 'action_not_offered' },
    ]);
  });

  it('refuses it beside prompt=create before the registration is considered', async () => {
    server = await buildServer();

    const response = await server.inject({
      method: 'GET',
      url: `/oauth/authorize?${SET_UP}&prompt=create`,
    });

    expect(response.statusCode).toBe(302);
    const location = new URL(response.headers.location as string);
    expect(location.searchParams.get('error')).toBe('invalid_request');
    expect(failures()).toEqual([
      { error: 'invalid_request', reason: 'action_with_prompt_create' },
    ]);
  });

  it('refuses a value it does not know at the edge, on its redirect URI (#1402)', async () => {
    server = await buildServer({ errorHandler: true });

    const response = await server.inject({
      method: 'GET',
      url: `/oauth/authorize?${QUERY}&qauth_action=setup_totp`,
    });

    expect(clientError(response)).toMatchObject({
      error: 'invalid_request',
      error_description: expect.stringContaining('/qauth_action: '),
    });
  });
});

describe('GET /oauth/authorize resource binding (RFC 8707)', () => {
  /**
   * A signed-in browser whose stored consent covers the request: the
   * shortest route to a minted code in this harness.
   */
  async function injectWithSession(url: string) {
    server = await buildServer();
    const doubles = server as unknown as {
      repositories: {
        authorizationCodes: { create: ReturnType<typeof vi.fn> };
        oauthConsents: { findActive: ReturnType<typeof vi.fn> };
      };
    };
    doubles.repositories.oauthConsents.findActive.mockResolvedValue({
      scopes: ['email'],
      // RFC 8707: the grant covers the resources these tests bind.
      resourceScopes: {
        'https://api.example.com/mcp': ['email'],
        'https://api2.example.com/mcp': ['email'],
      },
      revokedAt: null,
    });
    const response = await server.inject({
      method: 'GET',
      url,
      headers: { cookie: await signedInCookie() },
    });
    return {
      response,
      createCode: doubles.repositories.authorizationCodes.create,
    };
  }

  it('binds the validated resource: the real validator does populate request.query', async () => {
    // The handler used to re-parse `request.url` on the belief that
    // fastify-type-provider-zod drops a union + transform field from
    // `request.query`. It does not; this pins that down with the real compiler.
    const { response, createCode } = await injectWithSession(
      `/oauth/authorize?${QUERY}&resource=https%3A%2F%2Fapi.example.com%2Fmcp`
    );

    expect(response.statusCode).toBe(302);
    expect(createCode.mock.calls[0]?.[0]).toMatchObject({
      resource: ['https://api.example.com/mcp'],
    });
  });

  it('binds every value of a repeated resource', async () => {
    const { response, createCode } = await injectWithSession(
      `/oauth/authorize?${QUERY}` +
        '&resource=https%3A%2F%2Fapi.example.com%2Fmcp&resource=https%3A%2F%2Fapi2.example.com%2Fmcp'
    );

    expect(response.statusCode).toBe(302);
    expect(createCode.mock.calls[0]?.[0]).toMatchObject({
      resource: ['https://api.example.com/mcp', 'https://api2.example.com/mcp'],
    });
  });

  it('rejects a resource that is not an absolute URI', async () => {
    const { response, createCode } = await injectWithSession(
      `/oauth/authorize?resource=system&${QUERY}`
    );

    expect(clientError(response)).toMatchObject({
      error: 'invalid_request',
      error_description: expect.stringContaining('/resource'),
    });
    expect(createCode).not.toHaveBeenCalled();
  });

  it('never binds a resource the querystring schema did not see (`??resource=`)', async () => {
    // Fastify's parser names this key `?resource`, which the schema strips as
    // unknown; `URLSearchParams` drops the leading `?` and names it `resource`.
    // `system` was the audience of the developer portal's token before #524,
    // so binding it handed a third-party client a token the retired Bearer
    // path accepted.
    const { response, createCode } = await injectWithSession(
      `/oauth/authorize??resource=system&${QUERY}`
    );

    expect(response.statusCode).toBe(302);
    expect(createCode.mock.calls[0]?.[0]).toMatchObject({ resource: [] });
  });
});

describe('/oauth/authorize — the retired Bearer path (#524)', () => {
  // The developer portal's token no longer stands in for a browser session
  // here: a request with only an `Authorization` header signs in first, and
  // the token is never read.
  it.each(['GET', 'POST'] as const)(
    '%s with only a Bearer token goes to sign in and mints nothing',
    async (method) => {
      server = await buildServer();
      const doubles = server as unknown as {
        jwtUtils: {
          extractFromHeader: ReturnType<typeof vi.fn>;
          verifyAccessToken: ReturnType<typeof vi.fn>;
        };
        repositories: {
          authorizationCodes: { create: ReturnType<typeof vi.fn> };
        };
      };
      doubles.jwtUtils.extractFromHeader.mockReturnValue('token');
      const headers = { authorization: 'Bearer token' };

      const response =
        method === 'GET'
          ? await server.inject({
              method,
              url: `/oauth/authorize?${QUERY}`,
              headers,
            })
          : await server.inject({
              method,
              url: '/oauth/authorize',
              // This harness registers no form parser; the handler reads the
              // validated body the same way whatever its content type.
              headers: { ...headers, 'content-type': 'application/json' },
              payload: Object.fromEntries(new URLSearchParams(QUERY)),
            });

      expect(await expectSignIn(response)).toMatchObject(HELD_REQUEST);
      expect(doubles.jwtUtils.verifyAccessToken).not.toHaveBeenCalled();
      expect(
        doubles.repositories.authorizationCodes.create
      ).not.toHaveBeenCalled();
    }
  );
});

describe('POST /oauth/authorize routing', () => {
  it('sends the request to sign in when the path carries a trailing slash', async () => {
    server = await buildServer();
    const response = await server.inject({
      method: 'POST',
      url: '/oauth/authorize/',
      headers: { 'content-type': 'application/json' },
      payload: {
        response_type: 'code',
        client_id: 'app-123',
        redirect_uri: 'https://example.com/cb',
        code_challenge: 'A'.repeat(43),
        code_challenge_method: 'S256',
        scope: 'email',
        state: 'st-1',
      },
    });

    expect(await expectSignIn(response)).toMatchObject(HELD_REQUEST);
  });
});

describe('GET /oauth/authorize — login_hint (#628)', () => {
  it('refuses a login_hint over 254 bytes with invalid_request, back at the client (#1402)', async () => {
    server = await buildServer({ errorHandler: true });
    // 255 characters, and 128 characters that are 256 bytes in UTF-8.
    for (const hint of ['a'.repeat(255), 'é'.repeat(128)]) {
      const response = await server.inject({
        method: 'GET',
        url: `/oauth/authorize?${QUERY}&login_hint=${encodeURIComponent(hint)}`,
      });

      expect(clientError(response), hint).toEqual({
        error: 'invalid_request',
        error_description: expect.stringContaining('/login_hint: '),
        state: 'st-1',
        iss: REALM.issuer,
      });
    }
  });

  it('takes a login_hint of 254 bytes', async () => {
    server = await buildServer({ errorHandler: true });
    const response = await server.inject({
      method: 'GET',
      url: `/oauth/authorize?${QUERY}&login_hint=${encodeURIComponent('é'.repeat(127))}`,
    });

    expect(response.statusCode).toBe(302);
  });
});

/**
 * The refusals Fastify answers before the handler runs: a request the schema
 * refuses and one over the rate limit. The error of the first goes back to the
 * client once its client and redirect URI check out (#1402); a refusal that
 * cannot goes to the realm's error page when it names one (#1374), and gets
 * the RFC 6749 body otherwise.
 */
describe('/oauth/authorize — a refusal answered before the handler (#1374, #1402)', () => {
  const ERROR_PAGE = '/ui/error';

  /** `QUERY` without `names`, and with `extra` added. */
  function queryWithout(names: readonly string[], extra = ''): string {
    const query = new URLSearchParams(QUERY);
    for (const name of names) query.delete(name);
    return `${query.toString()}${extra}`;
  }

  function findByClientId(): ReturnType<typeof vi.fn> {
    return (
      server as unknown as {
        repositories: {
          oauthClients: { findByClientId: ReturnType<typeof vi.fn> };
        };
      }
    ).repositories.oauthClients.findByClientId;
  }

  /** The `authorization.failed` events the request recorded, by their data. */
  function failures(): unknown[] {
    return emitUserEventMock.mock.calls
      .filter(
        ([, type]) => type === 'urn:qauth:event:authorization.failed:v1-rc.0'
      )
      .map(([, , data]) => data);
  }

  /** The error page's query a response sent the browser to, on the realm's own origin. */
  function errorPageQuery(
    response: Awaited<ReturnType<FastifyInstance['inject']>>
  ) {
    expect(response.statusCode).toBe(303);
    expect(response.headers['cache-control']).toBe('no-store');
    const location = new URL(String(response.headers.location));
    expect(location.origin).toBe(new URL(REALM.issuer as string).origin);
    expect(location.pathname).toBe(ERROR_PAGE);
    return [...location.searchParams];
  }

  /** The RFC 6749 body the server's error handler answers, with no redirect. */
  function expectOAuthBody(
    response: Awaited<ReturnType<FastifyInstance['inject']>>,
    status: number,
    error: string
  ): void {
    expect(response.statusCode).toBe(status);
    expect(response.headers.location).toBeUndefined();
    expect(response.headers['content-type']).toMatch(/^application\/json/);
    expect(response.json()).toMatchObject({ error });
  }

  describe('a request the schema refuses', () => {
    it.each([
      ['no client_id', queryWithout(['client_id'])],
      ['no redirect_uri', queryWithout(['redirect_uri'])],
      [
        'no client_id, no redirect_uri and no code_challenge',
        queryWithout(['client_id', 'redirect_uri', 'code_challenge']),
      ],
      ['a repeated client_id', `${QUERY}&client_id=other`],
      [
        'a client_id over its bound',
        queryWithout(['client_id'], `&client_id=${'c'.repeat(3000)}`),
      ],
      [
        'a redirect_uri that is not a URL',
        queryWithout(['redirect_uri'], '&redirect_uri=cb'),
      ],
    ])(
      "sends %s to the page as the request's fault, looking no client up",
      async (_label, query) => {
        server = await buildServer({
          errorHandler: true,
          errorPage: ERROR_PAGE,
        });

        const response = await server.inject({
          method: 'GET',
          url: `/oauth/authorize?${query}`,
        });

        expect(errorPageQuery(response)).toEqual([
          ['code', 'authorization_refused'],
          ['trace_id', TRACE_ID],
          ['reason', 'request'],
        ]);
        expect(findByClientId()).not.toHaveBeenCalled();
      }
    );

    it('sends no code_challenge from a client_id that names no client to the page as its fault', async () => {
      server = await buildServer({ errorHandler: true, errorPage: ERROR_PAGE });
      findByClientId().mockResolvedValue(undefined);

      const response = await server.inject({
        method: 'GET',
        url: `/oauth/authorize?${queryWithout(['code_challenge'])}`,
      });

      expect(errorPageQuery(response)).toEqual([
        ['code', 'authorization_refused'],
        ['trace_id', TRACE_ID],
        ['reason', 'client'],
      ]);
      // Refused by the route's own check, which records it as it does (#708).
      expect(failures()).toEqual([
        { error: 'invalid_request', reason: 'unknown_client' },
      ]);
    });

    it("sends no code_challenge with a redirect_uri the client did not register to the page as the request's fault", async () => {
      server = await buildServer({ errorHandler: true, errorPage: ERROR_PAGE });

      const response = await server.inject({
        method: 'GET',
        url: `/oauth/authorize?${queryWithout(['code_challenge', 'redirect_uri'], '&redirect_uri=https%3A%2F%2Fevil.example%2Fcb')}`,
      });

      expect(errorPageQuery(response)).toEqual([
        ['code', 'authorization_refused'],
        ['trace_id', TRACE_ID],
        ['reason', 'request'],
      ]);
      expect(String(response.headers.location)).not.toContain('evil.example');
      expect(failures()).toEqual([
        { error: 'invalid_request', reason: 'redirect_uri_not_registered' },
      ]);
    });

    it('keeps the RFC 6749 body when the client cannot be looked up now', async () => {
      server = await buildServer({ errorHandler: true, errorPage: ERROR_PAGE });
      findByClientId().mockRejectedValue(new Error('store unavailable'));

      const response = await server.inject({
        method: 'GET',
        url: `/oauth/authorize?${queryWithout(['code_challenge'])}`,
      });

      expectOAuthBody(response, 400, 'invalid_request');
    });

    it('sends a POST form with no client_id to the page as well', async () => {
      server = await buildServer({ errorHandler: true, errorPage: ERROR_PAGE });
      const body = Object.fromEntries(
        new URLSearchParams(queryWithout(['client_id']))
      );

      const response = await server.inject({
        method: 'POST',
        url: '/oauth/authorize',
        // This harness registers no form parser; the route reads a JSON body the same way.
        headers: { 'content-type': 'application/json' },
        payload: body,
      });

      expect(errorPageQuery(response)).toEqual([
        ['code', 'authorization_refused'],
        ['trace_id', TRACE_ID],
        ['reason', 'request'],
      ]);
    });

    it.each([
      ['no client_id', queryWithout(['client_id'])],
      ['no redirect_uri', queryWithout(['redirect_uri'])],
      ['a repeated client_id', `${QUERY}&client_id=other`],
    ])(
      'answers %s with the RFC 6749 body, looking no client up, in a realm that names no error page',
      async (_label, query) => {
        server = await buildServer({ errorHandler: true });

        const response = await server.inject({
          method: 'GET',
          url: `/oauth/authorize?${query}`,
        });

        expectOAuthBody(response, 400, 'invalid_request');
        expect(findByClientId()).not.toHaveBeenCalled();
      }
    );

    it('never redirects no code_challenge from a client_id that names no client, in a realm that names no error page', async () => {
      server = await buildServer({ errorHandler: true });
      findByClientId().mockResolvedValue(undefined);

      const response = await server.inject({
        method: 'GET',
        url: `/oauth/authorize?${queryWithout(['code_challenge'])}`,
      });

      expectOAuthBody(response, 400, 'invalid_request');
      expect(response.json().error_description).toContain('/code_challenge: ');
      expect(failures()).toEqual([
        { error: 'invalid_request', reason: 'unknown_client' },
      ]);
    });

    it('never redirects no code_challenge to a redirect_uri the client did not register, in a realm that names no error page', async () => {
      server = await buildServer({ errorHandler: true });

      const response = await server.inject({
        method: 'GET',
        url: `/oauth/authorize?${queryWithout(['code_challenge', 'redirect_uri'], '&redirect_uri=https%3A%2F%2Fevil.example%2Fcb')}`,
      });

      expectOAuthBody(response, 400, 'invalid_request');
      expect(response.body).not.toContain('evil.example');
      expect(failures()).toEqual([
        { error: 'invalid_request', reason: 'redirect_uri_not_registered' },
      ]);
    });

    it('never redirects no code_challenge from a disabled client to its registered redirect_uri', async () => {
      server = await buildServer({ errorHandler: true });
      findByClientId().mockResolvedValue({ ...CLIENT, enabled: false });

      const response = await server.inject({
        method: 'GET',
        url: `/oauth/authorize?${queryWithout(['code_challenge'])}`,
      });

      expectOAuthBody(response, 400, 'invalid_request');
    });
  });

  /**
   * draft-ietf-oauth-v2-1@17 §4.1.2.1: once the client and its redirect URI
   * are validated, a request error is redirected to the client (#1402), in a
   * realm with an error page as in one without.
   */
  describe('a request the schema refuses, from a client and redirect URI that check out (#1402)', () => {
    const pages = [
      ['no error page', null],
      ['an error page', ERROR_PAGE],
    ] as const;
    const refused: ReadonlyArray<
      readonly [label: string, query: string, field: string]
    > = [
      [
        'no code_challenge',
        queryWithout(['code_challenge']),
        '/code_challenge: ',
      ],
      [
        'a malformed code_challenge',
        queryWithout(['code_challenge'], `&code_challenge=${'%2B'.repeat(43)}`),
        '/code_challenge: ',
      ],
      [
        'an unsupported code_challenge_method',
        queryWithout(['code_challenge_method'], '&code_challenge_method=plain'),
        '/code_challenge_method: ',
      ],
      [
        'an unknown response_type',
        queryWithout(['response_type'], '&response_type=token'),
        '/response_type: ',
      ],
      ['a prompt it does not take', `${QUERY}&prompt=bogus`, '/prompt: '],
      [
        'a nonce over its bound',
        `${QUERY}&nonce=${'n'.repeat(5000)}`,
        '/nonce: ',
      ],
    ];

    it.each(
      pages.flatMap(([realm, page]) =>
        refused.map((row) => [row[0], realm, page, row] as const)
      )
    )(
      'sends %s back to the client with invalid_request, state and iss, in a realm with %s',
      async (_label, _realm, errorPage, [, query, field]) => {
        server = await buildServer({ errorHandler: true, errorPage });

        const response = await server.inject({
          method: 'GET',
          url: `/oauth/authorize?${query}`,
        });

        expect(clientError(response)).toEqual({
          error: 'invalid_request',
          error_description: expect.stringContaining(field),
          state: 'st-1',
          iss: REALM.issuer,
        });
        expect(findByClientId()).toHaveBeenCalledOnce();
        expect(interactionsStarted()).toBe(0);
        expect(
          emitUserEventMock.mock.calls.map(([, type, data, options]) => [
            type,
            data,
            options,
          ])
        ).toEqual([
          [
            'urn:qauth:event:authorization.failed:v1-rc.0',
            { error: 'invalid_request', reason: 'request_malformed' },
            { realmId: REALM.id, clientId: 'app-123', actor: 'client' },
          ],
        ]);
      }
    );

    it('answers a POST as it answers a GET', async () => {
      server = await buildServer({ errorHandler: true });
      const query = queryWithout(['code_challenge']);

      const viaGet = await server.inject({
        method: 'GET',
        url: `/oauth/authorize?${query}`,
      });
      const viaPost = await server.inject({
        method: 'POST',
        url: '/oauth/authorize',
        // This harness registers no form parser; the route reads a JSON body the same way.
        headers: { 'content-type': 'application/json' },
        payload: Object.fromEntries(new URLSearchParams(query)),
      });

      expect(clientError(viaPost)).toEqual(clientError(viaGet));
    });

    it('sends no state when the request had none', async () => {
      server = await buildServer({ errorHandler: true });

      const response = await server.inject({
        method: 'GET',
        url: `/oauth/authorize?${queryWithout(['code_challenge', 'state'])}`,
      });

      expect(clientError(response)).toEqual({
        error: 'invalid_request',
        error_description: expect.stringContaining('/code_challenge: '),
        iss: REALM.issuer,
      });
    });

    it.each([
      ['over its bound', queryWithout(['state'], `&state=${'s'.repeat(5000)}`)],
      ['sent twice', `${QUERY}&state=st-2`],
    ])(
      'leaves out a state %s, and says that the state is what it refused',
      async (_label, query) => {
        server = await buildServer({ errorHandler: true });

        const response = await server.inject({
          method: 'GET',
          url: `/oauth/authorize?${query}`,
        });

        expect(clientError(response)).toEqual({
          error: 'invalid_request',
          error_description: expect.stringContaining('/state: '),
          iss: REALM.issuer,
        });
      }
    );

    it('describes the error in no character §4.1.2.1 does not allow', async () => {
      server = await buildServer({ errorHandler: true });
      const urls = [
        ...refused.map(([, query]) => query),
        // Every parameter at once, with values that hold what the set leaves out.
        queryWithout(
          [
            'response_type',
            'code_challenge',
            'code_challenge_method',
            'scope',
            'state',
          ],
          [
            'response_type',
            'code_challenge',
            'code_challenge_method',
            'prompt',
            'max_age',
            'resource',
            'qauth_action',
          ]
            .map((name) => `&${name}=${encodeURIComponent('"\\é\n\u0000')}`)
            .join('')
        ),
      ];

      for (const query of urls) {
        const response = await server.inject({
          method: 'GET',
          url: `/oauth/authorize?${query}`,
        });

        const description = clientError(response)['error_description'];
        expect(description, query).toMatch(/^[\x20-\x21\x23-\x5b\x5d-\x7e]+$/);
        expect(description?.length, query).toBeLessThanOrEqual(500);
      }
    });

    it('shows the error on the issuer, with a link back, for a client no operator provisioned (RFC 9700 §4.11.2)', async () => {
      server = await buildServer({ errorHandler: true, errorPage: ERROR_PAGE });
      findByClientId().mockResolvedValue({
        ...CLIENT,
        provisionedByOperator: false,
      });

      const response = await server.inject({
        method: 'GET',
        url: `/oauth/authorize?${queryWithout(['code_challenge'])}`,
      });

      expect(response.statusCode).toBe(400);
      expect(response.headers.location).toBeUndefined();
      expect(response.headers['content-type']).toMatch(/^text\/html/);
      expect(response.headers['cache-control']).toBe('no-store');
      expect(response.body).toContain('Sign-in not completed');
      expect(response.body).toContain(
        'https://example.com/cb?error=invalid_request'
      );
      expect(response.body).toContain('state=st-1');
    });

    it('keeps the RFC 6749 body when the refusal cannot be recorded', async () => {
      server = await buildServer({ errorHandler: true });
      emitUserEventMock.mockRejectedValueOnce(
        new Error('event store unavailable')
      );

      const response = await server.inject({
        method: 'GET',
        url: `/oauth/authorize?${queryWithout(['code_challenge'])}`,
      });

      expectOAuthBody(response, 400, 'invalid_request');
    });
  });

  describe('a realm whose policies cannot be read', () => {
    /** The realm's policies fail to read from here on, as a stored document no upgrade reaches. */
    function unreadablePolicies(): void {
      const store = (
        server as unknown as { policyStore: { ofRealm: () => unknown } }
      ).policyStore;
      vi.spyOn(store, 'ofRealm').mockImplementation(() => {
        throw new Error('the stored policies are not valid');
      });
    }

    it('keeps the RFC 6749 body of a request the schema refuses, never a 500 in its place', async () => {
      server = await buildServer({ errorHandler: true, errorPage: ERROR_PAGE });
      unreadablePolicies();

      const response = await server.inject({
        method: 'GET',
        url: `/oauth/authorize?${queryWithout(['client_id'])}`,
      });

      expectOAuthBody(response, 400, 'invalid_request');
      expect(findByClientId()).not.toHaveBeenCalled();
    });
  });

  describe('the rate limit', () => {
    const limits = env as unknown as Record<string, number>;
    const saved = {
      strict: limits['AUTHORIZE_RATE_LIMIT'],
      lenient: limits['AUTHORIZE_RATE_LIMIT_LENIENT'],
    };

    beforeEach(() => {
      // One request a window, whichever tier the realm's environment picks.
      limits['AUTHORIZE_RATE_LIMIT'] = 1;
      limits['AUTHORIZE_RATE_LIMIT_LENIENT'] = 1;
    });
    afterEach(() => {
      limits['AUTHORIZE_RATE_LIMIT'] = saved.strict as number;
      limits['AUTHORIZE_RATE_LIMIT_LENIENT'] = saved.lenient as number;
    });

    it('sends a request over the limit to the page, with no Retry-After on the redirect', async () => {
      server = await buildServer({
        errorHandler: true,
        errorPage: ERROR_PAGE,
        rateLimit: true,
      });

      const first = await server.inject({
        method: 'GET',
        url: `/oauth/authorize?${QUERY}`,
      });
      expect(first.statusCode).toBe(302);

      const response = await server.inject({
        method: 'GET',
        url: `/oauth/authorize?${QUERY}`,
      });

      expect(errorPageQuery(response)).toEqual([
        ['code', 'too_many_requests'],
        ['trace_id', TRACE_ID],
      ]);
      expect(response.headers['retry-after']).toBeUndefined();
      expect(findByClientId()).toHaveBeenCalledOnce();
    });

    it('keeps the RFC 6749 body and Retry-After when the realm’s policies cannot be read', async () => {
      server = await buildServer({
        errorHandler: true,
        errorPage: ERROR_PAGE,
        rateLimit: true,
      });

      await server.inject({ method: 'GET', url: `/oauth/authorize?${QUERY}` });
      const store = (
        server as unknown as { policyStore: { ofRealm: () => unknown } }
      ).policyStore;
      vi.spyOn(store, 'ofRealm').mockImplementation(() => {
        throw new Error('the stored policies are not valid');
      });
      const response = await server.inject({
        method: 'GET',
        url: `/oauth/authorize?${QUERY}`,
      });

      expectOAuthBody(response, 429, 'temporarily_unavailable');
      expect(response.headers['retry-after']).toBeDefined();
    });

    it('answers a valid request with the RFC 6749 body and Retry-After, never back to its client, looking none up (#1402)', async () => {
      server = await buildServer({ errorHandler: true, rateLimit: true });

      await server.inject({ method: 'GET', url: `/oauth/authorize?${QUERY}` });
      const response = await server.inject({
        method: 'GET',
        url: `/oauth/authorize?${QUERY}`,
      });

      expectOAuthBody(response, 429, 'temporarily_unavailable');
      expect(response.headers['retry-after']).toBeDefined();
      expect(findByClientId()).toHaveBeenCalledOnce();
    });
  });

  it('leaves every other error to the server error handler, page or not', async () => {
    server = await buildServer({ errorHandler: true, errorPage: ERROR_PAGE });
    findByClientId().mockRejectedValue(new Error('store unavailable'));

    const response = await server.inject({
      method: 'GET',
      url: `/oauth/authorize?${QUERY}`,
    });

    expectOAuthBody(response, 500, 'server_error');
  });
});
