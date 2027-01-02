/**
 * EVERY ROUTE OF THE ASSEMBLED APP HAS A SURFACE CLASS (#486) AND THE ERROR
 * FORMAT OF ITS KIND (#513).
 *
 * The realm resolver (`plugins/realm-resolver.ts`) refuses to boot when a route
 * has no `config.surface`, so the boot in `beforeAll` is the first half of
 * this test: an unclassified route fails it. The second half checks the
 * classes themselves against the rule ADR-019 Decisions 1 and 8 give: the
 * routes that read or set the browser session cookie are `browser`, `/health`
 * and `/ready` are the `none` routes (#500), and everything else is `api` or `meta`.
 *
 * The app boots with every switch that registers a route turned on, the
 * maximal surface of `openapi-export.ts`, so the wallet routes and the passkey
 * association files are checked too. No database or Redis: the routes are read
 * as they register. The CORS checks (#930) send requests, which the app
 * answers before anything reaches either: a preflight from an `onRequest`
 * hook, and a call to the authorization or token endpoint from its schema
 * validation. The pages' stylesheet and fonts (#472), served from memory, are
 * fetched through the app to check the headers every answer carries.
 */
import { generateKeyPairSync } from 'node:crypto';

import Fastify, {
  type FastifyInstance,
  type LightMyRequestResponse,
  type RouteOptions,
} from 'fastify';
import {
  serializerCompiler,
  validatorCompiler,
} from 'fastify-type-provider-zod';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

import type {
  RealmHostLookup,
  RealmHostMatch,
} from './helpers/realm-host-cache';
import { routeSurfaceProblem } from './helpers/route-surface';
import { UI_ASSET_FILES, UI_STYLESHEET_URL } from './helpers/ui-assets';

/** The origin `CORS_ORIGIN` lists: a browser-based application's (#930). */
const SPA_ORIGIN = 'https://spa.example.com';

/**
 * The realm the resolver (#486) finds for `localhost`, the host `inject()`
 * sends. The database is unreachable, so hosts are looked up here instead.
 */
const realmLookup: RealmHostLookup = async (host) =>
  host === 'localhost'
    ? ({
        realm: {
          id: '0190e3c4-0000-7000-8000-000000000001',
          name: 'master',
          enabled: true,
          issuer: 'https://auth.example.com',
        },
        host: { host: 'localhost', kind: 'primary' },
      } as RealmHostMatch)
    : undefined;

/** The environment of a deployment with every route-registering switch on. */
function maximalEnvironment(): Record<string, string> {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  return {
    NODE_ENV: 'test',
    JWT_ISSUER: 'https://auth.example.com',
    JWT_PRIVATE_KEY: privateKey
      .export({ type: 'pkcs8', format: 'pem' })
      .toString(),
    JWT_PUBLIC_KEY: publicKey
      .export({ type: 'spki', format: 'pem' })
      .toString(),
    SESSION_COOKIE_SECRET:
      'route-surfaces-session-secret-of-at-least-32-characters',
    EMAIL_PROVIDER: 'mock',
    EMAIL_FROM_ADDRESS: 'no-reply@auth.example.com',
    EMAIL_BASE_URL: 'https://auth.example.com',
    DEFAULT_REALM_NAME: 'master',
    ENABLE_SWAGGER: 'false',
    LOG_LEVEL: 'fatal',
    // Never dialled: no request is sent.
    DATABASE_URL: 'postgres://qauth:qauth@127.0.0.1:1/qauth-unreachable',
    REDIS_URL: 'redis://127.0.0.1:1',
    RATE_LIMIT_ENABLED: 'false',
    METRICS_ENABLED: 'true',
    // A browser-based application's origin, as an operator lists it (#930).
    CORS_ORIGIN: SPA_ORIGIN,
    // The SSF transmitter's routes (#410): problem routes, though they speak an
    // OpenID protocol, because SSF 1.0 §8.1 defines no error body (#513).
    SSF_TRANSMITTER_ENABLED: 'true',
    // The switches `openapi-export.ts --surface maximal` sets, for the same routes.
    WALLET_FEDERATION_ENABLED: 'true',
    OID4VP_VERIFIER_PROFILE: 'oid4vp-1.0-base',
    OID4VP_SUBJECT_RESOLUTION: 'asserted-lookup',
    OID4VP_SUBJECT_BINDING_CLAIMS: 'family_name,given_name,birth_date',
    // The authorization challenge endpoint (#646).
    FIRST_PARTY_LOGIN_ENABLED: 'true',
    // The agents a person keeps (#1664) and the API of a tree's nodes (#1712).
    DPOP_ENABLED: 'true',
    AUTHORITY_TREE_ENABLED: 'true',
    WEBAUTHN_RP_ID: '',
    WEBAUTHN_APPLE_APP_IDS: 'ABCDE12345.com.example.app',
    WEBAUTHN_ANDROID_APPS: JSON.stringify({
      'com.example.app': [
        'FA:C6:17:45:DC:09:03:78:6F:B9:ED:E6:2A:96:2B:39:9F:73:48:F0:BB:6F:89:9B:83:32:66:75:91:03:3B:9C',
      ],
    }),
  };
}

/**
 * The routes that read or set a browser cookie: the session cookie or the flow
 * cookie of an interaction (the Interaction API, #616; its contract document
 * is a `meta` route). So are the end-session endpoint and its status page (#675), which read and
 * clear the session cookie, and the landing of a mailed pass link (#637),
 * which sets the flow cookie of the interaction it starts, as the start of
 * an admin enrolment does, beside the page it ends on (#621). So is an upstream
 * provider's callback (#639), which reads the flow cookie of the interaction
 * whose sign-in it completes. So is an approval's page (#617), which reads
 * the session cookie and sets the flow cookie of the interaction it starts,
 * beside the page it ends on, and so is the device code-entry page (#660),
 * beside its own. So are the start of a wallet link and the wallet's return
 * leg (#620), which read the session, flow and wallet binder cookies, the
 * start of an upstream provider (#639), which reads the flow cookie, and the
 * page an account ceremony ends on (#709). The icon of a provider's button
 * (#714) reads no cookie, and only the sign-in page shows it; the logo an admin
 * gave a client (#1511) is served beside it. No route is under `/ui/`.
 */
function isBrowserSessionRoute(route: RouteOptions): boolean {
  const { url } = route;
  return (
    url.startsWith('/interaction/v1-rc.0/:interactionId') ||
    url.startsWith('/interaction/v1-rc.0/wallet/') ||
    url.startsWith('/interaction/v1-rc.0/upstream/') ||
    url.startsWith('/interaction/v1-rc.0/client/') ||
    url.startsWith('/interaction/v1-rc.0/brand/') ||
    url === '/interaction/v1-rc.0/account/status' ||
    url.startsWith('/interaction/v1-rc.0/authorization-error/') ||
    url === '/oauth/authorize' ||
    url === '/oauth/end-session' ||
    url.startsWith('/oauth/end-session/') ||
    url === '/auth/pass' ||
    url === '/auth/security-log' ||
    url === '/auth/agents' ||
    url === '/auth/admin-enrolment' ||
    url.startsWith('/auth/admin-enrolment/') ||
    url.startsWith('/approvals/') ||
    url === '/device' ||
    url.startsWith('/device/') ||
    url.startsWith('/upstream/')
  );
}

/**
 * The OAuth protocol endpoints (ADR-019 Decision 7, #513): the routes whose
 * error response an OAuth, OpenID Connect or OpenID for Verifiable
 * Presentations specification defines. They, and only they, answer the
 * `oauth` error format; every other route answers problem documents.
 */
const OAUTH_PROTOCOL_ENDPOINTS = new Set([
  'GET /oauth/authorize',
  'POST /oauth/authorize',
  'POST /oauth/token',
  'POST /oauth/introspect',
  'POST /oauth/revoke',
  'POST /oauth/register',
  'POST /oauth/authorize-challenge',
  'POST /oauth/device_authorization',
  'GET /oauth/userinfo',
  'POST /oauth/userinfo',
  'GET /oid4vp/request/:handle',
  'POST /oid4vp/response',
]);

let server: FastifyInstance | undefined;
/** Every route as it registered; read after the boot, once every `onRoute` hook ran. */
const routes: RouteOptions[] = [];
const savedEnv = new Map<string, string | undefined>();

beforeAll(async () => {
  for (const key of Object.keys(process.env)) {
    if (
      /^(OID4VP_|WALLET_|ACR_|WEBAUTHN_|CORS_|FIRST_PARTY_|AUTHORITY_TREE_|DPOP_)/.test(
        key
      )
    ) {
      savedEnv.set(key, process.env[key]);
      delete process.env[key];
    }
  }
  for (const [key, value] of Object.entries(maximalEnvironment())) {
    if (!savedEnv.has(key)) savedEnv.set(key, process.env[key]);
    process.env[key] = value;
  }

  // Imported after the environment is set: `config/env.ts` parses it at load.
  const { app } = await import('./app');
  // The operations of the approval suites (#1665), so that a boot with them is tried
  // here too, where no container is needed.
  const { approvedRenameRoutes } =
    await import('../testing/account-approval-operation');
  const accountFixtureRoutes = await approvedRenameRoutes({
    names: [],
    fails: false,
  });
  const instance = Fastify({
    logger: false,
    routerOptions: { ignoreTrailingSlash: true },
  });
  instance.setValidatorCompiler(validatorCompiler);
  instance.setSerializerCompiler(serializerCompiler);
  await instance.register(async (scope) => {
    scope.addHook('onRoute', (route) => {
      routes.push(route);
    });
    await app(scope, {
      defaultRealmBoot: false,
      realmLookup,
      accountFixtureRoutes,
    });
  });
  await instance.ready();
  server = instance;
}, 180_000);

afterAll(async () => {
  await server?.close();
  for (const [key, value] of savedEnv) {
    if (value === undefined) delete process.env[key];
    else process.env[key] = value;
  }
});

describe('route surface classes of the assembled app (#486)', () => {
  it('boots with the switch-gated routes registered', () => {
    const urls = new Set(routes.map((route) => route.url));
    for (const url of [
      '/oid4vp/response',
      '/interaction/v1-rc.0/wallet/link',
      '/interaction/v1-rc.0/wallet/return',
      '/.well-known/assetlinks.json',
      '/.well-known/ssf-configuration',
      '/ssf/stream',
      '/ssf/jwks.json',
      '/account/v1-rc.1/agents',
      '/account/v1-rc.1/approvals',
      '/approvals/account/:approvalId',
      '/agent/v1-rc.0/tokens/:jti/revoke',
      '/agent/v1-rc.0/sessions/:tree_id/revoke',
      '*',
    ]) {
      expect(urls, url).toContain(url);
    }
    // The metrics are on the internal listener only (#500).
    expect(urls).not.toContain('/metrics');
  });

  it('takes the routes of a suite into the account API, an approval asked for each (#1665)', () => {
    const fixtures = routes.filter(({ url }) => url.includes('/fixture-'));
    expect(fixtures.map(({ url }) => url)).toEqual([
      '/account/v1-rc.1/fixture-agents/:agentId/name',
      '/account/v1-rc.1/fixture-agents/:agentId/label',
    ]);
    for (const { config } of fixtures)
      expect(config?.accountApproval).toBeDefined();
  });

  it('gives every route a surface class', () => {
    const problems = routes
      .map((route) => routeSurfaceProblem(route))
      .filter(Boolean);
    expect(problems).toEqual([]);
  });

  it('classes exactly the browser-session routes as browser', () => {
    for (const route of routes) {
      const surface = route.config?.surface;
      const label = `${String(route.method)} ${route.url}`;
      if (isBrowserSessionRoute(route)) {
        expect(surface, label).toBe('browser');
      } else {
        expect(surface, label).not.toBe('browser');
      }
    }
  });

  it('classes /health and /ready, and nothing else, as none', () => {
    const none = routes.filter((route) => route.config?.surface === 'none');
    expect(new Set(none.map((route) => route.url))).toEqual(
      new Set(['/health', '/ready'])
    );
  });
});

describe('request bodies of the assembled app', () => {
  /** The routes that count a request themselves, in an `onRequest` hook of their own. */
  const COUNTS_ITSELF = new Set([
    'POST /oauth/introspect',
    'POST /oauth/token',
    'POST /oauth/revoke',
    'POST /interaction/v1-rc.0/:interactionId/answer',
    'POST /interaction/v1-rc.0/:interactionId/cancel',
    'POST /interaction/v1-rc.0/:interactionId/locale',
  ]);
  const bodyRoutes = () =>
    routes.flatMap((route) =>
      [route.method]
        .flat()
        .filter((method) => ['POST', 'PUT', 'PATCH', 'DELETE'].includes(method))
        .map((method) => ({ route, label: `${method} ${route.url}` }))
    );

  it('counts every request that may carry one before the body is read', () => {
    const labels = bodyRoutes().map(({ label }) => label);
    for (const label of COUNTS_ITSELF) expect(labels).toContain(label);
    for (const { route, label } of bodyRoutes()) {
      // A route's own hook runs before the rate limiter's: what it refuses is
      // counted only when it counts itself.
      const own =
        route.onRequest !== undefined && [route.onRequest].flat().length > 0;
      expect(own, label).toBe(COUNTS_ITSELF.has(label));
      if (own) continue;
      // The account API's plugin counts all of its routes, in one `onRequest`
      // hook (`account-request-counts.ts`).
      if (
        route.config?.rateLimit === false &&
        route.url.startsWith('/account/v1-rc.1/')
      )
        continue;
      // A provider's form is counted by the sign-in it names, once it is read. The
      // ceiling before that is an `onRequest` hook of the plugin
      // (`upstreamPostCeiling`, tested in `routes/upstream.test.ts`).
      if (route.url.startsWith('/upstream/')) continue;
      const limit = route.config?.rateLimit as
        | false
        | { hook?: string }
        | undefined;
      expect(limit, label).not.toBe(false);
      expect((limit || {}).hook ?? 'onRequest', label).toBe('onRequest');
    }
  });

  it('keeps the account API out of the general count per address, which its console would share', () => {
    // Its OpenAPI document is public, and no console reads it.
    const account = routes.filter(
      ({ url }) =>
        url.startsWith('/account/v1-rc.1/') && !url.endsWith('/openapi.json')
    );
    expect(account.length).toBeGreaterThan(30);
    const shared = account.filter(
      ({ config }) => config?.rateLimit === undefined
    );
    expect(
      shared.map(({ method, url }) => `${String(method)} ${url}`).join()
    ).toBe('');
  });

  it('bounds the forms of the OAuth endpoints', () => {
    for (const url of [
      'token',
      'introspect',
      'revoke',
      'device_authorization',
      'userinfo',
    ]) {
      const found = bodyRoutes().find(
        ({ label }) => label === `POST /oauth/${url}`
      );
      expect(found?.route.bodyLimit, url).toBe(64 * 1024);
    }
    const ofNodes = bodyRoutes().filter(({ route }) =>
      route.url.startsWith('/agent/')
    );
    expect(ofNodes).toHaveLength(2);
    for (const { route, label } of ofNodes)
      expect(route.bodyLimit, label).toBe(64 * 1024);
  });
});

describe('error formats of the assembled app (#513)', () => {
  /** `METHOD /url` for each method a route serves; HEAD routes are Fastify's own. */
  function operations(route: RouteOptions): string[] {
    return [route.method]
      .flat()
      .filter((method) => method !== 'HEAD')
      .map((method) => `${method} ${route.url}`);
  }

  it('sets the oauth format on every OAuth protocol endpoint', () => {
    const oauth = routes
      .filter((route) => route.config?.errorFormat === 'oauth')
      .flatMap(operations);
    expect(new Set(oauth)).toEqual(OAUTH_PROTOCOL_ENDPOINTS);
  });

  it('leaves every other route on the problem default, never naming it', () => {
    for (const route of routes) {
      for (const operation of operations(route)) {
        if (OAUTH_PROTOCOL_ENDPOINTS.has(operation)) continue;
        expect(route.config?.errorFormat, operation).toBeUndefined();
      }
    }
  });
});

/** The assembled app, booted in `beforeAll`. */
function booted(): FastifyInstance {
  if (server === undefined) throw new Error('the app did not boot');
  return server;
}

/** The `Access-Control-*` header fields of an answer. */
function corsHeaders(response: LightMyRequestResponse): string[] {
  return Object.keys(response.headers).filter((name) =>
    name.startsWith('access-control-')
  );
}

/** A path a route's URL pattern serves: each parameter, and a wildcard, becomes `x`. */
function concretePath(url: string): string {
  return url
    .split('/')
    .map((segment) =>
      segment === '*' || segment.includes(':') ? 'x' : segment
    )
    .join('/');
}

/** A CORS preflight from {@link SPA_ORIGIN}, announcing `method`. */
function preflight(
  url: string,
  method: string
): Promise<LightMyRequestResponse> {
  return booted().inject({
    method: 'OPTIONS',
    url,
    headers: { origin: SPA_ORIGIN, 'access-control-request-method': method },
  });
}

/**
 * The API routes no browser may call, which set `config.cors = false`: the
 * authorization challenge endpoint, called server to server by a native app's
 * backend (ADR-017 Decision 1, #646).
 */
const NO_CORS_API_ROUTES = new Set(['POST /oauth/authorize-challenge']);

/** Whether a route is out of CORS: every browser route, and the API routes listed above. */
function outOfCors(route: RouteOptions, method: string): boolean {
  return (
    route.config?.surface === 'browser' ||
    NO_CORS_API_ROUTES.has(`${method} ${route.url}`)
  );
}

describe('no CORS on the browser surface of the assembled app (#930)', () => {
  it('leaves every browser route, and only those and the listed API routes, out of CORS', () => {
    for (const route of routes) {
      const label = `${String(route.method)} ${route.url}`;
      expect(route.config?.cors, label).toBe(
        [route.method].flat().some((method) => outOfCors(route, method))
          ? false
          : undefined
      );
    }
  });

  it('answers no preflight for a route out of CORS, and a preflight for every other route', async () => {
    for (const route of routes) {
      // @fastify/cors's own `OPTIONS *`, which answers the preflights.
      if (route.url === '*') continue;
      for (const method of [route.method].flat()) {
        const label = `${method} ${route.url}`;
        const response = await preflight(concretePath(route.url), method);
        if (outOfCors(route, method)) {
          expect(response.statusCode, label).toBe(404);
          expect(response.json(), label).toMatchObject({ code: 'not_found' });
          expect(corsHeaders(response), label).toEqual([]);
        } else {
          expect(response.statusCode, label).toBe(204);
          expect(response.headers['access-control-allow-origin'], label).toBe(
            SPA_ORIGIN
          );
        }
      }
    }
  });
});

/**
 * Whether a route's path is one the ceremony app serves (ADR-019 Decision 5):
 * `/ui` or anything beside or below it, in any letter case and after any run
 * of slashes, so no spelling a proxy or a router folds together slips past.
 */
function isCeremonyPath(url: string): boolean {
  return /^\/*ui/i.test(url);
}

describe('no route under /ui/ in the assembled app (#709; ADR-019 Decision 5)', () => {
  it('registers none, in any letter case; its own files are under /assets/ui/', () => {
    const urls = routes.map((route) => route.url);
    expect(urls.filter(isCeremonyPath)).toEqual([]);
    expect(urls).toContain('/assets/ui/:file');
  });

  it.each([
    '/ui',
    '/ui/login',
    '/UI/login',
    '/Ui/:page',
    '//ui/login',
    '/ui/*',
    '/ui-next/login',
  ])('would report %s', (url) => {
    expect(isCeremonyPath(url)).toBe(true);
  });

  it.each([
    ['GET', '/ui/login'],
    ['POST', '/ui/login'],
    ['GET', '/ui/consent'],
    ['POST', '/ui/consent'],
    ['GET', '/ui/resume/x'],
    ['GET', '/ui/account'],
    ['GET', '/ui/upstream/oidc_corp'],
    ['POST', '/ui/verify'],
    ['GET', '/ui/interaction/x'],
    ['GET', '/ui/'],
  ] as const)(
    'answers 404 to %s %s, and sets no cookie',
    async (method, url) => {
      const response = await booted().inject({ method, url });
      expect(response.statusCode).toBe(404);
      // The router's own answer: no route took the request.
      expect(response.json()).toMatchObject({
        message: `Route ${method}:${url} not found`,
      });
      expect(response.headers['set-cookie']).toBeUndefined();
    }
  );
});

describe('the server-rendered pages’ stylesheet and fonts (#472)', () => {
  it.each([UI_STYLESHEET_URL, `/assets/ui/${UI_ASSET_FILES[1]}`])(
    'serves %s for its own origin only, never sniffed, cacheable for a year',
    async (url) => {
      const response = await booted().inject({
        method: 'GET',
        url,
        headers: { origin: 'https://elsewhere.example' },
      });

      expect(response.statusCode, url).toBe(200);
      expect(response.headers['x-content-type-options'], url).toBe('nosniff');
      expect(response.headers['cross-origin-resource-policy'], url).toBe(
        'same-origin'
      );
      expect(response.headers['cache-control'], url).toBe(
        'public, max-age=31536000, immutable'
      );
      expect(
        response.headers['access-control-allow-origin'],
        url
      ).toBeUndefined();
    }
  );
});

describe('the authorization endpoint answers no CORS (OAuth 2.1 draft-17 §3.1)', () => {
  it('answers no preflight for /oauth/authorize with CORS_ORIGIN set', async () => {
    for (const method of ['GET', 'POST', 'PUT', 'DELETE']) {
      const response = await preflight('/oauth/authorize', method);
      expect(response.statusCode, method).toBe(404);
      expect(
        response.headers['access-control-allow-origin'],
        method
      ).toBeUndefined();
      expect(corsHeaders(response), method).toEqual([]);
    }
  });

  it('sends no Access-Control-Allow-Origin from GET or POST /oauth/authorize', async () => {
    const get = await booted().inject({
      method: 'GET',
      url: '/oauth/authorize',
      headers: { origin: SPA_ORIGIN },
    });
    const post = await booted().inject({
      method: 'POST',
      url: '/oauth/authorize',
      headers: {
        origin: SPA_ORIGIN,
        'content-type': 'application/x-www-form-urlencoded',
      },
      payload: '',
    });
    for (const [label, response] of [
      ['GET', get],
      ['POST', post],
    ] as const) {
      // The endpoint itself answered: its schema refused the empty request.
      expect(response.statusCode, label).toBe(400);
      expect(response.json(), label).toMatchObject({
        error: 'invalid_request',
      });
      expect(
        response.headers['access-control-allow-origin'],
        label
      ).toBeUndefined();
      expect(corsHeaders(response), label).toEqual([]);
    }
  });
});

describe('the token endpoint keeps CORS for a browser-based application (#930)', () => {
  it('answers the preflight and the call from an origin CORS_ORIGIN lists', async () => {
    const response = await preflight('/oauth/token', 'POST');
    expect(response.statusCode).toBe(204);
    expect(response.headers['access-control-allow-origin']).toBe(SPA_ORIGIN);

    const token = await booted().inject({
      method: 'POST',
      url: '/oauth/token',
      headers: {
        origin: SPA_ORIGIN,
        'content-type': 'application/x-www-form-urlencoded',
      },
      payload: '',
    });
    expect(token.statusCode).toBe(400);
    expect(token.json()).toMatchObject({ error: 'invalid_request' });
    expect(token.headers['access-control-allow-origin']).toBe(SPA_ORIGIN);
  });
});
