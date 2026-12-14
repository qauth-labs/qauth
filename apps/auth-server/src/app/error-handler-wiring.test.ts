/**
 * ASSEMBLED-APP regression suite for the global error handler (#365).
 *
 * ## What regressed, and why nothing caught it
 *
 * `plugins/error-handler.ts` is `fp()`-wrapped and calls `setErrorHandler`. It
 * used to be registered *after* both `AutoLoad` calls in `app.ts`, under a
 * comment claiming the last position "catches all unhandled errors" — which is
 * exactly backwards. A route does not resolve its error handler at request
 * time: Fastify snapshots it while the route's enclosing plugin finishes
 * loading (`context.errorHandler = this[kErrorHandler]`, in the `after()`
 * callback of `fastify/lib/route.js`). avvio runs queued plugins in
 * registration order, so a `setErrorHandler` that runs later reaches NO route
 * that already loaded. The handler existed, was unit-tested, and was reachable
 * from nothing.
 *
 * Every route therefore answered with Fastify's built-in
 * `{statusCode, code, error, message}` envelope, silently reverting:
 *
 *  - the F-01 register-enumeration fix (PR #212) — the built-in envelope echoes
 *    `error.message`, and `UniqueConstraintError`'s message embeds the DB
 *    constraint name;
 *  - the RFC 6750 §3 `WWW-Authenticate: Bearer` challenge that a
 *    bearer-protected resource MUST return on 401;
 *  - the RFC 6749 §5.2 OAuth error shapes;
 *  - the `error_description` sanitisation that keeps that challenge well-formed.
 *
 * The bug survived review because `apps/auth-server`'s route tests build
 * STUBBED Fastify instances (`Fastify()` + the one route under test + a mocked
 * `../../config/env`), and `plugins/error-handler.test.ts` exercises the handler
 * in isolation, where it works perfectly. Nothing asserted the handler was
 * REACHABLE from a route in the assembled application — which is the only place
 * the defect lived.
 *
 * So this file boots the REAL `app` plugin from `./app.ts`, with the real
 * plugin registration order and the real `AutoLoad`-mounted routes, and asserts
 * on the wire. A stubbed Fastify instance is worthless here by construction: it
 * cannot reproduce the registration order that is the bug.
 *
 * ## Ordering guard
 *
 * The tests tagged `[#365 ORDERING GUARD]` FAIL if `await
 * fastify.register(errorHandler)` is moved back after either `AutoLoad` call in
 * `app.ts`. Verified by doing exactly that: every one of them flips to
 * Fastify's built-in envelope (`code: 'FST_ERR_VALIDATION'`, `error: 'Bad
 * Request'`, and no `WWW-Authenticate` header at all). Do not "simplify" them
 * into `error-handler.test.ts` — an isolated handler test passes under the bug.
 */
import { generateKeyPairSync } from 'node:crypto';

import { REALM_POLICY_SCHEMA_VERSION } from '@qauth-labs/fastify-plugin-realm-policy';
import { NotFoundError, UniqueConstraintError } from '@qauth-labs/shared-errors';
import Fastify, { type FastifyInstance, type InjectOptions } from 'fastify';
import {
  serializerCompiler,
  validatorCompiler,
  type ZodTypeProvider,
} from 'fastify-type-provider-zod';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { z } from 'zod';

import { pageQuerySchema, pageSchema } from './api-conventions/paging';
import { problemResponses } from './api-conventions/problem';
import type { RealmHostLookup, RealmHostMatch } from './helpers/realm-host-cache';

/** Test-only route that raises a real `UniqueConstraintError`. See {@link buildAssembledApp}. */
const UNIQUE_CONSTRAINT_ROUTE = '/__error-handler-wiring__/unique-constraint';

/**
 * A realistic constraint name. Post-#230 this is the index a duplicate
 * registration actually violates, and it is precisely the string F-01 says must
 * never reach the wire — naming it makes an account an enumeration oracle.
 */
const LEAKY_CONSTRAINT_NAME = 'user_credentials_realm_provider_sub_unique';

/**
 * Test-only API family routes (#506): a paged list and a lookup that fails.
 * Under `/developer/v1-rc.0`, so the error handler answers them with problem
 * documents, exactly as it will a real family route.
 */
const FAMILY_LIST_ROUTE = '/developer/v1-rc.0/__error-handler-wiring__/widgets';
const FAMILY_MISSING_ROUTE = '/developer/v1-rc.0/__error-handler-wiring__/widgets/missing';

const FORM: Record<string, string> = { 'content-type': 'application/x-www-form-urlencoded' };

/**
 * The realm the resolver (#486) finds for `localhost`, the host `inject()`
 * sends when a test names none. The database is unreachable here, so the app
 * looks hosts up through this stub instead of `realm_hosts`; any other host
 * names no realm.
 */
const REALM_HOST = 'localhost';

/**
 * A second realm, on its own host, whose stored policies name its ceremony
 * app's error page (`ceremonyApp.errorPage`, #708, #1374): the one realm here
 * whose authorization endpoint sends a refusal there.
 */
const ERROR_PAGE_REALM_HOST = 'pages.example.com';
const ERROR_PAGE = '/ui/error';

const realmLookup: RealmHostLookup = async (host) =>
  host === REALM_HOST
    ? ({
        realm: {
          id: '0190e3c4-0000-7000-8000-000000000001',
          name: 'master',
          enabled: true,
          issuer: 'https://auth.example.com',
        },
        host: { host: REALM_HOST, kind: 'primary' },
      } as RealmHostMatch)
    : host === ERROR_PAGE_REALM_HOST
      ? ({
          realm: {
            id: '0190e3c4-0000-7000-8000-000000000002',
            name: 'pages',
            enabled: true,
            issuer: `https://${ERROR_PAGE_REALM_HOST}`,
            policies: { ceremonyApp: { errorPage: ERROR_PAGE } },
            policiesVersion: 1,
            policySchemaVersion: REALM_POLICY_SCHEMA_VERSION,
          },
          host: { host: ERROR_PAGE_REALM_HOST, kind: 'primary' },
        } as unknown as RealmHostMatch)
      : undefined;

/**
 * The environment the assembled app boots under.
 *
 * Mirrors `src/testing/e2e-harness.ts`'s `REQUIRED_TEST_ENVIRONMENT`, inlined
 * rather than imported because that module pulls `@qauth-labs/shared-testing`
 * (testcontainers) into the graph, and this suite is part of the FAST unit run
 * that must stay free of Docker.
 *
 * `DATABASE_URL` / `REDIS_URL` point at a closed port on purpose. Both plugins
 * only probe their connection in an `onReady` hook and downgrade a failure to
 * `fastify.log.warn` (see `fastify-plugin-db.ts` / `fastify-plugin-cache.ts`),
 * so the app boots fully — and pointing them at an unreachable port guarantees
 * this suite can never reach a developer's live database, whatever a local
 * `.env` happens to contain.
 */
function testEnvironment(): Record<string, string> {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  return {
    NODE_ENV: 'test',
    JWT_ISSUER: 'https://auth.example.com',
    JWT_PRIVATE_KEY: privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(),
    JWT_PUBLIC_KEY: publicKey.export({ type: 'spki', format: 'pem' }).toString(),
    SESSION_COOKIE_SECRET: 'error-handler-wiring-session-secret-of-at-least-32-characters',
    EMAIL_PROVIDER: 'mock',
    EMAIL_FROM_ADDRESS: 'no-reply@auth.example.com',
    EMAIL_BASE_URL: 'https://auth.example.com',
    DEFAULT_REALM_NAME: 'master',
    ENABLE_SWAGGER: 'false',
    LOG_LEVEL: 'fatal',
    DATABASE_URL: 'postgres://qauth:qauth@127.0.0.1:1/qauth-unreachable',
    REDIS_URL: 'redis://127.0.0.1:1',
    // The ONLY deviation from a default deployment, and it is forced: the rate
    // limiter is backed by `fastify.redis`, and with an unreachable Redis every
    // request dies in its `onRequest` hook with a MaxRetriesPerRequestError
    // before reaching any route — a uniform 500 that would hide the very
    // responses this file asserts on. Nothing here depends on the limiter, and
    // the error handler's reachability is independent of whether it registered.
    // The rate limiter's OWN ordering constraint (it must precede the routes
    // AutoLoad, because `onRoute` is not retroactive) is a separate invariant
    // documented at its registration site in `app.ts`.
    RATE_LIMIT_ENABLED: 'false',
  };
}

let server: FastifyInstance;
/** Every `process.env` key this suite touches, with its pre-suite value. */
const savedEnv = new Map<string, string | undefined>();

/**
 * Boot the REAL auth-server application.
 *
 * Two details are load-bearing:
 *
 * 1. `./app` is imported DYNAMICALLY, after `process.env` is populated, because
 *    `src/config/env.ts` parses `process.env` at MODULE LOAD — a static import
 *    would parse before `beforeAll` runs and throw on the missing
 *    `DATABASE_URL`. Same reason `e2e-harness.ts` imports it dynamically. No
 *    `vi.resetModules()` here on purpose: this file must share ONE
 *    `@qauth-labs/shared-errors` module instance with the app, or the
 *    `error instanceof UniqueConstraintError` branch in the handler would test
 *    a different class object than the one the test route throws.
 *
 * 2. `app()` is CALLED directly on the wrapper's instance rather than passed to
 *    `register()`. `app` is not `fp()`-wrapped, so `register(app)` would create
 *    a child context — and the wrapper here IS that child context, so the two
 *    are structurally identical. Calling it directly is what lets the
 *    `UniqueConstraintError` test route be added to the SAME encapsulation
 *    scope in which `error-handler.ts` ran `setErrorHandler`, i.e. the scope
 *    every autoloaded route inherits from. Registering that route on the root
 *    instance instead would give it the ROOT's error handler (Fastify's
 *    default), and the test would assert nothing about this app.
 *
 * The framing around the app (`validatorCompiler` / `serializerCompiler`,
 * `ignoreTrailingSlash`) is copied from `src/main.ts` so routes validate through
 * the same Zod compiler production uses — `FST_ERR_VALIDATION` vs. the custom
 * shape is exactly what test (a) discriminates on.
 */
async function buildAssembledApp(): Promise<FastifyInstance> {
  const { app } = await import('./app');

  const instance = Fastify({
    logger: false,
    routerOptions: { ignoreTrailingSlash: true },
    // avvio's default 10 s per-plugin start budget covers the `autoload` of
    // every route module, which Vite transforms on first import. Under the
    // doubled full-workspace run (see the `beforeAll` timeout) that alone can
    // exceed 10 s; the suite's own hook timeout is the real bound.
    pluginTimeout: 0,
  });
  instance.setValidatorCompiler(validatorCompiler);
  instance.setSerializerCompiler(serializerCompiler);
  // As in `main.ts`: the root answers a path no route serves (#513).
  const { answerUnknownRouteBeforeBody } = await import('./helpers/request-bounds');
  instance.addHook('onRequest', answerUnknownRouteBeforeBody);

  await instance.register(async (scope, opts) => {
    // The database is unreachable on purpose (above), so the default realm's
    // boot step (#484), which needs it, stays off.
    await app(scope, { ...(opts as object), defaultRealmBoot: false, realmLookup });

    // ── Acceptance criterion (c): how the F-01 guarantee is exercised.
    //
    // APPROACH: a throwaway route on the assembled app that throws a real
    // `UniqueConstraintError`, rather than a real duplicate registration.
    //
    // WHY: the genuine path (POST /auth/register twice) needs a live Postgres
    // to raise the constraint violation, which would move this suite into the
    // Docker-backed `*.integration.test.ts` run and out of the fast unit suite
    // that guards the wiring. Faking it at the repository layer instead would
    // mean stubbing `db.transaction`, the realms repo, and two more
    // repositories — a large fake surface whose only purpose is to reach the
    // one `throw` this route performs directly. The property under test is the
    // HANDLER's, not the route's: given a `UniqueConstraintError` from a route,
    // the constraint name must not reach the wire.
    //
    // CAVEAT, stated because it is easy to misread: this route is NOT an
    // ordering guard. It loads after both AutoLoads, so it inherits the final
    // `kErrorHandler` either way and stays green even with the #365 bug
    // reintroduced (verified). The ordering guards are the tests marked
    // `[#365 ORDERING GUARD]`, which run against real autoloaded routes.
    scope.post(UNIQUE_CONSTRAINT_ROUTE, { config: { surface: 'api' } }, async () => {
      throw new UniqueConstraintError(LEAKY_CONSTRAINT_NAME);
    });

    // #506: two API family routes in the same scope, built with the shared
    // paging and problem helpers. Like the route above, they load after both
    // AutoLoads, so they prove what the handler answers on a family route,
    // not the registration order.
    scope.withTypeProvider<ZodTypeProvider>().get(
      FAMILY_LIST_ROUTE,
      {
        config: { surface: 'api' },
        schema: {
          querystring: pageQuerySchema,
          response: {
            200: pageSchema(z.object({ id: z.uuid() })),
            ...problemResponses(400, 401),
          },
        },
      },
      async () => ({ items: [], nextCursor: null })
    );
    scope.get(
      FAMILY_MISSING_ROUTE,
      { config: { surface: 'api' }, schema: { response: { ...problemResponses(404) } } },
      async () => {
        throw new NotFoundError('Widget', 'missing');
      }
    );
  });

  await instance.ready();
  return instance;
}

beforeAll(async () => {
  for (const [key, value] of Object.entries(testEnvironment())) {
    savedEnv.set(key, process.env[key]);
    process.env[key] = value;
  }
  // Wallet federation (ADR-004) is default-off, but an inherited
  // `WALLET_FEDERATION_ENABLED` / `OID4VP_*` from a developer's shell or `.env`
  // makes `app()` refuse to boot on a missing VerifierProfile. Clear the whole
  // family so this suite fails only for its own reasons — the same guard
  // `e2e-harness.ts` applies.
  for (const key of Object.keys(process.env)) {
    if (key.startsWith('OID4VP_') || key.startsWith('WALLET_') || key.startsWith('ACR_')) {
      savedEnv.set(key, process.env[key]);
      delete process.env[key];
    }
  }

  server = await buildAssembledApp();
  // The boot transforms and evaluates the whole autoloaded app (~20 s cold on
  // an idle machine; the instance's `pluginTimeout` is off for the same reason). `pnpm test` runs this file twice at once — under
  // `auth-server:test` and the workspace-root `qauth:test` — alongside every
  // other project, and there 60 s was not always enough.
}, 180_000);

afterAll(async () => {
  await server?.close();
  for (const [key, value] of savedEnv) {
    if (value === undefined) delete process.env[key];
    else process.env[key] = value;
  }
  savedEnv.clear();
});

/**
 * Assert a response is NOT Fastify's built-in error envelope.
 *
 * The built-in serializer emits `{statusCode, code, error, message}` where
 * `error` is the HTTP status phrase ("Bad Request", "Unauthorized") and
 * `message` carries `error.message` verbatim — the leak vector in F-01.
 * Neither format of `error-handler.ts` emits `statusCode` or `message`, so
 * either one (or an `FST_ERR_*` code) is a positive signal that the built-in
 * handler answered.
 */
function expectNotFastifyBuiltinEnvelope(body: Record<string, unknown>): void {
  expect(body).not.toHaveProperty('message');
  expect(body).not.toHaveProperty('statusCode');
  expect(String(body['code'] ?? '')).not.toMatch(/^FST_ERR/);
}

const PROBLEM_CONTENT_TYPE = /^application\/problem\+json(?:;|$)/;
const JSON_CONTENT_TYPE = /^application\/json(?:;|$)/;

/** An RFC 9457 problem document with QAuth's members (#513), and its `code`. */
function expectProblem(
  res: { headers: Record<string, unknown>; statusCode: number; json: () => unknown },
  label = ''
): string {
  expect(String(res.headers['content-type']), label).toMatch(PROBLEM_CONTENT_TYPE);
  const body = res.json() as Record<string, unknown>;
  expect(body['status'], label).toBe(res.statusCode);
  expect(String(body['type']), label).toMatch(
    /^https:\/\/docs\.qauth\.dev\/reference\/problem-types\/#[a-z-]+$/
  );
  expect(typeof body['title'], label).toBe('string');
  expect(String(body['code']), label).toMatch(/^[a-z][a-z0-9_]*$/);
  expect(typeof body['trace_id'], label).toBe('string');
  expect(body, label).not.toHaveProperty('error');
  expectNotFastifyBuiltinEnvelope(body);
  return String(body['code']);
}

/** An OAuth error body (RFC 6749 §5.2) with nothing QAuth adds (#513), and its `error`. */
function expectOAuthError(
  res: { headers: Record<string, unknown>; json: () => unknown },
  label = ''
): string {
  expect(String(res.headers['content-type']), label).toMatch(JSON_CONTENT_TYPE);
  const body = res.json() as Record<string, unknown>;
  expect(typeof body['error'], label).toBe('string');
  for (const member of Object.keys(body)) {
    expect(['error', 'error_description', 'error_uri'], `${label} ${member}`).toContain(member);
  }
  expectNotFastifyBuiltinEnvelope(body);
  return String(body['error']);
}

describe('assembled app — global error handler reachability (#365)', () => {
  it('[#365 ORDERING GUARD] (a) POST /oauth/token with an invalid body returns the RFC 6749 §5.2 body, not FST_ERR_VALIDATION', async () => {
    const res = await server.inject({
      method: 'POST',
      url: '/oauth/token',
      headers: FORM,
      payload: 'client_id=abc',
    });

    expect(res.statusCode).toBe(400);
    // The custom handler's validation branch, in the OAuth format (#513) —
    // and specifically NOT Fastify's built-in
    // `{statusCode: 400, code: 'FST_ERR_VALIDATION', error: 'Bad Request', message: 'body/grant_type …'}`,
    // which is what this endpoint returned for as long as the handler was
    // registered after the AutoLoads.
    expect(expectOAuthError(res)).toBe('invalid_request');
  });

  it('(a2) POST /oauth/token with an unknown grant_type answers unsupported_grant_type, with no code or statusCode (RFC 6749 §5.2, #513)', async () => {
    const res = await server.inject({
      method: 'POST',
      url: '/oauth/token',
      headers: FORM,
      payload: 'grant_type=not-a-real-grant',
    });

    expect(res.statusCode).toBe(400);
    expect(expectOAuthError(res)).toBe('unsupported_grant_type');
    expect(res.json()).not.toHaveProperty('code');
  });

  it('[#365 ORDERING GUARD] (b) GET /oauth/userinfo answers 401 with an RFC 6750 §3 WWW-Authenticate: Bearer challenge', async () => {
    // RFC 6750 §3.1: a request that "lacks any authentication information"
    // gets the challenge with no error code. The OAuth body still needs one.
    const bare = await server.inject({ method: 'GET', url: '/oauth/userinfo' });
    expect(bare.statusCode).toBe(401);
    expect(bare.headers['www-authenticate']).toBe('Bearer realm="OAuth"');
    expect(expectOAuthError(bare)).toBe('invalid_token');

    // A token that was presented and refused names `invalid_token`.
    const res = await server.inject({
      method: 'GET',
      url: '/oauth/userinfo',
      headers: { authorization: 'Bearer not-a-jwt' },
    });

    expect(res.statusCode).toBe(401);

    // RFC 6750 §3: a bearer-protected resource rejecting a token MUST return
    // this header. Only `error-handler.ts` sets it, so under the #365 bug the
    // header was absent entirely — a spec violation invisible to a status-code
    // assertion.
    const challenge = res.headers['www-authenticate'];
    expect(challenge).toBeDefined();
    expect(challenge).toContain('Bearer ');
    expect(challenge).toContain('realm="OAuth"');
    expect(challenge).toContain('error="invalid_token"');

    // RFC 6750 §3's `error_description` is a quoted-string permitting only
    // %x20-21 / %x23-5B / %x5D-7E, i.e. no `"` and no `\`. The handler's
    // `sanitizeChallengeDescription` is what enforces that, and it is the other
    // thing #365 skipped — so assert the emitted value is well-formed rather
    // than merely present.
    const description = /error_description="([^"]*)"/.exec(String(challenge))?.[1];
    expect(description).toBeDefined();
    expect(description).not.toMatch(/[^\x20-\x21\x23-\x5b\x5d-\x7e]/);

    expect(expectOAuthError(res)).toBe('invalid_token');
  });

  it('(c) a UniqueConstraintError from a route is genericised — the constraint name never reaches the wire (F-01, PR #212)', async () => {
    const res = await server.inject({ method: 'POST', url: UNIQUE_CONSTRAINT_ROUTE });

    expect(res.statusCode).toBe(409);

    const body = res.json() as Record<string, unknown>;
    // The code and the status survive so a legitimate client can still branch
    // on the conflict; nothing of the message is sent.
    expect(expectProblem(res)).toBe('already_exists');
    expect(body).not.toHaveProperty('detail');

    // The F-01 guarantee, asserted on the RAW body: the constraint name must
    // appear nowhere — not as a field, not embedded in a message, not in a
    // stack trace. Under the built-in envelope the `message` key carried
    // `Unique constraint violated: user_credentials_realm_provider_sub_unique`
    // verbatim (see `libs/shared/errors/src/lib/database/unique-constraint.error.ts`),
    // turning a duplicate registration into an account-enumeration oracle.
    expect(res.body).not.toContain(LEAKY_CONSTRAINT_NAME);
    expect(body['constraint']).toBeUndefined();
  });

  it("[#365 ORDERING GUARD] (d) no autoloaded route in the assembled app answers with Fastify's built-in error envelope", async () => {
    // A cross-section of the routes AutoLoad: both mounted prefixes, both
    // methods, and both failure kinds the handler covers (schema validation and
    // a thrown domain error). Every one of these flips to
    // `{statusCode, code: 'FST_ERR_VALIDATION', error: 'Bad Request', message}`
    // the moment `register(errorHandler)` moves back below the AutoLoad calls,
    // so this is the broad guard: it does not depend on any single endpoint
    // keeping its current schema.
    //
    // Each probe also names the error format its route answers (#513): the
    // OAuth protocol endpoints keep the RFC body, every other route answers a
    // problem document, and no route answers the body of before #513.
    const probes: ReadonlyArray<readonly [string, 'oauth' | 'problem', InjectOptions]> = [
      [
        'POST /oauth/token',
        'oauth',
        { method: 'POST', url: '/oauth/token', headers: FORM, payload: 'x=1' },
      ],
      [
        'POST /oauth/introspect',
        'oauth',
        { method: 'POST', url: '/oauth/introspect', headers: FORM, payload: 'x=1' },
      ],
      [
        'POST /oauth/revoke',
        'oauth',
        { method: 'POST', url: '/oauth/revoke', headers: FORM, payload: 'x=1' },
      ],
      [
        'POST /oauth/register',
        'oauth',
        { method: 'POST', url: '/oauth/register', payload: { redirect_uris: 'x' } },
      ],
      ['GET /oauth/authorize', 'oauth', { method: 'GET', url: '/oauth/authorize' }],
      ['GET /oauth/userinfo', 'oauth', { method: 'GET', url: '/oauth/userinfo' }],
      [
        'POST /auth/login',
        'problem',
        { method: 'POST', url: '/auth/login', payload: { bad: true } },
      ],
      [
        'POST /auth/register',
        'problem',
        { method: 'POST', url: '/auth/register', payload: { bad: true } },
      ],
      [
        'POST /auth/logout',
        'problem',
        { method: 'POST', url: '/auth/logout', payload: { bad: true } },
      ],
      [
        'POST /auth/verify',
        'problem',
        { method: 'POST', url: '/auth/verify', payload: { bad: true } },
      ],
      [
        'POST /auth/resend-verification',
        'problem',
        { method: 'POST', url: '/auth/resend-verification', payload: { bad: true } },
      ],
      ['GET /api/clients', 'problem', { method: 'GET', url: '/api/clients' }],
      ['GET /api/consents', 'problem', { method: 'GET', url: '/api/consents' }],
      ['DELETE /consents/:id', 'problem', { method: 'DELETE', url: '/consents/not-a-uuid' }],
      ['GET /no-such-route', 'problem', { method: 'GET', url: '/no-such-route' }],
    ];

    for (const [label, format, options] of probes) {
      const res = await server.inject(options);

      // Every probe is a deliberate failure; a 2xx means the probe stopped
      // testing what it was written to test.
      expect(res.statusCode, label).toBeGreaterThanOrEqual(400);
      if (format === 'oauth') expectOAuthError(res, label);
      else expectProblem(res, label);
    }
  });
});

/**
 * The authorization endpoint's own error handler (#1374) in the assembled
 * app: in a realm that names its error page, a request the authorization
 * endpoint's schema refuses goes to that page, and the same refusals at the
 * token, introspection and revocation endpoints keep the RFC 6749 body they
 * get in a realm with no page, byte for byte (ADR-019 Decision 7). The
 * server's error handler, which they share, is not changed.
 */
describe("assembled app — the authorization endpoint's error page leaves the other OAuth endpoints alone (#1374)", () => {
  it("sends an authorization request with no client_id to the realm's error page", async () => {
    const res = await server.inject({
      method: 'GET',
      url: '/oauth/authorize?response_type=code',
      headers: { host: ERROR_PAGE_REALM_HOST },
    });

    expect(res.statusCode).toBe(303);
    const location = new URL(String(res.headers['location']));
    expect(location.origin + location.pathname).toBe(
      `https://${ERROR_PAGE_REALM_HOST}${ERROR_PAGE}`
    );
    expect(location.searchParams.get('code')).toBe('authorization_refused');
    expect(location.searchParams.get('reason')).toBe('request');
    expect(location.searchParams.get('trace_id')).toBe(res.headers['x-request-id']);
  });

  it.each([
    ['POST /oauth/token', '/oauth/token', 'x=1'],
    ['POST /oauth/token', '/oauth/token', 'grant_type=authorization_code'],
    ['POST /oauth/introspect', '/oauth/introspect', 'x=1'],
    ['POST /oauth/revoke', '/oauth/revoke', 'x=1'],
  ])('answers %s (%s) as in a realm with no error page', async (_label, url, payload) => {
    const refuse = (host: string) =>
      server.inject({ method: 'POST', url, headers: { ...FORM, host }, payload });

    const withPage = await refuse(ERROR_PAGE_REALM_HOST);
    const withoutPage = await refuse(REALM_HOST);

    expect(withPage.statusCode).toBe(400);
    expect(withPage.headers['location']).toBeUndefined();
    expect(expectOAuthError(withPage)).toBe('invalid_request');
    expect(withPage.statusCode).toBe(withoutPage.statusCode);
    expect(withPage.headers['content-type']).toBe(withoutPage.headers['content-type']);
    expect(withPage.body).toBe(withoutPage.body);
  });
});

/**
 * The error format of ADR-019 Decision 7 in the assembled app (#506): an API
 * family route answers an RFC 9457 problem document, and the OAuth protocol
 * endpoints keep the error shape their specification defines. The token and
 * revocation endpoints look the realm up before they refuse anything, so their
 * half lives in `error-format.integration.test.ts`, against a real Postgres.
 */
describe('assembled app — realm resolution by host (#486)', () => {
  it('answers a host that names no realm with 421 in the custom shape, before the route runs', async () => {
    const res = await server.inject({
      method: 'POST',
      url: '/oauth/token',
      headers: { ...FORM, host: 'unknown.example' },
      payload: 'grant_type=not-a-real-grant',
    });

    expect(res.statusCode).toBe(421);
    // An OAuth protocol endpoint, so the RFC body (#513).
    expect(expectOAuthError(res)).toBe('invalid_request');
    expect(res.headers['set-cookie']).toBeUndefined();
  });

  it('answers a 421 on a route that is not an OAuth endpoint with misdirected_request (#513)', async () => {
    const res = await server.inject({
      method: 'GET',
      url: '/.well-known/openid-configuration',
      headers: { host: 'unknown.example' },
    });

    expect(res.statusCode).toBe(421);
    expect(expectProblem(res)).toBe('misdirected_request');
    expect(res.body).not.toContain('unknown.example');
  });

  it('echoes the request id on a 421, so an operator can find its reason in the log', async () => {
    const res = await server.inject({
      method: 'GET',
      url: '/.well-known/openid-configuration',
      headers: { host: 'unknown.example' },
    });

    expect(res.statusCode).toBe(421);
    expect(res.headers['x-request-id']).toEqual(expect.stringMatching(/\S/));
  });

  it('refuses a browser route on an unknown host with no cookie', async () => {
    const res = await server.inject({
      method: 'GET',
      url: '/ui/login',
      headers: { host: 'unknown.example' },
    });

    expect(res.statusCode).toBe(421);
    expect(res.headers['set-cookie']).toBeUndefined();
  });

  it('serves /health on any host, without a realm', async () => {
    const res = await server.inject({
      method: 'GET',
      url: '/health',
      headers: { host: 'unknown.example' },
    });

    // Liveness checks no dependency (#500): the database and Redis being
    // unreachable here does not change it, nor does the host.
    expect(res.statusCode).toBe(200);
    expect(res.json()).toMatchObject({ status: 'ok' });
  });
});

describe('assembled app — problem details on the API families (#506)', () => {
  const PROBLEM = /^application\/problem\+json(?:;|$)/;

  it('a paged family list answers { items, nextCursor }', async () => {
    const res = await server.inject({ method: 'GET', url: FAMILY_LIST_ROUTE });

    expect(res.statusCode).toBe(200);
    expect(res.json()).toEqual({ items: [], nextCursor: null });
  });

  it('a limit above 200 is refused with a problem document that points at /limit', async () => {
    const res = await server.inject({ method: 'GET', url: `${FAMILY_LIST_ROUTE}?limit=201` });

    expect(res.statusCode).toBe(400);
    expect(res.headers['content-type']).toMatch(PROBLEM);
    const body = res.json() as Record<string, unknown>;
    expect(expectProblem(res)).toBe('validation_error');
    expect(body['errors']).toEqual([{ pointer: '/limit', message: expect.any(String) }]);
    // `trace_id` is the request id the response header carries and the
    // request logger binds as `reqId` (`plugins/request-id.ts`).
    expect(body['trace_id']).toBe(res.headers['x-request-id']);
  });

  it('a domain error on a family route answers a problem document with its code', async () => {
    const res = await server.inject({ method: 'GET', url: FAMILY_MISSING_ROUTE });

    expect(res.statusCode).toBe(404);
    expect(expectProblem(res)).toBe('not_found');
  });

  it('a path no route serves answers a not_found problem document with type, title, status and trace_id (#513)', async () => {
    const res = await server.inject({ method: 'GET', url: '/no-such-route/at-all?x=1' });

    expect(res.statusCode).toBe(404);
    expect(expectProblem(res)).toBe('not_found');
    expect(res.json()).toMatchObject({ status: 404, instance: '/no-such-route/at-all' });
  });

  it('GET /oauth/userinfo keeps the RFC 6750 §3 challenge and is not a problem document', async () => {
    const res = await server.inject({
      method: 'GET',
      url: '/oauth/userinfo',
      headers: { authorization: 'Bearer not-a-jwt' },
    });

    expect(res.statusCode).toBe(401);
    expect(res.headers['content-type']).not.toMatch(PROBLEM);
    expect(expectOAuthError(res)).toBe('invalid_token');
    expect(res.headers['www-authenticate']).toContain('error="invalid_token"');
  });
});

/**
 * RFC 6749 §3.2: a token request parameter "MUST NOT be included more than
 * once". `@fastify/formbody` parses a repeated name into an array (pinned in
 * `plugins/formbody.test.ts`); `rejectUnsupportedGrantType` in
 * `routes/oauth/token.ts` passes over a `grant_type` that is not a string, and
 * the body schema refuses the array. So the request is malformed —
 * `invalid_request` — whatever the values, even where one `grant_type=password`
 * answers `unsupported_grant_type` (test a2 above), and even with the client's
 * credentials in the body.
 *
 * Pinned across the formbody 8 → 9 upgrade (#798), and here because only the
 * assembled app runs the real parser, hook, schema and error handler in order.
 * A change to this answer belongs in its own issue.
 */
describe('assembled app — a repeated grant_type (RFC 6749 §3.2)', () => {
  const CLIENT = '&client_id=repeat-client&client_secret=repeat-secret';

  it.each([
    ['the same grant type twice', 'grant_type=client_credentials&grant_type=client_credentials'],
    ['two grant types', 'grant_type=client_credentials&grant_type=authorization_code'],
    ['an unsupported grant type twice', 'grant_type=password&grant_type=password'],
    ['a served and an unsupported grant type', 'grant_type=password&grant_type=client_credentials'],
  ])('POST /oauth/token answers %s with invalid_request', async (_label, grantTypes) => {
    const res = await server.inject({
      method: 'POST',
      url: '/oauth/token',
      headers: FORM,
      payload: `${grantTypes}${CLIENT}`,
    });

    expect(res.statusCode).toBe(400);
    expect(expectOAuthError(res)).toBe('invalid_request');
  });
});

/**
 * The password bound on the wire, in the UTF-16 code units `PASSWORD_MAX_LENGTH`
 * is defined in.
 *
 * Here rather than beside the schemas because this is the fast suite that runs
 * real routes through the production validator compiler and error handler; the
 * schema-level cases are in `schemas/auth.test.ts`. Zod 4.5+ `.max()` counts
 * code points, so a bare `z.string().max()` let 129 emoji (258 code units)
 * through: `/auth/register` answered 422 WEAK_PASSWORD from the strength check,
 * and `/auth/login` and `/auth/verify` went on to the user lookup. Each must
 * stop at the schema with a 400, as it did on Zod 4.4.
 */
describe('assembled app — password bound in UTF-16 code units', () => {
  /** 129 × U+1F600: 129 code points, 258 UTF-16 code units. */
  const PASSWORD = '\u{1F600}'.repeat(129);

  it.each([
    ['/auth/register', { email: 'dev@example.com', password: PASSWORD }],
    ['/auth/login', { email: 'dev@example.com', password: PASSWORD }],
    ['/auth/verify', { token: 'a'.repeat(64), password: PASSWORD }],
  ])('POST %s rejects a 258-unit password at the schema', async (url, payload) => {
    const res = await server.inject({ method: 'POST', url, payload });

    expect(res.statusCode).toBe(400);
    expect(expectProblem(res)).toBe('validation_error');
    expect((res.json() as { errors: unknown }).errors).toEqual([
      { pointer: '/password', message: expect.any(String) },
    ]);
  });
});

describe('assembled app — an oversized request array is one issue, not one per element', () => {
  // Zod parses every element of an array before its `.max()`, so a 1 MB body of
  // invalid elements made one issue each: seconds of event-loop time, a 93 MB
  // answer and hundreds of MB of log per unauthenticated request. The
  // management guard is a preHandler, so `/api/clients` validates first too.
  it.each([
    ['/oauth/register', { grant_types: Array(50_000).fill(1) }, 'invalid_client_metadata'],
    [
      '/oauth/token',
      { grant_type: 'client_credentials', resource: Array(50_000).fill('') },
      'invalid_request',
    ],
  ])('POST %s answers with a small OAuth error', async (url, payload, error) => {
    const res = await server.inject({ method: 'POST', url, payload });

    expect(res.statusCode).toBe(400);
    expect(res.body.length).toBeLessThan(1024);
    expect(expectOAuthError(res)).toBe(error);
  });

  it('POST /api/clients answers with a single small issue', async () => {
    const res = await server.inject({
      method: 'POST',
      url: '/api/clients',
      payload: { name: 'n', grantTypes: Array(50_000).fill(1) },
    });

    expect(res.statusCode).toBe(400);
    expect(res.body.length).toBeLessThan(1024);
    expect(expectProblem(res)).toBe('validation_error');
    const errors = (res.json() as { errors: Array<{ pointer: string }> }).errors;
    expect(errors).toHaveLength(1);
    expect(errors[0]?.pointer).toBe('/grantTypes');
  });
});

describe('assembled app — an over-long email is refused before any handler stores it', () => {
  // A refused sign-in wrote the address to `audit_logs`, and resend-verification
  // made it a Redis key, both at the size the caller chose.
  const longAddress = `${'a'.repeat(100_000)}@example.com`;

  it.each([
    ['/auth/resend-verification', { email: longAddress }],
    ['/auth/login', { email: longAddress, password: 'correct horse battery staple' }],
    ['/auth/register', { email: longAddress, password: 'correct horse battery staple' }],
  ])('POST %s answers 400 at the schema', async (url, payload) => {
    const res = await server.inject({ method: 'POST', url, payload });

    expect(res.statusCode).toBe(400);
    expect(expectProblem(res)).toBe('validation_error');
    expect((res.json() as { errors: unknown }).errors).toEqual([
      { pointer: '/email', message: expect.any(String) },
    ]);
  });
});

/**
 * The registration ORDER in `app.ts`, asserted on the source (#365).
 *
 * ## Why a source assertion, here and nowhere else
 *
 * Five of `app.ts`'s registrations are position-sensitive, and the thing that
 * makes them dangerous is precisely that breaking them produces NO runtime
 * signal — no throw, no warning, no failed boot. The tests above cover the one
 * invariant that does have a runtime signal (an autoloaded route's error shape)
 * and they are the stronger guard. These two have none:
 *
 *  - **`rateLimitPlugin` before the routes of the manifest.** @fastify/rate-limit
 *    applies the global ceiling and every per-route `config.rateLimit` through
 *    an `onRoute` hook, and `onRoute` is NOT retroactive — Fastify fires it as
 *    each route is added, so routes already registered when the plugin loads
 *    are never seen. Moving it down would silently drop the brute-force ceiling
 *    on /auth/login and the `rateLimit: false` exemptions of /health and /ready.
 *    Unobservable in this suite by construction: the limiter is backed by
 *    `fastify.redis` and this suite runs with an unreachable Redis, so it is
 *    disabled here.
 *
 *  - **`realmResolverPlugin` before the routes (#486).** It checks every
 *    route's `config.surface` in an `onRoute` hook, so behind the routes it
 *    would check none of them and the boot refusal for an unclassified route
 *    would quietly stop. It is pinned ahead of the rate limiter too, the order
 *    the issue asked for; its `onRequest` hook runs before the limiter's either
 *    way, since the limiter's hooks belong to each route.
 *
 *  - **`requestIdPlugin` before `realmResolverPlugin` (#486).** Both are
 *    `onRequest` hooks of one scope, run in registration order, so behind the
 *    resolver a 421 would leave without its `X-Request-Id`. The test below
 *    that asserts the header on a 421 is the runtime guard.
 *
 *  - **`errorHandler` before `cors`.** @fastify/cors registers a route of its
 *    own (`options('*')`), so a handler installed after it leaves that one
 *    route on Fastify's built-in envelope. Cors answers most preflights from an
 *    `onRequest` hook before the route body runs, which is exactly what makes
 *    the gap hard to reach from a test — but @fastify/rate-limit throws its 429
 *    from an `onRequest` hook registered earlier still, so a rate-limited
 *    OPTIONS request lands in the route context and renders the wrong shape.
 *
 *  - **`corsPlugin` before the routes (#930).** It leaves the `browser` routes
 *    out of CORS from an `onRoute` hook, so behind the routes the authorization
 *    endpoint would answer CORS again. `route-surfaces.test.ts` is the runtime
 *    guard.
 *
 * A source-order assertion is a blunt instrument and is used deliberately: for
 * an invariant whose violation is silent, a guard that reads the declaration is
 * better than no guard. It fails loudly the moment someone moves a line, which
 * is the whole of what is needed — the comments at each registration site say
 * WHY, and this says THAT.
 */
describe('app.ts registration order — the invariants with no runtime signal (#365)', () => {
  /** The registration sites, in the order `app.ts` must perform them. */
  const REQUIRED_ORDER = [
    'fastify.register(requestIdPlugin)',
    'fastify.register(realmResolverPlugin,',
    'fastify.register(rateLimitPlugin)',
    'fastify.register(errorHandler)',
    'fastify.register(corsPlugin,',
    // The route manifest's loop (#495), which replaced both AutoLoad calls.
    'for (const { entry, plugin } of await routeModules)',
  ] as const;

  /**
   * Where `app.ts` sits relative to the working directory.
   *
   * Two, because this spec runs under two roots: `nx test auth-server` starts in
   * the project directory, and the workspace-root `qauth:test` target globs every
   * project's specs from the repository root. Resolved by trying both and
   * THROWING when neither exists — a guard that silently found no source would
   * assert nothing while staying green, which is the failure mode the whole file
   * is about.
   */
  const APP_SOURCE_CANDIDATES = ['src/app/app.ts', 'apps/auth-server/src/app/app.ts'] as const;

  let source: string;

  beforeAll(async () => {
    const { readFile } = await import('node:fs/promises');
    const { resolve } = await import('node:path');

    for (const candidate of APP_SOURCE_CANDIDATES) {
      try {
        source = await readFile(resolve(process.cwd(), candidate), 'utf8');
        break;
      } catch {
        // Try the next root.
      }
    }

    if (!source) {
      throw new Error(
        `could not read app.ts from ${process.cwd()} — tried ${APP_SOURCE_CANDIDATES.join(', ')}`
      );
    }
  });

  it('registers each position-sensitive plugin exactly once', () => {
    // A second registration site would make the ordering assertion below read
    // the wrong one, and `indexOf` would not notice.
    for (const marker of REQUIRED_ORDER) {
      const occurrences = source.split(marker).length - 1;
      expect(occurrences, `${marker} appears ${occurrences} times`).toBe(1);
    }
  });

  it('keeps them in the order every comment in app.ts depends on', () => {
    const positions = REQUIRED_ORDER.map((marker) => source.indexOf(marker));

    expect(positions.every((position) => position > 0)).toBe(true);
    expect([...positions].sort((a, b) => a - b)).toEqual(positions);
  });

  it('registers no route-bearing scope but the manifest (#495)', () => {
    // The folder autoload is gone: a module reaches the server only through
    // the route manifest, whose one loop sits behind the error handler.
    expect(source).not.toContain('AutoLoad');
    const handler = source.indexOf('fastify.register(errorHandler)');
    const routes = source.indexOf('of await routeModules');
    expect(handler).toBeGreaterThan(0);
    expect(handler).toBeLessThan(routes);
  });
});
