import type { FastifyInstance } from 'fastify';
import { describe, expect, it, type Mock, vi } from 'vitest';

vi.mock('../../../config/env', () => ({
  env: {
    SESSION_COOKIE_SECRET: 'test-secret-at-least-32-characters-long-padding',
    SESSION_COOKIE_TTL: 3600,
    SESSION_COOKIE_SECURE: false,
  },
}));

import { createBrowserSessionFixture } from '../../../testing/browser-sessions';
import { testRealm } from '../../../testing/request-realm';
import { REDIS_KEYS } from '../../constants/redis-keys';
import { SignInRequiredError } from '../../helpers/sign-in-required';
import consentsRoute from './index';

/** The realm the realm resolver (#486) decorated every request with. */
const REALM = testRealm({ id: 'realm-1' });

interface TestContext {
  get?: (request: any, reply: any) => Promise<unknown>;
  /** Declared route paths, in registration order — see the routing test below. */
  urls: { method: string; url: string }[];
}

function createReply() {
  const state: {
    statusCode?: number;
    headers: Record<string, string>;
    body?: unknown;
  } = { headers: {} };
  const reply: any = {
    code(n: number) {
      state.statusCode = n;
      return reply;
    },
    header(k: string, v: string) {
      state.headers[k] = v;
      return reply;
    },
    send(body: unknown) {
      state.body = body;
      return body;
    },
  };
  return { reply, state };
}

/**
 * The realm resolver's decoration (#486): a request reaches its handler with
 * the realm of its host.
 */
function inRealm(handler: NonNullable<TestContext['get']>): NonNullable<TestContext['get']> {
  return (request, reply) => {
    request.realm ??= REALM;
    return handler(request, reply);
  };
}

function makeFastify() {
  const ctx: TestContext = { urls: [] };
  const sessions = createBrowserSessionFixture();
  const fastify: any = {
    // The module's own hooks: the deprecation headers since #524.
    addHook: vi.fn(),
    withTypeProvider: () => ({
      get: (u: string, _o: unknown, h: any) => {
        ctx.urls.push({ method: 'GET', url: u });
        ctx.get = inRealm(h);
        return fastify;
      },
    }),
    repositories: {
      oauthConsents: { listActiveForUserWithClient: vi.fn() },
      // `resolveBrowserSession` only accepts a session whose user is still enabled.
      users: { findById: vi.fn(async (_realmId: string, id: string) => ({ id, enabled: true })) },
    },
    sessionService: sessions.service,
    sessionEpochs: sessions.epochs,
    signer: sessions.signer,
    redis: sessions.redis,
    log: { debug: vi.fn(), info: vi.fn(), warn: vi.fn(), error: vi.fn() },
  };
  return { fastify: fastify as FastifyInstance, ctx, sessions };
}

/**
 * A live browser session in the request's realm, with its side record's
 * `apiCsrfToken` already minted when one is given.
 */
function signIn(
  sessions: ReturnType<typeof createBrowserSessionFixture>,
  userId: string,
  sid: string,
  apiCsrfToken?: string
) {
  return sessions.signIn({
    sid,
    realmId: REALM.id,
    userId,
    side: { identifier: 'a@b.com', ...(apiCsrfToken ? { apiCsrfToken } : {}) },
  });
}

describe('/consents JSON API', () => {
  it('declares paths relative to the autoload directory prefix', async () => {
    const { fastify, ctx } = makeFastify();
    await consentsRoute(fastify);

    // `@fastify/autoload` is registered without `dirNameRoutePrefix: false`
    // (app.ts), so the `consents/` directory supplies the `/consents` prefix and
    // these paths must be relative to it. Declaring `/consents` here published
    // `/consents/consents`.
    //
    // The rest of this file drives the captured handlers directly and never
    // sees a URL, which is exactly why the doubled prefix went unnoticed.
    // The list alone: the account API revokes a consent since #691.
    expect(ctx.urls).toEqual([{ method: 'GET', url: '/' }]);
    expect(ctx.urls.some((r) => r.url.includes('consents'))).toBe(false);
  });

  // Without a session the route throws the sign-in refusal, which the error
  // handler answers as the 401 `unauthorized` problem document (#513), not a
  // body of its own.
  it('GET /consents refuses a request without a session with the 401 sign-in refusal', async () => {
    const { fastify, ctx } = makeFastify();
    await consentsRoute(fastify);

    const { reply, state } = createReply();
    const refused = await ctx.get?.({ headers: {} }, reply).catch((error: unknown) => error);

    expect(refused).toBeInstanceOf(SignInRequiredError);
    expect(refused).toMatchObject({ statusCode: 401 });
    expect(state.body).toBeUndefined();
    expect(fastify.repositories.oauthConsents.listActiveForUserWithClient).not.toHaveBeenCalled();
  });

  it('GET /consents lists active consents and returns a CSRF token', async () => {
    const { fastify, ctx, sessions } = makeFastify();
    await consentsRoute(fastify);
    const { session, cookie } = await signIn(sessions, 'u1', 's1');
    (
      fastify.repositories.oauthConsents.listActiveForUserWithClient as unknown as Mock
    ).mockResolvedValue([
      {
        id: 'c1',
        oauthClientId: 'cli1',
        scopes: ['email'],
        grantedAt: 1,
        revokedAt: null,
        clientClientId: 'app-123',
        clientName: 'Cool App',
      },
    ]);

    const { reply, state } = createReply();
    await ctx.get!({ headers: { cookie } }, reply);
    expect(state.body).toMatchObject({
      consents: [{ id: 'c1', clientId: 'app-123', clientName: 'Cool App', scopes: ['email'] }],
    });
    // Listed in the session's realm (#489).
    expect(fastify.repositories.oauthConsents.listActiveForUserWithClient).toHaveBeenCalledWith(
      REALM.id,
      'u1'
    );
    // The response MUST include a CSRF token for the caller to echo back.
    expect((state.body as any).csrfToken).toEqual(expect.any(String));
    expect((state.body as any).csrfToken.length).toBeGreaterThan(0);
    // The minted token MUST have been persisted to the session's side record.
    expect((await sessions.sideRecord(session)).apiCsrfToken).toBe(
      (state.body as { csrfToken: string }).csrfToken
    );
  });

  it('GET /consents mints its CSRF token into a side record that expires at the session’s end', async () => {
    // The session is 50 minutes into its hour: the side record the token is
    // minted into must expire when the session does, not an hour from now.
    const { fastify, ctx, sessions } = makeFastify();
    await consentsRoute(fastify);
    const { session, cookie } = await sessions.signIn({
      sid: 's1',
      realmId: REALM.id,
      userId: 'u1',
      authTime: Date.now() - 50 * 60 * 1000,
    });
    (
      fastify.repositories.oauthConsents.listActiveForUserWithClient as unknown as Mock
    ).mockResolvedValue([]);

    const handler = ctx.get;
    if (!handler) throw new Error('Handler missing');
    const { reply, state } = createReply();
    await handler({ headers: { cookie } }, reply);

    expect((await sessions.sideRecord(session)).apiCsrfToken).toBe(
      (state.body as { csrfToken: string }).csrfToken
    );
    expect(
      sessions.redis.expiries.get(REDIS_KEYS.BROWSER_SESSION_SIDE_RECORD(REALM.id, 's1'))
    ).toBe(session.expiresAt);
  });

  it('GET /consents reuses the existing apiCsrfToken without re-minting', async () => {
    const { fastify, ctx, sessions } = makeFastify();
    await consentsRoute(fastify);
    const { session, cookie } = await signIn(sessions, 'u1', 's1', 'pre-existing-token');
    sessions.redis.multi.mockClear();
    (
      fastify.repositories.oauthConsents.listActiveForUserWithClient as unknown as Mock
    ).mockResolvedValue([]);

    const { reply, state } = createReply();
    await ctx.get!({ headers: { cookie } }, reply);
    // Existing token is reused — no re-mint / no side-record write.
    expect((state.body as any).csrfToken).toBe('pre-existing-token');
    expect(sessions.redis.multi).not.toHaveBeenCalled();
    expect((await sessions.sideRecord(session)).apiCsrfToken).toBe('pre-existing-token');
  });
});
