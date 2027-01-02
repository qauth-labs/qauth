import type { SessionAssuranceLevel } from '@qauth-labs/fastify-plugin-sessions';
import {
  InvalidRequestError,
  JWTInvalidError,
  TemporarilyUnavailableError,
} from '@qauth-labs/shared-errors';
import type { FastifyInstance } from 'fastify';
import {
  afterEach,
  beforeEach,
  describe,
  expect,
  it,
  type Mock,
  vi,
} from 'vitest';

import { blockedEgress, failedEgress } from '../../../testing/egress';
import { testPolicyStore } from '../../../testing/realm-policies';
import { testRealm } from '../../../testing/request-realm';
import { CimdClientRefusedError } from '../../helpers/cimd-errors';
import type { CimdPolicy } from '../../helpers/cimd-policy';
import type { RealmRow } from '../../helpers/request-realm';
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

const emitUserEventMock = vi.mocked(emitUserEvent);

beforeEach(() => {
  emitUserEventMock.mockClear();
});

const { egressGet, startInteraction, passkeyStart } = vi.hoisted(() => ({
  egressGet: vi.fn(),
  // The interaction the endpoint starts (#628); its record and flow cookie
  // are `helpers/interaction.test.ts`'s.
  startInteraction: vi.fn(),
  // The passkey-first start (#651, #655), while passkey sign-in is on; its
  // round is `helpers/passkey-first.test.ts`'s.
  passkeyStart: vi.fn(),
}));

vi.mock('../../../config/env', () => ({
  env: {
    AUTHORIZE_RATE_LIMIT: 60,
    AUTHORIZE_RATE_WINDOW: 60,
    DEFAULT_REALM_NAME: 'master',
    SYSTEM_CLIENT_ID: 'system',
    SESSION_COOKIE_SECRET: 'test-secret-at-least-32-characters-long-padding',
    SESSION_COOKIE_TTL: 3600,
    SESSION_COOKIE_SECURE: false,
    DYNAMIC_CLIENT_BADGE_DAYS: 30,
    // CIMD config (consumed transitively via client-resolution → cimd).
    CIMD_ENABLED: true,
    CIMD_TRUST_POLICY: 'accept-any-https',
    CIMD_TRUSTED_DOMAINS: [],
    CIMD_CACHE_DEFAULT_TTL: 300,
    CIMD_CACHE_MAX_TTL: 3600,
    CIMD_MAX_DOCUMENT_BYTES: 65536,
    CIMD_FETCH_TIMEOUT_MS: 5000,
    REDIRECT_URI_CUSTOM_SCHEMES: [] as string[],
  },
}));

vi.mock('../../helpers/interaction', async (importOriginal) => {
  const actual =
    await importOriginal<typeof import('../../helpers/interaction')>();
  return { ...actual, startInteraction };
});

// Mock only the network layer so CIMD resolution runs against a fixture doc.
vi.mock('../../helpers/egress-get', () => ({ egressGet }));

vi.mock('../../helpers/passkey-first', () => ({
  passkeyFirstStarter: vi.fn(() => passkeyStart),
}));
vi.mock('../../helpers/background-tasks', async (importOriginal) => {
  const actual =
    await importOriginal<typeof import('../../helpers/background-tasks')>();
  return { ...actual, createBackgroundTasks: vi.fn(() => ({})) };
});

import {
  ceremonyPagePath,
  stepUrn,
} from '@qauth-labs/shared-interaction-contract';
import { defined } from '@qauth-labs/shared-testing/defined';

import { env } from '../../../config/env';
import {
  browserSessionsCookie,
  createBrowserSessionFixture,
} from '../../../testing/browser-sessions';
import { OAUTH_OPAQUE_PARAM_MAX_LENGTH } from '../../constants';
import { buildAuthorizationServerMetadata } from '../../helpers/discovery';
import type { StartInteractionInput } from '../../helpers/interaction';
import { readSessionCookie } from '../../helpers/session-cookie';
import { authorizeQuerySchema } from '../../schemas/oauth';
import authorizeRoute from './authorize';

/** The id the stand-in `startInteraction` gives every interaction. */
const INTERACTION_ID = 'i'.repeat(43);

beforeEach(() => {
  passkeyStart.mockReset();
  startInteraction.mockReset();
  startInteraction.mockImplementation(async () => ({
    id: INTERACTION_ID,
    expiresAt: Date.now() + 1_800_000,
  }));
});

/** The input of the interaction {@link expectSignIn} or {@link expectConsent} last saw. */
let lastStarted: StartInteractionInput | undefined;

beforeEach(() => {
  lastStarted = undefined;
});

/** The one interaction the request started: taken, so a loop's next request starts afresh. */
function takeStartedInteraction(): StartInteractionInput {
  expect(startInteraction).toHaveBeenCalledOnce();
  lastStarted = startInteraction.mock.calls[0]?.[2] as StartInteractionInput;
  startInteraction.mockClear();
  return lastStarted;
}

/** The input of the interaction the last request started. */
function startedInteraction(): StartInteractionInput {
  expect(lastStarted).toBeDefined();
  return lastStarted as StartInteractionInput;
}

/**
 * The person was sent to sign in: to the ceremony page of an interaction at
 * the identifier step, the id the only parameter.
 */
function expectSignIn(state: { readonly redirected?: string }): void {
  expect(state.redirected).toBe(ceremonyPagePath(INTERACTION_ID));
  const input = takeStartedInteraction();
  expect(input.step.name).toBe(stepUrn('identifier'));
  expect(input.transaction).toBeUndefined();
}

/**
 * The person was sent to consent: to the ceremony page of an interaction at
 * the consent step, bound to the browser session.
 */
function expectConsent(state: { readonly redirected?: string }): void {
  expect(state.redirected).toBe(ceremonyPagePath(INTERACTION_ID));
  const input = takeStartedInteraction();
  expect(input.step.name).toBe(stepUrn('consent'));
  expect(input.transaction).toMatchObject({
    userId: expect.any(String),
    sid: expect.any(String),
  });
}

/** A route handler as a test calls it: with only the request fields the route reads. */
type Handler = (
  request: { realm?: unknown; [key: string]: unknown },
  reply: unknown
) => Promise<unknown>;

interface TestContext {
  handler?: Handler;
  postHandler?: Handler;
}

const REALM = testRealm({ id: 'realm-1' });

/**
 * The realm resolver's decoration (#486): a request reaches its handler with
 * the realm of its host. A request that names its own realm keeps it.
 */
function withRequestRealm(
  handler: NonNullable<TestContext['handler']>
): NonNullable<TestContext['handler']> {
  return (request, reply) => {
    request.realm ??= REALM;
    return handler(request, reply);
  };
}

function createReply() {
  const state: {
    statusCode?: number;
    headers: Record<string, string>;
    redirected?: string;
    body?: unknown;
  } = { headers: {} };
  const reply = {
    code(n: number) {
      state.statusCode = n;
      return reply;
    },
    header(k: string, v: string) {
      state.headers[k] = v;
      return reply;
    },
    redirect(url: string, code: number) {
      state.redirected = url;
      state.statusCode = code;
      return reply;
    },
    send(body: unknown) {
      state.body = body;
      return body;
    },
  };
  return { reply, state };
}

/** A stub transaction handle whose `transaction()` (a savepoint) runs in itself. */
function transaction(): {
  tx: true;
  transaction: (cb: (inner: unknown) => Promise<unknown>) => unknown;
} {
  const tx = {
    tx: true as const,
    transaction: (cb: (inner: unknown) => Promise<unknown>) => cb(tx),
  };
  return tx;
}

function makeFastify() {
  const ctx: TestContext = {};
  const findActive = vi.fn();
  const findByClientId = vi.fn();
  // The browser sessions the `__Host-qauth_session` cookie names (#488).
  const sessions = createBrowserSessionFixture();
  const fastify = {
    withTypeProvider: () => {
      const route = {
        get: (_url: string, _opts: unknown, handler: Handler) => {
          ctx.handler = withRequestRealm(handler);
          return route;
        },
        post: (_url: string, _opts: unknown, handler: Handler) => {
          ctx.postHandler = withRequestRealm(handler);
          return route;
        },
      };
      return route;
    },
    repositories: {
      oauthClients: {
        findByClientId,
        // The system client is given the developer audience the first time
        // it is read (#509): the client the lookup returns, with the update.
        update: vi.fn(async (_id: string, data: Record<string, unknown>) => ({
          ...(await findByClientId.getMockImplementation()?.()),
          ...data,
        })),
      },
      // No registered protected resource (#1087): the client's list alone.
      protectedResources: {
        findByResource: async () => undefined,
        listForRequest: async () => [],
      },
      realmScopes: { listByRealm: async () => [] },
      // No audience mapper (#703): the consent shows the client's own audience.
      tokenMappers: { listForToken: async () => [] },
      oauthConsents: {
        findActive,
        // The locked re-read in the code-insert transaction sees what the
        // first read saw, unless a test says otherwise.
        findActiveForShare: vi.fn(
          (realmId: string, userId: string, oauthClientId: string) =>
            findActive(realmId, userId, oauthClientId)
        ),
      },
      authorizationCodes: {
        create: vi.fn().mockResolvedValue({ id: 'code-1' }),
      },
      // The client registry (#549): the session is live under the code's
      // transaction unless a test says otherwise.
      sessions: {
        recordClient: vi.fn().mockResolvedValue(true),
        // Read only for a client with its own sign-in methods (#1511).
        findById: vi.fn().mockResolvedValue({ recoveryCodeUsed: false }),
      },
      // The session path accepts only a user who is still enabled, looked up
      // in the request's realm (#489).
      users: {
        findById: vi.fn(async (realmId: string, id: string) => ({
          id,
          enabled: true,
          realmId,
        })),
      },
      // The realm's upstream providers (#639): none, unless a test says otherwise.
      realmUpstreamProviders: {
        listByRealm: vi.fn().mockResolvedValue([]),
        find: vi.fn().mockResolvedValue(undefined),
      },
    },
    // A nested `transaction()` is a savepoint of the same transaction, as in
    // drizzle, so the stub hands the code insert the same handle.
    db: {
      transaction: vi.fn(async (cb: (tx: unknown) => Promise<unknown>) =>
        cb(transaction())
      ),
    },
    jwtUtils: {
      extractFromHeader: vi.fn(),
      verifyAccessToken: vi.fn(),
    },
    sessionService: sessions.service,
    sessionEpochs: sessions.epochs,
    signer: sessions.signer,
    // The realm's policies: no ceremony app error page, unless a test says otherwise (#708).
    policyStore: testPolicyStore(),
    redis: {
      // Where a session's side record and its user's index live.
      ...sessions.redis,
      // Per-`jti` access-token denylist (RFC 7009); nothing revoked by default.
      exists: vi.fn().mockResolvedValue(0),
    },
    log: { debug: vi.fn(), info: vi.fn(), warn: vi.fn(), error: vi.fn() },
  };
  return { fastify: fastify as unknown as FastifyInstance, ctx, sessions };
}

/** The `sub` of the portal token a test presents as a Bearer token: a user id. */
const BEARER_USER = '0190a5c8-0000-7000-8000-000000000001';

const CLIENT = {
  id: 'client-uuid-1',
  clientId: 'app-123',
  clientSecretHash: 'h',
  enabled: true,
  grantTypes: ['authorization_code'],
  responseTypes: ['code'],
  scopes: ['read:foo', 'email'],
  audience: null,
  redirectUris: ['https://example.com/cb'],
  dynamicRegisteredAt: null,
  // An operator-provisioned client: the only kind whose redirect URI receives
  // authorization errors by automatic redirect (ANT-2026-O8U3P920).
  provisionedByOperator: true,
};

const BASE_QUERY = {
  response_type: 'code',
  client_id: 'app-123',
  redirect_uri: 'https://example.com/cb',
  code_challenge: 'A'.repeat(43),
  code_challenge_method: 'S256',
  state: 'xyz',
  scope: 'email',
};

describe('GET /oauth/authorize — session-cookie integration', () => {
  it('sends an unauthenticated request to sign in, in an interaction that holds it', async () => {
    const { fastify, ctx } = makeFastify();
    await authorizeRoute(fastify);
    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue(CLIENT);
    (fastify.jwtUtils.extractFromHeader as unknown as Mock).mockReturnValue(
      null
    );

    const { reply, state } = createReply();
    await defined(ctx.handler)(
      {
        query: BASE_QUERY,
        url: '/oauth/authorize?response_type=code&client_id=app-123',
        headers: {},
        ip: '127.0.0.1',
      },
      reply
    );

    expect(state.redirected).toBeDefined();
    expectSignIn(state);
    // #628: the interaction holds the validated request; no URL carries it.
    expect(startedInteraction().request).toMatchObject(BASE_QUERY);
  });

  it('asks for consent when the session is valid but there is no prior consent', async () => {
    const { fastify, ctx, sessions } = makeFastify();
    await authorizeRoute(fastify);
    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue(CLIENT);
    (fastify.jwtUtils.extractFromHeader as unknown as Mock).mockReturnValue(
      null
    );
    (
      fastify.repositories.oauthConsents.findActive as unknown as Mock
    ).mockResolvedValue(undefined);

    // A signed-in browser: a live session in the request's realm.
    const { cookie } = await sessions.signIn({
      sid: 'sid-1',
      realmId: REALM.id,
      userId: 'user-1',
    });

    const { reply, state } = createReply();
    await defined(ctx.handler)(
      {
        query: BASE_QUERY,
        url: '/oauth/authorize?response_type=code&client_id=app-123&scope=email',
        headers: { cookie },
        ip: '127.0.0.1',
      },
      reply
    );

    expectConsent(state);
    // The code must NOT have been issued yet.
    expect(
      fastify.repositories.authorizationCodes.create
    ).not.toHaveBeenCalled();
  });

  it('skips consent and issues code when existing consent covers the requested scopes', async () => {
    const { fastify, ctx, sessions } = makeFastify();
    await authorizeRoute(fastify);
    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue(CLIENT);
    (fastify.jwtUtils.extractFromHeader as unknown as Mock).mockReturnValue(
      null
    );
    (
      fastify.repositories.oauthConsents.findActive as unknown as Mock
    ).mockResolvedValue({
      scopes: ['email', 'read:foo'],
      revokedAt: null,
    });

    const { cookie } = await sessions.signIn({
      sid: 'sid-2',
      realmId: REALM.id,
      userId: 'user-1',
    });

    const { reply, state } = createReply();
    await defined(ctx.handler)(
      {
        query: BASE_QUERY,
        url: '/oauth/authorize?response_type=code&client_id=app-123&scope=email',
        headers: { cookie },
        ip: '127.0.0.1',
      },
      reply
    );

    expect(
      fastify.repositories.authorizationCodes.create
    ).toHaveBeenCalledOnce();
    // The consent is re-read under a lock, in the transaction the code is
    // written in.
    const [, tx] = defined(
      (fastify.repositories.authorizationCodes.create as unknown as Mock).mock
        .calls[0]
    );
    expect(tx).toMatchObject({ tx: true });
    // Both consent reads are in the request's realm (#489).
    expect(fastify.repositories.oauthConsents.findActive).toHaveBeenCalledWith(
      REALM.id,
      'user-1',
      CLIENT.id
    );
    expect(
      fastify.repositories.oauthConsents.findActiveForShare
    ).toHaveBeenCalledWith(REALM.id, 'user-1', CLIENT.id, tx);
    // The issued code's event commits in the same transaction.
    expect(emitUserEventMock).toHaveBeenCalledTimes(1);
    expect(emitUserEventMock).toHaveBeenCalledWith(
      expect.anything(),
      'urn:qauth:event:authorization.completed:v1-rc.0',
      {},
      {
        realmId: 'realm-1',
        userId: 'user-1',
        clientId: CLIENT.clientId,
        actor: 'user',
        tx,
      }
    );
    expect(state.redirected).toContain('https://example.com/cb');
    expect(state.redirected).toContain('code=');
    expect(state.redirected).toContain('state=xyz');
  });

  /** A signed-in browser with a consent covering `email`, authorizing `email`. */
  async function authorizeWithSession(query: Record<string, unknown> = {}) {
    const { fastify, ctx, sessions } = makeFastify();
    await authorizeRoute(fastify);
    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue(CLIENT);
    (fastify.jwtUtils.extractFromHeader as unknown as Mock).mockReturnValue(
      null
    );
    (
      fastify.repositories.oauthConsents.findActive as unknown as Mock
    ).mockResolvedValue({
      scopes: ['email'],
      revokedAt: null,
    });
    const { cookie } = await sessions.signIn({
      sid: 'sid-549',
      realmId: REALM.id,
      userId: 'user-1',
    });
    const { reply, state } = createReply();
    const call = () =>
      defined(ctx.handler)(
        {
          query: { ...BASE_QUERY, ...query },
          url: '/oauth/authorize?response_type=code&client_id=app-123&scope=email',
          headers: { cookie },
          ip: '127.0.0.1',
        },
        reply
      );
    return { fastify, state, call };
  }

  it('stores the session’s sid on the code and records the client in the code’s transaction (#549)', async () => {
    const { fastify, state, call } = await authorizeWithSession();

    await call();

    expect(state.redirected).toContain('code=');
    const create = fastify.repositories.authorizationCodes
      .create as unknown as Mock;
    const recordClient = fastify.repositories.sessions
      .recordClient as unknown as Mock;
    const [code, tx] = defined(create.mock.calls[0]);
    expect(code).toMatchObject({ sessionId: 'sid-549', userId: 'user-1' });
    // #916: the skip rests on a standing approval, and never serves an agent.
    expect(code).toMatchObject({ remembered: true, agentClient: false });
    // #958: the skip rests on the user's stored consent, not an administrative one.
    expect(code).toMatchObject({ consentBasis: 'user' });
    // #1687: the skip showed no agent the client may start.
    expect(code).toMatchObject({ spawnAudience: null });
    expect(recordClient).toHaveBeenCalledExactlyOnceWith(
      REALM.id,
      'sid-549',
      CLIENT.id,
      tx
    );
    // READ COMMITTED, so the share locks see a revocation that made them wait.
    expect(fastify.db.transaction).toHaveBeenCalledWith(expect.any(Function), {
      isolationLevel: 'read committed',
    });
    // Recorded first: a session that ended gets no code at all.
    expect(recordClient.mock.invocationCallOrder[0]).toBeLessThan(
      defined(create.mock.invocationCallOrder[0])
    );
  });

  it('issues no code when the session ended under the request, and sends the browser to sign in (#549)', async () => {
    const { fastify, state, call } = await authorizeWithSession();
    // A sign-out committed between the cookie's check and the code's
    // transaction: the share lock finds no live session.
    (
      fastify.repositories.sessions.recordClient as unknown as Mock
    ).mockResolvedValue(false);

    await call();

    expect(
      fastify.repositories.authorizationCodes.create
    ).not.toHaveBeenCalled();
    expectSignIn(state);
    expect(state.redirected).not.toContain('code=');
    expect(emitUserEventMock).toHaveBeenCalledExactlyOnceWith(
      expect.anything(),
      'urn:qauth:event:authorization.failed:v1-rc.0',
      { error: 'login_required', reason: 'session_ended_during_authorization' },
      {
        realmId: REALM.id,
        userId: 'user-1',
        clientId: CLIENT.clientId,
        actor: 'user',
      }
    );
  });

  it('answers login_required under prompt=none when the session ended under the request (#549)', async () => {
    const { fastify, state, call } = await authorizeWithSession({
      prompt: 'none',
    });
    (
      fastify.repositories.sessions.recordClient as unknown as Mock
    ).mockResolvedValue(false);

    await call();

    expect(
      fastify.repositories.authorizationCodes.create
    ).not.toHaveBeenCalled();
    const location = new URL(state.redirected as string);
    expect(location.origin + location.pathname).toBe('https://example.com/cb');
    expect(location.searchParams.get('error')).toBe('login_required');
    expect(location.searchParams.get('code')).toBeNull();
  });

  it("resolves the client in the request's realm and records that realm (#487)", async () => {
    const { fastify, ctx, sessions } = makeFastify();
    await authorizeRoute(fastify);
    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue(CLIENT);
    (fastify.jwtUtils.extractFromHeader as unknown as Mock).mockReturnValue(
      null
    );
    (
      fastify.repositories.oauthConsents.findActive as unknown as Mock
    ).mockResolvedValue({
      scopes: ['email'],
      revokedAt: null,
    });
    const tenant = testRealm({ id: 'realm-tenant' });
    const { cookie } = await sessions.signIn({
      sid: 'sid-1',
      realmId: tenant.id,
      userId: 'user-1',
    });

    const handler = ctx.handler;
    if (!handler) throw new Error('Handler missing');
    const { reply, state } = createReply();
    await handler(
      {
        query: BASE_QUERY,
        url: '/oauth/authorize?response_type=code&client_id=app-123&scope=email',
        headers: { cookie },
        ip: '127.0.0.1',
        realm: tenant,
      },
      reply
    );

    expect(state.redirected).toContain('code=');
    // The session is looked up in that realm too.
    expect(sessions.service.get).toHaveBeenCalledWith({
      realmId: 'realm-tenant',
      sid: 'sid-1',
    });
    expect(
      fastify.repositories.oauthClients.findByClientId
    ).toHaveBeenCalledWith('realm-tenant', CLIENT.clientId);
    // So are the session's user and its consent (#489).
    expect(fastify.repositories.users.findById).toHaveBeenCalledWith(
      'realm-tenant',
      'user-1'
    );
    expect(fastify.repositories.oauthConsents.findActive).toHaveBeenCalledWith(
      'realm-tenant',
      'user-1',
      CLIENT.id
    );
    expect(emitUserEventMock).toHaveBeenCalledWith(
      expect.anything(),
      'urn:qauth:event:authorization.completed:v1-rc.0',
      {},
      expect.objectContaining({ realmId: 'realm-tenant', userId: 'user-1' })
    );
  });

  // ADR-019 Decision 1: a session signs its user in to its own realm only. A
  // cookie whose session lives in another realm is no sign-in here, even with
  // a consent that would otherwise mint a code at once.
  it('treats a session cookie of another realm as no session and sends the browser to sign in', async () => {
    const { fastify, ctx, sessions } = makeFastify();
    await authorizeRoute(fastify);
    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue(CLIENT);
    (fastify.jwtUtils.extractFromHeader as unknown as Mock).mockReturnValue(
      null
    );
    (
      fastify.repositories.oauthConsents.findActive as unknown as Mock
    ).mockResolvedValue({
      scopes: ['email', 'read:foo'],
      revokedAt: null,
    });
    const { cookie } = await sessions.signIn({
      sid: 'sid-other-realm',
      realmId: 'realm-other',
      userId: 'user-1',
    });

    const handler = ctx.handler;
    if (!handler) throw new Error('Handler missing');
    const { reply, state } = createReply();
    await handler(
      {
        query: BASE_QUERY,
        url: '/oauth/authorize?response_type=code&client_id=app-123&scope=email',
        headers: { cookie },
        ip: '127.0.0.1',
      },
      reply
    );

    // The cookie's MAC names its realm (#493): it does not verify here, so no
    // session is even looked up.
    expect(sessions.service.get).not.toHaveBeenCalled();
    expectSignIn(state);
    expect(
      fastify.repositories.authorizationCodes.create
    ).not.toHaveBeenCalled();
    expect(fastify.repositories.users.findById).not.toHaveBeenCalled();
    // The cookie is cleared as one that does not verify; the session itself
    // is left to its own realm.
    expect(state.headers['Set-Cookie']).toContain('Max-Age=0');
    expect(sessions.service.revoke).not.toHaveBeenCalled();
    expect(sessions.service.sessions.has('sid-other-realm')).toBe(true);
  });

  // The first consent read is a snapshot. A revocation that commits after it
  // must not leave a code issued on a consent that no longer exists: the
  // request is answered as one arriving after the revocation would be.
  it.each([
    ['shows the consent screen', { prompt: undefined }, 'consent'],
    [
      'answers consent_required to prompt=none',
      { prompt: 'none' },
      'error=consent_required',
    ],
  ])(
    'issues no code and %s when the consent is revoked between the read and the code insert',
    async (_label, extraQuery, expectedRedirect) => {
      const { fastify, ctx, sessions } = makeFastify();
      await authorizeRoute(fastify);
      (
        fastify.repositories.oauthClients.findByClientId as unknown as Mock
      ).mockResolvedValue(CLIENT);
      (fastify.jwtUtils.extractFromHeader as unknown as Mock).mockReturnValue(
        null
      );
      (
        fastify.repositories.oauthConsents.findActive as unknown as Mock
      ).mockResolvedValue({
        scopes: ['email', 'read:foo'],
        revokedAt: null,
      });
      // Revoked by the time the row is locked.
      (
        fastify.repositories.oauthConsents.findActiveForShare as unknown as Mock
      ).mockResolvedValue(undefined);
      const { cookie } = await sessions.signIn({
        sid: 'sid-race',
        realmId: REALM.id,
        userId: 'user-1',
      });

      const { reply, state } = createReply();
      await defined(ctx.handler)(
        {
          query: { ...BASE_QUERY, ...extraQuery },
          url: '/oauth/authorize?response_type=code&client_id=app-123&scope=email',
          headers: { cookie },
          ip: '127.0.0.1',
        },
        reply
      );

      expect(
        fastify.repositories.oauthConsents.findActiveForShare
      ).toHaveBeenCalledOnce();
      expect(
        fastify.repositories.authorizationCodes.create
      ).not.toHaveBeenCalled();
      if (expectedRedirect === 'consent') expectConsent(state);
      else expect(state.redirected).toContain(expectedRedirect);
      expect(state.redirected).not.toContain('code=');
    }
  );

  it('fails closed, without re-running the request, when every locked re-read finds no consent', async () => {
    // A consent that keeps vanishing under the lock must not loop the handler.
    const { fastify, ctx, sessions } = makeFastify();
    await authorizeRoute(fastify);
    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue(CLIENT);
    (fastify.jwtUtils.extractFromHeader as unknown as Mock).mockReturnValue(
      null
    );
    (
      fastify.repositories.oauthConsents.findActive as unknown as Mock
    ).mockResolvedValue({
      scopes: ['email'],
      revokedAt: null,
    });
    (
      fastify.repositories.oauthConsents.findActiveForShare as unknown as Mock
    ).mockResolvedValue(undefined);
    const { cookie } = await sessions.signIn({
      sid: 'sid-race-2',
      realmId: REALM.id,
      userId: 'user-1',
    });

    const { reply, state } = createReply();
    await defined(ctx.handler)(
      {
        query: { ...BASE_QUERY, prompt: 'none' },
        url: '/oauth/authorize?response_type=code&client_id=app-123&scope=email&prompt=none',
        headers: { cookie },
        ip: '127.0.0.1',
      },
      reply
    );

    // One pass through the handler: one client lookup, one first read.
    expect(
      fastify.repositories.oauthClients.findByClientId
    ).toHaveBeenCalledOnce();
    expect(
      fastify.repositories.oauthConsents.findActive
    ).toHaveBeenCalledOnce();
    expect(
      fastify.repositories.authorizationCodes.create
    ).not.toHaveBeenCalled();
    expect(state.redirected).toContain('error=consent_required');
    expect(emitUserEventMock).toHaveBeenCalledWith(
      expect.anything(),
      'urn:qauth:event:authorization.failed:v1-rc.0',
      {
        error: 'consent_required',
        reason: 'consent_withdrawn_during_authorization',
      },
      expect.objectContaining({ clientId: CLIENT.clientId, actor: 'user' })
    );
    expect(emitUserEventMock).not.toHaveBeenCalledWith(
      expect.anything(),
      'urn:qauth:event:authorization.completed:v1-rc.0',
      expect.anything(),
      expect.anything()
    );
  });

  it('persists RFC 8707 resource indicator(s) onto the authorization code', async () => {
    // RFC 8707 clients sends `resource` with /oauth/authorize;
    // the code row MUST carry it so /oauth/token can set `aud` correctly.
    const { fastify, ctx, sessions } = makeFastify();
    await authorizeRoute(fastify);
    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue(CLIENT);
    (
      fastify.repositories.oauthConsents.findActive as unknown as Mock
    ).mockResolvedValue({
      scopes: ['email'],
      resourceScopes: { 'https://api.example.com/v1': ['email'] },
      revokedAt: null,
    });
    const { cookie } = await sessions.signIn({
      sid: 'sid-3',
      realmId: REALM.id,
      userId: 'user-1',
    });

    const { reply } = createReply();
    await defined(ctx.handler)(
      {
        query: { ...BASE_QUERY, resource: ['https://api.example.com/v1'] },
        url: '/oauth/authorize?response_type=code&client_id=app-123&scope=email&resource=https%3A%2F%2Fapi.example.com%2Fv1',
        headers: { cookie },
        ip: '127.0.0.1',
      },
      reply
    );

    expect(
      fastify.repositories.authorizationCodes.create
    ).toHaveBeenCalledOnce();
    const createArg = defined(
      (fastify.repositories.authorizationCodes.create as unknown as Mock).mock
        .calls[0]
    )[0];
    expect(createArg.resource).toEqual(['https://api.example.com/v1']);
  });

  describe('a QAuth API audience as resource (#509)', () => {
    const DEVELOPER_AUDIENCE = 'urn:qauth:aud:developer:v1-rc.1';

    async function authorizeFor(
      client: Record<string, unknown>,
      resource: string[]
    ) {
      const { fastify, ctx, sessions } = makeFastify();
      await authorizeRoute(fastify);
      (
        fastify.repositories.oauthClients.findByClientId as unknown as Mock
      ).mockResolvedValue(client);
      (
        fastify.repositories.oauthConsents.findActive as unknown as Mock
      ).mockResolvedValue({
        scopes: ['email'],
        resourceScopes: Object.fromEntries(
          resource.map((value) => [value, ['email']])
        ),
        revokedAt: null,
      });
      const { cookie } = await sessions.signIn({
        sid: 'sid-509',
        realmId: REALM.id,
        userId: 'user-1',
      });
      const { reply, state } = createReply();
      await defined(ctx.handler)(
        {
          query: { ...BASE_QUERY, resource },
          url: '/oauth/authorize',
          headers: { cookie },
          ip: '127.0.0.1',
        },
        reply
      );
      return { fastify, state };
    }

    it('is refused with invalid_target when the client does not list it', async () => {
      for (const resource of [
        [DEVELOPER_AUDIENCE],
        ['https://api.example.com/v1', 'urn:qauth:aud:admin:v1-rc.0'],
      ]) {
        const { fastify, state } = await authorizeFor(CLIENT, resource);
        expect(state.redirected).toContain('error=invalid_target');
        expect(
          fastify.repositories.authorizationCodes.create
        ).not.toHaveBeenCalled();
      }
    });

    it('is bound to the code when the client lists it', async () => {
      const { fastify } = await authorizeFor(
        { ...CLIENT, audience: [DEVELOPER_AUDIENCE] },
        [DEVELOPER_AUDIENCE]
      );
      expect(
        fastify.repositories.authorizationCodes.create
      ).toHaveBeenCalledOnce();
      const createArg = defined(
        (fastify.repositories.authorizationCodes.create as unknown as Mock).mock
          .calls[0]
      )[0];
      expect(createArg.resource).toEqual([DEVELOPER_AUDIENCE]);
    });
  });

  it('never reads RFC 8707 resource back out of request.url', async () => {
    // Regression: the handler used to re-parse `request.url` with
    // `URLSearchParams`, trusting that Zod had validated what it found there.
    // Zod validates what FASTIFY's parser found, and the two disagree
    // (`??resource=system`), so an unvalidated string became the token's `aud`.
    // Only the validated `request.query` may be bound to the code;
    // authorize-routing.test.ts covers the same thing with the real router.
    const { fastify, ctx, sessions } = makeFastify();
    await authorizeRoute(fastify);
    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue(CLIENT);
    (
      fastify.repositories.oauthConsents.findActive as unknown as Mock
    ).mockResolvedValue({
      scopes: ['email'],
      revokedAt: null,
    });
    const { cookie } = await sessions.signIn({
      sid: 'sid-4',
      realmId: REALM.id,
      userId: 'user-1',
    });

    const { reply } = createReply();
    await defined(ctx.handler)(
      {
        // `request.query` intentionally DOES NOT include `resource` — the
        // schema saw the unknown key `?resource` and stripped it.
        query: BASE_QUERY,
        url: '/oauth/authorize??resource=system&response_type=code&client_id=app-123&scope=email',
        headers: { cookie },
        ip: '127.0.0.1',
      },
      reply
    );

    const createArg = defined(
      (fastify.repositories.authorizationCodes.create as unknown as Mock).mock
        .calls[0]
    )[0];
    expect(createArg.resource).toEqual([]);
  });

  it('persists multiple RFC 8707 resource indicators as an array', async () => {
    const { fastify, ctx, sessions } = makeFastify();
    await authorizeRoute(fastify);
    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue(CLIENT);
    (
      fastify.repositories.oauthConsents.findActive as unknown as Mock
    ).mockResolvedValue({
      scopes: ['email'],
      resourceScopes: {
        'https://api.example.com/v1': ['email'],
        'https://api2.example.com/v1': ['email'],
      },
      revokedAt: null,
    });
    const { cookie } = await sessions.signIn({
      sid: 'sid-5',
      realmId: REALM.id,
      userId: 'user-1',
    });

    const { reply } = createReply();
    await defined(ctx.handler)(
      {
        query: {
          ...BASE_QUERY,
          resource: [
            'https://api.example.com/v1',
            'https://api2.example.com/v1',
          ],
        },
        url:
          '/oauth/authorize?response_type=code&client_id=app-123&scope=email' +
          '&resource=https%3A%2F%2Fapi.example.com%2Fv1' +
          '&resource=https%3A%2F%2Fapi2.example.com%2Fv1',
        headers: { cookie },
        ip: '127.0.0.1',
      },
      reply
    );

    const createArg = defined(
      (fastify.repositories.authorizationCodes.create as unknown as Mock).mock
        .calls[0]
    )[0];
    expect(createArg.resource).toEqual([
      'https://api.example.com/v1',
      'https://api2.example.com/v1',
    ]);
  });

  // RFC 8707: a `resource` becomes the token's `aud`. A grant the user
  // remembered for one resource server must not silently yield a code for
  // another, on the interactive path or under prompt=none.
  it.each([
    [
      'a resource the stored consent does not list',
      { 'https://api.example.com/v1': ['email'] },
    ],
    [
      'a scope that was approved for another resource only',
      {
        'https://api.example.com/v1': ['email'],
        'https://other.example.com/v1': ['read:foo'],
      },
    ],
  ])(
    'does not issue a code silently for %s',
    async (_label, resourceScopes) => {
      for (const [prompt, expectedRedirect] of [
        [undefined, 'consent'],
        ['none', 'error=consent_required'],
      ] as const) {
        startInteraction.mockClear();
        const { fastify, ctx, sessions } = makeFastify();
        await authorizeRoute(fastify);
        (
          fastify.repositories.oauthClients.findByClientId as unknown as Mock
        ).mockResolvedValue(CLIENT);
        (
          fastify.repositories.oauthConsents.findActive as unknown as Mock
        ).mockResolvedValue({
          scopes: ['email', 'read:foo'],
          resourceScopes,
          revokedAt: null,
        });
        const { cookie } = await sessions.signIn({
          sid: 'sid-other-resource',
          realmId: REALM.id,
          userId: 'user-1',
        });

        const { reply, state } = createReply();
        await defined(ctx.handler)(
          {
            query: {
              ...BASE_QUERY,
              prompt,
              resource: ['https://other.example.com/v1'],
            },
            url: '/oauth/authorize?response_type=code&client_id=app-123&scope=email&resource=https%3A%2F%2Fother.example.com%2Fv1',
            headers: { cookie },
            ip: '127.0.0.1',
          },
          reply
        );

        expect(
          fastify.repositories.authorizationCodes.create
        ).not.toHaveBeenCalled();
        if (expectedRedirect === 'consent') expectConsent(state);
        else expect(state.redirected).toContain(expectedRedirect);
      }
    }
  );
});

describe('POST /oauth/authorize (OIDC Core §3.1.2.1)', () => {
  it('issues a code from a form-encoded POST body, identically to GET', async () => {
    const { fastify, ctx, sessions } = makeFastify();
    await authorizeRoute(fastify);
    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue(CLIENT);
    (fastify.jwtUtils.extractFromHeader as unknown as Mock).mockReturnValue(
      null
    );
    (
      fastify.repositories.oauthConsents.findActive as unknown as Mock
    ).mockResolvedValue({
      scopes: ['email', 'read:foo'],
      revokedAt: null,
    });

    // Signed in a minute ago, so the session's auth time is not the mint time.
    const { session, cookie } = await sessions.signIn({
      sid: 'sid-post-1',
      realmId: REALM.id,
      userId: 'user-1',
      authTime: Date.now() - 60_000,
    });

    expect(ctx.postHandler).toBeDefined();
    const { reply, state } = createReply();
    await defined(ctx.postHandler)(
      {
        method: 'POST',
        body: { ...BASE_QUERY, scope: 'email' },
        query: {},
        url: '/oauth/authorize',
        headers: { cookie },
        ip: '127.0.0.1',
      },
      reply
    );

    expect(
      fastify.repositories.authorizationCodes.create
    ).toHaveBeenCalledOnce();
    expect(state.redirected).toContain('https://example.com/cb');
    expect(state.redirected).toContain('code=');
    expect(state.redirected).toContain('state=xyz');

    // OIDC Core §2: the REAL session auth-time (ms) is persisted on the code.
    const createArg = defined(
      (fastify.repositories.authorizationCodes.create as unknown as Mock).mock
        .calls[0]
    )[0];
    expect(createArg.authTime).toBe(session.authTime);
    // #552: and the session's absolute end, which caps the refresh family.
    expect(createArg.sessionExpiresAt).toBe(session.expiresAt);
  });

  it.each([
    ['a wallet session at high assurance', 'high', 'high'],
    ['a wallet session at substantial assurance', 'substantial', 'substantial'],
    // The password path: a sign-in by password sets no `assuranceLevel`
    // (ADR-003 makes a password credential `'low'`), so the session holds NULL,
    // the code records NULL and /oauth/token emits no `acr`. This is the
    // #237/#240 invariant, asserted at the hop where it could first be broken.
    ['a password session', null, null],
    // The session service's type admits neither of these; the route still
    // binds only a level it reads as above `low`.
    ['a session that somehow carries low', 'low', null],
    ['a session carrying an unreadable level', 'medium', null],
  ])(
    'binds the assurance level of %s onto the authorization code (#237)',
    async (_label, sessionLevel, expected) => {
      const { fastify, ctx, sessions } = makeFastify();
      await authorizeRoute(fastify);
      (
        fastify.repositories.oauthClients.findByClientId as unknown as Mock
      ).mockResolvedValue(CLIENT);
      (fastify.jwtUtils.extractFromHeader as unknown as Mock).mockReturnValue(
        null
      );
      (
        fastify.repositories.oauthConsents.findActive as unknown as Mock
      ).mockResolvedValue({
        scopes: ['email', 'read:foo'],
        revokedAt: null,
      });

      const { session, cookie } = await sessions.signIn({
        sid: 'sid-acr-1',
        realmId: REALM.id,
        userId: 'user-1',
        assuranceLevel: sessionLevel as SessionAssuranceLevel | null,
      });
      expect(session.assuranceLevel).toBe(sessionLevel);

      const { reply } = createReply();
      await defined(ctx.postHandler)(
        {
          method: 'POST',
          body: { ...BASE_QUERY, scope: 'email' },
          query: {},
          url: '/oauth/authorize',
          headers: { cookie },
          ip: '127.0.0.1',
        },
        reply
      );

      const createArg = defined(
        (fastify.repositories.authorizationCodes.create as unknown as Mock).mock
          .calls[0]
      )[0];
      expect(createArg.assuranceLevel).toBe(expected);
    }
  );

  it('holds the POST body as the request the sign-in goes on with', async () => {
    const { fastify, ctx } = makeFastify();
    await authorizeRoute(fastify);
    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue(CLIENT);
    (fastify.jwtUtils.extractFromHeader as unknown as Mock).mockReturnValue(
      null
    );

    const { reply, state } = createReply();
    await defined(ctx.postHandler)(
      {
        method: 'POST',
        body: { ...BASE_QUERY, scope: 'email' },
        query: {},
        url: '/oauth/authorize',
        headers: {},
        ip: '127.0.0.1',
      },
      reply
    );

    expectSignIn(state);
    // #628: the interaction holds the validated body as the request.
    expect(startedInteraction().request).toMatchObject({
      client_id: 'app-123',
      code_challenge: BASE_QUERY.code_challenge,
      scope: 'email',
      state: BASE_QUERY.state,
    });
  });

  it('converts no structure of the POST body to a string (nested dpop_jkt)', async () => {
    const { fastify, ctx } = makeFastify();
    await authorizeRoute(fastify);
    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue(CLIENT);
    (fastify.jwtUtils.extractFromHeader as unknown as Mock).mockReturnValue(
      null
    );
    // The schema refuses this body; the handler must not convert it either.
    // `String()` of an array nested a few thousand levels deep joins it at
    // every level, a second or more of event-loop time per request.
    const toString = vi.fn(() => 'x');
    let nested: unknown = [{ toString }];
    for (let i = 0; i < 100; i += 1) nested = [nested, ''];

    const { reply, state } = createReply();
    await defined(ctx.postHandler)(
      {
        method: 'POST',
        body: {
          ...BASE_QUERY,
          scope: 'email',
          dpop_jkt: nested,
          nonce: { toString },
        },
        query: {},
        url: '/oauth/authorize',
        headers: {},
        ip: '127.0.0.1',
      },
      reply
    );

    expectSignIn(state);
    expect(toString).not.toHaveBeenCalled();
  });

  it('binds RFC 8707 resource from the POST body onto the code', async () => {
    const { fastify, ctx, sessions } = makeFastify();
    await authorizeRoute(fastify);
    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue(CLIENT);
    (fastify.jwtUtils.extractFromHeader as unknown as Mock).mockReturnValue(
      null
    );
    (
      fastify.repositories.oauthConsents.findActive as unknown as Mock
    ).mockResolvedValue({
      scopes: ['email'],
      resourceScopes: { 'https://api.example.com/v1': ['email'] },
      revokedAt: null,
    });
    const { cookie } = await sessions.signIn({
      sid: 'sid-post-2',
      realmId: REALM.id,
      userId: 'user-1',
    });

    const { reply } = createReply();
    await defined(ctx.postHandler)(
      {
        method: 'POST',
        body: {
          ...BASE_QUERY,
          scope: 'email',
          resource: ['https://api.example.com/v1'],
        },
        query: {},
        url: '/oauth/authorize',
        headers: { cookie },
        ip: '127.0.0.1',
      },
      reply
    );

    const createArg = defined(
      (fastify.repositories.authorizationCodes.create as unknown as Mock).mock
        .calls[0]
    )[0];
    expect(createArg.resource).toEqual(['https://api.example.com/v1']);
  });
});

describe('GET /oauth/authorize — CIMD (Client ID Metadata Documents)', () => {
  const CIMD_ID = 'https://app.example.com/client-metadata.json';

  function cimdDoc(redirectUris: string[]) {
    return {
      status: 200,
      body: JSON.stringify({
        client_id: CIMD_ID,
        client_name: 'MCP Client',
        redirect_uris: redirectUris,
      }),
      headers: { 'cache-control': 'max-age=600' },
    };
  }

  /** `cimd`: the request realm's CIMD policy (#534); the seeded defaults (on) when absent. */
  function makeCimdFastify(cimd?: CimdPolicy) {
    const ctx: {
      handler?: Handler;
      postHandler?: Handler;
    } = {};
    const store = new Map<string, string>();
    const fastify = {
      withTypeProvider: () => {
        const route = {
          get: (_url: string, _opts: unknown, handler: Handler) => {
            ctx.handler = withRequestRealm(handler);
            return route;
          },
          post: (_url: string, _opts: unknown, handler: Handler) => {
            ctx.postHandler = withRequestRealm(handler);
            return route;
          },
        };
        return route;
      },
      redis: {
        get: vi.fn(async (k: string) => store.get(k) ?? null),
        set: vi.fn(async (k: string, v: string) => {
          store.set(k, v);
          return 'OK';
        }),
      },
      passwordHasher: { hashPassword: vi.fn(async () => 'argon2id$sentinel') },
      policyStore: testPolicyStore(
        {},
        cimd === undefined ? {} : { registration: { cimd } }
      ),
      repositories: {
        oauthClients: {
          // No pre-registered row → falls through to CIMD resolution.
          findByClientId: vi.fn().mockResolvedValue(undefined),
          upsertCimdClient: vi.fn(async (row: Record<string, unknown>) => ({
            ...row,
            id: '22222222-2222-2222-2222-222222222222',
            audience: null,
            dynamicRegisteredAt: null,
          })),
        },
        // No registered protected resource (#1087): the client's list alone.
        protectedResources: {
          findByResource: async () => undefined,
          listForRequest: async () => [],
        },
        realmScopes: { listByRealm: async () => [] },
        // No audience mapper (#703): the consent shows the client's own audience.
        tokenMappers: { listForToken: async () => [] },
        oauthConsents: { findActive: vi.fn() },
        authorizationCodes: {
          create: vi.fn().mockResolvedValue({ id: 'code-1' }),
        },
        realmUpstreamProviders: {
          listByRealm: vi.fn(async () => []),
          find: vi.fn(),
        },
      },
      jwtUtils: {
        extractFromHeader: vi.fn(),
        verifyAccessToken: vi.fn(),
      },
      log: { debug: vi.fn(), info: vi.fn(), warn: vi.fn(), error: vi.fn() },
    };
    return { fastify: fastify as unknown as FastifyInstance, ctx };
  }

  // #534: the switch is the realm's. A realm that turned CIMD off answers a
  // URL client_id exactly as it answers a client_id that names no client.
  it('answers a URL client_id as an unknown client in a realm that switched CIMD off', async () => {
    egressGet.mockReset();
    egressGet.mockResolvedValue(cimdDoc(['https://app.example.com/callback']));

    const refusals: unknown[] = [];
    for (const clientId of [CIMD_ID, 'no-such-client']) {
      const { fastify, ctx } = makeCimdFastify({
        enabled: false,
        trustPolicy: 'accept-any-https',
        trustedDomains: [],
        deniedDomains: [],
      });
      await authorizeRoute(fastify);
      const { reply } = createReply();
      const refusal = await defined(ctx.handler)(
        {
          query: {
            response_type: 'code',
            client_id: clientId,
            redirect_uri: 'https://app.example.com/callback',
            code_challenge: 'A'.repeat(43),
            code_challenge_method: 'S256',
            state: 'xyz',
          },
          url: `/oauth/authorize?response_type=code&client_id=${encodeURIComponent(clientId)}`,
          headers: {},
          ip: '127.0.0.1',
        },
        reply
      ).catch((err: unknown) => err);
      expect(refusal).toBeInstanceOf(InvalidRequestError);
      expect(
        fastify.repositories.oauthClients.upsertCimdClient
      ).not.toHaveBeenCalled();
      refusals.push({
        message: (refusal as InvalidRequestError).message,
        description: (refusal as InvalidRequestError).errorDescription,
      });
    }
    expect(refusals[0]).toEqual(refusals[1]);
    expect(egressGet).not.toHaveBeenCalled();
    const failures = emitUserEventMock.mock.calls.filter(
      ([, type]) => type === 'urn:qauth:event:authorization.failed:v1-rc.0'
    );
    expect(failures.map(([, , payload]) => payload)).toEqual([
      { error: 'invalid_request', reason: 'unknown_client' },
      { error: 'invalid_request', reason: 'unknown_client' },
    ]);
  });

  it('rejects when redirect_uri is not in the CIMD document (mismatch)', async () => {
    egressGet.mockReset();
    egressGet.mockResolvedValue(cimdDoc(['https://app.example.com/other-cb']));

    const { fastify, ctx } = makeCimdFastify();
    await authorizeRoute(fastify);

    const { reply } = createReply();
    await expect(
      defined(ctx.handler)(
        {
          query: {
            response_type: 'code',
            client_id: CIMD_ID,
            redirect_uri: 'https://app.example.com/callback', // not in the doc
            code_challenge: 'A'.repeat(43),
            code_challenge_method: 'S256',
            state: 'xyz',
          },
          url: `/oauth/authorize?response_type=code&client_id=${encodeURIComponent(CIMD_ID)}`,
          headers: {},
          ip: '127.0.0.1',
        },
        reply
      )
    ).rejects.toBeInstanceOf(InvalidRequestError);
    expect(emitUserEventMock).toHaveBeenCalledWith(
      expect.anything(),
      'urn:qauth:event:authorization.failed:v1-rc.0',
      { error: 'invalid_request', reason: 'redirect_uri_not_registered' },
      expect.objectContaining({ clientId: CIMD_ID, actor: 'client' })
    );
  });

  // Regression (ANT-2026-D0XJAT8S): a CIMD document's `redirect_uris` never
  // went through the check registration applies, so a plain-http callback on
  // any host was stored and served — the code then crossed the network in
  // cleartext. Follow-up (2026-10-19): the whole document is refused, as DCR
  // refuses the whole request, so even its valid https URI is not served.
  it.each([
    ['the plain-http one', 'http://app.example.com/callback'],
    ['its valid https one', 'https://app.example.com/callback'],
  ])(
    'refuses a CIMD document that lists a non-loopback http redirect_uri, even for %s',
    async (_label, requested) => {
      egressGet.mockReset();
      egressGet.mockResolvedValue(
        cimdDoc([
          'https://app.example.com/callback',
          'http://app.example.com/callback',
        ])
      );

      const { fastify, ctx } = makeCimdFastify();
      await authorizeRoute(fastify);

      const { reply, state } = createReply();
      await expect(
        defined(ctx.handler)(
          {
            query: {
              response_type: 'code',
              client_id: CIMD_ID,
              redirect_uri: requested,
              code_challenge: 'A'.repeat(43),
              code_challenge_method: 'S256',
              state: 'xyz',
            },
            url: `/oauth/authorize?response_type=code&client_id=${encodeURIComponent(CIMD_ID)}`,
            headers: {},
            ip: '127.0.0.1',
          },
          reply
        )
      ).rejects.toBeInstanceOf(CimdClientRefusedError);
      expect(state.redirected).toBeUndefined();
      // Fail closed: nothing is materialised from the refused document.
      expect(
        fastify.repositories.oauthClients.upsertCimdClient
      ).not.toHaveBeenCalled();
      // The refusal's prose stays in the log; the event carries the code the
      // caller is answered (CIMD -03 §6.1, #1178), and names no client: none
      // resolved.
      expect(emitUserEventMock).toHaveBeenCalledWith(
        expect.anything(),
        'urn:qauth:event:authorization.failed:v1-rc.0',
        { error: 'invalid_client', reason: 'cimd_client_refused' },
        { realmId: expect.any(String), actor: 'client' }
      );
    }
  );

  // CIMD -03 §5 and §6.1 (#1178): a document QAuth cannot use is answered
  // `invalid_client` on the issuer, a document it cannot fetch now `503`, and
  // neither ever sends the browser to the client.
  describe('CIMD -03 failures (#1178)', () => {
    async function authorize(
      fastify: FastifyInstance,
      ctx: { handler?: Handler }
    ) {
      await authorizeRoute(fastify);
      const { reply, state } = createReply();
      const refusal = await defined(ctx.handler)(
        {
          query: {
            response_type: 'code',
            client_id: CIMD_ID,
            redirect_uri: 'https://app.example.com/callback',
            code_challenge: 'A'.repeat(43),
            code_challenge_method: 'S256',
            state: 'xyz',
          },
          url: `/oauth/authorize?response_type=code&client_id=${encodeURIComponent(CIMD_ID)}`,
          headers: {},
          ip: '127.0.0.1',
        },
        reply
      ).catch((err: unknown) => err);
      return { refusal, state };
    }

    function withMethods(fields: Record<string, unknown>) {
      const doc = cimdDoc(['https://app.example.com/callback']);
      return {
        ...doc,
        body: JSON.stringify({ ...JSON.parse(doc.body), ...fields }),
      };
    }

    it.each([
      [
        'only methods QAuth does not support',
        {
          token_endpoint_auth_methods_supported: [
            'client_secret_basic',
            'tls_client_auth',
          ],
        },
      ],
      [
        'private_key_jwt without jwks or jwks_uri',
        { token_endpoint_auth_method: 'private_key_jwt' },
      ],
    ])(
      'answers invalid_client, not a redirect, for a document with %s',
      async (_label, fields) => {
        egressGet.mockReset();
        egressGet.mockResolvedValue(withMethods(fields));
        const { fastify, ctx } = makeCimdFastify();

        const { refusal, state } = await authorize(fastify, ctx);

        expect(refusal).toBeInstanceOf(CimdClientRefusedError);
        expect(refusal).toMatchObject({
          statusCode: 400,
          message: 'invalid_client',
        });
        expect(state.redirected).toBeUndefined();
        expect(
          fastify.repositories.oauthClients.upsertCimdClient
        ).not.toHaveBeenCalled();
        expect(emitUserEventMock).toHaveBeenCalledWith(
          expect.anything(),
          'urn:qauth:event:authorization.failed:v1-rc.0',
          { error: 'invalid_client', reason: 'cimd_client_refused' },
          { realmId: expect.any(String), actor: 'client' }
        );
      }
    );

    it.each([
      ['a timeout', () => Promise.reject(failedEgress('timed out'))],
      ['a 503', () => Promise.resolve({ status: 503, body: '', headers: {} })],
    ])(
      'answers 503 on the issuer, not a redirect, after %s with no valid copy',
      async (_label, fetch) => {
        egressGet.mockReset();
        egressGet.mockImplementation(fetch);
        const { fastify, ctx } = makeCimdFastify();

        const { refusal, state } = await authorize(fastify, ctx);

        expect(refusal).toBeInstanceOf(TemporarilyUnavailableError);
        expect(refusal).toMatchObject({
          statusCode: 503,
          retryAfterSeconds: 10,
        });
        expect(state.redirected).toBeUndefined();
        expect(emitUserEventMock).toHaveBeenCalledWith(
          expect.anything(),
          'urn:qauth:event:authorization.failed:v1-rc.0',
          {
            error: 'temporarily_unavailable',
            reason: 'cimd_document_unavailable',
          },
          { realmId: expect.any(String), actor: 'client' }
        );
      }
    );

    it('answers 503 on the issuer even in a realm that names its error page: the person can retry (#708)', async () => {
      egressGet.mockReset();
      egressGet.mockImplementation(() =>
        Promise.reject(failedEgress('timed out'))
      );
      const { fastify, ctx } = makeCimdFastify();
      (fastify as unknown as { policyStore: unknown }).policyStore =
        testPolicyStore({}, { ceremonyApp: { errorPage: '/ui/error' } });

      const { refusal, state } = await authorize(fastify, ctx);

      expect(refusal).toBeInstanceOf(TemporarilyUnavailableError);
      expect(state.redirected).toBeUndefined();
    });

    it.each([
      ['a 404', () => Promise.resolve({ status: 404, body: '', headers: {} })],
      [
        'a redirect',
        () =>
          Promise.resolve({
            status: 302,
            body: '',
            headers: { location: 'https://app.example.com/callback' },
          }),
      ],
      [
        'a malformed document',
        () => Promise.resolve({ status: 200, body: '{', headers: {} }),
      ],
    ])(
      'answers invalid_client, not a redirect, after %s',
      async (_label, fetch) => {
        egressGet.mockReset();
        egressGet.mockImplementation(fetch);
        const { fastify, ctx } = makeCimdFastify();

        const { refusal, state } = await authorize(fastify, ctx);

        expect(refusal).toBeInstanceOf(CimdClientRefusedError);
        expect(state.redirected).toBeUndefined();
      }
    );

    it('answers a host with a private address as one that does not resolve', async () => {
      const answers = [];
      for (const failure of [
        blockedEgress('resolves to 10.0.0.1'),
        failedEgress('the name did not resolve'),
      ]) {
        egressGet.mockReset();
        egressGet.mockRejectedValue(failure);
        const { fastify, ctx } = makeCimdFastify();
        const { refusal, state } = await authorize(fastify, ctx);
        expect(state.redirected).toBeUndefined();
        answers.push(refusal);
      }
      const [blocked, unresolved] = answers;
      expect(blocked).toBeInstanceOf(TemporarilyUnavailableError);
      expect(blocked).toEqual(unresolved);
    });
  });

  it('happy path: resolves CIMD client, materialises it, and proceeds to login/consent', async () => {
    egressGet.mockReset();
    egressGet.mockResolvedValue(cimdDoc(['https://app.example.com/callback']));

    const { fastify, ctx } = makeCimdFastify();
    await authorizeRoute(fastify);
    (fastify.jwtUtils.extractFromHeader as unknown as Mock).mockReturnValue(
      null
    );

    const { reply, state } = createReply();
    await defined(ctx.handler)(
      {
        query: {
          response_type: 'code',
          client_id: CIMD_ID,
          redirect_uri: 'https://app.example.com/callback', // in the doc
          code_challenge: 'A'.repeat(43),
          code_challenge_method: 'S256',
          state: 'xyz',
        },
        url: `/oauth/authorize?response_type=code&client_id=${encodeURIComponent(CIMD_ID)}`,
        headers: {},
        ip: '127.0.0.1',
      },
      reply
    );

    // The redirect_uri matched the document → resolution + materialisation
    // succeeded, and with no session the flow proceeds to login.
    expect(
      fastify.repositories.oauthClients.upsertCimdClient
    ).toHaveBeenCalledOnce();
    expectSignIn(state);
  });

  it('prompt=none with no session: shows login_required on the issuer instead of redirecting (RFC 9700 §4.11.2)', async () => {
    // Anyone who can host a document names a CIMD client's redirect URI; the
    // AS has no reason to trust it as an automatic redirect target.
    egressGet.mockReset();
    egressGet.mockResolvedValue(
      cimdDoc(['https://login-qauth.attacker.example/sign-in'])
    );

    const { fastify, ctx } = makeCimdFastify();
    await authorizeRoute(fastify);
    (fastify.jwtUtils.extractFromHeader as unknown as Mock).mockReturnValue(
      null
    );

    const { reply, state } = createReply();
    await defined(ctx.handler)(
      {
        query: {
          response_type: 'code',
          client_id: CIMD_ID,
          redirect_uri: 'https://login-qauth.attacker.example/sign-in',
          code_challenge: 'A'.repeat(43),
          code_challenge_method: 'S256',
          state: 'xyz',
          prompt: 'none',
        },
        url: `/oauth/authorize?response_type=code&client_id=${encodeURIComponent(CIMD_ID)}`,
        headers: {},
        ip: '127.0.0.1',
      },
      reply
    );

    expect(state.redirected).toBeUndefined();
    expect(state.statusCode).toBe(400);
    expect(state.body as string).toContain('<code>login_required</code>');
    expect(state.body as string).toContain('login-qauth.attacker.example');
  });
});

// Regression (ANT-2026-D0XJAT8S): the environment gate let every redirect
// through that was not a plain-http LOOPBACK one, so a registered plain-http
// callback on another host (a CIMD document's, an operator-seeded row's)
// received the code in cleartext. Registration refuses such a URI; the gate
// now does too, whatever put it in the row.
// Found while fixing the findings of scan qauth-20261015-005: registration
// accepted any syntactically valid scheme, so a stored row (or an
// operator-seeded one) can hold `javascript:` or `data:`. Authorize must not
// follow it, whatever the request does next (here: prompt=none, no session,
// an operator-provisioned client that would otherwise get the 302).
describe('GET /oauth/authorize — redirect URI scheme gate', () => {
  it.each([
    'javascript:alert(document.domain)//',
    'data:text/html,hi',
    'myapp:/callback',
  ])(
    'refuses a registered %s before any redirect, in every environment',
    async (uri) => {
      for (const environment of ['development', 'staging', 'production']) {
        const { fastify, ctx } = makeFastify();
        await authorizeRoute(fastify);
        (
          fastify.repositories.oauthClients.findByClientId as unknown as Mock
        ).mockResolvedValue({
          ...CLIENT,
          environment,
          redirectUris: [uri],
        });
        (fastify.jwtUtils.extractFromHeader as unknown as Mock).mockReturnValue(
          null
        );

        const { reply, state } = createReply();
        await expect(
          defined(ctx.handler)(
            {
              query: { ...BASE_QUERY, redirect_uri: uri, prompt: 'none' },
              url: '/oauth/authorize?response_type=code&client_id=app-123',
              headers: {},
              ip: '127.0.0.1',
            },
            reply
          )
        ).rejects.toBeInstanceOf(InvalidRequestError);
        expect(state.redirected).toBeUndefined();
        expect(emitUserEventMock).toHaveBeenCalledWith(
          expect.anything(),
          'urn:qauth:event:authorization.failed:v1-rc.0',
          {
            error: 'invalid_request',
            reason: 'redirect_uri_scheme_not_allowed',
          },
          expect.objectContaining({
            clientId: CLIENT.clientId,
            actor: 'client',
          })
        );
      }
    }
  );

  it('still serves a private-use native redirect (RFC 8252 §7.1)', async () => {
    const { fastify, ctx } = makeFastify();
    await authorizeRoute(fastify);
    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue({
      ...CLIENT,
      redirectUris: ['com.example.app:/oauth2redirect'],
    });
    (fastify.jwtUtils.extractFromHeader as unknown as Mock).mockReturnValue(
      null
    );

    const { reply, state } = createReply();
    await defined(ctx.handler)(
      {
        query: {
          ...BASE_QUERY,
          redirect_uri: 'com.example.app:/oauth2redirect',
        },
        url: '/oauth/authorize?response_type=code&client_id=app-123',
        headers: {},
        ip: '127.0.0.1',
      },
      reply
    );
    expectSignIn(state);
  });

  describe('REDIRECT_URI_CUSTOM_SCHEMES (#774)', () => {
    const cursorCallback = 'cursor://anysphere.cursor-mcp/oauth/callback';

    afterEach(() => {
      env.REDIRECT_URI_CUSTOM_SCHEMES = [];
    });

    async function authorizeWith(uri: string, environment: string) {
      const { fastify, ctx } = makeFastify();
      await authorizeRoute(fastify);
      (
        fastify.repositories.oauthClients.findByClientId as unknown as Mock
      ).mockResolvedValue({
        ...CLIENT,
        environment,
        redirectUris: [uri],
      });
      (fastify.jwtUtils.extractFromHeader as unknown as Mock).mockReturnValue(
        null
      );
      const { reply, state } = createReply();
      const run = () =>
        defined(ctx.handler)(
          {
            query: { ...BASE_QUERY, redirect_uri: uri },
            url: '/oauth/authorize?response_type=code&client_id=app-123',
            headers: {},
            ip: '127.0.0.1',
          },
          reply
        );
      return { fastify, run, state };
    }

    it('refuses a registered bare scheme when the setting is empty', async () => {
      const { run, state } = await authorizeWith(cursorCallback, 'production');
      await expect(run()).rejects.toBeInstanceOf(InvalidRequestError);
      expect(state.redirected).toBeUndefined();
      expect(emitUserEventMock).toHaveBeenCalledWith(
        expect.anything(),
        'urn:qauth:event:authorization.failed:v1-rc.0',
        { error: 'invalid_request', reason: 'redirect_uri_scheme_not_allowed' },
        expect.anything()
      );
    });

    it('serves a registered bare scheme the deployment lists, in every environment', async () => {
      env.REDIRECT_URI_CUSTOM_SCHEMES = ['cursor'];
      for (const environment of ['development', 'staging', 'production']) {
        const { run, state } = await authorizeWith(cursorCallback, environment);
        await run();
        expectSignIn(state);
      }
    });

    it('still refuses a registered bare scheme that is not listed', async () => {
      env.REDIRECT_URI_CUSTOM_SCHEMES = ['cursor'];
      const { run, state } = await authorizeWith(
        'myapp:/callback',
        'production'
      );
      await expect(run()).rejects.toBeInstanceOf(InvalidRequestError);
      expect(state.redirected).toBeUndefined();
      expect(emitUserEventMock).toHaveBeenCalledWith(
        expect.anything(),
        'urn:qauth:event:authorization.failed:v1-rc.0',
        { error: 'invalid_request', reason: 'redirect_uri_scheme_not_allowed' },
        expect.anything()
      );
    });
  });
});

describe('GET /oauth/authorize — plain-http redirect gate', () => {
  it('refuses a registered non-loopback http redirect_uri in every environment', async () => {
    for (const environment of ['development', 'staging', 'production']) {
      const { fastify, ctx } = makeFastify();
      await authorizeRoute(fastify);
      (
        fastify.repositories.oauthClients.findByClientId as unknown as Mock
      ).mockResolvedValue({
        ...CLIENT,
        environment,
        redirectUris: ['http://app.example.com/callback'],
      });

      const { reply, state } = createReply();
      await expect(
        defined(ctx.handler)(
          {
            query: {
              ...BASE_QUERY,
              redirect_uri: 'http://app.example.com/callback',
            },
            url: '/oauth/authorize?response_type=code&client_id=app-123',
            headers: {},
            ip: '127.0.0.1',
          },
          reply
        )
      ).rejects.toBeInstanceOf(InvalidRequestError);
      expect(state.redirected).toBeUndefined();
      expect(emitUserEventMock).toHaveBeenCalledWith(
        expect.anything(),
        'urn:qauth:event:authorization.failed:v1-rc.0',
        { error: 'invalid_request', reason: 'http_redirect_requires_loopback' },
        expect.objectContaining({ clientId: CLIENT.clientId, actor: 'client' })
      );
    }
  });
});

describe('GET /oauth/authorize — several accounts on one browser (#548)', () => {
  const ALICE = {
    sid: 'sid-alice',
    userId: 'user-alice',
    identifier: 'alice@example.com',
  };
  const BOB = {
    sid: 'sid-bob',
    userId: 'user-bob',
    identifier: 'bob@example.com',
  };

  /**
   * A browser signed in to `accounts` of the realm, the first active, each
   * with a consent covering `email`; `call` authorizes `email` with `query`.
   */
  async function authorizeWithAccounts(
    accounts: readonly (typeof ALICE)[],
    query: Record<string, unknown> = {}
  ) {
    const { fastify, ctx, sessions } = makeFastify();
    await authorizeRoute(fastify);
    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue(CLIENT);
    (fastify.jwtUtils.extractFromHeader as unknown as Mock).mockReturnValue(
      null
    );
    (
      fastify.repositories.oauthConsents.findActive as unknown as Mock
    ).mockResolvedValue({
      scopes: ['email'],
      revokedAt: null,
    });
    for (const account of accounts) {
      await sessions.signIn({
        sid: account.sid,
        realmId: REALM.id,
        userId: account.userId,
        // Ten minutes ago: past the freshness window, within the session's hour.
        authTime: Date.now() - 600_000,
        side: { identifier: account.identifier },
      });
    }
    const cookie =
      accounts.length === 0
        ? undefined
        : await browserSessionsCookie(
            fastify,
            REALM.id,
            accounts.map((account) => account.sid)
          );
    const { reply, state } = createReply();
    const call = () =>
      defined(ctx.handler)(
        {
          query: { ...BASE_QUERY, ...query },
          url: '/oauth/authorize?response_type=code&client_id=app-123&scope=email',
          headers: cookie === undefined ? {} : { cookie },
          ip: '127.0.0.1',
          log: { info: vi.fn(), warn: vi.fn() },
        },
        reply
      );
    return { fastify, state, call };
  }

  /** The user and session the one code the request issued is for. */
  function codeFor(fastify: FastifyInstance) {
    const create = fastify.repositories.authorizationCodes
      .create as unknown as Mock;
    expect(create).toHaveBeenCalledOnce();
    const [code] = defined(create.mock.calls[0]);
    return { userId: code.userId, sessionId: code.sessionId };
  }

  /** The error the request was answered with on the client's redirect URI. */
  function redirectedError(state: { readonly redirected?: string }) {
    const location = new URL(state.redirected as string);
    expect(location.origin + location.pathname).toBe('https://example.com/cb');
    expect(location.searchParams.get('code')).toBeNull();
    return {
      error: location.searchParams.get('error'),
      state: location.searchParams.get('state'),
      iss: location.searchParams.get('iss'),
    };
  }

  it('answers account_selection_required to prompt=none with two accounts and no hint, with iss and state', async () => {
    const { fastify, state, call } = await authorizeWithAccounts([ALICE, BOB], {
      prompt: 'none',
    });

    await call();

    expect(
      fastify.repositories.authorizationCodes.create
    ).not.toHaveBeenCalled();
    const answered = redirectedError(state);
    expect(answered).toMatchObject({
      error: 'account_selection_required',
      state: 'xyz',
    });
    expect(answered.iss).toBeTruthy();
    expect(emitUserEventMock).toHaveBeenCalledWith(
      expect.anything(),
      'urn:qauth:event:step_up.required:v1-rc.0',
      {
        reason: 'prompt_none_account_selection_required',
        error: 'account_selection_required',
      },
      expect.objectContaining({ clientId: CLIENT.clientId })
    );
  });

  it('issues prompt=none a code for the second account its login_hint names', async () => {
    const { fastify, state, call } = await authorizeWithAccounts([ALICE, BOB], {
      prompt: 'none',
      login_hint: 'Bob@Example.com',
    });

    await call();

    expect(state.redirected).toContain('code=');
    expect(codeFor(fastify)).toEqual({
      userId: BOB.userId,
      sessionId: BOB.sid,
    });
  });

  it('answers login_required to prompt=none when the login_hint names no signed-in account', async () => {
    const { fastify, state, call } = await authorizeWithAccounts([ALICE, BOB], {
      prompt: 'none',
      login_hint: 'carol@example.com',
    });

    await call();

    expect(
      fastify.repositories.authorizationCodes.create
    ).not.toHaveBeenCalled();
    expect(redirectedError(state).error).toBe('login_required');
  });

  it('picks the account a verified id_token_hint issued to the client names, and uses no account for one issued to another client', async () => {
    const picked = await authorizeWithAccounts([ALICE, BOB], {
      prompt: 'none',
      id_token_hint: 'hint.for.bob',
    });
    const verify = vi.fn().mockResolvedValue({
      sub: BOB.userId,
      aud: [CLIENT.clientId],
      expired: true,
    });
    (picked.fastify.jwtUtils as unknown as Record<string, unknown>)[
      'verifyIdTokenHint'
    ] = verify;

    await picked.call();

    expect(verify).toHaveBeenCalledWith(
      expect.objectContaining({ id: REALM.id }),
      'hint.for.bob'
    );
    expect(codeFor(picked.fastify)).toEqual({
      userId: BOB.userId,
      sessionId: BOB.sid,
    });

    const ignored = await authorizeWithAccounts([ALICE, BOB], {
      prompt: 'none',
      id_token_hint: 'hint.for.another.client',
    });
    (ignored.fastify.jwtUtils as unknown as Record<string, unknown>)[
      'verifyIdTokenHint'
    ] = vi.fn().mockResolvedValue({
      sub: BOB.userId,
      aud: ['another-client'],
      expired: false,
    });

    await ignored.call();

    // It names no signed-in account: not answered for another one (OIDC Core §3.1.2.1).
    expect(
      ignored.fastify.repositories.authorizationCodes.create
    ).not.toHaveBeenCalled();
    expect(redirectedError(ignored.state).error).toBe('login_required');
  });

  it('uses no account for an id_token_hint that does not verify, not even the only one', async () => {
    const { fastify, state, call } = await authorizeWithAccounts([ALICE], {
      prompt: 'none',
      id_token_hint: 'not.a.token',
    });
    (fastify.jwtUtils as unknown as Record<string, unknown>)[
      'verifyIdTokenHint'
    ] = vi.fn().mockRejectedValue(new JWTInvalidError('bad signature'));

    await call();

    expect(
      fastify.repositories.authorizationCodes.create
    ).not.toHaveBeenCalled();
    expect(redirectedError(state).error).toBe('login_required');
  });

  it('answers prompt=none for a hinted account that needs a consent as for one the browser does not hold, and switches no account', async () => {
    const needsConsent = await authorizeWithAccounts([ALICE, BOB], {
      prompt: 'none',
      login_hint: BOB.identifier,
    });
    (
      needsConsent.fastify.repositories.oauthConsents
        .findActive as unknown as Mock
    ).mockResolvedValue(null);
    const notHeld = await authorizeWithAccounts([ALICE, BOB], {
      prompt: 'none',
      login_hint: 'carol@example.com',
    });

    await needsConsent.call();
    await notHeld.call();

    expect(
      needsConsent.fastify.repositories.authorizationCodes.create
    ).not.toHaveBeenCalled();
    expect(redirectedError(needsConsent.state).error).toBe('login_required');
    // The same answer, word for word: a guess tells the client nothing.
    expect(needsConsent.state.redirected).toBe(notHeld.state.redirected);
    // The browser still acts as Alice.
    expect(needsConsent.state.headers['Set-Cookie']).toBeUndefined();
  });

  it('answers prompt=none for a hinted account whose request the client may not make as for one the browser does not hold', async () => {
    // agent:exec is refused for a client that is not an agent, before any account is read.
    const refused = await authorizeWithAccounts([ALICE, BOB], {
      prompt: 'none',
      login_hint: BOB.identifier,
      scope: 'email agent:exec',
    });
    // Consented: the scope's refusal is the only one in play.
    (
      refused.fastify.repositories.oauthConsents.findActive as unknown as Mock
    ).mockResolvedValue({
      scopes: ['email', 'agent:exec'],
      revokedAt: null,
    });
    const notHeld = await authorizeWithAccounts([ALICE, BOB], {
      prompt: 'none',
      login_hint: 'carol@example.com',
      scope: 'email agent:exec',
    });

    await refused.call();
    await notHeld.call();

    expect(
      refused.fastify.repositories.authorizationCodes.create
    ).not.toHaveBeenCalled();
    expect(redirectedError(refused.state).error).toBe('invalid_scope');
    expect(refused.state.redirected).toBe(notHeld.state.redirected);
  });

  it.each([
    [
      'an agent scope above the cap',
      { scope: 'email agent:exec' },
      'invalid_scope',
    ],
    [
      'an audience the client does not list',
      { resource: ['urn:qauth:aud:admin:v1-rc.0'] },
      'invalid_target',
    ],
  ])(
    'refuses %s alike whichever accounts the browser holds',
    async (_label, asked, error) => {
      const requests: readonly (readonly [
        Parameters<typeof authorizeWithAccounts>[0],
        object,
      ])[] = [
        [[ALICE, BOB], { login_hint: BOB.identifier }],
        [[ALICE], { login_hint: BOB.identifier }],
        [[ALICE], {}],
        [[], {}],
        [[ALICE, BOB], { prompt: 'select_account' }],
      ];
      const answers = new Set<string>();
      for (const [accounts, hint] of requests) {
        const { state, call } = await authorizeWithAccounts(accounts, {
          ...hint,
          ...asked,
        });
        await call();
        answers.add(String(state.redirected));
      }

      expect([...answers]).toEqual([expect.stringContaining(`error=${error}`)]);
      expect(startInteraction).not.toHaveBeenCalled();
    }
  );

  it.each([
    ['a browser with no account', [], {}],
    ['a browser with another account', [ALICE], {}],
    ['the account chooser', [ALICE, BOB], { prompt: 'select_account' }],
  ] as const)(
    'holds the account an id_token_hint names, for %s',
    async (_label, held, asked) => {
      const { fastify, call } = await authorizeWithAccounts(held, {
        ...asked,
        id_token_hint: 'hint.for.bob',
      });
      const verify = vi
        .fn()
        .mockResolvedValue({ sub: BOB.userId, aud: [CLIENT.clientId] });
      (fastify.jwtUtils as unknown as Record<string, unknown>)[
        'verifyIdTokenHint'
      ] = verify;

      await call();

      const started = startInteraction.mock
        .calls[0]?.[2] as StartInteractionInput;
      expect(started.request).toMatchObject({ hinted_sub: BOB.userId });
      expect(started.request).not.toHaveProperty('id_token_hint');
    }
  );

  it('takes no hinted_sub from the request itself', () => {
    const parsed = authorizeQuerySchema.parse({
      ...BASE_QUERY,
      hinted_sub: BOB.userId,
    });
    expect(parsed).not.toHaveProperty('hinted_sub');
  });

  it('asks the account a hint names for the consent, holds no ID token, and changes no cookie', async () => {
    const { fastify, state, call } = await authorizeWithAccounts([ALICE, BOB], {
      login_hint: BOB.identifier,
      id_token_hint: 'hint.for.bob',
    });
    (fastify.jwtUtils as unknown as Record<string, unknown>)[
      'verifyIdTokenHint'
    ] = vi.fn().mockResolvedValue({
      sub: BOB.userId,
      aud: [CLIENT.clientId],
      expired: false,
    });
    (
      fastify.repositories.oauthConsents.findActive as unknown as Mock
    ).mockResolvedValue(null);

    await call();

    expect(
      fastify.repositories.authorizationCodes.create
    ).not.toHaveBeenCalled();
    expectConsent(state);
    // The interaction carries Bob's session; the browser still acts as Alice.
    expect(startedInteraction().transaction).toMatchObject({
      userId: BOB.userId,
      sid: BOB.sid,
    });
    expect(startedInteraction().request).not.toHaveProperty('id_token_hint');
    expect(state.headers['Set-Cookie']).toBeUndefined();
  });

  /**
   * The account chooser (#657): an interaction at the `select_account` step
   * that lists `choices`, carries no session in and holds the request with its
   * prompt.
   */
  function expectChooser(
    state: { readonly redirected?: string },
    choices: readonly { sid: string; identifier: string; current: boolean }[]
  ): void {
    expect(state.redirected).toBe(ceremonyPagePath(INTERACTION_ID));
    const input = takeStartedInteraction();
    expect(input.step).toEqual({
      name: stepUrn('select_account'),
      params: {},
      alternatives: [stepUrn('identifier')],
    });
    expect(input.accountChoices).toEqual(choices);
    // The choice is the person's, made in the interaction: no session is
    // carried in, and nobody is signed in to it yet.
    expect(input).not.toHaveProperty('carriedSession');
    expect(input).not.toHaveProperty('transaction');
    expect(input.request).toMatchObject({ prompt: 'select_account' });
  }

  it('shows the chooser for prompt=select_account with one account, and issues no silent code', async () => {
    const { fastify, state, call } = await authorizeWithAccounts([ALICE], {
      prompt: 'select_account',
      login_hint: ALICE.identifier,
    });

    await call();

    expect(
      fastify.repositories.authorizationCodes.create
    ).not.toHaveBeenCalled();
    expectChooser(state, [
      { sid: ALICE.sid, identifier: ALICE.identifier, current: true },
    ]);
  });

  it('lists every account for prompt=select_account, the one the browser acts as first, and changes no cookie', async () => {
    const { fastify, state, call } = await authorizeWithAccounts([ALICE, BOB], {
      prompt: 'select_account',
    });

    await call();

    expect(
      fastify.repositories.authorizationCodes.create
    ).not.toHaveBeenCalled();
    expectChooser(state, [
      { sid: ALICE.sid, identifier: ALICE.identifier, current: true },
      { sid: BOB.sid, identifier: BOB.identifier, current: false },
    ]);
    // The browser acts as it did until the person chooses.
    expect(state.headers['Set-Cookie']).toBeUndefined();
  });

  it('starts prompt=select_account at the sign-in when the browser holds no account', async () => {
    const { fastify, state, call } = await authorizeWithAccounts([], {
      prompt: 'select_account',
    });

    await call();

    expect(
      fastify.repositories.authorizationCodes.create
    ).not.toHaveBeenCalled();
    expectSignIn(state);
    expect(startedInteraction()).not.toHaveProperty('accountChoices');
    expect(startedInteraction().request).toMatchObject({
      prompt: 'select_account',
    });
  });

  it('goes on with the active account without a prompt, and with the one a hint names, which becomes active', async () => {
    const active = await authorizeWithAccounts([ALICE, BOB]);

    await active.call();

    expect(codeFor(active.fastify)).toEqual({
      userId: ALICE.userId,
      sessionId: ALICE.sid,
    });
    expect(active.state.headers['Set-Cookie']).toBeUndefined();

    const hinted = await authorizeWithAccounts([ALICE, BOB], {
      login_hint: BOB.userId,
    });

    await hinted.call();

    expect(codeFor(hinted.fastify)).toEqual({
      userId: BOB.userId,
      sessionId: BOB.sid,
    });
    const cookie = defined(hinted.state.headers['Set-Cookie']);
    expect(cookie).toMatch(/^__Host-qauth_session=/);
    const value = defined(cookie.split(';')[0]).slice(
      '__Host-qauth_session='.length
    );
    await expect(
      readSessionCookie(hinted.fastify, REALM.id, value)
    ).resolves.toEqual({
      sessionIds: [BOB.sid, ALICE.sid],
      activeSessionId: BOB.sid,
    });
  });

  it('asks for a sign-in when a hint names an account the browser does not hold, pre-filled with the hint', async () => {
    const { fastify, state, call } = await authorizeWithAccounts([ALICE], {
      login_hint: 'carol@example.com',
    });

    await call();

    expect(
      fastify.repositories.authorizationCodes.create
    ).not.toHaveBeenCalled();
    expectSignIn(state);
    // The session in the browser is not shown.
    expect(startedInteraction().personal).toEqual({
      login_hint: 'carol@example.com',
    });
    expect(startedInteraction()).not.toHaveProperty('carriedSession');
  });

  it('asks the account a hint names to sign in again for prompt=login, and keeps the other', async () => {
    const { fastify, state, call } = await authorizeWithAccounts([ALICE, BOB], {
      prompt: 'login',
      login_hint: BOB.identifier,
    });

    await call();

    expect(
      fastify.repositories.authorizationCodes.create
    ).not.toHaveBeenCalled();
    expectSignIn(state);
    // Neither session ended.
    expect(fastify.sessionService.revoke).not.toHaveBeenCalled();
  });
});

describe('GET /oauth/authorize — agent scope-mode cap (ADR-007 §2, #184)', () => {
  // An agent capped at `readonly` whose ALLOWLIST nevertheless contains
  // `agent:exec` — the exact escalation the cap must block even though the
  // ordinary allowlist would permit the scope.
  const READONLY_AGENT = {
    ...CLIENT,
    clientId: 'agent-ro',
    scopes: ['agent:readonly', 'agent:exec', 'email'],
    isAgent: true,
    maxAgentMode: 'readonly' as const,
  };

  async function runAuthorize(
    client: typeof CLIENT,
    scope: string,
    sid: string
  ) {
    const { fastify, ctx, sessions } = makeFastify();
    await authorizeRoute(fastify);
    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue(client);
    (fastify.jwtUtils.extractFromHeader as unknown as Mock).mockReturnValue(
      null
    );
    // Existing consent covers the requested scopes, so the cap check is the
    // only refusal in play. An agent never skips the consent screen (ADR-015
    // Decision 11, #845), so a request within the cap goes to it; the consent
    // step's answer mints the code (helpers/authorization-interaction.test.ts).
    (
      fastify.repositories.oauthConsents.findActive as unknown as Mock
    ).mockResolvedValue({
      scopes: ['agent:readonly', 'agent:exec', 'email'],
      revokedAt: null,
    });
    const { cookie } = await sessions.signIn({
      sid,
      realmId: REALM.id,
      userId: 'user-1',
    });
    const { reply, state } = createReply();
    await defined(ctx.handler)(
      {
        query: {
          ...BASE_QUERY,
          client_id: (client as { clientId: string }).clientId,
          scope,
        },
        url: `/oauth/authorize?response_type=code&client_id=${(client as { clientId: string }).clientId}&scope=${encodeURIComponent(scope)}`,
        headers: { cookie },
        ip: '127.0.0.1',
      },
      reply
    );
    return { fastify, state };
  }

  it('rejects an over-cap scope with invalid_scope and issues NO code', async () => {
    const { fastify, state } = await runAuthorize(
      READONLY_AGENT,
      'agent:exec',
      'sid-ro-1'
    );
    expect(state.redirected).toContain('error=invalid_scope');
    expect(state.redirected).toContain('state=xyz');
    expect(
      fastify.repositories.authorizationCodes.create
    ).not.toHaveBeenCalled();
    expect(emitUserEventMock).toHaveBeenCalledWith(
      expect.anything(),
      'urn:qauth:event:authorization.failed:v1-rc.0',
      { error: 'invalid_scope', reason: 'agent_scope_mode_exceeded' },
      expect.objectContaining({
        clientId: READONLY_AGENT.clientId,
        actor: 'client',
      })
    );
  });

  it('lets an in-cap scope through to the consent screen', async () => {
    const { fastify, state } = await runAuthorize(
      READONLY_AGENT,
      'agent:readonly',
      'sid-ro-2'
    );
    expectConsent(state);
    // #628: the consent step lists the scope; the URL carries none.
    expect(startedInteraction().step.params).toMatchObject({
      scopes: [{ scope: 'agent:readonly', sensitive: false, dangerous: false }],
    });
    expect(state.redirected).not.toContain('error=');
    expect(
      fastify.repositories.authorizationCodes.create
    ).not.toHaveBeenCalled();
  });

  it('rejects ANY agent scope for a non-agent client even if allowlisted (untrusted is_agent)', async () => {
    // is_agent omitted ⇒ not an agent ⇒ agent:readonly denied despite the cap.
    const nonAgent = {
      ...READONLY_AGENT,
      clientId: 'not-agent',
      isAgent: false,
    };
    const { fastify, state } = await runAuthorize(
      nonAgent,
      'agent:readonly',
      'sid-ro-3'
    );
    expect(state.redirected).toContain('error=invalid_scope');
    expect(
      fastify.repositories.authorizationCodes.create
    ).not.toHaveBeenCalled();
  });

  it('rejects an agent scope when the cap is null (default-deny)', async () => {
    const noCap = { ...READONLY_AGENT, clientId: 'no-cap', maxAgentMode: null };
    const { fastify, state } = await runAuthorize(
      noCap,
      'agent:readonly',
      'sid-ro-4'
    );
    expect(state.redirected).toContain('error=invalid_scope');
    expect(
      fastify.repositories.authorizationCodes.create
    ).not.toHaveBeenCalled();
  });
});

describe('GET /oauth/authorize — step-up authentication (ADR-007 §2, #185)', () => {
  // Client whose allowlist includes a dangerous (write:*) scope.
  const DANGEROUS_CLIENT = {
    ...CLIENT,
    clientId: 'app-danger',
    scopes: ['read:foo', 'write:foo', 'email'],
  };

  const MINUTE = 60 * 1000;

  async function run(opts: {
    client?: typeof CLIENT;
    scope: string;
    priorConsent?: string[] | null;
    /** When the session's user authenticated, epoch ms. */
    authTime: number;
    prompt?: string;
    maxAge?: string;
    /** What the sign-in proved; a password by default. */
    amr?: string[];
    sid: string;
  }) {
    const client = opts.client ?? DANGEROUS_CLIENT;
    const { fastify, ctx, sessions } = makeFastify();
    await authorizeRoute(fastify);
    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue(client);
    (fastify.jwtUtils.extractFromHeader as unknown as Mock).mockReturnValue(
      null
    );
    (
      fastify.repositories.oauthConsents.findActive as unknown as Mock
    ).mockResolvedValue(
      opts.priorConsent === null || opts.priorConsent === undefined
        ? undefined
        : { scopes: opts.priorConsent, revokedAt: null }
    );
    const { cookie } = await sessions.signIn({
      sid: opts.sid,
      realmId: REALM.id,
      userId: 'user-1',
      authTime: opts.authTime,
      ...(opts.amr === undefined ? {} : { amr: opts.amr }),
    });
    const clientId = (client as { clientId: string }).clientId;
    const query: Record<string, unknown> = {
      ...BASE_QUERY,
      client_id: clientId,
      scope: opts.scope,
    };
    if (opts.prompt) query['prompt'] = opts.prompt;
    if (opts.maxAge) query['max_age'] = Number(opts.maxAge);
    const urlParams = new URLSearchParams({
      response_type: 'code',
      client_id: clientId,
      scope: opts.scope,
      ...(opts.prompt ? { prompt: opts.prompt } : {}),
      ...(opts.maxAge ? { max_age: opts.maxAge } : {}),
    });
    const { reply, state } = createReply();
    await defined(ctx.handler)(
      {
        query,
        url: `/oauth/authorize?${urlParams.toString()}`,
        headers: { cookie },
        ip: '127.0.0.1',
      },
      reply
    );
    return { fastify, state };
  }

  it('forces a fresh login for a dangerous elevation on a stale session', async () => {
    const { fastify, state } = await run({
      scope: 'write:foo',
      priorConsent: null,
      authTime: Date.now() - 10 * MINUTE,
      sid: 'sid-su-1',
    });
    expectSignIn(state);
    expect(
      fastify.repositories.authorizationCodes.create
    ).not.toHaveBeenCalled();
    expect(emitUserEventMock).toHaveBeenCalledWith(
      expect.anything(),
      'urn:qauth:event:step_up.required:v1-rc.0',
      {
        reason: 'fresh_authentication_required',
        elevatedScopes: ['write:foo'],
        dangerousScopes: ['write:foo'],
      },
      expect.objectContaining({ actor: 'user' })
    );
  });

  describe('a client with its own sign-in policy (#1511)', () => {
    const STRICT = {
      ...CLIENT,
      signInPolicy: {
        methods: null,
        mfa: 'required',
        passkeyFirst: null,
        stepUp: { freshSignInSeconds: null },
      },
    } as unknown as typeof CLIENT;
    const live = {
      scope: 'email',
      priorConsent: ['email'],
      authTime: Date.now() - 1000,
    };

    it('sends a session without MFA to a sign-in, though it is live and the consent is given', async () => {
      const { fastify, state } = await run({
        ...live,
        client: STRICT,
        sid: 'sid-mfa-1',
      });
      expectSignIn(state);
      expect(
        fastify.repositories.authorizationCodes.create
      ).not.toHaveBeenCalled();
      expect(emitUserEventMock).toHaveBeenCalledWith(
        expect.anything(),
        'urn:qauth:event:step_up.required:v1-rc.0',
        expect.objectContaining({ reason: 'client_mfa_required' }),
        expect.objectContaining({ actor: 'user' })
      );
    });

    it('answers prompt=none with login_required for it, and issues no code', async () => {
      const { fastify, state } = await run({
        ...live,
        client: STRICT,
        prompt: 'none',
        sid: 'sid-mfa-2',
      });
      expect(state.redirected).toContain('error=login_required');
      expect(
        fastify.repositories.authorizationCodes.create
      ).not.toHaveBeenCalled();
    });

    it('issues the code to a session that proved MFA', async () => {
      const { fastify, state } = await run({
        ...live,
        client: STRICT,
        amr: ['pwd', 'otp', 'mfa'],
        sid: 'sid-mfa-3',
      });
      expect(state.redirected).toContain('code=');
      expect(
        fastify.repositories.authorizationCodes.create
      ).toHaveBeenCalledOnce();
    });

    it('sends a session of a method the client does not take to a sign-in', async () => {
      const passkeyOnly = {
        ...CLIENT,
        signInPolicy: {
          methods: ['passkey'],
          mfa: null,
          passkeyFirst: null,
          stepUp: { freshSignInSeconds: null },
        },
      } as unknown as typeof CLIENT;
      expectSignIn(
        (await run({ ...live, client: passkeyOnly, sid: 'sid-pk-1' })).state
      );
      const { state } = await run({
        ...live,
        client: passkeyOnly,
        amr: ['pop', 'mfa'],
        sid: 'sid-pk-2',
      });
      expect(state.redirected).toContain('code=');
    });
  });

  it('sends a non-dangerous elevation to the consent screen (incremental consent), not silently widened', async () => {
    // Prior consent covers read:foo; the request adds write:foo? No — use a
    // non-dangerous widening: prior covers email, request adds read:foo.
    const { fastify, state } = await run({
      client: CLIENT,
      scope: 'read:foo email',
      priorConsent: ['email'],
      authTime: Date.now() - 10 * MINUTE,
      sid: 'sid-su-2',
    });
    // read:foo is a NEW (elevated) scope → must re-consent, not skip.
    expectConsent(state);
    expect(
      fastify.repositories.authorizationCodes.create
    ).not.toHaveBeenCalled();
  });

  it('skips step-up when the request is fully within the prior grant and not dangerous', async () => {
    const { fastify, state } = await run({
      client: CLIENT,
      scope: 'email',
      priorConsent: ['email', 'read:foo'],
      authTime: Date.now() - 10 * MINUTE,
      sid: 'sid-su-3',
    });
    // No elevation, no danger, no prompt → code issued directly.
    expect(
      fastify.repositories.authorizationCodes.create
    ).toHaveBeenCalledOnce();
    expect(state.redirected).toContain('code=');
  });

  it('does NOT loop: a dangerous elevation on a FRESH session proceeds to consent', async () => {
    const { fastify, state } = await run({
      scope: 'write:foo',
      priorConsent: null,
      authTime: Date.now() - 5000, // fresh
      sid: 'sid-su-4',
    });
    // Fresh auth satisfies the login requirement; the elevation still needs
    // consent (no prior grant), so we land on the consent screen — not login.
    expectConsent(state);
    expect(
      fastify.repositories.authorizationCodes.create
    ).not.toHaveBeenCalled();
  });

  it('prompt=login forces fresh auth even for a covered, non-dangerous scope', async () => {
    const { fastify, state } = await run({
      client: CLIENT,
      scope: 'email',
      priorConsent: ['email'],
      authTime: Date.now() - 10 * MINUTE,
      prompt: 'login',
      sid: 'sid-su-5',
    });
    expectSignIn(state);
    expect(
      fastify.repositories.authorizationCodes.create
    ).not.toHaveBeenCalled();
  });

  it('max_age=0 forces fresh auth when the session is a second or more old', async () => {
    const { fastify, state } = await run({
      client: CLIENT,
      scope: 'email',
      priorConsent: ['email'],
      authTime: Date.now() - 5000, // 5s old → floor(5) = 5 > 0
      maxAge: '0',
      sid: 'sid-su-6',
    });
    expectSignIn(state);
    expect(
      fastify.repositories.authorizationCodes.create
    ).not.toHaveBeenCalled();
  });

  // BLOCKER #1 regression: the authorize → login → authorize round-trip for
  // max_age=0 MUST terminate. After login re-mints the session, the second
  // authorize sees a sub-second-old auth_time; with OIDC second-granularity
  // (floor), max_age=0 is satisfied (0 > 0 is false) and a code is minted
  // rather than asking for a sign-in again forever.
  it('max_age=0 TERMINATES: a just-logged-in (sub-second) session mints the code', async () => {
    const { fastify, state } = await run({
      client: CLIENT,
      scope: 'email',
      priorConsent: ['email'],
      authTime: Date.now() - 40, // 40ms old, simulating the post-login return trip
      maxAge: '0',
      sid: 'sid-su-6b',
    });
    expect(startInteraction).not.toHaveBeenCalled();
    expect(state.redirected).toContain('code=');
    expect(
      fastify.repositories.authorizationCodes.create
    ).toHaveBeenCalledOnce();
  });

  // Should-fix #2: a dangerous scope already covered by a remembered prior
  // consent must STILL force fresh auth on the authorize skip-consent path — it
  // cannot be replayed off a stale grant. (Previously this minted directly.)
  it('forces fresh auth for a REMEMBERED dangerous scope on a stale session (no replay)', async () => {
    const { fastify, state } = await run({
      scope: 'write:foo',
      priorConsent: ['write:foo'], // remembered → would otherwise skip consent
      authTime: Date.now() - 10 * MINUTE,
      sid: 'sid-su-7',
    });
    expectSignIn(state);
    expect(
      fastify.repositories.authorizationCodes.create
    ).not.toHaveBeenCalled();
  });

  // OIDC Core §3.1.2.1: prompt=none must NOT show UI; an interaction need is
  // reported as the matching error to the client instead.
  it('prompt=none returns login_required (no UI) when a dangerous scope needs fresh auth', async () => {
    const { fastify, state } = await run({
      scope: 'write:foo',
      priorConsent: ['write:foo'],
      authTime: Date.now() - 10 * MINUTE,
      prompt: 'none',
      sid: 'sid-su-8',
    });
    expect(state.redirected).toContain('https://example.com/cb');
    expect(state.redirected).toContain('error=login_required');
    expect(startInteraction).not.toHaveBeenCalled();
    expect(
      fastify.repositories.authorizationCodes.create
    ).not.toHaveBeenCalled();
  });

  it('prompt=none returns consent_required (no UI) for a non-dangerous elevation', async () => {
    const { fastify, state } = await run({
      client: CLIENT,
      scope: 'read:foo email',
      priorConsent: ['email'], // read:foo is a new, non-dangerous elevation
      authTime: Date.now() - 1000,
      prompt: 'none',
      sid: 'sid-su-9',
    });
    expect(state.redirected).toContain('error=consent_required');
    expect(startInteraction).not.toHaveBeenCalled();
    expect(
      fastify.repositories.authorizationCodes.create
    ).not.toHaveBeenCalled();
  });

  it('prompt=none proceeds (mints a code) when no interaction is required', async () => {
    const { fastify, state } = await run({
      client: CLIENT,
      scope: 'email',
      priorConsent: ['email'],
      authTime: Date.now() - 1000,
      prompt: 'none',
      sid: 'sid-su-10',
    });
    expect(state.redirected).toContain('code=');
    expect(
      fastify.repositories.authorizationCodes.create
    ).toHaveBeenCalledOnce();
  });

  // Step-up compares requested scopes against a prior grant, so an EMPTY scope
  // set (every CIMD client; any client that omits `scope`) elevates nothing.
  // That must not read as "no interaction required": with no stored grant the
  // interactive path shows the consent screen, so prompt=none answers
  // consent_required and mints nothing.
  it('prompt=none returns consent_required when NO consent exists and the scope set is empty', async () => {
    const { fastify, state } = await run({
      client: CLIENT,
      scope: '',
      priorConsent: null,
      authTime: Date.now() - 1000,
      prompt: 'none',
      sid: 'sid-su-11',
    });
    expect(state.redirected).toContain('https://example.com/cb');
    expect(state.redirected).toContain('error=consent_required');
    expect(startInteraction).not.toHaveBeenCalled();
    expect(
      fastify.repositories.authorizationCodes.create
    ).not.toHaveBeenCalled();
  });

  it('prompt=none returns consent_required for a dynamic client still in its badge window', async () => {
    // The interactive path always re-shows consent for a freshly registered
    // dynamic client, even over a remembered grant; prompt=none must not be
    // the way around that.
    const freshDynamicClient = {
      ...CLIENT,
      clientId: 'app-fresh-dcr',
      provisionedByOperator: false,
      dynamicRegisteredAt: Date.now() - 60 * 1000,
    } as unknown as typeof CLIENT;
    const { fastify, state } = await run({
      client: freshDynamicClient,
      scope: 'email',
      priorConsent: ['email'],
      authTime: Date.now() - 1000,
      prompt: 'none',
      sid: 'sid-su-12',
    });
    // A self-registered client's redirect URI is not one the AS trusts
    // (RFC 9700 §4.11.2): the error is shown, with the way back, rather than
    // redirected to automatically.
    expect(state.redirected).toBeUndefined();
    expect(state.statusCode).toBe(400);
    expect(state.body as string).toContain('<code>consent_required</code>');
    expect(
      fastify.repositories.authorizationCodes.create
    ).not.toHaveBeenCalled();
  });

  it('prompt=none still mints when a stored grant covers an empty scope set', async () => {
    const { fastify, state } = await run({
      client: CLIENT,
      scope: '',
      priorConsent: ['email'],
      authTime: Date.now() - 1000,
      prompt: 'none',
      sid: 'sid-su-13',
    });
    expect(state.redirected).toContain('code=');
    expect(
      fastify.repositories.authorizationCodes.create
    ).toHaveBeenCalledOnce();
  });

  // ADR-015 Decision 11 (#845): an agent client always sees the consent
  // screen, which names it as an agent; a stored consent never skips it, and
  // prompt=none, which may show no screen, answers consent_required.
  describe('an agent client (ADR-015 Decision 11, #845)', () => {
    const AGENT = {
      ...CLIENT,
      clientId: 'app-agent',
      isAgent: true,
    } as unknown as typeof CLIENT;

    it('sends an agent to the consent screen even when a stored consent covers the request', async () => {
      const { fastify, state } = await run({
        client: AGENT,
        scope: 'email',
        priorConsent: ['email', 'read:foo'],
        authTime: Date.now() - 1000,
        sid: 'sid-agent-1',
      });
      expectConsent(state);
      expect(
        fastify.repositories.authorizationCodes.create
      ).not.toHaveBeenCalled();
    });

    it('answers prompt=none from an agent with consent_required and issues no code', async () => {
      for (const priorConsent of [['email', 'read:foo'], null]) {
        const { fastify, state } = await run({
          client: AGENT,
          scope: 'email',
          priorConsent,
          authTime: Date.now() - 1000,
          prompt: 'none',
          sid: `sid-agent-none-${priorConsent === null ? 'none' : 'covering'}`,
        });
        const location = new URL(state.redirected as string);
        expect(`${location.origin}${location.pathname}`).toBe(
          'https://example.com/cb'
        );
        expect(location.searchParams.get('error')).toBe('consent_required');
        expect(location.searchParams.get('code')).toBeNull();
        expect(location.searchParams.get('state')).toBe(BASE_QUERY.state);
        expect(
          fastify.repositories.authorizationCodes.create
        ).not.toHaveBeenCalled();
      }
    });

    it('still skips the screen for the same request from a client that is not an agent', async () => {
      const { fastify, state } = await run({
        client: { ...AGENT, isAgent: false } as unknown as typeof CLIENT,
        scope: 'email',
        priorConsent: ['email', 'read:foo'],
        authTime: Date.now() - 1000,
        prompt: 'none',
        sid: 'sid-agent-control',
      });
      expect(state.redirected).toContain('code=');
      expect(
        fastify.repositories.authorizationCodes.create
      ).toHaveBeenCalledOnce();
    });
  });

  // ADR-017 Decision 9 (#633): the administrative consent of an operator-
  // flagged first-party client, and the fresh login of a native profile.
  describe('a first-party client (ADR-017 Decision 9, #633)', () => {
    const PORTAL = {
      ...DANGEROUS_CLIENT,
      clientId: 'portal',
      tokenEndpointAuthMethod: 'private_key_jwt',
      firstPartyProfile: 'web_redirect',
      firstPartyPolicy: null,
      developerId: null,
      isAgent: false,
      metadata: null,
    } as unknown as typeof CLIENT;
    const NATIVE = {
      ...PORTAL,
      clientId: 'notes-backend',
      grantTypes: ['authorization_code', 'refresh_token'],
      firstPartyProfile: 'native_backend',
      firstPartyPolicy: {
        flows: ['login'],
        email_code_after_password: false,
        pkce_required: true,
      },
    } as unknown as typeof CLIENT;

    function administrativeEvents() {
      return emitUserEventMock.mock.calls.filter(
        ([, type]) => type === 'urn:qauth:event:consent.administrative:v1-rc.0'
      );
    }

    it('issues a code with no stored consent and audits the waiver once, in the code transaction', async () => {
      const { fastify, state } = await run({
        client: PORTAL,
        scope: 'read:foo email',
        priorConsent: null,
        authTime: Date.now() - 10 * MINUTE,
        sid: 'sid-fp-1',
      });
      expect(state.redirected).toContain('https://example.com/cb?code=');
      expect(
        fastify.repositories.authorizationCodes.create
      ).toHaveBeenCalledOnce();
      const [code, tx] = defined(
        (fastify.repositories.authorizationCodes.create as unknown as Mock).mock
          .calls[0]
      );
      // #958: the code records that the administrative consent let it through,
      // which the token endpoint reads to decide on a refresh family.
      expect(code).toMatchObject({ consentBasis: 'administrative' });
      expect(administrativeEvents()).toEqual([
        [
          expect.anything(),
          'urn:qauth:event:consent.administrative:v1-rc.0',
          {
            basis: 'web_redirect',
            scopes: ['read:foo', 'email'],
            path: '/oauth/authorize',
          },
          expect.objectContaining({
            userId: 'user-1',
            clientId: 'portal',
            actor: 'user',
            tx,
          }),
        ],
      ]);
      // The waiver needs no session freshness and no step-up event.
      expect(emitUserEventMock).not.toHaveBeenCalledWith(
        expect.anything(),
        'urn:qauth:event:step_up.required:v1-rc.0',
        expect.anything(),
        expect.anything()
      );
    });

    it('records the resource indicators the waiver covered', async () => {
      const { fastify, ctx, sessions } = makeFastify();
      await authorizeRoute(fastify);
      (
        fastify.repositories.oauthClients.findByClientId as unknown as Mock
      ).mockResolvedValue(PORTAL);
      (
        fastify.repositories.oauthConsents.findActive as unknown as Mock
      ).mockResolvedValue(undefined);
      const { cookie } = await sessions.signIn({
        sid: 'sid-fp-res',
        realmId: REALM.id,
        userId: 'user-1',
      });
      const { reply, state } = createReply();
      await defined(ctx.handler)(
        {
          query: {
            ...BASE_QUERY,
            client_id: 'portal',
            resource: ['https://rs.example/'],
          },
          url: '/oauth/authorize?client_id=portal&resource=https%3A%2F%2Frs.example%2F',
          headers: { cookie },
          ip: '127.0.0.1',
        },
        reply
      );
      expect(state.redirected).toContain('code=');
      expect(administrativeEvents()).toEqual([
        [
          expect.anything(),
          'urn:qauth:event:consent.administrative:v1-rc.0',
          {
            basis: 'web_redirect',
            scopes: ['email'],
            resources: ['https://rs.example/'],
            path: '/oauth/authorize',
          },
          expect.anything(),
        ],
      ]);
    });

    it('shows the consent screen for a dangerous scope, even under a covering stored consent', async () => {
      for (const priorConsent of [null, ['read:foo', 'write:foo', 'email']]) {
        const { fastify, state } = await run({
          client: PORTAL,
          scope: 'read:foo write:foo',
          priorConsent,
          // Fresh, so the dangerous scope's own login requirement is met.
          authTime: Date.now() - 1000,
          sid: `sid-fp-danger-${priorConsent === null ? 'none' : 'covering'}`,
        });
        expectConsent(state);
        expect(
          fastify.repositories.authorizationCodes.create
        ).not.toHaveBeenCalled();
        expect(administrativeEvents()).toEqual([]);
        emitUserEventMock.mockClear();
      }
    });

    it('shows the consent screen under prompt=consent', async () => {
      const { fastify, state } = await run({
        client: PORTAL,
        scope: 'email',
        priorConsent: null,
        authTime: Date.now() - 1000,
        prompt: 'consent',
        sid: 'sid-fp-consent',
      });
      expectConsent(state);
      expect(
        fastify.repositories.authorizationCodes.create
      ).not.toHaveBeenCalled();
      expect(administrativeEvents()).toEqual([]);
    });

    it('answers prompt=none with a code when the waiver covers the request', async () => {
      const { fastify, state } = await run({
        client: PORTAL,
        scope: 'email',
        priorConsent: null,
        authTime: Date.now() - 10 * MINUTE,
        prompt: 'none',
        sid: 'sid-fp-none',
      });
      expect(state.redirected).toContain('code=');
      expect(
        fastify.repositories.authorizationCodes.create
      ).toHaveBeenCalledOnce();
      expect(administrativeEvents()).toHaveLength(1);
    });

    it('answers prompt=none with consent_required for a dangerous scope', async () => {
      const { state } = await run({
        client: PORTAL,
        scope: 'write:foo',
        priorConsent: ['write:foo'],
        authTime: Date.now() - 1000,
        prompt: 'none',
        sid: 'sid-fp-none-danger',
      });
      expect(
        new URL(state.redirected as string).searchParams.get('error')
      ).toBe('consent_required');
    });

    it('grants no waiver to a row the profile resolver refuses: the stored-consent rule applies', async () => {
      const refused = {
        ...PORTAL,
        developerId: 'dev-1',
      } as unknown as typeof CLIENT;
      const { fastify, state } = await run({
        client: refused,
        scope: 'email',
        priorConsent: null,
        authTime: Date.now() - 1000,
        sid: 'sid-fp-refused',
      });
      expectConsent(state);
      expect(
        fastify.repositories.authorizationCodes.create
      ).not.toHaveBeenCalled();
    });

    it('sends a native_backend client with a live session and no prompt to the login page', async () => {
      const { fastify, state } = await run({
        client: NATIVE,
        scope: 'email',
        priorConsent: ['email'],
        authTime: Date.now() - 10 * MINUTE,
        sid: 'sid-native-1',
      });
      expectSignIn(state);
      expect(
        fastify.repositories.authorizationCodes.create
      ).not.toHaveBeenCalled();
      expect(emitUserEventMock).toHaveBeenCalledWith(
        expect.anything(),
        'urn:qauth:event:step_up.required:v1-rc.0',
        {
          reason: 'native_profile_login_required',
          elevatedScopes: [],
          dangerousScopes: [],
        },
        expect.objectContaining({ actor: 'user', clientId: 'notes-backend' })
      );
    });

    it('treats every request of a native_backend client as prompt=login, whatever it says', async () => {
      for (const prompt of ['consent', 'login']) {
        const { state } = await run({
          client: NATIVE,
          scope: 'email',
          priorConsent: null,
          authTime: Date.now() - 10 * MINUTE,
          prompt,
          sid: `sid-native-${prompt}`,
        });
        expectSignIn(state);
      }
    });

    it('answers prompt=none from a native_backend client with login_required, however fresh the session', async () => {
      for (const authTime of [Date.now() - 10 * MINUTE, Date.now() - 1000]) {
        const { fastify, state } = await run({
          client: NATIVE,
          scope: 'email',
          priorConsent: ['email'],
          authTime,
          prompt: 'none',
          sid: `sid-native-none-${authTime}`,
        });
        const location = new URL(state.redirected as string);
        expect(`${location.origin}${location.pathname}`).toBe(
          'https://example.com/cb'
        );
        expect(location.searchParams.get('error')).toBe('login_required');
        expect(location.searchParams.get('code')).toBeNull();
        expect(
          fastify.repositories.authorizationCodes.create
        ).not.toHaveBeenCalled();
        expect(emitUserEventMock).toHaveBeenCalledWith(
          expect.anything(),
          'urn:qauth:event:step_up.required:v1-rc.0',
          expect.objectContaining({
            reason: 'native_profile_login_required',
            error: 'login_required',
          }),
          expect.anything()
        );
        emitUserEventMock.mockClear();
      }
    });

    it('shows a native_backend client the consent screen under prompt=consent, after a fresh login', async () => {
      // The reviewer's case: rewriting prompt=consent into prompt=login lost
      // the consent request, and the waiver issued a code.
      const { fastify, state } = await run({
        client: NATIVE,
        scope: 'email',
        priorConsent: ['email'],
        authTime: Date.now() - 1000,
        prompt: 'consent',
        sid: 'sid-native-consent-fresh',
      });
      expectConsent(state);
      expect(
        fastify.repositories.authorizationCodes.create
      ).not.toHaveBeenCalled();
      expect(administrativeEvents()).toEqual([]);
    });

    it("completes a native_backend client's leg right after the login, under the waiver", async () => {
      const { fastify, state } = await run({
        client: NATIVE,
        scope: 'email',
        priorConsent: null,
        authTime: Date.now() - 1000,
        sid: 'sid-native-fresh',
      });
      expect(state.redirected).toContain('code=');
      expect(
        fastify.repositories.authorizationCodes.create
      ).toHaveBeenCalledOnce();
      expect(administrativeEvents()).toEqual([
        [
          expect.anything(),
          'urn:qauth:event:consent.administrative:v1-rc.0',
          {
            basis: 'native_backend',
            scopes: ['email'],
            path: '/oauth/authorize',
          },
          expect.anything(),
        ],
      ]);
    });
  });
});

describe('GET /oauth/authorize — the retired Bearer path (#524)', () => {
  // The legacy Bearer path authenticated the user from the developer portal's
  // token, with no sign-in and no consent screen. It is gone: a request that
  // carries only an `Authorization` header is a request without a session.
  async function runWithOnlyABearerToken(query: Record<string, unknown> = {}) {
    const { fastify, ctx } = makeFastify();
    await authorizeRoute(fastify);
    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue(CLIENT);
    (
      fastify.repositories.oauthConsents.findActive as unknown as Mock
    ).mockResolvedValue({
      scopes: ['openid', 'email'],
      revokedAt: null,
    });
    (fastify.jwtUtils.extractFromHeader as unknown as Mock).mockReturnValue(
      'bearer.token'
    );
    (fastify.jwtUtils.verifyAccessToken as unknown as Mock).mockResolvedValue({
      sub: BEARER_USER,
      clientId: 'system',
      aud: 'urn:qauth:aud:developer:v1-rc.1',
    });
    const { reply, state } = createReply();
    await defined(ctx.handler)(
      {
        query: { ...BASE_QUERY, scope: 'openid email', ...query },
        url: '/oauth/authorize?response_type=code&client_id=app-123&scope=openid%20email',
        headers: { authorization: 'Bearer bearer.token' },
        ip: '127.0.0.1',
      },
      reply
    );
    return { fastify, state };
  }

  it('sends a request with only a Bearer token to sign in, and reads no token', async () => {
    const { fastify, state } = await runWithOnlyABearerToken();

    expectSignIn(state);
    expect(fastify.jwtUtils.verifyAccessToken).not.toHaveBeenCalled();
    expect(
      fastify.repositories.authorizationCodes.create
    ).not.toHaveBeenCalled();
  });

  it('answers prompt=none with only a Bearer token with login_required, as without a session', async () => {
    const { fastify, state } = await runWithOnlyABearerToken({
      prompt: 'none',
    });

    const location = new URL(state.redirected as string);
    expect(location.searchParams.get('error')).toBe('login_required');
    expect(fastify.jwtUtils.verifyAccessToken).not.toHaveBeenCalled();
    expect(
      fastify.repositories.authorizationCodes.create
    ).not.toHaveBeenCalled();
  });
});

describe('GET /oauth/authorize — disabled user', () => {
  // A session established before the account was disabled must not yield a
  // code: the session is ended and the person asked to sign in.
  it('sends a session whose user has been disabled back to sign in', async () => {
    const { fastify, ctx, sessions } = makeFastify();
    await authorizeRoute(fastify);
    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue(CLIENT);
    (
      fastify.repositories.oauthConsents.findActive as unknown as Mock
    ).mockResolvedValue({
      id: 'consent-1',
      scopes: ['email'],
    });
    (fastify.jwtUtils.extractFromHeader as unknown as Mock).mockReturnValue(
      null
    );
    (fastify.repositories.users.findById as unknown as Mock).mockResolvedValue({
      id: 'user-1',
      enabled: false,
    });
    const { cookie } = await sessions.signIn({
      sid: 'sid-1',
      realmId: REALM.id,
      userId: 'user-1',
    });

    const handler = ctx.handler;
    if (!handler) throw new Error('Handler missing');
    const { reply, state } = createReply();
    await handler(
      {
        query: BASE_QUERY,
        url: '/oauth/authorize?response_type=code&client_id=app-123&scope=email',
        headers: { cookie },
        ip: '127.0.0.1',
      },
      reply
    );

    expectSignIn(state);
    expect(sessions.service.revoke).toHaveBeenCalledWith({
      realmId: REALM.id,
      sid: 'sid-1',
      reason: 'account_disabled',
      actor: { type: 'system' },
      userId: 'user-1',
    });
    expect(sessions.service.sessions.has('sid-1')).toBe(false);
    expect(state.headers['Set-Cookie']).toContain('Max-Age=0');
    expect(
      fastify.repositories.authorizationCodes.create
    ).not.toHaveBeenCalled();
  });
});

describe('GET /oauth/authorize — environment localhost redirect gate (ADR-008 §5, #197)', () => {
  // A client that has registered an http://localhost redirect (exact-matched).
  const LOCALHOST_CLIENT = {
    ...CLIENT,
    redirectUris: ['http://localhost:3000/cb'],
  };
  const LOCALHOST_QUERY = {
    ...BASE_QUERY,
    redirect_uri: 'http://localhost:3000/cb',
  };

  async function run(realmEnv: string, clientEnv: string) {
    const { fastify, ctx } = makeFastify();
    await authorizeRoute(fastify);
    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue({
      ...LOCALHOST_CLIENT,
      environment: clientEnv,
    });
    (fastify.jwtUtils.extractFromHeader as unknown as Mock).mockReturnValue(
      null
    );

    const { reply, state } = createReply();
    return {
      fastify,
      state,
      call: () =>
        defined(ctx.handler)(
          {
            query: LOCALHOST_QUERY,
            url: '/oauth/authorize?response_type=code&client_id=app-123',
            headers: {},
            ip: '127.0.0.1',
            realm: testRealm({
              id: 'realm-1',
              maxEnvironmentLaxity:
                realmEnv as RealmRow['maxEnvironmentLaxity'],
            }),
          },
          reply
        ),
    };
  }

  // ADR-008 (revised): http://localhost (loopback) redirects are the RFC 8252
  // standard for native / CLI clients (incl. MCP clients). They pass the gate
  // whenever PKCE is enforced — true for staging/production — so loopback +
  // PKCE works against a production AS. "Passing the gate" means the request
  // is not rejected and flows on to the unauthenticated login redirect (these
  // requests carry no session).
  it('production realm/client PERMITS http://localhost (PKCE enforced — RFC 8252)', async () => {
    const { state, call } = await run('production', 'production');
    await call();
    expectSignIn(state);
  });

  it('staging client PERMITS http://localhost (PKCE enforced)', async () => {
    const { state, call } = await run('staging', 'staging');
    await call();
    expectSignIn(state);
  });

  it('an UNSET environment fails safe to production, which PERMITS http://localhost (PKCE enforced)', async () => {
    const { state, call } = await run('bogus', 'also-bogus');
    await call();
    expectSignIn(state);
  });

  it('development realm/client PERMITS http://localhost (passes the gate, proceeds to login)', async () => {
    const { state, call } = await run('development', 'development');
    // Not rejected by the gate — flows on to the unauthenticated login redirect
    // (the request carries no session), proving the localhost URI was allowed.
    await call();
    expectSignIn(state);
  });

  it('a production realm caps a development client but still PERMITS http://localhost (PKCE enforced)', async () => {
    const { state, call } = await run('production', 'development');
    await call();
    expectSignIn(state);
  });
});

describe('GET /oauth/authorize — loopback redirect on any port (RFC 8252 §7.3, #414)', () => {
  // A logged-in user with standing consent, so a matching request issues a
  // code straight away: the test sees both the stored redirect_uri and the
  // Location header.
  async function authorize(registered: string[], redirectUri: string) {
    const { fastify, ctx, sessions } = makeFastify();
    await authorizeRoute(fastify);
    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue({
      ...CLIENT,
      redirectUris: registered,
    });
    (fastify.jwtUtils.extractFromHeader as unknown as Mock).mockReturnValue(
      null
    );
    (
      fastify.repositories.oauthConsents.findActive as unknown as Mock
    ).mockResolvedValue({
      scopes: ['email'],
      revokedAt: null,
    });
    const { cookie } = await sessions.signIn({
      sid: 'sid-loopback',
      realmId: REALM.id,
      userId: 'user-1',
    });

    const { reply, state } = createReply();
    const call = () =>
      defined(ctx.handler)(
        {
          query: { ...BASE_QUERY, redirect_uri: redirectUri },
          url: '/oauth/authorize?response_type=code&client_id=app-123&scope=email',
          headers: { cookie },
          ip: '127.0.0.1',
        },
        reply
      );
    return { fastify, state, call };
  }

  it.each([
    ['http://127.0.0.1/callback', 'http://127.0.0.1:53817/callback'],
    ['http://[::1]/callback', 'http://[::1]:53817/callback'],
    ['http://localhost/callback', 'http://localhost:53817/callback'],
    ['http://127.0.0.1:8080/callback', 'http://127.0.0.1:53817/callback'],
  ])(
    'registered %s accepts %s, binds the code to it and redirects to that port',
    async (registered, requested) => {
      const { fastify, state, call } = await authorize([registered], requested);
      await call();

      expect(
        fastify.repositories.authorizationCodes.create
      ).toHaveBeenCalledWith(
        expect.objectContaining({ redirectUri: requested }),
        // The transaction the consent was re-read and locked in.
        expect.anything()
      );
      expect(state.redirected?.startsWith(`${requested}?`)).toBe(true);
      expect(
        new URL(defined(state.redirected)).searchParams.get('code')
      ).toBeTruthy();
    }
  );

  it.each([
    ['a different path', 'http://127.0.0.1:53817/other'],
    ['a different host', 'http://127.0.0.2:53817/callback'],
    ['a different loopback literal', 'http://localhost:53817/callback'],
    ['a different scheme', 'https://127.0.0.1:53817/callback'],
    ['an added query', 'http://127.0.0.1:53817/callback?x=1'],
    ['userinfo host confusion', 'http://127.0.0.1:53817@evil.example/callback'],
  ])(
    'rejects %s on a registered loopback redirect',
    async (_label, requested) => {
      const { fastify, state, call } = await authorize(
        ['http://127.0.0.1/callback'],
        requested
      );
      await expect(call()).rejects.toBeInstanceOf(InvalidRequestError);
      expect(
        fastify.repositories.authorizationCodes.create
      ).not.toHaveBeenCalled();
      expect(state.redirected).toBeUndefined();
      expect(emitUserEventMock).toHaveBeenCalledWith(
        expect.anything(),
        'urn:qauth:event:authorization.failed:v1-rc.0',
        { error: 'invalid_request', reason: 'redirect_uri_not_registered' },
        expect.anything()
      );
    }
  );

  it.each([
    ['https', 'https://app.example.com/cb', 'https://app.example.com:8443/cb'],
    ['https loopback', 'https://127.0.0.1/cb', 'https://127.0.0.1:8443/cb'],
    [
      'a custom scheme',
      'com.example.app://localhost/cb',
      'com.example.app://localhost:1234/cb',
    ],
  ])(
    'keeps exact matching, port included, for %s',
    async (_label, registered, requested) => {
      const { fastify, call } = await authorize([registered], requested);
      await expect(call()).rejects.toBeInstanceOf(InvalidRequestError);
      expect(
        fastify.repositories.authorizationCodes.create
      ).not.toHaveBeenCalled();
      expect(emitUserEventMock).toHaveBeenCalledWith(
        expect.anything(),
        'urn:qauth:event:authorization.failed:v1-rc.0',
        { error: 'invalid_request', reason: 'redirect_uri_not_registered' },
        expect.anything()
      );
    }
  );
});

describe("GET /oauth/authorize — the realm's error page for a refusal it cannot redirect (#708)", () => {
  const ERROR_PAGE = '/ui/error';

  /** Run the route for `client` (none: an unknown `client_id`) with `query` over {@link BASE_QUERY}. */
  async function run(options: {
    client?: Record<string, unknown>;
    query?: Record<string, string>;
    errorPage?: string | null;
  }) {
    const { fastify, ctx } = makeFastify();
    // DPoP on, so a malformed `dpop_jkt` is refused (RFC 9449 §10).
    (fastify as unknown as { dpop: unknown }).dpop = {
      algorithms: ['ES256'],
      verifyRequest: vi.fn(),
    };
    (fastify as unknown as { policyStore: unknown }).policyStore =
      testPolicyStore(
        {},
        {
          ceremonyApp: {
            errorPage:
              options.errorPage === undefined ? ERROR_PAGE : options.errorPage,
          },
        }
      );
    await authorizeRoute(fastify);
    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue(options.client);
    (fastify.jwtUtils.extractFromHeader as unknown as Mock).mockReturnValue(
      null
    );
    const { reply, state } = createReply();
    const query = { ...BASE_QUERY, ...options.query };
    const outcome = await defined(ctx.handler)(
      {
        id: 'req-708',
        query,
        url: `/oauth/authorize?${new URLSearchParams(query).toString()}`,
        headers: {},
        ip: '127.0.0.1',
      },
      reply
    ).catch((err: unknown) => ({ thrown: err }));
    return { fastify, state, outcome };
  }

  /** The error page's query the route sent the browser to: never the client. */
  function errorPageQuery(
    state: ReturnType<typeof createReply>['state']
  ): [string, string][] {
    expect(state.statusCode).toBe(303);
    expect(state.headers['Cache-Control']).toBe('no-store');
    const location = new URL(String(state.redirected));
    expect(location.pathname).toBe(ERROR_PAGE);
    expect(location.hostname).not.toBe('example.com');
    return [...location.searchParams];
  }

  it.each([
    ['an unknown client_id', undefined],
    ['a disabled client', { ...CLIENT, enabled: false }],
    ['a client the operator suspended', { ...CLIENT, suspended: true }],
    [
      'a client not registered for the code grant',
      { ...CLIENT, grantTypes: ['client_credentials'] },
    ],
    [
      'a client not registered for response_type=code',
      { ...CLIENT, responseTypes: [] },
    ],
  ])(
    "sends %s to it as the client's fault, and never to the client",
    async (_label, client) => {
      const { fastify, state } = await run({ client });

      expect(errorPageQuery(state)).toEqual([
        ['code', 'authorization_refused'],
        ['trace_id', 'req-708'],
        ['reason', 'client'],
      ]);
      expect(
        fastify.repositories.authorizationCodes.create
      ).not.toHaveBeenCalled();
    }
  );

  it.each([
    ['a redirect_uri the client did not register', 'https://evil.example/cb'],
    ['a redirect_uri with an added query', 'https://example.com/cb?x=1'],
  ])(
    "sends %s to it as the request's fault, naming no URI",
    async (_label, redirectUri) => {
      const { state } = await run({
        client: CLIENT,
        query: { redirect_uri: redirectUri },
      });

      expect(errorPageQuery(state)).toEqual([
        ['code', 'authorization_refused'],
        ['trace_id', 'req-708'],
        ['reason', 'request'],
      ]);
      expect(String(state.redirected)).not.toContain('evil.example');
      expect(String(state.redirected)).not.toContain('xyz');
    }
  );

  it('answers in place, as before, in a realm that names no error page', async () => {
    const { state, outcome } = await run({
      client: undefined,
      errorPage: null,
    });

    expect((outcome as { thrown: unknown }).thrown).toBeInstanceOf(
      InvalidRequestError
    );
    expect(state.redirected).toBeUndefined();
  });

  it('still sends an error it may redirect back to the client', async () => {
    // A malformed `dpop_jkt` is refused by the same checks, after the client and its redirect URI.
    const { state } = await run({
      client: CLIENT,
      query: { dpop_jkt: 'not a thumbprint' },
    });

    expect(state.redirected?.startsWith('https://example.com/cb?')).toBe(true);
    expect(state.redirected).toContain('error=invalid_request');
  });
});

describe('GET /oauth/authorize — RFC 9207 §2 `iss` on every authorization response (#282)', () => {
  // The issuer of the realm this suite's requests are resolved to (REALM),
  // the `iss` of the tokens the realm signs (#491).
  const RAW_ISSUER = 'https://auth.example.com';

  /**
   * The value discovery publishes as `issuer`. Every assertion below compares
   * the redirect's `iss` against THIS rather than a hard-coded literal: the
   * acceptance criterion is byte-equality between the two documents, so the
   * test must break if either side starts shaping the issuer differently.
   */
  function discoveryIssuer(raw: string): string {
    return buildAuthorizationServerMetadata({ issuer: raw })[
      'issuer'
    ] as string;
  }

  /** The `iss` a redirect actually carried, percent-decoded as a client reads it. */
  function issOf(redirected: string | undefined): string | null {
    expect(redirected).toBeDefined();
    return new URL(redirected as string).searchParams.get('iss');
  }

  interface RunOptions {
    client?: Record<string, unknown>;
    query?: Record<string, unknown>;
    /** Browser session (default: fresh, valid). `null` drops the cookie entirely. */
    session?: { authTime?: number } | null;
    /** Prior consent used to reach the consent-skip / code-issuance path. */
    consent?: Record<string, unknown> | null;
    /**
     * The issuer of the request's realm, to prove `iss` tracks the realm row
     * verbatim (#490).
     */
    realmIssuer?: string;
  }

  async function run(opts: RunOptions = {}) {
    const { fastify, ctx, sessions } = makeFastify();
    await authorizeRoute(fastify);
    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue(opts.client ?? CLIENT);
    (
      fastify.repositories.oauthConsents.findActive as unknown as Mock
    ).mockResolvedValue(
      opts.consent === undefined
        ? { scopes: ['email', 'read:foo'], revokedAt: null }
        : opts.consent
    );

    const headers: Record<string, string> = {};
    if (opts.session !== null) {
      const { cookie } = await sessions.signIn({
        realmId: REALM.id,
        userId: 'user-1',
        ...opts.session,
      });
      headers['cookie'] = cookie;
    }

    const query = { ...BASE_QUERY, ...opts.query };
    const { reply, state } = createReply();
    await defined(ctx.handler)(
      {
        query,
        url: `/oauth/authorize?response_type=code&client_id=${query.client_id}&scope=${encodeURIComponent(String(query.scope))}`,
        headers,
        ip: '127.0.0.1',
        ...(opts.realmIssuer === undefined
          ? {}
          : { realm: testRealm({ id: REALM.id, issuer: opts.realmIssuer }) }),
      },
      reply
    );
    return { fastify, state };
  }

  it('success response carries `iss` alongside the code (RFC 9207 §2)', async () => {
    const { fastify, state } = await run();
    expect(
      fastify.repositories.authorizationCodes.create
    ).toHaveBeenCalledOnce();
    expect(state.redirected).toContain('code=');
    expect(issOf(state.redirected)).toBe(discoveryIssuer(RAW_ISSUER));
  });

  // RFC 9700 §4.11.2: these three run before any user interaction and no
  // working flow depends on the redirect, so a client that may not use this
  // endpoint is answered with a 400 and never redirected — for every client,
  // since DCR alone can register one that fails them, with any redirect URI.
  it.each([
    ['client disabled', { enabled: false }],
    // ANT-2026-DR5XI3LV: an operator's suspension, whatever `enabled` says.
    ['client suspended by the operator', { enabled: true, suspended: true }],
    ['grant type not allowed', { grantTypes: ['client_credentials'] }],
    ['response type not allowed', { responseTypes: [] }],
  ])(
    'unauthorized_client (%s) is a 400, never a redirect',
    async (_label, override) => {
      for (const client of [
        { ...CLIENT, ...override },
        {
          ...CLIENT,
          ...override,
          provisionedByOperator: false,
          dynamicRegisteredAt: Date.now() - 400 * 24 * 60 * 60 * 1000,
        },
      ]) {
        await expect(run({ client })).rejects.toMatchObject({
          message: 'unauthorized_client',
          statusCode: 400,
        });
      }
    }
  );

  it('invalid_scope (agent scope-mode cap exceeded) carries `iss`', async () => {
    const { state } = await run({
      client: {
        ...CLIENT,
        clientId: 'agent-ro',
        scopes: ['agent:readonly', 'agent:exec', 'email'],
        isAgent: true,
        maxAgentMode: 'readonly',
      },
      query: { client_id: 'agent-ro', scope: 'agent:exec' },
      consent: {
        scopes: ['agent:readonly', 'agent:exec', 'email'],
        revokedAt: null,
      },
    });
    expect(state.redirected).toContain('error=invalid_scope');
    expect(issOf(state.redirected)).toBe(discoveryIssuer(RAW_ISSUER));
  });

  it('prompt=none interaction_required-class errors carry `iss` (OIDC Core §3.1.2.1 path)', async () => {
    // A dangerous scope on a stale session would normally ask for a sign-in;
    // prompt=none converts that into a bare error redirect, which is still an
    // authorization response and so still needs the mix-up defence.
    const { state } = await run({
      client: {
        ...CLIENT,
        clientId: 'app-danger',
        scopes: ['read:foo', 'write:foo', 'email'],
      },
      query: { client_id: 'app-danger', scope: 'write:foo', prompt: 'none' },
      session: { authTime: Date.now() - 1_200_000 },
      consent: { scopes: ['read:foo', 'write:foo', 'email'], revokedAt: null },
    });
    expect(state.redirected).toContain('error=login_required');
    expect(issOf(state.redirected)).toBe(discoveryIssuer(RAW_ISSUER));
  });

  it('emits `iss` VERBATIM — a mixed-case issuer with a port and a path matches discovery byte for byte', async () => {
    // Guards the acceptance criterion directly: whatever shaping discovery
    // applies (trailing-slash strip and nothing else), the redirect applies the
    // same. `new URL(...)` would have lower-cased the host and dropped :443.
    // The realm row holds the issuer without a trailing slash (a CHECK refuses
    // one), the form discovery publishes.
    const RAW = 'https://Auth.EXAMPLE.com:8443/idp';
    const { state } = await run({ realmIssuer: RAW });
    expect(state.redirected).toContain('code=');
    expect(discoveryIssuer(RAW)).toBe(RAW);
    expect(issOf(state.redirected)).toBe(discoveryIssuer(RAW));
  });

  it("emits the request realm's issuer, not JWT_ISSUER (ADR-019 Decision 1, #490)", async () => {
    const { state } = await run({ realmIssuer: 'https://b.example.com' });
    expect(state.redirected).toContain('code=');
    expect(issOf(state.redirected)).toBe('https://b.example.com');
  });

  it('does NOT attach `iss` to the redirect to the ceremony page (it is no authorization response)', async () => {
    // The ceremony page (#628) is a same-origin UI hop, not an RFC 6749
    // §4.1.2 response to the client: `iss` there would be meaningless noise.
    const { state } = await run({ session: null });
    expectSignIn(state);
    expect(state.redirected).not.toContain('iss=');
  });
});

/**
 * RFC 9700 §4.11.2 ("Authorization Server as Open Redirector"): the AS may
 * redirect automatically only to a redirect URI it trusts. Only a client an
 * operator provisioned carries that trust (`provisioned_by_operator`,
 * ANT-2026-O8U3P920). A client created through open Dynamic Client
 * Registration, materialised from a CIMD document, or created by a
 * self-registered developer through `POST /api/clients` registered its
 * redirect URI itself; an exact match against that registration says nothing
 * about where the URI leads. Error responses that would leave the issuer with
 * no QAuth page shown are therefore shown on the issuer, with the way back,
 * for such a client — at any age. Operator-provisioned clients keep the
 * automatic redirect OpenID Connect requires.
 */
describe('GET /oauth/authorize — error responses for clients no operator provisioned (RFC 9700 §4.11.2)', () => {
  const ATTACKER_CB = 'https://login-qauth.attacker.example/sign-in';
  const DCR_CLIENT = {
    ...CLIENT,
    clientId: 'dcr-client',
    redirectUris: [ATTACKER_CB],
    provisionedByOperator: false,
    // Long past DYNAMIC_CLIENT_BADGE_DAYS: who registered it has not changed.
    dynamicRegisteredAt: Date.now() - 400 * 24 * 60 * 60 * 1000,
    metadata: { registrationType: 'dynamic' },
  };
  // What `POST /api/clients` writes for an account anyone can open: no DCR or
  // CIMD marker at all, which the earlier rule read as trusted.
  const DEVELOPER_CLIENT = {
    ...CLIENT,
    clientId: '0190a000-0000-7000-8000-0000000000d1',
    redirectUris: [ATTACKER_CB],
    provisionedByOperator: false,
    developerId: '0190a000-0000-7000-8000-00000000000a',
    dynamicRegisteredAt: null,
    metadata: null,
  };
  // A CIMD client is covered in the CIMD suite above, which resolves a real
  // document through the (mocked) network layer.

  async function run(
    client: Record<string, unknown>,
    opts: {
      prompt?: string;
      session?: boolean;
      scope?: string;
      consent?: unknown;
    } = {}
  ) {
    const { fastify, ctx, sessions } = makeFastify();
    await authorizeRoute(fastify);
    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue(client);
    (fastify.jwtUtils.extractFromHeader as unknown as Mock).mockReturnValue(
      null
    );
    (
      fastify.repositories.oauthConsents.findActive as unknown as Mock
    ).mockResolvedValue(opts.consent);
    const headers: Record<string, string> = {};
    if (opts.session) {
      const { cookie } = await sessions.signIn({
        sid: 'sid-untrusted',
        realmId: REALM.id,
        userId: 'user-1',
      });
      headers['cookie'] = cookie;
    }
    const query = {
      ...BASE_QUERY,
      client_id: client['clientId'],
      redirect_uri: (client['redirectUris'] as string[])[0],
      scope: opts.scope ?? 'email',
      ...(opts.prompt ? { prompt: opts.prompt } : {}),
    };
    const { reply, state } = createReply();
    await defined(ctx.handler)(
      {
        query,
        url: '/oauth/authorize?response_type=code',
        headers,
        ip: '127.0.0.1',
      },
      reply
    );
    return { fastify, state };
  }

  function expectShownNotRedirected(
    state: { statusCode?: number; redirected?: string; body?: unknown },
    error: string
  ) {
    expect(state.redirected).toBeUndefined();
    expect(state.statusCode).toBe(400);
    const body = state.body as string;
    expect(body).toContain(`<code>${error}</code>`);
    expect(body).toContain('login-qauth.attacker.example');
  }

  it('prompt=none with no session: a dynamically registered client gets login_required on the issuer, not a 302', async () => {
    const { state } = await run(DCR_CLIENT, { prompt: 'none' });
    expectShownNotRedirected(state, 'login_required');
  });

  it('prompt=none with no session: a client a developer created through POST /api/clients gets login_required on the issuer, not a 302', async () => {
    const { state } = await run(DEVELOPER_CLIENT, { prompt: 'none' });
    expectShownNotRedirected(state, 'login_required');
  });

  it('prompt=none with a session but no consent: a developer-created client gets consent_required on the issuer', async () => {
    const { state } = await run(DEVELOPER_CLIENT, {
      prompt: 'none',
      session: true,
    });
    expectShownNotRedirected(state, 'consent_required');
  });

  it('a client with no provisioning marker at all is not trusted (fail closed)', async () => {
    const { provisionedByOperator: _omitted, ...unmarked } = CLIENT;
    const { state } = await run(
      { ...unmarked, redirectUris: [ATTACKER_CB] } as Record<string, unknown>,
      { prompt: 'none' }
    );
    expectShownNotRedirected(state, 'login_required');
  });

  it('prompt=none with no session: an operator-provisioned client keeps the OIDC redirect', async () => {
    const { state } = await run(CLIENT, { prompt: 'none' });
    expect(state.statusCode).toBe(302);
    expect(state.redirected).toContain('https://example.com/cb');
    expect(state.redirected).toContain('error=login_required');
    // No user is signed in: the requesting client is the actor.
    expect(emitUserEventMock).toHaveBeenCalledWith(
      expect.anything(),
      'urn:qauth:event:step_up.required:v1-rc.0',
      { reason: 'prompt_none_no_session', error: 'login_required' },
      { realmId: 'realm-1', clientId: CLIENT.clientId, actor: 'client' }
    );
  });

  it('prompt=none with a session but no consent: consent_required is shown, not redirected', async () => {
    const { state } = await run(DCR_CLIENT, { prompt: 'none', session: true });
    expectShownNotRedirected(state, 'consent_required');
  });

  it('agent scope-mode refusal with a session: invalid_scope is shown, not redirected', async () => {
    const { fastify, state } = await run(
      { ...DCR_CLIENT, scopes: ['agent:exec', 'email'] },
      { session: true, scope: 'agent:exec' }
    );
    expectShownNotRedirected(state, 'invalid_scope');
    expect(
      fastify.repositories.authorizationCodes.create
    ).not.toHaveBeenCalled();
  });

  it('the interactive path is unchanged: no session goes to the login page', async () => {
    const { state } = await run(DCR_CLIENT);
    expectSignIn(state);
  });
});

/**
 * Regression suite for qauth-labs/qauth#316 — long opaque `state` / `nonce`.
 *
 * `state` and `nonce` are opaque, client-owned params: RFC 6749 §4.1.1 and OIDC
 * Core place NO length limit on them and they are round-tripped to the client
 * verbatim. QAuth capped them at 255 in THREE independent places, so fixing one
 * only moved the failure to the next step of the SAME flow:
 *
 *   1. this route's `authorizeQuerySchema` (400 "querystring/state Too big")
 *   2. the consent form's mirror of it (400 "body/state Too big"); the
 *      interaction holds the request whole, so no form carries it now
 *   3. `authorization_codes.state`/`.nonce` varchar(255) (500 at code-mint)
 *      — covered in libs/infra/db repositories.integration.test.ts, since this
 *        harness mocks the repositories and therefore cannot observe the DDL.
 *
 * The bug was INTERMITTENT: Cursor's MCP client base64url-encodes workspace
 * context into `state`, which lands ~275 chars with a workspace open but under
 * 255 with an empty window. LONG_STATE below reproduces the over-cap shape.
 */
describe('GET /oauth/authorize — long opaque state/nonce (#316)', () => {
  /**
   * A realistic Cursor-shaped `state`: base64url of a JSON blob carrying
   * workspace + attempt context. 282 chars — comfortably over the old 255 cap
   * and comfortably under OAUTH_OPAQUE_PARAM_MAX_LENGTH.
   */
  const LONG_STATE = Buffer.from(
    JSON.stringify({
      id: 7,
      owner: { workspaceId: '9f2c1ab47de35608b1e4c7a09d5f3e21' },
      attemptId: '3f6c2b18-9d47-4e5a-b0c1-7e2f8a4d9b63',
      surface: 'mcp_process',
      redirect: 'cursor://anysphere.cursor-mcp/oauth/user-qauth/callback',
    })
  ).toString('base64url');

  /** A long OIDC `nonce`, same over-255 territory, different value. */
  const LONG_NONCE = 'n'.repeat(300);

  /** Drive the authorize handler with an existing consent so a code is minted. */
  async function mintWith(query: Record<string, unknown>) {
    const { fastify, ctx, sessions } = makeFastify();
    await authorizeRoute(fastify);
    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue(CLIENT);
    (fastify.jwtUtils.extractFromHeader as unknown as Mock).mockReturnValue(
      null
    );
    (
      fastify.repositories.oauthConsents.findActive as unknown as Mock
    ).mockResolvedValue({
      scopes: ['email', 'read:foo'],
      revokedAt: null,
    });
    const { cookie } = await sessions.signIn({
      sid: 'sid-316',
      realmId: REALM.id,
      userId: 'user-1',
    });

    const { reply, state } = createReply();
    await defined(ctx.handler)(
      {
        query,
        url: '/oauth/authorize?response_type=code&client_id=app-123&scope=email',
        headers: { cookie },
        ip: '127.0.0.1',
      },
      reply
    );
    return { fastify, state };
  }

  it('the fixture state is genuinely over the old 255-char cap', () => {
    // Guards the guard: if LONG_STATE ever shrank under 255 this whole suite
    // would pass vacuously against a reintroduced varchar(255).
    expect(LONG_STATE.length).toBeGreaterThan(255);
    expect(LONG_STATE.length).toBeLessThan(OAUTH_OPAQUE_PARAM_MAX_LENGTH);
  });

  it('site 1: authorizeQuerySchema accepts a ~280-char state and a 300-char nonce', () => {
    // Fastify validates the querystring with this exact schema before the
    // handler runs, so the schema — not the handler — is the failure site.
    const parsed = authorizeQuerySchema.parse({
      ...BASE_QUERY,
      state: LONG_STATE,
      nonce: LONG_NONCE,
    });
    // Verbatim: no truncation, no re-encoding.
    expect(parsed.state).toBe(LONG_STATE);
    expect(parsed.nonce).toBe(LONG_NONCE);
  });

  it('site 1: authorizeQuerySchema still rejects state/nonce over the DoS bound', () => {
    // The 2048 cap is a DoS guard, not a spec limit — it must stay enforced.
    const tooLong = 'x'.repeat(OAUTH_OPAQUE_PARAM_MAX_LENGTH + 1);
    expect(
      authorizeQuerySchema.safeParse({ ...BASE_QUERY, state: tooLong }).success
    ).toBe(false);
    expect(
      authorizeQuerySchema.safeParse({ ...BASE_QUERY, nonce: tooLong }).success
    ).toBe(false);
    // And exactly at the bound it is still accepted (off-by-one guard).
    const atBound = 'x'.repeat(OAUTH_OPAQUE_PARAM_MAX_LENGTH);
    expect(
      authorizeQuerySchema.safeParse({ ...BASE_QUERY, state: atBound }).success
    ).toBe(true);
  });

  it('persists the full state/nonce onto the code and round-trips state VERBATIM', async () => {
    const { fastify, state } = await mintWith({
      ...BASE_QUERY,
      state: LONG_STATE,
      nonce: LONG_NONCE,
      scope: 'email',
    });

    // Site 3 boundary: the values handed to the repository are untruncated.
    // (The varchar(255) DDL that used to reject them lives in infra-db and is
    // asserted against real Postgres in repositories.integration.test.ts.)
    const createArg = defined(
      (fastify.repositories.authorizationCodes.create as unknown as Mock).mock
        .calls[0]
    )[0];
    expect(createArg.state).toBe(LONG_STATE);
    expect(createArg.nonce).toBe(LONG_NONCE);

    // RFC 6749 §4.1.2: the client gets its `state` back byte for byte.
    const redirected = new URL(state.redirected as string);
    expect(redirected.searchParams.get('state')).toBe(LONG_STATE);
    expect(redirected.searchParams.get('code')).toBeTruthy();
  });

  it('carries the full state through the consent hop when consent is required', async () => {
    // The consent hop is where the flow used to die one step later: the
    // authorize query schema accepted the value, then the consent form refused
    // it. The interaction must hold the state whole for that hop to work.
    const { fastify, ctx, sessions } = makeFastify();
    await authorizeRoute(fastify);
    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue(CLIENT);
    (fastify.jwtUtils.extractFromHeader as unknown as Mock).mockReturnValue(
      null
    );
    (
      fastify.repositories.oauthConsents.findActive as unknown as Mock
    ).mockResolvedValue(undefined);
    const { cookie } = await sessions.signIn({
      sid: 'sid-316c',
      realmId: REALM.id,
      userId: 'user-1',
    });

    const { reply, state } = createReply();
    await defined(ctx.handler)(
      {
        query: {
          ...BASE_QUERY,
          state: LONG_STATE,
          nonce: LONG_NONCE,
          scope: 'email',
        },
        url: `/oauth/authorize?response_type=code&client_id=app-123&scope=email&state=${encodeURIComponent(
          LONG_STATE
        )}&nonce=${LONG_NONCE}`,
        headers: { cookie },
        ip: '127.0.0.1',
      },
      reply
    );

    expectConsent(state);
    expect(
      fastify.repositories.authorizationCodes.create
    ).not.toHaveBeenCalled();
    // #628: the interaction holds them whole; the ceremony path carries none.
    expect(startedInteraction().request).toMatchObject({
      state: LONG_STATE,
      nonce: LONG_NONCE,
    });
  });
});

describe('GET /oauth/authorize — dpop_jkt binds the code to a DPoP key (RFC 9449 §10, #480)', () => {
  const JKT = '0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I';

  /** A signed-in user whose stored consent covers the request, so a code is minted. */
  async function issueCode(dpopOn: boolean, dpopJkt: unknown) {
    const { fastify, ctx, sessions } = makeFastify();
    (fastify as unknown as { dpop: unknown }).dpop = dpopOn
      ? { algorithms: ['ES256'], verifyRequest: vi.fn() }
      : null;
    await authorizeRoute(fastify);
    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue(CLIENT);
    (fastify.jwtUtils.extractFromHeader as unknown as Mock).mockReturnValue(
      null
    );
    (
      fastify.repositories.oauthConsents.findActive as unknown as Mock
    ).mockResolvedValue({
      scopes: ['email', 'read:foo'],
      revokedAt: null,
    });
    const { cookie } = await sessions.signIn({
      sid: 'sid-dpop',
      realmId: REALM.id,
      userId: 'user-1',
    });
    const { reply, state } = createReply();
    await defined(ctx.handler)(
      {
        query: { ...BASE_QUERY, dpop_jkt: dpopJkt },
        url: '/oauth/authorize?response_type=code&client_id=app-123&scope=email',
        headers: { cookie },
        ip: '127.0.0.1',
      },
      reply
    );
    return { fastify, state };
  }

  it('stores the thumbprint on the code while DPoP is on', async () => {
    const { fastify, state } = await issueCode(true, JKT);
    const [created] = defined(
      (fastify.repositories.authorizationCodes.create as unknown as Mock).mock
        .calls[0]
    );
    expect(created.dpopJkt).toBe(JKT);
    expect(state.redirected).toContain('code=');
  });

  it('refuses a dpop_jkt that is not a SHA-256 thumbprint, before any code is minted', async () => {
    const { fastify, state } = await issueCode(true, 'not-a-thumbprint');
    expect(
      fastify.repositories.authorizationCodes.create
    ).not.toHaveBeenCalled();
    expect(state.redirected).toContain('error=invalid_request');
    expect(state.redirected).toContain('state=xyz');
    expect(emitUserEventMock).toHaveBeenCalledWith(
      expect.anything(),
      'urn:qauth:event:authorization.failed:v1-rc.0',
      { error: 'invalid_request', reason: 'dpop_jkt_malformed' },
      expect.objectContaining({ clientId: CLIENT.clientId })
    );
  });

  it('reads no dpop_jkt while DPoP is off: the code is unbound, whatever the value', async () => {
    // Before DPoP the schema stripped the parameter, so a repeated one or one
    // of any length went through; with DPoP off it still does.
    for (const value of [
      JKT,
      'not-a-thumbprint',
      [JKT, JKT],
      'x'.repeat(5000),
    ]) {
      const { fastify, state } = await issueCode(false, value);
      const [created] = defined(
        (fastify.repositories.authorizationCodes.create as unknown as Mock).mock
          .calls[0]
      );
      expect(created.dpopJkt).toBeNull();
      expect(state.redirected).toContain('code=');
    }
  });
});

describe('/oauth/authorize — authorization_details says what an agent asks to do (ADR-014 §5, #1695)', () => {
  const type = 'https://schemas.qauth.dev/agent-task/v1-rc.0';
  const RIGHTS = {
    locations: ['https://git.example.com/a', 'https://git.example.com/b'],
    actions: ['contents:read', 'pull_requests:write'],
  };
  const AGENT_TYPE = {
    ...CLIENT,
    isAgent: true,
    maxAgentMode: 'readonly',
    registeredRights: { github: RIGHTS },
  };
  const settings = env as { AUTHORITY_TREE_ENABLED?: boolean };

  beforeEach(() => {
    settings.AUTHORITY_TREE_ENABLED = true;
  });
  afterEach(() => {
    delete settings.AUTHORITY_TREE_ENABLED;
  });

  /** Ask for `details` as `client`, in a signed-in browser unless it says otherwise. */
  async function ask(
    details: unknown,
    {
      client = AGENT_TYPE,
      signedIn = true,
      method = 'GET',
      query = {},
      repositories = {},
      authTime = Date.now(),
    }: {
      readonly client?: typeof CLIENT;
      readonly signedIn?: boolean;
      readonly method?: 'GET' | 'POST';
      readonly query?: Readonly<Record<string, unknown>>;
      /** What the realm holds beside what every case needs. */
      readonly repositories?: Readonly<Record<string, unknown>>;
      /** When the person of the browser's session signed in. */
      readonly authTime?: number;
    } = {}
  ) {
    const { fastify, ctx, sessions } = makeFastify();
    Object.assign(fastify.repositories, repositories);
    await authorizeRoute(fastify);
    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue(client);
    const { cookie } = await sessions.signIn({
      sid: 'sid-agent-task',
      realmId: REALM.id,
      userId: 'user-1',
      authTime,
    });
    const { reply, state } = createReply();
    const parameters = {
      ...BASE_QUERY,
      ...query,
      ...(details === undefined
        ? {}
        : {
            authorization_details:
              typeof details === 'string' ? details : JSON.stringify(details),
          }),
    };
    const info = vi.fn();
    const handler = method === 'POST' ? ctx.postHandler : ctx.handler;
    await defined(handler)(
      {
        method,
        query: method === 'GET' ? parameters : {},
        body: method === 'POST' ? parameters : undefined,
        url: '/oauth/authorize',
        headers: signedIn ? { cookie } : {},
        ip: '127.0.0.1',
        log: { info, warn: vi.fn(), debug: vi.fn(), error: vi.fn() },
        server: fastify,
      },
      reply
    );
    return { state, info };
  }

  it.each(['GET', 'POST'] as const)(
    'shows all of it on the consent step, beside the scopes (%s), and the interaction holds what was read, never what was sent (RFC 9396 §3.1)',
    async (method) => {
      const { state } = await ask(
        [
          {
            session_ref: 'session 7',
            ...RIGHTS,
            purpose: 'Open the release PR',
            type,
          },
        ],
        { method }
      );

      expectConsent(state);
      const { step, request } = startedInteraction();
      expect(step.params['scopes']).toEqual(
        BASE_QUERY.scope
          .split(' ')
          .map((scope) => expect.objectContaining({ scope }))
      );
      expect(step.params['agent']).toMatchObject({
        tree: {
          purpose: 'Open the release PR',
          session_ref: 'session 7',
          rights: [RIGHTS],
        },
      });
      expect(request).toMatchObject({
        agent_task: {
          details: [{ type, purpose: 'Open the release PR', ...RIGHTS }],
          sessionRef: 'session 7',
        },
      });
      expect(request).not.toHaveProperty('authorization_details');
    }
  );

  it('holds it through a sign-in too', async () => {
    const { state } = await ask([{ type, ...RIGHTS }], { signedIn: false });

    expectSignIn(state);
    expect(startedInteraction().request).toMatchObject({
      agent_task: { details: [{ type, ...RIGHTS }] },
    });
  });

  it('logs the purpose and the task as values of their own, and no session', async () => {
    const purpose = 'Release", "level": 60, "msg": "';
    const { info } = await ask([
      { type, purpose, task: 'pr-open', session_ref: 'session 7' },
    ]);

    expect(info.mock.calls).toEqual([
      [
        {
          realmId: REALM.id,
          clientId: CLIENT.clientId,
          purpose,
          task: 'pr-open',
        },
        'an agent type asks for an agent task',
      ],
    ]);
    takeStartedInteraction();
    expect((await ask(undefined)).info).not.toHaveBeenCalled();
  });

  it.each([
    ['another type', [{ type: 'other' }], AGENT_TYPE],
    [
      'an object with an unknown field',
      [{ type, ...RIGHTS, datatypes: ['x'] }],
      AGENT_TYPE,
    ],
    [
      'a field of the wrong type',
      [{ type, ...RIGHTS, actions: 'contents:read' }],
      AGENT_TYPE,
    ],
    [
      'a field with an invalid value',
      [{ type, ...RIGHTS, task: 'Open a PR' }],
      AGENT_TYPE,
    ],
    [
      'an object without a field it needs',
      [{ type, actions: RIGHTS.actions }],
      AGENT_TYPE,
    ],
    ['broken JSON', '[{', AGENT_TYPE],
    ['a parameter over 4096 bytes', ' '.repeat(4097), AGENT_TYPE],
    ['a client that is no agent type', [{ type, ...RIGHTS }], CLIENT],
    [
      'an agent client without a mode',
      [{ type, ...RIGHTS }],
      { ...AGENT_TYPE, maxAgentMode: null },
    ],
  ])(
    'refuses %s at the redirect URI, before anyone signs in (RFC 9396 §5)',
    async (_what, details, client) => {
      for (const signedIn of [true, false]) {
        emitUserEventMock.mockClear();
        const { state } = await ask(details, {
          client: client as typeof CLIENT,
          signedIn,
        });

        expect(startInteraction).not.toHaveBeenCalled();
        expect(state.statusCode).toBe(302);
        const location = new URL(defined(state.redirected));
        expect(location.origin + location.pathname).toBe(
          CLIENT.redirectUris[0]
        );
        expect(Object.fromEntries(location.searchParams)).toEqual({
          error: 'invalid_authorization_details',
          error_description: expect.stringMatching(/^authorization_details/),
          state: BASE_QUERY.state,
          iss: REALM.issuer,
        });
        expect(emitUserEventMock.mock.calls.map(([, , data]) => data)).toEqual([
          {
            error: 'invalid_authorization_details',
            reason: expect.stringMatching(/^authorization_details_/),
          },
        ]);
      }
    }
  );

  it('refuses more than the agent type is registered for, and tells the event alone what it was (#1701)', async () => {
    const more = {
      locations: ['https://git.example.com/a'],
      actions: ['contents:read', 'contents:delete'],
    };
    for (const signedIn of [true, false]) {
      emitUserEventMock.mockClear();
      const { state } = await ask(
        [
          { type, ...RIGHTS },
          { type, ...more },
        ],
        { signedIn }
      );

      expect(startInteraction).not.toHaveBeenCalled();
      expect(state.statusCode).toBe(302);
      const location = new URL(defined(state.redirected));
      expect(Object.fromEntries(location.searchParams)).toEqual({
        error: 'invalid_authorization_details',
        error_description:
          'authorization_details asks for more than this agent type is registered for',
        state: BASE_QUERY.state,
        iss: REALM.issuer,
      });
      expect(emitUserEventMock.mock.calls.map(([, , data]) => data)).toEqual([
        {
          error: 'invalid_authorization_details',
          reason: 'outside_registered_rights',
          outsideRights: [more],
        },
      ]);
    }
  });

  it('asks an agent type with no registered rights for nothing where the request asks for none (#1701)', async () => {
    const client = {
      ...AGENT_TYPE,
      registeredRights: {},
    } as unknown as typeof CLIENT;
    for (const details of [undefined, [{ type, purpose: 'Look' }]]) {
      const { state } = await ask(details, { client });
      expectConsent(state);
    }
    const { state } = await ask([{ type, ...RIGHTS }], { client });
    expect(startInteraction).not.toHaveBeenCalled();
    expect(state.redirected).toContain('invalid_authorization_details');
  });

  it('ignores the parameter while the Authority Tree is off: the request goes on as one without it', async () => {
    settings.AUTHORITY_TREE_ENABLED = false;
    /** What the interaction starts with, but for the time of the sign-in. */
    const started = () => {
      const { transaction: _transaction, ...rest } = takeStartedInteraction();
      return rest;
    };
    for (const client of [CLIENT, AGENT_TYPE]) {
      const { state: plain } = await ask(undefined, { client });
      const without = started();
      for (const details of [[{ type, ...RIGHTS }], '[{', ' '.repeat(5000)]) {
        const { state, info } = await ask(details, { client });
        expect(state).toEqual(plain);
        expect(started()).toEqual(without);
        expect(info).not.toHaveBeenCalled();
      }
    }
  });

  /** The error the client got at its redirect URI, and that no interaction started. */
  function refusedAtRedirectUri(
    state: ReturnType<typeof createReply>['state']
  ): Record<string, string> {
    expect(startInteraction).not.toHaveBeenCalled();
    expect(state.statusCode).toBe(302);
    const location = new URL(defined(state.redirected));
    expect(location.origin + location.pathname).toBe(CLIENT.redirectUris[0]);
    const {
      state: sent,
      iss,
      ...rest
    } = Object.fromEntries(location.searchParams);
    expect({ sent, iss }).toEqual({
      sent: BASE_QUERY.state,
      iss: REALM.issuer,
    });
    return rest as Record<string, string>;
  }

  describe('with a qauth_binding_code (ADR-014 §1, #1714)', () => {
    const askWith = (
      qauth_binding_code: unknown,
      options: Parameters<typeof ask>[1] = {}
    ) => ask(undefined, { ...options, query: { qauth_binding_code } });

    it.each(['GET', 'POST'] as const)(
      'shows it on the consent step of an agent type, and the interaction holds it (%s)',
      async (method) => {
        const { state } = await askWith('K7PX29QD', { method });
        expectConsent(state);
        const { step, request } = startedInteraction();
        expect(step.params['agent']).toMatchObject({
          tree: { binding_code: 'K7PX29QD' },
        });
        expect(request).toMatchObject({ qauth_binding_code: 'K7PX29QD' });
      }
    );

    it('shows none for a code without a value, and holds none', async () => {
      const { state } = await askWith('');
      expectConsent(state);
      const { step, request } = startedInteraction();
      expect(step.params['agent']).not.toHaveProperty('tree.binding_code');
      expect(request).not.toHaveProperty('qauth_binding_code');
    });

    it.each([
      ['outside its grammar', 'k7px', AGENT_TYPE, 'malformed'],
      ['given twice', ['K7PX', 'K7PX'], AGENT_TYPE, 'malformed'],
      ['of an ordinary client', 'K7PX', CLIENT, 'not_agent_type'],
      [
        'of an agent client without a mode',
        'K7PX',
        { ...AGENT_TYPE, maxAgentMode: null } as unknown as typeof CLIENT,
        'not_agent_type',
      ],
    ])(
      'refuses one %s with invalid_request, before anyone signs in',
      async (_what, code, client, reason) => {
        for (const signedIn of [true, false]) {
          emitUserEventMock.mockClear();
          const { state } = await askWith(code, { client, signedIn });
          expect(refusedAtRedirectUri(state)).toEqual({
            error: 'invalid_request',
            error_description: expect.stringMatching(/^qauth_binding_code /),
          });
          expect(
            emitUserEventMock.mock.calls.map(([, , data]) => data)
          ).toEqual([
            { error: 'invalid_request', reason: `binding_code_${reason}` },
          ]);
        }
      }
    );

    it('ignores it while the Authority Tree is off, and holds none of it', async () => {
      settings.AUTHORITY_TREE_ENABLED = false;
      for (const client of [CLIENT, AGENT_TYPE])
        for (const code of ['K7PX29QD', 'k7', ['K', 'K']]) {
          const { state } = await askWith(code, { client });
          expectConsent(state);
          const { step, request } = startedInteraction();
          expect(step.params['agent']).toEqual(
            client === CLIENT ? undefined : {}
          );
          expect(request).not.toHaveProperty('qauth_binding_code');
        }
    });
  });

  describe('with an agent_id (ADR-014 §13, #1696)', () => {
    const BOT = {
      id: '019b2d4e-6f7a-7b8c-9d0e-1f2a3b4c5d6e',
      realmId: REALM.id,
      handle: 'release-bot',
      displayName: 'Release <b>bot</b>',
      ownerUserId: 'user-1',
      active: true,
      rootCeiling: { scopes: ['openid', 'email'], rights: {} },
    };
    const AVATAR = { width: 64, height: 64, size: 9, sha256: 'ab'.repeat(32) };
    const FAILED = 'urn:qauth:event:authorization.failed:v1-rc.0';

    /** Ask for a tree that roots in `agent_id`, where the realm has {@link BOT} as `agent` says. */
    const askNaming = (
      agent_id: unknown,
      {
        agent = {},
        verified = true,
        details,
        ...options
      }: NonNullable<Parameters<typeof ask>[1]> & {
        readonly agent?: Partial<typeof BOT>;
        readonly verified?: boolean;
        readonly details?: unknown;
      } = {}
    ) => {
      const held = { ...BOT, ...agent };
      return ask(details, {
        ...options,
        query: { scope: 'openid', agent_id, ...options.query },
        repositories: {
          agents: {
            findById: async (_realmId: string, id: string) =>
              id === held.id ? held : undefined,
            findByHandle: async (_realmId: string, handle: string) =>
              handle === held.handle ? held : undefined,
            isOfAnotherRealm: async (_realmId: string, id: string) =>
              id.endsWith('ffff'),
          },
          agentAvatars: { find: async () => AVATAR },
          userCredentials: {
            findPrimaryByUserId: async () => ({
              providerType: 'password',
              credentialData: {
                password_hash: '$argon2id$h',
                email_verified: verified,
              },
            }),
          },
        },
      });
    };

    it.each([
      ['GET', 'release-bot'],
      ['POST', BOT.id],
    ] as const)(
      'names the agent on the consent step, and the interaction holds how the request named it (%s, %s)',
      async (method, name) => {
        const { state } = await askNaming(name, { method });

        expectConsent(state);
        const { step, request } = startedInteraction();
        expect(step.params['agent']).toMatchObject({
          tree: {
            principal: {
              id: BOT.id,
              handle: 'release-bot',
              name: 'Release bbot/b',
              avatar: {
                url: `/interaction/v1-rc.0/agent/${BOT.id}/avatar/${AVATAR.sha256}`,
                width: 64,
                height: 64,
              },
            },
          },
        });
        expect(request).toMatchObject({ agent_id: name });
      }
    );

    it('asks nothing of the agent before anyone signed in, and holds its name through the sign-in', async () => {
      for (const name of ['release-bot', 'another-bot']) {
        const { state } = await askNaming(name, { signedIn: false });
        expectSignIn(state);
        expect(startedInteraction().request).toMatchObject({ agent_id: name });
      }
      expect(emitUserEventMock).not.toHaveBeenCalled();
    });

    it('answers every agent the person can root no tree in alike, to the byte, and says in the event which it was', async () => {
      const answers: (string | undefined)[] = [];
      const reasons: unknown[] = [];
      for (const [name, options] of [
        ['another-bot', {}],
        ['019b2d4e-6f7a-7b8c-9d0e-1f2a3b4cffff', {}],
        ['release-bot', { agent: { ownerUserId: 'user-2' } }],
        ['release-bot', { agent: { active: false } }],
        ['release-bot', { verified: false }],
      ] as const) {
        emitUserEventMock.mockClear();
        const { state } = await askNaming(name, options);
        expect(refusedAtRedirectUri(state)).toMatchObject({
          error: 'invalid_request',
        });
        answers.push(state.redirected);
        const failed = emitUserEventMock.mock.calls.filter(
          ([, type]) => type === FAILED
        );
        expect(failed).toHaveLength(1);
        const [, , data, event] = defined(failed[0]);
        reasons.push((data as { reason: string }).reason);
        // The person is known by now.
        expect(event).toMatchObject({
          userId: 'user-1',
          actor: 'user',
        });
      }
      expect(new Set(answers).size).toBe(1);
      expect(reasons).toEqual([
        'agent_unknown',
        'agent_of_another_realm',
        'agent_not_owned',
        'agent_inactive',
        'agent_owner_not_verified',
      ]);
    });

    it('records a person who is not a verified owner as one, for the action agent_root', async () => {
      await askNaming('release-bot', { verified: false });
      expect(
        emitUserEventMock.mock.calls.map(([, type, data]) => [type, data])
      ).toEqual([
        [
          'urn:qauth:event:user.agent_ownership_refused:v1-rc.0',
          {
            action: 'agent_root',
            reason: 'account_not_verified',
            primaryIdentity: 'password',
          },
        ],
        [
          FAILED,
          { error: 'invalid_request', reason: 'agent_owner_not_verified' },
        ],
      ]);
    });

    it('refuses a scope outside the agent’s root ceiling with invalid_scope, before the consent step', async () => {
      const { state } = await askNaming('release-bot', {
        agent: { rootCeiling: { scopes: ['openid'], rights: {} } },
        query: { scope: 'openid email' },
      });
      expect(refusedAtRedirectUri(state)).toEqual({
        error: 'invalid_scope',
        error_description: 'the agent may not ask for every requested scope',
      });
      expect(emitUserEventMock.mock.calls.map(([, , data]) => data)).toEqual([
        { error: 'invalid_scope', reason: 'outside_root_ceiling' },
      ]);
    });

    /** Each agent the person can root no tree in, and one whose ceiling is lower than the request. */
    const NOT_ALLOWED: readonly [
      string,
      NonNullable<Parameters<typeof askNaming>[1]>,
    ][] = [
      ['another-bot', {}],
      ['release-bot', { agent: { ownerUserId: 'user-2' } }],
      ['release-bot', { agent: { active: false } }],
      ['release-bot', { verified: false }],
      [
        'release-bot',
        { agent: { rootCeiling: { scopes: ['email'], rights: {} } } },
      ],
    ];

    it('answers prompt=none with consent_required for every agent alike, and asks nothing of it', async () => {
      const answers = new Set<string | undefined>();
      for (const [name, options] of [
        ['release-bot', {}] as const,
        ...NOT_ALLOWED,
      ]) {
        emitUserEventMock.mockClear();
        const { state } = await askNaming(name, {
          ...options,
          query: { prompt: 'none' },
        });
        expect(refusedAtRedirectUri(state)).toMatchObject({
          error: 'consent_required',
        });
        answers.add(state.redirected);
        expect(
          emitUserEventMock.mock.calls.map(([, type]) => type)
        ).not.toContain(FAILED);
      }
      expect(answers.size).toBe(1);
    });

    it.each([
      ['prompt=login', { prompt: 'login' }],
      ['max_age', { max_age: 60 }],
    ])(
      'gives the sign-in that %s asks for before it asks whose the agent is',
      async (_how, query) => {
        // The session may be another person's, and the agent's owner signs in next.
        for (const [name, options] of NOT_ALLOWED) {
          emitUserEventMock.mockClear();
          const { state } = await askNaming(name, {
            ...options,
            query,
            authTime: Date.now() - 600_000,
          });
          expectSignIn(state);
          expect(startedInteraction().request).toMatchObject({
            agent_id: name,
          });
          expect(
            emitUserEventMock.mock.calls.map(([, type]) => type)
          ).not.toContain(FAILED);
        }
      }
    );

    it.each([
      ['in neither form', 'Release Bot', AGENT_TYPE, 'malformed'],
      ['given twice', ['release-bot', BOT.id], AGENT_TYPE, 'malformed'],
      ['of an ordinary client', 'release-bot', CLIENT, 'not_agent_type'],
      [
        'of an agent client without a mode',
        'release-bot',
        { ...AGENT_TYPE, maxAgentMode: null } as unknown as typeof CLIENT,
        'not_agent_type',
      ],
    ])(
      'refuses one %s with invalid_request, before anyone signs in',
      async (_what, name, client, reason) => {
        for (const signedIn of [true, false]) {
          emitUserEventMock.mockClear();
          const { state } = await askNaming(name, { client, signedIn });
          expect(refusedAtRedirectUri(state)).toEqual({
            error: 'invalid_request',
            error_description: expect.stringMatching(/^agent_id /),
          });
          expect(
            emitUserEventMock.mock.calls.map(([, , data]) => data)
          ).toEqual([
            { error: 'invalid_request', reason: `agent_id_${reason}` },
          ]);
        }
      }
    );

    describe('and authorization_details beside it (#1705)', () => {
      const agentWith = (rights: object) => ({
        rootCeiling: { scopes: ['openid', 'email'], rights },
      });
      const details = [{ type, ...RIGHTS }];

      it('shows what both the agent type and the agent may ask for, and the interaction holds it', async () => {
        const { state } = await askNaming('release-bot', {
          agent: agentWith({ github: RIGHTS }),
          details,
        });
        expectConsent(state);
        const { step, request } = startedInteraction();
        expect(step.params['agent']).toMatchObject({
          tree: {
            principal: { id: BOT.id },
            rights: [{ adapters: ['github'], ...RIGHTS }],
          },
        });
        expect(request).toMatchObject({
          agent_id: 'release-bot',
          agent_task: { details },
        });
      });

      it('shows a right under the adapters alone that hold it in both', async () => {
        const client = {
          ...AGENT_TYPE,
          registeredRights: { github: RIGHTS, mirror: RIGHTS },
        } as unknown as typeof CLIENT;
        const { state } = await askNaming('release-bot', {
          client,
          agent: agentWith({ mirror: RIGHTS, elsewhere: RIGHTS }),
          details,
        });
        expectConsent(state);
        expect(startedInteraction().step.params['agent']).toMatchObject({
          tree: { rights: [{ adapters: ['mirror'], ...RIGHTS }] },
        });
      });

      it('asks an agent without rights for consent where the request asks for none', async () => {
        const { state } = await askNaming('release-bot', {
          details: [{ type, purpose: 'Look' }],
        });
        expectConsent(state);
      });

      it.each([
        ['none', {}],
        ['less', { github: { ...RIGHTS, actions: ['contents:read'] } }],
        ['the same for another adapter', { mirror: RIGHTS }],
      ])(
        'refuses them once the person signed in where the root ceiling has %s, and tells the event alone what it was',
        async (_what, rights) => {
          const agent = agentWith(rights);
          const before = await askNaming('release-bot', {
            agent,
            details,
            signedIn: false,
          });
          expectSignIn(before.state);
          expect(emitUserEventMock).not.toHaveBeenCalled();

          const { state } = await askNaming('release-bot', { agent, details });
          expect(refusedAtRedirectUri(state)).toEqual({
            error: 'invalid_authorization_details',
            error_description:
              'authorization_details asks for more than the agent may ask for',
          });
          expect(
            emitUserEventMock.mock.calls.map(([, type, data]) => [type, data])
          ).toEqual([
            [
              FAILED,
              {
                error: 'invalid_authorization_details',
                reason: 'outside_root_ceiling',
                outsideRights: [RIGHTS],
              },
            ],
          ]);
        }
      );

      it('refuses what the agent type is not registered for before anyone signs in, whatever the agent may ask for', async () => {
        const more = { ...RIGHTS, actions: ['contents:delete'] };
        for (const signedIn of [true, false]) {
          emitUserEventMock.mockClear();
          const { state } = await askNaming('release-bot', {
            agent: agentWith({ github: more }),
            details: [{ type, ...more }],
            signedIn,
          });
          expect(refusedAtRedirectUri(state)).toMatchObject({
            error: 'invalid_authorization_details',
          });
          expect(
            emitUserEventMock.mock.calls.map(([, , data]) => data)
          ).toEqual([
            {
              error: 'invalid_authorization_details',
              reason: 'outside_registered_rights',
              outsideRights: [more],
            },
          ]);
        }
      });

      it('says nothing of them for an agent the person can root no tree in', async () => {
        const { state } = await askNaming('another-bot', { details });
        expect(refusedAtRedirectUri(state)).toMatchObject({
          error: 'invalid_request',
        });
        expect(emitUserEventMock.mock.calls.map(([, , data]) => data)).toEqual([
          { error: 'invalid_request', reason: 'agent_unknown' },
        ]);
      });
    });

    it.each(['', undefined])(
      'goes on as a request that names no agent for %j',
      async (name) => {
        const { state } = await askNaming(name);
        expectConsent(state);
        const { step, request } = startedInteraction();
        expect(step.params['agent']).not.toHaveProperty('tree.principal');
        expect(request).not.toHaveProperty('agent_id');
      }
    );

    it('ignores it while the Authority Tree is off, and holds none of it', async () => {
      settings.AUTHORITY_TREE_ENABLED = false;
      for (const client of [CLIENT, AGENT_TYPE])
        for (const name of ['release-bot', 'Not A Handle', ['a1', 'a1']]) {
          const { state } = await askNaming(name, { client });
          expectConsent(state);
          const { step, request } = startedInteraction();
          expect(step.params['agent']).toEqual(
            client === CLIENT ? undefined : {}
          );
          expect(request).not.toHaveProperty('agent_id');
        }
      expect(
        emitUserEventMock.mock.calls.map(([, type]) => type)
      ).not.toContain(FAILED);
    });
  });

  describe('whose tree the consent step cannot show whole (#1714)', () => {
    /** An audience that no consent step can show. */
    const audience = ['https://api.example.com/<x>'];
    const client = { ...AGENT_TYPE, audience } as unknown as typeof CLIENT;

    it.each([
      ['signed in or not', {}],
      ['for a registration', { prompt: 'create' }],
      ['without a page', { prompt: 'none' }],
    ])(
      'is refused at the redirect URI, %s, and no interaction starts',
      async (_what, query) => {
        for (const signedIn of [true, false]) {
          emitUserEventMock.mockClear();
          const { state } = await ask(undefined, { client, signedIn, query });
          expect(refusedAtRedirectUri(state)).toEqual({
            error: 'invalid_target',
            error_description:
              "the client's audience cannot be shown for consent",
          });
          expect(
            emitUserEventMock.mock.calls.map(([, , data]) => data)
          ).toEqual([
            { error: 'invalid_target', reason: 'consent_step_unshowable' },
          ]);
        }
      }
    );

    it('is shown on the issuer for a client no operator provisioned', async () => {
      const { state } = await ask(undefined, {
        client: { ...client, provisionedByOperator: false },
      });
      expect(startInteraction).not.toHaveBeenCalled();
      expect(state.redirected).toBeUndefined();
      expect(state.statusCode).toBe(400);
    });
  });
});

describe('GET /oauth/authorize — resources that take different access-token algorithms (#1177)', () => {
  const RSA_RESOURCE = 'https://api.example.com/v1';
  const OTHER_RESOURCE = 'https://api2.example.com/v1';

  type Client = Omit<typeof CLIENT, 'audience'> & { audience: string[] | null };

  /** A client that lists both resources in its `audience`, as the operator set it. */
  const LISTING_CLIENT: Client = {
    ...CLIENT,
    audience: [RSA_RESOURCE, OTHER_RESOURCE],
  };

  /**
   * An unauthenticated request for `resource`, in a realm whose RSA_RESOURCE
   * asks for RS256, from `client`, one that lists it unless named.
   */
  async function authorizeFor(
    resource: string[],
    client: Client = LISTING_CLIENT
  ) {
    const { fastify, ctx } = makeFastify();
    const listForRequest = vi.fn(async () => [
      {
        resource: RSA_RESOURCE,
        scopes: [],
        anyClient: true,
        clientIds: [],
        accessTokenSigningAlg: 'RS256',
      },
    ]);
    Object.assign(fastify.repositories, {
      protectedResources: { listForRequest },
    });
    await authorizeRoute(fastify);
    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue(client);
    (fastify.jwtUtils.extractFromHeader as unknown as Mock).mockReturnValue(
      null
    );
    const { reply, state } = createReply();
    await defined(ctx.handler)(
      {
        query: { ...BASE_QUERY, resource },
        url: '/oauth/authorize',
        headers: {},
        ip: '127.0.0.1',
      },
      reply
    );
    return { fastify, state, listForRequest };
  }

  it('refuses them with invalid_target at the redirect URI, before anyone signs in', async () => {
    const { fastify, state } = await authorizeFor([
      RSA_RESOURCE,
      OTHER_RESOURCE,
    ]);
    const refused = new URL(state.redirected as string);
    expect(`${refused.origin}${refused.pathname}`).toBe(CLIENT.redirectUris[0]);
    expect(refused.searchParams.get('error')).toBe('invalid_target');
    expect(refused.searchParams.get('error_description')).toContain(
      'different algorithms'
    );
    expect(refused.searchParams.get('state')).toBe('xyz');
    expect(startInteraction).not.toHaveBeenCalled();
    expect(
      fastify.repositories.authorizationCodes.create
    ).not.toHaveBeenCalled();
    expect(emitUserEventMock).toHaveBeenCalledWith(
      expect.anything(),
      'urn:qauth:event:authorization.failed:v1-rc.0',
      { error: 'invalid_target', reason: 'audience_algorithm_conflict' },
      expect.objectContaining({ clientId: CLIENT.clientId })
    );
  });

  it('lets the resource alone, or resources of one algorithm, go on to sign-in', async () => {
    for (const resource of [
      [RSA_RESOURCE],
      [OTHER_RESOURCE, 'https://api3.example.com/v1'],
    ]) {
      const { state } = await authorizeFor(resource);
      expectSignIn(state);
    }
  });

  it('refuses the resource to a client whose audience does not list it, before anyone signs in', async () => {
    for (const resource of [[RSA_RESOURCE], [OTHER_RESOURCE, RSA_RESOURCE]]) {
      emitUserEventMock.mockClear();
      const { fastify, state } = await authorizeFor(resource, CLIENT);
      const refused = new URL(state.redirected as string);
      expect(refused.searchParams.get('error')).toBe('invalid_target');
      expect(refused.searchParams.get('error_description')).toBe(
        'requested resource is outside the client audience allowlist'
      );
      expect(startInteraction).not.toHaveBeenCalled();
      expect(
        fastify.repositories.authorizationCodes.create
      ).not.toHaveBeenCalled();
      expect(emitUserEventMock).toHaveBeenCalledWith(
        expect.anything(),
        'urn:qauth:event:authorization.failed:v1-rc.0',
        { error: 'invalid_target', reason: 'resource_outside_client_audience' },
        expect.objectContaining({ clientId: CLIENT.clientId })
      );
    }
    // A resource that asked for no algorithm of its own needs no listing.
    expectSignIn((await authorizeFor([OTHER_RESOURCE], CLIENT)).state);
  });

  it('reads no registration for QAuth API audiences alone', async () => {
    const { listForRequest } = await authorizeFor(
      ['urn:qauth:aud:developer:v1-rc.1'],
      {
        ...CLIENT,
        audience: ['urn:qauth:aud:developer:v1-rc.1'],
      }
    );
    expect(listForRequest).not.toHaveBeenCalled();
    startInteraction.mockClear();
  });
});

describe('GET /oauth/authorize — the interactions it starts (#628)', () => {
  /** The endpoint, for `query`, with a client allowing `scopes`, and `cookie` when signed in. */
  async function authorize(
    query: Record<string, unknown>,
    options: {
      readonly scopes?: string[];
      readonly signedIn?: boolean;
      /** The identifier the session's side record holds (#230). */
      readonly identifier?: string;
    } = {}
  ) {
    const { fastify, ctx, sessions } = makeFastify();
    await authorizeRoute(fastify);
    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue({
      ...CLIENT,
      scopes: options.scopes ?? CLIENT.scopes,
    });
    (
      fastify.repositories.oauthConsents.findActive as unknown as Mock
    ).mockResolvedValue(undefined);
    const headers: Record<string, string> = {};
    let authTime: number | undefined;
    if (options.signedIn === true) {
      const signedIn = await sessions.signIn({
        sid: 'sid-628',
        realmId: REALM.id,
        userId: 'user-1',
        ...(options.identifier === undefined
          ? {}
          : { side: { identifier: options.identifier } }),
      });
      headers['cookie'] = signedIn.cookie;
      authTime = (
        await sessions.service.get({ realmId: REALM.id, sid: 'sid-628' })
      )?.authTime;
    }
    const { reply, state } = createReply();
    await defined(ctx.handler)(
      {
        query: { ...BASE_QUERY, ...query },
        url: '/oauth/authorize',
        headers,
        ip: '127.0.0.1',
      },
      reply
    );
    return { fastify, state, authTime };
  }

  it('redirects to the ceremony path with the id only, whatever the request carries', async () => {
    const state2048 = 's'.repeat(OAUTH_OPAQUE_PARAM_MAX_LENGTH);
    const { state, fastify } = await authorize({
      state: state2048,
      nonce: 'n'.repeat(300),
    });

    expectSignIn(state);
    expect(state.redirected).toBe(`/ui/interaction/${INTERACTION_ID}`);
    expect(startedInteraction().request).toMatchObject({ state: state2048 });
    expect(
      fastify.repositories.authorizationCodes.create
    ).not.toHaveBeenCalled();
  });

  it('pre-fills the identifier with login_hint, in the personal data and never in the params', async () => {
    const { state } = await authorize({ login_hint: 'alice@example.com' });

    expectSignIn(state);
    const input = startedInteraction();
    expect(input.step).toEqual({
      name: stepUrn('identifier'),
      params: {},
      alternatives: [],
    });
    expect(input.personal).toEqual({ login_hint: 'alice@example.com' });
  });

  it('starts the sign-in with no prefill when there is no login_hint', async () => {
    const { state } = await authorize({});

    expectSignIn(state);
    expect(startedInteraction().personal).toEqual({});
  });

  it('starts the consent for the signed-in user, with the requested scopes and resources', async () => {
    const { state, authTime } = await authorize(
      { scope: 'email write:foo', resource: ['https://api.example.com/v1'] },
      {
        scopes: ['email', 'write:foo'],
        signedIn: true,
        identifier: 'alice@example.com',
      }
    );

    expectConsent(state);
    const input = startedInteraction();
    expect(input.step).toEqual({
      name: stepUrn('consent'),
      params: {
        scopes: [
          // QAuth's own text for a scope it defines; none for the client's own (#629).
          {
            scope: 'email',
            text: 'View your email address',
            sensitive: false,
            dangerous: false,
          },
          { scope: 'write:foo', sensitive: false, dangerous: true },
        ],
        resources: ['https://api.example.com/v1'],
        remember_default: true,
      },
      alternatives: [],
    });
    expect(input.transaction).toEqual({
      userId: 'user-1',
      sid: 'sid-628',
      authTime,
      amr: [],
    });
    // Who the client is, from the server's own records, kept with the
    // interaction (#593): an operator-provisioned client with no verified
    // domain is unverified, and the screen shows where the code goes.
    expect(input.client).toEqual({
      kind: 'unverified',
      redirect: { target: 'host', host: 'example.com' },
      newClient: false,
    });
    // The identifier the user signed in with: personal data, never a param.
    expect(input.personal).toEqual({ identifier: 'alice@example.com' });
    expect(JSON.stringify(input.step)).not.toContain('alice@example.com');
  });

  it('starts the consent with no personal data when the side record holds no identifier', async () => {
    const { state } = await authorize({ scope: 'email' }, { signedIn: true });

    expectConsent(state);
    expect(startedInteraction().personal).toEqual({});
  });

  it('shows on the issuer, not to the client, that the consent step cannot show a scope', async () => {
    const { state, fastify } = await authorize(
      { scope: 'odd<scope' },
      { scopes: ['odd<scope'], signedIn: true }
    );

    expect(startInteraction).not.toHaveBeenCalled();
    // A browser with no session gets the sign-in: an error sent to the client
    // here would tell it that this one holds an account.
    expect(state.redirected).toBeUndefined();
    expect(state.statusCode).toBe(400);
    expect(String(state.body)).toContain('invalid_scope');
    expect(String(state.body)).not.toContain('was not set up by the operator');
    expect(
      fastify.repositories.authorizationCodes.create
    ).not.toHaveBeenCalled();
    expect(emitUserEventMock).toHaveBeenCalledWith(
      expect.anything(),
      'urn:qauth:event:authorization.failed:v1-rc.0',
      { error: 'invalid_scope', reason: 'consent_step_unshowable' },
      expect.objectContaining({ userId: 'user-1', actor: 'user' })
    );
  });

  it('starts no interaction for prompt=none, signed in or not', async () => {
    for (const signedIn of [false, true]) {
      const { state } = await authorize({ prompt: 'none' }, { signedIn });

      expect(startInteraction).not.toHaveBeenCalled();
      expect(state.redirected).toMatch(/error=(login|consent)_required/);
    }
  });
});

/**
 * The routing parameter (`qauth_upstream`, #639): a request that needs a
 * sign-in and names one of the realm's upstream providers that is on,
 * hidden or not, starts an interaction and goes to the route that starts
 * the provider. A value that names nothing is ignored.
 */
describe('GET /oauth/authorize — the routing parameter qauth_upstream (#639)', () => {
  const PROVIDER_ROW = {
    id: 'provider-1',
    realmId: REALM.id,
    type: 'oidc_corp',
    displayName: 'Example Corp',
    displayOrder: 0,
    hidden: true,
    enabled: true,
    marksVerified: true,
    config: {},
  };

  async function route(query: Record<string, unknown>, row: unknown) {
    const { fastify, ctx } = makeFastify();
    await authorizeRoute(fastify);
    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue(CLIENT);
    (
      fastify.repositories.oauthConsents.findActive as unknown as Mock
    ).mockResolvedValue(undefined);
    const find = fastify.repositories.realmUpstreamProviders
      .find as unknown as Mock;
    find.mockResolvedValue(row);
    const { reply, state } = createReply();
    await defined(ctx.handler)(
      {
        query: { ...BASE_QUERY, ...query },
        url: '/oauth/authorize',
        headers: {},
        ip: '127.0.0.1',
      },
      reply
    );
    return { state, find };
  }

  it('starts a hidden provider the realm has on', async () => {
    const { state, find } = await route(
      { qauth_upstream: 'oidc_corp' },
      PROVIDER_ROW
    );

    expect(find).toHaveBeenCalledWith(REALM.id, 'oidc_corp');
    expect(state.redirected).toBe(
      `/interaction/v1-rc.0/upstream/oidc_corp/start?interaction=${INTERACTION_ID}`
    );
    const input = takeStartedInteraction();
    expect(input.step.name).toBe(stepUrn('identifier'));
    // The interaction holds the request without the route.
    expect(input.request).not.toHaveProperty('qauth_upstream');
    expect(input.request).toMatchObject({ client_id: BASE_QUERY.client_id });
  });

  it("lists the realm's listed providers beside the first step, never a hidden one", async () => {
    const { fastify, ctx } = makeFastify();
    await authorizeRoute(fastify);
    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue(CLIENT);
    (
      fastify.repositories.realmUpstreamProviders.listByRealm as unknown as Mock
    ).mockResolvedValue([
      { ...PROVIDER_ROW, hidden: false },
      { ...PROVIDER_ROW, type: 'oidc_hidden', displayName: 'Hidden Corp' },
    ]);
    const { reply } = createReply();
    await defined(ctx.handler)(
      {
        query: BASE_QUERY,
        url: '/oauth/authorize',
        headers: {},
        ip: '127.0.0.1',
      },
      reply
    );

    expect(takeStartedInteraction().step).toEqual({
      name: stepUrn('identifier'),
      params: {},
      alternatives: [stepUrn('upstream')],
      alternativeParams: {
        [stepUrn('upstream')]: {
          providers: [{ provider: 'oidc_corp', name: 'Example Corp' }],
        },
      },
    });
  });

  it('ignores a provider the realm has not, or has off', async () => {
    for (const row of [undefined, { ...PROVIDER_ROW, enabled: false }]) {
      const { state } = await route({ qauth_upstream: 'oidc_corp' }, row);

      expect(state.redirected).toBe(ceremonyPagePath(INTERACTION_ID));
      expect(takeStartedInteraction().request).not.toHaveProperty(
        'qauth_upstream'
      );
    }
  });

  it('ignores the parameter when no sign-in is needed', async () => {
    const { state, find } = await route(
      { qauth_upstream: 'oidc_corp', prompt: 'none' },
      PROVIDER_ROW
    );

    expect(find).not.toHaveBeenCalled();
    expect(state.redirected).toMatch(/error=login_required/);
  });

  it('takes a value of at most 64 characters', () => {
    expect(
      authorizeQuerySchema.safeParse({
        ...BASE_QUERY,
        qauth_upstream: 'oidc_' + 'a'.repeat(59),
      }).success
    ).toBe(true);
    expect(
      authorizeQuerySchema.safeParse({
        ...BASE_QUERY,
        qauth_upstream: 'oidc_' + 'a'.repeat(60),
      }).success
    ).toBe(false);
  });
});

describe('GET /oauth/authorize — prompt=create (#640)', () => {
  /** A client whose operator-set flow list names `register`. */
  const REGISTERING_CLIENT = {
    ...CLIENT,
    scopes: ['openid', 'email'],
    hostedFlows: ['register'],
  };
  const CREATE_QUERY = { prompt: 'create', scope: 'openid email' };

  /**
   * The endpoint, for `query`, with `client`, in a realm whose
   * `accounts.allowSignUp` is `signUp` (on unless asked), and signed in when
   * asked.
   */
  async function create(
    query: Record<string, unknown>,
    options: {
      readonly signUp?: boolean;
      readonly client?: Record<string, unknown>;
      readonly signedIn?: boolean;
      /** Whether passkey sign-in is on (`WEBAUTHN_ENABLED`, #655). */
      readonly passkeys?: boolean;
    } = {}
  ) {
    const { fastify, ctx, sessions } = makeFastify();
    if (options.passkeys === true) {
      (fastify as unknown as { passkeySignIn: boolean }).passkeySignIn = true;
    }
    fastify.policyStore = testPolicyStore(
      {},
      { accounts: { allowSignUp: options.signUp ?? true } }
    ) as unknown as typeof fastify.policyStore;
    await authorizeRoute(fastify);
    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue(options.client ?? REGISTERING_CLIENT);
    (
      fastify.repositories.oauthConsents.findActive as unknown as Mock
    ).mockResolvedValue({
      // A consent that would let a sign-in skip the screen: a registration
      // still starts, and no code is minted.
      scopes: ['openid', 'email'],
      resources: [],
      revokedAt: null,
    });
    const headers: Record<string, string> = {};
    if (options.signedIn === true) {
      const signedIn = await sessions.signIn({
        sid: 'sid-640',
        realmId: REALM.id,
        userId: 'user-1',
      });
      headers['cookie'] = signedIn.cookie;
    }
    const { reply, state } = createReply();
    await defined(ctx.handler)(
      {
        query: { ...BASE_QUERY, ...CREATE_QUERY, ...query },
        url: '/oauth/authorize',
        headers,
        ip: '127.0.0.1',
        realm: REALM,
      },
      reply
    );
    return { fastify, state };
  }

  /** The request was refused with `error`, before any interaction, and recorded with `reason`. */
  function expectRefused(
    state: { readonly redirected?: string; readonly statusCode?: number },
    error: string,
    reason: string
  ): void {
    expect(state.statusCode).toBe(302);
    const location = new URL(state.redirected as string);
    expect(`${location.origin}${location.pathname}`).toBe(
      BASE_QUERY.redirect_uri
    );
    expect(location.searchParams.get('error')).toBe(error);
    expect(location.searchParams.get('state')).toBe(BASE_QUERY.state);
    expect(location.searchParams.get('iss')).not.toBeNull();
    expect(startInteraction).not.toHaveBeenCalled();
    expect(emitUserEventMock).toHaveBeenCalledWith(
      expect.anything(),
      'urn:qauth:event:authorization.failed:v1-rc.0',
      { error, reason },
      expect.objectContaining({ clientId: CLIENT.clientId })
    );
  }

  it('starts a registration at the identifier step, with no upstream provider beside it', async () => {
    const { state, fastify } = await create({ login_hint: 'new@example.com' });

    expect(state.redirected).toBe(ceremonyPagePath(INTERACTION_ID));
    const input = takeStartedInteraction();
    // The way back to a sign-in (#1079) beside the address.
    expect(input.step).toEqual({
      name: stepUrn('identifier'),
      params: {},
      alternatives: [stepUrn('sign_in')],
    });
    expect(input.personal).toEqual({ login_hint: 'new@example.com' });
    // The held request asks for `create`: the engine's rounds register.
    expect(input.request).toMatchObject({
      prompt: 'create',
      client_id: BASE_QUERY.client_id,
    });
    expect(input.transaction).toBeUndefined();
    expect(input.carriedSession).toBeUndefined();
    expect(
      fastify.repositories.realmUpstreamProviders.listByRealm
    ).not.toHaveBeenCalled();
    expect(
      fastify.repositories.authorizationCodes.create
    ).not.toHaveBeenCalled();
  });

  it('starts a registration at the engine’s first round while passkey sign-in is on (#655)', async () => {
    const first = {
      step: {
        name: stepUrn('webauthn_create'),
        params: {},
        alternatives: [stepUrn('identifier')],
      },
      personal: {},
      signInTransaction: { id: 'tx-655' },
    };
    passkeyStart.mockResolvedValueOnce(first);

    const { state, fastify } = await create(
      { qauth_upstream: 'oidc_corp' },
      { passkeys: true }
    );

    expect(state.redirected).toBe(ceremonyPagePath(INTERACTION_ID));
    expect(passkeyStart).toHaveBeenCalledOnce();
    const [, , realm, held] = passkeyStart.mock.calls[0] as unknown[];
    expect(realm).toBe(REALM);
    // The round sees the request the interaction holds: a registration's,
    // without the routing parameter.
    expect(held).toMatchObject({
      prompt: 'create',
      client_id: BASE_QUERY.client_id,
    });
    expect(held).not.toHaveProperty('qauth_upstream');
    const input = takeStartedInteraction();
    expect(input.step).toEqual(first.step);
    expect(input.personal).toEqual({});
    expect(input.signInTransaction).toEqual(first.signInTransaction);
    expect(
      fastify.repositories.authorizationCodes.create
    ).not.toHaveBeenCalled();
  });

  it('starts a registration at the identifier step when the first round offers none (#655)', async () => {
    passkeyStart.mockResolvedValueOnce(null);

    await create({ login_hint: 'new@example.com' }, { passkeys: true });

    const input = takeStartedInteraction();
    // The way back to a sign-in (#1079) beside the address.
    expect(input.step).toEqual({
      name: stepUrn('identifier'),
      params: {},
      alternatives: [stepUrn('sign_in')],
    });
    expect(input.personal).toEqual({ login_hint: 'new@example.com' });
    expect(input.signInTransaction).toBeUndefined();
  });

  it('starts a registration for a signed-in browser too, carrying its session in and minting nothing', async () => {
    const { state, fastify } = await create({}, { signedIn: true });

    expect(state.redirected).toBe(ceremonyPagePath(INTERACTION_ID));
    expect(takeStartedInteraction().carriedSession).toEqual({
      userId: 'user-1',
      sid: 'sid-640',
    });
    expect(
      fastify.repositories.authorizationCodes.create
    ).not.toHaveBeenCalled();
  });

  it('holds the request without the routing parameter: an upstream provider never registers', async () => {
    await create({ qauth_upstream: 'oidc_corp' });

    const input = takeStartedInteraction();
    expect(input.request).not.toHaveProperty('qauth_upstream');
  });

  it('refuses prompt=create without the openid scope with invalid_request', async () => {
    const { state } = await create({ scope: 'email' });
    expectRefused(state, 'invalid_request', 'create_without_openid');
  });

  it('refuses prompt=create with no scope at all with invalid_request', async () => {
    const { state } = await create({ scope: undefined });
    expectRefused(state, 'invalid_request', 'create_without_openid');
  });

  it('refuses prompt=create in a realm that does not allow sign-up with invalid_request', async () => {
    const { state } = await create({}, { signUp: false });
    expectRefused(state, 'invalid_request', 'registration_not_offered');
  });

  for (const [name, hostedFlows] of [
    ['no flow list', null],
    ['an empty flow list', []],
    ['a flow list that is not an array', 'register'],
    ['a flow list without register', ['reset']],
  ] as const) {
    it(`refuses prompt=create for a client with ${name} with unauthorized_client`, async () => {
      const { state } = await create(
        {},
        { client: { ...REGISTERING_CLIENT, hostedFlows } }
      );
      expectRefused(
        state,
        'unauthorized_client',
        'registration_not_allowed_for_client'
      );
    });
  }

  it('refuses prompt=create with max_age: a registration signs nobody in', async () => {
    const { state } = await create({ max_age: 300 });
    expectRefused(state, 'invalid_request', 'create_with_max_age');
  });
});

describe('authorizeQuerySchema — login_hint (#628)', () => {
  it('takes a login_hint of up to 254 bytes in UTF-8, and refuses a longer one', () => {
    // 127 two-byte characters: 254 bytes.
    for (const hint of [
      'alice@example.com',
      'a'.repeat(254),
      'é'.repeat(127),
    ]) {
      expect(
        authorizeQuerySchema.safeParse({ ...BASE_QUERY, login_hint: hint })
          .success
      ).toBe(true);
    }
    // 255 characters, or 128 characters that are 256 bytes.
    for (const hint of ['a'.repeat(255), 'é'.repeat(128)]) {
      expect(
        authorizeQuerySchema.safeParse({ ...BASE_QUERY, login_hint: hint })
          .success
      ).toBe(false);
    }
  });
});

describe('authorizeQuerySchema — the account parameters (#548)', () => {
  it('takes prompt=select_account', () => {
    expect(
      authorizeQuerySchema.safeParse({
        ...BASE_QUERY,
        prompt: 'select_account',
      }).success
    ).toBe(true);
  });

  it('takes an id_token_hint of up to 8192 characters, and refuses an empty or longer one', () => {
    for (const hint of ['a.b.c', 'a'.repeat(8192)]) {
      expect(
        authorizeQuerySchema.safeParse({ ...BASE_QUERY, id_token_hint: hint })
          .success
      ).toBe(true);
    }
    for (const hint of ['', 'a'.repeat(8193)]) {
      expect(
        authorizeQuerySchema.safeParse({ ...BASE_QUERY, id_token_hint: hint })
          .success
      ).toBe(false);
    }
  });
});
