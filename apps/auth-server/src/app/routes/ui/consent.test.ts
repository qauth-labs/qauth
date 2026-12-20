import type { SessionAssuranceLevel } from '@qauth-labs/fastify-plugin-sessions';
import {
  InvalidCsrfTokenError,
  InvalidRequestError,
  UnauthorizedClientError,
} from '@qauth-labs/shared-errors';
import type { FastifyInstance } from 'fastify';
import { afterEach, beforeEach, describe, expect, it, type Mock, vi } from 'vitest';

vi.mock('../../../config/env', () => ({
  env: {
    AUTHORIZE_RATE_LIMIT: 60,
    AUTHORIZE_RATE_WINDOW: 60,
    DEFAULT_REALM_NAME: 'master',
    SESSION_COOKIE_SECRET: 'test-secret-at-least-32-characters-long-padding',
    SESSION_COOKIE_TTL: 3600,
    SESSION_COOKIE_SECURE: false,
    DYNAMIC_CLIENT_BADGE_DAYS: 30,
    REDIRECT_URI_CUSTOM_SCHEMES: [] as string[],
  },
}));

// The CIMD document fetch, so a test can render a CIMD client through the real
// resolver (#593). Every other test keeps the real fetch.
vi.mock('../../helpers/cimd', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../../helpers/cimd')>();
  return { ...actual, fetchAndValidateCimdDocument: vi.fn(actual.fetchAndValidateCimdDocument) };
});

vi.mock('../../helpers/user-events', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../../helpers/user-events')>();
  const { checkedEmitUserEvent } = await import('../../../testing/user-events');
  return { ...actual, emitUserEvent: vi.fn(checkedEmitUserEvent(actual.userEventFor)) };
});

import { env } from '../../../config/env';
import {
  type BrowserSessionFixture,
  createBrowserSessionFixture,
  type FakeSessionSeed,
  type FakeSideRecordSeed,
} from '../../../testing/browser-sessions';
import { testPolicyStore } from '../../../testing/realm-policies';
import { testRealm } from '../../../testing/request-realm';
import { OAUTH_OPAQUE_PARAM_MAX_LENGTH } from '../../constants';
import { fetchAndValidateCimdDocument } from '../../helpers/cimd';
import { buildAuthorizationServerMetadata } from '../../helpers/discovery';
import { emitUserEvent } from '../../helpers/user-events';
import consentRoute from './consent';

const emitUserEventMock = vi.mocked(emitUserEvent);

/** The realm the realm resolver (#486) decorated every request with. */
const REALM = testRealm({ id: 'realm-1' });

beforeEach(() => {
  emitUserEventMock.mockClear();
});

/** The event types the route emitted, in order. */
function emittedTypes(): string[] {
  return emitUserEventMock.mock.calls.map((c) => c[1]);
}

/** The `data` and options of the first event of a type the route emitted. */
function emitted(type: string): { data: unknown; options: unknown } | undefined {
  const call = emitUserEventMock.mock.calls.find((c) => c[1] === type);
  return call === undefined ? undefined : { data: call[2], options: call[3] };
}

/** Issuer the mock AS is configured with; discovery shapes it the same way. */
const ISSUER = 'https://auth.example.com';

/** The `issuer` value discovery publishes — what every `iss` must byte-match. */
const DISCOVERY_ISSUER = buildAuthorizationServerMetadata({ issuer: ISSUER })['issuer'] as string;

/** The `iss` a redirect carried, percent-decoded as a conforming client reads it. */
function issOf(redirected: string | undefined): string | null {
  expect(redirected).toBeDefined();
  return new URL(redirected as string).searchParams.get('iss');
}

interface TestContext {
  get?: (request: any, reply: any) => Promise<unknown>;
  post?: (request: any, reply: any) => Promise<unknown>;
  /**
   * Route options as registered, so tests can reach the schemas Fastify would
   * apply. These handlers are invoked directly here, which BYPASSES Fastify's
   * validation — the POST body schema is module-private, so #316's form-mirror
   * regression is only observable through the registered options.
   */
  postOpts?: any;
}

/** A captured route handler, called with a plain-object request. */
type RouteHandler = NonNullable<TestContext['post']>;

function createReply() {
  const state: {
    statusCode?: number;
    headers: Record<string, string>;
    redirected?: string;
    body?: unknown;
  } = { headers: {} };
  const reply: any = {
    // Mirrors @fastify/helmet's enableCSPNonces decorator (issue #113): the
    // consent/login renderers read reply.cspNonce.style for the inline <style>.
    cspNonce: { script: 'test-script-nonce', style: 'test-style-nonce' },
    code(n: number) {
      state.statusCode = n;
      return reply;
    },
    header(k: string, v: string) {
      state.headers[k] = v;
      return reply;
    },
    getHeader(k: string) {
      const name = Object.keys(state.headers).find((key) => key.toLowerCase() === k.toLowerCase());
      return name === undefined ? undefined : state.headers[name];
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

/**
 * The realm resolver's decoration (#486): a request reaches its handler with
 * the realm of its host. A request that names its own realm keeps it.
 */
function withRealm(handler: RouteHandler): RouteHandler {
  return (request, reply) => {
    request.realm ??= REALM;
    return handler(request, reply);
  };
}

function makeFastify() {
  const ctx: TestContext = {};
  // The browser session (the session service) and its side record (#488).
  const sessions = createBrowserSessionFixture();
  const fastify: any = {
    withTypeProvider: () => ({
      get: (_url: string, _opts: unknown, handler: any) => {
        ctx.get = withRealm(handler);
        return fastify;
      },
      post: (_url: string, opts: any, handler: any) => {
        ctx.post = withRealm(handler);
        ctx.postOpts = opts;
        return fastify;
      },
    }),
    repositories: {
      oauthClients: {
        findByClientId: vi.fn(),
      },
      // No registered protected resource (#1087): the client's list alone.
      protectedResources: { listByRealm: async () => [] },
      // No audience mapper (#703): the page shows the client's own audience.
      tokenMappers: { listForToken: async () => [] },
      realmScopes: { listByRealm: async () => [] },
      oauthConsents: {
        upsertGrant: vi.fn().mockResolvedValue({}),
        // No stored consent unless a test says otherwise (#916).
        findActive: vi.fn().mockResolvedValue(undefined),
      },
      authorizationCodes: {
        create: vi.fn().mockResolvedValue({ id: 'code-1' }),
      },
      // The client registry (#549): the session is live under the code's
      // transaction unless a test says otherwise.
      sessions: {
        recordClient: vi.fn().mockResolvedValue(true),
      },
      // `resolveBrowserSession` only accepts a session whose user is still enabled.
      users: {
        findById: vi.fn(async (id: string) => ({ id, enabled: true })),
      },
    },
    // The code and its registry row commit in one transaction (#549). A
    // nested `transaction()` is a savepoint of the same transaction, as in
    // drizzle, so the stub hands the code insert the same handle.
    db: { transaction: vi.fn(async (cb: (tx: unknown) => Promise<unknown>) => cb(transaction())) },
    jwtUtils: {
      // #282: consent redirects are authorization responses and echo the
      // RFC 9207 issuer sourced from here, the same as /oauth/authorize.
      getIssuer: () => ISSUER,
    },
    sessionService: sessions.service,
    sessionEpochs: sessions.epochs,
    signer: sessions.signer,
    redis: sessions.redis,
    // The realm's policies (#534): a CIMD client resolves under the seeded
    // CIMD policy, any HTTPS host.
    policyStore: testPolicyStore(),
    // Only the pending-authorization stash (`pending-authz:` keys, #316
    // follow-up) that a redirect to /ui/login writes still goes through
    // `sessionUtils`; the browser session does not.
    sessionUtils: {
      setSession: vi.fn().mockResolvedValue(undefined),
    },
    log: { debug: vi.fn(), info: vi.fn(), warn: vi.fn(), error: vi.fn() },
  };
  return { fastify: fastify as FastifyInstance, ctx, sessions };
}

/** What {@link signIn} seeds besides the realm and the user. */
type SignInSeed = Omit<FakeSessionSeed, 'realmId' | 'userId'> & { side?: FakeSideRecordSeed };

/**
 * `user-1` signed in to {@link REALM} on this browser (#488): a live session
 * in the session service, its side record (the identifier `a@b.com` unless
 * `side` names another) and the cookie that names it.
 */
function signIn(sessions: BrowserSessionFixture, { side, ...seed }: SignInSeed) {
  return sessions.signIn({
    realmId: REALM.id,
    userId: 'user-1',
    ...seed,
    side: { identifier: 'a@b.com', ...side },
  });
}

const CLIENT = {
  id: 'client-uuid-1',
  clientId: 'app-123',
  clientSecretHash: 'h',
  name: 'Test App',
  enabled: true,
  scopes: ['read:foo', 'email'],
  redirectUris: ['https://example.com/cb'],
  audience: null,
  dynamicRegisteredAt: null,
  // An operator-provisioned client: the only kind whose redirect URI receives
  // authorization errors by automatic redirect (ANT-2026-O8U3P920).
  provisionedByOperator: true,
  metadata: null,
};

const BASE_QUERY = {
  response_type: 'code' as const,
  client_id: 'app-123',
  redirect_uri: 'https://example.com/cb',
  code_challenge: 'A'.repeat(43),
  code_challenge_method: 'S256' as const,
  state: 'xyz',
  scope: 'email',
};

describe('UI /ui/consent GET — rendering', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('redirects to /ui/login when no session cookie present', async () => {
    const { fastify, ctx } = makeFastify();
    await consentRoute(fastify);

    const { reply, state } = createReply();
    await ctx.get!(
      {
        query: BASE_QUERY,
        url: '/ui/consent?...',
        headers: {},
        ip: '127.0.0.1',
      },
      reply
    );

    expect(state.redirected).toContain('/ui/login?return_to=');
  });

  it("allows the client's redirect_uri in form-action, which the consent answer redirects to (Chromium and WebKit check it)", async () => {
    const { fastify, ctx, sessions } = makeFastify();
    await consentRoute(fastify);
    const { cookie } = await signIn(sessions, { sid: 'sid-fa' });
    (fastify.repositories.oauthClients.findByClientId as unknown as Mock).mockResolvedValue(CLIENT);

    const { reply, state } = createReply();
    state.headers['content-security-policy'] = "default-src 'self'; form-action 'self'";
    await ctx.get!(
      { query: BASE_QUERY, url: '/ui/consent?...', headers: { cookie }, ip: '127.0.0.1' },
      reply
    );

    expect(state.headers['Content-Security-Policy']).toBe(
      `default-src 'self'; form-action 'self' ${new URL(BASE_QUERY.redirect_uri).origin}`
    );
  });

  it('renders consent HTML with CSRF token hidden input when session is valid', async () => {
    const { fastify, ctx, sessions } = makeFastify();
    await consentRoute(fastify);
    const { session, cookie } = await signIn(sessions, { sid: 'sid-g1' });
    (fastify.repositories.oauthClients.findByClientId as unknown as Mock).mockResolvedValue(CLIENT);

    const { reply, state } = createReply();
    await ctx.get!(
      {
        query: BASE_QUERY,
        url: '/ui/consent?...',
        headers: { cookie },
        ip: '127.0.0.1',
      },
      reply
    );

    const html = state.body as string;
    expect(typeof html).toBe('string');
    // CLIENT has no verified domain (#593): the heading says so, and the name
    // the client declared comes below it.
    expect(html).toContain('An unverified app wants to access your account');
    expect(state.headers['Content-Type']).toContain('text/html');
    // Clickjacking/MIME/Referrer/CSP hardening moved to the global
    // security-headers plugin (#113) — covered in security-headers.test.ts.
    // The page stamps the per-request CSP nonce onto its inline <style>.
    expect(html).toContain('nonce="test-style-nonce"');
    // The render minted the CSRF token and bound the scopes and resources it
    // lists in the session's side record (#488), which the POST checks.
    const side = await sessions.sideRecord(session);
    expect(side.csrfToken).toEqual(expect.any(String));
    expect(html).toContain(`name="csrf_token" value="${side.csrfToken}"`);
    expect(side.consentScopes).toEqual({ 'app-123': ['email'] });
    expect(side.consentResources).toEqual({ 'app-123': [] });
  });

  it('shows the identifier the user signed in with (#230)', async () => {
    const { fastify, ctx, sessions } = makeFastify();
    await consentRoute(fastify);
    const { cookie } = await signIn(sessions, {
      sid: 'sid-g-id',
      side: { identifier: 'alice@example.com' },
    });
    (fastify.repositories.oauthClients.findByClientId as unknown as Mock).mockResolvedValue(CLIENT);

    const { reply, state } = createReply();
    await ctx.get!(
      { query: BASE_QUERY, url: '/ui/consent?...', headers: { cookie }, ip: '127.0.0.1' },
      reply
    );

    expect(state.body as string).toContain('Signed in as alice@example.com');
  });

  it('shows the user id when the side record holds no identifier', async () => {
    // A sign-in without an identifier, or a side record lost from Redis: the
    // screen still names the account, by its stable subject id.
    const { fastify, ctx, sessions } = makeFastify();
    await consentRoute(fastify);
    const { cookie } = await sessions.signIn({
      sid: 'sid-g-noid',
      realmId: REALM.id,
      userId: 'user-1',
    });
    (fastify.repositories.oauthClients.findByClientId as unknown as Mock).mockResolvedValue(CLIENT);

    const { reply, state } = createReply();
    await ctx.get!(
      { query: BASE_QUERY, url: '/ui/consent?...', headers: { cookie }, ip: '127.0.0.1' },
      reply
    );

    expect(state.body as string).toContain('Signed in as user-1');
  });

  it('keeps the consent CSRF values out of the session service: they live in the side record only', async () => {
    // The token and the bindings change on every consent step; a Postgres
    // write for each would cost more than they are worth (#488). Rendering
    // the screen creates no session and puts nothing on the one it resolved.
    const { fastify, ctx, sessions } = makeFastify();
    await consentRoute(fastify);
    const { session, cookie } = await signIn(sessions, { sid: 'sid-g-side' });
    (fastify.repositories.oauthClients.findByClientId as unknown as Mock).mockResolvedValue(CLIENT);

    const { reply } = createReply();
    await ctx.get!(
      {
        query: { ...BASE_QUERY, resource: ['https://api.example.com/v1'] },
        url: '/ui/consent?...',
        headers: { cookie },
        ip: '127.0.0.1',
      },
      reply
    );

    expect(sessions.service.create).not.toHaveBeenCalled();
    expect(sessions.service.revoke).not.toHaveBeenCalled();
    const stored = sessions.service.sessions.get(session.sid);
    expect(stored).toBeDefined();
    for (const field of ['csrfToken', 'apiCsrfToken', 'consentScopes', 'consentResources']) {
      expect(stored).not.toHaveProperty(field);
    }
    const side = await sessions.sideRecord(session);
    expect(side.csrfToken).toEqual(expect.any(String));
    expect(JSON.stringify(stored)).not.toContain(side.csrfToken);
    expect(JSON.stringify(stored)).not.toContain('https://api.example.com/v1');
    expect(side.consentScopes).toEqual({ 'app-123': ['email'] });
    expect(side.consentResources).toEqual({ 'app-123': ['https://api.example.com/v1'] });
  });

  it('renders RFC 8707 resource fields from the validated query, never from request.url', async () => {
    const { fastify, ctx, sessions } = makeFastify();
    await consentRoute(fastify);
    const { cookie } = await signIn(sessions, { sid: 'sid-g2' });
    (fastify.repositories.oauthClients.findByClientId as unknown as Mock).mockResolvedValue(CLIENT);

    const { reply, state } = createReply();
    await ctx.get!(
      {
        query: { ...BASE_QUERY, resource: ['https://api.example.com/v1'] },
        // `?resource` to Fastify's parser (unknown key, stripped unvalidated),
        // `resource` to `URLSearchParams`. See oauth/authorize.ts.
        url: '/ui/consent??resource=system&resource=https%3A%2F%2Fapi.example.com%2Fv1',
        headers: { cookie },
        ip: '127.0.0.1',
      },
      reply
    );

    const html = state.body as string;
    expect(html).toContain('name="resource" value="https://api.example.com/v1"');
    expect(html).not.toContain('value="system"');
  });

  it('names the requested RFC 8707 resource as the audience, over the client default', async () => {
    // The `resource` overrides `client.audience` in the token's `aud`
    // (`resolveAudience`), so the screen must name it: the grant the user
    // approves is for the resource server they were shown.
    const { fastify, ctx, sessions } = makeFastify();
    await consentRoute(fastify);
    const { session, cookie } = await signIn(sessions, { sid: 'sid-g3' });
    (fastify.repositories.oauthClients.findByClientId as unknown as Mock).mockResolvedValue({
      ...CLIENT,
      audience: ['https://default.example.com'],
    });

    const { reply, state } = createReply();
    await ctx.get!(
      {
        query: { ...BASE_QUERY, resource: ['https://api.example.com/v1'] },
        url: '/ui/consent?client_id=app-123&scope=email&resource=https%3A%2F%2Fapi.example.com%2Fv1',
        headers: { cookie },
        ip: '127.0.0.1',
      },
      reply
    );

    const html = state.body as string;
    expect(html).toContain('Tokens will be valid for:</strong> https://api.example.com/v1');
    expect(html).not.toContain('https://default.example.com');
    // The rendered resources are bound to the session's side record, like the
    // scopes, so the POST records what the user saw rather than what the form
    // carries.
    expect((await sessions.sideRecord(session)).consentResources).toEqual({
      'app-123': ['https://api.example.com/v1'],
    });
  });

  it('refuses a QAuth API audience the client does not list, and binds nothing (#509)', async () => {
    const { fastify, ctx, sessions } = makeFastify();
    await consentRoute(fastify);
    const { session, cookie } = await signIn(sessions, { sid: 'sid-509' });
    (fastify.repositories.oauthClients.findByClientId as unknown as Mock).mockResolvedValue(CLIENT);

    const { reply, state } = createReply();
    await ctx.get!(
      {
        query: { ...BASE_QUERY, resource: ['urn:qauth:aud:admin:v1-rc.0'] },
        url: '/ui/consent?...',
        headers: { cookie },
        ip: '127.0.0.1',
      },
      reply
    );

    expect(state.redirected).toContain('error=invalid_target');
    expect(state.body).toBeUndefined();
    expect((await sessions.sideRecord(session)).consentResources).toEqual({});
  });

  it('shows a QAuth API audience the client lists (#509)', async () => {
    const { fastify, ctx, sessions } = makeFastify();
    await consentRoute(fastify);
    const { cookie } = await signIn(sessions, { sid: 'sid-509-listed' });
    (fastify.repositories.oauthClients.findByClientId as unknown as Mock).mockResolvedValue({
      ...CLIENT,
      audience: ['urn:qauth:aud:account:v1-rc.1'],
    });

    const { reply, state } = createReply();
    await ctx.get!(
      {
        query: { ...BASE_QUERY, resource: ['urn:qauth:aud:account:v1-rc.1'] },
        url: '/ui/consent?...',
        headers: { cookie },
        ip: '127.0.0.1',
      },
      reply
    );

    expect(state.body as string).toContain(
      'Tokens will be valid for:</strong> urn:qauth:aud:account:v1-rc.1'
    );
  });

  it('keeps naming the client default audience when the request has no resource', async () => {
    const { fastify, ctx, sessions } = makeFastify();
    await consentRoute(fastify);
    const { cookie } = await signIn(sessions, { sid: 'sid-g4' });
    (fastify.repositories.oauthClients.findByClientId as unknown as Mock).mockResolvedValue({
      ...CLIENT,
      audience: ['https://default.example.com'],
    });

    const { reply, state } = createReply();
    await ctx.get!(
      {
        query: BASE_QUERY,
        url: '/ui/consent?client_id=app-123&scope=email',
        headers: { cookie },
        ip: '127.0.0.1',
      },
      reply
    );

    expect(state.body as string).toContain(
      'Tokens will be valid for:</strong> https://default.example.com'
    );
  });
  it('lists beside the client’s audience the resource a token mapper adds (#703)', async () => {
    const { fastify, ctx, sessions } = makeFastify();
    Object.assign(fastify.repositories, {
      protectedResources: {
        listByRealm: async () => [
          {
            resource: 'https://orders.example.com',
            scopes: [],
            anyClient: true,
            clientIds: [],
            accessTokenSigningAlg: null,
            status: 'approved',
          },
        ],
      },
      tokenMappers: {
        listForToken: async () => [
          { id: 'm0', definition: { type: 'audience', resource: 'https://orders.example.com' } },
        ],
      },
    });
    await consentRoute(fastify);
    const { cookie } = await signIn(sessions, { sid: 'sid-g5' });
    (fastify.repositories.oauthClients.findByClientId as unknown as Mock).mockResolvedValue({
      ...CLIENT,
      audience: ['https://default.example.com'],
    });

    const { reply, state } = createReply();
    await ctx.get!(
      {
        query: BASE_QUERY,
        url: '/ui/consent?client_id=app-123&scope=email',
        headers: { cookie },
        ip: '127.0.0.1',
      },
      reply
    );

    expect(state.body as string).toContain(
      'Tokens will be valid for:</strong> https://default.example.com, https://orders.example.com'
    );
  });
  it("rendering does not extend the session: the side record expires with the session's end", async () => {
    // The session lasts an hour (FAKE_SESSION_LIFETIME_MS) and is 45 minutes old.
    const { fastify, ctx, sessions } = makeFastify();
    await consentRoute(fastify);
    const { session, cookie } = await signIn(sessions, {
      sid: 'sid-g5',
      authTime: Date.now() - 45 * 60 * 1000,
    });
    const end = session.expiresAt;
    (fastify.repositories.oauthClients.findByClientId as unknown as Mock).mockResolvedValue(CLIENT);

    const handler = ctx.get;
    if (!handler) throw new Error('Handler missing');
    const { reply } = createReply();
    await handler(
      {
        query: BASE_QUERY,
        url: '/ui/consent?...',
        headers: { cookie },
        ip: '127.0.0.1',
      },
      reply
    );

    // The render wrote the token and the bindings, and set the record's
    // deadline to the session's absolute end: at most the 15 minutes left.
    expect((await sessions.sideRecord(session)).csrfToken).toEqual(expect.any(String));
    expect(sessions.redis.expiries.get(`browser-session-side:${REALM.id}:sid-g5`)).toBe(end);
    expect(end - Date.now()).toBeGreaterThan(0);
    expect(end - Date.now()).toBeLessThanOrEqual(15 * 60 * 1000);
  });
});

// ADR-014 §11 (#845): the page names an agent client as an AI agent, in
// QAuth's words, and says how long it may keep working: until the person
// revokes it, or, when the realm sets `sso_max_lifespan`, until that long
// after the sign-in at the latest (#552). The line says "This app", never the
// name the client declared, which the page shows only labelled as declared
// (ADR-019 Decision 6, #593).
describe('UI /ui/consent GET — an agent client (ADR-014 §11, #845)', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  const AGENT_LINE = 'is an AI agent.';
  const PERSISTENCE_LINE = 'It may keep working until you revoke it';

  async function renderFor(
    client: Record<string, unknown>,
    realm = REALM
  ): Promise<{ html: string; statusCode?: number }> {
    const { fastify, ctx, sessions } = makeFastify();
    await consentRoute(fastify);
    const { cookie } = await signIn(sessions, { sid: 'sid-agent' });
    (fastify.repositories.oauthClients.findByClientId as unknown as Mock).mockResolvedValue(client);
    const { reply, state } = createReply();
    await ctx.get!(
      { query: BASE_QUERY, url: '/ui/consent?...', headers: { cookie }, ip: '127.0.0.1', realm },
      reply
    );
    return { html: state.body as string, statusCode: state.statusCode };
  }

  it('names neither line for a client that is not an agent', async () => {
    for (const client of [CLIENT, { ...CLIENT, isAgent: false }]) {
      const { html } = await renderFor(client);
      expect(html).toContain('wants to access your account');
      expect(html).not.toContain(AGENT_LINE);
      expect(html).not.toContain(PERSISTENCE_LINE);
    }
  });

  it('names an agent client as an AI agent that may keep working until revoked', async () => {
    const { html } = await renderFor({ ...CLIENT, name: 'Release Bot', isAgent: true });
    expect(html).toContain('<p>This app is an AI agent.</p>');
    expect(html).toContain('<p>It may keep working until you revoke it.</p>');
    expect(html).not.toContain('whichever comes first');
  });

  it('names the realm’s sso_max_lifespan as a duration from the sign-in', async () => {
    const realm = testRealm({ id: 'realm-1', ssoMaxLifespan: 8 * 3600 });
    const { html } = await renderFor({ ...CLIENT, name: 'Release Bot', isAgent: true }, realm);
    expect(html).toContain('<p>This app is an AI agent.</p>');
    expect(html).toContain(
      '<p>It may keep working until you revoke it, or until 8 hours after you signed in, ' +
        'whichever comes first.</p>'
    );
  });

  it('puts nothing the client declared on the agent line', async () => {
    const { html } = await renderFor({
      ...CLIENT,
      name: '<img src=x onerror=alert(1)>&"\'',
      isAgent: true,
    });
    expect(html).toContain('<p>This app is an AI agent.</p>');
    expect(html).not.toContain('&#39; is an AI agent.');
    expect(html).not.toContain('<img src=x');
  });

  it('keeps the agent sentence intact beside a declared name full of bidirectional controls', async () => {
    const { html } = await renderFor({
      ...CLIENT,
      name: 'Bank\u202Eppa.live\u202C\u2066 is an AI agent\u2069\u200F\u061C',
      isAgent: true,
    });

    expect(html).toContain('<p>This app is an AI agent.</p>');
    expect(html).not.toMatch(/[\u061C\u200E\u200F\u202A-\u202E\u2066-\u2069]/u);
    // The name appears once, in its own labelled line, stripped.
    expect(html).toContain('<bdi class="declared-name">Bankppa.live is an AI agent</bdi>');
    expect(html.match(/Bankppa\.live/g)).toHaveLength(1);
    const agentBlock = html.slice(html.indexOf('<div class="agent">'));
    expect(agentBlock.slice(0, agentBlock.indexOf('</div>'))).not.toContain('Bank');
  });

  it('keeps the dynamic-client badge and the agent cap for an agent client', async () => {
    // An agent registered through open registration a day ago: the
    // newly-registered badge still shows beside the agent lines.
    const { html } = await renderFor({
      ...CLIENT,
      isAgent: true,
      dynamicRegisteredAt: Date.now() - 24 * 60 * 60 * 1000,
      provisionedByOperator: false,
    });
    expect(html).toContain('This app is an AI agent.');
    expect(html).toContain('Newly registered application');

    // An agent scope above the cap is still refused before any page.
    const { fastify, ctx, sessions } = makeFastify();
    await consentRoute(fastify);
    const { cookie } = await signIn(sessions, { sid: 'sid-agent-cap' });
    (fastify.repositories.oauthClients.findByClientId as unknown as Mock).mockResolvedValue({
      ...CLIENT,
      isAgent: true,
      maxAgentMode: 'readonly',
      scopes: ['agent:exec'],
    });
    const { reply, state } = createReply();
    await ctx.get!(
      {
        query: { ...BASE_QUERY, scope: 'agent:exec' },
        url: '/ui/consent?...',
        headers: { cookie },
        ip: '127.0.0.1',
      },
      reply
    );
    expect(state.redirected).toContain('error=invalid_scope');
    expect(state.body).toBeUndefined();
  });
});

describe('UI /ui/consent — the page an agent client was shown (ADR-014 §11, #845)', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  const POST_BODY = {
    decision: 'allow',
    allow_forever: '1',
    client_id: 'app-123',
    redirect_uri: 'https://example.com/cb',
    state: 'xyz',
    scope: 'email',
    code_challenge: 'A'.repeat(43),
    code_challenge_method: 'S256',
    response_type: 'code',
  };

  it('binds whether the page was the agent’s', async () => {
    for (const isAgent of [true, false]) {
      const { fastify, ctx, sessions } = makeFastify();
      await consentRoute(fastify);
      const { session, cookie } = await signIn(sessions, { sid: `sid-bind-${isAgent}` });
      (fastify.repositories.oauthClients.findByClientId as unknown as Mock).mockResolvedValue({
        ...CLIENT,
        isAgent,
      });
      const { reply } = createReply();
      await ctx.get!(
        { query: BASE_QUERY, url: '/ui/consent?...', headers: { cookie }, ip: '127.0.0.1' },
        reply
      );

      expect((await sessions.sideRecord(session)).consentAgent).toEqual({ 'app-123': isAgent });
    }
  });

  it.each([
    { shown: false, now: true, why: 'became an agent after a page that named none' },
    { shown: true, now: false, why: 'stopped being an agent after the agent’s page' },
  ])(
    'grants nothing and starts over at /oauth/authorize for a client that $why',
    async ({ shown, now }) => {
      const { fastify, ctx, sessions } = makeFastify();
      await consentRoute(fastify);
      const csrf = `csrf-flip-${shown}`;
      const { cookie } = await signIn(sessions, {
        sid: `sid-flip-${shown}`,
        side: {
          csrfToken: csrf,
          consentScopes: { 'app-123': ['email'] },
          consentAgent: { 'app-123': shown },
        },
      });
      // A CIMD document that changed `is_agent` between the GET and the POST.
      (fastify.repositories.oauthClients.findByClientId as unknown as Mock).mockResolvedValue({
        ...CLIENT,
        isAgent: now,
      });

      const { reply, state } = createReply();
      await ctx.post!(
        {
          body: { ...POST_BODY, csrf_token: csrf, resource: ['https://api.example.com'] },
          headers: { cookie },
          ip: '127.0.0.1',
        },
        reply
      );

      expect(state.statusCode).toBe(302);
      const next = new URL(state.redirected ?? '', 'https://issuer.example');
      expect(next.pathname).toBe('/oauth/authorize');
      expect(next.searchParams.get('client_id')).toBe('app-123');
      expect(next.searchParams.get('state')).toBe('xyz');
      expect(next.searchParams.getAll('resource')).toEqual(['https://api.example.com']);
      expect(next.searchParams.get('code')).toBeNull();
      expect(fastify.repositories.authorizationCodes.create).not.toHaveBeenCalled();
      expect(fastify.repositories.oauthConsents.upsertGrant).not.toHaveBeenCalled();
    }
  );

  it('reads a binding without the flag as a page that named no agent', async () => {
    const { fastify, ctx, sessions } = makeFastify();
    await consentRoute(fastify);
    const csrf = 'csrf-legacy';
    // As a node of the previous release binds a page: scopes, no agent flag.
    const { cookie } = await signIn(sessions, {
      sid: 'sid-legacy',
      side: { csrfToken: csrf, consentScopes: { 'app-123': ['email'] } },
    });
    await sessions.redis.hdel(
      `browser-session-side:${REALM.id}:sid-legacy`,
      'consentAgent:app-123'
    );
    (fastify.repositories.oauthClients.findByClientId as unknown as Mock).mockResolvedValue({
      ...CLIENT,
      isAgent: true,
    });

    const { reply, state } = createReply();
    await ctx.post!(
      { body: { ...POST_BODY, csrf_token: csrf }, headers: { cookie }, ip: '127.0.0.1' },
      reply
    );

    expect(state.redirected).toMatch(/^\/oauth\/authorize\?/);
    expect(fastify.repositories.authorizationCodes.create).not.toHaveBeenCalled();
  });
});

describe('UI /ui/consent — an agent whose request a stored consent covers (#916)', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  const BOX = 'name="allow_forever"';
  const AGENT = { ...CLIENT, isAgent: true };
  /** An active stored consent of `scopes`, for `resources`. */
  const stored = (scopes: string[], resourceScopes: Record<string, string[]> = {}) => ({
    id: 'consent-1',
    scopes,
    resourceScopes,
    revokedAt: null,
  });

  /** Render the page for `client` with `consent` stored; the page and the binding. */
  async function render(
    client: Record<string, unknown>,
    consent: unknown,
    query: Record<string, unknown> = BASE_QUERY
  ) {
    const { fastify, ctx, sessions } = makeFastify();
    await consentRoute(fastify);
    const { session, cookie } = await signIn(sessions, { sid: 'sid-stored' });
    (fastify.repositories.oauthClients.findByClientId as unknown as Mock).mockResolvedValue(client);
    (fastify.repositories.oauthConsents.findActive as unknown as Mock).mockResolvedValue(consent);
    const { reply, state } = createReply();
    await ctx.get!({ query, url: '/ui/consent?...', headers: { cookie }, ip: '127.0.0.1' }, reply);
    return {
      html: state.body as string,
      side: await sessions.sideRecord(session),
      findActive: fastify.repositories.oauthConsents.findActive as unknown as Mock,
    };
  }

  it('says the stored consent keeps working until revoked, in place of the box', async () => {
    const { html, side, findActive } = await render(AGENT, stored(['email', 'read:foo']));

    expect(html).toContain(
      '<p class="remembered">Your earlier consent already covers this access. ' +
        'It keeps working until you revoke it.</p>'
    );
    expect(html).not.toContain(BOX);
    expect(html).not.toContain('Remember this decision');
    // The form says it was this page, which the POST requires beside the binding.
    expect(html).toContain('<input type="hidden" name="stored_consent" value="1" />');
    // The agent lines stay as they are.
    expect(html).toContain('<p>This app is an AI agent.</p>');
    expect(findActive).toHaveBeenCalledWith(REALM.id, 'user-1', AGENT.id);
    expect(side.consentStored).toEqual({ 'app-123': true });
  });

  it.each([
    { why: 'no consent is stored', consent: undefined, query: BASE_QUERY },
    { why: 'the stored consent lacks a scope', consent: stored(['read:foo']), query: BASE_QUERY },
    {
      why: 'the stored consent was not given for the resource named',
      consent: stored(['email'], { 'https://other.example.com': ['email'] }),
      query: { ...BASE_QUERY, resource: ['https://api.example.com'] },
    },
  ])('shows the box, ticked, when $why', async ({ consent, query }) => {
    const { html, side } = await render(AGENT, consent, query);

    expect(html).toContain('<input type="checkbox" name="allow_forever" value="1" checked />');
    expect(html).toContain('Remember this decision');
    expect(html).not.toContain('class="remembered"');
    expect(html).not.toContain('name="stored_consent"');
    expect(side.consentStored).toEqual({ 'app-123': false });
  });

  it('keeps the box for a client that is not an agent, and reads no stored consent', async () => {
    // prompt=consent shows the page to a client whose stored consent covers it.
    const { html, side, findActive } = await render(CLIENT, stored(['email']), {
      ...BASE_QUERY,
      prompt: 'consent',
    });

    expect(html).toContain(BOX);
    expect(html).not.toContain('class="remembered"');
    expect(html).not.toContain('name="stored_consent"');
    expect(findActive).not.toHaveBeenCalled();
    expect(side.consentStored).toEqual({ 'app-123': false });
  });

  const POST_BODY = {
    decision: 'allow',
    client_id: 'app-123',
    redirect_uri: 'https://example.com/cb',
    state: 'xyz',
    scope: 'email',
    code_challenge: 'A'.repeat(43),
    code_challenge_method: 'S256',
    response_type: 'code',
  };

  /** Post `body` as the answer to a page bound with `side`; the code row and the grant. */
  async function decide(
    client: Record<string, unknown>,
    side: { consentAgent: Record<string, boolean>; consentStored?: Record<string, boolean> },
    body: Record<string, unknown>
  ) {
    const { fastify, ctx, sessions } = makeFastify();
    await consentRoute(fastify);
    const csrf = 'csrf-stored';
    const { cookie } = await signIn(sessions, {
      sid: 'sid-decide',
      side: { csrfToken: csrf, consentScopes: { 'app-123': ['email'] }, ...side },
    });
    (fastify.repositories.oauthClients.findByClientId as unknown as Mock).mockResolvedValue(client);
    const { reply, state } = createReply();
    await ctx.post!(
      { body: { ...body, csrf_token: csrf }, headers: { cookie }, ip: '127.0.0.1' },
      reply
    );
    const create = fastify.repositories.authorizationCodes.create as unknown as Mock;
    return {
      redirected: state.redirected,
      row: create.mock.calls[0]?.[0],
      upsertGrant: fastify.repositories.oauthConsents.upsertGrant as unknown as Mock,
    };
  }

  it('records the code of the page without the box as remembered, and stores no consent of its own', async () => {
    // A hand-made allow_forever changes nothing: the page had no box.
    const page = { ...POST_BODY, stored_consent: '1' };
    for (const body of [page, { ...page, allow_forever: '1' }]) {
      emitUserEventMock.mockClear();
      const { redirected, row, upsertGrant } = await decide(
        AGENT,
        { consentAgent: { 'app-123': true }, consentStored: { 'app-123': true } },
        body
      );

      expect(new URL(redirected ?? '').searchParams.get('code')).toBeTruthy();
      expect(row).toMatchObject({ remembered: true, agentClient: true, scopes: ['email'] });
      expect(upsertGrant).not.toHaveBeenCalled();
      expect(emitted('urn:qauth:event:consent.granted:v1-rc.0')?.data).toEqual({
        scopes: ['email'],
        remembered: true,
      });
    }
  });

  it.each([
    { box: 'unticked', body: POST_BODY, remembered: false },
    { box: 'ticked', body: { ...POST_BODY, allow_forever: '1' }, remembered: true },
  ])(
    'records an agent code from the page with the box $box as remembered=$remembered',
    async ({ body, remembered }) => {
      const { row, upsertGrant } = await decide(
        AGENT,
        { consentAgent: { 'app-123': true }, consentStored: { 'app-123': false } },
        body
      );

      expect(row).toMatchObject({ remembered, agentClient: true });
      expect(upsertGrant).toHaveBeenCalledTimes(remembered ? 1 : 0);
    }
  );

  it.each([
    { box: 'unticked', body: POST_BODY, remembered: false },
    { box: 'ticked', body: { ...POST_BODY, allow_forever: '1' }, remembered: true },
  ])(
    'reads a page with the box $box, posted after another tab bound the stored consent, as the box',
    async ({ body, remembered }) => {
      // The page was rendered before a covering consent was stored; a second
      // tab's GET since then rebound the client as the page without the box.
      // The form carries no stored_consent, so its own box decides.
      const { row, upsertGrant } = await decide(
        AGENT,
        { consentAgent: { 'app-123': true }, consentStored: { 'app-123': true } },
        body
      );

      expect(row).toMatchObject({ remembered, agentClient: true });
      expect(upsertGrant).toHaveBeenCalledTimes(remembered ? 1 : 0);
    }
  );

  it('reads stored_consent posted against a binding that showed the box as the box', async () => {
    const { row, upsertGrant } = await decide(
      AGENT,
      { consentAgent: { 'app-123': true }, consentStored: { 'app-123': false } },
      { ...POST_BODY, stored_consent: '1' }
    );

    expect(row).toMatchObject({ remembered: false, agentClient: true });
    expect(upsertGrant).not.toHaveBeenCalled();
  });

  it('reads a binding without the flag, or one on a page that named no agent, as the box', async () => {
    // A node of the previous release binds no flag; the box's answer decides.
    const { fastify, ctx, sessions } = makeFastify();
    await consentRoute(fastify);
    const { cookie } = await signIn(sessions, {
      sid: 'sid-unflagged',
      side: {
        csrfToken: 'csrf-unflagged',
        consentScopes: { 'app-123': ['email'] },
        consentAgent: { 'app-123': true },
      },
    });
    await sessions.redis.hdel(
      `browser-session-side:${REALM.id}:sid-unflagged`,
      'consentStored:app-123'
    );
    (fastify.repositories.oauthClients.findByClientId as unknown as Mock).mockResolvedValue(AGENT);
    const { reply } = createReply();
    await ctx.post!(
      {
        body: { ...POST_BODY, stored_consent: '1', csrf_token: 'csrf-unflagged' },
        headers: { cookie },
        ip: '127.0.0.1',
      },
      reply
    );
    const create = fastify.repositories.authorizationCodes.create as unknown as Mock;
    expect(create.mock.calls[0]?.[0]).toMatchObject({ remembered: false });

    // A flag beside a page that named no agent counts for nothing.
    const { row } = await decide(
      CLIENT,
      { consentAgent: { 'app-123': false }, consentStored: { 'app-123': true } },
      { ...POST_BODY, stored_consent: '1' }
    );
    expect(row).toMatchObject({ remembered: false, agentClient: false });
  });
});

describe('UI /ui/consent GET — who the client is (ADR-019 Decision 6, #593)', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  /** Render the screen for `client`, requested with `redirectUri`. */
  async function render(client: Record<string, unknown>, redirectUri = 'https://example.com/cb') {
    const { fastify, ctx, sessions } = makeFastify();
    await consentRoute(fastify);
    const { session, cookie } = await signIn(sessions, { sid: 'sid-display' });
    (fastify.repositories.oauthClients.findByClientId as unknown as Mock).mockResolvedValue({
      ...CLIENT,
      redirectUris: [redirectUri],
      ...client,
    });
    const { reply, state } = createReply();
    const run = ctx.get!(
      {
        query: { ...BASE_QUERY, redirect_uri: redirectUri },
        url: '/ui/consent?...',
        headers: { cookie },
        ip: '127.0.0.1',
      },
      reply
    );
    return { run, state, sideRecord: () => sessions.sideRecord(session) };
  }

  /** The visible text of the page's card, tags removed, in order. */
  function cardText(html: string): string {
    const card = html.slice(html.indexOf('<form class="card"'));
    return card.replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ');
  }

  it('leads with the verified domain of a client an admin registered, its registrable domain in bold', async () => {
    const { run, state } = await render({ verifiedDomain: 'app.example.com' });
    await run;
    const html = state.body as string;
    expect(html).toContain(
      '<h1><span class="domain">app.<strong>example.com</strong></span> wants to access your account</h1>'
    );
    expect(html).toContain('<title>Authorize app.example.com</title>');
    expect(html).toContain('Verified by the operator of this server.');
    expect(html).not.toContain('could not verify');
  });

  it('shows the declared name only below the verified domain, marked as declared', async () => {
    const { run, state } = await render({ verifiedDomain: 'app.example.com' });
    await run;
    const text = cardText(state.body as string);
    expect(text).toContain('Name declared by the app: Test App');
    expect(text.indexOf('Test App')).toBeGreaterThan(text.indexOf('example.com'));
    expect(text.indexOf('Test App')).toBeGreaterThan(text.indexOf('wants to access your account'));
    expect(state.body as string).not.toContain('<title>Authorize Test App');
  });

  it('says an app with no verified domain is unverified, names where the code goes, then the declared name', async () => {
    const { run, state } = await render(
      {
        provisionedByOperator: false,
        dynamicRegisteredAt: Date.now() - 60_000,
        metadata: { registrationType: 'dynamic' },
        // A self-registered client never shows a domain, whatever its row holds.
        verifiedDomain: 'bank.example',
      },
      'https://notes-helper.example.net/cb'
    );
    await run;
    const html = state.body as string;
    expect(html).toContain('<h1>An unverified app wants to access your account</h1>');
    expect(html).toContain('<title>Authorize an unverified app</title>');
    expect(html).toContain('This server could not verify who runs this app.');
    expect(html).not.toContain('bank.example');
    const text = cardText(html);
    expect(text).toContain('You will be redirected to: notes-helper.example.net');
    expect(text.indexOf('Test App')).toBeGreaterThan(text.indexOf('notes-helper.example.net'));
    expect(text).toContain('Newly registered application');
  });

  it('flags a verified domain under a shared-hosting suffix', async () => {
    const { run, state } = await render({ verifiedDomain: 'alice.eu.org' });
    await run;
    const html = state.body as string;
    expect(html).toContain('<span class="domain"><strong>alice.eu.org</strong></span>');
    expect(html).toContain('This address is on a shared hosting service');
  });

  it('shows a loopback redirect as this device with a warning for a client an admin registered too', async () => {
    const { run, state } = await render(
      { verifiedDomain: 'app.example.com' },
      'http://127.0.0.1:8080/cb'
    );
    await run;
    const html = state.body as string;
    expect(html).toContain('<strong>You will be redirected to:</strong> this device');
    expect(html).toContain('This app will receive your authorization code on this device.');
    expect(html).not.toContain('127.0.0.1:8080</code>');
  });

  it('shows a native app by its scheme', async () => {
    const { run, state } = await render({}, 'com.example.notes:/callback');
    await run;
    expect(cardText(state.body as string)).toContain(
      'You will be redirected to: the app com.example.notes'
    );
  });

  it('strips control and bidirectional characters from the declared name, and shows no client link or logo', async () => {
    const { run, state } = await render({
      name: 'Bank\u202Eppa.live\u202C\u200B',
      metadata: {
        registrationType: 'dynamic',
        logo_uri: 'https://cdn.example.net/logo.png',
        logoUri: 'https://cdn.example.net/logo.png',
        homepage_uri: 'https://cdn.example.net/home',
        client_uri: 'https://cdn.example.net/about',
      },
    });
    await run;
    const html = state.body as string;
    expect(html).toContain('<bdi class="declared-name">Bankppa.live</bdi>');
    expect(html).not.toMatch(/[\u202A-\u202E\u2066-\u2069\u200B]/u);
    expect(html).not.toContain('cdn.example.net');
    expect(html).not.toContain('<img');
  });

  it('leads with the host of a CIMD client id URL, from the resolved document', async () => {
    const clientId = 'https://notes.example.com/client.json';
    const redirectUri = 'https://notes.example.com/cb';
    const row = {
      ...CLIENT,
      clientId,
      redirectUris: [redirectUri],
      provisionedByOperator: false,
      // Ignored for a CIMD client: only its client id URL is verified.
      verifiedDomain: 'bank.example',
      metadata: { registrationType: 'cimd', client_id_metadata_url: clientId },
    };
    vi.mocked(fetchAndValidateCimdDocument).mockResolvedValueOnce({
      client_id: clientId,
      client_name: 'Example Notes',
      redirect_uris: [redirectUri],
      logo_uri: 'https://cdn.example.net/logo.png',
    });
    const { fastify, ctx, sessions } = makeFastify();
    await consentRoute(fastify);
    const { cookie } = await signIn(sessions, { sid: 'sid-display-cimd' });
    (fastify.repositories.oauthClients.findByClientId as unknown as Mock).mockResolvedValue(row);
    Object.assign(fastify.repositories.oauthClients, {
      upsertCimdClient: vi.fn().mockResolvedValue(row),
    });
    const { reply, state } = createReply();
    await ctx.get!(
      {
        query: { ...BASE_QUERY, client_id: clientId, redirect_uri: redirectUri },
        url: '/ui/consent?...',
        headers: { cookie },
        ip: '127.0.0.1',
      },
      reply
    );

    const html = state.body as string;
    expect(html).toContain(
      '<h1><span class="domain">notes.<strong>example.com</strong></span> wants to access your account</h1>'
    );
    expect(html).toContain("The app's details are published at this address.");
    expect(html).not.toContain('bank.example');
    expect(html).not.toContain('cdn.example.net');
    const text = cardText(html);
    expect(text.indexOf('Test App')).toBeGreaterThan(text.indexOf('notes.example.com'));
  });

  it('refuses the screen, binding nothing, when it cannot show where the code goes', async () => {
    const { run, sideRecord } = await render({}, 'https://[2001:db8::1]/cb');
    await expect(run).rejects.toThrow(InvalidRequestError);
    const side = await sideRecord();
    expect(side.consentScopes?.['app-123']).toBeUndefined();
    expect(side.csrfToken).toBeUndefined();
  });
});

describe('UI /ui/consent POST — allow/deny', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('deny path redirects to redirect_uri with error=access_denied and preserves state', async () => {
    const { fastify, ctx, sessions } = makeFastify();
    await consentRoute(fastify);
    const csrf = 'csrf-token-value-deny';
    const { session, cookie } = await signIn(sessions, { sid: 'sid-d', side: { csrfToken: csrf } });
    (fastify.repositories.oauthClients.findByClientId as unknown as Mock).mockResolvedValue(CLIENT);

    const { reply, state } = createReply();
    await ctx.post!(
      {
        body: {
          decision: 'deny',
          csrf_token: csrf,
          client_id: 'app-123',
          redirect_uri: 'https://example.com/cb',
          state: 'xyz',
          scope: 'email',
          code_challenge: 'A'.repeat(43),
          code_challenge_method: 'S256',
          response_type: 'code',
        },
        headers: { cookie },
        ip: '127.0.0.1',
      },
      reply
    );

    expect(state.redirected).toContain('https://example.com/cb');
    expect(state.redirected).toContain('error=access_denied');
    expect(state.redirected).toContain('state=xyz');
    // RFC 9207 §2 (#282): a user-denied request is still an authorization
    // response, so it identifies the AS exactly like a success does.
    expect(issOf(state.redirected)).toBe(DISCOVERY_ISSUER);
    expect(fastify.repositories.authorizationCodes.create).not.toHaveBeenCalled();
    expect(emitUserEventMock).toHaveBeenCalledExactlyOnceWith(
      expect.anything(),
      'urn:qauth:event:consent.denied:v1-rc.0',
      { error: 'access_denied' },
      { realmId: 'realm-1', userId: 'user-1', clientId: 'app-123', actor: 'user' }
    );
    // A decided form cannot be submitted again: the token is burned on Deny too.
    expect((await sessions.sideRecord(session)).csrfToken).toBeUndefined();
  });

  it('rejects when CSRF token does not match', async () => {
    const { fastify, ctx, sessions } = makeFastify();
    await consentRoute(fastify);
    const { cookie } = await signIn(sessions, {
      sid: 'sid-bad',
      side: { csrfToken: 'expected-csrf-token' },
    });

    const { reply } = createReply();
    await expect(
      ctx.post!(
        {
          body: {
            decision: 'allow',
            csrf_token: 'attacker-guessed',
            client_id: 'app-123',
            redirect_uri: 'https://example.com/cb',
            code_challenge: 'A'.repeat(43),
            code_challenge_method: 'S256',
            response_type: 'code',
          },
          headers: { cookie },
          ip: '127.0.0.1',
        },
        reply
      )
    ).rejects.toBeInstanceOf(InvalidCsrfTokenError);
    // The posted client_id is not resolved before the check, so the event names no client.
    expect(emitUserEventMock).toHaveBeenCalledExactlyOnceWith(
      expect.anything(),
      'urn:qauth:event:request.csrf_rejected:v1-rc.0',
      { form: 'consent' },
      { userId: 'user-1', actor: 'user' }
    );
  });

  it('allow + allow_forever persists consent and issues an authorization code', async () => {
    const { fastify, ctx, sessions } = makeFastify();
    await consentRoute(fastify);
    const csrf = 'csrf-token-allow';
    const { session, cookie } = await signIn(sessions, {
      sid: 'sid-a',
      side: { csrfToken: csrf, consentScopes: { 'app-123': ['email'] } },
    });
    (fastify.repositories.oauthClients.findByClientId as unknown as Mock).mockResolvedValue(CLIENT);

    const { reply, state } = createReply();
    await ctx.post!(
      {
        body: {
          decision: 'allow',
          allow_forever: '1',
          csrf_token: csrf,
          client_id: 'app-123',
          redirect_uri: 'https://example.com/cb',
          state: 'xyz',
          scope: 'email',
          code_challenge: 'A'.repeat(43),
          code_challenge_method: 'S256',
          response_type: 'code',
        },
        headers: { cookie },
        ip: '127.0.0.1',
      },
      reply
    );

    expect(fastify.repositories.oauthConsents.upsertGrant).toHaveBeenCalledWith(
      'realm-1',
      'user-1',
      'client-uuid-1',
      ['email'],
      [],
      expect.objectContaining({ tx: true })
    );
    expect(fastify.repositories.authorizationCodes.create).toHaveBeenCalledOnce();
    expect(state.redirected).toContain('https://example.com/cb');
    expect(state.redirected).toContain('code=');
    expect(state.redirected).toContain('state=xyz');
    // #282: consent Allow is the authorization success response.
    expect(issOf(state.redirected)).toBe(DISCOVERY_ISSUER);
    // The token is burned so the form cannot be replayed; the next render
    // mints a fresh one.
    expect((await sessions.sideRecord(session)).csrfToken).toBeUndefined();
  });

  /** Submit Allow for `email` from the signed-in browser `cookie`. */
  async function allow(
    ctx: TestContext,
    cookie: string,
    csrf: string,
    extra: Record<string, string> = {}
  ) {
    const { reply, state } = createReply();
    await ctx.post!(
      {
        body: {
          ...extra,
          decision: 'allow',
          csrf_token: csrf,
          client_id: 'app-123',
          redirect_uri: 'https://example.com/cb',
          state: 'xyz',
          scope: 'email',
          code_challenge: 'A'.repeat(43),
          code_challenge_method: 'S256',
          response_type: 'code',
        },
        headers: { cookie },
        ip: '127.0.0.1',
      },
      reply
    );
    return state;
  }

  it('stores the session’s sid on the code and records the client in the same transaction (#549)', async () => {
    const { fastify, ctx, sessions } = makeFastify();
    await consentRoute(fastify);
    const csrf = 'csrf-token-sid';
    const { cookie } = await signIn(sessions, {
      sid: 'sid-consent',
      side: { csrfToken: csrf, consentScopes: { 'app-123': ['email'] } },
    });
    (fastify.repositories.oauthClients.findByClientId as unknown as Mock).mockResolvedValue(CLIENT);

    const state = await allow(ctx, cookie, csrf);

    expect(state.redirected).toContain('code=');
    const recordClient = fastify.repositories.sessions.recordClient as unknown as Mock;
    const create = fastify.repositories.authorizationCodes.create as unknown as Mock;
    expect(create).toHaveBeenCalledExactlyOnceWith(
      expect.objectContaining({ sessionId: 'sid-consent' }),
      expect.objectContaining({ tx: true })
    );
    expect(recordClient).toHaveBeenCalledExactlyOnceWith(
      'realm-1',
      'sid-consent',
      'client-uuid-1',
      create.mock.calls[0][1]
    );
    // READ COMMITTED, so the share lock sees a sign-out that made it wait.
    expect(fastify.db.transaction).toHaveBeenCalledWith(expect.any(Function), {
      isolationLevel: 'read committed',
    });
    // Recorded first: a session that ended gets no code at all.
    expect(recordClient.mock.invocationCallOrder[0]).toBeLessThan(
      (fastify.repositories.authorizationCodes.create as unknown as Mock).mock
        .invocationCallOrder[0]
    );
  });

  it('issues no code when the session ended under the request, and goes back through login (#549)', async () => {
    const { fastify, ctx, sessions } = makeFastify();
    await consentRoute(fastify);
    const csrf = 'csrf-token-ended';
    const { cookie } = await signIn(sessions, {
      sid: 'sid-ended',
      side: { csrfToken: csrf, consentScopes: { 'app-123': ['email'] } },
    });
    (fastify.repositories.oauthClients.findByClientId as unknown as Mock).mockResolvedValue(CLIENT);
    // A sign-out committed between the cookie's check and the code's
    // transaction: the share lock finds no live session.
    (fastify.repositories.sessions.recordClient as unknown as Mock).mockResolvedValue(false);

    const state = await allow(ctx, cookie, csrf);

    expect(fastify.repositories.authorizationCodes.create).not.toHaveBeenCalled();
    expect(state.redirected).toContain('/ui/login?return_to=');
    expect(state.redirected).not.toContain('code=');
    const stashed = (fastify.sessionUtils.setSession as unknown as Mock).mock.calls
      .map((c) => c[1] as { authorizeUrl?: string })
      .find((d) => typeof d?.authorizeUrl === 'string');
    expect(stashed?.authorizeUrl).toContain('/oauth/authorize?');
    expect(stashed?.authorizeUrl).toContain('client_id=app-123');
    expect(emitUserEventMock).not.toHaveBeenCalledWith(
      expect.anything(),
      'urn:qauth:event:consent.granted:v1-rc.0',
      expect.anything(),
      expect.anything()
    );
    // Recorded as /oauth/authorize records it.
    expect(emitUserEventMock).toHaveBeenCalledWith(
      expect.anything(),
      'urn:qauth:event:authorization.failed:v1-rc.0',
      { error: 'login_required', reason: 'session_ended_during_authorization' },
      { realmId: 'realm-1', userId: 'user-1', clientId: 'app-123', actor: 'user' }
    );
  });

  it('remembers the grant in the code’s transaction, once the session is recorded live (#549)', async () => {
    const { fastify, ctx, sessions } = makeFastify();
    await consentRoute(fastify);
    const csrf = 'csrf-token-remember';
    const { cookie } = await signIn(sessions, {
      sid: 'sid-remember',
      side: { csrfToken: csrf, consentScopes: { 'app-123': ['email'] } },
    });
    (fastify.repositories.oauthClients.findByClientId as unknown as Mock).mockResolvedValue(CLIENT);

    const state = await allow(ctx, cookie, csrf, { allow_forever: '1' });

    expect(state.redirected).toContain('code=');
    const recordClient = fastify.repositories.sessions.recordClient as unknown as Mock;
    const upsertGrant = fastify.repositories.oauthConsents.upsertGrant as unknown as Mock;
    expect(upsertGrant).toHaveBeenCalledOnce();
    expect(upsertGrant.mock.calls[0][5]).toBe(recordClient.mock.calls[0][3]);
    expect(recordClient.mock.invocationCallOrder[0]).toBeLessThan(
      upsertGrant.mock.invocationCallOrder[0]
    );
  });

  it('remembers no grant when the session ended under the request (#549)', async () => {
    const { fastify, ctx, sessions } = makeFastify();
    await consentRoute(fastify);
    const csrf = 'csrf-token-ended-remember';
    const { cookie } = await signIn(sessions, {
      sid: 'sid-ended-remember',
      side: { csrfToken: csrf, consentScopes: { 'app-123': ['email'] } },
    });
    (fastify.repositories.oauthClients.findByClientId as unknown as Mock).mockResolvedValue(CLIENT);
    (fastify.repositories.sessions.recordClient as unknown as Mock).mockResolvedValue(false);

    const state = await allow(ctx, cookie, csrf, { allow_forever: '1' });

    expect(state.redirected).toContain('/ui/login?return_to=');
    expect(fastify.repositories.authorizationCodes.create).not.toHaveBeenCalled();
    expect(fastify.repositories.oauthConsents.upsertGrant).not.toHaveBeenCalled();
  });

  it("resolves the client and records the grant in the request's realm (#487)", async () => {
    const { fastify, ctx, sessions } = makeFastify();
    await consentRoute(fastify);
    const csrf = 'csrf-token-realm';
    // The session lives in the realm the request carries: a session of
    // another realm is no sign-in here.
    const { cookie } = await sessions.signIn({
      sid: 'sid-r',
      realmId: 'realm-2',
      userId: 'user-1',
      side: { identifier: 'a@b.com', csrfToken: csrf, consentScopes: { 'app-123': ['email'] } },
    });
    (fastify.repositories.oauthClients.findByClientId as unknown as Mock).mockResolvedValue(CLIENT);

    const { reply } = createReply();
    await ctx.post!(
      {
        body: { ...BASE_QUERY, decision: 'allow', allow_forever: '1', csrf_token: csrf },
        headers: { cookie },
        ip: '127.0.0.1',
        realm: testRealm({ id: 'realm-2' }),
      },
      reply
    );

    expect(fastify.repositories.oauthClients.findByClientId).toHaveBeenCalledWith(
      'realm-2',
      'app-123'
    );
    expect(fastify.repositories.oauthConsents.upsertGrant).toHaveBeenCalledWith(
      'realm-2',
      'user-1',
      'client-uuid-1',
      ['email'],
      [],
      expect.objectContaining({ tx: true })
    );
  });

  it('persists RFC 8707 resource on the code when POST body carries resource field(s)', async () => {
    const { fastify, ctx, sessions } = makeFastify();
    await consentRoute(fastify);
    const csrf = 'csrf-res';
    const { cookie } = await signIn(sessions, {
      sid: 'sid-res',
      side: {
        csrfToken: csrf,
        consentScopes: { 'app-123': ['email'] },
        consentResources: { 'app-123': ['https://api.example.com/v1'] },
      },
    });
    (fastify.repositories.oauthClients.findByClientId as unknown as Mock).mockResolvedValue(CLIENT);

    const { reply } = createReply();
    await ctx.post!(
      {
        body: {
          decision: 'allow',
          allow_forever: '1',
          csrf_token: csrf,
          client_id: 'app-123',
          redirect_uri: 'https://example.com/cb',
          state: 'xyz',
          scope: 'email',
          code_challenge: 'A'.repeat(43),
          code_challenge_method: 'S256',
          response_type: 'code',
          // Hidden form inputs from the consent page — one or more values
          // (Fastify parses multi-value form bodies as an array).
          resource: ['https://api.example.com/v1'],
        },
        headers: { cookie },
        ip: '127.0.0.1',
      },
      reply
    );

    const createArg = (fastify.repositories.authorizationCodes.create as unknown as Mock).mock
      .calls[0][0];
    expect(createArg.resource).toEqual(['https://api.example.com/v1']);
    // The remembered grant records the audience the user approved, so
    // /oauth/authorize can tell it from one they never saw.
    expect(fastify.repositories.oauthConsents.upsertGrant).toHaveBeenCalledWith(
      'realm-1',
      'user-1',
      'client-uuid-1',
      ['email'],
      ['https://api.example.com/v1'],
      expect.objectContaining({ tx: true })
    );
  });

  // The hidden `resource` fields are no more trustworthy than the hidden
  // `scope`: a page rendered for one resource stays submittable after a later
  // render rebinds the session to another (or a form is tampered with). What
  // the user is granting must be what the screen named.
  it.each([
    [
      'a resource the rendered page did not name',
      ['https://api.example.com/v1'],
      ['https://payroll.example.com/v1'],
    ],
    [
      'an extra resource',
      ['https://api.example.com/v1'],
      ['https://api.example.com/v1', 'https://payroll.example.com/v1'],
    ],
    ['a resource when the page named none', [], ['https://payroll.example.com/v1']],
    ['no resource when the page named one', ['https://api.example.com/v1'], undefined],
  ])('refuses %s with invalid_target', async (_label, bound, posted) => {
    const { fastify, ctx, sessions } = makeFastify();
    await consentRoute(fastify);
    const csrf = 'csrf-res-bind';
    const { cookie } = await signIn(sessions, {
      sid: 'sid-res-bind',
      side: {
        csrfToken: csrf,
        consentScopes: { 'app-123': ['email'] },
        consentResources: { 'app-123': bound },
      },
    });
    (fastify.repositories.oauthClients.findByClientId as unknown as Mock).mockResolvedValue(CLIENT);

    const { reply, state } = createReply();
    await ctx.post!(
      {
        body: {
          decision: 'allow',
          allow_forever: '1',
          csrf_token: csrf,
          client_id: 'app-123',
          redirect_uri: 'https://example.com/cb',
          state: 'xyz',
          scope: 'email',
          code_challenge: 'A'.repeat(43),
          code_challenge_method: 'S256',
          response_type: 'code',
          resource: posted,
        },
        headers: { cookie },
        ip: '127.0.0.1',
      },
      reply
    );

    expect(state.redirected).toContain('error=invalid_target');
    expect(state.redirected).toContain('state=xyz');
    expect(issOf(state.redirected)).toBe(DISCOVERY_ISSUER);
    expect(fastify.repositories.authorizationCodes.create).not.toHaveBeenCalled();
    expect(fastify.repositories.oauthConsents.upsertGrant).not.toHaveBeenCalled();
    // The resource URIs are not recorded: the reason says what diverged.
    expect(emitUserEventMock).toHaveBeenCalledExactlyOnceWith(
      expect.anything(),
      'urn:qauth:event:consent.denied:v1-rc.0',
      { error: 'invalid_target', reason: 'consent_resource_mismatch' },
      expect.objectContaining({ userId: 'user-1', clientId: 'app-123', actor: 'user' })
    );
  });

  it.each<[string, SessionAssuranceLevel | null, string | null]>([
    ['a wallet session at high assurance', 'high', 'high'],
    // The password path stores no assurance level (`null`, ADR-003: `'low'`),
    // so the code records NULL and the ID token carries no `acr` — the
    // #237/#240 invariant, asserted on the consent-screen code-mint path too.
    ['a password session', null, null],
    // Neither the session service's type nor the `sessions` table's CHECK
    // admits `low`; the mint path collapses it to NULL all the same.
    ['a session that somehow carries low', 'low' as unknown as SessionAssuranceLevel, null],
  ])(
    'binds the assurance level of %s onto the authorization code (#237)',
    async (_label, sessionLevel, expected) => {
      const { fastify, ctx, sessions } = makeFastify();
      await consentRoute(fastify);
      const csrf = 'csrf-acr';
      const { cookie } = await signIn(sessions, {
        sid: 'sid-acr',
        assuranceLevel: sessionLevel,
        side: { csrfToken: csrf, consentScopes: { 'app-123': ['email'] } },
      });
      (fastify.repositories.oauthClients.findByClientId as unknown as Mock).mockResolvedValue(
        CLIENT
      );

      const { reply } = createReply();
      await ctx.post!(
        {
          body: {
            decision: 'allow',
            allow_forever: '1',
            csrf_token: csrf,
            client_id: 'app-123',
            redirect_uri: 'https://example.com/cb',
            state: 'xyz',
            scope: 'email',
            code_challenge: 'A'.repeat(43),
            code_challenge_method: 'S256',
            response_type: 'code',
          },
          headers: { cookie },
          ip: '127.0.0.1',
        },
        reply
      );

      const createArg = (fastify.repositories.authorizationCodes.create as unknown as Mock).mock
        .calls[0][0];
      expect(createArg.assuranceLevel).toBe(expected);
    }
  );

  it('allow without allow_forever issues code but does NOT persist consent', async () => {
    const { fastify, ctx, sessions } = makeFastify();
    await consentRoute(fastify);
    const csrf = 'csrf-once';
    const { cookie } = await signIn(sessions, {
      sid: 'sid-once',
      side: { csrfToken: csrf, consentScopes: { 'app-123': ['email'] } },
    });
    (fastify.repositories.oauthClients.findByClientId as unknown as Mock).mockResolvedValue(CLIENT);

    const { reply, state } = createReply();
    await ctx.post!(
      {
        body: {
          decision: 'allow',
          csrf_token: csrf,
          client_id: 'app-123',
          redirect_uri: 'https://example.com/cb',
          scope: 'email',
          code_challenge: 'A'.repeat(43),
          code_challenge_method: 'S256',
          response_type: 'code',
        },
        headers: { cookie },
        ip: '127.0.0.1',
      },
      reply
    );

    expect(fastify.repositories.oauthConsents.upsertGrant).not.toHaveBeenCalled();
    expect(fastify.repositories.authorizationCodes.create).toHaveBeenCalledOnce();
    expect(state.redirected).toContain('https://example.com/cb');
  });

  it('refuses to grant scopes the hidden field tampered beyond what was rendered (#150 binding)', async () => {
    const { fastify, ctx, sessions } = makeFastify();
    await consentRoute(fastify);
    const csrf = 'csrf-tamper';
    // The GET render bound only `email` (what the user saw). Both `email` and
    // `read:foo` are in the client allowlist, so a tampered `scope=email
    // read:foo` survives the allowlist filter — the binding check is what stops
    // the grant of the unseen `read:foo`.
    const { cookie } = await signIn(sessions, {
      sid: 'sid-tamper',
      side: { csrfToken: csrf, consentScopes: { 'app-123': ['email'] } },
    });
    (fastify.repositories.oauthClients.findByClientId as unknown as Mock).mockResolvedValue(CLIENT);

    const { reply, state } = createReply();
    await ctx.post!(
      {
        body: {
          decision: 'allow',
          allow_forever: '1',
          csrf_token: csrf,
          client_id: 'app-123',
          redirect_uri: 'https://example.com/cb',
          state: 'xyz',
          // Tampered: user only saw `email`.
          scope: 'email read:foo',
          code_challenge: 'A'.repeat(43),
          code_challenge_method: 'S256',
          response_type: 'code',
        },
        headers: { cookie },
        ip: '127.0.0.1',
      },
      reply
    );

    // No code minted, no grant persisted — redirected with invalid_scope.
    expect(state.redirected).toContain('error=invalid_scope');
    expect(state.redirected).toContain('state=xyz');
    // #282: consent-scope tamper refusal is an authorization error response.
    expect(issOf(state.redirected)).toBe(DISCOVERY_ISSUER);
    expect(fastify.repositories.authorizationCodes.create).not.toHaveBeenCalled();
    expect(fastify.repositories.oauthConsents.upsertGrant).not.toHaveBeenCalled();
    expect(emitUserEventMock).toHaveBeenCalledExactlyOnceWith(
      expect.anything(),
      'urn:qauth:event:consent.denied:v1-rc.0',
      { error: 'invalid_scope', reason: 'consent_scope_mismatch' },
      { realmId: 'realm-1', userId: 'user-1', clientId: 'app-123', actor: 'user' }
    );
  });

  it('refuses a page rendered before the allowlist grew, even after a later render re-bound the session', async () => {
    const { fastify, ctx, sessions } = makeFastify();
    await consentRoute(fastify);
    // The side record keeps what the route writes, so the second GET below
    // really overwrites the per-client scope binding of the first.
    const { cookie } = await signIn(sessions, { sid: 'sid-stale-page' });

    const renderPage = async () => {
      const { reply, state } = createReply();
      await ctx.get!(
        {
          query: { ...BASE_QUERY, scope: 'email read:foo' },
          url: '/ui/consent?...',
          headers: { cookie },
          ip: '127.0.0.1',
        },
        reply
      );
      return state.body as string;
    };
    const hidden = (page: string, name: string) =>
      new RegExp(`name="${name}" value="([^"]*)"`).exec(page)?.[1];

    // First page: the client may only ask for `email`, so that is all the
    // user is shown. `read:foo` is requested but NOT listed.
    (fastify.repositories.oauthClients.findByClientId as unknown as Mock).mockResolvedValue({
      ...CLIENT,
      scopes: ['email'],
    });
    const firstPage = await renderPage();
    expect(firstPage).toContain('<code>email</code>');
    expect(firstPage).not.toContain('<code>read:foo</code>');
    // The form submits what the page LISTS, never the raw request.
    expect(hidden(firstPage, 'scope')).toBe('email');

    // The client's owner adds `read:foo` to the allowlist (PATCH
    // /api/clients/:id) and a second render (a cross-site top-level
    // navigation to /oauth/authorize) re-binds the slot to the wider set. The
    // CSRF token is reused across renders, so the first page stays submittable.
    (fastify.repositories.oauthClients.findByClientId as unknown as Mock).mockResolvedValue(CLIENT);
    await renderPage();

    // The user presses Allow on the FIRST page, with its hidden fields as
    // rendered.
    const { reply, state } = createReply();
    await ctx.post!(
      {
        body: {
          decision: 'allow',
          allow_forever: '1',
          csrf_token: hidden(firstPage, 'csrf_token'),
          client_id: 'app-123',
          redirect_uri: 'https://example.com/cb',
          state: 'xyz',
          scope: hidden(firstPage, 'scope'),
          code_challenge: 'A'.repeat(43),
          code_challenge_method: 'S256',
          response_type: 'code',
        },
        headers: { cookie },
        ip: '127.0.0.1',
      },
      reply
    );

    // Nothing the approved page did not list may be granted.
    expect(fastify.repositories.authorizationCodes.create).not.toHaveBeenCalled();
    expect(fastify.repositories.oauthConsents.upsertGrant).not.toHaveBeenCalled();
    expect(state.redirected).toContain('error=invalid_scope');
    expect(state.redirected).toContain('state=xyz');
  });
});

// ANT-2026-DR5XI3LV: an operator's suspension refuses the client on both
// halves of the consent screen, exactly as a disable does.
// Found while fixing the findings of scan qauth-20261015-005: a stored row may
// hold a scheme registration now refuses; the consent screen must not render
// for it, nor send a code there.
describe('UI /ui/consent — redirect URI scheme gate', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('GET refuses a registered javascript: redirect URI before rendering', async () => {
    const { fastify, ctx, sessions } = makeFastify();
    await consentRoute(fastify);
    const { cookie } = await signIn(sessions, { sid: 'sid-js' });
    const uri = 'javascript:alert(document.domain)//';
    (fastify.repositories.oauthClients.findByClientId as unknown as Mock).mockResolvedValue({
      ...CLIENT,
      redirectUris: [uri],
    });

    const { reply, state } = createReply();
    await expect(
      ctx.get!(
        {
          query: { ...BASE_QUERY, redirect_uri: uri },
          url: '/ui/consent?...',
          headers: { cookie },
          ip: '127.0.0.1',
        },
        reply
      )
    ).rejects.toBeInstanceOf(InvalidRequestError);
    expect(state.body).toBeUndefined();
  });

  describe('REDIRECT_URI_CUSTOM_SCHEMES (#774)', () => {
    const cursorCallback = 'cursor://anysphere.cursor-mcp/oauth/callback';

    afterEach(() => {
      env.REDIRECT_URI_CUSTOM_SCHEMES = [];
    });

    async function withCursorClient(sid: string, csrfToken: string) {
      const { fastify, ctx, sessions } = makeFastify();
      await consentRoute(fastify);
      const { cookie } = await signIn(sessions, {
        sid,
        side: {
          csrfToken,
          // The scopes the rendered screen presented, which the POST must match.
          consentScopes: { 'app-123': ['email'] },
        },
      });
      (fastify.repositories.oauthClients.findByClientId as unknown as Mock).mockResolvedValue({
        ...CLIENT,
        redirectUris: [cursorCallback],
      });
      return { fastify, ctx, cookie };
    }

    function allowBody(csrfToken: string) {
      return {
        decision: 'allow',
        csrf_token: csrfToken,
        client_id: 'app-123',
        redirect_uri: cursorCallback,
        state: 'xyz',
        scope: 'email',
        code_challenge: 'A'.repeat(43),
        code_challenge_method: 'S256',
        response_type: 'code',
      };
    }

    it('GET and POST refuse a registered bare scheme when the setting is empty', async () => {
      const { fastify, ctx, cookie } = await withCursorClient('sid-cursor-1', 'csrf-cursor-1');
      const { reply, state } = createReply();
      await expect(
        ctx.get!(
          {
            query: { ...BASE_QUERY, redirect_uri: cursorCallback },
            url: '/ui/consent?...',
            headers: { cookie },
            ip: '127.0.0.1',
          },
          reply
        )
      ).rejects.toBeInstanceOf(InvalidRequestError);
      expect(state.body).toBeUndefined();

      await expect(
        ctx.post!(
          { body: allowBody('csrf-cursor-1'), headers: { cookie }, ip: '127.0.0.1' },
          createReply().reply
        )
      ).rejects.toBeInstanceOf(InvalidRequestError);
      expect(fastify.repositories.authorizationCodes.create).not.toHaveBeenCalled();
    });

    it('GET renders and POST issues a code to a bare scheme the deployment lists', async () => {
      env.REDIRECT_URI_CUSTOM_SCHEMES = ['cursor'];
      const { fastify, ctx, cookie } = await withCursorClient('sid-cursor-2', 'csrf-cursor-2');
      const rendered = createReply();
      await ctx.get!(
        {
          query: { ...BASE_QUERY, redirect_uri: cursorCallback },
          url: '/ui/consent?...',
          headers: { cookie },
          ip: '127.0.0.1',
        },
        rendered.reply
      );
      expect(rendered.state.body).toBeDefined();

      const { reply, state } = createReply();
      await ctx.post!(
        { body: allowBody('csrf-cursor-2'), headers: { cookie }, ip: '127.0.0.1' },
        reply
      );
      expect(fastify.repositories.authorizationCodes.create).toHaveBeenCalledOnce();
      expect(state.redirected).toMatch(/^cursor:\/\/anysphere\.cursor-mcp\/oauth\/callback\?code=/);
    });
  });
});

describe('UI /ui/consent — operator-suspended client', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  const SUSPENDED = { ...CLIENT, enabled: true, suspended: true };

  it('GET refuses with unauthorized_client and renders nothing', async () => {
    const { fastify, ctx, sessions } = makeFastify();
    await consentRoute(fastify);
    const { cookie } = await signIn(sessions, { sid: 'sid-susp-g' });
    (fastify.repositories.oauthClients.findByClientId as unknown as Mock).mockResolvedValue(
      SUSPENDED
    );

    const { reply, state } = createReply();
    await expect(
      ctx.get!(
        { query: BASE_QUERY, url: '/ui/consent?...', headers: { cookie }, ip: '127.0.0.1' },
        reply
      )
    ).rejects.toBeInstanceOf(UnauthorizedClientError);
    expect(state.body).toBeUndefined();
  });

  it('POST allow refuses with unauthorized_client and mints no code', async () => {
    const { fastify, ctx, sessions } = makeFastify();
    await consentRoute(fastify);
    const csrf = 'csrf-token-suspended';
    const { cookie } = await signIn(sessions, { sid: 'sid-susp-p', side: { csrfToken: csrf } });
    (fastify.repositories.oauthClients.findByClientId as unknown as Mock).mockResolvedValue(
      SUSPENDED
    );

    const { reply } = createReply();
    await expect(
      ctx.post!(
        {
          body: {
            decision: 'allow',
            csrf_token: csrf,
            client_id: 'app-123',
            redirect_uri: 'https://example.com/cb',
            scope: 'email',
            code_challenge: 'A'.repeat(43),
            code_challenge_method: 'S256',
            response_type: 'code',
          },
          headers: { cookie },
          ip: '127.0.0.1',
        },
        reply
      )
    ).rejects.toBeInstanceOf(UnauthorizedClientError);
    expect(fastify.repositories.authorizationCodes.create).not.toHaveBeenCalled();
  });
});

// #513: a client_id that names no client and a malformed dpop_jkt are refused
// in place (RFC 6749 §4.1.2.1 forbids redirecting them), as `invalid_request`.
describe('UI /ui/consent — refusals answered in place as invalid_request (#513)', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  /** A `dpop_jkt` of the shape a JWK thumbprint has. */
  const JKT = '0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I';
  /** {@link JKT} without its last character: not the shape of a thumbprint. */
  const MALFORMED_JKT = JKT.slice(0, -1);

  async function setup(sid: string, { dpop = false }: { dpop?: boolean } = {}) {
    const { fastify, ctx, sessions } = makeFastify();
    if (dpop) {
      (fastify as unknown as { dpop: unknown }).dpop = {
        algorithms: ['ES256'],
        verifyRequest: vi.fn(),
      };
    }
    await consentRoute(fastify);
    const { get: getHandler, post: postHandler } = ctx;
    if (!getHandler || !postHandler) throw new Error('Handler missing');
    const csrf = `csrf-${sid}`;
    const { cookie } = await signIn(sessions, {
      sid,
      side: { csrfToken: csrf, consentScopes: { 'app-123': ['email'] } },
    });
    (fastify.repositories.oauthClients.findByClientId as unknown as Mock).mockResolvedValue(CLIENT);
    const get = (query: Record<string, unknown>) => {
      const { reply, state } = createReply();
      return {
        state,
        result: getHandler(
          {
            query: { ...BASE_QUERY, ...query },
            url: '/ui/consent?...',
            headers: { cookie },
            ip: '127.0.0.1',
          },
          reply
        ),
      };
    };
    const post = (body: Record<string, unknown>) => {
      const { reply, state } = createReply();
      return {
        state,
        result: postHandler(
          {
            body: {
              decision: 'allow',
              csrf_token: csrf,
              client_id: 'app-123',
              redirect_uri: 'https://example.com/cb',
              state: 'xyz',
              scope: 'email',
              code_challenge: 'A'.repeat(43),
              code_challenge_method: 'S256',
              response_type: 'code',
              ...body,
            },
            headers: { cookie },
            ip: '127.0.0.1',
          },
          reply
        ),
      };
    };
    return { fastify, get, post };
  }

  it('GET and POST refuse a client_id that names no client of the realm', async () => {
    const { fastify, get, post } = await setup('sid-unknown');
    (fastify.repositories.oauthClients.findByClientId as unknown as Mock).mockResolvedValue(
      undefined
    );

    const rendered = get({ client_id: 'no-such-client' });
    await expect(rendered.result).rejects.toBeInstanceOf(InvalidRequestError);
    expect(rendered.state.body).toBeUndefined();
    expect(rendered.state.redirected).toBeUndefined();

    const posted = post({ client_id: 'no-such-client' });
    await expect(posted.result).rejects.toBeInstanceOf(InvalidRequestError);
    expect(posted.state.redirected).toBeUndefined();
    expect(fastify.repositories.authorizationCodes.create).not.toHaveBeenCalled();
  });

  it('GET and POST refuse a malformed dpop_jkt while DPoP is on', async () => {
    const { fastify, get, post } = await setup('sid-jkt', { dpop: true });
    // The control: the same request with a well-formed key renders the screen.
    const control = get({ dpop_jkt: JKT });
    await control.result;
    expect(control.state.body as string).toContain(JKT);

    const rendered = get({ dpop_jkt: MALFORMED_JKT });
    await expect(rendered.result).rejects.toBeInstanceOf(InvalidRequestError);
    expect(rendered.state.body).toBeUndefined();

    const posted = post({ dpop_jkt: MALFORMED_JKT });
    await expect(posted.result).rejects.toBeInstanceOf(InvalidRequestError);
    expect(posted.state.redirected).toBeUndefined();
    expect(fastify.repositories.authorizationCodes.create).not.toHaveBeenCalled();
  });
});

describe('UI /ui/consent — loopback redirect on any port (RFC 8252 §7.3, #414)', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  const REGISTERED = 'http://127.0.0.1/callback';

  async function setup(registered: string[]) {
    const { fastify, ctx, sessions } = makeFastify();
    await consentRoute(fastify);
    const csrf = 'csrf-loop';
    const { cookie } = await signIn(sessions, {
      sid: 'sid-loop',
      side: { csrfToken: csrf, consentScopes: { 'app-123': ['email'] } },
    });
    (fastify.repositories.oauthClients.findByClientId as unknown as Mock).mockResolvedValue({
      ...CLIENT,
      redirectUris: registered,
    });
    const headers = { cookie };
    const { reply, state } = createReply();
    return {
      fastify,
      state,
      get: (redirectUri: string) =>
        ctx.get!(
          {
            query: { ...BASE_QUERY, redirect_uri: redirectUri },
            url: '/ui/consent?...',
            headers,
            ip: '127.0.0.1',
          },
          reply
        ),
      post: (redirectUri: string, decision: 'allow' | 'deny' = 'allow') =>
        ctx.post!(
          {
            body: {
              decision,
              csrf_token: csrf,
              client_id: 'app-123',
              redirect_uri: redirectUri,
              state: 'xyz',
              scope: 'email',
              code_challenge: 'A'.repeat(43),
              code_challenge_method: 'S256',
              response_type: 'code',
            },
            headers,
            ip: '127.0.0.1',
          },
          reply
        ),
    };
  }

  it.each([
    [REGISTERED, 'http://127.0.0.1:53817/callback'],
    ['http://[::1]/callback', 'http://[::1]:53817/callback'],
    ['http://localhost/callback', 'http://localhost:53817/callback'],
  ])('GET renders the consent screen for %s requested as %s', async (registered, requested) => {
    const { state, get } = await setup([registered]);
    await get(requested);

    const html = state.body as string;
    expect(html).toContain('An unverified app wants to access your account');
    // A loopback redirect is shown as this device, with the warning (#593).
    expect(html).toContain('<strong>You will be redirected to:</strong> this device');
    expect(html).toContain('This app will receive your authorization code on this device.');
    // The form carries the requested URI forward to the POST, port included.
    expect(html).toContain(requested.replace(/&/g, '&amp;'));
  });

  it.each([
    [REGISTERED, 'http://127.0.0.1:53817/callback'],
    ['http://[::1]/callback', 'http://[::1]:53817/callback'],
    ['http://localhost/callback', 'http://localhost:53817/callback'],
  ])(
    'POST allow for %s requested as %s binds the code to the requested port',
    async (registered, requested) => {
      const { fastify, state, post } = await setup([registered]);
      await post(requested);

      expect(fastify.repositories.authorizationCodes.create).toHaveBeenCalledWith(
        expect.objectContaining({ redirectUri: requested }),
        expect.objectContaining({ tx: true })
      );
      expect(state.redirected!.startsWith(`${requested}?`)).toBe(true);
      expect(new URL(state.redirected!).searchParams.get('code')).toBeTruthy();
    }
  );

  it('POST deny redirects the error to the requested port', async () => {
    const { state, post } = await setup([REGISTERED]);
    await post('http://127.0.0.1:53817/callback', 'deny');

    expect(state.redirected!.startsWith('http://127.0.0.1:53817/callback?')).toBe(true);
    expect(state.redirected).toContain('error=access_denied');
  });

  const REJECTED: Array<[string, string, string]> = [
    ['a different path', REGISTERED, 'http://127.0.0.1:53817/other'],
    ['a different host', REGISTERED, 'http://127.0.0.2:53817/callback'],
    ['a different scheme', REGISTERED, 'https://127.0.0.1:53817/callback'],
    ['an added query', REGISTERED, 'http://127.0.0.1:53817/callback?x=1'],
    ['a different https port', 'https://example.com/cb', 'https://example.com:8443/cb'],
    [
      'a different custom-scheme port',
      'com.example.app://localhost/cb',
      'com.example.app://localhost:1234/cb',
    ],
  ];

  it.each(REJECTED)('GET rejects %s', async (_label, registered, requested) => {
    const { get } = await setup([registered]);
    await expect(get(requested)).rejects.toBeInstanceOf(InvalidRequestError);
  });

  it.each(REJECTED)(
    'POST rejects %s without issuing a code',
    async (_label, registered, requested) => {
      const { fastify, state, post } = await setup([registered]);
      await expect(post(requested)).rejects.toBeInstanceOf(InvalidRequestError);
      expect(fastify.repositories.authorizationCodes.create).not.toHaveBeenCalled();
      expect(state.redirected).toBeUndefined();
    }
  );
});

describe('UI /ui/consent — agent scope-mode cap (ADR-007 §2, #184)', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  // An agent capped at `readonly` whose ALLOWLIST contains `agent:exec`. This
  // is the exact bypass the blocker described: the allowlist would permit
  // agent:exec, but the cap must refuse to mint a code for it on the consent
  // (code-issuing) path. `filterRequestedScopes` alone would have let it through.
  const READONLY_AGENT = {
    ...CLIENT,
    scopes: ['agent:readonly', 'agent:exec', 'email'],
    isAgent: true,
    maxAgentMode: 'readonly' as const,
  };

  function agentSignIn(sessions: BrowserSessionFixture, sid: string, csrf: string) {
    return signIn(sessions, {
      sid,
      side: {
        csrfToken: csrf,
        // The over-cap / non-agent tests reject at the agent-cap gate BEFORE the
        // scope-presentation binding check; the in-cap success test POSTs
        // `agent:readonly`, so bind that so its grant matches what was rendered.
        consentScopes: { 'app-123': ['agent:readonly'] },
        // The page was the agent's (#845).
        consentAgent: { 'app-123': true },
      },
    });
  }

  it('POST rejects an over-cap scope with invalid_scope and issues NO code (blocker regression)', async () => {
    const { fastify, ctx, sessions } = makeFastify();
    await consentRoute(fastify);
    const csrf = 'csrf-cap-1';
    const { cookie } = await agentSignIn(sessions, 'sid-cap-1', csrf);
    (fastify.repositories.oauthClients.findByClientId as unknown as Mock).mockResolvedValue(
      READONLY_AGENT
    );

    const { reply, state } = createReply();
    await ctx.post!(
      {
        body: {
          decision: 'allow',
          allow_forever: '1',
          csrf_token: csrf,
          client_id: 'app-123',
          redirect_uri: 'https://example.com/cb',
          state: 'xyz',
          // Attacker-controlled hidden field — the allowlist permits it, the cap must not.
          scope: 'agent:exec',
          code_challenge: 'A'.repeat(43),
          code_challenge_method: 'S256',
          response_type: 'code',
        },
        headers: { cookie },
        ip: '127.0.0.1',
      },
      reply
    );

    expect(state.redirected).toContain('https://example.com/cb');
    expect(state.redirected).toContain('error=invalid_scope');
    expect(state.redirected).toContain('state=xyz');
    // #282: over-cap agent scope refused at consent still identifies the AS.
    expect(issOf(state.redirected)).toBe(DISCOVERY_ISSUER);
    expect(fastify.repositories.authorizationCodes.create).not.toHaveBeenCalled();
    expect(fastify.repositories.oauthConsents.upsertGrant).not.toHaveBeenCalled();
    expect(emitUserEventMock).toHaveBeenCalledExactlyOnceWith(
      expect.anything(),
      'urn:qauth:event:consent.denied:v1-rc.0',
      { error: 'invalid_scope', reason: 'agent_scope_mode_exceeded' },
      expect.objectContaining({ userId: 'user-1', clientId: 'app-123', actor: 'user' })
    );
  });

  it('POST allows an in-cap scope and issues a code', async () => {
    const { fastify, ctx, sessions } = makeFastify();
    await consentRoute(fastify);
    const csrf = 'csrf-cap-2';
    const { cookie } = await agentSignIn(sessions, 'sid-cap-2', csrf);
    (fastify.repositories.oauthClients.findByClientId as unknown as Mock).mockResolvedValue(
      READONLY_AGENT
    );

    const { reply, state } = createReply();
    await ctx.post!(
      {
        body: {
          decision: 'allow',
          csrf_token: csrf,
          client_id: 'app-123',
          redirect_uri: 'https://example.com/cb',
          state: 'xyz',
          scope: 'agent:readonly',
          code_challenge: 'A'.repeat(43),
          code_challenge_method: 'S256',
          response_type: 'code',
        },
        headers: { cookie },
        ip: '127.0.0.1',
      },
      reply
    );

    expect(fastify.repositories.authorizationCodes.create).toHaveBeenCalledOnce();
    expect(state.redirected).toContain('code=');
    expect(state.redirected).not.toContain('error=');
  });

  it('POST rejects ANY agent scope for a non-agent client even if allowlisted (untrusted is_agent)', async () => {
    const nonAgent = { ...READONLY_AGENT, isAgent: false };
    const { fastify, ctx, sessions } = makeFastify();
    await consentRoute(fastify);
    const csrf = 'csrf-cap-3';
    const { cookie } = await agentSignIn(sessions, 'sid-cap-3', csrf);
    (fastify.repositories.oauthClients.findByClientId as unknown as Mock).mockResolvedValue(
      nonAgent
    );

    const { reply, state } = createReply();
    await ctx.post!(
      {
        body: {
          decision: 'allow',
          csrf_token: csrf,
          client_id: 'app-123',
          redirect_uri: 'https://example.com/cb',
          state: 'xyz',
          scope: 'agent:readonly',
          code_challenge: 'A'.repeat(43),
          code_challenge_method: 'S256',
          response_type: 'code',
        },
        headers: { cookie },
        ip: '127.0.0.1',
      },
      reply
    );

    expect(state.redirected).toContain('error=invalid_scope');
    expect(issOf(state.redirected)).toBe(DISCOVERY_ISSUER);
    expect(fastify.repositories.authorizationCodes.create).not.toHaveBeenCalled();
  });

  it('GET fails fast with invalid_scope for an over-cap scope (no consent screen rendered)', async () => {
    const { fastify, ctx, sessions } = makeFastify();
    await consentRoute(fastify);
    const { cookie } = await signIn(sessions, { sid: 'sid-cap-4' });
    (fastify.repositories.oauthClients.findByClientId as unknown as Mock).mockResolvedValue(
      READONLY_AGENT
    );

    const { reply, state } = createReply();
    await ctx.get!(
      {
        query: { ...BASE_QUERY, scope: 'agent:exec' },
        url: '/ui/consent?scope=agent:exec',
        headers: { cookie },
        ip: '127.0.0.1',
      },
      reply
    );

    expect(state.redirected).toContain('error=invalid_scope');
    expect(state.redirected).toContain('state=xyz');
    // #282: non-agent client agent-scope refusal.
    expect(issOf(state.redirected)).toBe(DISCOVERY_ISSUER);
    // No HTML consent page was rendered.
    expect(state.body).toBeUndefined();
  });

  it('GET shows, rather than redirects, the invalid_scope of a self-registered client (RFC 9700 §4.11.2)', async () => {
    // This refusal fires before the user sees the consent screen (and the
    // destination host on it), so for a client that registered its own
    // redirect URI it must not be an automatic redirect off the issuer.
    const { fastify, ctx, sessions } = makeFastify();
    await consentRoute(fastify);
    const { cookie } = await signIn(sessions, { sid: 'sid-cap-5' });
    (fastify.repositories.oauthClients.findByClientId as unknown as Mock).mockResolvedValue({
      ...READONLY_AGENT,
      provisionedByOperator: false,
      dynamicRegisteredAt: Date.now() - 400 * 24 * 60 * 60 * 1000,
      metadata: { registrationType: 'dynamic' },
    });

    const { reply, state } = createReply();
    await ctx.get!(
      {
        query: { ...BASE_QUERY, scope: 'agent:exec' },
        url: '/ui/consent?scope=agent:exec',
        headers: { cookie },
        ip: '127.0.0.1',
      },
      reply
    );

    expect(state.redirected).toBeUndefined();
    expect(state.statusCode).toBe(400);
    expect(state.body as string).toContain('<code>invalid_scope</code>');
    expect(state.body as string).not.toContain('wants to access your account');
  });
});

describe('UI /ui/consent — step-up authentication (ADR-007 §2, #185)', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  // Client whose allowlist includes a DANGEROUS scope (write:foo). Used to
  // prove the mint path forces a fresh authentication before a dangerous grant.
  const DANGEROUS_CLIENT = {
    ...CLIENT,
    scopes: ['read:foo', 'write:foo', 'email'],
  };

  const MINUTE = 60 * 1000;

  function postBody(overrides: Record<string, unknown> = {}) {
    return {
      decision: 'allow',
      allow_forever: '1',
      csrf_token: 'csrf-su',
      client_id: 'app-123',
      redirect_uri: 'https://example.com/cb',
      state: 'xyz',
      scope: 'write:foo',
      code_challenge: 'A'.repeat(43),
      code_challenge_method: 'S256',
      response_type: 'code',
      ...overrides,
    };
  }

  // Scope-presentation binding (#150 hardening): the consent GET render binds the
  // visible scope set to the session's side record; the POST grants ONLY that
  // set. The bound set must equal what the test POSTs, so callers pass the scope
  // they submit (default `write:foo`, the dangerous scope these step-up tests
  // exercise).
  function signInAt(
    sessions: BrowserSessionFixture,
    authTime: number,
    boundScope = 'write:foo',
    agent = false
  ) {
    return signIn(sessions, {
      sid: 'sid-su',
      authTime,
      side: {
        csrfToken: 'csrf-su',
        consentScopes: { 'app-123': boundScope.split(/\s+/).filter((s) => s.length > 0) },
        consentAgent: { 'app-123': agent },
      },
    });
  }

  it('refuses to mint a code for a dangerous scope on a STALE session and bounces to /ui/login', async () => {
    const { fastify, ctx, sessions } = makeFastify();
    await consentRoute(fastify);
    // Session authenticated 10 minutes ago — outside the 2-minute fresh window.
    const { cookie } = await signInAt(sessions, Date.now() - 10 * MINUTE);
    (fastify.repositories.oauthClients.findByClientId as unknown as Mock).mockResolvedValue(
      DANGEROUS_CLIENT
    );

    const { reply, state } = createReply();
    await ctx.post!(
      {
        body: postBody(),
        headers: { cookie },
        ip: '127.0.0.1',
      },
      reply
    );

    // Bounced to login (fresh-auth required); NO code, NO grant persisted.
    expect(state.redirected).toContain('/ui/login?return_to=');
    // #316 follow-up: the authorize URL is no longer nested in `return_to` —
    // `return_to` carries a short single-use handle and the URL itself is
    // parked server-side. The dangerous scope must still survive the round-trip,
    // so assert it on what was actually stashed.
    expect(state.redirected).toContain(encodeURIComponent('/ui/resume/'));
    const stashed = (fastify.sessionUtils.setSession as unknown as Mock).mock.calls
      .map((c) => c[1] as { authorizeUrl?: string })
      .find((d) => typeof d?.authorizeUrl === 'string');
    expect(stashed?.authorizeUrl).toContain('scope=write%3Afoo');
    expect(fastify.repositories.authorizationCodes.create).not.toHaveBeenCalled();
    expect(fastify.repositories.oauthConsents.upsertGrant).not.toHaveBeenCalled();
    // The step-up requirement is recorded.
    expect(emitUserEventMock).toHaveBeenCalledExactlyOnceWith(
      expect.anything(),
      'urn:qauth:event:step_up.required:v1-rc.0',
      { reason: 'fresh_authentication_required', dangerousScopes: ['write:foo'] },
      { realmId: 'realm-1', userId: 'user-1', clientId: 'app-123', actor: 'user' }
    );
  });

  it('mints a dangerous-scope code on a FRESH session and audits the elevation', async () => {
    const { fastify, ctx, sessions } = makeFastify();
    await consentRoute(fastify);
    // Authenticated 5 seconds ago — within the fresh-auth window.
    const { session, cookie } = await signInAt(sessions, Date.now() - 5000);
    (fastify.repositories.oauthClients.findByClientId as unknown as Mock).mockResolvedValue(
      DANGEROUS_CLIENT
    );

    const { reply, state } = createReply();
    await ctx.post!(
      {
        body: postBody(),
        headers: { cookie },
        ip: '127.0.0.1',
      },
      reply
    );

    expect(state.redirected).toContain('https://example.com/cb');
    expect(state.redirected).toContain('code=');
    expect(issOf(state.redirected)).toBe(DISCOVERY_ISSUER);
    expect(fastify.repositories.authorizationCodes.create).toHaveBeenCalledOnce();
    // The code and the elevation carry the session's authentication time
    // (OIDC `auth_time`), not the time of this consent.
    const createArg = (fastify.repositories.authorizationCodes.create as unknown as Mock).mock
      .calls[0][0];
    expect(createArg.authTime).toBe(session.authTime);
    // #552: the session's absolute end caps the refresh family the code starts.
    expect(createArg.sessionExpiresAt).toBe(session.expiresAt);
    expect(emittedTypes()).toEqual([
      'urn:qauth:event:step_up.elevated:v1-rc.0',
      'urn:qauth:event:consent.granted:v1-rc.0',
    ]);
    expect(emitted('urn:qauth:event:step_up.elevated:v1-rc.0')?.data).toMatchObject({
      authenticatedAt: new Date(session.authTime).toISOString(),
    });
    expect(emitted('urn:qauth:event:consent.granted:v1-rc.0')).toEqual({
      data: { scopes: ['write:foo'], remembered: true, dangerousScopes: ['write:foo'] },
      options: { realmId: 'realm-1', userId: 'user-1', clientId: 'app-123', actor: 'user' },
    });
  });

  it('per-agent audit (#186): elevation by an agent client attributes actor + scope mode', async () => {
    const { fastify, ctx, sessions } = makeFastify();
    await consentRoute(fastify);
    const { cookie } = await signInAt(sessions, Date.now() - 5000, 'agent:exec', true);
    // An EXEC-capped agent elevating to the dangerous `agent:exec` scope.
    const EXEC_AGENT = {
      ...DANGEROUS_CLIENT,
      isAgent: true,
      maxAgentMode: 'exec' as const,
      scopes: ['read:foo', 'agent:exec', 'email'],
    };
    (fastify.repositories.oauthClients.findByClientId as unknown as Mock).mockResolvedValue(
      EXEC_AGENT
    );

    const { reply, state } = createReply();
    await ctx.post!(
      {
        body: postBody({ scope: 'agent:exec' }),
        headers: { cookie },
        ip: '127.0.0.1',
      },
      reply
    );

    expect(state.redirected).toContain('code=');
    const elevation = emitted('urn:qauth:event:step_up.elevated:v1-rc.0');
    // The user granted the elevation and is its actor; the agent is the
    // event's client, and the scope mode it was granted is recorded.
    expect(elevation).toEqual({
      data: {
        scopes: ['agent:exec'],
        dangerousScopes: ['agent:exec'],
        scopeMode: 'exec',
        authenticatedAt: expect.stringMatching(/^\d{4}-\d{2}-\d{2}T[\d:.]+Z$/),
      },
      options: { realmId: 'realm-1', userId: 'user-1', clientId: 'app-123', actor: 'user' },
    });
    // No-leak: the step-up elevation event must carry no session/CSRF secret,
    // no minted code, and no token material — only public identifiers.
    const serialized = JSON.stringify(elevation);
    expect(serialized).not.toContain('csrf-su');
    expect(serialized).not.toContain('sid-su');
    expect(serialized).not.toContain(cookie.slice(cookie.indexOf('=') + 1));
    expect(serialized).not.toContain('code=');
  });

  it('per-agent audit (#186): elevation by a NON-agent client records no agent attribution', async () => {
    const { fastify, ctx, sessions } = makeFastify();
    await consentRoute(fastify);
    const { cookie } = await signInAt(sessions, Date.now() - 5000);
    (fastify.repositories.oauthClients.findByClientId as unknown as Mock).mockResolvedValue(
      DANGEROUS_CLIENT
    );

    const { reply, state } = createReply();
    await ctx.post!(
      {
        body: postBody(),
        headers: { cookie },
        ip: '127.0.0.1',
      },
      reply
    );

    expect(state.redirected).toContain('code=');
    const elevation = emitted('urn:qauth:event:step_up.elevated:v1-rc.0');
    // Non-agent client: the elevation is still recorded, but with no scope mode.
    expect(elevation).toEqual({
      data: {
        scopes: ['write:foo'],
        dangerousScopes: ['write:foo'],
        authenticatedAt: expect.any(String),
      },
      options: { realmId: 'realm-1', userId: 'user-1', clientId: 'app-123', actor: 'user' },
    });
  });

  it('forces fresh auth for prompt=login on a stale session even with a non-dangerous scope', async () => {
    const { fastify, ctx, sessions } = makeFastify();
    await consentRoute(fastify);
    const { cookie } = await signInAt(sessions, Date.now() - 10 * MINUTE, 'email');
    (fastify.repositories.oauthClients.findByClientId as unknown as Mock).mockResolvedValue(CLIENT);

    const { reply, state } = createReply();
    await ctx.post!(
      {
        body: postBody({ scope: 'email', prompt: 'login' }),
        headers: { cookie },
        ip: '127.0.0.1',
      },
      reply
    );

    expect(state.redirected).toContain('/ui/login?return_to=');
    expect(fastify.repositories.authorizationCodes.create).not.toHaveBeenCalled();
    // No dangerous scope: the event carries the prompt that forced the step-up.
    expect(emitUserEventMock).toHaveBeenCalledExactlyOnceWith(
      expect.anything(),
      'urn:qauth:event:step_up.required:v1-rc.0',
      { reason: 'fresh_authentication_required', prompt: 'login' },
      expect.objectContaining({ userId: 'user-1', clientId: 'app-123' })
    );
  });

  it('mints a non-dangerous scope without step-up on a stale session (no over-gating)', async () => {
    const { fastify, ctx, sessions } = makeFastify();
    await consentRoute(fastify);
    const { cookie } = await signInAt(sessions, Date.now() - 10 * MINUTE, 'email');
    (fastify.repositories.oauthClients.findByClientId as unknown as Mock).mockResolvedValue(CLIENT);

    const { reply, state } = createReply();
    await ctx.post!(
      {
        body: postBody({ scope: 'email' }),
        headers: { cookie },
        ip: '127.0.0.1',
      },
      reply
    );

    expect(state.redirected).toContain('https://example.com/cb');
    expect(state.redirected).toContain('code=');
    expect(fastify.repositories.authorizationCodes.create).toHaveBeenCalledOnce();
  });

  // ADR-017 Decision 9 (#633): a native_backend client's request is
  // `prompt=login` whatever it says, on the consent POST as on
  // /oauth/authorize, so a page reached without /oauth/authorize cannot mint
  // a code for its browser leg from a stale session.
  describe('a native_backend client (ADR-017 Decision 9, #633)', () => {
    const NATIVE = {
      ...CLIENT,
      grantTypes: ['authorization_code', 'refresh_token'],
      tokenEndpointAuthMethod: 'private_key_jwt',
      firstPartyProfile: 'native_backend',
      firstPartyPolicy: { flows: ['login'] },
      developerId: null,
      isAgent: false,
      metadata: null,
    };

    it('bounces a stale session to /ui/login whatever prompt the form posts', async () => {
      for (const prompt of [undefined, 'none', 'consent']) {
        vi.clearAllMocks();
        const { fastify, ctx, sessions } = makeFastify();
        await consentRoute(fastify);
        const { cookie } = await signInAt(sessions, Date.now() - 10 * MINUTE, 'email');
        (fastify.repositories.oauthClients.findByClientId as unknown as Mock).mockResolvedValue(
          NATIVE
        );

        const { reply, state } = createReply();
        await ctx.post!(
          {
            body: postBody({ scope: 'email', ...(prompt === undefined ? {} : { prompt }) }),
            headers: { cookie },
            ip: '127.0.0.1',
          },
          reply
        );

        expect(state.redirected).toContain('/ui/login?return_to=');
        expect(fastify.repositories.authorizationCodes.create).not.toHaveBeenCalled();
        expect(fastify.repositories.oauthConsents.upsertGrant).not.toHaveBeenCalled();
        // The event names the posted prompt, and the reason the profile.
        expect(emitUserEventMock).toHaveBeenCalledExactlyOnceWith(
          expect.anything(),
          'urn:qauth:event:step_up.required:v1-rc.0',
          {
            reason: 'native_profile_login_required',
            ...(prompt === undefined ? {} : { prompt }),
          },
          expect.objectContaining({ userId: 'user-1', clientId: 'app-123' })
        );
      }
    });

    it('mints on a fresh session, right after the login', async () => {
      const { fastify, ctx, sessions } = makeFastify();
      await consentRoute(fastify);
      const { cookie } = await signInAt(sessions, Date.now() - 5000, 'email');
      (fastify.repositories.oauthClients.findByClientId as unknown as Mock).mockResolvedValue(
        NATIVE
      );

      const { reply, state } = createReply();
      await ctx.post!(
        { body: postBody({ scope: 'email' }), headers: { cookie }, ip: '127.0.0.1' },
        reply
      );

      expect(state.redirected).toContain('code=');
      expect(fastify.repositories.authorizationCodes.create).toHaveBeenCalledOnce();
    });

    it('leaves a web_redirect client to the ordinary rule: no forced login', async () => {
      const { fastify, ctx, sessions } = makeFastify();
      await consentRoute(fastify);
      const { cookie } = await signInAt(sessions, Date.now() - 10 * MINUTE, 'email');
      (fastify.repositories.oauthClients.findByClientId as unknown as Mock).mockResolvedValue({
        ...NATIVE,
        firstPartyProfile: 'web_redirect',
        firstPartyPolicy: null,
      });

      const { reply, state } = createReply();
      await ctx.post!(
        { body: postBody({ scope: 'email' }), headers: { cookie }, ip: '127.0.0.1' },
        reply
      );

      expect(state.redirected).toContain('code=');
    });
  });
});

/**
 * Regression suite for qauth-labs/qauth#316 — long opaque `state` / `nonce`.
 *
 * This is site 2 of three. `/oauth/authorize` redirects here carrying the
 * client's `state`/`nonce`, the consent page re-emits them as hidden form
 * inputs, and this POST body schema re-validates them. It mirrored the
 * authorize query schema's 255 cap, so raising only the query cap moved the
 * 400 one step later in the SAME authorization_code flow — which is exactly
 * how the bug hid. See authorize.test.ts for site 1 and
 * libs/infra/db repositories.integration.test.ts for site 3 (the varchar(255)
 * columns, unobservable here because this harness mocks the repositories).
 */
describe('UI /ui/consent — long opaque state/nonce (#316)', () => {
  /**
   * A realistic Cursor-shaped `state`: base64url of a JSON blob carrying
   * workspace + attempt context. 282 chars — over the old 255 cap, under
   * OAUTH_OPAQUE_PARAM_MAX_LENGTH. Cursor's real payload only exceeds 255 when
   * a workspace is actually open, which made the failure intermittent.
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

  const LONG_NONCE = 'n'.repeat(300);

  beforeEach(() => {
    vi.clearAllMocks();
  });

  /** The POST body schema exactly as registered on the route. */
  async function bodySchema() {
    const { fastify, ctx } = makeFastify();
    await consentRoute(fastify);
    return ctx.postOpts.schema.body;
  }

  it('the fixture state is genuinely over the old 255-char cap', () => {
    expect(LONG_STATE.length).toBeGreaterThan(255);
    expect(LONG_STATE.length).toBeLessThan(OAUTH_OPAQUE_PARAM_MAX_LENGTH);
  });

  it('site 2: the consent form schema accepts a ~280-char state and 300-char nonce', async () => {
    const schema = await bodySchema();
    const parsed = schema.parse({
      decision: 'allow',
      csrf_token: 'csrf',
      client_id: 'app-123',
      redirect_uri: 'https://example.com/cb',
      state: LONG_STATE,
      nonce: LONG_NONCE,
      scope: 'email',
      code_challenge: 'A'.repeat(43),
      code_challenge_method: 'S256',
      response_type: 'code',
    });
    expect(parsed.state).toBe(LONG_STATE);
    expect(parsed.nonce).toBe(LONG_NONCE);
  });

  it('site 2: the consent form schema still rejects over the DoS bound', async () => {
    const schema = await bodySchema();
    const base = {
      decision: 'allow',
      csrf_token: 'csrf',
      client_id: 'app-123',
      redirect_uri: 'https://example.com/cb',
      scope: 'email',
      code_challenge: 'A'.repeat(43),
      code_challenge_method: 'S256',
      response_type: 'code',
    };
    const tooLong = 'x'.repeat(OAUTH_OPAQUE_PARAM_MAX_LENGTH + 1);
    expect(schema.safeParse({ ...base, state: tooLong }).success).toBe(false);
    expect(schema.safeParse({ ...base, nonce: tooLong }).success).toBe(false);
    // Exactly at the bound is still valid (off-by-one guard).
    expect(
      schema.safeParse({ ...base, state: 'x'.repeat(OAUTH_OPAQUE_PARAM_MAX_LENGTH) }).success
    ).toBe(true);
  });

  it('Allow mints a code with the FULL state/nonce and round-trips state verbatim', async () => {
    const { fastify, ctx, sessions } = makeFastify();
    await consentRoute(fastify);
    const csrf = 'csrf-316';
    const { cookie } = await signIn(sessions, {
      sid: 'sid-316',
      side: { csrfToken: csrf, consentScopes: { 'app-123': ['email'] } },
    });
    (fastify.repositories.oauthClients.findByClientId as unknown as Mock).mockResolvedValue(CLIENT);

    const { reply, state } = createReply();
    await ctx.post!(
      {
        body: {
          decision: 'allow',
          csrf_token: csrf,
          client_id: 'app-123',
          redirect_uri: 'https://example.com/cb',
          state: LONG_STATE,
          nonce: LONG_NONCE,
          scope: 'email',
          code_challenge: 'A'.repeat(43),
          code_challenge_method: 'S256',
          response_type: 'code',
        },
        headers: { cookie },
        ip: '127.0.0.1',
      },
      reply
    );

    // Site 3 boundary: untruncated values reach the repository. The DDL that
    // used to reject them is asserted against real Postgres in infra-db.
    const createArg = (fastify.repositories.authorizationCodes.create as unknown as Mock).mock
      .calls[0][0];
    expect(createArg.state).toBe(LONG_STATE);
    expect(createArg.nonce).toBe(LONG_NONCE);

    // RFC 6749 §4.1.2: byte-for-byte round-trip to the client.
    const redirected = new URL(state.redirected as string);
    expect(redirected.searchParams.get('state')).toBe(LONG_STATE);
    expect(redirected.searchParams.get('code')).toBeTruthy();
  });

  it('Deny also round-trips the full state verbatim', async () => {
    const { fastify, ctx, sessions } = makeFastify();
    await consentRoute(fastify);
    const csrf = 'csrf-316d';
    const { cookie } = await signIn(sessions, { sid: 'sid-316d', side: { csrfToken: csrf } });
    (fastify.repositories.oauthClients.findByClientId as unknown as Mock).mockResolvedValue(CLIENT);

    const { reply, state } = createReply();
    await ctx.post!(
      {
        body: {
          decision: 'deny',
          csrf_token: csrf,
          client_id: 'app-123',
          redirect_uri: 'https://example.com/cb',
          state: LONG_STATE,
          scope: 'email',
          code_challenge: 'A'.repeat(43),
          code_challenge_method: 'S256',
          response_type: 'code',
        },
        headers: { cookie },
        ip: '127.0.0.1',
      },
      reply
    );

    const redirected = new URL(state.redirected as string);
    expect(redirected.searchParams.get('error')).toBe('access_denied');
    expect(redirected.searchParams.get('state')).toBe(LONG_STATE);
  });
});

describe('UI /ui/consent — redirect_uri reaches the handler as sent (exactUrl)', () => {
  it('the consent form schema refuses a tab or line break inside redirect_uri instead of stripping it', async () => {
    const { fastify, ctx } = makeFastify();
    await consentRoute(fastify);
    const schema = ctx.postOpts.schema.body;
    const base = {
      decision: 'allow',
      csrf_token: 'csrf',
      client_id: 'app-123',
      scope: 'email',
      code_challenge: 'A'.repeat(43),
      code_challenge_method: 'S256',
      response_type: 'code',
    };
    expect(schema.parse({ ...base, redirect_uri: 'https://example.com/cb' }).redirect_uri).toBe(
      'https://example.com/cb'
    );
    for (const redirect_uri of ['https://example.com/c\tb', 'https://exa\nmple.com/cb']) {
      expect(schema.safeParse({ ...base, redirect_uri }).success).toBe(false);
    }
  });
});

describe('UI /ui/consent — max_age is never converted from a non-scalar', () => {
  // `POST /ui/consent` validates its body before the session and CSRF checks,
  // and a JSON body puts any value in `max_age`. `Number()` of a deeply nested
  // array is seconds of event-loop time, so such a value must be refused by
  // type, unconverted.
  it('accepts a digit string and refuses an array without stringifying it', async () => {
    const { fastify, ctx } = makeFastify();
    await consentRoute(fastify);
    const schema = ctx.postOpts.schema.body;
    const base = {
      decision: 'allow',
      csrf_token: 'csrf',
      client_id: 'app-123',
      redirect_uri: 'https://example.com/cb',
      code_challenge: 'A'.repeat(43),
      code_challenge_method: 'S256',
      response_type: 'code',
    };
    expect(schema.parse({ ...base, max_age: '60' }).max_age).toBe(60);

    const toString = vi.fn(() => '60');
    let nested: unknown = [{ toString }];
    for (let i = 0; i < 100; i += 1) nested = [nested, 0];
    expect(schema.safeParse({ ...base, max_age: nested }).success).toBe(false);
    expect(schema.safeParse({ ...base, max_age: ['60'] }).success).toBe(false);
    expect(toString).not.toHaveBeenCalled();
  });
});
