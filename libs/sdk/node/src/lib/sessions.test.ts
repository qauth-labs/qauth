import { generateKeyPair, SignJWT } from 'jose';
import { afterEach, describe, expect, it, vi } from 'vitest';

import {
  browserRequest,
  CLIENT_ID,
  CLIENT_SECRET,
  createFakeServer,
  EXCHANGE_AUDIENCE,
  type FakeServer,
  type FakeServerOptions,
  REDIRECT_URI,
  RESOURCE_URL,
} from '../testing/fake-authorization-server.js';
import {
  type ClientConfig,
  createClient,
  type Logger,
  type QAuthClient,
} from './client.js';
import { ConfigurationError, SessionError, TokenError } from './errors.js';
import {
  createMemorySessionStore,
  type SessionStore,
} from './session-store.js';
import {
  createSessionManager,
  type SessionManagerOptions,
} from './sessions.js';

/**
 * Server-side sessions end to end against the in-memory authorization server
 * (#676): a new session id at every sign-in, the tokens kept only in the
 * store, one refresh however many requests ask, logout with revocation and
 * the end-session URL, back-channel logout by sid, token exchange, and DPoP
 * on every call.
 */

afterEach(() => {
  vi.useRealTimers();
});

function clientFor(
  server: FakeServer,
  config: Partial<ClientConfig> = {}
): QAuthClient {
  return createClient({
    issuer: server.issuer,
    clientId: CLIENT_ID,
    redirectUri: REDIRECT_URI,
    scopes: ['openid', 'email'],
    clientAuthentication: {
      method: 'client_secret_basic',
      clientSecret: CLIENT_SECRET,
    },
    fetch: server.fetch,
    ...config,
  });
}

interface Setup {
  readonly server: FakeServer;
  readonly client: QAuthClient;
  readonly store: SessionStore;
  readonly sessions: ReturnType<typeof createSessionManager>;
  readonly warnings: {
    message: string;
    fields: Readonly<Record<string, unknown>> | undefined;
  }[];
}

async function setup(
  options: {
    server?: FakeServerOptions;
    client?: Partial<ClientConfig>;
    sessions?: Partial<SessionManagerOptions>;
  } = {}
): Promise<Setup> {
  const server = await createFakeServer(options.server);
  const client = clientFor(server, options.client);
  const store = options.sessions?.store ?? createMemorySessionStore();
  const warnings: Setup['warnings'] = [];
  const logger: Logger = {
    warn: (message, fields) => warnings.push({ message, fields }),
  };
  const sessions = createSessionManager({
    client,
    store,
    fetch: (input, init) => server.fetch(String(input), init),
    logger,
    ...options.sessions,
  });
  return { server, client, store, sessions, warnings };
}

/** A whole sign-in, and the session it starts; `request` carries the browser's cookies. */
async function signIn({ server, client, sessions }: Setup, request?: Request) {
  const started = await client.login.start(
    new Request('https://app.example.com/login')
  );
  const callbackUrl = await server.authorize(started.url);
  const login = await client.login.callback(
    browserRequest(callbackUrl, started.cookie)
  );
  return { login, ...(await sessions.create(login, request)) };
}

/** Move the clock `seconds` ahead. */
function advance(seconds: number) {
  vi.setSystemTime(Date.now() + seconds * 1000);
}

/** The error `promise` rejects with. */
async function rejection(promise: Promise<unknown>): Promise<unknown> {
  return promise.then(
    () => {
      throw new Error('expected a rejection');
    },
    (reason: unknown) => reason
  );
}

/** A form POST to the back-channel logout URI. */
function logoutPost(
  body: string,
  contentType = 'application/x-www-form-urlencoded'
) {
  return new Request('https://app.example.com/backchannel-logout', {
    method: 'POST',
    headers: { 'content-type': contentType },
    body,
  });
}

describe('starting a session', () => {
  it('gives every sign-in a new session id, and drops the one the browser held', async () => {
    const setup_ = await setup();
    const first = await signIn(setup_);
    const second = await signIn(
      setup_,
      browserRequest('https://app.example.com/', first.cookie)
    );
    expect(second.session.id).not.toBe(first.session.id);
    expect(await setup_.sessions.load(first.session.id)).toBeUndefined();
    expect(await setup_.sessions.load(second.session.id)).toBeDefined();
  });

  it('does not keep an id the browser planted before the sign-in', async () => {
    const setup_ = await setup();
    const planted = 'p'.repeat(43);
    const started = await signIn(
      setup_,
      browserRequest(
        'https://app.example.com/',
        `__Host-qauth-session=${planted}`
      )
    );
    expect(started.session.id).not.toBe(planted);
    expect(started.session.id).toMatch(/^[A-Za-z0-9_-]{43}$/);
  });

  it('sets a __Host- cookie that is HttpOnly, Secure and SameSite=Lax and holds no token', async () => {
    const setup_ = await setup();
    const { login, cookie, session } = await signIn(setup_);
    expect(cookie).toBe(
      `__Host-qauth-session=${session.id}; Path=/; Max-Age=86400; HttpOnly; SameSite=Lax; Secure`
    );
    for (const token of [
      login.tokens.accessToken,
      login.tokens.refreshToken,
      login.tokens.idToken,
    ]) {
      expect(token).toBeDefined();
      expect(cookie).not.toContain(token as string);
    }
    expect(JSON.stringify(session)).not.toContain(login.tokens.accessToken);
  });

  it('keeps the tokens in the store, with the sign-in claims', async () => {
    const setup_ = await setup();
    const { login, session } = await signIn(setup_);
    const record = await setup_.store.get(session.id);
    expect(record?.tokens.accessToken).toBe(login.tokens.accessToken);
    expect(record?.tokens.refreshToken).toBe(login.tokens.refreshToken);
    expect(record?.tokens.idToken).toBe(login.tokens.idToken);
    expect(session.sub).toBe('user-0001');
    expect(session.sid).toBe('session-0001');
    expect(session.dpopBound).toBe(false);
  });

  it('finds the session the request cookie names, and nothing for a malformed or unknown one', async () => {
    const setup_ = await setup();
    const { cookie, session } = await signIn(setup_);
    expect(
      (
        await setup_.sessions.get(
          browserRequest('https://app.example.com/', cookie)
        )
      )?.id
    ).toBe(session.id);
    for (const value of ['short', `${'a'.repeat(42)}!`, 'b'.repeat(43)]) {
      expect(
        await setup_.sessions.get(
          browserRequest(
            'https://app.example.com/',
            `__Host-qauth-session=${value}`
          )
        )
      ).toBeUndefined();
    }
    expect(
      await setup_.sessions.get(new Request('https://app.example.com/'))
    ).toBeUndefined();
  });

  it('ends a session at its absolute lifetime, whatever its tokens do', async () => {
    vi.useFakeTimers({ toFake: ['Date'] });
    const setup_ = await setup({ sessions: { ttlSeconds: 600 } });
    const { session } = await signIn(setup_);
    advance(601);
    expect(await setup_.sessions.load(session.id)).toBeUndefined();
  });
});

describe('getAccessToken', () => {
  it('returns the stored token while it is fresh, with no call', async () => {
    const setup_ = await setup();
    const { login, session } = await signIn(setup_);
    expect(await setup_.sessions.getAccessToken(session)).toBe(
      login.tokens.accessToken
    );
    expect(await session.getAccessToken()).toBe(login.tokens.accessToken);
    expect(setup_.server.tokenCalls('refresh_token')).toHaveLength(0);
  });

  it('refreshes once for ten concurrent callers, and stores the rotated refresh token', async () => {
    vi.useFakeTimers({ toFake: ['Date'] });
    const setup_ = await setup({ server: { refreshDelayMs: 20 } });
    const { login, session } = await signIn(setup_);
    advance(850);

    const tokens = await Promise.all(
      Array.from({ length: 10 }, () =>
        setup_.sessions.getAccessToken(session.id)
      )
    );

    expect(setup_.server.tokenCalls('refresh_token')).toHaveLength(1);
    expect(new Set(tokens).size).toBe(1);
    expect(tokens[0]).not.toBe(login.tokens.accessToken);
    const record = await setup_.store.get(session.id);
    expect(record?.tokens.accessToken).toBe(tokens[0]);
    expect(record?.tokens.refreshToken).not.toBe(login.tokens.refreshToken);
    expect(record?.tokens.idToken).toBe(login.tokens.idToken);
    // The old refresh token is spent: sent again, it would revoke the family.
    expect(
      setup_.server.familyRevoked(record?.tokens.refreshToken as string)
    ).toBe(false);
  });

  it('refreshes once when two instances share the store', async () => {
    vi.useFakeTimers({ toFake: ['Date'] });
    const setup_ = await setup({ server: { refreshDelayMs: 30 } });
    const { session } = await signIn(setup_);
    const other = createSessionManager({
      client: setup_.client,
      store: setup_.store,
    });
    advance(850);

    const tokens = await Promise.all([
      setup_.sessions.getAccessToken(session.id),
      other.getAccessToken(session.id),
      setup_.sessions.getAccessToken(session.id),
      other.getAccessToken(session.id),
    ]);

    expect(setup_.server.tokenCalls('refresh_token')).toHaveLength(1);
    expect(new Set(tokens).size).toBe(1);
  });

  it('ends the session and says so when the refresh token is refused', async () => {
    vi.useFakeTimers({ toFake: ['Date'] });
    const setup_ = await setup();
    const { login, session } = await signIn(setup_);
    await setup_.client.revoke(login.tokens.refreshToken as string);
    advance(850);

    const error = await rejection(setup_.sessions.getAccessToken(session));
    expect(error).toBeInstanceOf(SessionError);
    expect((error as SessionError).code).toBe('session_ended');
    expect((error as SessionError).cause?.code).toBe('invalid_grant');
    expect(await setup_.store.get(session.id)).toBeUndefined();
    expect(setup_.warnings).toContainEqual({
      message: 'qauth session ended',
      fields: { reason: 'invalid_grant' },
    });
  });

  it('keeps the session when the refresh fails for another reason', async () => {
    vi.useFakeTimers({ toFake: ['Date'] });
    const setup_ = await setup();
    const { session } = await signIn(setup_);
    advance(850);
    setup_.server.failNextToken(503, { error: 'temporarily_unavailable' });

    const error = await rejection(setup_.sessions.getAccessToken(session));
    expect((error as SessionError).code).toBe('refresh_failed');
    expect((error as SessionError).cause).toBeInstanceOf(TokenError);
    expect(await setup_.store.get(session.id)).toBeDefined();
    expect(await setup_.sessions.getAccessToken(session)).toMatch(
      /^access-token-/
    );
  });

  it('does not bring back a session that ended during its refresh', async () => {
    vi.useFakeTimers({ toFake: ['Date'] });
    const setup_ = await setup({ server: { refreshDelayMs: 30 } });
    const { session } = await signIn(setup_);
    advance(850);
    const pending = rejection(setup_.sessions.getAccessToken(session));
    await new Promise((resolve) => setTimeout(resolve, 5));
    await setup_.sessions.endSessionBySid('session-0001');

    expect(((await pending) as SessionError).code).toBe('session_not_found');
    expect(await setup_.store.get(session.id)).toBeUndefined();
  });

  it('gives up with refresh_busy when another holder keeps the lock', async () => {
    vi.useFakeTimers({ toFake: ['Date', 'setTimeout'] });
    const memory = createMemorySessionStore();
    const store: SessionStore = { ...memory, lock: () => undefined };
    const setup_ = await setup({
      client: { httpTimeoutMs: 1000 },
      sessions: { store, refreshLockSeconds: 5 },
    });
    const { session } = await signIn(setup_);
    advance(850);

    const pending = rejection(setup_.sessions.getAccessToken(session));
    await vi.advanceTimersByTimeAsync(5_100);
    expect(((await pending) as SessionError).code).toBe('refresh_busy');
    expect(setup_.server.tokenCalls('refresh_token')).toHaveLength(0);
  });

  it('refuses an unknown session', async () => {
    const setup_ = await setup();
    const error = await rejection(
      setup_.sessions.getAccessToken('c'.repeat(43))
    );
    expect((error as SessionError).code).toBe('session_not_found');
  });
});

describe('logout', () => {
  it('revokes the refresh token as the client, builds the end-session URL with the hint, and drops the session', async () => {
    const setup_ = await setup();
    const { login, session } = await signIn(setup_);

    const result = await setup_.sessions.logout(session, {
      postLogoutRedirectUri: 'https://app.example.com/signed-out',
      state: 'after-logout',
    });

    expect(result.revoked).toBe(true);
    const revocation = setup_.server.calls.find((call) =>
      call.url.endsWith('/oauth/revoke')
    );
    expect(revocation?.headers.get('authorization')).toMatch(/^Basic /);
    expect(new URLSearchParams(revocation?.body).get('token_type_hint')).toBe(
      'refresh_token'
    );
    expect(
      setup_.server.familyRevoked(login.tokens.refreshToken as string)
    ).toBe(true);
    await expect(
      setup_.client.refresh(login.tokens.refreshToken as string)
    ).rejects.toMatchObject({
      code: 'invalid_grant',
    });

    const url = new URL(result.url as string);
    expect(`${url.origin}${url.pathname}`).toBe(
      `${setup_.server.issuer}/oauth/end-session`
    );
    expect(url.searchParams.get('id_token_hint')).toBe(login.tokens.idToken);
    expect(url.searchParams.get('client_id')).toBe(CLIENT_ID);
    expect(url.searchParams.get('post_logout_redirect_uri')).toBe(
      'https://app.example.com/signed-out'
    );
    expect(url.searchParams.get('state')).toBe('after-logout');

    expect(await setup_.sessions.load(session.id)).toBeUndefined();
    const redirect = result.redirect();
    expect(redirect.status).toBe(302);
    expect(redirect.headers.get('location')).toBe(result.url);
    expect(redirect.headers.get('set-cookie')).toBe(
      '__Host-qauth-session=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax; Secure'
    );
  });

  it('refuses a post-logout URI or state it cannot send before it revokes or drops anything', async () => {
    const setup_ = await setup();
    const { login, session } = await signIn(setup_);
    await expect(
      setup_.sessions.logout(session, {
        postLogoutRedirectUri: 'http://app.example.com/out',
      })
    ).rejects.toThrow();
    await expect(
      setup_.sessions.logout(session, { state: 'a\nb' })
    ).rejects.toThrow(TypeError);
    expect(await setup_.sessions.load(session.id)).toBeDefined();
    expect(
      setup_.server.familyRevoked(login.tokens.refreshToken as string)
    ).toBe(false);
  });

  it('drops the session even when the revocation is refused, and says it was not revoked', async () => {
    const setup_ = await setup({
      client: { clientAuthentication: { method: 'none' } },
    });
    const { session } = await signIn(setup_);
    const result = await setup_.sessions.logout(session);
    expect(result.revoked).toBe(false);
    expect(await setup_.sessions.load(session.id)).toBeUndefined();
    expect(setup_.warnings.map((warning) => warning.message)).toContain(
      'qauth revocation failed at logout'
    );
  });

  it('sends the browser home without an end-session endpoint, never to an unchecked URI', async () => {
    const setup_ = await setup({
      server: { metadata: { end_session_endpoint: undefined } },
    });
    const { session } = await signIn(setup_);
    const result = await setup_.sessions.logout(session.id, {
      postLogoutRedirectUri: 'https://evil.example.com/',
    });
    expect(result.url).toBeUndefined();
    expect(result.redirect().headers.get('location')).toBe('/');
    expect(await setup_.sessions.load(session.id)).toBeUndefined();
  });
});

describe('back-channel logout', () => {
  it('ends every session of the token sid, and only those', async () => {
    const setup_ = await setup();
    const first = await signIn(setup_);
    const second = await signIn(setup_);
    const token = await setup_.server.logoutToken();
    const response = await setup_.sessions.backchannelLogout(
      logoutPost(new URLSearchParams({ logout_token: token }).toString())
    );
    expect(response.status).toBe(200);
    expect(response.headers.get('cache-control')).toBe('no-store');
    expect(await setup_.sessions.load(first.session.id)).toBeUndefined();
    expect(await setup_.sessions.load(second.session.id)).toBeUndefined();
  });

  it('refuses a forged token and keeps the session', async () => {
    const setup_ = await setup();
    const { session } = await signIn(setup_);
    const { privateKey } = await generateKeyPair('EdDSA');
    const now = Math.floor(Date.now() / 1000);
    const forged = await new SignJWT({
      iss: setup_.server.issuer,
      aud: CLIENT_ID,
      iat: now,
      exp: now + 120,
      jti: 'forged',
      events: { 'http://schemas.openid.net/event/backchannel-logout': {} },
      sid: 'session-0001',
    })
      .setProtectedHeader({
        alg: 'EdDSA',
        typ: 'logout+jwt',
        kid: 'fake-server-key',
      })
      .sign(privateKey);
    const response = await setup_.sessions.backchannelLogout(
      logoutPost(new URLSearchParams({ logout_token: forged }).toString())
    );
    expect(response.status).toBe(400);
    expect(await response.json()).toEqual({ error: 'invalid_request' });
    expect(await setup_.sessions.load(session.id)).toBeDefined();
  });

  it.each([
    [
      'a token with no sid',
      async (server: FakeServer) => server.logoutToken({ sid: undefined }),
    ],
    [
      'a token with a nonce',
      async (server: FakeServer) => server.logoutToken({ nonce: 'n' }),
    ],
    [
      'a token for another client',
      async (server: FakeServer) => server.logoutToken({ aud: 'x' }),
    ],
  ])('refuses %s', async (_name, make) => {
    const setup_ = await setup();
    const { session } = await signIn(setup_);
    const token = await make(setup_.server);
    const response = await setup_.sessions.backchannelLogout(
      logoutPost(new URLSearchParams({ logout_token: token }).toString())
    );
    expect(response.status).toBe(400);
    expect(await setup_.sessions.load(session.id)).toBeDefined();
  });

  it('refuses what is not a form POST of one logout_token', async () => {
    const setup_ = await setup();
    const token = await setup_.server.logoutToken();
    const body = new URLSearchParams({ logout_token: token }).toString();
    const requests = [
      new Request('https://app.example.com/backchannel-logout'),
      logoutPost(body, 'application/json'),
      logoutPost(`${body}&${body}`),
      logoutPost(''),
    ];
    for (const request of requests) {
      expect((await setup_.sessions.backchannelLogout(request)).status).toBe(
        400
      );
    }
  });

  it('answers 503 when the issuer keys cannot be read, so the server sends it again', async () => {
    const setup_ = await setup();
    const token = await setup_.server.logoutToken();
    const failing = createSessionManager({
      client: clientFor(setup_.server, {
        fetch: async (input, init) =>
          String(input).endsWith('/jwks.json')
            ? new Response('down', { status: 500 })
            : setup_.server.fetch(String(input), init),
      }),
    });
    const response = await failing.backchannelLogout(
      logoutPost(new URLSearchParams({ logout_token: token }).toString())
    );
    expect(response.status).toBe(503);
  });

  /** A sign-in that got its tokens and has no session yet. */
  async function redeemed({ server, client }: Setup) {
    const started = await client.login.start(
      new Request('https://app.example.com/login')
    );
    const callbackUrl = await server.authorize(started.url);
    return client.login.callback(browserRequest(callbackUrl, started.cookie));
  }

  it('starts no session for a sign-in whose sid ended before the session was stored', async () => {
    const setup_ = await setup();
    const login = await redeemed(setup_);
    const response = await setup_.sessions.backchannelLogout(
      logoutPost(
        new URLSearchParams({
          logout_token: await setup_.server.logoutToken(),
        }).toString()
      )
    );
    expect(response.status).toBe(200);
    expect(await rejection(setup_.sessions.create(login))).toMatchObject({
      name: 'SessionError',
      code: 'session_ended',
    });
    expect(await setup_.store.findBySid('session-0001')).toEqual([]);
  });

  it('starts one for a sign-in made after the sid ended, and for another client', async () => {
    vi.useFakeTimers({ toFake: ['Date'] });
    const setup_ = await setup();
    const early = await redeemed(setup_);
    await setup_.sessions.endSessionBySid('session-0001');
    const other = createSessionManager({
      client: clientFor(setup_.server, { clientId: 'client-0002' }),
      store: setup_.store,
    });
    expect((await other.create(early)).session.sid).toBe('session-0001');
    advance(2);
    expect((await signIn(setup_)).session.sid).toBe('session-0001');
  });

  it('takes the time of the end from the caller, whose clock may be behind', async () => {
    const setup_ = await setup();
    const login = await redeemed(setup_);
    const issuedAt = login.claims?.iat as number;
    await setup_.sessions.endSessionBySid('session-0001', issuedAt - 1);
    await setup_.sessions.create(login);
    await setup_.sessions.endSessionBySid('session-0001', issuedAt);
    expect(await rejection(setup_.sessions.create(login))).toMatchObject({
      code: 'session_ended',
    });
  });

  it('works with a store that keeps no ended sids', async () => {
    const {
      markEnded: _mark,
      endedAt: _at,
      ...store
    } = createMemorySessionStore();
    const setup_ = await setup({ sessions: { store } });
    await signIn(setup_);
    expect(await setup_.sessions.endSessionBySid('session-0001')).toBe(1);
    expect((await signIn(setup_)).session.sid).toBe('session-0001');
  });

  it('ends sessions by sid directly', async () => {
    const setup_ = await setup();
    await signIn(setup_);
    expect(await setup_.sessions.endSessionBySid('session-0001')).toBe(1);
    expect(await setup_.sessions.endSessionBySid('session-0001')).toBe(0);
  });
});

describe('token exchange', () => {
  it('exchanges the session access token for a narrowed one', async () => {
    const setup_ = await setup();
    const { login, session } = await signIn(setup_);
    const result = await setup_.sessions.exchangeToken(session, {
      audience: EXCHANGE_AUDIENCE,
      scope: 'openid',
    });
    expect(result.scope).toBe('openid');
    expect(result.issuedTokenType).toBe(
      'urn:ietf:params:oauth:token-type:access_token'
    );
    expect(result.accessToken).not.toBe(login.tokens.accessToken);
    const sent = new URLSearchParams(
      setup_.server.tokenCalls(
        'urn:ietf:params:oauth:grant-type:token-exchange'
      )[0]?.body
    );
    expect(sent.get('subject_token')).toBe(login.tokens.accessToken);
  });

  it('maps invalid_target to a typed error', async () => {
    const setup_ = await setup();
    const { session } = await signIn(setup_);
    const error = await rejection(
      setup_.sessions.exchangeToken(session, {
        audience: 'https://elsewhere.example.com',
      })
    );
    expect(error).toBeInstanceOf(TokenError);
    expect((error as TokenError).code).toBe('invalid_target');
    expect((error as TokenError).upstreamStatus).toBe(400);
  });
});

describe('session.fetch', () => {
  it('presents the access token as a Bearer token', async () => {
    const setup_ = await setup();
    const { login, session } = await signIn(setup_);
    const response = await session.fetch(RESOURCE_URL);
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({
      token: login.tokens.accessToken,
      scheme: 'Bearer',
    });
  });

  it('presents an exchanged token in its place when asked', async () => {
    const setup_ = await setup();
    const { session } = await signIn(setup_);
    const exchanged = await setup_.sessions.exchangeToken(session, {
      scope: 'openid',
    });
    const response = await session.fetch(
      RESOURCE_URL,
      {},
      { accessToken: exchanged.accessToken }
    );
    expect(await response.json()).toEqual({
      token: exchanged.accessToken,
      scheme: 'Bearer',
    });
    await expect(
      session.fetch(RESOURCE_URL, {}, { accessToken: 'two words' })
    ).rejects.toThrow(TypeError);
  });

  it('refreshes a stale token before the call', async () => {
    vi.useFakeTimers({ toFake: ['Date'] });
    const setup_ = await setup();
    const { session } = await signIn(setup_);
    advance(850);
    expect((await session.fetch(RESOURCE_URL)).status).toBe(200);
    expect(setup_.server.tokenCalls('refresh_token')).toHaveLength(1);
  });

  it('sends the token only over https or to localhost', async () => {
    const setup_ = await setup();
    const { session } = await signIn(setup_);
    await expect(session.fetch('http://rs.example.com/api')).rejects.toThrow(
      TypeError
    );
  });
});

describe('DPoP', () => {
  it('binds the tokens to a key per sign-in and proves it on every call', async () => {
    vi.useFakeTimers({ toFake: ['Date'] });
    const setup_ = await setup({
      client: { dpop: true },
      server: { dpopNonce: 'token-nonce-1', resourceNonce: 'resource-nonce-1' },
    });
    const { login, session } = await signIn(setup_);
    expect(login.tokens.tokenType).toBe('DPoP');
    expect(login.dpopKey?.algorithm).toBe('ES256');
    expect(session.dpopBound).toBe(true);
    expect((await setup_.store.get(session.id))?.dpop?.publicJwk).toEqual(
      login.dpopKey?.publicJwk
    );
    // The code redemption was refused once for the server's nonce, then sent with it.
    expect(setup_.server.tokenCalls('authorization_code')).toHaveLength(2);

    const first = await session.fetch(RESOURCE_URL, {
      method: 'POST',
      body: 'x',
    });
    expect(first.status).toBe(200);
    expect(await first.json()).toEqual({
      token: login.tokens.accessToken,
      scheme: 'DPoP',
    });

    advance(850);
    expect((await session.fetch(RESOURCE_URL)).status).toBe(200);
    // The refresh carried a proof with the nonce it had learnt: one call.
    expect(setup_.server.tokenCalls('refresh_token')).toHaveLength(1);
    expect(
      setup_.server.tokenCalls('refresh_token')[0]?.headers.get('dpop')
    ).toBeTruthy();
  });

  it('refuses a sign-in whose tokens the server did not bind', async () => {
    const setup_ = await setup({
      client: { dpop: true },
      server: { ignoreDpop: true },
    });
    await expect(signIn(setup_)).rejects.toMatchObject({
      code: 'dpop_unsupported',
    });
  });

  it('signs the exchange with the session key, and presents the exchanged token with it', async () => {
    const setup_ = await setup({ client: { dpop: true } });
    const { session } = await signIn(setup_);
    const result = await setup_.sessions.exchangeToken(session, {
      audience: EXCHANGE_AUDIENCE,
    });
    expect(result.tokenType).toBe('DPoP');
    const response = await session.fetch(
      RESOURCE_URL,
      {},
      { accessToken: result.accessToken }
    );
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({
      token: result.accessToken,
      scheme: 'DPoP',
    });
  });
});

describe('a store that fails', () => {
  it.each([
    'get',
    'set',
    'replace',
    'delete',
    'findBySid',
    'lock',
    'markEnded',
    'endedAt',
  ] as const)(
    'throws store_unavailable for %s, with nothing of the record or the store error',
    async (method) => {
      const store: SessionStore = createMemorySessionStore();
      const setup_ = await setup({ sessions: { store } });
      vi.useFakeTimers({ toFake: ['Date'] });
      const { session, login } = await signIn(setup_);
      advance(2);
      const original = store[method] as (...args: unknown[]) => unknown;
      // What ioredis does: the refused command, with its arguments, on the error.
      (store as unknown as Record<string, unknown>)[method] = (
        ...args: unknown[]
      ) => {
        throw Object.assign(new Error(`OOM ${JSON.stringify(args)}`), {
          command: { args },
        });
      };
      expect(original).toBeDefined();
      const calls: Record<typeof method, () => Promise<unknown>> = {
        get: () => setup_.sessions.load(session.id),
        set: () => setup_.sessions.create(login),
        endedAt: () => setup_.sessions.create(login),
        delete: () => setup_.sessions.logout(session.id),
        findBySid: () => setup_.sessions.endSessionBySid('session-0001'),
        markEnded: () => setup_.sessions.endSessionBySid('session-0001'),
        lock: () => (advance(1_000_000 / 1000), refreshOf()),
        replace: () => (advance(1_000_000 / 1000), refreshOf()),
      };
      function refreshOf() {
        return setup_.sessions.getAccessToken(session.id);
      }
      const error = await rejection(calls[method]());
      expect(error).toBeInstanceOf(SessionError);
      expect(error).toMatchObject({ code: 'store_unavailable' });
      expect((error as SessionError).cause).toBeUndefined();
      expect(Object.keys(error as object)).not.toContain('command');
      const text = [
        (error as Error).message,
        (error as Error).stack ?? '',
        JSON.stringify(setup_.warnings),
      ].join('\n');
      for (const secret of [
        session.id,
        login.tokens.accessToken,
        login.tokens.refreshToken,
      ]) {
        expect(text).not.toContain(secret as string);
      }
      expect(setup_.warnings).toContainEqual({
        message: 'qauth session store failed',
        fields: { operation: method },
      });
    }
  );

  it('ends the live sessions even when the store cannot keep that the sid ended', async () => {
    const store = createMemorySessionStore();
    const setup_ = await setup({ sessions: { store } });
    const { session } = await signIn(setup_);
    // A full Redis refuses a write that takes memory, and still deletes.
    store.markEnded = () => {
      throw new Error('OOM');
    };
    const body = new URLSearchParams({
      logout_token: await setup_.server.logoutToken(),
    });
    const response = await setup_.sessions.backchannelLogout(
      logoutPost(body.toString())
    );
    expect(response.status).toBe(503);
    expect(await setup_.sessions.load(session.id)).toBeUndefined();
  });

  it('answers a back-channel logout with 503, so the server sends it again', async () => {
    const store = createMemorySessionStore();
    const setup_ = await setup({ sessions: { store } });
    await signIn(setup_);
    store.findBySid = () => {
      throw new Error('down');
    };
    const body = new URLSearchParams({
      logout_token: await setup_.server.logoutToken(),
    });
    const response = await setup_.sessions.backchannelLogout(
      logoutPost(body.toString())
    );
    expect(response.status).toBe(503);
  });
});

describe('a store shared by several apps', () => {
  it('reads only the sessions of its own issuer and client', async () => {
    const setup_ = await setup();
    const { cookie, session } = await signIn(setup_);
    const other = createSessionManager({
      client: clientFor(setup_.server, { clientId: 'client-0002' }),
      store: setup_.store,
    });
    expect(await other.load(session.id)).toBeUndefined();
    expect(
      await other.get(browserRequest('https://app.example.com/', cookie))
    ).toBeUndefined();
    await expect(other.getAccessToken(session.id)).rejects.toMatchObject({
      code: 'session_not_found',
    });
    await other.logout(session.id);
    expect(await other.endSessionBySid('session-0001')).toBe(0);
    expect(await setup_.sessions.load(session.id)).toBeDefined();
  });

  it('does not drop another app session at sign-in', async () => {
    const setup_ = await setup();
    const { cookie, session } = await signIn(setup_);
    const other = createSessionManager({
      client: clientFor(setup_.server, { clientId: 'client-0002' }),
      store: setup_.store,
    });
    const created = await other.create(
      { tokens: { accessToken: 'a', tokenType: 'Bearer' } } as Parameters<
        typeof other.create
      >[0],
      browserRequest('https://app.example.com/', cookie)
    );
    expect(created.session.id).not.toBe(session.id);
    expect(await setup_.sessions.load(session.id)).toBeDefined();
  });
});

describe('configuration', () => {
  it('refuses settings that cannot work', async () => {
    const server = await createFakeServer();
    const client = clientFor(server);
    const make = (options: Partial<SessionManagerOptions>) => () =>
      createSessionManager({ client, ...options });
    expect(make({ cookie: { secure: false, name: '__Host-x' } })).toThrow(
      ConfigurationError
    );
    expect(make({ cookie: { name: 'bad name' } })).toThrow(ConfigurationError);
    expect(make({ cookie: { name: client.login.cookieName } })).toThrow(
      ConfigurationError
    );
    expect(make({ ttlSeconds: 10 })).toThrow(ConfigurationError);
    expect(make({ refreshSkewSeconds: -1 })).toThrow(ConfigurationError);
    expect(make({ refreshLockSeconds: 1 })).toThrow(ConfigurationError);
    expect(
      createSessionManager({ client, cookie: { secure: false } }).cookieName
    ).toBe('qauth-session');
  });

  it('keeps the refresh lock longer than a refresh can take', async () => {
    const server = await createFakeServer();
    const client = clientFor(server);
    // Three calls of 10 s and a second for the store.
    expect(() =>
      createSessionManager({ client, refreshLockSeconds: 30 })
    ).toThrow(/at least 31 with httpTimeoutMs 10000/);
    expect(() =>
      createSessionManager({ client, refreshLockSeconds: 31 })
    ).not.toThrow();

    // Unset, the lock is 60 s, or longer for a slower client.
    vi.useFakeTimers({ toFake: ['Date'] });
    const memory = createMemorySessionStore();
    const locks: number[] = [];
    const store: SessionStore = {
      ...memory,
      lock: (id, ttlMs) => {
        locks.push(ttlMs);
        return memory.lock(id, ttlMs);
      },
    };
    const setup_ = await setup({
      client: { httpTimeoutMs: 30_000 },
      sessions: { store },
    });
    const { session } = await signIn(setup_);
    advance(850);
    await setup_.sessions.getAccessToken(session);
    expect(locks).toEqual([91_000]);
  });

  it('starts no session whose sid back-channel logout could not end', async () => {
    const setup_ = await setup();
    const { login } = await signIn(setup_);
    await expect(
      setup_.sessions.create({ ...login, sid: 's'.repeat(2049) })
    ).rejects.toThrow(TypeError);
  });

  it('keeps every token out of the logs', async () => {
    vi.useFakeTimers({ toFake: ['Date'] });
    const setup_ = await setup();
    const { login, session } = await signIn(setup_);
    await setup_.client.revoke(login.tokens.refreshToken as string);
    advance(850);
    await rejection(setup_.sessions.getAccessToken(session));
    const logged = JSON.stringify(setup_.warnings);
    for (const token of [
      login.tokens.accessToken,
      login.tokens.refreshToken,
      session.id,
    ]) {
      expect(logged).not.toContain(token);
    }
  });
});
