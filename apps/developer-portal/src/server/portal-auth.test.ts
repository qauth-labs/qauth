/**
 * The portal's redirect sign-in, its server-side sessions and its sign-out
 * (#710), against a realm in memory that checks the system client's key,
 * PKCE and the code as QAuth does (`src/testing/fake-realm.ts`).
 */
import { createMemorySessionStore, type SessionStore } from '@qauth-labs/node';
import type { JWK } from 'jose';
import { beforeEach, describe, expect, it, vi } from 'vitest';

import {
  createClientKeyPair,
  createFakeRealm,
  FAKE_CLIENT_ID,
  type FakeRealm,
} from '../testing/fake-realm';
import {
  CALLBACK_PATH,
  createPortalAuth,
  isOwnOriginPost,
  type Logger,
  LOGIN_PATH,
  LOGOUT_PATH,
  type PortalAuth,
  SIGN_UP_PATH,
} from './portal-auth';
import type { PortalSettings } from './settings';

const ISSUER = 'https://auth.example.com';
const PORTAL = 'https://portal.example.com';

/** Every answer the browser got in a test: what a network inspection sees. */
interface Seen {
  readonly status: number;
  readonly headers: string;
  readonly body: string;
}

interface Setup {
  readonly realm: FakeRealm;
  readonly auth: PortalAuth;
  readonly seen: Seen[];
  readonly logged: string[];
  /** One request of the browser to the portal, with the cookies it holds. */
  send(
    route: 'login' | 'callback' | 'logout' | 'signUp',
    url: string,
    init?: RequestInit
  ): Promise<Response>;
}

let keys: { privateJwk: JWK; publicJwk: JWK };

async function setup(
  options: {
    readonly realmKey?: JWK;
    readonly accessTokenSeconds?: number;
    readonly withoutMetadata?: readonly string[];
    readonly publicOrigin?: string;
    readonly fetch?: (
      input: string | URL | Request,
      init?: RequestInit
    ) => Promise<Response>;
    readonly store?: SessionStore;
    readonly redirectUris?: readonly string[];
    /** Wraps the realm's `fetch`, to change what it answers. */
    readonly around?: (realmFetch: FakeRealm['fetch']) => FakeRealm['fetch'];
    readonly onSessionEnd?: (sessionId: string) => void;
    /** Whether the realm offers sign-up (#711). */
    readonly signUp?: boolean;
    readonly signUpOfferTimeoutMs?: number;
  } = {}
): Promise<Setup> {
  const realm = await createFakeRealm({
    issuer: ISSUER,
    clientKey: options.realmKey ?? keys.publicJwk,
    ...(options.accessTokenSeconds === undefined
      ? {}
      : { accessTokenSeconds: options.accessTokenSeconds }),
    ...(options.withoutMetadata === undefined
      ? {}
      : { withoutMetadata: options.withoutMetadata }),
    ...(options.redirectUris === undefined
      ? {}
      : { redirectUris: options.redirectUris }),
    ...(options.signUp === undefined ? {} : { signUp: options.signUp }),
  });
  const settings: PortalSettings = {
    issuer: ISSUER,
    clientId: FAKE_CLIENT_ID,
    clientKey: keys.privateJwk as PortalSettings['clientKey'],
    publicOrigin: options.publicOrigin ?? PORTAL,
  };
  const logged: string[] = [];
  const log: Logger = (level, message) => logged.push(`${level}: ${message}`);
  const auth = createPortalAuth({
    settings,
    fetch: options.fetch ?? options.around?.(realm.fetch) ?? realm.fetch,
    log,
    clientAddress: () => '203.0.113.7',
    ...(options.store === undefined ? {} : { store: options.store }),
    ...(options.signUpOfferTimeoutMs === undefined
      ? {}
      : { signUpOfferTimeoutMs: options.signUpOfferTimeoutMs }),
    ...(options.onSessionEnd === undefined
      ? {}
      : { onSessionEnd: options.onSessionEnd }),
  });
  const seen: Seen[] = [];
  return {
    realm,
    auth,
    seen,
    logged,
    async send(route, url, init) {
      const response = await auth[route](new Request(url, init));
      const copy = response.clone();
      seen.push({
        status: response.status,
        headers: [...response.headers]
          .map(([name, value]) => `${name}: ${value}`)
          .join('\n'),
        body: await copy.text(),
      });
      return response;
    },
  };
}

/** The `name=value` pairs of a response's cookies. */
const pairsOf = (response: Response): string[] =>
  response.headers.getSetCookie().map((cookie) => cookie.split(';')[0] ?? '');

/** Sign the developer in, as a browser would: the portal's start, the realm, the portal's callback. */
async function signIn(s: Setup, start = `${PORTAL}${LOGIN_PATH}`) {
  const started = await s.send('login', start);
  const location = started.headers.get('location') ?? '';
  const callbackUrl = s.realm.authorize(location);
  const done = await s.send('callback', callbackUrl, {
    headers: { cookie: pairsOf(started).join('; ') },
  });
  const sessionCookie = done.headers
    .getSetCookie()
    .find((cookie) => cookie.startsWith(`${s.auth.cookieName}=`));
  return {
    started,
    location,
    done,
    sessionCookie,
    sessionPair: sessionCookie?.split(';')[0],
  };
}

beforeEach(async () => {
  keys ??= await createClientKeyPair();
});

describe('the redirect sign-in (#710)', () => {
  it('sends the browser to the authorization endpoint from discovery, with PKCE, state and nonce', async () => {
    const s = await setup();
    const started = await s.send('login', `${PORTAL}${LOGIN_PATH}`);

    expect(started.status).toBe(302);
    const location = new URL(started.headers.get('location') ?? '');
    expect(`${location.origin}${location.pathname}`).toBe(
      `${ISSUER}/oauth/authorize`
    );
    const query = location.searchParams;
    expect(query.get('response_type')).toBe('code');
    expect(query.get('client_id')).toBe('system');
    expect(query.get('redirect_uri')).toBe(`${PORTAL}${CALLBACK_PATH}`);
    expect(query.get('scope')?.split(' ')).toEqual([
      'openid',
      'email',
      'qauth:developer:read',
      'qauth:developer:write',
    ]);
    expect(query.get('code_challenge_method')).toBe('S256');
    expect(query.get('code_challenge')).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(query.get('state')).toBeTruthy();
    expect(query.get('nonce')).toBeTruthy();
    expect(s.realm.requests[0]?.url).toBe(
      `${ISSUER}/.well-known/openid-configuration`
    );
  });

  it('redeems the code with a client assertion and starts a session, then sends the browser on', async () => {
    const s = await setup();
    const { done, sessionCookie } = await signIn(s);

    expect(done.status).toBe(303);
    expect(done.headers.get('location')).toBe('/dashboard');
    expect(done.headers.get('cache-control')).toBe('no-store');
    const tokenRequest = s.realm.requests.find(
      (r) => r.url === `${ISSUER}/oauth/token`
    );
    const form = new URLSearchParams(tokenRequest?.body ?? '');
    expect(form.get('grant_type')).toBe('authorization_code');
    expect(form.get('client_assertion_type')).toBe(
      'urn:ietf:params:oauth:client-assertion-type:jwt-bearer'
    );
    expect(form.get('client_secret')).toBeNull();
    expect(form.get('code_verifier')).toBeTruthy();
    expect(sessionCookie).toBeDefined();
  });

  it('ends on the page the start named, and refuses one of another site', async () => {
    const s = await setup();
    const own = await signIn(
      s,
      `${PORTAL}${LOGIN_PATH}?returnTo=%2Fclients%2Fnew`
    );
    expect(own.done.headers.get('location')).toBe('/clients/new');

    const foreign = await s.send(
      'login',
      `${PORTAL}${LOGIN_PATH}?returnTo=https://evil.example/`
    );
    expect(foreign.status).toBe(303);
    expect(foreign.headers.get('location')).toBe('/login?failed=true');
  });

  it('refuses an answer that is not the sign-in this browser started', async () => {
    const s = await setup();
    const started = await s.send('login', `${PORTAL}${LOGIN_PATH}`);
    const callback = new URL(
      s.realm.authorize(started.headers.get('location') ?? '')
    );
    callback.searchParams.set('state', 'forged-state');
    const done = await s.send('callback', callback.href, {
      headers: { cookie: pairsOf(started).join('; ') },
    });

    expect(done.status).toBe(303);
    expect(done.headers.get('location')).toBe('/login?failed=true');
    expect(
      pairsOf(done).some((pair) => pair.startsWith(`${s.auth.cookieName}=`))
    ).toBe(false);
    expect(s.logged).toContain('warn: a sign-in was refused');
  });

  it('starts again when the realm ended the session before the sign-in finished', async () => {
    const store: SessionStore = {
      ...createMemorySessionStore(),
      endedAt: () => 9_999_999_999,
    };
    const s = await setup({ store });
    const { done, sessionCookie } = await signIn(s);
    expect(done.status).toBe(303);
    expect(done.headers.get('location')).toBe('/login?failed=true');
    expect(sessionCookie).toBeUndefined();
    expect(s.logged).toContain('warn: a sign-in started no session');
  });

  it('refuses an answer from another issuer', async () => {
    const s = await setup();
    const started = await s.send('login', `${PORTAL}${LOGIN_PATH}`);
    const callback = new URL(
      s.realm.authorize(started.headers.get('location') ?? '')
    );
    callback.searchParams.set('iss', 'https://other.example.com');
    const done = await s.send('callback', callback.href, {
      headers: { cookie: pairsOf(started).join('; ') },
    });
    expect(done.headers.get('location')).toBe('/login?failed=true');
  });

  it('limits the sign-ins one browser finishes, before it asks the realm', async () => {
    const s = await setup();
    const callback = `${PORTAL}${CALLBACK_PATH}?code=x&state=y`;
    for (let i = 0; i < 20; i += 1)
      expect((await s.send('callback', callback)).status).toBe(303);
    const asked = s.realm.requests.length;
    const refused = await s.send('callback', callback);
    expect(refused.status).toBe(429);
    expect(refused.headers.get('retry-after')).toMatch(/^\d+$/);
    expect(s.realm.requests).toHaveLength(asked);
  });

  it('limits the sign-ins one browser starts', async () => {
    const s = await setup();
    for (let i = 0; i < 20; i += 1) {
      expect((await s.send('login', `${PORTAL}${LOGIN_PATH}`)).status).toBe(
        302
      );
    }
    const refused = await s.send('login', `${PORTAL}${LOGIN_PATH}`);
    expect(refused.status).toBe(429);
    expect(refused.headers.get('retry-after')).toMatch(/^\d+$/);
  });
});

describe("the realm's hosted sign-up (#711)", () => {
  it('starts as a sign-in does, with prompt=create, and ends in a session', async () => {
    const s = await setup({ signUp: true });
    expect(await s.auth.signUpOffered()).toBe(true);
    const started = await s.send('signUp', `${PORTAL}${SIGN_UP_PATH}`);

    expect(started.status).toBe(302);
    const location = new URL(started.headers.get('location') ?? '');
    expect(`${location.origin}${location.pathname}`).toBe(
      `${ISSUER}/oauth/authorize`
    );
    const query = location.searchParams;
    expect(query.get('prompt')).toBe('create');
    expect(query.get('client_id')).toBe('system');
    expect(query.get('redirect_uri')).toBe(`${PORTAL}${CALLBACK_PATH}`);
    expect(query.get('scope')?.split(' ')).toContain('openid');
    expect(query.get('code_challenge_method')).toBe('S256');
    expect(query.get('code_challenge')).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(query.get('state')).toBeTruthy();
    expect(query.get('nonce')).toBeTruthy();

    const done = await s.send('callback', s.realm.authorize(location.href), {
      headers: { cookie: pairsOf(started).join('; ') },
    });
    expect(done.headers.get('location')).toBe('/dashboard');
    expect(
      pairsOf(done).some((pair) => pair.startsWith(`${s.auth.cookieName}=`))
    ).toBe(true);
  });

  it('asks for no sign-up when a sign-in starts', async () => {
    const s = await setup({ signUp: true });
    const started = await s.send('login', `${PORTAL}${LOGIN_PATH}`);
    expect(
      new URL(started.headers.get('location') ?? '').searchParams.has('prompt')
    ).toBe(false);
  });

  it('refuses to end on a page of another site', async () => {
    const s = await setup({ signUp: true });
    const foreign = await s.send(
      'signUp',
      `${PORTAL}${SIGN_UP_PATH}?returnTo=https://evil.example/`
    );
    expect(foreign.status).toBe(303);
    expect(foreign.headers.get('location')).toBe('/login?failed=true');
  });

  it("counts on the browser's limit of sign-in starts", async () => {
    const s = await setup({ signUp: true });
    for (let i = 0; i < 10; i += 1) {
      expect((await s.send('login', `${PORTAL}${LOGIN_PATH}`)).status).toBe(
        302
      );
      expect((await s.send('signUp', `${PORTAL}${SIGN_UP_PATH}`)).status).toBe(
        302
      );
    }
    expect((await s.send('signUp', `${PORTAL}${SIGN_UP_PATH}`)).status).toBe(
      429
    );
    expect((await s.send('login', `${PORTAL}${LOGIN_PATH}`)).status).toBe(429);
  });

  it('sends a browser that is signed in already to its first page', async () => {
    const s = await setup({ signUp: true });
    const { sessionPair } = await signIn(s);
    const answer = await s.send('signUp', `${PORTAL}${SIGN_UP_PATH}`, {
      headers: { cookie: sessionPair ?? '' },
    });
    expect(answer.status).toBe(303);
    expect(answer.headers.get('location')).toBe('/dashboard');
  });

  it.each([
    ['the realm offers none', { signUp: false }],
    [
      'discovery names no prompt values',
      { signUp: true, withoutMetadata: ['prompt_values_supported'] },
    ],
    [
      'discovery cannot be read',
      { fetch: () => Promise.reject(new TypeError('connection refused')) },
    ],
    [
      'discovery does not answer in time',
      {
        fetch: () => new Promise<Response>(() => undefined),
        signUpOfferTimeoutMs: 20,
      },
    ],
  ])(
    'is not offered, and leads to the sign-in page, while %s',
    async (_name, options) => {
      const s = await setup(options);
      expect(await s.auth.signUpOffered()).toBe(false);
      const answer = await s.send('signUp', `${PORTAL}${SIGN_UP_PATH}`);
      expect(answer.status).toBe(303);
      expect(answer.headers.get('location')).toBe('/login');
      expect(answer.headers.getSetCookie()).toEqual([]);
    }
  );

  it("reads discovery once for many pages, and follows the realm's switch within five minutes", async () => {
    let offered = true;
    let reads = 0;
    const s = await setup({
      around: (realmFetch) => async (input, init) => {
        const answer = await realmFetch(input, init);
        if (!String(input).endsWith('/.well-known/openid-configuration'))
          return answer;
        reads += 1;
        const metadata = (await answer.json()) as Record<string, unknown>;
        return Response.json({
          ...metadata,
          prompt_values_supported: offered ? ['none', 'create'] : ['none'],
        });
      },
    });
    vi.useFakeTimers({ toFake: ['Date'] });
    try {
      expect(await s.auth.signUpOffered()).toBe(true);
      expect(await s.auth.signUpOffered()).toBe(true);
      expect(reads).toBe(1);
      offered = false;
      vi.setSystemTime(Date.now() + 301_000);
      expect(await s.auth.signUpOffered()).toBe(false);
      expect(reads).toBe(2);
    } finally {
      vi.useRealTimers();
    }
  });
});

describe("the portal's cookie and what the browser sees (#710)", () => {
  it('holds a session id, and no token string', async () => {
    const s = await setup();
    const { sessionCookie, sessionPair } = await signIn(s);

    expect(sessionCookie).toMatch(
      /^__Host-qauth_portal_session=[A-Za-z0-9_-]{43}; Path=\/; .*HttpOnly/
    );
    expect(sessionCookie).toContain('Secure');
    expect(sessionCookie).toContain('SameSite=Lax');
    const value = sessionPair?.split('=')[1] ?? '';
    expect(s.realm.issuedTokens().length).toBeGreaterThanOrEqual(3);
    for (const token of s.realm.issuedTokens()) {
      expect(value).not.toContain(token);
      expect(token).not.toContain(value);
    }
  });

  it('names it without the __Host- prefix on a plain-http loopback origin, where Secure cannot be set', async () => {
    const s = await setup({ publicOrigin: 'http://127.0.0.1:3001' });
    const { sessionCookie } = await signIn(
      s,
      `http://127.0.0.1:3001${LOGIN_PATH}`
    );
    expect(sessionCookie).toMatch(/^qauth_portal_session=[A-Za-z0-9_-]{43}; /);
    expect(sessionCookie).not.toContain('Secure');
  });

  it('sends no access, refresh or ID token in any answer: no body, no cookie, no header but the end-session redirect', async () => {
    const s = await setup();
    const { sessionPair } = await signIn(s);
    await s.auth.accessToken(
      new Request(`${PORTAL}/clients`, {
        headers: { cookie: sessionPair ?? '' },
      })
    );
    const out = await s.send('logout', `${PORTAL}${LOGOUT_PATH}`, {
      method: 'POST',
      headers: { cookie: sessionPair ?? '', 'sec-fetch-site': 'same-origin' },
    });

    const tokens = s.realm.issuedTokens();
    expect(tokens.length).toBeGreaterThanOrEqual(3);
    // The ID token goes to the realm's end-session endpoint as its hint, in
    // the sign-out's Location alone (RP-initiated logout).
    const endSession = out.headers.get('location') ?? '';
    for (const answer of s.seen) {
      expect(answer.body).toBe('');
      for (const token of tokens) {
        const headers = answer.headers
          .split('\n')
          .filter((line) => line !== `location: ${endSession}`)
          .join('\n');
        expect(headers).not.toContain(token);
      }
    }
    const access = tokens.filter((token) =>
      token.startsWith('fake-access-token-')
    );
    const refresh = tokens.filter((token) =>
      token.startsWith('fake-refresh-token-')
    );
    for (const token of [...access, ...refresh])
      expect(endSession).not.toContain(token);
  });
});

describe('the tokens, on the server (#710)', () => {
  it("gives the server the session's access token, and nothing for no session", async () => {
    const s = await setup();
    const { sessionPair } = await signIn(s);

    const token = await s.auth.accessToken(
      new Request(`${PORTAL}/clients`, {
        headers: { cookie: sessionPair ?? '' },
      })
    );
    expect(token).toMatch(/^fake-access-token-/);
    expect(s.realm.liveAccessToken(token ?? '')).toBeDefined();

    expect(
      await s.auth.accessToken(new Request(`${PORTAL}/clients`))
    ).toBeUndefined();
    expect(
      await s.auth.accessToken(
        new Request(`${PORTAL}/clients`, {
          headers: { cookie: `${s.auth.cookieName}=${'A'.repeat(43)}` },
        })
      )
    ).toBeUndefined();
  });

  it('refreshes the access token on the server, as the system client', async () => {
    // A token this short-lived is always within the refresh skew.
    const s = await setup({ accessTokenSeconds: 30 });
    const { sessionPair } = await signIn(s);
    const request = () =>
      new Request(`${PORTAL}/clients`, {
        headers: { cookie: sessionPair ?? '' },
      });

    const first = await s.auth.accessToken(request());
    const refreshes = s.realm.requests.filter(
      (r) =>
        r.url === `${ISSUER}/oauth/token` &&
        r.body.includes('grant_type=refresh_token')
    );
    expect(refreshes.length).toBeGreaterThanOrEqual(1);
    const form = new URLSearchParams(refreshes[0]?.body ?? '');
    expect(form.get('client_assertion')).toBeTruthy();
    expect(first).toMatch(/^fake-access-token-/);
    expect(s.realm.liveAccessToken(first ?? '')).toBeDefined();
    // The session cookie is the same: the browser never learns of the refresh.
    const second = await s.auth.accessToken(request());
    expect(second).not.toBe(first);
  });

  it('ends the session when the realm refuses its refresh token', async () => {
    const s = await setup({ accessTokenSeconds: 30 });
    const { sessionPair } = await signIn(s);
    s.realm.refuseRefreshTokens();
    const request = () =>
      new Request(`${PORTAL}/clients`, {
        headers: { cookie: sessionPair ?? '' },
      });

    expect(await s.auth.accessToken(request())).toBeUndefined();
    expect(await s.auth.accessToken(request())).toBeUndefined();
  });

  it('a second sign-in in the same browser revokes the session it replaces', async () => {
    const s = await setup();
    const first = await signIn(s);
    const started = await s.send('login', `${PORTAL}${LOGIN_PATH}`);
    const callback = s.realm.authorize(started.headers.get('location') ?? '');
    const done = await s.send('callback', callback, {
      headers: { cookie: [...pairsOf(started), first.sessionPair].join('; ') },
    });
    expect(done.status).toBe(303);
    expect(s.realm.revokedTokens()).toHaveLength(1);
    expect(
      await s.auth.accessToken(
        new Request(`${PORTAL}/clients`, {
          headers: { cookie: first.sessionPair ?? '' },
        })
      )
    ).toBeUndefined();
  });
});

describe('the sign-out (#710)', () => {
  it('revokes the refresh token as the system client, clears the cookie and sends the browser to end-session', async () => {
    const s = await setup();
    const { sessionPair } = await signIn(s);
    const out = await s.send('logout', `${PORTAL}${LOGOUT_PATH}`, {
      method: 'POST',
      headers: { cookie: sessionPair ?? '', 'sec-fetch-site': 'same-origin' },
    });

    expect(out.status).toBe(303);
    const location = new URL(out.headers.get('location') ?? '');
    expect(`${location.origin}${location.pathname}`).toBe(
      `${ISSUER}/oauth/end-session`
    );
    expect(location.searchParams.get('id_token_hint')).toBeTruthy();
    expect(location.searchParams.get('client_id')).toBe('system');
    expect(location.searchParams.get('post_logout_redirect_uri')).toBe(
      `${PORTAL}/login`
    );
    const cleared = out.headers
      .getSetCookie()
      .find((c) => c.startsWith(`${s.auth.cookieName}=`));
    expect(cleared).toMatch(/Max-Age=0/);

    const revocation = s.realm.requests.find(
      (r) => r.url === `${ISSUER}/oauth/revoke`
    );
    const form = new URLSearchParams(revocation?.body ?? '');
    expect(form.get('token_type_hint')).toBe('refresh_token');
    expect(form.get('client_assertion')).toBeTruthy();
    expect(s.realm.revokedTokens()).toHaveLength(1);

    // The session is gone on the server too.
    expect(
      await s.auth.accessToken(
        new Request(`${PORTAL}/clients`, {
          headers: { cookie: sessionPair ?? '' },
        })
      )
    ).toBeUndefined();
  });

  it('is refused when another site posts it, and the session stays', async () => {
    const s = await setup();
    const { sessionPair } = await signIn(s);
    const foreign: readonly Record<string, string>[] = [
      { 'sec-fetch-site': 'cross-site' },
      { origin: 'https://evil.example' },
      {},
    ];
    for (const headers of foreign) {
      const out = await s.send('logout', `${PORTAL}${LOGOUT_PATH}`, {
        method: 'POST',
        headers: { cookie: sessionPair ?? '', ...headers },
      });
      expect(out.status).toBe(403);
    }
    expect(s.realm.revokedTokens()).toHaveLength(0);
    expect(
      await s.auth.accessToken(
        new Request(`${PORTAL}/clients`, {
          headers: { cookie: sessionPair ?? '' },
        })
      )
    ).toBeDefined();
  });

  it("with no session, clears the cookie and still ends the realm's sign-in, with no hint", async () => {
    const s = await setup();
    const out = await s.send('logout', `${PORTAL}${LOGOUT_PATH}`, {
      method: 'POST',
      headers: {
        origin: PORTAL,
        cookie: `${s.auth.cookieName}=${'x'.repeat(43)}`,
      },
    });
    expect(out.status).toBe(303);
    const location = new URL(out.headers.get('location') ?? '');
    expect(`${location.origin}${location.pathname}`).toBe(
      `${ISSUER}/oauth/end-session`
    );
    expect(location.searchParams.get('id_token_hint')).toBeNull();
    expect(location.searchParams.get('client_id')).toBe('system');
    expect(location.searchParams.get('post_logout_redirect_uri')).toBe(
      `${PORTAL}/login`
    );
    expect(out.headers.getSetCookie().join()).toMatch(/Max-Age=0/);
    expect(s.realm.revokedTokens()).toHaveLength(0);
  });

  it('with no session and no end-session endpoint, lands on the sign-in page', async () => {
    const s = await setup({ withoutMetadata: ['end_session_endpoint'] });
    const out = await s.send('logout', `${PORTAL}${LOGOUT_PATH}`, {
      method: 'POST',
      headers: { origin: PORTAL },
    });
    expect(out.status).toBe(303);
    expect(out.headers.get('location')).toBe('/login');
    expect(out.headers.getSetCookie().join()).toMatch(/Max-Age=0/);
  });

  it('fails, rather than clearing the cookie, when the session store cannot be read', async () => {
    const store = createMemorySessionStore();
    const s = await setup({
      store: {
        ...store,
        get: () => Promise.reject(new Error('the store is down')),
      },
    });
    await expect(
      s.auth.logout(
        new Request(`${PORTAL}${LOGOUT_PATH}`, {
          method: 'POST',
          headers: {
            origin: PORTAL,
            cookie: `${s.auth.cookieName}=${'x'.repeat(43)}`,
          },
        })
      )
    ).rejects.toThrow('the session store failed');
  });
});

describe("the session's id and its end, for the flow test console (#715)", () => {
  it('names the live session a cookie holds, and nothing without one', async () => {
    const s = await setup();
    const { sessionPair } = await signIn(s);
    const id = await s.auth.sessionId(
      new Request(`${PORTAL}/flow-test`, {
        headers: { cookie: sessionPair ?? '' },
      })
    );
    expect(id).toEqual(expect.any(String));
    // The id is not the cookie's value: the cookie names it, the store vouches for it.
    expect(
      await s.auth.sessionId(new Request(`${PORTAL}/flow-test`))
    ).toBeUndefined();
    expect((await s.auth.metadata()).issuer).toBe(ISSUER);
  });

  it('tells the console a session ended at sign-out and when a new sign-in replaces it', async () => {
    const ended: string[] = [];
    const s = await setup({ onSessionEnd: (id) => ended.push(id) });
    const first = await signIn(s);
    const firstId = await s.auth.sessionId(
      new Request(`${PORTAL}/flow-test`, {
        headers: { cookie: first.sessionPair ?? '' },
      })
    );
    const started = await s.send('login', `${PORTAL}${LOGIN_PATH}`);
    const done = await s.send(
      'callback',
      s.realm.authorize(started.headers.get('location') ?? ''),
      {
        headers: {
          cookie: [...pairsOf(started), first.sessionPair].join('; '),
        },
      }
    );
    expect(ended).toEqual([firstId]);

    const second = done.headers
      .getSetCookie()
      .find((cookie) => cookie.startsWith(`${s.auth.cookieName}=`))
      ?.split(';')[0];
    const secondId = await s.auth.sessionId(
      new Request(`${PORTAL}/flow-test`, { headers: { cookie: second ?? '' } })
    );
    await s.send('logout', `${PORTAL}${LOGOUT_PATH}`, {
      method: 'POST',
      headers: { cookie: second ?? '', 'sec-fetch-site': 'same-origin' },
    });
    expect(ended).toEqual([firstId, secondId]);
  });
});

describe('isOwnOriginPost', () => {
  const post = (headers: Record<string, string>) =>
    new Request(`${PORTAL}${LOGOUT_PATH}`, { method: 'POST', headers });

  it('takes Sec-Fetch-Site when the browser sends it, else the Origin', () => {
    expect(
      isOwnOriginPost(post({ 'sec-fetch-site': 'same-origin' }), PORTAL)
    ).toBe(true);
    expect(
      isOwnOriginPost(
        post({ 'sec-fetch-site': 'same-site', origin: PORTAL }),
        PORTAL
      )
    ).toBe(false);
    expect(isOwnOriginPost(post({ origin: PORTAL }), PORTAL)).toBe(true);
    expect(isOwnOriginPost(post({ origin: 'null' }), PORTAL)).toBe(false);
    expect(isOwnOriginPost(post({}), PORTAL)).toBe(false);
  });
});

describe("the start-up check of the system client's row (ADR-017 F0, #710)", () => {
  it('passes when the realm accepts the client assertion', async () => {
    const s = await setup();
    expect(await s.auth.checkClientRow()).toEqual({ status: 'ok' });
    const probe = s.realm.requests.find(
      (r) => r.url === `${ISSUER}/oauth/revoke`
    );
    expect(
      new URLSearchParams(probe?.body ?? '').get('client_assertion')
    ).toBeTruthy();
    // The probe revokes nothing real.
    expect(s.realm.revokedTokens()).toEqual([]);
    // A sign-in request for the portal's callback, which shows no page.
    const asked = s.realm.requests.find((r) =>
      r.url.startsWith(`${ISSUER}/oauth/authorize?`)
    );
    const query = new URL(asked?.url ?? `${ISSUER}/`).searchParams;
    expect(query.get('prompt')).toBe('none');
    expect(query.get('redirect_uri')).toBe(`${PORTAL}${CALLBACK_PATH}`);
    expect(query.get('client_id')).toBe('system');
    expect(query.get('code_challenge_method')).toBe('S256');
    expect(s.realm.issuedTokens()).toEqual([]);
  });

  it('refuses a row that does not list the callback of PORTAL_URL', async () => {
    const s = await setup({
      redirectUris: ['https://elsewhere.example.com/auth/callback'],
    });
    const check = await s.auth.checkClientRow();
    expect(check.status).toBe('refused');
    if (check.status === 'refused') {
      expect(check.reason).toContain(`${PORTAL}${CALLBACK_PATH}`);
      expect(check.reason).toContain('PORTAL_URL');
    }
  });

  it('refuses a realm that answers the sign-in request anywhere but the callback', async () => {
    const s = await setup({
      around: (realmFetch) => async (input, init) => {
        const url = new URL(
          input instanceof Request ? input.url : String(input)
        );
        if (url.pathname === '/oauth/authorize') {
          return new Response(null, {
            status: 302,
            headers: { location: `${ISSUER}/ui/interaction/${'x'.repeat(43)}` },
          });
        }
        return realmFetch(input, init);
      },
    });
    expect(await s.auth.checkClientRow()).toMatchObject({ status: 'refused' });
  });

  it('reports an authorization endpoint that fails or limits as unavailable', async () => {
    for (const status of [429, 503]) {
      const s = await setup({
        around: (realmFetch) => async (input, init) => {
          const url = new URL(
            input instanceof Request ? input.url : String(input)
          );
          if (url.pathname === '/oauth/authorize')
            return new Response(null, { status });
          return realmFetch(input, init);
        },
      });
      expect(await s.auth.checkClientRow()).toMatchObject({
        status: 'unavailable',
      });
    }
  });

  it('refuses a row that does not hold the public half of the key (a secret-based row, a missing one, other keys)', async () => {
    const other = await createClientKeyPair();
    const s = await setup({ realmKey: other.publicJwk });
    const check = await s.auth.checkClientRow();
    expect(check.status).toBe('refused');
    if (check.status === 'refused') {
      expect(check.reason).toContain(
        'refused the client assertion of "system"'
      );
      expect(check.reason).toContain('migration runner');
    }
  });

  it.each(['revocation_endpoint', 'end_session_endpoint'])(
    'refuses a realm whose discovery document names no %s',
    async (member) => {
      const s = await setup({ withoutMetadata: [member] });
      const check = await s.auth.checkClientRow();
      expect(check).toMatchObject({ status: 'refused' });
      if (check.status === 'refused') expect(check.reason).toContain(member);
    }
  );

  it('reports a realm it cannot reach as unavailable', async () => {
    const s = await setup({
      fetch: () => Promise.reject(new TypeError('fetch failed')),
    });
    expect(await s.auth.checkClientRow()).toMatchObject({
      status: 'unavailable',
    });
  });
});
