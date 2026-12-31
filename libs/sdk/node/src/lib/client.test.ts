import {
  decodeJwt,
  decodeProtectedHeader,
  exportJWK,
  generateKeyPair,
} from 'jose';
import { afterEach, describe, expect, it, vi } from 'vitest';

import {
  browserRequest,
  CLIENT_ID,
  CLIENT_SECRET,
  createFakeServer,
  type FakeServer,
  REDIRECT_URI,
} from '../testing/fake-authorization-server.js';
import {
  type ClientConfig,
  createClient,
  type Logger,
  type QAuthClient,
} from './client.js';
import type { ClientAuthentication } from './client-auth.js';
import { ConfigurationError, LoginError } from './errors.js';
import type { PendingLogin, PendingLoginStore } from './pending-login.js';

/**
 * Redirect login end to end against an in-memory authorization server
 * (#598): the authorization request `login.start` builds, the checks of
 * `login.callback`, the code redeemed with each client authentication, and
 * the single-use, expiring pending login.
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
    clientAuthentication: {
      method: 'client_secret_basic',
      clientSecret: CLIENT_SECRET,
    },
    fetch: server.fetch,
    ...config,
  });
}

/** A whole sign-in: start, the server's answer with `changes`, and the callback. */
async function signIn(
  client: QAuthClient,
  server: FakeServer,
  changes: Readonly<Record<string, string | undefined>> = {},
  startUrl = 'https://app.example.com/login'
) {
  const started = await client.login.start(new Request(startUrl));
  const callbackUrl = await server.authorize(started.url, changes);
  return client.login.callback(browserRequest(callbackUrl, started.cookie));
}

/** The error `promise` rejects with. */
async function refusal(promise: Promise<unknown>): Promise<LoginError> {
  const error = await promise.then(
    () => undefined,
    (reason: unknown) => reason
  );
  expect(error).toBeInstanceOf(LoginError);
  return error as LoginError;
}

const tokenCalls = (server: FakeServer) =>
  server.calls.filter((call) => call.url.endsWith('/oauth/token'));

describe('login.start', () => {
  it('builds the authorization request with PKCE S256, state and nonce, and sets the login cookie', async () => {
    const server = await createFakeServer();
    const client = clientFor(server);
    const started = await client.login.start(
      new Request('https://app.example.com/login')
    );

    const url = new URL(started.url);
    expect(`${url.origin}${url.pathname}`).toBe(
      `${server.issuer}/oauth/authorize`
    );
    const params = url.searchParams;
    expect(params.get('response_type')).toBe('code');
    expect(params.get('client_id')).toBe(CLIENT_ID);
    expect(params.get('redirect_uri')).toBe(REDIRECT_URI);
    expect(params.get('scope')).toBe('openid');
    expect(params.get('code_challenge_method')).toBe('S256');
    expect(params.get('code_challenge')).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(params.get('state')).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(params.get('nonce')).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(params.get('state')).not.toBe(params.get('nonce'));
    expect(params.has('prompt')).toBe(false);

    expect(started.cookie).toMatch(
      /^__Host-qauth-login=[A-Za-z0-9_-]{43}; Path=\/; Max-Age=600; HttpOnly; SameSite=Lax; Secure$/
    );
    expect(started.response.status).toBe(302);
    expect(started.response.headers.get('location')).toBe(started.url);
    expect(started.response.headers.getSetCookie()).toEqual([started.cookie]);
    expect(started.response.headers.get('cache-control')).toBe('no-store');
  });

  it('sends prompt, max_age, login_hint and every resource it is given', async () => {
    const server = await createFakeServer();
    const client = clientFor(server, { scopes: ['openid', 'profile'] });
    const started = await client.login.start(
      new Request('https://app.example.com/login'),
      {
        prompt: 'login',
        maxAge: 300,
        loginHint: 'alice@example.com',
        resource: ['https://notes.example.com', 'https://files.example.com'],
      }
    );
    const params = new URL(started.url).searchParams;
    expect(params.get('scope')).toBe('openid profile');
    expect(params.get('prompt')).toBe('login');
    expect(params.get('max_age')).toBe('300');
    expect(params.get('login_hint')).toBe('alice@example.com');
    expect(params.getAll('resource')).toEqual([
      'https://notes.example.com',
      'https://files.example.com',
    ]);
  });

  it('makes a new state, nonce, verifier and cookie for every sign-in', async () => {
    const server = await createFakeServer();
    const client = clientFor(server);
    const first = await client.login.start(
      new Request('https://app.example.com/login')
    );
    const second = await client.login.start(
      new Request('https://app.example.com/login')
    );
    const a = new URL(first.url).searchParams;
    const b = new URL(second.url).searchParams;
    for (const name of ['state', 'nonce', 'code_challenge'])
      expect(a.get(name)).not.toBe(b.get(name));
    expect(first.cookie).not.toBe(second.cookie);
  });

  it.each([
    ['an unknown prompt', { prompt: 'always' }],
    ['a negative max_age', { maxAge: -1 }],
    ['a fractional max_age', { maxAge: 1.5 }],
    ['a login_hint with a newline', { loginHint: 'alice\n@example.com' }],
    ['a resource that is not a URL', { resource: 'notes' }],
    [
      'a resource with a fragment',
      { resource: 'https://notes.example.com/#x' },
    ],
  ])('refuses %s as invalid_request', async (_name, options) => {
    const server = await createFakeServer();
    const client = clientFor(server);
    const error = await refusal(
      client.login.start(
        new Request('https://app.example.com/login'),
        options as never
      )
    );
    expect(error.code).toBe('invalid_request');
    expect(error.status).toBe(400);
  });
});

describe('returnTo', () => {
  it('takes a relative path from the options or the request, and returns it after the sign-in', async () => {
    const server = await createFakeServer();
    const client = clientFor(server);
    const fromQuery = await signIn(
      client,
      server,
      {},
      'https://app.example.com/login?returnTo=%2Fdashboard%3Ftab%3D2'
    );
    expect(fromQuery.returnTo).toBe('/dashboard?tab=2');
    expect(fromQuery.redirect().headers.get('location')).toBe(
      '/dashboard?tab=2'
    );

    const started = await client.login.start(
      new Request('https://app.example.com/login'),
      {
        returnTo: '/a/../settings',
      }
    );
    const result = await client.login.callback(
      browserRequest(await server.authorize(started.url), started.cookie)
    );
    expect(result.returnTo).toBe('/settings');
  });

  it('defaults to /', async () => {
    const server = await createFakeServer();
    const result = await signIn(clientFor(server), server);
    expect(result.returnTo).toBe('/');
  });

  it.each([
    'https://evil.example/',
    'http://evil.example',
    '//evil.example/path',
    '/\\evil.example',
    '\\\\evil.example',
    '/\t/evil.example',
    '/.//evil.example',
    'javascript:alert(1)',
    'dashboard',
    '',
  ])('refuses %j', async (returnTo) => {
    const server = await createFakeServer();
    const client = clientFor(server);
    const error = await refusal(
      client.login.start(new Request('https://app.example.com/login'), {
        returnTo,
      })
    );
    expect(error.code).toBe('invalid_return_to');
    // Refused before anything was kept or fetched.
    expect(server.calls).toEqual([]);
  });

  it('refuses an absolute returnTo in the request query too', async () => {
    const server = await createFakeServer();
    const client = clientFor(server);
    const error = await refusal(
      client.login.start(
        new Request(
          'https://app.example.com/login?returnTo=https%3A%2F%2Fevil.example'
        )
      )
    );
    expect(error.code).toBe('invalid_return_to');
  });
});

describe('login.callback', () => {
  it('redeems the code with client_secret_basic and validates the ID token', async () => {
    const server = await createFakeServer();
    const client = clientFor(server);
    const result = await signIn(client, server);

    expect(result.tokens.accessToken).toMatch(/^access-token-/);
    expect(result.tokens.tokenType).toBe('Bearer');
    expect(result.tokens.refreshToken).toMatch(/^refresh-token-/);
    expect(result.tokens.expiresAt).toBeGreaterThan(
      Math.floor(Date.now() / 1000)
    );
    expect(result.claims).toMatchObject({
      iss: server.issuer,
      sub: 'user-0001',
      aud: CLIENT_ID,
    });
    expect(result.sid).toBe('session-0001');
    expect(result.clearCookie).toBe(
      '__Host-qauth-login=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax; Secure'
    );

    const [call] = tokenCalls(server);
    const body = new URLSearchParams(call?.body);
    expect(call?.headers.get('authorization')).toMatch(/^Basic /);
    expect(body.get('grant_type')).toBe('authorization_code');
    expect(body.get('redirect_uri')).toBe(REDIRECT_URI);
    expect(body.get('code_verifier')).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(body.has('client_secret')).toBe(false);
    expect(body.has('client_id')).toBe(false);
  });

  it('form-encodes the client_secret_basic credentials (rfc6749 §2.3.1)', async () => {
    const server = await createFakeServer();
    const client = clientFor(server, {
      clientId: 'client:one',
      clientAuthentication: {
        method: 'client_secret_basic',
        clientSecret: 'a b+c:d',
      },
    });
    // Not redeemed (the fake server knows another client): only the header is checked.
    const started = await client.login.start(
      new Request('https://app.example.com/login')
    );
    await client.login
      .callback(
        browserRequest(await server.authorize(started.url), started.cookie)
      )
      .catch(() => undefined);
    const header = tokenCalls(server)[0]?.headers.get('authorization') ?? '';
    expect(atob(header.replace(/^Basic /, ''))).toBe(
      'client%3Aone:a+b%2Bc%3Ad'
    );
  });

  it('redeems the code with client_secret_post', async () => {
    const server = await createFakeServer();
    const client = clientFor(server, {
      clientAuthentication: {
        method: 'client_secret_post',
        clientSecret: CLIENT_SECRET,
      },
    });
    const result = await signIn(client, server);
    expect(result.claims?.sub).toBe('user-0001');
    const body = new URLSearchParams(tokenCalls(server)[0]?.body);
    expect(body.get('client_id')).toBe(CLIENT_ID);
    expect(body.get('client_secret')).toBe(CLIENT_SECRET);
    expect(tokenCalls(server)[0]?.headers.has('authorization')).toBe(false);
  });

  it('redeems the code with a private_key_jwt assertion: aud is the issuer, a fresh jti, a minute of life', async () => {
    const { privateKey, publicKey } = await generateKeyPair('ES256', {
      extractable: true,
    });
    const publicJwk = {
      ...(await exportJWK(publicKey)),
      kid: 'client-key-1',
      alg: 'ES256',
    };
    const server = await createFakeServer({ clientKey: publicJwk });
    const authentication: ClientAuthentication = {
      method: 'private_key_jwt',
      privateKey: {
        ...(await exportJWK(privateKey)),
        kid: 'client-key-1',
        alg: 'ES256',
      },
    };
    const client = clientFor(server, { clientAuthentication: authentication });

    const first = await signIn(client, server);
    const second = await signIn(client, server);
    expect(first.claims?.sub).toBe('user-0001');
    expect(second.claims?.sub).toBe('user-0001');

    const assertions = tokenCalls(server).map(
      (call) => new URLSearchParams(call.body).get('client_assertion') ?? ''
    );
    expect(decodeProtectedHeader(assertions[0] ?? '')).toEqual({
      alg: 'ES256',
      typ: 'client-authentication+jwt',
      kid: 'client-key-1',
    });
    const claims = decodeJwt(assertions[0] ?? '');
    expect(claims).toMatchObject({
      iss: CLIENT_ID,
      sub: CLIENT_ID,
      aud: server.issuer,
    });
    expect((claims.exp ?? 0) - (claims.iat ?? 0)).toBe(60);
    expect(decodeJwt(assertions[1] ?? '').jti).not.toBe(claims.jti);
    const body = new URLSearchParams(tokenCalls(server)[0]?.body);
    expect(body.get('client_assertion_type')).toBe(
      'urn:ietf:params:oauth:client-assertion-type:jwt-bearer'
    );
  });

  it('redeems the code as a public client with PKCE alone', async () => {
    const server = await createFakeServer();
    const client = clientFor(server, {
      clientAuthentication: { method: 'none' },
    });
    const result = await signIn(client, server);
    expect(result.claims?.sub).toBe('user-0001');
    const body = new URLSearchParams(tokenCalls(server)[0]?.body);
    expect(body.get('client_id')).toBe(CLIENT_ID);
    expect(body.has('client_secret')).toBe(false);
  });

  it('sends the resource values at the token endpoint too', async () => {
    const server = await createFakeServer();
    const client = clientFor(server);
    const started = await client.login.start(
      new Request('https://app.example.com/login'),
      {
        resource: 'https://notes.example.com',
      }
    );
    await client.login.callback(
      browserRequest(await server.authorize(started.url), started.cookie)
    );
    expect(
      new URLSearchParams(tokenCalls(server)[0]?.body).getAll('resource')
    ).toEqual(['https://notes.example.com']);
  });

  it('works without openid: no nonce, no ID token', async () => {
    const server = await createFakeServer();
    const client = clientFor(server, { scopes: ['notes:read'] });
    const started = await client.login.start(
      new Request('https://app.example.com/login')
    );
    expect(new URL(started.url).searchParams.has('nonce')).toBe(false);
    const result = await client.login.callback(
      browserRequest(await server.authorize(started.url), started.cookie)
    );
    expect(result.claims).toBeUndefined();
    expect(result.tokens.idToken).toBeUndefined();
  });

  it('hands out no ID token it did not check, when the scopes lack openid', async () => {
    const server = await createFakeServer();
    server.failNextToken(200, {
      access_token: 'access-token',
      token_type: 'Bearer',
      id_token: 'an.unchecked.token',
    });
    const result = await signIn(
      clientFor(server, { scopes: ['notes:read'] }),
      server
    );
    expect(result.tokens.accessToken).toBe('access-token');
    expect(result.tokens.idToken).toBeUndefined();
    expect(result.claims).toBeUndefined();
  });

  // The documented way to a post-quantum signature the SDK checks: the client
  // registers an ML-DSA `id_token_signed_response_alg`, and the SDK takes that
  // algorithm alone. Node.js verifies ML-DSA from 24.7.0 on.
  describe('with idTokenSigningAlgorithms set to ML-DSA-87', () => {
    const pinned = { idTokenSigningAlgorithms: ['ML-DSA-87'] };

    it('accepts an ID token signed with ML-DSA-87', async () => {
      const server = await createFakeServer({ signingAlgorithm: 'ML-DSA-87' });
      const result = await signIn(clientFor(server, pinned), server);
      expect(decodeProtectedHeader(result.tokens.idToken ?? '')).toMatchObject({
        alg: 'ML-DSA-87',
      });
      expect(result.claims?.sub).toBe('user-0001');
    });

    it('refuses an ID token signed with ES384, which it accepts without the setting', async () => {
      const server = await createFakeServer({ signingAlgorithm: 'ES384' });
      const error = await refusal(signIn(clientFor(server, pinned), server));
      expect(error).toMatchObject({ code: 'id_token_invalid', reason: 'alg' });

      const result = await signIn(clientFor(server), server);
      expect(result.claims?.sub).toBe('user-0001');
    });
  });

  describe('refuses', () => {
    it('a wrong state', async () => {
      const server = await createFakeServer();
      const error = await refusal(
        signIn(clientFor(server), server, { state: 'another-state' })
      );
      expect(error.code).toBe('state_mismatch');
      expect(tokenCalls(server)).toEqual([]);
    });

    it('no state', async () => {
      const server = await createFakeServer();
      const error = await refusal(
        signIn(clientFor(server), server, { state: undefined })
      );
      expect(error.code).toBe('state_mismatch');
    });

    it('a wrong iss', async () => {
      const server = await createFakeServer();
      const error = await refusal(
        signIn(clientFor(server), server, {
          iss: 'https://attacker.example.com',
        })
      );
      expect(error.code).toBe('iss_mismatch');
      expect(tokenCalls(server)).toEqual([]);
    });

    it('no iss, when the server advertises it', async () => {
      const server = await createFakeServer();
      const error = await refusal(
        signIn(clientFor(server), server, { iss: undefined })
      );
      expect(error.code).toBe('iss_missing');
      expect(tokenCalls(server)).toEqual([]);
    });

    it('a repeated parameter', async () => {
      const server = await createFakeServer();
      const client = clientFor(server);
      const started = await client.login.start(
        new Request('https://app.example.com/login')
      );
      const url = new URL(await server.authorize(started.url));
      url.searchParams.append('code', 'a-second-code');
      const error = await refusal(
        client.login.callback(browserRequest(url.href, started.cookie))
      );
      expect(error.code).toBe('invalid_response');
    });

    it('an error response, with its OAuth error code', async () => {
      const server = await createFakeServer();
      const error = await refusal(
        signIn(clientFor(server), server, {
          code: undefined,
          error: 'access_denied',
          error_description: 'The user said no',
        })
      );
      expect(error.code).toBe('authorization_error');
      expect(error.oauthError).toBe('access_denied');
      expect(error.message).not.toContain('The user said no');
    });

    it('an error response with a wrong state as a state mismatch', async () => {
      const server = await createFakeServer();
      const error = await refusal(
        signIn(clientFor(server), server, {
          code: undefined,
          error: 'access_denied',
          state: 'another-state',
        })
      );
      expect(error.code).toBe('state_mismatch');
    });

    it('a response without a code', async () => {
      const server = await createFakeServer();
      const error = await refusal(
        signIn(clientFor(server), server, { code: undefined })
      );
      expect(error.code).toBe('code_missing');
    });

    it('a callback without the login cookie', async () => {
      const server = await createFakeServer();
      const client = clientFor(server);
      const started = await client.login.start(
        new Request('https://app.example.com/login')
      );
      const error = await refusal(
        client.login.callback(
          browserRequest(await server.authorize(started.url))
        )
      );
      expect(error.code).toBe('login_not_found');
    });

    it("another browser's login cookie", async () => {
      const server = await createFakeServer();
      const client = clientFor(server);
      const victim = await client.login.start(
        new Request('https://app.example.com/login')
      );
      const attacker = await client.login.start(
        new Request('https://app.example.com/login')
      );
      // The attacker's own code, delivered to the victim's browser.
      const error = await refusal(
        client.login.callback(
          browserRequest(await server.authorize(attacker.url), victim.cookie)
        )
      );
      expect(error.code).toBe('state_mismatch');
    });

    it('the token endpoint refusing the code, with its OAuth error code', async () => {
      const server = await createFakeServer();
      server.failNextToken(400, {
        error: 'invalid_grant',
        error_description: 'code expired',
      });
      const error = await refusal(signIn(clientFor(server), server));
      expect(error.code).toBe('token_error');
      expect(error.oauthError).toBe('invalid_grant');
      expect(error.upstreamStatus).toBe(400);
      expect(error.status).toBe(502);
    });

    it('a token response without an access token', async () => {
      const server = await createFakeServer();
      server.failNextToken(200, { token_type: 'Bearer' });
      const error = await refusal(signIn(clientFor(server), server));
      expect(error.code).toBe('invalid_token_response');
    });

    it('a token response without the ID token openid asks for', async () => {
      const server = await createFakeServer();
      server.failNextToken(200, { access_token: 'a', token_type: 'Bearer' });
      const error = await refusal(signIn(clientFor(server), server));
      expect(error.code).toBe('invalid_token_response');
    });

    it('an ID token with the wrong nonce', async () => {
      const server = await createFakeServer({
        idTokenClaims: { nonce: 'another-nonce' },
      });
      const error = await refusal(signIn(clientFor(server), server));
      expect(error).toMatchObject({
        code: 'id_token_invalid',
        reason: 'nonce',
      });
    });

    it('an ID token for another client', async () => {
      const server = await createFakeServer({
        idTokenClaims: { aud: 'another-client' },
      });
      const error = await refusal(signIn(clientFor(server), server));
      expect(error).toMatchObject({ code: 'id_token_invalid', reason: 'aud' });
    });

    it('an ID token whose auth_time is older than the max_age sent', async () => {
      const server = await createFakeServer({
        idTokenClaims: { auth_time: Math.floor(Date.now() / 1000) - 3600 },
      });
      const client = clientFor(server);
      const started = await client.login.start(
        new Request('https://app.example.com/login'),
        {
          maxAge: 600,
        }
      );
      const error = await refusal(
        client.login.callback(
          browserRequest(await server.authorize(started.url), started.cookie)
        )
      );
      expect(error).toMatchObject({
        code: 'id_token_invalid',
        reason: 'auth_time',
      });
    });
  });
});

describe('the pending login', () => {
  it('cannot be used twice', async () => {
    const server = await createFakeServer();
    const client = clientFor(server);
    const started = await client.login.start(
      new Request('https://app.example.com/login')
    );
    const callbackUrl = await server.authorize(started.url);
    await client.login.callback(browserRequest(callbackUrl, started.cookie));
    const error = await refusal(
      client.login.callback(browserRequest(callbackUrl, started.cookie))
    );
    expect(error.code).toBe('login_not_found');
    expect(tokenCalls(server)).toHaveLength(1);
  });

  it('is used up by a callback that fails a check', async () => {
    const server = await createFakeServer();
    const client = clientFor(server);
    const started = await client.login.start(
      new Request('https://app.example.com/login')
    );
    const good = await server.authorize(started.url);
    const forged = new URL(good);
    forged.searchParams.set('iss', 'https://attacker.example.com');
    await refusal(
      client.login.callback(browserRequest(forged.href, started.cookie))
    );
    const error = await refusal(
      client.login.callback(browserRequest(good, started.cookie))
    );
    expect(error.code).toBe('login_not_found');
  });

  it('is refused by another client of the same store, whatever its issuer or client id', async () => {
    const kept = new Map<string, PendingLogin>();
    const store: PendingLoginStore = {
      set: (key, login) =>
        void kept.set(key, JSON.parse(JSON.stringify(login)) as PendingLogin),
      take: (key) => {
        const login = kept.get(key);
        kept.delete(key);
        return login;
      },
    };
    const first = await createFakeServer();
    const second = await createFakeServer({
      issuer: 'https://second.example.com',
    });
    const pendingLogins = store;
    const starting = clientFor(first, { pendingLogins });
    for (const other of [
      clientFor(second, { pendingLogins }),
      clientFor(first, { pendingLogins, clientId: 'client-0002' }),
    ]) {
      const started = await starting.login.start(
        new Request('https://app.example.com/login')
      );
      const response = new URL(await first.authorize(started.url));
      // The answer the attacker builds: the other issuer's code and iss, this sign-in's state.
      response.searchParams.set('iss', other.issuer);
      const error = await refusal(
        other.login.callback(browserRequest(response.href, started.cookie))
      );
      expect(error.code).toBe('login_not_found');
    }
    expect(tokenCalls(first)).toEqual([]);
    expect(tokenCalls(second)).toEqual([]);
  });

  it('cannot be used after it expires', async () => {
    const server = await createFakeServer();
    const client = clientFor(server, { pendingLoginTtlSeconds: 60 });
    const started = await client.login.start(
      new Request('https://app.example.com/login')
    );
    expect(started.cookie).toContain('Max-Age=60');
    const callbackUrl = await server.authorize(started.url);
    vi.setSystemTime(Date.now() + 61_000);
    const error = await refusal(
      client.login.callback(browserRequest(callbackUrl, started.cookie))
    );
    // The memory store has dropped it.
    expect(error.code).toBe('login_not_found');
    expect(tokenCalls(server)).toEqual([]);
  });

  it('is refused once expired even when a store still returns it', async () => {
    const kept = new Map<string, PendingLogin>();
    // A store that never expires anything, so the SDK's own check is what refuses.
    const store: PendingLoginStore = {
      set: (key, login) => {
        kept.set(key, login);
      },
      take: (key) => kept.get(key),
    };
    const server = await createFakeServer();
    const client = clientFor(server, {
      pendingLogins: store,
      pendingLoginTtlSeconds: 60,
    });
    const started = await client.login.start(
      new Request('https://app.example.com/login')
    );
    const callbackUrl = await server.authorize(started.url);
    vi.setSystemTime(Date.now() + 61_000);
    const error = await refusal(
      client.login.callback(browserRequest(callbackUrl, started.cookie))
    );
    expect(error.code).toBe('login_expired');
  });

  it('is kept in the store with what the callback needs, and the cookie carries only its key', async () => {
    const kept: Array<{ key: string; login: PendingLogin; ttl: number }> = [];
    const store: PendingLoginStore = {
      set: (key, login, ttl) => {
        kept.push({ key, login, ttl });
      },
      take: () => undefined,
    };
    const server = await createFakeServer();
    const client = clientFor(server, { pendingLogins: store });
    const started = await client.login.start(
      new Request('https://app.example.com/login'),
      {
        returnTo: '/after',
        maxAge: 120,
      }
    );
    const params = new URL(started.url).searchParams;
    expect(kept).toHaveLength(1);
    const [{ key, login, ttl }] = kept as [(typeof kept)[0]];
    expect(ttl).toBe(600);
    expect(started.cookie.startsWith(`__Host-qauth-login=${key};`)).toBe(true);
    expect(login).toMatchObject({
      state: params.get('state'),
      nonce: params.get('nonce'),
      redirectUri: REDIRECT_URI,
      returnTo: '/after',
      scope: 'openid',
      maxAge: 120,
    });
    expect(started.cookie).not.toContain(login.codeVerifier);
  });
});

describe('no secret, code or token in error messages or logs', () => {
  it('holds for every refusal of a sign-in', async () => {
    const lines: string[] = [];
    const logger: Logger = {
      warn: (message, fields) => {
        lines.push(`${message} ${JSON.stringify(fields)}`);
      },
    };
    const secrets: string[] = [CLIENT_SECRET];
    const errors: LoginError[] = [];

    const run = async (
      server: FakeServer,
      changes: Readonly<Record<string, string | undefined>> = {},
      before?: () => void
    ) => {
      const client = clientFor(server, { logger });
      const started = await client.login.start(
        new Request('https://app.example.com/login')
      );
      const callbackUrl = await server.authorize(started.url, changes);
      const url = new URL(callbackUrl);
      for (const name of ['code', 'state']) {
        const value = url.searchParams.get(name);
        if (value !== null) secrets.push(value);
      }
      const params = new URL(started.url).searchParams;
      secrets.push(params.get('state') ?? '', params.get('nonce') ?? '');
      secrets.push(started.cookie.split(';')[0]?.split('=')[1] ?? '');
      before?.();
      try {
        const result = await client.login.callback(
          browserRequest(callbackUrl, started.cookie)
        );
        secrets.push(
          result.tokens.accessToken,
          result.tokens.refreshToken ?? ''
        );
      } catch (error) {
        errors.push(error as LoginError);
      }
    };

    await run(await createFakeServer(), { state: 'forged-state-value' });
    await run(await createFakeServer(), {
      iss: 'https://attacker.example.com',
    });
    await run(await createFakeServer(), { iss: undefined });
    await run(await createFakeServer(), {
      error: 'access_denied',
      error_description: 'secret-ish text',
    });
    await run(await createFakeServer({ idTokenClaims: { nonce: 'n' } }));
    await run(
      await createFakeServer({
        idTokenClaims: { iss: 'https://other.example' },
      })
    );
    const refusing = await createFakeServer();
    await run(refusing, {}, () =>
      refusing.failNextToken(400, {
        error: 'invalid_grant',
        error_description: CLIENT_SECRET,
      })
    );

    expect(errors).toHaveLength(7);
    expect(lines).toHaveLength(7);
    const text = [
      ...lines,
      ...errors.flatMap((error) => [
        error.message,
        String(error),
        error.stack ?? '',
        JSON.stringify(error),
        JSON.stringify(Object.entries(error)),
      ]),
    ].join('\n');
    for (const secret of secrets.filter((value) => value.length > 0)) {
      expect(text).not.toContain(secret);
    }
    expect(text).not.toContain('secret-ish text');
  });

  it('holds when the pending-login store fails: its error is not passed on', async () => {
    const server = await createFakeServer();
    const lines: string[] = [];
    let kept = '';
    const failWith = (key: string, login?: PendingLogin): never => {
      kept = `${key} ${JSON.stringify(login)}`;
      throw Object.assign(new Error(`READONLY ${kept}`), {
        command: { args: [key, login] },
      });
    };
    const client = clientFor(server, {
      pendingLogins: { set: failWith, take: failWith },
      logger: {
        warn: (message, fields) =>
          lines.push(`${message} ${JSON.stringify(fields)}`),
      },
    });
    const key = 'k'.repeat(43);
    for (const call of [
      () => client.login.start(new Request('https://app.example.com/login')),
      () =>
        client.login.callback(
          browserRequest(`${REDIRECT_URI}?state=s`, `__Host-qauth-login=${key}`)
        ),
    ]) {
      const error = await refusal(call());
      expect(error.code).toBe('store_unavailable');
      expect(error.status).toBe(502);
      expect(error.cause).toBeUndefined();
      expect(Object.keys(error)).not.toContain('command');
      const [storeKey = ''] = kept.split(' ');
      expect(storeKey).not.toBe('');
      expect(
        [error.message, error.stack ?? '', ...lines].join('\n')
      ).not.toContain(storeKey);
    }
    expect(lines).toHaveLength(2);
  });

  it('holds when the network fails: the transport error is not kept', async () => {
    const lines: string[] = [];
    const server = await createFakeServer();
    const client = clientFor(server, {
      logger: {
        warn: (message, fields) =>
          lines.push(`${message} ${JSON.stringify(fields)}`),
      },
    });
    const started = await client.login.start(
      new Request('https://app.example.com/login')
    );
    const callbackUrl = await server.authorize(started.url);
    const code = new URL(callbackUrl).searchParams.get('code') ?? '';
    const failing = createClient({
      issuer: server.issuer,
      clientId: CLIENT_ID,
      redirectUri: REDIRECT_URI,
      clientAuthentication: {
        method: 'client_secret_post',
        clientSecret: CLIENT_SECRET,
      },
      fetch: async (url, init) => {
        if (url.endsWith('/oauth/token')) {
          throw new Error(
            `connect refused while sending ${String(init?.body)}`
          );
        }
        return server.fetch(url, init);
      },
      pendingLogins: {
        set: () => undefined,
        take: () => ({
          issuer: server.issuer,
          clientId: CLIENT_ID,
          state: new URL(callbackUrl).searchParams.get('state') ?? '',
          nonce: 'n',
          codeVerifier: 'v'.repeat(43),
          redirectUri: REDIRECT_URI,
          returnTo: '/',
          scope: 'openid',
          expiresAt: Math.floor(Date.now() / 1000) + 60,
        }),
      },
      logger: {
        warn: (message, fields) =>
          lines.push(`${message} ${JSON.stringify(fields)}`),
      },
    });
    const error = await refusal(
      failing.login.callback(browserRequest(callbackUrl, started.cookie))
    );
    expect(error.code).toBe('network_error');
    expect(error.cause).toBeUndefined();
    const text = [error.message, error.stack ?? '', ...lines].join('\n');
    expect(text).not.toContain(CLIENT_SECRET);
    expect(text).not.toContain(code);
  });
});

describe('createClient', () => {
  const base: ClientConfig = {
    issuer: 'https://as.example.com',
    clientId: CLIENT_ID,
    redirectUri: REDIRECT_URI,
    clientAuthentication: {
      method: 'client_secret_basic',
      clientSecret: CLIENT_SECRET,
    },
  };

  it.each([
    ['an http issuer off localhost', { issuer: 'http://as.example.com' }],
    ['an issuer with a query', { issuer: 'https://as.example.com/?x=1' }],
    ['a relative redirect URI', { redirectUri: '/callback' }],
    [
      'a redirect URI with a fragment',
      { redirectUri: 'https://app.example.com/cb#x' },
    ],
    ['an empty client id', { clientId: '' }],
    ['a scope with a space', { scopes: ['openid profile'] }],
    [
      'no client secret',
      {
        clientAuthentication: {
          method: 'client_secret_post',
          clientSecret: '',
        },
      },
    ],
    [
      'an unknown authentication method',
      { clientAuthentication: { method: 'tls_client_auth' } },
    ],
    [
      'a public key for private_key_jwt',
      {
        clientAuthentication: {
          method: 'private_key_jwt',
          privateKey: { kty: 'OKP', crv: 'Ed25519', x: 'AA', alg: 'EdDSA' },
        },
      },
    ],
    [
      'a __Host- cookie that is not secure',
      { cookie: { name: '__Host-x', secure: false } },
    ],
    ['a cookie name with a space', { cookie: { name: 'a b' } }],
    ['a pending-login life of a day', { pendingLoginTtlSeconds: 86_400 }],
    ['a clock tolerance of an hour', { clockToleranceSeconds: 3600 }],
  ])('refuses %s', (_name, change) => {
    expect(() => createClient({ ...base, ...change } as ClientConfig)).toThrow(
      ConfigurationError
    );
  });

  it.each([
    ['none', { idTokenSigningAlgorithms: ['none'] }],
    ['HS256 for ID tokens', { idTokenSigningAlgorithms: ['EdDSA', 'HS256'] }],
    [
      'HS256 for private_key_jwt',
      {
        clientAuthentication: {
          method: 'private_key_jwt',
          privateKey: { kty: 'oct', k: 'AA' },
          algorithm: 'HS256',
        },
      },
    ],
    [
      'none for private_key_jwt',
      {
        clientAuthentication: {
          method: 'private_key_jwt',
          privateKey: {},
          algorithm: 'none',
        },
      },
    ],
  ])('refuses %s as unsupported_alg', (_name, change) => {
    let thrown: unknown;
    try {
      createClient({ ...base, ...change } as ClientConfig);
    } catch (error) {
      thrown = error;
    }
    expect(thrown).toBeInstanceOf(ConfigurationError);
    expect((thrown as ConfigurationError).code).toBe('unsupported_alg');
  });

  it('accepts http on localhost, with a plain cookie', async () => {
    const server = await createFakeServer({ issuer: 'http://localhost:3000' });
    const client = clientFor(server, { cookie: { secure: false } });
    const started = await client.login.start(
      new Request('http://localhost:8080/login')
    );
    expect(started.cookie).toMatch(
      /^qauth-login=[^;]+; Path=\/; Max-Age=600; HttpOnly; SameSite=Lax$/
    );
    const result = await client.login.callback(
      browserRequest(await server.authorize(started.url), started.cookie)
    );
    expect(result.claims?.iss).toBe('http://localhost:3000');
  });
});
