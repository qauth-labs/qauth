import { afterEach, describe, expect, it, vi } from 'vitest';

import { CLIENT_ID, ISSUER } from '../../testing/fake-authorization-server.js';
import {
  createFakeFirstPartyServer,
  type FakeFirstPartyServer,
  urn,
} from '../../testing/fake-first-party-server.js';
import { codeChallengeS256 } from '../pkce';
import {
  createFirstPartyClient,
  type FirstPartyClientConfig,
  type SignInStartOptions,
} from './client';
import { FirstPartyError, type FirstPartyErrorCode } from './errors';
import {
  createMemoryFirstPartyStore,
  type FirstPartyRecord,
  type FirstPartyStore,
} from './store';

/**
 * `createFirstPartyClient` (#717) against an authorization challenge endpoint
 * in memory, one test or more per acceptance criterion of the issue.
 */

const APP_REDIRECT = 'com.example.app:/callback';
const endUser = { peerAddress: '203.0.113.7' };
const identifier = 'user@example.com';
const password = 'correct horse battery staple';
const sessionKey = 'app-session-1';
const EMAIL_CODE = {
  purpose: 'recovery',
  length: 6,
  expires_in: 600,
  resend_after: 60,
};

/** A store that shows what it holds. */
function spyStore(): FirstPartyStore & {
  records: () => FirstPartyRecord[];
  keys: Set<string>;
} {
  const store = createMemoryFirstPartyStore();
  const keys = new Set<string>();
  return {
    ...store,
    keys,
    set(key, record, ttl) {
      keys.add(key);
      return store.set(key, record, ttl);
    },
    records: () =>
      [...keys].flatMap((key) => (store.get(key) as FirstPartyRecord) ?? []),
  };
}

async function setUp(
  options: Parameters<typeof createFakeFirstPartyServer>[0] = {},
  config: Partial<FirstPartyClientConfig> = {}
) {
  const server = await createFakeFirstPartyServer(options);
  const store = spyStore();
  const warn = vi.fn();
  const client = await createFirstPartyClient({
    issuer: ISSUER,
    clientId: CLIENT_ID,
    signingKey: server.signingKey,
    steps: [
      'identifier',
      'password',
      'password_reset',
      'email_code',
      'new_password',
      'totp',
    ],
    redirectUri: APP_REDIRECT,
    store,
    fetch: server.fetch,
    logger: { warn },
    ...config,
  });
  return { server, store, client, warn };
}

/** The code of the {@link FirstPartyError} `work` throws. */
async function faultOf(work: Promise<unknown>): Promise<FirstPartyErrorCode> {
  const error = await work.then(
    (value) => {
      throw new Error(`it did not throw: ${JSON.stringify(value)}`);
    },
    (reason: unknown) => reason
  );
  expect(error).toBeInstanceOf(FirstPartyError);
  return (error as FirstPartyError).code;
}

/** What the system browser brings back from the leg at `url`. */
async function browser(
  server: FakeFirstPartyServer,
  url: string,
  changes: Record<string, string | undefined> = {}
) {
  const callback = new URL(await server.authorize(url, changes));
  return Object.fromEntries(callback.searchParams) as Record<string, string>;
}

const revocations = (server: FakeFirstPartyServer) =>
  server.calls.filter(({ url }) => url === `${ISSUER}/oauth/revoke`);

const lastRound = (server: FakeFirstPartyServer) =>
  server.rounds.at(-1) as FakeFirstPartyServer['rounds'][number];

afterEach(() => void vi.useRealTimers());

describe('createFirstPartyClient', () => {
  it('refuses to start when the server does not advertise the endpoint', async () => {
    const start = setUp({
      metadata: { authorization_challenge_endpoint: undefined },
    });
    expect(await faultOf(start)).toBe('endpoint_not_advertised');
  });

  it.each([
    ['http://as.example.com/oauth/authorize-challenge'],
    ['not a url'],
    [7],
  ])('refuses to start with the endpoint %s', async (endpoint) => {
    const start = setUp({
      metadata: { authorization_challenge_endpoint: endpoint },
    });
    expect(await faultOf(start)).toBe('discovery_failed');
  });

  it('refuses to start with the metadata of another issuer, or none', async () => {
    expect(
      await faultOf(setUp({ metadata: { issuer: 'https://evil.example.com' } }))
    ).toBe('discovery_failed');
    const down = setUp(
      {},
      { fetch: () => Promise.reject(new TypeError('fetch failed')) }
    );
    expect(await faultOf(down)).toBe('discovery_failed');
  });

  it.each<[string, Partial<FirstPartyClientConfig>]>([
    ['an http issuer', { issuer: 'http://as.example.com' }],
    ['an empty client id', { clientId: '' }],
    ['no steps', { steps: [] }],
    ['a step it does not know', { steps: ['consent' as never] }],
    ['a step listed twice', { steps: ['password', 'password'] }],
    ['no redirect URI', { redirectUri: undefined as never }],
    [
      'a redirect URI of a scheme without a dot',
      { redirectUri: 'javascript:alert(1)' },
    ],
    [
      'an http redirect URI off the loopback',
      { redirectUri: 'http://app.example.com/callback' },
    ],
    [
      'a redirect URI with a fragment',
      { redirectUri: 'https://app.example.com/callback#x' },
    ],
    ['no scope', { scopes: [] }],
    ['an HMAC signing algorithm', { signingAlgorithm: 'HS256' }],
    ['an HMAC ID token algorithm', { idTokenSigningAlgorithms: ['HS256'] }],
    ['a session TTL out of range', { sessionTtlSeconds: 1 }],
  ])('refuses a configuration with %s', async (_, config) => {
    await expect(setUp({}, config)).rejects.toMatchObject({
      name: 'ConfigurationError',
    });
  });
});

describe('a round', () => {
  it('starts with PKCE, a nonce and the steps the app can show, and signs in with a password', async () => {
    const { server, client } = await setUp();
    server.script(server.code());
    const result = await client.signInWithPassword({
      sessionKey,
      identifier,
      password,
      endUser,
    });

    expect(result).toMatchObject({
      kind: 'tokens',
      tokens: {
        accessToken: 'access-token-1',
        tokenType: 'Bearer',
        scope: 'openid email',
      },
      claims: { sub: 'user-0001', iss: ISSUER },
    });
    expect(result).not.toHaveProperty('tokens.refreshToken');
    const { body, claims, header } = lastRound(server);
    expect(Object.fromEntries(body)).toEqual({
      client_id: CLIENT_ID,
      client_assertion_type:
        'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
      client_assertion: expect.any(String),
      response_type: 'code',
      scope: 'openid',
      code_challenge: expect.stringMatching(/^[A-Za-z0-9_-]{43}$/),
      code_challenge_method: 'S256',
      nonce: expect.any(String),
      interaction_types_supported:
        'identifier,password,password_reset,email_code,new_password,totp'
          .split(',')
          .map(urn)
          .join(','),
      login_hint: identifier,
      qauth_interaction_type: urn('password'),
      password,
    });
    expect(header).toMatchObject({
      alg: 'ES256',
      typ: 'client-authentication+jwt',
    });
    expect(claims).toEqual({
      iss: CLIENT_ID,
      sub: CLIENT_ID,
      aud: ISSUER,
      iat: expect.any(Number),
      exp: (claims['iat'] as number) + 60,
      jti: expect.any(String),
      qauth_end_user_ip: '203.0.113.7',
    });

    const [exchange] = server.tokenCalls('authorization_code');
    const sent = new URLSearchParams(exchange?.body);
    expect(sent.has('redirect_uri')).toBe(false);
    expect(await codeChallengeS256(sent.get('code_verifier') as string)).toBe(
      body.get('code_challenge')
    );
  });

  it('goes on through a second factor, each handle used once and only the answer sent', async () => {
    const { server, client, store } = await setUp();
    server.script(server.step({ totp: { digits: 6 } }), server.code());
    const first = await client.signInWithPassword({
      sessionKey,
      identifier,
      password,
      endUser,
    });
    expect(first).toEqual({
      kind: 'step',
      step: { type: 'totp', length: 6, alternatives: [] },
    });
    const handle = store.records()[0]?.signIn?.authSession;

    const second = await client.signIn.continue({
      sessionKey,
      answer: { type: 'totp', code: '123456' },
      endUser: { peerAddress: '203.0.113.8' },
    });
    expect(second).toMatchObject({ kind: 'tokens' });
    const { body, claims } = lastRound(server);
    expect([...body.keys()].sort()).toEqual([
      'auth_session',
      'client_assertion',
      'client_assertion_type',
      'client_id',
      'otp',
      'qauth_interaction_type',
    ]);
    expect(body.get('auth_session')).toBe(handle);
    expect(claims['qauth_end_user_ip']).toBe('203.0.113.8');
    // The last handle stays until sign-out, presented to nothing.
    expect(store.records()[0]).toMatchObject({ lastAuthSession: handle });
    expect(store.records()[0]?.signIn).toBeUndefined();
  });

  it('gives a wrong password as a step with its error, never as a failure', async () => {
    const { server, client } = await setUp();
    server.script(
      server.step({ password: {}, password_reset: {} }, 'invalid_credentials')
    );
    expect(
      await client.signInWithPassword({
        sessionKey,
        identifier,
        password: 'wrong',
        endUser,
      })
    ).toEqual({
      kind: 'step',
      step: {
        type: 'password',
        alternatives: [{ type: 'password_reset' }],
        error: 'invalid_credentials',
      },
    });
  });

  it('starts a registration with prompt=create, and a reset at its step', async () => {
    const { server, client } = await setUp();
    server.script(
      server.step({ email_code: { ...EMAIL_CODE, purpose: 'verify_account' } })
    );
    await client.register.start({ sessionKey, identifier, endUser });
    expect(lastRound(server).body.get('prompt')).toBe('create');
    expect(lastRound(server).body.has('qauth_interaction_type')).toBe(false);

    server.script(server.step({ email_code: EMAIL_CODE }));
    const result = await client.reset.start({
      sessionKey,
      identifier,
      endUser,
    });
    expect(result).toMatchObject({
      kind: 'step',
      step: { purpose: 'recovery', resendAfter: 60 },
    });
    expect(lastRound(server).body.get('qauth_interaction_type')).toBe(
      urn('password_reset')
    );
    expect(lastRound(server).body.has('prompt')).toBe(false);
  });

  it('refuses a registration without the openid scope', async () => {
    const { client } = await setUp();
    expect(
      await faultOf(
        client.register.start({
          sessionKey,
          identifier,
          endUser,
          scope: 'notes',
        })
      )
    ).toBe('invalid_request');
  });

  it('sends the scope and the resource of the call, and asks for no ID token without openid', async () => {
    const { server, client } = await setUp();
    server.script(server.code());
    const resource = 'https://api.example.com';
    const result = await client.signInWithPassword({
      sessionKey,
      identifier,
      password,
      endUser,
      scope: ['notes:read', 'notes:write'],
      resource,
    });
    expect(lastRound(server).body.get('scope')).toBe('notes:read notes:write');
    expect(lastRound(server).body.get('resource')).toBe(resource);
    expect(lastRound(server).body.has('nonce')).toBe(false);
    expect(result).toMatchObject({ kind: 'tokens' });
    expect(result).not.toHaveProperty('claims');
  });

  it('shows a mistyped answer again without sending it', async () => {
    const { server, client } = await setUp();
    server.script(
      server.step({ password: {}, email_code: EMAIL_CODE }),
      server.code()
    );
    await client.signIn.start({ sessionKey, identifier, endUser });
    const again = await client.signIn.continue({
      sessionKey,
      answer: { type: 'email_code', code: '12' },
      endUser,
    });
    expect(again).toEqual({
      kind: 'step',
      step: {
        type: 'email_code',
        purpose: 'recovery',
        length: 6,
        expiresIn: 600,
        resendAfter: 60,
        alternatives: [{ type: 'password' }],
        error: 'invalid_format',
      },
    });
    expect(server.rounds).toHaveLength(1);
    // The sign-in is where it was: the password is still an answer.
    const answer = { type: 'password', password } as const;
    expect(
      await client.signIn.continue({ sessionKey, answer, endUser })
    ).toMatchObject({
      kind: 'tokens',
    });
  });

  it('sends no answer to a step that was not offered, and the sign-in goes on', async () => {
    const { server, client } = await setUp();
    server.script(server.step({ totp: { digits: 6 } }), server.code());
    await client.signIn.start({ sessionKey, identifier, endUser });
    const wrong = { type: 'password', password } as const;
    expect(
      await faultOf(
        client.signIn.continue({ sessionKey, answer: wrong, endUser })
      )
    ).toBe('invalid_answer');
    expect(server.rounds).toHaveLength(1);
    const right = { type: 'totp', code: '123456' } as const;
    expect(
      await client.signIn.continue({ sessionKey, answer: right, endUser })
    ).toMatchObject({
      kind: 'tokens',
    });
  });

  it('gives invalid input as a value, and an unusable session key as a fault', async () => {
    const { server, client } = await setUp();
    expect(
      await client.signIn.start({ sessionKey, identifier: 'someone', endUser })
    ).toEqual({
      kind: 'failed',
      reason: 'invalid_input',
      field: 'identifier',
    });
    expect(
      await client.signInWithPassword({
        sessionKey,
        identifier,
        password: '',
        endUser,
      })
    ).toEqual({ kind: 'failed', reason: 'invalid_input', field: 'password' });
    for (const key of ['', 'x'.repeat(513), undefined as never]) {
      expect(
        await faultOf(client.signIn.start({ sessionKey: key, endUser }))
      ).toBe('invalid_session_key');
    }
    expect(server.rounds).toHaveLength(0);
  });

  it('is session_expired with no sign-in under way, and once it is too old', async () => {
    const { server, client } = await setUp();
    const answer = { type: 'totp', code: '123456' } as const;
    const expired = { kind: 'failed', reason: 'session_expired' };
    expect(
      await client.signIn.continue({ sessionKey, answer, endUser })
    ).toEqual(expired);
    vi.useFakeTimers({ toFake: ['Date'] });
    server.script(server.step({ totp: { digits: 6 } }));
    await client.signIn.start({ sessionKey, identifier, endUser });
    vi.setSystemTime(Date.now() + 901_000);
    expect(
      await client.signIn.continue({ sessionKey, answer, endUser })
    ).toEqual(expired);
    expect(server.rounds).toHaveLength(1);
  });
});

describe('endUser', () => {
  it('is a compile error and a runtime error when it is left out', async () => {
    const { server, client } = await setUp();
    // @ts-expect-error -- endUser is required.
    const start: SignInStartOptions = { sessionKey, identifier };
    expect(await faultOf(client.signIn.start(start))).toBe('invalid_end_user');
    expect(
      await faultOf(
        // @ts-expect-error -- endUser is required.
        client.signInWithPassword({ sessionKey, identifier, password })
      )
    ).toBe('invalid_end_user');
    const answer = { type: 'totp', code: '123456' } as const;
    // @ts-expect-error -- endUser is required.
    expect(await faultOf(client.signIn.continue({ sessionKey, answer }))).toBe(
      'invalid_end_user'
    );
    expect(
      // @ts-expect-error -- endUser is required.
      await faultOf(client.register.start({ sessionKey, identifier }))
    ).toBe('invalid_end_user');
    // @ts-expect-error -- endUser is required.
    expect(await faultOf(client.reset.start({ sessionKey, identifier }))).toBe(
      'invalid_end_user'
    );
    expect(
      // @ts-expect-error -- its peerAddress is required too.
      await faultOf(client.signIn.start({ sessionKey, endUser: {} }))
    ).toBe('invalid_end_user');
    expect(
      // @ts-expect-error -- a free-form string is not accepted.
      await faultOf(client.signIn.start({ sessionKey, endUser: '203.0.113.7' }))
    ).toBe('invalid_end_user');
    expect(server.rounds).toHaveLength(0);
  });
});

describe('one round in flight per sessionKey', () => {
  it('refuses the second of two overlapping rounds, and lets the first finish', async () => {
    const { server, client } = await setUp();
    let release: () => void = () => undefined;
    const held = new Promise<void>((resolve) => (release = resolve));
    const finish = server.code();
    server.script(server.step({ totp: { digits: 6 } }), async (round) => {
      await held;
      return finish(round);
    });
    await client.signIn.start({ sessionKey, identifier, endUser });
    const answer = { type: 'totp', code: '123456' } as const;
    const first = client.signIn.continue({ sessionKey, answer, endUser });
    await vi.waitFor(() => expect(server.rounds).toHaveLength(2));
    expect(
      await faultOf(client.signIn.continue({ sessionKey, answer, endUser }))
    ).toBe('round_in_flight');
    expect(
      await faultOf(client.signIn.start({ sessionKey, identifier, endUser }))
    ).toBe('round_in_flight');
    release();
    expect(await first).toMatchObject({ kind: 'tokens' });
    expect(server.rounds).toHaveLength(2);
  });

  it('refuses it on another instance that shares the store, and serves another session', async () => {
    const { server, client, store } = await setUp();
    const other = await createFirstPartyClient({
      issuer: ISSUER,
      clientId: CLIENT_ID,
      signingKey: server.signingKey,
      steps: ['password'],
      redirectUri: APP_REDIRECT,
      store,
      fetch: server.fetch,
    });
    let release: () => void = () => undefined;
    const held = new Promise<void>((resolve) => (release = resolve));
    const finish = server.code();
    server.script(
      async (round) => {
        await held;
        return finish(round);
      },
      server.step({ password: {} })
    );
    const first = client.signInWithPassword({
      sessionKey,
      identifier,
      password,
      endUser,
    });
    await vi.waitFor(() => expect(server.rounds).toHaveLength(1));
    const options = { sessionKey, identifier, password, endUser };
    expect(await faultOf(other.signInWithPassword(options))).toBe(
      'round_in_flight'
    );
    expect(
      await other.signInWithPassword({
        ...options,
        sessionKey: 'app-session-2',
      })
    ).toMatchObject({ kind: 'step' });
    release();
    await first;
  });
});

describe('errors', () => {
  /** A sign-in that waits for a code, and one more round answered by `reply`. */
  async function secondRound(
    reply: (
      server: FakeFirstPartyServer
    ) => Parameters<FakeFirstPartyServer['script']>[0]
  ) {
    const context = await setUp();
    const { server, client } = context;
    server.script(server.step({ totp: { digits: 6 } }), reply(server));
    await client.signIn.start({ sessionKey, identifier, endUser });
    const answer = { type: 'totp', code: '123456' } as const;
    const next = () => client.signIn.continue({ sessionKey, answer, endUser });
    return {
      ...context,
      next,
      handle: context.store.records()[0]?.signIn?.authSession,
    };
  }

  it('never sends a round again after a transport failure, and drops its handle', async () => {
    const { server, store, next } = await secondRound(
      () => () => 'network_error'
    );
    expect(await next()).toEqual({
      kind: 'failed',
      reason: 'unavailable',
      resumable: false,
    });
    expect(server.rounds).toHaveLength(2);
    expect(store.records()[0]?.signIn).toBeUndefined();
    expect(await next()).toEqual({ kind: 'failed', reason: 'session_expired' });
    expect(server.rounds).toHaveLength(2);
  });

  it('ends the sign-in on invalid_session', async () => {
    const { next, store } = await secondRound((server) =>
      server.answer(400, { error: 'invalid_session' })
    );
    expect(await next()).toEqual({ kind: 'failed', reason: 'session_expired' });
    expect(store.records()[0]?.signIn).toBeUndefined();
  });

  it('goes on after a throttle, with the new handle or the one it still has', async () => {
    const throttle = { error: 'temporarily_unavailable' };
    const headers = { 'retry-after': '7' };
    for (const renew of [true, false]) {
      const { server, next, handle } = await secondRound((fake) =>
        fake.answer(429, throttle, { headers, renew })
      );
      expect(await next()).toEqual({
        kind: 'failed',
        reason: 'throttled',
        retryAfter: 7,
        resumable: true,
      });
      server.script(server.code());
      expect(await next()).toMatchObject({ kind: 'tokens' });
      expect(lastRound(server).body.get('auth_session') === handle).toBe(
        !renew
      );
    }
  });

  it('is not resumable when the first round is throttled', async () => {
    const { server, client } = await setUp();
    server.script(server.answer(429, { error: 'temporarily_unavailable' }));
    expect(
      await client.signIn.start({ sessionKey, identifier, endUser })
    ).toEqual({
      kind: 'failed',
      reason: 'throttled',
      retryAfter: 5,
      resumable: false,
    });
  });

  it('ends the sign-in on an outage, which may have used its handle', async () => {
    for (const [status, error] of [
      [503, 'temporarily_unavailable'],
      [500, 'server_error'],
    ] as const) {
      const { server, store, next } = await secondRound((fake) =>
        fake.answer(status, { error }, { headers: { 'retry-after': '30' } })
      );
      expect(await next()).toEqual({
        kind: 'failed',
        reason: 'unavailable',
        retryAfter: 30,
        resumable: false,
      });
      expect(store.records()[0]?.signIn).toBeUndefined();
      expect(await next()).toEqual({
        kind: 'failed',
        reason: 'session_expired',
      });
      expect(server.rounds).toHaveLength(2);
    }
  });

  it('answers a mistyped address without a request', async () => {
    const { server, client } = await setUp();
    const mistyped = { sessionKey, identifier: 'user@example', endUser };
    const refused = {
      kind: 'failed',
      reason: 'invalid_input',
      field: 'identifier',
    };
    expect(await client.signIn.start(mistyped)).toEqual(refused);
    expect(await client.signInWithPassword({ ...mistyped, password })).toEqual(
      refused
    );
    expect(server.rounds).toHaveLength(0);
  });

  it('throws what the client or its operator has to fix, with the server’s code', async () => {
    for (const oauthError of [
      'unauthorized_client',
      'invalid_request',
      'invalid_scope',
    ]) {
      const { next, warn } = await secondRound((server) =>
        server.answer(400, { error: oauthError })
      );
      await expect(next()).rejects.toMatchObject({
        code: 'request_refused',
        oauthError,
      });
      expect(warn).toHaveBeenCalledWith('qauth first-party call refused', {
        code: 'request_refused',
        oauthError,
      });
    }
  });

  it('classifies by error, not by status', async () => {
    const { next } = await secondRound((server) =>
      server.answer(403, { error: 'invalid_session' })
    );
    expect(await next()).toEqual({ kind: 'failed', reason: 'session_expired' });
  });

  it('compares iss with the pinned issuer before it redeems the code', async () => {
    for (const iss of ['https://evil.example.com', undefined, `${ISSUER}/`]) {
      const { server, next } = await secondRound((fake) => fake.code({ iss }));
      expect(await faultOf(next())).toBe('iss_mismatch');
      expect(server.tokenCalls('authorization_code')).toHaveLength(0);
    }
  });

  it('refuses an ID token of another sign-in, and keeps and leaves no tokens of it', async () => {
    const { server, client, store } = await setUp({
      idTokenClaims: { nonce: 'another' },
    });
    server.script(server.code());
    expect(
      await faultOf(
        client.signInWithPassword({ sessionKey, identifier, password, endUser })
      )
    ).toBe('id_token_invalid');
    expect(store.records()[0]?.tokens).toBeUndefined();
    expect(revocations(server)).toHaveLength(1);
  });

  it('passes on nothing a store’s own error holds', async () => {
    const reveal = (_key: string, record: FirstPartyRecord) =>
      Promise.reject(new Error(`SET ${JSON.stringify(record)}`));
    for (const failing of ['set', 'replace'] as const) {
      const memory = createMemoryFirstPartyStore();
      const { server, client, warn } = await setUp(
        {},
        { store: { ...memory, [failing]: reveal } as FirstPartyStore }
      );
      server.script(server.code());
      const error = await client
        .signInWithPassword({ sessionKey, identifier, password, endUser })
        .catch((reason: unknown) => reason);
      expect(error).toMatchObject({
        name: 'FirstPartyError',
        code: 'store_unavailable',
      });
      expect((error as Error).cause).toBeUndefined();
      expect(warn).toHaveBeenCalledWith('qauth first-party call refused', {
        code: 'store_unavailable',
      });
      // The tokens that could not be kept are revoked.
      expect(revocations(server)).toHaveLength(failing === 'replace' ? 1 : 0);
    }
  });

  it('puts no password, code, handle or token in an error, a log or the store’s keys', async () => {
    const { server, client, store, warn } = await setUp();
    server.script(server.answer(400, { error: 'invalid_request' }));
    const error = await client
      .signInWithPassword({ sessionKey, identifier, password, endUser })
      .catch((reason: unknown) => reason);
    const seen = `${String(error)} ${JSON.stringify(error)} ${JSON.stringify(warn.mock.calls)}`;
    for (const secret of [
      password,
      identifier,
      sessionKey,
      endUser.peerAddress,
    ]) {
      expect(seen).not.toContain(secret);
    }
    expect([...store.keys].join()).not.toContain(sessionKey);
    expect(JSON.stringify(store.records())).not.toContain(password);
  });
});

describe('redirectToWeb', () => {
  it('turns redirect_to_web into a fresh browser sign-in, and completes it', async () => {
    const { server, client } = await setUp();
    server.script(server.answer(403, { error: 'redirect_to_web' }));
    const result = await client.signInWithPassword({
      sessionKey,
      identifier,
      password,
      endUser,
    });
    expect(result.kind).toBe('redirect_to_web');
    const { url } = result as { url: string };
    const request = new URL(url);
    expect(request.origin + request.pathname).toBe(`${ISSUER}/oauth/authorize`);
    expect(Object.fromEntries(request.searchParams)).toEqual({
      client_id: CLIENT_ID,
      redirect_uri: APP_REDIRECT,
      response_type: 'code',
      scope: 'openid',
      code_challenge: expect.any(String),
      code_challenge_method: 'S256',
      nonce: expect.any(String),
      state: expect.any(String),
      prompt: 'login',
      login_hint: identifier,
    });
    // A new request: nothing of the sign-in it leaves is in it.
    expect(request.searchParams.get('code_challenge')).not.toBe(
      server.rounds[0]?.body.get('code_challenge')
    );

    const response = await browser(server, url);
    expect(
      await client.redirectToWeb.complete({ sessionKey, response })
    ).toMatchObject({
      kind: 'tokens',
      claims: { sub: 'user-0001' },
    });
    const sent = new URLSearchParams(
      server.tokenCalls('authorization_code')[0]?.body
    );
    expect(sent.get('redirect_uri')).toBe(APP_REDIRECT);
    expect(
      await client.redirectToWeb.complete({ sessionKey, response })
    ).toEqual({
      kind: 'failed',
      reason: 'session_expired',
    });
  });

  it('refuses a state stored under another sessionKey, and redeems nothing', async () => {
    const { server, client } = await setUp();
    const mine = await client.redirectToWeb.start({ sessionKey });
    const theirs = await client.redirectToWeb.start({
      sessionKey: 'app-session-2',
    });
    const foreign = await browser(server, (theirs as { url: string }).url);
    expect(
      await faultOf(
        client.redirectToWeb.complete({ sessionKey, response: foreign })
      )
    ).toBe('state_mismatch');
    expect(
      await faultOf(client.redirectToWeb.complete({ sessionKey, response: {} }))
    ).toBe('state_mismatch');
    // A session with no leg of its own redeems nothing either.
    expect(
      await client.redirectToWeb.complete({
        sessionKey: 'app-session-3',
        response: foreign,
      })
    ).toEqual({ kind: 'failed', reason: 'session_expired' });
    expect(server.tokenCalls('authorization_code')).toHaveLength(0);
    // Neither leg was ended by it.
    for (const [key, leg] of [
      [sessionKey, mine],
      ['app-session-2', theirs],
    ] as const) {
      const response = await browser(server, (leg as { url: string }).url);
      expect(
        await client.redirectToWeb.complete({ sessionKey: key, response })
      ).toMatchObject({
        kind: 'tokens',
      });
    }
  });

  it('compares iss before it redeems, on an error too', async () => {
    const { server, client } = await setUp();
    for (const changes of [
      { iss: 'https://evil.example.com' },
      { iss: undefined },
      {
        iss: 'https://evil.example.com',
        code: undefined,
        error: 'access_denied',
      },
    ]) {
      const leg = await client.redirectToWeb.start({ sessionKey });
      const response = await browser(
        server,
        (leg as { url: string }).url,
        changes
      );
      expect(
        await faultOf(client.redirectToWeb.complete({ sessionKey, response }))
      ).toBe('iss_mismatch');
    }
    expect(server.tokenCalls('authorization_code')).toHaveLength(0);
  });

  it('gives a cancelled leg as a value', async () => {
    const { server, client } = await setUp();
    const leg = await client.redirectToWeb.start({ sessionKey });
    const response = await browser(server, (leg as { url: string }).url, {
      code: undefined,
      error: 'access_denied',
    });
    expect(
      await client.redirectToWeb.complete({ sessionKey, response })
    ).toEqual({
      kind: 'failed',
      reason: 'web_refused',
      oauthError: 'access_denied',
    });
  });

  it('continues a registration as one where the server offers it, and as a sign-in elsewhere', async () => {
    for (const [prompts, prompt] of [
      [['login', 'create'], 'create'],
      [['login'], 'login'],
    ] as const) {
      const { server, client } = await setUp({
        metadata: { prompt_values_supported: prompts },
      });
      server.script(server.answer(403, { error: 'redirect_to_web' }));
      const result = await client.register.start({
        sessionKey,
        identifier,
        endUser,
      });
      const { url } = result as { url: string };
      expect(new URL(url).searchParams.get('prompt')).toBe(prompt);
    }
  });

  it('takes a loopback redirect URI for one leg, and refuses one the app cannot own', async () => {
    const { client } = await setUp();
    const redirectUri = 'http://127.0.0.1:53682/callback';
    const leg = await client.redirectToWeb.start({
      sessionKey,
      redirectUri,
      prompt: 'create',
    });
    const query = new URL((leg as { url: string }).url).searchParams;
    expect(query.get('redirect_uri')).toBe(redirectUri);
    expect(query.get('prompt')).toBe('create');
    const bad = { sessionKey, redirectUri: 'http://app.example.com/callback' };
    expect(await faultOf(client.redirectToWeb.start(bad))).toBe(
      'invalid_request'
    );
  });
});

describe('tokens.refresh and signOut', () => {
  async function signedIn(options = {}, config = {}) {
    const context = await setUp(options, config);
    context.server.script(context.server.code());
    await context.client.signInWithPassword({
      sessionKey,
      identifier,
      password,
      endUser,
    });
    const refreshToken = () =>
      context.store.records()[0]?.tokens?.refreshToken as string;
    return { ...context, refreshToken };
  }

  it('refreshes once for overlapping calls, and keeps the rotated refresh token', async () => {
    const { server, client, refreshToken } = await signedIn({
      refreshDelayMs: 20,
    });
    const before = refreshToken();
    const [first, second] = await Promise.all([
      client.tokens.refresh({ sessionKey }),
      client.tokens.refresh({ sessionKey }),
    ]);
    expect(first).toMatchObject({
      kind: 'tokens',
      tokens: { accessToken: 'access-token-2' },
    });
    expect(second).toEqual(first);
    expect(server.tokenCalls('refresh_token')).toHaveLength(1);
    expect(refreshToken()).not.toBe(before);
    expect(await client.tokens.refresh({ sessionKey })).toMatchObject({
      tokens: { accessToken: 'access-token-3' },
    });
  });

  it('ends the session when the server refuses the refresh token', async () => {
    const { server, client, store } = await signedIn();
    server.failNextToken(400, { error: 'invalid_grant' });
    const expired = { kind: 'failed', reason: 'session_expired' };
    expect(await client.tokens.refresh({ sessionKey })).toEqual(expired);
    expect(store.records()[0]?.tokens).toBeUndefined();
    expect(await client.tokens.refresh({ sessionKey })).toEqual(expired);
    expect(server.tokenCalls('refresh_token')).toHaveLength(1);
  });

  it('keeps the tokens when the server cannot answer now', async () => {
    const { server, client } = await signedIn();
    for (const [status, error] of [
      [503, 'temporarily_unavailable'],
      [500, 'server_error'],
    ] as const) {
      server.failNextToken(status, { error });
      expect(await client.tokens.refresh({ sessionKey })).toEqual({
        kind: 'failed',
        reason: 'unavailable',
        resumable: true,
      });
    }
    expect(await client.tokens.refresh({ sessionKey })).toMatchObject({
      kind: 'tokens',
    });
  });

  it('revokes the refresh token, then drops the session', async () => {
    const { server, client, store, refreshToken } = await signedIn();
    const token = refreshToken();
    expect(await client.signOut({ sessionKey })).toEqual({ revoked: true });
    expect(server.familyRevoked(token)).toBe(true);
    expect(store.records()).toEqual([]);
    expect(await client.tokens.refresh({ sessionKey })).toEqual({
      kind: 'failed',
      reason: 'session_expired',
    });
    expect(await client.signOut({ sessionKey })).toEqual({ revoked: false });
  });

  it('drops the session when the revocation fails', async () => {
    const { client, store, warn } = await signedIn({
      metadata: { revocation_endpoint: undefined },
    });
    expect(await client.signOut({ sessionKey })).toEqual({ revoked: false });
    expect(store.records()).toEqual([]);
    expect(warn).toHaveBeenCalledWith(
      'qauth first-party token not revoked',
      {}
    );
  });

  it('wins over a round that is still out: its tokens are revoked, not kept', async () => {
    const { server, client, store } = await setUp();
    let release: () => void = () => undefined;
    const held = new Promise<void>((resolve) => (release = resolve));
    const finish = server.code();
    server.script(async (round) => {
      await held;
      return finish(round);
    });
    const round = client.signInWithPassword({
      sessionKey,
      identifier,
      password,
      endUser,
    });
    await vi.waitFor(() => expect(server.rounds).toHaveLength(1));
    await client.signOut({ sessionKey });
    release();
    expect(await round).toEqual({ kind: 'failed', reason: 'session_expired' });
    expect(store.records()).toEqual([]);
    expect(revocations(server)).toHaveLength(1);
  });

  it('is not undone by a sign-in or a browser leg that read the session before it', async () => {
    for (const start of ['signIn', 'redirectToWeb'] as const) {
      const { server, client, store } = await signedIn();
      if (start === 'signIn') server.script(server.step({ password: {} }));
      const read = store.get.bind(store);
      let signedOut: unknown;
      // The sign-out runs whole between the start's read and its first write.
      store.get = async (key) => {
        const record = await read(key);
        store.get = read;
        signedOut = await client.signOut({ sessionKey });
        return record;
      };
      await client[start].start({ sessionKey, identifier, endUser });
      expect(signedOut).toEqual({ revoked: true });
      expect(store.records()).toHaveLength(1);
      expect(store.records()[0]?.tokens).toBeUndefined();
    }
  });

  it('revokes the tokens a round stored while the first revocation was out', async () => {
    const { server, client, store, refreshToken } = await signedIn();
    const first = refreshToken();
    const remove = store.delete.bind(store);
    let second = '';
    store.delete = async (key) => {
      store.delete = remove;
      server.script(server.code());
      await client.signInWithPassword({
        sessionKey,
        identifier,
        password,
        endUser,
      });
      second = refreshToken();
      return remove(key);
    };
    expect(await client.signOut({ sessionKey })).toEqual({ revoked: true });
    expect(second).not.toBe(first);
    expect(server.familyRevoked(first)).toBe(true);
    expect(server.familyRevoked(second)).toBe(true);
    expect(store.records()).toEqual([]);
  });

  it('keeps the tokens of a session while the user signs in again, until that ends', async () => {
    const { server, client, store, refreshToken } = await signedIn();
    const replaced = refreshToken();
    server.script(server.step({ password: {} }), server.code());
    await client.signIn.start({ sessionKey, identifier, endUser });
    expect(store.records()[0]).toMatchObject({
      tokens: { accessToken: 'access-token-1' },
      signIn: { step: { type: 'password' } },
    });
    const answer = { type: 'password', password } as const;
    expect(server.familyRevoked(replaced)).toBe(false);
    await client.signIn.continue({ sessionKey, answer, endUser });
    expect(store.records()[0]?.tokens?.accessToken).toBe('access-token-2');
    expect(server.familyRevoked(replaced)).toBe(true);
    expect(server.familyRevoked(refreshToken())).toBe(false);
  });
});

describe('DPoP', () => {
  const metadata = { dpop_signing_alg_values_supported: ['ES256', 'EdDSA'] };

  it('is off where the server does not advertise it, and binds each sign-in where it does', async () => {
    const plain = await setUp();
    plain.server.script(plain.server.code());
    await plain.client.signInWithPassword({
      sessionKey,
      identifier,
      password,
      endUser,
    });
    expect(lastRound(plain.server).headers.has('dpop')).toBe(false);

    const { server, client } = await setUp({ metadata });
    server.script(server.code(), server.code());
    const keys = [];
    for (const key of [sessionKey, 'app-session-2']) {
      const result = await client.signInWithPassword({
        sessionKey: key,
        identifier,
        password,
        endUser,
      });
      expect(result).toMatchObject({
        kind: 'tokens',
        tokens: { tokenType: 'DPoP' },
      });
      keys.push((result as { tokens: { dpopKey?: unknown } }).tokens.dpopKey);
    }
    expect(keys[0]).toBeDefined();
    expect(keys[0]).not.toEqual(keys[1]);
    expect(await client.tokens.refresh({ sessionKey })).toMatchObject({
      tokens: { tokenType: 'DPoP', dpopKey: keys[0] },
    });
  });

  it('answers use_dpop_nonce once, with a new proof and a new assertion for the same handle', async () => {
    const { server, client } = await setUp({
      metadata,
      challengeNonce: 'challenge-nonce',
      dpopNonce: 'token-nonce',
    });
    server.script(server.step({ totp: { digits: 6 } }), server.code());
    await client.signInWithPassword({
      sessionKey,
      identifier,
      password,
      endUser,
    });
    expect(server.rounds).toHaveLength(2);
    const [refused, accepted] = server.rounds;
    expect(refused?.claims['jti']).not.toBe(accepted?.claims['jti']);
    expect(refused?.headers.get('dpop')).not.toBe(
      accepted?.headers.get('dpop')
    );
    expect(refused?.body.get('code_challenge')).toBe(
      accepted?.body.get('code_challenge')
    );

    const answer = { type: 'totp', code: '123456' } as const;
    expect(
      await client.signIn.continue({ sessionKey, answer, endUser })
    ).toMatchObject({
      kind: 'tokens',
    });
    // The nonce is remembered, so the next round went out once.
    expect(server.rounds).toHaveLength(3);
  });

  it('refuses unbound tokens when it asked for bound ones', async () => {
    const { server, client } = await setUp({ metadata, ignoreDpop: true });
    server.script(server.code());
    expect(
      await faultOf(
        client.signInWithPassword({ sessionKey, identifier, password, endUser })
      )
    ).toBe('dpop_unsupported');
    expect(revocations(server)).toHaveLength(1);
  });
});
