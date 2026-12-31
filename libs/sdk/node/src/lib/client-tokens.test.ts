import {
  decodeJwt,
  decodeProtectedHeader,
  exportJWK,
  generateKeyPair,
} from 'jose';
import { describe, expect, it } from 'vitest';

import {
  browserRequest,
  CLIENT_ID,
  CLIENT_SECRET,
  createFakeServer,
  EXCHANGE_AUDIENCE,
  type FakeServer,
  type FakeServerOptions,
  REDIRECT_URI,
} from '../testing/fake-authorization-server.js';
import {
  type ClientConfig,
  createClient,
  type Logger,
  type QAuthClient,
} from './client.js';
import { dpopProof, generateDpopKey } from './dpop.js';
import {
  ConfigurationError,
  LoginError,
  LogoutTokenError,
  TokenError,
} from './errors.js';

/**
 * The client's token operations after the sign-in (#676), against the
 * in-memory authorization server: refresh, revocation and token exchange
 * with the client's authentication and typed errors, the RP-initiated logout
 * URL, back-channel logout token checks, and DPoP proofs with the server's
 * nonce.
 */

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

async function setup(
  server: FakeServerOptions = {},
  config: Partial<ClientConfig> = {}
) {
  const fake = await createFakeServer(server);
  const client = clientFor(fake, config);
  const started = await client.login.start(
    new Request('https://app.example.com/login')
  );
  const login = await client.login.callback(
    browserRequest(await fake.authorize(started.url), started.cookie)
  );
  return { server: fake, client, login };
}

async function tokenError(promise: Promise<unknown>): Promise<TokenError> {
  const error = await promise.then(
    () => undefined,
    (reason: unknown) => reason
  );
  expect(error).toBeInstanceOf(TokenError);
  return error as TokenError;
}

async function logoutTokenError(
  promise: Promise<unknown>
): Promise<LogoutTokenError> {
  const error = await promise.then(
    () => undefined,
    (reason: unknown) => reason
  );
  expect(error).toBeInstanceOf(LogoutTokenError);
  return error as LogoutTokenError;
}

describe('refresh', () => {
  it('redeems the refresh token as the client and hands back the rotated set, without an ID token', async () => {
    const { server, client, login } = await setup();
    const tokens = await client.refresh(login.tokens.refreshToken as string);
    expect(tokens.accessToken).not.toBe(login.tokens.accessToken);
    expect(tokens.refreshToken).not.toBe(login.tokens.refreshToken);
    expect(tokens.idToken).toBeUndefined();
    expect(tokens.expiresAt).toBeGreaterThan(Date.now() / 1000);
    const [call] = server.tokenCalls('refresh_token');
    expect(call?.headers.get('authorization')).toMatch(/^Basic /);
    expect(new URLSearchParams(call?.body).get('refresh_token')).toBe(
      login.tokens.refreshToken
    );
  });

  it('maps a refused refresh token to invalid_grant', async () => {
    const { client, login } = await setup();
    await client.refresh(login.tokens.refreshToken as string);
    const error = await tokenError(
      client.refresh(login.tokens.refreshToken as string)
    );
    expect(error.code).toBe('invalid_grant');
    expect(error.oauthError).toBe('invalid_grant');
    expect(error.upstreamStatus).toBe(400);
  });

  it.each([
    [{ error: 'invalid_client' }, 'invalid_client'],
    [{ error: 'something_new' }, 'server_error'],
    [{}, 'server_error'],
  ])('maps %j to %s', async (body, code) => {
    const { server, client, login } = await setup();
    server.failNextToken(400, body);
    expect(
      (await tokenError(client.refresh(login.tokens.refreshToken as string)))
        .code
    ).toBe(code);
  });

  it('hands out no ID token of the answer, in raw either', async () => {
    const { server, client, login } = await setup();
    server.failNextToken(200, {
      access_token: 'access',
      token_type: 'Bearer',
      refresh_token: 'refresh',
      id_token: 'header.payload.signature',
    });
    const tokens = await client.refresh(login.tokens.refreshToken as string);
    expect(tokens.idToken).toBeUndefined();
    expect(tokens.raw).toEqual({
      access_token: 'access',
      token_type: 'Bearer',
      refresh_token: 'refresh',
    });
  });

  it('refuses an answer that is not a token response', async () => {
    const { server, client, login } = await setup();
    server.failNextToken(200, { access_token: 1 });
    expect(
      (await tokenError(client.refresh(login.tokens.refreshToken as string)))
        .code
    ).toBe('invalid_token_response');
  });

  it('sends nothing for a refresh token that is not one', async () => {
    const { server, client } = await setup();
    const error = await tokenError(client.refresh('two words'));
    expect(error.code).toBe('invalid_request');
    expect(error.reason).toBe('invalid_parameter');
    expect(server.tokenCalls('refresh_token')).toHaveLength(0);
  });
});

describe('revoke', () => {
  it('posts the token and its hint to the revocation endpoint as the client', async () => {
    const { server, client, login } = await setup();
    await client.revoke(login.tokens.refreshToken as string, {
      tokenTypeHint: 'refresh_token',
    });
    const call = server.calls.find((entry) =>
      entry.url.endsWith('/oauth/revoke')
    );
    expect(call?.headers.get('authorization')).toMatch(/^Basic /);
    const body = new URLSearchParams(call?.body);
    expect(body.get('token')).toBe(login.tokens.refreshToken);
    expect(body.get('token_type_hint')).toBe('refresh_token');
    expect(server.familyRevoked(login.tokens.refreshToken as string)).toBe(
      true
    );
  });

  it('authenticates with private_key_jwt', async () => {
    const { privateKey, publicKey } = await generateKeyPair('ES256', {
      extractable: true,
    });
    const { server, client, login } = await setup(
      { clientKey: { ...(await exportJWK(publicKey)), alg: 'ES256' } },
      {
        clientAuthentication: {
          method: 'private_key_jwt',
          privateKey: { ...(await exportJWK(privateKey)), alg: 'ES256' },
        } as ClientConfig['clientAuthentication'],
      }
    );
    await client.revoke(login.tokens.refreshToken as string);
    expect(server.familyRevoked(login.tokens.refreshToken as string)).toBe(
      true
    );
    const call = server.calls.find((entry) =>
      entry.url.endsWith('/oauth/revoke')
    );
    const assertion = new URLSearchParams(call?.body).get(
      'client_assertion'
    ) as string;
    expect(decodeJwt(assertion).aud).toBe(server.issuer);
  });

  it('fails with discovery_failed when the server publishes no revocation endpoint', async () => {
    const { client, login } = await setup({
      metadata: { revocation_endpoint: undefined },
    });
    expect(
      (await tokenError(client.revoke(login.tokens.refreshToken as string)))
        .code
    ).toBe('discovery_failed');
  });

  it('reports a refused client', async () => {
    const { client, login } = await setup(
      {},
      { clientAuthentication: { method: 'none' } }
    );
    expect(
      (await tokenError(client.revoke(login.tokens.refreshToken as string)))
        .code
    ).toBe('invalid_client');
  });
});

describe('exchangeToken', () => {
  it('sends an RFC 8693 request in order and returns the issued token type', async () => {
    const { server, client, login } = await setup();
    const result = await client.exchangeToken({
      subjectToken: login.tokens.accessToken,
      audience: EXCHANGE_AUDIENCE,
      scope: ['openid'],
    });
    expect(result).toMatchObject({
      issuedTokenType: 'urn:ietf:params:oauth:token-type:access_token',
      tokenType: 'Bearer',
      scope: 'openid',
    });
    const [call] = server.tokenCalls(
      'urn:ietf:params:oauth:grant-type:token-exchange'
    );
    const body = [...new URLSearchParams(call?.body)];
    expect(body).toEqual([
      ['grant_type', 'urn:ietf:params:oauth:grant-type:token-exchange'],
      ['subject_token', login.tokens.accessToken],
      ['subject_token_type', 'urn:ietf:params:oauth:token-type:access_token'],
      ['audience', EXCHANGE_AUDIENCE],
      ['scope', 'openid'],
    ]);
  });

  it('reads a scope string split by any run of spaces', async () => {
    const { server, client, login } = await setup();
    await client.exchangeToken({
      subjectToken: login.tokens.accessToken,
      scope: ' openid  email ',
    });
    await client.exchangeToken({
      subjectToken: login.tokens.accessToken,
      scope: '',
    });
    const [first, second] = server.tokenCalls(
      'urn:ietf:params:oauth:grant-type:token-exchange'
    );
    expect(new URLSearchParams(first?.body).get('scope')).toBe('openid email');
    expect(new URLSearchParams(second?.body).has('scope')).toBe(false);
  });

  it.each([
    ['invalid_target', { audience: 'https://elsewhere.example.com' }],
    ['invalid_scope', { scope: 'admin' }],
  ])('maps the refusal to %s', async (code, request) => {
    const { client, login } = await setup();
    const error = await tokenError(
      client.exchangeToken({
        subjectToken: login.tokens.accessToken,
        ...request,
      })
    );
    expect(error.code).toBe(code);
  });

  it.each([
    ['missing_actor_token_type', { actorToken: 'actor' }],
    ['actor_token_type_without_actor_token', { actorTokenType: 'urn:x' }],
    ['invalid_parameter', { resource: 'not a uri' }],
    ['invalid_parameter', { resource: 'https://api.example.com/#frag' }],
    ['invalid_parameter', { scope: ['bad scope'] }],
  ])('sends nothing and reports %s', async (reason, request) => {
    const { server, client } = await setup();
    const error = await tokenError(
      client.exchangeToken({ subjectToken: 'subject', ...request })
    );
    expect(error.code).toBe('invalid_request');
    expect(error.reason).toBe(reason);
    expect(
      server.tokenCalls('urn:ietf:params:oauth:grant-type:token-exchange')
    ).toHaveLength(0);
  });

  it('refuses an access token the server did not bind to the key it was given', async () => {
    const { server, client, login } = await setup();
    const dpopKey = await generateDpopKey();
    server.failNextToken(200, {
      access_token: 'x',
      token_type: 'Bearer',
      issued_token_type: 'urn:ietf:params:oauth:token-type:access_token',
    });
    const error = await tokenError(
      client.exchangeToken(
        { subjectToken: login.tokens.accessToken },
        { dpopKey }
      )
    );
    expect(error.code).toBe('invalid_token_response');

    // A token that is not an access token has no token type to bind.
    server.failNextToken(200, {
      access_token: 'x',
      token_type: 'N_A',
      issued_token_type: 'urn:ietf:params:oauth:token-type:id_token',
    });
    const result = await client.exchangeToken(
      { subjectToken: login.tokens.accessToken },
      { dpopKey }
    );
    expect(result.tokenType).toBe('N_A');
  });

  it('refuses an answer without issued_token_type', async () => {
    const { server, client, login } = await setup();
    server.failNextToken(200, { access_token: 'x', token_type: 'Bearer' });
    expect(
      (
        await tokenError(
          client.exchangeToken({ subjectToken: login.tokens.accessToken })
        )
      ).code
    ).toBe('invalid_token_response');
  });
});

describe('endSessionUrl', () => {
  it('carries the hint, the client, the post-logout URI and state', async () => {
    const { client, login } = await setup();
    const url = new URL(
      (await client.endSessionUrl({
        idTokenHint: login.tokens.idToken as string,
        postLogoutRedirectUri: 'https://app.example.com/bye',
        state: 's-1',
      })) as string
    );
    expect(Object.fromEntries(url.searchParams)).toEqual({
      id_token_hint: login.tokens.idToken,
      client_id: CLIENT_ID,
      post_logout_redirect_uri: 'https://app.example.com/bye',
      state: 's-1',
    });
  });

  it('is undefined without an end-session endpoint', async () => {
    const { client } = await setup({
      metadata: { end_session_endpoint: undefined },
    });
    expect(await client.endSessionUrl()).toBeUndefined();
  });

  it('refuses a post-logout URI or state it cannot send', async () => {
    const { client } = await setup();
    await expect(
      client.endSessionUrl({ postLogoutRedirectUri: 'javascript:x' })
    ).rejects.toThrow();
    await expect(client.endSessionUrl({ state: 'a\nb' })).rejects.toThrow(
      TypeError
    );
  });
});

describe('verifyLogoutToken', () => {
  it('returns the claims of a valid token', async () => {
    const { server, client } = await setup();
    const claims = await client.verifyLogoutToken(await server.logoutToken());
    expect(claims).toMatchObject({
      iss: server.issuer,
      aud: CLIENT_ID,
      sid: 'session-0001',
    });
  });

  it.each([
    ['aud', { aud: 'someone-else' }, {}],
    ['iss', { iss: 'https://evil.example.com' }, {}],
    ['nonce', { nonce: 'n' }, {}],
    ['events', { events: undefined }, {}],
    [
      'events',
      { events: { 'http://schemas.openid.net/event/backchannel-logout': 'x' } },
      {},
    ],
    ['sub_or_sid', { sub: undefined, sid: undefined }, {}],
    ['jti', { jti: undefined }, {}],
    ['exp', { exp: Math.floor(Date.now() / 1000) - 600 }, {}],
    ['typ', {}, { typ: 'JWT' }],
  ])(
    'refuses a token that fails the %s check',
    async (reason, claims, header) => {
      const { server, client } = await setup();
      const error = await logoutTokenError(
        client.verifyLogoutToken(await server.logoutToken(claims, header))
      );
      expect(error.code).toBe('logout_token_invalid');
      expect(error.reason).toBe(reason);
      expect(error.status).toBe(400);
    }
  );

  it('refuses a token that is not a JWS', async () => {
    const { client } = await setup();
    expect(
      (await logoutTokenError(client.verifyLogoutToken('a.b'))).reason
    ).toBe('malformed');
  });

  // QAuth signs a client's logout tokens with the algorithm of its ID tokens.
  describe('with idTokenSigningAlgorithms set to ML-DSA-87', () => {
    const pinned = { idTokenSigningAlgorithms: ['ML-DSA-87'] };

    it('accepts a token signed with ML-DSA-87', async () => {
      const server = await createFakeServer({ signingAlgorithm: 'ML-DSA-87' });
      const token = await server.logoutToken();
      expect(decodeProtectedHeader(token)).toMatchObject({ alg: 'ML-DSA-87' });
      expect(
        await clientFor(server, pinned).verifyLogoutToken(token)
      ).toMatchObject({ sid: 'session-0001' });
    });

    it('refuses a token signed with ES384, which it accepts without the setting', async () => {
      const server = await createFakeServer({ signingAlgorithm: 'ES384' });
      const token = await server.logoutToken();
      const error = await logoutTokenError(
        clientFor(server, pinned).verifyLogoutToken(token)
      );
      expect(error.code).toBe('logout_token_invalid');
      expect(error.reason).toBe('alg');

      expect(await clientFor(server).verifyLogoutToken(token)).toMatchObject({
        sid: 'session-0001',
      });
    });
  });
});

describe('DPoP', () => {
  it('signs a proof for the token request with a key per sign-in, and retries once with the server nonce', async () => {
    const { server, login } = await setup(
      { dpopNonce: 'n-1' },
      { dpop: { algorithm: 'EdDSA' } }
    );
    const calls = server.tokenCalls('authorization_code');
    expect(calls).toHaveLength(2);
    const [first, second] = calls.map(
      (call) => call.headers.get('dpop') as string
    );
    expect(decodeProtectedHeader(first as string)).toMatchObject({
      typ: 'dpop+jwt',
      alg: 'EdDSA',
    });
    expect(decodeJwt(first as string)['nonce']).toBeUndefined();
    expect(decodeJwt(second as string)).toMatchObject({
      htm: 'POST',
      htu: `${server.issuer}/oauth/token`,
      nonce: 'n-1',
    });
    expect(login.dpopKey?.algorithm).toBe('EdDSA');
    expect(login.tokens.tokenType).toBe('DPoP');
  });

  it('gives each attempt a fresh client assertion', async () => {
    const { privateKey, publicKey } = await generateKeyPair('ES256', {
      extractable: true,
    });
    const { server } = await setup(
      {
        dpopNonce: 'n-1',
        clientKey: { ...(await exportJWK(publicKey)), alg: 'ES256' },
      },
      {
        dpop: true,
        clientAuthentication: {
          method: 'private_key_jwt',
          privateKey: { ...(await exportJWK(privateKey)), alg: 'ES256' },
        } as ClientConfig['clientAuthentication'],
      }
    );
    const jtis = server
      .tokenCalls('authorization_code')
      .map(
        (call) =>
          decodeJwt(
            new URLSearchParams(call.body).get('client_assertion') as string
          ).jti
      );
    expect(jtis).toHaveLength(2);
    expect(jtis[0]).not.toBe(jtis[1]);
  });

  it('refuses tokens the server did not bind', async () => {
    const error = await setup({ ignoreDpop: true }, { dpop: true }).then(
      () => undefined,
      (reason: unknown) => reason
    );
    expect(error).toBeInstanceOf(LoginError);
    expect((error as LoginError).code).toBe('dpop_unsupported');
  });

  it('puts only the public key in a proof header', async () => {
    const key = await generateDpopKey();
    // A key a caller built with its private JWK as the public one too.
    const proof = await dpopProof(
      { ...key, publicJwk: key.privateJwk },
      { method: 'POST', url: 'https://issuer.example.com/oauth/token' }
    );
    const { jwk } = decodeProtectedHeader(proof);
    expect(jwk).toEqual(key.publicJwk);
    expect(jwk).not.toHaveProperty('d');
  });

  it('refuses an algorithm it does not offer', async () => {
    const server = await createFakeServer();
    expect(() =>
      clientFor(server, { dpop: { algorithm: 'RS256' as never } })
    ).toThrow(ConfigurationError);
    expect(clientFor(server, { dpop: true }).dpop).toBe(true);
    expect(clientFor(server).dpop).toBe(false);
  });
});

describe('no token in errors or logs', () => {
  it('logs a refused refresh with its code only', async () => {
    const warnings: unknown[] = [];
    const logger: Logger = {
      warn: (message, fields) => warnings.push({ message, fields }),
    };
    const { client, login } = await setup({}, { logger });
    await client.refresh(login.tokens.refreshToken as string);
    const error = await tokenError(
      client.refresh(login.tokens.refreshToken as string)
    );
    const text = `${JSON.stringify(warnings)} ${error.message} ${JSON.stringify(error)}`;
    expect(text).not.toContain(login.tokens.refreshToken);
    expect(warnings).toContainEqual({
      message: 'qauth token request refused',
      fields: {
        code: 'invalid_grant',
        oauthError: 'invalid_grant',
        upstreamStatus: 400,
      },
    });
  });
});
