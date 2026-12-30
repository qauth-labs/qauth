import { requireDockerOrSkip } from '@qauth-labs/shared-testing';
import type { FastifyInstance, LightMyRequestResponse } from 'fastify';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import {
  clientAssertionFields,
  type ClientAssertionKey,
  clientAssertionKey,
  clientJwks,
} from '../testing/client-assertion';
import {
  baseEnvironment,
  bootAuthServer,
  type BootedAuthServer,
  E2E_REALM_NAME,
  type E2eInfrastructure,
  generateJwtPem,
  pkcePair,
  registerPasswordAccount,
  resetE2eState,
  signInWithPassword,
  startE2eInfrastructure,
} from '../testing/e2e-harness';

/**
 * PRIVATE_KEY_JWT AT THE REVOCATION AND INTROSPECTION ENDPOINTS (#626), end to
 * end against real Postgres and Redis.
 *
 * A backend registered for `private_key_jwt` signs in at the token endpoint
 * with an RFC 7523 §2.2 client assertion; it now authenticates the same way at
 * `/oauth/revoke` and `/oauth/introspect`, under the token endpoint's rules:
 * `aud` is the issuer alone, a `jti` is spent once across the three
 * endpoints, a request carries one authentication method, and a client uses
 * only the method it registered.
 *
 * Locally the suite skips when no Docker daemon is reachable; on CI it fails
 * (`requireDockerOrSkip`).
 */

const BACKEND_ID = 'pkjwt-backend';
const SECRET_CLIENT_ID = 'pkjwt-secret-client';
const SECRET_CLIENT_SECRET = 'pkjwt-secret-client-secret-of-sufficient-length';
// The backend's stored secret hash is a real one: a secret it presented could
// pass the hash, so only its registered method refuses it.
const BACKEND_SECRET = 'pkjwt-backend-secret-of-sufficient-length';
const REDIRECT_URI = 'https://backend.example.com/callback';
const SCOPES = ['openid', 'email'];
const EMAIL = 'pkjwt-owner@example.test';
const FORM = { 'content-type': 'application/x-www-form-urlencoded' };

describe('private_key_jwt at /oauth/revoke and /oauth/introspect (#626, real containers)', () => {
  let infra: E2eInfrastructure | undefined;
  let booted: BootedAuthServer | undefined;
  let dockerUp = false;
  let key: ClientAssertionKey;
  let secretClientKey: ClientAssertionKey;
  let issuer: string;

  beforeAll(async () => {
    key = await clientAssertionKey();
    secretClientKey = await clientAssertionKey();
    dockerUp = await requireDockerOrSkip();
    if (!dockerUp) return;
    infra = await startE2eInfrastructure();
    booted = await bootAuthServer(
      baseEnvironment(infra, await generateJwtPem())
    );
  }, 240_000);

  afterAll(async () => {
    await booted?.close();
    await infra?.teardown();
  });

  beforeEach(async (ctx) => {
    if (!dockerUp || booted === undefined) {
      ctx.skip();
      return;
    }
    await resetE2eState(booted.app);
    await seed(booted.app);
  });

  /** The booted auth server; only called from a test that was not skipped. */
  function server(): FastifyInstance {
    if (booted === undefined) throw new Error('server not booted');
    return booted.app;
  }

  /**
   * A verified account that has granted the backend its scopes (so
   * `/oauth/authorize` answers with a code at once), the backend registered
   * for `private_key_jwt` with `key`'s public half, and a client registered
   * for `client_secret_post`.
   */
  async function seed(app: FastifyInstance): Promise<void> {
    const userId = await registerPasswordAccount(app, EMAIL);
    const realm = await app.repositories.realms.findByName(E2E_REALM_NAME);
    if (!realm?.issuer) throw new Error('default realm missing');
    issuer = realm.issuer;
    const backend = await app.repositories.oauthClients.create({
      realmId: realm.id,
      clientId: BACKEND_ID,
      clientSecretHash: await app.passwordHasher.hashPassword(BACKEND_SECRET),
      tokenEndpointAuthMethod: 'private_key_jwt',
      jwks: clientJwks(key),
      name: 'Backend signing with a key',
      redirectUris: [REDIRECT_URI],
      scopes: SCOPES,
      grantTypes: ['authorization_code', 'refresh_token', 'client_credentials'],
      enabled: true,
      requirePkce: true,
    });
    await app.repositories.oauthConsents.upsertGrant(
      realm.id,
      userId,
      backend.id,
      SCOPES
    );
    await app.repositories.oauthClients.create({
      realmId: realm.id,
      clientId: SECRET_CLIENT_ID,
      clientSecretHash:
        await app.passwordHasher.hashPassword(SECRET_CLIENT_SECRET),
      tokenEndpointAuthMethod: 'client_secret_post',
      // A key too: an assertion it signed could pass the signature check, so
      // only its registered method refuses it.
      jwks: clientJwks(secretClientKey),
      name: 'Backend with a secret',
      redirectUris: [],
      grantTypes: ['client_credentials'],
      enabled: true,
    });
  }

  /** A form-encoded POST to `url`. */
  function post(
    url: string,
    form: Record<string, string>,
    headers: Record<string, string> = {}
  ): Promise<LightMyRequestResponse> {
    return server().inject({
      method: 'POST',
      url,
      headers: { ...FORM, ...headers },
      payload: new URLSearchParams(form).toString(),
    });
  }

  /** The members that authenticate the backend with a fresh assertion. */
  function asBackend(
    audience?: string | string[]
  ): Promise<Record<string, string>> {
    return clientAssertionFields(
      key,
      BACKEND_ID,
      issuer,
      audience === undefined ? {} : { audience }
    );
  }

  /** Sign in, run the code flow, and redeem the code as the backend. */
  async function backendTokens(): Promise<{
    access_token: string;
    refresh_token: string;
  }> {
    const cookie = (
      await signInWithPassword(server(), EMAIL)
    ).header() as string;
    const pkce = pkcePair();
    const authorize = await server().inject({
      method: 'GET',
      url: `/oauth/authorize?${new URLSearchParams({
        response_type: 'code',
        client_id: BACKEND_ID,
        redirect_uri: REDIRECT_URI,
        scope: SCOPES.join(' '),
        code_challenge: pkce.challenge,
        code_challenge_method: 'S256',
        state: 'pkjwt-state',
      }).toString()}`,
      headers: { cookie },
    });
    expect(authorize.statusCode, authorize.body).toBe(302);
    const code = new URL(
      authorize.headers['location'] as string
    ).searchParams.get('code');
    if (code === null)
      throw new Error(`no code in ${authorize.headers['location']}`);

    const redeemed = await post('/oauth/token', {
      grant_type: 'authorization_code',
      code,
      code_verifier: pkce.verifier,
      redirect_uri: REDIRECT_URI,
      ...(await asBackend()),
    });
    expect(redeemed.statusCode, redeemed.body).toBe(200);
    const tokens = redeemed.json() as {
      access_token: string;
      refresh_token: string;
    };
    expect(tokens.refresh_token).toBeTypeOf('string');
    return tokens;
  }

  /** The refresh grant, as the backend: what the server answers. */
  async function refresh(
    refreshToken: string
  ): Promise<LightMyRequestResponse> {
    return post('/oauth/token', {
      grant_type: 'refresh_token',
      refresh_token: refreshToken,
      ...(await asBackend()),
    });
  }

  /** The bare refusal: 401 invalid_client, with no reason on the wire. */
  function expectInvalidClient(response: LightMyRequestResponse): void {
    expect(response.statusCode, response.body).toBe(401);
    const body = response.json() as Record<string, unknown>;
    expect(body['error']).toBe('invalid_client');
    expect(body).not.toHaveProperty('error_description');
  }

  it('revokes its own refresh token with an assertion: the refresh grant refuses it afterwards (RFC 7009 §2.1)', async () => {
    const tokens = await backendTokens();

    const revoked = await post('/oauth/revoke', {
      token: tokens.refresh_token,
      token_type_hint: 'refresh_token',
      ...(await asBackend()),
    });
    expect(revoked.statusCode, revoked.body).toBe(200);

    const refused = await refresh(tokens.refresh_token);
    expect(refused.statusCode, refused.body).toBe(400);
    expect(refused.json()).toMatchObject({ error: 'invalid_grant' });
  });

  it('introspects its own access token with an assertion (RFC 7662 §2.1)', async () => {
    const tokens = await backendTokens();

    const answer = await post('/oauth/introspect', {
      token: tokens.access_token,
      ...(await asBackend()),
    });

    expect(answer.statusCode, answer.body).toBe(200);
    expect(answer.json()).toMatchObject({
      active: true,
      client_id: BACKEND_ID,
    });
  });

  it('refuses an assertion whose aud is the token endpoint URL, at both endpoints, and revokes nothing (RFC 7523 §3)', async () => {
    const tokens = await backendTokens();
    const tokenEndpoint = `${issuer}/oauth/token`;

    expectInvalidClient(
      await post('/oauth/revoke', {
        token: tokens.refresh_token,
        ...(await asBackend(tokenEndpoint)),
      })
    );
    expectInvalidClient(
      await post('/oauth/introspect', {
        token: tokens.access_token,
        ...(await asBackend(tokenEndpoint)),
      })
    );

    expect((await refresh(tokens.refresh_token)).statusCode).toBe(200);
  });

  it('refuses a replayed jti: at the endpoint that spent it and at the others (RFC 7523 §3)', async () => {
    const tokens = await backendTokens();
    const spent = await asBackend();

    const first = await post('/oauth/introspect', {
      token: tokens.access_token,
      ...spent,
    });
    expect(first.statusCode, first.body).toBe(200);

    expectInvalidClient(
      await post('/oauth/introspect', { token: tokens.access_token, ...spent })
    );
    expectInvalidClient(
      await post('/oauth/revoke', { token: tokens.refresh_token, ...spent })
    );
    expectInvalidClient(
      await post('/oauth/token', { grant_type: 'client_credentials', ...spent })
    );

    // Nothing was revoked by the refused request.
    expect((await refresh(tokens.refresh_token)).statusCode).toBe(200);
  });

  it('refuses an assertion from a client registered for a secret, and a secret from a client registered for private_key_jwt', async () => {
    const tokens = await backendTokens();

    for (const url of ['/oauth/revoke', '/oauth/introspect']) {
      expectInvalidClient(
        await post(url, {
          token: tokens.access_token,
          ...(await clientAssertionFields(
            secretClientKey,
            SECRET_CLIENT_ID,
            issuer
          )),
        })
      );
      expectInvalidClient(
        await post(url, {
          token: tokens.access_token,
          client_id: BACKEND_ID,
          client_secret: BACKEND_SECRET,
        })
      );
    }

    // The secret client still authenticates with its secret.
    const introspected = await post('/oauth/introspect', {
      token: tokens.access_token,
      client_id: SECRET_CLIENT_ID,
      client_secret: SECRET_CLIENT_SECRET,
    });
    expect(introspected.statusCode, introspected.body).toBe(200);
    // Not its token: reported inactive (RFC 7662 §2.2).
    expect(introspected.json()).toEqual({ active: false });
  });

  it('refuses a request that presents two authentication methods with invalid_client, at both endpoints (RFC 6749 §2.3)', async () => {
    const tokens = await backendTokens();
    const basic = `Basic ${Buffer.from(`${SECRET_CLIENT_ID}:${SECRET_CLIENT_SECRET}`).toString('base64')}`;

    for (const url of ['/oauth/revoke', '/oauth/introspect']) {
      expectInvalidClient(
        await post(
          url,
          { token: tokens.refresh_token, ...(await asBackend()) },
          { authorization: basic }
        )
      );
      expectInvalidClient(
        await post(url, {
          token: tokens.refresh_token,
          client_secret: SECRET_CLIENT_SECRET,
          ...(await asBackend()),
        })
      );
    }

    expect((await refresh(tokens.refresh_token)).statusCode).toBe(200);
  });
});
