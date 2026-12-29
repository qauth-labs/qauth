import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

import { requireDockerOrSkip } from '@qauth-labs/shared-testing';
import type { FastifyInstance } from 'fastify';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import {
  type ClientAssertionKey,
  clientAssertionKey,
  clientJwks,
} from '../testing/client-assertion';
import {
  baseEnvironment,
  bootAuthServer,
  type BootedAuthServer,
  type CookieJar,
  E2E_REALM_NAME,
  type E2eInfrastructure,
  generateJwtPem,
  registerPasswordAccount,
  signInWithPassword,
  startE2eInfrastructure,
} from '../testing/e2e-harness';

/**
 * `@qauth-labs/node` SIGNS A USER IN AGAINST A RUNNING AUTH SERVER (#598), on
 * real Postgres and Redis.
 *
 * The SDK reads the realm's metadata, `login.start` builds the authorization
 * request (PKCE S256, state, nonce), a browser that holds a QAuth session
 * runs it at `/oauth/authorize`, and `login.callback` checks the redirect's
 * state and `iss`, redeems the code at `/oauth/token` and validates the ID
 * token against the realm JWKS. Once with a confidential client that
 * authenticates with a secret (`client_secret_basic`), once with
 * `private_key_jwt`.
 *
 * The SDK is loaded as an app outside this workspace loads it: by its package
 * entry point, at run time (the auth server never imports an SDK). It reaches
 * the auth server through `inject`.
 *
 * Locally the suite skips when no Docker daemon is reachable; on CI it fails
 * (`requireDockerOrSkip`).
 */

/** The harness realm's issuer (`JWT_ISSUER` of `baseEnvironment`). */
const ISSUER = 'https://auth.example.com';
const REDIRECT_URI = 'https://app.example.com/callback';
const SCOPES = ['openid', 'email'];
const SECRET_CLIENT_ID = 'node-sdk-secret-client';
const SECRET_CLIENT_SECRET =
  'node-sdk-secret-client-secret-of-sufficient-length';
const KEY_CLIENT_ID = 'node-sdk-key-client';
const EMAIL = 'node-sdk@example.test';

/** The part of the SDK's root entry this suite drives. */
interface NodeSdkModule {
  readonly createClient: (config: Record<string, unknown>) => {
    readonly login: {
      start(
        request: Request,
        options?: Record<string, unknown>
      ): Promise<{ readonly url: string; readonly cookie: string }>;
      callback(request: Request): Promise<{
        readonly tokens: {
          readonly accessToken: string;
          readonly idToken?: string;
        };
        readonly claims?: Record<string, unknown>;
        readonly sid?: string;
        readonly returnTo: string;
      }>;
    };
  };
}

/** The SDK's root entry (`exports["."]` of its package.json). */
async function loadNodeSdk(): Promise<NodeSdkModule> {
  const entry = pathToFileURL(
    resolve(__dirname, '../../../../libs/sdk/node/src/index.ts')
  ).href;
  return (await import(/* @vite-ignore */ entry)) as NodeSdkModule;
}

describe('@qauth-labs/node redirect login (#598, real containers)', () => {
  let infra: E2eInfrastructure | undefined;
  let booted: BootedAuthServer | undefined;
  let sdk: NodeSdkModule;
  let key: ClientAssertionKey;
  let userId: string;
  let dockerUp = false;

  beforeAll(async () => {
    dockerUp = await requireDockerOrSkip();
    if (!dockerUp) return;
    infra = await startE2eInfrastructure();
    booted = await bootAuthServer(
      baseEnvironment(infra, await generateJwtPem())
    );
    sdk = await loadNodeSdk();
    key = await clientAssertionKey('node-sdk-key-1');
    userId = await registerPasswordAccount(booted.app, EMAIL);
    await seedClients(booted.app);
  }, 240_000);

  afterAll(async () => {
    await booted?.close();
    await infra?.teardown();
  });

  beforeEach((ctx) => {
    if (!dockerUp) ctx.skip();
  });

  function app(): FastifyInstance {
    if (!booted) throw new Error('server not booted');
    return booted.app;
  }

  /** A client of each authentication method, with a stored consent, so no screen shows. */
  async function seedClients(server: FastifyInstance): Promise<void> {
    const realm = await server.repositories.realms.findByName(E2E_REALM_NAME);
    if (!realm) throw new Error('default realm missing');
    const secretClient = await server.repositories.oauthClients.create({
      realmId: realm.id,
      redirectUris: [REDIRECT_URI],
      scopes: SCOPES,
      grantTypes: ['authorization_code', 'refresh_token'],
      enabled: true,
      requirePkce: true,
      clientId: SECRET_CLIENT_ID,
      clientSecretHash:
        await server.passwordHasher.hashPassword(SECRET_CLIENT_SECRET),
      tokenEndpointAuthMethod: 'client_secret_basic',
      name: 'Node SDK secret client',
    });
    const keyClient = await server.repositories.oauthClients.create({
      realmId: realm.id,
      redirectUris: [REDIRECT_URI],
      scopes: SCOPES,
      grantTypes: ['authorization_code', 'refresh_token'],
      enabled: true,
      requirePkce: true,
      clientId: KEY_CLIENT_ID,
      clientSecretHash: 'unused',
      tokenEndpointAuthMethod: 'private_key_jwt',
      jwks: clientJwks(key),
      name: 'Node SDK key client',
    });
    for (const client of [secretClient, keyClient]) {
      await server.repositories.oauthConsents.upsertGrant(
        realm.id,
        userId,
        client.id,
        SCOPES
      );
    }
  }

  /**
   * The SDK's `fetch`: a request under the issuer, answered by the auth
   * server through `inject` (metadata, JWKS and token endpoint alike). Counts
   * the requests of each path.
   */
  function fetchThrough(server: FastifyInstance) {
    const requests = new Map<string, number>();
    const fetch = async (
      input: string | URL,
      init: RequestInit = {}
    ): Promise<Response> => {
      const url = new URL(String(input));
      if (url.origin !== ISSUER) throw new Error(`the SDK fetched ${url.href}`);
      requests.set(url.pathname, (requests.get(url.pathname) ?? 0) + 1);
      const response = await server.inject({
        method: init.method === 'POST' ? 'POST' : 'GET',
        url: `${url.pathname}${url.search}`,
        headers: Object.fromEntries(new Headers(init.headers)),
        ...(typeof init.body === 'string' ? { payload: init.body } : {}),
      });
      const headers = new Headers();
      for (const [name, value] of Object.entries(response.headers)) {
        if (value === undefined) continue;
        for (const item of Array.isArray(value) ? value : [String(value)]) {
          headers.append(name, item);
        }
      }
      return new Response(new Uint8Array(response.rawPayload), {
        status: response.statusCode,
        headers,
      });
    };
    return { fetch, requests };
  }

  /** `/oauth/authorize` in the browser whose cookies `jar` holds: the redirect it answers with. */
  async function authorizeInBrowser(
    authorizationUrl: string,
    jar: CookieJar
  ): Promise<string> {
    const url = new URL(authorizationUrl);
    expect(url.origin).toBe(ISSUER);
    const response = await app().inject({
      method: 'GET',
      url: `${url.pathname}${url.search}`,
      headers: { cookie: jar.header() as string },
    });
    expect(response.statusCode, response.body).toBe(302);
    const location = String(response.headers['location']);
    expect(location.startsWith(`${REDIRECT_URI}?`)).toBe(true);
    return location;
  }

  /** The browser's request to the app's callback, with the login cookie `setCookie` set. */
  function callbackRequest(location: string, setCookie: string): Request {
    return new Request(location, {
      headers: { cookie: setCookie.split(';')[0] as string },
    });
  }

  it('signs in with a confidential client that authenticates with a secret', async () => {
    const { fetch, requests } = fetchThrough(app());
    const client = sdk.createClient({
      issuer: ISSUER,
      clientId: SECRET_CLIENT_ID,
      redirectUri: REDIRECT_URI,
      scopes: SCOPES,
      clientAuthentication: {
        method: 'client_secret_basic',
        clientSecret: SECRET_CLIENT_SECRET,
      },
      fetch,
    });
    const jar = await signInWithPassword(app(), EMAIL);

    const started = await client.login.start(
      new Request('https://app.example.com/login?returnTo=%2Fnotes')
    );
    const location = await authorizeInBrowser(started.url, jar);
    // The server names itself on the redirect (RFC 9207), and the SDK checks it.
    expect(new URL(location).searchParams.get('iss')).toBe(ISSUER);

    const result = await client.login.callback(
      callbackRequest(location, started.cookie)
    );
    expect(result.returnTo).toBe('/notes');
    expect(result.tokens.accessToken.length).toBeGreaterThan(0);
    expect(result.claims).toMatchObject({
      iss: ISSUER,
      sub: userId,
      aud: SECRET_CLIENT_ID,
    });
    expect(result.claims?.['nonce']).toBe(
      new URL(started.url).searchParams.get('nonce')
    );
    expect(typeof result.sid).toBe('string');
    expect(requests.get('/oauth/token')).toBe(1);
    expect(requests.get('/.well-known/openid-configuration')).toBe(1);

    // The pending login is used up: the same redirect cannot sign in again.
    await expect(
      client.login.callback(callbackRequest(location, started.cookie))
    ).rejects.toMatchObject({ code: 'login_not_found' });
    expect(requests.get('/oauth/token')).toBe(1);
  });

  it('signs in with a client that authenticates with private_key_jwt', async () => {
    const { fetch, requests } = fetchThrough(app());
    const client = sdk.createClient({
      issuer: ISSUER,
      clientId: KEY_CLIENT_ID,
      redirectUri: REDIRECT_URI,
      scopes: SCOPES,
      clientAuthentication: {
        method: 'private_key_jwt',
        privateKey: key.privateKey,
        algorithm: 'ES256',
        keyId: key.jwk.kid,
      },
      fetch,
    });
    const jar = await signInWithPassword(app(), EMAIL);

    // Two sign-ins: each assertion has a fresh jti, which the server burns.
    for (const returnTo of ['/first', '/second']) {
      const started = await client.login.start(
        new Request('https://app.example.com/login'),
        {
          returnTo,
        }
      );
      const location = await authorizeInBrowser(started.url, jar);
      const result = await client.login.callback(
        callbackRequest(location, started.cookie)
      );
      expect(result.returnTo).toBe(returnTo);
      expect(result.claims).toMatchObject({
        iss: ISSUER,
        sub: userId,
        aud: KEY_CLIENT_ID,
      });
      expect(typeof result.sid).toBe('string');
    }
    expect(requests.get('/oauth/token')).toBe(2);
  });

  it('refuses a redirect whose iss names another issuer, without redeeming the code', async () => {
    const { fetch, requests } = fetchThrough(app());
    const client = sdk.createClient({
      issuer: ISSUER,
      clientId: SECRET_CLIENT_ID,
      redirectUri: REDIRECT_URI,
      scopes: SCOPES,
      clientAuthentication: {
        method: 'client_secret_basic',
        clientSecret: SECRET_CLIENT_SECRET,
      },
      fetch,
    });
    const jar = await signInWithPassword(app(), EMAIL);
    const started = await client.login.start(
      new Request('https://app.example.com/login')
    );
    const location = new URL(await authorizeInBrowser(started.url, jar));
    location.searchParams.set('iss', 'https://attacker.example.com');
    await expect(
      client.login.callback(callbackRequest(location.href, started.cookie))
    ).rejects.toMatchObject({ code: 'iss_mismatch' });
    expect(requests.get('/oauth/token')).toBeUndefined();
  });
});
