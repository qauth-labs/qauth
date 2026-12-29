import { spawn } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

import {
  CEREMONY_PAGE_PREFIX,
  stepUrn,
} from '@qauth-labs/shared-interaction-contract';
import { requireDockerOrSkip } from '@qauth-labs/shared-testing';
import type { FastifyInstance } from 'fastify';
import { decodeJwt, exportJWK, generateKeyPair, type JWK } from 'jose';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import {
  baseEnvironment,
  bootAuthServer,
  type BootedAuthServer,
  type CookieJar,
  E2E_REALM_NAME,
  type E2eInfrastructure,
  generateJwtPem,
  readInteractionStep,
  registerPasswordAccount,
  signInWithPassword,
  startE2eInfrastructure,
} from '../testing/e2e-harness';

/**
 * THE DEVELOPER PORTAL'S REDIRECT SIGN-IN AGAINST A RUNNING AUTH SERVER
 * (#710; ADR-017 phase F0 and Decision 12, ADR-019 Decision 3), on real
 * Postgres and Redis.
 *
 * The operator provisions the system client through the seed manifest's
 * `system_client` section, as the migration runner does: a `private_key_jwt`
 * `web_redirect` row with the portal's callback, scopes and sign-out page.
 * The portal's own sign-in code (`apps/developer-portal/src/server/
 * portal-auth.ts`) answers its three routes here, as its server does:
 *
 * - `GET /auth/login` sends the browser to `/oauth/authorize` with PKCE,
 *   `state` and `nonce`; a signed-in browser comes straight back with a code
 *   (the operator's administrative consent: no consent screen);
 * - `GET /auth/callback` redeems it with a client assertion and sets a cookie
 *   that holds a session id and no token;
 * - the session's token carries the system client, the developer API's
 *   audience and both developer scopes, and the management API takes it
 *   (`assertManagementToken`, then the developer scope it needs);
 * - the code starts a refresh family, and a due access token is refreshed on
 *   the server;
 * - `POST /auth/logout` revokes the refresh token at `/oauth/revoke` with a
 *   client assertion, clears the cookie and sends the browser to the
 *   end-session endpoint, which ends its session at once, so the next sign-in
 *   asks for a password;
 * - the start-up check takes the provisioned row, and refuses another key,
 *   a client id the realm does not have and a callback the row does not list.
 *
 * The portal's module and the SDK are loaded by path at run time: the path is
 * computed, so no project imports another. They reach the auth server
 * through `inject`. Locally the suite skips when no Docker daemon is
 * reachable; on CI it fails (`requireDockerOrSkip`).
 */

const REPO_ROOT = path.resolve(__dirname, '../../../..');
const AUTH_SERVER = path.join(REPO_ROOT, 'apps/auth-server');
const TSX_CLI = createRequire(path.join(AUTH_SERVER, 'package.json')).resolve(
  'tsx/cli'
);

/** The harness realm's issuer (`JWT_ISSUER` of `baseEnvironment`). */
const ISSUER = 'https://auth.example.com';
const PORTAL = 'https://portal.example.com';
const PORTAL_CALLBACK = `${PORTAL}/auth/callback`;
const PORTAL_SIGNED_OUT = `${PORTAL}/login`;
const SCOPES = [
  'openid',
  'email',
  'qauth:developer:read',
  'qauth:developer:write',
];
const DEVELOPER_AUDIENCE = 'urn:qauth:aud:developer:v1-rc.1';
const SESSION_COOKIE = '__Host-qauth_portal_session';
const LOGIN_COOKIE = '__Host-qauth-login';
const EMAIL = 'portal-redirect@example.test';

type Fetch = (input: string | URL, init?: RequestInit) => Promise<Response>;

/** The part of a session store this suite drives. */
type SessionStore = Record<string, (...args: never[]) => unknown>;

/** The part of the SDK's root entry this suite drives. */
interface NodeSdkModule {
  readonly createClient: (config: Record<string, unknown>) => {
    refresh(refreshToken: string): Promise<{ readonly accessToken: string }>;
  };
  readonly createMemorySessionStore: () => SessionStore;
}

type ClientRowCheck =
  | { readonly status: 'ok' }
  | { readonly status: 'refused' | 'unavailable'; readonly reason: string };

/** The part of the portal's `portal-auth.ts` this suite drives. */
interface PortalAuthModule {
  readonly createPortalAuth: (options: Record<string, unknown>) => {
    login(request: Request): Promise<Response>;
    callback(request: Request): Promise<Response>;
    logout(request: Request): Promise<Response>;
    accessToken(request: Request): Promise<string | undefined>;
    checkClientRow(): Promise<ClientRowCheck>;
  };
}

/** A module of the repository, by its path from the root. */
async function loadByPath<T>(relative: string): Promise<T> {
  return (await import(
    /* @vite-ignore */ pathToFileURL(path.join(REPO_ROOT, relative)).href
  )) as T;
}

/** The value of cookie `name` that `response` sets, or `undefined`. */
function setCookieValue(response: Response, name: string): string | undefined {
  for (const cookie of response.headers.getSetCookie()) {
    const pair = cookie.split(';')[0] ?? '';
    const at = pair.indexOf('=');
    if (at > 0 && pair.slice(0, at) === name) return pair.slice(at + 1);
  }
  return undefined;
}

describe("the developer portal's redirect sign-in as the system client (#710, real containers)", () => {
  let infra: E2eInfrastructure | undefined;
  let booted: BootedAuthServer | undefined;
  let sdk: NodeSdkModule;
  let portalAuth: PortalAuthModule;
  let portalKey: JWK;
  let userId: string;
  let dockerUp = false;

  beforeAll(async () => {
    dockerUp = await requireDockerOrSkip();
    if (!dockerUp) return;
    infra = await startE2eInfrastructure();
    booted = await bootAuthServer(
      baseEnvironment(infra, await generateJwtPem())
    );
    sdk = await loadByPath<NodeSdkModule>('libs/sdk/node/src/index.ts');
    portalAuth = await loadByPath<PortalAuthModule>(
      'apps/developer-portal/src/server/portal-auth.ts'
    );

    // The portal's key: the operator gives the realm its public half.
    portalKey = await clientKey('developer-portal-key');
    const publicJwk = { ...portalKey, d: undefined };
    const seeded = await runSeed({
      realm: E2E_REALM_NAME,
      system_client: {
        redirect_uris: [PORTAL_CALLBACK],
        jwks: { keys: [publicJwk] },
      },
    });
    expect(seeded.code, `${seeded.stdout}\n${seeded.stderr}`).toBe(0);
    userId = await registerPasswordAccount(booted.app, EMAIL);
  }, 240_000);

  afterAll(async () => {
    await booted?.close();
    await infra?.teardown();
  });

  beforeEach((ctx) => {
    if (!dockerUp || !booted) ctx.skip();
  });

  function app(): FastifyInstance {
    if (!booted) throw new Error('server not booted');
    return booted.app;
  }

  /** A new ES256 client key, private part included, as the portal's key file holds it. */
  async function clientKey(kid: string): Promise<JWK> {
    const { privateKey } = await generateKeyPair('ES256', {
      extractable: true,
    });
    return { ...(await exportJWK(privateKey)), alg: 'ES256', kid };
  }

  /** Run the seed script as an operator runs it, against the suite's database. */
  async function runSeed(
    manifest: Record<string, unknown>
  ): Promise<{ code: number | null; stdout: string; stderr: string }> {
    if (!infra) throw new Error('infrastructure not started');
    const dir = mkdtempSync(path.join(tmpdir(), 'qauth-seed-'));
    const file = path.join(dir, 'manifest.json');
    writeFileSync(file, JSON.stringify(manifest));
    try {
      const child = spawn(
        process.execPath,
        [TSX_CLI, 'src/seed-oauth-clients.ts', `--manifest=${file}`],
        {
          cwd: AUTH_SERVER,
          env: {
            PATH: process.env['PATH'] ?? '',
            DATABASE_URL: infra.postgres.connectionString,
          },
          stdio: ['ignore', 'pipe', 'pipe'],
        }
      );
      let stdout = '';
      let stderr = '';
      child.stdout.on(
        'data',
        (chunk: Buffer) => (stdout += chunk.toString('utf8'))
      );
      child.stderr.on(
        'data',
        (chunk: Buffer) => (stderr += chunk.toString('utf8'))
      );
      const code = await new Promise<number | null>((resolve, reject) => {
        child.on('error', reject);
        child.on('close', resolve);
      });
      return { code, stdout, stderr };
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  }

  /** What the portal's server fetches with: a request under the issuer, answered through `inject`. */
  function fetchThrough(server: FastifyInstance): Fetch {
    return async (input, init = {}) => {
      const url = new URL(String(input));
      if (url.origin !== ISSUER)
        throw new Error(`the portal fetched ${url.href}`);
      const method = (init.method ?? 'GET').toUpperCase();
      const response = await server.inject({
        method: method === 'POST' ? 'POST' : 'GET',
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
      return new Response(
        response.statusCode === 204 || response.statusCode === 304
          ? null
          : new Uint8Array(response.rawPayload),
        { status: response.statusCode, headers }
      );
    };
  }

  /** The portal's sign-in, as its server makes it from its settings. */
  function portal(
    options: { key?: JWK; clientId?: string; publicOrigin?: string } = {}
  ) {
    const store = sdk.createMemorySessionStore();
    const auth = portalAuth.createPortalAuth({
      settings: {
        issuer: ISSUER,
        clientId: options.clientId ?? 'system',
        clientKey: options.key ?? portalKey,
        publicOrigin: options.publicOrigin ?? PORTAL,
      },
      fetch: fetchThrough(app()),
      store,
      clientAddress: () => '203.0.113.10',
      log: () => undefined,
    });
    return { auth, store };
  }

  /** `/oauth/authorize` in the browser whose cookies `jar` holds: where the server sends it. */
  async function authorize(
    authorizationUrl: string,
    jar: CookieJar
  ): Promise<string> {
    const url = new URL(authorizationUrl);
    expect(`${url.origin}${url.pathname}`).toBe(`${ISSUER}/oauth/authorize`);
    const response = await app().inject({
      method: 'GET',
      url: `${url.pathname}${url.search}`,
      headers: { cookie: jar.header() as string },
    });
    expect(response.statusCode, response.body).toBe(302);
    return String(response.headers['location']);
  }

  /** A whole sign-in through the portal's routes in the browser `jar`: its session id. */
  async function signIn(
    p: ReturnType<typeof portal>,
    jar: CookieJar
  ): Promise<string> {
    const started = await p.auth.login(
      new Request(`${PORTAL}/auth/login?returnTo=%2Fclients`)
    );
    expect(started.status).toBe(302);
    const loginCookie = setCookieValue(started, LOGIN_COOKIE);
    expect(loginCookie).toEqual(expect.any(String));
    const authorizationUrl = new URL(started.headers.get('location') as string);
    expect(authorizationUrl.searchParams.get('client_id')).toBe('system');
    expect(authorizationUrl.searchParams.get('redirect_uri')).toBe(
      PORTAL_CALLBACK
    );
    expect(authorizationUrl.searchParams.get('code_challenge_method')).toBe(
      'S256'
    );
    expect(authorizationUrl.searchParams.get('nonce')).toEqual(
      expect.any(String)
    );
    expect(authorizationUrl.searchParams.get('resource')).toBeNull();

    const location = await authorize(authorizationUrl.href, jar);
    // The operator's administrative consent: no consent screen.
    expect(location.startsWith(`${PORTAL_CALLBACK}?`), location).toBe(true);
    const back = await p.auth.callback(
      new Request(location, {
        headers: { cookie: `${LOGIN_COOKIE}=${loginCookie}` },
      })
    );
    expect(back.status).toBe(303);
    expect(back.headers.get('location')).toBe('/clients');
    expect(await back.text()).toBe('');
    const sessionId = setCookieValue(back, SESSION_COOKIE);
    // A session id, and nothing else: no token in the cookie.
    expect(sessionId).toMatch(/^[A-Za-z0-9_-]{43}$/);
    return sessionId as string;
  }

  /** A request of the browser that holds session `id`. */
  function withSession(
    url: string,
    id: string,
    init: RequestInit = {}
  ): Request {
    const headers = new Headers(init.headers);
    headers.set('cookie', `${SESSION_COOKIE}=${id}`);
    return new Request(url, { ...init, headers });
  }

  /** A call of the management API with `token`. */
  function manage(url: string, token: string) {
    return app().inject({
      method: 'GET',
      url,
      headers: { authorization: `Bearer ${token}` },
    });
  }

  /** The session record's tokens, as the portal's store holds them. */
  async function storedTokens(
    store: SessionStore,
    id: string
  ): Promise<Record<string, unknown>> {
    const get = store['get'] as (
      id: string
    ) => Promise<Record<string, unknown> | undefined>;
    const record = await get(id);
    if (record === undefined) throw new Error('no session record');
    return record['tokens'] as Record<string, unknown>;
  }

  /** Make the stored access token due, as if its life had run out. */
  async function makeDue(store: SessionStore, id: string): Promise<void> {
    const get = store['get'] as (
      id: string
    ) => Promise<Record<string, unknown> | undefined>;
    const replace = store['replace'] as (
      id: string,
      record: unknown,
      ttl: number
    ) => Promise<boolean>;
    const record = await get(id);
    if (record === undefined) throw new Error('no session record');
    const tokens = record['tokens'] as Record<string, unknown>;
    const now = Math.floor(Date.now() / 1000);
    expect(
      await replace(
        id,
        { ...record, tokens: { ...tokens, expiresAt: now - 1 } },
        3600
      )
    ).toBe(true);
  }

  it('the provisioned row is the web_redirect private_key_jwt client the portal signs in as', async () => {
    const { rows } = await app().dbPool.query<Record<string, unknown>>(
      `SELECT token_endpoint_auth_method, first_party_profile, redirect_uris,
              post_logout_redirect_uris, scopes, audience
         FROM oauth_clients WHERE client_id = 'system'`
    );
    expect(rows).toEqual([
      {
        token_endpoint_auth_method: 'private_key_jwt',
        first_party_profile: 'web_redirect',
        redirect_uris: [PORTAL_CALLBACK],
        post_logout_redirect_uris: [PORTAL_SIGNED_OUT],
        scopes: SCOPES,
        audience: [DEVELOPER_AUDIENCE],
      },
    ]);
  });

  it('the start-up check takes the provisioned row, and refuses another key and an unknown client', async () => {
    expect(await portal().auth.checkClientRow()).toEqual({ status: 'ok' });
    const refused = { status: 'refused', reason: expect.any(String) };
    expect(
      await portal({
        key: await clientKey('another-key'),
      }).auth.checkClientRow()
    ).toEqual(refused);
    expect(
      await portal({ clientId: 'no-such-client' }).auth.checkClientRow()
    ).toEqual(refused);
    // A PORTAL_URL whose callback the row does not list.
    expect(
      await portal({
        publicOrigin: 'https://elsewhere.example.com',
      }).auth.checkClientRow()
    ).toEqual(refused);
  }, 60_000);

  it("signs in through /oauth/authorize, and the management API takes the session's token", async () => {
    const p = portal();
    const jar = await signInWithPassword(app(), EMAIL);
    const id = await signIn(p, jar);

    const token = await p.auth.accessToken(
      withSession(`${PORTAL}/dashboard`, id)
    );
    expect(token).toEqual(expect.any(String));
    const claims = decodeJwt(token as string);
    expect(claims['client_id']).toBe('system');
    expect(claims['sub']).toBe(userId);
    expect([claims['aud']].flat()).toEqual([DEVELOPER_AUDIENCE]);
    expect(claims['act']).toBeUndefined();
    const stored = await storedTokens(p.store, id);
    expect(String(stored['scope']).split(' ')).toEqual(
      expect.arrayContaining(SCOPES)
    );

    // assertManagementToken, then the developer scope each operation needs.
    for (const url of ['/developer/v1-rc.1/clients', '/api/clients']) {
      const listed = await manage(url, token as string);
      expect(listed.statusCode, `${url}: ${listed.body}`).toBe(200);
    }
    const userinfo = await manage('/oauth/userinfo', token as string);
    expect(userinfo.statusCode, userinfo.body).toBe(200);
    expect(userinfo.json()).toMatchObject({ sub: userId });
  }, 60_000);

  it('the code starts a refresh family, and a due access token is refreshed on the server', async () => {
    const p = portal();
    const jar = await signInWithPassword(app(), EMAIL);
    const id = await signIn(p, jar);
    const first = await storedTokens(p.store, id);
    expect(first['refreshToken']).toEqual(expect.any(String));

    await makeDue(p.store, id);
    const refreshed = await p.auth.accessToken(
      withSession(`${PORTAL}/clients`, id)
    );
    expect(refreshed).toEqual(expect.any(String));
    expect(refreshed).not.toBe(first['accessToken']);
    expect(decodeJwt(refreshed as string)['client_id']).toBe('system');
    const listed = await manage(
      '/developer/v1-rc.1/clients',
      refreshed as string
    );
    expect(listed.statusCode, listed.body).toBe(200);
  }, 60_000);

  it('sign-out revokes the refresh token, ends the browser session, and the next sign-in asks for a password', async () => {
    const p = portal();
    const jar = await signInWithPassword(app(), EMAIL);
    const id = await signIn(p, jar);
    const { refreshToken, idToken } = (await storedTokens(p.store, id)) as {
      refreshToken: string;
      idToken: string;
    };

    // Another site cannot sign the developer out.
    const crossSite = await p.auth.logout(
      withSession(`${PORTAL}/auth/logout`, id, {
        method: 'POST',
        headers: { 'sec-fetch-site': 'cross-site' },
      })
    );
    expect(crossSite.status).toBe(403);

    const out = await p.auth.logout(
      withSession(`${PORTAL}/auth/logout`, id, {
        method: 'POST',
        headers: { 'sec-fetch-site': 'same-origin' },
      })
    );
    expect(out.status).toBe(303);
    expect(setCookieValue(out, SESSION_COOKIE)).toBe('');
    expect(
      await p.auth.accessToken(withSession(`${PORTAL}/clients`, id))
    ).toBeUndefined();
    // The refresh token was revoked at the realm: it refreshes nothing.
    const client = sdk.createClient({
      issuer: ISSUER,
      clientId: 'system',
      redirectUri: PORTAL_CALLBACK,
      scopes: SCOPES,
      clientAuthentication: {
        method: 'private_key_jwt',
        privateKey: portalKey,
      },
      fetch: fetchThrough(app()),
    });
    await expect(client.refresh(refreshToken)).rejects.toMatchObject({
      code: 'invalid_grant',
    });

    // The browser follows the end-session URL: the hint names its session,
    // which ends at once, and it goes back to the portal's sign-in page.
    const url = new URL(out.headers.get('location') as string);
    expect(`${url.origin}${url.pathname}`).toBe(`${ISSUER}/oauth/end-session`);
    expect(url.searchParams.get('id_token_hint')).toBe(idToken);
    expect(url.searchParams.get('client_id')).toBe('system');
    expect(url.searchParams.get('post_logout_redirect_uri')).toBe(
      PORTAL_SIGNED_OUT
    );
    const ended = await app().inject({
      method: 'GET',
      url: `${url.pathname}${url.search}`,
      headers: { cookie: jar.header() as string },
    });
    expect(ended.statusCode, ended.body).toBe(303);
    expect(
      String(ended.headers['location']).startsWith(PORTAL_SIGNED_OUT)
    ).toBe(true);

    // Signing in again, in the same browser, goes through the sign-in.
    const started = await p.auth.login(new Request(`${PORTAL}/auth/login`));
    const next = await authorize(
      started.headers.get('location') as string,
      jar
    );
    expect(next.startsWith(PORTAL_CALLBACK), next).toBe(false);
    expect(next.startsWith(CEREMONY_PAGE_PREFIX), next).toBe(true);
    const { step } = await readInteractionStep(
      app(),
      next.slice(CEREMONY_PAGE_PREFIX.length)
    );
    expect(step).toBe(stepUrn('identifier'));
  }, 60_000);
});
