import { spawn } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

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
 * The portal signs in as it does in production, with `@qauth-labs/node`:
 *
 * - `/oauth/authorize` with PKCE, `state` and `nonce` sends a signed-in
 *   browser straight back with a code (the operator's administrative consent:
 *   no consent screen), and the code is redeemed with a client assertion;
 * - the token carries the system client, the developer API's audience and
 *   both developer scopes, and the management API takes it
 *   (`assertManagementToken`, then the developer scope it needs);
 * - the code starts a refresh family, and a due access token is refreshed;
 * - sign-out revokes the refresh token at `/oauth/revoke` with a client
 *   assertion, the end-session URL ends the browser's session at once, and
 *   the next sign-in asks for a password.
 *
 * The SDK is loaded by its package entry point at run time, as an app loads
 * it, and reaches the auth server through `inject`. Locally the suite skips
 * when no Docker daemon is reachable; on CI it fails (`requireDockerOrSkip`).
 */

const AUTH_SERVER = path.resolve(process.cwd(), 'apps/auth-server');
const TSX_CLI = createRequire(path.join(AUTH_SERVER, 'package.json')).resolve('tsx/cli');

/** The harness realm's issuer (`JWT_ISSUER` of `baseEnvironment`). */
const ISSUER = 'https://auth.example.com';
const PORTAL = 'https://portal.example.com';
const PORTAL_CALLBACK = `${PORTAL}/auth/callback`;
const PORTAL_SIGNED_OUT = `${PORTAL}/login`;
const SCOPES = ['openid', 'email', 'qauth:developer:read', 'qauth:developer:write'];
const DEVELOPER_AUDIENCE = 'urn:qauth:aud:developer:v1-rc.0';
const EMAIL = 'portal-redirect@example.test';

type Fetch = (input: string | URL, init?: RequestInit) => Promise<Response>;

/** The part of a session store this suite drives. */
type SessionStore = Record<string, (...args: never[]) => unknown>;

/** The part of the SDK's root entry this suite drives. */
interface NodeSdkModule {
  readonly createClient: (config: Record<string, unknown>) => SdkClient;
  readonly createSessionManager: (options: Record<string, unknown>) => SdkSessions;
  readonly createMemorySessionStore: () => SessionStore;
}

interface LoginResult {
  readonly tokens: {
    readonly accessToken: string;
    readonly refreshToken?: string;
    readonly idToken?: string;
    readonly scope?: string;
  };
}

interface SdkClient {
  readonly login: {
    start(request: Request): Promise<{ readonly url: string; readonly cookie: string }>;
    callback(request: Request): Promise<LoginResult>;
  };
  refresh(refreshToken: string): Promise<{ readonly accessToken: string }>;
}

interface SdkSession {
  readonly id: string;
}

interface SdkSessions {
  create(login: LoginResult): Promise<{ readonly session: SdkSession; readonly cookie: string }>;
  load(id: string): Promise<SdkSession | undefined>;
  getAccessToken(session: SdkSession | string): Promise<string>;
  logout(
    session: SdkSession,
    options?: Record<string, string>
  ): Promise<{ readonly url?: string; readonly revoked: boolean }>;
}

const SDK_ROOT = path.resolve(__dirname, '../../../../libs/sdk/node/src');

/** The SDK's root entry (`exports["."]` of its package.json). */
async function loadNodeSdk(): Promise<NodeSdkModule> {
  const entry = pathToFileURL(path.resolve(SDK_ROOT, 'index.ts')).href;
  return (await import(/* @vite-ignore */ entry)) as NodeSdkModule;
}

describe("the developer portal's redirect sign-in as the system client (#710, real containers)", () => {
  let infra: E2eInfrastructure | undefined;
  let booted: BootedAuthServer | undefined;
  let sdk: NodeSdkModule;
  let portalKey: JWK;
  let userId: string;
  let dockerUp = false;

  beforeAll(async () => {
    dockerUp = await requireDockerOrSkip();
    if (!dockerUp) return;
    infra = await startE2eInfrastructure();
    booted = await bootAuthServer(baseEnvironment(infra, await generateJwtPem()));
    sdk = await loadNodeSdk();

    // The portal's key: the operator gives the realm its public half.
    const { privateKey, publicKey } = await generateKeyPair('ES256', { extractable: true });
    const kid = 'developer-portal-key';
    portalKey = { ...(await exportJWK(privateKey)), alg: 'ES256', kid };
    const publicJwk = { ...(await exportJWK(publicKey)), alg: 'ES256', kid };
    const seeded = await runSeed({
      realm: E2E_REALM_NAME,
      system_client: { redirect_uris: [PORTAL_CALLBACK], jwks: { keys: [publicJwk] } },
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
      child.stdout.on('data', (chunk: Buffer) => (stdout += chunk.toString('utf8')));
      child.stderr.on('data', (chunk: Buffer) => (stderr += chunk.toString('utf8')));
      const code = await new Promise<number | null>((resolve, reject) => {
        child.on('error', reject);
        child.on('close', resolve);
      });
      return { code, stdout, stderr };
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  }

  /** The SDK's `fetch`: a request under the issuer, answered by the auth server through `inject`. */
  function fetchThrough(server: FastifyInstance): Fetch {
    return async (input, init = {}) => {
      const url = new URL(String(input));
      if (url.origin !== ISSUER) throw new Error(`the SDK fetched ${url.href}`);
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

  /** The portal's client and sessions, as `apps/developer-portal/src/server/portal-auth.ts` makes them. */
  function portal(store: SessionStore = sdk.createMemorySessionStore()) {
    const fetch = fetchThrough(app());
    const client = sdk.createClient({
      issuer: ISSUER,
      clientId: 'system',
      redirectUri: PORTAL_CALLBACK,
      scopes: SCOPES,
      clientAuthentication: { method: 'private_key_jwt', privateKey: portalKey },
      fetch,
    });
    const sessions = sdk.createSessionManager({ client, store, fetch });
    return { client, sessions, store };
  }

  /** `/oauth/authorize` in the browser whose cookies `jar` holds: where the server sends it. */
  async function authorize(authorizationUrl: string, jar: CookieJar): Promise<string> {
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

  /** A whole sign-in of the portal in the browser `jar`, and the session it starts. */
  async function signIn(p: ReturnType<typeof portal>, jar: CookieJar) {
    const started = await p.client.login.start(new Request(`${PORTAL}/auth/login`));
    const location = await authorize(started.url, jar);
    // The operator's administrative consent: no consent screen.
    expect(location.startsWith(`${PORTAL_CALLBACK}?`), location).toBe(true);
    const login = await p.client.login.callback(
      new Request(location, { headers: { cookie: started.cookie.split(';')[0] as string } })
    );
    const { session } = await p.sessions.create(login);
    return { login, session };
  }

  /** A call of the management API with `token`. */
  function manage(url: string, token: string) {
    return app().inject({ method: 'GET', url, headers: { authorization: `Bearer ${token}` } });
  }

  /** Make the stored access token due, as if its life had run out. */
  async function makeDue(store: SessionStore, id: string): Promise<void> {
    const get = store['get'] as (id: string) => Promise<Record<string, unknown> | undefined>;
    const replace = store['replace'] as (
      id: string,
      record: unknown,
      ttl: number
    ) => Promise<boolean>;
    const record = await get(id);
    if (record === undefined) throw new Error('no session record');
    const tokens = record['tokens'] as Record<string, unknown>;
    const now = Math.floor(Date.now() / 1000);
    expect(await replace(id, { ...record, tokens: { ...tokens, expiresAt: now - 1 } }, 3600)).toBe(
      true
    );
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

  it('signs in through /oauth/authorize, and the management API takes the token (assertManagementToken)', async () => {
    const p = portal();
    const jar = await signInWithPassword(app(), EMAIL);
    const { login, session } = await signIn(p, jar);

    const token = await p.sessions.getAccessToken(session);
    const claims = decodeJwt(token);
    expect(claims['client_id']).toBe('system');
    expect(claims['sub']).toBe(userId);
    expect([claims['aud']].flat()).toEqual([DEVELOPER_AUDIENCE]);
    expect(claims['act']).toBeUndefined();
    expect(login.tokens.scope?.split(' ')).toEqual(expect.arrayContaining(SCOPES));

    for (const url of [
      '/developer/v1-rc.0/clients',
      '/developer/v1-rc.0/consents',
      '/api/clients',
    ]) {
      const listed = await manage(url, token);
      expect(listed.statusCode, `${url}: ${listed.body}`).toBe(200);
    }
    const userinfo = await manage('/oauth/userinfo', token);
    expect(userinfo.statusCode, userinfo.body).toBe(200);
    expect(userinfo.json()).toMatchObject({ sub: userId });
  }, 60_000);

  it('the code starts a refresh family, and a due access token is refreshed on the server', async () => {
    const p = portal();
    const jar = await signInWithPassword(app(), EMAIL);
    const { login, session } = await signIn(p, jar);
    expect(login.tokens.refreshToken).toEqual(expect.any(String));

    await makeDue(p.store, session.id);
    const refreshed = await p.sessions.getAccessToken(session);
    expect(refreshed).not.toBe(login.tokens.accessToken);
    expect(decodeJwt(refreshed)['client_id']).toBe('system');
    const listed = await manage('/developer/v1-rc.0/clients', refreshed);
    expect(listed.statusCode, listed.body).toBe(200);
  }, 60_000);

  it('sign-out revokes the refresh token, ends the browser session, and the next sign-in asks for a password', async () => {
    const p = portal();
    const jar = await signInWithPassword(app(), EMAIL);
    const { login, session } = await signIn(p, jar);

    const result = await p.sessions.logout(session, { postLogoutRedirectUri: PORTAL_SIGNED_OUT });
    expect(result.revoked).toBe(true);
    expect(await p.sessions.load(session.id)).toBeUndefined();
    await expect(p.client.refresh(login.tokens.refreshToken as string)).rejects.toMatchObject({
      code: 'invalid_grant',
    });

    // The browser follows the end-session URL: the hint names its session,
    // which ends at once, and it goes back to the portal's sign-in page.
    const url = new URL(result.url as string);
    expect(`${url.origin}${url.pathname}`).toBe(`${ISSUER}/oauth/end-session`);
    expect(url.searchParams.get('id_token_hint')).toBe(login.tokens.idToken);
    expect(url.searchParams.get('client_id')).toBe('system');
    const ended = await app().inject({
      method: 'GET',
      url: `${url.pathname}${url.search}`,
      headers: { cookie: jar.header() as string },
    });
    expect(ended.statusCode, ended.body).toBe(303);
    expect(String(ended.headers['location']).startsWith(PORTAL_SIGNED_OUT)).toBe(true);

    // Signing in again, in the same browser, goes through the password page.
    const started = await p.client.login.start(new Request(`${PORTAL}/auth/login`));
    const next = await authorize(started.url, jar);
    expect(next.startsWith(PORTAL_CALLBACK), next).toBe(false);
    expect(next).toContain('/ui/login?return_to=');
  }, 60_000);
});
