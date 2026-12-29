import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

import {
  createFixtureNetwork,
  type EgressTransport,
  type FixtureNetwork,
  type FixtureServer,
} from '@qauth-labs/fastify-plugin-ssf/src/testing/egress-network';
import { requireDockerOrSkip } from '@qauth-labs/shared-testing';
import type { FastifyInstance } from 'fastify';
import {
  decodeJwt,
  decodeProtectedHeader,
  generateKeyPair,
  SignJWT,
} from 'jose';
import {
  afterAll,
  beforeAll,
  beforeEach,
  describe,
  expect,
  it,
  vi,
} from 'vitest';

import {
  allowConsentStep,
  baseEnvironment,
  bootAuthServer,
  type BootedAuthServer,
  type CookieJar,
  E2E_REALM_NAME,
  type E2eInfrastructure,
  generateJwtPem,
  leadsToCeremonyPage,
  registerPasswordAccount,
  signInWithPassword,
  startE2eInfrastructure,
} from '../testing/e2e-harness';

/**
 * `@qauth-labs/node` SESSIONS AGAINST A RUNNING AUTH SERVER (#676), on real
 * Postgres and Redis, with the SDK's Redis session store on the server's own
 * Redis.
 *
 * - A session whose access token is due is refreshed at `/oauth/token`, the
 *   rotated refresh token replaces the old one, and the session calls
 *   `/oauth/userinfo` with the new token.
 * - Logout revokes the refresh token at `/oauth/revoke`, so the next refresh
 *   fails, and the end-session URL carries the ID token as `id_token_hint`,
 *   which the server accepts.
 * - When the user's QAuth session ends, the logout token the delivery role
 *   POSTs to the client's back-channel logout URI ends the matching SDK
 *   session by `sid`; a forged one is refused.
 * - An agent's token exchange returns a narrowed token, and `invalid_target`
 *   as a typed error.
 * - With DPoP, the tokens are bound to the session's key and refreshed with a
 *   proof under it.
 * - The Redis store passes the same contract as the memory store.
 *
 * The SDK is loaded by its package entry point at run time, as an app loads
 * it (the auth server never imports an SDK), and reaches the auth server
 * through `inject`. The receiver of logout tokens is a local server behind
 * the egress client's network edges, as in the back-channel logout suite.
 *
 * Locally the suite skips when no Docker daemon is reachable; on CI it fails
 * (`requireDockerOrSkip`).
 */

const network = vi.hoisted(() => ({
  current: undefined as EgressTransport | undefined,
}));

vi.mock(
  '../../../../libs/server/egress/src/lib/transport',
  async (importOriginal) => {
    const actual = await importOriginal<Record<string, unknown>>();
    const current = (): EgressTransport => {
      if (network.current === undefined) throw new Error('no fixture network');
      return network.current;
    };
    return {
      ...actual,
      NODE_TRANSPORT: {
        resolveHost: (...args: Parameters<EgressTransport['resolveHost']>) =>
          current().resolveHost(...args),
        exchange: (...args: Parameters<EgressTransport['exchange']>) =>
          current().exchange(...args),
      },
    };
  }
);

/** The harness realm's issuer (`JWT_ISSUER` of `baseEnvironment`). */
const ISSUER = 'https://auth.example.com';
const REDIRECT_URI = 'https://app.example.com/callback';
const RETURN_URI = 'https://app.example.com/signed-out';
const SCOPES = ['openid', 'email'];
const WEB_CLIENT_ID = 'node-sdk-session-web';
const WEB_CLIENT_SECRET = 'node-sdk-session-web-secret-of-sufficient-length';
const AGENT_CLIENT_ID = 'node-sdk-session-agent';
const AGENT_CLIENT_SECRET =
  'node-sdk-session-agent-secret-of-sufficient-length';
const DPOP_CLIENT_ID = 'node-sdk-session-dpop';
const DPOP_CLIENT_SECRET = 'node-sdk-session-dpop-secret-of-sufficient-length';
const EMAIL = 'node-sdk-session@example.test';
const TOKEN_EXCHANGE = 'urn:ietf:params:oauth:grant-type:token-exchange';
const ACCESS_TOKEN_TYPE = 'urn:ietf:params:oauth:token-type:access_token';
/** The receiver's public address, which the fixture DNS hands out for its host. */
const RECEIVER_ADDRESS = '93.184.215.14';
const BACKCHANNEL_URI = 'https://rp.egress.test/backchannel';

type Fetch = (input: string | URL, init?: RequestInit) => Promise<Response>;

/** The part of a session store this suite drives. */
type SessionStore = Record<string, (...args: never[]) => unknown>;

/** The part of the SDK's root entry this suite drives. */
interface NodeSdkModule {
  readonly createClient: (config: Record<string, unknown>) => SdkClient;
  readonly createSessionManager: (
    options: Record<string, unknown>
  ) => SdkSessions;
  readonly createRedisSessionStore: (
    client: unknown,
    options?: { readonly keyPrefix?: string }
  ) => SessionStore;
}

interface LoginResult {
  readonly tokens: {
    readonly accessToken: string;
    readonly tokenType: string;
    readonly refreshToken?: string;
    readonly idToken?: string;
  };
  readonly sid?: string;
  readonly dpopKey?: { readonly publicJwk: Record<string, unknown> };
}

interface SdkClient {
  readonly login: {
    start(
      request: Request
    ): Promise<{ readonly url: string; readonly cookie: string }>;
    callback(request: Request): Promise<LoginResult>;
  };
  refresh(refreshToken: string): Promise<{ readonly accessToken: string }>;
}

interface SdkSession {
  readonly id: string;
  readonly sid?: string;
  fetch(input: string, init?: RequestInit): Promise<Response>;
}

interface SdkSessions {
  create(
    login: LoginResult
  ): Promise<{ readonly session: SdkSession; readonly cookie: string }>;
  load(id: string): Promise<SdkSession | undefined>;
  getAccessToken(session: SdkSession | string): Promise<string>;
  logout(
    session: SdkSession,
    options?: Record<string, string>
  ): Promise<{ readonly url?: string; readonly revoked: boolean }>;
  backchannelLogout(request: Request): Promise<Response>;
  verifyLogoutToken(token: string): Promise<Record<string, unknown>>;
  exchangeToken(
    session: SdkSession,
    request?: Record<string, unknown>
  ): Promise<{
    readonly accessToken: string;
    readonly issuedTokenType: string;
    readonly scope?: string;
  }>;
}

/** The checks every session store passes (`libs/sdk/node/src/testing/session-store-contract.ts`). */
interface ContractModule {
  readonly sessionStoreContract: readonly {
    readonly name: string;
    run(context: {
      makeStore(): unknown;
      elapse(ms: number): Promise<void>;
    }): Promise<void>;
  }[];
}

const SDK_ROOT = resolve(__dirname, '../../../../libs/sdk/node/src');

/** The SDK's root entry (`exports["."]` of its package.json). */
async function loadNodeSdk(): Promise<NodeSdkModule> {
  const entry = pathToFileURL(resolve(SDK_ROOT, 'index.ts')).href;
  return (await import(/* @vite-ignore */ entry)) as NodeSdkModule;
}

/** The session store contract the SDK's unit tests run on the memory store. */
async function loadContract(): Promise<ContractModule> {
  const entry = pathToFileURL(
    resolve(SDK_ROOT, 'testing/session-store-contract.ts')
  ).href;
  return (await import(/* @vite-ignore */ entry)) as ContractModule;
}

describe('@qauth-labs/node sessions (#676, real containers)', () => {
  let infra: E2eInfrastructure | undefined;
  let booted: BootedAuthServer | undefined;
  let net: FixtureNetwork | undefined;
  let receiver: FixtureServer;
  let sdk: NodeSdkModule;
  let contract: ContractModule;
  let userId: string;
  let realmId: string;
  let dockerUp = false;
  let prefixes = 0;

  beforeAll(async () => {
    dockerUp = await requireDockerOrSkip();
    if (!dockerUp) return;
    infra = await startE2eInfrastructure();
    net = await createFixtureNetwork();
    receiver = await net.serve(RECEIVER_ADDRESS, (_req, _body, res) => {
      res.writeHead(200);
      res.end();
    });
    net.dns.set('rp.egress.test', [RECEIVER_ADDRESS]);
    network.current = net.transport;
    booted = await bootAuthServer({
      ...baseEnvironment(infra, await generateJwtPem()),
      DPOP_ENABLED: 'true',
      EVENT_DELIVERY_RETRY_INITIAL_DELAY: '1',
      EVENT_DELIVERY_RETRY_MAX_DELAY: '2',
    });
    sdk = await loadNodeSdk();
    contract = await loadContract();
    userId = await registerPasswordAccount(booted.app, EMAIL);
    realmId = await seedClients(booted.app);
  }, 240_000);

  afterAll(async () => {
    await booted?.close();
    await net?.close();
    await infra?.teardown();
  });

  beforeEach((ctx) => {
    if (!dockerUp || !net) {
      ctx.skip();
      return;
    }
    receiver.requests.length = 0;
    network.current = net.transport;
  });

  function app(): FastifyInstance {
    if (!booted) throw new Error('server not booted');
    return booted.app;
  }

  /**
   * A web app with a back-channel logout URI that requires `sid`, an agent
   * that may exchange tokens, and a client whose tokens are DPoP-bound, each
   * with the user's stored consent.
   */
  async function seedClients(server: FastifyInstance): Promise<string> {
    const realm = await server.repositories.realms.findByName(E2E_REALM_NAME);
    if (!realm) throw new Error('default realm missing');
    const web = await server.repositories.oauthClients.create({
      realmId: realm.id,
      clientId: WEB_CLIENT_ID,
      clientSecretHash:
        await server.passwordHasher.hashPassword(WEB_CLIENT_SECRET),
      tokenEndpointAuthMethod: 'client_secret_basic',
      name: 'Node SDK session web app',
      redirectUris: [REDIRECT_URI],
      postLogoutRedirectUris: [RETURN_URI],
      scopes: SCOPES,
      grantTypes: ['authorization_code', 'refresh_token'],
      enabled: true,
      requirePkce: true,
      provisionedByOperator: true,
    });
    await server.dbPool.query(
      `UPDATE oauth_clients
          SET backchannel_logout_uri = $2,
              backchannel_logout_uri_source = 'client',
              backchannel_logout_session_required = true
        WHERE id = $1`,
      [web.id, BACKCHANNEL_URI]
    );
    const agent = await server.repositories.oauthClients.create({
      realmId: realm.id,
      clientId: AGENT_CLIENT_ID,
      clientSecretHash:
        await server.passwordHasher.hashPassword(AGENT_CLIENT_SECRET),
      tokenEndpointAuthMethod: 'client_secret_basic',
      name: 'Node SDK session agent',
      redirectUris: [REDIRECT_URI],
      scopes: SCOPES,
      grantTypes: ['authorization_code', 'refresh_token', TOKEN_EXCHANGE],
      isAgent: true,
      enabled: true,
      requirePkce: true,
    });
    const dpop = await server.repositories.oauthClients.create({
      realmId: realm.id,
      clientId: DPOP_CLIENT_ID,
      clientSecretHash:
        await server.passwordHasher.hashPassword(DPOP_CLIENT_SECRET),
      tokenEndpointAuthMethod: 'client_secret_basic',
      name: 'Node SDK session DPoP app',
      redirectUris: [REDIRECT_URI],
      scopes: SCOPES,
      grantTypes: ['authorization_code', 'refresh_token'],
      dpopBoundAccessTokens: true,
      enabled: true,
      requirePkce: true,
    });
    for (const client of [web, agent, dpop]) {
      await server.repositories.oauthConsents.upsertGrant(
        realm.id,
        userId,
        client.id,
        SCOPES
      );
    }
    return realm.id;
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

  /** A Redis session store on the server's Redis, under a prefix no other test uses. */
  function redisStore(): SessionStore {
    prefixes += 1;
    return sdk.createRedisSessionStore(app().redis, {
      keyPrefix: `{node-sdk-${prefixes}-${Date.now()}}:`,
    });
  }

  function clientOf(
    clientId: string,
    secret: string,
    extra: Record<string, unknown> = {}
  ) {
    return sdk.createClient({
      issuer: ISSUER,
      clientId,
      redirectUri: REDIRECT_URI,
      scopes: SCOPES,
      clientAuthentication: {
        method: 'client_secret_basic',
        clientSecret: secret,
      },
      fetch: fetchThrough(app()),
      ...extra,
    });
  }

  function sessionsOf(
    client: SdkClient,
    store: SessionStore = redisStore()
  ): SdkSessions {
    return sdk.createSessionManager({
      client,
      store,
      fetch: fetchThrough(app()),
    });
  }

  /** `/oauth/authorize` in the browser whose cookies `jar` holds, consent screen allowed: the callback URL. */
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
    let location = String(response.headers['location']);
    // An agent always gets the consent screen (ADR-015 Decision 11).
    if (leadsToCeremonyPage(response)) {
      location = await allowConsentStep(
        app(),
        jar.header() as string,
        response
      );
    }
    expect(location.startsWith(`${REDIRECT_URI}?`), location).toBe(true);
    return location;
  }

  /** A whole sign-in of `client` in the browser `jar`, and the session it starts. */
  async function signIn(
    client: SdkClient,
    sessions: SdkSessions,
    jar: CookieJar
  ) {
    const started = await client.login.start(
      new Request('https://app.example.com/login')
    );
    const location = await authorizeInBrowser(started.url, jar);
    const login = await client.login.callback(
      new Request(location, {
        headers: { cookie: started.cookie.split(';')[0] as string },
      })
    );
    const { session } = await sessions.create(login);
    return { login, session };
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

  async function storedRefreshToken(
    store: SessionStore,
    id: string
  ): Promise<string | undefined> {
    const get = store['get'] as (
      id: string
    ) => Promise<Record<string, unknown> | undefined>;
    const record = await get(id);
    return (record?.['tokens'] as Record<string, string> | undefined)?.[
      'refreshToken'
    ];
  }

  describe('refresh', () => {
    it('refreshes a due session, replaces the old refresh token, and calls the API with the new token', async () => {
      const store = redisStore();
      const client = clientOf(WEB_CLIENT_ID, WEB_CLIENT_SECRET);
      const sessions = sessionsOf(client, store);
      const jar = await signInWithPassword(app(), EMAIL);
      const { login, session } = await signIn(client, sessions, jar);
      const oldRefreshToken = login.tokens.refreshToken as string;
      expect(oldRefreshToken.length).toBeGreaterThan(0);

      await makeDue(store, session.id);
      const tokens = await Promise.all(
        Array.from({ length: 5 }, () => sessions.getAccessToken(session.id))
      );
      expect(new Set(tokens).size).toBe(1);
      expect(tokens[0]).not.toBe(login.tokens.accessToken);
      const newRefreshToken = await storedRefreshToken(store, session.id);
      expect(newRefreshToken).toBeDefined();
      expect(newRefreshToken).not.toBe(oldRefreshToken);

      const userinfo = await session.fetch(`${ISSUER}/oauth/userinfo`);
      expect(userinfo.status, await userinfo.clone().text()).toBe(200);
      expect(await userinfo.json()).toMatchObject({ sub: userId });

      // The old refresh token is spent: the server refuses it.
      await expect(client.refresh(oldRefreshToken)).rejects.toMatchObject({
        code: 'invalid_grant',
      });
    });
  });

  describe('logout', () => {
    it('revokes the refresh token, so the next refresh fails, and hands the server the ID token as a hint', async () => {
      const store = redisStore();
      const client = clientOf(WEB_CLIENT_ID, WEB_CLIENT_SECRET);
      const sessions = sessionsOf(client, store);
      const jar = await signInWithPassword(app(), EMAIL);
      const { login, session } = await signIn(client, sessions, jar);

      const result = await sessions.logout(session, {
        postLogoutRedirectUri: RETURN_URI,
        state: 'node-sdk-logout',
      });

      expect(result.revoked).toBe(true);
      expect(await sessions.load(session.id)).toBeUndefined();
      await expect(
        client.refresh(login.tokens.refreshToken as string)
      ).rejects.toMatchObject({
        code: 'invalid_grant',
      });

      const url = new URL(result.url as string);
      expect(`${url.origin}${url.pathname}`).toBe(
        `${ISSUER}/oauth/end-session`
      );
      expect(url.searchParams.get('id_token_hint')).toBe(login.tokens.idToken);
      expect(url.searchParams.get('client_id')).toBe(WEB_CLIENT_ID);
      // The browser follows it: the server accepts the hint, ends its own
      // session and sends the browser back with state.
      const ended = await app().inject({
        method: 'GET',
        url: `${url.pathname}${url.search}`,
        headers: { cookie: jar.header() as string },
      });
      expect(ended.statusCode, ended.body).toBe(303);
      expect(ended.headers['location']).toBe(
        `${RETURN_URI}?state=node-sdk-logout`
      );
    });
  });

  describe('back-channel logout', () => {
    /** Wait until the fan-out has a back-channel logout position in the realm. */
    async function fanOutStarted(): Promise<void> {
      await vi.waitFor(
        async () => {
          const { rows } = await app().dbPool.query(
            `SELECT 1 FROM event_delivery_positions
              WHERE realm_id = $1 AND destination_kind = 'backchannel_logout'`,
            [realmId]
          );
          expect(rows).toHaveLength(1);
        },
        { timeout: 15_000, interval: 100 }
      );
    }

    /**
     * The logout request the receiver got for `sid`, as a Web request to hand
     * the SDK. Other tests end QAuth sessions too, so their logout tokens may
     * arrive meanwhile; the one for `sid` is picked out.
     */
    function receivedFor(sid: string): Request | undefined {
      for (const request of receiver.requests) {
        const body = request.body.toString('utf8');
        const token = new URLSearchParams(body).get('logout_token');
        if (token === null || decodeJwt(token)['sid'] !== sid) continue;
        return new Request('https://app.example.com/backchannel', {
          method: 'POST',
          headers: { 'content-type': String(request.headers['content-type']) },
          body,
        });
      }
      return undefined;
    }

    it('ends the SDK session of the sid whose QAuth session ended', async () => {
      await fanOutStarted();
      const client = clientOf(WEB_CLIENT_ID, WEB_CLIENT_SECRET);
      const sessions = sessionsOf(client);
      const ending = await signIn(
        client,
        sessions,
        await signInWithPassword(app(), EMAIL)
      );
      const staying = await signIn(
        client,
        sessions,
        await signInWithPassword(app(), EMAIL)
      );
      expect(ending.session.sid).toEqual(expect.any(String));
      expect(staying.session.sid).not.toBe(ending.session.sid);

      const revoked = await app().sessionService.revoke({
        realmId,
        sid: ending.session.sid as string,
        userId,
        reason: 'sign_out',
        actor: { type: 'user', id: userId },
      });
      expect(revoked.outcome).toBe('ended');
      const sid = ending.session.sid as string;
      await vi.waitFor(() => expect(receivedFor(sid)).toBeDefined(), {
        timeout: 20_000,
        interval: 200,
      });

      const response = await sessions.backchannelLogout(
        receivedFor(sid) as Request
      );
      expect(response.status, await response.clone().text()).toBe(200);
      expect(response.headers.get('cache-control')).toBe('no-store');
      expect(await sessions.load(ending.session.id)).toBeUndefined();
      expect(await sessions.load(staying.session.id)).toBeDefined();
    }, 60_000);

    it('refuses a logout token not signed by the realm', async () => {
      const client = clientOf(WEB_CLIENT_ID, WEB_CLIENT_SECRET);
      const sessions = sessionsOf(client);
      const { login, session } = await signIn(
        client,
        sessions,
        await signInWithPassword(app(), EMAIL)
      );
      // Signed with a fresh key under the realm's ID token algorithm and key
      // id, so it reaches the signature check against the realm's JWKS.
      const realmHeader = decodeProtectedHeader(login.tokens.idToken as string);
      const { privateKey } = await generateKeyPair(realmHeader.alg as string);
      const now = Math.floor(Date.now() / 1000);
      const forged = await new SignJWT({
        iss: ISSUER,
        aud: WEB_CLIENT_ID,
        iat: now,
        exp: now + 120,
        jti: `forged-${now}`,
        events: { 'http://schemas.openid.net/event/backchannel-logout': {} },
        sub: userId,
        sid: session.sid,
      })
        .setProtectedHeader({
          alg: realmHeader.alg as string,
          typ: 'logout+jwt',
          ...(realmHeader.kid === undefined ? {} : { kid: realmHeader.kid }),
        })
        .sign(privateKey);

      const response = await sessions.backchannelLogout(
        new Request('https://app.example.com/backchannel', {
          method: 'POST',
          headers: { 'content-type': 'application/x-www-form-urlencoded' },
          body: new URLSearchParams({ logout_token: forged }).toString(),
        })
      );
      await expect(sessions.verifyLogoutToken(forged)).rejects.toMatchObject({
        code: 'logout_token_invalid',
        reason: 'signature',
      });
      expect(response.status).toBe(400);
      expect(await sessions.load(session.id)).toBeDefined();
    });
  });

  describe('token exchange', () => {
    it('exchanges the session token for a narrowed one, and types invalid_target', async () => {
      const client = clientOf(AGENT_CLIENT_ID, AGENT_CLIENT_SECRET);
      const sessions = sessionsOf(client);
      const { login, session } = await signIn(
        client,
        sessions,
        await signInWithPassword(app(), EMAIL)
      );

      const narrowed = await sessions.exchangeToken(session, {
        scope: 'openid',
      });
      expect(narrowed.issuedTokenType).toBe(ACCESS_TOKEN_TYPE);
      expect(narrowed.scope).toBe('openid');
      expect(narrowed.accessToken).not.toBe(login.tokens.accessToken);
      const claims = decodeJwt(narrowed.accessToken);
      expect(claims).toMatchObject({
        sub: userId,
        scope: 'openid',
        act: { sub: AGENT_CLIENT_ID },
      });

      await expect(
        sessions.exchangeToken(session, {
          audience: 'https://elsewhere.example.com',
        })
      ).rejects.toMatchObject({
        name: 'TokenError',
        code: 'invalid_target',
        upstreamStatus: 400,
      });
    });
  });

  describe('DPoP', () => {
    it('binds the session tokens to its key and refreshes them with a proof under it', async () => {
      const store = redisStore();
      const client = clientOf(DPOP_CLIENT_ID, DPOP_CLIENT_SECRET, {
        dpop: true,
      });
      const sessions = sessionsOf(client, store);
      const { login, session } = await signIn(
        client,
        sessions,
        await signInWithPassword(app(), EMAIL)
      );
      expect(login.tokens.tokenType.toLowerCase()).toBe('dpop');
      const jkt = (
        decodeJwt(login.tokens.accessToken)['cnf'] as
          | { jkt?: string }
          | undefined
      )?.jkt;
      expect(jkt).toEqual(expect.any(String));

      await makeDue(store, session.id);
      const refreshed = await sessions.getAccessToken(session.id);
      expect(refreshed).not.toBe(login.tokens.accessToken);
      expect(decodeJwt(refreshed)['cnf']).toEqual({ jkt });
    });
  });

  describe('the Redis session store', () => {
    it('passes the session store contract', async () => {
      for (const check of contract.sessionStoreContract) {
        try {
          await check.run({
            makeStore: () => redisStore(),
            elapse: (ms) => new Promise((done) => setTimeout(done, ms)),
          });
        } catch (error) {
          throw new Error(`${check.name}: ${(error as Error).message}`, {
            cause: error,
          });
        }
      }
    }, 60_000);
  });
});
