import { createHmac, randomBytes } from 'node:crypto';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

import { requireDockerOrSkip } from '@qauth-labs/shared-testing';
import type { FastifyInstance } from 'fastify';
import { exportJWK } from 'jose';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import {
  type ClientAssertionKey,
  clientAssertionKey,
  clientJwks,
} from '../testing/client-assertion';
import {
  answerPasswordSignIn,
  baseEnvironment,
  bootAuthServer,
  type BootedAuthServer,
  CookieJar,
  decodeJwtClaims,
  E2E_PASSWORD,
  E2E_REALM_NAME,
  type E2eInfrastructure,
  generateJwtPem,
  type InteractionAnswerResult,
  interactionIdOf,
  registerPasswordAccount,
  resetE2eState,
  startE2eInfrastructure,
} from '../testing/e2e-harness';
import type { BackgroundTasks } from './helpers/background-tasks';

/**
 * `@qauth-labs/node/first-party` AGAINST A RUNNING AUTH SERVER (#717, ADR-017
 * Decision 13), on real Postgres and Redis, with the endpoint and DPoP on and
 * the SDK's Redis store on the server's own Redis.
 *
 * - A password sign-in, a wrong password first, returns tokens bound to the
 *   sign-in's DPoP key; the session refreshes, and signing out revokes the
 *   refresh token.
 * - An account with an authenticator app gets the `totp` step, and its code
 *   finishes the sign-in with `amr` `pwd`, `otp` and `mfa`.
 * - An app that cannot show the step is sent to the system browser; the
 *   browser signs in on the hosted pages and returns a code, which another app
 *   session cannot redeem and the session that started the leg can.
 * - The client refuses to start where the endpoint is off.
 * - The Redis store passes the same contract as the memory store.
 *
 * The SDK is loaded by its package entry point at run time, as an app loads
 * it (the auth server never imports an SDK), and reaches the auth server
 * through `inject`, from the backend's own address.
 *
 * Locally the suite skips when no Docker daemon is reachable; on CI it fails
 * (`requireDockerOrSkip`).
 */

/** The harness realm's issuer (`JWT_ISSUER` of `baseEnvironment`). */
const ISSUER = 'https://auth.example.com';
const CLIENT_ID = 'node-sdk-first-party';
/** The loopback redirect URI the app registers; its port varies per run (RFC 8252 §7.3). */
const LOOPBACK = 'http://127.0.0.1/callback';
const LOOPBACK_REDIRECT = 'http://127.0.0.1:53682/callback';
const SCOPES = ['openid', 'email'];
const EMAIL = 'node-sdk-first-party@example.test';
/** The backend's egress address, and the address of the user its app connected from. */
const BACKEND_PEER = '203.0.113.10';
const END_USER = { peerAddress: '198.51.100.23' };
const TOTP_STEP_MS = 30_000;

/** The background tasks of the ports this suite builds: run now, failures dropped. */
const TASKS: BackgroundTasks = {
  run: (task) => {
    void Promise.resolve()
      .then(task)
      .catch(() => undefined);
  },
};

type Fetch = (input: string | URL, init?: RequestInit) => Promise<Response>;

/** What a sign-in call of the SDK returns, as far as this suite reads it. */
interface SdkResult {
  readonly kind: 'tokens' | 'step' | 'redirect_to_web' | 'failed';
  readonly reason?: string;
  readonly url?: string;
  readonly step?: {
    readonly type: string;
    readonly error?: string;
    readonly length?: number;
  };
  readonly tokens?: {
    readonly accessToken: string;
    readonly tokenType: string;
    readonly idToken?: string;
    readonly dpopKey?: { readonly publicJwk: Record<string, unknown> };
  };
  readonly claims?: { readonly sub: string };
}

type Call = (options: Record<string, unknown>) => Promise<SdkResult>;

/** The part of the first-party client this suite drives. */
interface SdkFirstPartyClient {
  readonly signIn: { readonly start: Call; readonly continue: Call };
  readonly signInWithPassword: Call;
  readonly tokens: { readonly refresh: Call };
  readonly redirectToWeb: { readonly complete: Call };
  signOut(
    options: Record<string, unknown>
  ): Promise<{ readonly revoked: boolean }>;
}

/** The part of the SDK's `/first-party` entry this suite drives. */
interface FirstPartyModule {
  readonly createFirstPartyClient: (
    config: Record<string, unknown>
  ) => Promise<SdkFirstPartyClient>;
  readonly createRedisFirstPartyStore: (
    client: unknown,
    options?: { readonly keyPrefix?: string }
  ) => unknown;
}

/** The checks every first-party store passes (`libs/sdk/node/src/testing/first-party-store-contract.ts`). */
interface ContractModule {
  readonly firstPartyStoreContract: readonly {
    readonly name: string;
    run(context: {
      makeStore(): unknown;
      elapse(ms: number): Promise<void>;
    }): Promise<void>;
  }[];
}

const SDK_ROOT = resolve(__dirname, '../../../../libs/sdk/node/src');

/** A module of the SDK by its path, such as its `/first-party` entry (`exports["./first-party"]`). */
async function loadSdk<Module>(file: string): Promise<Module> {
  return (await import(
    /* @vite-ignore */ pathToFileURL(resolve(SDK_ROOT, file)).href
  )) as Module;
}

/** The authenticator app: the RFC 6238 code of `secret` at `at`. */
function totpCode(secret: Buffer, at: number): string {
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(at / TOTP_STEP_MS)));
  const mac = createHmac('sha1', secret).update(counter).digest();
  const offset = mac.readUInt8(19) & 0x0f;
  return String((mac.readUInt32BE(offset) & 0x7fffffff) % 1_000_000).padStart(
    6,
    '0'
  );
}

describe('@qauth-labs/node/first-party (#717, real containers)', () => {
  let infra: E2eInfrastructure | undefined;
  let booted: BootedAuthServer | undefined;
  let sdk: FirstPartyModule;
  let contract: ContractModule;
  let key: ClientAssertionKey;
  let realmId: string;
  let userId: string;
  let dockerUp = false;
  let prefixes = 0;

  beforeAll(async () => {
    key = await clientAssertionKey('node-sdk-first-party-key');
    dockerUp = await requireDockerOrSkip();
    if (!dockerUp) return;
    infra = await startE2eInfrastructure();
    booted = await bootAuthServer({
      ...baseEnvironment(infra, await generateJwtPem()),
      FIRST_PARTY_LOGIN_ENABLED: 'true',
      DPOP_ENABLED: 'true',
      // Set together: the backend's address, and the requests it may make a minute.
      FIRST_PARTY_BACKEND_PEERS: BACKEND_PEER,
      FIRST_PARTY_BACKEND_PEER_RATE_LIMIT: '5000',
    });
    sdk = await loadSdk<FirstPartyModule>('first-party.ts');
    contract = await loadSdk<ContractModule>(
      'testing/first-party-store-contract.ts'
    );
  }, 240_000);

  afterAll(async () => {
    await booted?.close();
    await infra?.teardown();
    delete process.env['FIRST_PARTY_LOGIN_ENABLED'];
    delete process.env['FIRST_PARTY_BACKEND_PEERS'];
    delete process.env['FIRST_PARTY_BACKEND_PEER_RATE_LIMIT'];
    delete process.env['DPOP_ENABLED'];
  });

  function app(): FastifyInstance {
    if (!booted) throw new Error('server not booted');
    return booted.app;
  }

  /** The account, and the app an operator made a `native_backend` client. */
  beforeEach(async (ctx) => {
    if (!dockerUp || !booted) {
      ctx.skip();
      return;
    }
    await resetE2eState(app());
    const realm = await app().repositories.realms.findByName(E2E_REALM_NAME);
    if (!realm) throw new Error('default realm missing');
    realmId = realm.id;
    await app().repositories.oauthClients.create({
      realmId,
      clientId: CLIENT_ID,
      clientSecretHash: 'unused',
      tokenEndpointAuthMethod: 'private_key_jwt',
      jwks: clientJwks(key),
      name: 'Node SDK first-party app',
      redirectUris: [LOOPBACK],
      scopes: SCOPES,
      grantTypes: ['authorization_code', 'refresh_token'],
      enabled: true,
      requirePkce: true,
      provisionedByOperator: true,
    });
    await app().dbPool.query(
      `UPDATE oauth_clients
          SET first_party_profile = 'native_backend', first_party_reason = 'The SDK suite.',
              first_party_policy = '{"flows":["login","reset","register"],"email_code_after_password":false,"pkce_required":true}'
        WHERE client_id = $1`,
      [CLIENT_ID]
    );
    userId = await registerPasswordAccount(app(), EMAIL);
  }, 60_000);

  /** The SDK's `fetch`: a request under the issuer, sent from the backend's address through `inject`. */
  const fetchFromBackend: Fetch = async (input, init = {}) => {
    const url = new URL(String(input));
    if (url.origin !== ISSUER) throw new Error(`the SDK fetched ${url.href}`);
    const response = await app().inject({
      method: (init.method ?? 'GET').toUpperCase() === 'POST' ? 'POST' : 'GET',
      url: `${url.pathname}${url.search}`,
      headers: Object.fromEntries(new Headers(init.headers)),
      remoteAddress: BACKEND_PEER,
      ...(typeof init.body === 'string' ? { payload: init.body } : {}),
    });
    const headers = new Headers();
    for (const [name, value] of Object.entries(response.headers)) {
      if (value === undefined) continue;
      for (const item of Array.isArray(value) ? value : [String(value)])
        headers.append(name, item);
    }
    return new Response(new Uint8Array(response.rawPayload), {
      status: response.statusCode,
      headers,
    });
  };

  /** A Redis store on the server's Redis, under a prefix no other test uses. */
  function redisStore(): unknown {
    prefixes += 1;
    return sdk.createRedisFirstPartyStore(app().redis, {
      keyPrefix: `{node-sdk-first-party-${prefixes}-${Date.now()}}:`,
    });
  }

  /** The app's backend, whose app can show `steps`. */
  async function backend(
    steps: readonly string[] = ['password', 'password_reset', 'totp'],
    extra: Record<string, unknown> = {}
  ): Promise<SdkFirstPartyClient> {
    return sdk.createFirstPartyClient({
      issuer: ISSUER,
      clientId: CLIENT_ID,
      signingKey: {
        ...(await exportJWK(key.privateKey)),
        kid: key.jwk.kid,
        alg: 'ES256',
      },
      steps,
      redirectUri: LOOPBACK_REDIRECT,
      scopes: SCOPES,
      store: redisStore(),
      fetch: fetchFromBackend,
      ...extra,
    });
  }

  /** The tokens of a signed-in result, for the suite's account. */
  function expectTokens(result: SdkResult): NonNullable<SdkResult['tokens']> {
    expect(result, JSON.stringify(result.step ?? result.reason)).toMatchObject({
      kind: 'tokens',
      tokens: { tokenType: 'DPoP' },
      claims: { sub: userId },
    });
    if (result.tokens === undefined) throw new Error('no tokens');
    expect(decodeJwtClaims(result.tokens.accessToken)['sub']).toBe(userId);
    return result.tokens;
  }

  /** Bind an authenticator app to the account, with a confirmed recovery set, as a set-up stores them. */
  async function bindTotp(): Promise<Buffer> {
    // Imported after the boot, as the harness imports the app.
    const { totpSecretContext } = await import('./helpers/totp-sign-in');
    const { createInteractionEngines } =
      await import('./helpers/interaction-engines');
    const secret = randomBytes(20);
    const sealed = await app().signer.encrypt('api', {
      realmId,
      plaintext: new Uint8Array(secret),
      context: totpSecretContext(realmId, userId),
    });
    await app().repositories.userCredentials.upsertTotp({
      realmId,
      userId,
      credentialData: {
        secret: sealed,
        last_step: Math.floor(Date.now() / TOTP_STEP_MS) - 2,
      },
      at: Date.now(),
    });
    const { recoveryCodes } = createInteractionEngines(app(), { tasks: TASKS });
    const issued = await recoveryCodes.issue({ realmId, userId });
    if (issued === null || issued === 'reset_since')
      throw new Error('no recovery set issued');
    expect(
      await recoveryCodes.confirm({ realmId, userId, setId: issued.setId })
    ).toBe(true);
    return secret;
  }

  /** The system browser: open `url`, sign in on the hosted pages, and stop at the app's redirect URI. */
  async function signInInBrowser(url: string): Promise<URL> {
    const jar = new CookieJar();
    const get = async (location: string) => {
      const { pathname, search } = new URL(location, ISSUER);
      const cookie = jar.header();
      const response = await app().inject({
        method: 'GET',
        url: `${pathname}${search}`,
        headers: cookie === undefined ? {} : { cookie },
      });
      jar.absorb(response.headers['set-cookie']);
      return response;
    };
    const opened = await get(url);
    const answered = await answerPasswordSignIn(
      app(),
      { jar, interactionId: interactionIdOf(opened, 'the browser leg') },
      EMAIL
    );
    expect(answered.statusCode, answered.body).toBe(200);
    const answer = answered.json<InteractionAnswerResult>();
    if (answer.result !== 'redirect') {
      throw new Error(
        `the browser's sign-in goes on at ${answer.interaction.step}`
      );
    }
    let location = answer.location;
    for (
      let hop = 0;
      hop < 3 && !location.startsWith(LOOPBACK_REDIRECT);
      hop += 1
    ) {
      const response = await get(location);
      expect([302, 303], response.body).toContain(response.statusCode);
      location = String(response.headers['location']);
    }
    expect(location.startsWith(`${LOOPBACK_REDIRECT}?`), location).toBe(true);
    return new URL(location);
  }

  it('signs in with a password, refreshes, and signs out', async () => {
    const client = await backend();
    const session = { sessionKey: 'app-session-password' };

    const wrong = await client.signInWithPassword({
      ...session,
      identifier: EMAIL,
      password: 'Not-The-Password-1!',
      endUser: END_USER,
    });
    expect(wrong).toMatchObject({
      kind: 'step',
      step: { type: 'password', error: 'invalid_credentials' },
    });

    const tokens = expectTokens(
      await client.signIn.continue({
        ...session,
        answer: { type: 'password', password: E2E_PASSWORD },
        endUser: END_USER,
      })
    );
    expect(decodeJwtClaims(tokens.accessToken)['cnf']).toEqual({
      jkt: expect.any(String),
    });

    const refreshed = await client.tokens.refresh(session);
    expect(refreshed).toMatchObject({
      kind: 'tokens',
      tokens: { tokenType: 'DPoP' },
    });
    expect(refreshed.tokens?.accessToken).not.toBe(tokens.accessToken);

    expect(await client.signOut(session)).toEqual({ revoked: true });
    const { rows } = await app().dbPool.query<{ live: string }>(
      'SELECT count(*) AS live FROM refresh_tokens WHERE user_id = $1 AND revoked = false',
      [userId]
    );
    expect(rows[0]?.live).toBe('0');
    expect(await client.tokens.refresh(session)).toEqual({
      kind: 'failed',
      reason: 'session_expired',
    });
  });

  it('signs in with a password and the code of an authenticator app', async () => {
    const secret = await bindTotp();
    const client = await backend();
    const session = { sessionKey: 'app-session-totp', endUser: END_USER };

    const second = await client.signInWithPassword({
      ...session,
      identifier: EMAIL,
      password: E2E_PASSWORD,
    });
    expect(second).toMatchObject({
      kind: 'step',
      step: { type: 'totp', length: 6 },
    });

    const tokens = expectTokens(
      await client.signIn.continue({
        ...session,
        answer: { type: 'totp', code: totpCode(secret, Date.now()) },
      })
    );
    expect(decodeJwtClaims(tokens.idToken as string)['amr']).toEqual([
      'pwd',
      'otp',
      'mfa',
    ]);
  });

  it('continues in the system browser, and gives the code to the session that asked for it alone', async () => {
    // An app with no password screen: the first step is one it did not list.
    const client = await backend(['totp']);
    const session = { sessionKey: 'app-session-web' };

    const leg = await client.signIn.start({ ...session, endUser: END_USER });
    expect(leg.kind).toBe('redirect_to_web');
    const returned = await signInInBrowser(leg.url as string);
    const { state, iss, code } = Object.fromEntries(returned.searchParams);
    expect(iss).toBe(ISSUER);
    const response = { state, iss, code };

    // Another app session, with a leg of its own, posts what this browser got.
    const other = { sessionKey: 'app-session-other' };
    expect(
      (await client.signIn.start({ ...other, endUser: END_USER })).kind
    ).toBe('redirect_to_web');
    await expect(
      client.redirectToWeb.complete({ ...other, response })
    ).rejects.toMatchObject({
      code: 'state_mismatch',
    });

    // The refusal redeemed nothing: the code still signs its own session in.
    expectTokens(await client.redirectToWeb.complete({ ...session, response }));
  });

  it('refuses to start on a server whose metadata does not name the endpoint', async () => {
    const withoutEndpoint: Fetch = async (input, init) => {
      const response = await fetchFromBackend(input, init);
      const { authorization_challenge_endpoint: endpoint, ...metadata } =
        (await response.json()) as Record<string, unknown>;
      expect(endpoint).toBe(`${ISSUER}/oauth/authorize-challenge`);
      return Response.json(metadata);
    };
    await expect(
      backend(undefined, { fetch: withoutEndpoint })
    ).rejects.toMatchObject({
      code: 'endpoint_not_advertised',
    });
  });

  it('keeps sign-ins and tokens in Redis: the store passes the contract', async () => {
    for (const check of contract.firstPartyStoreContract) {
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
