import { createTestEgressClient } from '@qauth-labs/fastify-plugin-egress';
import {
  type LocalHttpsFixture,
  startLocalHttpsFixture,
} from '@qauth-labs/fastify-plugin-egress/src/testing/egress-fixtures';
import {
  createFakeProvider,
  type FakeProvider,
  type FakeSignIn,
  sealUpstreamOidcConfig,
  type UpstreamOidcConfigInput,
} from '@qauth-labs/fastify-plugin-federation/src/testing/upstream-oidc-fixtures';
import { sessionCacheKey } from '@qauth-labs/fastify-plugin-sessions';
import {
  CEREMONY_PAGE_PREFIX,
  INTERACTION_API_PREFIX,
  stepUrn,
} from '@qauth-labs/shared-interaction-contract';
import { requireDockerOrSkip } from '@qauth-labs/shared-testing';
import type { FastifyInstance, LightMyRequestResponse } from 'fastify';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import {
  baseEnvironment,
  bootAuthServer,
  type BootedAuthServer,
  CookieJar,
  decodeHtmlEntities,
  decodeJwtClaims,
  E2E_PASSWORD,
  E2E_REALM_NAME,
  type E2eInfrastructure,
  generateJwtPem,
  type PemKeyPair,
  pkcePair,
  registerPasswordAccount,
  resetE2eState,
  startE2eInfrastructure,
} from '../testing/e2e-harness';
import { formAnswerTarget } from '../testing/leave-page';
import {
  SESSION_COOKIE,
  sessionIdOfCookie,
} from '../testing/session-cookie-value';
import { type SoftPasskey, softPasskey } from '../testing/soft-passkey';

/**
 * THE UPSTREAM PROVIDER OF A SIGN-IN, ON ITS TOKENS (#1176; ADR-017, the
 * `upstream` step, amended 2026-12-15; ADR-020 §3), end to end against real
 * Postgres and Redis, with the Interaction API on.
 *
 * The provider is the fake OpenID Provider of the upstream OIDC library on a
 * local HTTPS fixture, as in `upstream-sign-in.integration.test.ts`; the
 * browser is a cookie jar. The account holds a password and the provider's
 * identity, as a link stores it, and has given both clients its consent, so
 * every finished sign-in gets its code at once and every code buys a refresh
 * token.
 *
 * It proves the issue's criteria:
 *
 * - a sign-in through the provider gives an ID token and an access token
 *   with `qauth_upstream: "oidc_corp"` and no `amr` from that sign-in; the
 *   session, the code and the refresh family hold the provider, and a
 *   refreshed access token keeps it;
 * - the provider followed by the account's passkey gives both
 *   `qauth_upstream` and `amr: ["pop","mfa"]`;
 * - a second client served by the same browser session, with no new
 *   sign-in, gets the session's `qauth_upstream`;
 * - a code minted after a new sign-in through another method carries none;
 * - no request sets the claim: a request routed to the provider with
 *   `qauth_upstream`, cancelled there and finished with the password, gives
 *   tokens without it.
 *
 * A password or passkey sign-in that never went to a provider is the #662
 * and #651 suites' (`token-sign-in-claims`, `passkey-sign-in`); the unit
 * tests of the engine, the code and the token endpoint prove they name none.
 *
 * Locally the suite skips when no Docker daemon is reachable; on CI it fails
 * (`requireDockerOrSkip`).
 */

const ORIGIN = 'https://auth.example.com';
const RP_ID = new URL(ORIGIN).hostname;
const SCOPES = ['openid', 'email'];
/** The relying party that routes to the provider, and a second one of the same browser. */
const CLIENT = {
  id: 'upstream-claim-app',
  redirectUri: 'https://app.example.com/callback',
};
const OTHER = {
  id: 'upstream-claim-other',
  redirectUri: 'https://other.example.com/callback',
};
const STATE = 'upstream-claim-state';

const TYPE = 'oidc_corp';
/** QAuth's registration at the fake provider. */
const UPSTREAM_CLIENT_ID = 'qauth-corp';
const UPSTREAM_CLIENT_SECRET = 'an-upstream-client-secret-of-some-length-0042';

const EMAIL = 'upstream-claim@example.test';
/** The person at the provider, whose identity the account holds. */
const PERSON: FakeSignIn = {
  sub: 'corp-user-1',
  claims: { email: EMAIL, email_verified: true, name: 'Ada Lovelace' },
};

/** The waiting page's title, written out: app modules read the environment at import. */
const WAITING_TITLE = 'Continuing to your sign-in provider';

const IDENTIFIER = stepUrn('identifier');
const PASSWORD = stepUrn('password');
const UPSTREAM = stepUrn('upstream');
const WEBAUTHN_GET = stepUrn('webauthn_get');
const RECOVERY_CODES = stepUrn('recovery_codes');
const FORM = { 'content-type': 'application/x-www-form-urlencoded' };
/** A post from a page of the realm origin, as the ceremony page sends it. */
const SAME_ORIGIN = { origin: ORIGIN, 'sec-fetch-site': 'same-origin' };
/** An interaction id: 43 base64url characters. */
const INTERACTION_ID = /^[A-Za-z0-9_-]{43}$/;
const MINUTE = 60_000;

/** The step view the ceremony page reads. */
interface StepView {
  readonly step: string;
  readonly csrf: string;
  readonly alternatives?: readonly string[];
  readonly params?: Record<string, Record<string, unknown>>;
  readonly error?: string;
}

/** A relying party of the realm. */
interface Client {
  readonly id: string;
  readonly redirectUri: string;
}

/** An authorization request in progress: its client and its PKCE verifier. */
interface CodeRequest {
  readonly client: Client;
  readonly verifier: string;
}

/** The tokens of a token response, their claims decoded. */
interface IssuedTokens {
  readonly access: Record<string, unknown>;
  readonly id?: Record<string, unknown>;
  readonly refreshToken?: string;
}

/** The callback URL the provider sends the browser back to. */
const CALLBACK_URL = `${ORIGIN}/upstream/${TYPE}/callback`;

/** The path and query of a location, relative or on the realm origin. */
function pathOf(location: unknown): string {
  const url = new URL(String(location), ORIGIN);
  expect(url.origin).toBe(ORIGIN);
  return `${url.pathname}${url.search}`;
}

/** The interaction id of a ceremony page location, relative or on the realm origin. */
function ceremonyIdOf(location: unknown): string {
  const path = pathOf(location);
  expect(path.startsWith(CEREMONY_PAGE_PREFIX), path).toBe(true);
  const id = path.slice(CEREMONY_PAGE_PREFIX.length);
  expect(id).toMatch(INTERACTION_ID);
  return id;
}

/** The code a redirect to `client` carries, with the request's `state`. */
function codeAt(location: unknown, client: Client): string {
  const url = new URL(String(location));
  expect(`${url.origin}${url.pathname}`).toBe(client.redirectUri);
  expect(url.searchParams.get('state')).toBe(STATE);
  const code = url.searchParams.get('code');
  if (code === null) throw new Error(`no code at ${url.toString()}`);
  return code;
}

describe('qauth_upstream on the tokens of an upstream sign-in (#1176, real containers)', () => {
  let infra: E2eInfrastructure | undefined;
  let jwt: PemKeyPair | undefined;
  let fixture: LocalHttpsFixture | undefined;
  let provider: FakeProvider;
  let booted: BootedAuthServer | undefined;
  let dockerUp = false;
  let realmId = '';
  let userId = '';
  /** The server's warnings and errors in the current test, to say why an answer was refused. */
  const serverLog: string[] = [];

  beforeAll(async () => {
    dockerUp = await requireDockerOrSkip();
    if (!dockerUp) return;
    infra = await startE2eInfrastructure();
    jwt = await generateJwtPem();
    // The provider lives at the fixture's origin: it is started first.
    fixture = await startLocalHttpsFixture();
    const served = await createFakeProvider({ issuer: fixture.origin });
    served.register({
      clientId: UPSTREAM_CLIENT_ID,
      method: 'client_secret_basic',
      clientSecret: UPSTREAM_CLIENT_SECRET,
      redirectUris: [CALLBACK_URL],
    });
    const origin = fixture.origin;
    fixture.handler = (req, body, res) => {
      const headers = Object.fromEntries(
        Object.entries(req.headers).flatMap(([name, value]) =>
          typeof value === 'string' ? [[name, value]] : []
        )
      );
      served
        .answer({
          method: req.method ?? 'GET',
          url: `${origin}${req.url ?? '/'}`,
          headers,
          body: body.toString('utf8'),
        })
        .then(
          (answer) => {
            res.writeHead(answer.status, answer.headers);
            res.end(Buffer.from(answer.body));
          },
          () => {
            res.writeHead(500);
            res.end();
          }
        );
    };
    provider = served;
    booted = await boot();
  }, 240_000);

  /** Boot the server with `extra` over the suite's environment, its egress through the test-only client. */
  async function boot(
    extra: Record<string, string> = {}
  ): Promise<BootedAuthServer> {
    if (infra === undefined || jwt === undefined)
      throw new Error('no infrastructure');
    return bootAuthServer(
      {
        ...baseEnvironment(infra, jwt),
        // Each test runs several authorization requests from one address.
        AUTHORIZE_RATE_LIMIT: '10000',
        AUTHORIZE_RATE_LIMIT_LENIENT: '10000',
        ...extra,
      },
      {
        egressClientFactory: createTestEgressClient,
        logStream: { write: (line: string) => void serverLog.push(line) },
      }
    );
  }

  afterAll(async () => {
    await booted?.close();
    await fixture?.close();
    await infra?.teardown();
  });

  beforeEach(async (ctx) => {
    if (!dockerUp || booted === undefined) {
      ctx.skip();
      return;
    }
    const app = booted.app;
    await resetE2eState(app);
    const realm = await app.repositories.realms.findByName(E2E_REALM_NAME);
    if (!realm) throw new Error('default realm missing');
    realmId = realm.id;
    const config: UpstreamOidcConfigInput = {
      issuer: provider.issuer,
      clientId: UPSTREAM_CLIENT_ID,
      clientAuthentication: {
        method: 'client_secret_basic',
        clientSecret: UPSTREAM_CLIENT_SECRET,
      },
    };
    await app.repositories.realmUpstreamProviders.create({
      realmId,
      type: TYPE,
      displayName: 'Corp',
      displayOrder: 0,
      hidden: false,
      enabled: true,
      marksVerified: true,
      config: await sealUpstreamOidcConfig(
        app.signer,
        { realmId, providerId: TYPE, caller: 'api' },
        config
      ),
    });
    // A password account that holds the provider's identity, as a link
    // stores it: the provider signs it in on its own (ADR-017 Decision 4).
    userId = await registerPasswordAccount(app, EMAIL);
    await app.repositories.userCredentials.create({
      userId,
      realmId,
      providerType: TYPE,
      externalSub: PERSON.sub,
      credentialData: {
        kind: 'upstream',
        iss: provider.issuer,
        verified: true,
      },
    });
    for (const client of [CLIENT, OTHER]) {
      const row = await app.repositories.oauthClients.create({
        realmId,
        clientId: client.id,
        clientSecretHash: 'unused-public-client',
        tokenEndpointAuthMethod: 'none',
        name: `Upstream claim app ${client.id}`,
        redirectUris: [client.redirectUri],
        scopes: SCOPES,
        grantTypes: ['authorization_code', 'refresh_token'],
        enabled: true,
        requirePkce: true,
        // A seeded client: its redirect URI receives authorization errors.
        provisionedByOperator: true,
      });
      // A remembered consent: no consent step, and the code buys a refresh
      // token (a family) as well.
      await app.repositories.oauthConsents.upsertGrant(
        realmId,
        userId,
        row.id,
        SCOPES
      );
    }
    serverLog.length = 0;
  }, 120_000);

  function app(): FastifyInstance {
    if (booted === undefined) throw new Error('server not booted');
    return booted.app;
  }

  /** `body`, with the server's warnings and errors of this test after it. */
  function withServerLog(body: string): string {
    return serverLog.length === 0
      ? body
      : `${body}\nserver log:\n${serverLog.join('')}`;
  }

  /** A GET from the browser holding `jar`, which keeps what the answer sets. */
  async function get(
    jar: CookieJar,
    url: string
  ): Promise<LightMyRequestResponse> {
    const cookie = jar.header();
    const response = await app().inject({
      method: 'GET',
      url,
      headers: cookie === undefined ? {} : { cookie },
    });
    jar.absorb(response.headers['set-cookie']);
    return response;
  }

  /** The authorization request of `client` with `extra`, from the browser holding `jar`. */
  async function authorize(
    jar: CookieJar,
    client: Client,
    extra: Record<string, string> = {}
  ): Promise<{
    readonly request: CodeRequest;
    readonly response: LightMyRequestResponse;
  }> {
    const { verifier, challenge } = pkcePair();
    const response = await get(
      jar,
      `/oauth/authorize?${new URLSearchParams({
        response_type: 'code',
        client_id: client.id,
        redirect_uri: client.redirectUri,
        scope: SCOPES.join(' '),
        code_challenge: challenge,
        code_challenge_method: 'S256',
        state: STATE,
        ...extra,
      }).toString()}`
    );
    return { request: { client, verifier }, response };
  }

  /** The step read, as the ceremony app's server makes it: the id alone, no cookie. */
  async function read(id: string): Promise<StepView> {
    const response = await app().inject({
      method: 'GET',
      url: `${INTERACTION_API_PREFIX}/${id}`,
    });
    expect(response.statusCode, withServerLog(response.body)).toBe(200);
    return response.json();
  }

  /** Answer the current step of `id` with a form post from the ceremony page in the browser holding `jar`. */
  async function answer(
    jar: CookieJar,
    id: string,
    type: string,
    fields: Record<string, string> = {}
  ): Promise<LightMyRequestResponse> {
    const { csrf } = await read(id);
    const response = await app().inject({
      method: 'POST',
      url: `${INTERACTION_API_PREFIX}/${id}/answer`,
      headers: { ...FORM, ...SAME_ORIGIN, cookie: jar.header() ?? '' },
      payload: new URLSearchParams({ type, csrf, ...fields }).toString(),
    });
    jar.absorb(response.headers['set-cookie']);
    return response;
  }

  /** The account's identifier and password at the interaction `id`: the answer to the password. */
  async function passwordAt(
    jar: CookieJar,
    id: string
  ): Promise<LightMyRequestResponse> {
    let view = await read(id);
    if (view.step !== PASSWORD) {
      expect([view.step, ...(view.alternatives ?? [])]).toContain(IDENTIFIER);
      const identified = await answer(jar, id, IDENTIFIER, {
        login_hint: EMAIL,
      });
      expect(identified.statusCode, withServerLog(identified.body)).toBe(303);
      view = await read(id);
    }
    expect(view.step).toBe(PASSWORD);
    return answer(jar, id, PASSWORD, { password: E2E_PASSWORD });
  }

  /**
   * The request of `client` routed to the provider with `qauth_upstream`, up
   * to the waiting page: its interaction and the provider's authorization
   * request its link carries.
   */
  async function startProvider(
    jar: CookieJar,
    client: Client
  ): Promise<{
    readonly request: CodeRequest;
    readonly interactionId: string;
    readonly at: URL;
  }> {
    const { request, response } = await authorize(jar, client, {
      qauth_upstream: TYPE,
    });
    expect(response.statusCode, withServerLog(response.body)).toBe(302);
    const start = new URL(String(response.headers['location']), ORIGIN);
    expect(start.pathname).toBe(`/interaction/v1-rc.0/upstream/${TYPE}/start`);
    const interactionId = start.searchParams.get('interaction') ?? '';
    expect(interactionId).toMatch(INTERACTION_ID);
    const page = await get(jar, `${start.pathname}${start.search}`);
    expect(page.statusCode, withServerLog(page.body)).toBe(200);
    expect(page.body).toContain(WAITING_TITLE);
    const link = /<a class="alt-action" href="([^"]+)"/.exec(page.body)?.[1];
    if (link === undefined)
      throw new Error('no provider link on the waiting page');
    const at = new URL(decodeHtmlEntities(link));
    expect(`${at.origin}${at.pathname}`).toBe(provider.authorizationEndpoint);
    return { request, interactionId, at };
  }

  /** The provider's callback with the response `params`, from the browser holding `jar`. */
  function callbackAt(jar: CookieJar, params: Record<string, string>) {
    return get(
      jar,
      `/upstream/${TYPE}/callback?${new URLSearchParams(params).toString()}`
    );
  }

  /** Route `client`'s request to the provider, sign the person in there, and come back to the callback. */
  async function throughProvider(
    jar: CookieJar,
    client: Client = CLIENT
  ): Promise<{
    readonly request: CodeRequest;
    readonly interactionId: string;
    readonly callback: LightMyRequestResponse;
  }> {
    const started = await startProvider(jar, client);
    const answered = provider.authorize(started.at, PERSON);
    expect(answered['error']).toBeUndefined();
    const callback = await callbackAt(jar, answered);
    expect(callback.statusCode, withServerLog(callback.body)).toBe(303);
    return {
      request: started.request,
      interactionId: started.interactionId,
      callback,
    };
  }

  /** The decoded tokens of a successful token response. */
  function tokensOf(response: LightMyRequestResponse): IssuedTokens {
    expect(response.statusCode, response.body).toBe(200);
    const body = response.json() as {
      access_token: string;
      id_token?: string;
      refresh_token?: string;
    };
    return {
      access: decodeJwtClaims(body.access_token),
      ...(body.id_token === undefined
        ? {}
        : { id: decodeJwtClaims(body.id_token) }),
      ...(body.refresh_token === undefined
        ? {}
        : { refreshToken: body.refresh_token }),
    };
  }

  /** The code exchange of `request` for `code`. */
  async function exchange(
    request: CodeRequest,
    code: string
  ): Promise<IssuedTokens> {
    return tokensOf(
      await app().inject({
        method: 'POST',
        url: '/oauth/token',
        headers: FORM,
        payload: new URLSearchParams({
          grant_type: 'authorization_code',
          code,
          client_id: request.client.id,
          redirect_uri: request.client.redirectUri,
          code_verifier: request.verifier,
        }).toString(),
      })
    );
  }

  /** The refresh grant of `client` for `refreshToken`. */
  async function refresh(
    client: Client,
    refreshToken: string
  ): Promise<IssuedTokens> {
    return tokensOf(
      await app().inject({
        method: 'POST',
        url: '/oauth/token',
        headers: FORM,
        payload: new URLSearchParams({
          grant_type: 'refresh_token',
          refresh_token: refreshToken,
          client_id: client.id,
        }).toString(),
      })
    );
  }

  async function query<Row extends Record<string, unknown>>(
    sql: string,
    params: unknown[] = []
  ): Promise<Row[]> {
    const { rows } = await app().dbPool.query<Row>(sql, params);
    return rows;
  }

  /** The browser session the jar's cookie names. */
  function sidOf(jar: CookieJar): string {
    const cookie = jar.get(SESSION_COOKIE);
    if (cookie === undefined) throw new Error('the browser holds no session');
    return sessionIdOfCookie(cookie);
  }

  /** The session's stored methods and upstream provider. */
  async function sessionRow(
    sid: string
  ): Promise<{ amr: unknown; upstream: string | null }> {
    const [row] = await query<{ amr: unknown; upstream: string | null }>(
      'SELECT amr, upstream FROM sessions WHERE id = $1',
      [sid]
    );
    if (row === undefined) throw new Error(`no session ${sid}`);
    return row;
  }

  /** The upstream provider every code and every refresh token of `client` stores, oldest first. */
  async function storedUpstreams(client: Client): Promise<{
    codes: (string | null)[];
    refreshTokens: (string | null)[];
  }> {
    const of = async (table: 'authorization_codes' | 'refresh_tokens') =>
      (
        await query<{ upstream: string | null }>(
          `SELECT t.upstream FROM ${table} t JOIN oauth_clients c ON c.id = t.oauth_client_id
            WHERE c.client_id = $1 ORDER BY t.created_at`,
          [client.id]
        )
      ).map((row) => row.upstream);
    return {
      codes: await of('authorization_codes'),
      refreshTokens: await of('refresh_tokens'),
    };
  }

  it('names the provider on the ID token and the access token, with no amr, and keeps it across refreshes', async () => {
    const jar = new CookieJar();
    const { request, callback } = await throughProvider(jar);
    const code = codeAt(callback.headers['location'], CLIENT);

    // The session holds the provider beside the methods the sign-in proved:
    // none this server names (ADR-017, the `upstream` step).
    expect(await sessionRow(sidOf(jar))).toEqual({ amr: [], upstream: TYPE });

    const issued = await exchange(request, code);
    expect(issued.id).toMatchObject({ sub: userId, qauth_upstream: TYPE });
    expect(issued.id).not.toHaveProperty('amr');
    expect(issued.access).toMatchObject({ sub: userId, qauth_upstream: TYPE });
    expect(issued.access).not.toHaveProperty('amr');
    // The provider's answer names no time of its sign-in, so neither do the tokens.
    expect(issued.id).not.toHaveProperty('auth_time');
    expect(issued.access).not.toHaveProperty('auth_time');
    expect(issued.refreshToken).toBeDefined();

    // Refreshed twice: the family names the same provider on every token.
    const first = await refresh(CLIENT, issued.refreshToken as string);
    expect(first.access).toMatchObject({ sub: userId, qauth_upstream: TYPE });
    expect(first.access).not.toHaveProperty('amr');
    expect(first.access).not.toHaveProperty('auth_time');
    const second = await refresh(CLIENT, first.refreshToken as string);
    expect(second.access).toMatchObject({ sub: userId, qauth_upstream: TYPE });
    expect(await storedUpstreams(CLIENT)).toEqual({
      codes: [TYPE],
      refreshTokens: [TYPE, TYPE, TYPE],
    });
  });

  it("gives a second client the session's provider, with no new sign-in", async () => {
    const jar = new CookieJar();
    const { callback } = await throughProvider(jar);
    codeAt(callback.headers['location'], CLIENT);

    // The same browser, another client: the session serves it at once.
    const { request, response } = await authorize(jar, OTHER);
    expect(response.statusCode, withServerLog(response.body)).toBe(302);
    const issued = await exchange(
      request,
      codeAt(response.headers['location'], OTHER)
    );

    expect(issued.id).toMatchObject({ sub: userId, qauth_upstream: TYPE });
    expect(issued.access).toMatchObject({ sub: userId, qauth_upstream: TYPE });
    expect(await storedUpstreams(OTHER)).toEqual({
      codes: [TYPE],
      refreshTokens: [TYPE],
    });
  });

  it('names no provider on a code minted after a new sign-in through another method', async () => {
    const jar = new CookieJar();
    const { callback } = await throughProvider(jar);
    codeAt(callback.headers['location'], CLIENT);
    // The provider's sign-in two minutes ago: too old for `max_age=60`.
    const sid = sidOf(jar);
    await query(
      `UPDATE sessions SET auth_time = auth_time - ${2 * MINUTE} WHERE id = $1`,
      [sid]
    );
    await app().redis.del(sessionCacheKey(realmId, sid));

    const { request, response } = await authorize(jar, OTHER, {
      max_age: '60',
    });
    const done = await passwordAt(
      jar,
      ceremonyIdOf(response.headers['location'])
    );
    const issued = await exchange(
      request,
      codeAt(formAnswerTarget(done), OTHER)
    );

    expect(issued.id).toMatchObject({ sub: userId, amr: ['pwd'] });
    expect(issued.id).not.toHaveProperty('qauth_upstream');
    expect(issued.access).toMatchObject({ sub: userId, amr: ['pwd'] });
    expect(issued.access).not.toHaveProperty('qauth_upstream');
    expect(await sessionRow(sidOf(jar))).toEqual({
      amr: ['pwd'],
      upstream: null,
    });
    expect(await storedUpstreams(OTHER)).toEqual({
      codes: [null],
      refreshTokens: [null],
    });
  });

  it('lets no request set it: routed to the provider, cancelled there and finished with the password, the tokens name none', async () => {
    const jar = new CookieJar();
    const started = await startProvider(jar, CLIENT);
    const cancelled = await callbackAt(jar, {
      error: 'access_denied',
      state: started.at.searchParams.get('state') ?? '',
      iss: provider.issuer,
    });
    // Back to the ceremony page, which says the provider did not sign the
    // person in (#1081); the person goes on with the password.
    expect(cancelled.statusCode, withServerLog(cancelled.body)).toBe(303);
    expect(ceremonyIdOf(cancelled.headers['location'])).toBe(
      started.interactionId
    );
    const refused = await read(started.interactionId);
    expect(refused.step).toBe(UPSTREAM);
    expect(refused.error).toBe('provider_declined');

    const done = await passwordAt(jar, started.interactionId);
    const issued = await exchange(
      started.request,
      codeAt(formAnswerTarget(done), CLIENT)
    );

    expect(issued.id).toMatchObject({ sub: userId, amr: ['pwd'] });
    expect(issued.id).not.toHaveProperty('qauth_upstream');
    expect(issued.access).toMatchObject({ sub: userId, amr: ['pwd'] });
    expect(issued.access).not.toHaveProperty('qauth_upstream');
    expect(await sessionRow(sidOf(jar))).toEqual({
      amr: ['pwd'],
      upstream: null,
    });
    expect(await storedUpstreams(CLIENT)).toEqual({
      codes: [null],
      refreshTokens: [null],
    });
  });

  // Last in the suite: this block replaces the server with one that has
  // passkey sign-in on, sharing the same database and Redis, and the suite's
  // afterAll closes it.
  describe('with passkey sign-in on (WEBAUTHN_ENABLED)', () => {
    beforeAll(async () => {
      if (!dockerUp || booted === undefined) return;
      await booted.close();
      booted = await boot({ WEBAUTHN_ENABLED: 'true' });
    }, 240_000);

    /** Bind `passkey` to the account, as an enrolment stores it. */
    async function bindPasskey(passkey: SoftPasskey): Promise<void> {
      await app().repositories.userCredentials.create({
        userId,
        realmId,
        providerType: 'webauthn',
        externalSub: passkey.credentialId,
        credentialData: passkey.credentialData,
      });
    }

    it('names the provider beside amr ["pop","mfa"] when the account’s passkey follows it', async () => {
      const passkey = softPasskey(RP_ID);
      await bindPasskey(passkey);
      const jar = new CookieJar();
      const { request, interactionId, callback } = await throughProvider(jar);

      // The provider ranks below the passkey the account holds (ADR-017
      // Decision 4): back to the ceremony page, for the passkey.
      expect(ceremonyIdOf(callback.headers['location'])).toBe(interactionId);
      const step = await read(interactionId);
      expect(step.step).toBe(WEBAUTHN_GET);
      const options = step.params?.[WEBAUTHN_GET];
      if (options === undefined)
        throw new Error('the webauthn_get step carries no options');
      let done = await answer(jar, interactionId, WEBAUTHN_GET, {
        webauthn_response: passkey.assert({
          challenge: String(options['challenge']),
          rpId: String(options['rpId']),
        }),
      });
      let target = formAnswerTarget(done);
      // A first sign-in that proves the passkey shows the account its recovery set.
      if (!target.startsWith(CLIENT.redirectUri)) {
        expect((await read(interactionId)).step).toBe(RECOVERY_CODES);
        done = await answer(jar, interactionId, RECOVERY_CODES, {
          acknowledged: 'true',
        });
        target = formAnswerTarget(done);
      }
      const issued = await exchange(request, codeAt(target, CLIENT));

      expect(await sessionRow(sidOf(jar))).toEqual({
        amr: ['pop', 'mfa'],
        upstream: TYPE,
      });
      expect(issued.id).toMatchObject({
        sub: userId,
        amr: ['pop', 'mfa'],
        qauth_upstream: TYPE,
      });
      expect(issued.access).toMatchObject({
        sub: userId,
        amr: ['pop', 'mfa'],
        qauth_upstream: TYPE,
      });
      const refreshed = await refresh(CLIENT, issued.refreshToken as string);
      expect(refreshed.access).toMatchObject({
        amr: ['pop', 'mfa'],
        qauth_upstream: TYPE,
      });
    });
  });
});
