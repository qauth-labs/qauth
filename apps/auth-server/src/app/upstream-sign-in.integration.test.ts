import { createHash } from 'node:crypto';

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
import { REALM_POLICY_SCHEMA_VERSION } from '@qauth-labs/fastify-plugin-realm-policy';
import { createRepositoryAddressVerifier } from '@qauth-labs/fastify-plugin-sign-in-engine';
import {
  CEREMONY_PAGE_PREFIX,
  INTERACTION_API_PREFIX,
  stepUrn,
} from '@qauth-labs/shared-interaction-contract';
import { requireDockerOrSkip } from '@qauth-labs/shared-testing';
import type { FastifyInstance, LightMyRequestResponse } from 'fastify';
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
  clientAssertionFields,
  type ClientAssertionKey,
  clientAssertionKey,
  clientJwks,
} from '../testing/client-assertion';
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
  withoutProfileFields,
} from '../testing/e2e-harness';
import { formAnswerTarget, leavePageTarget } from '../testing/leave-page';
import { SESSION_COOKIE } from '../testing/session-cookie-value';
import { runUserImport } from '../testing/user-import';

/**
 * THE UPSTREAM SIGN-IN FLOW AND NEW ACCOUNTS (#639, ADR-020 §3), end to end
 * against real Postgres and Redis.
 *
 * A realm's upstream OpenID Connect providers are rows of
 * `realm_upstream_providers`, their configs sealed with the server's signer.
 * The provider is the fake OpenID Provider of the upstream OIDC library,
 * served from a local HTTPS fixture that only the test-only egress client
 * reaches; discovery, the key set and the code exchange cross TLS to it. The
 * browser is a cookie jar; the person signing in at the provider is
 * `provider.authorize()`.
 *
 * Covers the acceptance criteria of #639:
 *
 * - a first sign-in creates one user, one credential (`oidc_<alias>`, the
 *   external `sub`, `{ kind: 'upstream', iss, verified, label }`) and the provider's
 *   claims as attributes of its source, in one go; a second one signs the
 *   same user in;
 * - a stored credential stands only under the issuer it was created with;
 * - an account that holds a passkey never completes through the provider
 *   alone, whatever the MFA policy; one without signs in through it alone;
 * - an account holding the same email gets no match: a new account is
 *   created, the other is untouched;
 * - an unknown identity first asks, at the
 *   `upstream_link` step, whether it starts a new account (#670): these
 *   tests answer "create"; `upstream-link.integration.test.ts` covers the
 *   link to an existing account;
 * - with sign-up off an unknown identity creates nothing;
 * - an account that `db:import-users` made with an identity at the provider, and
 *   no password, is signed in to through it (#1343);
 * - the provider's verified switch off leaves the account and its address
 *   unverified, whatever the provider said;
 * - the provider's claim mappers (#713) store the claims they name under the
 *   provider's source, unverified, at every sign-in, and no query that finds
 *   an account takes one of their values;
 * - an address the provider sent that no token may carry is kept on the
 *   account, and the tokens of the sign-in work without it (#1848);
 * - a new account of a realm with a user profile schema is asked for the
 *   required details the provider did not send, before the client (#1506);
 * - a hidden provider is listed nowhere and reachable by `qauth_upstream`;
 * - a callback replayed in another browser is refused before any code is
 *   redeemed, and the original browser still completes;
 * - a cancel at the provider goes back to the ceremony page and sends
 *   nothing to the client;
 * - the whole flow works without JavaScript, on form posts and links.
 *
 * Each deployment the criteria differ in (sign-up on or off, a seeded error
 * page) is booted once, in a block of its own.
 *
 * Locally the suite skips when no Docker daemon is reachable; on CI it fails
 * (`requireDockerOrSkip`).
 */

const ORIGIN = 'https://auth.example.com';
/** An operator-flagged first-party client (`web_redirect`): its codes need no consent screen. */
const CLIENT_ID = 'portal';
const REDIRECT_URI = 'https://portal.example.com/auth/callback';
const STATE = 'upstream-state';

/** The listed provider, and a hidden one only `qauth_upstream` reaches. */
const TYPE = 'oidc_corp';
const HIDDEN_TYPE = 'oidc_partner';
/** QAuth's registration at the fake provider. */
const UPSTREAM_CLIENT_ID = 'qauth-corp';
const UPSTREAM_CLIENT_SECRET = 'an-upstream-client-secret-of-some-length-0042';

const EMAIL = 'ada@example.com';
/** The person signing in at the provider: an address the provider vouches for. */
const PERSON: FakeSignIn = {
  sub: 'corp-user-1',
  claims: { email: EMAIL, email_verified: true, name: 'Ada Lovelace' },
};

/** The page titles of `helpers/upstream-pages.ts`, written out: app modules read the environment at import. */
const WAITING_TITLE = 'Continuing to your sign-in provider';
const ERROR_TITLE = 'We could not sign you in';

const IDENTIFIER = stepUrn('identifier');
const UPSTREAM = stepUrn('upstream');
const EMAIL_CODE = stepUrn('email_code');
const TOTP_SETUP = stepUrn('totp_setup');
const UPSTREAM_LINK = stepUrn('upstream_link');
const PROFILE = stepUrn('profile');
const SIGN_IN_FAILED = 'urn:qauth:event:user.sign_in_failed:v1-rc.0';
const REGISTERED = 'urn:qauth:event:user.registered:v1-rc.0';
const SIGNED_IN = 'urn:qauth:event:user.signed_in:v1-rc.0';
/** An interaction id: 43 base64url characters. */
const INTERACTION_ID = /^[A-Za-z0-9_-]{43}$/;

/** The environment variables a block sets beyond the base environment, cleared after it. */
const BLOCK_VARIABLES = [
  'ALLOW_SIGN_UP',
  'AUTHORIZE_RATE_LIMIT',
  'AUTHORIZE_RATE_LIMIT_LENIENT',
  'CEREMONY_APP_ERROR_PAGE',
];

/** The callback URL the provider of `type` sends the browser back to. */
function callbackUrlOf(type: string): string {
  return `${ORIGIN}/upstream/${type}/callback`;
}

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

/** The code a redirect to the client carries, with the request's `state` and `iss`. */
function codeAt(location: unknown): string {
  const url = new URL(String(location));
  expect(`${url.origin}${url.pathname}`).toBe(REDIRECT_URI);
  expect(url.searchParams.get('state')).toBe(STATE);
  expect(url.searchParams.get('iss')).toBe(ORIGIN);
  const code = url.searchParams.get('code');
  expect(code).toMatch(/.+/);
  return code as string;
}

/** The one error page: 400, its text and a trace id, and no redirect anywhere. */
function expectErrorPage(response: LightMyRequestResponse): void {
  expect(response.statusCode, response.body).toBe(400);
  expect(response.body).toContain(ERROR_TITLE);
  expect(response.body).toMatch(/<code>[^<]+<\/code>/);
  expect(response.headers['location']).toBeUndefined();
}

describe('the upstream sign-in flow and new accounts (#639, real containers)', () => {
  let infra: E2eInfrastructure | undefined;
  let jwt: PemKeyPair | undefined;
  let fixture: LocalHttpsFixture | undefined;
  let provider: FakeProvider;
  /** The key the client authenticates with (`private_key_jwt`). */
  let clientKey: ClientAssertionKey;
  let dockerUp = false;

  beforeAll(async () => {
    dockerUp = await requireDockerOrSkip();
    if (!dockerUp) return;
    clientKey = await clientAssertionKey();
    infra = await startE2eInfrastructure();
    jwt = await generateJwtPem();
    // The provider lives at the fixture's origin: it is started first.
    fixture = await startLocalHttpsFixture();
    const served = await createFakeProvider({ issuer: fixture.origin });
    served.register({
      clientId: UPSTREAM_CLIENT_ID,
      method: 'client_secret_basic',
      clientSecret: UPSTREAM_CLIENT_SECRET,
      redirectUris: [callbackUrlOf(TYPE), callbackUrlOf(HIDDEN_TYPE)],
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
  }, 240_000);

  afterAll(async () => {
    await fixture?.close();
    await infra?.teardown();
  });

  /** A deployment of one block: booted once, its state reset and seeded before each test. */
  interface BlockServer {
    readonly app: () => FastifyInstance;
    readonly realmId: () => string;
  }

  /**
   * The server's log lines in the current test, from warnings up (from
   * `info` up in a block that asks for it): a refusal answers the same page
   * whatever its cause, and a fault only its trace id, so an assertion on an
   * answer carries them to say why.
   */
  const serverLog: string[] = [];

  /** The request ids of this test's `upstream sign-in refused` log lines (#1106), in order. */
  function refusalLogIds(): string[] {
    return serverLog.flatMap((line) => {
      try {
        const entry = JSON.parse(line) as { msg?: unknown; reqId?: unknown };
        return entry.msg === 'upstream sign-in refused' &&
          typeof entry.reqId === 'string'
          ? [entry.reqId]
          : [];
      } catch {
        return [];
      }
    });
  }

  /** `body`, with the server's warnings and errors of this test after it. */
  function withServerLog(body: string): string {
    return serverLog.length === 0
      ? body
      : `${body}\nserver log:\n${serverLog.join('')}`;
  }

  /**
   * Boot a deployment for the enclosing block with `environment` over the
   * base one, its egress through the test-only client, its log from
   * `logLevel` up, and before each test reset it and seed the client and the
   * two providers.
   */
  function bootForBlock(
    environment: Record<string, string>,
    logLevel: 'info' | 'warn' = 'warn'
  ): BlockServer {
    let booted: BootedAuthServer | undefined;
    let realmId = '';

    beforeAll(async () => {
      if (!dockerUp || infra === undefined || jwt === undefined) return;
      booted = await bootAuthServer(
        {
          ...baseEnvironment(infra, jwt),
          // Each test runs several authorization requests from one address.
          AUTHORIZE_RATE_LIMIT: '10000',
          AUTHORIZE_RATE_LIMIT_LENIENT: '10000',
          ...environment,
        },
        {
          egressClientFactory: createTestEgressClient,
          logStream: { write: (line: string) => void serverLog.push(line) },
          logLevel,
        }
      );
    }, 240_000);

    afterAll(async () => {
      await booted?.close();
      booted = undefined;
      for (const name of BLOCK_VARIABLES) delete process.env[name];
    });

    beforeEach(async (ctx) => {
      if (!dockerUp || booted === undefined) {
        ctx.skip();
        return;
      }
      realmId = await seed(booted.app);
      serverLog.length = 0;
    }, 120_000);

    return {
      app: () => {
        if (booted === undefined) throw new Error('server not booted');
        return booted.app;
      },
      realmId: () => realmId,
    };
  }

  /** Reset the deployment; seed the first-party client and the realm's two providers. */
  async function seed(app: FastifyInstance): Promise<string> {
    await resetE2eState(app);
    await withoutProfileFields(app);
    const realm = await app.repositories.realms.findByName(E2E_REALM_NAME);
    if (!realm) throw new Error('default realm missing');
    await app.repositories.oauthClients.create({
      realmId: realm.id,
      clientId: CLIENT_ID,
      clientSecretHash: 'unused',
      tokenEndpointAuthMethod: 'private_key_jwt',
      jwks: clientJwks(clientKey),
      name: 'Developer Portal',
      redirectUris: [REDIRECT_URI],
      scopes: ['openid', 'email'],
      grantTypes: ['authorization_code', 'refresh_token'],
      enabled: true,
      requirePkce: true,
      // A seeded client: its redirect URI receives authorization errors.
      provisionedByOperator: true,
    });
    // The operator flags it first-party (ADR-017 Decision 2), as the seed
    // manifest does: an account the flow creates gets its code with no
    // consent screen.
    await app.dbPool.query(
      `UPDATE oauth_clients
          SET first_party_profile = 'web_redirect', first_party_reason = 'The developer portal.'
        WHERE client_id = $1`,
      [CLIENT_ID]
    );
    await addProvider(app, realm.id, TYPE, {
      displayName: 'Corp',
      displayOrder: 0,
    });
    await addProvider(app, realm.id, HIDDEN_TYPE, {
      displayName: 'Partner',
      displayOrder: 1,
      hidden: true,
    });
    return realm.id;
  }

  /** A provider row of the realm, its config sealed with the server's signer as `api`. */
  async function addProvider(
    app: FastifyInstance,
    realmId: string,
    type: string,
    row: { displayName: string; displayOrder: number; hidden?: boolean }
  ): Promise<void> {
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
      type,
      displayName: row.displayName,
      displayOrder: row.displayOrder,
      hidden: row.hidden ?? false,
      enabled: true,
      marksVerified: true,
      config: await sealUpstreamOidcConfig(
        app.signer,
        { realmId, providerId: type, caller: 'api' },
        config
      ),
    });
  }

  /** A GET from the browser holding `jar`, which keeps what the answer sets. */
  async function get(
    app: FastifyInstance,
    jar: CookieJar,
    url: string
  ): Promise<LightMyRequestResponse> {
    const cookie = jar.header();
    const response = await app.inject({
      method: 'GET',
      url,
      headers: cookie === undefined ? {} : { cookie },
    });
    jar.absorb(response.headers['set-cookie']);
    return response;
  }

  /** The client's authorization request, with `extra` parameters. */
  function authorizeUrl(extra: Record<string, string> = {}): string {
    return `/oauth/authorize?${new URLSearchParams({
      response_type: 'code',
      client_id: CLIENT_ID,
      redirect_uri: REDIRECT_URI,
      scope: 'openid email',
      code_challenge: pkcePair().challenge,
      code_challenge_method: 'S256',
      state: STATE,
      ...extra,
    }).toString()}`;
  }

  /** A provider started for a request: its interaction and the provider's URL on the waiting page. */
  interface Started {
    readonly interactionId: string;
    readonly providerRequest: URL;
  }

  /**
   * Follow the authorization endpoint's redirect to the start of `type` and
   * read the waiting page: its link is the provider's authorization request.
   */
  async function waitingPage(
    app: FastifyInstance,
    jar: CookieJar,
    routed: LightMyRequestResponse,
    type: string
  ): Promise<Started> {
    expect(routed.statusCode, withServerLog(routed.body)).toBe(302);
    const start = new URL(String(routed.headers['location']), ORIGIN);
    expect(start.pathname).toBe(`/interaction/v1-rc.0/upstream/${type}/start`);
    const interactionId = start.searchParams.get('interaction') ?? '';
    expect(interactionId).toMatch(INTERACTION_ID);
    const page = await get(app, jar, `${start.pathname}${start.search}`);
    expect(page.statusCode, withServerLog(page.body)).toBe(200);
    expect(page.body).toContain(WAITING_TITLE);
    // It needs no JavaScript: a refresh, and a link beside it.
    expect(page.body).toContain('http-equiv="refresh"');
    const link = /<a class="alt-action" href="([^"]+)"/.exec(page.body)?.[1];
    if (link === undefined)
      throw new Error('no provider link on the waiting page');
    const providerRequest = new URL(decodeHtmlEntities(link));
    expect(`${providerRequest.origin}${providerRequest.pathname}`).toBe(
      provider.authorizationEndpoint
    );
    expect(providerRequest.searchParams.get('redirect_uri')).toBe(
      callbackUrlOf(type)
    );
    return { interactionId, providerRequest };
  }

  /** Route the client's request, with `extra` parameters, to `type` with `qauth_upstream`, up to the waiting page. */
  async function startProvider(
    app: FastifyInstance,
    jar: CookieJar,
    type = TYPE,
    extra: Record<string, string> = {}
  ): Promise<Started> {
    const routed = await get(
      app,
      jar,
      authorizeUrl({ qauth_upstream: type, ...extra })
    );
    return waitingPage(app, jar, routed, type);
  }

  /** The provider's callback with the response `params`, from the browser holding `jar`. */
  function callbackAt(
    app: FastifyInstance,
    jar: CookieJar,
    type: string,
    params: Record<string, string>
  ): Promise<LightMyRequestResponse> {
    return get(
      app,
      jar,
      `/upstream/${type}/callback?${new URLSearchParams(params).toString()}`
    );
  }

  /** Start `type` for a request with `extra` parameters, sign `person` in at the provider, and come back to the callback. */
  async function signInAtProvider(
    app: FastifyInstance,
    jar: CookieJar,
    person: FakeSignIn = PERSON,
    type = TYPE,
    extra: Record<string, string> = {}
  ): Promise<LightMyRequestResponse> {
    const started = await startProvider(app, jar, type, extra);
    const answer = provider.authorize(started.providerRequest, person);
    expect(answer['error']).toBeUndefined();
    return callbackAt(app, jar, type, answer);
  }

  /**
   * Start the provider and sign the person in there, end the interaction of
   * the realm `realmId` meanwhile (as its expiry does), and come back to the
   * callback (#1106).
   */
  async function callbackAfterExpiry(
    app: FastifyInstance,
    realmId: string
  ): Promise<LightMyRequestResponse> {
    const jar = new CookieJar();
    const started = await startProvider(app, jar);
    const answer = provider.authorize(started.providerRequest, PERSON);
    const idHash = createHash('sha256')
      .update(started.interactionId)
      .digest('hex');
    await app.redis.del(
      `interaction:${realmId}:${idHash}`,
      `interaction-turn:${realmId}:${idHash}`
    );
    return callbackAt(app, jar, TYPE, answer);
  }

  /** The step read of the interaction `id`, as the ceremony app's server makes it. */
  async function stepOf(app: FastifyInstance, id: string) {
    const response = await app.inject({
      method: 'GET',
      url: `${INTERACTION_API_PREFIX}/${id}`,
    });
    expect(response.statusCode, response.body).toBe(200);
    return response.json() as {
      step: string;
      csrf: string;
      alternatives: string[];
      params: Record<string, unknown>;
      error?: string;
      trace_id?: string;
      notice?: string;
    };
  }

  /** Answer a step of `id` with a form post from the ceremony page in the browser holding `jar`. */
  async function answerStep(
    app: FastifyInstance,
    jar: CookieJar,
    id: string,
    fields: Record<string, string>
  ): Promise<LightMyRequestResponse> {
    const { csrf } = await stepOf(app, id);
    const response = await app.inject({
      method: 'POST',
      url: `${INTERACTION_API_PREFIX}/${id}/answer`,
      headers: {
        'content-type': 'application/x-www-form-urlencoded',
        origin: ORIGIN,
        'sec-fetch-site': 'same-origin',
        cookie: jar.header() ?? '',
      },
      payload: new URLSearchParams({ csrf, ...fields }).toString(),
    });
    jar.absorb(response.headers['set-cookie']);
    return response;
  }

  /**
   * An unknown identity's callback (#670): the ceremony page asks whether it
   * starts a new account; the browser holding `jar` answers "create" as a
   * plain form post. Returns where the answer leads: a `303` to the next
   * step's ceremony page, or the page that leaves the realm origin for the
   * client with the code (#619).
   */
  async function createAtChoice(
    app: FastifyInstance,
    jar: CookieJar,
    callback: LightMyRequestResponse,
    name = 'Corp',
    type = TYPE
  ): Promise<string> {
    expect(callback.statusCode, withServerLog(callback.body)).toBe(303);
    const id = ceremonyIdOf(callback.headers['location']);
    const step = await stepOf(app, id);
    expect(step.step).toBe(UPSTREAM_LINK);
    expect(step.params[UPSTREAM_LINK]).toEqual({
      provider: { provider: type, name },
      create: true,
    });
    const response = await answerStep(app, jar, id, {
      type: UPSTREAM_LINK,
      decision: 'create',
    });
    if (response.statusCode !== 303) {
      expect(response.statusCode, withServerLog(response.body)).toBe(200);
    }
    return formAnswerTarget(response);
  }

  /**
   * `person`, whom no account knows, comes back from the provider: the choice
   * offers the existing account only, and an answer that asks for a new one is
   * refused. Nothing is created, and nobody is signed in.
   */
  async function expectNoNewAccount(
    app: FastifyInstance,
    person: FakeSignIn
  ): Promise<void> {
    const usersBefore = await users(app);
    const jar = new CookieJar();

    const callback = await signInAtProvider(app, jar, person);

    expect(callback.statusCode, withServerLog(callback.body)).toBe(303);
    const id = ceremonyIdOf(callback.headers['location']);
    const step = await stepOf(app, id);
    expect(step.step).toBe(UPSTREAM_LINK);
    expect(step.params[UPSTREAM_LINK]).toEqual({
      provider: { provider: TYPE, name: 'Corp' },
      create: false,
    });
    const created = await answerStep(app, jar, id, {
      type: UPSTREAM_LINK,
      decision: 'create',
    });
    expect(created.statusCode, withServerLog(created.body)).toBe(400);
    expect(jar.get(SESSION_COOKIE)).toBeUndefined();
    expect(await users(app)).toBe(usersBefore);
    expect(await credentialsOf(app, TYPE)).toBe(0);
    expect(await events(app, REGISTERED)).toEqual([]);
    expect(await codes(app)).toBe(0);
  }

  /** The callback of an account that needs nothing more: the browser is signed in, and gets the code. */
  function codeAtCallback(
    jar: CookieJar,
    callback: LightMyRequestResponse
  ): string {
    expect(callback.statusCode, withServerLog(callback.body)).toBe(303);
    expect(jar.get(SESSION_COOKIE)).toBeDefined();
    return codeAt(callback.headers['location']);
  }

  async function count(
    app: FastifyInstance,
    sql: string,
    params: unknown[] = []
  ) {
    const { rows } = await app.dbPool.query<{ count: string }>(sql, params);
    return Number(rows[0]?.count ?? 0);
  }

  const users = (app: FastifyInstance) =>
    count(app, 'SELECT count(*) AS count FROM users');
  const credentialsOf = (app: FastifyInstance, type: string) =>
    count(
      app,
      'SELECT count(*) AS count FROM user_credentials WHERE provider_type = $1',
      [type]
    );
  const sessions = (app: FastifyInstance) =>
    count(app, 'SELECT count(*) AS count FROM sessions');
  const codes = (app: FastifyInstance) =>
    count(app, 'SELECT count(*) AS count FROM authorization_codes');

  /** The upstream sign-in's events of `type` (`method: upstream`), oldest first. */
  async function events(app: FastifyInstance, type: string) {
    const { rows } = await app.dbPool.query<{
      data: Record<string, unknown>;
      subject_id: string | null;
    }>('SELECT data, subject_id FROM events WHERE type = $1 ORDER BY seq', [
      type,
    ]);
    return rows.filter((row) => row.data['method'] === 'upstream');
  }

  /** The subjects of the upstream sign-in's events of `type`, oldest first. */
  async function subjectsOf(app: FastifyInstance, type: string) {
    return (await events(app, type)).map((event) => event.subject_id);
  }

  /** The reasons of the refused upstream sign-ins, oldest first. */
  async function refusals(app: FastifyInstance): Promise<unknown[]> {
    return (await events(app, SIGN_IN_FAILED)).map(
      (event) => event.data['reason']
    );
  }

  /** The account's credential of `type` for the person's `sub`. */
  async function credentialOf(
    app: FastifyInstance,
    realmId: string,
    type = TYPE,
    sub = PERSON.sub
  ) {
    const credential =
      await app.repositories.userCredentials.findByRealmProviderSub(
        realmId,
        type,
        sub
      );
    if (credential === undefined)
      throw new Error(`no ${type} credential for ${sub}`);
    return credential;
  }

  /** The attributes of the account from `source`, by key. */
  async function attributesOf(
    app: FastifyInstance,
    userId: string,
    source = TYPE
  ) {
    const rows = await app.repositories.userAttributes.findByUserIdAndSource(
      userId,
      source
    );
    return rows
      .map((row) => ({
        key: row.attrKey,
        value: row.attrValue,
        verified: row.verified,
      }))
      .sort((a, b) => a.key.localeCompare(b.key));
  }

  /**
   * Block the end-user IP `address` in the realm's round limits for ten
   * minutes, as its hard limit of failed rounds does (ADR-017 Decision 7):
   * every sign-in round from it is throttled. The key is the IP's HMAC under
   * the realm's cookie key, as the server's round limiter writes it.
   */
  async function blockAddress(
    app: FastifyInstance,
    address: string
  ): Promise<void> {
    const { createServerDigests } = await import('./helpers/password-attempts');
    const { clientAddressKey } = await import('./helpers/client-address');
    const realmId = (await app.repositories.realms.findByName(E2E_REALM_NAME))
      ?.id;
    if (realmId === undefined) throw new Error('default realm missing');
    const hmac = await createServerDigests(app).ipDigest({
      realmId,
      identifier: clientAddressKey({ ip: address } as Parameters<
        typeof clientAddressKey
      >[0]),
    });
    const ttl = 10 * 60_000;
    await app.redis.set(
      `round-limits:{${realmId}}:ip:${hmac}:block`,
      String(Date.now() + ttl),
      'PX',
      ttl
    );
  }

  /** Give the account a passkey: a `webauthn` credential, as an enrolment stores it. */
  async function addPasskey(
    app: FastifyInstance,
    realmId: string,
    userId: string
  ): Promise<void> {
    await app.repositories.userCredentials.create({
      userId,
      realmId,
      providerType: 'webauthn',
      externalSub: 'Y3JlZGVudGlhbC0x',
      credentialData: {
        public_key: 'pQECAyYgASFYIK_voW-Xypst',
        algorithm: -7,
        sign_count: 0,
        transports: ['internal'],
        backup_eligible: true,
        backed_up: true,
        aaguid: '00000000-0000-0000-0000-000000000000',
        rp_id: 'auth.example.com',
        user_handle: 'dXNlci1oYW5kbGU',
        nickname: null,
        created_at: Date.now(),
        last_used_at: null,
        sign_counter_regressed_at: null,
      },
    });
  }

  describe('with sign-up on', () => {
    // From `info` up: a refusal's log line names the request a refused step's trace id is (#1106).
    const server = bootForBlock({ ALLOW_SIGN_UP: 'true' }, 'info');

    /** Set the realm's policies `update`, as an admin does (#516). */
    async function realmPolicies(
      app: FastifyInstance,
      update: Record<string, Record<string, unknown>>
    ): Promise<void> {
      const current = await app.policyStore.get(server.realmId());
      if (current === undefined) throw new Error('no policies for the realm');
      await app.policyStore.update(server.realmId(), update, {
        expectedVersion: current.version,
      });
      app.realmHostCache.clear();
    }

    describe('a first sign-in through the provider', () => {
      it('creates one user, one credential and the provider attributes of its source, and issues the code', async () => {
        const app = server.app();
        const usersBefore = await users(app);
        const jar = new CookieJar();

        codeAt(
          await createAtChoice(app, jar, await signInAtProvider(app, jar))
        );

        expect(jar.get(SESSION_COOKIE)).toBeDefined();
        expect(await codes(app)).toBe(1);
        expect(await users(app)).toBe(usersBefore + 1);
        expect(await credentialsOf(app, TYPE)).toBe(1);
        const credential = await credentialOf(app, server.realmId());
        // The credential that created the account is its primary identity (#846).
        expect(credential).toMatchObject({
          providerType: TYPE,
          externalSub: PERSON.sub,
          isPrimary: true,
        });
        expect(credential.credentialData).toEqual({
          kind: 'upstream',
          iss: provider.issuer,
          verified: true,
          // What the person knows the identity by (#1507).
          label: EMAIL,
        });
        // The provider's claims, under its source only; `email` verified as the provider said.
        expect(await attributesOf(app, credential.userId)).toEqual([
          { key: 'email', value: EMAIL, verified: true },
          { key: 'name', value: 'Ada Lovelace', verified: false },
        ]);
        const { rows } = await app.dbPool.query<{ source: string }>(
          'SELECT DISTINCT source FROM user_attributes WHERE user_id = $1',
          [credential.userId]
        );
        expect(rows.map((row) => row.source)).toEqual([TYPE]);
        expect(await subjectsOf(app, REGISTERED)).toEqual([credential.userId]);
        expect(await subjectsOf(app, SIGNED_IN)).toEqual([credential.userId]);
      });

      it("goes from the first step's provider button to the code on form posts and links alone", async () => {
        const app = server.app();
        const jar = new CookieJar();
        const ceremony = await get(app, jar, authorizeUrl());
        expect(ceremony.statusCode, ceremony.body).toBe(302);
        const id = ceremonyIdOf(ceremony.headers['location']);

        const picked = await answerStep(app, jar, id, {
          type: UPSTREAM,
          provider: TYPE,
        });
        const answer = provider.authorize(
          new URL(leavePageTarget(picked)),
          PERSON
        );
        expect(answer['error']).toBeUndefined();

        codeAt(
          await createAtChoice(
            app,
            jar,
            await callbackAt(app, jar, TYPE, answer)
          )
        );
        expect(await credentialsOf(app, TYPE)).toBe(1);
      });

      it('shows what the provider sent and asks for a required field it did not, before the redirect to the client (#1506)', async () => {
        const app = server.app();
        const field = (name: string, label: string, required: boolean) => ({
          name,
          label,
          help: null,
          type: 'text',
          required,
          editor: 'user',
          validators: [],
        });
        await realmPolicies(app, {
          userProfile: {
            fields: [
              field('name', 'Name', true),
              field('department', 'Department', true),
            ],
          },
        });
        const jar = new CookieJar();

        const asked = await createAtChoice(
          app,
          jar,
          await signInAtProvider(app, jar)
        );
        const id = ceremonyIdOf(asked);
        const step = await stepOf(app, id);
        expect(step.step).toBe(PROFILE);
        expect(step.params[PROFILE]).toMatchObject({
          purpose: 'first_upstream',
          fields: [{ name: 'name' }, { name: 'department' }],
        });
        // Nothing here offers or joins another account. "Not you?" is beside
        // every step that can show the person's account.
        expect(step.alternatives).toEqual([IDENTIFIER]);
        expect(await codes(app)).toBe(0);
        const personal = await get(
          app,
          jar,
          `${INTERACTION_API_PREFIX}/${id}/personal`
        );
        expect(
          personal.json<{ data: Record<string, unknown> }>().data[PROFILE]
        ).toMatchObject({
          values: { name: 'Ada Lovelace' },
        });

        const answered = await answerStep(app, jar, id, {
          type: PROFILE,
          'values.name': 'Ada Lovelace',
          'values.department': 'Engines',
        });
        codeAt(leavePageTarget(answered));
        const { userId } = await credentialOf(app, server.realmId());
        const { rows } = await app.dbPool.query<{
          attr_key: string;
          verified: boolean;
        }>(
          `SELECT attr_key, verified FROM user_attributes
            WHERE user_id = $1 AND source = 'self_reported' ORDER BY attr_key`,
          [userId]
        );
        expect(rows).toEqual([
          { attr_key: 'department', verified: false },
          { attr_key: 'name', verified: false },
        ]);

        // The next sign-in through the provider asks nothing.
        const second = new CookieJar();
        codeAtCallback(second, await signInAtProvider(app, second));
      });
    });

    describe('an address no token may carry (#1848)', () => {
      /** A letter outside ASCII before the `@`, in an address the provider vouches for. */
      const UNUSUAL_EMAIL = 'jürgen@example.com';
      const UNUSUAL_PERSON: FakeSignIn = {
        sub: 'corp-user-1848',
        claims: {
          email: UNUSUAL_EMAIL,
          email_verified: true,
          name: 'Jürgen Example',
        },
      };

      /** A form post of the client to `url`, authenticated with its key. */
      async function asClient(
        app: FastifyInstance,
        url: string,
        form: Record<string, string>
      ): Promise<LightMyRequestResponse> {
        const response = await app.inject({
          method: 'POST',
          url,
          headers: { 'content-type': 'application/x-www-form-urlencoded' },
          payload: new URLSearchParams({
            client_id: CLIENT_ID,
            ...(await clientAssertionFields(clientKey, CLIENT_ID, ORIGIN)),
            ...form,
          }).toString(),
        });
        expect(response.statusCode, withServerLog(response.body)).toBe(200);
        return response;
      }

      it('is kept on the account and left out of the tokens, which userinfo, introspection and revocation accept', async () => {
        const app = server.app();
        const jar = new CookieJar();
        const pkce = pkcePair();
        const code = codeAt(
          await createAtChoice(
            app,
            jar,
            await signInAtProvider(app, jar, UNUSUAL_PERSON, TYPE, {
              code_challenge: pkce.challenge,
            })
          )
        );
        const { userId } = await credentialOf(
          app,
          server.realmId(),
          TYPE,
          UNUSUAL_PERSON.sub
        );
        // As the provider sent it, and verified as the provider said.
        expect(await attributesOf(app, userId)).toContainEqual({
          key: 'email',
          value: UNUSUAL_EMAIL,
          verified: true,
        });

        const tokens = (
          await asClient(app, '/oauth/token', {
            grant_type: 'authorization_code',
            code,
            redirect_uri: REDIRECT_URI,
            code_verifier: pkce.verifier,
          })
        ).json<{ access_token: string; id_token: string }>();
        const accessClaims = decodeJwtClaims(tokens.access_token);
        // The scope was granted: only the address keeps the claims out.
        expect(accessClaims).toMatchObject({
          sub: userId,
          scope: 'openid email',
        });
        const idClaims = decodeJwtClaims(tokens.id_token);
        expect(idClaims).toMatchObject({ sub: userId });
        for (const claims of [accessClaims, idClaims]) {
          expect(claims).not.toHaveProperty('email');
          expect(claims).not.toHaveProperty('email_verified');
        }

        const userinfo = await app.inject({
          method: 'GET',
          url: '/oauth/userinfo',
          headers: { authorization: `Bearer ${tokens.access_token}` },
        });
        expect(userinfo.statusCode, withServerLog(userinfo.body)).toBe(200);
        expect(userinfo.json()).toEqual({ sub: userId });

        const token = tokens.access_token;
        expect(
          (await asClient(app, '/oauth/introspect', { token })).json()
        ).toMatchObject({ active: true, sub: userId });
        await asClient(app, '/oauth/revoke', {
          token,
          token_type_hint: 'access_token',
        });
        expect(
          (await asClient(app, '/oauth/introspect', { token })).json()
        ).toEqual({ active: false });
      });
    });

    describe('a returning sign-in', () => {
      it('signs the same user in again for the same subject, creating nothing', async () => {
        const app = server.app();
        const first = new CookieJar();
        codeAt(
          await createAtChoice(app, first, await signInAtProvider(app, first))
        );
        const { userId } = await credentialOf(app, server.realmId());
        const usersAfterFirst = await users(app);

        const second = new CookieJar();
        codeAtCallback(second, await signInAtProvider(app, second));

        expect(await users(app)).toBe(usersAfterFirst);
        expect(await credentialsOf(app, TYPE)).toBe(1);
        expect(await events(app, REGISTERED)).toHaveLength(1);
        expect(await subjectsOf(app, SIGNED_IN)).toEqual([userId, userId]);
      });
    });

    describe('a request that needs a new sign-in (ADR-007 §2)', () => {
      /** The provider answers from a session two days old, and says so. */
      const fromSession = (): FakeSignIn => ({
        ...PERSON,
        claims: {
          ...PERSON.claims,
          auth_time: Math.floor(Date.now() / 1000) - 2 * 86_400,
        },
      });
      it.each([
        ['prompt=login', { prompt: 'login' }],
        ['max_age', { max_age: '3600' }],
      ])(
        'asks the provider for one with %s, and takes no older one',
        async (_name, extra) => {
          const app = server.app();
          const jar = new CookieJar();
          await createAtChoice(app, jar, await signInAtProvider(app, jar));
          const before = await codes(app);

          // The session just made rests on an answer that showed no sign-in:
          // it does not meet the request, however recent it is.
          const routed = await get(
            app,
            jar,
            authorizeUrl({ ...extra, qauth_upstream: TYPE })
          );
          const { providerRequest } = await waitingPage(app, jar, routed, TYPE);
          expect(providerRequest.searchParams.get('prompt')).toBe('login');
          expect(providerRequest.searchParams.get('max_age')).toBe('0');
          const stale = await callbackAt(
            app,
            jar,
            TYPE,
            provider.authorize(providerRequest, fromSession())
          );
          const refused = await stepOf(
            app,
            ceremonyIdOf(stale.headers['location'])
          );
          expect(refused.step).toBe(UPSTREAM);
          expect(refused.error).toBe('provider_error');
          expect(await codes(app)).toBe(before);

          // One that shows a new sign-in finishes the same request, and its
          // session serves the next one within the window.
          const again = await get(
            app,
            jar,
            authorizeUrl({ ...extra, qauth_upstream: TYPE })
          );
          const second = await waitingPage(app, jar, again, TYPE);
          codeAtCallback(
            jar,
            await callbackAt(
              app,
              jar,
              TYPE,
              provider.authorize(second.providerRequest, PERSON)
            )
          );
          const next = await get(app, jar, authorizeUrl(extra));
          codeAt(next.headers['location']);
        }
      );

      it('takes a provider that does not say when as one that shows none', async () => {
        const app = server.app();
        const jar = new CookieJar();
        await createAtChoice(app, jar, await signInAtProvider(app, jar));
        const before = await codes(app);
        const routed = await get(
          app,
          jar,
          authorizeUrl({ prompt: 'login', qauth_upstream: TYPE })
        );
        const { providerRequest } = await waitingPage(app, jar, routed, TYPE);
        const silent = await callbackAt(
          app,
          jar,
          TYPE,
          provider.authorize(providerRequest, {
            ...PERSON,
            claims: { ...PERSON.claims, auth_time: undefined },
          })
        );
        const refused = await stepOf(
          app,
          ceremonyIdOf(silent.headers['location'])
        );
        expect(refused.error).toBe('provider_error');
        expect(await codes(app)).toBe(before);
      });

      it('asks for one when a device’s consent needs it, and then lets the person allow it', async () => {
        const app = server.app();
        await app.repositories.oauthClients.create({
          realmId: server.realmId(),
          clientId: 'agent-cli',
          clientSecretHash: 'unused-public-client',
          tokenEndpointAuthMethod: 'none',
          name: 'Agent CLI',
          redirectUris: [],
          responseTypes: [],
          scopes: ['write:files'],
          grantTypes: ['urn:ietf:params:oauth:grant-type:device_code'],
          environment: 'production',
          enabled: true,
        });
        const jar = new CookieJar();
        await createAtChoice(app, jar, await signInAtProvider(app, jar));
        const authorization = await app.inject({
          method: 'POST',
          url: '/oauth/device_authorization',
          headers: { 'content-type': 'application/x-www-form-urlencoded' },
          payload: new URLSearchParams({
            client_id: 'agent-cli',
            scope: 'write:files',
          }).toString(),
        });
        expect(
          authorization.statusCode,
          withServerLog(authorization.body)
        ).toBe(200);
        const { verification_uri_complete: entry } = authorization.json() as {
          verification_uri_complete: string;
        };
        /** Confirm the device from its confirmation page and allow it at the consent. */
        const allow = async (
          confirmId: string
        ): Promise<LightMyRequestResponse> => {
          const confirmed = await answerStep(app, jar, confirmId, {
            type: stepUrn('device_confirm'),
            decision: 'confirm',
          });
          return answerStep(
            app,
            jar,
            ceremonyIdOf(confirmed.headers['location']),
            {
              type: stepUrn('consent'),
              decision: 'allow',
            }
          );
        };

        const { pathname, search } = new URL(entry);
        const opened = await get(app, jar, `${pathname}${search}`);
        // The session shows no sign-in at the provider: a new one is asked for.
        const sentBack = await allow(ceremonyIdOf(opened.headers['location']));
        expect(sentBack.statusCode, withServerLog(sentBack.body)).toBe(303);
        const signInId = ceremonyIdOf(sentBack.headers['location']);
        const picked = await answerStep(app, jar, signInId, {
          type: UPSTREAM,
          provider: TYPE,
        });
        const providerRequest = new URL(leavePageTarget(picked));
        expect(providerRequest.searchParams.get('prompt')).toBe('login');
        expect(providerRequest.searchParams.get('max_age')).toBe('0');
        const back = await callbackAt(
          app,
          jar,
          TYPE,
          provider.authorize(providerRequest, PERSON)
        );
        expect(back.statusCode, withServerLog(back.body)).toBe(303);

        // The code entry starts over, and ends this time.
        const done = await allow(ceremonyIdOf(back.headers['location']));
        expect(done.statusCode, withServerLog(done.body)).toBe(303);
        const end = new URL(String(done.headers['location']), ORIGIN);
        expect(end.pathname).toBe('/device/status');
        expect(end.searchParams.get('result')).toBe('approved');
        // The approval names the linked account it rests on, so it ends with it.
        const { rows } = await app.dbPool.query<{
          upstream: string | null;
          timed: boolean;
        }>(
          `SELECT upstream, auth_time IS NOT NULL AS timed FROM authorization_codes
            WHERE issued_via = 'device_authorization'`
        );
        expect(rows).toEqual([{ upstream: TYPE, timed: true }]);
      });
    });

    describe('the issuer tie', () => {
      it('refuses a credential stored under another issuer as an unknown identity, and signs nobody in', async () => {
        const app = server.app();
        const first = new CookieJar();
        codeAt(
          await createAtChoice(app, first, await signInAtProvider(app, first))
        );
        const { userId } = await credentialOf(app, server.realmId());
        // The credential was created under another issuer that used the same `sub`.
        await app.dbPool.query(
          `UPDATE user_credentials
              SET credential_data = credential_data || '{"iss":"https://idp.retired.example"}'::jsonb
            WHERE provider_type = $1 AND external_sub = $2`,
          [TYPE, PERSON.sub]
        );
        const sessionsBefore = await sessions(app);
        const codesBefore = await codes(app);

        const jar = new CookieJar();
        const refused = await signInAtProvider(app, jar);

        expect(refused.statusCode, withServerLog(refused.body)).toBe(303);
        const step = await stepOf(
          app,
          ceremonyIdOf(refused.headers['location'])
        );
        expect(step).toMatchObject({
          step: UPSTREAM,
          error: 'unknown_identity',
        });
        expect(jar.get(SESSION_COOKIE)).toBeUndefined();
        expect(await sessions(app)).toBe(sessionsBefore);
        expect(await codes(app)).toBe(codesBefore);
        expect(await refusals(app)).toEqual(['issuer_mismatch']);
        expect(await subjectsOf(app, SIGN_IN_FAILED)).toEqual([userId]);
        expect(await credentialsOf(app, TYPE)).toBe(1);
      });
    });

    describe('an account with the same email', () => {
      it('gets no match: the provider creates a separate account and leaves the password account as it was', async () => {
        const app = server.app();
        const passwordUserId = await registerPasswordAccount(app, EMAIL);
        const passwordCredential = await credentialOf(
          app,
          server.realmId(),
          'password',
          EMAIL
        );
        const usersBefore = await users(app);

        const jar = new CookieJar();
        codeAt(
          await createAtChoice(app, jar, await signInAtProvider(app, jar))
        );

        expect(await users(app)).toBe(usersBefore + 1);
        const upstream = await credentialOf(app, server.realmId());
        expect(upstream.userId).not.toBe(passwordUserId);
        // The password account: its one credential, unchanged, and no attribute of the provider.
        expect(
          await credentialOf(app, server.realmId(), 'password', EMAIL)
        ).toEqual(passwordCredential);
        expect(
          await app.repositories.userCredentials.findAllByUserId(passwordUserId)
        ).toHaveLength(1);
        expect(await attributesOf(app, passwordUserId)).toEqual([]);
        expect(await subjectsOf(app, SIGNED_IN)).toEqual([upstream.userId]);
      });
    });

    describe('a callback replayed in another browser', () => {
      it('is refused before any code is redeemed and creates nothing, and the original browser still completes', async () => {
        const app = server.app();
        const usersBefore = await users(app);
        const jar = new CookieJar();
        const started = await startProvider(app, jar);
        const answer = provider.authorize(started.providerRequest, PERSON);
        const redeemedBefore = provider.tokenRequests.length;

        // Another browser: no flow cookie of the start.
        const elsewhere = new CookieJar();
        const replayed = await callbackAt(app, elsewhere, TYPE, answer);

        expectErrorPage(replayed);
        expect(provider.tokenRequests).toHaveLength(redeemedBefore);
        expect(elsewhere.get(SESSION_COOKIE)).toBeUndefined();
        expect(await users(app)).toBe(usersBefore);
        expect(await credentialsOf(app, TYPE)).toBe(0);
        expect(await refusals(app)).toEqual(['transaction_mismatch']);

        // The pending sign-in is still the original browser's.
        codeAt(
          await createAtChoice(
            app,
            jar,
            await callbackAt(app, jar, TYPE, answer)
          )
        );
        expect(provider.tokenRequests).toHaveLength(redeemedBefore + 1);
        expect(await users(app)).toBe(usersBefore + 1);
      });
    });

    describe('an account that holds a passkey', () => {
      // Upstream ranks below a passkey (ADR-017 Decision 4): the sign-in
      // cannot complete through the provider alone. This deployment serves
      // no passkey step (WebAuthn off), so no step can complete it: the
      // callback goes back to the ceremony page with the one code that says
      // nothing of the account (#1106).
      it('never completes through the provider alone, MFA off: no session and no code', async () => {
        const app = server.app();
        const first = new CookieJar();
        const created = await createAtChoice(
          app,
          first,
          await signInAtProvider(app, first)
        );
        codeAt(created);
        const { userId } = await credentialOf(app, server.realmId());
        await addPasskey(app, server.realmId(), userId);
        const sessionsBefore = await sessions(app);

        const jar = new CookieJar();
        const started = await startProvider(app, jar);
        const refused = await callbackAt(
          app,
          jar,
          TYPE,
          provider.authorize(started.providerRequest, PERSON)
        );

        expect(refused.statusCode, withServerLog(refused.body)).toBe(303);
        expect(ceremonyIdOf(refused.headers['location'])).toBe(
          started.interactionId
        );
        const step = await stepOf(app, started.interactionId);
        expect(step.step).toBe(UPSTREAM);
        expect(step.error).toBe('unknown_identity');
        expect(step.trace_id).toMatch(/.+/);
        expect(jar.get(SESSION_COOKIE)).toBeUndefined();
        expect(await sessions(app)).toBe(sessionsBefore);
        expect(await codes(app)).toBe(1);
        expect(await refusals(app)).toContain('step_not_available');
      });
    });

    describe("the provider's verified switch off", () => {
      it('leaves the account and its email unverified though the provider vouched for it, and asks for a code', async () => {
        const app = server.app();
        await app.repositories.realmUpstreamProviders.update(
          server.realmId(),
          TYPE,
          {
            marksVerified: false,
          }
        );
        const jar = new CookieJar();

        const created = await createAtChoice(
          app,
          jar,
          await signInAtProvider(app, jar)
        );

        const credential = await credentialOf(app, server.realmId());
        expect(credential.credentialData).toEqual({
          kind: 'upstream',
          iss: provider.issuer,
          verified: false,
          label: EMAIL,
        });
        expect(await attributesOf(app, credential.userId)).toEqual([
          { key: 'email', value: EMAIL, verified: false },
          { key: 'name', value: 'Ada Lovelace', verified: false },
        ]);
        // The address QAuth has not verified: the ceremony page asks for an emailed code.
        const id = ceremonyIdOf(created);
        expect((await stepOf(app, id)).step).toBe(EMAIL_CODE);
        expect(await codes(app)).toBe(0);
      });

      it('offers no new account to a person whose provider gives no address, which could never be verified', async () => {
        const app = server.app();
        await app.repositories.realmUpstreamProviders.update(
          server.realmId(),
          TYPE,
          {
            marksVerified: false,
          }
        );

        await expectNoNewAccount(app, {
          sub: PERSON.sub,
          claims: { name: 'Ada Lovelace' },
        });
      });

      it('turned off later, asserts the email of no account; off or deleted, the provider changes nothing', async () => {
        const app = server.app();
        const { resolveEmailClaims } = await import('./helpers/email-claims');
        const jar = new CookieJar();
        await createAtChoice(app, jar, await signInAtProvider(app, jar));
        const { userId } = await credentialOf(app, server.realmId());
        const account = { id: userId, realmId: server.realmId() };
        const asserted = { email: EMAIL, email_verified: true };
        const providers = app.repositories.realmUpstreamProviders;
        expect(await resolveEmailClaims(app, account)).toEqual(asserted);

        await providers.update(server.realmId(), TYPE, { enabled: false });
        expect(await resolveEmailClaims(app, account)).toEqual(asserted);

        await providers.update(server.realmId(), TYPE, {
          marksVerified: false,
        });
        expect(await resolveEmailClaims(app, account)).toEqual({});

        await providers.update(server.realmId(), TYPE, { marksVerified: true });
        expect(await resolveEmailClaims(app, account)).toEqual(asserted);

        await app.dbPool.query(
          'DELETE FROM realm_upstream_providers WHERE realm_id = $1',
          [server.realmId()]
        );
        expect(await resolveEmailClaims(app, account)).toEqual(asserted);
      });

      it('asserts the email the person proved by a code, though the switch is off', async () => {
        const app = server.app();
        const { resolveEmailClaims } = await import('./helpers/email-claims');
        await app.repositories.realmUpstreamProviders.update(
          server.realmId(),
          TYPE,
          {
            marksVerified: false,
          }
        );
        const jar = new CookieJar();
        await createAtChoice(app, jar, await signInAtProvider(app, jar));
        const { userId } = await credentialOf(app, server.realmId());
        const account = { id: userId, realmId: server.realmId() };
        expect(await resolveEmailClaims(app, account)).toEqual({});

        // What the engine runs once the code is answered.
        const addresses = createRepositoryAddressVerifier(
          app.repositories,
          (work) => app.db.transaction(work),
          app.log
        );
        expect(
          await addresses.markVerified({
            realmId: server.realmId(),
            userId,
            identifier: EMAIL,
            upstream: TYPE,
          })
        ).toEqual({ kind: 'verified' });
        expect(await resolveEmailClaims(app, account)).toEqual({
          email: EMAIL,
          email_verified: true,
        });
      });
    });

    describe("the provider's claim mappers (#713)", () => {
      /** A value no other row or parameter of the sign-in holds. */
      const UNIT = 'Research-5f1c9e';
      const person = (sub: string, unit?: string): FakeSignIn => ({
        sub,
        claims: {
          ...PERSON.claims,
          email: `${sub}@example.com`,
          given_name: 'Ada',
          ...(unit === undefined ? {} : { org: { unit: ` ${unit} ` } }),
        },
      });

      /**
       * The realm's user profile schema: text fields named `names`. An admin
       * edits them, so no sign-in asks the person for them (#1506).
       */
      const profileSchema = (app: FastifyInstance, names: readonly string[]) =>
        realmPolicies(app, {
          userProfile: {
            fields: names.map((name) => ({
              name,
              label: name,
              help: null,
              type: 'text',
              required: false,
              editor: 'admin',
              validators: [],
            })),
          },
        });

      /** A mapper of the provider: the claim `org.unit` to `department`. */
      async function addDepartmentMapper(app: FastifyInstance): Promise<void> {
        const created = await app.repositories.upstreamProviderMappers.create(
          server.realmId(),
          { providerType: TYPE },
          {
            name: 'Department',
            definition: {
              claim: ['org', 'unit'],
              attribute: 'department',
              transform: 'trim',
            },
          },
          new Set(['department'])
        );
        expect(created).toMatchObject({ ok: true });
      }

      /** Sign `who` in as a new account; its id. */
      async function newAccount(
        app: FastifyInstance,
        who: FakeSignIn
      ): Promise<string> {
        const jar = new CookieJar();
        codeAt(
          await createAtChoice(app, jar, await signInAtProvider(app, jar, who))
        );
        return (await credentialOf(app, server.realmId(), TYPE, who.sub))
          .userId;
      }

      const valueOf = async (
        app: FastifyInstance,
        userId: string,
        key: string,
        source = TYPE
      ) =>
        (await attributesOf(app, userId, source)).find(
          (row) => row.key === key
        );

      it('stores each mapped claim under its own source at every sign-in, and leaves every other source alone', async () => {
        const app = server.app();
        await profileSchema(app, ['department', 'givenName']);
        await addDepartmentMapper(app);

        const userId = await newAccount(app, person('corp-1', UNIT));
        const mapped = { key: 'department', value: UNIT, verified: false };
        expect(await valueOf(app, userId, 'department')).toEqual(mapped);
        // A default mapper, for a standard claim the realm has a field for.
        expect(await valueOf(app, userId, 'givenName')).toEqual({
          key: 'givenName',
          value: 'Ada',
          verified: false,
        });

        const others = ['self_reported', 'admin_reported', HIDDEN_TYPE];
        await app.repositories.userAttributes.upsertMany(
          userId,
          others.map((source) => ({
            source,
            attrKey: 'department',
            attrValue: `of ${source}`,
            verified: false,
          }))
        );
        const again = new CookieJar();
        codeAtCallback(
          again,
          await signInAtProvider(app, again, person('corp-1', 'Archive'))
        );
        expect((await valueOf(app, userId, 'department'))?.value).toBe(
          'Archive'
        );
        for (const source of others) {
          expect(
            (await valueOf(app, userId, 'department', source))?.value
          ).toBe(`of ${source}`);
        }

        // A sign-in without the claim keeps the value of the one before.
        const without = new CookieJar();
        codeAtCallback(
          without,
          await signInAtProvider(app, without, person('corp-1'))
        );
        expect((await valueOf(app, userId, 'department'))?.value).toBe(
          'Archive'
        );
      });

      it('writes no attribute the profile schema does not hold any more', async () => {
        const app = server.app();
        await profileSchema(app, ['department']);
        await addDepartmentMapper(app);
        await profileSchema(app, ['team']);

        const userId = await newAccount(app, person('corp-1', UNIT));

        expect(await valueOf(app, userId, 'department')).toBeUndefined();
        expect(await valueOf(app, userId, 'givenName')).toBeUndefined();
      });

      it('creates the account though the database refuses a mapped value', async () => {
        const app = server.app();
        await profileSchema(app, ['department']);
        await addDepartmentMapper(app);
        const { userAttributes } = app.repositories;
        const { upsertMany } = userAttributes;
        const write = vi
          .spyOn(userAttributes, 'upsertMany')
          .mockImplementation(async (userId, rows, tx) => {
            // A statement Postgres refuses, in the transaction it was given.
            if (rows.some((row) => row.attrKey === 'department')) {
              await tx?.execute('SELECT 1 / 0');
            }
            return upsertMany(userId, rows, tx);
          });
        let userId: string;
        try {
          userId = await newAccount(app, person('corp-1', UNIT));
        } finally {
          write.mockRestore();
        }

        expect(await valueOf(app, userId, 'department')).toBeUndefined();
        expect((await valueOf(app, userId, 'email'))?.value).toBe(
          'corp-1@example.com'
        );
      });

      it('takes a mapped value into no query but the write of the attribute, and finds no account by it', async () => {
        const app = server.app();
        await profileSchema(app, ['department']);
        await addDepartmentMapper(app);
        // An account that holds the very value the provider will send.
        const holder = await newAccount(app, person('corp-1', UNIT));

        const client = await app.dbPool.connect();
        const prototype = Object.getPrototypeOf(client) as {
          query: (...args: unknown[]) => unknown;
        };
        client.release();
        const query = vi.spyOn(prototype, 'query');
        let calls: unknown[][];
        let other: string;
        try {
          other = await newAccount(app, person('corp-2', UNIT));
          const again = new CookieJar();
          codeAtCallback(
            again,
            await signInAtProvider(app, again, person('corp-2', UNIT))
          );
          // Restoring the spy forgets its calls.
          calls = [...query.mock.calls];
        } finally {
          query.mockRestore();
        }

        expect(other).not.toBe(holder);
        // Each statement as the driver got it: a text with its values, or a config.
        const statements = calls.map(([config, values]) =>
          typeof config === 'string'
            ? { text: config, values }
            : {
                text: (config as { text: string }).text,
                values: values ?? (config as { values?: unknown }).values,
              }
        );
        const texts = statements
          .filter((statement) => JSON.stringify(statement).includes(UNIT))
          .map((statement) => statement.text);
        // The new account's attributes, and their refresh at its next sign-in.
        expect(texts).toHaveLength(2);
        for (const text of texts)
          expect(text).toMatch(/^insert into "user_attributes"/i);
      });
    });

    describe('a hidden provider', () => {
      it("is absent from the first step's provider list and still reachable through qauth_upstream", async () => {
        const app = server.app();
        const jar = new CookieJar();
        const ceremony = await get(app, jar, authorizeUrl());
        expect(ceremony.statusCode, ceremony.body).toBe(302);

        const step = await stepOf(
          app,
          ceremonyIdOf(ceremony.headers['location'])
        );

        expect(step.step).toBe(IDENTIFIER);
        expect(step.alternatives).toEqual([UPSTREAM]);
        expect(step.params[UPSTREAM]).toEqual({
          providers: [{ provider: TYPE, name: 'Corp' }],
        });
        expect(JSON.stringify(step)).not.toContain(HIDDEN_TYPE);

        const routed = new CookieJar();
        const created = await createAtChoice(
          app,
          routed,
          await signInAtProvider(app, routed, PERSON, HIDDEN_TYPE),
          'Partner',
          HIDDEN_TYPE
        );
        codeAt(created);
        expect(await credentialsOf(app, HIDDEN_TYPE)).toBe(1);
      });
    });

    describe('a provider that did not sign the person in (#1081)', () => {
      /**
       * Start the provider, have it answer the callback with the OAuth error
       * `error`, and check what the browser and the client got: the ceremony
       * page of the same interaction, and nothing for the client.
       */
      async function answeredWith(app: FastifyInstance, error: string) {
        const usersBefore = await users(app);
        const jar = new CookieJar();
        const started = await startProvider(app, jar);
        const redeemedBefore = provider.tokenRequests.length;

        const back = await callbackAt(app, jar, TYPE, {
          error,
          state: started.providerRequest.searchParams.get('state') ?? '',
          iss: provider.issuer,
        });

        // Back to the ceremony page, not a page of the auth server's own.
        expect(back.statusCode, withServerLog(back.body)).toBe(303);
        expect(ceremonyIdOf(back.headers['location'])).toBe(
          started.interactionId
        );
        expect(back.headers['cache-control']).toBe('no-store');
        // Nothing for the client: no code, no error at its redirect URI.
        expect(await codes(app)).toBe(0);
        expect(provider.tokenRequests).toHaveLength(redeemedBefore);
        expect(jar.get(SESSION_COOKIE)).toBeUndefined();
        expect(await users(app)).toBe(usersBefore);
        return {
          jar,
          id: started.interactionId,
          ...(await stepOf(app, started.interactionId)),
        };
      }

      it('brings an access_denied back to the ceremony page, whose step read carries the error and the provider', async () => {
        const app = server.app();

        const step = await answeredWith(app, 'access_denied');

        expect(step.step).toBe(UPSTREAM);
        expect(step.error).toBe('provider_declined');
        expect(step.params[UPSTREAM]).toEqual({
          providers: [{ provider: TYPE, name: 'Corp' }],
          error_provider: { provider: TYPE, name: 'Corp' },
        });
        // The page offers the other ways in.
        expect(step.alternatives).toContain(IDENTIFIER);
        expect(await refusals(app)).toEqual(['declined']);
      });

      it('brings any other error of the provider back as provider_error', async () => {
        const app = server.app();

        const step = await answeredWith(app, 'temporarily_unavailable');

        expect(step.step).toBe(UPSTREAM);
        expect(step.error).toBe('provider_error');
        expect(step.params[UPSTREAM]).toMatchObject({
          error_provider: { provider: TYPE, name: 'Corp' },
        });
        expect(await refusals(app)).toEqual(['provider_error']);
      });

      it("carries the callback's own trace id, the id its refusal is logged under (#1106)", async () => {
        const app = server.app();

        const step = await answeredWith(app, 'access_denied');

        expect(step.trace_id).toMatch(/.+/);
        expect(refusalLogIds()).toEqual([step.trace_id]);
      });

      it('brings a throttled callback back with too_many_requests, and nothing for the client (#1106)', async () => {
        const app = server.app();
        // A returning account: the engine's round, which the round limits
        // admit, runs for it.
        const first = new CookieJar();
        codeAt(
          await createAtChoice(app, first, await signInAtProvider(app, first))
        );
        const usersBefore = await users(app);
        const jar = new CookieJar();
        const started = await startProvider(app, jar);
        const answer = provider.authorize(started.providerRequest, PERSON);
        await blockAddress(app, '127.0.0.1');

        const back = await callbackAt(app, jar, TYPE, answer);

        expect(back.statusCode, withServerLog(back.body)).toBe(303);
        expect(ceremonyIdOf(back.headers['location'])).toBe(
          started.interactionId
        );
        expect(back.headers['retry-after']).toBeUndefined();
        const step = await stepOf(app, started.interactionId);
        expect(step.step).toBe(UPSTREAM);
        expect(step.error).toBe('too_many_requests');
        expect(step.params[UPSTREAM]).toMatchObject({
          error_provider: { provider: TYPE, name: 'Corp' },
        });
        expect(step.trace_id).toBe(refusalLogIds()[0]);
        expect(jar.get(SESSION_COOKIE)).toBeUndefined();
        expect(await users(app)).toBe(usersBefore);
        expect(await codes(app)).toBe(1);
        expect((await refusals(app)).at(-1)).toBe('throttled');
      });

      it('leaves the interaction answerable: the person goes on another way from there', async () => {
        const app = server.app();
        const { jar, id, csrf } = await answeredWith(app, 'access_denied');

        const answered = await app.inject({
          method: 'POST',
          url: `${INTERACTION_API_PREFIX}/${id}/answer`,
          headers: {
            'content-type': 'application/json',
            origin: ORIGIN,
            'sec-fetch-site': 'same-origin',
            cookie: jar.header() ?? '',
          },
          payload: { type: IDENTIFIER, csrf, login_hint: 'grace@example.com' },
        });

        expect(answered.statusCode, withServerLog(answered.body)).toBe(200);
        expect(answered.json()).toMatchObject({ result: 'step' });
        expect(await codes(app)).toBe(0);
      });
    });

    describe('a request that ends in an error once the person signed in, for a client no operator provisioned', () => {
      /** A resource the client lists when the request starts, and no longer once there is a user. */
      const REFUSED = { resource: 'urn:qauth:aud:admin' };

      async function selfRegistered(app: FastifyInstance): Promise<void> {
        await app.dbPool.query(
          `UPDATE oauth_clients
              SET provisioned_by_operator = false, first_party_profile = NULL, first_party_reason = NULL,
                  audience = $2::jsonb
            WHERE client_id = $1`,
          [CLIENT_ID, JSON.stringify([REFUSED.resource])]
        );
      }

      /** The client's audience loses the resource while the person signs in. */
      async function withdrawn(app: FastifyInstance): Promise<void> {
        await app.dbPool.query(
          'UPDATE oauth_clients SET audience = NULL WHERE client_id = $1',
          [CLIENT_ID]
        );
      }

      /** The page at `location`: the error, and a link that carries it to the client. */
      async function expectErrorPage(
        app: FastifyInstance,
        jar: CookieJar,
        location: string
      ) {
        const id = location.slice(location.lastIndexOf('/') + 1);
        expect(id).toMatch(/^[A-Za-z0-9_-]{43}$/);
        expect(location).toBe(
          `${ORIGIN}/interaction/v1-rc.0/authorization-error/${id}`
        );
        const page = await get(app, jar, location);
        expect(page.statusCode, page.body).toBe(400);
        expect(page.headers['location']).toBeUndefined();
        expect(page.headers['cache-control']).toBe('no-store');
        expect(page.headers['referrer-policy']).toBe('no-referrer');
        expect(page.body).toContain('<code>invalid_target</code>');
        expect(page.body).toContain(
          `href="${REDIRECT_URI}?error=invalid_target`
        );
      }

      it('shows the error on the issuer after a password sign-in', async () => {
        const app = server.app();
        await registerPasswordAccount(app, 'grace@example.com');
        await selfRegistered(app);
        const jar = new CookieJar();
        const id = ceremonyIdOf(
          (await get(app, jar, authorizeUrl(REFUSED))).headers['location']
        );
        await withdrawn(app);
        await answerStep(app, jar, id, {
          type: IDENTIFIER,
          login_hint: 'grace@example.com',
        });

        const done = await answerStep(app, jar, id, {
          type: stepUrn('password'),
          password: E2E_PASSWORD,
        });

        await expectErrorPage(app, jar, formAnswerTarget(done));
      });

      it('shows the error on the issuer after a provider signed the person in with no question', async () => {
        const app = server.app();
        const first = new CookieJar();
        await createAtChoice(app, first, await signInAtProvider(app, first));
        await selfRegistered(app);
        const jar = new CookieJar();
        const routed = await get(
          app,
          jar,
          authorizeUrl({ ...REFUSED, qauth_upstream: TYPE })
        );
        const started = await waitingPage(app, jar, routed, TYPE);
        await withdrawn(app);

        const callback = await callbackAt(
          app,
          jar,
          TYPE,
          provider.authorize(started.providerRequest, PERSON)
        );

        await expectErrorPage(app, jar, String(callback.headers['location']));
      });

      it('answers an address that names no error as a sign-in that is over', async () => {
        const app = server.app();
        const page = await get(
          app,
          new CookieJar(),
          `${ORIGIN}/interaction/v1-rc.0/authorization-error/${'a'.repeat(43)}`
        );
        expect(page.statusCode).toBe(400);
        expect(page.headers['cache-control']).toBe('no-store');
        expect(page.body).toContain(ERROR_TITLE);
      });
    });

    describe('a callback with no interaction left (#1106)', () => {
      it("answers 303 to the realm's error page with interaction_expired and the trace id, and no page", async () => {
        const app = server.app();
        await realmPolicies(app, { ceremonyApp: { errorPage: '/ui/error' } });
        const usersBefore = await users(app);

        const response = await callbackAfterExpiry(app, server.realmId());

        expect(response.statusCode, withServerLog(response.body)).toBe(303);
        expect(response.body).toBe('');
        expect(response.headers['cache-control']).toBe('no-store');
        const location = new URL(String(response.headers['location']));
        expect(`${location.origin}${location.pathname}`).toBe(
          `${ORIGIN}/ui/error`
        );
        expect([...location.searchParams]).toEqual([
          ['code', 'interaction_expired'],
          ['trace_id', refusalLogIds()[0] ?? 'no refusal logged'],
        ]);
        expect(await users(app)).toBe(usersBefore);
        expect(await codes(app)).toBe(0);
        expect(await refusals(app)).toEqual(['interaction_expired']);
      });

      it("shows the auth server's own error page when the realm names none", async () => {
        const app = server.app();

        const response = await callbackAfterExpiry(app, server.realmId());

        expectErrorPage(response);
        expect(response.body).toContain(
          `<code>${refusalLogIds()[0] ?? 'no refusal logged'}</code>`
        );
        expect(await refusals(app)).toEqual(['interaction_expired']);
      });
    });
    describe('a sign-in transaction the engine ends at the callback (#1106)', () => {
      it('starts the sign-in again at its first round: a new transaction, the notice, and no refused step', async () => {
        const app = server.app();
        // A returning account: an identity no account holds stops at the
        // choice of #670 first, and the engine's round runs only for it.
        const first = new CookieJar();
        codeAt(
          await createAtChoice(app, first, await signInAtProvider(app, first))
        );
        const usersBefore = await users(app);
        const codesBefore = await codes(app);
        const refusalsBefore = await refusals(app);
        const jar = new CookieJar();
        const started = await startProvider(app, jar);
        const answer = provider.authorize(started.providerRequest, PERSON);
        // The transaction the pick started, aged past its two hours.
        const key = `interaction:${server.realmId()}:${createHash('sha256').update(started.interactionId).digest('hex')}`;
        const stored = JSON.parse((await app.redis.get(key)) ?? 'null') as {
          signInTransaction: { createdAt: number };
        };
        const agedAt = Date.now() - 3 * 60 * 60 * 1000;
        await app.redis.set(
          key,
          JSON.stringify({
            ...stored,
            signInTransaction: {
              ...stored.signInTransaction,
              createdAt: agedAt,
            },
          }),
          'KEEPTTL'
        );

        const back = await callbackAt(app, jar, TYPE, answer);

        expect(back.statusCode, withServerLog(back.body)).toBe(303);
        expect(ceremonyIdOf(back.headers['location'])).toBe(
          started.interactionId
        );
        const step = await stepOf(app, started.interactionId);
        // The first round, as an answer's restart asks for it (#1081): the
        // provider is offered again, and nothing names an account.
        expect(step.step).toBe(IDENTIFIER);
        expect(step.alternatives).toContain(UPSTREAM);
        expect(step.error).toBeUndefined();
        expect(step.trace_id).toBeUndefined();
        expect(step.notice).toBe('expired');
        const restarted = JSON.parse((await app.redis.get(key)) ?? 'null') as {
          signInTransaction: { createdAt: number } | null;
        };
        expect(restarted.signInTransaction?.createdAt).toBeGreaterThan(
          agedAt + 60 * 60 * 1000
        );
        expect(jar.get(SESSION_COOKIE)).toBeUndefined();
        expect(await users(app)).toBe(usersBefore);
        expect(await codes(app)).toBe(codesBefore);
        expect(await refusals(app)).toEqual([
          ...refusalsBefore,
          'transaction_expired',
        ]);
        expect(refusalLogIds()).toEqual([]);
      });
    });
  });

  /**
   * The ceremony app's error page seeded from the environment (#1118): a
   * deployment that runs no admin listener names it with
   * `CEREMONY_APP_ERROR_PAGE`. The key seeds a new realm, and fills once the
   * `null` a realm stored under 0.2.4, at the first boot of this release; from
   * then on the realm row owns the policy.
   */
  describe('with the error page seeded by CEREMONY_APP_ERROR_PAGE=/ui/error (#1118)', () => {
    const ENVIRONMENT = {
      ALLOW_SIGN_UP: 'true',
      CEREMONY_APP_ERROR_PAGE: '/ui/error',
    };
    // From `info` up: a refusal's log line names the request its trace id is.
    const server = bootForBlock(ENVIRONMENT, 'info');

    /** The error page the stored policies of the realm `realmId` name, as `app` reads them. */
    async function errorPageOf(app: FastifyInstance, realmId: string) {
      return (await app.policyStore.get(realmId))?.policies.ceremonyApp
        .errorPage;
    }

    /** A realm on a host of its own, created by `app`, so seeded from that node's environment. */
    async function createRealm(
      app: FastifyInstance,
      name: string
    ): Promise<string> {
      const { realm } = await app.repositories.realms.createWithPrimaryHost(
        { name, issuer: `https://${name}.example.com`, enabled: true },
        `${name}.example.com`
      );
      return realm.id;
    }

    it("gives a new realm the key's page, which a callback with no interaction left answers 303 to", async () => {
      const app = server.app();
      // The default realm, which the reset put back as a new realm, and one
      // created after the boot.
      expect(await errorPageOf(app, server.realmId())).toBe('/ui/error');
      expect(await errorPageOf(app, await createRealm(app, 'beta'))).toBe(
        '/ui/error'
      );
      const usersBefore = await users(app);

      const response = await callbackAfterExpiry(app, server.realmId());

      expect(response.statusCode, withServerLog(response.body)).toBe(303);
      expect(response.body).toBe('');
      expect(response.headers['cache-control']).toBe('no-store');
      const location = new URL(String(response.headers['location']));
      expect(`${location.origin}${location.pathname}`).toBe(
        `${ORIGIN}/ui/error`
      );
      expect([...location.searchParams]).toEqual([
        ['code', 'interaction_expired'],
        ['trace_id', refusalLogIds()[0] ?? 'no refusal logged'],
      ]);
      expect(await users(app)).toBe(usersBefore);
      expect(await codes(app)).toBe(0);
      expect(await refusals(app)).toEqual(['interaction_expired']);
    });

    /** Another node of the deployment, on the same databases, booted with `page` as its key; its log goes to `log`. */
    function bootNode(page: string, log: string[]): Promise<BootedAuthServer> {
      if (infra === undefined || jwt === undefined)
        throw new Error('infrastructure not started');
      return bootAuthServer(
        {
          ...baseEnvironment(infra, jwt),
          AUTHORIZE_RATE_LIMIT: '10000',
          AUTHORIZE_RATE_LIMIT_LENIENT: '10000',
          ...ENVIRONMENT,
          CEREMONY_APP_ERROR_PAGE: page,
        },
        {
          egressClientFactory: createTestEgressClient,
          logStream: { write: (line: string) => void log.push(line) },
        }
      );
    }

    /**
     * Store the realm's policies as QAuth 0.2.4 left them: under its schema
     * version, `1-rc.1`, with the error page `page`.
     */
    async function storeAsPreviousRelease(
      app: FastifyInstance,
      realmId: string,
      page: string | null
    ): Promise<void> {
      await app.dbPool.query(
        `UPDATE realms
            SET policies = jsonb_set(policies, '{ceremonyApp}', $2::jsonb),
                policy_schema_version = '1-rc.1'
          WHERE id = $1`,
        [realmId, JSON.stringify({ errorPage: page })]
      );
    }

    /** The realm's row as stored: its schema version and its `ceremonyApp` group. */
    async function storedRow(app: FastifyInstance, realmId: string) {
      const { rows } = await app.dbPool.query<{
        policy_schema_version: string | null;
        ceremony_app: unknown;
      }>(
        `SELECT policy_schema_version, policies->'ceremonyApp' AS ceremony_app
           FROM realms WHERE id = $1`,
        [realmId]
      );
      return {
        schemaVersion: rows[0]?.policy_schema_version,
        ceremonyApp: rows[0]?.ceremony_app,
      };
    }

    /** The answer to an ending with no interaction left: a 303 to `page` on the realm origin. */
    function expectErrorPageAnswer(
      response: LightMyRequestResponse,
      page: string,
      log: readonly string[]
    ): void {
      expect(response.statusCode, `${response.body}\n${log.join('')}`).toBe(
        303
      );
      const location = new URL(String(response.headers['location']));
      expect(`${location.origin}${location.pathname}`).toBe(`${ORIGIN}${page}`);
      expect(location.searchParams.get('code')).toBe('interaction_expired');
    }

    const DIFFERS =
      'CEREMONY_APP_ERROR_PAGE differs from the stored ceremonyApp.errorPage';

    it('fills the null a realm stored under 0.2.4 once, at the first boot, and a later boot with another value keeps it', async () => {
      const app = server.app();
      const realmId = server.realmId();
      await storeAsPreviousRelease(app, realmId, null);

      // The first boot of this release, with the key set: the upgrade to
      // this schema version fills the stored null from the key, and the
      // boot names no ignored key for it, since it used it.
      const firstLog: string[] = [];
      const first = await bootNode('/ui/error', firstLog);
      try {
        expect(await storedRow(app, realmId)).toEqual({
          schemaVersion: REALM_POLICY_SCHEMA_VERSION,
          ceremonyApp: { errorPage: '/ui/error' },
        });
        expect(await errorPageOf(first.app, realmId)).toBe('/ui/error');
        expect(firstLog.join('')).not.toContain(DIFFERS);
        expectErrorPageAnswer(
          await callbackAfterExpiry(first.app, realmId),
          '/ui/error',
          firstLog
        );
      } finally {
        await first.close();
      }

      // A later boot, with another page: the realm row owns the field now.
      const laterLog: string[] = [];
      const later = await bootNode('/ui/another-error', laterLog);
      try {
        expect(await storedRow(app, realmId)).toEqual({
          schemaVersion: REALM_POLICY_SCHEMA_VERSION,
          ceremonyApp: { errorPage: '/ui/error' },
        });
        expect(await errorPageOf(later.app, realmId)).toBe('/ui/error');
        // Its boot says the key differs from what the realm stores, which applies.
        expect(laterLog.join('')).toContain(DIFFERS);
        expectErrorPageAnswer(
          await callbackAfterExpiry(later.app, realmId),
          '/ui/error',
          laterLog
        );
        // A realm that node creates gets that node's page.
        expect(
          await errorPageOf(later.app, await createRealm(later.app, 'gamma'))
        ).toBe('/ui/another-error');
      } finally {
        await later.close();
      }

      // The block's own node reads the stored page too.
      expect(await errorPageOf(app, realmId)).toBe('/ui/error');
    }, 120_000);

    it('keeps a page a realm stored under 0.2.4, whatever the key says', async () => {
      const app = server.app();
      const realmId = server.realmId();
      await storeAsPreviousRelease(app, realmId, '/ui/kept');

      const log: string[] = [];
      const node = await bootNode('/ui/error', log);
      try {
        expect(await storedRow(app, realmId)).toEqual({
          schemaVersion: REALM_POLICY_SCHEMA_VERSION,
          ceremonyApp: { errorPage: '/ui/kept' },
        });
        expect(await errorPageOf(node.app, realmId)).toBe('/ui/kept');
        expect(log.join('')).toContain(DIFFERS);
        expectErrorPageAnswer(
          await callbackAfterExpiry(node.app, realmId),
          '/ui/kept',
          log
        );
      } finally {
        await node.close();
      }
    });
  });

  describe('with sign-up off (ALLOW_SIGN_UP=false)', () => {
    const server = bootForBlock({ ALLOW_SIGN_UP: 'false' });

    describe('an unknown subject', () => {
      it('is offered no new account, and creates none', async () => {
        await expectNoNewAccount(server.app(), PERSON);
      });
    });

    describe('a known subject', () => {
      it('still signs in: sign-up off creates nothing, it refuses no account', async () => {
        const app = server.app();
        const realmId = server.realmId();
        const user = await app.repositories.users.create(
          { realmId },
          {
            providerType: TYPE,
            externalSub: PERSON.sub,
            credentialData: {
              kind: 'upstream',
              iss: provider.issuer,
              verified: true,
            },
          }
        );
        const jar = new CookieJar();

        codeAtCallback(jar, await signInAtProvider(app, jar));

        expect(await subjectsOf(app, SIGNED_IN)).toEqual([user.id]);
      });

      // Acceptance criterion of #1343.
      it.each([
        ['proved the address', true],
        [
          'did not prove the address, where the provider is trusted with it',
          false,
        ],
      ])(
        'signs in to the account db:import-users made without a password, when the source %s',
        async (_, proved) => {
          const app = server.app();
          const id = '7a3f9c1e-52d8-4b06-9e4d-c81b0f6a2d95';
          const { report, output } = await runUserImport(
            [
              {
                email: EMAIL,
                identity_proved: proved,
                id,
                upstream_links: [
                  {
                    alias: 'corp',
                    subject: PERSON.sub,
                    issuer: provider.issuer,
                  },
                ],
              },
            ],
            { DATABASE_URL: infra?.postgres.connectionString }
          );
          expect(report, output).toEqual([
            { line: 1, status: 'imported', sub: id },
          ]);
          const usersAfterImport = await users(app);

          for (let round = 0; round < 2; round += 1) {
            const jar = new CookieJar();
            codeAtCallback(jar, await signInAtProvider(app, jar));
          }

          expect(await subjectsOf(app, SIGNED_IN)).toEqual([id, id]);
          expect(await users(app)).toBe(usersAfterImport);
          expect(await credentialsOf(app, TYPE)).toBe(1);
        }
      );

      it('asks an account db:import-users made without a password for the authenticator app its record requires', async () => {
        const app = server.app();
        const { report, output } = await runUserImport(
          [
            {
              email: EMAIL,
              identity_proved: true,
              upstream_links: [
                { alias: 'corp', subject: PERSON.sub, issuer: provider.issuer },
              ],
              required_actions: ['setup_mfa'],
            },
          ],
          { DATABASE_URL: infra?.postgres.connectionString }
        );
        expect(report, output).toEqual([
          { line: 1, status: 'imported', sub: expect.any(String) },
        ]);
        const jar = new CookieJar();

        const callback = await signInAtProvider(app, jar);

        expect(callback.statusCode, withServerLog(callback.body)).toBe(303);
        const step = await stepOf(
          app,
          ceremonyIdOf(callback.headers['location'])
        );
        expect(step.step).toBe(TOTP_SETUP);
        expect(step.error).toBeUndefined();
      });
    });
  });
});
