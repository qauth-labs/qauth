import { SIGN_IN_MIN_RESPONSE_TIME_MS } from '@qauth-labs/fastify-plugin-sign-in-engine';
import { stepUrn } from '@qauth-labs/shared-interaction-contract';
import { requireDockerOrSkip } from '@qauth-labs/shared-testing';
import type { FastifyInstance, LightMyRequestResponse } from 'fastify';
import {
  afterAll,
  assert,
  beforeAll,
  beforeEach,
  describe,
  expect,
  it,
} from 'vitest';

import {
  type ClientAssertionClaims,
  clientAssertionFields,
  type ClientAssertionKey,
  clientAssertionKey,
  clientJwks,
} from '../testing/client-assertion';
import {
  baseEnvironment,
  bootAuthServer,
  type BootedAuthServer,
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
import { REDIS_KEYS } from './constants';
import {
  bindAuthSession,
  startAuthSession,
  takeAuthSession,
} from './helpers/auth-session';
import { clientAddressKey } from './helpers/client-address';
import { createServerDigests } from './helpers/password-attempts';

/**
 * THE AUTHORIZATION CHALLENGE ENDPOINT AND ITS FIRST-PARTY GATE (ADR-017,
 * #646), end to end against real Postgres and Redis.
 *
 * - Off (`FIRST_PARTY_LOGIN_ENABLED`, the default), the route does not exist
 *   and both discovery documents are byte for byte what they are with the
 *   switch on, less `authorization_challenge_endpoint`.
 * - On, an operator-flagged `native_backend` client whose assertion carries
 *   `iat`, lives at most 60 seconds and names the end user's address may
 *   sign a user in (#665); a public, secret, dynamically
 *   registered, agent or `web_redirect` client is 400 `unauthorized_client`;
 *   an assertion for the token endpoint's URL, one that lives too long, a
 *   replayed one and one with no end-user address are refused; a browser's
 *   request, a `DPoP` header while `DPOP_ENABLED` is off
 *   (`first-party-dpop.integration.test.ts` turns it on), an attestation
 *   header and a body that is not a form
 *   are refused and audited; a CIMD client is refused, its document unfetched.
 * - A first-party backend listed in `FIRST_PARTY_BACKEND_PEERS` counts under
 *   its own cap at this endpoint, `/oauth/token` and `/oauth/revoke`; any other
 *   address keeps the routes' caps.
 * - The `auth_session` of a later round (#647): another client's handle is
 *   `invalid_session`, audited `client_mismatch`, and the owner's transaction
 *   lives on; a used handle replayed by its own client ends the live
 *   transaction, audited as a replay.
 * - The rounds (#665, ADR-017 Decisions 3, 4 and 8): an eager password is a
 *   code in one call; a sign-in's code names a logout-only session of kind
 *   `app_sign_in`, whose refresh family refreshes until the app's
 *   RP-initiated logout with its ID token ends both; the first 403 is the same, in body and time, for an
 *   account, an unknown address and a disabled account; a wrong password is
 *   the same step with `invalid_credentials` and a new handle; a client that
 *   lists no step, a dangerous scope, `prompt=consent` and a reset under
 *   `max_age` continue in a browser; a throttle is 429, never
 *   `redirect_to_web`; and every row of ADR-017's status table is answered.
 *
 * The end-to-end suite of ADR-017's first phase, which drives whole
 * sign-ups, sign-ins, resets and sign-outs and the abuse controls through
 * this endpoint, is `first-party-login.integration.test.ts` (#666).
 *
 * Locally the suite skips when no Docker daemon is reachable; on CI it fails
 * (`requireDockerOrSkip`).
 */

const ROUTE = '/oauth/authorize-challenge';
const DISCOVERY_DOCUMENTS = [
  '/.well-known/oauth-authorization-server',
  '/.well-known/openid-configuration',
] as const;
const FORM = { 'content-type': 'application/x-www-form-urlencoded' };

const NATIVE_ID = 'notes-backend';
const WEB_ID = 'developer-portal';
const DCR_ID = 'registered-app';
const AGENT_ID = 'helper-agent';
const PUBLIC_ID = 'public-app';
const SECRET_ID = 'secret-app';
const SECRET = 'secret-app-secret-of-sufficient-length';
const CALLBACK = 'https://notes.example.com/callback';
const SCOPES = ['openid', 'email'];
/** A scope the step-up rules call dangerous (`write:`): no administrative consent covers it. */
const DANGEROUS_SCOPE = 'write:notes';

const PASSWORD = stepUrn('password');
const PASSWORD_RESET = stepUrn('password_reset');
const EMAIL_CODE = stepUrn('email_code');
/** The steps the native backend can show its user. */
const LISTING = [PASSWORD, EMAIL_CODE, PASSWORD_RESET].join(',');

const ACCOUNT_EMAIL = 'alice@example.test';
const DISABLED_EMAIL = 'disabled@example.test';
const UNKNOWN_EMAIL = 'nobody@example.test';

/** The end user's address, as the backend asserts it: IPv4-mapped, so QAuth writes it as IPv4. */
const ASSERTED_IP = '::ffff:198.51.100.23';
const END_USER_IP = '198.51.100.23';

/** A listed backend's egress address, and one no list names. */
const LISTED_PEER = '203.0.113.10';
const UNLISTED_PEER = '192.0.2.44';

const EVENT = {
  requestRejected:
    'urn:qauth:event:authorize_challenge.request_rejected:v1-rc.0',
  clientRejected: 'urn:qauth:event:authorize_challenge.client_rejected:v1-rc.0',
  redirectedToWeb:
    'urn:qauth:event:authorize_challenge.redirected_to_web:v1-rc.0',
  sessionRejected:
    'urn:qauth:event:authorize_challenge.session_rejected:v1-rc.0',
} as const;

interface EventRow {
  client_id: string | null;
  request_ip: string | null;
  data: Record<string, unknown>;
}

describe('the authorization challenge endpoint (#646, real containers)', () => {
  let infra: E2eInfrastructure | undefined;
  let jwt: PemKeyPair | undefined;
  let booted: BootedAuthServer | undefined;
  let dockerUp = false;
  let nativeKey: ClientAssertionKey;
  let otherKey: ClientAssertionKey;
  /** The `aud` the server accepts: the realm's issuer. */
  let audience: string;
  /** The issuer discovery publishes, which every answer carries as `iss`. */
  let issuer: string;
  /** The discovery documents of a server with the switch off, as served. */
  const offDocuments = new Map<string, string>();

  beforeAll(async () => {
    nativeKey = await clientAssertionKey('native-key');
    otherKey = await clientAssertionKey('other-key');
    dockerUp = await requireDockerOrSkip();
    if (!dockerUp) return;
    infra = await startE2eInfrastructure();
    jwt = await generateJwtPem();
  }, 240_000);

  afterAll(async () => {
    await booted?.close();
    await infra?.teardown();
    for (const key of Object.keys(process.env)) {
      if (key.startsWith('FIRST_PARTY_') || key.startsWith('TOKEN_RATE_')) {
        delete process.env[key];
      }
    }
    delete process.env['INTROSPECT_RATE_LIMIT'];
  });

  /** Boot the server afresh on the base environment and `extra`. */
  async function boot(extra: Record<string, string>): Promise<void> {
    if (!infra || !jwt) throw new Error('infrastructure not started');
    await booted?.close();
    booted = undefined;
    booted = await bootAuthServer({ ...baseEnvironment(infra, jwt), ...extra });
  }

  function server(): FastifyInstance {
    if (!booted) throw new Error('server not booted');
    return booted.app;
  }

  /**
   * The clients: an operator-flagged `native_backend` backend that may sign
   * users in, and five that may not: the portal (`web_redirect`), a
   * dynamically registered client and an agent, both with a key, a public
   * client and a client with a secret.
   */
  async function seed(app: FastifyInstance): Promise<void> {
    const realm = await app.repositories.realms.findByName(E2E_REALM_NAME);
    if (!realm?.issuer) throw new Error('default realm missing');
    audience = realm.issuer;
    const discovery = await app.inject({
      method: 'GET',
      url: DISCOVERY_DOCUMENTS[0],
    });
    issuer = (discovery.json() as { issuer: string }).issuer;

    const base = {
      realmId: realm.id,
      clientSecretHash: 'unused',
      redirectUris: [CALLBACK],
      scopes: SCOPES,
      grantTypes: ['authorization_code' as const, 'refresh_token' as const],
      enabled: true,
      requirePkce: true,
    };
    const clients = app.repositories.oauthClients;
    await clients.create({
      ...base,
      scopes: [...SCOPES, DANGEROUS_SCOPE],
      clientId: NATIVE_ID,
      name: 'Notes',
      tokenEndpointAuthMethod: 'private_key_jwt',
      jwks: clientJwks(nativeKey),
      provisionedByOperator: true,
    });
    await clients.create({
      ...base,
      clientId: WEB_ID,
      name: 'Developer Portal',
      tokenEndpointAuthMethod: 'private_key_jwt',
      jwks: clientJwks(otherKey),
      provisionedByOperator: true,
    });
    await clients.create({
      ...base,
      clientId: DCR_ID,
      name: 'Registered App',
      tokenEndpointAuthMethod: 'private_key_jwt',
      jwks: clientJwks(otherKey),
      dynamicRegisteredAt: Date.now(),
      metadata: { registrationType: 'dynamic' },
    });
    await clients.create({
      ...base,
      clientId: AGENT_ID,
      name: 'Helper Agent',
      tokenEndpointAuthMethod: 'private_key_jwt',
      jwks: clientJwks(otherKey),
      isAgent: true,
    });
    await clients.create({
      ...base,
      clientId: PUBLIC_ID,
      name: 'Public App',
      tokenEndpointAuthMethod: 'none',
    });
    await clients.create({
      ...base,
      clientId: SECRET_ID,
      name: 'Secret App',
      tokenEndpointAuthMethod: 'client_secret_post',
      clientSecretHash: await app.passwordHasher.hashPassword(SECRET),
    });
    // The operator flags two of them (ADR-017 Decision 2), as the seed
    // manifest does: the repository never writes a profile.
    await app.dbPool.query(
      `UPDATE oauth_clients
          SET first_party_profile = 'native_backend', first_party_reason = 'The notes app.',
              first_party_policy = '{"flows":["login","reset"],"email_code_after_password":false,"pkce_required":true}'
        WHERE client_id = $1`,
      [NATIVE_ID]
    );
    await app.dbPool.query(
      `UPDATE oauth_clients
          SET first_party_profile = 'web_redirect', first_party_reason = 'The developer portal.'
        WHERE client_id = $1`,
      [WEB_ID]
    );
  }

  /** A form-encoded POST to `url`, from `remoteAddress` (127.0.0.1 by default). */
  function post(
    url: string,
    form: Record<string, string> | string,
    options: {
      readonly headers?: Record<string, string>;
      readonly remoteAddress?: string;
    } = {}
  ): Promise<LightMyRequestResponse> {
    return server().inject({
      method: 'POST',
      url,
      headers: { ...FORM, ...options.headers },
      payload:
        typeof form === 'string' ? form : new URLSearchParams(form).toString(),
      ...(options.remoteAddress === undefined
        ? {}
        : { remoteAddress: options.remoteAddress }),
    });
  }

  /** The members that authenticate the native backend, its assertion naming the end user's address. */
  function asNative(
    claims: ClientAssertionClaims = {}
  ): Promise<Record<string, string>> {
    return clientAssertionFields(nativeKey, NATIVE_ID, audience, {
      extra: { qauth_end_user_ip: ASSERTED_IP },
      ...claims,
    });
  }

  /**
   * Round 0 of an authorization request that passes every check of ADR-017
   * Decision 3, authenticated as the native backend, with `extra`: a `null`
   * member is left out.
   */
  async function roundZero(
    extra: Record<string, string | null> = {},
    challenge = pkcePair().challenge
  ): Promise<Record<string, string>> {
    const form: Record<string, string | null> = {
      ...(await asNative()),
      response_type: 'code',
      code_challenge: challenge,
      code_challenge_method: 'S256',
      scope: 'openid email',
      ...extra,
    };
    return Object.fromEntries(
      Object.entries(form).filter(
        (entry): entry is [string, string] => entry[1] !== null
      )
    );
  }

  /** The rows of one event type, oldest first. */
  async function events(type: string): Promise<EventRow[]> {
    const { rows } = await server().dbPool.query<EventRow>(
      'SELECT client_id, request_ip, data FROM events WHERE type = $1',
      [type]
    );
    return rows;
  }

  /** An answer of the endpoint: its status, `error` and `iss`, and the wire of ADR-017 Decision 3. */
  function expectAnswer(
    response: LightMyRequestResponse,
    status: number,
    error: string
  ): void {
    expect(response.statusCode, response.body).toBe(status);
    expect(response.headers['cache-control']).toBe('no-store');
    expect(response.headers['set-cookie']).toBeUndefined();
    expect(response.headers['access-control-allow-origin']).toBeUndefined();
    const body = response.json() as Record<string, unknown>;
    expect(body['error']).toBe(error);
    expect(body['iss']).toBe(issuer);
    expect(body).not.toHaveProperty('error_description');
  }

  describe('with FIRST_PARTY_LOGIN_ENABLED off', () => {
    beforeAll(async () => {
      if (dockerUp) await boot({});
    }, 120_000);

    beforeEach(async (ctx) => {
      if (!dockerUp || !booted) {
        ctx.skip();
        return;
      }
      await resetE2eState(server());
    });

    it('does not serve the endpoint, and discovery does not name it', async () => {
      await seed(server());
      const response = await post(ROUTE, await asNative());
      expect(response.statusCode).toBe(404);
      for (const url of DISCOVERY_DOCUMENTS) {
        const document = await server().inject({ method: 'GET', url });
        expect(document.statusCode).toBe(200);
        expect(document.json()).not.toHaveProperty(
          'authorization_challenge_endpoint'
        );
        offDocuments.set(url, document.body);
      }
    });
  });

  describe('with FIRST_PARTY_LOGIN_ENABLED on', () => {
    beforeAll(async () => {
      if (dockerUp) await boot({ FIRST_PARTY_LOGIN_ENABLED: 'true' });
    }, 120_000);

    beforeEach(async (ctx) => {
      if (!dockerUp || !booted) {
        ctx.skip();
        return;
      }
      await resetE2eState(server());
      await seed(server());
    });

    it('names the endpoint in discovery, which is otherwise byte for byte the same', async () => {
      expect(offDocuments.size).toBe(DISCOVERY_DOCUMENTS.length);
      for (const url of DISCOVERY_DOCUMENTS) {
        const document = await server().inject({ method: 'GET', url });
        const parsed = document.json() as Record<string, unknown>;
        expect(parsed['authorization_challenge_endpoint']).toBe(
          `${issuer}${ROUTE}`
        );
        delete parsed['authorization_challenge_endpoint'];
        expect(JSON.stringify(parsed)).toBe(offDocuments.get(url));
      }
    });

    it('sends a native backend that lists no step on to the browser, with the end user address it asserted', async () => {
      const response = await post(ROUTE, await roundZero());
      expectAnswer(response, 403, 'redirect_to_web');
      expect(response.json()).toEqual({
        error: 'redirect_to_web',
        iss: issuer,
      });

      const [event, ...more] = await events(EVENT.redirectedToWeb);
      assert.isDefined(event);
      expect(more).toEqual([]);
      expect(event.client_id).toBe(NATIVE_ID);
      expect(event.request_ip).toBe(END_USER_IP);
      expect(event.data).toEqual({
        flow: 'login',
        reason: 'no_interaction_types',
        ipSource: 'asserted',
        peerIp: '127.0.0.1',
      });
    });

    it.each([
      {
        name: 'a public client',
        clientId: PUBLIC_ID,
        form: async () => ({ client_id: PUBLIC_ID }),
        reason: 'not_first_party',
        profile: null,
        flow: 'login',
      },
      {
        name: 'a client with a secret',
        clientId: SECRET_ID,
        form: async () => ({ client_id: SECRET_ID, client_secret: SECRET }),
        reason: 'not_first_party',
        profile: null,
        flow: 'login',
      },
      {
        name: 'a dynamically registered client',
        clientId: DCR_ID,
        form: () =>
          clientAssertionFields(otherKey, DCR_ID, audience, {
            extra: { qauth_end_user_ip: END_USER_IP },
          }),
        reason: 'not_first_party',
        profile: null,
        flow: 'login',
      },
      {
        name: 'an agent',
        clientId: AGENT_ID,
        form: () =>
          clientAssertionFields(otherKey, AGENT_ID, audience, {
            extra: { qauth_end_user_ip: END_USER_IP },
          }),
        reason: 'not_first_party',
        profile: null,
        flow: 'login',
      },
      {
        name: 'a web_redirect client',
        clientId: WEB_ID,
        form: () =>
          clientAssertionFields(otherKey, WEB_ID, audience, {
            extra: { qauth_end_user_ip: END_USER_IP },
          }),
        reason: 'profile_not_native_backend',
        profile: 'web_redirect',
        flow: 'login',
      },
      {
        name: 'the native backend, for a flow its policy does not list',
        clientId: NATIVE_ID,
        form: async () => ({ ...(await asNative()), prompt: 'create' }),
        reason: 'flow_not_allowed',
        profile: 'native_backend',
        flow: 'register',
      },
    ])('refuses $name with unauthorized_client, audited', async (refused) => {
      const response = await post(ROUTE, await refused.form());
      expectAnswer(response, 400, 'unauthorized_client');

      const [event, ...more] = await events(EVENT.clientRejected);
      assert.isDefined(event);
      expect(more).toEqual([]);
      expect(event.client_id).toBe(refused.clientId);
      expect(event.data).toEqual({
        error: 'unauthorized_client',
        reason: refused.reason,
        profile: refused.profile,
        flow: refused.flow,
        ipSource: 'peer',
        peerIp: '127.0.0.1',
      });
      expect(await events(EVENT.redirectedToWeb)).toEqual([]);
    });

    it.each([
      {
        name: "the token endpoint's URL as aud",
        claims: () => ({ audience: `${audience}/oauth/token` }),
      },
      {
        name: 'the issuer beside another aud',
        claims: () => ({ audience: [audience, 'https://other.example'] }),
      },
      {
        name: 'a lifetime over 60 seconds',
        claims: () => ({ lifetimeSeconds: 61 }),
      },
    ])(
      'refuses an assertion with $name as invalid_client, audited',
      async (refused) => {
        const response = await post(ROUTE, await asNative(refused.claims()));
        expectAnswer(response, 401, 'invalid_client');

        const [event, ...more] = await events(EVENT.requestRejected);
        assert.isDefined(event);
        expect(more).toEqual([]);
        // The caller did not authenticate: no client is recorded.
        expect(event.client_id).toBeNull();
        expect(event.data).toMatchObject({
          error: 'invalid_client',
          reason: 'client_authentication_failed',
          ipSource: 'peer',
        });
      }
    );

    it('refuses a replayed assertion: its jti is spent by the first request', async () => {
      const fields = await roundZero();
      expectAnswer(await post(ROUTE, fields), 403, 'redirect_to_web');
      expectAnswer(await post(ROUTE, fields), 401, 'invalid_client');
    });

    it('refuses an assertion that names no end user address, audited', async () => {
      const response = await post(ROUTE, await asNative({ extra: {} }));
      expectAnswer(response, 400, 'invalid_request');

      const [event, ...more] = await events(EVENT.requestRejected);
      assert.isDefined(event);
      expect(more).toEqual([]);
      expect(event.client_id).toBe(NATIVE_ID);
      expect(event.data).toEqual({
        error: 'invalid_request',
        reason: 'end_user_ip_missing',
        ipSource: 'peer',
        peerIp: '127.0.0.1',
      });
    });

    it.each([
      {
        header: 'Origin',
        value: 'https://notes.example.com',
        reason: 'browser_origin',
      },
      {
        header: 'Sec-Fetch-Site',
        value: 'same-site',
        reason: 'browser_origin',
      },
      {
        header: 'DPoP',
        value: 'eyJhbGciOiJFUzI1NiJ9.e30.c2ln',
        reason: 'unsupported_header',
      },
      {
        header: 'OAuth-Client-Attestation',
        value: 'eyJhbGciOiJFUzI1NiJ9.e30.c2ln',
        reason: 'unsupported_header',
      },
    ])(
      'refuses a request with $header as invalid_request, audited',
      async (refused) => {
        const response = await post(ROUTE, await asNative(), {
          headers: { [refused.header]: refused.value },
        });
        expectAnswer(response, 400, 'invalid_request');

        const [event, ...more] = await events(EVENT.requestRejected);
        assert.isDefined(event);
        expect(more).toEqual([]);
        expect(event.data).toEqual({
          error: 'invalid_request',
          reason: refused.reason,
          ipSource: 'peer',
          peerIp: '127.0.0.1',
        });
        expect(await events(EVENT.redirectedToWeb)).toEqual([]);
      }
    );

    it('refuses a CIMD client before it authenticates, fetching no document', async () => {
      const response = await post(ROUTE, {
        client_id: 'https://notes.example.com/client.json',
      });
      expectAnswer(response, 400, 'unauthorized_client');

      const [event, ...more] = await events(EVENT.clientRejected);
      assert.isDefined(event);
      expect(more).toEqual([]);
      // Not authenticated: no client is named.
      expect(event.client_id).toBeNull();
      expect(event.data).toMatchObject({
        reason: 'cimd_client',
        profile: null,
        flow: 'login',
      });
      // Nothing was materialised from a document.
      const { rows } = await server().dbPool.query(
        'SELECT 1 FROM oauth_clients WHERE client_id = $1',
        ['https://notes.example.com/client.json']
      );
      expect(rows).toEqual([]);
    });

    it('refuses a JSON body as invalid_request before reading it, audited', async () => {
      const response = await post(ROUTE, JSON.stringify(await asNative()), {
        headers: { 'content-type': 'application/json' },
      });
      expectAnswer(response, 400, 'invalid_request');
      expect((await events(EVENT.requestRejected))[0]?.data['reason']).toBe(
        'unsupported_media_type'
      );
      expect(await events(EVENT.redirectedToWeb)).toEqual([]);
    });

    it('refuses a repeated parameter as invalid_request', async () => {
      const form = new URLSearchParams(await asNative());
      form.append('scope', 'openid');
      form.append('scope', 'email');
      const response = await post(ROUTE, form.toString());
      expectAnswer(response, 400, 'invalid_request');
      expect((await events(EVENT.requestRejected))[0]?.data['reason']).toBe(
        'repeated_parameter'
      );
    });

    it('refuses a parameter its schema refuses as invalid_request, audited', async () => {
      const response = await post(ROUTE, {
        ...(await asNative()),
        prompt: 'x'.repeat(257),
      });
      expectAnswer(response, 400, 'invalid_request');

      const [event, ...more] = await events(EVENT.requestRejected);
      assert.isDefined(event);
      expect(more).toEqual([]);
      // Refused before it authenticated: no client is named.
      expect(event.client_id).toBeNull();
      expect(event.data).toEqual({
        error: 'invalid_request',
        reason: 'invalid_parameter',
        ipSource: 'peer',
        peerIp: '127.0.0.1',
      });
      expect(await events(EVENT.redirectedToWeb)).toEqual([]);
    });

    it('refuses a body over 16 KiB with 413, audited', async () => {
      const response = await post(ROUTE, {
        ...(await asNative()),
        filler: 'x'.repeat(16 * 1024),
      });
      expectAnswer(response, 413, 'invalid_request');

      const [event, ...more] = await events(EVENT.requestRejected);
      assert.isDefined(event);
      expect(more).toEqual([]);
      expect(event.data).toEqual({
        error: 'invalid_request',
        reason: 'body_too_large',
        ipSource: 'peer',
        peerIp: '127.0.0.1',
      });
    });

    describe('the auth_session of a later round (#647)', () => {
      /** A second flagged native backend, whose handles are not the first one's. */
      const SECOND_ID = 'tasks-backend';

      beforeEach(async () => {
        const realm =
          await server().repositories.realms.findByName(E2E_REALM_NAME);
        if (!realm) throw new Error('default realm missing');
        await server().repositories.oauthClients.create({
          realmId: realm.id,
          clientId: SECOND_ID,
          name: 'Tasks',
          clientSecretHash: 'unused',
          redirectUris: [CALLBACK],
          scopes: SCOPES,
          grantTypes: ['authorization_code', 'refresh_token'],
          enabled: true,
          requirePkce: true,
          tokenEndpointAuthMethod: 'private_key_jwt',
          jwks: clientJwks(otherKey),
          provisionedByOperator: true,
        });
        await server().dbPool.query(
          `UPDATE oauth_clients
              SET first_party_profile = 'native_backend', first_party_reason = 'The tasks app.',
                  first_party_policy = '{"flows":["login"],"email_code_after_password":false,"pkce_required":true}'
            WHERE client_id = $1`,
          [SECOND_ID]
        );
      });

      /** The realm's id. */
      async function realmId(): Promise<string> {
        const realm =
          await server().repositories.realms.findByName(E2E_REALM_NAME);
        if (!realm) throw new Error('default realm missing');
        return realm.id;
      }

      /** A transaction of `clientId`, as round 0 binds it (#665 answers it). */
      async function liveTransaction(clientId = NATIVE_ID) {
        return startAuthSession(server().redis, {
          realmId: await realmId(),
          clientId,
          endUserIp: END_USER_IP,
          ttlSeconds: 600,
        });
      }

      /** Whether the transaction is live. */
      async function isLive(transactionId: string): Promise<boolean> {
        const key = REDIS_KEYS.AUTH_SESSION_TRANSACTION(
          await realmId(),
          transactionId
        );
        return (await server().redis.get(key)) !== null;
      }

      it("answers another client's handle invalid_session, audited client_mismatch, and the owner's transaction lives on", async () => {
        const owner = await liveTransaction();

        const response = await post(ROUTE, {
          ...(await clientAssertionFields(otherKey, SECOND_ID, audience, {
            extra: { qauth_end_user_ip: ASSERTED_IP },
          })),
          auth_session: owner.handle,
        });

        expectAnswer(response, 400, 'invalid_session');
        expect(response.json()).toEqual({
          error: 'invalid_session',
          iss: issuer,
        });
        const [event, ...more] = await events(EVENT.sessionRejected);
        assert.isDefined(event);
        expect(more).toEqual([]);
        expect(event.client_id).toBe(SECOND_ID);
        expect(event.request_ip).toBe(END_USER_IP);
        expect(event.data).toEqual({
          reason: 'client_mismatch',
          transactionId: owner.state.transactionId,
          ipSource: 'asserted',
          peerIp: '127.0.0.1',
        });
        expect(JSON.stringify(event.data)).not.toContain(owner.handle);
        expect(await isLive(owner.state.transactionId)).toBe(true);

        // The owner's round takes the same handle. Started here without the
        // sign-in round 0 would have kept with it, the transaction cannot go
        // on: the endpoint ends it.
        const own = await post(ROUTE, {
          ...(await asNative()),
          auth_session: owner.handle,
        });
        expectAnswer(own, 400, 'invalid_session');
        expect(await isLive(owner.state.transactionId)).toBe(false);
      });

      it('ends the live transaction when its own client replays a used handle, audited as a replay', async () => {
        const owner = await liveTransaction();
        // Round 1 took the handle and bound the next one.
        const round = await takeAuthSession(
          server().redis,
          {
            realmId: await realmId(),
            clientId: NATIVE_ID,
            handle: owner.handle,
            endUserIp: END_USER_IP,
          },
          server().log
        );
        if (!round.taken) throw new Error('expected the handle to be taken');
        const next = await bindAuthSession(server().redis, round.state);
        if (next === null) throw new Error('expected a next handle');

        const replayed = await post(ROUTE, {
          ...(await asNative()),
          auth_session: owner.handle,
        });

        expectAnswer(replayed, 400, 'invalid_session');
        expect(await isLive(owner.state.transactionId)).toBe(false);
        // The current handle went with the transaction: no replay alarm now.
        const current = await post(ROUTE, {
          ...(await asNative()),
          auth_session: next,
        });
        expectAnswer(current, 400, 'invalid_session');
        // One replay, then the end it left: the order of the rows is not read.
        expect(
          (await events(EVENT.sessionRejected))
            .map((row) => row.data['reason'])
            .sort()
        ).toEqual(['ended', 'replay']);
        expect(await events(EVENT.redirectedToWeb)).toEqual([]);
      });

      it('answers a handle QAuth never issued invalid_session, and a malformed one invalid_request', async () => {
        const unknown = await post(ROUTE, {
          ...(await asNative()),
          // The shape of a handle (43 base64url characters), never issued.
          auth_session: 'u'.repeat(43),
        });
        expectAnswer(unknown, 400, 'invalid_session');
        expect(
          (await events(EVENT.sessionRejected)).map((row) => row.data['reason'])
        ).toEqual(['unknown']);

        const malformed = await post(ROUTE, {
          ...(await asNative()),
          auth_session: 'short',
        });
        expectAnswer(malformed, 400, 'invalid_request');
      });
    });

    describe('the rounds (#665, ADR-017 Decisions 3, 4 and 8)', () => {
      /** The realm's id. */
      async function realmId(): Promise<string> {
        const realm =
          await server().repositories.realms.findByName(E2E_REALM_NAME);
        if (!realm) throw new Error('default realm missing');
        return realm.id;
      }

      /** A token request of the native backend with `form`. */
      async function exchange(
        code: string,
        verifier: string
      ): Promise<LightMyRequestResponse> {
        return post('/oauth/token', {
          grant_type: 'authorization_code',
          code,
          code_verifier: verifier,
          ...(await clientAssertionFields(nativeKey, NATIVE_ID, audience)),
        });
      }

      /** A later round of the native backend: `auth_session` and `answer`. */
      async function laterRound(
        handle: string,
        answer: Record<string, string>
      ): Promise<LightMyRequestResponse> {
        return post(ROUTE, {
          ...(await asNative()),
          auth_session: handle,
          ...answer,
        });
      }

      /**
       * Block the end user's address in the realm's round limits for ten
       * minutes, as its hard limit of failed rounds does (ADR-017 Decision 7):
       * every round from it is throttled. The key is the address's HMAC under
       * the realm's cookie key, as the server's round limiter writes it.
       */
      async function blockEndUser(): Promise<void> {
        const realm = await realmId();
        const hmac = await createServerDigests(server()).ipDigest({
          realmId: realm,
          identifier: clientAddressKey({ ip: END_USER_IP } as Parameters<
            typeof clientAddressKey
          >[0]),
        });
        const ttl = 10 * 60_000;
        await server().redis.set(
          `round-limits:{${realm}}:ip:${hmac}:block`,
          String(Date.now() + ttl),
          'PX',
          ttl
        );
      }

      it('answers an eager password with a code in one call, which the token endpoint redeems', async () => {
        const userId = await registerPasswordAccount(server(), ACCOUNT_EMAIL);
        const pkce = pkcePair();

        const response = await post(
          ROUTE,
          await roundZero(
            {
              interaction_types_supported: LISTING,
              login_hint: ACCOUNT_EMAIL,
              qauth_interaction_type: PASSWORD,
              password: E2E_PASSWORD,
              state: 'opaque-state',
            },
            pkce.challenge
          )
        );

        expect(response.statusCode, response.body).toBe(200);
        expect(response.headers['cache-control']).toBe('no-store');
        const body = response.json() as Record<string, unknown>;
        expect(Object.keys(body).sort()).toEqual(['authorization_code', 'iss']);
        expect(body['iss']).toBe(issuer);

        const tokens = await exchange(
          String(body['authorization_code']),
          pkce.verifier
        );
        expect(tokens.statusCode, tokens.body).toBe(200);
        const access = decodeJwtClaims(
          (tokens.json() as { access_token: string }).access_token
        );
        expect(access).toMatchObject({ sub: userId, amr: ['pwd'] });
      });

      it("binds a sign-in's refresh family to an app sign-in session, which refreshes until the app's logout ends both (#665)", async () => {
        const userId = await registerPasswordAccount(server(), ACCOUNT_EMAIL);
        const pkce = pkcePair();
        const response = await post(
          ROUTE,
          await roundZero(
            {
              interaction_types_supported: LISTING,
              login_hint: ACCOUNT_EMAIL,
              qauth_interaction_type: PASSWORD,
              password: E2E_PASSWORD,
            },
            pkce.challenge
          )
        );
        expect(response.statusCode, response.body).toBe(200);

        const exchanged = await exchange(
          String(
            (response.json() as Record<string, unknown>)['authorization_code']
          ),
          pkce.verifier
        );
        expect(exchanged.statusCode, exchanged.body).toBe(200);
        const tokens = exchanged.json() as {
          id_token: string;
          refresh_token?: string;
        };
        // The administrative consent's family (#958), on the session the mint wrote.
        expect(tokens.refresh_token).toEqual(expect.any(String));
        const id = decodeJwtClaims(tokens.id_token);
        expect(id).toMatchObject({
          sub: userId,
          amr: ['pwd'],
          sid: expect.any(String),
        });
        const sid = String(id['sid']);

        // A logout-only session of the sign-in: its methods and time, the end
        // user's address, the client recorded on it, the family linked to it.
        const { rows: sessionRows } = await server().dbPool.query<{
          kind: string;
          user_id: string;
          amr: unknown;
          auth_time: string;
          ip_address: string | null;
          user_agent: string | null;
          revoked_at: string | null;
        }>(
          'SELECT kind, user_id, amr, auth_time, ip_address, user_agent, revoked_at FROM sessions WHERE id = $1',
          [sid]
        );
        expect(sessionRows).toEqual([
          {
            kind: 'app_sign_in',
            user_id: userId,
            amr: ['pwd'],
            auth_time: expect.any(String),
            ip_address: END_USER_IP,
            user_agent: null,
            revoked_at: null,
          },
        ]);
        expect(Math.floor(Number(sessionRows[0]?.auth_time) / 1000)).toBe(
          id['auth_time']
        );
        const { rows: served } = await server().dbPool.query(
          `SELECT c.client_id FROM session_clients s JOIN oauth_clients c ON c.id = s.oauth_client_id
            WHERE s.session_id = $1`,
          [sid]
        );
        expect(served).toEqual([{ client_id: NATIVE_ID }]);
        const { rows: links } = await server().dbPool.query(
          'SELECT family_id FROM session_refresh_families WHERE session_id = $1',
          [sid]
        );
        expect(links).toHaveLength(1);

        /** A refresh of the native backend. */
        const refresh = async (refreshToken: string) =>
          post('/oauth/token', {
            grant_type: 'refresh_token',
            refresh_token: refreshToken,
            ...(await clientAssertionFields(nativeKey, NATIVE_ID, audience)),
          });
        const refreshed = await refresh(tokens.refresh_token as string);
        expect(refreshed.statusCode, refreshed.body).toBe(200);
        const rotated = refreshed.json() as {
          access_token: string;
          refresh_token: string;
        };
        expect(decodeJwtClaims(rotated.access_token)).toMatchObject({
          sub: userId,
          amr: ['pwd'],
          auth_time: id['auth_time'],
        });

        // The app signs out with its ID token: no browser holds the session,
        // so the hint alone ends it, and its family with it.
        const logout = await server().inject({
          method: 'GET',
          url: `/oauth/end-session?${new URLSearchParams({
            id_token_hint: tokens.id_token,
            client_id: NATIVE_ID,
          }).toString()}`,
        });
        expect(logout.statusCode, logout.body).toBe(200);
        const { rows: ended } = await server().dbPool.query(
          'SELECT revoked_reason FROM sessions WHERE id = $1',
          [sid]
        );
        expect(ended).toEqual([{ revoked_reason: 'sign_out' }]);
        const refused = await refresh(rotated.refresh_token);
        expect(refused.statusCode, refused.body).toBe(400);
        expect(refused.json()).toMatchObject({ error: 'invalid_grant' });
      });

      it('ends the app sign-in session when the app revokes its refresh token, with no ID token', async () => {
        await registerPasswordAccount(server(), ACCOUNT_EMAIL);
        const pkce = pkcePair();
        const response = await post(
          ROUTE,
          await roundZero(
            {
              interaction_types_supported: LISTING,
              login_hint: ACCOUNT_EMAIL,
              qauth_interaction_type: PASSWORD,
              password: E2E_PASSWORD,
            },
            pkce.challenge
          )
        );
        expect(response.statusCode, response.body).toBe(200);
        const exchanged = await exchange(
          String(
            (response.json() as Record<string, unknown>)['authorization_code']
          ),
          pkce.verifier
        );
        const tokens = exchanged.json() as {
          id_token: string;
          refresh_token: string;
        };
        const sid = String(decodeJwtClaims(tokens.id_token)['sid']);

        const revoked = await post('/oauth/revoke', {
          token: tokens.refresh_token,
          ...(await clientAssertionFields(nativeKey, NATIVE_ID, audience)),
        });
        expect(revoked.statusCode, revoked.body).toBe(200);

        const { rows } = await server().dbPool.query(
          'SELECT revoked_reason FROM sessions WHERE id = $1',
          [sid]
        );
        expect(rows).toEqual([{ revoked_reason: 'sign_out' }]);
        const { rows: signedOut } = await server().dbPool.query(
          "SELECT data FROM events WHERE type = 'urn:qauth:event:user.signed_out:v1-rc.0'"
        );
        expect(signedOut).toEqual([{ data: { sid } }]);
      });

      it('answers the first 403 alike, in body and time, for an account, an unknown address and a disabled account', async () => {
        await registerPasswordAccount(server(), ACCOUNT_EMAIL);
        const disabledId = await registerPasswordAccount(
          server(),
          DISABLED_EMAIL
        );
        await server().dbPool.query(
          'UPDATE users SET enabled = false WHERE id = $1',
          [disabledId]
        );

        /** Round 0 for `email`: its status, its body without the handle, and its time. */
        const first = async (email: string) => {
          const form = await roundZero({
            interaction_types_supported: LISTING,
            login_hint: email,
          });
          const startedAt = performance.now();
          const response = await post(ROUTE, form);
          const elapsed = performance.now() - startedAt;
          const { auth_session: handle, ...body } = response.json() as Record<
            string,
            unknown
          >;
          expect(handle).toMatch(/^[A-Za-z0-9_-]{43}$/);
          return { elapsed, status: response.statusCode, body };
        };

        const { elapsed: accountElapsed, ...account } =
          await first(ACCOUNT_EMAIL);
        const { elapsed: unknownElapsed, ...unknown } =
          await first(UNKNOWN_EMAIL);
        const { elapsed: disabledElapsed, ...disabled } =
          await first(DISABLED_EMAIL);

        expect(account.status).toBe(403);
        expect(account.body).toMatchObject({
          error: 'insufficient_authorization',
          iss: issuer,
          interaction_type_required: PASSWORD,
        });
        expect(account.body).not.toHaveProperty('error_description');
        expect(unknown).toEqual(account);
        expect(disabled).toEqual(account);
        // The engine's floor holds every answer, so none tells the addresses apart.
        for (const elapsed of [
          accountElapsed,
          unknownElapsed,
          disabledElapsed,
        ]) {
          expect(elapsed).toBeGreaterThanOrEqual(
            SIGN_IN_MIN_RESPONSE_TIME_MS - 5
          );
          expect(Math.abs(elapsed - accountElapsed)).toBeLessThan(250);
        }
      });

      it('answers a wrong password with the same step, invalid_credentials and a new handle, and signs in on the next', async () => {
        await registerPasswordAccount(server(), ACCOUNT_EMAIL);
        const pkce = pkcePair();
        const first = await post(
          ROUTE,
          await roundZero(
            { interaction_types_supported: LISTING, login_hint: ACCOUNT_EMAIL },
            pkce.challenge
          )
        );
        expectAnswer(first, 403, 'insufficient_authorization');
        const offered = first.json() as Record<string, unknown>;

        const wrong = await laterRound(String(offered['auth_session']), {
          qauth_interaction_type: PASSWORD,
          password: 'Not-The-Password-1!',
        });

        expectAnswer(wrong, 403, 'insufficient_authorization');
        const rejected = wrong.json() as Record<string, unknown>;
        expect(rejected['interaction_type_required']).toBe(PASSWORD);
        expect(rejected['qauth_interaction_error']).toBe('invalid_credentials');
        expect(rejected['auth_session']).toMatch(/^[A-Za-z0-9_-]{43}$/);
        expect(rejected['auth_session']).not.toBe(offered['auth_session']);
        // Nothing says how many tries remain, or why the step is asked.
        expect(Object.keys(rejected).sort()).toEqual(
          [
            'auth_session',
            'error',
            'interaction_type_required',
            'iss',
            'qauth_interaction_error',
            'qauth_interaction_params',
            'qauth_interaction_types_offered',
          ].sort()
        );

        const right = await laterRound(String(rejected['auth_session']), {
          qauth_interaction_type: PASSWORD,
          password: E2E_PASSWORD,
        });
        expect(right.statusCode, right.body).toBe(200);
        const code = String(
          (right.json() as Record<string, unknown>)['authorization_code']
        );
        expect((await exchange(code, pkce.verifier)).statusCode).toBe(200);
      });

      it('refuses a later round that changes the authorization request, and the transaction goes on', async () => {
        await registerPasswordAccount(server(), ACCOUNT_EMAIL);
        const first = await post(
          ROUTE,
          await roundZero({
            interaction_types_supported: LISTING,
            login_hint: ACCOUNT_EMAIL,
          })
        );
        const handle = String(
          (first.json() as Record<string, unknown>)['auth_session']
        );

        const changed = await laterRound(handle, {
          scope: 'openid',
          qauth_interaction_type: PASSWORD,
          password: E2E_PASSWORD,
        });
        expectAnswer(changed, 400, 'invalid_request');
        expect(
          (await events(EVENT.requestRejected)).map((row) => row.data['reason'])
        ).toEqual(['frozen_parameter']);

        const answered = await laterRound(handle, {
          qauth_interaction_type: PASSWORD,
          password: E2E_PASSWORD,
        });
        expect(answered.statusCode, answered.body).toBe(200);
      });

      it.each<{ name: string; extra: Record<string, string>; reason: string }>([
        {
          name: 'no interaction_types_supported',
          extra: {},
          reason: 'no_interaction_types',
        },
        {
          name: 'a dangerous scope',
          extra: {
            interaction_types_supported: LISTING,
            scope: `openid ${DANGEROUS_SCOPE}`,
          },
          reason: 'consent_required',
        },
        {
          name: 'prompt=consent',
          extra: { interaction_types_supported: LISTING, prompt: 'consent' },
          reason: 'prompt_consent',
        },
        {
          name: 'a reset under max_age',
          extra: {
            interaction_types_supported: LISTING,
            qauth_interaction_type: PASSWORD_RESET,
            login_hint: ACCOUNT_EMAIL,
            max_age: '0',
          },
          reason: 'fresh_sign_in',
        },
      ])('sends $name on to the browser', async (redirected) => {
        const response = await post(ROUTE, await roundZero(redirected.extra));
        expectAnswer(response, 403, 'redirect_to_web');
        expect(response.json()).toEqual({
          error: 'redirect_to_web',
          iss: issuer,
        });
        expect(
          (await events(EVENT.redirectedToWeb)).map((row) => row.data['reason'])
        ).toEqual([redirected.reason]);
      });

      it('answers a throttled round 429 with Retry-After, never redirect_to_web', async () => {
        await blockEndUser();

        // A request that would continue in a browser: the limits come first.
        const response = await post(
          ROUTE,
          await roundZero({
            interaction_types_supported: LISTING,
            prompt: 'consent',
          })
        );

        expectAnswer(response, 429, 'temporarily_unavailable');
        expect(Number(response.headers['retry-after'])).toBeGreaterThan(0);
        expect(await events(EVENT.redirectedToWeb)).toEqual([]);
      });

      it.each<{
        name: string;
        extra: Record<string, string | null>;
        status: number;
        error: string;
      }>([
        {
          name: 'response_type=token',
          extra: { response_type: 'token' },
          status: 400,
          error: 'unsupported_response_type',
        },
        {
          name: 'no response_type',
          extra: { response_type: null },
          status: 400,
          error: 'unsupported_response_type',
        },
        {
          name: 'no PKCE',
          extra: { code_challenge: null, code_challenge_method: null },
          status: 400,
          error: 'invalid_request',
        },
        {
          name: 'an agent-mode scope',
          extra: { scope: 'openid agent:readonly' },
          status: 400,
          error: 'invalid_scope',
        },
        {
          name: 'acr_values',
          extra: { acr_values: 'urn:example:loa:2' },
          status: 400,
          error: 'unmet_authentication_requirements',
        },
        {
          name: 'prompt=none',
          extra: { prompt: 'none' },
          status: 400,
          error: 'login_required',
        },
      ])(
        'answers $name with $error (ADR-017 status table)',
        async (refused) => {
          const response = await post(
            ROUTE,
            await roundZero({
              interaction_types_supported: LISTING,
              ...refused.extra,
            })
          );
          expectAnswer(response, refused.status, refused.error);
          expect(Object.keys(response.json() as object).sort()).toEqual([
            'error',
            'iss',
          ]);
          expect(await events(EVENT.redirectedToWeb)).toEqual([]);
        }
      );

      it('answers 503 with Retry-After when the session store fails, and fails closed', async () => {
        await registerPasswordAccount(server(), ACCOUNT_EMAIL);
        const redis = server().redis as unknown as Record<string, unknown>;
        const set = server().redis.set.bind(server().redis);
        redis['set'] = async (key: unknown, ...rest: unknown[]) => {
          if (String(key).startsWith('auth-session-transaction:')) {
            throw new Error('the session store is down');
          }
          return (set as (...args: unknown[]) => Promise<unknown>)(
            key,
            ...rest
          );
        };
        try {
          const response = await post(
            ROUTE,
            await roundZero({
              interaction_types_supported: LISTING,
              login_hint: ACCOUNT_EMAIL,
            })
          );
          expectAnswer(response, 503, 'temporarily_unavailable');
          expect(response.headers['retry-after']).toBe('5');
          expect(response.json()).not.toHaveProperty('auth_session');
        } finally {
          delete redis['set'];
        }
      });
    });
  });

  describe('a first-party backend listed in FIRST_PARTY_BACKEND_PEERS', () => {
    const PEER_CAP = 3;
    const TOKEN_CAP = 40;
    const REVOKE_CAP = 45;

    beforeAll(async () => {
      if (!dockerUp) return;
      await boot({
        FIRST_PARTY_LOGIN_ENABLED: 'true',
        FIRST_PARTY_BACKEND_PEERS: LISTED_PEER,
        FIRST_PARTY_BACKEND_PEER_RATE_LIMIT: String(PEER_CAP),
        // One cap whatever the realm's tier, so the unlisted address's is known.
        TOKEN_RATE_LIMIT: String(TOKEN_CAP),
        TOKEN_RATE_LIMIT_LENIENT: String(TOKEN_CAP),
        INTROSPECT_RATE_LIMIT: String(REVOKE_CAP),
      });
    }, 120_000);

    beforeEach(async (ctx) => {
      if (!dockerUp || !booted) {
        ctx.skip();
        return;
      }
      await resetE2eState(server());
      await seed(server());
    });

    it('counts the listed address under its own cap at the endpoint', async () => {
      for (let n = 0; n < PEER_CAP; n += 1) {
        const response = await post(ROUTE, await roundZero(), {
          remoteAddress: LISTED_PEER,
        });
        expectAnswer(response, 403, 'redirect_to_web');
        expect(response.headers['x-ratelimit-limit']).toBe(String(PEER_CAP));
      }
      const throttled = await post(
        ROUTE,
        await roundZero({ prompt: 'consent' }),
        {
          remoteAddress: LISTED_PEER,
        }
      );
      expect(throttled.statusCode).toBe(429);
      expect(throttled.headers['retry-after']).toBeDefined();

      // Another address keeps the route's cap, the token endpoint's.
      const unlisted = await post(ROUTE, await roundZero(), {
        remoteAddress: UNLISTED_PEER,
      });
      expectAnswer(unlisted, 403, 'redirect_to_web');
      expect(unlisted.headers['x-ratelimit-limit']).toBe(String(TOKEN_CAP));

      const peers = (await events(EVENT.redirectedToWeb)).map(
        (event) => event.data['peerIp']
      );
      expect(peers).toEqual(
        expect.arrayContaining([LISTED_PEER, UNLISTED_PEER])
      );
    });

    it.each([
      {
        url: '/oauth/token',
        form: { grant_type: 'client_credentials' } as Record<string, string>,
        routeCap: 600,
      },
      {
        url: '/oauth/revoke',
        // Counted before its client is looked up, as one that proves nothing.
        form: { token: 'not-a-token' } as Record<string, string>,
        routeCap: REVOKE_CAP,
      },
    ])(
      "gives the listed address the backend cap at $url, and others the route's",
      async (route) => {
        const listed = await post(route.url, route.form, {
          remoteAddress: LISTED_PEER,
        });
        expect(listed.headers['x-ratelimit-limit']).toBe(String(PEER_CAP));
        expect(listed.headers['x-ratelimit-remaining']).toBe(
          String(PEER_CAP - 1)
        );

        const unlisted = await post(route.url, route.form, {
          remoteAddress: UNLISTED_PEER,
        });
        expect(unlisted.headers['x-ratelimit-limit']).toBe(
          String(route.routeCap)
        );
      }
    );
  });
});
