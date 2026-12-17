import { requireDockerOrSkip } from '@qauth-labs/shared-testing';
import type { FastifyInstance, LightMyRequestResponse } from 'fastify';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import { REDIS_KEYS } from './constants';
import { bindAuthSession, startAuthSession, takeAuthSession } from './helpers/auth-session';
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
  E2E_REALM_NAME,
  type E2eInfrastructure,
  generateJwtPem,
  type PemKeyPair,
  resetE2eState,
  startE2eInfrastructure,
} from '../testing/e2e-harness';

/**
 * THE AUTHORIZATION CHALLENGE ENDPOINT AND ITS FIRST-PARTY GATE (ADR-017,
 * #646), end to end against real Postgres and Redis.
 *
 * - Off (`FIRST_PARTY_LOGIN_ENABLED`, the default), the route does not exist
 *   and both discovery documents are byte for byte what they are with the
 *   switch on, less `authorization_challenge_endpoint`.
 * - On, an operator-flagged `native_backend` client whose assertion carries
 *   `iat`, lives at most 60 seconds and names the end user's address is sent
 *   to the browser with 403 `redirect_to_web`; a public, secret, dynamically
 *   registered, agent or `web_redirect` client is 400 `unauthorized_client`;
 *   an assertion for the token endpoint's URL, one that lives too long, a
 *   replayed one and one with no end-user address are refused; a browser's
 *   request, a `DPoP` or attestation header and a body that is not a form
 *   are refused and audited; a CIMD client is refused, its document unfetched.
 * - A first-party backend listed in `FIRST_PARTY_BACKEND_PEERS` counts under
 *   its own cap at this endpoint, `/oauth/token` and `/oauth/revoke`; any other
 *   address keeps the routes' caps.
 * - The `auth_session` of a later round (#647): another client's handle is
 *   `invalid_session`, audited `client_mismatch`, and the owner's transaction
 *   lives on; a used handle replayed by its own client ends the live
 *   transaction, audited as a replay.
 *
 * The switch is on here because the suite runs with `NODE_ENV=test`: the
 * server refuses it at any other boot until #666.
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

/** The end user's address, as the backend asserts it: IPv4-mapped, so QAuth writes it as IPv4. */
const ASSERTED_IP = '::ffff:198.51.100.23';
const END_USER_IP = '198.51.100.23';

/** A listed backend's egress address, and one no list names. */
const LISTED_PEER = '203.0.113.10';
const UNLISTED_PEER = '192.0.2.44';

const EVENT = {
  requestRejected: 'urn:qauth:event:authorize_challenge.request_rejected:v1-rc.0',
  clientRejected: 'urn:qauth:event:authorize_challenge.client_rejected:v1-rc.0',
  redirectedToWeb: 'urn:qauth:event:authorize_challenge.redirected_to_web:v1-rc.0',
  sessionRejected: 'urn:qauth:event:authorize_challenge.session_rejected:v1-rc.0',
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
    const discovery = await app.inject({ method: 'GET', url: DISCOVERY_DOCUMENTS[0] });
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
              first_party_policy = '{"flows":["login"],"email_code_after_password":false,"pkce_required":true}'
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
    options: { readonly headers?: Record<string, string>; readonly remoteAddress?: string } = {}
  ): Promise<LightMyRequestResponse> {
    return server().inject({
      method: 'POST',
      url,
      headers: { ...FORM, ...options.headers },
      payload: typeof form === 'string' ? form : new URLSearchParams(form).toString(),
      ...(options.remoteAddress === undefined ? {} : { remoteAddress: options.remoteAddress }),
    });
  }

  /** The members that authenticate the native backend, its assertion naming the end user's address. */
  function asNative(claims: ClientAssertionClaims = {}): Promise<Record<string, string>> {
    return clientAssertionFields(nativeKey, NATIVE_ID, audience, {
      extra: { qauth_end_user_ip: ASSERTED_IP },
      ...claims,
    });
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
  function expectAnswer(response: LightMyRequestResponse, status: number, error: string): void {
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
        expect(document.json()).not.toHaveProperty('authorization_challenge_endpoint');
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
        expect(parsed['authorization_challenge_endpoint']).toBe(`${issuer}${ROUTE}`);
        delete parsed['authorization_challenge_endpoint'];
        expect(JSON.stringify(parsed)).toBe(offDocuments.get(url));
      }
    });

    it('sends the native backend on to the browser, with the end user address it asserted', async () => {
      const response = await post(ROUTE, await asNative());
      expectAnswer(response, 403, 'redirect_to_web');
      expect(response.json()).toEqual({ error: 'redirect_to_web', iss: issuer });

      const [event, ...more] = await events(EVENT.redirectedToWeb);
      expect(more).toEqual([]);
      expect(event.client_id).toBe(NATIVE_ID);
      expect(event.request_ip).toBe(END_USER_IP);
      expect(event.data).toEqual({ flow: 'login', ipSource: 'asserted', peerIp: '127.0.0.1' });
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
      { name: 'a lifetime over 60 seconds', claims: () => ({ lifetimeSeconds: 61 }) },
    ])('refuses an assertion with $name as invalid_client, audited', async (refused) => {
      const response = await post(ROUTE, await asNative(refused.claims()));
      expectAnswer(response, 401, 'invalid_client');

      const [event, ...more] = await events(EVENT.requestRejected);
      expect(more).toEqual([]);
      // The caller did not authenticate: no client is recorded.
      expect(event.client_id).toBeNull();
      expect(event.data).toMatchObject({
        error: 'invalid_client',
        reason: 'client_authentication_failed',
        ipSource: 'peer',
      });
    });

    it('refuses a replayed assertion: its jti is spent by the first request', async () => {
      const fields = await asNative();
      expectAnswer(await post(ROUTE, fields), 403, 'redirect_to_web');
      expectAnswer(await post(ROUTE, fields), 401, 'invalid_client');
    });

    it('refuses an assertion that names no end user address, audited', async () => {
      const response = await post(ROUTE, await asNative({ extra: {} }));
      expectAnswer(response, 400, 'invalid_request');

      const [event, ...more] = await events(EVENT.requestRejected);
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
      { header: 'Origin', value: 'https://notes.example.com', reason: 'browser_origin' },
      { header: 'Sec-Fetch-Site', value: 'same-site', reason: 'browser_origin' },
      { header: 'DPoP', value: 'eyJhbGciOiJFUzI1NiJ9.e30.c2ln', reason: 'unsupported_header' },
      {
        header: 'OAuth-Client-Attestation',
        value: 'eyJhbGciOiJFUzI1NiJ9.e30.c2ln',
        reason: 'unsupported_header',
      },
    ])('refuses a request with $header as invalid_request, audited', async (refused) => {
      const response = await post(ROUTE, await asNative(), {
        headers: { [refused.header]: refused.value },
      });
      expectAnswer(response, 400, 'invalid_request');

      const [event, ...more] = await events(EVENT.requestRejected);
      expect(more).toEqual([]);
      expect(event.data).toEqual({
        error: 'invalid_request',
        reason: refused.reason,
        ipSource: 'peer',
        peerIp: '127.0.0.1',
      });
      expect(await events(EVENT.redirectedToWeb)).toEqual([]);
    });

    it('refuses a CIMD client before it authenticates, fetching no document', async () => {
      const response = await post(ROUTE, { client_id: 'https://notes.example.com/client.json' });
      expectAnswer(response, 400, 'unauthorized_client');

      const [event, ...more] = await events(EVENT.clientRejected);
      expect(more).toEqual([]);
      // Not authenticated: no client is named.
      expect(event.client_id).toBeNull();
      expect(event.data).toMatchObject({ reason: 'cimd_client', profile: null, flow: 'login' });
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
      expect((await events(EVENT.requestRejected))[0]?.data['reason']).toBe('repeated_parameter');
    });

    it('refuses a parameter its schema refuses as invalid_request, audited', async () => {
      const response = await post(ROUTE, { ...(await asNative()), prompt: 'x'.repeat(257) });
      expectAnswer(response, 400, 'invalid_request');

      const [event, ...more] = await events(EVENT.requestRejected);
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
      const response = await post(ROUTE, { ...(await asNative()), filler: 'x'.repeat(16 * 1024) });
      expectAnswer(response, 413, 'invalid_request');

      const [event, ...more] = await events(EVENT.requestRejected);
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
        const realm = await server().repositories.realms.findByName(E2E_REALM_NAME);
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
        const realm = await server().repositories.realms.findByName(E2E_REALM_NAME);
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
        const key = REDIS_KEYS.AUTH_SESSION_TRANSACTION(await realmId(), transactionId);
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
        expect(response.json()).toEqual({ error: 'invalid_session', iss: issuer });
        const [event, ...more] = await events(EVENT.sessionRejected);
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

        // The owner's round takes the same handle: the endpoint, which drives
        // no sign-in yet (#665), ends the transaction there and sends the app
        // to the browser.
        const own = await post(ROUTE, { ...(await asNative()), auth_session: owner.handle });
        expectAnswer(own, 403, 'redirect_to_web');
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

        const replayed = await post(ROUTE, { ...(await asNative()), auth_session: owner.handle });

        expectAnswer(replayed, 400, 'invalid_session');
        expect(await isLive(owner.state.transactionId)).toBe(false);
        // The current handle went with the transaction: no replay alarm now.
        const current = await post(ROUTE, { ...(await asNative()), auth_session: next });
        expectAnswer(current, 400, 'invalid_session');
        // One replay, then the end it left: the order of the rows is not read.
        expect(
          (await events(EVENT.sessionRejected)).map((row) => row.data['reason']).sort()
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
        expect((await events(EVENT.sessionRejected)).map((row) => row.data['reason'])).toEqual([
          'unknown',
        ]);

        const malformed = await post(ROUTE, { ...(await asNative()), auth_session: 'short' });
        expectAnswer(malformed, 400, 'invalid_request');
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
        const response = await post(ROUTE, await asNative(), { remoteAddress: LISTED_PEER });
        expectAnswer(response, 403, 'redirect_to_web');
        expect(response.headers['x-ratelimit-limit']).toBe(String(PEER_CAP));
      }
      const throttled = await post(ROUTE, await asNative(), { remoteAddress: LISTED_PEER });
      expect(throttled.statusCode).toBe(429);

      // Another address keeps the route's cap, the token endpoint's.
      const unlisted = await post(ROUTE, await asNative(), { remoteAddress: UNLISTED_PEER });
      expectAnswer(unlisted, 403, 'redirect_to_web');
      expect(unlisted.headers['x-ratelimit-limit']).toBe(String(TOKEN_CAP));

      const peers = (await events(EVENT.redirectedToWeb)).map((event) => event.data['peerIp']);
      expect(peers).toEqual(expect.arrayContaining([LISTED_PEER, UNLISTED_PEER]));
    });

    it.each([
      {
        url: '/oauth/token',
        form: { grant_type: 'client_credentials' } as Record<string, string>,
        routeCap: TOKEN_CAP,
      },
      {
        url: '/oauth/revoke',
        form: { token: 'not-a-token' } as Record<string, string>,
        routeCap: REVOKE_CAP,
      },
    ])(
      "gives the listed address the backend cap at $url, and others the route's",
      async (route) => {
        const listed = await post(route.url, route.form, { remoteAddress: LISTED_PEER });
        expect(listed.headers['x-ratelimit-limit']).toBe(String(PEER_CAP));
        expect(listed.headers['x-ratelimit-remaining']).toBe(String(PEER_CAP - 1));

        const unlisted = await post(route.url, route.form, { remoteAddress: UNLISTED_PEER });
        expect(unlisted.headers['x-ratelimit-limit']).toBe(String(route.routeCap));
      }
    );
  });
});
