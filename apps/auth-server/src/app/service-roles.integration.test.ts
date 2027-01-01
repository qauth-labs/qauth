import { randomBytes, randomUUID } from 'node:crypto';

import type { DeliveryRoute } from '@qauth-labs/fastify-plugin-event-delivery';
import { requireDockerOrSkip } from '@qauth-labs/shared-testing';
import type { FastifyInstance, RouteOptions } from 'fastify';
import {
  afterAll,
  afterEach,
  beforeAll,
  beforeEach,
  describe,
  expect,
  it,
  vi,
} from 'vitest';

import {
  baseEnvironment,
  bootAuthServer,
  type BootedAuthServer,
  CookieJar,
  E2E_REALM_NAME,
  type E2eInfrastructure,
  generateJwtPem,
  type PemKeyPair,
  probeBrowserSession,
  startE2eInfrastructure,
} from '../testing/e2e-harness';
import { SIGNER_LISTENER, SIGNER_SERVICE } from '../testing/service-role-env';
import { SESSION_COOKIE } from '../testing/session-cookie-value';
import { SERVICE_ROLE_NAMES } from './service-roles';

/**
 * SERVICE ROLES AGAINST A REAL POSTGRES AND REDIS (ADR-019 Decisions 8 and 9,
 * issue #495).
 *
 * Each test boots the real auth-server under one `SERVICE_ROLES` value and
 * reads what it registered and answers: the route set of each role, `/health`
 * and `/ready` on every role (#500), the refusal of key material and of a missing signer address
 * on a process without the signer, and the repositories a role leaves
 * unbuilt.
 *
 * Locally the suite skips when no Docker daemon is reachable; on CI it fails
 * (`requireDockerOrSkip`).
 */

/**
 * The routes a default deployment registered before the route manifest
 * replaced the folder autoload (`HEAD` beside each `GET` is Fastify's own).
 */
const DEFAULT_ROUTES_BEFORE_THE_MANIFEST: readonly string[] = [
  'DELETE /api/clients/:clientId/api-keys/:keyId',
  'DELETE /api/clients/:id',
  'DELETE /api/consents/:id',
  'DELETE /consents/:id',
  'GET /',
  'GET /.well-known/jwks.json',
  'GET /.well-known/oauth-authorization-server',
  'GET /.well-known/openid-configuration',
  'GET /api/clients',
  'GET /api/clients/:clientId/api-keys',
  'GET /api/clients/:id',
  'GET /api/consents',
  'GET /auth/verify',
  'GET /consents',
  'GET /health',
  'GET /interaction/v1-rc.0/openapi.json',
  'GET /metrics',
  'GET /oauth/authorize',
  'GET /oauth/userinfo',
  'GET /ui/consent',
  'GET /ui/login',
  'GET /ui/resume/:handle',
  'OPTIONS *',
  'PATCH /api/clients/:id',
  'POST /api/clients',
  'POST /api/clients/:clientId/api-keys',
  'POST /api/clients/:id/regenerate-secret',
  'POST /auth/login',
  'POST /auth/logout',
  'POST /auth/register',
  'POST /auth/resend-verification',
  'POST /auth/verify',
  'POST /oauth/authorize',
  'POST /oauth/device_authorization',
  'POST /oauth/introspect',
  'POST /oauth/register',
  'POST /oauth/revoke',
  'POST /oauth/token',
  'POST /oauth/userinfo',
  'POST /ui/consent',
  'POST /ui/login',
  'POST /ui/verify',
];

/**
 * The routes added since the manifest replaced the autoload: the account and
 * developer APIs under their versioned prefixes (#524), and the stylesheet
 * and fonts of the auth server's own pages (#472).
 */
const DEFAULT_ROUTES_ADDED_SINCE: readonly string[] = [
  'DELETE /account/v1-rc.1/consents/:consentId',
  'DELETE /account/v1-rc.1/linked-accounts/:linkedAccountId',
  'DELETE /developer/v1-rc.1/clients/:clientId',
  'DELETE /developer/v1-rc.1/clients/:clientId/api-keys/:keyId',
  'DELETE /developer/v1-rc.1/clients/:clientId/refresh-families/:familyId',
  'DELETE /developer/v1-rc.1/clients/:clientId/secrets/:secretId',
  'DELETE /developer/v1-rc.1/clients/:clientId/sessions/:sessionId',
  'GET /account/v1-rc.1/consents',
  'GET /account/v1-rc.1/linked-accounts',
  'GET /assets/ui/:file',
  'GET /developer/v1-rc.1/clients',
  'GET /developer/v1-rc.1/clients/:clientId',
  'GET /developer/v1-rc.1/clients/:clientId/api-keys',
  'GET /developer/v1-rc.1/clients/:clientId/refresh-families',
  'GET /developer/v1-rc.1/clients/:clientId/secrets',
  'GET /developer/v1-rc.1/clients/:clientId/sessions',
  'PATCH /developer/v1-rc.1/clients/:clientId',
  'POST /developer/v1-rc.1/clients',
  'POST /developer/v1-rc.1/clients/:clientId/api-keys',
  'POST /developer/v1-rc.1/clients/:clientId/secrets',
  'POST /developer/v1-rc.1/clients/:clientId/regenerate-secret',
  'POST /developer/v1-rc.1/clients/:clientId/sessions/revoke-all',
  // Readiness, beside the liveness of /health (#500).
  'GET /ready',
  // The Interaction API's step read, personal read, answer and cancel (#616).
  'GET /interaction/v1-rc.0/:interactionId',
  'GET /interaction/v1-rc.0/:interactionId/personal',
  'POST /interaction/v1-rc.0/:interactionId/answer',
  'POST /interaction/v1-rc.0/:interactionId/cancel',
  // The download of a new recovery-code set (#650).
  'GET /interaction/v1-rc.0/:interactionId/recovery-codes',
  // The TOTP set-up's QR code and key (#654).
  'GET /interaction/v1-rc.0/:interactionId/qr-code',
  'GET /interaction/v1-rc.0/:interactionId/totp-key',
  // Where a device's request came from, as text (#661).
  'GET /interaction/v1-rc.0/:interactionId/device-details',
  // What the wallet did, for the page that waits for it (#620).
  'GET /interaction/v1-rc.0/:interactionId/wallet-status',
  // The language a person chose on a ceremony page (#1365).
  'POST /interaction/v1-rc.0/:interactionId/locale',
  // RP-initiated logout: the end-session endpoint and its status page (#675).
  'GET /oauth/end-session',
  'POST /oauth/end-session',
  'GET /oauth/end-session/status',
  // The landing of a mailed pass link (#637).
  'GET /auth/pass',
  // Where the links of the security notices lead (#693, #1688).
  'GET /auth/security-log',
  'GET /auth/agents',
  // The one-time admin enrolment (#621): its start and the page it ends on.
  'POST /auth/admin-enrolment',
  'GET /auth/admin-enrolment/status',
  // An admin's approval of a security operation (#617).
  'GET /approvals/:realmId/:approvalId',
  'GET /approvals/status',
  // The device code-entry page (#660) and the page it ends on.
  'GET /device',
  'GET /device/status',
  // The page an account ceremony that no app started ends on (#709).
  'GET /interaction/v1-rc.0/account/status',
  // The page of an authorization error at the end of an interaction.
  'GET /interaction/v1-rc.0/authorization-error/:errorId',
  // The form of the emailed verification link's page (#709).
  'POST /auth/verify/form',
  // The upstream sign-in flow (#639): the start of a routed provider, and the
  // callbacks of the realm's OpenID Connect providers.
  'GET /interaction/v1-rc.0/upstream/:type/start',
  // The logos of the realm's brand (#1599).
  'GET /interaction/v1-rc.0/brand/logo/:digest',
  // The logo an admin gave a client (#1511).
  'GET /interaction/v1-rc.0/client/:clientId/logo/:digest',
  // The icon of an upstream provider's button (#714).
  'GET /interaction/v1-rc.0/upstream/:type/icon/:digest',
  'GET /upstream/:type/callback',
  'POST /upstream/:type/callback',
  // The account API's sign-in methods and password change (#1107).
  'GET /account/v1-rc.1/sign-in-methods',
  'POST /account/v1-rc.1/password/change',
  // The account API's passkeys (#1108).
  'GET /account/v1-rc.1/passkeys',
  'GET /account/v1-rc.1/passkeys/:passkeyId',
  'PATCH /account/v1-rc.1/passkeys/:passkeyId',
  'DELETE /account/v1-rc.1/passkeys/:passkeyId',
  // The account API's authenticator app and recovery codes (#1109).
  'POST /account/v1-rc.1/totp/enrollment',
  'POST /account/v1-rc.1/totp/enrollment/confirm',
  'DELETE /account/v1-rc.1/totp',
  'GET /account/v1-rc.1/recovery-codes',
  'POST /account/v1-rc.1/recovery-codes/regenerate',
  // The account API's wallets (#1507).
  'GET /account/v1-rc.1/wallets',
  'DELETE /account/v1-rc.1/wallets/:walletId',
  // The account API's sessions and sign-out everywhere (#1110).
  'GET /account/v1-rc.1/sessions',
  'DELETE /account/v1-rc.1/sessions/:sessionId',
  'POST /account/v1-rc.1/sessions/end-all',
  // The account API's security log and "this wasn't me" (#689).
  'GET /account/v1-rc.1/security-log',
  'POST /account/v1-rc.1/security-log/:entryId/report',
  // The account API's addresses and their change (#690).
  'GET /account/v1-rc.1/addresses',
  'POST /account/v1-rc.1/address-change',
  'POST /account/v1-rc.1/address-change/confirm',
  // The account API's profile and its change (#698).
  'GET /account/v1-rc.1/profile',
  'PATCH /account/v1-rc.1/profile',
  // The account API's deletion preview and the deletion (#692).
  'GET /account/v1-rc.1/deletion',
  'POST /account/v1-rc.1/deletion',
  // The account API's notification preferences (#693).
  'GET /account/v1-rc.1/notification-preferences',
  // The account API's text overrides (#1599).
  'GET /account/v1-rc.1/text-overrides',
  // The account and developer APIs' own OpenAPI documents (#525).
  'GET /account/v1-rc.1/openapi.json',
  'GET /developer/v1-rc.1/openapi.json',
  // The reference endpoint of a hybrid token's ML-DSA-65 signature (#1232).
  'GET /pqc/signature',
  // The developer API's CIMD validator (#604).
  'POST /developer/v1-rc.1/cimd/validate',
  // The developer API's resource servers (#605).
  'GET /developer/v1-rc.1/resource-servers',
  'POST /developer/v1-rc.1/resource-servers',
  'GET /developer/v1-rc.1/resource-servers/:resourceServerId',
  'PATCH /developer/v1-rc.1/resource-servers/:resourceServerId',
  'DELETE /developer/v1-rc.1/resource-servers/:resourceServerId',
  // The developer API's search box and token inspector (#607).
  'GET /developer/v1-rc.1/search',
  'POST /developer/v1-rc.1/tokens/inspect',
  // The realm the developer works in, which the portal's flow test console
  // reads (#715).
  'GET /developer/v1-rc.1/realm',
];

/**
 * The routes removed since: the metrics moved to the internal listener
 * (#500), the account API replaced the old consent routes (#691, #1497), the
 * ceremony app serves every page under `/ui/` (#709), and the hosted pages
 * replaced the password routes under `/auth/` (#711).
 */
const DEFAULT_ROUTES_REMOVED_SINCE: ReadonlySet<string> = new Set([
  'GET /metrics',
  'DELETE /api/consents/:id',
  'DELETE /consents/:id',
  'GET /api/consents',
  'GET /consents',
  'GET /ui/consent',
  'GET /ui/login',
  'GET /ui/resume/:handle',
  'POST /ui/consent',
  'POST /ui/login',
  'POST /ui/verify',
  'GET /auth/verify',
  'POST /auth/login',
  'POST /auth/logout',
  'POST /auth/register',
  'POST /auth/resend-verification',
  'POST /auth/verify',
  'POST /auth/verify/form',
]);

/**
 * The `GET` routes with no `HEAD` beside them: an AuthMethod's routes, which
 * mount exactly the methods the AuthMethod declares (#600, #639).
 */
const GET_ROUTES_WITHOUT_HEAD: ReadonlySet<string> = new Set([
  'GET /upstream/:type/callback',
]);

const MACHINE_CLIENT_ID = 'roles-machine-client';
const MACHINE_SECRET = 'roles-machine-secret-of-at-least-32-characters';
const MACHINE_SCOPE = 'reports:read';
const FORM = { 'content-type': 'application/x-www-form-urlencoded' } as const;

/** `METHOD /url` for each method of each route. */
function operations(routes: readonly RouteOptions[]): Set<string> {
  return new Set(
    routes.flatMap((route) =>
      [route.method].flat().map((method) => `${method} ${route.url}`)
    )
  );
}

describe('service roles (#495)', () => {
  let infra: E2eInfrastructure | undefined;
  let jwt: PemKeyPair | undefined;
  let dockerUp = false;
  const booted: BootedAuthServer[] = [];

  beforeAll(async () => {
    dockerUp = await requireDockerOrSkip();
    if (!dockerUp) return;
    infra = await startE2eInfrastructure();
    jwt = await generateJwtPem();
  }, 240_000);

  afterAll(async () => {
    await infra?.teardown();
  });

  beforeEach((ctx) => {
    if (!dockerUp) ctx.skip();
  });

  afterEach(async () => {
    await Promise.all(booted.splice(0).map(async (server) => server.close()));
  });

  /**
   * The environment of a process with `serviceRoles`: the test deployment's,
   * and for a process without the signer, no KEK and no key variable but the
   * signer service settings. It verifies with the realm's published keys.
   */
  function environmentFor(serviceRoles: string): Record<string, string> {
    if (!infra || !jwt) throw new Error('infrastructure not started');
    const base = baseEnvironment(infra, jwt);
    if (serviceRoles === 'all') return { ...base, SERVICE_ROLES: serviceRoles };
    if (serviceRoles.split(',').includes('signer')) {
      return { ...base, ...SIGNER_LISTENER, SERVICE_ROLES: serviceRoles };
    }
    const { KEK: _kek, JWT_PRIVATE_KEY: _privateKey, ...withoutKeys } = base;
    return { ...withoutKeys, ...SIGNER_SERVICE, SERVICE_ROLES: serviceRoles };
  }

  /** Boot under `serviceRoles`, collecting the routes the app registers. */
  async function boot(
    serviceRoles: string,
    extra: Record<string, string> = {},
    eventDeliveryRoutes?: readonly DeliveryRoute[]
  ): Promise<{ app: FastifyInstance; routes: RouteOptions[] }> {
    const routes: RouteOptions[] = [];
    const server = await bootAuthServer(
      { ...environmentFor(serviceRoles), ...extra },
      {
        onRoute: (route) => void routes.push(route),
        ...(eventDeliveryRoutes === undefined ? {} : { eventDeliveryRoutes }),
      }
    );
    booted.push(server);
    return { app: server.app, routes };
  }

  it("registers today's route set in a single process (SERVICE_ROLES=all)", async () => {
    const { routes } = await boot('all');
    const expected = new Set(
      [...DEFAULT_ROUTES_BEFORE_THE_MANIFEST, ...DEFAULT_ROUTES_ADDED_SINCE]
        .filter((operation) => !DEFAULT_ROUTES_REMOVED_SINCE.has(operation))
        .flatMap((operation) =>
          operation.startsWith('GET ') &&
          !GET_ROUTES_WITHOUT_HEAD.has(operation)
            ? [operation, `HEAD ${operation.slice('GET '.length)}`]
            : [operation]
        )
    );
    expect(operations(routes)).toEqual(expected);
    for (const route of routes) {
      expect(
        route.config?.serviceRoles,
        `${String(route.method)} ${route.url}`
      ).toBeDefined();
    }
  });

  it('registers /oauth/token and not /oauth/authorize with SERVICE_ROLES=api', async () => {
    const { app } = await boot('api');
    expect(app.hasRoute({ method: 'POST', url: '/oauth/token' })).toBe(true);
    expect(app.hasRoute({ method: 'GET', url: '/oauth/authorize' })).toBe(
      false
    );
    expect(
      app.hasRoute({
        method: 'GET',
        url: '/interaction/v1-rc.0/:interactionId',
      })
    ).toBe(false);

    // The browser endpoint answers as a path no route serves.
    const authorize = await app.inject({
      method: 'GET',
      url: '/oauth/authorize',
    });
    const missing = await app.inject({ method: 'GET', url: '/no-such-route' });
    expect(authorize.statusCode).toBe(404);
    expect(authorize.json()).toMatchObject({
      code: missing.json<{ code: string }>().code,
    });
  });

  it('registers /oauth/authorize and not /oauth/token with SERVICE_ROLES=web', async () => {
    const { app } = await boot('web');
    expect(app.hasRoute({ method: 'POST', url: '/oauth/token' })).toBe(false);
    expect(app.hasRoute({ method: 'GET', url: '/oauth/authorize' })).toBe(true);

    const token = await app.inject({
      method: 'POST',
      url: '/oauth/token',
      headers: FORM,
      payload: 'grant_type=client_credentials',
    });
    expect(token.statusCode).toBe(404);

    // A browser route runs with the plugins and repositories web loads.
    expect((await probeBrowserSession(app, new CookieJar())).signedIn).toBe(
      false
    );
    // A session cookie is checked with the realm's cookie key (#493), which a
    // process without the signer gets from the signer service (#497). With
    // none reachable it fails closed: the cookie is not answered as an
    // invalid one, and none is set.
    const unchecked = await app.inject({
      method: 'GET',
      url: '/device',
      headers: {
        cookie: `${SESSION_COOKIE}=cookie-key.payload.${'a'.repeat(43)}`,
      },
    });
    expect(unchecked.statusCode, unchecked.body).toBe(503);
    expect(unchecked.headers['set-cookie']).toBeUndefined();
  });

  it.each(['all', ...SERVICE_ROLE_NAMES])(
    'answers /health and /ready with SERVICE_ROLES=%s, running the checks of its roles',
    async (serviceRoles) => {
      const { app } = await boot(serviceRoles);
      const roles =
        serviceRoles === 'all' ? SERVICE_ROLE_NAMES : [serviceRoles];
      const health = await app.inject({ method: 'GET', url: '/health' });
      expect(health.statusCode).toBe(200);
      expect(health.json()).toMatchObject({ status: 'ok', roles });

      const ready = await app.inject({ method: 'GET', url: '/ready' });
      expect(ready.json()).toMatchObject({ status: 'ok', roles });
      expect(ready.statusCode).toBe(200);
      const expected: Record<string, readonly string[]> = {
        all: ['database', 'config_digest', 'redis', 'kek', 'outbox'],
        web: ['database', 'config_digest', 'redis'],
        api: ['database', 'config_digest', 'redis'],
        admin: ['database', 'config_digest', 'redis'],
        signer: ['database', 'config_digest', 'kek'],
        delivery: ['database', 'config_digest', 'outbox'],
      };
      expect(Object.keys(ready.json<{ checks: object }>().checks)).toEqual(
        expected[serviceRoles]
      );
    }
  );

  it('refuses to boot SERVICE_ROLES=api with KEK set, naming KEK', async () => {
    await expect(
      boot('api', { KEK: Buffer.alloc(32, 0xe2).toString('base64') })
    ).rejects.toThrow(
      /KEK is set, but SERVICE_ROLES=api does not hold the signer role/
    );
  });

  it('refuses to boot SERVICE_ROLES=api with a JWT private key, naming it', async () => {
    if (!jwt) throw new Error('infrastructure not started');
    await expect(
      boot('api', { JWT_PRIVATE_KEY: jwt.privateKey })
    ).rejects.toThrow(/JWT_PRIVATE_KEY is set, but SERVICE_ROLES=api/);
  });

  it('refuses a key file on SERVICE_ROLES=api by name, before reading it', async () => {
    await expect(
      boot('api', { JWT_PRIVATE_KEY_PATH: '/nonexistent/qauth-ed25519.pem' })
    ).rejects.toThrow(/JWT_PRIVATE_KEY_PATH is set, but SERVICE_ROLES=api/);
  });

  it('refuses to boot SERVICE_ROLES=api without SIGNER_URL', async () => {
    const environment = environmentFor('api');
    delete environment['SIGNER_URL'];
    await expect(bootAuthServer(environment)).rejects.toThrow(
      /SIGNER_URL is required/
    );
  });

  it("answers token issuance on a process without the signer with 503, failing closed, and still verifies the signer's tokens", async () => {
    // The signer's process provisions the realm's keys and signs a token.
    const { app: signerApp } = await boot('all');
    const realm =
      await signerApp.repositories.realms.findByName(E2E_REALM_NAME);
    if (!realm) throw new Error('the default realm was not booted');
    await signerApp.repositories.oauthClients.create({
      realmId: realm.id,
      clientId: MACHINE_CLIENT_ID,
      clientSecretHash:
        await signerApp.passwordHasher.hashPassword(MACHINE_SECRET),
      tokenEndpointAuthMethod: 'client_secret_post',
      name: 'Roles machine client',
      redirectUris: [],
      scopes: [MACHINE_SCOPE],
      grantTypes: ['client_credentials'],
      enabled: true,
    });
    const clientCredentials = new URLSearchParams({
      grant_type: 'client_credentials',
      scope: MACHINE_SCOPE,
      client_id: MACHINE_CLIENT_ID,
      client_secret: MACHINE_SECRET,
    }).toString();
    const issued = await signerApp.inject({
      method: 'POST',
      url: '/oauth/token',
      headers: FORM,
      payload: clientCredentials,
    });
    expect(issued.statusCode).toBe(200);
    const accessToken = issued.json<{ access_token: string }>().access_token;
    const signerJwks = await signerApp.inject({
      method: 'GET',
      url: '/.well-known/jwks.json',
    });

    const { app } = await boot('api');

    // Signing needs a key this process does not hold: 503, never a token.
    const token = await app.inject({
      method: 'POST',
      url: '/oauth/token',
      headers: FORM,
      payload: clientCredentials,
    });
    expect(token.json()).toMatchObject({ error: 'temporarily_unavailable' });
    expect(token.statusCode).toBe(503);

    // The JWKS and verification read the realm's published keys, public
    // material only (#491): the same JWKS as the signer's, and its token is
    // active here.
    const jwks = await app.inject({
      method: 'GET',
      url: '/.well-known/jwks.json',
    });
    expect(jwks.statusCode).toBe(200);
    expect(jwks.json<{ keys: unknown[] }>().keys.length).toBeGreaterThan(0);
    expect(jwks.json()).toEqual(signerJwks.json());
    const introspection = await app.inject({
      method: 'POST',
      url: '/oauth/introspect',
      headers: FORM,
      payload: new URLSearchParams({
        token: accessToken,
        client_id: MACHINE_CLIENT_ID,
        client_secret: MACHINE_SECRET,
      }).toString(),
    });
    expect(introspection.statusCode).toBe(200);
    expect(introspection.json()).toMatchObject({
      active: true,
      iss: realm.issuer,
    });
  });

  it('holds a delivery a process without the signer cannot sign, spending no attempt', async () => {
    // A route that signs a Security Event Token, as the SSF route does.
    const realm: { id?: string } = {};
    let calls = 0;
    const signing: DeliveryRoute = {
      kind: 'test',
      destinations: async () =>
        realm.id === undefined ? [] : [{ id: 'receiver', realmId: realm.id }],
      async deliver(delivery, _event, { signer }) {
        calls += 1;
        await signer.signEventToken({
          realmId: delivery.realmId,
          typ: 'secevent+jwt',
          // The signer holds an event token to its kind (#624): a SET carries
          // an events object.
          claims: {
            jti: delivery.eventId,
            events: {
              'https://schemas.openid.net/secevent/ssf/event-type/verification':
                {},
            },
          },
        });
        return { ok: true, statusCode: 202 };
      },
    };
    const { app } = await boot('delivery', {}, [signing]);
    const found = await app.repositories.realms.findByName(E2E_REALM_NAME);
    if (!found) throw new Error('the default realm was not booted');
    realm.id = found.id;
    await vi.waitFor(
      async () => {
        const { rows } = await app.dbPool.query(
          'SELECT 1 FROM event_delivery_positions WHERE realm_id = $1',
          [found.id]
        );
        expect(rows).toHaveLength(1);
      },
      { timeout: 10_000, interval: 50 }
    );

    await app.repositories.events.emitInOwnTransaction({
      type: 'urn:qauth:event:user.signed_in:v1-rc.0',
      realm: found.id,
      actor: { type: 'user', id: randomUUID() },
      data: { method: 'password' },
    });
    await vi.waitFor(() => expect(calls).toBeGreaterThan(0), {
      timeout: 15_000,
      interval: 100,
    });

    // Once the attempt is recorded, the lease is gone: a held delivery
    // spent no attempt and records no error, where a failed one would.
    await vi.waitFor(
      async () => {
        const { rows } = await app.dbPool.query<{
          status: string;
          attempt_count: number;
          last_error_class: string | null;
          locked_until: string | null;
        }>(
          `SELECT status, attempt_count, last_error_class, locked_until
             FROM event_deliveries WHERE realm_id = $1`,
          [found.id]
        );
        expect(rows).toEqual([
          {
            status: 'pending',
            attempt_count: 0,
            last_error_class: null,
            locked_until: null,
          },
        ]);
      },
      { timeout: 15_000, interval: 100 }
    );
  });

  it('leaves the repositories a role does not use unbuilt', async () => {
    const { app } = await boot('delivery');
    expect(() => app.repositories.users).toThrow(
      /The users repository is not loaded/
    );
    expect(() => app.repositories.oauthClients).toThrow(/not loaded/);
    await expect(
      app.repositories.realms.findByName(E2E_REALM_NAME)
    ).resolves.toBeDefined();
    // Every role reads the realms' published keys (#491), and only them: the
    // signer's own key table is no repository at all.
    expect(app.repositories.realmPublicKeys).toBeDefined();
    expect('realmKeys' in app.repositories).toBe(false);
  });

  // Last: it gives the realm a new hybrid pair.
  it("boots a process without the signer with hybrid signing on, verifying the signer's hybrid tokens and refusing to sign one (#491)", async () => {
    // The mode names ML-DSA-65 and no SLH-DSA key, so the imported pair stays
    // the Ed25519 and ML-DSA-65 pair it is: a key variable's keys are never
    // moved (#1195), and under the default mode the pair would get a hash-based
    // key beside it.
    const HYBRID = {
      HYBRID_SIGNING_ENABLED: 'true',
      SIGNING_ALGORITHM_MODE: 'ecdsa-p384+ml-dsa-65',
    };
    // The signer imports a new pair: an Ed25519 key and an ML-DSA-65 seed.
    const pair = await generateJwtPem();
    const { app: signerApp } = await boot('all', {
      ...HYBRID,
      JWT_PRIVATE_KEY: pair.privateKey,
      JWT_PUBLIC_KEY: pair.publicKey,
      JWT_MLDSA_PRIVATE_KEY: randomBytes(32).toString('base64url'),
    });
    const realm =
      await signerApp.repositories.realms.findByName(E2E_REALM_NAME);
    if (!realm?.issuer) throw new Error('the default realm was not booted');
    const tokenRealm = { id: realm.id, issuer: realm.issuer };
    const clientId = `hybrid-${randomUUID()}`;
    // Issued as the token endpoint issues it: the ML-DSA-65 half is stored
    // under the digest of the token's signing input, where the server reads
    // it to check its own tokens (#1187, #1232).
    const { getPqcSignature, issueAccessToken } =
      await import('./helpers/hybrid-token');
    const token = await issueAccessToken(signerApp, tokenRealm, {
      sub: clientId,
      clientId,
    });
    const stored = await getPqcSignature(
      signerApp,
      token,
      signerApp.jwtUtils.decodeTokenUnsafe(token).jti
    );
    if (stored?.pqcAlg !== 'ML-DSA-65')
      throw new Error('the hybrid token has no stored signature');
    const hybrid = {
      token,
      pqcSignature: stored.pqcSignature,
      pqcAlg: 'ML-DSA-65' as const,
    };

    // The switch on, no key: the process boots.
    const { app } = await boot('api', HYBRID);
    await expect(
      app.jwtUtils.verifyHybridAccessToken(tokenRealm, hybrid, {
        requirePqc: true,
      })
    ).resolves.toMatchObject({ sub: clientId, iss: realm.issuer });
    await expect(
      app.jwtUtils.signHybridAccessToken(tokenRealm, {
        sub: clientId,
        clientId,
      })
    ).rejects.toMatchObject({ name: 'TemporarilyUnavailableError' });

    // Its bearer half introspects active here, as the client it was issued to.
    const secret = 'secret-of-the-hybrid-client-0123456789';
    await app.repositories.oauthClients.create({
      realmId: realm.id,
      clientId,
      clientSecretHash: await signerApp.passwordHasher.hashPassword(secret),
      tokenEndpointAuthMethod: 'client_secret_post',
      name: 'Roles hybrid client',
      redirectUris: [],
      scopes: [MACHINE_SCOPE],
      grantTypes: ['client_credentials'],
      enabled: true,
    });
    const introspection = await app.inject({
      method: 'POST',
      url: '/oauth/introspect',
      headers: FORM,
      payload: new URLSearchParams({
        token: hybrid.token,
        client_id: clientId,
        client_secret: secret,
      }).toString(),
    });
    expect(introspection.json()).toMatchObject({
      active: true,
      client_id: clientId,
    });
  });
});
