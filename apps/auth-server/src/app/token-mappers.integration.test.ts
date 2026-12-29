import { requireDockerOrSkip } from '@qauth-labs/shared-testing';
import type { FastifyInstance, LightMyRequestResponse } from 'fastify';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import {
  baseEnvironment,
  bootAuthServer,
  type BootedAuthServer,
  decodeJwtClaims,
  E2E_REALM_NAME,
  type E2eInfrastructure,
  generateJwtPem,
  pkcePair,
  registerPasswordAccount,
  resetE2eState,
  signInWithPassword,
  startE2eInfrastructure,
} from '../testing/e2e-harness';

/**
 * THE TOKEN MAPPERS, END TO END (ADR-020 fork E, issue #703), against real
 * Postgres and Redis.
 *
 * A realm attaches a role mapper to a client and a constant mapper to a
 * scope of its catalog. The mapped claims appear in the access token, the
 * ID token and the userinfo response as configured; the scope's mapper only
 * when the scope is granted; a changed role reaches the next token; and an
 * audience mapper adds a registered resource to the access token's `aud`.
 *
 * Locally the suite skips when no Docker daemon is reachable; on CI it fails
 * (`requireDockerOrSkip`).
 */

const CLIENT_ID = 'mapped-claims-app';
const REDIRECT_URI = 'https://client.example.com/callback';
const SCOPES = ['openid', 'orders'];
const EMAIL = 'mapped-claims@example.test';
const FORM = { 'content-type': 'application/x-www-form-urlencoded' };
const RESOURCE = 'https://api.example.com/orders';

/** What the seed made, for the tests to change. */
interface Seeded {
  readonly realmId: string;
  readonly userId: string;
  readonly clientRowId: string;
  readonly scopeRowId: string;
  readonly adminRoleId: string;
  readonly viewerRoleId: string;
}

describe('token mappers (#703, real containers)', () => {
  let infra: E2eInfrastructure | undefined;
  let booted: BootedAuthServer | undefined;
  let dockerUp = false;

  beforeAll(async () => {
    dockerUp = await requireDockerOrSkip();
    if (!dockerUp) return;
    infra = await startE2eInfrastructure();
    booted = await bootAuthServer(
      baseEnvironment(infra, await generateJwtPem())
    );
  }, 240_000);

  afterAll(async () => {
    await booted?.close();
    await infra?.teardown();
  });

  beforeEach(async (ctx) => {
    if (!dockerUp || booted === undefined) {
      ctx.skip();
      return;
    }
    await resetE2eState(booted.app);
  });

  /** The booted auth server; only called from a test that was not skipped. */
  function server(): FastifyInstance {
    if (booted === undefined) throw new Error('server not booted');
    return booted.app;
  }

  /**
   * A verified account holding the realm role `admin`, a public client it
   * granted `openid orders`, a catalog scope `orders`, a role mapper on the
   * client and a constant mapper on the scope.
   */
  async function seed(app: FastifyInstance): Promise<Seeded> {
    const userId = await registerPasswordAccount(app, EMAIL);
    const realm = await app.repositories.realms.findByName(E2E_REALM_NAME);
    if (!realm) throw new Error('default realm missing');
    const scope = await app.repositories.realmScopes.create(
      realm.id,
      'orders',
      {
        text: { en: 'See your orders' },
        sensitive: false,
        anyClient: true,
        clientIds: [],
      }
    );
    if (scope === undefined) throw new Error('scope not created');
    const client = await app.repositories.oauthClients.create({
      realmId: realm.id,
      clientId: CLIENT_ID,
      clientSecretHash: 'unused-public-client',
      tokenEndpointAuthMethod: 'none',
      name: 'Mapped claims app',
      redirectUris: [REDIRECT_URI],
      scopes: SCOPES,
      grantTypes: ['authorization_code', 'refresh_token'],
      enabled: true,
      requirePkce: true,
    });
    await app.repositories.oauthConsents.upsertGrant(
      realm.id,
      userId,
      client.id,
      SCOPES
    );
    const admin = await app.repositories.roles.create(realm.id, {
      name: 'admin',
      description: null,
      oauthClientId: null,
    });
    const viewer = await app.repositories.roles.create(realm.id, {
      name: 'viewer',
      description: null,
      oauthClientId: null,
    });
    if (admin === undefined || viewer === undefined)
      throw new Error('roles not created');
    await app.repositories.roles.assignToUser(realm.id, userId, admin.id);

    const roles = await app.repositories.tokenMappers.create(
      realm.id,
      { oauthClientId: client.id },
      {
        name: 'Realm roles',
        definition: {
          type: 'role',
          claim: ['roles'],
          tokens: ['access_token', 'id_token', 'userinfo'],
        },
      }
    );
    const tier = await app.repositories.tokenMappers.create(
      realm.id,
      { realmScopeId: scope.id },
      {
        name: 'Order tier',
        definition: {
          type: 'constant',
          claim: ['order_tier'],
          tokens: ['access_token', 'id_token', 'userinfo'],
          value: 'gold',
        },
      }
    );
    // One token only: the access token, never the ID token or userinfo.
    const channel = await app.repositories.tokenMappers.create(
      realm.id,
      { oauthClientId: client.id },
      {
        name: 'Channel',
        definition: {
          type: 'constant',
          claim: ['channel'],
          tokens: ['access_token'],
          value: 'web',
        },
      }
    );
    expect(roles.ok && tier.ok && channel.ok).toBe(true);
    return {
      realmId: realm.id,
      userId,
      clientRowId: client.id,
      scopeRowId: scope.id,
      adminRoleId: admin.id,
      viewerRoleId: viewer.id,
    };
  }

  /** A form-encoded `POST /oauth/token`. */
  function tokenRequest(
    app: FastifyInstance,
    form: Record<string, string>
  ): Promise<LightMyRequestResponse> {
    return app.inject({
      method: 'POST',
      url: '/oauth/token',
      headers: FORM,
      payload: new URLSearchParams(form).toString(),
    });
  }

  /** Sign in, run the code flow for `scopes`, and redeem the code. */
  async function codeFlow(
    app: FastifyInstance,
    scopes: readonly string[]
  ): Promise<{
    access_token: string;
    id_token: string;
    refresh_token?: string;
  }> {
    const jar = await signInWithPassword(app, EMAIL);
    const pkce = pkcePair();
    const authorize = await app.inject({
      method: 'GET',
      url: `/oauth/authorize?${new URLSearchParams({
        response_type: 'code',
        client_id: CLIENT_ID,
        redirect_uri: REDIRECT_URI,
        scope: scopes.join(' '),
        code_challenge: pkce.challenge,
        code_challenge_method: 'S256',
        state: 'mapped-claims-state',
      }).toString()}`,
      headers: { cookie: jar.header() as string },
    });
    expect(authorize.statusCode, authorize.body).toBe(302);
    const code = new URL(
      authorize.headers['location'] as string
    ).searchParams.get('code');
    if (code === null)
      throw new Error(`no code in ${authorize.headers['location']}`);
    const tokens = await tokenRequest(app, {
      grant_type: 'authorization_code',
      code,
      client_id: CLIENT_ID,
      code_verifier: pkce.verifier,
      redirect_uri: REDIRECT_URI,
    });
    expect(tokens.statusCode, tokens.body).toBe(200);
    return tokens.json();
  }

  /** `GET /oauth/userinfo` with the access token: its body. */
  async function userinfo(app: FastifyInstance, accessToken: string) {
    const response = await app.inject({
      method: 'GET',
      url: '/oauth/userinfo',
      headers: { authorization: `Bearer ${accessToken}` },
    });
    expect(response.statusCode, response.body).toBe(200);
    return response.json() as Record<string, unknown>;
  }

  it('puts a mapped claim in the access token, the ID token and userinfo, as configured', async () => {
    const app = server();
    const seeded = await seed(app);
    const tokens = await codeFlow(app, SCOPES);
    const access = decodeJwtClaims(tokens.access_token);
    const id = decodeJwtClaims(tokens.id_token);
    expect(access).toMatchObject({
      sub: seeded.userId,
      roles: ['admin'],
      order_tier: 'gold',
      channel: 'web',
    });
    expect(id).toMatchObject({
      sub: seeded.userId,
      roles: ['admin'],
      order_tier: 'gold',
    });
    // A mapper that names the access token alone stays out of the others.
    expect(id).not.toHaveProperty('channel');
    expect(await userinfo(app, tokens.access_token)).toEqual({
      sub: seeded.userId,
      roles: ['admin'],
      order_tier: 'gold',
    });
  });

  it("applies a scope's mapper only when the scope is granted", async () => {
    const app = server();
    await seed(app);
    const tokens = await codeFlow(app, ['openid']);
    const access = decodeJwtClaims(tokens.access_token);
    expect(access['roles']).toEqual(['admin']);
    expect(access).not.toHaveProperty('order_tier');
    expect(decodeJwtClaims(tokens.id_token)).not.toHaveProperty('order_tier');
    expect(await userinfo(app, tokens.access_token)).not.toHaveProperty(
      'order_tier'
    );
  });

  it('puts a changed role in the next token, and in userinfo at once', async () => {
    const app = server();
    const seeded = await seed(app);
    const tokens = await codeFlow(app, SCOPES);
    expect(decodeJwtClaims(tokens.access_token)['roles']).toEqual(['admin']);
    if (tokens.refresh_token === undefined) throw new Error('no refresh token');

    await app.repositories.roles.removeFromUser(
      seeded.realmId,
      seeded.userId,
      seeded.adminRoleId
    );
    await app.repositories.roles.assignToUser(
      seeded.realmId,
      seeded.userId,
      seeded.viewerRoleId
    );

    expect((await userinfo(app, tokens.access_token))['roles']).toEqual([
      'viewer',
    ]);
    const refreshed = await tokenRequest(app, {
      grant_type: 'refresh_token',
      refresh_token: tokens.refresh_token,
      client_id: CLIENT_ID,
    });
    expect(refreshed.statusCode, refreshed.body).toBe(200);
    expect(decodeJwtClaims(refreshed.json().access_token)['roles']).toEqual([
      'viewer',
    ]);
  });

  it('adds a registered resource to the access token’s audience, never a claim the server sets', async () => {
    const app = server();
    const seeded = await seed(app);
    await app.repositories.protectedResources.create(seeded.realmId, RESOURCE, {
      scopes: [],
      anyClient: true,
      clientIds: [],
      accessTokenSigningAlg: null,
    });
    const audience = await app.repositories.tokenMappers.create(
      seeded.realmId,
      { oauthClientId: seeded.clientRowId },
      {
        name: 'Orders API',
        definition: { type: 'audience', resource: RESOURCE },
      }
    );
    expect(audience.ok).toBe(true);
    // A mapper that writes a reserved claim is refused when it is saved.
    const forged = await app.repositories.tokenMappers.create(
      seeded.realmId,
      { oauthClientId: seeded.clientRowId },
      {
        name: 'Forged subject',
        definition: {
          type: 'constant',
          claim: ['sub'],
          tokens: ['access_token'],
          value: 'x',
        },
      }
    );
    expect(forged).toMatchObject({ ok: false, reason: 'invalid' });

    const tokens = await codeFlow(app, SCOPES);
    const access = decodeJwtClaims(tokens.access_token);
    expect(access['aud']).toEqual([CLIENT_ID, RESOURCE]);
    expect(access['sub']).toBe(seeded.userId);
    // The ID token's audience stays the client.
    expect(decodeJwtClaims(tokens.id_token)['aud']).toBe(CLIENT_ID);
    // The token is still the client's own, so userinfo still serves it.
    expect((await userinfo(app, tokens.access_token))['sub']).toBe(
      seeded.userId
    );
  });
});
