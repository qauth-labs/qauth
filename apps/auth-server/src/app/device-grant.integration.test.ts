import { createHash } from 'node:crypto';

import { requireDockerOrSkip } from '@qauth-labs/shared-testing';
import type { FastifyInstance, LightMyRequestResponse } from 'fastify';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import {
  baseEnvironment,
  bootAuthServer,
  type BootedAuthServer,
  E2E_REALM_NAME,
  type E2eInfrastructure,
  generateJwtPem,
  registerPasswordAccount,
  resetE2eState,
  startE2eInfrastructure,
} from '../testing/e2e-harness';
import { REDIS_KEYS } from './constants/redis-keys';
import {
  decideDeviceAuthorization,
  type DeviceAuthorizationApproval,
} from './helpers/device-authorization';

/**
 * THE OAUTH 2.0 DEVICE AUTHORIZATION GRANT (RFC 8628, #659), end to end
 * against real Postgres and Redis.
 *
 * A client that holds the grant gets both codes from `POST
 * /oauth/device_authorization`, and one that does not is
 * `unauthorized_client`. The device polls the token endpoint: it is told
 * `authorization_pending` until the person decides, `slow_down` when it polls
 * before its interval has passed (and the interval stays 5 seconds longer),
 * `access_denied` after a denial and `expired_token` once the codes expired.
 * Both codes are stored only as hashes. An approval issues its tokens once; a
 * device code presented again revokes the refresh family and the access
 * tokens it issued.
 *
 * The person's side, the code-entry page at `{issuer}/device`, is #660's: here
 * the decision is written by the store's own `decideDeviceAuthorization`, as
 * that page will.
 *
 * Locally the suite skips when no Docker daemon is reachable; on CI it fails
 * (`requireDockerOrSkip`).
 */

const DEVICE_CODE_GRANT_TYPE = 'urn:ietf:params:oauth:grant-type:device_code';
const DEVICE_CLIENT_ID = 'device-tv-app';
const OTHER_CLIENT_ID = 'device-grantless-app';
const SCOPES = ['openid', 'email'];
const EMAIL = 'device-owner@example.test';
const USER_AGENT = 'QAuthDeviceTest/1.0 (living-room TV)';
const FORM = { 'content-type': 'application/x-www-form-urlencoded' };
const RESOURCE_SERVER_ID = 'device-resource-server';
const RESOURCE_SERVER_SECRET = 'device-resource-server-secret-of-sufficient-length';

/** The device authorization response (RFC 8628 §3.2). */
interface DeviceAuthorizationResponse {
  readonly device_code: string;
  readonly user_code: string;
  readonly verification_uri: string;
  readonly verification_uri_complete: string;
  readonly expires_in: number;
  readonly interval: number;
}

/** The columns of a refresh token a replay test reads. */
interface RefreshRow {
  readonly family_id: string;
  readonly revoked: boolean;
  readonly revoked_reason: string | null;
}

function sha256(value: string): string {
  return createHash('sha256').update(value).digest('hex');
}

describe('the device authorization grant (RFC 8628, #659, real containers)', () => {
  let infra: E2eInfrastructure | undefined;
  let booted: BootedAuthServer | undefined;
  let dockerUp = false;

  beforeAll(async () => {
    dockerUp = await requireDockerOrSkip();
    if (!dockerUp) return;
    infra = await startE2eInfrastructure();
    booted = await bootAuthServer({
      ...baseEnvironment(infra, await generateJwtPem()),
      // One second, so a poll that waited the first interval comes in time,
      // and one that waited it after a slow_down does not.
      DEVICE_CODE_INTERVAL: '1',
      DEVICE_AUTHORIZATION_RATE_LIMIT: '10000',
      // Two, so the per-client count shows: it holds a confidential client
      // and never a public one, whose client_id anyone may send.
      DEVICE_AUTHORIZATION_CLIENT_RATE_LIMIT: '2',
    });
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

  async function realmId(app: FastifyInstance): Promise<string> {
    const realm = await app.repositories.realms.findByName(E2E_REALM_NAME);
    if (!realm) throw new Error('default realm missing');
    return realm.id;
  }

  /**
   * The public device client, which holds the device grant and the refresh
   * grant and has no redirect URI; a public client without the device grant;
   * a confidential resource server that introspects the device client's
   * tokens; and the person who approves.
   *
   * @returns the person's user id and the device client's row id
   */
  async function world(app: FastifyInstance): Promise<{ userId: string; clientRowId: string }> {
    const userId = await registerPasswordAccount(app, EMAIL);
    const realm = await realmId(app);
    const client = await app.repositories.oauthClients.create({
      realmId: realm,
      clientId: DEVICE_CLIENT_ID,
      clientSecretHash: 'unused-public-client',
      tokenEndpointAuthMethod: 'none',
      name: 'Living-room TV app',
      redirectUris: [],
      responseTypes: [],
      scopes: SCOPES,
      grantTypes: [DEVICE_CODE_GRANT_TYPE, 'refresh_token'],
      enabled: true,
    });
    await app.repositories.oauthClients.create({
      realmId: realm,
      clientId: OTHER_CLIENT_ID,
      clientSecretHash: 'unused-public-client',
      tokenEndpointAuthMethod: 'none',
      name: 'Grantless app',
      redirectUris: ['https://client.example.com/callback'],
      scopes: SCOPES,
      grantTypes: ['authorization_code', 'refresh_token'],
      enabled: true,
      requirePkce: true,
    });
    await app.repositories.oauthClients.create({
      realmId: realm,
      clientId: RESOURCE_SERVER_ID,
      clientSecretHash: await app.passwordHasher.hashPassword(RESOURCE_SERVER_SECRET),
      tokenEndpointAuthMethod: 'client_secret_post',
      name: 'Device resource server',
      redirectUris: [],
      grantTypes: ['client_credentials'],
      audience: [DEVICE_CLIENT_ID],
      enabled: true,
    });
    return { userId, clientRowId: client.id };
  }

  /** A device authorization request of `clientId`, as a public client. */
  function startRequest(app: FastifyInstance, clientId: string): Promise<LightMyRequestResponse> {
    return app.inject({
      method: 'POST',
      url: '/oauth/device_authorization',
      headers: { ...FORM, 'user-agent': USER_AGENT },
      payload: new URLSearchParams({ client_id: clientId, scope: SCOPES.join(' ') }).toString(),
    });
  }

  async function start(app: FastifyInstance): Promise<DeviceAuthorizationResponse> {
    const response = await startRequest(app, DEVICE_CLIENT_ID);
    expect(response.statusCode, response.body).toBe(200);
    return response.json() as DeviceAuthorizationResponse;
  }

  /** One poll of the token endpoint with `deviceCode`, as the device client. */
  function poll(app: FastifyInstance, deviceCode: string): Promise<LightMyRequestResponse> {
    return app.inject({
      method: 'POST',
      url: '/oauth/token',
      headers: FORM,
      payload: new URLSearchParams({
        grant_type: DEVICE_CODE_GRANT_TYPE,
        device_code: deviceCode,
        client_id: DEVICE_CLIENT_ID,
      }).toString(),
    });
  }

  function expectError(response: LightMyRequestResponse, error: string): void {
    expect(response.statusCode, response.body).toBe(400);
    expect(response.json()).toMatchObject({ error });
    expect(response.headers['cache-control']).toBe('no-store');
  }

  /** The approval the code-entry page (#660) records for `userId`. */
  function approvalOf(userId: string): DeviceAuthorizationApproval {
    return {
      userId,
      authTime: Date.now(),
      amr: ['pwd'],
      upstream: null,
      assuranceLevel: null,
      sessionExpiresAt: null,
      remembered: true,
      agentClient: false,
    };
  }

  async function decide(
    app: FastifyInstance,
    deviceCode: string,
    decision: { kind: 'approved'; approval: DeviceAuthorizationApproval } | { kind: 'denied' }
  ): Promise<void> {
    expect(
      await decideDeviceAuthorization(app.redis, await realmId(app), sha256(deviceCode), decision)
    ).toBe('decided');
  }

  /** The interval the store holds the device to, once it has slowed it down. */
  async function pollInterval(app: FastifyInstance, deviceCode: string): Promise<unknown> {
    const stored = await app.redis.get(
      REDIS_KEYS.DEVICE_POLL_STATE(await realmId(app), sha256(deviceCode))
    );
    return stored === null ? undefined : (JSON.parse(stored) as { interval: unknown }).interval;
  }

  /** Every refresh token of `userId`, oldest first. */
  async function refreshTokensOf(app: FastifyInstance, userId: string): Promise<RefreshRow[]> {
    const { rows } = await app.dbPool.query<RefreshRow>(
      `SELECT family_id, revoked, revoked_reason FROM refresh_tokens
       WHERE user_id = $1 ORDER BY created_at, id`,
      [userId]
    );
    return rows;
  }

  /** The `data` of every event of `type`, in the order they were recorded. */
  async function eventsOf(app: FastifyInstance, type: string): Promise<Record<string, unknown>[]> {
    const { rows } = await app.dbPool.query<{ data: Record<string, unknown> }>(
      `SELECT data FROM events WHERE type = $1 ORDER BY seq`,
      [`urn:qauth:event:${type}:v1-rc.0`]
    );
    return rows.map((row) => row.data);
  }

  /** Whether an access token still works: userinfo serves it and introspection reports it active. */
  async function accessTokenWorks(
    app: FastifyInstance,
    accessToken: string
  ): Promise<{ userinfo: number; active: unknown }> {
    const userinfo = await app.inject({
      method: 'GET',
      url: '/oauth/userinfo',
      headers: { authorization: `Bearer ${accessToken}` },
    });
    const introspection = await app.inject({
      method: 'POST',
      url: '/oauth/introspect',
      headers: FORM,
      payload: new URLSearchParams({
        token: accessToken,
        client_id: RESOURCE_SERVER_ID,
        client_secret: RESOURCE_SERVER_SECRET,
      }).toString(),
    });
    expect(introspection.statusCode).toBe(200);
    return {
      userinfo: userinfo.statusCode,
      active: (introspection.json() as { active: unknown }).active,
    };
  }

  function refresh(app: FastifyInstance, refreshToken: string): Promise<LightMyRequestResponse> {
    return app.inject({
      method: 'POST',
      url: '/oauth/token',
      headers: FORM,
      payload: new URLSearchParams({
        grant_type: 'refresh_token',
        refresh_token: refreshToken,
        client_id: DEVICE_CLIENT_ID,
      }).toString(),
    });
  }

  it('RFC 8628 §3.1, §3.2: gives a client with the grant both codes, and one without it unauthorized_client', async () => {
    const app = server();
    await world(app);

    const response = await startRequest(app, DEVICE_CLIENT_ID);
    expect(response.statusCode, response.body).toBe(200);
    expect(response.headers['cache-control']).toBe('no-store');
    const body = response.json() as DeviceAuthorizationResponse;
    expect(body.device_code).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(body.user_code).toMatch(/^[BCDFGHJKLMNPQRSTVWXZ]{4}-[BCDFGHJKLMNPQRSTVWXZ]{4}$/);
    expect(body.verification_uri).toMatch(/\/device$/);
    expect(body.verification_uri_complete).toBe(
      `${body.verification_uri}?user_code=${body.user_code}`
    );
    expect(body.expires_in).toBe(300);
    expect(body.interval).toBe(1);

    const refused = await startRequest(app, OTHER_CLIENT_ID);
    expectError(refused, 'unauthorized_client');
    expect(await eventsOf(app, 'authorization.failed')).toEqual([
      expect.objectContaining({ error: 'unauthorized_client', reason: 'grant_type_not_allowed' }),
    ]);
  });

  it('stores both codes only as hashes, with the request context, for 5 minutes (RFC 8628 §5.2)', async () => {
    const app = server();
    const { clientRowId } = await world(app);
    const before = Date.now();
    const started = await start(app);
    const realm = await realmId(app);

    const keys = await app.redis.keys('*');
    const plainUserCode = started.user_code.replace('-', '');
    for (const key of keys) {
      const type = await app.redis.type(key);
      const value = type === 'string' ? ((await app.redis.get(key)) ?? '') : '';
      for (const text of [key, value]) {
        expect(text).not.toContain(started.device_code);
        expect(text).not.toContain(started.user_code);
        expect(text).not.toContain(plainUserCode);
      }
    }

    const stored = await app.redis.get(
      REDIS_KEYS.DEVICE_AUTHORIZATION(realm, sha256(started.device_code))
    );
    if (stored === null) throw new Error('no record under the device code hash');
    const record = JSON.parse(stored) as {
      clientRowId: string;
      createdAt: number;
      expiresAt: number;
      request: { ipAddress: string | null; userAgent: string | null };
    };
    expect(record.clientRowId).toBe(clientRowId);
    expect(record.createdAt).toBeGreaterThanOrEqual(before);
    expect(record.expiresAt - record.createdAt).toBe(300_000);
    expect(record.request.userAgent).toBe(USER_AGENT);
    expect(record.request.ipAddress).toEqual(expect.any(String));
  });

  it('RFC 8628 §3.5: answers authorization_pending before the person decides, and slow_down with a longer interval to a poll that comes too soon', async () => {
    const app = server();
    await world(app);
    const started = await start(app);

    expectError(await poll(app, started.device_code), 'authorization_pending');
    expectError(await poll(app, started.device_code), 'slow_down');
    expect(await pollInterval(app, started.device_code)).toBe(6);

    // The interval the response named has passed, but not the longer one.
    await new Promise((resolve) => setTimeout(resolve, 1_200));
    expectError(await poll(app, started.device_code), 'slow_down');
    expect(await pollInterval(app, started.device_code)).toBe(11);

    expect(await eventsOf(app, 'token.request_failed')).toEqual([
      expect.objectContaining({ error: 'slow_down', reason: 'polling_too_fast' }),
      expect.objectContaining({ error: 'slow_down', reason: 'polling_too_fast' }),
    ]);
  }, 30_000);

  it('RFC 8628 §3.5: answers access_denied after the person denied the request', async () => {
    const app = server();
    await world(app);
    const started = await start(app);

    await decide(app, started.device_code, { kind: 'denied' });

    expectError(await poll(app, started.device_code), 'access_denied');
  });

  it('RFC 8628 §3.5: answers expired_token once the codes expired, approved or not', async () => {
    const app = server();
    const { userId } = await world(app);
    const started = await start(app);
    await decide(app, started.device_code, { kind: 'approved', approval: approvalOf(userId) });

    // Move the record's expiry into the past, keeping its Redis lifetime.
    const key = REDIS_KEYS.DEVICE_AUTHORIZATION(await realmId(app), sha256(started.device_code));
    const stored = await app.redis.get(key);
    if (stored === null) throw new Error('no record');
    await app.redis.set(
      key,
      JSON.stringify({ ...JSON.parse(stored), expiresAt: Date.now() - 1_000 }),
      'KEEPTTL'
    );

    expectError(await poll(app, started.device_code), 'expired_token');
    expect(await refreshTokensOf(app, userId)).toEqual([]);
  });

  it('issues the tokens of an approval once, and a replayed device code revokes the family and its access tokens', async () => {
    const app = server();
    const { userId, clientRowId } = await world(app);
    // The person's consent, remembered, so the grant starts a refresh family.
    await app.repositories.oauthConsents.upsertGrant(
      await realmId(app),
      userId,
      clientRowId,
      SCOPES
    );
    const started = await start(app);
    await decide(app, started.device_code, { kind: 'approved', approval: approvalOf(userId) });

    const issued = await poll(app, started.device_code);
    expect(issued.statusCode, issued.body).toBe(200);
    expect(issued.headers['cache-control']).toBe('no-store');
    const tokens = issued.json() as {
      access_token: string;
      id_token?: string;
      refresh_token?: string;
      scope?: string;
    };
    expect(tokens.id_token).toEqual(expect.any(String));
    expect(tokens.scope?.split(' ').sort()).toEqual([...SCOPES].sort());
    if (tokens.refresh_token === undefined) throw new Error('the approval issued no refresh token');
    expect(await accessTokenWorks(app, tokens.access_token)).toEqual({
      userinfo: 200,
      active: true,
    });
    const [family] = await refreshTokensOf(app, userId);
    if (family === undefined) throw new Error('no refresh family');

    const replay = await poll(app, started.device_code);

    expectError(replay, 'invalid_grant');
    expect(await refreshTokensOf(app, userId)).toEqual([
      { family_id: family.family_id, revoked: true, revoked_reason: 'device_code_replay' },
    ]);
    expect(await eventsOf(app, 'token.family_revoked')).toEqual([
      { reason: 'device_code_replay', refreshFamilyId: family.family_id, revokedRefreshCount: 1 },
    ]);
    expect(await eventsOf(app, 'token.request_failed')).toEqual([
      expect.objectContaining({
        error: 'invalid_grant',
        reason: 'device_code_replay',
        refreshFamilyId: family.family_id,
        revokedRefreshCount: 1,
      }),
    ]);
    expect(await accessTokenWorks(app, tokens.access_token)).toEqual({
      userinfo: 401,
      active: false,
    });
    expectError(await refresh(app, tokens.refresh_token), 'invalid_grant');
  }, 60_000);

  it('of two concurrent redemptions issues nothing that stays usable to both', async () => {
    const app = server();
    const { userId, clientRowId } = await world(app);
    await app.repositories.oauthConsents.upsertGrant(
      await realmId(app),
      userId,
      clientRowId,
      SCOPES
    );
    const started = await start(app);
    await decide(app, started.device_code, { kind: 'approved', approval: approvalOf(userId) });

    const responses = await Promise.all([
      poll(app, started.device_code),
      poll(app, started.device_code),
    ]);

    // One request is the replay; the other is issued the tokens, unless the
    // replay's mark reached it before it answered, which revokes them too.
    const refused = responses.filter((response) => response.statusCode === 400);
    expect(refused.length).toBeGreaterThanOrEqual(1);
    for (const response of refused)
      expect(response.json()).toMatchObject({ error: 'invalid_grant' });
    for (const response of responses.filter((answer) => answer.statusCode === 200)) {
      const tokens = response.json() as { access_token: string; refresh_token?: string };
      expect(await accessTokenWorks(app, tokens.access_token)).toEqual({
        userinfo: 401,
        active: false,
      });
      if (tokens.refresh_token !== undefined) {
        expectError(await refresh(app, tokens.refresh_token), 'invalid_grant');
      }
    }
    for (const row of await refreshTokensOf(app, userId)) {
      expect(row).toMatchObject({ revoked: true, revoked_reason: 'device_code_replay' });
    }
  }, 60_000);

  it('counts a confidential client per client, and a public one per address alone', async () => {
    const app = server();
    await world(app);
    const secret = 'device-confidential-secret-of-sufficient-length';
    await app.repositories.oauthClients.create({
      realmId: await realmId(app),
      clientId: 'device-confidential-app',
      clientSecretHash: await app.passwordHasher.hashPassword(secret),
      tokenEndpointAuthMethod: 'client_secret_post',
      name: 'Confidential device app',
      redirectUris: [],
      scopes: SCOPES,
      grantTypes: [DEVICE_CODE_GRANT_TYPE],
      enabled: true,
    });
    const confidential = () =>
      app.inject({
        method: 'POST',
        url: '/oauth/device_authorization',
        headers: { ...FORM, 'user-agent': USER_AGENT },
        payload: new URLSearchParams({
          client_id: 'device-confidential-app',
          client_secret: secret,
          scope: SCOPES.join(' '),
        }).toString(),
      });

    expect((await confidential()).statusCode).toBe(200);
    expect((await confidential()).statusCode).toBe(200);
    const refused = await confidential();
    expect(refused.statusCode, refused.body).toBe(429);
    expect(Number(refused.headers['retry-after'])).toBeGreaterThan(0);

    for (let call = 0; call < 3; call += 1) await start(app);
  }, 60_000);
});
