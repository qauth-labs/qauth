import { createHash, randomUUID } from 'node:crypto';

import {
  CEREMONY_PAGE_PREFIX,
  INTERACTION_API_PREFIX,
  stepUrn,
} from '@qauth-labs/shared-interaction-contract';
import { requireDockerOrSkip } from '@qauth-labs/shared-testing';
import type { FastifyInstance, LightMyRequestResponse } from 'fastify';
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

import { signTestAccessToken } from '../testing/access-tokens';
import {
  baseEnvironment,
  bootAuthServer,
  type BootedAuthServer,
  CookieJar,
  decodeJwtClaims,
  E2E_PASSWORD,
  E2E_REALM_NAME,
  type E2eInfrastructure,
  generateJwtPem,
  registerPasswordAccount,
  resetE2eState,
  signedInSession,
  signInWithPassword,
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
 * The person's side, the code-entry page at `{issuer}/device` (#660), runs
 * through `GET /device` and the Interaction API in its own block below; the
 * device side's tests write the decision with the store's own
 * `decideDeviceAuthorization`, as that page does.
 *
 * Locally the suite skips when no Docker daemon is reachable; on CI it fails
 * (`requireDockerOrSkip`).
 */

const DEVICE_CODE_GRANT_TYPE = 'urn:ietf:params:oauth:grant-type:device_code';
const DEVICE_CLIENT_ID = 'device-tv-app';
const OTHER_CLIENT_ID = 'device-grantless-app';
const SCOPES = ['openid', 'email'];
const EMAIL = 'device-owner@example.test';
const SECOND_EMAIL = 'device-neighbour@example.test';
const USER_AGENT = 'QAuthDeviceTest/1.0 (living-room TV)';
const FORM = { 'content-type': 'application/x-www-form-urlencoded' };
const RESOURCE_SERVER_ID = 'device-resource-server';
const RESOURCE_SERVER_SECRET =
  'device-resource-server-secret-of-sufficient-length';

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
      // The code-entry page and the Interaction API take the authorization
      // endpoint's budget: the code-entry limits are what the tests count.
      AUTHORIZE_RATE_LIMIT: '10000',
      AUTHORIZE_RATE_LIMIT_LENIENT: '10000',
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

  afterEach(() => {
    vi.useRealTimers();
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
  async function world(
    app: FastifyInstance
  ): Promise<{ userId: string; clientRowId: string }> {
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
      clientSecretHash: await app.passwordHasher.hashPassword(
        RESOURCE_SERVER_SECRET
      ),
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
  function startRequest(
    app: FastifyInstance,
    clientId: string
  ): Promise<LightMyRequestResponse> {
    return app.inject({
      method: 'POST',
      url: '/oauth/device_authorization',
      headers: { ...FORM, 'user-agent': USER_AGENT },
      payload: new URLSearchParams({
        client_id: clientId,
        scope: SCOPES.join(' '),
      }).toString(),
    });
  }

  async function start(
    app: FastifyInstance
  ): Promise<DeviceAuthorizationResponse> {
    const response = await startRequest(app, DEVICE_CLIENT_ID);
    expect(response.statusCode, response.body).toBe(200);
    return response.json() as DeviceAuthorizationResponse;
  }

  /** Move the expiry of `deviceCode`'s record into the past, keeping its Redis lifetime. */
  async function expireCodes(
    app: FastifyInstance,
    deviceCode: string
  ): Promise<void> {
    const key = REDIS_KEYS.DEVICE_AUTHORIZATION(
      await realmId(app),
      sha256(deviceCode)
    );
    const stored = await app.redis.get(key);
    if (stored === null) throw new Error('no record');
    await app.redis.set(
      key,
      JSON.stringify({ ...JSON.parse(stored), expiresAt: Date.now() - 1_000 }),
      'KEEPTTL'
    );
  }

  /** One poll of the token endpoint with `deviceCode`, as the device client. */
  function poll(
    app: FastifyInstance,
    deviceCode: string
  ): Promise<LightMyRequestResponse> {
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
      grantId: randomUUID(),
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

  /** Store the decision, and an approval's own row, as the page's transaction does. */
  async function decide(
    app: FastifyInstance,
    deviceCode: string,
    decision:
      | { kind: 'approved'; approval: DeviceAuthorizationApproval }
      | { kind: 'denied' }
  ): Promise<void> {
    if (decision.kind === 'approved') {
      const { grantId, userId, remembered, agentClient } = decision.approval;
      const { rows } = await app.dbPool.query<{ id: string }>(
        'SELECT id FROM oauth_clients WHERE client_id = $1',
        [DEVICE_CLIENT_ID]
      );
      await app.repositories.authorizationCodes.create({
        id: grantId,
        code: randomUUID(),
        issuedVia: 'device_authorization',
        oauthClientId: rows[0]?.id ?? '',
        userId,
        redirectUri: null,
        codeChallenge: null,
        codeChallengeMethod: null,
        scopes: SCOPES,
        remembered,
        agentClient,
        expiresAt: Date.now() + 600_000,
      });
    }
    expect(
      await decideDeviceAuthorization(
        app.redis,
        await realmId(app),
        sha256(deviceCode),
        decision
      )
    ).toBe('decided');
  }

  /** The interval the store holds the device to, once it has slowed it down. */
  async function pollInterval(
    app: FastifyInstance,
    deviceCode: string
  ): Promise<unknown> {
    const stored = await app.redis.get(
      REDIS_KEYS.DEVICE_POLL_STATE(await realmId(app), sha256(deviceCode))
    );
    return stored === null
      ? undefined
      : (JSON.parse(stored) as { interval: unknown }).interval;
  }

  /** Every refresh token of `userId`, oldest first. */
  async function refreshTokensOf(
    app: FastifyInstance,
    userId: string
  ): Promise<RefreshRow[]> {
    const { rows } = await app.dbPool.query<RefreshRow>(
      `SELECT family_id, revoked, revoked_reason FROM refresh_tokens
       WHERE user_id = $1 ORDER BY created_at, id`,
      [userId]
    );
    return rows;
  }

  /** The `data` of every event of `type`, in the order they were recorded. */
  async function eventsOf(
    app: FastifyInstance,
    type: string
  ): Promise<Record<string, unknown>[]> {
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

  function refresh(
    app: FastifyInstance,
    refreshToken: string
  ): Promise<LightMyRequestResponse> {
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
    expect(body.user_code).toMatch(
      /^[BCDFGHJKLMNPQRSTVWXZ]{4}-[BCDFGHJKLMNPQRSTVWXZ]{4}$/
    );
    expect(body.verification_uri).toMatch(/\/device$/);
    expect(body.verification_uri_complete).toBe(
      `${body.verification_uri}?user_code=${body.user_code}`
    );
    expect(body.expires_in).toBe(300);
    expect(body.interval).toBe(1);

    const refused = await startRequest(app, OTHER_CLIENT_ID);
    expectError(refused, 'unauthorized_client');
    expect(await eventsOf(app, 'authorization.failed')).toEqual([
      expect.objectContaining({
        error: 'unauthorized_client',
        reason: 'grant_type_not_allowed',
      }),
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
    if (stored === null)
      throw new Error('no record under the device code hash');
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
      expect.objectContaining({
        error: 'slow_down',
        reason: 'polling_too_fast',
      }),
      expect.objectContaining({
        error: 'slow_down',
        reason: 'polling_too_fast',
      }),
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
    await decide(app, started.device_code, {
      kind: 'approved',
      approval: approvalOf(userId),
    });

    await expireCodes(app, started.device_code);

    expectError(await poll(app, started.device_code), 'expired_token');
    expect(await refreshTokensOf(app, userId)).toEqual([]);
  });

  it('issues nothing for an approval given in a sign-in a realm-wide sign-out ended, and serves one given after it (#1510)', async () => {
    const app = server();
    const { userId } = await world(app);
    const realm = await realmId(app);
    const { device_code: before } = await start(app);
    const signedInAt = Date.now();
    const approval = { ...approvalOf(userId), authTime: signedInAt };
    await decide(app, before, { kind: 'approved', approval });

    // The sign-out covers what was signed in to by the time it started.
    await app.repositories.realmSessionRevocations.start({
      realmId: realm,
      reason: 'admin',
      activeSince: null,
      seenSince: null,
      createdThrough: signedInAt,
      requestedBy: { type: 'user', id: userId },
      families: 0,
    });
    expectError(await poll(app, before), 'invalid_grant');
    expect(await refreshTokensOf(app, userId)).toEqual([]);

    const { device_code: after } = await start(app);
    await decide(app, after, {
      kind: 'approved',
      approval: { ...approvalOf(userId), authTime: signedInAt + 60_000 },
    });
    const served = await poll(app, after);
    expect(served.statusCode, served.body).toBe(200);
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
    await decide(app, started.device_code, {
      kind: 'approved',
      approval: approvalOf(userId),
    });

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
    if (tokens.refresh_token === undefined)
      throw new Error('the approval issued no refresh token');
    expect(await accessTokenWorks(app, tokens.access_token)).toEqual({
      userinfo: 200,
      active: true,
    });
    const [family] = await refreshTokensOf(app, userId);
    if (family === undefined) throw new Error('no refresh family');

    const replay = await poll(app, started.device_code);

    expectError(replay, 'invalid_grant');
    expect(await refreshTokensOf(app, userId)).toEqual([
      {
        family_id: family.family_id,
        revoked: true,
        revoked_reason: 'device_code_replay',
      },
    ]);
    expect(await eventsOf(app, 'token.family_revoked')).toEqual([
      {
        reason: 'device_code_replay',
        refreshFamilyId: family.family_id,
        revokedRefreshCount: 1,
      },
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

  it('recording the access token of a device code removes the expired ones and keeps the live ones (#1869)', async () => {
    const app = server();
    const { userId } = await world(app);
    const started = await start(app);
    await decide(app, started.device_code, {
      kind: 'approved',
      approval: approvalOf(userId),
    });
    const stored = await app.redis.get(
      REDIS_KEYS.DEVICE_AUTHORIZATION(
        await realmId(app),
        sha256(started.device_code)
      )
    );
    if (stored === null) throw new Error('no record');
    const key = REDIS_KEYS.DEVICE_ACCESS_TOKENS(
      (JSON.parse(stored) as { id: string }).id
    );
    const now = Math.floor(Date.now() / 1000);
    await app.redis.hset(key, {
      expired: String(now - 120),
      live: String(now + 600),
    });

    const issued = await poll(app, started.device_code);

    expect(issued.statusCode, issued.body).toBe(200);
    const { access_token: accessToken } = issued.json() as {
      access_token: string;
    };
    expect(Object.keys(await app.redis.hgetall(key)).sort()).toEqual(
      ['live', String(decodeJwtClaims(accessToken)['jti'])].sort()
    );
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
    await decide(app, started.device_code, {
      kind: 'approved',
      approval: approvalOf(userId),
    });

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
    for (const response of responses.filter(
      (answer) => answer.statusCode === 200
    )) {
      const tokens = response.json() as {
        access_token: string;
        refresh_token?: string;
      };
      expect(await accessTokenWorks(app, tokens.access_token)).toEqual({
        userinfo: 401,
        active: false,
      });
      if (tokens.refresh_token !== undefined) {
        expectError(await refresh(app, tokens.refresh_token), 'invalid_grant');
      }
    }
    for (const row of await refreshTokensOf(app, userId)) {
      expect(row).toMatchObject({
        revoked: true,
        revoked_reason: 'device_code_replay',
      });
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

  describe('the code-entry page at {issuer}/device (#660; RFC 8628 §3.3, §5.4, ADR-020 §3)', () => {
    const ORIGIN = 'https://auth.example.com';
    /** A post from a page of the realm origin, as the ceremony page sends it. */
    const SAME_ORIGIN = { origin: ORIGIN, 'sec-fetch-site': 'same-origin' };
    const DEVICE_CODE = stepUrn('device_code');
    const DEVICE_CONFIRM = stepUrn('device_confirm');
    const CONSENT = stepUrn('consent');
    const IDENTIFIER = stepUrn('identifier');
    const PASSWORD = stepUrn('password');
    const USER_CODE_ALPHABET = 'BCDFGHJKLMNPQRSTVWXZ';

    /** A step read, as the ceremony page gets it. */
    interface StepView {
      readonly step: string;
      readonly csrf: string;
      readonly params?: Record<string, Record<string, unknown>>;
      readonly error?: string;
      readonly client?: Record<string, unknown>;
      readonly expiresAt: string;
    }

    /** The `i`-th of many well-formed user codes no device authorization holds. */
    function wrongCode(i: number): string {
      const letter = (n: number) =>
        USER_CODE_ALPHABET[n % USER_CODE_ALPHABET.length] as string;
      return `ZZZZ-Z${letter(i)}${letter(Math.floor(i / USER_CODE_ALPHABET.length))}Z`;
    }

    function cookieOf(jar: CookieJar): Record<string, string> {
      return jar.header() === undefined
        ? {}
        : { cookie: jar.header() as string };
    }

    /** The path of a URI of the realm, as the browser requests it. */
    function pathOf(uri: string): string {
      const url = new URL(uri);
      expect(url.origin, uri).toBe(ORIGIN);
      return `${url.pathname}${url.search}`;
    }

    /** GET `path` in `jar`'s browser, from `remoteAddress` when given. */
    async function open(
      jar: CookieJar,
      path: string,
      remoteAddress?: string
    ): Promise<LightMyRequestResponse> {
      const response = await server().inject({
        method: 'GET',
        url: path,
        headers: cookieOf(jar),
        ...(remoteAddress === undefined ? {} : { remoteAddress }),
      });
      jar.absorb(response.headers['set-cookie']);
      return response;
    }

    /** The interaction a 303 to a ceremony page names: its URL carries nothing else. */
    function ceremonyIdOf(response: LightMyRequestResponse): string {
      expect(response.statusCode, response.body).toBe(303);
      const location = new URL(String(response.headers['location']), ORIGIN);
      expect(location.origin, location.href).toBe(ORIGIN);
      expect(
        location.pathname.startsWith(CEREMONY_PAGE_PREFIX),
        location.href
      ).toBe(true);
      expect(location.search, location.href).toBe('');
      expect(location.hash, location.href).toBe('');
      return location.pathname.slice(CEREMONY_PAGE_PREFIX.length);
    }

    /** How a code entry ended: the result of the 303 to its end page. */
    function endOf(response: LightMyRequestResponse): string | null {
      expect(response.statusCode, response.body).toBe(303);
      const location = new URL(String(response.headers['location']), ORIGIN);
      expect(location.pathname).toBe('/device/status');
      return location.searchParams.get('result');
    }

    /** The step read, as the ceremony app's server makes it: the id alone, no cookie. */
    async function read(id: string): Promise<StepView> {
      const response = await server().inject({
        method: 'GET',
        url: `${INTERACTION_API_PREFIX}/${id}`,
      });
      expect(response.statusCode, response.body).toBe(200);
      return response.json() as StepView;
    }

    /** The `device_confirm` step's personal data, for the browser holding the flow cookie. */
    async function personalOf(
      jar: CookieJar,
      id: string
    ): Promise<Record<string, unknown>> {
      const response = await server().inject({
        method: 'GET',
        url: `${INTERACTION_API_PREFIX}/${id}/personal`,
        headers: cookieOf(jar),
      });
      expect(response.statusCode, response.body).toBe(200);
      return (
        (response.json() as { data: Record<string, Record<string, unknown>> })
          .data[DEVICE_CONFIRM] ?? {}
      );
    }

    /**
     * Answer the current step of `id` with the CSRF value of a fresh read: a
     * form post, or JSON, from `remoteAddress` when given.
     */
    async function answer(
      jar: CookieJar,
      id: string,
      fields: Record<string, string>,
      options: { readonly json?: boolean; readonly remoteAddress?: string } = {}
    ): Promise<LightMyRequestResponse> {
      const view = await read(id);
      const body = { type: view.step, csrf: view.csrf, ...fields };
      const response = await server().inject({
        method: 'POST',
        url: `${INTERACTION_API_PREFIX}/${id}/answer`,
        headers: {
          ...(options.json === true
            ? { 'content-type': 'application/json' }
            : FORM),
          ...SAME_ORIGIN,
          ...cookieOf(jar),
        },
        payload:
          options.json === true
            ? JSON.stringify(body)
            : new URLSearchParams(body).toString(),
        ...(options.remoteAddress === undefined
          ? {}
          : { remoteAddress: options.remoteAddress }),
      });
      jar.absorb(response.headers['set-cookie']);
      return response;
    }

    async function cancel(
      jar: CookieJar,
      id: string
    ): Promise<LightMyRequestResponse> {
      const response = await server().inject({
        method: 'POST',
        url: `${INTERACTION_API_PREFIX}/${id}/cancel`,
        headers: { ...FORM, ...SAME_ORIGIN, ...cookieOf(jar) },
        payload: new URLSearchParams({
          csrf: (await read(id)).csrf,
        }).toString(),
      });
      jar.absorb(response.headers['set-cookie']);
      return response;
    }

    /** Open the code `started` holds by its `verification_uri_complete`, and confirm the device. */
    async function consentFor(
      jar: CookieJar,
      started: DeviceAuthorizationResponse
    ): Promise<string> {
      const confirmId = ceremonyIdOf(
        await open(jar, pathOf(started.verification_uri_complete))
      );
      expect((await read(confirmId)).step).toBe(DEVICE_CONFIRM);
      const consentId = ceremonyIdOf(
        await answer(jar, confirmId, { decision: 'confirm' })
      );
      expect((await read(consentId)).step).toBe(CONSENT);
      return consentId;
    }

    it('enters a typed code, confirms the device and consents; the polling device then gets its tokens', async () => {
      const app = server();
      await world(app);
      const jar = await signInWithPassword(app, EMAIL);
      const started = await start(app);
      expect(pathOf(started.verification_uri)).toBe('/device');

      const entry = await open(jar, '/device');
      expect(entry.headers['cache-control']).toBe('no-store');
      expect(entry.headers['referrer-policy']).toBe('no-referrer');
      const codeId = ceremonyIdOf(entry);
      const codeStep = await read(codeId);
      expect(codeStep.step).toBe(DEVICE_CODE);
      expect(codeStep.params).toEqual({ [DEVICE_CODE]: { length: 8 } });

      // Typed as a person might: in lower case, with a space for the hyphen.
      const typed = started.user_code.toLowerCase().replace('-', ' ');
      const confirmId = ceremonyIdOf(
        await answer(jar, codeId, { user_code: typed })
      );
      expect(confirmId).not.toBe(codeId);
      const confirm = await read(confirmId);
      expect(confirm.step).toBe(DEVICE_CONFIRM);
      expect(confirm.params?.[DEVICE_CONFIRM]).toEqual({
        user_code: started.user_code,
        requested_at: expect.any(String),
      });
      // Who the client is, as the consent step shows it.
      expect(JSON.stringify(confirm.client)).toContain('Living-room TV app');
      // No location database is configured: the location is unknown, and the
      // user agent the device sent is shown.
      expect(await personalOf(jar, confirmId)).toEqual({
        user_agent: USER_AGENT,
      });
      // The same as text, for a page without JavaScript (#661): the same rules.
      const detailsUrl = `${INTERACTION_API_PREFIX}/${confirmId}/device-details`;
      const details = await server().inject({
        method: 'GET',
        url: detailsUrl,
        headers: cookieOf(jar),
      });
      expect(details.statusCode, details.body).toBe(200);
      expect(details.headers['content-type']).toBe('text/plain; charset=utf-8');
      expect(details.headers['cache-control']).toBe('no-store');
      expect(details.body).toBe(
        `Location (approximate): unknown\nNetwork (name given by its owner): unknown\nUser agent (sent by the device, not checked): ${USER_AGENT}\n`
      );
      const stranger = await server().inject({
        method: 'GET',
        url: detailsUrl,
        headers: { 'sec-fetch-site': 'same-origin' },
      });
      expect(stranger.statusCode).toBe(410);
      expect(stranger.body).not.toContain(USER_AGENT);
      const elsewhere = await server().inject({
        method: 'GET',
        url: detailsUrl,
        headers: { ...cookieOf(jar), 'sec-fetch-site': 'cross-site' },
      });
      expect(elsewhere.statusCode).toBe(403);
      expect(elsewhere.body).not.toContain(USER_AGENT);

      const consentId = ceremonyIdOf(
        await answer(jar, confirmId, { decision: 'confirm' })
      );
      // Another step holds no device: the read says so, and changes nothing.
      const past = await server().inject({
        method: 'GET',
        url: `${INTERACTION_API_PREFIX}/${consentId}/device-details`,
        headers: cookieOf(jar),
      });
      expect(past.statusCode, past.body).toBe(410);
      expect(past.json()).toMatchObject({ code: 'already_shown' });
      const consent = await read(consentId);
      expect(consent.step).toBe(CONSENT);
      expect(consent.params?.[CONSENT]).toMatchObject({
        scopes: [{ scope: 'openid' }, { scope: 'email' }],
      });

      expect(
        endOf(
          await answer(jar, consentId, { decision: 'allow', remember: 'true' })
        )
      ).toBe('approved');
      const tokens = await poll(app, started.device_code);
      expect(tokens.statusCode, tokens.body).toBe(200);
      expect(tokens.json()).toMatchObject({ access_token: expect.any(String) });
      expect(await eventsOf(app, 'consent.granted')).toEqual([
        expect.objectContaining({ remembered: true }),
      ]);

      const page = await open(
        new CookieJar(),
        '/device/status?result=approved'
      );
      expect(page.statusCode).toBe(200);
      expect(page.headers['referrer-policy']).toBe('no-referrer');
      expect(page.body).toContain('Return to your device');
      // A value that is no result claims nothing was decided here.
      const crafted = await open(
        new CookieJar(),
        '/device/status?result=%3Cb%3Eapproved'
      );
      expect(crafted.body).toContain('This code can no longer be used');
      expect(crafted.body).not.toContain('<b>');
    }, 60_000);

    it('moves the user_code of verification_uri_complete into the interaction, and asks the confirmation all the same', async () => {
      const app = server();
      await world(app);
      const jar = await signInWithPassword(app, EMAIL);
      const started = await start(app);
      expect(
        new URL(started.verification_uri_complete).searchParams.get('user_code')
      ).toBe(started.user_code);

      const opened = await open(jar, pathOf(started.verification_uri_complete));
      expect(opened.headers['referrer-policy']).toBe('no-referrer');
      const location = String(opened.headers['location']);
      expect(location).not.toContain(started.user_code);
      expect(location).not.toContain(started.user_code.replace('-', ''));
      const confirmId = ceremonyIdOf(opened);
      expect((await read(confirmId)).step).toBe(DEVICE_CONFIRM);

      // Denied at the confirmation: the device gets access_denied.
      expect(endOf(await answer(jar, confirmId, { decision: 'deny' }))).toBe(
        'denied'
      );
      expectError(await poll(app, started.device_code), 'access_denied');
      expect(await eventsOf(app, 'consent.denied')).toEqual([
        expect.objectContaining({
          error: 'access_denied',
          reason: 'device_authorization_denied',
        }),
      ]);

      // The code worked once: brought again, it names nothing.
      const again = ceremonyIdOf(
        await open(jar, pathOf(started.verification_uri_complete))
      );
      expect(await read(again)).toMatchObject({
        step: DEVICE_CODE,
        error: 'invalid_user_code',
      });
    }, 60_000);

    it('always shows the consent step, also when a stored consent would skip it elsewhere, and never approves a used code again', async () => {
      const app = server();
      const { userId, clientRowId } = await world(app);
      // A stored consent that covers the request: the authorization endpoint
      // would skip the consent screen for it.
      await app.repositories.oauthConsents.upsertGrant(
        await realmId(app),
        userId,
        clientRowId,
        SCOPES,
        []
      );
      const first = await signInWithPassword(app, EMAIL);
      const second = await signInWithPassword(app, EMAIL);
      const started = await start(app);

      // Two browsers of the account reach the consent step with the same code.
      const firstConsent = await consentFor(first, started);
      const secondConsent = await consentFor(second, started);

      expect(
        endOf(await answer(first, firstConsent, { decision: 'allow' }))
      ).toBe('approved');
      // The second approval finds the code used: it decides nothing.
      expect(
        endOf(await answer(second, secondConsent, { decision: 'allow' }))
      ).toBe('expired');
      expect(await eventsOf(app, 'consent.granted')).toHaveLength(1);
      const tokens = await poll(app, started.device_code);
      expect(tokens.statusCode, tokens.body).toBe(200);

      // Typed again, the used code names nothing.
      const codeId = ceremonyIdOf(await open(first, '/device'));
      expect(
        ceremonyIdOf(
          await answer(first, codeId, { user_code: started.user_code })
        )
      ).toBe(codeId);
      expect(await read(codeId)).toMatchObject({
        step: DEVICE_CODE,
        error: 'invalid_user_code',
      });
    }, 60_000);

    it.each([
      ['confirmation', { decision: 'confirm' }],
      ['confirmation', { decision: 'deny' }],
      ['consent', { decision: 'allow' }],
      ['consent', { decision: 'deny' }],
    ])(
      'says that the codes expired while the %s was open: %j',
      async (screen, given) => {
        const app = server();
        await world(app);
        const jar = await signInWithPassword(app, EMAIL);
        const started = await start(app);
        const id =
          screen === 'consent'
            ? await consentFor(jar, started)
            : ceremonyIdOf(
                await open(jar, pathOf(started.verification_uri_complete))
              );
        // The step outlives the codes, so a late answer gets the page that says why.
        expect(Date.parse((await read(id)).expiresAt)).toBeGreaterThan(
          Date.now() + started.expires_in * 1000
        );
        await expireCodes(app, started.device_code);

        expect(endOf(await answer(jar, id, given))).toBe('expired');
        expect(await eventsOf(app, 'authorization.failed')).toContainEqual(
          expect.objectContaining({
            error: 'expired_token',
            reason: 'device_authorization_ended',
          })
        );
        expect(await eventsOf(app, 'consent.granted')).toEqual([]);
        expect(await eventsOf(app, 'consent.denied')).toEqual([]);
        expectError(await poll(app, started.device_code), 'expired_token');
      },
      60_000
    );

    it('sends a signed-out browser through the sign-in first, carrying the code, which no URL shows', async () => {
      const app = server();
      await world(app);
      const started = await start(app);
      const jar = new CookieJar();

      const signInId = ceremonyIdOf(
        await open(jar, pathOf(started.verification_uri_complete))
      );
      expect((await read(signInId)).step).toBe(IDENTIFIER);
      expect(
        (await answer(jar, signInId, { login_hint: EMAIL })).statusCode
      ).toBe(303);
      expect((await read(signInId)).step).toBe(PASSWORD);
      const confirmId = ceremonyIdOf(
        await answer(jar, signInId, { password: E2E_PASSWORD })
      );
      expect((await read(confirmId)).step).toBe(DEVICE_CONFIRM);
    }, 60_000);

    it('ends a cancelled entry deciding nothing: the code works until it expires', async () => {
      const app = server();
      await world(app);
      const jar = await signInWithPassword(app, EMAIL);
      const started = await start(app);

      const confirmId = ceremonyIdOf(
        await open(jar, pathOf(started.verification_uri_complete))
      );
      expect(endOf(await cancel(jar, confirmId))).toBe('cancelled');
      expectError(
        await poll(app, started.device_code),
        'authorization_pending'
      );
      const again = ceremonyIdOf(
        await open(jar, pathOf(started.verification_uri_complete))
      );
      expect((await read(again)).step).toBe(DEVICE_CONFIRM);
    }, 60_000);

    it('hard-stops code entry after repeated wrong codes from one session, from one address, and against one code', async () => {
      // The entries are counted per 15-minute window of the server's clock.
      // Held where it stands, it cannot reach the next window, which would
      // start the counts again; the timers run on.
      vi.useFakeTimers({ toFake: ['Date'], now: Date.now() });
      const app = server();
      await world(app);
      const started = await start(app);
      const here = '192.0.2.1';
      const expectWrong = async (response: LightMyRequestResponse) => {
        expect(response.statusCode, response.body).toBe(200);
        expect(response.json()).toMatchObject({
          result: 'step',
          interaction: { error: 'invalid_user_code' },
        });
      };
      const expectStopped = (response: LightMyRequestResponse) => {
        expect(response.statusCode, response.body).toBe(429);
        expect(Number(response.headers['retry-after'])).toBeGreaterThan(0);
      };

      // One session: ten wrong codes, then the right one is refused too.
      const a = await signInWithPassword(app, EMAIL);
      const aId = ceremonyIdOf(await open(a, '/device', here));
      for (let i = 0; i < 10; i++) {
        await expectWrong(
          await answer(
            a,
            aId,
            { user_code: wrongCode(i) },
            { json: true, remoteAddress: here }
          )
        );
      }
      expectStopped(
        await answer(
          a,
          aId,
          { user_code: started.user_code },
          { json: true, remoteAddress: here }
        )
      );

      // One address: a session of another account from it brings the
      // address to twenty (an account has its own limit, which signing in
      // again does not reset); a third session from it is refused, and from
      // elsewhere is not.
      await registerPasswordAccount(app, SECOND_EMAIL);
      const b = await signInWithPassword(app, SECOND_EMAIL);
      const bId = ceremonyIdOf(await open(b, '/device', here));
      for (let i = 10; i < 20; i++) {
        await expectWrong(
          await answer(
            b,
            bId,
            { user_code: wrongCode(i) },
            { json: true, remoteAddress: here }
          )
        );
      }
      const c = await signInWithPassword(app, EMAIL);
      const cId = ceremonyIdOf(await open(c, '/device', here));
      expectStopped(
        await answer(
          c,
          cId,
          { user_code: started.user_code },
          { json: true, remoteAddress: here }
        )
      );
      const elsewhere = await answer(
        c,
        cId,
        { user_code: started.user_code },
        { json: true, remoteAddress: '198.51.100.20' }
      );
      expect(elsewhere.statusCode, elsewhere.body).toBe(200);
      expect(elsewhere.json()).toMatchObject({ result: 'redirect' });

      // One code: five entries in all, whoever makes them; the sixth starts
      // the code step empty, and typing the code there is refused.
      const d = await signInWithPassword(app, EMAIL);
      for (let i = 0; i < 4; i++) {
        const confirmId = ceremonyIdOf(
          await open(
            d,
            pathOf(started.verification_uri_complete),
            `203.0.113.${i + 1}`
          )
        );
        expect((await read(confirmId)).step).toBe(DEVICE_CONFIRM);
      }
      const dId = ceremonyIdOf(
        await open(d, pathOf(started.verification_uri_complete), '203.0.113.50')
      );
      const emptied = await read(dId);
      expect(emptied.step).toBe(DEVICE_CODE);
      expect(emptied.error).toBeUndefined();
      expectStopped(
        await answer(
          d,
          dId,
          { user_code: started.user_code },
          { json: true, remoteAddress: '203.0.113.51' }
        )
      );
      expect(await eventsOf(app, 'authorization.failed')).toEqual(
        expect.arrayContaining([
          expect.objectContaining({
            error: 'slow_down',
            reason: 'user_code_entry_throttled',
          }),
        ])
      );
      // Nothing was decided: the device still waits.
      expectError(
        await poll(app, started.device_code),
        'authorization_pending'
      );
    }, 120_000);

    // Whatever ends the person's codes and refresh families ends an approval
    // the device has not collected.
    describe('an approved device code not yet collected', () => {
      const NEW_PASSWORD = 'Copper-Heron-Lattice-Orchard-81';
      const ACCOUNT = '/account/v1-rc.1';

      const accountToken = async (app: FastifyInstance, userId: string) =>
        signTestAccessToken(
          app,
          { id: await realmId(app) },
          {
            sub: userId,
            clientId: 'account-console',
            aud: 'urn:qauth:aud:account:v1-rc.1',
            scope: 'qauth:account:read qauth:account:write',
            amr: ['pwd'],
            authTime: Math.floor(Date.now() / 1000) * 1000,
            ...{ sid: await signedInSession(app, await realmId(app), userId) },
          }
        );
      const call = (
        app: FastifyInstance,
        method: 'POST' | 'DELETE',
        url: string,
        bearer: string,
        payload?: Record<string, unknown>
      ) =>
        app.inject({
          method,
          url,
          headers: { authorization: `Bearer ${bearer}` },
          ...(payload === undefined ? {} : { payload }),
        });
      type Ids = { userId: string; clientRowId: string };

      /** The code mailed last by the engine to `to`, for `run`. */
      async function withMail(
        app: FastifyInstance,
        run: (code: () => Promise<string>) => Promise<void>
      ): Promise<void> {
        const original = app.emailService.sendEngineMail.bind(app.emailService);
        let code: string | undefined;
        app.emailService.sendEngineMail = async (realm, to, mail, context) => {
          if (mail.template === 'code') code = mail.code;
          return original(realm, to, mail, context);
        };
        try {
          await run(async () => {
            for (let i = 0; i < 250 && code === undefined; i++) {
              await new Promise((resolve) => setTimeout(resolve, 20));
            }
            if (code === undefined) throw new Error('no code was mailed');
            return code;
          });
        } finally {
          app.emailService.sendEngineMail = original;
        }
      }

      const endings: Record<
        string,
        (app: FastifyInstance, ids: Ids) => Promise<void>
      > = {
        'sign out everywhere': async (app, { userId }) => {
          const ended = await call(
            app,
            'POST',
            `${ACCOUNT}/sessions/end-all`,
            await accountToken(app, userId),
            {}
          );
          expect(ended.statusCode, ended.body).toBeLessThan(300);
        },
        'password change': async (app, { userId }) => {
          const changed = await call(
            app,
            'POST',
            `${ACCOUNT}/password/change`,
            await accountToken(app, userId),
            { currentPassword: E2E_PASSWORD, newPassword: NEW_PASSWORD }
          );
          expect(changed.statusCode, changed.body).toBeLessThan(300);
        },
        'sign-in address change': async (app, { userId }) =>
          withMail(app, async (code) => {
            const bearer = await accountToken(app, userId);
            const started = await call(
              app,
              'POST',
              `${ACCOUNT}/address-change`,
              bearer,
              {
                use: 'sign_in',
                address: 'device-owner-moved@example.test',
              }
            );
            expect(started.statusCode, started.body).toBe(202);
            const confirmed = await call(
              app,
              'POST',
              `${ACCOUNT}/address-change/confirm`,
              bearer,
              {
                code: await code(),
              }
            );
            expect(confirmed.statusCode, confirmed.body).toBe(200);
          }),
        'password reset': async (app, { userId }) =>
          withMail(app, async (code) => {
            const jar = new CookieJar();
            const authorize = new URLSearchParams({
              response_type: 'code',
              client_id: OTHER_CLIENT_ID,
              redirect_uri: 'https://client.example.com/callback',
              scope: 'openid',
              code_challenge: createHash('sha256')
                .update('v'.repeat(43))
                .digest('base64url'),
              code_challenge_method: 'S256',
              state: 's',
            });
            const opened = await open(
              jar,
              `/oauth/authorize?${authorize.toString()}`
            );
            const id = String(opened.headers['location'])
              .split('/')
              .at(-1) as string;
            await answer(jar, id, { login_hint: EMAIL });
            await answer(jar, id, { type: stepUrn('password_reset') });
            await answer(jar, id, { otp: await code() });
            expect((await read(id)).step).toBe(stepUrn('new_password'));
            await answer(jar, id, { new_password: NEW_PASSWORD });
            const { rows } = await app.dbPool.query(
              `SELECT 1 FROM events WHERE type = 'urn:qauth:event:user.password_reset:v1-rc.0' AND subject_id = $1`,
              [userId]
            );
            expect(rows).toHaveLength(1);
          }),
        'withdrawn consent': async (app, { userId }) => {
          const { rows } = await app.dbPool.query<{ id: string }>(
            'SELECT id FROM oauth_consents WHERE user_id = $1 AND revoked_at IS NULL',
            [userId]
          );
          const revoked = await call(
            app,
            'DELETE',
            `${ACCOUNT}/consents/${rows[0]?.id}`,
            await accountToken(app, userId)
          );
          expect(revoked.statusCode, revoked.body).toBeLessThan(300);
        },
        'revoke all access of the client': async (
          app,
          { userId, clientRowId }
        ) => {
          await app.dbPool.query(
            'UPDATE oauth_clients SET developer_id = $1 WHERE id = $2',
            [userId, clientRowId]
          );
          const developer = await signTestAccessToken(
            app,
            { id: await realmId(app) },
            {
              sub: userId,
              clientId: 'developer-portal',
              aud: 'urn:qauth:aud:developer:v1-rc.1',
              scope: 'qauth:developer:read qauth:developer:write',
            }
          );
          const revoked = await call(
            app,
            'POST',
            `/developer/v1-rc.1/clients/${clientRowId}/sessions/revoke-all`,
            developer,
            { confirm: DEVICE_CLIENT_ID }
          );
          expect(revoked.statusCode, revoked.body).toBe(200);
        },
      };

      it.each(Object.keys(endings))(
        'gives the device no token after: %s',
        async (name) => {
          const app = server();
          const ids = await world(app);
          const jar = await signInWithPassword(app, EMAIL);
          const started = await start(app);
          const consentId = await consentFor(jar, started);
          expect(
            endOf(
              await answer(jar, consentId, {
                decision: 'allow',
                remember: 'true',
              })
            )
          ).toBe('approved');

          await endings[name]?.(app, ids);

          const collected = await poll(app, started.device_code);
          const body = collected.json() as Record<string, unknown>;
          const works =
            typeof body['refresh_token'] === 'string'
              ? (await refresh(app, body['refresh_token'])).statusCode
              : 'none';
          expect({
            token: collected.statusCode,
            error: body['error'],
            accessToken: typeof body['access_token'],
            refreshTokenThenRefresh: works,
          }).toEqual({
            token: 400,
            error: 'invalid_grant',
            accessToken: 'undefined',
            refreshTokenThenRefresh: 'none',
          });
        },
        60_000
      );
    });
  });
});
