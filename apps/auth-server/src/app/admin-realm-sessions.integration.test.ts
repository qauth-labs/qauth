import { randomBytes, randomUUID } from 'node:crypto';

import {
  createFixtureNetwork,
  type EgressTransport,
  type FixtureNetwork,
  type FixtureServer,
} from '@qauth-labs/fastify-plugin-ssf/src/testing/egress-network';
import {
  requireDockerOrSkip,
  testPrimaryCredential,
} from '@qauth-labs/shared-testing';
import type { FastifyInstance, LightMyRequestResponse } from 'fastify';
import { decodeJwt } from 'jose';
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
  ADMIN_LISTENER_ENVIRONMENT,
  adminCallHeaders,
  signBoundAccessToken,
} from '../testing/admin-dpop';
import type { TestApprovalFactor } from '../testing/approval-factor';
import {
  baseEnvironment,
  bootAuthServer,
  type BootedAuthServer,
  E2E_REALM_NAME,
  type E2eInfrastructure,
  generateJwtPem,
  provisionRealmKeys,
  resetE2eState,
  startE2eInfrastructure,
} from '../testing/e2e-harness';
import { ageAdminAccount } from '../testing/two-admin';
import { API_FAMILY_AUDIENCES } from './api-conventions/families';
import { ADMIN_SCOPE_LIST } from './helpers/admin-scopes';

/**
 * A REALM'S SESSIONS THROUGH THE ADMIN API (#1510, ADR-020 §3 and its
 * Appendix), against a real Postgres and Redis, one case per acceptance
 * criterion:
 *
 * - after `realms.sessions.revokeAll` no earlier session, refresh token or
 *   code works, and each client with a back-channel logout URI receives one
 *   logout token per session it served, whose delivery the list of the ended
 *   sessions shows;
 * - bounded to a time, it ends only what was used since;
 * - it runs in batches and says how far it is, and the job takes over one
 *   whose process stopped;
 * - `qauth:admin:write` does not reach it, and a realm that asks for two
 *   admins gets two;
 * - a realm-local admin reaches no session of another realm.
 *
 * The apps that receive logout tokens are local HTTPS servers behind the
 * egress client's two network edges, as in
 * `backchannel-logout.integration.test.ts`.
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

const ADMIN = API_FAMILY_AUDIENCES.admin;
const ALL_ADMIN_SCOPES = ADMIN_SCOPE_LIST.join(' ');
const WRITE_SCOPES = 'qauth:admin:read qauth:admin:write';
const FORM = { 'content-type': 'application/x-www-form-urlencoded' };
const MERGE_PATCH = 'application/merge-patch+json';
const REVOKE_ALL = 'realms.sessions.revokeAll';
const SESSION_REVOKED = 'urn:qauth:event:user.session_revoked:v1-rc.0';
const HOUR_MS = 3_600_000;
/** A public address the fixture DNS hands out; a local server answers on it. */
const RECEIVER_ADDRESS = '93.184.215.14';

interface RevocationBody {
  readonly id: string;
  readonly state: 'running' | 'completed';
  readonly total: number;
  readonly ended: number;
  readonly refreshFamilies: number;
}

interface SessionBody {
  readonly sessionId: string;
  readonly state: 'live' | 'ended';
  readonly user: { readonly id: string };
  readonly clients: ReadonlyArray<{ readonly client_id: string }>;
  readonly end: {
    readonly reason: string;
    readonly logoutDeliveries: ReadonlyArray<{
      readonly client: { readonly client_id: string };
      readonly status: string;
    }>;
  } | null;
}

interface Filed {
  readonly id: string;
  readonly approvalsRequired: number;
}

interface Tenant {
  readonly id: string;
  readonly host: string;
}

describe("a realm's sessions through the admin API (#1510, real containers)", () => {
  let infra: E2eInfrastructure | undefined;
  let net: FixtureNetwork | undefined;
  let receiver: FixtureServer;
  let booted: BootedAuthServer | undefined;
  let dockerUp = false;
  let test: TestApprovalFactor;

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
    booted = await bootAuthServer(
      {
        ...baseEnvironment(infra, await generateJwtPem()),
        ...ADMIN_LISTENER_ENVIRONMENT,
      },
      // The server's own operation registry and admin routes.
      { adminListener: async () => ({}) }
    );
  }, 240_000);

  afterAll(async () => {
    await booted?.close();
    await net?.close();
    await infra?.teardown();
  });

  beforeEach(async (ctx) => {
    if (!dockerUp || !booted) {
      ctx.skip();
      return;
    }
    await resetE2eState(booted.app);
    receiver.requests.length = 0;
    // Imported once the boot reset the modules, as the engine is.
    const { createTestApprovalFactor } =
      await import('../testing/approval-factor');
    test = createTestApprovalFactor();
  });

  function app(): FastifyInstance {
    if (!booted) throw new Error('server not booted');
    return booted.app;
  }

  function admin(): FastifyInstance {
    if (!booted?.admin) throw new Error('admin listener not booted');
    return booted.admin;
  }

  async function operatorRealm(): Promise<{ id: string }> {
    const realm = await app().repositories.realms.findByName(E2E_REALM_NAME);
    if (!realm) throw new Error('default realm missing');
    return { id: realm.id };
  }

  async function tenant(name: string): Promise<Tenant> {
    const host = `${name}.example.com`;
    const { realm } = await app().repositories.realms.createWithPrimaryHost(
      { name, issuer: `https://${host}`, enabled: true },
      host
    );
    await provisionRealmKeys(app(), name);
    return { id: realm.id, host };
  }

  type Admin = Awaited<ReturnType<typeof adminOf>>;

  /**
   * An admin with `role` on `realmId`, its token carrying `scope`: an account
   * of the operator realm, or of `realmId` itself for a realm-local admin.
   */
  async function adminOf(
    realmId: string,
    options: {
      role?: 'viewer' | 'editor' | 'security-admin';
      scope?: string;
      realmLocal?: boolean;
    } = {}
  ) {
    const home = options.realmLocal ? { id: realmId } : await operatorRealm();
    const userId = await account(home.id);
    await app().repositories.adminGrants.create({
      userId,
      role: { kind: 'built-in', name: options.role ?? 'security-admin' },
      targetRealmId: realmId,
      createdBy: null,
    });
    const token = await signBoundAccessToken(app(), home, {
      sub: userId,
      clientId: 'admin-console',
      aud: ADMIN,
      scope: options.scope ?? ALL_ADMIN_SCOPES,
    });
    return { userId, token, approver: { realmId: home.id, accountId: userId } };
  }

  async function account(realmId: string): Promise<string> {
    return (
      await app().repositories.users.create(
        { realmId },
        testPrimaryCredential()
      )
    ).id;
  }

  /** A public authorization-code client, with a back-channel logout URI or without one. */
  async function client(realmId: string, backchannelLogoutUri: string | null) {
    return app().repositories.oauthClients.create({
      realmId,
      clientId: `app-${randomUUID()}`,
      // A public client: the column is required, and nothing reads it.
      clientSecretHash: 'unused-public-client',
      name: 'Reports',
      redirectUris: ['https://reports.example.com/callback'],
      grantTypes: ['authorization_code', 'refresh_token'],
      responseTypes: ['code'],
      scopes: ['openid', 'profile'],
      tokenEndpointAuthMethod: 'none',
      ...(backchannelLogoutUri === null ? {} : { backchannelLogoutUri }),
      enabled: true,
    } as Parameters<
      FastifyInstance['repositories']['oauthClients']['create']
    >[0]);
  }

  /** A live browser session of `userId` that signed them in to each of `clients`. */
  async function session(
    realmId: string,
    userId: string,
    clients: readonly string[] = []
  ) {
    const { sid } = await app().sessionService.create({
      realmId,
      userId,
      authTime: Date.now() - 1_000,
      amr: ['pwd'],
      ipAddress: '192.0.2.44',
      userAgent: 'agent-never-shown',
    });
    for (const id of clients) {
      await app().db.transaction(async (tx) => {
        expect(
          await app().repositories.sessions.recordClient(realmId, sid, id, tx)
        ).toBe(true);
      });
    }
    return sid;
  }

  /** A live refresh token of `userId` for `oauthClientId`, in a family of its own; its value. */
  async function refreshToken(
    userId: string,
    oauthClientId: string
  ): Promise<string> {
    // The refresh grant takes only a token of the issued shape: 64 hex digits.
    const value = randomBytes(32).toString('hex');
    await app().repositories.refreshTokens.create({
      userId,
      oauthClientId,
      tokenHash: app().jwtUtils.hashRefreshToken(value),
      scopes: ['openid', 'profile'],
      familyCreatedAt: Date.now(),
      familySessionExpiresAt: null,
      consentBasis: 'user' as const,
      authTime: Date.now() - 1_000,
      amr: null,
      upstream: null,
      expiresAt: Date.now() + HOUR_MS,
    } as Parameters<
      FastifyInstance['repositories']['refreshTokens']['create']
    >[0]);
    return value;
  }

  function refresh(
    { host }: Tenant,
    clientId: string,
    value: string
  ): Promise<LightMyRequestResponse> {
    return app().inject({
      method: 'POST',
      url: '/oauth/token',
      headers: { ...FORM, host },
      payload: new URLSearchParams({
        grant_type: 'refresh_token',
        refresh_token: value,
        client_id: clientId,
      }).toString(),
    });
  }

  async function expectRefused(
    realm: Tenant,
    { clientId }: { clientId: string },
    value: string
  ): Promise<void> {
    const response = await refresh(realm, clientId, value);
    expect(response.statusCode, response.body).toBe(400);
    expect(response.json()).toMatchObject({ error: 'invalid_grant' });
  }

  const realmPath = (realmId: string) => `/admin/v1-rc.0/realms/${realmId}`;
  const revokeAllPath = (realmId: string) =>
    `${realmPath(realmId)}/sessions/revoke-all`;

  /** A call with `token` under the `DPoP` scheme and a fresh proof of its key (#520). */
  async function send(
    method: 'GET' | 'POST' | 'PATCH',
    url: string,
    token: string,
    payload?: unknown,
    headers: Record<string, string> = {}
  ): Promise<LightMyRequestResponse> {
    const [path] = url.split('?');
    return admin().inject({
      method,
      url,
      headers: {
        ...(await adminCallHeaders(token, method, path as string)),
        ...headers,
      },
      ...(payload === undefined
        ? {}
        : { payload: payload as Record<string, unknown> }),
    });
  }

  function file(
    realmId: string,
    requester: Admin,
    body: unknown,
    operation = REVOKE_ALL
  ) {
    return send('POST', `${realmPath(realmId)}/approvals`, requester.token, {
      operation,
      body,
      reason: 'The test asked for it.',
    });
  }

  /** Give `approvalId` `approver`'s approval with the test factor, as the approval page does. */
  async function approve(
    realmId: string,
    approvalId: string,
    { approver }: Admin
  ) {
    const engine = await import('./admin/approvals/engine');
    const decision = {
      realmId,
      approvalId,
      approver,
      sessionIssuedAtMs: Date.now(),
    };
    const { challenge } = await engine.startApproval(
      app(),
      test.factor,
      decision
    );
    return engine.completeApproval(app(), test.factor, {
      ...decision,
      response: test.answer(challenge, approver),
    });
  }

  /** Sign the realm out for `body`, approved by its requester alone. */
  async function signOut(
    realmId: string,
    requester: Admin,
    body: { activeSince?: string } = {}
  ): Promise<LightMyRequestResponse> {
    const filed = await file(realmId, requester, body);
    expect(filed.statusCode, filed.body).toBe(201);
    const { id } = filed.json<Filed>();
    expect((await approve(realmId, id, requester)).status).toBe('approved');
    const response = await send(
      'POST',
      revokeAllPath(realmId),
      requester.token,
      body,
      {
        'qauth-approval': id,
      }
    );
    expect(response.statusCode, response.body).toBe(202);
    return response;
  }

  /** The sign-out once it completed, read at the address its answer named. */
  async function completed(
    started: LightMyRequestResponse,
    by: Admin
  ): Promise<RevocationBody> {
    const location = String(started.headers['location']);
    return vi.waitFor(
      async () => {
        const read = await send('GET', location, by.token);
        expect(read.statusCode, read.body).toBe(200);
        const body = read.json<RevocationBody>();
        expect(body.state).toBe('completed');
        return body;
      },
      { timeout: 30_000, interval: 100 }
    );
  }

  async function sessionsOf(
    realmId: string,
    by: Admin,
    state: 'live' | 'ended'
  ): Promise<SessionBody[]> {
    const url = `${realmPath(realmId)}/sessions?state=${state}&limit=200`;
    const response = await send('GET', url, by.token);
    expect(response.statusCode, response.body).toBe(200);
    // Where a session was used from is on the account's own list alone.
    expect(response.body).not.toContain('192.0.2.44');
    expect(response.body).not.toContain('agent-never-shown');
    return response.json<{ items: SessionBody[] }>().items;
  }

  async function liveSids(realmId: string): Promise<string[]> {
    const { rows } = await app().dbPool.query<{ id: string }>(
      'SELECT id::text AS id FROM sessions WHERE realm_id = $1 AND revoked_at IS NULL',
      [realmId]
    );
    return rows.map(({ id }) => id).sort();
  }

  // Acceptance criterion: after a realm-wide sign-out no earlier session or
  // refresh token works, and each client with a back-channel logout URI is told.
  it('signs the realm out: no session, refresh token or code works, and each client with a logout URI is told', async () => {
    const realm = await tenant('sessions-all');
    const other = await tenant('sessions-other');
    const requester = await adminOf(realm.id);
    const told = await client(realm.id, 'https://rp.egress.test/backchannel');
    const untold = await client(realm.id, null);
    // The first fan-out that sees a destination starts at the horizon.
    await vi.waitFor(
      async () => {
        const { rowCount } = await app().dbPool.query(
          `SELECT 1 FROM event_delivery_positions
            WHERE realm_id = $1 AND destination_kind = 'backchannel_logout'`,
          [realm.id]
        );
        expect(rowCount).toBe(1);
      },
      { timeout: 15_000, interval: 100 }
    );
    const [ada, grace] = [await account(realm.id), await account(realm.id)];
    const sids = [
      await session(realm.id, ada, [told.id, untold.id]),
      await session(realm.id, ada, [told.id]),
      await session(realm.id, grace, [untold.id]),
    ];
    const tokens = [
      { client: told, value: await refreshToken(ada, told.id) },
      { client: untold, value: await refreshToken(grace, untold.id) },
    ];
    await app().dbPool.query(
      `INSERT INTO authorization_codes
         (code, oauth_client_id, user_id, redirect_uri, code_challenge, expires_at, session_id)
       VALUES (md5(random()::text), $1, $2, 'https://reports.example.com/callback', 'c', $3, $4)`,
      [told.id, ada, Date.now() + 60_000, sids[0]]
    );
    // Another realm's, which the sign-out leaves alone.
    const elsewhere = await account(other.id);
    const otherSid = await session(other.id, elsewhere);
    const otherClient = await client(other.id, null);
    const otherToken = await refreshToken(elsewhere, otherClient.id);

    const live = await sessionsOf(realm.id, requester, 'live');
    expect(live.map(({ sessionId }) => sessionId).sort()).toEqual(
      [...sids].sort()
    );
    expect(
      live
        .find(({ sessionId }) => sessionId === sids[0])
        ?.clients.map((each) => each.client_id)
        .sort()
    ).toEqual([told.clientId, untold.clientId].sort());

    const started = await signOut(realm.id, requester);
    expect(started.json()).toMatchObject({
      reason: 'admin',
      activeSince: null,
      total: 3,
      refreshFamilies: 2,
      requestedBy: { type: 'user', userId: requester.userId },
    });
    // The refresh tokens and codes went with the call itself.
    for (const { client: each, value } of tokens)
      await expectRefused(realm, each, value);
    const { rows: codes } = await app().dbPool.query<{ used: boolean }>(
      'SELECT used FROM authorization_codes WHERE oauth_client_id = $1',
      [told.id]
    );
    expect(codes).toEqual([{ used: true }]);

    expect(await completed(started, requester)).toMatchObject({
      total: 3,
      ended: 3,
    });
    for (const sid of sids) {
      expect(
        await app().sessionService.get({ realmId: realm.id, sid })
      ).toBeNull();
    }
    expect(await sessionsOf(realm.id, requester, 'live')).toEqual([]);
    const { rows: revoked } = await app().dbPool.query<{
      actor_id: string;
      data: unknown;
    }>(
      'SELECT actor_id, data FROM events WHERE realm_id = $1 AND type = $2 ORDER BY seq',
      [realm.id, SESSION_REVOKED]
    );
    expect(revoked).toHaveLength(3);
    for (const event of revoked) {
      expect(event).toMatchObject({
        actor_id: requester.userId,
        data: { reason: 'realm_signed_out' },
      });
    }

    // One logout token per session the client was signed in to, and the
    // client without a URI is told nothing.
    await vi.waitFor(() => expect(receiver.requests).toHaveLength(2), {
      timeout: 20_000,
      interval: 200,
    });
    const logoutTokens = receiver.requests.map((request) =>
      decodeJwt(
        new URLSearchParams(request.body.toString('utf8')).get(
          'logout_token'
        ) ?? ''
      )
    );
    expect(logoutTokens.map(({ sid }) => sid).sort()).toEqual(
      sids.slice(0, 2).sort()
    );
    for (const { iss, aud } of logoutTokens) {
      expect({ iss, aud }).toEqual({
        iss: `https://${realm.host}`,
        aud: told.clientId,
      });
    }
    // The delivery's state, as the list of the ended sessions shows it.
    await vi.waitFor(
      async () => {
        const ended = await sessionsOf(realm.id, requester, 'ended');
        expect(ended).toHaveLength(3);
        const deliveries = Object.fromEntries(
          ended.map(({ sessionId, end }) => [
            sessionId,
            end?.logoutDeliveries.map((each) => [
              each.client.client_id,
              each.status,
            ]),
          ])
        );
        expect(deliveries).toEqual({
          [sids[0] as string]: [[told.clientId, 'delivered']],
          [sids[1] as string]: [[told.clientId, 'delivered']],
          [sids[2] as string]: [],
        });
        expect(new Set(ended.map(({ end }) => end?.reason))).toEqual(
          new Set(['admin'])
        );
      },
      { timeout: 20_000, interval: 200 }
    );

    // A later sign-in lives, and the other realm was not touched.
    const later = await session(realm.id, ada, [told.id]);
    expect(
      await app().sessionService.get({ realmId: realm.id, sid: later })
    ).not.toBeNull();
    expect(await liveSids(other.id)).toEqual([otherSid]);
    const refreshed = await refresh(other, otherClient.clientId, otherToken);
    expect(refreshed.statusCode, refreshed.body).toBe(200);
  }, 180_000);

  it('ends only what was used since the time it names, under an approval of exactly that time', async () => {
    const realm = await tenant('sessions-since');
    const requester = await adminOf(realm.id);
    const reports = await client(realm.id, null);
    const user = await account(realm.id);
    const old = await session(realm.id, user);
    const oldToken = await refreshToken(user, reports.id);
    // Last used three hours ago, sessions and tokens alike.
    await app().dbPool.query(
      `UPDATE sessions SET created_at = created_at - $2, auth_time = auth_time - $2,
                           last_seen_at = last_seen_at - $2 WHERE realm_id = $1`,
      [realm.id, 3 * HOUR_MS]
    );
    await app().dbPool.query(
      `UPDATE refresh_tokens SET created_at = created_at - $2,
                                 family_created_at = family_created_at - $2
        WHERE oauth_client_id = $1`,
      [reports.id, 3 * HOUR_MS]
    );
    const recent = await session(realm.id, user);
    const recentToken = await refreshToken(user, reports.id);
    const activeSince = new Date(Date.now() - 2 * HOUR_MS).toISOString();

    // An approval of the whole realm's sign-out is none of the bounded one.
    const whole = await file(realm.id, requester, {});
    await approve(realm.id, whole.json<Filed>().id, requester);
    const crossed = await send(
      'POST',
      revokeAllPath(realm.id),
      requester.token,
      { activeSince },
      { 'qauth-approval': whole.json<Filed>().id }
    );
    expect(crossed.statusCode, crossed.body).toBe(403);
    expect(await liveSids(realm.id)).toEqual([old, recent].sort());

    const started = await signOut(realm.id, requester, { activeSince });
    expect(started.json()).toMatchObject({
      activeSince,
      total: 1,
      refreshFamilies: 1,
    });
    expect(await completed(started, requester)).toMatchObject({ ended: 1 });
    expect(await liveSids(realm.id)).toEqual([old]);
    await expectRefused(realm, reports, recentToken);
    const kept = await refresh(realm, reports.clientId, oldToken);
    expect(kept.statusCode, kept.body).toBe(200);

    const future = new Date(Date.now() + HOUR_MS).toISOString();
    expect(
      (await file(realm.id, requester, { activeSince: future })).statusCode
    ).toBe(400);
  }, 120_000);

  it('ends a large realm in batches, and the job takes over a sign-out whose process stopped', async () => {
    const realm = await tenant('sessions-many');
    const requester = await adminOf(realm.id);
    const user = await account(realm.id);
    const many = async (count: number) =>
      app().dbPool.query(
        `INSERT INTO sessions (realm_id, user_id, auth_time, expires_at)
         SELECT $1, $2, $3, $4 FROM generate_series(1, $5::int)`,
        [realm.id, user, Date.now(), Date.now() + HOUR_MS, count]
      );
    await many(250);
    const started = await signOut(realm.id, requester);
    expect(started.json()).toMatchObject({ total: 250 });
    expect(await completed(started, requester)).toMatchObject({
      total: 250,
      ended: 250,
    });
    expect(await liveSids(realm.id)).toEqual([]);

    // A record whose process stopped before its first batch, two minutes ago.
    await many(5);
    const { id } = await app().repositories.realmSessionRevocations.start({
      realmId: realm.id,
      reason: 'admin',
      activeSince: null,
      seenSince: null,
      createdThrough: Date.now() + 5_000,
      requestedBy: { type: 'user', id: requester.userId },
      families: 0,
    });
    await app().dbPool.query(
      'UPDATE realm_session_revocations SET updated_at = updated_at - $2 WHERE id = $1',
      [id, 120_000]
    );
    const { createRealmSignOutJob } = await import('./jobs/realm-sign-out');
    await createRealmSignOutJob(app(), { lastSeenIntervalSeconds: 60 }).run({
      signal: new AbortController().signal,
      now: () => Date.now(),
      log: app().log,
    });
    const read = await send(
      'GET',
      `${realmPath(realm.id)}/session-revocations/${id}`,
      requester.token
    );
    expect(read.json()).toMatchObject({
      state: 'completed',
      total: 5,
      ended: 5,
    });
    expect(await liveSids(realm.id)).toEqual([]);
  }, 120_000);

  // Acceptance criterion: `qauth:admin:write` does not reach the sign-out,
  // and a realm that requires two admins gets two.
  it('refuses the write scope, an editor and a call without an approval, and takes two admins where the realm asks for them', async () => {
    const realm = await tenant('sessions-two');
    const requester = await adminOf(realm.id);
    const second = await adminOf(realm.id);
    await ageAdminAccount(app().dbPool, second.userId);
    const sid = await session(realm.id, await account(realm.id));

    const writer = await adminOf(realm.id, { scope: WRITE_SCOPES });
    const byWriter = await send(
      'POST',
      revokeAllPath(realm.id),
      writer.token,
      {}
    );
    expect(byWriter.statusCode, byWriter.body).toBe(403);
    expect(byWriter.headers['www-authenticate']).toContain(
      'qauth:admin:security'
    );
    expect((await file(realm.id, writer, {})).statusCode).toBe(403);
    const editor = await adminOf(realm.id, { role: 'editor' });
    const byEditor = await send(
      'POST',
      revokeAllPath(realm.id),
      editor.token,
      {}
    );
    expect(byEditor.statusCode, byEditor.body).toBe(403);
    const unapproved = await send(
      'POST',
      revokeAllPath(realm.id),
      requester.token,
      {}
    );
    expect(unapproved.statusCode, unapproved.body).toBe(403);
    expect(unapproved.json()).toMatchObject({ code: 'approval_required' });

    // One account's sign-out is mandatory: the whole realm's is with it.
    const mandatory = {
      admin: { twoAdminMandatoryOperations: ['users.sessions.revokeAll'] },
    };
    const read = await send('GET', realmPath(realm.id), requester.token);
    const policy = await file(
      realm.id,
      requester,
      mandatory,
      'realms.policies.update'
    );
    expect(policy.statusCode, policy.body).toBe(201);
    await approve(realm.id, policy.json<Filed>().id, requester);
    const patched = await send(
      'PATCH',
      `${realmPath(realm.id)}/policies`,
      requester.token,
      JSON.stringify(mandatory),
      {
        'content-type': MERGE_PATCH,
        'if-match': String(read.headers['etag']),
        'qauth-approval': policy.json<Filed>().id,
      }
    );
    expect(patched.statusCode, patched.body).toBe(200);

    const filed = await file(realm.id, requester, {});
    expect(filed.statusCode, filed.body).toBe(201);
    const { id, approvalsRequired } = filed.json<Filed>();
    expect(approvalsRequired).toBe(2);
    const run = () =>
      send(
        'POST',
        revokeAllPath(realm.id),
        requester.token,
        {},
        { 'qauth-approval': id }
      );
    expect((await approve(realm.id, id, requester)).status).toBe('pending');
    const early = await run();
    expect(early.statusCode, early.body).toBe(403);
    expect(early.json()).toMatchObject({ code: 'approval_required' });
    expect(await liveSids(realm.id)).toEqual([sid]);

    expect((await approve(realm.id, id, second)).status).toBe('approved');
    const done = await run();
    expect(done.statusCode, done.body).toBe(202);
    expect(await completed(done, requester)).toMatchObject({ ended: 1 });
  }, 180_000);

  // Acceptance criterion: a realm-local admin cannot touch another realm's sessions.
  it("keeps a realm-local admin from another realm's sessions and sign-outs", async () => {
    const alpha = await tenant('sessions-alpha');
    const beta = await tenant('sessions-beta');
    const betaAdmin = await adminOf(beta.id);
    const alphaAdmin = await adminOf(alpha.id, { realmLocal: true });
    const betaUser = await account(beta.id);
    await session(beta.id, betaUser);
    const signedOut = await completed(
      await signOut(beta.id, betaAdmin),
      betaAdmin
    );
    const sid = await session(beta.id, betaUser);

    for (const [method, url, body] of [
      ['GET', `${realmPath(beta.id)}/sessions`, undefined],
      ['POST', revokeAllPath(beta.id), {}],
      [
        'GET',
        `${realmPath(beta.id)}/session-revocations/${signedOut.id}`,
        undefined,
      ],
      // Through its own realm's path the other realm's sign-out names nothing.
      [
        'GET',
        `${realmPath(alpha.id)}/session-revocations/${signedOut.id}`,
        undefined,
      ],
    ] as const) {
      const response = await send(method, url, alphaAdmin.token, body);
      expect(response.statusCode, `${method} ${url}: ${response.body}`).toBe(
        404
      );
    }
    expect((await file(beta.id, alphaAdmin, {})).statusCode).toBe(404);
    expect(await liveSids(beta.id)).toEqual([sid]);

    // Their own realm they sign out, and nothing of the other's goes with it.
    expect(
      await completed(await signOut(alpha.id, alphaAdmin), alphaAdmin)
    ).toMatchObject({
      total: 0,
      ended: 0,
    });
    expect(await liveSids(beta.id)).toEqual([sid]);
  }, 180_000);
});
