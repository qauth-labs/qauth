import { randomUUID } from 'node:crypto';

import { requireDockerOrSkip, testPrimaryCredential } from '@qauth-labs/shared-testing';
import type { FastifyInstance, LightMyRequestResponse } from 'fastify';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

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
  type PemKeyPair,
  resetE2eState,
  startE2eInfrastructure,
} from '../testing/e2e-harness';
import { API_FAMILY_AUDIENCES } from './api-conventions/families';
import { ADMIN_SCOPE_LIST } from './helpers/admin-scopes';

/**
 * A CLIENT'S SESSIONS AND REFRESH FAMILIES (#625, ADR-020 §3), through the
 * developer API and the admin API, against a real Postgres and Redis, one
 * case per acceptance criterion:
 *
 * - a list shows only the client's own families and sessions;
 * - a revoked family's refresh tokens answer `invalid_grant`;
 * - a revocation of all through the admin API needs `qauth:admin:security`
 *   and an approval, and `qauth:admin:write` is refused;
 * - a developer can neither list nor revoke another developer's client: 404;
 * - no answer carries a token or a hash.
 *
 * Besides: ending a session ends only the client's part of it, sends the
 * client its back-channel logout notice, and leaves the user signed in to
 * the other clients; a developer's revocation of all needs the client's
 * `client_id` typed as its confirmation.
 *
 * Locally the suite skips when no Docker daemon is reachable; on CI it fails
 * (`requireDockerOrSkip`).
 */

const ADMIN = API_FAMILY_AUDIENCES.admin;
const ALL_ADMIN_SCOPES = ADMIN_SCOPE_LIST.join(' ');
const DEVELOPER = '/developer/v1-rc.0';
const DEVELOPER_AUDIENCE = 'urn:qauth:aud:developer:v1-rc.0';
const FORM = { 'content-type': 'application/x-www-form-urlencoded' };
const CLIENT_SESSION_ENDED = 'urn:qauth:event:user.client_session_ended:v1-rc.0';
const ACCESS_REVOKED = 'urn:qauth:event:client.access_revoked:v1-rc.0';

let infra: E2eInfrastructure | undefined;
let jwt: PemKeyPair | undefined;
let dockerUp = false;

beforeAll(async () => {
  dockerUp = await requireDockerOrSkip();
  if (!dockerUp) return;
  infra = await startE2eInfrastructure();
  jwt = await generateJwtPem();
}, 240_000);

afterAll(async () => {
  await infra?.teardown();
});

interface FamilyBody {
  familyId: string;
  user: { id: string; displayName: string | null };
  scopes: string[];
  createdAt: string;
  lastUsedAt: string | null;
  expiresAt: string;
}

interface SessionBody {
  sessionId: string;
  user: { id: string; displayName: string | null };
  signedInAt: string;
  firstSeenAt: string;
  expiresAt: string;
}

describe("a client's sessions and refresh families (#625, real containers)", () => {
  let booted: BootedAuthServer | undefined;
  let test: TestApprovalFactor;
  /** Every refresh token value and hash this case stored: none may come back. */
  const stored: string[] = [];

  beforeAll(async () => {
    if (!dockerUp || !infra || !jwt) return;
    booted = await bootAuthServer(
      { ...baseEnvironment(infra, jwt), ...ADMIN_LISTENER_ENVIRONMENT },
      { adminListener: async () => ({}) }
    );
  }, 240_000);

  afterAll(async () => {
    await booted?.close();
  });

  beforeEach(async (ctx) => {
    if (!dockerUp || !booted) {
      ctx.skip();
      return;
    }
    await resetE2eState(booted.app);
    stored.length = 0;
    const { createTestApprovalFactor } = await import('../testing/approval-factor');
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

  async function defaultRealm(): Promise<{ id: string; issuer: string }> {
    const realm = await app().repositories.realms.findByName(E2E_REALM_NAME);
    if (!realm?.issuer) throw new Error('default realm missing');
    return { id: realm.id, issuer: realm.issuer };
  }

  /** An account of the default realm, with a name when given. */
  async function account(names: { firstName?: string; lastName?: string } = {}): Promise<string> {
    const realm = await defaultRealm();
    const user = await app().repositories.users.create(
      { realmId: realm.id, ...names } as Parameters<
        FastifyInstance['repositories']['users']['create']
      >[0],
      testPrimaryCredential()
    );
    return user.id;
  }

  /** A developer's token for the developer API, with both of its scopes. */
  async function developerToken(developerId: string): Promise<string> {
    const realm = await defaultRealm();
    return app().jwtUtils.signAccessToken(
      { id: realm.id },
      {
        sub: developerId,
        clientId: 'developer-portal',
        aud: DEVELOPER_AUDIENCE,
        scope: 'qauth:developer:read qauth:developer:write',
      }
    );
  }

  type Admin = Awaited<ReturnType<typeof adminWith>>;

  /** An admin of the default realm with `role` on it: its token and its account as an approver. */
  async function adminWith(role: 'viewer' | 'editor' | 'security-admin', scope = ALL_ADMIN_SCOPES) {
    const realm = await defaultRealm();
    const userId = await account();
    await app().repositories.adminGrants.create({
      userId,
      role: { kind: 'built-in', name: role },
      targetRealmId: realm.id,
      createdBy: null,
    });
    const token = await signBoundAccessToken(app(), realm, {
      sub: userId,
      clientId: 'admin-console',
      aud: ADMIN,
      scope,
    });
    return { userId, token, approver: { realmId: realm.id, accountId: userId } };
  }

  /** A public authorization-code client of `developerId`, with a back-channel logout URI. */
  async function client(developerId: string | null) {
    const realm = await defaultRealm();
    return app().repositories.oauthClients.create({
      realmId: realm.id,
      clientId: `app-${randomUUID()}`,
      name: 'Reports',
      redirectUris: ['https://reports.example.com/callback'],
      grantTypes: ['authorization_code', 'refresh_token'],
      responseTypes: ['code'],
      scopes: ['openid', 'profile'],
      tokenEndpointAuthMethod: 'none',
      backchannelLogoutUri: 'https://reports.example.com/backchannel',
      developerId,
      enabled: true,
    } as Parameters<FastifyInstance['repositories']['oauthClients']['create']>[0]);
  }

  /** A live refresh token of `userId` for `oauthClientId`, in a family of its own; its value. */
  async function family(
    userId: string,
    oauthClientId: string,
    authTime: number | null = null
  ): Promise<{ familyId: string; value: string }> {
    const value = `rt-${randomUUID()}`;
    const tokenHash = app().jwtUtils.hashRefreshToken(value);
    stored.push(value, tokenHash);
    const row = await app().repositories.refreshTokens.create({
      userId,
      oauthClientId,
      tokenHash,
      scopes: ['openid', 'profile'],
      familyCreatedAt: Date.now(),
      familySessionExpiresAt: null,
      consentBasis: 'user' as const,
      authTime,
      amr: null,
      upstream: null,
      expiresAt: Date.now() + 3_600_000,
    } as Parameters<FastifyInstance['repositories']['refreshTokens']['create']>[0]);
    return { familyId: row.familyId, value };
  }

  /** A live browser session of `userId` that signed them in to each of `clients`. */
  async function session(userId: string, clients: readonly string[]) {
    const realm = await defaultRealm();
    const row = await app().repositories.sessions.create({
      realmId: realm.id,
      userId,
      authTime: Date.now() - 1_000,
      amr: ['pwd'],
      assuranceLevel: null,
      ipAddress: '192.0.2.44',
      userAgent: 'agent-never-shown',
      expiresAt: Date.now() + 3_600_000,
    });
    for (const id of clients) {
      await app().db.transaction(async (tx) => {
        expect(await app().repositories.sessions.recordClient(realm.id, row.id, id, tx)).toBe(true);
      });
    }
    return row;
  }

  /** A call with `token` under the `DPoP` scheme and a fresh proof of its key (#520). */
  async function send(
    method: 'GET' | 'POST' | 'DELETE',
    url: string,
    token: string,
    payload?: unknown,
    headers: Record<string, string> = {}
  ): Promise<LightMyRequestResponse> {
    const path = url.split('?')[0];
    return admin().inject({
      method,
      url,
      headers: { ...(await adminCallHeaders(token, method, path)), ...headers },
      ...(payload === undefined ? {} : { payload: payload as Record<string, unknown> }),
    });
  }

  function call(
    method: 'GET' | 'POST' | 'DELETE',
    url: string,
    token: string,
    payload?: unknown
  ): Promise<LightMyRequestResponse> {
    return app().inject({
      method,
      url,
      headers: { authorization: `Bearer ${token}` },
      ...(payload === undefined ? {} : { payload: payload as object }),
    });
  }

  /** File an approval for `operation` and approve it with the test factor. */
  async function fileAndApprove(
    realmId: string,
    requester: Admin,
    operation: string,
    params: Record<string, string>,
    body?: unknown
  ): Promise<string> {
    const filed = await send(
      'POST',
      `/admin/v1-rc.0/realms/${realmId}/approvals`,
      requester.token,
      {
        operation,
        params,
        ...(body === undefined ? {} : { body }),
        reason: 'Every user of the client must sign in again after the incident.',
      }
    );
    expect(filed.statusCode, filed.body).toBe(201);
    const approvalId = filed.json<{ id: string }>().id;
    const engine = await import('./admin/approvals/engine');
    const decision = {
      realmId,
      approvalId,
      approver: requester.approver,
      sessionIssuedAtMs: Date.now(),
    };
    const { challenge } = await engine.startApproval(app(), test.factor, decision);
    await engine.completeApproval(app(), test.factor, {
      ...decision,
      response: test.answer(challenge, requester.approver),
    });
    return approvalId;
  }

  async function refresh(clientId: string, value: string): Promise<LightMyRequestResponse> {
    return app().inject({
      method: 'POST',
      url: '/oauth/token',
      headers: FORM,
      payload: new URLSearchParams({
        grant_type: 'refresh_token',
        refresh_token: value,
        client_id: clientId,
      }).toString(),
    });
  }

  async function revokedState(familyId: string) {
    const { rows } = await app().dbPool.query<{ revoked: boolean; revoked_reason: string | null }>(
      'SELECT revoked, revoked_reason FROM refresh_tokens WHERE family_id = $1',
      [familyId]
    );
    return rows;
  }

  async function eventsOf(type: string) {
    const { rows } = await app().dbPool.query<{
      subject_id: string;
      client_id: string | null;
      data: Record<string, unknown>;
    }>('SELECT subject_id, client_id, data FROM events WHERE type = $1 ORDER BY seq', [type]);
    return rows;
  }

  /** Whether an answer carries a stored token, its hash, or any member named so. */
  const carriesToken = (response: LightMyRequestResponse): boolean =>
    stored.some((value) => response.body.includes(value)) ||
    /token_?hash|refresh_?token"|"token"/i.test(response.body);

  it("lists only the client's own families and sessions, a user by id and display name, and no token, hash or address", async () => {
    const owner = await account();
    const user = await account({ firstName: 'Ada', lastName: 'Lovelace' });
    const reports = await client(owner);
    const mail = await client(owner);
    const own = await family(user, reports.id);
    await family(user, mail.id);
    const shared = await session(user, [mail.id, reports.id]);
    await session(user, [mail.id]);
    const token = await developerToken(owner);

    const families = await call(
      'GET',
      `${DEVELOPER}/clients/${reports.id}/refresh-families`,
      token
    );
    expect(families.statusCode, families.body).toBe(200);
    expect(families.json<{ items: FamilyBody[] }>().items).toEqual([
      expect.objectContaining({
        familyId: own.familyId,
        user: { id: user, displayName: 'Ada Lovelace' },
        scopes: ['openid', 'profile'],
        lastUsedAt: null,
      }),
    ]);
    const sessions = await call('GET', `${DEVELOPER}/clients/${reports.id}/sessions`, token);
    expect(sessions.statusCode, sessions.body).toBe(200);
    expect(sessions.json<{ items: SessionBody[] }>().items).toEqual([
      expect.objectContaining({
        sessionId: shared.id,
        user: { id: user, displayName: 'Ada Lovelace' },
      }),
    ]);
    for (const answer of [families, sessions]) {
      expect(carriesToken(answer)).toBe(false);
      expect(answer.body).not.toContain('192.0.2.44');
      expect(answer.body).not.toContain('agent-never-shown');
      expect(answer.body).not.toContain(mail.clientId);
      expect(answer.body).not.toContain('@');
      expect(answer.headers['cache-control']).toBe('no-store');
    }

    // The admin API lists the same, whoever owns the client.
    const viewer = await adminWith('viewer', 'qauth:admin:read');
    const realm = await defaultRealm();
    const listed = await send(
      'GET',
      `/admin/v1-rc.0/realms/${realm.id}/clients/${reports.id}/refresh-families`,
      viewer.token
    );
    expect(listed.statusCode, listed.body).toBe(200);
    expect(listed.json<{ items: FamilyBody[] }>().items.map((item) => item.familyId)).toEqual([
      own.familyId,
    ]);
    expect(carriesToken(listed)).toBe(false);
  });

  it("revokes one family: its refresh tokens answer invalid_grant, and the client's other families stay", async () => {
    const owner = await account();
    const user = await account();
    const reports = await client(owner);
    const revoked = await family(user, reports.id);
    const kept = await family(user, reports.id);
    const token = await developerToken(owner);

    const done = await call(
      'DELETE',
      `${DEVELOPER}/clients/${reports.id}/refresh-families/${revoked.familyId}`,
      token
    );
    expect(done.statusCode, done.body).toBe(204);
    expect(await revokedState(revoked.familyId)).toEqual([
      { revoked: true, revoked_reason: 'client_access_revoked' },
    ]);
    expect(await revokedState(kept.familyId)).toEqual([{ revoked: false, revoked_reason: null }]);

    const refused = await refresh(reports.clientId, revoked.value);
    expect(refused.statusCode, refused.body).toBe(400);
    expect(refused.json<{ error: string }>().error).toBe('invalid_grant');

    // Gone from the list, and a second revocation finds nothing.
    const listed = await call('GET', `${DEVELOPER}/clients/${reports.id}/refresh-families`, token);
    expect(listed.json<{ items: FamilyBody[] }>().items.map((item) => item.familyId)).toEqual([
      kept.familyId,
    ]);
    const again = await call(
      'DELETE',
      `${DEVELOPER}/clients/${reports.id}/refresh-families/${revoked.familyId}`,
      token
    );
    expect(again.statusCode).toBe(404);
    expect(await eventsOf(ACCESS_REVOKED)).toEqual([
      expect.objectContaining({
        subject_id: reports.clientId,
        data: {
          target: 'refresh_family',
          refreshFamilyId: revoked.familyId,
          revokedRefreshCount: 1,
          endedSessionCount: 0,
        },
      }),
    ]);
  });

  it("ends only the client's part of a session, with its back-channel logout notice", async () => {
    const owner = await account();
    const user = await account();
    const reports = await client(owner);
    const mail = await client(owner);
    const both = await session(user, [reports.id, mail.id]);
    const ofSignIn = await family(user, reports.id, both.authTime);
    const ofMail = await family(user, mail.id, both.authTime);
    const token = await developerToken(owner);
    const realm = await defaultRealm();

    const done = await call(
      'DELETE',
      `${DEVELOPER}/clients/${reports.id}/sessions/${both.id}`,
      token
    );
    expect(done.statusCode, done.body).toBe(204);

    // The session stays live, and still serves the other client.
    const row = await app().repositories.sessions.findById(realm.id, both.id);
    expect(row?.revokedAt).toBeNull();
    const served = await app().repositories.sessions.listClientsForSession(realm.id, both.id);
    expect(served.map((entry) => entry.oauthClientId)).toEqual([mail.id]);
    // The client's families of that sign-in are revoked; the other client's stay.
    expect(await revokedState(ofSignIn.familyId)).toEqual([
      { revoked: true, revoked_reason: 'client_access_revoked' },
    ]);
    expect(await revokedState(ofMail.familyId)).toEqual([{ revoked: false, revoked_reason: null }]);
    // One notice, to this client alone.
    expect(await eventsOf(CLIENT_SESSION_ENDED)).toEqual([
      expect.objectContaining({
        subject_id: user,
        client_id: reports.clientId,
        data: { sid: both.id, reason: 'client_owner' },
      }),
    ]);
    const listed = await call('GET', `${DEVELOPER}/clients/${reports.id}/sessions`, token);
    expect(listed.json<{ items: SessionBody[] }>().items).toEqual([]);
    const again = await call(
      'DELETE',
      `${DEVELOPER}/clients/${reports.id}/sessions/${both.id}`,
      token
    );
    expect(again.statusCode).toBe(404);
  });

  it("answers 404 to a developer for every operation on another developer's client, and changes nothing", async () => {
    const owner = await account();
    const stranger = await account();
    const user = await account();
    const reports = await client(owner);
    const held = await family(user, reports.id);
    const signedIn = await session(user, [reports.id]);
    const token = await developerToken(stranger);
    const base = `${DEVELOPER}/clients/${reports.id}`;

    for (const [method, url, payload] of [
      ['GET', `${base}/refresh-families`, undefined],
      ['DELETE', `${base}/refresh-families/${held.familyId}`, undefined],
      ['GET', `${base}/sessions`, undefined],
      ['DELETE', `${base}/sessions/${signedIn.id}`, undefined],
      ['POST', `${base}/sessions/revoke-all`, { confirm: reports.clientId }],
    ] as const) {
      const refused = await call(method, url, token, payload);
      expect(refused.statusCode, `${method} ${url}`).toBe(404);
      expect(carriesToken(refused)).toBe(false);
    }
    expect(await revokedState(held.familyId)).toEqual([{ revoked: false, revoked_reason: null }]);
    const realm = await defaultRealm();
    expect(
      (await app().repositories.sessions.listClientsForSession(realm.id, signedIn.id)).length
    ).toBe(1);
  });

  it("revokes all of a client's access for its developer only with the client_id typed as confirmation", async () => {
    const owner = await account();
    const first = await account();
    const second = await account();
    const reports = await client(owner);
    const mail = await client(owner);
    const families = [await family(first, reports.id), await family(second, reports.id)];
    const ofMail = await family(first, mail.id);
    await session(first, [reports.id, mail.id]);
    await session(second, [reports.id]);
    const token = await developerToken(owner);
    const path = `${DEVELOPER}/clients/${reports.id}/sessions/revoke-all`;

    const unconfirmed = await call('POST', path, token, { confirm: 'Reports' });
    expect(unconfirmed.statusCode, unconfirmed.body).toBe(400);
    expect(await revokedState(families[0].familyId)).toEqual([
      { revoked: false, revoked_reason: null },
    ]);

    const done = await call('POST', path, token, { confirm: reports.clientId });
    expect(done.statusCode, done.body).toBe(200);
    expect(done.json()).toEqual({ revokedRefreshTokens: 2, endedSessions: 2 });
    for (const { familyId, value } of families) {
      expect(await revokedState(familyId)).toEqual([
        { revoked: true, revoked_reason: 'client_access_revoked' },
      ]);
      const refused = await refresh(reports.clientId, value);
      expect(refused.json<{ error: string }>().error).toBe('invalid_grant');
    }
    expect(await revokedState(ofMail.familyId)).toEqual([{ revoked: false, revoked_reason: null }]);
    const sessions = await call('GET', `${DEVELOPER}/clients/${reports.id}/sessions`, token);
    expect(sessions.json<{ items: SessionBody[] }>().items).toEqual([]);
    expect(await eventsOf(CLIENT_SESSION_ENDED)).toHaveLength(2);
    expect(await eventsOf(ACCESS_REVOKED)).toEqual([
      expect.objectContaining({
        data: { target: 'all', revokedRefreshCount: 2, endedSessionCount: 2 },
      }),
    ]);
  });

  it('refuses qauth:admin:write the revocation of all, and runs it with qauth:admin:security once approved', async () => {
    const realm = await defaultRealm();
    const user = await account();
    const reports = await client(null);
    const held = await family(user, reports.id);
    await session(user, [reports.id]);
    const path = `/admin/v1-rc.0/realms/${realm.id}/clients/${reports.id}/sessions/revoke-all`;
    const viewer = await adminWith('viewer', 'qauth:admin:read');
    const read = await send(
      'GET',
      `/admin/v1-rc.0/realms/${realm.id}/clients/${reports.id}`,
      viewer.token
    );
    expect(read.statusCode, read.body).toBe(200);
    const etag = String(read.headers['etag']);

    // A security admin's role holds every permission; its token's scopes stop at write.
    const writer = await adminWith('security-admin', 'qauth:admin:read qauth:admin:write');
    const refused = await send('POST', path, writer.token, {}, { 'if-match': etag });
    expect(refused.statusCode, refused.body).toBe(403);
    expect(refused.headers['www-authenticate']).toContain('error="insufficient_scope"');
    expect(refused.headers['www-authenticate']).toContain('qauth:admin:security');
    expect(await revokedState(held.familyId)).toEqual([{ revoked: false, revoked_reason: null }]);

    const securityAdmin = await adminWith('security-admin');
    const unapproved = await send('POST', path, securityAdmin.token, {}, { 'if-match': etag });
    expect(unapproved.statusCode).toBe(403);
    expect(unapproved.json()).toMatchObject({ code: 'approval_required' });
    expect(await revokedState(held.familyId)).toEqual([{ revoked: false, revoked_reason: null }]);

    const approvalId = await fileAndApprove(
      realm.id,
      securityAdmin,
      'clients.sessions.revokeAll',
      { clientId: reports.id },
      {}
    );
    const done = await send(
      'POST',
      path,
      securityAdmin.token,
      {},
      { 'if-match': etag, 'qauth-approval': approvalId }
    );
    expect(done.statusCode, done.body).toBe(200);
    expect(done.json()).toEqual({ revokedRefreshTokens: 1, endedSessions: 1 });
    expect(carriesToken(done)).toBe(false);
    expect(await revokedState(held.familyId)).toEqual([
      { revoked: true, revoked_reason: 'client_access_revoked' },
    ]);
    expect(await eventsOf(CLIENT_SESSION_ENDED)).toEqual([
      expect.objectContaining({ data: expect.objectContaining({ reason: 'admin' }) }),
    ]);
  });

  it('lets an admin with qauth:admin:write revoke one family and end one session, and 404s a client of another realm', async () => {
    const realm = await defaultRealm();
    const user = await account();
    const reports = await client(null);
    const held = await family(user, reports.id);
    const signedIn = await session(user, [reports.id]);
    const editor = await adminWith('editor', 'qauth:admin:read qauth:admin:write');
    const base = `/admin/v1-rc.0/realms/${realm.id}/clients/${reports.id}`;

    const family1 = await send('DELETE', `${base}/refresh-families/${held.familyId}`, editor.token);
    expect(family1.statusCode, family1.body).toBe(204);
    expect(await revokedState(held.familyId)).toEqual([
      { revoked: true, revoked_reason: 'client_access_revoked' },
    ]);
    const ended = await send('DELETE', `${base}/sessions/${signedIn.id}`, editor.token);
    expect(ended.statusCode, ended.body).toBe(204);
    expect(await eventsOf(CLIENT_SESSION_ENDED)).toEqual([
      expect.objectContaining({ data: { sid: signedIn.id, reason: 'admin' } }),
    ]);

    // A client of another realm is not found under this one.
    const host = `other-${randomUUID().slice(0, 8)}.example.com`;
    const { realm: other } = await app().repositories.realms.createWithPrimaryHost(
      { name: `other-${randomUUID()}`, issuer: `https://${host}`, enabled: true },
      host
    );
    const foreign = await app().repositories.oauthClients.create({
      realmId: other.id,
      clientId: `foreign-${randomUUID()}`,
      name: 'Foreign',
      redirectUris: ['https://foreign.example.com/callback'],
      grantTypes: ['authorization_code', 'refresh_token'],
      responseTypes: ['code'],
      scopes: ['openid'],
      tokenEndpointAuthMethod: 'none',
    } as Parameters<FastifyInstance['repositories']['oauthClients']['create']>[0]);
    const missing = await send(
      'GET',
      `/admin/v1-rc.0/realms/${realm.id}/clients/${foreign.id}/sessions`,
      editor.token
    );
    expect(missing.statusCode).toBe(404);
  });
});
