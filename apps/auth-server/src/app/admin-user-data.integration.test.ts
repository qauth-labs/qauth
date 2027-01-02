import { randomBytes, randomUUID } from 'node:crypto';

import { sessionTombstoneKey } from '@qauth-labs/fastify-plugin-sessions';
import {
  requireDockerOrSkip,
  testPrimaryCredential,
} from '@qauth-labs/shared-testing';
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
  registerPasswordAccount,
  resetE2eState,
  startE2eInfrastructure,
} from '../testing/e2e-harness';
import { API_FAMILY_AUDIENCES } from './api-conventions/families';

/**
 * AN ACCOUNT'S SESSIONS, CONSENTS, LINKED ACCOUNTS AND EXPORT IN THE ADMIN
 * API (#699; ADR-020 §3, ADR-019 Decision 3), against a real Postgres and
 * Redis, on the admin listener, one case per acceptance criterion:
 *
 * 1. Ending a session ends it and sends its clients a back-channel logout.
 * 2. "Revoke all" needs `qauth:admin:security`; a single revoke needs
 *    `qauth:admin:write`.
 * 3. The export holds no password hash, one-time password secret or key.
 * 4. Another realm's account answers 404.
 *
 * Besides: the lists name each client by the display rules, a consent's
 * revocation ends the client's refresh tokens for the account, and the
 * linked accounts are the upstream and wallet ones alone.
 *
 * Approvals are given by calling the approval engine with the test factor,
 * as the approval page will.
 *
 * Locally the suite skips when no Docker daemon is reachable; on CI it fails
 * (`requireDockerOrSkip`).
 */

const ADMIN = API_FAMILY_AUDIENCES.admin;
const READ_SCOPES = 'qauth:admin:read';
const WRITE_SCOPES = 'qauth:admin:read qauth:admin:write';
const SECURITY_SCOPES = 'qauth:admin:read qauth:admin:security';
const STEP_MS = 30_000;

const SESSION_REVOKED = 'urn:qauth:event:user.session_revoked:v1-rc.0';
const CLIENT_SESSION_ENDED =
  'urn:qauth:event:user.client_session_ended:v1-rc.0';
const CONSENT_REVOKED = 'urn:qauth:event:consent.revoked:v1-rc.0';

/** A passkey's `credential_data`, as an enrolment stores it. */
function passkeyData(handle: string): Record<string, unknown> {
  return {
    public_key: `pQECAyYgASFYIK_${randomBytes(12).toString('base64url')}`,
    algorithm: -7,
    sign_count: 0,
    transports: ['internal'],
    backup_eligible: true,
    backed_up: true,
    aaguid: '00000000-0000-0000-0000-000000000000',
    rp_id: 'auth.example.com',
    user_handle: handle,
    nickname: null,
    created_at: Date.now(),
    last_used_at: null,
    sign_counter_regressed_at: null,
  };
}

/** Every string a value holds, however deep. */
function stringsOf(value: unknown): string[] {
  if (typeof value === 'string') return [value];
  if (Array.isArray(value)) return value.flatMap(stringsOf);
  if (value !== null && typeof value === 'object')
    return Object.values(value).flatMap(stringsOf);
  return [];
}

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
  delete process.env['AUTHORITY_TREE_ENABLED'];
});

interface EventRow {
  type: string;
  actor_id: string | null;
  client_id: string | null;
  data: Record<string, unknown>;
}

describe('an account’s sessions, consents, linked accounts and export (#699, real containers)', () => {
  let booted: BootedAuthServer | undefined;
  let test: TestApprovalFactor;

  beforeAll(async () => {
    if (!dockerUp || !infra || !jwt) return;
    booted = await bootAuthServer(
      {
        ...baseEnvironment(infra, jwt),
        ...ADMIN_LISTENER_ENVIRONMENT,
        // On, a person's own sign-out spares their agents, and an admin's must not (#1726).
        AUTHORITY_TREE_ENABLED: 'true',
      },
      // The server's own operation registry and admin routes.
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

  async function defaultRealm(): Promise<{ id: string; issuer: string }> {
    const realm = await app().repositories.realms.findByName(E2E_REALM_NAME);
    if (!realm?.issuer) throw new Error('default realm missing');
    return { id: realm.id, issuer: realm.issuer };
  }

  type Admin = Awaited<ReturnType<typeof adminWith>>;

  /** An admin of the default realm with `role` on it: its token and its account as an approver. */
  async function adminWith(
    role: 'viewer' | 'editor' | 'security-admin',
    scope: string
  ) {
    const realm = await defaultRealm();
    const userId = (
      await app().repositories.users.create(
        { realmId: realm.id },
        testPrimaryCredential()
      )
    ).id;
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
    return {
      userId,
      token,
      approver: { realmId: realm.id, accountId: userId },
    };
  }

  const accountPath = (realmId: string, userId: string) =>
    `/admin/v1-rc.0/realms/${realmId}/users/${userId}`;

  /** A call with `token` under the `DPoP` scheme and a fresh proof of its key (#520). */
  async function send(
    method: 'GET' | 'POST' | 'DELETE',
    url: string,
    token: string,
    payload?: unknown,
    headers: Record<string, string> = {}
  ): Promise<LightMyRequestResponse> {
    const proofUrl = url.split('?')[0] as string;
    return admin().inject({
      method,
      url,
      headers: {
        ...(await adminCallHeaders(token, method, proofUrl)),
        ...headers,
      },
      ...(payload === undefined
        ? {}
        : { payload: payload as Record<string, unknown> }),
    });
  }

  /** File an approval of `operation` as `requester` and give it the requester's own approval. */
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
        reason:
          'The person reported a stolen laptop on a call to the help desk, ticket OPS-699.',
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
    const { challenge } = await engine.startApproval(
      app(),
      test.factor,
      decision
    );
    const done = await engine.completeApproval(app(), test.factor, {
      ...decision,
      response: test.answer(challenge, requester.approver),
    });
    expect(done.status).toBe('approved');
    return approvalId;
  }

  // ── Seeding ────────────────────────────────────────────────────────────

  /** A verified password account of the default realm. */
  async function passwordAccount(): Promise<string> {
    return registerPasswordAccount(
      app(),
      `person-${randomUUID().slice(0, 8)}@example.com`
    );
  }

  /** A public authorization-code client of the realm, with a back-channel logout URI. */
  async function client(realmId: string, name = 'Reports', isAgent = false) {
    return app().repositories.oauthClients.create({
      realmId,
      isAgent,
      clientId: `app-${randomUUID()}`,
      // A public client: the column is required, and nothing reads it.
      clientSecretHash: 'unused-public-client',
      name,
      redirectUris: ['https://reports.example.com/callback'],
      grantTypes: ['authorization_code', 'refresh_token'],
      responseTypes: ['code'],
      scopes: ['openid', 'profile'],
      tokenEndpointAuthMethod: 'none',
      backchannelLogoutUri: 'https://reports.example.com/backchannel',
      enabled: true,
    } as Parameters<
      FastifyInstance['repositories']['oauthClients']['create']
    >[0]);
  }

  /** A live browser session of `userId` that signed them in to each of `clients`. */
  async function session(
    realmId: string,
    userId: string,
    clients: readonly string[]
  ) {
    const row = await app().repositories.sessions.create({
      realmId,
      userId,
      authTime: Date.now() - 1_000,
      amr: ['pwd'],
      assuranceLevel: null,
      ipAddress: '192.0.2.44',
      userAgent: 'Mozilla/5.0 (Test)',
      expiresAt: Date.now() + 3_600_000,
    });
    for (const id of clients) {
      await app().db.transaction(async (tx) => {
        expect(
          await app().repositories.sessions.recordClient(
            realmId,
            row.id,
            id,
            tx
          )
        ).toBe(true);
      });
    }
    return row;
  }

  /**
   * A live refresh token of `userId` for `oauthClientId`, in a family of its own:
   * of an Authority Tree when `treeId` names one.
   */
  async function family(
    userId: string,
    oauthClientId: string,
    authTime: number | null = null,
    treeId: string | null = null
  ) {
    const value = randomBytes(32).toString('hex');
    const row = await app().repositories.refreshTokens.create({
      userId,
      oauthClientId,
      tokenHash: app().jwtUtils.hashRefreshToken(value),
      scopes: ['openid', 'profile'],
      familyCreatedAt: Date.now(),
      familySessionExpiresAt: null,
      consentBasis: 'user' as const,
      authTime,
      amr: null,
      upstream: null,
      treeId,
      grantedAud: treeId === null ? null : ['https://api.example.com'],
      expiresAt: Date.now() + 3_600_000,
    } as Parameters<
      FastifyInstance['repositories']['refreshTokens']['create']
    >[0]);
    return row.familyId;
  }

  async function consent(
    realmId: string,
    userId: string,
    oauthClientId: string
  ) {
    return app().repositories.oauthConsents.create({
      userId,
      oauthClientId,
      realmId,
      scopes: ['openid', 'profile'],
    });
  }

  async function bindPasskey(realmId: string, userId: string): Promise<void> {
    await app().repositories.userCredentials.create({
      userId,
      realmId,
      providerType: 'webauthn',
      externalSub: randomBytes(16).toString('base64url'),
      credentialData: passkeyData(randomBytes(16).toString('base64url')),
    });
  }

  /** Bind an authenticator app as a set-up stores it: a secret sealed by the signer. */
  async function bindTotp(realmId: string, userId: string): Promise<void> {
    const { totpSecretContext } = await import('./helpers/totp-sign-in');
    const sealed = await app().signer.encrypt('api', {
      realmId,
      plaintext: new Uint8Array(randomBytes(20)),
      context: totpSecretContext(realmId, userId),
    });
    const bound = await app().repositories.userCredentials.upsertTotp({
      realmId,
      userId,
      credentialData: {
        secret: sealed,
        last_step: Math.floor(Date.now() / STEP_MS) - 2,
      },
      at: Date.now(),
    });
    expect(bound).toBeDefined();
  }

  async function bindUpstream(
    realmId: string,
    userId: string
  ): Promise<string> {
    const row = await app().repositories.userCredentials.create({
      userId,
      realmId,
      providerType: 'oidc_acme',
      externalSub: `upstream-${randomUUID()}`,
      credentialData: {
        kind: 'upstream',
        iss: 'https://idp.acme.example',
        verified: true,
      },
    });
    return row.id;
  }

  async function bindWallet(realmId: string, userId: string): Promise<string> {
    const row = await app().repositories.userCredentials.create({
      userId,
      realmId,
      providerType: 'wallet',
      externalSub: `did:example:${randomUUID()}`,
      credentialData: {
        credential_format: 'dc+sd-jwt',
        credential_type: 'https://credentials.example.com/identity',
        issuer: 'https://issuer.example.com',
        wallet_binding: `binding-${randomUUID()}`,
        subject_resolution: 'asserted',
        enrolled_at: 1,
      },
    });
    return row.id;
  }

  async function recoveryCodeHashes(
    realmId: string,
    userId: string
  ): Promise<string[]> {
    const codeHashes = Array.from(
      { length: 10 },
      (_, i) => `hash-${i}-${randomUUID()}`
    );
    await app().repositories.userRecoveryCodes.replaceSet({
      realmId,
      userId,
      codeHashes,
      createdAt: Date.now(),
    });
    return codeHashes;
  }

  // ── Reading ────────────────────────────────────────────────────────────

  async function eventsOf(
    realmId: string,
    userId: string,
    types: string[]
  ): Promise<EventRow[]> {
    const { rows } = await app().dbPool.query<EventRow>(
      `SELECT type, actor_id, client_id, data FROM events
        WHERE realm_id = $1 AND subject_id = $2 AND type = ANY($3::text[])
        ORDER BY seq`,
      [realmId, userId, types]
    );
    return rows;
  }

  async function sessionRow(sid: string) {
    const { rows } = await app().dbPool.query<{
      revoked_at: string | null;
      revoked_reason: string | null;
    }>('SELECT revoked_at, revoked_reason FROM sessions WHERE id = $1', [sid]);
    return rows[0];
  }

  async function familyState(familyId: string) {
    const { rows } = await app().dbPool.query<{
      revoked: boolean;
      revoked_reason: string | null;
    }>(
      'SELECT revoked, revoked_reason FROM refresh_tokens WHERE family_id = $1',
      [familyId]
    );
    return rows;
  }

  /** Wait until the session cache holds a tombstone over `sid`: it is written after the commit. */
  async function tombstoned(realmId: string, sid: string): Promise<boolean> {
    const deadline = Date.now() + 5_000;
    for (;;) {
      if ((await app().redis.get(sessionTombstoneKey(realmId, sid))) !== null)
        return true;
      if (Date.now() > deadline) return false;
      await new Promise((resolve) => setTimeout(resolve, 25));
    }
  }

  // ── Criterion 1 ────────────────────────────────────────────────────────

  it('ends one session: its row, its sign-in’s refresh tokens and its clients’ back-channel logout, leaving the others', async () => {
    const realm = await defaultRealm();
    const userId = await passwordAccount();
    const reports = await client(realm.id);
    const mail = await client(realm.id, 'Mail');
    const ended = await session(realm.id, userId, [reports.id, mail.id]);
    const kept = await session(realm.id, userId, [mail.id]);
    const ofEnded = await family(userId, reports.id, ended.authTime);
    const ofKept = await family(userId, mail.id, kept.authTime + 1);
    // The person's own end would leave their agent's tree alone; an admin's does not (#1726).
    const agent = await client(realm.id, 'Agent', true);
    const ofAgent = await family(
      userId,
      agent.id,
      ended.authTime,
      randomUUID()
    );
    const editor = await adminWith('editor', WRITE_SCOPES);
    const base = accountPath(realm.id, userId);

    const listed = await send('GET', `${base}/sessions`, editor.token);
    expect(listed.statusCode, listed.body).toBe(200);
    expect(listed.headers['cache-control']).toBe('no-store');
    const items = listed.json<{
      items: { sessionId: string; clients: unknown[] }[];
    }>().items;
    expect(items.map((item) => item.sessionId).sort()).toEqual(
      [ended.id, kept.id].sort()
    );
    // Each client named by the display rules: what the server verified first.
    expect(items.find((item) => item.sessionId === ended.id)?.clients).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          client_id: reports.clientId,
          kind: 'unverified',
          declaredName: 'Reports',
        }),
      ])
    );

    const done = await send(
      'DELETE',
      `${base}/sessions/${ended.id}`,
      editor.token
    );
    expect(done.statusCode, done.body).toBe(204);

    expect(await sessionRow(ended.id)).toMatchObject({
      revoked_reason: 'admin',
    });
    expect((await sessionRow(ended.id))?.revoked_at).not.toBeNull();
    expect(await sessionRow(kept.id)).toMatchObject({ revoked_at: null });
    for (const gone of [ofEnded, ofAgent]) {
      expect(await familyState(gone)).toEqual([
        { revoked: true, revoked_reason: 'session_ended' },
      ]);
    }
    expect(await familyState(ofKept)).toEqual([
      { revoked: false, revoked_reason: null },
    ]);
    // A logout token queued for each client the session signed in to.
    const notices = await eventsOf(realm.id, userId, [CLIENT_SESSION_ENDED]);
    expect(notices.map((row) => row.client_id).sort()).toEqual(
      [reports.clientId, mail.clientId].sort()
    );
    for (const notice of notices)
      expect(notice.data).toEqual({ sid: ended.id, reason: 'admin' });
    expect(await eventsOf(realm.id, userId, [SESSION_REVOKED])).toEqual([
      expect.objectContaining({
        actor_id: editor.userId,
        data: { sid: ended.id, reason: 'admin_revoked' },
      }),
    ]);
    // No node serves the ended session from its cache.
    expect(await tombstoned(realm.id, ended.id)).toBe(true);

    const after = await send('GET', `${base}/sessions`, editor.token);
    expect(after.json<{ items: { sessionId: string }[] }>().items).toEqual([
      expect.objectContaining({ sessionId: kept.id }),
    ]);
    // Ended already: not found.
    const again = await send(
      'DELETE',
      `${base}/sessions/${ended.id}`,
      editor.token
    );
    expect(again.statusCode).toBe(404);
  });

  // ── Criterion 2 ────────────────────────────────────────────────────────

  it('ends one session with qauth:admin:write, refuses a reader, and refuses qauth:admin:write the sign-out everywhere', async () => {
    const realm = await defaultRealm();
    const userId = await passwordAccount();
    const one = await session(realm.id, userId, []);
    const other = await session(realm.id, userId, []);
    const base = accountPath(realm.id, userId);

    const reader = await adminWith('security-admin', READ_SCOPES);
    const unread = await send(
      'DELETE',
      `${base}/sessions/${one.id}`,
      reader.token
    );
    expect(unread.statusCode, unread.body).toBe(403);
    expect(unread.headers['www-authenticate']).toContain('qauth:admin:write');
    expect(await sessionRow(one.id)).toMatchObject({ revoked_at: null });

    // A security admin's role holds every permission; its token's scopes stop at write.
    const writer = await adminWith('security-admin', WRITE_SCOPES);
    const single = await send(
      'DELETE',
      `${base}/sessions/${one.id}`,
      writer.token
    );
    expect(single.statusCode, single.body).toBe(204);

    const account = await send('GET', base, writer.token);
    const etag = String(account.headers['etag']);
    const refused = await send(
      'POST',
      `${base}/sessions/revoke-all`,
      writer.token,
      {},
      { 'if-match': etag }
    );
    expect(refused.statusCode, refused.body).toBe(403);
    expect(refused.headers['www-authenticate']).toContain(
      'error="insufficient_scope"'
    );
    expect(refused.headers['www-authenticate']).toContain(
      'qauth:admin:security'
    );
    expect(await sessionRow(other.id)).toMatchObject({ revoked_at: null });
  });

  it('refuses with 409 a write that ends an admin’s session or consent: an admin is signed out by the security operation', async () => {
    const realm = await defaultRealm();
    const target = await adminWith('viewer', READ_SCOPES);
    const live = await session(realm.id, target.userId, []);
    const reports = await client(realm.id);
    const granted = await consent(realm.id, target.userId, reports.id);
    const writer = await adminWith('security-admin', WRITE_SCOPES);
    const base = accountPath(realm.id, target.userId);

    const ended = await send(
      'DELETE',
      `${base}/sessions/${live.id}`,
      writer.token
    );
    expect(ended.statusCode, ended.body).toBe(409);
    expect(await sessionRow(live.id)).toMatchObject({ revoked_at: null });
    const revoked = await send(
      'DELETE',
      `${base}/consents/${granted.id}`,
      writer.token
    );
    expect(revoked.statusCode, revoked.body).toBe(409);
    const listed = await send('GET', `${base}/consents`, writer.token);
    expect(
      listed.json<{ items: { id: string }[] }>().items.map((item) => item.id)
    ).toEqual([granted.id]);
  });

  it('signs an account out everywhere with qauth:admin:security once approved, against the account’s version', async () => {
    const realm = await defaultRealm();
    const userId = await passwordAccount();
    const reports = await client(realm.id);
    const first = await session(realm.id, userId, [reports.id]);
    const second = await session(realm.id, userId, []);
    const held = await family(userId, reports.id);
    const agent = await client(realm.id, 'Agent', true);
    const ofAgent = await family(userId, agent.id, null, randomUUID());
    const securityAdmin = await adminWith('security-admin', SECURITY_SCOPES);
    const base = accountPath(realm.id, userId);
    const path = `${base}/sessions/revoke-all`;

    // Without the account's version, and without an approval, it does not run.
    const unconditional = await send('POST', path, securityAdmin.token, {});
    expect(unconditional.statusCode).toBe(428);
    const etag = String(
      (await send('GET', base, securityAdmin.token)).headers['etag']
    );
    const unapproved = await send(
      'POST',
      path,
      securityAdmin.token,
      {},
      { 'if-match': etag }
    );
    expect(unapproved.statusCode).toBe(403);
    expect(unapproved.json()).toMatchObject({ code: 'approval_required' });
    expect(await familyState(held)).toEqual([
      { revoked: false, revoked_reason: null },
    ]);

    const approvalId = await fileAndApprove(
      realm.id,
      securityAdmin,
      'users.sessions.revokeAll',
      { userId },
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
    expect(done.json()).toEqual({ endedSessions: 2 });

    for (const sid of [first.id, second.id]) {
      expect(await sessionRow(sid)).toMatchObject({ revoked_reason: 'admin' });
      expect(await tombstoned(realm.id, sid)).toBe(true);
    }
    for (const gone of [held, ofAgent]) {
      expect(await familyState(gone)).toEqual([
        { revoked: true, revoked_reason: 'admin_signed_out' },
      ]);
    }
    expect(await eventsOf(realm.id, userId, [CLIENT_SESSION_ENDED])).toEqual([
      expect.objectContaining({
        client_id: reports.clientId,
        data: { sid: first.id, reason: 'admin' },
      }),
    ]);
    const revoked = await eventsOf(realm.id, userId, [SESSION_REVOKED]);
    expect(revoked.map((row) => row.data['sid']).sort()).toEqual(
      [first.id, second.id].sort()
    );
    for (const row of revoked) {
      expect(row).toMatchObject({
        actor_id: securityAdmin.userId,
        data: { reason: 'admin_signed_out' },
      });
    }
    // The account stays enabled: the person signs in again.
    const account = await send('GET', base, securityAdmin.token);
    expect(account.json()).toMatchObject({ enabled: true });
  });

  it('ends what a session opened while it was being ended everywhere', async () => {
    const realm = await defaultRealm();
    const userId = await passwordAccount();
    const reports = await client(realm.id);
    await session(realm.id, userId, []);
    const securityAdmin = await adminWith('security-admin', SECURITY_SCOPES);
    const base = accountPath(realm.id, userId);
    const etag = String(
      (await send('GET', base, securityAdmin.token)).headers['etag']
    );
    const approvalId = await fileAndApprove(
      realm.id,
      securityAdmin,
      'users.sessions.revokeAll',
      { userId },
      {}
    );
    const { sessions } = app().repositories;
    const revoke = sessions.revokeForUser.bind(sessions);
    let late = '';
    const spy = vi
      .spyOn(sessions, 'revokeForUser')
      .mockImplementationOnce(async (...args) => {
        late = await family(userId, reports.id);
        return revoke(...args);
      });
    try {
      const done = await send(
        'POST',
        `${base}/sessions/revoke-all`,
        securityAdmin.token,
        {},
        { 'if-match': etag, 'qauth-approval': approvalId }
      );
      expect(done.statusCode, done.body).toBe(200);
    } finally {
      spy.mockRestore();
    }
    await expect
      .poll(() => familyState(late), { timeout: 5_000 })
      .toEqual([{ revoked: true, revoked_reason: 'admin_signed_out' }]);
  });

  // ── Criterion 3 ────────────────────────────────────────────────────────

  it('exports the account, its consents and linked accounts, and no password hash, one-time password secret or key', async () => {
    const realm = await defaultRealm();
    const userId = await passwordAccount();
    await bindPasskey(realm.id, userId);
    await bindTotp(realm.id, userId);
    const upstream = await bindUpstream(realm.id, userId);
    const wallet = await bindWallet(realm.id, userId);
    const codeHashes = await recoveryCodeHashes(realm.id, userId);
    const reports = await client(realm.id);
    const given = await consent(realm.id, userId, reports.id);
    const reader = await adminWith('viewer', READ_SCOPES);

    const exported = await send(
      'GET',
      `${accountPath(realm.id, userId)}/export`,
      reader.token
    );
    expect(exported.statusCode, exported.body).toBe(200);
    expect(exported.headers['cache-control']).toBe('no-store');
    expect(exported.json()).toMatchObject({
      format: 'qauth-user-export/1-rc.0',
      realmId: realm.id,
      account: {
        id: userId,
        enabled: true,
        recoveryCodes: { unused: 10 },
      },
      consents: [
        expect.objectContaining({
          id: given.id,
          client: expect.objectContaining({ client_id: reports.clientId }),
          scopes: ['openid', 'profile'],
        }),
      ],
      linkedAccounts: expect.arrayContaining([
        expect.objectContaining({
          id: upstream,
          kind: 'upstream',
          provider: 'oidc_acme',
        }),
        expect.objectContaining({
          id: wallet,
          kind: 'wallet',
          provider: 'wallet',
        }),
      ]),
    });
    const types = exported
      .json<{ account: { credentials: { type: string }[] } }>()
      .account.credentials.map((credential) => credential.type);
    expect(types).toEqual(
      expect.arrayContaining([
        'password',
        'webauthn',
        'totp',
        'oidc_acme',
        'wallet',
      ])
    );

    // Not one value a credential stores, nor a recovery code's hash.
    const { rows } = await app().dbPool.query<{
      provider_type: string;
      credential_data: Record<string, unknown>;
    }>(
      'SELECT provider_type, credential_data FROM user_credentials WHERE user_id = $1',
      [userId]
    );
    const stored = (type: string, member: string) =>
      rows
        .filter((row) => row.provider_type === type)
        .flatMap((row) => stringsOf(row.credential_data[member]));
    const secrets = [
      ...stored('password', 'password_hash'),
      ...stored('totp', 'secret'),
      ...stored('webauthn', 'public_key'),
      ...stored('webauthn', 'user_handle'),
      ...stored('wallet', 'wallet_binding'),
      ...codeHashes,
    ].filter((value) => value.length >= 8);
    expect(secrets.length).toBeGreaterThanOrEqual(15);
    expect(secrets.some((value) => value.startsWith('$argon2'))).toBe(true);
    for (const secret of secrets) expect(exported.body).not.toContain(secret);
    expect(exported.body).not.toMatch(
      /"(credentialData|credential_data|password_?hash|secret|public_?key|private_?key|codeHashes)"/i
    );
  });

  // ── Criterion 4 ────────────────────────────────────────────────────────

  it('answers 404 for another realm’s account on every operation, and changes nothing', async () => {
    const realm = await defaultRealm();
    const host = `other-${randomUUID().slice(0, 8)}.example.com`;
    const { realm: other } =
      await app().repositories.realms.createWithPrimaryHost(
        {
          name: `other-${randomUUID()}`,
          issuer: `https://${host}`,
          enabled: true,
        },
        host
      );
    const foreignUser = (
      await app().repositories.users.create(
        { realmId: other.id },
        testPrimaryCredential()
      )
    ).id;
    const foreignClient = await client(other.id, 'Foreign');
    const foreignSession = await session(other.id, foreignUser, [
      foreignClient.id,
    ]);
    const foreignConsent = await consent(
      other.id,
      foreignUser,
      foreignClient.id
    );
    const editor = await adminWith('editor', WRITE_SCOPES);
    const base = accountPath(realm.id, foreignUser);

    for (const [method, url] of [
      ['GET', `${base}/sessions`],
      ['DELETE', `${base}/sessions/${foreignSession.id}`],
      ['GET', `${base}/consents`],
      ['DELETE', `${base}/consents/${foreignConsent.id}`],
      ['GET', `${base}/linked-accounts`],
      ['GET', `${base}/export`],
    ] as const) {
      const response = await send(method, url, editor.token);
      expect(response.statusCode, `${method} ${url}: ${response.body}`).toBe(
        404
      );
    }
    // The sign-out everywhere, with the permission it needs: not found before any approval.
    const security = await adminWith('security-admin', SECURITY_SCOPES);
    const signOut = await send(
      'POST',
      `${base}/sessions/revoke-all`,
      security.token,
      {},
      { 'if-match': '"any"' }
    );
    expect(signOut.statusCode, signOut.body).toBe(404);
    // A session and a consent of another account of this realm are not found either.
    const ownUser = await passwordAccount();
    const ownBase = accountPath(realm.id, ownUser);
    expect(
      (
        await send(
          'DELETE',
          `${ownBase}/sessions/${foreignSession.id}`,
          editor.token
        )
      ).statusCode
    ).toBe(404);
    expect(
      (
        await send(
          'DELETE',
          `${ownBase}/consents/${foreignConsent.id}`,
          editor.token
        )
      ).statusCode
    ).toBe(404);

    expect(await sessionRow(foreignSession.id)).toMatchObject({
      revoked_at: null,
    });
    const { rows } = await app().dbPool.query<{ revoked_at: string | null }>(
      'SELECT revoked_at FROM oauth_consents WHERE id = $1',
      [foreignConsent.id]
    );
    expect(rows).toEqual([{ revoked_at: null }]);
  });

  // ── Besides ────────────────────────────────────────────────────────────

  it('revokes one consent with its client’s refresh tokens for the account, the admin as its actor', async () => {
    const realm = await defaultRealm();
    const userId = await passwordAccount();
    const reports = await client(realm.id);
    const mail = await client(realm.id, 'Mail');
    const revoked = await consent(realm.id, userId, reports.id);
    const kept = await consent(realm.id, userId, mail.id);
    const ofReports = await family(userId, reports.id);
    const ofMail = await family(userId, mail.id);
    const editor = await adminWith('editor', WRITE_SCOPES);
    const base = accountPath(realm.id, userId);

    const listed = await send('GET', `${base}/consents`, editor.token);
    expect(listed.statusCode, listed.body).toBe(200);
    expect(
      listed
        .json<{ items: { id: string }[] }>()
        .items.map((item) => item.id)
        .sort()
    ).toEqual([revoked.id, kept.id].sort());

    const done = await send(
      'DELETE',
      `${base}/consents/${revoked.id}`,
      editor.token
    );
    expect(done.statusCode, done.body).toBe(204);
    expect(await familyState(ofReports)).toEqual([
      expect.objectContaining({ revoked: true }),
    ]);
    expect(await familyState(ofMail)).toEqual([
      { revoked: false, revoked_reason: null },
    ]);
    expect(await eventsOf(realm.id, userId, [CONSENT_REVOKED])).toEqual([
      expect.objectContaining({
        actor_id: editor.userId,
        data: { consentId: revoked.id, revokedRefreshCount: 1 },
      }),
    ]);
    const after = await send('GET', `${base}/consents`, editor.token);
    expect(
      after.json<{ items: { id: string }[] }>().items.map((item) => item.id)
    ).toEqual([kept.id]);
    // Revoked already: not found.
    expect(
      (await send('DELETE', `${base}/consents/${revoked.id}`, editor.token))
        .statusCode
    ).toBe(404);
  });

  it('names the admin in the end of an agent’s tree whose consent they revoke (#1736)', async () => {
    const realm = await defaultRealm();
    const userId = await passwordAccount();
    const agent = await client(realm.id, 'Agent', true);
    const granted = await consent(realm.id, userId, agent.id);
    const treeId = randomUUID();
    await app().repositories.agentTokenLedger.insert({
      jti: randomUUID(),
      treeId,
      nodeId: randomUUID(),
      realmId: realm.id,
      userId,
      kind: 'root',
      clientId: agent.clientId,
      scope: ['openid', 'profile'],
      aud: ['https://api.example.com'],
      depth: 0,
      issuedAt: Date.now(),
      expiresAt: Date.now() + 300_000,
    });
    await family(userId, agent.id, null, treeId);
    const editor = await adminWith('editor', WRITE_SCOPES);

    const done = await send(
      'DELETE',
      `${accountPath(realm.id, userId)}/consents/${granted.id}`,
      editor.token
    );

    expect(done.statusCode, done.body).toBe(204);
    const { rows } = await app().dbPool.query(
      'SELECT tree_id, whole_tree, ended_by, reason FROM agent_tree_ends'
    );
    expect(rows).toEqual([
      {
        tree_id: treeId,
        whole_tree: true,
        ended_by: `admin:${editor.userId}`,
        reason: 'consent_revoked',
      },
    ]);
    // A job tells of it, as an admin's doing and with no account named.
    const told = 'urn:qauth:event:agent.tree_revoked:v1-rc.0';
    await vi.waitFor(
      async () =>
        expect(await eventsOf(realm.id, userId, [told])).toEqual([
          expect.objectContaining({
            actor_id: null,
            data: { treeId, endedBy: 'admin', reason: 'consent_revoked' },
          }),
        ]),
      { timeout: 10_000, interval: 100 }
    );
  });

  it('lists the upstream and wallet accounts alone as linked, and a reader reads every list', async () => {
    const realm = await defaultRealm();
    const userId = await passwordAccount();
    await bindPasskey(realm.id, userId);
    const upstream = await bindUpstream(realm.id, userId);
    const wallet = await bindWallet(realm.id, userId);
    const reader = await adminWith('viewer', READ_SCOPES);
    const base = accountPath(realm.id, userId);

    const linked = await send('GET', `${base}/linked-accounts`, reader.token);
    expect(linked.statusCode, linked.body).toBe(200);
    const items = linked.json<{ items: { id: string; kind: string }[] }>()
      .items;
    expect(items.map((item) => item.id).sort()).toEqual(
      [upstream, wallet].sort()
    );
    for (const path of ['sessions', 'consents']) {
      const response = await send('GET', `${base}/${path}`, reader.token);
      expect(response.statusCode, `${path}: ${response.body}`).toBe(200);
    }
    // A reader ends nothing.
    const session1 = await session(realm.id, userId, []);
    expect(
      (await send('DELETE', `${base}/sessions/${session1.id}`, reader.token))
        .statusCode
    ).toBe(403);
  });
});
