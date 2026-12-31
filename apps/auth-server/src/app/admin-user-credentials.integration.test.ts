import { createHash, randomBytes, randomUUID } from 'node:crypto';

import type { EngineMail } from '@qauth-labs/fastify-plugin-email';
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
  provisionRealmKeys,
  registerPasswordAccount,
  resetE2eState,
  startE2eInfrastructure,
} from '../testing/e2e-harness';
import { ageAdminAccount } from '../testing/two-admin';
import { API_FAMILY_AUDIENCES } from './api-conventions/families';
import { ADMIN_SCOPE_LIST } from './helpers/admin-scopes';

/**
 * AN ADMIN SENDS OR COPIES A LINK, CHANGES AN ADDRESS AND REMOVES A
 * CREDENTIAL (#1323; ADR-019 Decision 7, ADR-020 §3), against a real Postgres
 * and Redis, on the admin listener:
 *
 * 1. A copied link is in its answer once, and in no later read, event, audit
 *    row or log line.
 * 2. A sent link goes to the account's contact address alone: the call names
 *    no address, and a body that tries is refused.
 * 3. `qauth:admin:write` alone copies no link, changes no address and removes
 *    no credential.
 * 4. Each operation tells the account by mail and records its event, with
 *    the admin as actor, and its audit row.
 * 5. Where the realm makes `users.passkeys.delete` mandatory, a passkey's
 *    removal waits for a second admin, and is refused without one.
 * 6. No operation links an upstream or wallet account: none is added, and the
 *    served document offers no way to.
 *
 * Approvals are given by calling the approval engine with the test factor,
 * as the approval page will. The audit log refuses `TRUNCATE`, so its rows
 * outlive `resetE2eState`: each test reads them by its own admins.
 *
 * Locally the suite skips when no Docker daemon is reachable; on CI it fails
 * (`requireDockerOrSkip`).
 */

const ADMIN = API_FAMILY_AUDIENCES.admin;
const ALL_ADMIN_SCOPES = ADMIN_SCOPE_LIST.join(' ');
const WRITE_SCOPES = 'qauth:admin:read qauth:admin:write';
const SECURITY_SCOPES = 'qauth:admin:read qauth:admin:security';
const MERGE_PATCH = 'application/merge-patch+json';

const SETUP_LINK_ISSUED = 'urn:qauth:event:user.setup_link_issued:v1-rc.0';
const IDENTIFIER_CHANGED = 'urn:qauth:event:user.identifier_changed:v1-rc.0';
const CREDENTIAL_REMOVED = 'urn:qauth:event:user.credential_removed:v1-rc.0';
const RECOVERY_CODES_REMOVED =
  'urn:qauth:event:user.recovery_codes_removed:v1-rc.0';
const UPSTREAM_UNLINKED = 'urn:qauth:event:user.upstream_unlinked:v1-rc.0';
const WALLET_UNLINKED = 'urn:qauth:event:user.wallet_unlinked:v1-rc.0';
const SESSION_REVOKED = 'urn:qauth:event:user.session_revoked:v1-rc.0';

/** A TOTP time step, in milliseconds. */
const STEP_MS = 30_000;

/** A wallet binding's `credential_data`, as a wallet link stores it. */
const WALLET_DATA = {
  credential_format: 'dc+sd-jwt',
  credential_type: 'https://credentials.example.com/identity',
  issuer: 'https://issuer.example.com',
  wallet_binding: 'binding',
  subject_resolution: 'asserted',
  enrolled_at: 1,
};

/** A passkey's `credential_data`, as an enrolment stores it. */
function passkeyData(handle: string): Record<string, unknown> {
  return {
    public_key: 'pQECAyYgASFYIK_voW-Xypst',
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

/** One engine mail the server sent, as the transport was handed it. */
interface SentMail {
  realmId: string;
  to: string;
  mail: EngineMail;
}

interface EventRow {
  type: string;
  actor_id: string | null;
  data: Record<string, unknown>;
}

interface AuditRow {
  operation_id: string;
  outcome: string;
}

interface AccountView {
  id: string;
  credentials: { id: string; type: string; identifier: string | null }[];
  invitation: {
    address: string | null;
    delivery: 'mail' | 'copy';
    usedAt: string | null;
  } | null;
  recoveryCodes?: { issuedAt: string; unused: number } | null;
}

describe('the admin API operations on a user’s credentials (#1323, real containers)', () => {
  let booted: BootedAuthServer | undefined;
  let test: TestApprovalFactor;
  const sent: SentMail[] = [];
  /** Every line the server logged, from `debug` up. */
  const logLines: string[] = [];

  beforeAll(async () => {
    if (!dockerUp || !infra || !jwt) return;
    booted = await bootAuthServer(
      { ...baseEnvironment(infra, jwt), ...ADMIN_LISTENER_ENVIRONMENT },
      {
        // The server's own operation registry and admin routes.
        adminListener: async () => ({}),
        logStream: { write: (line) => logLines.push(line) },
        logLevel: 'debug',
      }
    );
    // The admin listener holds the same mail sender as the app.
    const { emailService } = booted.app;
    const original = emailService.sendEngineMail.bind(emailService);
    emailService.sendEngineMail = async (
      realmId,
      to,
      mail: EngineMail,
      context
    ) => {
      sent.push({ realmId, to, mail });
      return original(realmId, to, mail, context);
    };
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
    sent.length = 0;
    logLines.length = 0;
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

  /** A realm of the test's own, with its keys, that the default realm's admins administer. */
  async function tenant(): Promise<string> {
    const name = `credentials-${randomUUID().slice(0, 8)}`;
    const host = `${name}.example.com`;
    const { realm } = await app().repositories.realms.createWithPrimaryHost(
      { name, issuer: `https://${host}`, enabled: true },
      host
    );
    await provisionRealmKeys(app(), name);
    return realm.id;
  }

  type Admin = Awaited<ReturnType<typeof adminWith>>;

  /**
   * An admin whose account lives in the default realm, with `role` on
   * `targetRealmId` (the default realm when absent): its token and its
   * account as an approver.
   */
  async function adminWith(
    role: 'viewer' | 'editor' | 'security-admin',
    scope: string,
    targetRealmId?: string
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
      targetRealmId: targetRealmId ?? realm.id,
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

  const realmPath = (realmId: string) => `/admin/v1-rc.0/realms/${realmId}`;
  const accountPath = (realmId: string, userId: string) =>
    `${realmPath(realmId)}/users/${userId}`;

  /** A call with `token` under the `DPoP` scheme and a fresh proof of its key (#520). */
  async function send(
    method: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE',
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
        : typeof payload === 'string'
          ? { payload }
          : { payload: payload as Record<string, unknown> }),
    });
  }

  /** The account as `users.get` answers it, and its `ETag`. */
  async function read(realmId: string, userId: string, by: Admin) {
    const response = await send('GET', accountPath(realmId, userId), by.token);
    expect(response.statusCode, response.body).toBe(200);
    return {
      response,
      account: response.json<AccountView>(),
      etag: String(response.headers['etag']),
    };
  }

  /** Give `approvalId` `approver`'s approval with the test factor, as the approval page will. */
  async function approve(realmId: string, approvalId: string, approver: Admin) {
    const engine = await import('./admin/approvals/engine');
    const decision = {
      realmId,
      approvalId,
      approver: approver.approver,
      sessionIssuedAtMs: Date.now(),
    };
    const { challenge } = await engine.startApproval(
      app(),
      test.factor,
      decision
    );
    return engine.completeApproval(app(), test.factor, {
      ...decision,
      response: test.answer(challenge, approver.approver),
    });
  }

  /** File an approval of `operation` as `requester`. */
  function file(
    realmId: string,
    requester: Admin,
    operation: string,
    params: Record<string, string>,
    body?: unknown
  ) {
    return send('POST', `${realmPath(realmId)}/approvals`, requester.token, {
      operation,
      params,
      ...(body === undefined ? {} : { body }),
      reason:
        'The person proved who they are on a call to the help desk, ticket OPS-1323.',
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
    const filed = await file(realmId, requester, operation, params, body);
    expect(filed.statusCode, filed.body).toBe(201);
    const approvalId = filed.json<{ id: string }>().id;
    expect((await approve(realmId, approvalId, requester)).status).toBe(
      'approved'
    );
    return approvalId;
  }

  /**
   * Run the security operation `operation` on `userId` as `by`: read the
   * account's version, file and approve against it, then call with both.
   */
  async function runApproved(
    realmId: string,
    userId: string,
    by: Admin,
    call: {
      readonly operation: string;
      readonly method: 'POST' | 'PUT' | 'DELETE';
      readonly path: string;
      readonly params?: Record<string, string>;
      readonly body?: unknown;
    }
  ): Promise<LightMyRequestResponse> {
    const { etag } = await read(realmId, userId, by);
    const approvalId = await fileAndApprove(
      realmId,
      by,
      call.operation,
      { userId, ...call.params },
      call.body
    );
    return send(call.method, call.path, by.token, call.body, {
      'if-match': etag,
      'qauth-approval': approvalId,
    });
  }

  /** Wait until the server has handed the transport a mail `match` accepts, and answer it. */
  async function mailMatching(
    match: (mail: SentMail) => boolean
  ): Promise<SentMail> {
    const deadline = Date.now() + 5_000;
    for (;;) {
      const found = sent.find(match);
      if (found !== undefined) return found;
      if (Date.now() > deadline) {
        throw new Error(
          `no such mail; sent: ${JSON.stringify(sent.map(({ to, mail }) => ({ to, template: mail.template })))}`
        );
      }
      await new Promise((resolve) => setTimeout(resolve, 25));
    }
  }

  /** Let any mail queued after a commit go out, so a test can say none other did. */
  const settle = () => new Promise((resolve) => setTimeout(resolve, 300));

  async function eventsOf(
    realmId: string,
    userId: string,
    types: string[]
  ): Promise<EventRow[]> {
    const { rows } = await app().dbPool.query<EventRow>(
      `SELECT type, actor_id, data FROM events
        WHERE realm_id = $1 AND subject_id = $2 AND type = ANY($3::text[])
        ORDER BY seq`,
      [realmId, userId, types]
    );
    return rows;
  }

  async function auditRowsBy(
    realmId: string,
    actorId: string
  ): Promise<AuditRow[]> {
    const { rows } = await app().dbPool.query<AuditRow>(
      `SELECT operation_id, outcome FROM admin_audit_log
        WHERE realm_id = $1 AND actor_id = $2 ORDER BY seq`,
      [realmId, actorId]
    );
    return rows;
  }

  async function credentialRows(userId: string) {
    const { rows } = await app().dbPool.query<{
      id: string;
      provider_type: string;
      external_sub: string;
      credential_data: Record<string, unknown>;
    }>(
      'SELECT id, provider_type, external_sub, credential_data FROM user_credentials WHERE user_id = $1 ORDER BY id',
      [userId]
    );
    return rows;
  }

  // ── Seeding ────────────────────────────────────────────────────────────

  /** A verified password account of the default realm: its id and address. */
  async function passwordAccount(): Promise<{ userId: string; email: string }> {
    const email = `person-${randomUUID().slice(0, 8)}@example.com`;
    return { userId: await registerPasswordAccount(app(), email), email };
  }

  async function bindPasskey(realmId: string, userId: string): Promise<string> {
    const handle = randomBytes(16).toString('base64url');
    const row = await app().repositories.userCredentials.create({
      userId,
      realmId,
      providerType: 'webauthn',
      externalSub: randomBytes(16).toString('base64url'),
      credentialData: passkeyData(handle),
    });
    return row.id;
  }

  /** Bind an authenticator app as a set-up stores it: a secret sealed by the signer. */
  async function bindTotp(realmId: string, userId: string): Promise<string> {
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
    const row = (await credentialRows(userId)).find(
      (c) => c.provider_type === 'totp'
    );
    if (row === undefined) throw new Error('no authenticator app was bound');
    return row.id;
  }

  /** A linked upstream identity of the account, as a link stores it. */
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

  /** A wallet binding of the account, as a wallet link stores it. */
  async function bindWallet(realmId: string, userId: string): Promise<string> {
    const row = await app().repositories.userCredentials.create({
      userId,
      realmId,
      providerType: 'wallet',
      externalSub: `did:example:${randomUUID()}`,
      credentialData: WALLET_DATA,
    });
    return row.id;
  }

  async function issueRecoveryCodes(
    realmId: string,
    userId: string
  ): Promise<void> {
    await app().repositories.userRecoveryCodes.replaceSet({
      realmId,
      userId,
      codeHashes: Array.from(
        { length: 10 },
        (_, i) => `hash-${i}-${randomUUID()}`
      ),
      createdAt: Date.now(),
    });
  }

  /** A live browser session of the account. */
  async function session(realmId: string, userId: string): Promise<string> {
    const row = await app().repositories.sessions.create({
      realmId,
      userId,
      authTime: Date.now() - 1_000,
      amr: ['pwd'],
      expiresAt: Date.now() + 3_600_000,
    });
    return row.id;
  }

  async function sessionsOf(userId: string) {
    const { rows } = await app().dbPool.query<{
      id: string;
      revoked_at: string | null;
      revoked_reason: string | null;
    }>(
      'SELECT id, revoked_at, revoked_reason FROM sessions WHERE user_id = $1',
      [userId]
    );
    return rows;
  }

  // ── Criterion 1 ────────────────────────────────────────────────────────

  it('answers a copied link once: no later read, event, audit row, mail or log line holds it, and the account is told', async () => {
    const realm = await defaultRealm();
    const { userId, email } = await passwordAccount();
    const securityAdmin = await adminWith('security-admin', SECURITY_SCOPES);
    const path = `${accountPath(realm.id, userId)}/links/copy`;
    const body = { expiresInMinutes: 15 };

    // Without an approval and its version, it does not run.
    const unconditional = await send('POST', path, securityAdmin.token, body);
    expect(unconditional.statusCode).toBe(428);
    const { etag } = await read(realm.id, userId, securityAdmin);
    const unapproved = await send('POST', path, securityAdmin.token, body, {
      'if-match': etag,
    });
    expect(unapproved.statusCode).toBe(403);
    expect(unapproved.json()).toMatchObject({ code: 'approval_required' });

    const approvalId = await fileAndApprove(
      realm.id,
      securityAdmin,
      'users.links.copy',
      { userId },
      body
    );
    const before = Date.now();
    const copied = await send('POST', path, securityAdmin.token, body, {
      'if-match': etag,
      'qauth-approval': approvalId,
    });
    expect(copied.statusCode, copied.body).toBe(200);
    expect(copied.headers['cache-control']).toBe('no-store');
    const answer = copied.json<{
      user: AccountView;
      link: { url: string; expiresAt: string };
    }>();
    expect(answer.user).toMatchObject({
      id: userId,
      invitation: { delivery: 'copy' },
    });
    const url = new URL(answer.link.url);
    expect(`${url.protocol}//${url.host}`).toBe(new URL(realm.issuer).origin);
    const token = [...url.searchParams.values()].find((value) =>
      /^[A-Za-z0-9_-]{43}$/.test(value)
    );
    if (token === undefined) throw new Error(`no pass in ${answer.link.url}`);
    // It lives the minutes the approved body asked for.
    const expiresAt = Date.parse(answer.link.expiresAt);
    expect(expiresAt).toBeGreaterThanOrEqual(before + 15 * 60_000 - 1_000);
    expect(expiresAt).toBeLessThanOrEqual(Date.now() + 15 * 60_000 + 1_000);

    // The database holds the SHA-256 of the token's bytes, never the token.
    const { rows: stored } = await app().dbPool.query<{
      hash: string;
      delivery: string;
      row: string;
    }>(
      `SELECT encode(token_hash, 'hex') AS hash, delivery, row_to_json(i)::text AS row
         FROM user_invitations i WHERE user_id = $1`,
      [userId]
    );
    expect(stored).toHaveLength(1);
    expect(stored[0]).toMatchObject({
      hash: createHash('sha256')
        .update(Buffer.from(token, 'base64url'))
        .digest('hex'),
      delivery: 'copy',
    });
    expect(stored[0]?.row).not.toContain(token);

    // The account is told at its contact address, with no link.
    const notice = await mailMatching(
      ({ mail }) =>
        mail.template === 'admin_account_change' &&
        mail.change === 'link_copied'
    );
    expect(notice).toMatchObject({ realmId: realm.id, to: email });
    await settle();
    expect(sent.some(({ mail }) => mail.template === 'account_link')).toBe(
      false
    );
    for (const mail of sent) expect(JSON.stringify(mail)).not.toContain(token);

    // A later read shows how the link went out, never the link.
    const { response: later, account } = await read(
      realm.id,
      userId,
      securityAdmin
    );
    expect(account.invitation).toMatchObject({
      address: null,
      delivery: 'copy',
      usedAt: null,
    });
    const approval = await send(
      'GET',
      `${realmPath(realm.id)}/approvals/${approvalId}`,
      securityAdmin.token
    );
    const listed = await send(
      'GET',
      `${realmPath(realm.id)}/users`,
      securityAdmin.token
    );
    for (const response of [later, approval, listed]) {
      expect(response.body).not.toContain(token);
      expect(JSON.stringify(response.headers)).not.toContain(token);
    }

    // The event names the kind and how it went out, and the admin.
    expect(await eventsOf(realm.id, userId, [SETUP_LINK_ISSUED])).toEqual([
      {
        type: SETUP_LINK_ISSUED,
        actor_id: securityAdmin.userId,
        data: { kind: 'reset', delivery: 'copy' },
      },
    ]);
    const { rows: events } = await app().dbPool.query<{ row: string }>(
      'SELECT row_to_json(e)::text AS row FROM events e WHERE realm_id = $1',
      [realm.id]
    );
    expect(events.length).toBeGreaterThan(0);
    for (const { row } of events) expect(row).not.toContain(token);

    const { rows: audit } = await app().dbPool.query<{
      row: string;
      outcome: string;
    }>(
      `SELECT row_to_json(a)::text AS row, outcome FROM admin_audit_log a
        WHERE realm_id = $1 AND actor_id = $2 AND operation_id = 'users.links.copy'`,
      [realm.id, securityAdmin.userId]
    );
    expect(audit.map(({ outcome }) => outcome)).toContain('succeeded');
    for (const { row } of audit) {
      expect(row).not.toContain(token);
      // The address is masked in the audit row.
      expect(row).not.toContain(email);
    }
    expect(logLines.length).toBeGreaterThan(0);
    for (const line of logLines) expect(line).not.toContain(token);
  });

  // ── Criterion 2 ────────────────────────────────────────────────────────

  it('sends a link to the stored contact address alone, and refuses a body that names an address', async () => {
    const realm = await defaultRealm();
    const { userId, email } = await passwordAccount();
    const editor = await adminWith('editor', WRITE_SCOPES);
    const path = `${accountPath(realm.id, userId)}/links/send`;
    const elsewhere = `elsewhere-${randomUUID().slice(0, 8)}@example.com`;

    // No member of any name takes an address.
    for (const body of [
      { email: elsewhere },
      { address: elsewhere },
      { to: elsewhere },
    ]) {
      const refused = await send('POST', path, editor.token, body);
      expect(refused.statusCode, JSON.stringify(body)).toBe(400);
    }
    await settle();
    expect(sent.filter(({ mail }) => mail.template === 'account_link')).toEqual(
      []
    );
    expect(await eventsOf(realm.id, userId, [SETUP_LINK_ISSUED])).toEqual([]);

    // A write scope sends it: no approval, no If-Match.
    const done = await send('POST', path, editor.token, {});
    expect(done.statusCode, done.body).toBe(200);
    expect(done.json<AccountView>().invitation).toMatchObject({
      delivery: 'mail',
    });
    const mail = await mailMatching(
      ({ mail }) => mail.template === 'account_link'
    );
    expect(mail).toMatchObject({ realmId: realm.id, to: email });
    const link = mail.mail as Extract<EngineMail, { template: 'account_link' }>;
    expect(link.kind).toBe('reset');
    expect(link.setupToken).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(done.body).not.toContain(link.setupToken);
    await settle();
    expect(
      sent.filter(({ mail }) => mail.template === 'account_link')
    ).toHaveLength(1);
    expect(sent.some(({ to }) => to === elsewhere)).toBe(false);

    const { rows: stored } = await app().dbPool.query<{
      hash: string;
      delivery: string;
    }>(
      "SELECT encode(token_hash, 'hex') AS hash, delivery FROM user_invitations WHERE user_id = $1",
      [userId]
    );
    expect(stored).toEqual([
      {
        hash: createHash('sha256')
          .update(Buffer.from(link.setupToken, 'base64url'))
          .digest('hex'),
        delivery: 'mail',
      },
    ]);
    expect(await eventsOf(realm.id, userId, [SETUP_LINK_ISSUED])).toEqual([
      {
        type: SETUP_LINK_ISSUED,
        actor_id: editor.userId,
        data: { kind: 'reset', delivery: 'mail' },
      },
    ]);
    expect(await auditRowsBy(realm.id, editor.userId)).toContainEqual({
      operation_id: 'users.links.send',
      outcome: 'succeeded',
    });
    for (const line of logLines) expect(line).not.toContain(link.setupToken);

    // An account with no password gets a set-up link at its invitation's address.
    const invited = `invited-${randomUUID().slice(0, 8)}@example.com`;
    const created = await send(
      'POST',
      `${realmPath(realm.id)}/users`,
      editor.token,
      {
        firstName: 'Invited',
        email: invited,
      }
    );
    expect(created.statusCode, created.body).toBe(201);
    const invitedId = created.json<{ id: string }>().id;
    sent.length = 0;
    const setup = await send(
      'POST',
      `${accountPath(realm.id, invitedId)}/links/send`,
      editor.token
    );
    expect(setup.statusCode, setup.body).toBe(200);
    const setupMail = await mailMatching(
      ({ mail }) => mail.template === 'account_link'
    );
    expect(setupMail).toMatchObject({ to: invited, mail: { kind: 'setup' } });

    // An account with no contact address has nowhere to send one.
    const passkeyOnly = (
      await app().repositories.users.create(
        { realmId: realm.id },
        {
          providerType: 'webauthn',
          externalSub: randomBytes(16).toString('base64url'),
          credentialData: passkeyData(randomBytes(16).toString('base64url')),
        }
      )
    ).id;
    const nowhere = await send(
      'POST',
      `${accountPath(realm.id, passkeyOnly)}/links/send`,
      editor.token
    );
    expect(nowhere.statusCode).toBe(409);
    expect(nowhere.json()).toMatchObject({ code: 'conflict' });

    // An address no mailbox proved is one a self-service reset would not
    // reach either: a password's unconfirmed address, and the invitation's
    // address of an account that already holds a credential. Nor is the
    // contact address a passkey-only person proved themselves (#690).
    const unproved = await passwordAccount();
    await app().dbPool.query(
      `UPDATE user_credentials
          SET credential_data = jsonb_set(credential_data, '{email_verified}', 'false')
        WHERE user_id = $1 AND provider_type = 'password'`,
      [unproved.userId]
    );
    await bindPasskey(realm.id, invitedId);
    await app().dbPool.query(
      `INSERT INTO user_attributes (user_id, source, attr_key, attr_value, verified, created_at, updated_at)
       VALUES ($1, 'self_reported', 'email', $2, true, $3, $3)`,
      [
        passkeyOnly,
        `proved-${randomUUID().slice(0, 8)}@example.com`,
        Date.now(),
      ]
    );
    sent.length = 0;
    for (const userId of [unproved.userId, invitedId, passkeyOnly]) {
      const refused = await send(
        'POST',
        `${accountPath(realm.id, userId)}/links/send`,
        editor.token
      );
      expect(refused.statusCode, refused.body).toBe(409);
      expect(refused.json()).toMatchObject({ code: 'conflict' });
    }
    await settle();
    expect(sent.filter(({ mail }) => mail.template === 'account_link')).toEqual(
      []
    );
  });

  // ── Criterion 3 ────────────────────────────────────────────────────────

  it('copies no link, changes no address and removes no credential with qauth:admin:write alone', async () => {
    const realm = await defaultRealm();
    const { userId } = await passwordAccount();
    const passkeyId = await bindPasskey(realm.id, userId);
    await bindTotp(realm.id, userId);
    await issueRecoveryCodes(realm.id, userId);
    const upstreamId = await bindUpstream(realm.id, userId);
    const editor = await adminWith('editor', WRITE_SCOPES);
    // A role that holds users.security, on a token without the security
    // scope: the scope alone refuses it, before any approval is asked for.
    const securityAdmin = await adminWith('security-admin', WRITE_SCOPES);
    const base = accountPath(realm.id, userId);
    const { etag } = await read(realm.id, userId, editor);
    const credentialsBefore = await credentialRows(userId);

    for (const [method, path, body] of [
      ['POST', `${base}/links/copy`, {}],
      [
        'PUT',
        `${base}/identifiers`,
        { email: `other-${randomUUID().slice(0, 8)}@example.com` },
      ],
      ['DELETE', `${base}/passkeys/${passkeyId}`, undefined],
      ['DELETE', `${base}/totp`, undefined],
      ['DELETE', `${base}/recovery-codes`, undefined],
      ['DELETE', `${base}/linked-accounts/${upstreamId}`, undefined],
    ] as const) {
      const refused = await send(method, path, editor.token, body, {
        'if-match': etag,
      });
      expect(refused.statusCode, `${method} ${path}`).toBe(403);
      expect(refused.json()).toMatchObject({ code: 'forbidden' });
      const scoped = await send(method, path, securityAdmin.token, body, {
        'if-match': etag,
      });
      expect(scoped.statusCode, `${method} ${path}`).toBe(403);
      expect(scoped.headers['www-authenticate']).toContain(
        'error="insufficient_scope"'
      );
      expect(scoped.headers['www-authenticate']).toContain(
        'qauth:admin:security'
      );
    }

    // Nothing changed, and nothing was mailed for it.
    expect(await credentialRows(userId)).toEqual(credentialsBefore);
    const { account, etag: after } = await read(realm.id, userId, editor);
    expect(after).toBe(etag);
    expect(account.recoveryCodes).toMatchObject({ unused: 10 });
    await settle();
    expect(
      sent.filter(({ mail }) =>
        [
          'account_link',
          'admin_account_change',
          'passkey_removed',
          'totp_removed',
        ].includes(mail.template)
      )
    ).toEqual([]);
    expect(
      await eventsOf(realm.id, userId, [
        SETUP_LINK_ISSUED,
        IDENTIFIER_CHANGED,
        CREDENTIAL_REMOVED,
        RECOVERY_CODES_REMOVED,
        UPSTREAM_UNLINKED,
      ])
    ).toEqual([]);
  });

  // ── Criterion 4: the address ───────────────────────────────────────────

  it('changes a password account’s address, unconfirmed, tells the old address, and refuses one another account uses', async () => {
    const realm = await defaultRealm();
    const { userId, email: old } = await passwordAccount();
    const { email: taken } = await passwordAccount();
    const securityAdmin = await adminWith('security-admin', SECURITY_SCOPES);
    const fresh = `renamed-${randomUUID().slice(0, 8)}@example.com`;
    // A wallet linked under the address follows it (#1853).
    await app().repositories.userCredentials.create({
      userId,
      realmId: realm.id,
      providerType: 'wallet',
      externalSub: old,
      credentialData: WALLET_DATA,
    });
    const walletAt = async () =>
      (await credentialRows(userId)).find((c) => c.provider_type === 'wallet')
        ?.external_sub;
    sent.length = 0;

    const changed = await runApproved(realm.id, userId, securityAdmin, {
      operation: 'users.identifiers.update',
      method: 'PUT',
      path: `${accountPath(realm.id, userId)}/identifiers`,
      body: { email: fresh },
    });
    expect(changed.statusCode, changed.body).toBe(200);
    expect(changed.json<AccountView>().credentials).toContainEqual(
      expect.objectContaining({ type: 'password', identifier: fresh })
    );
    const password = (await credentialRows(userId)).find(
      (c) => c.provider_type === 'password'
    );
    expect(password?.external_sub).toBe(fresh);
    expect(password?.credential_data['email_verified']).toBe(false);
    expect(await walletAt()).toBe(fresh);

    expect(await eventsOf(realm.id, userId, [IDENTIFIER_CHANGED])).toEqual([
      {
        type: IDENTIFIER_CHANGED,
        actor_id: securityAdmin.userId,
        data: { credentialId: password?.id },
      },
    ]);
    const notice = await mailMatching(
      ({ mail }) =>
        mail.template === 'admin_account_change' &&
        mail.change === 'identifier_changed'
    );
    expect(notice.to).toBe(old);
    await settle();
    expect(
      sent.filter(({ mail }) => mail.template === 'admin_account_change')
    ).toHaveLength(1);
    expect(await auditRowsBy(realm.id, securityAdmin.userId)).toContainEqual({
      operation_id: 'users.identifiers.update',
      outcome: 'succeeded',
    });

    // Another account's password address is refused, and nothing moves.
    const clash = await runApproved(realm.id, userId, securityAdmin, {
      operation: 'users.identifiers.update',
      method: 'PUT',
      path: `${accountPath(realm.id, userId)}/identifiers`,
      body: { email: taken },
    });
    expect(clash.statusCode, clash.body).toBe(409);
    expect(clash.json()).toMatchObject({ code: 'conflict' });
    expect(
      (await credentialRows(userId)).find((c) => c.provider_type === 'password')
    ).toMatchObject({ external_sub: fresh });
    expect(await walletAt()).toBe(fresh);
    expect(await eventsOf(realm.id, userId, [IDENTIFIER_CHANGED])).toHaveLength(
      1
    );
  });

  it('gives an account with no password a new contact address: a set-up link to the new one, a notice to the old one', async () => {
    const realm = await defaultRealm();
    const editor = await adminWith('editor', WRITE_SCOPES);
    const securityAdmin = await adminWith('security-admin', SECURITY_SCOPES);
    const old = `invited-${randomUUID().slice(0, 8)}@example.com`;
    const created = await send(
      'POST',
      `${realmPath(realm.id)}/users`,
      editor.token,
      {
        firstName: 'Moving',
        email: old,
      }
    );
    expect(created.statusCode, created.body).toBe(201);
    const userId = created.json<{ id: string }>().id;
    await mailMatching(({ mail }) => mail.template === 'invitation');
    sent.length = 0;
    const fresh = `moved-${randomUUID().slice(0, 8)}@example.com`;

    const changed = await runApproved(realm.id, userId, securityAdmin, {
      operation: 'users.identifiers.update',
      method: 'PUT',
      path: `${accountPath(realm.id, userId)}/identifiers`,
      body: { email: fresh },
    });
    expect(changed.statusCode, changed.body).toBe(200);
    expect(changed.json<AccountView>()).toMatchObject({
      credentials: [],
      invitation: { address: fresh, delivery: 'mail', usedAt: null },
    });

    const link = await mailMatching(
      ({ mail }) => mail.template === 'account_link'
    );
    expect(link).toMatchObject({ to: fresh, mail: { kind: 'setup' } });
    const notice = await mailMatching(
      ({ mail }) => mail.template === 'admin_account_change'
    );
    expect(notice).toMatchObject({
      to: old,
      mail: { change: 'identifier_changed' },
    });
    await settle();
    expect(sent).toHaveLength(2);

    expect(
      await eventsOf(realm.id, userId, [SETUP_LINK_ISSUED, IDENTIFIER_CHANGED])
    ).toEqual([
      {
        type: SETUP_LINK_ISSUED,
        actor_id: securityAdmin.userId,
        data: { kind: 'setup', delivery: 'mail' },
      },
      { type: IDENTIFIER_CHANGED, actor_id: securityAdmin.userId, data: {} },
    ]);
    const token = (
      link.mail as Extract<EngineMail, { template: 'account_link' }>
    ).setupToken;
    expect(changed.body).not.toContain(token);
    for (const line of logLines) expect(line).not.toContain(token);
  });

  // ── Criteria 4 and 6: the removals ─────────────────────────────────────

  it('removes a passkey, the authenticator app, the recovery codes, an upstream identity and a wallet: each ends the sessions, tells the account, records its event and links nothing', async () => {
    const realm = await defaultRealm();
    const { userId, email } = await passwordAccount();
    const passkeyId = await bindPasskey(realm.id, userId);
    const totpId = await bindTotp(realm.id, userId);
    await issueRecoveryCodes(realm.id, userId);
    const upstreamId = await bindUpstream(realm.id, userId);
    const walletId = await bindWallet(realm.id, userId);
    const sessionId = await session(realm.id, userId);
    const securityAdmin = await adminWith('security-admin', SECURITY_SCOPES);
    const base = accountPath(realm.id, userId);
    const passwordId = (await credentialRows(userId)).find(
      (c) => c.provider_type === 'password'
    )?.id as string;

    // Each removal ends the session it finds, whichever route serves it.
    const expectEnded = async (id: string) =>
      expect(await sessionsOf(userId)).toContainEqual(
        expect.objectContaining({ id, revoked_at: expect.anything() })
      );

    // users.get shows the recovery codes, never a code.
    const { account } = await read(realm.id, userId, securityAdmin);
    expect(account.recoveryCodes).toEqual({
      issuedAt: expect.any(String),
      unused: 10,
    });
    sent.length = 0;

    // The passkey: its sessions end with it.
    const passkey = await runApproved(realm.id, userId, securityAdmin, {
      operation: 'users.passkeys.delete',
      method: 'DELETE',
      path: `${base}/passkeys/${passkeyId}`,
      params: { credentialId: passkeyId },
    });
    expect(passkey.statusCode, passkey.body).toBe(200);
    expect(passkey.headers['cache-control']).toBe('no-store');
    expect(
      passkey.json<AccountView>().credentials.map(({ id }) => id)
    ).not.toContain(passkeyId);
    expect(await sessionsOf(userId)).toEqual([
      expect.objectContaining({ id: sessionId, revoked_at: expect.anything() }),
    ]);
    expect(await eventsOf(realm.id, userId, [SESSION_REVOKED])).toEqual([
      {
        type: SESSION_REVOKED,
        actor_id: securityAdmin.userId,
        data: expect.objectContaining({
          sid: sessionId,
          reason: 'credentials_removed',
        }),
      },
    ]);
    expect(
      await mailMatching(({ mail }) => mail.template === 'passkey_removed')
    ).toMatchObject({
      to: email,
      mail: { by: 'admin' },
    });

    // The authenticator app.
    const totpSession = await session(realm.id, userId);
    const totp = await runApproved(realm.id, userId, securityAdmin, {
      operation: 'users.totp.delete',
      method: 'DELETE',
      path: `${base}/totp`,
    });
    expect(totp.statusCode, totp.body).toBe(200);
    await expectEnded(totpSession);
    expect(
      await mailMatching(({ mail }) => mail.template === 'totp_removed')
    ).toMatchObject({
      to: email,
      mail: { by: 'admin' },
    });

    // The recovery codes, which a route of their own removes.
    const codesSession = await session(realm.id, userId);
    const codes = await runApproved(realm.id, userId, securityAdmin, {
      operation: 'users.recoveryCodes.delete',
      method: 'DELETE',
      path: `${base}/recovery-codes`,
    });
    expect(codes.statusCode, codes.body).toBe(200);
    await expectEnded(codesSession);
    expect(
      await mailMatching(
        ({ mail }) =>
          mail.template === 'admin_account_change' &&
          mail.change === 'recovery_codes_removed'
      )
    ).toMatchObject({ to: email });

    // The upstream identity, named by the provider's type when no provider is configured.
    const upstreamSession = await session(realm.id, userId);
    const upstream = await runApproved(realm.id, userId, securityAdmin, {
      operation: 'users.linkedAccounts.delete',
      method: 'DELETE',
      path: `${base}/linked-accounts/${upstreamId}`,
      params: { credentialId: upstreamId },
    });
    expect(upstream.statusCode, upstream.body).toBe(200);
    await expectEnded(upstreamSession);
    expect(
      await mailMatching(({ mail }) => mail.template === 'upstream_unlinked')
    ).toMatchObject({
      to: email,
      mail: { by: 'admin', providerName: expect.any(String) },
    });

    // The wallet binding.
    const walletSession = await session(realm.id, userId);
    const wallet = await runApproved(realm.id, userId, securityAdmin, {
      operation: 'users.linkedAccounts.delete',
      method: 'DELETE',
      path: `${base}/linked-accounts/${walletId}`,
      params: { credentialId: walletId },
    });
    expect(wallet.statusCode, wallet.body).toBe(200);
    await expectEnded(walletSession);
    expect(
      await mailMatching(
        ({ mail }) =>
          mail.template === 'admin_account_change' &&
          mail.change === 'wallet_unlinked'
      )
    ).toMatchObject({ to: email });

    // Each event names the admin as its actor.
    expect(
      await eventsOf(realm.id, userId, [
        CREDENTIAL_REMOVED,
        RECOVERY_CODES_REMOVED,
        UPSTREAM_UNLINKED,
        WALLET_UNLINKED,
      ])
    ).toEqual([
      {
        type: CREDENTIAL_REMOVED,
        actor_id: securityAdmin.userId,
        data: expect.objectContaining({
          type: 'passkey',
          credentialId: passkeyId,
        }),
      },
      {
        type: CREDENTIAL_REMOVED,
        actor_id: securityAdmin.userId,
        data: expect.objectContaining({ type: 'totp', credentialId: totpId }),
      },
      {
        type: RECOVERY_CODES_REMOVED,
        actor_id: securityAdmin.userId,
        data: {},
      },
      {
        type: UPSTREAM_UNLINKED,
        actor_id: securityAdmin.userId,
        data: { provider: 'oidc_acme', credentialId: upstreamId },
      },
      {
        type: WALLET_UNLINKED,
        actor_id: securityAdmin.userId,
        data: { credentialId: walletId },
      },
    ]);
    const succeeded = (await auditRowsBy(realm.id, securityAdmin.userId))
      .filter(({ outcome }) => outcome === 'succeeded')
      .map(({ operation_id }) => operation_id);
    expect(succeeded).toEqual(
      expect.arrayContaining([
        'users.passkeys.delete',
        'users.totp.delete',
        'users.recoveryCodes.delete',
        'users.linkedAccounts.delete',
      ])
    );
    expect(
      succeeded.filter((id) => id === 'users.linkedAccounts.delete')
    ).toHaveLength(2);

    // What is left is the password: no removal linked an account in its place.
    expect(
      (await credentialRows(userId)).map(({ id, provider_type }) => [
        id,
        provider_type,
      ])
    ).toEqual([[passwordId, 'password']]);
    const { account: after } = await read(realm.id, userId, securityAdmin);
    expect(after.recoveryCodes).toBeNull();
    expect(after.credentials.map(({ type }) => type)).toEqual(['password']);

    // A second removal of what is gone names nothing.
    const { etag } = await read(realm.id, userId, securityAdmin);
    const gone = await file(realm.id, securityAdmin, 'users.passkeys.delete', {
      userId,
      credentialId: passkeyId,
    });
    expect(gone.statusCode).toBe(404);
    const direct = await send(
      'DELETE',
      `${base}/passkeys/${passkeyId}`,
      securityAdmin.token,
      undefined,
      {
        'if-match': etag,
      }
    );
    expect(direct.statusCode).toBe(404);
  }, 60_000);

  it('records a change, and stops the sign-ins in progress, under the account id as stored, however the path spells it', async () => {
    const realm = await defaultRealm();
    const { userId } = await passwordAccount();
    const passkeyId = await bindPasskey(realm.id, userId);
    const securityAdmin = await adminWith('security-admin', SECURITY_SCOPES);
    const typed = userId.toUpperCase();
    expect(typed).not.toBe(userId);
    const removed = await runApproved(realm.id, typed, securityAdmin, {
      operation: 'users.passkeys.delete',
      method: 'DELETE',
      path: `${accountPath(realm.id, typed)}/passkeys/${passkeyId}`,
      params: { credentialId: passkeyId },
    });
    expect(removed.statusCode, removed.body).toBe(200);
    expect(await eventsOf(realm.id, userId, [CREDENTIAL_REMOVED])).toHaveLength(
      1
    );
    const { REDIS_KEYS } = await import('./constants/redis-keys');
    expect(
      await app().redis.get(REDIS_KEYS.PASSWORD_CHANGED(realm.id, userId))
    ).not.toBeNull();
  });

  it('ends a session stored while a removal commits, of a passkey and of the recovery codes', async () => {
    const realm = await defaultRealm();
    const { userId } = await passwordAccount();
    const passkeyId = await bindPasskey(realm.id, userId);
    await issueRecoveryCodes(realm.id, userId);
    const securityAdmin = await adminWith('security-admin', SECURITY_SCOPES);
    const base = accountPath(realm.id, userId);
    const removals = [
      {
        operation: 'users.passkeys.delete',
        path: `${base}/passkeys/${passkeyId}`,
        params: { credentialId: passkeyId },
      },
      {
        operation: 'users.recoveryCodes.delete',
        path: `${base}/recovery-codes`,
      },
    ];
    for (const removal of removals) {
      const { sessions } = admin().repositories;
      const revoke = sessions.revokeForUser.bind(sessions);
      let late = '';
      const spy = vi
        .spyOn(sessions, 'revokeForUser')
        .mockImplementationOnce(async (...args) => {
          const ended = await revoke(...args);
          // Stored by the sign-in's own process, after the removal listed them.
          late = await session(realm.id, userId);
          return ended;
        });
      try {
        const removed = await runApproved(realm.id, userId, securityAdmin, {
          ...removal,
          method: 'DELETE',
        });
        expect(removed.statusCode, removed.body).toBe(200);
      } finally {
        spy.mockRestore();
      }
      await vi.waitFor(
        async () =>
          expect(await sessionsOf(userId)).toContainEqual(
            expect.objectContaining({ id: late, revoked_at: expect.anything() })
          ),
        { timeout: 5_000, interval: 50 }
      );
      await vi.waitFor(
        async () =>
          expect(
            await eventsOf(realm.id, userId, [SESSION_REVOKED])
          ).toContainEqual(
            expect.objectContaining({
              data: expect.objectContaining({ sid: late }),
            })
          ),
        { timeout: 5_000, interval: 50 }
      );
    }
  });

  it('removes the last credential of an account too: the person sets it up again through a link', async () => {
    const realm = await defaultRealm();
    const userId = (
      await app().repositories.users.create(
        { realmId: realm.id },
        {
          providerType: 'webauthn',
          externalSub: randomBytes(16).toString('base64url'),
          credentialData: passkeyData(randomBytes(16).toString('base64url')),
        }
      )
    ).id;
    const passkeyId = (await credentialRows(userId))[0]?.id as string;
    const securityAdmin = await adminWith('security-admin', SECURITY_SCOPES);
    const removed = await runApproved(realm.id, userId, securityAdmin, {
      operation: 'users.passkeys.delete',
      method: 'DELETE',
      path: `${accountPath(realm.id, userId)}/passkeys/${passkeyId}`,
      params: { credentialId: passkeyId },
    });
    expect(removed.statusCode, removed.body).toBe(200);
    expect(await credentialRows(userId)).toEqual([]);
    // No contact address: its security log is where it learns of it.
    await settle();
    expect(
      sent.filter(({ mail }) => mail.template === 'passkey_removed')
    ).toEqual([]);
    expect(await eventsOf(realm.id, userId, [CREDENTIAL_REMOVED])).toHaveLength(
      1
    );
  });

  it('refuses every credential operation on an account that holds an admin grant (409), before anything is filed', async () => {
    const realm = await defaultRealm();
    const securityAdmin = await adminWith('security-admin', SECURITY_SCOPES);
    const editor = await adminWith('editor', WRITE_SCOPES);
    // Another admin, holding a passkey of its own.
    const other = await adminWith('viewer', 'qauth:admin:read');
    const passkeyId = await bindPasskey(realm.id, other.userId);
    const base = accountPath(realm.id, other.userId);

    const filed = await file(realm.id, securityAdmin, 'users.passkeys.delete', {
      userId: other.userId,
      credentialId: passkeyId,
    });
    expect(filed.statusCode, filed.body).toBe(409);
    const { etag } = await read(realm.id, other.userId, securityAdmin);
    const run = await send(
      'DELETE',
      `${base}/passkeys/${passkeyId}`,
      securityAdmin.token,
      undefined,
      {
        'if-match': etag,
      }
    );
    expect(run.statusCode, run.body).toBe(409);
    expect(run.json()).toMatchObject({ code: 'conflict' });
    const copy = await send(
      'POST',
      `${base}/links/copy`,
      securityAdmin.token,
      {},
      {
        'if-match': etag,
      }
    );
    expect(copy.statusCode).toBe(409);
    const sendLink = await send('POST', `${base}/links/send`, editor.token, {});
    expect(sendLink.statusCode).toBe(409);

    expect((await credentialRows(other.userId)).map(({ id }) => id)).toContain(
      passkeyId
    );
    expect(
      await eventsOf(realm.id, other.userId, [
        CREDENTIAL_REMOVED,
        SETUP_LINK_ISSUED,
      ])
    ).toEqual([]);
  });

  // ── Criterion 5 ────────────────────────────────────────────────────────

  it('waits for a second admin to remove a passkey where the realm makes it mandatory, and refuses it without one', async () => {
    const realmId = await tenant();
    const requester = await adminWith(
      'security-admin',
      ALL_ADMIN_SCOPES,
      realmId
    );
    const userId = (
      await app().repositories.users.create(
        { realmId },
        testPrimaryCredential()
      )
    ).id;
    const passkeyId = await bindPasskey(realmId, userId);
    const path = `${accountPath(realmId, userId)}/passkeys/${passkeyId}`;
    const params = { userId, credentialId: passkeyId };

    // One admin adds the operation to the mandatory set: an addition needs
    // the requester's own approval alone.
    const policies = await send('GET', realmPath(realmId), requester.token);
    expect(policies.statusCode, policies.body).toBe(200);
    const mandatoryBody = {
      admin: { twoAdminMandatoryOperations: ['users.passkeys.delete'] },
    };
    const policyFiled = await send(
      'POST',
      `${realmPath(realmId)}/approvals`,
      requester.token,
      {
        operation: 'realms.policies.update',
        body: mandatoryBody,
      }
    );
    expect(policyFiled.statusCode, policyFiled.body).toBe(201);
    const policyApproval = policyFiled.json<{ id: string }>().id;
    expect((await approve(realmId, policyApproval, requester)).status).toBe(
      'approved'
    );
    const patched = await send(
      'PATCH',
      `${realmPath(realmId)}/policies`,
      requester.token,
      JSON.stringify(mandatoryBody),
      {
        'content-type': MERGE_PATCH,
        'if-match': String(policies.headers['etag']),
        'qauth-approval': policyApproval,
      }
    );
    expect(patched.statusCode, patched.body).toBe(200);

    // No other admin can approve: nothing is filed, and the removal fails closed.
    const unavailable = await file(
      realmId,
      requester,
      'users.passkeys.delete',
      params
    );
    expect(unavailable.statusCode, unavailable.body).toBe(409);
    expect(unavailable.json()).toMatchObject({ code: 'approval_unavailable' });
    const { etag } = await read(realmId, userId, requester);
    const direct = await send('DELETE', path, requester.token, undefined, {
      'if-match': etag,
    });
    expect(direct.statusCode).toBe(409);
    expect(direct.json()).toMatchObject({ code: 'approval_unavailable' });
    expect((await credentialRows(userId)).map(({ id }) => id)).toContain(
      passkeyId
    );

    // A second admin, past the rule's 7-day window.
    const second = await adminWith('security-admin', ALL_ADMIN_SCOPES, realmId);
    await ageAdminAccount(app().dbPool, second.userId);
    const filed = await file(
      realmId,
      requester,
      'users.passkeys.delete',
      params
    );
    expect(filed.statusCode, filed.body).toBe(201);
    const approval = filed.json<{
      id: string;
      approvalsRequired: number;
      twoAdmin: string;
    }>();
    expect(approval).toMatchObject({
      approvalsRequired: 2,
      twoAdmin: 'mandatory',
    });

    // The requester's own approval is not enough.
    expect((await approve(realmId, approval.id, requester)).status).toBe(
      'pending'
    );
    const early = await send('DELETE', path, requester.token, undefined, {
      'if-match': etag,
      'qauth-approval': approval.id,
    });
    expect(early.statusCode).toBe(403);
    expect(early.json()).toMatchObject({ code: 'approval_required' });
    expect((await credentialRows(userId)).map(({ id }) => id)).toContain(
      passkeyId
    );

    // The second admin's gives it.
    expect((await approve(realmId, approval.id, second)).status).toBe(
      'approved'
    );
    const ran = await send('DELETE', path, requester.token, undefined, {
      'if-match': etag,
      'qauth-approval': approval.id,
    });
    expect(ran.statusCode, ran.body).toBe(200);
    expect((await credentialRows(userId)).map(({ id }) => id)).not.toContain(
      passkeyId
    );
    expect(await eventsOf(realmId, userId, [CREDENTIAL_REMOVED])).toEqual([
      expect.objectContaining({
        type: CREDENTIAL_REMOVED,
        actor_id: requester.userId,
      }),
    ]);
  }, 120_000);

  // ── Criterion 6: the served document ───────────────────────────────────

  it('serves no operation that links an upstream or wallet account to a user', async () => {
    const served = await admin().inject({
      method: 'GET',
      url: '/admin/v1-rc.0/openapi.json',
    });
    expect(served.statusCode).toBe(200);
    const { paths } = served.json<{
      paths: Record<string, Record<string, unknown>>;
    }>();
    const userPaths = Object.keys(paths).filter((path) =>
      path.startsWith('/admin/v1-rc.0/realms/{realmId}/users/{userId}/')
    );
    // The removals and the links this issue serves are there.
    expect(userPaths).toEqual(
      expect.arrayContaining([
        '/admin/v1-rc.0/realms/{realmId}/users/{userId}/links/send',
        '/admin/v1-rc.0/realms/{realmId}/users/{userId}/links/copy',
        '/admin/v1-rc.0/realms/{realmId}/users/{userId}/identifiers',
        '/admin/v1-rc.0/realms/{realmId}/users/{userId}/passkeys/{credentialId}',
        '/admin/v1-rc.0/realms/{realmId}/users/{userId}/totp',
        '/admin/v1-rc.0/realms/{realmId}/users/{userId}/recovery-codes',
        '/admin/v1-rc.0/realms/{realmId}/users/{userId}/linked-accounts/{credentialId}',
      ])
    );
    // Under a user, nothing about a linked account, an upstream identity or a
    // wallet does more than read or remove.
    const linking = userPaths.filter((path) =>
      /linked-accounts|upstream|wallet/.test(path)
    );
    expect(linking.length).toBeGreaterThan(0);
    for (const path of linking) {
      const methods = Object.keys(paths[path] ?? {}).filter((key) =>
        ['get', 'put', 'post', 'patch', 'delete'].includes(key)
      );
      expect(
        methods.filter((method) => !['get', 'delete'].includes(method)),
        path
      ).toEqual([]);
    }
  });
});
