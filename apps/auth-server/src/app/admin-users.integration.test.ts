import { createHash, pbkdf2Sync, randomBytes, randomUUID } from 'node:crypto';

import type { EngineMail } from '@qauth-labs/fastify-plugin-email';
import { stepUrn } from '@qauth-labs/shared-interaction-contract';
import {
  requireDockerOrSkip,
  testPrimaryCredential,
} from '@qauth-labs/shared-testing';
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
  interactionIdOf,
  type PemKeyPair,
  pkcePair,
  readInteractionStep,
  registerPasswordAccount,
  resetE2eState,
  signInWithPassword,
  startE2eInfrastructure,
} from '../testing/e2e-harness';
import { API_FAMILY_AUDIENCES } from './api-conventions/families';
import { NOT_VALID_BEFORE_MARGIN_MS } from './helpers/account-validity';

/**
 * AN ADMIN LISTS, READS, INVITES, EDITS, DISABLES AND ENABLES ACCOUNTS
 * (#1322), against a real Postgres and Redis, on the admin listener:
 *
 * 1. The list is realm-scoped and pages by cursor.
 * 2. Creating an account creates no password credential, and sends one
 *    set-up mail, to the contact address alone.
 * 3. An account of another realm answers 404.
 * 4. A disabled account cannot sign in, its session and refresh token stop
 *    working, and enabling it lets it sign in again.
 * 5. No answer, event, audit row or log line carries the set-up link.
 *
 * Locally the suite skips when no Docker daemon is reachable; on CI it fails
 * (`requireDockerOrSkip`).
 */

const ADMIN = API_FAMILY_AUDIENCES.admin;
const WRITE_SCOPES = 'qauth:admin:read qauth:admin:write';
const SECURITY_SCOPES = 'qauth:admin:read qauth:admin:security';
const MERGE_PATCH = 'application/merge-patch+json';
const CLIENT_ID = 'admin-users-native-app';
const REDIRECT_URI = 'https://client.example.com/callback';
const SCOPES = ['openid', 'email'];
const FORM = { 'content-type': 'application/x-www-form-urlencoded' };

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

interface ListedUser {
  id: string;
  enabled: boolean;
  firstName: string | null;
  credentials: { type: string; importedHashFormat: string | null }[];
  invitation: { address: string; usedAt: string | null } | null;
}

/** One engine mail the server sent, as the transport was handed it. */
interface SentMail {
  realmId: string;
  to: string;
  mail: EngineMail;
}

describe('the admin API account operations (#1322, real containers)', () => {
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

  /** A second realm, which the admins of the default realm hold nothing on. */
  async function otherRealm(): Promise<string> {
    const host = `other-${randomUUID().slice(0, 8)}.example.com`;
    const { realm } = await app().repositories.realms.createWithPrimaryHost(
      {
        name: `other-${randomUUID()}`,
        issuer: `https://${host}`,
        enabled: true,
      },
      host
    );
    return realm.id;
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

  const usersPath = (realmId: string) =>
    `/admin/v1-rc.0/realms/${realmId}/users`;
  const accountPath = (realmId: string, userId: string) =>
    `${usersPath(realmId)}/${userId}`;

  /** A call with `token` under the `DPoP` scheme and a fresh proof of its key (#520). */
  async function send(
    method: 'GET' | 'POST' | 'PATCH',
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

  /** The account's `ETag`, read with `users.get`. */
  async function etagOf(
    realmId: string,
    userId: string,
    by: Admin
  ): Promise<string> {
    const read = await send('GET', accountPath(realmId, userId), by.token);
    expect(read.statusCode, read.body).toBe(200);
    return String(read.headers['etag']);
  }

  /** Disable `userId` as `by`, naming its current version. */
  async function disable(realmId: string, userId: string, by: Admin) {
    return send(
      'POST',
      `${accountPath(realmId, userId)}/disable`,
      by.token,
      undefined,
      {
        'if-match': await etagOf(realmId, userId, by),
      }
    );
  }

  /** File an approval for the enable of `userId` and approve it with the test factor. */
  async function fileAndApprove(
    realmId: string,
    userId: string,
    requester: Admin
  ) {
    const filed = await send(
      'POST',
      `/admin/v1-rc.0/realms/${realmId}/approvals`,
      requester.token,
      {
        operation: 'users.enable',
        params: { userId },
        reason:
          'The person confirmed in ticket OPS-1322 that the account is theirs again.',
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
    await engine.completeApproval(app(), test.factor, {
      ...decision,
      response: test.answer(challenge, requester.approver),
    });
    return approvalId;
  }

  /** Wait until the server has handed `count` mails to the transport. */
  async function mailsSent(count: number): Promise<SentMail[]> {
    const deadline = Date.now() + 5_000;
    while (sent.length < count && Date.now() < deadline) {
      await new Promise((resolve) => setTimeout(resolve, 25));
    }
    return [...sent];
  }

  /** A public client the account has already granted its scopes, so authorize answers a code. */
  async function seedClient(realmId: string, userId: string): Promise<void> {
    const client = await app().repositories.oauthClients.create({
      realmId,
      clientId: CLIENT_ID,
      clientSecretHash: 'unused-public-client',
      tokenEndpointAuthMethod: 'none',
      name: 'Admin users native app',
      redirectUris: [REDIRECT_URI],
      scopes: SCOPES,
      grantTypes: ['authorization_code', 'refresh_token'],
      enabled: true,
      requirePkce: true,
    });
    await app().repositories.oauthConsents.upsertGrant(
      realmId,
      userId,
      client.id,
      SCOPES
    );
  }

  /** `GET /oauth/authorize` for a fresh PKCE pair, with `cookie`. */
  async function authorize(cookie: string) {
    const pkce = pkcePair();
    const response = await app().inject({
      method: 'GET',
      url: `/oauth/authorize?${new URLSearchParams({
        response_type: 'code',
        client_id: CLIENT_ID,
        redirect_uri: REDIRECT_URI,
        scope: SCOPES.join(' '),
        code_challenge: pkce.challenge,
        code_challenge_method: 'S256',
        state: 'admin-users-state',
      }).toString()}`,
      headers: { cookie },
    });
    return { response, verifier: pkce.verifier };
  }

  function tokenRequest(
    form: Record<string, string>
  ): Promise<LightMyRequestResponse> {
    return app().inject({
      method: 'POST',
      url: '/oauth/token',
      headers: FORM,
      payload: new URLSearchParams(form).toString(),
    });
  }

  /** Sign in on the hosted page and run the code flow: the cookie and the refresh token. */
  async function signInAndObtainTokens(email: string) {
    const jar = await signInWithPassword(app(), email);
    const cookie = jar.header() as string;
    const { response, verifier } = await authorize(cookie);
    expect(response.statusCode).toBe(302);
    const code = new URL(
      response.headers['location'] as string
    ).searchParams.get('code');
    if (code === null)
      throw new Error(`no code in ${response.headers['location']}`);
    const tokens = await tokenRequest({
      grant_type: 'authorization_code',
      code,
      client_id: CLIENT_ID,
      code_verifier: verifier,
      redirect_uri: REDIRECT_URI,
    });
    expect(tokens.statusCode, tokens.body).toBe(200);
    return {
      cookie,
      refreshToken: tokens.json<{ refresh_token: string }>().refresh_token,
    };
  }

  async function notValidBefore(userId: string): Promise<number> {
    const { rows } = await app().dbPool.query<{
      not_valid_before: string | null;
    }>('SELECT not_valid_before FROM users WHERE id = $1', [userId]);
    const value = rows[0]?.not_valid_before;
    if (value === null || value === undefined)
      throw new Error('the account was never disabled');
    return Number(value);
  }

  it('lists the realm’s accounts alone, a page at a time by cursor, and filters them', async () => {
    const realm = await defaultRealm();
    const editor = await adminWith('editor', WRITE_SCOPES);
    const tag = `List${randomUUID().slice(0, 8)}`;
    const created: string[] = [];
    for (const name of ['One', 'Two', 'Three']) {
      const response = await send('POST', usersPath(realm.id), editor.token, {
        firstName: `${tag}${name}`,
      });
      expect(response.statusCode, response.body).toBe(201);
      created.push(response.json<{ id: string }>().id);
    }
    // An account of another realm, under the same name.
    const other = await otherRealm();
    const stranger = await app().repositories.users.create(
      { realmId: other, firstName: `${tag}Stranger` },
      testPrimaryCredential()
    );

    const first = await send(
      'GET',
      `${usersPath(realm.id)}?q=${tag}&limit=2`,
      editor.token
    );
    expect(first.statusCode, first.body).toBe(200);
    expect(first.headers['cache-control']).toBe('no-store');
    const page1 = first.json<{
      items: ListedUser[];
      nextCursor: string | null;
    }>();
    expect(page1.items).toHaveLength(2);
    expect(page1.nextCursor).toEqual(expect.any(String));
    const second = await send(
      'GET',
      `${usersPath(realm.id)}?q=${tag}&limit=2&cursor=${encodeURIComponent(page1.nextCursor as string)}`,
      editor.token
    );
    expect(second.statusCode, second.body).toBe(200);
    const page2 = second.json<{
      items: ListedUser[];
      nextCursor: string | null;
    }>();
    expect(page2.nextCursor).toBeNull();
    // Newest first, every account once, none of another realm.
    expect([...page1.items, ...page2.items].map((user) => user.id)).toEqual(
      [...created].reverse()
    );
    expect(JSON.stringify([page1, page2])).not.toContain(stranger.id);

    // A filter narrows the list: one disabled account.
    const disabled = await disable(realm.id, created[0] as string, editor);
    expect(disabled.statusCode, disabled.body).toBe(200);
    const off = await send(
      'GET',
      `${usersPath(realm.id)}?q=${tag}&enabled=false`,
      editor.token
    );
    expect(
      off.json<{ items: ListedUser[] }>().items.map((user) => user.id)
    ).toEqual([created[0]]);
    const passwords = await send(
      'GET',
      `${usersPath(realm.id)}?q=${tag}&credentialType=password`,
      editor.token
    );
    expect(passwords.json<{ items: ListedUser[] }>().items).toEqual([]);

    // A viewer reads; it does not write.
    const viewer = await adminWith('viewer', 'qauth:admin:read');
    expect(
      (await send('GET', usersPath(realm.id), viewer.token)).statusCode
    ).toBe(200);
    const refused = await send('POST', usersPath(realm.id), viewer.token, {
      firstName: 'No',
    });
    expect(refused.statusCode).toBe(403);
  });

  it('says which accounts still hold an imported password hash, until their first sign-in (#1342)', async () => {
    const realm = await defaultRealm();
    const viewer = await adminWith('viewer', 'qauth:admin:read');
    const password = 'Old-Password-Of-Ada-42!';
    const email = `imported-${randomUUID().slice(0, 8)}@example.com`;
    const userId = await registerPasswordAccount(app(), email);
    const unpadded = (bytes: Buffer) =>
      bytes.toString('base64').replace(/=+$/, '');
    const salt = randomBytes(16);
    const derived = pbkdf2Sync(password, salt, 10_000, 64, 'sha512');
    await app().dbPool.query(
      `UPDATE user_credentials
          SET credential_data = jsonb_build_object('password_hash', $2::text, 'email_verified', true)
        WHERE user_id = $1 AND provider_type = 'password'`,
      [userId, `$pbkdf2-sha512$i=10000$${unpadded(salt)}$${unpadded(derived)}`]
    );
    /** The format the list and the read say, which must agree, and the account's version. */
    const readFormat = async () => {
      const list = await send(
        'GET',
        `${usersPath(realm.id)}?q=${email}`,
        viewer.token
      );
      const read = await send(
        'GET',
        accountPath(realm.id, userId),
        viewer.token
      );
      expect(list.statusCode, list.body).toBe(200);
      expect(read.statusCode, read.body).toBe(200);
      expect(list.body + read.body).not.toContain('$pbkdf2');
      const [listed] = list.json<{ items: ListedUser[] }>().items;
      const format = read.json<ListedUser>().credentials[0]?.importedHashFormat;
      expect(listed?.credentials[0]?.importedHashFormat).toBe(format);
      return { format, etag: read.headers['etag'] };
    };

    const before = await readFormat();
    expect(before.format).toBe('pbkdf2-sha512');
    await signInWithPassword(app(), email, password);
    // The sign-in replaced the hash, and no admin's change is refused for it.
    expect(await readFormat()).toEqual({ format: null, etag: before.etag });
  });

  it('invites with no password: one set-up mail to the contact address alone, and the link in no answer, event, audit row or log line', async () => {
    const realm = await defaultRealm();
    const editor = await adminWith('editor', WRITE_SCOPES);
    const address = `invite-${randomUUID().slice(0, 8)}@example.com`;
    const created = await send('POST', usersPath(realm.id), editor.token, {
      firstName: 'Grace',
      lastName: 'Hopper',
      email: address.toUpperCase(),
    });
    expect(created.statusCode, created.body).toBe(201);
    const user = created.json<ListedUser>();
    expect(created.headers['location']).toBe(accountPath(realm.id, user.id));
    expect(created.headers['etag']).toEqual(expect.any(String));
    expect(user).toMatchObject({
      enabled: true,
      firstName: 'Grace',
      credentials: [],
      invitation: { address, usedAt: null },
    });

    // No credential of any kind, a password least of all.
    const { rows: credentials } = await app().dbPool.query(
      'SELECT provider_type FROM user_credentials WHERE user_id = $1',
      [user.id]
    );
    expect(credentials).toEqual([]);

    // One mail, the invitation, to the address on the account.
    const mails = await mailsSent(1);
    expect(mails).toHaveLength(1);
    expect(mails[0]).toMatchObject({ realmId: realm.id, to: address });
    const mail = mails[0]?.mail as Extract<
      EngineMail,
      { template: 'invitation' }
    >;
    expect(mail.template).toBe('invitation');
    const token = mail.setupToken;
    expect(token).toMatch(/^[A-Za-z0-9_-]{43}$/);
    // Nothing else was mailed meanwhile.
    await new Promise((resolve) => setTimeout(resolve, 200));
    expect(sent).toHaveLength(1);

    // The database holds the SHA-256 of the token's bytes, never the token.
    const { rows: stored } = await app().dbPool.query<{ hash: string }>(
      "SELECT encode(token_hash, 'hex') AS hash FROM user_invitations WHERE user_id = $1",
      [user.id]
    );
    expect(stored).toEqual([
      {
        hash: createHash('sha256')
          .update(Buffer.from(token, 'base64url'))
          .digest('hex'),
      },
    ]);
    const { rows: anywhere } = await app().dbPool.query<{ row: string }>(
      'SELECT row_to_json(i)::text AS row FROM user_invitations i WHERE user_id = $1',
      [user.id]
    );
    expect(anywhere[0]?.row).not.toContain(token);

    // No answer, event, audit row or log line carries the link.
    const read = await send(
      'GET',
      accountPath(realm.id, user.id),
      editor.token
    );
    const listed = await send(
      'GET',
      `${usersPath(realm.id)}?q=Grace`,
      editor.token
    );
    for (const response of [created, read, listed]) {
      expect(response.body).not.toContain(token);
      expect(JSON.stringify(response.headers)).not.toContain(token);
    }
    // users.create emits no event of its own: its audit row records it. No
    // event of the realm, whatever wrote it, holds the token.
    const { rows: events } = await app().dbPool.query<{ row: string }>(
      'SELECT row_to_json(e)::text AS row FROM events e WHERE realm_id = $1',
      [realm.id]
    );
    for (const { row } of events) expect(row).not.toContain(token);
    const { rows: audit } = await app().dbPool.query<{ row: string }>(
      `SELECT row_to_json(a)::text AS row FROM admin_audit_log a
        WHERE realm_id = $1 AND operation_id = 'users.create'`,
      [realm.id]
    );
    expect(audit).toHaveLength(1);
    expect(audit[0]?.row).not.toContain(token);
    // The audit row keeps the name and the address masked.
    expect(audit[0]?.row).not.toContain(address);
    expect(audit[0]?.row).not.toContain('Hopper');
    expect(logLines.length).toBeGreaterThan(0);
    for (const line of logLines) expect(line).not.toContain(token);

    // An account with no address is created with no mail.
    const passkeyOnly = await send('POST', usersPath(realm.id), editor.token, {
      firstName: 'Passkey',
    });
    expect(passkeyOnly.statusCode, passkeyOnly.body).toBe(201);
    expect(passkeyOnly.json<ListedUser>().invitation).toBeNull();
    await new Promise((resolve) => setTimeout(resolve, 200));
    expect(sent).toHaveLength(1);
  });

  it('answers 404 for an account of another realm, to every read and change', async () => {
    const realm = await defaultRealm();
    const editor = await adminWith('editor', WRITE_SCOPES);
    const other = await otherRealm();
    const stranger = await app().repositories.users.create(
      { realmId: other, firstName: 'Stranger' },
      testPrimaryCredential()
    );
    const path = accountPath(realm.id, stranger.id);
    expect((await send('GET', path, editor.token)).statusCode).toBe(404);
    const patched = await send(
      'PATCH',
      path,
      editor.token,
      JSON.stringify({ firstName: 'X' }),
      {
        'content-type': MERGE_PATCH,
        'if-match': '*',
      }
    );
    expect(patched.statusCode).toBe(404);
    const disabled = await send(
      'POST',
      `${path}/disable`,
      editor.token,
      undefined,
      {
        'if-match': '*',
      }
    );
    expect(disabled.statusCode).toBe(404);
    // Nothing changed.
    const row = await app().repositories.users.findById(other, stranger.id);
    expect(row).toMatchObject({ enabled: true, firstName: 'Stranger' });
    // And a realm the admin holds nothing on is not its to read.
    expect([403, 404]).toContain(
      (await send('GET', accountPath(other, stranger.id), editor.token))
        .statusCode
    );
  });

  it('edits the names under If-Match, and refuses a stale version', async () => {
    const realm = await defaultRealm();
    const editor = await adminWith('editor', WRITE_SCOPES);
    const created = await send('POST', usersPath(realm.id), editor.token, {
      firstName: 'Ada',
      lastName: 'Byron',
    });
    const { id } = created.json<{ id: string }>();
    const etag = String(created.headers['etag']);
    const path = accountPath(realm.id, id);
    const unconditional = await send(
      'PATCH',
      path,
      editor.token,
      '{"lastName":"Lovelace"}',
      {
        'content-type': MERGE_PATCH,
      }
    );
    expect(unconditional.statusCode).toBe(428);
    const edited = await send(
      'PATCH',
      path,
      editor.token,
      '{"lastName":"Lovelace"}',
      {
        'content-type': MERGE_PATCH,
        'if-match': etag,
      }
    );
    expect(edited.statusCode, edited.body).toBe(200);
    expect(edited.json()).toMatchObject({
      firstName: 'Ada',
      lastName: 'Lovelace',
    });
    expect(edited.headers['etag']).not.toBe(etag);
    const stale = await send(
      'PATCH',
      path,
      editor.token,
      '{"firstName":null}',
      {
        'content-type': MERGE_PATCH,
        'if-match': etag,
      }
    );
    expect(stale.statusCode).toBe(412);
  });

  it('disables an account so it cannot sign in and its session and refresh token stop working; an approved enable lets it sign in again', async () => {
    const realm = await defaultRealm();
    const email = `switch-${randomUUID().slice(0, 8)}@example.com`;
    const userId = await registerPasswordAccount(app(), email);
    await seedClient(realm.id, userId);
    const held = await signInAndObtainTokens(email);
    // Past the margin the disablement check allows for the clocks.
    await new Promise((resolve) =>
      setTimeout(resolve, NOT_VALID_BEFORE_MARGIN_MS + 100)
    );

    const editor = await adminWith('editor', WRITE_SCOPES);
    const disabled = await disable(realm.id, userId, editor);
    expect(disabled.statusCode, disabled.body).toBe(200);
    expect(disabled.json()).toMatchObject({ id: userId, enabled: false });
    // The commit stamps the disablement's time again, so the answer names no
    // version; the version read after it is the stored one.
    expect(disabled.headers['etag']).toBeUndefined();

    // What it held ended in the same transaction.
    const { rows: sessions } = await app().dbPool.query<{
      revoked_reason: string | null;
    }>(
      "SELECT revoked_reason FROM sessions WHERE user_id = $1 AND kind = 'browser'",
      [userId]
    );
    expect(sessions.length).toBeGreaterThan(0);
    for (const session of sessions)
      expect(session.revoked_reason).toBe('account_disabled');
    const { rows: tokens } = await app().dbPool.query<{ revoked: boolean }>(
      'SELECT revoked FROM refresh_tokens WHERE user_id = $1',
      [userId]
    );
    expect(tokens.length).toBeGreaterThan(0);
    for (const token of tokens) expect(token.revoked).toBe(true);
    const { rows: events } = await app().dbPool.query<{
      type: string;
      actor_id: string | null;
    }>(
      `SELECT type, actor_id FROM events
        WHERE realm_id = $1 AND subject_id = $2 AND type LIKE 'urn:qauth:event:user.%'
          AND type IN ('urn:qauth:event:user.disabled:v1-rc.0', 'urn:qauth:event:user.session_revoked:v1-rc.0')
        ORDER BY seq`,
      [realm.id, userId]
    );
    expect(events[0]).toEqual({
      type: 'urn:qauth:event:user.disabled:v1-rc.0',
      actor_id: editor.userId,
    });

    // The refresh token and the session no longer work, and the password
    // signs in no more.
    const refreshed = await tokenRequest({
      grant_type: 'refresh_token',
      refresh_token: held.refreshToken,
      client_id: CLIENT_ID,
    });
    expect(refreshed.statusCode).toBe(400);
    expect(refreshed.json()).toMatchObject({ error: 'invalid_grant' });
    const { response: bounced } = await authorize(held.cookie);
    expect(bounced.statusCode).toBe(302);
    expect(
      (
        await readInteractionStep(
          app(),
          interactionIdOf(bounced, 'the authorize request')
        )
      ).step
    ).toBe(stepUrn('identifier'));
    await expect(signInWithPassword(app(), email)).rejects.toThrow();

    // An editor cannot enable: a security operation.
    const byEditor = await send(
      'POST',
      `${accountPath(realm.id, userId)}/enable`,
      editor.token,
      undefined,
      { 'if-match': await etagOf(realm.id, userId, editor) }
    );
    expect(byEditor.statusCode).toBe(403);

    // A security admin's enable runs only with its approval.
    const securityAdmin = await adminWith('security-admin', SECURITY_SCOPES);
    const etag = await etagOf(realm.id, userId, securityAdmin);
    const unapproved = await send(
      'POST',
      `${accountPath(realm.id, userId)}/enable`,
      securityAdmin.token,
      undefined,
      { 'if-match': etag }
    );
    expect(unapproved.statusCode).toBe(403);
    expect(unapproved.json()).toMatchObject({ code: 'approval_required' });
    const approvalId = await fileAndApprove(realm.id, userId, securityAdmin);
    const shown = await send(
      'GET',
      `/admin/v1-rc.0/realms/${realm.id}/approvals/${approvalId}`,
      securityAdmin.token
    );
    expect(shown.statusCode, shown.body).toBe(200);
    expect(shown.json()).toMatchObject({
      display: {
        title: 'Enable an account',
        fields: expect.arrayContaining([
          { label: 'account', value: userId },
          { label: 'now', value: 'disabled: it cannot sign in' },
        ]),
      },
    });
    expect(shown.body).not.toContain(email);
    const enabled = await send(
      'POST',
      `${accountPath(realm.id, userId)}/enable`,
      securityAdmin.token,
      undefined,
      { 'if-match': etag, 'qauth-approval': approvalId }
    );
    expect(enabled.statusCode, enabled.body).toBe(200);
    expect(enabled.json()).toMatchObject({ id: userId, enabled: true });

    // It signs in again; what it held before stays refused.
    const wait =
      (await notValidBefore(userId)) +
      NOT_VALID_BEFORE_MARGIN_MS +
      1050 -
      Date.now();
    if (wait > 0) await new Promise((resolve) => setTimeout(resolve, wait));
    const again = await signInAndObtainTokens(email);
    const renewed = await tokenRequest({
      grant_type: 'refresh_token',
      refresh_token: again.refreshToken,
      client_id: CLIENT_ID,
    });
    expect(renewed.statusCode, renewed.body).toBe(200);
    const old = await tokenRequest({
      grant_type: 'refresh_token',
      refresh_token: held.refreshToken,
      client_id: CLIENT_ID,
    });
    expect(old.statusCode).toBe(400);
  }, 60_000);

  it("refuses to disable an admin's account or a service account's (409)", async () => {
    const realm = await defaultRealm();
    const editor = await adminWith('editor', WRITE_SCOPES);
    const otherAdmin = await adminWith('viewer', 'qauth:admin:read');
    const refused = await disable(realm.id, otherAdmin.userId, editor);
    expect(refused.statusCode).toBe(409);
    expect(
      await app().repositories.users.findById(realm.id, otherAdmin.userId)
    ).toMatchObject({
      enabled: true,
    });
  });
});
