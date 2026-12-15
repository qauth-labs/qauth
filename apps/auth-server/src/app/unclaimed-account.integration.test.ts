import { randomUUID } from 'node:crypto';

import type { EngineMail } from '@qauth-labs/fastify-plugin-email';
import {
  CEREMONY_PAGE_PREFIX,
  INTERACTION_API_PREFIX,
  stepUrn,
} from '@qauth-labs/shared-interaction-contract';
import { requireDockerOrSkip } from '@qauth-labs/shared-testing';
import type { FastifyInstance, LightMyRequestResponse } from 'fastify';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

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
  pkcePair,
  resetE2eState,
  startE2eInfrastructure,
} from '../testing/e2e-harness';
import { formAnswerTarget, leavePageTarget } from '../testing/leave-page';

/**
 * THE END OF AN UNCLAIMED ACCOUNT AT THE FIRST MAILBOX PROOF (#641; ADR-017
 * Decision 8, PRO-17), end to end against real Postgres and Redis, with
 * INTERACTION_UI_ENABLED on.
 *
 * An unclaimed account is one its password created and whose address nobody
 * proved: `/auth/register` leaves one until its owner follows the mailed
 * link. Whoever proves the address's mailbox first, in a registration or a
 * reset on the hosted pages, ends it and registers the address anew: the
 * account is ended once their new password passes, just before the new one
 * is written, so whoever leaves before it loses nothing.
 *
 * It proves the issue's integration criteria:
 *
 * - The first mailbox proof yields a new `sub` and removes every row of the
 *   old user except audit rows (`unclaimed-end.integration.test.ts` in the
 *   database library covers every table the end reaches, `audit_logs`
 *   included).
 * - Audit records keep the old id, and the end event holds both ids.
 * - A back-channel logout for the old `sub` is queued for each app with a
 *   session.
 * - A wallet-created account is never ended this way.
 * - Passkey and TOTP enrolment refuse an unclaimed account: its account page
 *   is closed, where both start (the binding ports' unit tests refuse it too).
 * - The new account is never linked to the old one.
 *
 * Locally the suite skips when no Docker daemon is reachable; on CI it fails
 * (`requireDockerOrSkip`).
 */

const ORIGIN = 'https://auth.example.com';
const CLIENT_ID = 'unclaimed-notes-app';
const REDIRECT_URI = 'https://client.example.com/callback';
const SCOPES = ['openid', 'email'];
const IDENTIFIER = stepUrn('identifier');
const PASSWORD = stepUrn('password');
const PASSWORD_RESET = stepUrn('password_reset');
const EMAIL_CODE = stepUrn('email_code');
const NEW_PASSWORD = stepUrn('new_password');
const CONSENT = stepUrn('consent');
const FORM = { 'content-type': 'application/x-www-form-urlencoded' };
/** A post from a page of the realm origin, as the ceremony page sends it. */
const SAME_ORIGIN = { origin: ORIGIN, 'sec-fetch-site': 'same-origin' };
const ACCOUNT_PAGE = '/ui/account';
/** The new password: long and unusual, so the realm's policy takes it. */
const NEW_PASSWORD_VALUE = 'Copper-Heron-Lattice-Orchard-81';
const UNCLAIMED_ENDED = 'urn:qauth:event:user.unclaimed_ended:v1-rc.0';
const CLIENT_SESSION_ENDED = 'urn:qauth:event:user.client_session_ended:v1-rc.0';

/** A mail the engine sent: its template, and its code if it carries one. */
interface SentMail {
  readonly template: string;
  readonly code?: string;
}

/** The step view the ceremony page reads. */
interface StepView {
  readonly step: string;
  readonly csrf: string;
  readonly params?: Record<string, unknown>;
  readonly error?: string;
}

describe('the end of an unclaimed account at the first mailbox proof (#641, real containers)', () => {
  let infra: E2eInfrastructure | undefined;
  let booted: BootedAuthServer | undefined;
  let dockerUp = false;
  let realmId = '';
  let clientRowId = '';
  let signCookie: ((session: { sid: string; realmId: string }) => Promise<string>) | undefined;
  /** The engine mails, by address, in order. */
  const mails = new Map<string, SentMail[]>();

  beforeAll(async () => {
    dockerUp = await requireDockerOrSkip();
    if (!dockerUp) return;
    infra = await startE2eInfrastructure();
    booted = await bootAuthServer({
      ...baseEnvironment(infra, await generateJwtPem()),
      INTERACTION_UI_ENABLED: 'true',
      REGISTRATION_RATE_LIMIT: '10000',
    });
    // Imported after the boot, as the harness imports the app: the module
    // reads the environment the boot sets, and shares the app's instances.
    const { signSessionCookie, SESSION_COOKIE_NAME } = await import('./helpers/session-cookie');
    const app = booted.app;
    signCookie = async (session) =>
      `${SESSION_COOKIE_NAME}=${await signSessionCookie(app, session)}`;
    const { emailService } = app;
    const original = emailService.sendEngineMail.bind(emailService);
    emailService.sendEngineMail = async (realm, to, mail: EngineMail, context) => {
      const code = 'code' in mail && typeof mail.code === 'string' ? mail.code : undefined;
      mails.set(to, [
        ...(mails.get(to) ?? []),
        { template: mail.template, ...(code === undefined ? {} : { code }) },
      ]);
      return original(realm, to, mail, context);
    };
  }, 240_000);

  afterAll(async () => {
    await booted?.close();
    await infra?.teardown();
  });

  function server(): FastifyInstance {
    if (booted === undefined) throw new Error('server not booted');
    return booted.app;
  }

  async function query<Row extends Record<string, unknown>>(
    sql: string,
    params: unknown[] = []
  ): Promise<Row[]> {
    const { rows } = await server().dbPool.query<Row>(sql, params);
    return rows;
  }

  /** Whether the realm allows sign-up, through the policy store, its host cache dropped. */
  async function realmAllowsSignUp(allowed: boolean): Promise<void> {
    const current = await server().policyStore.get(realmId);
    if (current === undefined) throw new Error(`no policies for realm ${realmId}`);
    await server().policyStore.update(
      realmId,
      { accounts: { allowSignUp: allowed } },
      { expectedVersion: current.version }
    );
    server().realmHostCache.clear();
  }

  beforeEach(async (ctx) => {
    if (!dockerUp || booted === undefined) {
      ctx.skip();
      return;
    }
    const app = booted.app;
    await resetE2eState(app);
    mails.clear();
    const realm = await app.repositories.realms.findByName(E2E_REALM_NAME);
    if (!realm) throw new Error('default realm missing');
    realmId = realm.id;
    const client = await app.repositories.oauthClients.create({
      realmId,
      clientId: CLIENT_ID,
      clientSecretHash: 'unused-public-client',
      tokenEndpointAuthMethod: 'none',
      name: 'Unclaimed notes app',
      redirectUris: [REDIRECT_URI],
      scopes: SCOPES,
      grantTypes: ['authorization_code', 'refresh_token'],
      enabled: true,
      requirePkce: true,
      provisionedByOperator: true,
    });
    clientRowId = client.id;
  }, 120_000);

  // ── Accounts ──────────────────────────────────────────────────────────

  /**
   * An unclaimed account of `email`: registered through `/auth/register`,
   * whose mailed link nobody followed.
   */
  async function unclaimedAccount(email: string): Promise<string> {
    const response = await server().inject({
      method: 'POST',
      url: '/auth/register',
      payload: { email, password: E2E_PASSWORD },
    });
    expect(response.statusCode, response.body).toBe(202);
    const [row] = await query<{ user_id: string; data: Record<string, unknown>; primary: boolean }>(
      `SELECT user_id::text AS user_id, credential_data AS data, is_primary AS primary
         FROM user_credentials WHERE provider_type = 'password' AND external_sub = $1`,
      [email]
    );
    expect(row?.data).toMatchObject({ email_verified: false });
    expect(row?.primary).toBe(true);
    mails.clear();
    return row?.user_id as string;
  }

  /** What the old account holds, beside its user row: each a row the end must remove. */
  async function holdings(userId: string): Promise<Record<string, number>> {
    const counted: Record<string, number> = {};
    for (const [table, column] of [
      ['users', 'id'],
      ['user_credentials', 'user_id'],
      ['user_attributes', 'user_id'],
      ['oauth_consents', 'user_id'],
      ['sessions', 'user_id'],
      ['refresh_tokens', 'user_id'],
      ['oauth_clients', 'developer_id'],
    ] as const) {
      const [row] = await query<{ count: string }>(
        `SELECT count(*) AS count FROM ${table} WHERE ${column} = $1`,
        [userId]
      );
      counted[table] = Number(row?.count ?? 0);
    }
    return counted;
  }

  /** A relying party of the realm, with a back-channel logout URI if one is given. */
  async function relyingParty(uri: string | null): Promise<{ id: string; clientId: string }> {
    const clientId = `rp-${randomUUID()}`;
    const [row] = await query<{ id: string }>(
      `INSERT INTO oauth_clients
         (realm_id, client_id, client_secret_hash, name, redirect_uris,
          backchannel_logout_uri, backchannel_logout_uri_source,
          backchannel_logout_session_required)
       VALUES ($1, $2, 'h', 'Relying party', '["https://rp.example/cb"]', $3, $4, true)
       RETURNING id::text AS id`,
      [realmId, clientId, uri, uri === null ? null : 'client']
    );
    return { id: row?.id as string, clientId };
  }

  /**
   * Give the account what a person who signed up and never confirmed may
   * hold: a browser session two apps signed in through (one with a
   * back-channel logout URI), a consent, and a client and an API key it owns
   * as a developer.
   */
  async function furnish(userId: string): Promise<{
    sid: string;
    notified: { clientId: string };
    silent: { clientId: string };
    owned: string;
  }> {
    const session = await server().sessionService.create({
      realmId,
      userId,
      authTime: Date.now() - 1_000,
      amr: ['pwd'],
      ipAddress: '192.0.2.10',
      userAgent: 'agent',
    });
    const notified = await relyingParty('https://rp.example/backchannel');
    const silent = await relyingParty(null);
    for (const client of [notified, silent]) {
      await query('INSERT INTO session_clients (session_id, oauth_client_id) VALUES ($1, $2)', [
        session.sid,
        client.id,
      ]);
    }
    await query(
      `INSERT INTO oauth_consents (user_id, oauth_client_id, realm_id, scopes)
       VALUES ($1, $2, $3, '["openid"]')`,
      [userId, clientRowId, realmId]
    );
    const owned = `owned-${randomUUID()}`;
    const [ownedRow] = await query<{ id: string }>(
      `INSERT INTO oauth_clients (realm_id, client_id, client_secret_hash, name, redirect_uris, developer_id)
       VALUES ($1, $2, 'h', 'My app', '["https://mine.example/cb"]', $3)
       RETURNING id::text AS id`,
      [realmId, owned, userId]
    );
    await query(
      `INSERT INTO api_keys (realm_id, client_id, developer_id, name, key_hash, prefix, last4)
       VALUES ($1, $2, $3, 'laptop', '$argon2id$key', $4, 'abcd')`,
      [realmId, ownedRow?.id, userId, `qk_${randomUUID().slice(0, 8)}`]
    );
    return { sid: session.sid, notified, silent, owned };
  }

  // ── The hosted pages ──────────────────────────────────────────────────

  async function authorize(
    jar: CookieJar,
    extra: Record<string, string> = {},
    challenge = pkcePair().challenge
  ): Promise<LightMyRequestResponse> {
    const response = await server().inject({
      method: 'GET',
      url: `/oauth/authorize?${new URLSearchParams({
        response_type: 'code',
        client_id: CLIENT_ID,
        redirect_uri: REDIRECT_URI,
        scope: SCOPES.join(' '),
        code_challenge: challenge,
        code_challenge_method: 'S256',
        state: 'unclaimed-state',
        ...extra,
      }).toString()}`,
      headers: jar.header() === undefined ? {} : { cookie: jar.header() as string },
    });
    jar.absorb(response.headers['set-cookie']);
    return response;
  }

  function locationOf(response: LightMyRequestResponse): string {
    expect([302, 303], response.body).toContain(response.statusCode);
    const location = String(response.headers['location']);
    return location.startsWith(`${ORIGIN}/`) ? location.slice(ORIGIN.length) : location;
  }

  function interactionIdOf(response: LightMyRequestResponse): string {
    const path = locationOf(response);
    expect(path.startsWith(CEREMONY_PAGE_PREFIX), path).toBe(true);
    return path.slice(CEREMONY_PAGE_PREFIX.length);
  }

  async function read(id: string): Promise<StepView> {
    const response = await server().inject({
      method: 'GET',
      url: `${INTERACTION_API_PREFIX}/${id}`,
    });
    expect(response.statusCode, response.body).toBe(200);
    return response.json();
  }

  async function answer(
    jar: CookieJar,
    id: string,
    type: string,
    fields: Record<string, string> = {}
  ): Promise<LightMyRequestResponse> {
    const { csrf } = await read(id);
    const response = await server().inject({
      method: 'POST',
      url: `${INTERACTION_API_PREFIX}/${id}/answer`,
      headers: { ...FORM, ...SAME_ORIGIN, cookie: jar.header() ?? '' },
      payload: new URLSearchParams({ type, csrf, ...fields }).toString(),
    });
    jar.absorb(response.headers['set-cookie']);
    return response;
  }

  /** Wait until `count` mails went to `to`, and return the last. */
  async function mailed(to: string, count = 1): Promise<SentMail> {
    const deadline = performance.now() + 5_000;
    while ((mails.get(to)?.length ?? 0) < count && performance.now() < deadline) {
      await new Promise((resolve) => setTimeout(resolve, 20));
    }
    const sent = mails.get(to) ?? [];
    expect(sent).toHaveLength(count);
    return sent[count - 1] as SentMail;
  }

  /** The `sub` of the ID token the finished interaction's code is exchanged for. */
  async function subjectOf(
    jar: CookieJar,
    response: LightMyRequestResponse,
    verifier: string
  ): Promise<string> {
    let location =
      response.statusCode === 302
        ? String(response.headers['location'])
        : formAnswerTarget(response);
    if (!location.startsWith(REDIRECT_URI)) {
      const consentId = interactionIdOf(response);
      expect((await read(consentId)).step).toBe(CONSENT);
      location = leavePageTarget(await answer(jar, consentId, CONSENT, { decision: 'allow' }));
    }
    const code = new URL(location).searchParams.get('code');
    if (code === null) throw new Error(`no code at ${location}`);
    const exchanged = await server().inject({
      method: 'POST',
      url: '/oauth/token',
      headers: FORM,
      payload: new URLSearchParams({
        grant_type: 'authorization_code',
        code,
        client_id: CLIENT_ID,
        redirect_uri: REDIRECT_URI,
        code_verifier: verifier,
      }).toString(),
    });
    expect(exchanged.statusCode, exchanged.body).toBe(200);
    const claims = decodeJwtClaims(exchanged.json<{ id_token: string }>().id_token);
    return String(claims['sub']);
  }

  /** The end events, with their subject and data. */
  async function endEvents(): Promise<
    { subject_id: string; actor_id: string; data: Record<string, unknown> }[]
  > {
    return query('SELECT subject_id, actor_id, data FROM events WHERE type = $1 ORDER BY seq', [
      UNCLAIMED_ENDED,
    ]);
  }

  /** What proves the new account is the address's own and nothing of the old one. */
  async function expectNewAccount(oldId: string, email: string, sub: string): Promise<void> {
    expect(sub).not.toBe(oldId);
    // Every row of the old user is gone, but its audit record: the events,
    // which keep its id (`audit_logs`, read-only since #458, is the database
    // suite's to show).
    expect(await holdings(oldId)).toEqual({
      users: 0,
      user_credentials: 0,
      user_attributes: 0,
      oauth_consents: 0,
      sessions: 0,
      refresh_tokens: 0,
      oauth_clients: 0,
    });
    expect(await query('SELECT 1 FROM api_keys WHERE developer_id = $1', [oldId])).toHaveLength(0);
    const audit = await query<{ type: string }>('SELECT type FROM events WHERE subject_id = $1', [
      oldId,
    ]);
    expect(audit.map((event) => event.type)).toEqual(
      expect.arrayContaining([
        'urn:qauth:event:user.registered:v1-rc.0',
        'urn:qauth:event:user.unclaimed_ended:v1-rc.0',
      ])
    );
    // The end event holds both ids; its actor is the person who proved the
    // mailbox, as the new account.
    const [ended, ...more] = await endEvents();
    expect(more).toEqual([]);
    expect(ended?.subject_id).toBe(oldId);
    expect(ended?.actor_id).toBe(sub);
    expect(ended?.data['successor']).toBe(sub);
    // The new account: the address's verified password, and nothing else.
    const credentials = await query<{ provider_type: string; external_sub: string; data: unknown }>(
      `SELECT provider_type, external_sub, credential_data AS data
         FROM user_credentials WHERE user_id = $1`,
      [sub]
    );
    expect(credentials).toEqual([
      {
        provider_type: 'password',
        external_sub: email,
        data: expect.objectContaining({ email_verified: true }),
      },
    ]);
    // Never linked: the new account's registration event is its own, and no
    // event of the new account names the old one but the end.
    const named = await query<{ type: string }>(
      `SELECT type FROM events WHERE subject_id = $1 AND (actor_id = $2 OR data::text LIKE '%' || $2 || '%')`,
      [sub, oldId]
    );
    expect(named).toEqual([]);
    const registered = await query<{ data: Record<string, unknown> }>(
      "SELECT data FROM events WHERE type = 'urn:qauth:event:user.registered:v1-rc.0' AND subject_id = $1",
      [sub]
    );
    expect(registered).toHaveLength(1);
    expect(registered[0]?.data).toMatchObject({ method: 'password' });
  }

  // ── The cases ─────────────────────────────────────────────────────────

  it('ends it with the new password after the code of a reset, queues the back-channel logouts of its sub, and registers the address under a new sub', async () => {
    const email = `reset-${randomUUID()}@example.test`;
    const oldId = await unclaimedAccount(email);
    const { sid, notified, silent, owned } = await furnish(oldId);
    // The reset goes on as a registration, whatever the realm's sign-up says.
    await realmAllowsSignUp(false);

    const jar = new CookieJar();
    const pkce = pkcePair();
    const id = interactionIdOf(await authorize(jar, {}, pkce.challenge));
    await answer(jar, id, IDENTIFIER, { login_hint: email });
    expect((await read(id)).step).toBe(PASSWORD);
    await answer(jar, id, PASSWORD_RESET);
    // The address's mailbox gets the code: the account is not withheld.
    const sent = await mailed(email);
    expect(sent.template).toBe('code');

    const coded = await answer(jar, id, EMAIL_CODE, { otp: sent.code ?? '' });
    expect(coded.statusCode, coded.body).toBe(303);
    // The code ends nothing yet: a person who leaves here loses nothing.
    expect((await holdings(oldId))['users']).toBe(1);

    // Then the new password, as a registration's, which ends the account.
    const asked = await read(id);
    expect(asked.step).toBe(NEW_PASSWORD);
    expect(asked.params?.[NEW_PASSWORD]).toMatchObject({ purpose: 'register' });
    const done = await answer(jar, id, NEW_PASSWORD, { new_password: NEW_PASSWORD_VALUE });
    expect(jar.header() ?? '').not.toContain('qauth_session');
    expect((await holdings(oldId))['users']).toBe(0);
    // A back-channel logout for the old sub is queued for the app with a
    // back-channel logout URI, and none for the app without one.
    const notices = await query<{ client_id: string; data: Record<string, unknown> }>(
      'SELECT client_id, data FROM events WHERE type = $1 AND subject_id = $2',
      [CLIENT_SESSION_ENDED, oldId]
    );
    expect(notices).toEqual([
      { client_id: notified.clientId, data: { sid, reason: 'account_disabled' } },
    ]);
    expect(notices.map((notice) => notice.client_id)).not.toContain(silent.clientId);
    // The client it owned is deleted, with an event.
    expect(
      await query(
        "SELECT 1 FROM events WHERE type = 'urn:qauth:event:client.deleted:v1-rc.0' AND subject_id = $1",
        [owned]
      )
    ).toHaveLength(1);

    const sub = await subjectOf(jar, done, pkce.verifier);
    await expectNewAccount(oldId, email, sub);
    expect((await endEvents())[0]?.data['flow']).toBe('reset');
  });

  it('ends it with the new password after the code of a registration of its address, and registers it under a new sub', async () => {
    await realmAllowsSignUp(true);
    await query('UPDATE oauth_clients SET hosted_flows = $2::jsonb WHERE id = $1', [
      clientRowId,
      JSON.stringify(['register']),
    ]);
    const email = `register-${randomUUID()}@example.test`;
    const oldId = await unclaimedAccount(email);
    await furnish(oldId);

    const jar = new CookieJar();
    const pkce = pkcePair();
    const id = interactionIdOf(await authorize(jar, { prompt: 'create' }, pkce.challenge));
    await answer(jar, id, IDENTIFIER, { login_hint: email });
    // The mail a new address gets: the account is unclaimed.
    const sent = await mailed(email);
    expect(sent.template).toBe('code');
    await answer(jar, id, EMAIL_CODE, { otp: sent.code ?? '' });
    expect((await read(id)).step).toBe(NEW_PASSWORD);
    expect((await holdings(oldId))['users']).toBe(1);
    const done = await answer(jar, id, NEW_PASSWORD, { new_password: NEW_PASSWORD_VALUE });

    const sub = await subjectOf(jar, done, pkce.verifier);
    await expectNewAccount(oldId, email, sub);
    expect((await endEvents())[0]?.data['flow']).toBe('register');
  });

  it('never ends an account a wallet created, whose later password is not its primary credential', async () => {
    await realmAllowsSignUp(true);
    await query('UPDATE oauth_clients SET hosted_flows = $2::jsonb WHERE id = $1', [
      clientRowId,
      JSON.stringify(['register']),
    ]);
    const email = `wallet-${randomUUID()}@example.test`;
    const wallet = await server().repositories.users.create(
      { realmId },
      { providerType: 'wallet', externalSub: `did:jwk:${randomUUID()}`, credentialData: {} }
    );
    await query(
      `INSERT INTO user_credentials (realm_id, user_id, provider_type, external_sub, credential_data)
       VALUES ($1, $2, 'password', $3, '{"password_hash":"h","email_verified":false}'::jsonb)`,
      [realmId, wallet.id, email]
    );

    const jar = new CookieJar();
    const id = interactionIdOf(await authorize(jar, { prompt: 'create' }));
    await answer(jar, id, IDENTIFIER, { login_hint: email });
    const sent = await mailed(email);
    expect(sent.template).toBe('account_exists');
    await answer(jar, id, EMAIL_CODE, { otp: sent.code ?? '' });
    // Its owner is helped to sign in; nothing is ended or created.
    expect((await read(id)).step).toBe(PASSWORD);
    expect(await query('SELECT 1 FROM users WHERE id = $1', [wallet.id])).toHaveLength(1);
    expect(
      await query(
        "SELECT 1 FROM user_credentials WHERE user_id = $1 AND provider_type = 'wallet'",
        [wallet.id]
      )
    ).toHaveLength(1);
    expect(await endEvents()).toEqual([]);
  });

  it('closes the account page, and the passkey and TOTP enrolments it starts, to an unclaimed account', async () => {
    if (signCookie === undefined) throw new Error('server not booted');
    const email = `page-${randomUUID()}@example.test`;
    const userId = await unclaimedAccount(email);
    const session = await server().sessionService.create({
      realmId,
      userId,
      authTime: Date.now() - 1_000,
      amr: ['pwd'],
      ipAddress: '192.0.2.10',
      userAgent: 'agent',
    });
    const cookie = await signCookie({ sid: session.sid, realmId });

    const page = await server().inject({
      method: 'GET',
      url: ACCOUNT_PAGE,
      headers: { cookie },
    });
    expect(page.statusCode, page.body).toBe(403);
    expect(page.body).toContain('Confirm your email address');
    for (const path of ['/passkeys/add', '/totp/setup']) {
      const posted = await server().inject({
        method: 'POST',
        url: `${ACCOUNT_PAGE}${path}`,
        headers: { ...FORM, ...SAME_ORIGIN, cookie },
        payload: new URLSearchParams({ csrf: 'unused' }).toString(),
      });
      expect(posted.statusCode, `${path}: ${posted.body}`).toBe(403);
      expect(posted.body).toContain('Confirm your email address');
    }
    expect(
      await query(
        "SELECT 1 FROM user_credentials WHERE user_id = $1 AND provider_type IN ('webauthn', 'totp')",
        [userId]
      )
    ).toHaveLength(0);

    // Once its address is proved, the page opens.
    await query(
      `UPDATE user_credentials SET credential_data = credential_data || '{"email_verified": true}'::jsonb
        WHERE user_id = $1 AND provider_type = 'password'`,
      [userId]
    );
    const opened = await server().inject({
      method: 'GET',
      url: ACCOUNT_PAGE,
      headers: { cookie },
    });
    expect(opened.statusCode, opened.body).toBe(200);
  });
});
