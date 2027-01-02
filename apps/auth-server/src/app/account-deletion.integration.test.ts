import { randomUUID } from 'node:crypto';

import type { EngineMail } from '@qauth-labs/fastify-plugin-email';
import * as contract from '@qauth-labs/shared-account-contract';
import { requireDockerOrSkip } from '@qauth-labs/shared-testing';
import type { FastifyInstance, LightMyRequestResponse } from 'fastify';
import {
  afterAll,
  assert,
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
  E2E_REALM_NAME,
  type E2eInfrastructure,
  generateJwtPem,
  registerPasswordAccount,
  resetE2eState,
  startE2eInfrastructure,
} from '../testing/e2e-harness';

/**
 * A PERSON DELETES THEIR OWN ACCOUNT THROUGH THE ACCOUNT API (#692; ADR-020
 * §3, ADR-018 §3, ADR-019 Decision 7), against a real Postgres and Redis, one
 * case per acceptance criterion:
 *
 * - the deletion needs a fresh sign-in, whose session has not ended since, and
 *   the typed confirmation, and refuses an act-chain token;
 * - after it, no row names the account but the audit rows and the events;
 * - its refresh tokens fail, and one back-channel logout per session and app
 *   is queued;
 * - with the realm's `accounts.allowSelfDeletion` off, it is refused;
 * - the last mail goes to the account's address, when it has one;
 *
 * and an admin's account, one that owns an agent (#1664), one that signs in only
 * through a provider, and two deletions at once.
 *
 * Tokens are minted as the code exchange mints the account API's (`auth_time`,
 * `amr`, `sid`), for the account console's backend. The engine's mails are
 * read from the mail service the server sends them through.
 *
 * Locally the suite skips when no Docker daemon is reachable; on CI it fails
 * (`requireDockerOrSkip`).
 */

const ACCOUNT_AUDIENCE = contract.ACCOUNT_API_AUDIENCE;
const DELETION = `${contract.ACCOUNT_API_PREFIX}/deletion`;
const CONFIRMED = { confirmation: contract.DELETION_CONFIRMATION };
const EVENT = (name: string) => `urn:qauth:event:${name}:v1-rc.0`;
const REFUSED = EVENT('request.account_operation_refused');

/** The events of a deletion, as the store holds them. */
interface EventRow extends Record<string, unknown> {
  type: string;
  category: string;
  actor_type: string | null;
  actor_id: string | null;
  subject_id: string | null;
  client_id: string | null;
  data: Record<string, unknown>;
}

describe('the account API’s deletion of the account (#692, real containers)', () => {
  let infra: E2eInfrastructure | undefined;
  let booted: BootedAuthServer | undefined;
  let dockerUp = false;
  let realmId = '';
  let accounts = 0;
  /** The engine mails, by address, in order. */
  const mails = new Map<string, EngineMail[]>();

  beforeAll(async () => {
    dockerUp = await requireDockerOrSkip();
    if (!dockerUp) return;
    infra = await startE2eInfrastructure();
    booted = await bootAuthServer({
      ...baseEnvironment(infra, await generateJwtPem()),
    });
    const { emailService } = booted.app;
    const original = emailService.sendEngineMail.bind(emailService);
    emailService.sendEngineMail = async (
      realm,
      to,
      mail: EngineMail,
      context
    ) => {
      mails.set(to, [...(mails.get(to) ?? []), mail]);
      return original(realm, to, mail, context);
    };
  }, 240_000);

  afterAll(async () => {
    await booted?.close();
    await infra?.teardown();
  });

  beforeEach(async (ctx) => {
    if (!dockerUp || !booted) {
      ctx.skip();
      return;
    }
    await resetE2eState(booted.app);
    mails.clear();
    const realm =
      await booted.app.repositories.realms.findByName(E2E_REALM_NAME);
    if (!realm) throw new Error('default realm missing');
    realmId = realm.id;
  });

  function app(): FastifyInstance {
    if (!booted) throw new Error('server not booted');
    return booted.app;
  }

  async function query<Row extends Record<string, unknown>>(
    sql: string,
    params: unknown[]
  ): Promise<Row[]> {
    return (await app().dbPool.query<Row>(sql, params)).rows;
  }

  // ── Accounts and what they hold ────────────────────────────────────────

  /** A verified password account: its id and address. */
  async function passwordAccount(): Promise<{ userId: string; email: string }> {
    const email = `deletion-${++accounts}-${randomUUID()}@example.com`;
    return { userId: await registerPasswordAccount(app(), email), email };
  }

  /** An account whose only credential is a passkey: it has no address. */
  async function passkeyOnlyAccount(): Promise<string> {
    const created = await app().repositories.users.create(
      { realmId },
      {
        providerType: 'webauthn',
        externalSub: `cGFzc2tleS1vbmx5${++accounts}`,
        credentialData: {
          public_key: 'pQECAyYgASFYIK_voW-Xypst',
          algorithm: -7,
          sign_count: 0,
          transports: ['internal'],
          backup_eligible: true,
          backed_up: true,
          aaguid: '00000000-0000-0000-0000-000000000000',
          rp_id: 'auth.example.com',
          user_handle: `dXNlci1oYW5kbGU${accounts}`,
          nickname: null,
          created_at: Date.now(),
          last_used_at: null,
          sign_counter_regressed_at: null,
        },
      }
    );
    return created.id;
  }

  /** A live browser session of the account that signed in to `clients`. */
  async function session(
    userId: string,
    clients: ReadonlyArray<{ id: string }>
  ): Promise<string> {
    const row = await app().repositories.sessions.create({
      realmId,
      userId,
      authTime: Date.now() - 1_000,
      amr: ['pwd'],
      expiresAt: Date.now() + 3_600_000,
    });
    for (const client of clients) {
      await query(
        'INSERT INTO session_clients (session_id, oauth_client_id) VALUES ($1, $2)',
        [row.id, client.id]
      );
    }
    return row.id;
  }

  /** A public app of the realm, with a back-channel logout URI when given; owned by `developerId`, if any. */
  async function client(
    uri: string | null,
    developerId: string | null = null
  ): Promise<{ id: string; clientId: string }> {
    const clientId = `app-${randomUUID()}`;
    const [row] = await query<{ id: string }>(
      `INSERT INTO oauth_clients
         (realm_id, client_id, client_secret_hash, name, redirect_uris, grant_types, scopes,
          token_endpoint_auth_method, developer_id,
          backchannel_logout_uri, backchannel_logout_uri_source)
       VALUES ($1, $2, 'h', 'App', '["https://rp.example/cb"]',
               '["authorization_code", "refresh_token"]', '["openid"]', 'none', $3, $4, $5)
       RETURNING id::text AS id`,
      [realmId, clientId, developerId, uri, uri === null ? null : 'client']
    );
    assert.isDefined(row);
    return { id: row.id, clientId };
  }

  /** A refresh token of the account at `app_`, with the consent it rests on: its value. */
  async function refreshToken(
    userId: string,
    app_: { id: string }
  ): Promise<string> {
    await app().repositories.oauthConsents.upsertGrant(
      realmId,
      userId,
      app_.id,
      ['openid']
    );
    const { token: value, tokenHash } = app().jwtUtils.generateRefreshToken();
    await app().repositories.refreshTokens.create({
      tokenHash,
      userId,
      oauthClientId: app_.id,
      familyCreatedAt: Date.now(),
      familySessionExpiresAt: null,
      consentBasis: 'user' as const,
      authTime: Date.now() - 1_000,
      amr: ['pwd'],
      upstream: null,
      treeId: null,
      grantedAud: null,
      authorizationDetails: null,
      agentId: null,
      scopes: ['openid'],
      expiresAt: Date.now() + 600_000,
    });
    return value;
  }

  function refresh(
    clientId: string,
    value: string
  ): Promise<LightMyRequestResponse> {
    return app().inject({
      method: 'POST',
      url: '/oauth/token',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      payload: new URLSearchParams({
        grant_type: 'refresh_token',
        refresh_token: value,
        client_id: clientId,
      }).toString(),
    });
  }

  /**
   * Change a realm's policies through the policy store, at the counter it has
   * now, and drop the resolver's host cache so the next request reads the row.
   */
  async function updatePolicies(patch: Record<string, unknown>): Promise<void> {
    const current = await app().policyStore.get(realmId);
    if (current === undefined)
      throw new Error(`no policies for realm ${realmId}`);
    await app().policyStore.update(realmId, patch, {
      expectedVersion: current.version,
    });
    app().realmHostCache.clear();
  }

  // ── Tokens and calls ───────────────────────────────────────────────────

  /**
   * An account API token of a sign-in `secondsAgo` old, as the code exchange
   * mints it: it names a live session of its own in `sid`, unless `sid` names
   * another, or is `null` for one a refresh minted.
   */
  async function token(
    userId: string,
    secondsAgo = 5,
    claims: {
      amr?: readonly string[];
      act?: { sub: string };
      sid?: string | null;
    } = {}
  ): Promise<string> {
    const { sid = await session(userId, []), ...rest } = claims;
    return signTestAccessToken(
      app(),
      { id: realmId },
      {
        sub: userId,
        clientId: 'account-console',
        aud: ACCOUNT_AUDIENCE,
        scope: 'qauth:account:read qauth:account:write',
        authTime: (Math.floor(Date.now() / 1000) - secondsAgo) * 1000,
        amr: ['pwd'],
        ...(sid === null ? {} : { sid }),
        ...rest,
      }
    );
  }

  function preview(bearer: string): Promise<LightMyRequestResponse> {
    return app().inject({
      method: 'GET',
      url: DELETION,
      headers: { authorization: `Bearer ${bearer}` },
    });
  }

  function remove(
    bearer: string,
    body: unknown = CONFIRMED
  ): Promise<LightMyRequestResponse> {
    return app().inject({
      method: 'POST',
      url: DELETION,
      headers: {
        authorization: `Bearer ${bearer}`,
        'content-type': 'application/json',
      },
      payload: JSON.stringify(body),
    });
  }

  async function exists(userId: string): Promise<boolean> {
    return (
      (await app().repositories.users.findById(realmId, userId)) !== undefined
    );
  }

  /** The templates mailed to `address`, in order. */
  function templatesTo(address: string): string[] {
    return (mails.get(address) ?? []).map((mail) => mail.template);
  }

  function eventsOf(types: readonly string[]): Promise<EventRow[]> {
    return query<EventRow>(
      `SELECT type, category, actor_type, actor_id, subject_id, client_id, data
         FROM events WHERE realm_id = $1 AND type = ANY($2) ORDER BY seq`,
      [realmId, types]
    );
  }

  /** The tables that hold a row naming `id` in any column, but the event store's. */
  async function tablesNaming(id: string): Promise<string[]> {
    const tables = await query<{ name: string }>(
      `SELECT c.relname AS name FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p') AND NOT c.relispartition
        ORDER BY 1`,
      []
    );
    expect(tables.length).toBeGreaterThan(40);
    const found: string[] = [];
    for (const { name } of tables) {
      if (name === 'events') continue;
      const rows = await query(
        `SELECT 1 FROM "${name}" t WHERE row_to_json(t)::text LIKE '%' || $1 || '%' LIMIT 1`,
        [id]
      );
      if (rows.length > 0) found.push(name);
    }
    return found;
  }

  // ── The preview ────────────────────────────────────────────────────────

  it('shows what a deletion removes, and whether the person may delete', async () => {
    const { userId } = await passwordAccount();
    const app_ = await client(null);
    await session(userId, []);
    await refreshToken(userId, app_);
    const owned = await client(null, userId);
    await query(
      `INSERT INTO api_keys (realm_id, client_id, developer_id, name, key_hash, prefix, last4)
       VALUES ($1, $2, $3, 'laptop', 'h', $4, 'abcd')`,
      [realmId, owned.id, userId, `qk_${randomUUID()}`]
    );

    // A stale sign-in reads it: only the deletion needs a fresh one.
    const answer = await preview(await token(userId, 3_600));

    expect(answer.statusCode, answer.body).toBe(200);
    expect(answer.headers['cache-control']).toBe('no-store');
    const [live] = await query<{ count: number }>(
      'SELECT count(*)::int AS count FROM sessions WHERE user_id = $1 AND revoked_at IS NULL',
      [userId]
    );
    assert.isDefined(live);
    expect(live.count).toBeGreaterThan(0);
    expect(answer.json()).toEqual({
      allowed: true,
      sessions: live.count,
      consents: 1,
      credentials: 1,
      clients: 1,
      apiKeys: 1,
    });
  });

  // ── The owner of an agent ──────────────────────────────────────────────

  it('keeps an account that owns an agent, active or not, and everything it holds (#1664)', async () => {
    const { userId, email } = await passwordAccount();
    const { agents } = app().repositories;
    const agent = await agents.create(realmId, {
      handle: 'release-bot',
      displayName: 'Release bot',
      ownerUserId: userId,
    });
    if (agent === 'handle_taken') throw new Error('the handle is taken');
    const app_ = await client(null);
    const refresh_ = await refreshToken(userId, app_);

    for (const active of [true, false]) {
      await agents.update(
        realmId,
        agent.id,
        { active },
        active ? agent.version : agent.version + 1
      );
      const bearer = await token(userId);
      expect((await preview(bearer)).json()).toMatchObject({ allowed: false });
      const refused = await remove(bearer);
      expect(refused.statusCode, refused.body).toBe(409);
      expect(refused.json()).toMatchObject({ code: 'conflict' });
      // Nothing ended on the way: the same token reads on.
      expect((await preview(bearer)).statusCode).toBe(200);
    }

    expect(await exists(userId)).toBe(true);
    expect(await agents.findById(realmId, agent.id)).toBeDefined();
    expect((await refresh(app_.clientId, refresh_)).statusCode).toBe(200);
    expect(
      await eventsOf([EVENT('user.deleted'), EVENT('user.signed_out')])
    ).toEqual([]);
    expect(templatesTo(email)).toEqual([]);
  });

  // ── What it asks for ───────────────────────────────────────────────────

  it('needs a fresh sign-in and the typed confirmation, and refuses an act-chain token', async () => {
    const { userId, email } = await passwordAccount();

    const stale = await remove(await token(userId, 600));
    expect(stale.statusCode, stale.body).toBe(401);
    expect(stale.headers['www-authenticate']).toBe(
      'Bearer error="insufficient_user_authentication", max_age="300"'
    );

    const delegated = await remove(
      await token(userId, 5, { act: { sub: randomUUID() } })
    );
    expect(delegated.statusCode, delegated.body).toBe(403);
    expect(delegated.json()).toMatchObject({ code: 'delegated_token_refused' });

    for (const body of [
      {},
      { confirmation: '' },
      { confirmation: 'yes' },
      { ...CONFIRMED, x: 1 },
    ]) {
      const unconfirmed = await remove(await token(userId), body);
      expect(unconfirmed.statusCode, unconfirmed.body).toBe(400);
      expect(unconfirmed.json()).toMatchObject({ code: 'validation_error' });
    }

    expect(await exists(userId)).toBe(true);
    expect(templatesTo(email)).not.toContain('account_deleted');
    expect((await eventsOf([REFUSED])).map((event) => event.data)).toEqual([
      {
        operation: 'account.deletion.create',
        reason: 'authentication_too_old',
        maxAge: 300,
      },
      { operation: 'account.deletion.create', reason: 'delegated_token' },
    ]);
    expect(await eventsOf([EVENT('user.deleted')])).toEqual([]);
  });

  it('needs the session behind the token to be live: one the person ended deletes nothing', async () => {
    const { userId, email } = await passwordAccount();
    const neighbour = await passwordAccount();
    // Someone else's sign-in, seconds old, and the person's own answer to it.
    const theirs = await token(userId);
    const ended = await app().inject({
      method: 'POST',
      url: `${contract.ACCOUNT_API_PREFIX}/sessions/end-all`,
      headers: { authorization: `Bearer ${await token(userId)}` },
    });
    expect(ended.statusCode, ended.body).toBeLessThan(300);
    mails.clear();

    for (const bearer of [
      theirs,
      // A refresh minted it: it names no session.
      await token(userId, 5, { sid: null }),
      await token(userId, 5, { sid: await session(neighbour.userId, []) }),
    ]) {
      const refused = await remove(bearer);
      expect(refused.statusCode, refused.body).toBe(401);
      expect(refused.headers['www-authenticate']).toBe(
        'Bearer error="insufficient_user_authentication", max_age="0"'
      );
    }
    expect(await exists(userId)).toBe(true);
    expect(await eventsOf([EVENT('user.deleted')])).toEqual([]);
    expect(templatesTo(email)).toEqual([]);

    // The person signs in again, and deletes it.
    expect((await remove(await token(userId))).statusCode).toBe(204);
    expect(await exists(userId)).toBe(false);
  });

  // ── The deletion ───────────────────────────────────────────────────────

  it('leaves no row of the account, ends its refresh tokens, queues a logout per session and app, records it and mails its address', async () => {
    const { userId, email } = await passwordAccount();
    const neighbour = await passwordAccount();
    const withUriA = await client('https://rp-a.example/logout');
    const withUriB = await client('https://rp-b.example/logout');
    const withoutUri = await client(null);
    const first = await session(userId, [withUriA, withUriB, withoutUri]);
    const second = await session(userId, [withUriA]);
    const theirs = await session(neighbour.userId, [withUriA]);
    const owned = await client(null, userId);
    const key = `qk_${randomUUID()}`;
    await query(
      `INSERT INTO api_keys (realm_id, client_id, developer_id, name, key_hash, prefix, last4)
       VALUES ($1, $2, $3, 'laptop', 'h', $4, 'abcd')`,
      [realmId, owned.id, userId, key]
    );
    // A refresh token the app rotates until the account is gone.
    const rotated = await refresh(
      withUriA.clientId,
      await refreshToken(userId, withUriA)
    );
    expect(rotated.statusCode, rotated.body).toBe(200);
    const bearer = await token(userId);
    expect(await tablesNaming(userId)).toEqual(
      expect.arrayContaining([
        'users',
        'user_credentials',
        'sessions',
        'oauth_consents',
      ])
    );
    mails.clear();

    const deleted = await remove(bearer);
    expect(deleted.statusCode, deleted.body).toBe(204);
    expect(deleted.body).toBe('');
    expect(deleted.headers['cache-control']).toBe('no-store');

    // No row names it, in any table; the events keep its id (ADR-018 §3).
    expect(await tablesNaming(userId)).toEqual([]);
    expect(await tablesNaming(owned.clientId)).toEqual([]);
    expect(await tablesNaming(key)).toEqual([]);
    // The app it signed in to, and another person of it, stay.
    expect(
      await query('SELECT 1 FROM oauth_clients WHERE id = $1', [withUriA.id])
    ).toHaveLength(1);
    expect(await exists(neighbour.userId)).toBe(true);
    expect(
      await query(
        'SELECT 1 FROM sessions WHERE id = $1 AND revoked_at IS NULL',
        [theirs]
      )
    ).toHaveLength(1);

    // Its refresh token fails, and so does the token that deleted it.
    const after = await refresh(
      withUriA.clientId,
      rotated.json<{ refresh_token: string }>().refresh_token
    );
    expect(after.statusCode, after.body).toBe(400);
    expect(after.json()).toMatchObject({ error: 'invalid_grant' });
    expect((await preview(bearer)).statusCode).toBe(401);
    expect((await remove(bearer)).statusCode).toBe(401);

    // One logout per ended session and app with a URI, for the account's sub.
    const notices = (
      await eventsOf([EVENT('user.client_session_ended')])
    ).filter((event) => [first, second].includes(String(event.data['sid'])));
    expect(
      notices
        .map(
          (event) => `${String(event.data['sid'])} ${String(event.client_id)}`
        )
        .sort()
    ).toEqual(
      [
        `${first} ${withUriA.clientId}`,
        `${first} ${withUriB.clientId}`,
        `${second} ${withUriA.clientId}`,
      ].sort()
    );
    for (const notice of notices) {
      expect(notice).toMatchObject({
        subject_id: userId,
        data: { reason: 'account_disabled' },
      });
    }

    // The record: every session at once, the client, then the account.
    const recorded = await eventsOf([
      EVENT('user.signed_out'),
      EVENT('client.deleted'),
      EVENT('user.deleted'),
    ]);
    expect(
      recorded.map(({ type, category, subject_id }) => ({
        type,
        category,
        subject_id,
      }))
    ).toEqual([
      { type: EVENT('user.signed_out'), category: 'user', subject_id: userId },
      {
        type: EVENT('client.deleted'),
        category: 'user',
        subject_id: owned.clientId,
      },
      { type: EVENT('user.deleted'), category: 'admin', subject_id: userId },
    ]);
    for (const event of recorded) {
      expect(event).toMatchObject({
        actor_type: 'user',
        actor_id: userId,
        data: {},
      });
    }

    await vi.waitFor(
      () => expect(templatesTo(email)).toEqual(['account_deleted']),
      {
        timeout: 5_000,
        interval: 20,
      }
    );
    expect([...mails.keys()]).toEqual([email]);

    // The address is free: a new account takes it.
    expect(await registerPasswordAccount(app(), email)).not.toBe(userId);
  });

  it('deletes an account with no address, and mails nobody', async () => {
    const userId = await passkeyOnlyAccount();

    const deleted = await remove(
      await token(userId, 5, { amr: ['pop', 'mfa'] })
    );

    expect(deleted.statusCode, deleted.body).toBe(204);
    expect(await exists(userId)).toBe(false);
    expect([...mails.keys()]).toEqual([]);
  });

  it('takes one of two deletions at once: the other finds no account', async () => {
    const { userId, email } = await passwordAccount();
    const bearer = await token(userId);
    mails.clear();

    const answers = await Promise.all([remove(bearer), remove(bearer)]);

    expect(answers.map((answer) => answer.statusCode).sort()).toEqual([
      204, 401,
    ]);
    expect(await eventsOf([EVENT('user.deleted')])).toHaveLength(1);
    await vi.waitFor(
      () => expect(templatesTo(email)).toEqual(['account_deleted']),
      {
        timeout: 5_000,
        interval: 20,
      }
    );
  });

  // ── What it refuses ────────────────────────────────────────────────────

  it('refuses with the realm’s policy off, and says so before anyone tries', async () => {
    const { userId, email } = await passwordAccount();
    const held = await session(userId, []);
    await updatePolicies({ accounts: { allowSelfDeletion: false } });
    mails.clear();

    expect((await preview(await token(userId))).json()).toMatchObject({
      allowed: false,
    });
    const refused = await remove(await token(userId));
    expect(refused.statusCode, refused.body).toBe(403);
    expect(refused.json()).toMatchObject({ code: 'disabled_by_realm' });

    expect(await exists(userId)).toBe(true);
    expect(
      await query(
        'SELECT 1 FROM sessions WHERE id = $1 AND revoked_at IS NULL',
        [held]
      )
    ).toHaveLength(1);
    expect(templatesTo(email)).toEqual([]);

    // On again, the same person deletes it.
    await updatePolicies({ accounts: { allowSelfDeletion: true } });
    expect((await remove(await token(userId))).statusCode).toBe(204);
  });

  it('says before anyone tries that an account with only a provider’s sign-in is an admin’s to delete', async () => {
    const { id: userId } = await app().repositories.users.create(
      { realmId },
      {
        providerType: 'oidc_acme',
        externalSub: `upstream-${randomUUID()}`,
        credentialData: {
          kind: 'upstream',
          iss: 'https://idp.acme.example',
          verified: true,
        },
      }
    );

    // Its sign-in adds no `amr` value, so none proves a factor.
    const signedIn = await token(userId, 5, { amr: [] });
    expect((await preview(signedIn)).json()).toMatchObject({
      allowed: false,
      credentials: 1,
    });
    expect((await remove(signedIn)).statusCode).toBe(401);
    expect(await exists(userId)).toBe(true);
  });

  it('refuses an admin’s account: only an admin deletes it, whatever the realm’s policy says', async () => {
    const { userId } = await passwordAccount();
    const held = await session(userId, []);
    await query(
      `INSERT INTO admin_grants (user_id, built_in_role, target_realm_id) VALUES ($1, 'viewer', $2)`,
      [userId, realmId]
    );

    expect((await preview(await token(userId))).json()).toMatchObject({
      allowed: false,
    });
    const refused = await remove(await token(userId));
    expect(refused.statusCode, refused.body).toBe(409);
    expect(refused.json()).toMatchObject({ code: 'conflict' });

    expect(await exists(userId)).toBe(true);
    expect(
      await query(
        'SELECT 1 FROM sessions WHERE id = $1 AND revoked_at IS NULL',
        [held]
      )
    ).toHaveLength(1);
  });
});
