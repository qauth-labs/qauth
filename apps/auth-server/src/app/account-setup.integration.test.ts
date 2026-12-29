import { createHash, randomBytes } from 'node:crypto';

import type { EngineMail } from '@qauth-labs/fastify-plugin-email';
import {
  ACCOUNT_STATUS_PATH,
  CEREMONY_PAGE_PREFIX,
  INTERACTION_API_PREFIX,
  stepUrn,
} from '@qauth-labs/shared-interaction-contract';
import {
  requireDockerOrSkip,
  truncateDomainTablesStatement,
} from '@qauth-labs/shared-testing';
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

import { redactLoggedUrl } from '../config/logger';
import {
  baseEnvironment,
  bootAuthServer,
  type BootedAuthServer,
  CookieJar,
  E2E_PASSWORD,
  E2E_REALM_NAME,
  type E2eInfrastructure,
  generateJwtPem,
  type PemKeyPair,
  startE2eInfrastructure,
} from '../testing/e2e-harness';
import { softPasskey } from '../testing/soft-passkey';

/**
 * THE SET-UP OF AN ACCOUNT AN ADMIN CREATED (#1388; ADR-019 Decision 7,
 * ADR-020 §3, `graphs/flows/core/account-setup`), end to end against real
 * Postgres and Redis. The account and its link are made as `users.create`
 * and `users.links.copy` make them (`users.invite`, `users.issueSetupLink`),
 * with a token whose hash alone the database keeps; the link is
 * `/auth/pass?pass=<token>`, and the Interaction API's `account_setup` step
 * sets the account's first password or passkey. It proves the issue's
 * criteria:
 *
 * - An invited user opens the link, sets a password and signs in with it: no
 *   password credential before, one after.
 * - With passkeys on, the user sets a passkey on the same page, and the
 *   invited address is told of it (#693).
 * - A second use fails; an unknown, a used, an expired and another realm's
 *   token get the same answer, and so do links of accounts that may not be
 *   set up: the page tells nobody whether an account exists.
 * - A scanner that opens the link first spends nothing.
 * - No answer, event or log line holds the token, and the redirect holds the
 *   interaction id alone.
 *
 * Locally the suite skips when no Docker daemon is reachable; on CI it fails
 * (`requireDockerOrSkip`).
 */

const ORIGIN = 'https://auth.example.com';
const RP_ID = 'auth.example.com';
const SETUP = stepUrn('account_setup');
const NEW_PASSWORD = stepUrn('new_password');
const IDENTIFIER = stepUrn('identifier');
const PASSWORD = stepUrn('password');
const WEBAUTHN_GET = stepUrn('webauthn_get');
const WEBAUTHN_CREATE = stepUrn('webauthn_create');
const FORM = { 'content-type': 'application/x-www-form-urlencoded' };
/** A post from a page of the realm origin, as the ceremony app's pages send it. */
const SAME_ORIGIN = { origin: ORIGIN, 'sec-fetch-site': 'same-origin' };
const DAY = 24 * 60 * 60 * 1000;
const INVALID_PAGE = 'This link is no longer valid';

/** The step view the ceremony page reads. */
interface StepView {
  readonly step: string;
  readonly csrf: string;
  readonly alternatives?: readonly string[];
  readonly params?: Record<string, Record<string, unknown>>;
  readonly error?: string;
}

/** A set-up in progress: its browser and its interaction id. */
interface Flow {
  readonly jar: CookieJar;
  readonly id: string;
}

/** A new set-up token, as `drawLinkToken` draws one: 32 bytes, base64url. */
function newToken(): { readonly token: string; readonly hash: Buffer } {
  const bytes = randomBytes(32);
  return {
    token: bytes.toString('base64url'),
    hash: createHash('sha256').update(bytes).digest(),
  };
}

describe('the set-up of an account an admin created (#1388, real containers)', () => {
  let infra: E2eInfrastructure | undefined;
  let jwt: PemKeyPair | undefined;
  let dockerUp = false;
  const booted: BootedAuthServer[] = [];
  /** Every log line of the servers booted in a test, at debug. */
  const logLines: string[] = [];

  beforeAll(async () => {
    dockerUp = await requireDockerOrSkip();
    if (!dockerUp) return;
    infra = await startE2eInfrastructure();
    jwt = await generateJwtPem();
  }, 240_000);

  afterAll(async () => {
    await infra?.teardown();
  });

  beforeEach(async (ctx) => {
    if (!dockerUp) {
      ctx.skip();
      return;
    }
    logLines.length = 0;
    const server = await bootAuthServer(variables());
    await server.app.dbPool.query(truncateDomainTablesStatement());
    await server.app.redis.flushdb();
    await server.close();
  }, 120_000);

  afterEach(async () => {
    vi.useRealTimers();
    await Promise.all(booted.splice(0).map(async (server) => server.close()));
  });

  /** A deployment with passkey sign-in on unless `passkeys` is false. */
  function variables(passkeys = true): Record<string, string> {
    if (!infra || !jwt) throw new Error('infrastructure not started');
    return {
      ...baseEnvironment(infra, jwt),
      WEBAUTHN_ENABLED: passkeys ? 'true' : 'false',
    };
  }

  async function boot(passkeys = true): Promise<FastifyInstance> {
    const server = await bootAuthServer(variables(passkeys), {
      logStream: { write: (line: string) => logLines.push(line) },
      logLevel: 'debug',
    });
    booted.push(server);
    return server.app;
  }

  async function realmIdOf(
    app: FastifyInstance,
    name = E2E_REALM_NAME
  ): Promise<string> {
    const realm =
      (await app.repositories.realms.findByName(name)) ??
      (await app.repositories.realms.create({ name, enabled: true }));
    return realm.id;
  }

  /**
   * An account `users.create` made with `address` and mailed its link: the
   * account, and the token only the mail holds.
   */
  async function invite(
    app: FastifyInstance,
    address: string | null,
    options: { readonly realm?: string; readonly lifetime?: number } = {}
  ): Promise<{ readonly userId: string; readonly token: string }> {
    const realmId = await realmIdOf(app, options.realm);
    const { token, hash } = newToken();
    const now = Date.now();
    const created = await app.db.transaction(async (tx) =>
      app.repositories.users.invite(
        realmId,
        {
          firstName: 'Grace',
          lastName: 'Hopper',
          createdAt: now,
          invitation:
            address === null
              ? null
              : {
                  address,
                  tokenHash: hash,
                  expiresAt: now + (options.lifetime ?? 3 * DAY),
                },
        },
        tx
      )
    );
    return { userId: created.id, token };
  }

  /** A copied link for the account, as `users.links.copy` makes one. */
  async function copyLink(
    app: FastifyInstance,
    userId: string
  ): Promise<string> {
    const realmId = await realmIdOf(app);
    const { token, hash } = newToken();
    const now = Date.now();
    await app.db.transaction(async (tx) =>
      app.repositories.users.issueSetupLink(
        realmId,
        userId,
        {
          address: null,
          delivery: 'copy',
          tokenHash: hash,
          createdAt: now,
          expiresAt: now + DAY,
        },
        tx
      )
    );
    return token;
  }

  /** A mailed link for the account, as `users.links.send` makes one: to its own address. */
  async function mailLink(
    app: FastifyInstance,
    userId: string
  ): Promise<string> {
    const realmId = await realmIdOf(app);
    const { token, hash } = newToken();
    const now = Date.now();
    await app.db.transaction(async (tx) =>
      app.repositories.users.issueSetupLink(
        realmId,
        userId,
        {
          address: null,
          delivery: 'mail',
          tokenHash: hash,
          createdAt: now,
          expiresAt: now + DAY,
        },
        tx
      )
    );
    return token;
  }

  /**
   * Bind a passkey or an authenticator app to the account directly, as its
   * own enrolment would, settled (never new).
   */
  async function addFactor(
    app: FastifyInstance,
    userId: string,
    type: 'webauthn' | 'totp'
  ): Promise<void> {
    const realmId = await realmIdOf(app);
    await app.repositories.userCredentials.create({
      realmId,
      userId,
      providerType: type,
      externalSub: `${type}-${randomBytes(8).toString('hex')}`,
      credentialData:
        type === 'webauthn'
          ? {
              public_key: randomBytes(32).toString('base64url'),
              algorithm: -8,
              sign_count: 0,
              transports: [],
              backup_eligible: true,
              backed_up: true,
              aaguid: '00000000-0000-0000-0000-000000000000',
              rp_id: RP_ID,
              user_handle: randomBytes(32).toString('base64url'),
              nickname: null,
              created_at: Date.now(),
              last_used_at: null,
              sign_counter_regressed_at: null,
            }
          : { secret: randomBytes(20).toString('base64url') },
    });
  }

  /** The stored hash of the account's password. */
  async function passwordHashOf(
    app: FastifyInstance,
    userId: string
  ): Promise<string> {
    const { rows } = await app.dbPool.query<{ hash: string }>(
      `SELECT credential_data->>'password_hash' AS hash FROM user_credentials
        WHERE user_id = $1 AND provider_type = 'password'`,
      [userId]
    );
    expect(rows).toHaveLength(1);
    return rows[0]?.hash ?? '';
  }

  /** An account set up with a password through its mailed invitation: the address proved. */
  async function withPassword(
    app: FastifyInstance,
    address: string,
    delivery: 'mail' | 'copy' = 'mail'
  ): Promise<string> {
    const { userId, token } = await invite(app, address);
    const link = delivery === 'mail' ? token : await copyLink(app, userId);
    flowOf(
      await answer(app, await start(app, link), SETUP, {
        new_password: E2E_PASSWORD,
      }),
      new CookieJar()
    );
    return userId;
  }

  /** Set a passkey through `token`'s link: the account then holds one. */
  async function setPasskey(
    app: FastifyInstance,
    token: string
  ): Promise<void> {
    const flow = await start(app, token);
    const options = (await read(app, flow.id)).params?.[SETUP]?.['options'] as {
      readonly challenge: string;
      readonly rp: { readonly id: string };
    };
    const user = (await personalOf(app, flow, SETUP))['user'] as { id: string };
    const saved = await answer(app, flow, SETUP, {
      webauthn_response: softPasskey(RP_ID, user.id).create(options),
    });
    flowOf(saved, flow.jar);
  }

  /** A browser that opens the set-up link. */
  async function open(
    app: FastifyInstance,
    token: string,
    jar = new CookieJar()
  ) {
    const response = await app.inject({
      method: 'GET',
      url: `/auth/pass?pass=${encodeURIComponent(token)}`,
    });
    jar.absorb(response.headers['set-cookie']);
    return response;
  }

  /** The path of a redirect, without the realm origin. */
  function locationOf(response: LightMyRequestResponse): string {
    expect(response.statusCode, response.body).toBe(303);
    const location = String(response.headers['location']);
    return location.startsWith(`${ORIGIN}/`)
      ? location.slice(ORIGIN.length)
      : location;
  }

  /** The interaction a redirect leads to: its ceremony page names its id alone. */
  function flowOf(response: LightMyRequestResponse, jar: CookieJar): Flow {
    const location = locationOf(response);
    expect(location.startsWith(CEREMONY_PAGE_PREFIX), location).toBe(true);
    const id = location.slice(CEREMONY_PAGE_PREFIX.length);
    expect(id).toMatch(/^[A-Za-z0-9_-]{43}$/);
    return { jar, id };
  }

  /** Open the link and follow it to the set-up's interaction. */
  async function start(app: FastifyInstance, token: string): Promise<Flow> {
    const jar = new CookieJar();
    return flowOf(await open(app, token, jar), jar);
  }

  /** The step read, as the ceremony app's server makes it: the id alone, no cookie. */
  async function read(app: FastifyInstance, id: string): Promise<StepView> {
    const response = await app.inject({
      method: 'GET',
      url: `${INTERACTION_API_PREFIX}/${id}`,
    });
    expect(response.statusCode, response.body).toBe(200);
    return response.json();
  }

  /** The step's personal data, which only the browser with the flow cookie reads. */
  async function personalOf(app: FastifyInstance, flow: Flow, step: string) {
    const response = await app.inject({
      method: 'GET',
      url: `${INTERACTION_API_PREFIX}/${flow.id}/personal`,
      headers: { cookie: flow.jar.header() ?? '' },
    });
    expect(response.statusCode, response.body).toBe(200);
    return (
      response.json<{ data: Record<string, Record<string, unknown>> }>().data[
        step
      ] ?? {}
    );
  }

  /** Answer the current step with a form post from the ceremony page. */
  async function answer(
    app: FastifyInstance,
    flow: Flow,
    type: string,
    fields: Record<string, string> = {}
  ): Promise<LightMyRequestResponse> {
    const { csrf } = await read(app, flow.id);
    const response = await app.inject({
      method: 'POST',
      url: `${INTERACTION_API_PREFIX}/${flow.id}/answer`,
      headers: { ...FORM, ...SAME_ORIGIN, cookie: flow.jar.header() ?? '' },
      payload: new URLSearchParams({ type, csrf, ...fields }).toString(),
    });
    flow.jar.absorb(response.headers['set-cookie']);
    return response;
  }

  async function credentialsOf(app: FastifyInstance, userId: string) {
    const { rows } = await app.dbPool.query<{
      provider_type: string;
      external_sub: string;
      email_verified: boolean | null;
    }>(
      `SELECT provider_type, external_sub, (credential_data->>'email_verified')::boolean AS email_verified
         FROM user_credentials WHERE user_id = $1 ORDER BY provider_type`,
      [userId]
    );
    return rows;
  }

  async function usedAtOf(
    app: FastifyInstance,
    userId: string
  ): Promise<string | null> {
    const { rows } = await app.dbPool.query<{ used_at: string | null }>(
      'SELECT used_at FROM user_invitations WHERE user_id = $1',
      [userId]
    );
    return rows[0]?.used_at ?? null;
  }

  async function eventsOf(app: FastifyInstance, type: string, userId: string) {
    const { rows } = await app.dbPool.query<{ data: Record<string, unknown> }>(
      'SELECT data FROM events WHERE type = $1 AND subject_id = $2 ORDER BY seq',
      [`urn:qauth:event:${type}:v1-rc.0`, userId]
    );
    return rows.map((row) => row.data);
  }

  /** Every event row of the realm, as text. */
  async function allEventText(app: FastifyInstance): Promise<string> {
    const { rows } = await app.dbPool.query<{ row: string }>(
      'SELECT row_to_json(e)::text AS row FROM events e'
    );
    return rows.map((row) => row.row).join('\n');
  }

  /** What a browser is shown: the parts of an answer every refusal must share. */
  function shownOf(response: LightMyRequestResponse) {
    return {
      status: response.statusCode,
      type: response.headers['content-type'],
      cacheControl: response.headers['cache-control'],
      referrerPolicy: response.headers['referrer-policy'],
      setsCookie: response.headers['set-cookie'] !== undefined,
      body: response.body,
    };
  }

  /**
   * Sign in to the account at the interaction a finished set-up started,
   * which no app asked for: the address, then the
   * password; an offered passkey is declined. Returns where it ends.
   */
  async function signInAfterSetUp(
    app: FastifyInstance,
    flow: Flow,
    address: string,
    password: string
  ): Promise<string> {
    for (let round = 0; round < 6; round += 1) {
      const view = await read(app, flow.id);
      let response: LightMyRequestResponse;
      if (view.step === IDENTIFIER || view.step === WEBAUTHN_GET) {
        response = await answer(app, flow, IDENTIFIER, { login_hint: address });
      } else if (view.step === PASSWORD) {
        response = await answer(app, flow, PASSWORD, { password });
      } else if (view.step === WEBAUTHN_CREATE) {
        response = await answer(app, flow, WEBAUTHN_CREATE);
      } else {
        throw new Error(`no answer for the step ${view.step}`);
      }
      const next = locationOf(response);
      if (!next.startsWith(CEREMONY_PAGE_PREFIX)) return next;
    }
    throw new Error('the sign-in never ended');
  }

  it('sets a password through a mailed link, proves the address, and signs in with it', async () => {
    const app = await boot();
    const address = 'grace@example.com';
    const { userId, token } = await invite(app, address);
    expect(await credentialsOf(app, userId)).toEqual([]);

    const flow = await start(app, token);
    const view = await read(app, flow.id);
    expect(view.step).toBe(SETUP);
    expect(view.alternatives).toEqual([]);
    expect(view.params?.[SETUP]).toMatchObject({
      password: { min_length: expect.any(Number), max_length: 256 },
      options: { rp: { id: RP_ID }, attestation: 'none' },
    });
    // The step read names nobody: the address is the browser's personal data.
    expect(JSON.stringify(view)).not.toContain(address);
    expect(await personalOf(app, flow, SETUP)).toMatchObject({
      identifier: address,
    });

    const saved = await answer(app, flow, SETUP, {
      new_password: E2E_PASSWORD,
    });
    const next = flowOf(saved, flow.jar);
    expect(next.id).not.toBe(flow.id);

    // One password, its address proved by the mailbox; the link spent.
    expect(await credentialsOf(app, userId)).toEqual([
      {
        provider_type: 'password',
        external_sub: address,
        email_verified: true,
      },
    ]);
    expect(await usedAtOf(app, userId)).not.toBeNull();
    expect(await eventsOf(app, 'user.account_set_up', userId)).toEqual([
      {
        method: 'password',
        credentialId: expect.any(String),
        delivery: 'mail',
      },
    ]);
    const { rows } = await app.dbPool.query<{
      attr_value: string;
      verified: boolean;
    }>(
      "SELECT attr_value, verified FROM user_attributes WHERE user_id = $1 AND attr_key = 'email'",
      [userId]
    );
    expect(rows).toEqual([{ attr_value: address, verified: true }]);
    // The set-up signed nobody in.
    expect(flow.jar.header() ?? '').not.toContain('__Host-qauth_session=');
    expect(await eventsOf(app, 'user.signed_in', userId)).toEqual([]);

    // The next page is a sign-in, the address its prefill.
    expect((await read(app, next.id)).step).toBe(IDENTIFIER);
    expect(await personalOf(app, next, IDENTIFIER)).toMatchObject({
      login_hint: address,
    });
    const ended = await signInAfterSetUp(app, next, address, E2E_PASSWORD);
    expect(ended).toBe(`${ACCOUNT_STATUS_PATH}?result=signed_in`);
    expect(next.jar.header() ?? '').toContain('__Host-qauth_session=');
    expect(await eventsOf(app, 'user.signed_in', userId)).toHaveLength(1);
  }, 180_000);

  it('sets a passkey on the same page when passkeys are on', async () => {
    const app = await boot();
    const sent: { readonly to: string; readonly mail: EngineMail }[] = [];
    const { emailService } = app;
    const original = emailService.sendEngineMail.bind(emailService);
    emailService.sendEngineMail = async (
      realmId,
      to,
      mail: EngineMail,
      context
    ) => {
      sent.push({ to, mail });
      return original(realmId, to, mail, context);
    };
    const address = 'ada@example.com';
    const { userId, token } = await invite(app, address);

    const flow = await start(app, token);
    const view = await read(app, flow.id);
    const options = view.params?.[SETUP]?.['options'] as {
      readonly challenge: string;
      readonly rp: { readonly id: string };
    };
    const user = (await personalOf(app, flow, SETUP))['user'] as {
      id: string;
      name: string;
    };
    expect(user.name).toBe(address);
    const passkey = softPasskey(RP_ID, user.id);

    const saved = await answer(app, flow, SETUP, {
      webauthn_response: passkey.create(options),
      nickname: 'Laptop',
    });
    flowOf(saved, flow.jar);

    expect(await credentialsOf(app, userId)).toEqual([
      {
        provider_type: 'webauthn',
        external_sub: passkey.credentialId,
        email_verified: null,
      },
    ]);
    expect(await usedAtOf(app, userId)).not.toBeNull();
    expect(await eventsOf(app, 'user.credential_added', userId)).toEqual([
      expect.objectContaining({ type: 'passkey' }),
    ]);
    expect(await eventsOf(app, 'user.account_set_up', userId)).toEqual([
      { method: 'passkey', credentialId: expect.any(String), delivery: 'mail' },
    ]);
    await expect
      .poll(() => sent, { timeout: 5_000 })
      .toEqual([
        { to: address, mail: { template: 'passkey_added', by: 'link' } },
      ]);
  }, 180_000);

  it('offers only a password while passkeys are off', async () => {
    const app = await boot(false);
    const { token } = await invite(app, 'grace@example.com');

    const flow = await start(app, token);
    expect(
      Object.keys((await read(app, flow.id)).params?.[SETUP] ?? {})
    ).toEqual(['password']);
  }, 180_000);

  it('lets one use spend the link: a second fails, and a second browser is refused', async () => {
    const app = await boot();
    const address = 'grace@example.com';
    const { userId, token } = await invite(app, address);

    const first = await start(app, token);
    const second = await start(app, token);
    flowOf(
      await answer(app, first, SETUP, { new_password: E2E_PASSWORD }),
      first.jar
    );

    // The second browser's answer finds the link spent: it stores nothing
    // and goes to the page that says the link can no longer be used.
    const late = await answer(app, second, SETUP, {
      new_password: `${E2E_PASSWORD}-2`,
    });
    expect(locationOf(late)).toBe(`${ACCOUNT_STATUS_PATH}?result=refused`);
    expect(await credentialsOf(app, userId)).toHaveLength(1);
    expect(await eventsOf(app, 'user.account_set_up', userId)).toHaveLength(1);

    // Opening the used link again starts nothing.
    const again = await open(app, token);
    expect(again.statusCode).toBe(400);
    expect(again.body).toContain(INVALID_PAGE);
    expect(again.headers['set-cookie']).toBeUndefined();
  }, 180_000);

  it('answers an unknown, used, expired, damaged and other realm token alike, and an account that may not be set up', async () => {
    const app = await boot();
    const reference = await open(app, randomBytes(32).toString('base64url'));
    expect(reference.statusCode).toBe(400);
    expect(reference.body).toContain(INVALID_PAGE);

    // Used.
    const used = await invite(app, 'used@example.com');
    flowOf(
      await answer(app, await start(app, used.token), SETUP, {
        new_password: E2E_PASSWORD,
      }),
      new CookieJar()
    );
    // Another realm's.
    const other = await invite(app, 'other@example.com', {
      realm: 'other-realm',
    });
    // An account disabled since its invitation.
    const disabled = await invite(app, 'disabled@example.com');
    const realmId = await realmIdOf(app);
    await app.db.transaction(async (tx) =>
      app.repositories.users.setEnabled(realmId, disabled.userId, false, tx)
    );
    // A mailed link of an account that holds a passkey already: a mailbox
    // adds nothing to an account that holds a credential.
    const holding = await invite(app, 'holding@example.com');
    await setPasskey(app, await copyLink(app, holding.userId));
    const remailed = newToken();
    const now = Date.now();
    await app.db.transaction(async (tx) =>
      app.repositories.users.issueSetupLink(
        realmId,
        holding.userId,
        {
          address: 'holding@example.com',
          delivery: 'mail',
          tokenHash: remailed.hash,
          createdAt: now,
          expiresAt: now + DAY,
        },
        tx
      )
    );
    // A mailed reset link of an account that holds a password and a passkey:
    // a mailbox never stands in for the passkey.
    const guarded = await invite(app, 'guarded@example.com');
    flowOf(
      await answer(app, await start(app, guarded.token), SETUP, {
        new_password: E2E_PASSWORD,
      }),
      new CookieJar()
    );
    await addFactor(app, guarded.userId, 'webauthn');
    const guardedReset = await mailLink(app, guarded.userId);

    const answers = [
      ['used', await open(app, used.token)],
      ['other realm', await open(app, other.token)],
      ['disabled account', await open(app, disabled.token)],
      ['mailed to a passkey holder', await open(app, remailed.token)],
      ['mailed reset to a passkey holder', await open(app, guardedReset)],
      ['damaged', await open(app, 'short')],
      ['absent', await app.inject({ method: 'GET', url: '/auth/pass' })],
    ] as const;
    for (const [label, response] of answers) {
      expect(shownOf(response), label).toEqual(shownOf(reference));
    }

    // Expired: the same answer once the link's 72 hours are past.
    const expiring = await invite(app, 'late@example.com');
    vi.useFakeTimers({ toFake: ['Date'] });
    vi.setSystemTime(Date.now() + 3 * DAY + 60_000);
    expect(shownOf(await open(app, expiring.token)), 'expired').toEqual(
      shownOf(reference)
    );
    vi.useRealTimers();
  }, 180_000);

  it('spends nothing when a scanner opens the link first', async () => {
    const app = await boot();
    const { userId, token } = await invite(app, 'grace@example.com');

    // A mail gateway's scanner follows the link, and drops what it got.
    const scanner = await open(app, token);
    expect(scanner.statusCode).toBe(303);
    expect(await usedAtOf(app, userId)).toBeNull();

    // The person opens it afterwards, in their own browser, and sets it up.
    const flow = await start(app, token);
    flowOf(
      await answer(app, flow, SETUP, { new_password: E2E_PASSWORD }),
      flow.jar
    );
    expect(await usedAtOf(app, userId)).not.toBeNull();
  }, 180_000);

  it('leaves the link working after a cancel', async () => {
    const app = await boot();
    const { userId, token } = await invite(app, 'grace@example.com');
    const flow = await start(app, token);
    const { csrf } = await read(app, flow.id);

    const cancelled = await app.inject({
      method: 'POST',
      url: `${INTERACTION_API_PREFIX}/${flow.id}/cancel`,
      headers: { ...FORM, ...SAME_ORIGIN, cookie: flow.jar.header() ?? '' },
      payload: new URLSearchParams({ csrf }).toString(),
    });
    expect(locationOf(cancelled)).toBe(
      `${ACCOUNT_STATUS_PATH}?result=cancelled`
    );
    // No app waits for the person: the page says that nothing was changed.
    const ended = await app.inject({
      method: 'GET',
      url: locationOf(cancelled),
    });
    expect(ended.statusCode, ended.body).toBe(200);
    expect(ended.headers['cache-control']).toBe('no-store');
    expect(ended.body).toContain('Nothing was changed');
    expect(await credentialsOf(app, userId)).toEqual([]);
    expect(await usedAtOf(app, userId)).toBeNull();
    expect((await open(app, token)).statusCode).toBe(303);
  }, 180_000);

  it('sets a password through a copied link without proving the address', async () => {
    const app = await boot();
    const address = 'grace@example.com';
    const { userId } = await invite(app, address);
    const token = await copyLink(app, userId);

    const flow = await start(app, token);
    flowOf(
      await answer(app, flow, SETUP, { new_password: E2E_PASSWORD }),
      flow.jar
    );
    expect(await credentialsOf(app, userId)).toEqual([
      {
        provider_type: 'password',
        external_sub: address,
        email_verified: false,
      },
    ]);
    expect(await eventsOf(app, 'user.account_set_up', userId)).toEqual([
      {
        method: 'password',
        credentialId: expect.any(String),
        delivery: 'copy',
      },
    ]);
  }, 180_000);

  it('keeps the token out of every answer, event and log line, and the redirect to the id', async () => {
    const app = await boot();
    const address = 'grace@example.com';
    const { userId, token } = await invite(app, address);
    const link = `/auth/pass?pass=${token}`;

    const jar = new CookieJar();
    const opened = await open(app, token, jar);
    const flow = flowOf(opened, jar);
    // The redirect names the interaction's page, and nothing else.
    expect(locationOf(opened)).toBe(`${CEREMONY_PAGE_PREFIX}${flow.id}`);
    const seen: string[] = [JSON.stringify(opened.headers), opened.body];
    const view = await read(app, flow.id);
    seen.push(JSON.stringify(view));
    seen.push(JSON.stringify(await personalOf(app, flow, SETUP)));
    const refused = await answer(app, flow, SETUP, { new_password: 'short' });
    seen.push(JSON.stringify(refused.headers), refused.body);
    const saved = await answer(app, flow, SETUP, {
      new_password: E2E_PASSWORD,
    });
    seen.push(JSON.stringify(saved.headers), saved.body);
    expect(String(saved.headers['location'])).not.toContain(address);
    expect(await usedAtOf(app, userId)).not.toBeNull();

    // Fastify's request lines as the deployment writes them: its `req`
    // serializer censors the link's `pass` (`config/logger.ts`), which the
    // suite's plain logger does not.
    const logged = logLines.map((line) => {
      const entry = JSON.parse(line) as { req?: { url?: string } };
      if (entry.req?.url !== undefined)
        entry.req.url = redactLoggedUrl(entry.req.url);
      return JSON.stringify(entry);
    });
    expect(logged.length).toBeGreaterThan(0);
    for (const text of [...seen, await allEventText(app), ...logged]) {
      expect(text).not.toContain(token);
      expect(text).not.toContain(link);
    }
    // The address is in no event and in no log line of the set-up.
    expect(await allEventText(app)).not.toContain(address);
    expect(logged.join('\n')).not.toContain(address);
  }, 180_000);
  describe('a reset link: an account that holds a password', () => {
    const NEW = 'Another-Long-Passphrase-For-Ada-7!';

    it('resets through a copied link once, ending what the old password opened, and hands over to a sign-in', async () => {
      const app = await boot();
      const address = 'ada@example.com';
      const userId = await withPassword(app, address);
      await addFactor(app, userId, 'webauthn');
      const realmId = await realmIdOf(app);
      const before = await passwordHashOf(app, userId);
      expect(await app.sessionEpochs.lastReset({ realmId, userId })).toBeNull();
      const token = await copyLink(app, userId);
      const link = `/auth/pass?pass=${token}`;

      // A copied link resets whatever the account holds: whoever an admin
      // handed it to chooses how the account signs in.
      const jar = new CookieJar();
      const opened = await open(app, token, jar);
      const flow = flowOf(opened, jar);
      const late = await start(app, token);
      const view = await read(app, flow.id);
      expect(view.step).toBe(NEW_PASSWORD);
      expect(view.params?.[NEW_PASSWORD]).toMatchObject({
        purpose: 'reset',
        max_length: 256,
      });
      expect(await personalOf(app, flow, NEW_PASSWORD)).toEqual({
        identifier: address,
      });
      // Opening spends nothing.
      expect(await usedAtOf(app, userId)).toBeNull();

      const refused = await answer(app, flow, NEW_PASSWORD, {
        new_password: 'short',
      });
      expect(locationOf(refused)).toBe(`${CEREMONY_PAGE_PREFIX}${flow.id}`);
      expect((await read(app, flow.id)).error).toBe('password_rejected');
      expect(await passwordHashOf(app, userId)).toBe(before);

      const saved = await answer(app, flow, NEW_PASSWORD, {
        new_password: NEW,
      });
      const next = flowOf(saved, flow.jar);

      // The password is replaced, the link spent, and the old password's
      // sessions and sign-ins in progress end, as a reset ends them.
      expect(await passwordHashOf(app, userId)).not.toBe(before);
      expect(await usedAtOf(app, userId)).not.toBeNull();
      expect(
        await app.sessionEpochs.lastReset({ realmId, userId })
      ).not.toBeNull();
      expect(await eventsOf(app, 'user.password_reset', userId)).toHaveLength(
        1
      );
      expect(await eventsOf(app, 'user.account_set_up', userId)).toHaveLength(
        1
      );
      // The passkey is kept, and no second password is made.
      expect(
        (await credentialsOf(app, userId)).map((row) => row.provider_type)
      ).toEqual(['password', 'webauthn']);

      // A second answer finds the link spent and writes nothing; opening it
      // again starts nothing.
      const changed = await passwordHashOf(app, userId);
      const second = await answer(app, late, NEW_PASSWORD, {
        new_password: `${NEW}-2`,
      });
      expect(locationOf(second)).toBe(`${ACCOUNT_STATUS_PATH}?result=refused`);
      expect(await passwordHashOf(app, userId)).toBe(changed);
      expect(await eventsOf(app, 'user.password_reset', userId)).toHaveLength(
        1
      );
      expect((await open(app, token)).body).toContain(INVALID_PAGE);

      // The reset signed nobody in: the browser goes on to a sign-in, the
      // address its prefill. (This account holds a passkey,
      // which the sign-in asks for after the password; the mailed reset
      // below signs in with the new password alone.)
      expect(flow.jar.header() ?? '').not.toContain('__Host-qauth_session=');
      expect((await read(app, next.id)).step).toBe(IDENTIFIER);
      expect(await personalOf(app, next, IDENTIFIER)).toMatchObject({
        login_hint: address,
      });

      // The token is in no answer, event or log line.
      const logged = logLines.map((line) => {
        const entry = JSON.parse(line) as { req?: { url?: string } };
        if (entry.req?.url !== undefined)
          entry.req.url = redactLoggedUrl(entry.req.url);
        return JSON.stringify(entry);
      });
      for (const text of [
        JSON.stringify(opened.headers),
        opened.body,
        JSON.stringify(saved.headers),
        saved.body,
        await allEventText(app),
        ...logged,
      ]) {
        expect(text).not.toContain(token);
        expect(text).not.toContain(link);
      }
    }, 180_000);

    it('keeps the address unproved through a copied reset, and proves it through a mailed one, which signs in with the new password', async () => {
      const app = await boot();
      const unproved = await withPassword(app, 'copied@example.com', 'copy');
      flowOf(
        await answer(
          app,
          await start(app, await copyLink(app, unproved)),
          NEW_PASSWORD,
          {
            new_password: NEW,
          }
        ),
        new CookieJar()
      );
      expect(await credentialsOf(app, unproved)).toEqual([
        {
          provider_type: 'password',
          external_sub: 'copied@example.com',
          email_verified: false,
        },
      ]);

      const proved = await withPassword(app, 'mailed@example.com');
      const mailed = await start(app, await mailLink(app, proved));
      const next = flowOf(
        await answer(app, mailed, NEW_PASSWORD, { new_password: NEW }),
        mailed.jar
      );
      expect(await credentialsOf(app, proved)).toEqual([
        {
          provider_type: 'password',
          external_sub: 'mailed@example.com',
          email_verified: true,
        },
      ]);
      expect(await usedAtOf(app, proved)).not.toBeNull();
      // The person signs in with the new password, and only then is signed in.
      expect(mailed.jar.header() ?? '').not.toContain('__Host-qauth_session=');
      const ended = await signInAfterSetUp(
        app,
        next,
        'mailed@example.com',
        NEW
      );
      expect(ended).toBe(`${ACCOUNT_STATUS_PATH}?result=signed_in`);
      expect(next.jar.header() ?? '').toContain('__Host-qauth_session=');
    }, 180_000);

    it.each(['webauthn', 'totp'] as const)(
      'refuses a mailed reset of an account that holds a %s credential, spending nothing',
      async (type) => {
        const app = await boot();
        const userId = await withPassword(app, 'held@example.com');
        await addFactor(app, userId, type);
        const token = await mailLink(app, userId);

        const opened = await open(app, token);
        expect(opened.statusCode).toBe(400);
        expect(opened.body).toContain(INVALID_PAGE);
        expect(opened.headers['set-cookie']).toBeUndefined();
        expect(await usedAtOf(app, userId)).toBeNull();
      },
      180_000
    );

    it('refuses a mailed reset when a factor was bound after the link was opened, writing nothing', async () => {
      const app = await boot();
      const userId = await withPassword(app, 'race@example.com');
      const before = await passwordHashOf(app, userId);
      const flow = await start(app, await mailLink(app, userId));
      await addFactor(app, userId, 'totp');

      const response = await answer(app, flow, NEW_PASSWORD, {
        new_password: NEW,
      });
      expect(locationOf(response)).toBe(
        `${ACCOUNT_STATUS_PATH}?result=refused`
      );
      expect(await passwordHashOf(app, userId)).toBe(before);
      expect(await usedAtOf(app, userId)).toBeNull();
      expect(await eventsOf(app, 'user.password_reset', userId)).toEqual([]);
    }, 180_000);

    it('spends nothing when the password cannot be written', async () => {
      const app = await boot();
      const userId = await withPassword(app, 'off@example.com');
      const before = await passwordHashOf(app, userId);
      const flow = await start(app, await copyLink(app, userId));
      const realmId = await realmIdOf(app);
      await app.db.transaction(async (tx) =>
        app.repositories.users.setEnabled(realmId, userId, false, tx)
      );

      const response = await answer(app, flow, NEW_PASSWORD, {
        new_password: NEW,
      });
      expect(locationOf(response)).toBe(
        `${ACCOUNT_STATUS_PATH}?result=refused`
      );
      expect(await passwordHashOf(app, userId)).toBe(before);
      expect(await usedAtOf(app, userId)).toBeNull();
    }, 180_000);
  });
});
