import { createHash, randomUUID } from 'node:crypto';

import type { EngineMail } from '@qauth-labs/fastify-plugin-email';
import {
  ladderCounterKey,
  roundLimitKey,
  SIGN_IN_MIN_RESPONSE_TIME_MS,
} from '@qauth-labs/fastify-plugin-sign-in-engine';
import { stepUrn } from '@qauth-labs/shared-interaction-contract';
import { requireDockerOrSkip } from '@qauth-labs/shared-testing';
import type { FastifyInstance } from 'fastify';
import {
  afterAll,
  beforeAll,
  beforeEach,
  describe,
  expect,
  it,
  onTestFinished,
  vi,
} from 'vitest';

import {
  type ClientAssertionKey,
  clientAssertionKey,
  clientJwks,
} from '../testing/client-assertion';
import {
  baseEnvironment,
  bootAuthServer,
  type BootedAuthServer,
  decodeJwtClaims,
  E2E_PASSWORD,
  E2E_REALM_NAME,
  type E2eInfrastructure,
  generateJwtPem,
  pkcePair,
  registerPasswordAccount,
  resetE2eState,
  signInWithPassword,
  startE2eInfrastructure,
} from '../testing/e2e-harness';
import {
  AUTHORIZE_CHALLENGE_PATH as ROUTE,
  type ChallengeAnswer,
  FirstPartyBackend,
} from '../testing/first-party-client';
import { createServerDigests } from './helpers/password-attempts';
import type { MfaPolicySource } from './helpers/sign-in-policy';

/**
 * THE END-TO-END SUITE OF ADR-017'S FIRST PHASE (F1, #666), against real
 * Postgres and Redis, driven by a first-party app's backend over raw HTTP
 * (`testing/first-party-client.ts`): no SDK and no browser, but where the
 * flow itself sends the user to one.
 *
 * - The whole path through the authorization challenge endpoint: sign-up
 *   with the mailed code that verifies the address, sign-in, a reset, and
 *   sign-out (revocation and RP-initiated logout).
 * - The fallback: an app that lists no step is sent on to the system
 *   browser, which returns a code to a loopback port, and the backend
 *   exchanges it for tokens.
 * - The rows of ADR-017's status table that `authorize-challenge.integration.test.ts`
 *   does not answer: a registration under `max_age`, a reset under
 *   `prompt=login`, no passwordless email-code sign-in, a handle after a code
 *   and the token endpoint's errors. The passkey, TOTP and bot-challenge row
 *   describes the first phase alone; those steps came with F1b, F2b and F2c
 *   and are their suites'.
 * - Anti-enumeration at the reset and registration starts, in body and time.
 * - A listed backend at its volume at the endpoint, `/oauth/token` and
 *   `/oauth/revoke`, and an unlisted address held to the routes' caps.
 * - The abuse controls: 200 parallel wrong passwords, the client's failure
 *   ratio counting each account once, its absolute failure budget, a third
 *   party spending the send tiers up to the address's ceiling across three
 *   apps, the disable ceiling while its hard action is unarmed (no mail can
 *   reach the owner there; `mailed-pass.integration.test.ts` proves it armed),
 *   and an MFA policy that needs a second factor.
 * - The first mailbox proof of an unclaimed account through the endpoint.
 *
 * The switch-off discovery documents are held to the stored snapshot by
 * `helpers/discovery.test.ts`, and to the served switch-on ones by
 * `authorize-challenge.integration.test.ts`; the boot warning of the switch
 * by `experimental-features-boot.integration.test.ts`. The hosted half of the
 * MFA policy (no code, a set-up step) is `totp-sign-in.integration.test.ts`'s.
 *
 * Locally the suite skips when no Docker daemon is reachable; on CI it fails
 * (`requireDockerOrSkip`).
 */

/** `ROUND_LIMIT_ALERT`, written out: importing it would load the env module first. */
const ROUND_LIMIT_ALERT = 'a sign-in round limit was crossed';
/** `SEND_CEILING_ALERT`, written out: importing it would load the env module first. */
const SEND_CEILING_ALERT = 'an address met the per-address send ceiling';

const NATIVE_ID = 'notes-backend';
/** The loopback redirect URI the native app registers; its port varies per run (RFC 8252 §7.3). */
const LOOPBACK = 'http://127.0.0.1/callback';
const LOOPBACK_REDIRECT = 'http://127.0.0.1:53682/callback';
const SCOPES = ['openid', 'email'];

const PASSWORD = stepUrn('password');
const PASSWORD_RESET = stepUrn('password_reset');
const EMAIL_CODE = stepUrn('email_code');
const NEW_PASSWORD = stepUrn('new_password');
/** The steps the notes app can show its user. */
const LISTING = [PASSWORD, EMAIL_CODE, PASSWORD_RESET, NEW_PASSWORD];

const ACCOUNT = 'alice@example.test';
const OTHER = 'bob@example.test';
const DISABLED = 'disabled@example.test';
const UNKNOWN = 'nobody@example.test';
const WRONG_PASSWORD = 'Not-The-Password-1!';
const NEW_PASSWORD_VALUE = 'Copper-Heron-Lattice-Orchard-81';
const SECOND_PASSWORD_VALUE = 'Quiet-Lantern-Orbit-Meadow-73';

/** The end user's address, as the backend asserts it. */
const END_USER_IP = '198.51.100.23';
/** The backend's egress address, which `FIRST_PARTY_BACKEND_PEERS` lists, and one no list names. */
const BACKEND_PEER = '203.0.113.10';
const OTHER_PEER = '192.0.2.44';
/** The listed backend's cap a minute, and the routes' own caps. */
const PEER_CAP = 5_000;
const ROUTE_CAP = 5;

const EVENT = {
  redirectedToWeb:
    'urn:qauth:event:authorize_challenge.redirected_to_web:v1-rc.0',
  signInFailed: 'urn:qauth:event:user.sign_in_failed:v1-rc.0',
  unclaimedEnded: 'urn:qauth:event:user.unclaimed_ended:v1-rc.0',
  clientSessionEnded: 'urn:qauth:event:user.client_session_ended:v1-rc.0',
} as const;

/** pino's numeric levels. */
const WARN = 40;
const ERROR = 50;

type MfaPolicy = Awaited<ReturnType<MfaPolicySource['read']>>;
const POLICY_OFF: MfaPolicy = { realm: 'off', client: 'off' };
const POLICY_REQUIRED: MfaPolicy = { realm: 'required', client: 'off' };

/** One engine mail the server sent. */
interface SentMail {
  readonly to: string;
  readonly template: string;
  readonly code?: string;
  readonly purpose?: string;
}

/** One parsed line of the server's log. */
interface LogLine {
  readonly level: number;
  readonly msg?: string;
  readonly [key: string]: unknown;
}

const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

describe('first-party login end to end (ADR-017 F1, #666, real containers)', () => {
  let infra: E2eInfrastructure | undefined;
  let booted: BootedAuthServer | undefined;
  let dockerUp = false;
  let key: ClientAssertionKey;
  let backend: FirstPartyBackend;
  let realmId: string;
  let clientRowId: string;
  /** The audience of every client assertion: the realm's issuer. */
  let audience: string;
  /** The issuer every answer carries as `iss`. */
  let issuer: string;
  /** What the MFA policy reader answers: read on every round. */
  let policy: MfaPolicy = POLICY_OFF;
  const mails: SentMail[] = [];
  const log: LogLine[] = [];

  beforeAll(async () => {
    key = await clientAssertionKey('notes-backend-key');
    dockerUp = await requireDockerOrSkip();
    if (!dockerUp) return;
    infra = await startE2eInfrastructure();
    booted = await bootAuthServer(
      {
        ...baseEnvironment(infra, await generateJwtPem()),
        FIRST_PARTY_LOGIN_ENABLED: 'true',
        REGISTRATION_RATE_LIMIT: '10000',
        FIRST_PARTY_BACKEND_PEERS: BACKEND_PEER,
        FIRST_PARTY_BACKEND_PEER_RATE_LIMIT: String(PEER_CAP),
        // One cap whatever the realm's tier, so the unlisted address's is known.
        TOKEN_RATE_LIMIT: String(ROUTE_CAP),
        TOKEN_RATE_LIMIT_LENIENT: String(ROUTE_CAP),
        INTROSPECT_RATE_LIMIT: String(ROUTE_CAP),
      },
      {
        logStream: {
          write: (line) => void log.push(JSON.parse(line) as LogLine),
        },
        mfaPolicy: { read: async () => policy },
      }
    );
    const { emailService } = booted.app;
    const original = emailService.sendEngineMail.bind(emailService);
    emailService.sendEngineMail = async (
      realm,
      to,
      mail: EngineMail,
      context
    ) => {
      mails.push({
        to,
        template: mail.template,
        ...('code' in mail && typeof mail.code === 'string'
          ? { code: mail.code }
          : {}),
        ...('purpose' in mail && typeof mail.purpose === 'string'
          ? { purpose: mail.purpose }
          : {}),
      });
      return original(realm, to, mail, context);
    };
  }, 240_000);

  afterAll(async () => {
    await booted?.close();
    await infra?.teardown();
    for (const name of Object.keys(process.env)) {
      if (name.startsWith('FIRST_PARTY_') || name.startsWith('TOKEN_RATE_')) {
        delete process.env[name];
      }
    }
    delete process.env['INTROSPECT_RATE_LIMIT'];
    delete process.env['REGISTRATION_RATE_LIMIT'];
  });

  function server(): FastifyInstance {
    if (!booted) throw new Error('server not booted');
    return booted.app;
  }

  /**
   * The notes app's backend: operator-flagged `native_backend`, its policy
   * listing sign-in, reset and registration (ADR-017 Decision 2), and a
   * loopback redirect URI for its browser leg.
   */
  beforeEach(async (ctx) => {
    if (!dockerUp || !booted) {
      ctx.skip();
      return;
    }
    const app = booted.app;
    await resetE2eState(app);
    mails.length = 0;
    log.length = 0;
    policy = POLICY_OFF;
    const realm = await app.repositories.realms.findByName(E2E_REALM_NAME);
    if (!realm?.issuer) throw new Error('default realm missing');
    realmId = realm.id;
    const discovery = await app.inject({
      method: 'GET',
      url: '/.well-known/oauth-authorization-server',
    });
    issuer = (discovery.json() as { issuer: string }).issuer;
    audience = realm.issuer;
    const notes = await nativeBackend(NATIVE_ID, 'Notes');
    clientRowId = notes.rowId;
    backend = notes.backend;
  });

  /**
   * Register an operator-flagged `native_backend` app whose policy lists
   * sign-in, reset and registration, and its backend, calling from the
   * listed peer.
   */
  async function nativeBackend(
    clientId: string,
    name: string
  ): Promise<{ backend: FirstPartyBackend; rowId: string }> {
    const app = server();
    const client = await app.repositories.oauthClients.create({
      realmId,
      clientId,
      clientSecretHash: 'unused',
      tokenEndpointAuthMethod: 'private_key_jwt',
      jwks: clientJwks(key),
      name,
      redirectUris: [LOOPBACK],
      scopes: SCOPES,
      grantTypes: ['authorization_code', 'refresh_token'],
      enabled: true,
      requirePkce: true,
      provisionedByOperator: true,
    });
    await app.dbPool.query(
      `UPDATE oauth_clients
          SET first_party_profile = 'native_backend', first_party_reason = $2,
              first_party_policy = '{"flows":["login","reset","register"],"email_code_after_password":false,"pkce_required":true}'
        WHERE client_id = $1`,
      [clientId, `The ${name.toLowerCase()} app.`]
    );
    return {
      backend: new FirstPartyBackend({
        app,
        clientId,
        key,
        audience,
        peer: BACKEND_PEER,
      }),
      rowId: client.id,
    };
  }

  // ── Helpers ───────────────────────────────────────────────────────────

  /** A sign-in session of one end user, at `endUserIp`, listing `listing`. */
  function session(
    endUserIp = END_USER_IP,
    listing: readonly string[] = LISTING
  ) {
    return backend.session({ endUserIp, listing });
  }

  /** A sign-in with an eager password, in one call. */
  function signIn(email: string, password: string, endUserIp = END_USER_IP) {
    return session(endUserIp).start({
      login_hint: email,
      qauth_interaction_type: PASSWORD,
      password,
    });
  }

  /** A 403 that asks for `step`: its params. */
  function expectStep(
    answer: ChallengeAnswer,
    step: string
  ): Record<string, unknown> {
    expect(answer.status, JSON.stringify(answer.body)).toBe(403);
    expect(answer.response.headers['cache-control']).toBe('no-store');
    expect(answer.body).toMatchObject({
      error: 'insufficient_authorization',
      iss: issuer,
      interaction_type_required: step,
    });
    expect(answer.body['auth_session']).toMatch(/^[A-Za-z0-9_-]{43}$/);
    const params = answer.body['qauth_interaction_params'] as
      | Record<string, unknown>
      | undefined;
    return (params?.[step] ?? {}) as Record<string, unknown>;
  }

  /** A 403 that sends the app on to the browser: no `request_uri`, ever. */
  function expectRedirectToWeb(answer: ChallengeAnswer): void {
    expect(answer.status, JSON.stringify(answer.body)).toBe(403);
    expect(answer.body).toEqual({ error: 'redirect_to_web', iss: issuer });
  }

  /** A 200 with a code. */
  function expectCode(answer: ChallengeAnswer): void {
    expect(answer.status, JSON.stringify(answer.body)).toBe(200);
    expect(Object.keys(answer.body).sort()).toEqual([
      'authorization_code',
      'iss',
    ]);
  }

  /** Wait until `read` gives a value `done` takes, for five seconds at most. */
  async function eventually<T>(
    read: () => T | Promise<T>,
    done: (value: T) => boolean
  ) {
    const deadline = performance.now() + 5_000;
    let value = await read();
    while (!done(value) && performance.now() < deadline) {
      await sleep(20);
      value = await read();
    }
    return value;
  }

  /**
   * The first mail to `to` of `template` (and `purpose`) not taken yet: taken
   * now, so the next call waits for the next one.
   */
  async function nextMail(
    to: string,
    template: string,
    purpose?: string
  ): Promise<SentMail> {
    const matches = (mail: SentMail) =>
      mail.to === to &&
      mail.template === template &&
      (purpose === undefined || mail.purpose === purpose);
    await eventually(
      () => mails.some(matches),
      (found) => found
    );
    const index = mails.findIndex(matches);
    expect(index, `no ${template} mail to ${to}`).toBeGreaterThanOrEqual(0);
    const [mail] = mails.splice(index, 1);
    return mail as SentMail;
  }

  /** The code of the next code mail to `to`. */
  async function mailedCode(to: string, purpose?: string): Promise<string> {
    const { code } = await nextMail(to, 'code', purpose);
    expect(code).toMatch(/^\d{6,8}$/);
    return code as string;
  }

  /** The mails to `to` once anything dispatched after the answers had time to go. */
  async function mailsTo(to: string): Promise<SentMail[]> {
    await sleep(300);
    return mails.filter((mail) => mail.to === to);
  }

  /** Forget the mails `to` got so far. */
  function forgetMails(to: string): void {
    for (let index = mails.length - 1; index >= 0; index -= 1) {
      if (mails[index]?.to === to) mails.splice(index, 1);
    }
  }

  async function query<Row extends Record<string, unknown>>(
    sql: string,
    params: unknown[] = []
  ): Promise<Row[]> {
    const { rows } = await server().dbPool.query<Row>(sql, params);
    return rows;
  }

  /** The `data` of the events of `type`. */
  async function eventData(type: string): Promise<Record<string, unknown>[]> {
    const rows = await query<{ data: Record<string, unknown> }>(
      'SELECT data FROM events WHERE type = $1 ORDER BY seq',
      [type]
    );
    return rows.map((row) => row.data);
  }

  /** The tokens of a 200 token response. */
  function tokensOf(response: {
    statusCode: number;
    body: string;
    json(): unknown;
  }) {
    expect(response.statusCode, response.body).toBe(200);
    return response.json() as {
      access_token: string;
      id_token: string;
      refresh_token?: string;
    };
  }

  /** The password credential's `disabled_at` of `userId`. */
  async function disabledAt(userId: string): Promise<string | null> {
    const [row] = await query<{ disabled_at: string | null }>(
      "SELECT disabled_at FROM user_credentials WHERE user_id = $1 AND provider_type = 'password'",
      [userId]
    );
    return row?.disabled_at ?? null;
  }

  /** The key of one of the client's round-limit rows. */
  function clientRow(name: 'credential' | 'failures'): string {
    return roundLimitKey(
      realmId,
      'client',
      createHash('sha256').update(NATIVE_ID).digest('base64url'),
      name
    );
  }

  // ── The whole path, with no browser ───────────────────────────────────

  it('signs a user up, verifies the address, signs in, resets the password and signs out, with no browser', async () => {
    const email = 'ada@example.test';

    // Sign-up: the mailed code proves the address, then the password is set.
    const signUp = session();
    const started = await signUp.start({ prompt: 'create', login_hint: email });
    expect(expectStep(started, EMAIL_CODE)).toMatchObject({
      purpose: 'verify_account',
    });
    const verified = await signUp.answer(EMAIL_CODE, {
      otp: await mailedCode(email, 'verify_account'),
    });
    expect(expectStep(verified, NEW_PASSWORD)).toMatchObject({
      purpose: 'register',
    });
    const registered = await signUp.answer(NEW_PASSWORD, {
      new_password: NEW_PASSWORD_VALUE,
    });
    expectCode(registered);
    expect(signUp.authSession).toBeUndefined();
    const sub = String(
      decodeJwtClaims(tokensOf(await signUp.exchange(registered)).access_token)[
        'sub'
      ]
    );
    // The account exists from the password on, its address verified.
    const credentials = await query<{
      external_sub: string;
      data: Record<string, unknown>;
    }>(
      `SELECT external_sub, credential_data AS data FROM user_credentials
        WHERE user_id = $1 AND provider_type = 'password'`,
      [sub]
    );
    expect(credentials).toEqual([
      {
        external_sub: email,
        data: expect.objectContaining({ email_verified: true }),
      },
    ]);

    // Sign-in: the password step, a code, tokens for the same subject.
    const login = session();
    const asked = await login.start({ login_hint: email });
    expectStep(asked, PASSWORD);
    // A password is the factor; an email code is never offered in its place.
    expect(asked.body['qauth_interaction_types_offered']).not.toContain(
      EMAIL_CODE
    );
    const signedIn = await login.answer(PASSWORD, {
      password: NEW_PASSWORD_VALUE,
    });
    expectCode(signedIn);
    expect(
      decodeJwtClaims(tokensOf(await login.exchange(signedIn)).access_token)
    ).toMatchObject({
      sub,
      amr: ['pwd'],
    });

    // Reset: the mailed recovery code, then a new password.
    const reset = session();
    const resetStarted = await reset.start({
      qauth_interaction_type: PASSWORD_RESET,
      login_hint: email,
    });
    expect(expectStep(resetStarted, EMAIL_CODE)).toMatchObject({
      purpose: 'recovery',
    });
    const recovered = await reset.answer(EMAIL_CODE, {
      otp: await mailedCode(email, 'recovery'),
    });
    expect(expectStep(recovered, NEW_PASSWORD)).toMatchObject({
      purpose: 'reset',
    });
    const replaced = await reset.answer(NEW_PASSWORD, {
      new_password: SECOND_PASSWORD_VALUE,
    });
    expectCode(replaced);
    expect(
      decodeJwtClaims(tokensOf(await reset.exchange(replaced)).access_token)[
        'sub'
      ]
    ).toBe(sub);

    // The old password is refused, the new one signs in.
    const old = await signIn(email, NEW_PASSWORD_VALUE);
    expectStep(old, PASSWORD);
    expect(old.body['qauth_interaction_error']).toBe('invalid_credentials');
    const fresh = session();
    const again = await fresh.start({
      login_hint: email,
      qauth_interaction_type: PASSWORD,
      password: SECOND_PASSWORD_VALUE,
    });
    expectCode(again);
    const tokens = tokensOf(await fresh.exchange(again));
    const sid = String(decodeJwtClaims(tokens.id_token)['sid']);
    expect(tokens.refresh_token).toEqual(expect.any(String));

    // Sign-out: the app revokes its refresh token and ends the session with
    // its ID token (RP-initiated logout); no browser holds the session.
    expect(
      (await backend.revoke(tokens.refresh_token as string, 'refresh_token'))
        .statusCode
    ).toBe(200);
    const refused = await backend.refresh(tokens.refresh_token as string);
    expect(refused.statusCode, refused.body).toBe(400);
    expect(refused.json()).toMatchObject({ error: 'invalid_grant' });
    const logout = await backend.get(
      `/oauth/end-session?${new URLSearchParams({
        id_token_hint: tokens.id_token,
        client_id: NATIVE_ID,
      }).toString()}`
    );
    expect(logout.statusCode, logout.body).toBe(200);
    expect(
      await query('SELECT revoked_reason FROM sessions WHERE id = $1', [sid])
    ).toEqual([{ revoked_reason: 'sign_out' }]);
  }, 120_000);

  // ── The fallback ──────────────────────────────────────────────────────

  it('sends an app that lists no step to the system browser, which returns a code to a loopback port, and the backend exchanges it', async () => {
    const userId = await registerPasswordAccount(server(), ACCOUNT);

    // No negotiation: the app lists no step, so the endpoint sends it on.
    const negotiation = session(END_USER_IP, []);
    expectRedirectToWeb(await negotiation.start({ login_hint: ACCOUNT }));
    expect(negotiation.authSession).toBeUndefined();

    // The system browser: a new authorization code flow with PKCE, the user
    // signing in on the hosted page, the code returned to the loopback port
    // the app listens on.
    const pkce = pkcePair();
    const browser = await signInWithPassword(server(), ACCOUNT);
    const authorized = await server().inject({
      method: 'GET',
      url: `/oauth/authorize?${new URLSearchParams({
        response_type: 'code',
        client_id: NATIVE_ID,
        redirect_uri: LOOPBACK_REDIRECT,
        scope: SCOPES.join(' '),
        code_challenge: pkce.challenge,
        code_challenge_method: 'S256',
        state: 'browser-leg',
      }).toString()}`,
      headers: { cookie: browser.header() as string },
    });
    expect(authorized.statusCode, authorized.body).toBe(302);
    const returned = new URL(String(authorized.headers['location']));
    expect(`${returned.origin}${returned.pathname}`).toBe(LOOPBACK_REDIRECT);
    expect(returned.searchParams.get('state')).toBe('browser-leg');
    expect(returned.searchParams.get('iss')).toBe(issuer);
    const code = returned.searchParams.get('code');
    if (code === null) throw new Error('no code at the loopback port');

    // The backend exchanges it, with the redirect URI the request named.
    const tokens = tokensOf(
      await backend.exchange(code, pkce.verifier, LOOPBACK_REDIRECT)
    );
    expect(decodeJwtClaims(tokens.access_token)['sub']).toBe(userId);
  });

  // ── The status table ──────────────────────────────────────────────────

  it.each(['client', 'realm'] as const)(
    'gives no code on a registration or a reset where the %s requires MFA, and sends the user on to the browser (#1511)',
    async (whose) => {
      if (whose === 'client') {
        await query(
          'UPDATE oauth_clients SET sign_in_policy = $2::jsonb WHERE client_id = $1',
          [
            NATIVE_ID,
            JSON.stringify({
              methods: null,
              mfa: 'required',
              passkeyFirst: null,
              stepUp: { freshSignInSeconds: null },
            }),
          ]
        );
      } else {
        policy = { realm: 'required', client: null };
      }
      const email = 'mfa-app-user@example.test';

      const signUp = session();
      await signUp.start({ prompt: 'create', login_hint: email });
      await signUp.answer(EMAIL_CODE, {
        otp: await mailedCode(email, 'verify_account'),
      });
      expectRedirectToWeb(
        await signUp.answer(NEW_PASSWORD, { new_password: NEW_PASSWORD_VALUE })
      );
      expect(signUp.authSession).toBeUndefined();
      // The account stands: the user signs in to it in the browser.
      expect(
        await query(
          "SELECT 1 FROM user_credentials WHERE external_sub = $1 AND provider_type = 'password'",
          [email]
        )
      ).toHaveLength(1);

      const reset = session();
      await reset.start({
        qauth_interaction_type: PASSWORD_RESET,
        login_hint: email,
      });
      await reset.answer(EMAIL_CODE, {
        otp: await mailedCode(email, 'recovery'),
      });
      expectRedirectToWeb(
        await reset.answer(NEW_PASSWORD, {
          new_password: SECOND_PASSWORD_VALUE,
        })
      );

      expect(
        (await eventData(EVENT.redirectedToWeb)).map((data) => [
          data['flow'],
          data['reason'],
        ])
      ).toEqual([
        ['register', 'step_not_available'],
        ['reset', 'step_not_available'],
      ]);
      expect(await query('SELECT 1 FROM authorization_codes')).toEqual([]);
    }
  );

  it.each<{ name: string; extra: Record<string, string> }>([
    {
      name: 'a registration under max_age',
      extra: { prompt: 'create', login_hint: 'new@example.test', max_age: '0' },
    },
    {
      name: 'a reset under prompt=login',
      extra: {
        qauth_interaction_type: PASSWORD_RESET,
        login_hint: ACCOUNT,
        prompt: 'login',
      },
    },
  ])(
    'sends $name on to the browser (ADR-017 status table)',
    async (redirected) => {
      await registerPasswordAccount(server(), ACCOUNT);

      expectRedirectToWeb(await session().start(redirected.extra));
      expect(
        (await eventData(EVENT.redirectedToWeb)).map((data) => data['reason'])
      ).toEqual(['fresh_sign_in']);
      // Nothing was mailed: the flow never started.
      expect(await mailsTo(ACCOUNT)).toEqual([]);
      expect(await mailsTo('new@example.test')).toEqual([]);
    }
  );

  it('offers no passwordless email-code sign-in: an app that lists only the code continues in a browser (ADR-017 status table)', async () => {
    await registerPasswordAccount(server(), ACCOUNT);

    expectRedirectToWeb(
      await session(END_USER_IP, [EMAIL_CODE]).start({ login_hint: ACCOUNT })
    );
    expect(await mailsTo(ACCOUNT)).toEqual([]);
  });

  it('answers the handle of a round that gave a code invalid_session, and the token endpoint never asks for more authorization (ADR-017 status table)', async () => {
    await registerPasswordAccount(server(), ACCOUNT);
    const login = session();
    expectStep(await login.start({ login_hint: ACCOUNT }), PASSWORD);
    const done = await login.answer(PASSWORD, { password: E2E_PASSWORD });
    expectCode(done);
    expect(login.authSession).toBeUndefined();

    // The handle that round used, sent again: no transaction lives on after a code.
    const after = await backend.post(ROUTE, {
      ...(await backend.assertion(END_USER_IP)),
      auth_session: login.spentAuthSession as string,
      qauth_interaction_type: PASSWORD,
      password: E2E_PASSWORD,
    });
    expect(after.statusCode, after.body).toBe(400);
    expect(after.json()).toEqual({ error: 'invalid_session', iss: issuer });

    // The token endpoint redeems the code once and refreshes; what it cannot
    // answer is an OAuth error, never insufficient_authorization.
    const tokens = tokensOf(await login.exchange(done));
    expect(
      tokensOf(await backend.refresh(tokens.refresh_token as string))
        .access_token
    ).toEqual(expect.any(String));
    const replayed = await backend.exchange(
      String(done.body['authorization_code']),
      login.pkce.verifier
    );
    expect(replayed.statusCode, replayed.body).toBe(400);
    expect(replayed.json()).toMatchObject({ error: 'invalid_grant' });
    expect(replayed.body).not.toContain('insufficient_authorization');
  });

  // ── Anti-enumeration at the starts ────────────────────────────────────

  /** Round 0 of `extra` for `email`: its status, its body without the handle, and its time. */
  async function firstAnswer(extra: Record<string, string>) {
    const answer = await session().start(extra);
    const { auth_session: handle, ...body } = answer.body;
    expect(handle).toMatch(/^[A-Za-z0-9_-]{43}$/);
    return { elapsed: answer.elapsedMs, status: answer.status, body };
  }

  /** The three answers are one, and the engine's floor holds each. */
  function expectAlike(
    first: { elapsed: number; status: number; body: Record<string, unknown> },
    ...others: {
      elapsed: number;
      status: number;
      body: Record<string, unknown>;
    }[]
  ): void {
    for (const other of others) {
      expect({ status: other.status, body: other.body }).toEqual({
        status: first.status,
        body: first.body,
      });
    }
    for (const { elapsed } of [first, ...others]) {
      expect(elapsed).toBeGreaterThanOrEqual(SIGN_IN_MIN_RESPONSE_TIME_MS - 5);
      expect(Math.abs(elapsed - first.elapsed)).toBeLessThan(250);
    }
  }

  it('answers a reset start alike, in body and time, for an account, an unknown address and a disabled account, and mails the account alone', async () => {
    await registerPasswordAccount(server(), ACCOUNT);
    const disabledId = await registerPasswordAccount(server(), DISABLED);
    await query('UPDATE users SET enabled = false WHERE id = $1', [disabledId]);

    const reset = (email: string) =>
      firstAnswer({
        qauth_interaction_type: PASSWORD_RESET,
        login_hint: email,
      });
    const account = await reset(ACCOUNT);
    const unknown = await reset(UNKNOWN);
    const disabled = await reset(DISABLED);

    expect(account.status).toBe(403);
    expect(account.body).toMatchObject({
      error: 'insufficient_authorization',
      iss: issuer,
      interaction_type_required: EMAIL_CODE,
    });
    expectAlike(account, unknown, disabled);
    // Only the account's mailbox gets a code.
    expect(
      (await mailsTo(ACCOUNT)).map((mail) => [mail.template, mail.purpose])
    ).toEqual([['code', 'recovery']]);
    expect(await mailsTo(UNKNOWN)).toEqual([]);
    expect(await mailsTo(DISABLED)).toEqual([]);
  });

  it('answers a registration start alike, in body and time, for a free address, a taken one and a disabled account’s', async () => {
    const free = 'new@example.test';
    await registerPasswordAccount(server(), ACCOUNT);
    const disabledId = await registerPasswordAccount(server(), DISABLED);
    await query('UPDATE users SET enabled = false WHERE id = $1', [disabledId]);

    const register = (email: string) =>
      firstAnswer({ prompt: 'create', login_hint: email });
    const open = await register(free);
    const taken = await register(ACCOUNT);
    const disabled = await register(DISABLED);

    expect(open.status).toBe(403);
    expect(open.body).toMatchObject({
      error: 'insufficient_authorization',
      iss: issuer,
      interaction_type_required: EMAIL_CODE,
    });
    expectAlike(open, taken, disabled);
    // The mailboxes alone tell them apart: a code for the free address, the
    // code and a note that the account exists for the taken one, nothing for
    // the disabled account's.
    expect(
      (await mailsTo(free)).map((mail) => [mail.template, mail.purpose])
    ).toEqual([['code', 'verify_account']]);
    expect((await mailsTo(ACCOUNT)).map((mail) => mail.template)).toEqual([
      'account_exists',
    ]);
    expect(await mailsTo(DISABLED)).toEqual([]);
  });

  // ── A listed backend at its volume ────────────────────────────────────

  it("serves a listed backend's volume at the endpoint, /oauth/token and /oauth/revoke, and holds another address to the routes' caps", async () => {
    const volume = 5 * ROUTE_CAP;
    const routes: {
      url: string;
      form: (n: number) => Promise<Record<string, string>>;
    }[] = [
      {
        url: ROUTE,
        // Each for an end user of its own, as a backend's traffic is.
        form: async (n) => ({
          ...(await backend.assertion(`198.18.7.${n}`)),
          response_type: 'code',
          code_challenge: pkcePair().challenge,
          code_challenge_method: 'S256',
          scope: 'openid email',
        }),
      },
      {
        url: '/oauth/token',
        form: async () => ({ grant_type: 'client_credentials' }),
      },
      { url: '/oauth/revoke', form: async () => ({ token: 'not-a-token' }) },
    ];

    for (const route of routes) {
      for (let n = 1; n <= volume; n += 1) {
        const response = await backend.post(route.url, await route.form(n));
        expect(
          response.statusCode,
          `${route.url} #${n}: ${response.body}`
        ).not.toBe(429);
        expect(response.headers['x-ratelimit-limit']).toBe(String(PEER_CAP));
      }

      const fromOther = async (n: number) =>
        server().inject({
          method: 'POST',
          url: route.url,
          headers: { 'content-type': 'application/x-www-form-urlencoded' },
          payload: new URLSearchParams(await route.form(n)).toString(),
          remoteAddress: OTHER_PEER,
        });
      for (let n = 1; n <= ROUTE_CAP; n += 1) {
        const response = await fromOther(100 + n);
        expect(
          response.statusCode,
          `${route.url} from another address #${n}`
        ).not.toBe(429);
        // The token endpoint shows its wide limit for a request it refuses
        // unread; what proves no client counts under the route's cap all the same.
        expect(response.headers['x-ratelimit-limit']).toBe(
          route.url === '/oauth/token' ? '600' : String(ROUTE_CAP)
        );
      }
      const over = await fromOther(200);
      expect(over.statusCode, route.url).toBe(429);
      expect(over.headers['retry-after']).toBeDefined();
    }
  }, 120_000);

  // ── The abuse controls ────────────────────────────────────────────────

  it('lets 200 parallel wrong passwords reach the verifier no more often than the failure ladder lets them through one at a time', async () => {
    await registerPasswordAccount(server(), ACCOUNT);

    // Each its own transaction, from an end-user address of its own, all at once.
    const sessions = Array.from({ length: 200 }, (_, n) =>
      session(`198.18.0.${n + 1}`)
    );
    const startedAt = performance.now();
    const answers = await Promise.all(
      sessions.map((each, n) =>
        each.start({
          login_hint: ACCOUNT,
          qauth_interaction_type: PASSWORD,
          password: `${WRONG_PASSWORD}${n}`,
        })
      )
    );
    const elapsedSeconds = (performance.now() - startedAt) / 1000;

    // A verified one is refused as a wrong password; one the ladder held back
    // is throttled, unverified and uncounted.
    const verified = answers.filter((answer) => answer.status === 403);
    const throttled = answers.filter((answer) => answer.status === 429);
    expect(verified.length + throttled.length).toBe(200);
    for (const answer of verified) {
      expect(answer.body).toMatchObject({
        error: 'insufficient_authorization',
        interaction_type_required: PASSWORD,
        qauth_interaction_error: 'invalid_credentials',
      });
    }
    for (const answer of throttled) {
      expect(answer.body).toMatchObject({
        error: 'temporarily_unavailable',
        iss: issuer,
      });
      expect(Number(answer.response.headers['retry-after'])).toBeGreaterThan(0);
    }
    // One at a time, the ladder lets five through, then one more each time a
    // wait (1 s, doubling) runs out: within `t` seconds, at most
    // 5 + log2(t + 1). The burst meets the same bound.
    expect(verified.length).toBeGreaterThanOrEqual(5);
    expect(verified.length).toBeLessThanOrEqual(
      5 + Math.floor(Math.log2(elapsedSeconds + 1))
    );
    // The audit agrees: one invalid_credentials per verification.
    const failed = await eventually(
      async () =>
        (await eventData(EVENT.signInFailed)).filter(
          (data) => data['reason'] === 'invalid_credentials'
        ).length,
      (count) => count >= verified.length
    );
    expect(failed).toBe(verified.length);
  }, 120_000);

  it("counts one account's successful sign-ins once in the client's failure ratio", async () => {
    await registerPasswordAccount(server(), ACCOUNT);
    await registerPasswordAccount(server(), OTHER);

    for (let n = 0; n < 5; n += 1) {
      expectCode(await signIn(ACCOUNT, E2E_PASSWORD, `198.51.100.${10 + n}`));
    }
    for (let n = 0; n < 2; n += 1) {
      expectStep(
        await signIn(OTHER, WRONG_PASSWORD, `198.51.100.${20 + n}`),
        PASSWORD
      );
    }

    // Five successes of one account are one member of the client's credential
    // rounds, beside the two failures: the ratio is 2 in 3, not 2 in 7.
    const credential = await server().redis.zrange(
      clientRow('credential'),
      0,
      -1
    );
    const failures = await server().redis.zrange(clientRow('failures'), 0, -1);
    expect(credential.filter((member) => member.startsWith('a:'))).toHaveLength(
      1
    );
    expect(credential).toHaveLength(3);
    expect(failures).toHaveLength(2);
    expect(failures.every((member) => credential.includes(member))).toBe(true);
  });

  it('alerts the operator once the client passes its absolute failure budget, and makes its next credential round wait', async () => {
    await registerPasswordAccount(server(), ACCOUNT);
    // 300 failed credential rounds in the window, among 700: the ratio holds,
    // and the next failure crosses the budget alone.
    const now = Date.now();
    const seeded = server().redis.multi();
    for (let n = 0; n < 300; n += 1) {
      seeded.zadd(clientRow('credential'), now, `seeded-${n}`);
      seeded.zadd(clientRow('failures'), now, `seeded-${n}`);
    }
    for (let n = 0; n < 400; n += 1)
      seeded.zadd(clientRow('credential'), now, `a:seeded-${n}`);
    await seeded.exec();

    expectStep(await signIn(ACCOUNT, WRONG_PASSWORD), PASSWORD);
    const alerts = log.filter((line) => line.msg === ROUND_LIMIT_ALERT);
    expect(alerts).toEqual([
      expect.objectContaining({
        level: ERROR,
        realmId,
        alert: 'client_failure_budget',
        clientId: NATIVE_ID,
      }),
    ]);

    // The client now gets one credential round a second: the next one waits,
    // even with the right password, and signs nobody in.
    const early = await signIn(ACCOUNT, E2E_PASSWORD, '198.51.100.40');
    expect(early.status, JSON.stringify(early.body)).toBe(429);
    expect(early.body).toMatchObject({
      error: 'temporarily_unavailable',
      iss: issuer,
    });
    expect(Number(early.response.headers['retry-after'])).toBeGreaterThan(0);
  });

  it("lets the owner reset from an address the account knows after a third party spent the address's tiers, and answers any address there with the same 429", async () => {
    const ownerIp = '198.51.100.77';
    await registerPasswordAccount(server(), ACCOUNT);
    // The owner signed in through the app before: the account knows the address.
    expectCode(await signIn(ACCOUNT, E2E_PASSWORD, ownerIp));

    // A third party starts resets of the owner's address, and of an address
    // with no account, through the app from addresses of its own. Ten sends of
    // an address through one client a day; then 429, never a quiet drop.
    const spend = async (email: string, net: number) => {
      const answers: ChallengeAnswer[] = [];
      for (let n = 1; n <= 11; n += 1) {
        answers.push(
          await session(`198.18.${net}.${n}`).start({
            qauth_interaction_type: PASSWORD_RESET,
            login_hint: email,
          })
        );
      }
      return answers;
    };
    const owner = await spend(ACCOUNT, 1);
    const unknown = await spend(UNKNOWN, 2);
    for (const answers of [owner, unknown]) {
      expect(answers.map((answer) => answer.status)).toEqual([
        ...Array(10).fill(403),
        429,
      ]);
    }
    const capped = [owner[10], unknown[10]].map((answer) => {
      if (answer === undefined) throw new Error('an answer is missing');
      expect(Number(answer.response.headers['retry-after'])).toBeGreaterThan(0);
      // A capped round may hand the transaction a new handle; the rest is the answer.
      const body: Record<string, unknown> = { ...answer.body };
      delete body['auth_session'];
      return body;
    });
    expect(capped[0]).toMatchObject({
      error: 'temporarily_unavailable',
      iss: issuer,
    });
    expect(capped[1]).toEqual(capped[0]);

    // The owner, from the address the account knows, still gets the code and
    // resets.
    await sleep(300);
    forgetMails(ACCOUNT);
    const reset = session(ownerIp);
    expectStep(
      await reset.start({
        qauth_interaction_type: PASSWORD_RESET,
        login_hint: ACCOUNT,
      }),
      EMAIL_CODE
    );
    const recovered = await reset.answer(EMAIL_CODE, {
      otp: await mailedCode(ACCOUNT, 'recovery'),
    });
    expectStep(recovered, NEW_PASSWORD);
    expectCode(
      await reset.answer(NEW_PASSWORD, { new_password: NEW_PASSWORD_VALUE })
    );
    expectCode(await signIn(ACCOUNT, NEW_PASSWORD_VALUE, ownerIp));
  }, 120_000);

  it('holds an address at its send ceiling across three apps with the same 429 for any address, alerts the operator once, and still lets the owner reset from an address the account knows', async () => {
    const ownerIp = '198.51.100.78';
    await registerPasswordAccount(server(), ACCOUNT);
    expectCode(await signIn(ACCOUNT, E2E_PASSWORD, ownerIp));
    const apps = [
      backend,
      (await nativeBackend('tasks-backend', 'Tasks')).backend,
      (await nativeBackend('photos-backend', 'Photos')).backend,
    ];
    const resetStart = (
      app: FirstPartyBackend,
      email: string,
      endUserIp: string
    ) =>
      app
        .session({ endUserIp, listing: LISTING })
        .start({ qauth_interaction_type: PASSWORD_RESET, login_hint: email });

    // A third party spends ten sends of each address through each of three
    // apps, from addresses of its own: thirty, the address's ceiling a day.
    for (const [net, email] of [
      [3, ACCOUNT],
      [4, UNKNOWN],
    ] as const) {
      for (const [index, app] of apps.entries()) {
        const answers = await Promise.all(
          Array.from({ length: 10 }, (_, n) =>
            resetStart(app, email, `198.18.${net}.${index * 10 + n + 1}`)
          )
        );
        expect(answers.map((answer) => answer.status)).toEqual(
          Array(10).fill(403)
        );
      }
    }

    // The next start of either address, through any app, is the same 429.
    const capped = await Promise.all([
      resetStart(apps[0] as FirstPartyBackend, ACCOUNT, '198.18.5.1'),
      resetStart(apps[1] as FirstPartyBackend, UNKNOWN, '198.18.5.2'),
    ]);
    const bodies = capped.map((answer) => {
      expect(answer.status, JSON.stringify(answer.body)).toBe(429);
      expect(Number(answer.response.headers['retry-after'])).toBeGreaterThan(0);
      const body: Record<string, unknown> = { ...answer.body };
      delete body['auth_session'];
      return body;
    });
    expect(bodies[0]).toMatchObject({
      error: 'temporarily_unavailable',
      iss: issuer,
    });
    expect(bodies[1]).toEqual(bodies[0]);

    // The operator is alerted once per address, by its HMAC alone, and the
    // owner gets the ceiling's notice; the address with no account gets none.
    const alerted = log.filter((line) => line['msg'] === SEND_CEILING_ALERT);
    expect(alerted).toHaveLength(2);
    expect(new Set(alerted.map((line) => line['addressHmac'])).size).toBe(2);
    expect(JSON.stringify(alerted)).not.toContain(ACCOUNT);
    expect(JSON.stringify(alerted)).not.toContain(UNKNOWN);
    await nextMail(ACCOUNT, 'send_ceiling');
    expect(
      (await mailsTo(UNKNOWN)).filter(
        (mail) => mail.template === 'send_ceiling'
      )
    ).toEqual([]);

    // The owner, from the address the account knows, is past every
    // per-address tier, the ceiling included, and resets.
    forgetMails(ACCOUNT);
    const reset = session(ownerIp);
    expectStep(
      await reset.start({
        qauth_interaction_type: PASSWORD_RESET,
        login_hint: ACCOUNT,
      }),
      EMAIL_CODE
    );
    const recovered = await reset.answer(EMAIL_CODE, {
      otp: await mailedCode(ACCOUNT, 'recovery'),
    });
    expectStep(recovered, NEW_PASSWORD);
    expectCode(
      await reset.answer(NEW_PASSWORD, { new_password: NEW_PASSWORD_VALUE })
    );
    expectCode(await signIn(ACCOUNT, NEW_PASSWORD_VALUE, ownerIp));
  }, 120_000);

  it('never disables a password at the 100th failure while the hard action is unarmed, and ignores a mark set before, which the owner’s sign-in clears', async () => {
    const ownerIp = '198.51.100.88';
    const userId = await registerPasswordAccount(server(), ACCOUNT);
    expectCode(await signIn(ACCOUNT, E2E_PASSWORD, ownerIp));
    // A deployment that can send no mail: the owner could not be told.
    const canSend = vi
      .spyOn(server().emailService, 'canSend')
      .mockResolvedValue(false);
    onTestFinished(() => canSend.mockRestore());

    // A run of 99 counted failures, as a slow campaign leaves one: the next is the 100th.
    const identifierHmac = await createServerDigests(server()).identifierDigest(
      {
        realmId,
        identifier: ACCOUNT,
      }
    );
    await server().redis.hset(
      ladderCounterKey(realmId, identifierHmac, 'password'),
      {
        n: '99',
        until: '0',
        run: 'a-slow-campaign',
      }
    );
    expectStep(await signIn(ACCOUNT, WRONG_PASSWORD, '198.18.9.1'), PASSWORD);

    // The ceiling is reached, and the password stays usable: the hard action
    // is armed only while the owner has a way back a third party cannot stop,
    // and the notice that starts it cannot be sent.
    expect(log).toContainEqual(
      expect.objectContaining({
        level: WARN,
        realmId,
        userId,
        reason: 'hard_action_unarmed',
      })
    );
    expect(await disabledAt(userId)).toBeNull();

    // A mark set before, while the hard action was armed, is ignored: the
    // owner signs in, from the address the account knows past the wait, and
    // the sign-in clears the mark.
    await query(
      "UPDATE user_credentials SET disabled_at = $2 WHERE user_id = $1 AND provider_type = 'password'",
      [userId, Date.now() - 60 * 60_000]
    );
    expectCode(await signIn(ACCOUNT, E2E_PASSWORD, ownerIp));
    expect(await disabledAt(userId)).toBeNull();
    expect(log).toContainEqual(
      expect.objectContaining({
        level: WARN,
        msg: 'a successful sign-in cleared a disabled mark the unarmed hard action ignored',
        userId,
      })
    );
  });

  it('gives a password-only account no code under an MFA policy that needs a second factor, and a change of policy reaches a live transaction', async () => {
    await registerPasswordAccount(server(), ACCOUNT);
    const live = session();
    expectStep(await live.start({ login_hint: ACCOUNT }), PASSWORD);

    // The realm starts to require a second factor while the transaction waits
    // for the password: the right password gets no code, and the app goes on
    // to the browser, where a factor can be set up.
    policy = POLICY_REQUIRED;
    const answered = await live.answer(PASSWORD, { password: E2E_PASSWORD });
    expectRedirectToWeb(answered);
    expect(
      (await eventData(EVENT.redirectedToWeb)).map((data) => data['reason'])
    ).toEqual(['step_not_available']);
    // An eager password from the start meets the same policy.
    expectRedirectToWeb(await signIn(ACCOUNT, E2E_PASSWORD));
    // No email code stands in for the factor.
    expect(await mailsTo(ACCOUNT)).toEqual([]);

    // The policy off again: a code.
    policy = POLICY_OFF;
    expectCode(await signIn(ACCOUNT, E2E_PASSWORD));
  });

  // ── The first mailbox proof of an unclaimed account ───────────────────

  /** What the account holds, beside its user row: each a row the end must remove. */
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
  async function relyingParty(
    uri: string | null
  ): Promise<{ id: string; clientId: string }> {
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

  it('ends an unclaimed account at the first proof of its mailbox through the endpoint, under a new sub, and queues its back-channel logouts', async () => {
    const email = 'squatted@example.test';
    // Someone registered the address with a password and never proved it.
    await registerPasswordAccount(server(), email, E2E_PASSWORD, {
      emailVerified: false,
    });
    const [unclaimed] = await query<{
      user_id: string;
      data: Record<string, unknown>;
    }>(
      `SELECT user_id::text AS user_id, credential_data AS data
         FROM user_credentials WHERE provider_type = 'password' AND external_sub = $1`,
      [email]
    );
    expect(unclaimed?.data).toMatchObject({ email_verified: false });
    const oldId = unclaimed?.user_id as string;
    // And gave it a session two apps signed in through, one with a
    // back-channel logout URI, and a consent and a client of its own.
    const signedIn = await server().sessionService.create({
      realmId,
      userId: oldId,
      authTime: Date.now() - 1_000,
      amr: ['pwd'],
      ipAddress: '192.0.2.10',
      userAgent: 'agent',
    });
    const notified = await relyingParty('https://rp.example/backchannel');
    const silent = await relyingParty(null);
    for (const client of [notified, silent]) {
      await query(
        'INSERT INTO session_clients (session_id, oauth_client_id) VALUES ($1, $2)',
        [signedIn.sid, client.id]
      );
    }
    await query(
      `INSERT INTO oauth_consents (user_id, oauth_client_id, realm_id, scopes)
       VALUES ($1, $2, $3, '["openid"]')`,
      [oldId, clientRowId, realmId]
    );
    await query(
      `INSERT INTO oauth_clients (realm_id, client_id, client_secret_hash, name, redirect_uris, developer_id)
       VALUES ($1, $2, 'h', 'My app', '["https://mine.example/cb"]', $3)`,
      [realmId, `owned-${randomUUID()}`, oldId]
    );
    mails.length = 0;

    // The address's owner resets through the app: the code proves the mailbox.
    const reset = session();
    expectStep(
      await reset.start({
        qauth_interaction_type: PASSWORD_RESET,
        login_hint: email,
      }),
      EMAIL_CODE
    );
    const proved = await reset.answer(EMAIL_CODE, {
      otp: await mailedCode(email),
    });
    // The code ends nothing yet: a person who leaves here loses nothing.
    expect((await holdings(oldId))['users']).toBe(1);
    // Then a new password, as a registration's, which ends the account.
    expect(expectStep(proved, NEW_PASSWORD)).toMatchObject({
      purpose: 'register',
    });
    const done = await reset.answer(NEW_PASSWORD, {
      new_password: NEW_PASSWORD_VALUE,
    });
    expectCode(done);

    // A new sub: nothing bound before the proof carries over.
    const sub = String(
      decodeJwtClaims(tokensOf(await reset.exchange(done)).id_token)['sub']
    );
    expect(sub).not.toBe(oldId);
    // Every row of the old user is gone, but its audit record.
    expect(await holdings(oldId)).toEqual({
      users: 0,
      user_credentials: 0,
      user_attributes: 0,
      oauth_consents: 0,
      sessions: 0,
      refresh_tokens: 0,
      oauth_clients: 0,
    });
    const audit = await query<{ type: string }>(
      'SELECT type FROM events WHERE subject_id = $1',
      [oldId]
    );
    expect(audit.map((event) => event.type)).toEqual(
      expect.arrayContaining([EVENT.unclaimedEnded])
    );
    const [ended, ...more] = await query<{
      subject_id: string;
      actor_id: string;
      data: Record<string, unknown>;
    }>('SELECT subject_id, actor_id, data FROM events WHERE type = $1', [
      EVENT.unclaimedEnded,
    ]);
    expect(more).toEqual([]);
    expect(ended).toMatchObject({ subject_id: oldId, actor_id: sub });
    expect(ended?.data).toMatchObject({ successor: sub, flow: 'reset' });
    // A back-channel logout for the old sub is queued for the app with a
    // back-channel logout URI, and none for the app without one.
    const notices = await query<{
      client_id: string;
      data: Record<string, unknown>;
    }>(
      'SELECT client_id, data FROM events WHERE type = $1 AND subject_id = $2',
      [EVENT.clientSessionEnded, oldId]
    );
    expect(notices).toEqual([
      {
        client_id: notified.clientId,
        data: { sid: signedIn.sid, reason: 'account_disabled' },
      },
    ]);
    // The new account: the address's verified password, and nothing else.
    expect(
      await query<{ provider_type: string; data: Record<string, unknown> }>(
        'SELECT provider_type, credential_data AS data FROM user_credentials WHERE user_id = $1',
        [sub]
      )
    ).toEqual([
      {
        provider_type: 'password',
        data: expect.objectContaining({ email_verified: true }),
      },
    ]);
  });
});
