import { stepUrn } from '@qauth-labs/shared-interaction-contract';
import { requireDockerOrSkip } from '@qauth-labs/shared-testing';
import type { FastifyInstance, LightMyRequestResponse } from 'fastify';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import {
  answerInteractionStep,
  answerPasswordSignIn,
  baseEnvironment,
  bootAuthServer,
  type BootedAuthServer,
  CookieJar,
  E2E_PASSWORD,
  E2E_REALM_NAME,
  type E2eInfrastructure,
  generateJwtPem,
  interactionIdOf,
  type PemKeyPair,
  pkcePair,
  provisionRealmKeys,
  registerPasswordAccount,
  resetE2eState,
  startE2eInfrastructure,
  withoutProfileFields,
} from '../testing/e2e-harness';
import { SESSION_COOKIE } from '../testing/session-cookie-value';

/**
 * THE VERIFIED-ACCOUNT AND PASSWORD POLICY COME FROM THE REALM ROW (ADR-019
 * Decision 10, issue #528), end to end against real Postgres and Redis.
 *
 * Two realms of one deployment differ: one asks an unverified account for a
 * mailed code after its password and the other lets it in; one accepts a weak
 * new password and the other refuses it; the failed sign-ins of one are
 * never counted for the same address in the other, and each starts to make
 * attempts wait at its own number (#1603). `REQUIRE_VERIFIED_ACCOUNT`,
 * `PASSWORD_MIN_SCORE` and the `FAILED_LOGIN_*` keys only seed a new realm: a
 * node that boots with other values applies the stored ones. A change of a
 * realm's policies reaches its next request without a restart.
 *
 * A policy change goes through the policy store, as the admin API's will, and
 * the test then drops the realm resolver's host cache, which stands in for its
 * cache time (30 s): the next request reads the row again.
 *
 * Locally the suite skips when no Docker daemon is reachable; on CI it fails
 * (`requireDockerOrSkip`).
 */

/** Keys this suite sets; the harness clears only its own prefixes between boots. */
const SUITE_KEYS = [
  'REGISTRATION_RATE_LIMIT',
  'REQUIRE_VERIFIED_ACCOUNT',
  'PASSWORD_MIN_SCORE',
  'FAILED_LOGIN_MAX_ATTEMPTS',
  'FAILED_LOGIN_LOCKOUT_DURATION',
] as const;

const HOST_A = 'auth.example.com';
const HOST_B = 'beta.example.com';
const WRONG_PASSWORD = 'Wrong-Password-For-This-Account-7!';
/**
 * zxcvbn scores it 1: weak, below the seeded lowest score of 2. Sixteen
 * characters and in no dictionary, so only the score refuses it, never the
 * minimum length (#634) or the blocklist.
 */
const SCORE_ONE_PASSWORD = 'monkey1234567890';
const CLIENT_ID = 'sign-up-app';
const REDIRECT_URI = 'https://client.example.com/callback';
const IDENTIFIER = stepUrn('identifier');
const PASSWORD = stepUrn('password');
const EMAIL_CODE = stepUrn('email_code');
const CAPTCHA = stepUrn('captcha');
const NEW_PASSWORD = stepUrn('new_password');

/** Sends a request as a browser: the harness's step helpers take one. */
type Send = NonNullable<Parameters<typeof answerPasswordSignIn>[4]>;

describe('account policies read from the realm row (#528, real containers)', () => {
  let infra: E2eInfrastructure | undefined;
  let jwt: PemKeyPair | undefined;
  let booted: BootedAuthServer | undefined;
  let dockerUp = false;

  /** The suite's deployment: the policy keys unset, so every realm is seeded with the defaults. */
  function environment(
    overrides: Record<string, string> = {}
  ): Record<string, string> {
    if (!infra || !jwt) throw new Error('infrastructure not started');
    return {
      ...baseEnvironment(infra, jwt),
      // Sized for humans; a test registers several accounts from one address.
      REGISTRATION_RATE_LIMIT: '1000',
      ...overrides,
    };
  }

  beforeAll(async () => {
    dockerUp = await requireDockerOrSkip();
    if (!dockerUp) return;
    infra = await startE2eInfrastructure();
    jwt = await generateJwtPem();
    booted = await bootAuthServer(environment());
  }, 240_000);

  afterAll(async () => {
    await booted?.close();
    await infra?.teardown();
    for (const key of SUITE_KEYS) delete process.env[key];
  });

  beforeEach(async (ctx) => {
    if (!dockerUp || booted === undefined) {
      ctx.skip();
      return;
    }
    // The boot step puts the default realm back, seeded from the environment.
    await resetE2eState(booted.app);
    await withoutProfileFields(booted.app);
  });

  function server(): FastifyInstance {
    if (booted === undefined) throw new Error('server not booted');
    return booted.app;
  }

  async function realmIdOf(
    app: FastifyInstance,
    name: string
  ): Promise<string> {
    const realm = await app.repositories.realms.findByName(name);
    if (!realm) throw new Error(`no realm ${name}`);
    return realm.id;
  }

  /** A second realm on its own host, with its own keys (#491), seeded as the default realm was. */
  async function createBetaRealm(app: FastifyInstance): Promise<string> {
    const { realm } = await app.repositories.realms.createWithPrimaryHost(
      { name: 'beta', issuer: `https://${HOST_B}`, enabled: true },
      HOST_B
    );
    await provisionRealmKeys(app, 'beta');
    await withoutProfileFields(app, 'beta');
    return realm.id;
  }

  /**
   * Change a realm's policies through the policy store, at the counter it has
   * now, and drop the resolver's host cache so the next request reads the row.
   */
  async function updatePolicies(
    app: FastifyInstance,
    realmId: string,
    patch: Record<string, unknown>
  ): Promise<void> {
    const current = await app.policyStore.get(realmId);
    if (current === undefined)
      throw new Error(`no policies for realm ${realmId}`);
    expect(current.hasPolicies).toBe(true);
    await app.policyStore.update(realmId, patch, {
      expectedVersion: current.version,
    });
    app.realmHostCache.clear();
  }

  /** Write an account of the realm at `host`, its address unverified. */
  async function unverifiedAccount(
    app: FastifyInstance,
    host: string,
    email: string
  ): Promise<void> {
    await registerPasswordAccount(app, email, E2E_PASSWORD, {
      host,
      emailVerified: false,
    });
  }

  /** A browser's requests to the realm at `host`. */
  function browserAt(app: FastifyInstance, host: string): Send {
    return async (from, options) => {
      const response = await app.inject({
        ...options,
        headers: { ...options.headers, host },
      });
      from.absorb(response.headers['set-cookie']);
      return response;
    };
  }

  /**
   * Register `email` on the hosted pages of the realm at `host`, through a
   * client of that realm, up to the step that asks for its new password.
   *
   * @returns how to answer that step with a password; the answer it gives.
   */
  async function signUp(
    app: FastifyInstance,
    host: string,
    realmId: string,
    email: string
  ): Promise<(password: string) => Promise<LightMyRequestResponse>> {
    if (
      !(await app.repositories.oauthClients.findByClientId(realmId, CLIENT_ID))
    ) {
      const client = await app.repositories.oauthClients.create({
        realmId,
        clientId: CLIENT_ID,
        clientSecretHash: 'unused-public-client',
        tokenEndpointAuthMethod: 'none',
        name: 'Sign-up app',
        redirectUris: [REDIRECT_URI],
        scopes: ['openid'],
        grantTypes: ['authorization_code'],
        enabled: true,
        requirePkce: true,
        provisionedByOperator: true,
      });
      // The operator lets this client register accounts (#640): no create or
      // update of the repository writes it.
      await app.dbPool.query(
        `UPDATE oauth_clients SET hosted_flows = '["register"]'::jsonb WHERE id = $1`,
        [client.id]
      );
    }
    const send = browserAt(app, host);
    const jar = new CookieJar();
    const authorized = await send(jar, {
      method: 'GET',
      url: `/oauth/authorize?${new URLSearchParams({
        response_type: 'code',
        client_id: CLIENT_ID,
        redirect_uri: REDIRECT_URI,
        scope: 'openid',
        state: 'sign-up-state',
        code_challenge: pkcePair().challenge,
        code_challenge_method: 'S256',
        prompt: 'create',
      }).toString()}`,
    });
    const browser = {
      jar,
      interactionId: interactionIdOf(authorized, 'the registration'),
    };

    // The code goes out off the request path: it is waited for.
    const { emailService } = app;
    const original = emailService.sendEngineMail;
    let code: string | undefined;
    emailService.sendEngineMail = async (realm, to, mail, context) => {
      if (to === email && 'code' in mail && typeof mail.code === 'string')
        code = mail.code;
      return original.call(emailService, realm, to, mail, context);
    };
    try {
      await answerInteractionStep(
        app,
        browser,
        { type: IDENTIFIER, login_hint: email },
        send
      );
      const deadline = Date.now() + 5_000;
      while (code === undefined && Date.now() < deadline) {
        await new Promise((resolve) => setTimeout(resolve, 20));
      }
    } finally {
      emailService.sendEngineMail = original;
    }
    if (code === undefined) throw new Error(`no code was mailed to ${email}`);
    const coded = await answerInteractionStep(
      app,
      browser,
      { type: EMAIL_CODE, otp: code },
      send
    );
    expect(coded.json()).toMatchObject({
      result: 'step',
      interaction: { step: NEW_PASSWORD },
    });
    return (password) =>
      answerInteractionStep(
        app,
        browser,
        { type: NEW_PASSWORD, new_password: password },
        send
      );
  }

  /** What the hosted pages answer a new password the policy refuses for its score. */
  const TOO_WEAK = {
    result: 'step',
    interaction: {
      step: NEW_PASSWORD,
      error: 'password_rejected',
      params: { [NEW_PASSWORD]: { reasons: ['too_weak'] } },
    },
  };
  /** What they answer the right password of an unverified account where the realm asks for the code. */
  const CODE_ASKED = { result: 'step', interaction: { step: EMAIL_CODE } };

  /** Sign in on the hosted pages of the realm at `host`: the answer to the password step. */
  async function hostedSignIn(
    app: FastifyInstance,
    host: string,
    email: string,
    password = E2E_PASSWORD
  ): Promise<LightMyRequestResponse> {
    const jar = new CookieJar();
    const send = browserAt(app, host);
    const opened = await send(jar, { method: 'GET', url: '/device' });
    const browser = {
      jar,
      interactionId: interactionIdOf(opened, 'the device page'),
    };
    const response = await answerPasswordSignIn(
      app,
      browser,
      email,
      password,
      send
    );
    expect(response.statusCode, response.body).toBe(200);
    // Only a finished sign-in leaves a session in the browser.
    expect(jar.get(SESSION_COOKIE) !== undefined).toBe(
      response.json<{ result: string }>().result === 'redirect'
    );
    return response;
  }

  it('starts every realm with the account policies the environment seeds: the defaults, as before #528', async () => {
    const app = server();
    const defaultId = await realmIdOf(app, E2E_REALM_NAME);
    const betaId = await createBetaRealm(app);

    for (const realmId of [defaultId, betaId]) {
      const { policies } = (await app.policyStore.get(realmId)) ?? {};
      // Sign-up is off by default (ADR-017; the upstream sign-in flow, #639);
      // the E2E harness seeds it open (`ALLOW_SIGN_UP=true`). A factor bound after a password-only sign-in is new for 7 days (#1064). A
      // person may change the address they sign in with (#690).
      expect(policies?.accounts).toEqual({
        requireVerifiedAccount: true,
        allowSignUp: true,
        newFactorWindowDays: 7,
        allowIdentifierChange: true,
        allowSelfDeletion: true,
        consoleUrl: null,
      });
      expect(policies?.notices).toEqual({
        newDevice: true,
        newAgentGrant: true,
        recoveryCodesFailed: true,
      });
      expect(policies?.password).toEqual({
        minLength: 15,
        minScore: 2,
        breachListSource: 'off',
      });
      expect(policies?.bruteForce).toEqual({
        maxAttempts: 5,
        lockoutSeconds: 900,
      });
    }

    // Under those defaults an unverified account is asked for the mailed code
    // after its password, and a score-1 password is refused at registration.
    await unverifiedAccount(app, HOST_A, 'fresh@example.com');
    expect(
      (await hostedSignIn(app, HOST_A, 'fresh@example.com')).json()
    ).toMatchObject(CODE_ASKED);
    const register = await signUp(app, HOST_A, defaultId, 'weak@example.com');
    expect((await register(SCORE_ONE_PASSWORD)).json()).toMatchObject(TOO_WEAK);
  });

  it('asks an unverified account for the mailed code in a realm that requires verified accounts, and signs it in in one that does not', async () => {
    const app = server();
    const betaId = await createBetaRealm(app);
    await updatePolicies(app, betaId, {
      accounts: { requireVerifiedAccount: false },
    });
    await unverifiedAccount(app, HOST_A, 'unverified@example.com');
    await unverifiedAccount(app, HOST_B, 'unverified@example.com');

    // Realm A (the default, `requireVerifiedAccount: true`) asks for an
    // emailed code after the right password, and signs nobody in before it.
    expect(
      (await hostedSignIn(app, HOST_A, 'unverified@example.com')).json()
    ).toMatchObject(CODE_ASKED);

    // Realm B (`requireVerifiedAccount: false`): the same account signs in.
    expect(
      (await hostedSignIn(app, HOST_B, 'unverified@example.com')).json()
    ).toMatchObject({
      result: 'redirect',
    });
    // A wrong password is refused in either, and asks for no code.
    for (const host of [HOST_A, HOST_B]) {
      expect(
        (
          await hostedSignIn(
            app,
            host,
            'unverified@example.com',
            WRONG_PASSWORD
          )
        ).json(),
        host
      ).toMatchObject({
        result: 'step',
        interaction: { step: PASSWORD, error: 'invalid_credentials' },
      });
    }
  });

  it('applies a change of the verified-account gate to the next sign-in, without a restart', async () => {
    const app = server();
    const defaultId = await realmIdOf(app, E2E_REALM_NAME);
    await unverifiedAccount(app, HOST_A, 'later@example.com');
    expect(
      (await hostedSignIn(app, HOST_A, 'later@example.com')).json()
    ).toMatchObject(CODE_ASKED);

    await updatePolicies(app, defaultId, {
      accounts: { requireVerifiedAccount: false },
    });

    expect(
      (await hostedSignIn(app, HOST_A, 'later@example.com')).json()
    ).toMatchObject({
      result: 'redirect',
    });
  });

  it('accepts a weak password in a realm with minScore 1 and refuses it in a realm with minScore 3', async () => {
    const app = server();
    const defaultId = await realmIdOf(app, E2E_REALM_NAME);
    const betaId = await createBetaRealm(app);
    await updatePolicies(app, defaultId, { password: { minScore: 1 } });
    await updatePolicies(app, betaId, { password: { minScore: 3 } });

    const registerAtA = await signUp(
      app,
      HOST_A,
      defaultId,
      'weak@example.com'
    );
    const registerAtB = await signUp(app, HOST_B, betaId, 'weak@example.com');

    expect((await registerAtA(SCORE_ONE_PASSWORD)).json()).toMatchObject({
      result: 'redirect',
    });
    expect((await registerAtB(SCORE_ONE_PASSWORD)).json()).toMatchObject(
      TOO_WEAK
    );
    expect(
      await app.repositories.userCredentials.findByRealmProviderSub(
        defaultId,
        'password',
        'weak@example.com'
      )
    ).toBeDefined();
    expect(
      await app.repositories.userCredentials.findByRealmProviderSub(
        betaId,
        'password',
        'weak@example.com'
      )
    ).toBeUndefined();
    // A strong password still passes the strict realm.
    expect((await registerAtB(E2E_PASSWORD)).json()).toMatchObject({
      result: 'redirect',
    });
  });

  it('counts the failed sign-ins of one realm apart from the same address in another', async () => {
    const app = server();
    const defaultId = await realmIdOf(app, E2E_REALM_NAME);
    const betaId = await createBetaRealm(app);
    for (const host of [HOST_A, HOST_B]) {
      await registerPasswordAccount(app, 'shared@example.com', E2E_PASSWORD, {
        host,
      });
    }
    /** The failure ladder's password counters a realm holds (`ladderCounterKey`). */
    const counters = async (realmId: string) =>
      (await app.redis.keys('sign-in-ladder:*:password')).filter((key) =>
        key.includes(realmId)
      );

    expect(
      (
        await hostedSignIn(app, HOST_A, 'shared@example.com', WRONG_PASSWORD)
      ).json()
    ).toMatchObject({
      result: 'step',
      interaction: { error: 'invalid_credentials' },
    });

    expect(await counters(defaultId)).toHaveLength(1);
    expect(await counters(betaId)).toEqual([]);
    // A success clears the counter of its own realm only.
    expect(
      (await hostedSignIn(app, HOST_B, 'shared@example.com')).json()
    ).toMatchObject({
      result: 'redirect',
    });
    expect(await counters(defaultId)).toHaveLength(1);
  });

  /** The address of an account in both realms, and one no account of either has. */
  const ADDRESSES = ['held@example.com', 'nobody@example.com'];

  /** The default realm with the ladder it has always had, and one that waits after 2 failures. */
  async function twoLadders(app: FastifyInstance) {
    const defaultId = await realmIdOf(app, E2E_REALM_NAME);
    const betaId = await createBetaRealm(app);
    await updatePolicies(app, betaId, {
      bruteForce: { maxAttempts: 2, lockoutSeconds: 3_600 },
    });
    for (const host of [HOST_A, HOST_B]) {
      await registerPasswordAccount(app, 'held@example.com', E2E_PASSWORD, {
        host,
      });
    }
    return [
      { host: HOST_A, realmId: defaultId, failures: 5 },
      { host: HOST_B, realmId: betaId, failures: 2 },
    ];
  }

  // Acceptance criteria of #1603. `passwordAttempts` is the gate of the account
  // API's password change, on the ladder the sign-in engine counts on too. The
  // attempts follow each other within the second the first wait takes.
  it('starts to wait at each realm’s own number of wrong passwords, whether or not an account has the address', async () => {
    const app = server();
    for (const { realmId, failures } of await twoLadders(app)) {
      for (const identifier of ADDRESSES) {
        const verdicts: string[] = [];
        for (let i = 0; i < 6; i += 1) {
          const attempt = await app.passwordAttempts.reserve({
            realmId,
            identifier,
          });
          verdicts.push(attempt.kind);
          if (attempt.kind === 'wait') {
            expect(attempt.retryAfterSeconds).toBe(1);
            break;
          }
          await attempt.failed(async () => null);
        }
        expect(verdicts, `${identifier}, ${failures} failures`).toEqual([
          ...Array.from({ length: failures }, () => 'reserved'),
          'wait',
        ]);
      }
    }
  });

  // The hosted pages say so whatever the clock: once an address is at its
  // realm's number, the next sign-in passes the bot challenge first (#643).
  it('answers the same run of wrong passwords on the hosted pages by each realm’s own number, the same for an address with no account', async () => {
    const app = server();
    /** One sign-in with a wrong password, from an address of its own: what the pages answered. */
    const wrongPassword = async (
      host: string,
      email: string,
      remoteAddress: string
    ) => {
      const jar = new CookieJar();
      const send: Send = async (from, options) => {
        const response = await app.inject({
          ...options,
          remoteAddress,
          headers: { ...options.headers, host },
        });
        from.absorb(response.headers['set-cookie']);
        return response;
      };
      const opened = await send(jar, { method: 'GET', url: '/device' });
      const browser = {
        jar,
        interactionId: interactionIdOf(opened, 'the device page'),
      };
      const stepOf = (response: LightMyRequestResponse) =>
        response.json<{ interaction: { step: string; error?: string } }>()
          .interaction;
      const named = await answerInteractionStep(
        app,
        browser,
        { type: IDENTIFIER, login_hint: email },
        send
      );
      expect(named.statusCode, named.body).toBe(200);
      if (stepOf(named).step === CAPTCHA) return 'challenged';
      const answered = await answerInteractionStep(
        app,
        browser,
        { type: PASSWORD, password: WRONG_PASSWORD },
        send
      );
      expect(answered.statusCode, answered.body).toBe(200);
      const { step, error } = stepOf(answered);
      expect(step).toBe(PASSWORD);
      return error;
    };

    let client = 0;
    for (const { host, failures } of await twoLadders(app)) {
      for (const email of ADDRESSES) {
        const answers: (string | undefined)[] = [];
        for (let i = 0; i <= failures; i += 1) {
          client += 1;
          answers.push(
            await wrongPassword(host, email, `198.51.100.${client}`)
          );
        }
        expect(answers, `${email} at ${host}`).toEqual([
          ...Array.from({ length: failures }, () => 'invalid_credentials'),
          'challenged',
        ]);
      }
    }
  });

  it('applies the stored policies on a node booted with other values, which seed only the realms it creates', async () => {
    const app = server();
    const defaultId = await realmIdOf(app, E2E_REALM_NAME);
    await unverifiedAccount(app, HOST_A, 'stored@example.com');

    // Another node of the deployment, booted with other values, on the same
    // database, whose default realm already has its policies.
    const others = {
      REQUIRE_VERIFIED_ACCOUNT: 'false',
      PASSWORD_MIN_SCORE: '0',
      // Never looser than the floor, so these seed a stricter ladder (#1603).
      FAILED_LOGIN_MAX_ATTEMPTS: '2',
      FAILED_LOGIN_LOCKOUT_DURATION: '3600',
    };
    const other = await bootAuthServer(environment(others));
    try {
      expect(
        (await hostedSignIn(other.app, HOST_A, 'stored@example.com')).json()
      ).toMatchObject(CODE_ASKED);
      const register = await signUp(
        other.app,
        HOST_A,
        defaultId,
        'weak@example.com'
      );
      expect((await register(SCORE_ONE_PASSWORD)).json()).toMatchObject(
        TOO_WEAK
      );
      expect(
        (await other.app.policyStore.get(defaultId))?.policies
      ).toMatchObject({
        accounts: { requireVerifiedAccount: true },
        password: { minScore: 2 },
        bruteForce: { maxAttempts: 5, lockoutSeconds: 900 },
      });

      // A realm that node creates gets its environment's values.
      const { realm: gamma } =
        await other.app.repositories.realms.createWithPrimaryHost(
          { name: 'gamma', issuer: 'https://gamma.example.com', enabled: true },
          'gamma.example.com'
        );
      expect(
        (await other.app.policyStore.get(gamma.id))?.policies
      ).toMatchObject({
        accounts: { requireVerifiedAccount: false },
        password: { minScore: 0 },
        bruteForce: { maxAttempts: 2, lockoutSeconds: 3_600 },
      });
    } finally {
      await other.close();
      for (const key of Object.keys(others)) delete process.env[key];
    }

    // The first node, unchanged, applies the stored policies too.
    expect(
      (await hostedSignIn(app, HOST_A, 'stored@example.com')).json()
    ).toMatchObject(CODE_ASKED);
  });
});
