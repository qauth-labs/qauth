import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { request as httpRequest } from 'node:http';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import type { EngineMail } from '@qauth-labs/fastify-plugin-email';
import {
  CEREMONY_PAGE_PREFIX,
  INTERACTION_API_PREFIX,
  stepUrn,
} from '@qauth-labs/shared-interaction-contract';
import { requireDockerOrSkip } from '@qauth-labs/shared-testing';
import type { FastifyInstance } from 'fastify';
import {
  afterAll,
  assert,
  beforeAll,
  beforeEach,
  describe,
  expect,
  it,
} from 'vitest';

import {
  baseEnvironment,
  bootAuthServer,
  type BootedAuthServer,
  E2E_PASSWORD,
  E2E_REALM_NAME,
  type E2eInfrastructure,
  generateJwtPem,
  type PemKeyPair,
  registerPasswordAccount,
  resetE2eState,
  startE2eInfrastructure,
  withoutProfileFields,
} from '../testing/e2e-harness';
import { leavePageTarget } from '../testing/leave-page';

/**
 * THE BREACH LIST AND THE FORCED PASSWORD UPDATE ON A REAL REDIS AND POSTGRES
 * (#635, ADR-018 §3, ADR-020 §3, ADR-017 Decision 8;
 * `libs/server/sign-in-engine` README, "The forced password update").
 *
 * Each test drives the real auth server, with the real sign-in engine, the
 * mail service, the event store and a breach list file the deployment names in
 * `BREACHED_PASSWORD_LIST_PATH`, through the Interaction API with plain form
 * posts. The file is written before the server boots, because the server reads
 * it at boot. It proves, end to end:
 *
 * - with the realm's `password.breachListSource` at its default, `off`, a
 *   listed password signs in directly and nothing is mailed;
 * - with `local`, a listed password that proved the account does not complete
 *   the sign-in: the account's mailbox is proved first (an 8-digit
 *   `recovery` code), an answer to `new_password` before it is ignored, a
 *   listed new password is refused as `blocklisted`, a good one is written
 *   and completes the sign-in, the account is told and the change recorded
 *   (#693), and the next sign-in asks for nothing;
 * - an `update_password` required action does the same for a password that is
 *   not listed, and the update removes the action;
 * - a registration (`prompt=create`) refuses a listed password as
 *   `blocklisted`, and creates no account with it;
 * - a check that cannot be made (`k_anonymity` with no range URL) never blocks
 *   a sign-in and is recorded as `user.password_breach_check_failed`.
 *
 * Locally the suite skips when no Docker daemon is reachable; on CI it fails
 * (`requireDockerOrSkip`).
 */

const ORIGIN = 'https://auth.example.com';
const HOST = 'auth.example.com';
const IDENTIFIER = stepUrn('identifier');
const PASSWORD = stepUrn('password');
const EMAIL_CODE = stepUrn('email_code');
const NEW_PASSWORD = stepUrn('new_password');

/** A password the deployment's breach list holds; long enough for the realm's policy. */
const LISTED_PASSWORD = 'Tangerine-Quartz-Lantern-Orbit-58!';
/** Another listed password, the one a user tries to change to. */
const LISTED_NEW_PASSWORD = 'Marble-Copper-Harbour-Violin-73?';
/** A password the list does not hold, that the realm's policy accepts. */
const GOOD_NEW_PASSWORD = 'Willow-Anvil-Meadow-Sextant-26#';

/** The variables this suite sets beyond the harness's, removed when it ends. */
const SUITE_KEYS = [
  'BREACHED_PASSWORD_LIST_PATH',
  'BREACHED_PASSWORD_RANGE_URL',
];

const AUTHORIZE_REQUEST = {
  response_type: 'code' as const,
  client_id: 'breach-list-client',
  redirect_uri: 'https://client.example.com/callback',
  code_challenge: 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM',
  code_challenge_method: 'S256' as const,
  state: 'af0ifjsldkj',
  scope: 'openid email',
  resource: undefined,
};

/**
 * The SHA-1 digests of the listed passwords, as the list file holds them: 40
 * uppercase hex characters, written out as test vectors.
 */
const LISTED_DIGESTS = {
  password: '5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8',
  [LISTED_PASSWORD]: 'A0E0899D8318F7892920FE14CD72B00343B94BDB',
  'correct horse battery staple': 'ABF7AAD6438836DBE526AA231ABDE2D0EEF74D42',
  [LISTED_NEW_PASSWORD]: '404008EECA915EDABA0049F93051BADC6B310BAC',
} as const;

/** Start an interaction at the identifier step, as the authorization endpoint does (#628). */
async function startRoute(app: FastifyInstance): Promise<void> {
  app.post(
    '/test/interactions',
    { config: { surface: 'browser' } },
    async (request, reply) => {
      // Imported here, after the boot reset the module registry, so this is the
      // instance the app loaded.
      const { startInteraction } = await import('./helpers/interaction');
      const { IDENTIFIER_STEP } = await import('./helpers/interaction-record');
      return startInteraction(request, reply, {
        request: AUTHORIZE_REQUEST,
        step: { name: IDENTIFIER_STEP, params: {}, alternatives: [] },
      });
    }
  );
}

/** An HTTP response, as the browser sees it. */
interface Answer {
  readonly status: number;
  readonly headers: Record<string, string | string[] | undefined>;
  readonly body: string;
}

/** A step read: the step, its CSRF value, its params by URN and the error of a refused answer. */
interface StepRead {
  readonly step: string;
  readonly csrf: string;
  readonly params?: Record<string, Record<string, unknown>>;
  readonly error?: string;
}

/** A browser without JavaScript: a cookie jar and plain HTTP form posts on a real socket. */
class Browser {
  private readonly port: number;
  readonly cookies = new Map<string, string>();

  constructor(port: number) {
    this.port = port;
  }

  absorb(header: string | string[] | undefined): void {
    for (const line of header === undefined
      ? []
      : Array.isArray(header)
        ? header
        : [header]) {
      const [pair] = line.split(';');
      assert.isDefined(pair);
      const eq = pair.indexOf('=');
      if (/Max-Age=0/i.test(line)) this.cookies.delete(pair.slice(0, eq));
      else this.cookies.set(pair.slice(0, eq), pair.slice(eq + 1));
    }
  }

  send(
    method: 'GET' | 'POST',
    path: string,
    options: { body?: string; headers?: Record<string, string> } = {}
  ): Promise<Answer> {
    const cookie = [...this.cookies]
      .map(([name, value]) => `${name}=${value}`)
      .join('; ');
    return new Promise((resolve, reject) => {
      const req = httpRequest(
        {
          host: '127.0.0.1',
          port: this.port,
          method,
          path,
          headers: {
            host: HOST,
            ...(cookie.length === 0 ? {} : { cookie }),
            ...(options.body === undefined
              ? {}
              : {
                  'content-type': 'application/x-www-form-urlencoded',
                  'content-length': String(Buffer.byteLength(options.body)),
                }),
            ...options.headers,
          },
        },
        (res) => {
          const chunks: Buffer[] = [];
          res.on('data', (chunk: Buffer) => chunks.push(chunk));
          res.on('end', () => {
            this.absorb(res.headers['set-cookie']);
            resolve({
              status: res.statusCode ?? 0,
              headers: res.headers,
              body: Buffer.concat(chunks).toString('utf8'),
            });
          });
        }
      );
      req.on('error', reject);
      if (options.body !== undefined) req.write(options.body);
      req.end();
    });
  }

  async start(): Promise<string> {
    const started = await this.send('POST', '/test/interactions');
    expect(started.status, started.body).toBe(200);
    return (JSON.parse(started.body) as { id: string }).id;
  }

  /** The step read, as the ceremony app's server makes it: the id alone, no cookie. */
  async read(id: string): Promise<StepRead> {
    const read = await new Browser(this.port).send(
      'GET',
      `${INTERACTION_API_PREFIX}/${id}`
    );
    expect(read.status, read.body).toBe(200);
    return JSON.parse(read.body) as StepRead;
  }

  /** Answer the current step with a form post from a page of the realm origin. */
  async answer(
    id: string,
    type: string,
    fields: Record<string, string>
  ): Promise<Answer> {
    const { csrf } = await this.read(id);
    return this.send('POST', `${INTERACTION_API_PREFIX}/${id}/answer`, {
      body: new URLSearchParams({ type, csrf, ...fields }).toString(),
      headers: { origin: ORIGIN, 'sec-fetch-site': 'same-origin' },
    });
  }
}

/** Where an answer sent the browser, as a URL. */
function locationOf(answer: Answer): URL {
  expect(answer.status, answer.body).toBe(303);
  return new URL(String(answer.headers['location']));
}

/**
 * Assert that an answer completed the sign-in: the leave page, on to the
 * client with an authorization code.
 */
function expectCompleted(answer: Answer): void {
  const location = new URL(leavePageTarget(answer));
  expect(`${location.origin}${location.pathname}`).toBe(
    AUTHORIZE_REQUEST.redirect_uri
  );
  expect(location.searchParams.get('code')).toMatch(/.+/);
}

/** Assert that an answer did not complete the sign-in: the browser goes on at the ceremony page. */
function expectNotCompleted(answer: Answer, id: string): void {
  expect(locationOf(answer).href).toBe(`${ORIGIN}${CEREMONY_PAGE_PREFIX}${id}`);
}

describe('the breach list and the forced password update (#635, real containers)', () => {
  let infra: E2eInfrastructure | undefined;
  let jwt: PemKeyPair | undefined;
  let dockerUp = false;
  let server: BootedAuthServer | undefined;
  let listDirectory: string | undefined;
  let port = 0;
  /** The codes mailed to each address, in order. */
  const codes = new Map<string, string[]>();
  /** The other mails to each address, by template, in order. */
  const notices = new Map<string, string[]>();

  beforeAll(async () => {
    dockerUp = await requireDockerOrSkip();
    if (!dockerUp) return;
    infra = await startE2eInfrastructure();
    jwt = await generateJwtPem();

    // The server reads the operator's list at boot, so the file is written
    // first: two passwords of the suite among others, one with the optional
    // `:count` the public lists carry.
    listDirectory = await mkdtemp(join(tmpdir(), 'qauth-breach-list-'));
    const listPath = join(listDirectory, 'breached-passwords.txt');
    await writeFile(
      listPath,
      [
        LISTED_DIGESTS.password,
        `${LISTED_DIGESTS[LISTED_PASSWORD]}:42`,
        LISTED_DIGESTS['correct horse battery staple'],
        LISTED_DIGESTS[LISTED_NEW_PASSWORD],
        '',
      ].join('\n'),
      'utf8'
    );

    // The harness leaves these two alone between boots: a value an earlier
    // file in this worker set must not make the range lookup configured.
    delete process.env['BREACHED_PASSWORD_RANGE_URL'];
    server = await bootAuthServer(
      {
        ...baseEnvironment(infra, jwt),
        BREACHED_PASSWORD_LIST_PATH: listPath,
      },
      { routes: startRoute }
    );
    const { emailService } = server.app;
    const original = emailService.sendEngineMail.bind(emailService);
    emailService.sendEngineMail = async (
      realm,
      to,
      mail: EngineMail,
      context
    ) => {
      if (mail.template === 'code')
        codes.set(to, [...(codes.get(to) ?? []), mail.code]);
      else notices.set(to, [...(notices.get(to) ?? []), mail.template]);
      return original(realm, to, mail, context);
    };
    await server.app.listen({ port: 0, host: '127.0.0.1' });
    port = (server.app.server.address() as AddressInfo).port;
  }, 240_000);

  afterAll(async () => {
    await server?.close();
    await infra?.teardown();
    if (listDirectory !== undefined)
      await rm(listDirectory, { recursive: true, force: true });
    for (const key of SUITE_KEYS) delete process.env[key];
  });

  beforeEach(async (ctx) => {
    if (!dockerUp || server === undefined) {
      ctx.skip();
      return;
    }
    codes.clear();
    notices.clear();
    // The boot step puts the default realm back, with the policies' defaults.
    await resetE2eState(server.app);
    await withoutProfileFields(server.app);
  });

  function app(): FastifyInstance {
    if (server === undefined) throw new Error('no server');
    return server.app;
  }

  async function realmId(): Promise<string> {
    const realm = await app().repositories.realms.findByName(E2E_REALM_NAME);
    if (!realm) throw new Error('default realm missing');
    return realm.id;
  }

  /** Change the realm's policies, as an operator's policy patch does. */
  async function updatePolicies(patch: Record<string, unknown>): Promise<void> {
    const id = await realmId();
    const current = await app().policyStore.get(id);
    if (current === undefined)
      throw new Error('no policies for the default realm');
    await app().policyStore.update(id, patch, {
      expectedVersion: current.version,
    });
    app().realmHostCache.clear();
  }

  /**
   * Assert that the account's password changed once, by its own person: one
   * event, and one notice to its address (#693).
   */
  async function expectToldOfChange(
    userId: string,
    email: string
  ): Promise<void> {
    const { rows } = await app().dbPool.query(
      `SELECT actor_id::text AS actor, client_id AS client FROM events
        WHERE type = 'urn:qauth:event:user.password_changed:v1-rc.0' AND subject_id = $1`,
      [userId]
    );
    expect(rows).toEqual([
      { actor: userId, client: AUTHORIZE_REQUEST.client_id },
    ]);
    await expect
      .poll(
        () =>
          (notices.get(email) ?? []).filter(
            (name) => name === 'password_changed'
          ),
        {
          timeout: 5_000,
        }
      )
      .toEqual(['password_changed']);
  }

  /** Set the realm's `password.breachListSource`. */
  function setBreachListSource(
    source: 'off' | 'local' | 'k_anonymity'
  ): Promise<void> {
    return updatePolicies({ password: { breachListSource: source } });
  }

  /** The client the interactions sign in to. @returns its row id */
  async function createClient(): Promise<string> {
    const client = await app().repositories.oauthClients.create({
      realmId: await realmId(),
      clientId: AUTHORIZE_REQUEST.client_id,
      clientSecretHash: 'unused-public-client',
      tokenEndpointAuthMethod: 'none',
      name: 'Breach list client',
      redirectUris: [AUTHORIZE_REQUEST.redirect_uri],
      scopes: ['openid', 'email'],
      grantTypes: ['authorization_code'],
      enabled: true,
      requirePkce: true,
      provisionedByOperator: true,
    });
    return client.id;
  }

  /**
   * A verified password account, and the client with the user's stored
   * consent, so a completed sign-in redirects to the client at once.
   *
   * @returns the account's `users.id`
   */
  async function accountWithConsent(
    email: string,
    password: string
  ): Promise<string> {
    const userId = await registerPasswordAccount(app(), email, password);
    await app().repositories.oauthConsents.upsertGrant(
      await realmId(),
      userId,
      await createClient(),
      ['openid', 'email']
    );
    return userId;
  }

  /**
   * Wait until `count` codes went to `to`, and return the last. The deadline
   * is on the monotonic clock.
   */
  async function mailedCode(to: string, count: number): Promise<string> {
    const deadline = performance.now() + 5_000;
    while (
      (codes.get(to)?.length ?? 0) < count &&
      performance.now() < deadline
    ) {
      await new Promise((resolve) => setTimeout(resolve, 20));
    }
    const mailed = codes.get(to) ?? [];
    expect(mailed).toHaveLength(count);
    return mailed[count - 1] as string;
  }

  /** A new interaction of `email`, answered up to and including its password. */
  async function signInWithPassword(
    browser: Browser,
    email: string,
    password: string
  ): Promise<{ id: string; answer: Answer }> {
    const id = await browser.start();
    const identified = await browser.answer(id, IDENTIFIER, {
      login_hint: email,
    });
    expect(identified.status, identified.body).toBe(303);
    return { id, answer: await browser.answer(id, PASSWORD, { password }) };
  }

  /**
   * The sign-in of an account whose password update is due, up to the step
   * that asks for the new password: the password, the 8-digit `recovery`
   * code it mails, an eager answer to `new_password` that is ignored, and
   * the right code.
   */
  async function toNewPasswordStep(
    browser: Browser,
    email: string,
    password: string,
    cause: 'breached' | 'admin'
  ): Promise<string> {
    const { id, answer } = await signInWithPassword(browser, email, password);
    expectNotCompleted(answer, id);
    const read = await browser.read(id);
    expect(read.step).toBe(EMAIL_CODE);
    expect(read.params?.[EMAIL_CODE]).toMatchObject({
      purpose: 'recovery',
      length: 8,
    });
    const code = await mailedCode(email, 1);
    expect(code).toMatch(/^[0-9]{8}$/);

    // A new password before the mailbox is proved is not read: the code step
    // is offered again, and nothing is written.
    const eager = await browser.answer(id, NEW_PASSWORD, {
      new_password: GOOD_NEW_PASSWORD,
    });
    expect(eager.headers['location'] ?? '').not.toContain(
      AUTHORIZE_REQUEST.redirect_uri
    );
    expect((await browser.read(id)).step).toBe(EMAIL_CODE);

    const proved = await browser.answer(id, EMAIL_CODE, { otp: code });
    expectNotCompleted(proved, id);
    const next = await browser.read(id);
    expect(next.step).toBe(NEW_PASSWORD);
    // The step says why the update is due, for the screen to say it (#645).
    expect(next.params?.[NEW_PASSWORD]).toMatchObject({
      purpose: 'update_required',
      cause,
      min_length: 15,
      max_length: 256,
    });
    return id;
  }

  /** The stored `user.password_breach_check_failed` events of `userId`, waited for until one exists. */
  async function breachCheckFailures(
    userId: string
  ): Promise<{ subject_id: string | null; data: Record<string, unknown> }[]> {
    const deadline = performance.now() + 5_000;
    for (;;) {
      const { rows } = await app().dbPool.query<{
        subject_id: string | null;
        data: Record<string, unknown>;
      }>(
        `SELECT subject_id, data FROM events WHERE type = $1 AND subject_id = $2`,
        ['urn:qauth:event:user.password_breach_check_failed:v1-rc.0', userId]
      );
      if (rows.length > 0 || performance.now() >= deadline) return rows;
      await new Promise((resolve) => setTimeout(resolve, 50));
    }
  }

  it('signs in directly with a listed password while the realm setting is off, mailing nothing', async () => {
    const email = 'listed-off@example.com';
    await accountWithConsent(email, LISTED_PASSWORD);

    const { answer } = await signInWithPassword(
      new Browser(port),
      email,
      LISTED_PASSWORD
    );

    expectCompleted(answer);
    expect(codes.size).toBe(0);
  });

  it('asks a listed password for a mailbox code and a new password before it completes, then signs in directly with the new one', async () => {
    const email = 'listed-local@example.com';
    const userId = await accountWithConsent(email, LISTED_PASSWORD);
    await setBreachListSource('local');

    const browser = new Browser(port);
    const id = await toNewPasswordStep(
      browser,
      email,
      LISTED_PASSWORD,
      'breached'
    );

    // A new password on the list is asked for again, with its reason.
    const refused = await browser.answer(id, NEW_PASSWORD, {
      new_password: LISTED_NEW_PASSWORD,
    });
    expectNotCompleted(refused, id);
    const again = await browser.read(id);
    expect(again.step).toBe(NEW_PASSWORD);
    expect(again.error).toBe('password_rejected');
    expect(again.params?.[NEW_PASSWORD]).toMatchObject({
      reasons: ['blocklisted'],
    });

    // A good one is written, and the sign-in completes.
    const done = await browser.answer(id, NEW_PASSWORD, {
      new_password: GOOD_NEW_PASSWORD,
    });
    expectCompleted(done);
    await expectToldOfChange(userId, email);

    // The next sign-in, with the new password, asks for nothing more.
    const next = await signInWithPassword(
      new Browser(port),
      email,
      GOOD_NEW_PASSWORD
    );
    expectCompleted(next.answer);
    expect(codes.get(email)).toHaveLength(1);
  });

  it('asks for the update an update_password required action requires of an unlisted password, and removes the action once it is done', async () => {
    const email = 'required-action@example.com';
    const userId = await accountWithConsent(email, E2E_PASSWORD);
    const id = await realmId();
    await setBreachListSource('local');
    await app().repositories.userRequiredActions.add({
      realmId: id,
      userId,
      action: 'update_password',
      source: 'admin',
    });

    const browser = new Browser(port);
    const interaction = await toNewPasswordStep(
      browser,
      email,
      E2E_PASSWORD,
      'admin'
    );
    const done = await browser.answer(interaction, NEW_PASSWORD, {
      new_password: GOOD_NEW_PASSWORD,
    });
    expectCompleted(done);
    expect(
      await app().repositories.userRequiredActions.listForUser(id, userId)
    ).toEqual([]);
    await expectToldOfChange(userId, email);

    const next = await signInWithPassword(
      new Browser(port),
      email,
      GOOD_NEW_PASSWORD
    );
    expectCompleted(next.answer);
    expect(codes.get(email)).toHaveLength(1);
  });

  it('refuses the current password as the new one, and keeps the required action', async () => {
    const email = 'same-password@example.com';
    const userId = await accountWithConsent(email, E2E_PASSWORD);
    const id = await realmId();
    await setBreachListSource('local');
    await app().repositories.userRequiredActions.add({
      realmId: id,
      userId,
      action: 'update_password',
      source: 'admin',
    });

    const browser = new Browser(port);
    const interaction = await toNewPasswordStep(
      browser,
      email,
      E2E_PASSWORD,
      'admin'
    );
    const same = await browser.answer(interaction, NEW_PASSWORD, {
      new_password: E2E_PASSWORD,
    });

    expectNotCompleted(same, interaction);
    const read = await browser.read(interaction);
    expect(read.step).toBe(NEW_PASSWORD);
    expect(read.params?.[NEW_PASSWORD]).toMatchObject({
      reasons: ['blocklisted'],
    });
    expect(
      await app().repositories.userRequiredActions.listForUser(id, userId)
    ).toHaveLength(1);
  });

  /** A form post to the token endpoint, as the suite's public client. */
  function tokenRequest(fields: Record<string, string>) {
    return app().inject({
      method: 'POST',
      url: '/oauth/token',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      payload: new URLSearchParams({
        client_id: AUTHORIZE_REQUEST.client_id,
        ...fields,
      }).toString(),
    });
  }

  /** The code a completed sign-in left for the client with. */
  function codeOf(answer: Answer): string {
    return new URL(leavePageTarget(answer)).searchParams.get('code') ?? '';
  }

  /** Redeem a code of {@link AUTHORIZE_REQUEST}, whose challenge is RFC 7636's example. */
  function redeem(code: string) {
    return tokenRequest({
      grant_type: 'authorization_code',
      code,
      redirect_uri: AUTHORIZE_REQUEST.redirect_uri,
      code_verifier: 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk',
    });
  }

  it('ends what the old password opened once the update is done, and keeps the sign-in that made it', async () => {
    const email = 'update-ends-the-rest@example.com';
    const userId = await accountWithConsent(email, E2E_PASSWORD);
    await app().dbPool.query(
      `UPDATE oauth_clients SET grant_types = '["authorization_code","refresh_token"]'::jsonb
        WHERE client_id = $1`,
      [AUTHORIZE_REQUEST.client_id]
    );
    // Two other browsers signed in with the old password: one app redeemed
    // its code, the other has not yet.
    const other = await signInWithPassword(
      new Browser(port),
      email,
      E2E_PASSWORD
    );
    const opened = await redeem(codeOf(other.answer));
    expect(opened.statusCode, opened.body).toBe(200);
    const held = codeOf(
      (await signInWithPassword(new Browser(port), email, E2E_PASSWORD)).answer
    );
    await app().repositories.userRequiredActions.add({
      realmId: await realmId(),
      userId,
      action: 'update_password',
      source: 'admin',
    });

    const browser = new Browser(port);
    const id = await toNewPasswordStep(browser, email, E2E_PASSWORD, 'admin');
    // A third one is in the middle of its own update.
    const late = new Browser(port);
    const lateSignIn = await signInWithPassword(late, email, E2E_PASSWORD);
    const lateCode = await mailedCode(email, 2);
    const done = await browser.answer(id, NEW_PASSWORD, {
      new_password: GOOD_NEW_PASSWORD,
    });

    const refreshed = await tokenRequest({
      grant_type: 'refresh_token',
      refresh_token: opened.json<{ refresh_token: string }>().refresh_token,
    });
    expect(refreshed.statusCode, refreshed.body).toBe(400);
    expect((await redeem(held)).statusCode).toBe(400);
    const { rows } = await app().dbPool.query(
      'SELECT revoked_reason FROM sessions WHERE user_id = $1 ORDER BY created_at',
      [userId]
    );
    expect(rows).toEqual([
      { revoked_reason: 'reset' },
      { revoked_reason: 'reset' },
      { revoked_reason: null },
    ]);
    await late.answer(lateSignIn.id, EMAIL_CODE, { otp: lateCode });
    expect((await late.read(lateSignIn.id)).step).toBe(IDENTIFIER);

    expectCompleted(done);
    const own = await redeem(codeOf(done));
    expect(own.statusCode, own.body).toBe(200);
  });

  it('refuses a listed password at registration, creating no account', async () => {
    const email = 'register-listed@example.com';
    await updatePolicies({
      password: { breachListSource: 'local' },
      accounts: { allowSignUp: true },
      botChallenge: { requiredAtSignUp: false },
    });
    // The operator lets this client register accounts (#640).
    await app().dbPool.query(
      'UPDATE oauth_clients SET hosted_flows = $2::jsonb WHERE id = $1',
      [await createClient(), JSON.stringify(['register'])]
    );

    // The registration: the address, its mailed code, then the new password.
    const browser = new Browser(port);
    const authorized = await browser.send(
      'GET',
      `/oauth/authorize?${new URLSearchParams({
        response_type: AUTHORIZE_REQUEST.response_type,
        client_id: AUTHORIZE_REQUEST.client_id,
        redirect_uri: AUTHORIZE_REQUEST.redirect_uri,
        code_challenge: AUTHORIZE_REQUEST.code_challenge,
        code_challenge_method: AUTHORIZE_REQUEST.code_challenge_method,
        state: AUTHORIZE_REQUEST.state,
        scope: AUTHORIZE_REQUEST.scope,
        prompt: 'create',
      }).toString()}`
    );
    expect(authorized.status, authorized.body).toBe(302);
    const { pathname } = new URL(
      String(authorized.headers['location']),
      ORIGIN
    );
    expect(pathname.startsWith(CEREMONY_PAGE_PREFIX), pathname).toBe(true);
    const id = pathname.slice(CEREMONY_PAGE_PREFIX.length);
    expectNotCompleted(
      await browser.answer(id, IDENTIFIER, { login_hint: email }),
      id
    );
    const code = await mailedCode(email, 1);
    expectNotCompleted(await browser.answer(id, EMAIL_CODE, { otp: code }), id);
    const asked = await browser.read(id);
    expect(asked.step).toBe(NEW_PASSWORD);
    expect(asked.params?.[NEW_PASSWORD]).toMatchObject({ purpose: 'register' });

    const refused = await browser.answer(id, NEW_PASSWORD, {
      new_password: LISTED_PASSWORD,
    });

    expectNotCompleted(refused, id);
    const again = await browser.read(id);
    expect(again.step).toBe(NEW_PASSWORD);
    expect(again.error).toBe('password_rejected');
    expect(again.params?.[NEW_PASSWORD]).toMatchObject({
      reasons: ['blocklisted'],
    });
    const credential =
      await app().repositories.userCredentials.findByRealmProviderSub(
        await realmId(),
        'password',
        email
      );
    expect(credential).toBeUndefined();
  });

  it('lets a sign-in through when the k-anonymity lookup is not configured, and records the failed check', async () => {
    const email = 'k-anonymity-unconfigured@example.com';
    const userId = await accountWithConsent(email, E2E_PASSWORD);
    await setBreachListSource('k_anonymity');

    const { answer } = await signInWithPassword(
      new Browser(port),
      email,
      E2E_PASSWORD
    );

    expectCompleted(answer);
    expect(codes.size).toBe(0);
    const failures = await breachCheckFailures(userId);
    expect(failures).toHaveLength(1);
    expect(failures[0]?.data).toMatchObject({ reason: 'not_configured' });
  });
});
