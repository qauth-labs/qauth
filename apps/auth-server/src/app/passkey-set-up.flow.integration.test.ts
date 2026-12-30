import { randomUUID } from 'node:crypto';

import { NO_CLIENT_SIGN_IN_POLICY } from '@qauth-labs/fastify-plugin-realm-policy';
import { ACCOUNT_API_AUDIENCE } from '@qauth-labs/shared-account-contract';
import { stepUrn } from '@qauth-labs/shared-interaction-contract';
import { requireDockerOrSkip } from '@qauth-labs/shared-testing';
import { defined } from '@qauth-labs/shared-testing/defined';
import {
  flowWalks,
  type WalkEvent,
} from '@qauth-labs/shared-testing/flow-walk';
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

import {
  baseEnvironment,
  bootAuthServer,
  type BootedAuthServer,
  CookieJar,
  E2E_PASSWORD,
  E2E_REALM_NAME,
  type E2eInfrastructure,
  generateJwtPem,
  pkcePair,
  registerPasswordAccount,
  startE2eInfrastructure,
  withoutProfileFields,
} from '../testing/e2e-harness';
import {
  type AtPage,
  type FlowBrowser,
  flowBrowser,
} from '../testing/flow-browser';
import {
  failOnce,
  failTransactionWith,
  keyHolds,
} from '../testing/flow-faults';
import { httpAnswer } from '../testing/http-answer';
import { passkeyCreationOptions } from '../testing/passkey-creation';
import { softPasskey } from '../testing/soft-passkey';

/**
 * The walks of `account.passkey-set-up` (#1108) on the real server, with Postgres, Redis and a software
 * authenticator: an authorization request with `qauth_action=setup_passkey`, up to the answer the client
 * gets. account-passkeys.integration.test.ts checks what the set-up stores, records and mails.
 */

const { id: flowId, walk } = flowWalks('account/passkey-set-up');

const ORIGIN = 'https://auth.example.com';
const RP_ID = 'auth.example.com';
const REDIRECT_URI = 'https://console.example.com/callback';
const STATE = 'set-up-walk';
const SCOPES = ['openid', 'email'];
const INTERACTION_INDEX = 'interaction-expiry';
const IDENTIFIER = stepUrn('identifier');
const PASSWORD = stepUrn('password');
const WEBAUTHN_GET = stepUrn('webauthn_get');
const WEBAUTHN_CREATE = stepUrn('webauthn_create');
const RECOVERY_CODES = stepUrn('recovery_codes');

// outside replay: a store that fails at one moment, and a passkey for a client an operator set up
describe(`${flowId}, on the real server`, () => {
  let infra: E2eInfrastructure | undefined;
  let server: BootedAuthServer | undefined;
  let app: FastifyInstance;
  let browser: FlowBrowser;
  let realmId: string;
  /** The account console's client, and an app that may not manage accounts. */
  let consoleApp: { readonly id: string; readonly clientId: string };
  let otherApp: { readonly id: string; readonly clientId: string };

  beforeAll(async () => {
    if (!(await requireDockerOrSkip())) return;
    infra = await startE2eInfrastructure();
    server = await bootAuthServer({
      ...baseEnvironment(infra, await generateJwtPem()),
      WEBAUTHN_ENABLED: 'true',
      AUTHORIZE_RATE_LIMIT: '10000',
      AUTHORIZE_RATE_LIMIT_LENIENT: '10000',
    });
    app = server.app;
    await withoutProfileFields(app);
    browser = flowBrowser(app, ORIGIN);
    realmId = defined(
      await app.repositories.realms.findByName(E2E_REALM_NAME)
    ).id;
    consoleApp = await newClient([ACCOUNT_API_AUDIENCE]);
    otherApp = await newClient(null);
  }, 240_000);

  afterAll(async () => {
    await server?.close();
    await infra?.teardown();
  });

  beforeEach((context) => {
    if (server === undefined) context.skip();
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  async function newClient(audience: readonly string[] | null) {
    const clientId = `set-up-walk-${randomUUID()}`;
    const { id } = await app.repositories.oauthClients.create({
      realmId,
      clientId,
      clientSecretHash: 'unused-public-client',
      tokenEndpointAuthMethod: 'none',
      name: 'Set-up walks app',
      redirectUris: [REDIRECT_URI],
      scopes: SCOPES,
      grantTypes: ['authorization_code'],
      enabled: true,
      requirePkce: true,
      provisionedByOperator: true,
    });
    if (audience !== null)
      await app.dbPool.query(
        'UPDATE oauth_clients SET audience = $2::jsonb WHERE id = $1',
        [id, JSON.stringify(audience)]
      );
    return { id, clientId };
  }

  /** Somebody with a password, who let the console have what it asks for. */
  async function person({ claimed = true } = {}) {
    const email = `set-up-${randomUUID()}@example.test`;
    const userId = await registerPasswordAccount(app, email, E2E_PASSWORD, {
      emailVerified: claimed,
    });
    await app.repositories.oauthConsents.upsertGrant(
      realmId,
      userId,
      consoleApp.id,
      SCOPES
    );
    return { email, userId };
  }

  const authorize = (
    jar: CookieJar,
    {
      clientId = consoleApp.clientId,
      query = {},
    }: {
      clientId?: string;
      query?: Readonly<Record<string, string>>;
    } = {}
  ) =>
    browser.get(
      jar,
      `/oauth/authorize?${new URLSearchParams({
        response_type: 'code',
        client_id: clientId,
        redirect_uri: REDIRECT_URI,
        scope: SCOPES.join(' '),
        state: STATE,
        code_challenge: pkcePair().challenge,
        code_challenge_method: 'S256',
        qauth_action: 'setup_passkey',
        ...query,
      })}`
    );

  /** Where a set-up starts, whatever session the browser has. */
  async function start(): Promise<AtPage> {
    const jar = new CookieJar();
    return browser.pageOf(jar, await authorize(jar));
  }

  /** The address the client gets its answer at. */
  function expectAtClient(
    target: unknown,
    holds: Readonly<Record<string, unknown>>
  ): void {
    const url = new URL(String(target));
    expect(`${url.origin}${url.pathname}`).toBe(REDIRECT_URI);
    expect(Object.fromEntries(url.searchParams)).toMatchObject({
      state: STATE,
      iss: ORIGIN,
      ...holds,
    });
  }

  /**
   * Answers each page until the request leaves for the client, or an answer is refused: what the server
   * said last, and the steps it asked for.
   */
  async function setUp(
    { email }: { readonly email: string },
    { decline = false, meanwhile }: SetUpOptions = {}
  ) {
    const at = await start();
    const steps: string[] = [];
    for (let round = 0; round < 8; round += 1) {
      const { step } = await browser.stepOf(at);
      steps.push(step);
      const response = await answerTo(step, at, email, decline, meanwhile);
      if (response.statusCode !== 200) return { response, steps };
      if (response.json<{ result?: string }>().result === 'redirect')
        return { response, steps };
    }
    throw new Error(`the set-up never ended: ${steps.join(', ')}`);
  }

  interface SetUpOptions {
    readonly decline?: boolean;
    /** Happens once the authenticator made the passkey, before the server reads it. */
    readonly meanwhile?: () => unknown;
  }

  async function answerTo(
    step: string,
    at: AtPage,
    email: string,
    decline: boolean,
    meanwhile?: () => unknown
  ): Promise<LightMyRequestResponse> {
    const json = { json: true } as const;
    switch (step) {
      case IDENTIFIER:
      case WEBAUTHN_GET:
        return browser.answerAs(at, IDENTIFIER, { login_hint: email }, json);
      case PASSWORD:
        return browser.answer(at, { password: E2E_PASSWORD }, json);
      case WEBAUTHN_CREATE: {
        if (decline) return browser.answer(at, {}, json);
        const options = await passkeyCreationOptions(app, {
          jar: at.jar,
          interactionId: at.id,
        });
        const passkey = softPasskey(RP_ID, options.user.id);
        return browser.answer(
          at,
          { webauthn_response: passkey.create(options) },
          { ...json, ...(meanwhile === undefined ? {} : { meanwhile }) }
        );
      }
      case RECOVERY_CODES:
        return browser.answer(at, { acknowledged: true }, json);
      default:
        throw new Error(`no answer for the step ${step}`);
    }
  }

  const passkeysOf = async (userId: string) =>
    (
      await app.dbPool.query(
        "SELECT 1 FROM user_credentials WHERE user_id = $1 AND provider_type = 'webauthn'",
        [userId]
      )
    ).rowCount;

  const locationOf = (response: LightMyRequestResponse) =>
    response.json<{ location: string }>().location;

  /** Whether the realm asks an account to prove its address before it signs in. */
  async function askForVerified(requireVerifiedAccount: boolean) {
    const { version } = defined(await app.policyStore.get(realmId));
    await app.policyStore.update(
      realmId,
      { accounts: { requireVerifiedAccount } },
      { expectedVersion: version }
    );
    app.realmHostCache.clear();
  }

  it('binds a passkey after a fresh sign-in, unless the person declines or may hold none', async () => {
    for (const { given, ends, claimed, decline, bound } of [
      { given: {}, ends: 'passkey_bound', bound: 1 },
      { given: { choice: 'decline' }, ends: 'declined', decline: true },
      { given: { account: 'unclaimed' }, ends: 'unclaimed', claimed: false },
    ])
      await walk(
        { given, events: ['AUTHORIZE'], ends: `code_issued.${ends}` },
        async () => {
          const somebody = await person({ claimed: claimed ?? true });
          // Where the realm asks for a proved address, the sign-in proves it, and the account is claimed.
          await askForVerified(claimed ?? true);
          const { response, steps } = await setUp(somebody, {
            decline: decline ?? false,
          }).finally(() => askForVerified(true));
          expect(response.statusCode, response.body).toBe(200);
          expect(steps).toContain(PASSWORD);
          expect(steps.includes(WEBAUTHN_CREATE)).toBe(claimed ?? true);
          expectAtClient(locationOf(response), {
            code: expect.stringMatching(/.+/),
          });
          expect(await passkeysOf(somebody.userId)).toBe(bound ?? 0);
          return httpAnswer(response);
        }
      );
  });

  it('refuses a set-up the request cannot ask for, before any page', async () => {
    const refuses = (
      given: Readonly<Record<string, string>>,
      ends: string,
      options: Parameters<typeof authorize>[1] = {}
    ) =>
      walk({ given, events: ['AUTHORIZE'], ends }, async () => {
        const response = await authorize(new CookieJar(), options);
        expectAtClient(response.headers['location'], {
          error: ends.split('.')[0],
        });
        return httpAnswer(response);
      });
    await refuses(
      { prompt: 'create' },
      'invalid_request.action_with_prompt_create',
      { query: { prompt: 'create' } }
    );
    await refuses({ link: 'present' }, 'invalid_request.action_with_link', {
      query: { qauth_link: 'oidc_acme' },
    });
    await refuses(
      { audience: 'other' },
      'unauthorized_client.action_not_allowed_for_client',
      { clientId: otherApp.clientId }
    );
    await refuses({ prompt: 'none' }, 'login_required.set_up', {
      query: { prompt: 'none' },
    });

    // The console's own policy may be stricter than its realm's, which keeps passkeys for the admins.
    const passwordOnly = await newClient([ACCOUNT_API_AUDIENCE]);
    await app.dbPool.query(
      'UPDATE oauth_clients SET sign_in_policy = $2::jsonb WHERE id = $1',
      [
        passwordOnly.id,
        JSON.stringify({ ...NO_CLIENT_SIGN_IN_POLICY, methods: ['password'] }),
      ]
    );
    await refuses({ offered: 'no' }, 'invalid_request.action_not_offered', {
      clientId: passwordOnly.clientId,
    });
  });

  it('tells the client that the person cancelled', () =>
    walk(
      {
        given: { signIn: 'cancelled' },
        events: ['AUTHORIZE', 'DONE', 'FAIL.cancelled'],
        ends: 'access_denied.cancelled',
      },
      async () => httpAnswer(await browser.cancel(await start()))
    ));

  it('answers an error while a store fails, and binds nothing', async () => {
    const fails = (ends: string, passed: readonly WalkEvent[]) => ({
      events: ['AUTHORIZE', ...passed],
      ends,
    });
    await walk(
      fails('server_error.interaction_store', ['FAIL.server']),
      async () => {
        const fault = failTransactionWith(app.redis, 'zadd', INTERACTION_INDEX);
        const response = await authorize(new CookieJar());
        expect(fault.failed()).toBe(true);
        return httpAnswer(response);
      }
    );
    await walk(
      fails('service_unavailable.binding', ['DONE', 'DONE', 'FAIL.store']),
      async () => {
        const somebody = await person();
        let fault: ReturnType<typeof failOnce> | undefined;
        const { response } = await setUp(somebody, {
          meanwhile: () => {
            fault = failOnce(app.redis, 'getdel', {
              when: keyHolds('webauthn-ceremony:'),
            });
          },
        });
        expect(fault?.failed()).toBe(true);
        expect(await passkeysOf(somebody.userId)).toBe(0);
        return httpAnswer(response);
      }
    );
  });
});
