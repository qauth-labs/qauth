import { randomBytes } from 'node:crypto';

import rateLimit from '@fastify/rate-limit';
import { REGISTRATION_NOT_ALLOWED } from '@qauth-labs/fastify-plugin-sign-in-engine';
import {
  CEREMONY_PAGE_PREFIX,
  INTERACTION_API_PREFIX,
  stepUrn,
} from '@qauth-labs/shared-interaction-contract';
import { defined } from '@qauth-labs/shared-testing/defined';
import Fastify, {
  type FastifyInstance,
  type FastifyRequest,
  type LightMyRequestResponse,
} from 'fastify';
import {
  serializerCompiler,
  validatorCompiler,
} from 'fastify-type-provider-zod';
import {
  afterEach,
  assert,
  beforeEach,
  describe,
  expect,
  it,
  vi,
} from 'vitest';

vi.mock('../../config/env', () => ({
  env: {
    NODE_ENV: 'test',
    SESSION_COOKIE_TTL: 3600,
    SESSION_COOKIE_SECURE: true,
    INTERACTION_TTL: 1800,
    LOGIN_RATE_LIMIT: 5,
    LOGIN_RATE_WINDOW: 900,
    REGISTRATION_RATE_LIMIT: 3,
    REGISTRATION_RATE_WINDOW: 3600,
    AUTHORIZE_RATE_LIMIT: 60,
    AUTHORIZE_RATE_LIMIT_LENIENT: 600,
    AUTHORIZE_RATE_WINDOW: 60,
    // The ceremony app server's address (#982): its step reads count per
    // interaction, three a minute each; inject's own 127.0.0.1 is not listed.
    CEREMONY_APP_PEERS: ['198.51.100.7'],
    CEREMONY_APP_PEER_RATE_LIMIT: 3,
    REDIRECT_URI_CUSTOM_SCHEMES: [] as string[],
  },
}));

vi.mock('../helpers/user-events', async (importOriginal) => {
  const actual =
    await importOriginal<typeof import('../helpers/user-events')>();
  const { checkedEmitUserEvent } = await import('../../testing/user-events');
  return {
    ...actual,
    emitUserEvent: vi.fn(checkedEmitUserEvent(actual.userEventFor)),
  };
});

/** The engine the route builds: one stand-in, whose rounds each test scripts. */
const engine = vi.hoisted(() => ({ advance: vi.fn() }));

vi.mock('@qauth-labs/fastify-plugin-sign-in-engine', async (importOriginal) => {
  const actual =
    await importOriginal<
      typeof import('@qauth-labs/fastify-plugin-sign-in-engine')
    >();
  return {
    ...actual,
    createCheckedSignInEngine: vi.fn(() => engine),
    createRepositoryAccountDirectory: vi.fn(() => ({})),
    createArgon2PasswordVerifier: vi.fn(() => ({})),
  };
});

vi.mock('../helpers/password-attempts', async (importOriginal) => {
  const actual =
    await importOriginal<typeof import('../helpers/password-attempts')>();
  return {
    ...actual,
    createServerLadderParts: vi.fn(() => ({
      identifierDigest: async () => 'h'.repeat(43),
      ladder: {},
      hardAction: {},
      hardActionArmed: async () => false,
    })),
  };
});

vi.mock('../helpers/account-policies', () => ({
  accountPoliciesOf: vi.fn(() => ({ requireVerifiedAccount: true })),
}));

/**
 * Where a finished interaction's authorization request goes on (#628): the
 * code redirect, which `authorization-interaction.test.ts` and the container
 * suite cover; here a stand-in that answers one, from the record's request.
 */
const finishAuthorization = vi.hoisted(() =>
  vi.fn(
    async (
      _fastify: unknown,
      _request: unknown,
      _reply: unknown,
      finished: {
        readonly request: {
          readonly redirect_uri: string;
          readonly state?: string;
        };
      }
    ) => {
      const url = new URL(finished.request.redirect_uri);
      url.searchParams.set('code', 'c0de');
      if (finished.request.state !== undefined)
        url.searchParams.set('state', finished.request.state);
      url.searchParams.set('iss', 'https://auth.example.com');
      return url.href;
    }
  )
);

/**
 * Where a cancelled interaction's authorization request goes (#628): the
 * access_denied redirect, here without the checks it runs again first, which
 * `authorization-interaction.test.ts` covers.
 */
const cancelAuthorization = vi.hoisted(() => vi.fn());

/**
 * Where an answered consent step's request goes (#629): the code redirect,
 * decided by `finishConsent`, which `authorization-interaction.test.ts` covers;
 * here a stand-in that answers one fixed location.
 */
const CONSENT_LOCATION =
  'https://notes.example.com/callback?code=c0n5ent&state=af0ifjsldkj';
const finishConsent = vi.hoisted(() => vi.fn());

/**
 * The first step of the interaction a user switch starts (#619): the
 * identifier step as the endpoint starts the request, which
 * `authorization-interaction.test.ts` covers; here a stand-in that offers an
 * upstream provider beside it, so a test can tell it from a bare one.
 */
const SWITCHED_STEP = vi.hoisted(() => ({
  name: 'urn:qauth:ia:identifier:v1-rc.0',
  params: {},
  alternatives: ['urn:qauth:ia:upstream:v1-rc.0'],
  alternativeParams: {
    'urn:qauth:ia:upstream:v1-rc.0': {
      providers: [{ provider: 'oidc_corp', name: 'Corp' }],
    },
  },
}));
const switchedSignInStep = vi.hoisted(() => vi.fn());

vi.mock('../helpers/authorization-interaction', async (importOriginal) => {
  const actual =
    await importOriginal<
      typeof import('../helpers/authorization-interaction')
    >();
  const { interactionCancelRedirect } =
    await import('../helpers/interaction-redirect');
  const { requestRealm } = await import('../helpers/request-realm');
  cancelAuthorization.mockImplementation(
    async (
      _fastify: unknown,
      request: FastifyRequest,
      cancelled: InteractionRequest
    ) => interactionCancelRedirect(requestRealm(request), cancelled)
  );
  return {
    ...actual,
    finishAuthorization,
    cancelAuthorization,
    finishConsent,
    switchedSignInStep,
  };
});

import type { ClientDisplay } from '@qauth-labs/shared-interaction-client';
import { INTERACTION_OPENAPI } from '@qauth-labs/shared-interaction-contract';
import {
  componentValidator,
  describeErrors,
} from '@qauth-labs/shared-interaction-contract/src/testing/schema-validator';

import {
  type BrowserSessionFixture,
  browserSessionsCookie,
  createBrowserSessionFixture,
} from '../../testing/browser-sessions';
import {
  createMemoryInteractionRedis,
  type MemoryInteractionRedis,
} from '../../testing/interaction-redis';
import { leavePageTarget } from '../../testing/leave-page';
import {
  type TestPolicyOverrides,
  testStepReadPolicyStore,
} from '../../testing/realm-policies';
import { supplyRequestRealm, testRealm } from '../../testing/request-realm';
import { REDIS_KEYS } from '../constants';
import { CONSENT_STEP } from '../helpers/authorization-interaction';
import {
  END_SESSION_STATUS_PATH,
  LOGOUT_CONFIRM_STEP,
} from '../helpers/end-session';
import {
  IDENTIFIER_STEP,
  type InteractionRequest,
  type InteractionStep,
  type LogoutRequest,
} from '../helpers/interaction-record';
import { interactionIdHash } from '../helpers/interaction-record';
import { createPeerAddressList } from '../helpers/peer-address-list';
import { answerRouteNotFound } from '../helpers/request-bounds';
import {
  readSessionCookie,
  SESSION_COOKIE_NAME,
} from '../helpers/session-cookie';
import { emitUserEvent } from '../helpers/user-events';
import { corsPlugin } from '../plugins/cors';
import errorHandler from '../plugins/error-handler';
import interactionApi, {
  ANSWER_BODY_LIMIT,
  carriesCredential,
  checkAnswerBodySize,
  comesFromRealmOrigin,
  interactionReadRateLimitKey,
  localeChoiceOf,
  NEW_PASSWORD_LIMIT,
  parseAnswerForm,
  readsPerInteraction,
  WEBAUTHN_CREATE_BODY_LIMIT,
} from './interaction-api';

/**
 * THE INTERACTION API'S ROUTES (#616), on a bare app with the real error
 * handler, CORS plugin, interaction helpers and an in-memory Redis; the
 * sign-in engine is a stand-in whose rounds each test scripts. The container
 * suite (`interaction-api.integration.test.ts`) runs the real engine.
 */

const REALM = testRealm({ id: '22222222-2222-4222-8222-222222222222' });
const ORIGIN = 'https://auth.example.com';
const USER_ID = '11111111-1111-4111-8111-111111111111';
const FLOW_COOKIE = '__Host-qauth_flow';
const SPA_ORIGIN = 'https://spa.example.com';

const AUTHORIZE_REQUEST = {
  response_type: 'code' as const,
  client_id: 'notes-app',
  redirect_uri: 'https://notes.example.com/callback',
  code_challenge: 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM',
  code_challenge_method: 'S256' as const,
  state: 'af0ifjsldkj',
  scope: 'openid email',
  resource: undefined,
};

const IDENTIFIER = stepUrn('identifier');
const PASSWORD = stepUrn('password');

/** The engine's round result: the password step, after the identifier. */
const PASSWORD_ROUND = {
  kind: 'step',
  transaction: {
    v: 1,
    realmId: REALM.id,
    clientId: 'notes-app',
    createdAt: Date.now(),
    identifier: 'alice@example.com',
    verified: [],
  },
  offer: {
    current: { step: 'password', params: {} },
    alternatives: [{ step: 'identifier', params: {} }],
  },
  personal: { identifier: 'alice@example.com' },
};

const COMPLETE_ROUND = {
  kind: 'complete',
  transaction: null,
  signIn: {
    subject: USER_ID,
    identifier: 'alice@example.com',
    amr: ['pwd'],
    authTime: Date.now(),
  },
};

let app: FastifyInstance;
let updateLastLogin: ReturnType<typeof vi.fn>;
/** The browser sessions of the app under test (#675's logout cases sign in with them). */
let sessions: BrowserSessionFixture;
/** The clients the logout cases resolve, by `client_id`: a test may change them. */
const logoutClients = new Map<string, Record<string, unknown>>();

/** The browser session a logout interaction ends. */
const LOGOUT_SID = '44444444-4444-4444-8444-444444444444';

/**
 * The app under test. `rateLimit` registers `@fastify/rate-limit` before the
 * routes, as `app.ts` does; `clientId` is the client of every interaction.
 */
async function buildApp(
  options: {
    readonly rateLimit?: boolean;
    readonly clientId?: string;
    readonly step?: InteractionStep;
    /** The client display data the interaction starts with (the consent step's, #629). */
    readonly client?: ClientDisplay;
    /**
     * Start a logout's confirm step for this request instead (#675), for the
     * session {@link LOGOUT_SID} of {@link USER_ID}.
     */
    readonly logout?: LogoutRequest;
    /** Members of the authorization request the interaction holds, such as `prompt` (#640). */
    readonly request?: Partial<InteractionRequest>;
    /**
     * The browser session the interaction carries in (#964): a sign-in the
     * request asks for again over a signed-in browser.
     */
    readonly carriedSession?: { readonly userId: string; readonly sid: string };
    /** Who the interaction is for, such as a consent's signed-in user (#629). */
    readonly transaction?: { readonly userId: string; readonly sid: string };
    /** The realm's ceremony app error page (`ceremonyApp.errorPage`, #1106); none by default. */
    readonly errorPage?: string;
    /** Policies of the realm, such as its brand and its text overrides (#1599). */
    readonly policies?: TestPolicyOverrides;
    /**
     * Start the account chooser instead (#657), as `/oauth/authorize` starts it
     * for `prompt=select_account`: the accounts the browser's session cookie
     * lists, at the `select_account` step.
     */
    readonly chooser?: boolean;
  } = {}
): Promise<FastifyInstance> {
  const instance = Fastify({ logger: false });
  if (options.rateLimit === true)
    await instance.register(rateLimit, { global: false });
  instance.setValidatorCompiler(validatorCompiler);
  instance.setSerializerCompiler(serializerCompiler);
  await instance.register(errorHandler);
  instance.setNotFoundHandler(answerRouteNotFound);
  supplyRequestRealm(instance, REALM);
  sessions = createBrowserSessionFixture();
  instance.decorate(
    'redis',
    createMemoryInteractionRedis(
      sessions.redis
    ) as unknown as FastifyInstance['redis']
  );
  instance.decorate('sessionService', sessions.service);
  instance.decorate('sessionEpochs', sessions.epochs);
  instance.decorate(
    'policyStore',
    testStepReadPolicyStore(REALM, {
      ceremonyApp: { errorPage: options.errorPage ?? null },
      ...options.policies,
    }) as unknown as FastifyInstance['policyStore']
  );
  instance.decorate(
    'signer',
    sessions.signer as unknown as FastifyInstance['signer']
  );
  updateLastLogin = vi.fn(async () => undefined);
  instance.decorate('repositories', {
    users: {
      updateLastLogin,
      findById: vi.fn(async (realmId: string, id: string) => ({
        id,
        realmId,
        enabled: true,
      })),
    },
    oauthClients: {
      findByClientId: vi.fn(async (_realmId: string, clientId: string) =>
        logoutClients.get(clientId)
      ),
    },
    // The account a shown identifier names, for "Not you?" (#964).
    userCredentials: {
      findByRealmProviderSub: vi.fn(
        async (_realmId: string, _type: string, sub: string) =>
          sub === 'alice@example.com' ? { userId: USER_ID } : undefined
      ),
    },
    adminGrants: {},
    userRequiredActions: {},
    realmBrandLogos: { listByRealm: vi.fn(async () => []) },
  } as unknown as FastifyInstance['repositories']);
  instance.decorate('passwordHasher', {} as FastifyInstance['passwordHasher']);
  // The breach list (#635): every realm here checks nothing.
  instance.decorate('breachedPasswords', {
    check: async () => ({ kind: 'off' }),
    engine: { check: async () => ({ kind: 'off' }) },
  } as FastifyInstance['breachedPasswords']);
  await instance.register(async (scope) => {
    // As `app.ts` registers it: CORS for every origin, before the routes.
    await scope.register(corsPlugin, {
      corsOrigin: SPA_ORIGIN,
      production: false,
    });
    // A route of another surface, which CORS answers: the check's control.
    scope.get('/api-route', { config: { surface: 'api' } }, async () => ({
      ok: true,
    }));
    scope.post(
      '/start',
      { config: { surface: 'browser' } },
      async (request, reply) => {
        const { startInteraction, startLogoutInteraction } =
          await import('../helpers/interaction');
        if (options.logout !== undefined) {
          return startLogoutInteraction(request, reply, {
            request: options.logout,
            step: { name: LOGOUT_CONFIRM_STEP, params: {}, alternatives: [] },
            personal: {
              accounts: [{ identifier: 'alice@example.com', current: true }],
            },
            carriedSession: { userId: USER_ID, sid: LOGOUT_SID },
          });
        }
        if (options.chooser === true) {
          const { listBrowserAccounts } =
            await import('../helpers/browser-session');
          const { accountChoicesOf, accountChooserStep } =
            await import('../helpers/account-chooser');
          const accounts = await listBrowserAccounts(instance, request, reply);
          return startInteraction(request, reply, {
            request: { ...AUTHORIZE_REQUEST, prompt: 'select_account' },
            step: accountChooserStep(),
            accountChoices: await accountChoicesOf(
              instance,
              accounts.sessions,
              accounts.active?.sid ?? null
            ),
          });
        }
        return startInteraction(request, reply, {
          request: {
            ...AUTHORIZE_REQUEST,
            client_id: options.clientId ?? AUTHORIZE_REQUEST.client_id,
            ...options.request,
          },
          step: options.step ?? {
            name: IDENTIFIER_STEP,
            params: {},
            alternatives: [],
          },
          ...(options.client === undefined ? {} : { client: options.client }),
          ...(options.carriedSession === undefined
            ? {}
            : { carriedSession: options.carriedSession }),
          ...(options.transaction === undefined
            ? {}
            : { transaction: { ...options.transaction, amr: ['pwd'] } }),
        });
      }
    );
    await scope.register(interactionApi);
  });
  await instance.ready();
  return instance;
}

/** A browser on the realm origin: its cookie jar, replayed on every request. */
class Browser {
  readonly cookies = new Map<string, string>();

  absorb(response: LightMyRequestResponse): void {
    const header = response.headers['set-cookie'];
    for (const line of header === undefined
      ? []
      : Array.isArray(header)
        ? header
        : [header]) {
      const [pair] = line.split(';');
      assert.isDefined(pair);
      const eq = pair.indexOf('=');
      if (/Max-Age=0/.test(line)) this.cookies.delete(pair.slice(0, eq));
      else this.cookies.set(pair.slice(0, eq), pair.slice(eq + 1));
    }
  }

  get cookie(): Record<string, string> {
    const value = [...this.cookies]
      .map(([name, v]) => `${name}=${v}`)
      .join('; ');
    return value.length === 0 ? {} : { cookie: value };
  }

  async start(): Promise<string> {
    const response = await app.inject({
      method: 'POST',
      url: '/start',
      headers: this.cookie,
    });
    this.absorb(response);
    expect(response.statusCode, response.body).toBe(200);
    return (response.json() as { id: string }).id;
  }

  async read(id: string): Promise<{ csrf: string; step: string }> {
    const response = await app.inject({
      method: 'GET',
      url: `${INTERACTION_API_PREFIX}/${id}`,
    });
    expect(response.statusCode, response.body).toBe(200);
    return response.json() as { csrf: string; step: string };
  }

  async send(
    id: string,
    operation: 'answer' | 'cancel' | 'locale',
    body: string | object,
    headers: Record<string, string> = { 'sec-fetch-site': 'same-origin' }
  ): Promise<LightMyRequestResponse> {
    const form = typeof body === 'string';
    const response = await app.inject({
      method: 'POST',
      url: `${INTERACTION_API_PREFIX}/${id}/${operation}`,
      headers: {
        ...this.cookie,
        'content-type': form
          ? 'application/x-www-form-urlencoded'
          : 'application/json',
        ...headers,
      },
      payload: form ? body : JSON.stringify(body),
    });
    this.absorb(response);
    return response;
  }
}

/** The `Access-Control-*` header fields of an answer. */
function corsHeaders(response: LightMyRequestResponse): string[] {
  return Object.keys(response.headers).filter((name) =>
    name.startsWith('access-control-')
  );
}

function eventTypes(): string[] {
  return vi.mocked(emitUserEvent).mock.calls.map(([, type]) => type);
}

beforeEach(async () => {
  vi.mocked(emitUserEvent).mockClear();
  engine.advance.mockReset();
  finishAuthorization.mockClear();
  cancelAuthorization.mockClear();
  finishConsent.mockReset();
  finishConsent.mockResolvedValue(CONSENT_LOCATION);
  switchedSignInStep.mockReset();
  switchedSignInStep.mockResolvedValue({ step: SWITCHED_STEP });
  app = await buildApp();
});

afterEach(async () => {
  await app.close();
});

describe('the step read (#616)', () => {
  it('returns the step, its CSRF value, where a finishing answer goes, the brand and the expiry, and no personal data', async () => {
    const browser = new Browser();
    const id = await browser.start();
    const response = await app.inject({
      method: 'GET',
      url: `${INTERACTION_API_PREFIX}/${id}`,
    });
    expect(response.statusCode).toBe(200);
    expect(response.headers['cache-control']).toBe('no-store');
    expect(response.json()).toEqual({
      step: IDENTIFIER,
      alternatives: [],
      params: { [IDENTIFIER]: {} },
      csrf: expect.stringMatching(/^[A-Za-z0-9_-]{43}$/),
      // The origin of the request's redirect_uri: a form answer that finishes
      // is a 303 there, which the page allows in `form-action`.
      formAction: 'https://notes.example.com',
      brand: { font: 'system', darkMode: 'enabled' },
      expiresAt: expect.stringMatching(/^\d{4}-\d{2}-\d{2}T/),
    });
  });

  it('carries the realm’s brand, its logo and its texts, and no text on the sign-out step (#1599)', async () => {
    const heading = 'ceremony.sign-in.identifier.heading';
    const policies: TestPolicyOverrides = {
      brand: { darkMode: false, strings: { en: { name: 'Example ID' } } },
      localization: {
        overrides: { en: { [heading]: 'Hello', 'account.name': 'Example ID' } },
      },
    };
    const brand = {
      font: 'system',
      darkMode: 'disabled',
      strings: { en: { name: 'Example ID' } },
      logo: {
        light: {
          url: `${INTERACTION_API_PREFIX}/brand/logo/${'ab'.repeat(32)}`,
          width: 64,
          height: 32,
        },
      },
    };
    const withLogo = () =>
      vi
        .mocked(app.repositories.realmBrandLogos.listByRealm)
        .mockResolvedValue([
          { scheme: 'light', sha256: 'ab'.repeat(32), width: 64, height: 32 },
        ] as never);
    await app.close();
    app = await buildApp({ policies });
    withLogo();
    const browser = new Browser();
    expect(await browser.read(await browser.start())).toMatchObject({
      brand,
      textOverrides: { en: { [heading]: 'Hello' } },
    });

    await app.close();
    app = await buildApp({ policies, logout: {} });
    withLogo();
    const leaving = new Browser();
    const confirm = await leaving.read(await leaving.start());
    expect(confirm).toMatchObject({ step: LOGOUT_CONFIRM_STEP, brand });
    expect(confirm).not.toHaveProperty('textOverrides');
  });
});

describe('the answer, before the engine runs (#616)', () => {
  it('refuses a body over 16 KiB with 413', async () => {
    const browser = new Browser();
    const id = await browser.start();
    const { csrf } = await browser.read(id);
    const response = await browser.send(id, 'answer', {
      type: IDENTIFIER,
      csrf,
      login_hint: 'a'.repeat(ANSWER_BODY_LIMIT),
    });
    expect(response.statusCode).toBe(413);
    expect(response.json()).toMatchObject({ code: 'content_too_large' });
    expect(engine.advance).not.toHaveBeenCalled();
  });

  it('refuses a body over 64 KiB with 413, whatever it answers', async () => {
    const browser = new Browser();
    const id = await browser.start();
    const response = await browser.send(id, 'answer', {
      type: stepUrn('webauthn_create'),
      padding: 'a'.repeat(WEBAUTHN_CREATE_BODY_LIMIT),
    });
    expect(response.statusCode).toBe(413);
    expect(engine.advance).not.toHaveBeenCalled();
  });

  it('refuses a repeated form field with 400', async () => {
    const browser = new Browser();
    const id = await browser.start();
    const { csrf } = await browser.read(id);
    const response = await browser.send(
      id,
      'answer',
      `type=${encodeURIComponent(IDENTIFIER)}&csrf=${csrf}&login_hint=a%40x.com&login_hint=b%40x.com`
    );
    expect(response.statusCode).toBe(400);
    expect(response.json()).toMatchObject({ code: 'invalid_answer' });
    expect(engine.advance).not.toHaveBeenCalled();
  });

  it.each(['text/plain', 'multipart/form-data; boundary=x', 'application/xml'])(
    'refuses a body sent as %s with 415',
    async (contentType) => {
      const browser = new Browser();
      const id = await browser.start();
      const response = await browser.send(id, 'answer', 'type=x', {
        'sec-fetch-site': 'same-origin',
        'content-type': contentType,
      });
      expect(response.statusCode).toBe(415);
      expect(response.json()).toMatchObject({ code: 'unsupported_media_type' });
      expect(engine.advance).not.toHaveBeenCalled();
    }
  );

  it('refuses a POST with no Content-Type and no body with 415', async () => {
    const browser = new Browser();
    const id = await browser.start();
    for (const operation of ['answer', 'cancel']) {
      const response = await app.inject({
        method: 'POST',
        url: `${INTERACTION_API_PREFIX}/${id}/${operation}`,
        headers: { ...browser.cookie, 'sec-fetch-site': 'same-origin' },
      });
      expect(response.statusCode, operation).toBe(415);
      expect(response.json()).toMatchObject({ code: 'unsupported_media_type' });
    }
    expect(engine.advance).not.toHaveBeenCalled();
  });

  it.each([
    ['Sec-Fetch-Site: cross-site', { 'sec-fetch-site': 'cross-site' }],
    ['Sec-Fetch-Site: same-site', { 'sec-fetch-site': 'same-site' }],
    ['an Origin of another site', { origin: 'https://evil.example' }],
    ['Origin: null', { origin: 'null' }],
    ['an Origin of another site and no Sec-Fetch-Site', { origin: SPA_ORIGIN }],
    ['Sec-Fetch-Site: none', { 'sec-fetch-site': 'none', origin: ORIGIN }],
    ['neither header', {}],
  ])('refuses %s with a generic 403, audited', async (_label, headers) => {
    const browser = new Browser();
    const id = await browser.start();
    const { csrf } = await browser.read(id);
    const response = await browser.send(
      id,
      'answer',
      { type: IDENTIFIER, csrf, login_hint: 'alice@example.com' },
      headers
    );
    expect(response.statusCode).toBe(403);
    expect(response.json()).toMatchObject({ code: 'forbidden' });
    expect(eventTypes()).toContain(
      'urn:qauth:event:request.csrf_rejected:v1-rc.0'
    );
    expect(engine.advance).not.toHaveBeenCalled();
  });

  it('lets a form post through with Sec-Fetch-Site: same-origin and Origin: null, as a no-referrer page sends it', async () => {
    engine.advance.mockResolvedValueOnce(PASSWORD_ROUND);
    const browser = new Browser();
    const id = await browser.start();
    const { csrf } = await browser.read(id);
    const response = await browser.send(
      id,
      'answer',
      `type=${encodeURIComponent(IDENTIFIER)}&csrf=${csrf}&login_hint=alice%40example.com`,
      { 'sec-fetch-site': 'same-origin', origin: 'null' }
    );
    expect(response.statusCode, response.body).toBe(303);
  });

  it('lets a request through with only an Origin of the realm, as from a browser without Sec-Fetch-Site', async () => {
    engine.advance.mockResolvedValueOnce(PASSWORD_ROUND);
    const browser = new Browser();
    const id = await browser.start();
    const { csrf } = await browser.read(id);
    const response = await browser.send(
      id,
      'answer',
      { type: IDENTIFIER, csrf, login_hint: 'alice@example.com' },
      { origin: ORIGIN }
    );
    expect(response.statusCode, response.body).toBe(200);
  });

  it('refuses a missing or wrong CSRF value with 403', async () => {
    const browser = new Browser();
    const id = await browser.start();
    for (const csrf of [undefined, 'A'.repeat(43)]) {
      const response = await browser.send(id, 'answer', {
        type: IDENTIFIER,
        ...(csrf === undefined ? {} : { csrf }),
        login_hint: 'alice@example.com',
      });
      expect(response.statusCode).toBe(403);
    }
    expect(engine.advance).not.toHaveBeenCalled();
  });

  it.each([
    ['a step the read did not offer', { type: PASSWORD, password: 'x' }],
    [
      'an undeclared member',
      { type: IDENTIFIER, login_hint: 'a@x.com', redirect_uri: 'https://x' },
    ],
    ['no step', { login_hint: 'a@x.com' }],
    ['a member of the wrong type', { type: IDENTIFIER, login_hint: 7 }],
  ])(
    'refuses %s with 400 invalid_answer, and the CSRF value stays good',
    async (_label, body) => {
      engine.advance.mockResolvedValueOnce(PASSWORD_ROUND);
      const browser = new Browser();
      const id = await browser.start();
      const { csrf } = await browser.read(id);
      const refused = await browser.send(id, 'answer', { ...body, csrf });
      expect(refused.statusCode).toBe(400);
      expect(refused.json()).toMatchObject({ code: 'invalid_answer' });
      expect(engine.advance).not.toHaveBeenCalled();
      const retry = await browser.send(id, 'answer', {
        type: IDENTIFIER,
        csrf,
        login_hint: 'alice@example.com',
      });
      expect(retry.statusCode, retry.body).toBe(200);
    }
  );
});

describe('the profile answer (#1506)', () => {
  const PROFILE = stepUrn('profile');
  /** The step as a record keeps it: the realm's fields are never stored with it. */
  const PROFILE_AT = {
    name: PROFILE,
    params: { purpose: 'missing', fields: [] },
    alternatives: [],
  };

  const DEPARTMENT = {
    name: 'department',
    label: 'Department',
    type: 'text',
    required: true,
  };

  /** A browser at the profile step, and the CSRF value of its step read. */
  async function atProfile() {
    await app.close();
    app = await buildApp({ step: PROFILE_AT });
    vi.mocked(app.policyStore.get).mockResolvedValue({
      policies: {
        ...app.policyStore.ofRealm(REALM as never).policies,
        userProfile: {
          fields: [
            { ...DEPARTMENT, help: null, editor: 'user', validators: [] },
          ],
        },
      },
    } as never);
    const browser = new Browser();
    const id = await browser.start();
    const { csrf, step } = await browser.read(id);
    expect(step).toBe(PROFILE);
    return { browser, id, csrf };
  }

  it('takes each field of a form post as `values.<name>`, and gives the engine the form as it came', async () => {
    engine.advance.mockResolvedValueOnce(COMPLETE_ROUND);
    const { browser, id, csrf } = await atProfile();
    const form = {
      type: PROFILE,
      csrf,
      'values.department': 'Sales',
      'values.nickname': '',
    };
    const response = await browser.send(
      id,
      'answer',
      new URLSearchParams(form).toString()
    );
    expect(response.statusCode, response.body).toBe(200);
    expect(response.headers['content-type']).toContain('text/html');
    const [, answer] = engine.advance.mock.calls[0] as [
      unknown,
      { fields: object },
    ];
    expect(answer).toMatchObject({ step: PROFILE, encoding: 'form' });
    expect({ ...answer.fields }).toEqual(form);
  });

  it('takes the values of a JSON answer as one member, a blank one included', async () => {
    engine.advance.mockResolvedValueOnce(COMPLETE_ROUND);
    const { browser, id, csrf } = await atProfile();
    const body = {
      type: PROFILE,
      csrf,
      values: { department: 'Sales', nickname: '' },
    };
    const response = await browser.send(id, 'answer', body);
    expect(response.statusCode, response.body).toBe(200);
    expect(engine.advance.mock.calls[0]?.[1]).toEqual({
      step: PROFILE,
      encoding: 'json',
      fields: body,
    });
  });

  it('shows a refused answer’s step again, with the realm’s fields and each refused one', async () => {
    const rejected = [{ field: 'department', code: 'too_short' }];
    engine.advance.mockResolvedValueOnce({
      ...PASSWORD_ROUND,
      offer: {
        current: {
          step: 'profile',
          params: { purpose: 'missing', fields: [DEPARTMENT], rejected },
          error: 'profile_rejected',
        },
        alternatives: [],
      },
      personal: {
        identifier: 'alice@example.com',
        values: { department: 'x' },
      },
    });
    const { browser, id, csrf } = await atProfile();
    const form = new URLSearchParams({
      type: PROFILE,
      csrf,
      'values.department': 'x',
    });
    const refused = await browser.send(id, 'answer', form.toString());
    expect(refused.statusCode, refused.body).toBe(303);
    expect(await browser.read(id)).toMatchObject({
      step: PROFILE,
      error: 'profile_rejected',
      params: {
        [PROFILE]: {
          fields: [{ name: 'department', required: true }],
          rejected,
        },
      },
    });
  });

  it.each([
    ['a form’s field beside the values', 'form', { department: 'Sales' }],
    ['a form’s bare `values`', 'form', { values: 'Sales' }],
    [
      'a form’s name the schema could not have',
      'form',
      { 'values.Department': 'Sales' },
    ],
    [
      'a dotted member of a JSON answer',
      'json',
      { 'values.department': 'Sales' },
    ],
  ] as const)(
    'refuses %s, before the engine',
    async (_label, encoding, fields) => {
      const { browser, id, csrf } = await atProfile();
      const body = { type: PROFILE, csrf, ...fields };
      const refused = await browser.send(
        id,
        'answer',
        encoding === 'form' ? new URLSearchParams(body).toString() : body
      );
      expect(refused.statusCode).toBe(400);
      expect(refused.json()).toMatchObject({ code: 'invalid_answer' });
      expect(engine.advance).not.toHaveBeenCalled();
    }
  );
});

describe('the answer, through the engine (#616)', () => {
  it('answers JSON with the next step view, with a new CSRF value', async () => {
    engine.advance.mockResolvedValueOnce(PASSWORD_ROUND);
    const browser = new Browser();
    const id = await browser.start();
    const { csrf } = await browser.read(id);
    const response = await browser.send(id, 'answer', {
      type: IDENTIFIER,
      csrf,
      login_hint: 'alice@example.com',
    });
    expect(response.statusCode).toBe(200);
    expect(response.headers['cache-control']).toBe('no-store');
    const body = response.json() as {
      result: string;
      interaction: { step: string; csrf: string };
    };
    expect(body.result).toBe('step');
    expect(body.interaction).toMatchObject({
      step: PASSWORD,
      alternatives: [IDENTIFIER],
    });
    expect(body.interaction.csrf).not.toBe(csrf);
    // The engine got the stored transaction (none yet), the answer and the context.
    expect(engine.advance).toHaveBeenCalledWith(
      null,
      expect.objectContaining({ step: IDENTIFIER, encoding: 'json' }),
      expect.objectContaining({
        realm: { id: REALM.id },
        client: { id: 'notes-app' },
      })
    );
  });

  it('answers a form post with 303 to the ceremony page, and the next round sees the kept transaction', async () => {
    engine.advance.mockResolvedValueOnce(PASSWORD_ROUND);
    const browser = new Browser();
    const id = await browser.start();
    const { csrf } = await browser.read(id);
    const response = await browser.send(
      id,
      'answer',
      `type=${encodeURIComponent(IDENTIFIER)}&csrf=${csrf}&login_hint=alice%40example.com`
    );
    expect(response.statusCode).toBe(303);
    expect(response.headers.location).toBe(
      `${ORIGIN}${CEREMONY_PAGE_PREFIX}${id}`
    );
    expect(response.headers['cache-control']).toBe('no-store');
    expect(response.body).toBe('');

    engine.advance.mockResolvedValueOnce(COMPLETE_ROUND);
    const next = await browser.read(id);
    await browser.send(
      id,
      'answer',
      `type=${encodeURIComponent(PASSWORD)}&csrf=${next.csrf}&password=correct+horse`
    );
    expect(engine.advance.mock.calls[1]?.[0]).toEqual(
      PASSWORD_ROUND.transaction
    );
    expect(engine.advance.mock.calls[1]?.[1]).toMatchObject({
      encoding: 'form',
    });
  });

  it('signs in on a completed round: the session cookie, then 303 to where the request goes on (#628)', async () => {
    engine.advance
      .mockResolvedValueOnce(PASSWORD_ROUND)
      .mockResolvedValueOnce(COMPLETE_ROUND);
    const browser = new Browser();
    const id = await browser.start();
    await browser.send(id, 'answer', {
      type: IDENTIFIER,
      csrf: (await browser.read(id)).csrf,
      login_hint: 'alice@example.com',
    });
    const response = await browser.send(
      id,
      'answer',
      `type=${encodeURIComponent(PASSWORD)}&csrf=${(await browser.read(id)).csrf}&password=pw`
    );

    const location = new URL(leavePageTarget(response));
    expect(`${location.origin}${location.pathname}`).toBe(
      AUTHORIZE_REQUEST.redirect_uri
    );
    expect(location.searchParams.get('state')).toBe(AUTHORIZE_REQUEST.state);
    expect(location.searchParams.get('iss')).toBe(ORIGIN);
    expect(location.searchParams.get('code')).toBe('c0de');
    // The request the record holds, for the user the sign-in proved, once the
    // interaction has ended: its secret has left the flow cookie.
    expect(finishAuthorization).toHaveBeenCalledOnce();
    expect(finishAuthorization.mock.calls[0]?.[3]).toMatchObject({
      request: {
        client_id: AUTHORIZE_REQUEST.client_id,
        state: AUTHORIZE_REQUEST.state,
      },
      transaction: { userId: USER_ID, amr: ['pwd'] },
      continuation: { secrets: [], expiresAt: expect.any(Number) },
    });
    expect(browser.cookies.has(SESSION_COOKIE_NAME)).toBe(true);
    expect(browser.cookies.has(FLOW_COOKIE)).toBe(false);
    expect(updateLastLogin).toHaveBeenCalledWith(REALM.id, USER_ID);
    expect(eventTypes()).toContain('urn:qauth:event:user.signed_in:v1-rc.0');
  });

  it('throttles with 429 and Retry-After, and keeps the step and its CSRF value', async () => {
    engine.advance.mockResolvedValueOnce({
      kind: 'refused',
      reason: 'throttled',
      retryAfterSeconds: 42,
      transaction: PASSWORD_ROUND.transaction,
    });
    const browser = new Browser();
    const id = await browser.start();
    const { csrf } = await browser.read(id);
    const response = await browser.send(id, 'answer', {
      type: IDENTIFIER,
      csrf,
      login_hint: 'alice@example.com',
    });
    expect(response.statusCode).toBe(429);
    expect(response.headers['retry-after']).toBe('42');
    expect(response.json()).toMatchObject({ code: 'too_many_requests' });
    expect((await browser.read(id)).csrf).toBe(csrf);
  });

  it('answers 503 with Retry-After when a store the engine needs is down', async () => {
    engine.advance.mockResolvedValueOnce({
      kind: 'refused',
      reason: 'unavailable',
      transaction: PASSWORD_ROUND.transaction,
    });
    const browser = new Browser();
    const id = await browser.start();
    const response = await browser.send(id, 'answer', {
      type: IDENTIFIER,
      csrf: (await browser.read(id)).csrf,
      login_hint: 'alice@example.com',
    });
    expect(response.statusCode).toBe(503);
    expect(response.headers['retry-after']).toBeDefined();
  });

  /** The engine ends the transaction for `cause`, and its fresh start offers the first step. */
  function endAndRestart(cause: string) {
    engine.advance
      .mockResolvedValueOnce({
        kind: 'refused',
        reason: 'transaction_ended',
        transaction: null,
        cause,
      })
      .mockResolvedValueOnce({
        kind: 'step',
        transaction: { ...PASSWORD_ROUND.transaction, identifier: undefined },
        offer: {
          current: { step: 'identifier', params: {} },
          alternatives: [],
        },
        personal: {},
      });
  }

  it('starts the sign-in again when the engine ended its transaction, and the JSON result says why once (#1081)', async () => {
    endAndRestart('code_burned');
    const browser = new Browser();
    const id = await browser.start();
    const response = await browser.send(id, 'answer', {
      type: IDENTIFIER,
      csrf: (await browser.read(id)).csrf,
      login_hint: 'alice@example.com',
    });
    expect(response.statusCode, response.body).toBe(200);
    expect(engine.advance).toHaveBeenLastCalledWith(
      null,
      null,
      expect.anything()
    );
    expect(response.json()).toMatchObject({
      result: 'step',
      interaction: { step: IDENTIFIER, notice: 'code_burned' },
    });
    // The result showed it: no step read shows it again.
    expect(await browser.read(id)).not.toHaveProperty('notice');
  });

  it('keeps the notice of a form post for the next step read, which shows it once (#1081)', async () => {
    endAndRestart('subject_mismatch');
    const browser = new Browser();
    const id = await browser.start();
    const { csrf } = await browser.read(id);
    const response = await browser.send(
      id,
      'answer',
      `type=${encodeURIComponent(IDENTIFIER)}&csrf=${csrf}&login_hint=alice%40example.com`
    );
    expect(response.statusCode).toBe(303);
    expect(response.headers.location).toBe(
      `${ORIGIN}${CEREMONY_PAGE_PREFIX}${id}`
    );
    expect(await browser.read(id)).toMatchObject({
      step: IDENTIFIER,
      notice: 'subject_mismatch',
    });
    expect(await browser.read(id)).not.toHaveProperty('notice');
  });

  it('says every other end of the transaction as expired (#1081)', async () => {
    endAndRestart('account_disabled');
    const browser = new Browser();
    const id = await browser.start();
    const response = await browser.send(id, 'answer', {
      type: IDENTIFIER,
      csrf: (await browser.read(id)).csrf,
      login_hint: 'alice@example.com',
    });
    expect(response.json()).toMatchObject({
      interaction: { notice: 'expired' },
    });
  });

  it('says once that the answer took a recovery code, above the step after it: by the JSON result (#650)', async () => {
    engine.advance.mockResolvedValueOnce({
      ...PASSWORD_ROUND,
      recoveryCodeUsed: true,
    });
    const browser = new Browser();
    const id = await browser.start();
    const response = await browser.send(id, 'answer', {
      type: IDENTIFIER,
      csrf: (await browser.read(id)).csrf,
      login_hint: 'alice@example.com',
    });
    expect(response.statusCode, response.body).toBe(200);
    expect(response.json()).toMatchObject({
      result: 'step',
      interaction: { notice: 'recovery_code_used' },
    });
    expect(await browser.read(id)).not.toHaveProperty('notice');
  });

  it('keeps the recovery code’s notice of a form post for the next step read, once (#650)', async () => {
    engine.advance.mockResolvedValueOnce({
      ...PASSWORD_ROUND,
      recoveryCodeUsed: true,
    });
    const browser = new Browser();
    const id = await browser.start();
    const { csrf } = await browser.read(id);
    const response = await browser.send(
      id,
      'answer',
      `type=${encodeURIComponent(IDENTIFIER)}&csrf=${csrf}&login_hint=alice%40example.com`
    );
    expect(response.statusCode).toBe(303);
    expect(await browser.read(id)).toMatchObject({
      notice: 'recovery_code_used',
    });
    expect(await browser.read(id)).not.toHaveProperty('notice');
  });

  it('carries no notice on an answer that goes on to the next step', async () => {
    engine.advance.mockResolvedValueOnce(PASSWORD_ROUND);
    const browser = new Browser();
    const id = await browser.start();
    const response = await browser.send(id, 'answer', {
      type: IDENTIFIER,
      csrf: (await browser.read(id)).csrf,
      login_hint: 'alice@example.com',
    });
    expect(response.json()).not.toHaveProperty('interaction.notice');
    expect(await browser.read(id)).not.toHaveProperty('notice');
  });
});

describe('a form post the server refuses with 429 or 503 (#1369)', () => {
  /** A form post answering the identifier step with `csrf`. */
  const identifierForm = (csrf: string) =>
    `type=${encodeURIComponent(IDENTIFIER)}&csrf=${csrf}&login_hint=alice%40example.com`;

  /** The engine refuses the next round for `reason`, with a wait for `throttled`. */
  function refuseNextRound(
    reason: 'throttled' | 'unavailable',
    retryAfterSeconds = 42
  ) {
    engine.advance.mockResolvedValueOnce({
      kind: 'refused',
      reason,
      ...(reason === 'throttled' ? { retryAfterSeconds } : {}),
      transaction: PASSWORD_ROUND.transaction,
    });
  }

  it('goes back to the ceremony page, whose next read shows the wait once, at the same step and CSRF value', async () => {
    refuseNextRound('throttled');
    const browser = new Browser();
    const id = await browser.start();
    const { csrf } = await browser.read(id);
    const response = await browser.send(id, 'answer', identifierForm(csrf));

    expect(response.statusCode, response.body).toBe(303);
    expect(response.headers.location).toBe(
      `${ORIGIN}${CEREMONY_PAGE_PREFIX}${id}`
    );
    expect(response.headers['retry-after']).toBeUndefined();
    expect(response.headers['cache-control']).toBe('no-store');
    expect(response.body).toBe('');
    const read = await app.inject({
      method: 'GET',
      url: `${INTERACTION_API_PREFIX}/${id}`,
    });
    expect(read.json()).toMatchObject({
      step: IDENTIFIER,
      csrf,
      notice: 'throttled',
      retryAfter: 42,
    });
    // The read is the contract's Interaction.
    const validate =
      componentValidator(INTERACTION_OPENAPI).schema('Interaction');
    expect(validate(read.json()), describeErrors(validate)).toBe(true);
    // Shown once.
    const again = await browser.read(id);
    expect(again).not.toHaveProperty('notice');
    expect(again).not.toHaveProperty('retryAfter');
    expect(eventTypes()).not.toContain(
      'urn:qauth:event:request.csrf_rejected:v1-rc.0'
    );
  });

  it('says the service could not answer, with no wait', async () => {
    refuseNextRound('unavailable');
    const browser = new Browser();
    const id = await browser.start();
    const { csrf } = await browser.read(id);
    const response = await browser.send(id, 'answer', identifierForm(csrf));

    expect(response.statusCode, response.body).toBe(303);
    expect(response.headers.location).toBe(
      `${ORIGIN}${CEREMONY_PAGE_PREFIX}${id}`
    );
    expect(response.headers['retry-after']).toBeUndefined();
    const read = await browser.read(id);
    expect(read).toMatchObject({
      step: IDENTIFIER,
      csrf,
      notice: 'unavailable',
    });
    expect(read).not.toHaveProperty('retryAfter');
  });

  it('carries a wait longer than a day as a day', async () => {
    refuseNextRound('throttled', 200_000);
    const browser = new Browser();
    const id = await browser.start();
    await browser.send(
      id,
      'answer',
      identifierForm((await browser.read(id)).csrf)
    );
    expect(await browser.read(id)).toMatchObject({
      notice: 'throttled',
      retryAfter: 86_400,
    });
  });

  it('lets the same step be answered again with its CSRF value, and the next state drops the notice', async () => {
    refuseNextRound('throttled');
    const browser = new Browser();
    const id = await browser.start();
    const { csrf } = await browser.read(id);
    await browser.send(id, 'answer', identifierForm(csrf));

    engine.advance.mockResolvedValueOnce(PASSWORD_ROUND);
    const retried = await browser.send(id, 'answer', identifierForm(csrf));
    expect(retried.statusCode, retried.body).toBe(303);
    const read = await browser.read(id);
    expect(read).toMatchObject({ step: PASSWORD });
    expect(read).not.toHaveProperty('notice');
    expect(read).not.toHaveProperty('retryAfter');
  });

  it('keeps the problem document for a JSON answer, and no read carries the refusal', async () => {
    refuseNextRound('throttled');
    const browser = new Browser();
    const id = await browser.start();
    const response = await browser.send(id, 'answer', {
      type: IDENTIFIER,
      csrf: (await browser.read(id)).csrf,
      login_hint: 'alice@example.com',
    });
    expect(response.statusCode).toBe(429);
    expect(response.json()).toMatchObject({ code: 'too_many_requests' });
    expect(await browser.read(id)).not.toHaveProperty('notice');
  });

  it('gives the turn back when the store fails after the refusal took it', async () => {
    const browser = new Browser();
    const id = await browser.start();
    const { csrf } = await browser.read(id);
    const redis = app.redis as unknown as MemoryInteractionRedis;
    const get = vi.mocked(redis.get);
    engine.advance.mockImplementationOnce(async () => {
      // A store failed, and it fails once more just after the refusal takes
      // the turn, as it reads the record again.
      redis.beforeNextGetdel(
        () => true,
        async () => {
          get.mockRejectedValueOnce(new Error('the store is down'));
        }
      );
      return {
        kind: 'refused',
        reason: 'unavailable',
        transaction: PASSWORD_ROUND.transaction,
      };
    });
    const refused = await browser.send(id, 'answer', identifierForm(csrf));
    // Nothing was kept: the problem document, as before.
    expect(refused.statusCode, refused.body).toBe(503);

    // The interaction still has its turn: the same answer goes on.
    engine.advance.mockResolvedValueOnce(PASSWORD_ROUND);
    const retried = await browser.send(id, 'answer', identifierForm(csrf));
    expect(retried.statusCode, retried.body).toBe(303);
    expect(engine.advance).toHaveBeenCalledTimes(2);
    expect(await browser.read(id)).toMatchObject({ step: PASSWORD });
  });

  it('answers any other refusal of a form post as it did', async () => {
    const browser = new Browser();
    const id = await browser.start();
    const response = await browser.send(id, 'answer', identifierForm('x'));
    expect(response.statusCode).toBe(403);
    expect(response.json()).toMatchObject({ code: 'forbidden' });
  });
});

describe('the consent answer (#629)', () => {
  /** The consent step the interaction holds: what the person saw. */
  const CONSENT: InteractionStep = {
    name: CONSENT_STEP,
    params: {
      scopes: [
        {
          scope: 'openid',
          text: 'Verify your identity',
          sensitive: false,
          dangerous: false,
        },
        {
          scope: 'email',
          text: 'View your email address',
          sensitive: false,
          dangerous: false,
        },
      ],
      resources: [],
      remember_default: true,
    },
    alternatives: [],
  };

  /** The consent as the record holds it: with "Not you?" and "Use another account" (#619). */
  const OFFERED_CONSENT: InteractionStep = {
    ...CONSENT,
    alternatives: [IDENTIFIER_STEP, stepUrn('add_account')],
  };

  /** Who the client is, as `clientDisplay` computed it when the consent started. */
  const CLIENT_DISPLAY: ClientDisplay = {
    kind: 'admin_registered',
    verifiedDomain: {
      host: 'notes.example.com',
      registrableDomain: 'example.com',
      sharedHosting: false,
    },
    redirect: { target: 'host', host: 'notes.example.com' },
    declaredName: 'Notes',
    newClient: false,
  };

  const validateInteraction =
    componentValidator(INTERACTION_OPENAPI).schema('Interaction');

  beforeEach(async () => {
    await app.close();
    app = await buildApp({ step: CONSENT, client: CLIENT_DISPLAY });
  });

  it('reads the consent step with the client’s display data, as the contract’s Interaction', async () => {
    const browser = new Browser();
    const id = await browser.start();
    const read = await browser.read(id);

    expect(read).toMatchObject({
      step: CONSENT_STEP,
      params: { [CONSENT_STEP]: CONSENT.params },
      client: CLIENT_DISPLAY,
    });
    expect(validateInteraction(read), describeErrors(validateInteraction)).toBe(
      true
    );
  });

  it('refuses to read or decide a consent record that holds no client', async () => {
    // Every consent interaction starts with its client since #629. A consent
    // record without one (the optional member joined record version 2) was
    // never shown with its client: it reads as expired and decides nothing.
    const browser = new Browser();
    const id = await browser.start();
    const { csrf } = await browser.read(id);
    const key = REDIS_KEYS.INTERACTION(REALM.id, interactionIdHash(id));
    const stored = JSON.parse((await app.redis.get(key)) as string) as Record<
      string,
      unknown
    >;
    delete stored['client'];
    await app.redis.set(key, JSON.stringify(stored));

    const read = await app.inject({
      method: 'GET',
      url: `${INTERACTION_API_PREFIX}/${id}`,
    });
    expect(read.statusCode).toBe(410);
    expect(read.json()).toMatchObject({ code: 'interaction_expired' });
    const answer = await browser.send(id, 'answer', {
      type: CONSENT_STEP,
      csrf,
      decision: 'allow',
    });
    expect(answer.statusCode).toBe(410);
    expect(answer.json()).toMatchObject({ code: 'interaction_expired' });
    expect(finishConsent).not.toHaveBeenCalled();

    // A step that names no client, the identifier step, meets the contract without one.
    await app.close();
    app = await buildApp();
    const other = new Browser();
    const identifier = await other.read(await other.start());
    expect(identifier).not.toHaveProperty('client');
    expect(
      validateInteraction(identifier),
      describeErrors(validateInteraction)
    ).toBe(true);
  });

  it('finishes the interaction on a JSON allow, and answers where finishConsent sends the browser', async () => {
    const browser = new Browser();
    const id = await browser.start();
    const { csrf } = await browser.read(id);
    const response = await browser.send(id, 'answer', {
      type: CONSENT_STEP,
      csrf,
      decision: 'allow',
    });

    expect(response.statusCode, response.body).toBe(200);
    expect(response.headers['cache-control']).toBe('no-store');
    expect(response.json()).toEqual({
      result: 'redirect',
      location: CONSENT_LOCATION,
    });
    // No engine round: the step grammar reads the answer, and the grant is
    // decided once the interaction has ended, for the step it held.
    expect(engine.advance).not.toHaveBeenCalled();
    expect(finishAuthorization).not.toHaveBeenCalled();
    expect(finishConsent).toHaveBeenCalledOnce();
    expect(finishConsent.mock.calls[0]?.[3]).toMatchObject({
      request: {
        client_id: AUTHORIZE_REQUEST.client_id,
        state: AUTHORIZE_REQUEST.state,
      },
      transaction: { amr: [] },
      continuation: { secrets: [], expiresAt: expect.any(Number) },
      step: OFFERED_CONSENT,
      // "Remember" is false unless the answer says otherwise.
      answer: { decision: 'allow', remember: false },
    });
    // The interaction is over: its secret left the flow cookie.
    expect(browser.cookies.has(FLOW_COOKIE)).toBe(false);
    expect(eventTypes()).toContain(
      'urn:qauth:event:interaction.answered:v1-rc.0'
    );
  });

  it('answers a form post that remembers the decision with 303 to the location', async () => {
    const browser = new Browser();
    const id = await browser.start();
    const { csrf } = await browser.read(id);
    const response = await browser.send(
      id,
      'answer',
      `type=${encodeURIComponent(CONSENT_STEP)}&csrf=${csrf}&decision=allow&remember=true`
    );

    expect(leavePageTarget(response)).toBe(CONSENT_LOCATION);
    expect(finishConsent).toHaveBeenCalledOnce();
    expect(finishConsent.mock.calls[0]?.[3]).toMatchObject({
      step: OFFERED_CONSENT,
      answer: { decision: 'allow', remember: true },
    });
  });

  it('hands a deny to finishConsent, which decides it', async () => {
    const browser = new Browser();
    const id = await browser.start();
    const { csrf } = await browser.read(id);
    const response = await browser.send(id, 'answer', {
      type: CONSENT_STEP,
      csrf,
      decision: 'deny',
    });

    expect(response.statusCode, response.body).toBe(200);
    expect(finishConsent.mock.calls[0]?.[3]).toMatchObject({
      answer: { decision: 'deny', remember: false },
    });
  });

  it('signs nobody in: no last-login update and no user.signed_in event', async () => {
    const browser = new Browser();
    const id = await browser.start();
    const { csrf } = await browser.read(id);
    await browser.send(id, 'answer', {
      type: CONSENT_STEP,
      csrf,
      decision: 'allow',
    });

    expect(finishConsent).toHaveBeenCalledOnce();
    expect(updateLastLogin).not.toHaveBeenCalled();
    expect(eventTypes()).not.toContain(
      'urn:qauth:event:user.signed_in:v1-rc.0'
    );
    expect(browser.cookies.has(SESSION_COOKIE_NAME)).toBe(false);
  });

  it('refuses an answer that names a scope or a resource, and keeps the step and its CSRF value', async () => {
    // The grant is the scope set the interaction holds: no answer member can
    // add to it, so the grammar refuses any member beside its own.
    const browser = new Browser();
    const id = await browser.start();
    const { csrf } = await browser.read(id);
    for (const extra of [
      { scope: 'openid email write:notes' },
      { scopes: ['write:notes'] },
      { resource: 'https://evil.example/' },
    ]) {
      const response = await browser.send(id, 'answer', {
        type: CONSENT_STEP,
        csrf,
        decision: 'allow',
        ...extra,
      });
      expect(response.statusCode, JSON.stringify(extra)).toBe(400);
      expect(response.json()).toMatchObject({ code: 'invalid_answer' });
    }
    const form = await browser.send(
      id,
      'answer',
      `type=${encodeURIComponent(CONSENT_STEP)}&csrf=${csrf}&decision=allow&scope=write%3Anotes`
    );
    expect(form.statusCode).toBe(400);
    expect(finishConsent).not.toHaveBeenCalled();
    const again = await browser.read(id);
    expect(again.step).toBe(CONSENT_STEP);
    expect(again.csrf).toBe(csrf);
  });

  it('refuses a decision that is neither allow nor deny, and a missing one', async () => {
    const browser = new Browser();
    const id = await browser.start();
    const { csrf } = await browser.read(id);
    for (const decision of ['maybe', 'ALLOW', '', true, undefined]) {
      const response = await browser.send(id, 'answer', {
        type: CONSENT_STEP,
        csrf,
        decision,
      });
      expect(response.statusCode, String(decision)).toBe(400);
      expect(response.json()).toMatchObject({ code: 'invalid_answer' });
    }
    expect(finishConsent).not.toHaveBeenCalled();
    expect((await browser.read(id)).csrf).toBe(csrf);
  });
});

describe('the logout confirm answer (RP-Initiated Logout 1.0 §2, #675)', () => {
  const RETURN_URI = 'https://notes.example.com/signed-out';
  const STATE = 'af0ifjsldkj';
  const STATUS_PAGE = `${ORIGIN}${END_SESSION_STATUS_PATH}`;
  const LOGOUT_REQUEST: LogoutRequest = {
    client_id: 'notes-app',
    post_logout_redirect_uri: RETURN_URI,
    state: STATE,
  };
  /** The client the logout request named, as the resolver returns it. */
  const NOTES = {
    id: 'row-notes',
    clientId: 'notes-app',
    name: 'Notes',
    enabled: true,
    suspended: false,
    postLogoutRedirectUris: [RETURN_URI],
    environment: 'production',
    metadata: null,
    dynamicRegisteredAt: null,
  };

  beforeEach(async () => {
    logoutClients.clear();
    logoutClients.set('notes-app', { ...NOTES });
    await app.close();
    app = await buildApp({ logout: LOGOUT_REQUEST });
  });

  /** A browser signed in as {@link USER_ID} in session {@link LOGOUT_SID}, at the confirm step. */
  async function atConfirm(): Promise<{
    browser: Browser;
    id: string;
    csrf: string;
  }> {
    const browser = new Browser();
    const { cookie } = await sessions.signIn({
      sid: LOGOUT_SID,
      realmId: REALM.id,
      userId: USER_ID,
    });
    const eq = cookie.indexOf('=');
    browser.cookies.set(cookie.slice(0, eq), cookie.slice(eq + 1));
    const id = await browser.start();
    const { csrf, step } = await browser.read(id);
    expect(step).toBe(LOGOUT_CONFIRM_STEP);
    return { browser, id, csrf };
  }

  function formAnswer(csrf: string, decision: string): string {
    return `type=${encodeURIComponent(LOGOUT_CONFIRM_STEP)}&csrf=${csrf}&decision=${decision}`;
  }

  /** The data of the one event of `type`. */
  function eventData(type: string): unknown {
    const calls = vi
      .mocked(emitUserEvent)
      .mock.calls.filter(([, t]) => t === type);
    expect(calls, type).toHaveLength(1);
    return calls[0]?.[2];
  }

  function expectEnded(browser: Browser): void {
    expect(sessions.service.revoke).toHaveBeenCalledOnce();
    expect(sessions.service.revoke).toHaveBeenCalledWith(
      expect.objectContaining({
        realmId: REALM.id,
        sid: LOGOUT_SID,
        userId: USER_ID,
        reason: 'sign_out',
        actor: { type: 'user', id: USER_ID },
      })
    );
    expect(sessions.service.revokeAllForUser).not.toHaveBeenCalled();
    expect(sessions.service.sessions.has(LOGOUT_SID)).toBe(false);
    expect(browser.cookies.has(SESSION_COOKIE_NAME)).toBe(false);
    expect(eventData('urn:qauth:event:user.signed_out:v1-rc.0')).toEqual({
      sid: LOGOUT_SID,
    });
  }

  function expectNothingEnded(browser: Browser, reason: string): void {
    expect(sessions.service.revoke).not.toHaveBeenCalled();
    expect(sessions.service.sessions.has(LOGOUT_SID)).toBe(true);
    expect(browser.cookies.has(SESSION_COOKIE_NAME)).toBe(true);
    expect(eventTypes()).not.toContain(
      'urn:qauth:event:user.signed_out:v1-rc.0'
    );
    expect(eventData('urn:qauth:event:user.sign_out_failed:v1-rc.0')).toEqual({
      reason,
    });
  }

  it('a confirmed logout ends the session the step was started for, clears its cookie and goes back with state (RP-Initiated Logout 1.0 §3)', async () => {
    const { browser, id, csrf } = await atConfirm();
    const response = await browser.send(
      id,
      'answer',
      formAnswer(csrf, 'logout')
    );

    expect(leavePageTarget(response)).toBe(`${RETURN_URI}?state=${STATE}`);
    expect(engine.advance).not.toHaveBeenCalled();
    expectEnded(browser);
    expect(browser.cookies.has(FLOW_COOKIE)).toBe(false);
  });

  it('a confirmed logout_all ends the same session, answered as JSON', async () => {
    const { browser, id, csrf } = await atConfirm();
    const response = await browser.send(id, 'answer', {
      type: LOGOUT_CONFIRM_STEP,
      csrf,
      decision: 'logout_all',
    });

    expect(response.statusCode, response.body).toBe(200);
    expect(response.json()).toEqual({
      result: 'redirect',
      location: `${RETURN_URI}?state=${STATE}`,
    });
    expectEnded(browser);
  });

  describe('with several accounts on the browser (#548)', () => {
    const OTHER_USER = '77777777-7777-4777-8777-777777777777';

    /** {@link atConfirm} for a browser also signed in to another account, the logout's first. */
    async function atConfirmWithAnother() {
      const { session: other } = await sessions.signIn({
        realmId: REALM.id,
        userId: OTHER_USER,
      });
      const browser = new Browser();
      await sessions.signIn({
        sid: LOGOUT_SID,
        realmId: REALM.id,
        userId: USER_ID,
      });
      const cookie = await browserSessionsCookie(app, REALM.id, [
        LOGOUT_SID,
        other.sid,
      ]);
      const eq = cookie.indexOf('=');
      browser.cookies.set(cookie.slice(0, eq), cookie.slice(eq + 1));
      const id = await browser.start();
      const { csrf } = await browser.read(id);
      return { browser, id, csrf, other };
    }

    it('a confirmed logout ends only the session the step was for, and the cookie keeps the other account', async () => {
      const { browser, id, csrf, other } = await atConfirmWithAnother();

      const response = await browser.send(
        id,
        'answer',
        formAnswer(csrf, 'logout')
      );

      leavePageTarget(response);
      expect(sessions.service.sessions.has(LOGOUT_SID)).toBe(false);
      expect(sessions.service.sessions.has(other.sid)).toBe(true);
      await expect(
        readSessionCookie(
          app,
          REALM.id,
          browser.cookies.get(SESSION_COOKIE_NAME)
        )
      ).resolves.toEqual({
        sessionIds: [other.sid],
        activeSessionId: other.sid,
      });
      expect(eventData('urn:qauth:event:user.signed_out:v1-rc.0')).toEqual({
        sid: LOGOUT_SID,
      });
    });

    it('a confirmed logout of one account without a return URI goes to the error page: signed out of it, the other stays (#708)', async () => {
      await app.close();
      app = await buildApp({ logout: {}, errorPage: '/ui/error' });
      const { browser, id, csrf, other } = await atConfirmWithAnother();

      const response = await browser.send(
        id,
        'answer',
        formAnswer(csrf, 'logout')
      );

      expect(response.statusCode).toBe(303);
      const location = new URL(String(response.headers['location']));
      expect(location.origin + location.pathname).toBe(`${ORIGIN}/ui/error`);
      expect(
        [...location.searchParams].filter(([name]) => name !== 'trace_id')
      ).toEqual([
        ['code', 'logout_finished'],
        ['signed_out', 'false'],
        ['accounts', 'one'],
      ]);
      expect(sessions.service.sessions.has(LOGOUT_SID)).toBe(false);
      expect(sessions.service.sessions.has(other.sid)).toBe(true);
    });

    it('a confirmed logout of one account without a return URI or an error page goes to the status page', async () => {
      await app.close();
      app = await buildApp({ logout: {} });
      const { browser, id, csrf } = await atConfirmWithAnother();

      const response = await browser.send(
        id,
        'answer',
        formAnswer(csrf, 'logout')
      );

      expect(response.statusCode).toBe(303);
      expect(response.headers.location).toBe(STATUS_PAGE);
    });

    it('a confirmed logout_all ends every account on the browser, each its own sign-out, and clears the cookie', async () => {
      const { browser, id, csrf, other } = await atConfirmWithAnother();

      const response = await browser.send(
        id,
        'answer',
        formAnswer(csrf, 'logout_all')
      );

      leavePageTarget(response);
      expect(sessions.service.sessions.has(LOGOUT_SID)).toBe(false);
      expect(sessions.service.sessions.has(other.sid)).toBe(false);
      expect(sessions.service.revoke).toHaveBeenCalledWith(
        expect.objectContaining({
          sid: other.sid,
          actor: { type: 'user', id: OTHER_USER },
        })
      );
      expect(browser.cookies.has(SESSION_COOKIE_NAME)).toBe(false);
      const signedOut = vi
        .mocked(emitUserEvent)
        .mock.calls.filter(
          ([, type]) => type === 'urn:qauth:event:user.signed_out:v1-rc.0'
        )
        .map(([, , data, options]) => [
          data,
          (options as { userId: string }).userId,
        ]);
      expect(signedOut).toEqual(
        expect.arrayContaining([
          [{ sid: LOGOUT_SID }, USER_ID],
          [{ sid: other.sid }, OTHER_USER],
        ])
      );
      expect(signedOut).toHaveLength(2);
    });

    it('a confirmed logout_all that cannot end an account fails, records the one it ended and keeps the cookie', async () => {
      const { browser, id, csrf, other } = await atConfirmWithAnother();
      const revoke = defined(sessions.service.revoke.getMockImplementation());
      sessions.service.revoke.mockImplementation(async (input) => {
        if (input.sid === other.sid) throw new Error('database unavailable');
        return revoke(input);
      });

      const response = await browser.send(
        id,
        'answer',
        formAnswer(csrf, 'logout_all')
      );

      // Not a completed logout: the person is not told the browser is signed out.
      expect(response.statusCode, response.body).toBe(500);
      expect(sessions.service.sessions.has(LOGOUT_SID)).toBe(false);
      expect(sessions.service.sessions.has(other.sid)).toBe(true);
      // The cookie still lists the other account, so a new logout finds it.
      expect(browser.cookies.has(SESSION_COOKIE_NAME)).toBe(true);
      expect(eventData('urn:qauth:event:user.signed_out:v1-rc.0')).toEqual({
        sid: LOGOUT_SID,
      });
      expect(eventTypes()).not.toContain(
        'urn:qauth:event:user.sign_out_failed:v1-rc.0'
      );
    });

    it('a confirmed logout_all that cannot end its own session still records the other account it ended', async () => {
      const { browser, id, csrf, other } = await atConfirmWithAnother();
      const revoke = defined(sessions.service.revoke.getMockImplementation());
      // Fails in the loop over the cookie, and again when the logout's own session is retried.
      sessions.service.revoke.mockImplementation(async (input) => {
        if (input.sid === LOGOUT_SID) throw new Error('database unavailable');
        return revoke(input);
      });

      const response = await browser.send(
        id,
        'answer',
        formAnswer(csrf, 'logout_all')
      );

      expect(response.statusCode, response.body).toBe(500);
      expect(sessions.service.sessions.has(LOGOUT_SID)).toBe(true);
      expect(sessions.service.sessions.has(other.sid)).toBe(false);
      expect(browser.cookies.has(SESSION_COOKIE_NAME)).toBe(true);
      const signedOut = vi
        .mocked(emitUserEvent)
        .mock.calls.filter(
          ([, type]) => type === 'urn:qauth:event:user.signed_out:v1-rc.0'
        )
        .map(([, , data]) => data);
      expect(signedOut).toEqual([{ sid: other.sid }]);
    });
  });

  it('a confirmed logout without a return URI goes to the status page', async () => {
    await app.close();
    app = await buildApp({ logout: {} });
    const { browser, id, csrf } = await atConfirm();
    const response = await browser.send(
      id,
      'answer',
      formAnswer(csrf, 'logout')
    );

    expect(response.statusCode).toBe(303);
    expect(response.headers.location).toBe(STATUS_PAGE);
    expectEnded(browser);
  });

  describe("with the realm's error page (#1106, #708)", () => {
    const ERROR_PAGE = '/ui/error';

    /** The query of the error page a response sends the browser to. */
    function errorPageQuery(response: {
      statusCode: number;
      headers: Record<string, unknown>;
    }) {
      expect(response.statusCode).toBe(303);
      const location = new URL(String(response.headers['location']));
      expect(location.origin + location.pathname).toBe(
        `${ORIGIN}${ERROR_PAGE}`
      );
      return [...location.searchParams].filter(([name]) => name !== 'trace_id');
    }

    it('a confirmed logout_all without a return URI goes to it: signed out of every account', async () => {
      await app.close();
      app = await buildApp({ logout: {}, errorPage: ERROR_PAGE });
      const { browser, id, csrf } = await atConfirm();
      const response = await browser.send(
        id,
        'answer',
        formAnswer(csrf, 'logout_all')
      );

      expect(errorPageQuery(response)).toEqual([
        ['code', 'logout_finished'],
        ['signed_out', 'true'],
        ['accounts', 'all'],
      ]);
      expectEnded(browser);
    });

    it('a confirmed logout of the only account still goes to the status page, which says what this browser holds', async () => {
      await app.close();
      app = await buildApp({ logout: {}, errorPage: ERROR_PAGE });
      const { browser, id, csrf } = await atConfirm();
      const response = await browser.send(
        id,
        'answer',
        formAnswer(csrf, 'logout')
      );

      expect(response.statusCode).toBe(303);
      expect(response.headers.location).toBe(STATUS_PAGE);
      expectEnded(browser);
    });

    it('a confirmed logout_all with a registered return URI still goes back to the app', async () => {
      await app.close();
      app = await buildApp({ logout: LOGOUT_REQUEST, errorPage: ERROR_PAGE });
      const { browser, id, csrf } = await atConfirm();
      const response = await browser.send(
        id,
        'answer',
        formAnswer(csrf, 'logout_all')
      );

      expect(leavePageTarget(response)).toBe(`${RETURN_URI}?state=${STATE}`);
      expectEnded(browser);
    });
  });

  it('a confirmed logout_all without a return URI and no error page goes to the status page', async () => {
    await app.close();
    app = await buildApp({ logout: {} });
    const { browser, id, csrf } = await atConfirm();
    const response = await browser.send(
      id,
      'answer',
      formAnswer(csrf, 'logout_all')
    );

    expect(response.statusCode).toBe(303);
    expect(response.headers.location).toBe(STATUS_PAGE);
    expectEnded(browser);
  });

  it('stay ends nothing and goes back to the app: declined', async () => {
    const { browser, id, csrf } = await atConfirm();
    const response = await browser.send(id, 'answer', formAnswer(csrf, 'stay'));

    expect(leavePageTarget(response)).toBe(`${RETURN_URI}?state=${STATE}`);
    expectNothingEnded(browser, 'declined');
  });

  it('a cancel ends nothing and goes back to the app: declined', async () => {
    const { browser, id, csrf } = await atConfirm();
    const response = await browser.send(id, 'cancel', `csrf=${csrf}`);

    expect(leavePageTarget(response)).toBe(`${RETURN_URI}?state=${STATE}`);
    expectNothingEnded(browser, 'declined');
  });

  it('a session that ended meanwhile is no_session, and the browser still goes back', async () => {
    const { browser, id, csrf } = await atConfirm();
    sessions.service.sessions.delete(LOGOUT_SID);
    const response = await browser.send(
      id,
      'answer',
      formAnswer(csrf, 'logout')
    );

    expect(leavePageTarget(response)).toBe(`${RETURN_URI}?state=${STATE}`);
    expect(sessions.service.revoke).not.toHaveBeenCalled();
    expect(eventTypes()).not.toContain(
      'urn:qauth:event:user.signed_out:v1-rc.0'
    );
    expect(eventData('urn:qauth:event:user.sign_out_failed:v1-rc.0')).toEqual({
      reason: 'no_session',
    });
  });

  const CLIENT_CHANGES: [string, () => void][] = [
    ['deleted', () => logoutClients.delete('notes-app')],
    [
      'disabled',
      () => logoutClients.set('notes-app', { ...NOTES, enabled: false }),
    ],
    [
      'suspended',
      () => logoutClients.set('notes-app', { ...NOTES, suspended: true }),
    ],
    [
      'no longer registering the URI',
      () =>
        logoutClients.set('notes-app', {
          ...NOTES,
          postLogoutRedirectUris: [],
        }),
    ],
  ];

  it.each(CLIENT_CHANGES)(
    'checks the return URI again: a client %s since sends a confirmed logout to the status page, never the app (RP-Initiated Logout 1.0 §3)',
    async (_label, change) => {
      const { browser, id, csrf } = await atConfirm();
      change();
      const response = await browser.send(
        id,
        'answer',
        formAnswer(csrf, 'logout')
      );
      expect(response.statusCode).toBe(303);
      expect(response.headers.location).toBe(STATUS_PAGE);
      expectEnded(browser);
    }
  );

  it.each(CLIENT_CHANGES)(
    'checks the return URI again: a client %s since sends a cancel to the status page',
    async (_label, change) => {
      const { browser, id, csrf } = await atConfirm();
      change();
      const response = await browser.send(id, 'cancel', `csrf=${csrf}`);
      expect(response.statusCode).toBe(303);
      expect(response.headers.location).toBe(STATUS_PAGE);
      expectNothingEnded(browser, 'declined');
    }
  );

  it('refuses a malformed answer with 400 invalid_answer, and the step and its CSRF value stay', async () => {
    const { browser, id, csrf } = await atConfirm();
    for (const body of [
      { type: LOGOUT_CONFIRM_STEP, csrf, decision: 'maybe' },
      { type: LOGOUT_CONFIRM_STEP, csrf },
      {
        type: LOGOUT_CONFIRM_STEP,
        csrf,
        decision: 'logout',
        redirect_uri: 'https://evil.example',
      },
      { type: CONSENT_STEP, csrf, decision: 'allow' },
    ]) {
      const response = await browser.send(id, 'answer', body);
      expect(response.statusCode, JSON.stringify(body)).toBe(400);
      expect(response.json()).toMatchObject({ code: 'invalid_answer' });
    }
    expect(sessions.service.revoke).not.toHaveBeenCalled();
    const again = await browser.read(id);
    expect(again.step).toBe(LOGOUT_CONFIRM_STEP);
    expect(again.csrf).toBe(csrf);
    // The turn stayed: the answer still ends the session.
    const response = await browser.send(
      id,
      'answer',
      formAnswer(csrf, 'logout')
    );
    leavePageTarget(response);
    expectEnded(browser);
  });
});

describe('the cancel (#616)', () => {
  it('redirects to the client with access_denied, its state and iss', async () => {
    const browser = new Browser();
    const id = await browser.start();
    const response = await browser.send(
      id,
      'cancel',
      `csrf=${(await browser.read(id)).csrf}`
    );
    const location = new URL(leavePageTarget(response));
    expect(location.searchParams.get('error')).toBe('access_denied');
    expect(location.searchParams.get('state')).toBe(AUTHORIZE_REQUEST.state);
    expect(location.searchParams.get('iss')).toBe(ORIGIN);
    // The request the record holds goes through the checks again (#628).
    expect(cancelAuthorization).toHaveBeenCalledOnce();
    expect(cancelAuthorization.mock.calls[0]?.[2]).toMatchObject({
      redirect_uri: AUTHORIZE_REQUEST.redirect_uri,
    });
  });

  it('answers JSON with the redirect', async () => {
    const browser = new Browser();
    const id = await browser.start();
    const response = await browser.send(id, 'cancel', {
      csrf: (await browser.read(id)).csrf,
    });
    expect(response.statusCode).toBe(200);
    expect(response.json()).toMatchObject({
      result: 'redirect',
      location: expect.stringContaining('error=access_denied'),
    });
  });

  it('sends a cancel another answer beat back to the ceremony page, as JSON and as a form', async () => {
    let release: (value: unknown) => void = () => undefined;
    engine.advance.mockImplementationOnce(
      () =>
        new Promise((resolve) => {
          release = () => resolve(PASSWORD_ROUND);
        })
    );
    const browser = new Browser();
    const id = await browser.start();
    const { csrf } = await browser.read(id);
    const answering = browser.send(id, 'answer', {
      type: IDENTIFIER,
      csrf,
      login_hint: 'alice@example.com',
    });
    await vi.waitFor(() => expect(engine.advance).toHaveBeenCalled());
    const page = `${ORIGIN}${CEREMONY_PAGE_PREFIX}${id}`;
    const json = await browser.send(id, 'cancel', { csrf });
    expect(json.statusCode).toBe(200);
    expect(json.json()).toEqual({ result: 'redirect', location: page });
    const form = await browser.send(id, 'cancel', `csrf=${csrf}`);
    expect(form.statusCode).toBe(303);
    expect(form.headers.location).toBe(page);
    release(PASSWORD_ROUND);
    expect((await answering).statusCode).toBe(200);
    expect((await browser.read(id)).step).toBe(PASSWORD);
  });

  it('refuses a member beside the CSRF value, and a request from another site', async () => {
    const browser = new Browser();
    const id = await browser.start();
    const { csrf } = await browser.read(id);
    const extra = await browser.send(id, 'cancel', {
      csrf,
      redirect_uri: 'https://evil.example/cb',
    });
    expect(extra.statusCode).toBe(400);
    const crossSite = await browser.send(
      id,
      'cancel',
      { csrf },
      { 'sec-fetch-site': 'cross-site' }
    );
    expect(crossSite.statusCode).toBe(403);
    expect((await browser.read(id)).csrf).toBe(csrf);
  });
});

describe('the language choice (#1365)', () => {
  /** The record of `id` as Redis holds it. */
  async function storedRecord(id: string): Promise<Record<string, unknown>> {
    const raw = await app.redis.get(
      REDIS_KEYS.INTERACTION(REALM.id, interactionIdHash(id))
    );
    return JSON.parse(raw ?? 'null') as Record<string, unknown>;
  }

  it('keeps the choice of a form post, sends it back to the ceremony page, and leaves the step as it was', async () => {
    const browser = new Browser();
    const id = await browser.start();
    const before = await browser.read(id);
    const record = await storedRecord(id);
    const response = await browser.send(
      id,
      'locale',
      `csrf=${before.csrf}&locale=de-CH`
    );
    expect(response.statusCode, response.body).toBe(303);
    expect(response.headers.location).toBe(
      `${ORIGIN}${CEREMONY_PAGE_PREFIX}${id}`
    );
    expect(response.headers['cache-control']).toBe('no-store');
    const after = await browser.read(id);
    expect(after).toEqual({ ...before, chosenLocale: 'de-CH' });
    // No answer: the same revision, so the same CSRF value and the short
    // deadline of an interaction nobody has answered.
    expect(await storedRecord(id)).toEqual({ ...record, locale: 'de-CH' });
    expect(eventTypes()).not.toContain(
      'urn:qauth:event:interaction.answered:v1-rc.0'
    );
    // A choice made again replaces it.
    expect(
      (await browser.send(id, 'locale', `csrf=${after.csrf}&locale=fr`))
        .statusCode
    ).toBe(303);
    expect((await browser.read(id)) as Record<string, unknown>).toMatchObject({
      chosenLocale: 'fr',
    });
  });

  it('answers JSON with the step as it now is, and keeps the choice through the next step', async () => {
    const browser = new Browser();
    const id = await browser.start();
    const { csrf } = await browser.read(id);
    const response = await browser.send(id, 'locale', { csrf, locale: 'de' });
    expect(response.statusCode, response.body).toBe(200);
    const body = response.json() as {
      result: string;
      interaction: Record<string, unknown>;
    };
    expect(body).toMatchObject({
      result: 'step',
      interaction: { step: IDENTIFIER, csrf, chosenLocale: 'de' },
    });
    const validate =
      componentValidator(INTERACTION_OPENAPI).schema('NextStepResult');
    expect(validate(body), describeErrors(validate)).toBe(true);
    // The step's own form still answers it, with the same CSRF value.
    engine.advance.mockResolvedValueOnce(PASSWORD_ROUND);
    const answered = await browser.send(id, 'answer', {
      type: IDENTIFIER,
      csrf,
      login_hint: 'alice@example.com',
    });
    expect(answered.statusCode, answered.body).toBe(200);
    expect(answered.json()).toMatchObject({
      interaction: { step: PASSWORD, chosenLocale: 'de' },
    });
    expect((await browser.read(id)) as Record<string, unknown>).toMatchObject({
      step: PASSWORD,
      chosenLocale: 'de',
    });
  });

  it('drops the choice at a user switch: the sign-in starts again from the browser’s languages', async () => {
    const browser = new Browser();
    const id = await browser.start();
    // The password step, with "Not you?" beside it.
    engine.advance.mockResolvedValueOnce({
      ...PASSWORD_ROUND,
      offer: { current: { step: 'password', params: {} }, alternatives: [] },
    });
    const first = await browser.read(id);
    await browser.send(id, 'answer', {
      type: IDENTIFIER,
      csrf: first.csrf,
      login_hint: 'alice@example.com',
    });
    const { csrf } = await browser.read(id);
    expect(
      (await browser.send(id, 'locale', { csrf, locale: 'de' })).statusCode
    ).toBe(200);
    const switched = await browser.send(id, 'answer', {
      type: IDENTIFIER,
      csrf: (await browser.read(id)).csrf,
    });
    expect(switched.statusCode, switched.body).toBe(200);
    const location = (switched.json() as { location: string }).location;
    const next = location.slice(`${ORIGIN}${CEREMONY_PAGE_PREFIX}`.length);
    expect(next).not.toBe(id);
    const read = await browser.read(next);
    expect(read.step).toBe(IDENTIFIER);
    expect(read).not.toHaveProperty('chosenLocale');
  });

  it('starts every new interaction without a choice', async () => {
    const browser = new Browser();
    const chosen = await browser.start();
    const { csrf } = await browser.read(chosen);
    await browser.send(chosen, 'locale', { csrf, locale: 'de' });
    const fresh = await browser.start();
    expect(await browser.read(fresh)).not.toHaveProperty('chosenLocale');
  });

  it('refuses a choice without the CSRF value, or with another, and writes nothing', async () => {
    const browser = new Browser();
    const id = await browser.start();
    const record = await storedRecord(id);
    for (const body of [
      'locale=de',
      `csrf=${'A'.repeat(43)}&locale=de`,
      'csrf=&locale=de',
    ]) {
      const response = await browser.send(id, 'locale', body);
      expect(response.statusCode, body).toBe(403);
      expect(response.json(), body).toMatchObject({ code: 'forbidden' });
    }
    expect(
      eventTypes().filter((type) => type.includes('csrf_rejected'))
    ).toHaveLength(3);
    expect(await storedRecord(id)).toEqual(record);
    expect(await browser.read(id)).not.toHaveProperty('chosenLocale');
  });

  it.each([
    ['an empty tag', 'locale='],
    ['an upper-case language', 'locale=DE'],
    ['an underscore', 'locale=de_DE'],
    ['a list', 'locale=de%2Cfr'],
    ['a weight', 'locale=de%3Bq%3D1'],
    ['a private-use tag', 'locale=x-private'],
    ['a tag too long', `locale=de-${'abcdefgh-'.repeat(4)}a`],
    ['no tag', ''],
    ['another member', 'locale=de&lang=fr'],
    [
      'a navigational member',
      'locale=de&redirect_uri=https%3A%2F%2Fevil.example%2Fcb',
    ],
  ])('refuses %s with 400 and writes nothing', async (_label, fields) => {
    const browser = new Browser();
    const id = await browser.start();
    const record = await storedRecord(id);
    const { csrf } = await browser.read(id);
    const response = await browser.send(
      id,
      'locale',
      `csrf=${csrf}${fields === '' ? '' : `&${fields}`}`
    );
    expect(response.statusCode).toBe(400);
    expect(response.json()).toMatchObject({ code: 'bad_request' });
    expect(await storedRecord(id)).toEqual(record);
  });

  it('refuses a JSON tag that is not a string', async () => {
    const browser = new Browser();
    const id = await browser.start();
    const { csrf } = await browser.read(id);
    for (const locale of [['de'], 42, null]) {
      expect(
        (await browser.send(id, 'locale', { csrf, locale })).statusCode
      ).toBe(400);
    }
  });

  it('refuses another site, a browser without the flow cookie, and a finished interaction, as a cancel does', async () => {
    const browser = new Browser();
    const id = await browser.start();
    const { csrf } = await browser.read(id);
    const crossSite = await browser.send(
      id,
      'locale',
      `csrf=${csrf}&locale=de`,
      {
        'sec-fetch-site': 'cross-site',
      }
    );
    expect(crossSite.statusCode).toBe(403);
    const stranger = new Browser();
    const noCookie = await stranger.send(
      id,
      'locale',
      `csrf=${csrf}&locale=de`
    );
    expect(noCookie.statusCode).toBe(410);
    expect(noCookie.json()).toMatchObject({ code: 'interaction_expired' });
    expect(await browser.read(id)).not.toHaveProperty('chosenLocale');
    await browser.send(id, 'cancel', `csrf=${csrf}`);
    const finished = await browser.send(id, 'locale', `csrf=${csrf}&locale=de`);
    expect(finished.statusCode).toBe(410);
    expect(finished.json()).toMatchObject({ code: 'interaction_expired' });
  });

  it('writes nothing while another answer holds the turn, as JSON and as a form', async () => {
    let release: (value: unknown) => void = () => undefined;
    engine.advance.mockImplementationOnce(
      () =>
        new Promise((resolve) => {
          release = () => resolve(PASSWORD_ROUND);
        })
    );
    const browser = new Browser();
    const id = await browser.start();
    const { csrf } = await browser.read(id);
    const answering = browser.send(id, 'answer', {
      type: IDENTIFIER,
      csrf,
      login_hint: 'alice@example.com',
    });
    await vi.waitFor(() => expect(engine.advance).toHaveBeenCalled());
    const json = await browser.send(id, 'locale', { csrf, locale: 'de' });
    expect(json.statusCode).toBe(200);
    expect(json.json()).toMatchObject({
      result: 'step',
      interaction: { step: IDENTIFIER },
    });
    expect(
      (json.json() as { interaction: object }).interaction
    ).not.toHaveProperty('chosenLocale');
    const form = await browser.send(id, 'locale', `csrf=${csrf}&locale=de`);
    expect(form.statusCode).toBe(303);
    release(PASSWORD_ROUND);
    expect((await answering).statusCode).toBe(200);
    const read = await browser.read(id);
    expect(read.step).toBe(PASSWORD);
    expect(read).not.toHaveProperty('chosenLocale');
  });

  it('reads the members of a choice', () => {
    expect(localeChoiceOf({ csrf: 'c', locale: 'en-XA' })).toEqual({
      csrf: 'c',
      locale: 'en-XA',
    });
    expect(localeChoiceOf(parseAnswerForm('locale=de'))).toEqual({
      csrf: undefined,
      locale: 'de',
    });
    for (const fields of [
      null,
      [],
      'locale=de',
      { locale: 'de', type: IDENTIFIER },
    ]) {
      expect(() => localeChoiceOf(fields)).toThrow(
        expect.objectContaining({ statusCode: 400 })
      );
    }
  });
});

describe('the events of a client whose id is longer than an event holds (#616)', () => {
  it('signs in, and the event names no client', async () => {
    await app.close();
    const clientId = `https://notes.example.com/${'c'.repeat(300)}`;
    app = await buildApp({ clientId });
    // The round carries the long id, as the engine writes it, so the stored
    // record holds it too.
    const longRound = {
      ...PASSWORD_ROUND,
      transaction: { ...PASSWORD_ROUND.transaction, clientId },
    };
    engine.advance
      .mockResolvedValueOnce(longRound)
      .mockResolvedValueOnce(COMPLETE_ROUND);
    const browser = new Browser();
    const id = await browser.start();
    await browser.send(id, 'answer', {
      type: IDENTIFIER,
      csrf: (await browser.read(id)).csrf,
      login_hint: 'alice@example.com',
    });
    const response = await browser.send(id, 'answer', {
      type: PASSWORD,
      csrf: (await browser.read(id)).csrf,
      password: 'correct horse',
    });
    expect(response.statusCode, response.body).toBe(200);
    const signedIn = vi
      .mocked(emitUserEvent)
      .mock.calls.find(
        ([, type]) => type === 'urn:qauth:event:user.signed_in:v1-rc.0'
      );
    expect(signedIn?.[3]).toMatchObject({ userId: USER_ID, clientId: null });
  });
});

/** A session id, as the sign-in's `user.signed_in` names its session (#689). */
const UUID_SHAPE =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

describe('the method of user.signed_in (#639)', () => {
  /** The `user.signed_in` event's data of the sign-in that completes after `round`. */
  async function signedInAfter(round: object): Promise<unknown> {
    engine.advance
      .mockResolvedValueOnce(round)
      .mockResolvedValueOnce(COMPLETE_ROUND);
    const browser = new Browser();
    const id = await browser.start();
    await browser.send(id, 'answer', {
      type: IDENTIFIER,
      csrf: (await browser.read(id)).csrf,
      login_hint: 'alice@example.com',
    });
    const response = await browser.send(id, 'answer', {
      type: PASSWORD,
      csrf: (await browser.read(id)).csrf,
      password: 'correct horse',
    });
    expect(response.statusCode, response.body).toBe(200);
    return vi
      .mocked(emitUserEvent)
      .mock.calls.find(
        ([, type]) => type === 'urn:qauth:event:user.signed_in:v1-rc.0'
      )?.[2];
  }

  it('is upstream when a provider proved the account before the step that completed', async () => {
    const afterUpstream = {
      ...PASSWORD_ROUND,
      transaction: {
        ...PASSWORD_ROUND.transaction,
        verified: [
          {
            step: 'upstream',
            params: {
              providers: [{ provider: 'oidc_corp', name: 'Example Corp' }],
            },
          },
        ],
      },
    };
    expect(await signedInAfter(afterUpstream)).toEqual({
      method: 'upstream',
      sid: expect.stringMatching(UUID_SHAPE),
      authenticatedAt: expect.stringMatching(
        /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/
      ),
    });
  });

  it('is password otherwise', async () => {
    expect(await signedInAfter(PASSWORD_ROUND)).toEqual({
      method: 'password',
      sid: expect.stringMatching(UUID_SHAPE),
      authenticatedAt: expect.stringMatching(
        /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/
      ),
    });
  });
});

describe('a registration, through the engine (#640)', () => {
  /** The engine's round that registered an account. */
  const REGISTERED_ROUND = {
    kind: 'complete',
    transaction: null,
    signIn: {
      subject: 'user-new',
      identifier: 'new@example.com',
      registered: true,
    },
  };

  /** Answer the identifier step of a fresh interaction; the engine answers `round`. */
  async function answerIdentifier(round: object) {
    engine.advance.mockResolvedValueOnce(round);
    const browser = new Browser();
    const id = await browser.start();
    const response = await browser.send(id, 'answer', {
      type: IDENTIFIER,
      csrf: (await browser.read(id)).csrf,
      login_hint: 'new@example.com',
    });
    return { browser, response };
  }

  it('runs the rounds of a prompt=create request as a registration', async () => {
    app = await buildApp({ request: { prompt: 'create' } });
    await answerIdentifier(PASSWORD_ROUND);

    expect(engine.advance).toHaveBeenCalledWith(
      null,
      expect.objectContaining({ step: IDENTIFIER }),
      expect.objectContaining({ flow: 'register' })
    );
  });

  it('runs the rounds of any other request as a sign-in', async () => {
    await answerIdentifier(PASSWORD_ROUND);

    expect(engine.advance.mock.calls[0]?.[2]).not.toHaveProperty('flow');
  });

  it('finishes for the new account with no session and no sign-in recorded', async () => {
    app = await buildApp({ request: { prompt: 'create' } });
    const { browser, response } = await answerIdentifier(REGISTERED_ROUND);

    expect(response.statusCode, response.body).toBe(200);
    expect(finishAuthorization).toHaveBeenCalledOnce();
    expect(finishAuthorization.mock.calls[0]?.[3]).toMatchObject({
      transaction: { userId: 'user-new', amr: [], registered: true },
    });
    // No browser session, no last-login stamp, no `user.signed_in`.
    expect(browser.cookies.has(SESSION_COOKIE_NAME)).toBe(false);
    expect(updateLastLogin).not.toHaveBeenCalled();
    expect(eventTypes()).not.toContain(
      'urn:qauth:event:user.signed_in:v1-rc.0'
    );
  });

  it('ends the interaction as an expired one when registration closed since it started', async () => {
    app = await buildApp({ request: { prompt: 'create' } });
    const { response } = await answerIdentifier({
      kind: 'refused',
      reason: 'request_refused',
      code: REGISTRATION_NOT_ALLOWED,
      transaction: PASSWORD_ROUND.transaction,
    });

    expect(response.statusCode).toBe(410);
    expect(finishAuthorization).not.toHaveBeenCalled();
  });
});

describe('the switch between a sign-in and a registration (#1079)', () => {
  const REGISTER = stepUrn('register');
  const SIGN_IN = stepUrn('sign_in');

  it('lets the engine switch on an authorization request’s rounds, and hands it an offered marker', async () => {
    await app.close();
    app = await buildApp({
      step: { name: IDENTIFIER, params: {}, alternatives: [REGISTER] },
    });
    engine.advance.mockResolvedValueOnce(PASSWORD_ROUND);
    const browser = new Browser();
    const id = await browser.start();
    const response = await browser.send(id, 'answer', {
      type: REGISTER,
      csrf: (await browser.read(id)).csrf,
    });

    expect(response.statusCode, response.body).toBe(200);
    expect(engine.advance).toHaveBeenCalledWith(
      null,
      expect.objectContaining({ step: REGISTER }),
      expect.objectContaining({ switchFlows: true })
    );
    expect(engine.advance.mock.calls[0]?.[2]).not.toHaveProperty('flow');
  });

  it.each([
    ['register', REGISTER],
    ['sign_in', SIGN_IN],
  ])(
    'refuses a %s answer its step did not offer with 400, before the engine',
    async (_, type) => {
      const browser = new Browser();
      const id = await browser.start();
      const response = await browser.send(id, 'answer', {
        type,
        csrf: (await browser.read(id)).csrf,
      });

      expect(response.statusCode).toBe(400);
      expect(response.json()).toMatchObject({ code: 'invalid_answer' });
      expect(engine.advance).not.toHaveBeenCalled();
    }
  );

  it('answers the engine’s refusal of a marker the gate no longer allows with the same 400', async () => {
    await app.close();
    app = await buildApp({
      step: { name: IDENTIFIER, params: {}, alternatives: [REGISTER] },
    });
    engine.advance.mockResolvedValueOnce({
      kind: 'refused',
      reason: 'invalid_answer',
      transaction: PASSWORD_ROUND.transaction,
    });
    const browser = new Browser();
    const id = await browser.start();
    const response = await browser.send(id, 'answer', {
      type: REGISTER,
      csrf: (await browser.read(id)).csrf,
    });

    expect(response.statusCode).toBe(400);
    expect(response.json()).toMatchObject({ code: 'invalid_answer' });
    expect(finishAuthorization).not.toHaveBeenCalled();
  });
});

describe('the rate limits (#616)', () => {
  beforeEach(async () => {
    await app.close();
    app = await buildApp({ rateLimit: true });
  });

  it('counts an answer with a credential against the sign-in form budget, and any other apart', async () => {
    const browser = new Browser();
    const id = await browser.start();
    // A wrong CSRF value is refused after the limit has counted the answer.
    const identifier = {
      type: IDENTIFIER,
      csrf: 'x',
      login_hint: 'alice@example.com',
    };
    for (let n = 0; n < 6; n += 1) {
      expect((await browser.send(id, 'answer', identifier)).statusCode).toBe(
        403
      );
    }
    for (let n = 0; n < 5; n += 1) {
      const guess = await browser.send(id, 'answer', {
        type: PASSWORD,
        csrf: 'x',
        password: 'guess',
      });
      expect(guess.statusCode).toBe(403);
    }
    const sixth = await browser.send(
      id,
      'answer',
      `type=${encodeURIComponent(PASSWORD)}&csrf=x&password=guess`
    );
    expect(sixth.statusCode).toBe(429);
    expect((await browser.send(id, 'answer', identifier)).statusCode).toBe(403);
    expect(engine.advance).not.toHaveBeenCalled();
  });

  it('counts an answer with a new password in a budget of its own', async () => {
    const browser = new Browser();
    const id = await browser.start();
    const answer = {
      type: 'x',
      csrf: 'x',
      new_password: 'correct horse battery staple',
    };
    for (let n = 0; n < NEW_PASSWORD_LIMIT; n += 1) {
      expect((await browser.send(id, 'answer', answer)).statusCode).toBe(403);
    }
    expect((await browser.send(id, 'answer', answer)).statusCode).toBe(429);
    const other = {
      type: IDENTIFIER,
      csrf: 'x',
      login_hint: 'alice@example.com',
    };
    expect((await browser.send(id, 'answer', other)).statusCode).toBe(403);
  });

  it('counts no post of another origin against the address, and refuses them past a count of their own', async () => {
    const browser = new Browser();
    const id = await browser.start();
    const answer = { type: 'x', csrf: 'x', password: 'guess' };
    const foreign = { origin: 'https://evil.example' };
    const statuses: number[] = [];
    for (let n = 0; n < 100 && statuses.at(-1) !== 429; n += 1) {
      statuses.push(
        (await browser.send(id, 'answer', answer, foreign)).statusCode
      );
    }
    expect(statuses.length).toBeGreaterThan(5);
    expect(new Set(statuses.slice(0, -1))).toEqual(new Set([403]));
    expect(statuses.at(-1)).toBe(429);

    // The person's own answers have their whole budget: refused for the CSRF
    // value alone, five times, then counted out.
    for (let n = 0; n < 5; n += 1) {
      expect((await browser.send(id, 'answer', answer)).statusCode).toBe(403);
    }
    expect((await browser.send(id, 'answer', answer)).statusCode).toBe(429);
  });

  it('counts every post of an address before its body is read', async () => {
    const unread = (path: string) =>
      app.inject({
        method: 'POST',
        url: `/interaction/v1-rc.0/${'A'.repeat(43)}/${path}`,
        headers: {
          host: 'localhost',
          origin: ORIGIN,
          'content-type': 'application/json',
        },
        payload: '[',
      });
    const statuses: number[] = [];
    for (let n = 0; n < 1_300 && statuses.at(-1) !== 429; n += 1) {
      statuses.push(
        (await unread(['answer', 'cancel', 'locale'][n % 3] as string))
          .statusCode
      );
    }
    expect(statuses.length).toBeGreaterThan(60);
    expect(new Set(statuses.slice(0, -1))).toEqual(new Set([400]));
    expect(statuses.at(-1)).toBe(429);
  });

  it('sends a form post past the sign-in form budget back to its page, whose read shows the wait (#1369)', async () => {
    const browser = new Browser();
    const id = await browser.start();
    engine.advance.mockResolvedValue(PASSWORD_ROUND);
    // The identifier, which carries no credential, leads to the password step.
    const identifier = await browser.send(
      id,
      'answer',
      `type=${encodeURIComponent(IDENTIFIER)}&csrf=${(await browser.read(id)).csrf}&login_hint=alice%40example.com`
    );
    expect(identifier.statusCode, identifier.body).toBe(303);
    // Five answers that carry a credential pass the limit, each a new state.
    for (let n = 0; n < 5; n += 1) {
      const { csrf } = await browser.read(id);
      const answered = await browser.send(
        id,
        'answer',
        `type=${encodeURIComponent(PASSWORD)}&csrf=${csrf}&password=guess`
      );
      expect(answered.statusCode, answered.body).toBe(303);
    }
    const { csrf } = await browser.read(id);
    const sixth = await browser.send(
      id,
      'answer',
      `type=${encodeURIComponent(PASSWORD)}&csrf=${csrf}&password=guess`
    );
    expect(sixth.statusCode, sixth.body).toBe(303);
    expect(sixth.headers.location).toBe(
      `${ORIGIN}${CEREMONY_PAGE_PREFIX}${id}`
    );
    expect(engine.advance).toHaveBeenCalledTimes(6);
    const shown = (await read(id)).json() as {
      notice?: string;
      retryAfter?: number;
    };
    expect(shown).toMatchObject({ step: PASSWORD, csrf, notice: 'throttled' });
    expect(shown.retryAfter).toBeGreaterThanOrEqual(1);
    expect(shown.retryAfter).toBeLessThanOrEqual(900);

    // A post the flow cookie does not prove keeps nothing: the problem
    // document, as before, and nothing on the person's page.
    const stranger = await new Browser().send(
      id,
      'answer',
      `type=${encodeURIComponent(PASSWORD)}&csrf=${csrf}&password=guess`
    );
    expect(stranger.statusCode).toBe(429);
    expect(stranger.headers['retry-after']).toBeDefined();
    expect(stranger.json()).toMatchObject({ code: 'too_many_requests' });
    expect((await read(id)).json()).not.toHaveProperty('notice');

    // Nor does a post of another origin that carries the person's cookie, as
    // a same-site page's would: it is refused before any count.
    const foreignHeaders: Record<string, string>[] = [
      { 'sec-fetch-site': 'same-site' },
      { origin: 'https://evil.example' },
      {},
    ];
    for (const headers of foreignHeaders) {
      const foreign = await browser.send(
        id,
        'answer',
        `type=${encodeURIComponent(PASSWORD)}&csrf=${csrf}&password=guess`,
        headers
      );
      expect(foreign.statusCode, JSON.stringify(headers)).toBe(403);
      expect((await read(id)).json()).not.toHaveProperty('notice');
    }
  });

  /** A step read from `remoteAddress`, as the ceremony app's server or any caller makes it. */
  const read = (id: string, remoteAddress = '127.0.0.1') =>
    app.inject({
      method: 'GET',
      url: `${INTERACTION_API_PREFIX}/${id}`,
      remoteAddress,
    });
  /** A well-formed interaction id no interaction has. */
  const randomId = () => randomBytes(32).toString('base64url');

  it('counts an unlisted caller per address, so random well-formed ids reach 429 (#982)', async () => {
    const id = await new Browser().start();
    for (let n = 0; n < 60; n += 1)
      expect((await read(randomId())).statusCode).toBe(410);
    expect((await read(randomId())).statusCode).toBe(429);
    // The address's one bucket: a real interaction too, and a listed peer's
    // or another address's reads are apart.
    expect((await read(id)).statusCode).toBe(429);
    expect((await read(id, '203.0.113.9')).statusCode).toBe(200);
    expect((await read(id, '198.51.100.7')).statusCode).toBe(200);
  });

  it("counts a listed peer's reads per interaction, each under the peer cap (#982)", async () => {
    const first = await new Browser().start();
    const second = await new Browser().start();
    for (let n = 0; n < 3; n += 1) {
      expect((await read(first, '198.51.100.7')).statusCode).toBe(200);
    }
    expect((await read(first, '198.51.100.7')).statusCode).toBe(429);
    expect((await read(second, '198.51.100.7')).statusCode).toBe(200);
    // No address bucket: more reads than the address budget, each of its own
    // interaction, are never refused.
    for (let n = 0; n < 61; n += 1) {
      const unknown = await read(randomId(), '::ffff:198.51.100.7');
      expect(unknown.statusCode).toBe(410);
      expect(unknown.headers['x-ratelimit-remaining']).toBe('2');
    }
    // The unlisted address's budget is untouched.
    expect((await read(first)).statusCode).toBe(200);
  });

  it('counts a listed peer per address for a junk id (#982)', async () => {
    for (let n = 0; n < 60; n += 1) {
      expect((await read('junk', '198.51.100.7')).statusCode).not.toBe(429);
    }
    expect((await read('junk', '198.51.100.7')).statusCode).toBe(429);
  });
});

describe('the personal read (#616)', () => {
  it('answers the owner, from the realm origin or with no origin header, and never another origin', async () => {
    const browser = new Browser();
    const id = await browser.start();
    const url = `${INTERACTION_API_PREFIX}/${id}/personal`;
    for (const headers of [
      {},
      { 'sec-fetch-site': 'same-origin' },
      { origin: ORIGIN },
    ]) {
      const response = await app.inject({
        method: 'GET',
        url,
        headers: { ...browser.cookie, ...headers },
      });
      expect(response.statusCode).toBe(200);
      expect(response.headers['cache-control']).toBe('no-store');
      // The identifier step's personal data: its prefill, none here (#628).
      expect(response.json()).toEqual({
        step: IDENTIFIER,
        data: { [IDENTIFIER]: {} },
      });
    }
    for (const headers of [
      { 'sec-fetch-site': 'cross-site' },
      { origin: SPA_ORIGIN },
    ]) {
      const response = await app.inject({
        method: 'GET',
        url,
        headers: { ...browser.cookie, ...headers },
      });
      expect(response.statusCode).toBe(403);
    }
  });
});

describe('no CORS (#616)', () => {
  it('sends no Access-Control header on any answer, nor a preflight, even to an origin CORS_ORIGIN lists', async () => {
    const browser = new Browser();
    const id = await browser.start();
    const { csrf } = await browser.read(id);
    const base = `${INTERACTION_API_PREFIX}/${id}`;
    const responses = [
      await app.inject({
        method: 'GET',
        url: base,
        headers: { origin: SPA_ORIGIN },
      }),
      await app.inject({
        method: 'GET',
        url: `${base}/personal`,
        headers: { ...browser.cookie, origin: SPA_ORIGIN },
      }),
      await browser.send(id, 'answer', { csrf }, { origin: SPA_ORIGIN }),
      await browser.send(id, 'cancel', { csrf }, { origin: SPA_ORIGIN }),
      await browser.send(
        id,
        'locale',
        { csrf, locale: 'de' },
        { origin: SPA_ORIGIN }
      ),
      // A refusal and an unknown interaction too.
      await app.inject({
        method: 'GET',
        url: `${INTERACTION_API_PREFIX}/x`,
        headers: { origin: SPA_ORIGIN },
      }),
    ];
    for (const path of [
      base,
      `${base}/personal`,
      `${base}/answer`,
      `${base}/cancel`,
      `${base}/locale`,
    ]) {
      responses.push(
        await app.inject({
          method: 'OPTIONS',
          url: path,
          headers: {
            origin: SPA_ORIGIN,
            'access-control-request-method': 'POST',
          },
        })
      );
    }
    for (const response of responses) {
      expect(
        corsHeaders(response),
        `${response.statusCode} ${response.body}`
      ).toEqual([]);
    }
    // The control: the same origin gets CORS on a route of another surface.
    const control = await app.inject({
      method: 'GET',
      url: '/api-route',
      headers: { origin: SPA_ORIGIN },
    });
    expect(control.headers['access-control-allow-origin']).toBe(SPA_ORIGIN);
  });
});

describe('the parts (#616)', () => {
  it('keys a step read per interaction only from a listed peer and for a well-formed id (#982)', () => {
    const peers = createPeerAddressList(['198.51.100.7', '2001:db8:1:2::/64']);
    const id = randomBytes(32).toString('base64url');
    const request = (interactionId: string, ip: string) =>
      ({
        params: { interactionId },
        ip,
        realm: { id: REALM.id },
      }) as unknown as FastifyRequest;
    const perInteraction = `${REALM.id}:interaction:${interactionIdHash(id)}`;

    expect(
      interactionReadRateLimitKey(request(id, '198.51.100.7'), peers)
    ).toBe(perInteraction);
    expect(
      interactionReadRateLimitKey(request(id, '2001:db8:1:2::9'), peers)
    ).toBe(perInteraction);
    expect(readsPerInteraction(request(id, '198.51.100.7'), peers)).toBe(true);

    expect(interactionReadRateLimitKey(request(id, '203.0.113.9'), peers)).toBe(
      `${REALM.id}:203.0.113.9`
    );
    expect(
      interactionReadRateLimitKey(request('junk', '198.51.100.7'), peers)
    ).toBe(`${REALM.id}:198.51.100.7`);
    expect(readsPerInteraction(request('junk', '198.51.100.7'), peers)).toBe(
      false
    );
    // With no peer listed, as by default, every read counts per address.
    expect(
      interactionReadRateLimitKey(
        request(id, '198.51.100.7'),
        createPeerAddressList([])
      )
    ).toBe(`${REALM.id}:198.51.100.7`);
  });

  it('tells an answer that carries a credential, as JSON or as a form post', () => {
    for (const name of [
      'password',
      'otp',
      'recovery_code',
      'webauthn_response',
      'user_code',
    ]) {
      expect(
        carriesCredential({ type: 'x', csrf: 'y', [name]: 'z' }),
        name
      ).toBe(true);
      expect(carriesCredential(parseAnswerForm(`type=x&${name}=z`)), name).toBe(
        true
      );
    }
    expect(
      carriesCredential({
        type: 'x',
        csrf: 'y',
        login_hint: 'alice@example.com',
      })
    ).toBe(false);
    expect(carriesCredential(parseAnswerForm('type=x&decision=allow'))).toBe(
      false
    );
    for (const body of [undefined, null, 'password', 42])
      expect(carriesCredential(body)).toBe(false);
    // An inherited member is no member of the body.
    expect(carriesCredential(Object.create({ password: 'z' }))).toBe(false);
  });

  it('reads a form post as a null-prototype object of strings', () => {
    const fields = parseAnswerForm('a=1&b=two+words&c=%C3%A9');
    expect(Object.getPrototypeOf(fields)).toBeNull();
    expect({ ...fields }).toEqual({ a: '1', b: 'two words', c: 'é' });
  });

  it.each([
    ['a repeated member', 'a=1&a=2'],
    ['a repeated member, empty', 'a=&a='],
    [
      'too many members',
      Array.from({ length: 73 }, (_, i) => `f${i}=1`).join('&'),
    ],
    ['a name too long', `${'n'.repeat(73)}=1`],
  ])('refuses %s', (_label, text) => {
    expect(() => parseAnswerForm(text)).toThrow(
      expect.objectContaining({ statusCode: 400 })
    );
  });

  it('takes a profile answer with a value for each of a schema’s 64 fields (#1506)', () => {
    const name = (i: number) =>
      `values.${'n'.repeat(62)}${String(i).padStart(2, '0')}`;
    const text = [
      'type=x',
      'csrf=y',
      ...Array.from({ length: 64 }, (_, i) => `${name(i)}=v${i}`),
    ].join('&');
    expect(Object.keys(parseAnswerForm(text))).toHaveLength(66);
  });

  it('bounds a body at 16 KiB, and at 64 KiB only for the registrations and the profile', () => {
    expect(() =>
      checkAnswerBodySize({ type: IDENTIFIER }, ANSWER_BODY_LIMIT)
    ).not.toThrow();
    expect(() =>
      checkAnswerBodySize({ type: IDENTIFIER }, ANSWER_BODY_LIMIT + 1)
    ).toThrow();
    for (const step of [
      'webauthn_create',
      'admin_enrolment',
      'profile',
    ] as const) {
      expect(() =>
        checkAnswerBodySize({ type: stepUrn(step) }, ANSWER_BODY_LIMIT + 1)
      ).not.toThrow();
      expect(() =>
        checkAnswerBodySize(
          { type: stepUrn(step) },
          WEBAUTHN_CREATE_BODY_LIMIT + 1
        )
      ).toThrow();
    }
  });

  it('takes the realm origin from the issuer, never from the request', () => {
    const realm = { issuer: 'https://auth.example.com/tenant' };
    expect(comesFromRealmOrigin({ origin: ORIGIN }, realm, 'required')).toBe(
      true
    );
    expect(
      comesFromRealmOrigin({ origin: `${ORIGIN}/tenant` }, realm, 'required')
    ).toBe(false);
    expect(
      comesFromRealmOrigin(
        { host: 'evil.example', origin: 'https://evil.example' },
        realm,
        'required'
      )
    ).toBe(false);
    expect(comesFromRealmOrigin({}, realm, 'required')).toBe(false);
    expect(comesFromRealmOrigin({}, realm, 'unless_absent')).toBe(true);
    // Sec-Fetch-Site decides an answer when the browser sent it.
    const sameOriginNull = { 'sec-fetch-site': 'same-origin', origin: 'null' };
    expect(comesFromRealmOrigin(sameOriginNull, realm, 'required')).toBe(true);
    expect(
      comesFromRealmOrigin(
        { 'sec-fetch-site': 'same-site', origin: ORIGIN },
        realm,
        'required'
      )
    ).toBe(false);
    expect(comesFromRealmOrigin({ origin: 'null' }, realm, 'required')).toBe(
      false
    );
    // The read refuses any header that names another origin.
    expect(comesFromRealmOrigin(sameOriginNull, realm, 'unless_absent')).toBe(
      false
    );
    expect(
      comesFromRealmOrigin(
        { 'sec-fetch-site': 'cross-site' },
        realm,
        'unless_absent'
      )
    ).toBe(false);
  });
});

describe('the user switch (#619)', () => {
  const ADD_ACCOUNT = stepUrn('add_account');

  /** A browser signed in as USER_ID, whose request asks for the sign-in again (#964). */
  async function signInAgain(): Promise<{ readonly sid: string }> {
    await app.close();
    const sid = '55555555-5555-4555-8555-555555555555';
    app = await buildApp({ carriedSession: { userId: USER_ID, sid } });
    await sessions.signIn({ realmId: REALM.id, userId: USER_ID, sid });
    return { sid };
  }

  /** Answer the identifier: the password step, the transaction holding it. */
  async function toPassword(browser: Browser, id: string): Promise<string> {
    engine.advance.mockResolvedValueOnce({
      ...PASSWORD_ROUND,
      offer: { current: { step: 'password', params: {} }, alternatives: [] },
    });
    const { csrf } = await browser.read(id);
    const answered = await browser.send(id, 'answer', {
      type: IDENTIFIER,
      csrf,
      login_hint: 'alice@example.com',
    });
    expect(answered.statusCode, answered.body).toBe(200);
    return (await browser.read(id)).csrf;
  }

  async function alternativesOf(id: string): Promise<string[]> {
    const response = await app.inject({
      method: 'GET',
      url: `${INTERACTION_API_PREFIX}/${id}`,
    });
    return (response.json() as { alternatives: string[] }).alternatives;
  }

  function liveSession(sid: string): boolean {
    return sessions.service.sessions.has(sid);
  }

  describe('what the steps offer', () => {
    it('offers nothing beside the identifier step, and "Not you?" beside the password after it', async () => {
      const browser = new Browser();
      const id = await browser.start();
      expect(await alternativesOf(id)).toEqual([]);
      await toPassword(browser, id);
      expect(await alternativesOf(id)).toEqual([IDENTIFIER]);
    });

    it('offers "Use another account" beside a sign-in asked for again, from its identifier step on', async () => {
      await signInAgain();
      const browser = new Browser();
      const id = await browser.start();
      expect(await alternativesOf(id)).toEqual([ADD_ACCOUNT]);
      await toPassword(browser, id);
      expect(await alternativesOf(id)).toEqual([IDENTIFIER, ADD_ACCOUNT]);
    });
  });

  describe('the checks before a switch', () => {
    it('refuses one from another origin with the generic 403 before reading the interaction', async () => {
      const { sid } = await signInAgain();
      const browser = new Browser();
      const id = await browser.start();
      const csrf = await toPassword(browser, id);
      const response = await browser.send(
        id,
        'answer',
        { type: IDENTIFIER, csrf },
        { 'sec-fetch-site': 'cross-site' }
      );
      expect(response.statusCode).toBe(403);
      expect(liveSession(sid)).toBe(true);
      expect(switchedSignInStep).not.toHaveBeenCalled();
    });

    it('refuses a wrong CSRF value with the generic 403, audited, and nothing ends', async () => {
      const { sid } = await signInAgain();
      const browser = new Browser();
      const id = await browser.start();
      const csrf = await toPassword(browser, id);
      vi.mocked(emitUserEvent).mockClear();

      const response = await browser.send(id, 'answer', {
        type: IDENTIFIER,
        csrf: 'A'.repeat(43),
      });

      expect(response.statusCode).toBe(403);
      expect(response.json()).toMatchObject({ code: 'forbidden' });
      expect(eventTypes()).toEqual([
        'urn:qauth:event:request.csrf_rejected:v1-rc.0',
      ]);
      expect(liveSession(sid)).toBe(true);
      expect(switchedSignInStep).not.toHaveBeenCalled();
      expect((await browser.read(id)).csrf).toBe(csrf);
    });

    it('refuses a switch the step does not offer with 400 invalid_answer, and nothing changes', async () => {
      const browser = new Browser();
      const id = await browser.start();
      const csrf = await toPassword(browser, id);
      vi.mocked(emitUserEvent).mockClear();

      const response = await browser.send(id, 'answer', {
        type: ADD_ACCOUNT,
        csrf,
      });

      expect(response.statusCode).toBe(400);
      expect(response.json()).toMatchObject({ code: 'invalid_answer' });
      expect(eventTypes()).toEqual([]);
      expect(switchedSignInStep).not.toHaveBeenCalled();
      expect((await browser.read(id)).csrf).toBe(csrf);
    });

    it('refuses a switch that carries another member with 400 invalid_answer', async () => {
      const { sid } = await signInAgain();
      const browser = new Browser();
      const id = await browser.start();
      const csrf = await toPassword(browser, id);
      const response = await browser.send(id, 'answer', {
        type: IDENTIFIER,
        csrf,
        password: 'correct horse',
      });
      expect(response.statusCode).toBe(400);
      expect(liveSession(sid)).toBe(true);
      expect((await browser.read(id)).csrf).toBe(csrf);
    });

    it('answers an identifier at the identifier step as the engine’s, not as a switch', async () => {
      await signInAgain();
      engine.advance.mockResolvedValueOnce(PASSWORD_ROUND);
      const browser = new Browser();
      const id = await browser.start();
      const { csrf } = await browser.read(id);
      const response = await browser.send(id, 'answer', {
        type: IDENTIFIER,
        csrf,
        login_hint: 'alice@example.com',
      });
      expect(response.statusCode, response.body).toBe(200);
      expect(response.json()).toMatchObject({ result: 'step' });
      expect(engine.advance).toHaveBeenCalledTimes(1);
      expect(switchedSignInStep).not.toHaveBeenCalled();
    });
  });

  describe('the switch', () => {
    it('"Not you?" by form post signs out the account shown and sends the browser to the new interaction’s page', async () => {
      const { sid } = await signInAgain();
      const browser = new Browser();
      const id = await browser.start();
      const csrf = await toPassword(browser, id);

      // A form with no JavaScript carries no login_hint.
      const response = await browser.send(
        id,
        'answer',
        `type=${encodeURIComponent(IDENTIFIER)}&csrf=${csrf}`
      );

      expect(response.statusCode, response.body).toBe(303);
      const location = String(response.headers.location);
      expect(location.startsWith(`${ORIGIN}${CEREMONY_PAGE_PREFIX}`)).toBe(
        true
      );
      const next = location.slice(`${ORIGIN}${CEREMONY_PAGE_PREFIX}`.length);
      expect(next).not.toBe(id);
      expect(liveSession(sid)).toBe(false);
      expect(eventTypes()).toContain(
        'urn:qauth:event:interaction.cancelled:v1-rc.0'
      );
      // The old interaction is gone; the new one starts where the request does.
      const old = await app.inject({
        method: 'GET',
        url: `${INTERACTION_API_PREFIX}/${id}`,
      });
      expect(old.statusCode).toBe(410);
      const read = await app.inject({
        method: 'GET',
        url: `${INTERACTION_API_PREFIX}/${next}`,
      });
      expect(read.json()).toMatchObject({
        step: IDENTIFIER,
        alternatives: SWITCHED_STEP.alternatives,
      });
      expect(switchedSignInStep).toHaveBeenCalledWith(
        expect.anything(),
        expect.anything(),
        expect.anything(),
        expect.objectContaining({ client_id: AUTHORIZE_REQUEST.client_id }),
        undefined
      );
      // No prefill and no session carried in: its personal data is empty.
      const personal = await app.inject({
        method: 'GET',
        url: `${INTERACTION_API_PREFIX}/${next}/personal`,
        headers: { ...browser.cookie, 'sec-fetch-site': 'same-origin' },
      });
      expect(personal.statusCode, personal.body).toBe(200);
      expect(personal.json()).toMatchObject({ data: {} });
    });

    it('"Not you?" as JSON gets the redirect, a login_hint ignored', async () => {
      const browser = new Browser();
      const id = await browser.start();
      const csrf = await toPassword(browser, id);
      const response = await browser.send(id, 'answer', {
        type: IDENTIFIER,
        csrf,
        login_hint: 'mallory@example.com',
      });
      expect(response.statusCode, response.body).toBe(200);
      const body = response.json();
      expect(body).toEqual({
        result: 'redirect',
        location: expect.any(String),
      });
      // The new interaction's page on the realm origin, compared as text.
      const page = `${ORIGIN}${CEREMONY_PAGE_PREFIX}`;
      expect(body.location.startsWith(page), body.location).toBe(true);
      expect(body.location.slice(page.length)).toMatch(/^[A-Za-z0-9_-]+$/);
    });

    it('"Not you?" beside a consent signs out its user; "Use another account" there ends no session', async () => {
      const sid = '55555555-5555-4555-8555-555555555555';
      for (const [via, ends] of [
        [IDENTIFIER, true],
        [ADD_ACCOUNT, false],
      ] as const) {
        await app.close();
        app = await buildApp({
          step: {
            name: CONSENT_STEP,
            params: {
              scopes: [
                {
                  scope: 'openid',
                  text: 'Verify your identity',
                  sensitive: false,
                  dangerous: false,
                },
              ],
              resources: [],
              remember_default: true,
            },
            alternatives: [],
          },
          client: {
            kind: 'admin_registered',
            verifiedDomain: {
              host: 'notes.example.com',
              registrableDomain: 'example.com',
              sharedHosting: false,
            },
            redirect: { target: 'host', host: 'notes.example.com' },
            declaredName: 'Notes',
            newClient: false,
          },
          carriedSession: { userId: USER_ID, sid },
          transaction: { userId: USER_ID, sid },
        });
        await sessions.signIn({ realmId: REALM.id, userId: USER_ID, sid });
        const browser = new Browser();
        const id = await browser.start();
        expect(await alternativesOf(id)).toEqual([IDENTIFIER, ADD_ACCOUNT]);
        const { csrf } = await browser.read(id);

        const response = await browser.send(
          id,
          'answer',
          `type=${encodeURIComponent(via)}&csrf=${csrf}`
        );

        // The new interaction's page is on the realm origin: a 303, not the leave page.
        expect(response.statusCode, response.body).toBe(303);
        expect(
          String(response.headers.location).startsWith(
            `${ORIGIN}${CEREMONY_PAGE_PREFIX}`
          )
        ).toBe(true);
        expect(liveSession(sid), via).toBe(!ends);
        expect(finishConsent).not.toHaveBeenCalled();
      }
    });

    it('"Use another account" ends no session', async () => {
      const { sid } = await signInAgain();
      const browser = new Browser();
      const id = await browser.start();
      const { csrf } = await browser.read(id);

      const response = await browser.send(id, 'answer', {
        type: ADD_ACCOUNT,
        csrf,
      });

      expect(response.statusCode, response.body).toBe(200);
      expect(response.json()).toMatchObject({ result: 'redirect' });
      expect(liveSession(sid)).toBe(true);
      expect(sessions.service.revoke).not.toHaveBeenCalled();
    });
  });
});

describe('the account chooser (prompt=select_account, #657)', () => {
  const SELECT_ACCOUNT = stepUrn('select_account');
  const ALICE = { userId: USER_ID, identifier: 'alice@example.com' };
  const BOB = {
    userId: '77777777-7777-4777-8777-777777777777',
    identifier: 'bob@work.example',
  };

  beforeEach(async () => {
    await app.close();
    app = await buildApp({ chooser: true });
  });

  interface ChosenAccount {
    readonly account: string;
    readonly identifier: string;
    readonly current: boolean;
  }

  /**
   * A browser signed in to `accounts`, the first the one it acts as, at the
   * chooser: the interaction, its CSRF value and the sessions, in order.
   */
  async function atChooser(
    accounts: readonly {
      readonly userId: string;
      readonly identifier: string;
    }[]
  ): Promise<{ browser: Browser; id: string; csrf: string; sids: string[] }> {
    const sids: string[] = [];
    for (const account of accounts) {
      const { session } = await sessions.signIn({
        realmId: REALM.id,
        userId: account.userId,
        side: { identifier: account.identifier },
      });
      sids.push(session.sid);
    }
    const browser = new Browser();
    const cookie = await browserSessionsCookie(app, REALM.id, sids);
    const eq = cookie.indexOf('=');
    browser.cookies.set(cookie.slice(0, eq), cookie.slice(eq + 1));
    const id = await browser.start();
    const { csrf, step } = await browser.read(id);
    expect(step).toBe(SELECT_ACCOUNT);
    return { browser, id, csrf, sids };
  }

  /** The personal-data read: the list, with the flow cookie. */
  async function personalOf(
    browser: Browser,
    id: string
  ): Promise<LightMyRequestResponse> {
    return app.inject({
      method: 'GET',
      url: `${INTERACTION_API_PREFIX}/${id}/personal`,
      headers: { ...browser.cookie, 'sec-fetch-site': 'same-origin' },
    });
  }

  async function listOf(
    browser: Browser,
    id: string
  ): Promise<ChosenAccount[]> {
    const response = await personalOf(browser, id);
    expect(response.statusCode, response.body).toBe(200);
    const body = response.json() as {
      step: string;
      data: Record<string, { accounts: ChosenAccount[] }>;
    };
    expect(body.step).toBe(SELECT_ACCOUNT);
    return body.data[SELECT_ACCOUNT]?.accounts ?? [];
  }

  /** The browser's session cookie as the server reads it. */
  async function sessionCookieOf(browser: Browser) {
    return readSessionCookie(
      app,
      REALM.id,
      browser.cookies.get(SESSION_COOKIE_NAME)
    );
  }

  describe('the step and its list', () => {
    it('shows the chooser for one account, offering "Use another account"', async () => {
      const { browser, id } = await atChooser([ALICE]);

      const step = await app.inject({
        method: 'GET',
        url: `${INTERACTION_API_PREFIX}/${id}`,
      });
      expect(step.json()).toMatchObject({
        step: SELECT_ACCOUNT,
        params: {},
        alternatives: [IDENTIFIER],
      });
      expect(await listOf(browser, id)).toEqual([
        {
          account: expect.stringMatching(/^[A-Za-z0-9_-]{43}$/),
          identifier: ALICE.identifier,
          current: true,
        },
      ]);
    });

    it('shows every account for several, the one the browser acts as first', async () => {
      const { browser, id } = await atChooser([BOB, ALICE]);

      const list = await listOf(browser, id);

      expect(
        list.map(({ identifier, current }) => ({ identifier, current }))
      ).toEqual([
        { identifier: BOB.identifier, current: true },
        { identifier: ALICE.identifier, current: false },
      ]);
      expect(new Set(list.map((entry) => entry.account)).size).toBe(2);
    });

    it('holds display data and opaque references only: no session id, token or cookie', async () => {
      const { browser, id, sids } = await atChooser([ALICE, BOB]);

      const response = await personalOf(browser, id);

      for (const sid of sids) expect(response.body).not.toContain(sid);
      for (const value of browser.cookies.values())
        expect(response.body).not.toContain(value);
      for (const entry of await listOf(browser, id)) {
        expect(Object.keys(entry).sort()).toEqual([
          'account',
          'current',
          'identifier',
        ]);
      }
      // The step read, which the id alone opens, shows none of it.
      const step = await app.inject({
        method: 'GET',
        url: `${INTERACTION_API_PREFIX}/${id}`,
      });
      expect(step.body).not.toContain(ALICE.identifier);
      expect(step.body).not.toContain(BOB.identifier);
    });

    it('needs the flow cookie: another browser, even one with the same session cookie, reads no list', async () => {
      const { browser, id } = await atChooser([ALICE, BOB]);
      const sessionOnly = new Browser();
      sessionOnly.cookies.set(
        SESSION_COOKIE_NAME,
        String(browser.cookies.get(SESSION_COOKIE_NAME))
      );

      for (const headers of [{}, sessionOnly.cookie]) {
        const response = await app.inject({
          method: 'GET',
          url: `${INTERACTION_API_PREFIX}/${id}/personal`,
          headers: { ...headers, 'sec-fetch-site': 'same-origin' },
        });
        expect(response.statusCode).not.toBe(200);
        expect(response.body).not.toContain(ALICE.identifier);
        expect(response.body).not.toContain(BOB.identifier);
      }
    });

    it('lists the accounts as the browser holds them at each read: one signed out since is gone, and with none left the read is refused', async () => {
      const { browser, id, sids } = await atChooser([ALICE, BOB]);
      const [alice] = await listOf(browser, id);
      const signOut = (sid: string | undefined) =>
        sessions.service.revoke({
          realmId: REALM.id,
          sid: sid ?? '',
          reason: 'sign_out',
          actor: { type: 'system' },
        });

      await signOut(sids[1]);
      // The same reference for the account left, and the one signed out is gone.
      expect(await listOf(browser, id)).toEqual([{ ...alice, current: true }]);

      await signOut(sids[0]);
      const response = await personalOf(browser, id);
      expect(response.statusCode).toBe(410);
      expect(response.body).not.toContain(ALICE.identifier);
      expect(response.body).not.toContain(BOB.identifier);
      // The read writes no cookie.
      expect(response.headers['set-cookie']).toBeUndefined();
    });

    it('shows each interaction its own references', async () => {
      const first = await atChooser([ALICE]);
      const again = new Browser();
      for (const [name, value] of first.browser.cookies) {
        if (name === SESSION_COOKIE_NAME) again.cookies.set(name, value);
      }
      const second = await again.start();

      const [one] = await listOf(first.browser, first.id);
      const [other] = await listOf(again, second);
      expect(other?.identifier).toBe(one?.identifier);
      expect(other?.account).not.toBe(one?.account);
    });
  });

  describe('a choice', () => {
    it('finishes for the chosen account, with no password and nobody signed in, and the browser acts as it', async () => {
      const { browser, id, csrf, sids } = await atChooser([ALICE, BOB]);
      const bob = (await listOf(browser, id))[1];

      const response = await browser.send(id, 'answer', {
        type: SELECT_ACCOUNT,
        csrf,
        account: bob?.account,
      });

      expect(response.statusCode, response.body).toBe(200);
      expect(response.json()).toMatchObject({ result: 'redirect' });
      expect(new URL(response.json().location).searchParams.get('code')).toBe(
        'c0de'
      );
      expect(engine.advance).not.toHaveBeenCalled();
      expect(finishAuthorization).toHaveBeenCalledOnce();
      expect(finishAuthorization.mock.calls[0]?.[3]).toMatchObject({
        request: {
          client_id: AUTHORIZE_REQUEST.client_id,
          prompt: 'select_account',
        },
        transaction: { userId: BOB.userId, sid: sids[1], amr: [] },
      });
      // Nobody signed in: no sign-in event, no last-login, no new session.
      expect(eventTypes()).not.toContain(
        'urn:qauth:event:user.signed_in:v1-rc.0'
      );
      expect(updateLastLogin).not.toHaveBeenCalled();
      expect(sessions.service.create).not.toHaveBeenCalled();
      expect(sessions.service.sessions.has(sids[0] ?? '')).toBe(true);
      // The browser acts as the account chosen, and keeps the other.
      expect(await sessionCookieOf(browser)).toMatchObject({
        sessionIds: expect.arrayContaining(sids),
        activeSessionId: sids[1],
      });
      expect(browser.cookies.has(FLOW_COOKIE)).toBe(false);
      const old = await app.inject({
        method: 'GET',
        url: `${INTERACTION_API_PREFIX}/${id}`,
      });
      expect(old.statusCode).toBe(410);
    });

    it('takes a form post with no JavaScript, as the page posts it', async () => {
      const { browser, id, csrf, sids } = await atChooser([ALICE]);
      const [alice] = await listOf(browser, id);

      const response = await browser.send(
        id,
        'answer',
        `type=${encodeURIComponent(SELECT_ACCOUNT)}&csrf=${csrf}&account=${alice?.account}`
      );

      const location = new URL(leavePageTarget(response));
      expect(location.searchParams.get('code')).toBe('c0de');
      expect(finishAuthorization.mock.calls[0]?.[3]).toMatchObject({
        transaction: { userId: ALICE.userId, sid: sids[0], amr: [] },
      });
    });

    it('refuses a choice without the CSRF value, and nothing is chosen', async () => {
      const { browser, id } = await atChooser([ALICE]);
      const [alice] = await listOf(browser, id);

      const response = await browser.send(id, 'answer', {
        type: SELECT_ACCOUNT,
        csrf: 'A'.repeat(43),
        account: alice?.account,
      });

      expect(response.statusCode).toBe(403);
      expect(finishAuthorization).not.toHaveBeenCalled();
    });

    it('shows the chooser again with account_unavailable for a reference it never listed, or a session id', async () => {
      const { browser, id, sids } = await atChooser([ALICE, BOB]);
      const before = await listOf(browser, id);

      for (const account of [randomBytes(32).toString('base64url'), sids[1]]) {
        const { csrf } = await browser.read(id);
        const response = await browser.send(id, 'answer', {
          type: SELECT_ACCOUNT,
          csrf,
          account,
        });
        expect(response.statusCode, response.body).toBe(200);
        expect(response.json()).toMatchObject({
          result: 'step',
          interaction: { step: SELECT_ACCOUNT, error: 'account_unavailable' },
        });
        // The same accounts, by the same references.
        expect(await listOf(browser, id)).toEqual(before);
      }
      expect(finishAuthorization).not.toHaveBeenCalled();
    });

    it('refuses an answer the step grammar does not read, and nothing is chosen', async () => {
      const { browser, id, csrf } = await atChooser([ALICE]);

      const response = await browser.send(id, 'answer', {
        type: SELECT_ACCOUNT,
        csrf,
        account: 'not a reference',
      });

      expect(response.statusCode).toBe(400);
      expect(finishAuthorization).not.toHaveBeenCalled();
    });

    it('shows the chooser again without an account signed out since it was listed', async () => {
      const { browser, id, csrf, sids } = await atChooser([ALICE, BOB]);
      const [, bob] = await listOf(browser, id);
      await sessions.service.revoke({
        realmId: REALM.id,
        sid: sids[1] ?? '',
        reason: 'sign_out',
        actor: { type: 'system' },
      });

      const response = await browser.send(id, 'answer', {
        type: SELECT_ACCOUNT,
        csrf,
        account: bob?.account,
      });

      expect(response.json()).toMatchObject({
        result: 'step',
        interaction: { step: SELECT_ACCOUNT, error: 'account_unavailable' },
      });
      expect(
        (await listOf(browser, id)).map((entry) => entry.identifier)
      ).toEqual([ALICE.identifier]);
      expect(finishAuthorization).not.toHaveBeenCalled();
    });

    it('goes on to the sign-in when the account chosen was the last one, signed out since', async () => {
      const { browser, id, csrf, sids } = await atChooser([ALICE]);
      const [alice] = await listOf(browser, id);
      await sessions.service.revoke({
        realmId: REALM.id,
        sid: sids[0] ?? '',
        reason: 'sign_out',
        actor: { type: 'system' },
      });

      const response = await browser.send(id, 'answer', {
        type: SELECT_ACCOUNT,
        csrf,
        account: alice?.account,
      });

      expect(response.json()).toMatchObject({
        result: 'step',
        interaction: { step: IDENTIFIER },
      });
      expect(switchedSignInStep).toHaveBeenCalledOnce();
      const personal = await personalOf(browser, id);
      expect(personal.json()).toEqual({
        step: IDENTIFIER,
        data: { [IDENTIFIER]: {} },
      });
      expect(finishAuthorization).not.toHaveBeenCalled();
    });
  });

  describe('"Sign out of this account" (#658)', () => {
    it('ends that session alone, records the sign-out, and shows the chooser again with the accounts left', async () => {
      const { browser, id, csrf, sids } = await atChooser([ALICE, BOB]);
      const [alice, bob] = await listOf(browser, id);

      const response = await browser.send(id, 'answer', {
        type: SELECT_ACCOUNT,
        csrf,
        account: alice?.account,
        decision: 'sign_out',
      });

      expect(response.statusCode, response.body).toBe(200);
      const body = response.json() as {
        result: string;
        interaction: Record<string, unknown>;
      };
      expect(body).toMatchObject({
        result: 'step',
        interaction: { step: SELECT_ACCOUNT },
      });
      expect(body.interaction).not.toHaveProperty('error');
      expect(body.interaction['csrf']).not.toBe(csrf);
      // Bob's row stays, by the same reference, and is the account the browser acts as now.
      expect(await listOf(browser, id)).toEqual([{ ...bob, current: true }]);
      expect(sessions.service.revoke).toHaveBeenCalledOnce();
      expect(sessions.service.revoke).toHaveBeenCalledWith(
        expect.objectContaining({
          realmId: REALM.id,
          sid: sids[0],
          reason: 'sign_out',
          actor: { type: 'user', id: ALICE.userId },
        })
      );
      expect(await sessionCookieOf(browser)).toMatchObject({
        sessionIds: [sids[1]],
        activeSessionId: sids[1],
      });
      const signedOut = vi
        .mocked(emitUserEvent)
        .mock.calls.filter(
          ([, type]) => type === 'urn:qauth:event:user.signed_out:v1-rc.0'
        );
      expect(signedOut.map(([, , data, about]) => ({ data, about }))).toEqual([
        {
          data: { sid: sids[0] },
          about: expect.objectContaining({
            realmId: REALM.id,
            userId: ALICE.userId,
            actor: 'user',
          }),
        },
      ]);
      // The request goes on for nobody.
      expect(finishAuthorization).not.toHaveBeenCalled();
      expect(eventTypes()).not.toContain(
        'urn:qauth:event:user.signed_in:v1-rc.0'
      );
    });

    it('keeps the account the browser acts as when another is signed out', async () => {
      const { browser, id, csrf, sids } = await atChooser([ALICE, BOB]);
      const [alice, bob] = await listOf(browser, id);

      await browser.send(id, 'answer', {
        type: SELECT_ACCOUNT,
        csrf,
        account: bob?.account,
        decision: 'sign_out',
      });

      expect(await listOf(browser, id)).toEqual([alice]);
      expect(await sessionCookieOf(browser)).toMatchObject({
        sessionIds: [sids[0]],
        activeSessionId: sids[0],
      });
    });

    it('takes a form post, and leads back to the same page', async () => {
      const { browser, id, csrf } = await atChooser([ALICE, BOB]);
      const [alice] = await listOf(browser, id);

      const response = await browser.send(
        id,
        'answer',
        `type=${encodeURIComponent(SELECT_ACCOUNT)}&csrf=${csrf}&account=${alice?.account}&decision=sign_out`
      );

      expect(response.statusCode, response.body).toBe(303);
      expect(response.headers.location).toBe(
        `${ORIGIN}${CEREMONY_PAGE_PREFIX}${id}`
      );
      expect(
        (await listOf(browser, id)).map((entry) => entry.identifier)
      ).toEqual([BOB.identifier]);
    });

    it('goes on to the sign-in after the last account, in the same interaction', async () => {
      const { browser, id, csrf } = await atChooser([ALICE]);
      const [alice] = await listOf(browser, id);

      const response = await browser.send(id, 'answer', {
        type: SELECT_ACCOUNT,
        csrf,
        account: alice?.account,
        decision: 'sign_out',
      });

      expect(response.json()).toMatchObject({
        result: 'step',
        interaction: { step: IDENTIFIER },
      });
      expect(switchedSignInStep).toHaveBeenCalledOnce();
      expect(browser.cookies.has(SESSION_COOKIE_NAME)).toBe(false);
      const personal = await personalOf(browser, id);
      expect(personal.json()).toEqual({
        step: IDENTIFIER,
        data: { [IDENTIFIER]: {} },
      });
      expect(finishAuthorization).not.toHaveBeenCalled();
    });

    it('ends nothing for a reference it never listed, or a session id: account_unavailable, as a choice gets', async () => {
      const { browser, id, sids } = await atChooser([ALICE, BOB]);
      const before = await listOf(browser, id);

      for (const account of [randomBytes(32).toString('base64url'), sids[1]]) {
        const { csrf } = await browser.read(id);
        const response = await browser.send(id, 'answer', {
          type: SELECT_ACCOUNT,
          csrf,
          account,
          decision: 'sign_out',
        });
        expect(response.json()).toMatchObject({
          result: 'step',
          interaction: { step: SELECT_ACCOUNT, error: 'account_unavailable' },
        });
        expect(await listOf(browser, id)).toEqual(before);
      }
      expect(sessions.service.revoke).not.toHaveBeenCalled();
      expect(eventTypes()).not.toContain(
        'urn:qauth:event:user.signed_out:v1-rc.0'
      );
    });

    it('ends nothing without the CSRF value, from another origin or without the flow cookie', async () => {
      const { browser, id, csrf } = await atChooser([ALICE]);
      const [alice] = await listOf(browser, id);
      const body = {
        type: SELECT_ACCOUNT,
        csrf,
        account: alice?.account,
        decision: 'sign_out',
      };
      const sessionOnly = new Browser();
      sessionOnly.cookies.set(
        SESSION_COOKIE_NAME,
        String(browser.cookies.get(SESSION_COOKIE_NAME))
      );

      const refusals = [
        await browser.send(id, 'answer', { ...body, csrf: 'A'.repeat(43) }),
        await browser.send(id, 'answer', body, {
          'sec-fetch-site': 'cross-site',
        }),
        await sessionOnly.send(id, 'answer', body),
      ];

      expect(refusals.map((response) => response.statusCode)).toEqual([
        403, 403, 410,
      ]);
      expect(sessions.service.revoke).not.toHaveBeenCalled();
      expect(await listOf(browser, id)).toEqual([alice]);
    });

    it('fails, ends nothing and keeps the cookie when the session cannot be read, and works once it can', async () => {
      const { browser, id, csrf, sids } = await atChooser([ALICE]);
      const [alice] = await listOf(browser, id);
      const cookie = browser.cookies.get(SESSION_COOKIE_NAME);
      const body = {
        type: SELECT_ACCOUNT,
        csrf,
        account: alice?.account,
        decision: 'sign_out',
      };
      const get = defined(sessions.service.get.getMockImplementation());
      // The service answers a failed read as no session unless asked to throw it.
      sessions.service.get.mockImplementation(async (query) => {
        if (query.throwOnStoreError === true)
          throw new Error('database unavailable');
        return null;
      });

      const failed = await browser.send(id, 'answer', body);
      const list = await personalOf(browser, id);

      // Not the sign-in, which would say that the account is signed out.
      expect(failed.statusCode, failed.body).toBe(500);
      expect(list.statusCode).toBe(500);
      expect(sessions.service.revoke).not.toHaveBeenCalled();
      expect(sessions.service.sessions.has(sids[0] ?? '')).toBe(true);
      expect(browser.cookies.get(SESSION_COOKIE_NAME)).toBe(cookie);

      sessions.service.get.mockImplementation(get);
      const again = await browser.send(id, 'answer', body);
      expect(again.json()).toMatchObject({
        result: 'step',
        interaction: { step: IDENTIFIER },
      });
      expect(sessions.service.sessions.has(sids[0] ?? '')).toBe(false);
    });

    it('records the sign-out when the cookie cannot be rewritten after it', async () => {
      const { browser, id, csrf, sids } = await atChooser([ALICE, BOB]);
      const [alice, bob] = await listOf(browser, id);
      const revoke = defined(sessions.service.revoke.getMockImplementation());
      const get = defined(sessions.service.get.getMockImplementation());
      // The store fails right after the session ended.
      sessions.service.revoke.mockImplementation(async (input) => {
        const outcome = await revoke(input);
        sessions.service.get.mockRejectedValueOnce(
          new Error('database unavailable')
        );
        return outcome;
      });

      const response = await browser.send(id, 'answer', {
        type: SELECT_ACCOUNT,
        csrf,
        account: alice?.account,
        decision: 'sign_out',
      });

      expect(response.statusCode, response.body).toBe(200);
      expect(
        vi
          .mocked(emitUserEvent)
          .mock.calls.filter(
            ([, type]) => type === 'urn:qauth:event:user.signed_out:v1-rc.0'
          )
          .map(([, , data]) => data)
      ).toEqual([{ sid: sids[0] }]);
      // The cookie still names the ended session, and the next read drops it.
      expect(await sessionCookieOf(browser)).toMatchObject({
        sessionIds: sids,
      });
      sessions.service.get.mockImplementation(get);
      expect(await listOf(browser, id)).toEqual([{ ...bob, current: true }]);
    });

    it('records nothing for a session another tab ended first', async () => {
      const { browser, id, csrf } = await atChooser([ALICE, BOB]);
      const [alice, bob] = await listOf(browser, id);
      const revoke = defined(sessions.service.revoke.getMockImplementation());
      sessions.service.revoke.mockImplementation(async (input) => {
        await revoke(input);
        // The other tab's sign-out won: this one finds the session ended.
        return revoke(input);
      });

      const response = await browser.send(id, 'answer', {
        type: SELECT_ACCOUNT,
        csrf,
        account: alice?.account,
        decision: 'sign_out',
      });

      await expect(
        sessions.service.revoke.mock.results[0]?.value
      ).resolves.toMatchObject({
        outcome: 'already_ended',
      });
      expect(response.json()).toMatchObject({
        interaction: { step: SELECT_ACCOUNT },
      });
      expect(response.json().interaction).not.toHaveProperty('error');
      expect(await listOf(browser, id)).toEqual([{ ...bob, current: true }]);
      expect(eventTypes()).not.toContain(
        'urn:qauth:event:user.signed_out:v1-rc.0'
      );
    });

    it('refuses a decision the step grammar does not read, and ends nothing', async () => {
      const { browser, id, csrf } = await atChooser([ALICE]);
      const [alice] = await listOf(browser, id);

      const response = await browser.send(id, 'answer', {
        type: SELECT_ACCOUNT,
        csrf,
        account: alice?.account,
        decision: 'sign_out_all',
      });

      expect(response.statusCode).toBe(400);
      expect(sessions.service.revoke).not.toHaveBeenCalled();
    });
  });

  describe('"Use another account"', () => {
    it('reaches the identifier step in a new interaction, and ends no session', async () => {
      const { browser, id, csrf, sids } = await atChooser([ALICE, BOB]);

      const response = await browser.send(
        id,
        'answer',
        `type=${encodeURIComponent(IDENTIFIER)}&csrf=${csrf}`
      );

      expect(response.statusCode, response.body).toBe(303);
      const location = String(response.headers.location);
      expect(location.startsWith(`${ORIGIN}${CEREMONY_PAGE_PREFIX}`)).toBe(
        true
      );
      const next = location.slice(`${ORIGIN}${CEREMONY_PAGE_PREFIX}`.length);
      const read = await app.inject({
        method: 'GET',
        url: `${INTERACTION_API_PREFIX}/${next}`,
      });
      expect(read.json()).toMatchObject({ step: IDENTIFIER });
      for (const sid of sids)
        expect(sessions.service.sessions.has(sid)).toBe(true);
      expect(finishAuthorization).not.toHaveBeenCalled();
    });
  });
});
