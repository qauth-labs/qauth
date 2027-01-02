import formbody from '@fastify/formbody';
import type { IdTokenHint } from '@qauth-labs/fastify-plugin-jwt';
import { JWTInvalidError } from '@qauth-labs/shared-errors';
import {
  ceremonyPagePath,
  stepUrn,
} from '@qauth-labs/shared-interaction-contract';
import Fastify, {
  type FastifyInstance,
  type LightMyRequestResponse,
} from 'fastify';
import {
  serializerCompiler,
  validatorCompiler,
} from 'fastify-type-provider-zod';
import {
  afterEach,
  beforeEach,
  describe,
  expect,
  it,
  onTestFinished,
  vi,
} from 'vitest';

vi.mock('../../../config/env', () => ({
  env: {
    NODE_ENV: 'test',
    AUTHORITY_TREE_ENABLED: false,
    AUTHORIZE_RATE_LIMIT: 60,
    AUTHORIZE_RATE_LIMIT_LENIENT: 600,
    AUTHORIZE_RATE_WINDOW: 60,
    REDIRECT_URI_CUSTOM_SCHEMES: [] as string[],
    INTERACTION_TTL: 1800,
    SESSION_COOKIE_SECURE: true,
    SESSION_COOKIE_TTL: 3600,
    SECURITY_HSTS_ENABLED: false,
    SECURITY_HSTS_MAX_AGE: 31536000,
    DYNAMIC_CLIENT_BADGE_DAYS: 30,
    REGISTRATION_RATE_LIMIT: 3,
    REGISTRATION_RATE_WINDOW: 3600,
  },
}));

vi.mock('../../helpers/user-events', async (importOriginal) => {
  const actual =
    await importOriginal<typeof import('../../helpers/user-events')>();
  const { checkedEmitUserEvent } = await import('../../../testing/user-events');
  return {
    ...actual,
    emitUserEvent: vi.fn(checkedEmitUserEvent(actual.userEventFor)),
  };
});

import { defined } from '@qauth-labs/shared-testing/defined';

import {
  type BrowserSessionFixture,
  browserSessionsCookie,
  createBrowserSessionFixture,
} from '../../../testing/browser-sessions';
import { createMemoryInteractionRedis } from '../../../testing/interaction-redis';
import { testPolicyStore } from '../../../testing/realm-policies';
import { supplyRequestRealm, testRealm } from '../../../testing/request-realm';
import { REDIS_KEYS } from '../../constants';
import {
  interactionIdHash,
  interactionRecordSchema,
} from '../../helpers/interaction-record';
import { tokenRealm } from '../../helpers/realm-url';
import { answerRouteNotFound } from '../../helpers/request-bounds';
import {
  readSessionCookie,
  SESSION_COOKIE_NAME,
} from '../../helpers/session-cookie';
import { UI_STYLESHEET_URL } from '../../helpers/ui-assets';
import { emitUserEvent } from '../../helpers/user-events';
import errorHandler from '../../plugins/error-handler';
import { securityHeadersPlugin } from '../../plugins/security-headers';
import endSessionRoutes from './end-session';

/**
 * THE END-SESSION ENDPOINT (#675; OpenID Connect RP-Initiated Logout 1.0), on
 * a bare app with the real error handler, security headers, session cookie,
 * interaction store and client resolution, over a fake session service, an
 * in-memory Redis and a stand-in hint verifier. The flow graph is
 * `graphs/flows/core/logout`; the confirm step's answer is the Interaction
 * API's (`interaction-api.test.ts`).
 */

const REALM = testRealm({ id: '22222222-2222-4222-8222-222222222222' });
const ISSUER = 'https://auth.example.com';
const USER_ID = '11111111-1111-4111-8111-111111111111';
const OTHER_USER_ID = '33333333-3333-4333-8333-333333333333';
const RETURN_URI = 'https://notes.example.com/signed-out';
const DCR_RETURN_URI = 'https://registered.example.net/signed-out';
const STATE = 'af0ifjsldkj';
const LOGOUT_CONFIRM = stepUrn('logout_confirm');

/** A client row as the resolver returns it: only what the end-session rules read. */
function clientRow(overrides: Record<string, unknown>) {
  return {
    id: `row-${String(overrides['clientId'])}`,
    clientSecretHash: 'h',
    enabled: true,
    suspended: false,
    grantTypes: ['authorization_code'],
    responseTypes: ['code'],
    scopes: ['openid'],
    audience: null,
    idJagTargets: [],
    dpopBoundAccessTokens: false,
    redirectUris: ['https://notes.example.com/callback'],
    postLogoutRedirectUris: [] as string[],
    tokenEndpointAuthMethod: 'none',
    name: 'Notes',
    dynamicRegisteredAt: null,
    isAgent: false,
    maxAgentMode: null,
    environment: 'production',
    // Set up by the operator (the seed manifest): trusted with an automatic
    // redirect. `dcr-app` below is not.
    provisionedByOperator: true,
    verifiedDomain: null,
    developerId: null,
    firstPartyProfile: null,
    firstPartyPolicy: null,
    metadata: null,
    ...overrides,
  };
}

/** The clients of the realm, by `client_id`. */
const CLIENTS: Record<string, ReturnType<typeof clientRow>> = {
  'notes-app': clientRow({
    clientId: 'notes-app',
    postLogoutRedirectUris: [RETURN_URI],
  }),
  // A client that registered no return URI.
  'quiet-app': clientRow({ clientId: 'quiet-app', name: 'Quiet' }),
  // A client of open dynamic registration: it registered its own return URI.
  'dcr-app': clientRow({
    clientId: 'dcr-app',
    name: 'Registered',
    provisionedByOperator: false,
    postLogoutRedirectUris: [DCR_RETURN_URI],
  }),
  'disabled-app': clientRow({
    clientId: 'disabled-app',
    enabled: false,
    postLogoutRedirectUris: [RETURN_URI],
  }),
  'suspended-app': clientRow({
    clientId: 'suspended-app',
    suspended: true,
    postLogoutRedirectUris: [RETURN_URI],
  }),
};

const SID = '44444444-4444-4444-8444-444444444444';
/** A registration's logout-only session (#1144). */
const LOGOUT_ONLY_SID = '66666666-6666-4666-8666-666666666666';

/** The hints the stand-in verifier accepts: anything else does not verify. */
const HINTS: Record<string, IdTokenHint> = {
  'hint.alice': { sub: USER_ID, aud: ['notes-app'], sid: SID, expired: false },
  'hint.alice.expired': {
    sub: USER_ID,
    aud: ['notes-app'],
    sid: SID,
    exp: 1_700_000_000,
    expired: true,
  },
  // The account's ID token from another of its sessions.
  'hint.alice.other-session': {
    sub: USER_ID,
    aud: ['notes-app'],
    sid: '55555555-5555-4555-8555-555555555555',
    expired: false,
  },
  // An ID token issued before ID tokens carried sid.
  'hint.alice.no-sid': { sub: USER_ID, aud: ['notes-app'], expired: false },
  'hint.bob': { sub: OTHER_USER_ID, aud: ['notes-app'], expired: false },
  'hint.alice.dcr-app': {
    sub: USER_ID,
    aud: ['dcr-app'],
    sid: SID,
    expired: false,
  },
  'hint.alice.quiet': { sub: USER_ID, aud: ['quiet-app'], expired: false },
  'hint.alice.disabled-app': {
    sub: USER_ID,
    aud: ['disabled-app'],
    expired: false,
  },
  'hint.alice.suspended-app': {
    sub: USER_ID,
    aud: ['suspended-app'],
    expired: false,
  },
  // A client deleted since: the realm resolves no such client.
  'hint.alice.deleted-app': {
    sub: USER_ID,
    aud: ['deleted-app'],
    expired: false,
  },
  // The ID token a registration's code gave the app (#1144): it names a
  // logout-only session, which no browser holds.
  'hint.alice.sign-up': {
    sub: USER_ID,
    aud: ['notes-app'],
    sid: LOGOUT_ONLY_SID,
    expired: false,
  },
  // Hints whose classical signature verifies but whose post-quantum half
  // does not (#1235): expired, signed while hybrid signing was off, or forged. The
  // stub answers `fullyVerified: false` for a token ending in `.classical`.
  'hint.alice.classical': {
    sub: USER_ID,
    aud: ['notes-app'],
    sid: SID,
    expired: false,
  },
  'hint.alice.expired.classical': {
    sub: USER_ID,
    aud: ['notes-app'],
    sid: SID,
    exp: 1_700_000_000,
    expired: true,
  },
  'hint.alice.sign-up.classical': {
    sub: USER_ID,
    aud: ['notes-app'],
    sid: LOGOUT_ONLY_SID,
    expired: false,
  },
  'hint.alice.expired.other-session.classical': {
    sub: USER_ID,
    aud: ['notes-app'],
    sid: '55555555-5555-4555-8555-555555555555',
    exp: 1_700_000_000,
    expired: true,
  },
  'hint.alice.expired.no-sid.classical': {
    sub: USER_ID,
    aud: ['notes-app'],
    exp: 1_700_000_000,
    expired: true,
  },
  'hint.alice.expired.sign-up.classical': {
    sub: USER_ID,
    aud: ['notes-app'],
    sid: LOGOUT_ONLY_SID,
    exp: 1_700_000_000,
    expired: true,
  },
  'hint.alice.expired.disabled-app.classical': {
    sub: USER_ID,
    aud: ['disabled-app'],
    sid: SID,
    exp: 1_700_000_000,
    expired: true,
  },
};

/** The `sessions` rows the repository holds beside the fixture's browser sessions (#1144). */
const sessionRows = new Map<
  string,
  {
    id: string;
    realmId: string;
    userId: string;
    kind: string;
    revokedAt: number | null;
  }
>();

let app: FastifyInstance;
let sessions: BrowserSessionFixture;
let verifyIdTokenHint: ReturnType<typeof vi.fn>;
/** The sweep of a logout-only session's refresh families (#1144). */
let revokeFamiliesOfSession: ReturnType<typeof vi.fn>;

/** The realm's ceremony app error page (#1106): none unless a test sets one. */
let errorPage: string | null = null;

async function buildApp(): Promise<FastifyInstance> {
  const instance = Fastify({ logger: false });
  instance.setValidatorCompiler(validatorCompiler);
  instance.setSerializerCompiler(serializerCompiler);
  await instance.register(errorHandler);
  instance.setNotFoundHandler(answerRouteNotFound);
  // As `app.ts` registers them: the security headers and the form body
  // parser, before the routes.
  await instance.register(securityHeadersPlugin);
  await instance.register(formbody);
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
    'signer',
    sessions.signer as unknown as FastifyInstance['signer']
  );
  instance.decorate(
    'policyStore',
    testPolicyStore(
      {},
      { ceremonyApp: { errorPage } }
    ) as unknown as FastifyInstance['policyStore']
  );
  revokeFamiliesOfSession = vi.fn(async () => 0);
  verifyIdTokenHint = vi.fn(async (_realm: unknown, token: string) => {
    const hint = HINTS[token];
    if (hint === undefined)
      throw new JWTInvalidError('the hint does not verify');
    return { ...hint, fullyVerified: !token.endsWith('.classical') };
  });
  instance.decorate('jwtUtils', {
    verifyIdTokenHint,
  } as unknown as FastifyInstance['jwtUtils']);
  instance.decorate('repositories', {
    oauthClients: {
      findByClientId: vi.fn(
        async (_realmId: string, clientId: string) => CLIENTS[clientId]
      ),
    },
    users: {
      findById: vi.fn(async (realmId: string, id: string) => ({
        id,
        realmId,
        enabled: true,
      })),
    },
    sessions: {
      findById: vi.fn(async (realmId: string, id: string) => {
        const row = sessionRows.get(id);
        return row?.realmId === realmId ? row : undefined;
      }),
    },
    refreshTokens: { revokeFamiliesOfSession },
  } as unknown as FastifyInstance['repositories']);
  await instance.register(endSessionRoutes, { prefix: '/oauth' });
  await instance.ready();
  return instance;
}

beforeEach(async () => {
  vi.mocked(emitUserEvent).mockClear();
  sessionRows.clear();
  app = await buildApp();
});

afterEach(async () => {
  errorPage = null;
  await app.close();
});

/** A browser signed in to the realm as Alice: its `Cookie` header. */
async function signedIn(): Promise<string> {
  const { cookie } = await sessions.signIn({
    sid: SID,
    realmId: REALM.id,
    userId: USER_ID,
    side: { identifier: 'alice@example.com' },
  });
  return cookie;
}

function query(params: Record<string, string>): string {
  return new URLSearchParams(params).toString();
}

async function endSession(
  params: Record<string, string>,
  cookie?: string
): Promise<LightMyRequestResponse> {
  return app.inject({
    method: 'GET',
    url: `/oauth/end-session?${query(params)}`,
    headers: cookie === undefined ? {} : { cookie },
  });
}

function eventTypes(): string[] {
  return vi.mocked(emitUserEvent).mock.calls.map(([, type]) => type);
}

/** The data and options of the one event of `type` the request emitted. */
function eventOf(type: string): { data: unknown; options: unknown } {
  const calls = vi
    .mocked(emitUserEvent)
    .mock.calls.filter(([, t]) => t === type);
  expect(calls, type).toHaveLength(1);
  return { data: calls[0]?.[2], options: calls[0]?.[3] };
}

/** The `Set-Cookie` lines of a response. */
function setCookies(response: LightMyRequestResponse): string[] {
  const header = response.headers['set-cookie'];
  return header === undefined ? [] : Array.isArray(header) ? header : [header];
}

function clearsSessionCookie(response: LightMyRequestResponse): boolean {
  return setCookies(response).some(
    (line) =>
      line.startsWith(`${SESSION_COOKIE_NAME}=;`) && /Max-Age=0/.test(line)
  );
}

/** The session ended through the service, by Alice, for signing out. */
function expectSessionEnded(): void {
  expect(sessions.service.revoke).toHaveBeenCalledOnce();
  expect(sessions.service.revoke).toHaveBeenCalledWith(
    expect.objectContaining({
      realmId: REALM.id,
      sid: SID,
      userId: USER_ID,
      reason: 'sign_out',
      actor: { type: 'user', id: USER_ID },
    })
  );
  expect(sessions.service.sessions.has(SID)).toBe(false);
  // No refresh token is revoked here, nor any other session of the user.
  expect(sessions.service.revokeAllForUser).not.toHaveBeenCalled();
  expect(eventOf('urn:qauth:event:user.signed_out:v1-rc.0')).toEqual({
    data: { sid: SID },
    options: expect.objectContaining({
      realmId: REALM.id,
      userId: USER_ID,
      actor: 'user',
    }),
  });
}

/** Nothing ended, and the refusal page answered: 400, HTML, never a redirect. */
function expectRefused(response: LightMyRequestResponse, reason: string): void {
  expect(response.statusCode, response.body).toBe(400);
  expect(response.headers.location).toBeUndefined();
  expect(response.headers['content-type']).toMatch(/^text\/html/);
  expect(response.headers['cache-control']).toBe('no-store');
  expect(response.body).toContain('This sign-out request is not valid');
  expect(sessions.service.revoke).not.toHaveBeenCalled();
  expect(clearsSessionCookie(response)).toBe(false);
  expect(eventTypes()).not.toContain('urn:qauth:event:user.signed_out:v1-rc.0');
  expect(eventOf('urn:qauth:event:user.sign_out_failed:v1-rc.0').data).toEqual({
    reason,
  });
}

/** The interaction of the ceremony page a response sends the browser to, read back from the store. */
async function startedInteraction(response: LightMyRequestResponse) {
  const id = String(response.headers.location).split('/').at(-1) as string;
  expect(response.headers.location).toBe(ceremonyPagePath(id));
  const raw = await app.redis.get(
    REDIS_KEYS.INTERACTION(REALM.id, interactionIdHash(id))
  );
  expect(raw).not.toBeNull();
  return interactionRecordSchema.parse(JSON.parse(raw as string));
}

/**
 * The person is asked to confirm: the browser goes to the ceremony page of an
 * interaction at the `logout_confirm` step, and nothing ended. Answers the
 * interaction's record.
 */
async function expectConfirm(response: LightMyRequestResponse) {
  expect(response.statusCode, response.body).toBe(303);
  expect(response.headers['cache-control']).toBe('no-store');
  const record = await startedInteraction(response);
  expect(record).toMatchObject({
    purpose: 'logout',
    step: { name: LOGOUT_CONFIRM },
  });
  expect(sessions.service.revoke).not.toHaveBeenCalled();
  expect(clearsSessionCookie(response)).toBe(false);
  expect(eventTypes()).not.toContain('urn:qauth:event:user.signed_out:v1-rc.0');
  return record;
}

describe('a valid hint that names the account of the session (RP-Initiated Logout 1.0 §2, #675)', () => {
  it('ends the session at once, verified with the realm keys and issuer, and goes back with state (RP-Initiated Logout 1.0 §3)', async () => {
    const cookie = await signedIn();
    const response = await endSession(
      {
        id_token_hint: 'hint.alice',
        post_logout_redirect_uri: RETURN_URI,
        state: STATE,
      },
      cookie
    );

    expect(response.statusCode, response.body).toBe(303);
    expect(response.headers.location).toBe(`${RETURN_URI}?state=${STATE}`);
    expect(verifyIdTokenHint).toHaveBeenCalledWith(
      tokenRealm(REALM),
      'hint.alice'
    );
    expect(clearsSessionCookie(response)).toBe(true);
    expectSessionEnded();
    expect(
      eventOf('urn:qauth:event:user.signed_out:v1-rc.0').options
    ).toMatchObject({
      clientId: 'notes-app',
    });
  });

  it('accepts an expired hint the same way: the session ends and the browser goes back', async () => {
    const cookie = await signedIn();
    const response = await endSession(
      {
        id_token_hint: 'hint.alice.expired',
        post_logout_redirect_uri: RETURN_URI,
        state: STATE,
      },
      cookie
    );

    expect(response.statusCode, response.body).toBe(303);
    expect(response.headers.location).toBe(`${RETURN_URI}?state=${STATE}`);
    expect(clearsSessionCookie(response)).toBe(true);
    expectSessionEnded();
  });

  it('goes back without a state when the request carried none, and shows the signed-out page with no return URI', async () => {
    const cookie = await signedIn();
    const back = await endSession(
      { id_token_hint: 'hint.alice', post_logout_redirect_uri: RETURN_URI },
      cookie
    );
    expect(back.statusCode).toBe(303);
    expect(back.headers.location).toBe(RETURN_URI);

    const again = await signedIn();
    const page = await endSession({ id_token_hint: 'hint.alice' }, again);
    expect(page.statusCode).toBe(200);
    expect(page.headers['content-type']).toMatch(/^text\/html/);
    expect(page.body).toContain('You are signed out');
    expect(clearsSessionCookie(page)).toBe(true);
  });

  it('takes the parameters in the query of a GET and the form body of a POST alike', async () => {
    const cookie = await signedIn();
    const response = await app.inject({
      method: 'POST',
      url: '/oauth/end-session',
      headers: { cookie, 'content-type': 'application/x-www-form-urlencoded' },
      payload: query({
        id_token_hint: 'hint.alice',
        post_logout_redirect_uri: RETURN_URI,
        state: STATE,
      }),
    });

    expect(response.statusCode, response.body).toBe(303);
    expect(response.headers.location).toBe(`${RETURN_URI}?state=${STATE}`);
    expectSessionEnded();
  });

  it('sends a POST without the session cookie again as a GET with its parameters, and ends or records nothing', async () => {
    // A cross-site form post: the SameSite=Lax session cookie stays behind.
    await signedIn();
    const params = {
      id_token_hint: 'hint.alice',
      client_id: 'notes-app',
      post_logout_redirect_uri: RETURN_URI,
      state: STATE,
      ui_locales: 'fr-CA fr',
      logout_hint: 'alice@example.com',
    };
    const response = await app.inject({
      method: 'POST',
      url: '/oauth/end-session',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      // An unknown parameter is dropped on the way.
      payload: query({ ...params, extra: 'dropped' }),
    });

    expect(response.statusCode, response.body).toBe(303);
    expect(response.headers['cache-control']).toBe('no-store');
    const location = new URL(String(response.headers.location));
    expect(`${location.origin}${location.pathname}`).toBe(
      `${ISSUER}/oauth/end-session`
    );
    expect(Object.fromEntries(location.searchParams)).toEqual(params);
    expect(verifyIdTokenHint).not.toHaveBeenCalled();
    expect(sessions.service.revoke).not.toHaveBeenCalled();
    expect(sessions.service.sessions.has(SID)).toBe(true);
    expect(clearsSessionCookie(response)).toBe(false);
    expect(eventTypes()).toEqual([]);

    // With no parameter, the bare endpoint.
    const bare = await app.inject({
      method: 'POST',
      url: '/oauth/end-session',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      payload: '',
    });
    expect(bare.statusCode).toBe(303);
    expect(bare.headers.location).toBe(`${ISSUER}/oauth/end-session`);
  });

  it('accepts ui_locales and logout_hint it does not read, whatever locales they name', async () => {
    const cookie = await signedIn();
    const response = await endSession(
      {
        id_token_hint: 'hint.alice',
        post_logout_redirect_uri: RETURN_URI,
        ui_locales: 'tlh-Latn x-none',
        logout_hint: 'alice@example.com',
      },
      cookie
    );
    expect(response.statusCode, response.body).toBe(303);
    expectSessionEnded();
  });
});

describe('several accounts on the browser (#548)', () => {
  /** A browser signed in as Bob (active) and Alice: its `Cookie` header. */
  async function signedInTwice(): Promise<{ cookie: string; bob: string }> {
    await signedIn();
    const { session } = await sessions.signIn({
      realmId: REALM.id,
      userId: OTHER_USER_ID,
      side: { identifier: 'bob@example.com' },
    });
    const cookie = await browserSessionsCookie(
      app,
      REALM.id,
      [session.sid, SID],
      session.sid
    );
    return { cookie, bob: session.sid };
  }

  it('ends at once the session of the account a valid hint names, though it is not the active one, and keeps the other account', async () => {
    const { cookie, bob } = await signedInTwice();

    const response = await endSession(
      {
        id_token_hint: 'hint.alice',
        post_logout_redirect_uri: RETURN_URI,
        state: STATE,
      },
      cookie
    );

    expect(response.statusCode, response.body).toBe(303);
    expectSessionEnded();
    expect(sessions.service.sessions.has(bob)).toBe(true);
    expect(clearsSessionCookie(response)).toBe(false);
    const written = setCookies(response).find((line) =>
      line.startsWith(`${SESSION_COOKIE_NAME}=`)
    );
    const value = defined((written as string).split(';')[0]).slice(
      `${SESSION_COOKIE_NAME}=`.length
    );
    await expect(readSessionCookie(app, REALM.id, value)).resolves.toEqual({
      sessionIds: [bob],
      activeSessionId: bob,
    });
  });

  it('says that this account alone is signed out while the browser holds another', async () => {
    const { cookie } = await signedInTwice();

    const response = await endSession({ id_token_hint: 'hint.alice' }, cookie);

    expect(response.statusCode, response.body).toBe(200);
    expect(response.body).toContain('This account is signed out');
    expect(response.body).toContain(
      'Other accounts are still signed in on this browser.'
    );
    expect(response.body).toContain('href="/oauth/end-session"');
    expect(response.body).not.toContain('no longer signed in');
  });

  it('asks about the account a hint names by sub, listing every account of the browser, that one first', async () => {
    const { cookie } = await signedInTwice();

    const response = await endSession(
      { id_token_hint: 'hint.alice.no-sid' },
      cookie
    );

    const record = await expectConfirm(response);
    expect(record).toMatchObject({
      carriedSession: { userId: USER_ID, sid: SID },
    });
    expect(record.personal).toEqual({
      accounts: [
        { identifier: 'alice@example.com', current: true },
        { identifier: 'bob@example.com', current: false },
      ],
    });
  });
});

describe('a hint that does not verify (RP-Initiated Logout 1.0 §4, #675)', () => {
  it('counts a hint that does not verify as absent: it names no client and ends nothing', async () => {
    const cookie = await signedIn();
    // Without the hint the return URI names no client: refused.
    const refused = await endSession(
      { id_token_hint: 'not-a-token', post_logout_redirect_uri: RETURN_URI },
      cookie
    );
    expectRefused(refused, 'post_logout_redirect_uri_without_client');

    // Without a return URI, the browser is asked to confirm.
    vi.mocked(emitUserEvent).mockClear();
    const asked = await endSession({ id_token_hint: 'not-a-token' }, cookie);
    await expectConfirm(asked);
  });
});

describe('a hint whose post-quantum half does not verify (ADR-022 §5, #1235)', () => {
  it.each([
    'hint.alice.classical',
    'hint.alice.expired.other-session.classical',
    'hint.alice.expired.no-sid.classical',
  ])(
    'names its client, whose registered return URI it keeps, and the person confirms (%s)',
    async (token) => {
      const cookie = await signedIn();
      const response = await endSession(
        {
          id_token_hint: token,
          post_logout_redirect_uri: RETURN_URI,
          state: STATE,
        },
        cookie
      );

      expect(await expectConfirm(response)).toMatchObject({
        carriedSession: { userId: USER_ID, sid: SID },
      });
    }
  );

  it('keeps its client and the return URI on the confirm step', async () => {
    const cookie = await signedIn();
    const response = await endSession(
      {
        id_token_hint: 'hint.alice.classical',
        post_logout_redirect_uri: RETURN_URI,
        state: STATE,
      },
      cookie
    );
    expect(await expectConfirm(response)).toMatchObject({
      client: { declaredName: 'Notes' },
      request: {
        client_id: 'notes-app',
        post_logout_redirect_uri: RETURN_URI,
        state: STATE,
      },
    });
  });

  // RP-Initiated Logout 1.0 §2: the OP SHOULD accept an ID token whose exp
  // has passed. An expired hint's post-quantum signatures are no longer
  // kept; its sid, when it is the browser's live session of its account,
  // still names that session, which ends at once.
  it('expired, ends the browser’s session its sid names at once, and goes back to the app', async () => {
    const cookie = await signedIn();
    const response = await endSession(
      {
        id_token_hint: 'hint.alice.expired.classical',
        post_logout_redirect_uri: RETURN_URI,
        state: STATE,
      },
      cookie
    );

    expect(response.statusCode, response.body).toBe(303);
    expect(response.headers.location).toBe(`${RETURN_URI}?state=${STATE}`);
    expectSessionEnded();
    expect(clearsSessionCookie(response)).toBe(true);
  });

  it('expired, ends nothing at once when its client may no longer be used: the person confirms', async () => {
    const cookie = await signedIn();
    const response = await endSession(
      { id_token_hint: 'hint.alice.expired.disabled-app.classical' },
      cookie
    );

    await expectConfirm(response);
  });

  it('expired, ends the session its sid names even when the browser acts as another account', async () => {
    await signedIn();
    const { session } = await sessions.signIn({
      realmId: REALM.id,
      userId: OTHER_USER_ID,
      side: { identifier: 'bob@example.com' },
    });
    // Bob is the browser's active account; the expired hint names Alice's session.
    const cookie = await browserSessionsCookie(
      app,
      REALM.id,
      [session.sid, SID],
      session.sid
    );

    const response = await endSession(
      { id_token_hint: 'hint.alice.expired.classical' },
      cookie
    );

    expect(response.statusCode, response.body).toBe(200);
    expect(response.body).toContain('This account is signed out');
    expect(sessions.service.revoke).toHaveBeenCalledOnce();
    expect(sessions.service.sessions.has(SID)).toBe(false);
    expect(sessions.service.sessions.has(session.sid)).toBe(true);
  });

  it('keeps the return URI to the ones its client registered, and client_id to its audience', async () => {
    const cookie = await signedIn();
    expectRefused(
      await endSession(
        {
          id_token_hint: 'hint.alice.classical',
          post_logout_redirect_uri: 'https://evil.example/after',
        },
        cookie
      ),
      'post_logout_redirect_uri_not_registered'
    );
    vi.mocked(emitUserEvent).mockClear();
    expectRefused(
      await endSession(
        { id_token_hint: 'hint.alice.classical', client_id: 'dcr-app' },
        cookie
      ),
      'client_id_mismatch'
    );
  });

  it('selects no session: the confirm step is for the browser’s active account, not the hint’s', async () => {
    await signedIn();
    const { session } = await sessions.signIn({
      realmId: REALM.id,
      userId: OTHER_USER_ID,
      side: { identifier: 'bob@example.com' },
    });
    // Bob is the browser's active account; the hint names Alice.
    const cookie = await browserSessionsCookie(
      app,
      REALM.id,
      [session.sid, SID],
      session.sid
    );

    const response = await endSession(
      { id_token_hint: 'hint.alice.classical' },
      cookie
    );

    const record = await expectConfirm(response);
    expect(record).toMatchObject({
      carriedSession: { userId: OTHER_USER_ID, sid: session.sid },
    });
    expect(record.personal).toEqual({
      accounts: [
        { identifier: 'bob@example.com', current: true },
        { identifier: 'alice@example.com', current: false },
      ],
    });
  });

  it.each([
    'hint.alice.sign-up.classical',
    'hint.alice.expired.sign-up.classical',
  ])(
    'ends no logout-only session it names (#1144): no browser holds one (%s)',
    async (token) => {
      sessionRows.set(LOGOUT_ONLY_SID, {
        id: LOGOUT_ONLY_SID,
        realmId: REALM.id,
        userId: USER_ID,
        kind: 'registration',
        revokedAt: null,
      });
      sessions.service.seed({
        sid: LOGOUT_ONLY_SID,
        realmId: REALM.id,
        userId: USER_ID,
      });

      const response = await endSession({
        id_token_hint: token,
        post_logout_redirect_uri: RETURN_URI,
      });

      expect(response.statusCode).toBe(303);
      expect(revokeFamiliesOfSession).not.toHaveBeenCalled();
      expect(sessions.service.revoke).not.toHaveBeenCalled();
      expect(
        eventOf('urn:qauth:event:user.sign_out_failed:v1-rc.0').data
      ).toEqual({
        reason: 'no_session',
      });
    }
  );
});

describe('the client and the return URI (RP-Initiated Logout 1.0 §2, #675)', () => {
  it('refuses a client_id that is not the hint’s aud: an information page, nothing ended', async () => {
    const cookie = await signedIn();
    const response = await endSession(
      {
        id_token_hint: 'hint.alice',
        client_id: 'quiet-app',
        post_logout_redirect_uri: RETURN_URI,
      },
      cookie
    );
    expectRefused(response, 'client_id_mismatch');
    expect(sessions.service.sessions.has(SID)).toBe(true);
  });

  it('accepts a client_id that is the hint’s aud', async () => {
    const cookie = await signedIn();
    const response = await endSession(
      {
        id_token_hint: 'hint.alice',
        client_id: 'notes-app',
        post_logout_redirect_uri: RETURN_URI,
        state: STATE,
      },
      cookie
    );
    expect(response.statusCode, response.body).toBe(303);
    expect(response.headers.location).toBe(`${RETURN_URI}?state=${STATE}`);
    expectSessionEnded();
  });

  it('refuses a return URI without any client, never redirecting (RP-Initiated Logout 1.0 §3)', async () => {
    const cookie = await signedIn();
    const response = await endSession(
      { post_logout_redirect_uri: RETURN_URI, state: STATE },
      cookie
    );
    expectRefused(response, 'post_logout_redirect_uri_without_client');
  });

  it.each([
    ['another path', 'https://notes.example.com/elsewhere'],
    ['a trailing slash', `${RETURN_URI}/`],
    ['an added query', `${RETURN_URI}?next=1`],
    ['another host', 'https://evil.example/signed-out'],
    ['plain http', 'http://notes.example.com/signed-out'],
  ])(
    'refuses an unregistered post_logout_redirect_uri (%s) with no Location, as the exact match requires (RP-Initiated Logout 1.0 §3, §4)',
    async (_label, uri) => {
      const cookie = await signedIn();
      const response = await endSession(
        { client_id: 'notes-app', post_logout_redirect_uri: uri, state: STATE },
        cookie
      );
      expectRefused(response, 'post_logout_redirect_uri_not_registered');
      expect(
        eventOf('urn:qauth:event:user.sign_out_failed:v1-rc.0').options
      ).toMatchObject({
        clientId: 'notes-app',
      });
    }
  );

  it('refuses an unregistered post_logout_redirect_uri of an unknown client too (RP-Initiated Logout 1.0 §3)', async () => {
    const response = await endSession({
      client_id: 'nobody',
      post_logout_redirect_uri: RETURN_URI,
    });
    expectRefused(response, 'post_logout_redirect_uri_not_registered');
  });

  it('never redirects for a client that registered no post_logout_redirect_uris (RP-Initiated Logout 1.0 §3.1)', async () => {
    const cookie = await signedIn();
    const response = await endSession(
      {
        id_token_hint: 'hint.alice.quiet',
        post_logout_redirect_uri: RETURN_URI,
      },
      cookie
    );
    expectRefused(response, 'post_logout_redirect_uri_not_registered');
  });

  it.each(['disabled-app', 'suspended-app'])(
    'refuses the registered return URI of a client that may not be used (%s): client_unusable',
    async (clientId) => {
      const cookie = await signedIn();
      const response = await endSession(
        { client_id: clientId, post_logout_redirect_uri: RETURN_URI },
        cookie
      );
      expectRefused(response, 'client_unusable');
    }
  );

  it('shows the trace id on the refusal page, and no request parameter', async () => {
    const response = await endSession({
      client_id: 'notes-app',
      post_logout_redirect_uri: 'https://evil.example/landing',
      state: 'st<b>ate',
    });
    expect(response.statusCode).toBe(400);
    expect(response.body).toMatch(/Reference: \S+/);
    expect(response.body).not.toContain('evil.example');
    expect(response.body).not.toContain('st&lt;b&gt;ate');
    expect(response.body).not.toContain('st<b>ate');
    expect(response.body).not.toContain('notes-app');
  });
});

describe('a logout-only session the hint names (#1144)', () => {
  function signUpSession(
    changes: { kind?: string; userId?: string; revokedAt?: number } = {}
  ) {
    const userId = changes.userId ?? USER_ID;
    sessionRows.set(LOGOUT_ONLY_SID, {
      id: LOGOUT_ONLY_SID,
      realmId: REALM.id,
      userId,
      kind: changes.kind ?? 'registration',
      revokedAt: changes.revokedAt ?? null,
    });
    // The session service ends it by its row; no cookie names it.
    sessions.service.seed({ sid: LOGOUT_ONLY_SID, realmId: REALM.id, userId });
  }

  it('ends it at once, with no browser session, and goes back to the app', async () => {
    signUpSession();
    const response = await endSession({
      id_token_hint: 'hint.alice.sign-up',
      post_logout_redirect_uri: RETURN_URI,
      state: STATE,
    });

    expect(response.statusCode).toBe(303);
    expect(response.headers.location).toBe(`${RETURN_URI}?state=${STATE}`);
    expect(sessions.service.revoke).toHaveBeenCalledWith({
      realmId: REALM.id,
      sid: LOGOUT_ONLY_SID,
      reason: 'sign_out',
      actor: { type: 'user', id: USER_ID },
      userId: USER_ID,
    });
    expect(eventOf('urn:qauth:event:user.signed_out:v1-rc.0').data).toEqual({
      sid: LOGOUT_ONLY_SID,
    });
    expect(eventTypes()).not.toContain(
      'urn:qauth:event:user.sign_out_failed:v1-rc.0'
    );
  });

  it('revokes its refresh families before it ends the session, and leaves it live when that fails', async () => {
    signUpSession();
    const order: string[] = [];
    revokeFamiliesOfSession.mockImplementationOnce(async () => {
      order.push('families');
      return 1;
    });
    sessions.service.revoke.mockImplementationOnce(async () => {
      order.push('session');
      return { outcome: 'ended' as const, session: {} as never, clients: [] };
    });
    await endSession({ id_token_hint: 'hint.alice.sign-up' });
    expect(revokeFamiliesOfSession).toHaveBeenCalledWith(
      USER_ID,
      LOGOUT_ONLY_SID,
      'session_ended',
      { trees: 'end' }
    );
    expect(order).toEqual(['families', 'session']);

    // A failed sweep ends nothing, so a retried hint runs it again.
    sessions.service.revoke.mockClear();
    revokeFamiliesOfSession.mockRejectedValueOnce(
      new Error('the store is down')
    );
    const failed = await endSession({ id_token_hint: 'hint.alice.sign-up' });
    expect(failed.statusCode).toBe(500);
    expect(sessions.service.revoke).not.toHaveBeenCalled();
  });

  it('leaves the agents the person allowed in it alone while the Authority Tree is on (#1726)', async () => {
    const { env } = await import('../../../config/env');
    onTestFinished(() => {
      env.AUTHORITY_TREE_ENABLED = false;
    });
    env.AUTHORITY_TREE_ENABLED = true;
    signUpSession();

    await endSession({ id_token_hint: 'hint.alice.sign-up' });

    expect(revokeFamiliesOfSession).toHaveBeenCalledExactlyOnceWith(
      USER_ID,
      LOGOUT_ONLY_SID,
      'session_ended',
      { trees: 'spare' }
    );
  });

  it('ends it, then asks before ending the browser’s own session', async () => {
    signUpSession();
    const cookie = await signedIn();
    const response = await endSession(
      {
        id_token_hint: 'hint.alice.sign-up',
        post_logout_redirect_uri: RETURN_URI,
      },
      cookie
    );

    expect(response.statusCode).toBe(303);
    expect((await startedInteraction(response)).step.name).toBe(LOGOUT_CONFIRM);
    expect(sessions.service.revoke).toHaveBeenCalledTimes(1);
    expect(sessions.service.revoke).toHaveBeenCalledWith(
      expect.objectContaining({ sid: LOGOUT_ONLY_SID })
    );
    expect(sessions.service.sessions.has(SID)).toBe(true);
  });

  it('records no sign-out when another request ended it first', async () => {
    signUpSession();
    // The read sees it live; a concurrent end wins before the revoke.
    sessions.service.revoke.mockResolvedValueOnce({
      outcome: 'already_ended',
      session: {} as never,
    });
    const response = await endSession({
      id_token_hint: 'hint.alice.sign-up',
      post_logout_redirect_uri: RETURN_URI,
      state: STATE,
    });

    expect(response.statusCode).toBe(303);
    expect(sessions.service.revoke).toHaveBeenCalledTimes(1);
    expect(eventTypes()).not.toContain(
      'urn:qauth:event:user.signed_out:v1-rc.0'
    );
    expect(
      eventOf('urn:qauth:event:user.sign_out_failed:v1-rc.0').data
    ).toEqual({
      reason: 'no_session',
    });
  });

  for (const [name, changes] of [
    ['a browser session', { kind: 'browser' }],
    ['another account’s', { userId: OTHER_USER_ID }],
    ['one that has ended', { revokedAt: 1_700_000_000_000 }],
  ] as const) {
    it(`ends nothing for ${name}`, async () => {
      signUpSession(changes);
      const response = await endSession({
        id_token_hint: 'hint.alice.sign-up',
        post_logout_redirect_uri: RETURN_URI,
        state: STATE,
      });

      expect(response.statusCode).toBe(303);
      expect(sessions.service.revoke).not.toHaveBeenCalled();
      expect(
        eventOf('urn:qauth:event:user.sign_out_failed:v1-rc.0').data
      ).toEqual({
        reason: 'no_session',
      });
    });
  }
});

describe('no session to end (RP-Initiated Logout 1.0 §4, #675)', () => {
  it('goes back to a registered URI with state, and records nothing_to_end as no_session', async () => {
    const response = await endSession({
      id_token_hint: 'hint.alice',
      post_logout_redirect_uri: RETURN_URI,
      state: STATE,
    });
    expect(response.statusCode).toBe(303);
    expect(response.headers.location).toBe(`${RETURN_URI}?state=${STATE}`);
    expect(sessions.service.revoke).not.toHaveBeenCalled();
    expect(
      eventOf('urn:qauth:event:user.sign_out_failed:v1-rc.0').data
    ).toEqual({
      reason: 'no_session',
    });
  });

  it('shows the signed-out page without a return URI', async () => {
    const response = await endSession({});
    expect(response.statusCode).toBe(200);
    expect(response.body).toContain('You are signed out');
    expect(
      eventOf('urn:qauth:event:user.sign_out_failed:v1-rc.0').data
    ).toEqual({
      reason: 'no_session',
    });
  });
});

describe('a session cookie that is not percent-encoding (#1847)', () => {
  const COOKIE = `${SESSION_COOKIE_NAME}=%zz`;

  it('counts as no session: the browser goes back to the app, and loses the cookie', async () => {
    const params = {
      id_token_hint: 'hint.alice',
      post_logout_redirect_uri: RETURN_URI,
      state: STATE,
    };
    for (const response of [
      await endSession(params, COOKIE),
      await app.inject({
        method: 'POST',
        url: '/oauth/end-session',
        headers: {
          cookie: COOKIE,
          'content-type': 'application/x-www-form-urlencoded',
        },
        payload: query(params),
      }),
    ]) {
      expect(response.statusCode, response.body).toBe(303);
      expect(response.headers.location).toBe(`${RETURN_URI}?state=${STATE}`);
      expect(clearsSessionCookie(response)).toBe(true);
    }
    expect(sessions.service.revoke).not.toHaveBeenCalled();
  });

  it('shows the signed-out page, there and on the status page', async () => {
    const ended = await endSession({}, COOKIE);
    const status = await app.inject({
      method: 'GET',
      url: '/oauth/end-session/status',
      headers: { cookie: COOKIE },
    });
    for (const response of [ended, status]) {
      expect(response.statusCode, response.body).toBe(200);
      expect(response.body).toContain('You are signed out');
    }
  });
});

describe('a client the operator did not set up (RFC 9700 §4.11.2, #675)', () => {
  const back = `${DCR_RETURN_URI}?state=${STATE}`;

  it('offers its registered return URI as a link, never a redirect, when there is no session to end', async () => {
    const response = await endSession({
      client_id: 'dcr-app',
      post_logout_redirect_uri: DCR_RETURN_URI,
      state: STATE,
    });
    expect(response.statusCode, response.body).toBe(200);
    expect(response.headers.location).toBeUndefined();
    expect(response.headers['cache-control']).toBe('no-store');
    expect(response.body).toContain('You are signed out');
    expect(response.body).toContain('not set up by the operator');
    expect(response.body).toContain(`href="${back}"`);
    expect(response.body).toContain('Continue to registered.example.net');
    expect(
      eventOf('urn:qauth:event:user.sign_out_failed:v1-rc.0').data
    ).toEqual({
      reason: 'no_session',
    });
  });

  it('ends the session at once for a valid hint, then offers the return URI as a link', async () => {
    const cookie = await signedIn();
    const response = await endSession(
      {
        id_token_hint: 'hint.alice.dcr-app',
        post_logout_redirect_uri: DCR_RETURN_URI,
        state: STATE,
      },
      cookie
    );
    expect(response.statusCode, response.body).toBe(200);
    expect(response.headers.location).toBeUndefined();
    expect(response.body).toContain(`href="${back}"`);
    expect(sessions.service.revoke).toHaveBeenCalledTimes(1);
    expect(clearsSessionCookie(response)).toBe(true);
    expect(eventTypes()).toContain('urn:qauth:event:user.signed_out:v1-rc.0');
  });

  it('still refuses a URI it did not register, with no link', async () => {
    const response = await endSession({
      client_id: 'dcr-app',
      post_logout_redirect_uri: 'https://registered.example.net/elsewhere',
      state: STATE,
    });
    expect(response.statusCode).toBe(400);
    expect(response.headers.location).toBeUndefined();
    // No link and no refresh: the one href is the pages' stylesheet.
    expect(
      [...response.body.matchAll(/href="([^"]*)"/g)].map(([, href]) => href)
    ).toEqual([UI_STYLESHEET_URL]);
    expect(response.body).not.toMatch(/http-equiv/i);
  });
});

describe('the confirm step (RP-Initiated Logout 1.0 §2, #675)', () => {
  it('asks the person to confirm when no hint is given: an interaction at its ceremony page, nothing ended', async () => {
    const cookie = await signedIn();
    const response = await endSession(
      {
        client_id: 'notes-app',
        post_logout_redirect_uri: RETURN_URI,
        state: STATE,
      },
      cookie
    );

    // The record holds the checked request, the session and what the step
    // shows, never a hint.
    const record = await expectConfirm(response);
    expect(record).toMatchObject({
      request: {
        client_id: 'notes-app',
        post_logout_redirect_uri: RETURN_URI,
        state: STATE,
      },
      carriedSession: { userId: USER_ID, sid: SID },
      client: { declaredName: 'Notes' },
      personal: {
        accounts: [{ identifier: 'alice@example.com', current: true }],
      },
    });
    // The URL carries the interaction's id and nothing of the request.
    expect(response.headers.location).not.toContain('?');
    // The interaction is bound to this browser by its flow cookie.
    expect(
      setCookies(response).some((line) => line.startsWith('__Host-qauth_flow='))
    ).toBe(true);

    const created = eventOf('urn:qauth:event:interaction.created:v1-rc.0');
    expect(created.data).toMatchObject({
      purpose: 'logout',
      step: LOGOUT_CONFIRM,
    });
    expect(created.options).toMatchObject({
      userId: USER_ID,
      clientId: 'notes-app',
    });
  });

  it('asks the person to confirm when a valid hint names another account', async () => {
    const cookie = await signedIn();
    const response = await endSession({ id_token_hint: 'hint.bob' }, cookie);
    await expectConfirm(response);
  });

  it('asks the person to confirm when a valid hint names the account but another session by its sid, a suspect request (RP-Initiated Logout 1.0 §2)', async () => {
    const cookie = await signedIn();
    const response = await endSession(
      {
        id_token_hint: 'hint.alice.other-session',
        post_logout_redirect_uri: RETURN_URI,
        state: STATE,
      },
      cookie
    );
    await expectConfirm(response);
  });

  it('asks the person to confirm when a valid hint of the account carries no sid: it names no session', async () => {
    const cookie = await signedIn();
    const response = await endSession(
      { id_token_hint: 'hint.alice.no-sid' },
      cookie
    );
    await expectConfirm(response);
  });

  it.each(['deleted-app', 'disabled-app', 'suspended-app'])(
    'asks the person to confirm when a valid hint names the account but its client (%s) may no longer be used',
    async (clientId) => {
      const cookie = await signedIn();
      const response = await endSession(
        { id_token_hint: `hint.alice.${clientId}` },
        cookie
      );
      // No client is shown: the request names none the realm trusts.
      expect(await expectConfirm(response)).not.toHaveProperty('client');
    }
  );
});

describe('a malformed request (#675)', () => {
  it.each([
    ['a repeated parameter', 'state=a&state=b'],
    ['a repeated hint', 'id_token_hint=x&id_token_hint=y'],
    ['an over-long hint', `id_token_hint=${'a'.repeat(8193)}`],
    ['an over-long ui_locales', `ui_locales=${'a'.repeat(257)}`],
    ['a return URI that is no URL', 'post_logout_redirect_uri=not%20a%20url'],
  ])(
    'refuses %s with a 400 validation_error problem, as GET and as POST',
    async (_label, raw) => {
      const cookie = await signedIn();
      const get = await app.inject({
        method: 'GET',
        url: `/oauth/end-session?${raw}`,
        headers: { cookie },
      });
      expect(get.statusCode).toBe(400);
      expect(get.json()).toMatchObject({ code: 'validation_error' });
      const post = await app.inject({
        method: 'POST',
        url: '/oauth/end-session',
        headers: {
          cookie,
          'content-type': 'application/x-www-form-urlencoded',
        },
        payload: raw,
      });
      expect(post.statusCode).toBe(400);
      expect(post.json()).toMatchObject({ code: 'validation_error' });
      expect(sessions.service.revoke).not.toHaveBeenCalled();
      expect(eventTypes()).toEqual([]);
    }
  );
});

describe('the status page (#675)', () => {
  it('says signed in while the browser holds a session, and signed out once it does not', async () => {
    const cookie = await signedIn();
    const inside = await app.inject({
      method: 'GET',
      url: '/oauth/end-session/status',
      headers: { cookie },
    });
    expect(inside.statusCode).toBe(200);
    expect(inside.headers['content-type']).toMatch(/^text\/html/);
    expect(inside.body).toContain('You are still signed in');

    const outside = await app.inject({
      method: 'GET',
      url: '/oauth/end-session/status',
    });
    expect(outside.statusCode).toBe(200);
    expect(outside.body).toContain('You are signed out');
  });

  it('takes no parameter: whatever the query says, the page says only the truth', async () => {
    const response = await app.inject({
      method: 'GET',
      url: `/oauth/end-session/status?${query({ message: 'Your account is locked', state: STATE })}`,
    });
    expect(response.statusCode).toBe(200);
    expect(response.body).toContain('You are signed out');
    expect(response.body).not.toContain('locked');
    expect(response.body).not.toContain(STATE);
  });
});

describe("the realm's error page (#1106)", () => {
  const ERROR_PAGE = '/ui/error';

  beforeEach(async () => {
    await app.close();
    errorPage = ERROR_PAGE;
    app = await buildApp();
  });

  /** The error page's query a response sends the browser to: no page of the auth server's. */
  function errorPageQuery(
    response: LightMyRequestResponse
  ): [string, string][] {
    expect(response.statusCode, response.body).toBe(303);
    expect(response.body).toBe('');
    expect(response.headers['cache-control']).toBe('no-store');
    const location = new URL(String(response.headers.location));
    expect(location.origin + location.pathname).toBe(`${ISSUER}${ERROR_PAGE}`);
    return [...location.searchParams];
  }

  it('sends a refused request to it with logout_refused and the trace id, and ends nothing', async () => {
    const cookie = await signedIn();
    const response = await endSession(
      {
        client_id: 'notes-app',
        post_logout_redirect_uri: 'https://evil.example/landing',
      },
      cookie
    );
    expect(errorPageQuery(response)).toEqual([
      ['code', 'logout_refused'],
      ['trace_id', 'req-1'],
    ]);
    expect(String(response.headers.location)).not.toContain('evil.example');
    expect(sessions.service.revoke).not.toHaveBeenCalled();
  });

  it('sends a logout with no return URI to it, signed out, instead of the signed-out page', async () => {
    expect(errorPageQuery(await endSession({}))).toEqual([
      ['code', 'logout_finished'],
      ['trace_id', 'req-1'],
      ['signed_out', 'true'],
    ]);
    const cookie = await signedIn();
    const ended = await endSession({ id_token_hint: 'hint.alice' }, cookie);
    expect(errorPageQuery(ended)).toContainEqual(['signed_out', 'true']);
    expect(sessions.service.revoke).toHaveBeenCalledTimes(1);
  });

  it('tells it that one account is signed out while the browser holds another', async () => {
    await signedIn();
    const { session } = await sessions.signIn({
      realmId: REALM.id,
      userId: OTHER_USER_ID,
      side: { identifier: 'bob@example.com' },
    });
    const cookie = await browserSessionsCookie(
      app,
      REALM.id,
      [session.sid, SID],
      session.sid
    );

    const ended = await endSession({ id_token_hint: 'hint.alice' }, cookie);

    const query = errorPageQuery(ended);
    expect(query).toContainEqual(['signed_out', 'false']);
    expect(query).toContainEqual(['accounts', 'one']);
  });

  it('names the host of an app the operator did not set up as text, with no link to it', async () => {
    const response = await endSession({
      client_id: 'dcr-app',
      post_logout_redirect_uri: DCR_RETURN_URI,
      state: STATE,
    });
    expect(errorPageQuery(response)).toEqual([
      ['code', 'logout_finished'],
      ['trace_id', 'req-1'],
      ['signed_out', 'true'],
      ['host', 'registered.example.net'],
    ]);
    expect(String(response.headers.location)).not.toContain(STATE);
  });

  it('still sends the browser back to an app the operator set up', async () => {
    const response = await endSession({
      id_token_hint: 'hint.alice',
      post_logout_redirect_uri: RETURN_URI,
      state: STATE,
    });
    expect(response.statusCode).toBe(303);
    expect(response.headers.location).toBe(`${RETURN_URI}?state=${STATE}`);
  });

  it('sends the status page to it with the truth about this browser', async () => {
    const cookie = await signedIn();
    const inside = await app.inject({
      method: 'GET',
      url: '/oauth/end-session/status',
      headers: { cookie },
    });
    expect(errorPageQuery(inside)).toEqual([
      ['code', 'logout_finished'],
      ['trace_id', 'req-1'],
      ['signed_out', 'false'],
    ]);
    const outside = await app.inject({
      method: 'GET',
      url: `/oauth/end-session/status?${query({ signed_out: 'false' })}`,
    });
    expect(errorPageQuery(outside)).toContainEqual(['signed_out', 'true']);
  });

  it('keeps the confirm step, which has an interaction to answer', async () => {
    await expectConfirm(await endSession({}, await signedIn()));
  });
});

describe('the issuer of the hint (#675)', () => {
  it('reads the hint with the realm’s issuer, never one the request names', async () => {
    await endSession({ id_token_hint: 'hint.bob' });
    expect(verifyIdTokenHint).toHaveBeenCalledWith(
      { id: REALM.id, issuer: ISSUER },
      'hint.bob'
    );
  });
});
