import {
  fipaStepNameOf,
  REGISTRATION_NOT_ALLOWED,
  type RoundResult,
  type SignInTransaction,
  type StepOffer,
} from '@qauth-labs/fastify-plugin-sign-in-engine';
import { stepUrn } from '@qauth-labs/shared-interaction-contract';
import type { FastifyInstance, FastifyRequest } from 'fastify';
import { beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../../config/env', () => ({
  env: {
    NODE_ENV: 'test',
    REDIRECT_URI_CUSTOM_SCHEMES: [],
    FIRST_PARTY_AUTH_SESSION_TTL: 600,
    SESSION_COOKIE_TTL: 86400,
  },
}));

vi.mock('./user-events', async (importOriginal) => {
  const actual = await importOriginal<typeof import('./user-events')>();
  const { checkedEmitUserEvent } = await import('../../testing/user-events');
  return {
    ...actual,
    emitUserEvent: vi.fn(checkedEmitUserEvent(actual.userEventFor)),
  };
});

vi.mock('./authorization-code', async (importOriginal) => {
  const actual = await importOriginal<typeof import('./authorization-code')>();
  return {
    ...actual,
    mintAuthorizationCode: vi.fn(async () => ({ code: 'code-1' })),
  };
});

import {
  createMemoryInteractionRedis,
  type MemoryInteractionRedis,
} from '../../testing/interaction-redis';
import { testPolicyStore } from '../../testing/realm-policies';
import { testRealm } from '../../testing/request-realm';
import { REDIS_KEYS } from '../constants';
import { type AuthSessionState, takeAuthSession } from './auth-session';
import type { ChallengeClient } from './authorization-challenge-request';
import {
  type ChallengeRoundAnswer,
  createChallengeRounds,
} from './authorization-challenge-round';
import { mintAuthorizationCode } from './authorization-code';
import type {
  InteractionEngines,
  RoundRequestChecks,
} from './interaction-engines';
import { emitUserEvent } from './user-events';

/**
 * The rounds of the authorization challenge endpoint (#665; ADR-017
 * Decisions 3, 4 and 8) over a stand-in engine that runs the endpoint's
 * request checks where the real one does (rule 4, after its limiters) and
 * then answers what each test sets: what each engine result is answered on
 * the wire, what the transaction keeps between rounds, and that every answer
 * carries `iss` and no `error_description`.
 */

const ISSUER = 'https://auth.example.com';
const REALM = testRealm({
  id: '0199a000-0000-7000-8000-000000000001',
  issuer: ISSUER,
});
const CLIENT_ID = 'notes-backend';
const USER = '0199a000-0000-7000-8000-0000000000a1';
const END_USER_IP = '203.0.113.9';
const CHALLENGE = 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM';
const PASSWORD = stepUrn('password');
const PASSWORD_RESET = stepUrn('password_reset');
const EMAIL_CODE = stepUrn('email_code');
const LISTING = [PASSWORD, PASSWORD_RESET, EMAIL_CODE].join(',');

const emitMock = vi.mocked(emitUserEvent);
const mintMock = vi.mocked(mintAuthorizationCode);

/** The stored row of an operator-flagged `native_backend` client. */
const CLIENT = {
  id: 'client-row-1',
  clientId: CLIENT_ID,
  clientSecretHash: '',
  enabled: true,
  suspended: false,
  grantTypes: ['authorization_code', 'refresh_token'],
  scopes: ['openid', 'profile'],
  audience: null,
  tokenEndpointAuthMethod: 'private_key_jwt',
  firstPartyProfile: 'native_backend',
  firstPartyPolicy: { flows: ['login', 'register', 'reset'] },
  developerId: null,
  isAgent: false,
  dynamicRegisteredAt: null,
  metadata: null,
  environment: 'production',
  redirectUris: [],
} as unknown as ChallengeClient;

/** A round 0 request that passes every check. */
const ROUND_0 = {
  response_type: 'code',
  code_challenge: CHALLENGE,
  code_challenge_method: 'S256',
  scope: 'openid',
  interaction_types_supported: LISTING,
};

/** A transaction as the engine hands it back. */
function transaction(
  extra: Partial<SignInTransaction> = {}
): SignInTransaction {
  return {
    v: 1,
    realmId: REALM.id,
    clientId: CLIENT_ID,
    createdAt: Date.now(),
    verified: [],
    ...extra,
  } as SignInTransaction;
}

/** An offer of `step`, with `alternatives` and an `error` when its answer was refused. */
function offer(
  step: string,
  alternatives: string[] = [],
  error?: string
): StepOffer {
  return {
    current: { step, params: {}, ...(error === undefined ? {} : { error }) },
    alternatives: alternatives.map((name) => ({ step: name, params: {} })),
  } as unknown as StepOffer;
}

const stepResult = (o: StepOffer, t = transaction()): RoundResult =>
  ({ kind: 'step', transaction: t, offer: o, personal: {} }) as RoundResult;

/**
 * Engines whose rounds run the endpoint's request checks, as the engine's
 * rule 4 does, unless `limited` throttles first (rule 3), then answer
 * `next`.
 */
function fakeEngines(next: () => RoundResult, limited?: () => RoundResult) {
  let checks: RoundRequestChecks | undefined;
  const advance = vi.fn(
    async (
      found: SignInTransaction | null,
      answer: { step: string } | null,
      context: { flow?: 'register' | 'reset' }
    ): Promise<RoundResult> => {
      if (limited !== undefined) return limited();
      if (checks === undefined) throw new Error('no request checks');
      const answered =
        answer === null ? undefined : fipaStepNameOf(answer.step);
      // A round 0 transaction carries the flow it was started for, as the engine's does.
      const started = transaction(
        context.flow === undefined ? {} : { flow: context.flow }
      );
      const verdict = await checks({
        realmId: REALM.id,
        clientId: CLIENT_ID,
        transaction: found ?? started,
        ...(answered === undefined ? {} : { answered }),
        environment: 'production',
      } as never);
      if (verdict.kind === 'refuse') {
        return {
          kind: 'refused',
          reason: 'request_refused',
          code: verdict.code,
          transaction: found ?? started,
        } as RoundResult;
      }
      if (verdict.kind === 'redirect')
        return { kind: 'redirect', reason: 'request' } as RoundResult;
      return next();
    }
  );
  const engines = {
    of: () => ({ advance }),
    sendCode: () => vi.fn(),
    checkRequest: (_request: FastifyRequest, given: RoundRequestChecks) => {
      checks = given;
    },
    forRequest: (
      _request: FastifyRequest,
      rounds: () => Promise<RoundResult>
    ) => rounds(),
  } as unknown as InteractionEngines;
  return { engines, advance };
}

let memory: MemoryInteractionRedis;

function stub() {
  memory = createMemoryInteractionRedis();
  return {
    redis: memory,
    sessionEpochs: { lastReset: vi.fn(async () => null) },
    sessionService: { revoke: vi.fn(async () => ({ outcome: 'ended' })) },
    log: { warn: vi.fn(), error: vi.fn() },
    policyStore: testPolicyStore(),
    repositories: {
      protectedResources: { listForRequest: vi.fn(async () => []) },
      realmScopes: { listByRealm: vi.fn(async () => []) },
      userRequiredActions: { listForUser: vi.fn(async () => []) },
    },
    db: {
      transaction: vi.fn(async (run: (tx: unknown) => unknown) => run('tx')),
    },
  } as unknown as FastifyInstance;
}

const request = {
  headers: { 'user-agent': 'notes-backend/1.0' },
  ip: '198.51.100.7',
  log: { debug: vi.fn(), info: vi.fn(), warn: vi.fn(), error: vi.fn() },
} as unknown as FastifyRequest;

/** Run a round of `fastify` over `engines`. */
function round(
  fastify: FastifyInstance,
  engines: InteractionEngines,
  body: Record<string, string>,
  taken: AuthSessionState | null = null,
  client: ChallengeClient = CLIENT,
  dpopJkt: string | null = null
): Promise<ChallengeRoundAnswer> {
  return createChallengeRounds(fastify, { engines }).run(
    { ...request, server: fastify } as FastifyRequest,
    {
      realm: REALM,
      client,
      body,
      endUserIp: END_USER_IP,
      peerIp: '198.51.100.7',
      environment: 'production',
      receivedAt: Date.now(),
      taken,
      dpopJkt,
    }
  );
}

/** Take a handle as the route does, for the next round. */
async function take(
  fastify: FastifyInstance,
  handle: unknown
): Promise<AuthSessionState> {
  const result = await takeAuthSession(
    fastify.redis,
    {
      realmId: REALM.id,
      clientId: CLIENT_ID,
      handle: handle as string,
      endUserIp: END_USER_IP,
    },
    request.log
  );
  if (!result.taken)
    throw new Error(`expected the handle to be taken, got ${result.reason}`);
  return result.state;
}

/** Every answer of the endpoint: `iss`, and no prose (ADR-017 Decision 3). */
function expectWire(answer: ChallengeRoundAnswer) {
  expect(answer.body['iss']).toBe(ISSUER);
  expect(answer.body).not.toHaveProperty('error_description');
}

/** The data of the last event of `type`. */
function lastEvent(type: string): unknown {
  const call = emitMock.mock.calls.filter(([, name]) => name === type).at(-1);
  return call?.[2];
}

beforeEach(() => {
  emitMock.mockClear();
  mintMock.mockClear();
});

describe('round 0', () => {
  it('answers 503 and runs no round when the time it begins cannot be read', async () => {
    const fastify = stub();
    vi.spyOn(fastify.redis, 'time').mockRejectedValueOnce(
      new Error('redis down')
    );
    const { engines, advance } = fakeEngines(() => {
      throw new Error('no round may run');
    });

    const answer = await round(fastify, engines, ROUND_0);

    expect(answer).toMatchObject({
      status: 503,
      body: { error: 'temporarily_unavailable' },
    });
    expect(advance).not.toHaveBeenCalled();
  });

  it('answers an eager password that completes the sign-in with the code, in one call', async () => {
    const fastify = stub();
    const authTime = Date.now() - 1000;
    const { engines, advance } = fakeEngines(
      () =>
        ({
          kind: 'complete',
          transaction: null,
          signIn: { subject: USER, amr: ['pwd'], authTime },
        }) as RoundResult
    );

    const answer = await round(fastify, engines, {
      ...ROUND_0,
      nonce: 'n-1',
      state: 's-1',
      qauth_interaction_type: PASSWORD,
      login_hint: 'alice@example.com',
      password: 'correct horse',
    });

    expect(answer).toEqual({
      status: 200,
      body: { authorization_code: 'code-1', iss: ISSUER },
      step: 'initial',
      outcome: 'code',
    });
    // The eager answer reached the engine, with the hint and the listing's steps.
    expect(advance).toHaveBeenCalledWith(
      null,
      expect.objectContaining({ step: PASSWORD, encoding: 'form' }),
      expect.objectContaining({
        loginHint: 'alice@example.com',
        serves: expect.arrayContaining([
          'identifier',
          'password',
          'email_code',
          'password_reset',
        ]),
        endUserIp: END_USER_IP,
      })
    );
    expect(mintMock).toHaveBeenCalledWith(
      fastify,
      expect.objectContaining({
        issuedVia: 'authorization_challenge',
        realmId: REALM.id,
        challengeRedirectUri: null,
        codeChallenge: CHALLENGE,
        codeChallengeMethod: 'S256',
        oauthClientId: 'client-row-1',
        userId: USER,
        scopes: ['openid'],
        resource: [],
        nonce: 'n-1',
        state: 's-1',
        authTime,
        amr: ['pwd'],
        consentBasis: 'administrative',
        spawnAudience: null,
        remembered: true,
        // No browser holds a session here: the code names a logout-only
        // session of the app's sign-in (#665), which its refresh family is
        // bound to, and whose end caps that family.
        sessionExpiresAt: expect.any(Number),
        session: expect.objectContaining({
          realmId: REALM.id,
          logoutOnly: 'app_sign_in',
          ipAddress: END_USER_IP,
          userAgent: null,
          recoveryCodeUsed: false,
          newCredentialIds: [],
        }),
      }),
      'tx'
    );
    const grant = mintMock.mock.calls[0]?.[1] as {
      sessionExpiresAt: number;
      session: { expiresAt: number };
    };
    expect(grant.session.expiresAt).toBe(grant.sessionExpiresAt);
    expect(grant.sessionExpiresAt).toBeGreaterThan(Date.now());
    expect(lastEvent('urn:qauth:event:consent.administrative:v1-rc.0')).toEqual(
      {
        basis: 'native_backend',
        scopes: ['openid'],
        path: '/oauth/authorize-challenge',
      }
    );
    expect(
      lastEvent('urn:qauth:event:authorization.completed:v1-rc.0')
    ).toEqual({});
    // No transaction was started: nothing to go on with.
    expect(memory.strings.size).toBe(0);
  });

  it('answers the next step 403 insufficient_authorization with a handle the next round takes (FiPA draft-04 §5.2.2.1)', async () => {
    const fastify = stub();
    const { engines } = fakeEngines(() =>
      stepResult(offer('password', ['password_reset']))
    );

    const answer = await round(fastify, engines, {
      ...ROUND_0,
      login_hint: 'alice@example.com',
    });

    expect(answer.status).toBe(403);
    expect(answer.body).toEqual({
      error: 'insufficient_authorization',
      iss: ISSUER,
      auth_session: expect.stringMatching(/^[A-Za-z0-9_-]{43}$/),
      interaction_type_required: PASSWORD,
      qauth_interaction_types_offered: [PASSWORD, PASSWORD_RESET],
      qauth_interaction_params: { [PASSWORD]: {}, [PASSWORD_RESET]: {} },
    });
    expectWire(answer);
    const state = await take(fastify, answer.body['auth_session']);
    expect(state.signIn).toMatchObject({
      step: { name: PASSWORD, alternatives: [PASSWORD_RESET] },
      listing: [PASSWORD, PASSWORD_RESET, EMAIL_CODE],
      request: { response_type: 'code', login_hint: 'alice@example.com' },
    });
  });

  it('ends the session and answers invalid_session when the password changed during the round', async () => {
    const fastify = stub();
    mintMock.mockResolvedValueOnce({ code: 'code-1', sid: 'app-sign-in-sid' });
    const { engines } = fakeEngines(() => {
      memory.strings.set(REDIS_KEYS.PASSWORD_CHANGED(REALM.id, USER), {
        value: String(Date.now() + 1),
      });
      return {
        kind: 'complete',
        transaction: null,
        signIn: { subject: USER, amr: ['pwd'], authTime: Date.now() },
      } as RoundResult;
    });

    const answer = await round(fastify, engines, {
      ...ROUND_0,
      qauth_interaction_type: PASSWORD,
      login_hint: 'alice@example.com',
      password: 'the old one',
    });

    expect(answer).toMatchObject({
      status: 400,
      body: { error: 'invalid_session' },
    });
    expect(answer.body).not.toHaveProperty('authorization_code');
    expect(fastify.sessionService.revoke).toHaveBeenCalledWith(
      expect.objectContaining({
        realmId: REALM.id,
        sid: 'app-sign-in-sid',
        userId: USER,
      })
    );
  });

  it('answers a wrong eager password with the same step and invalid_credentials, counting it', async () => {
    const fastify = stub();
    const { engines } = fakeEngines(() =>
      stepResult(offer('password', ['password_reset'], 'invalid_credentials'))
    );

    const answer = await round(fastify, engines, {
      ...ROUND_0,
      qauth_interaction_type: PASSWORD,
      login_hint: 'alice@example.com',
      password: 'wrong',
    });

    expect(answer.body).toMatchObject({
      error: 'insufficient_authorization',
      interaction_type_required: PASSWORD,
      qauth_interaction_error: 'invalid_credentials',
    });
    expect((await take(fastify, answer.body['auth_session'])).failures).toEqual(
      { [PASSWORD]: 1 }
    );
  });

  it('ignores an eager answer to a step the client did not list (ADR-017 Decision 4)', async () => {
    const fastify = stub();
    const { engines, advance } = fakeEngines(() =>
      stepResult(offer('password_reset'))
    );

    const answer = await round(fastify, engines, {
      ...ROUND_0,
      interaction_types_supported: PASSWORD_RESET,
      login_hint: 'alice@example.com',
      qauth_interaction_type: PASSWORD,
      password: 'x',
    });

    expect(advance).toHaveBeenCalledWith(null, null, expect.anything());
    expect(
      lastEvent('urn:qauth:event:authorize_challenge.request_rejected:v1-rc.0')
    ).toBe(undefined);
    expectWire(answer);
  });

  it('starts a reset with its marker and a registration with prompt=create', async () => {
    const fastify = stub();
    const { engines, advance } = fakeEngines(() =>
      stepResult(offer('password'))
    );

    await round(fastify, engines, {
      ...ROUND_0,
      qauth_interaction_type: PASSWORD_RESET,
    });
    expect(advance).toHaveBeenLastCalledWith(
      null,
      null,
      expect.objectContaining({ flow: 'reset' })
    );
    await round(fastify, engines, { ...ROUND_0, prompt: 'create' });
    expect(advance).toHaveBeenLastCalledWith(
      null,
      null,
      expect.objectContaining({ flow: 'register' })
    );
  });
});

describe('redirect_to_web (ADR-017 Decision 4)', () => {
  it.each<[string, Record<string, string | undefined>, string]>([
    [
      'no interaction_types_supported',
      { interaction_types_supported: undefined },
      'no_interaction_types',
    ],
    ['prompt=consent', { prompt: 'consent' }, 'prompt_consent'],
    [
      'a reset under max_age',
      { qauth_interaction_type: PASSWORD_RESET, max_age: '300' },
      'fresh_sign_in',
    ],
    [
      'a registration under prompt=login',
      { prompt: 'create login' },
      'fresh_sign_in',
    ],
  ])(
    'sends %s to a browser, starting nothing (FiPA draft-04 §5.2.2.1, §5.2.2.1.1)',
    async (_case, overrides, reason) => {
      const fastify = stub();
      const { engines } = fakeEngines(() => stepResult(offer('password')));
      const body = Object.fromEntries(
        Object.entries({ ...ROUND_0, ...overrides }).filter(
          ([, value]) => value !== undefined
        )
      ) as Record<string, string>;

      const answer = await round(fastify, engines, body);

      expect(answer).toEqual({
        status: 403,
        body: { error: 'redirect_to_web', iss: ISSUER },
        step: 'initial',
        outcome: 'redirect_to_web',
      });
      expect(
        lastEvent(
          'urn:qauth:event:authorize_challenge.redirected_to_web:v1-rc.0'
        )
      ).toMatchObject({ reason });
      expect(memory.strings.size).toBe(0);
    }
  );

  it('sends a round without PKCE to a browser with no request_uri, for a client whose operator waived PKCE (FiPA draft-04 §5.2.2.1.1)', async () => {
    const fastify = stub();
    const { engines } = fakeEngines(() => stepResult(offer('password')));
    const waived = {
      ...CLIENT,
      firstPartyPolicy: {
        flows: ['login', 'register', 'reset'],
        pkce_required: false,
      },
    } as ChallengeClient;
    const body = Object.fromEntries(
      Object.entries({
        ...ROUND_0,
        code_challenge: undefined,
        code_challenge_method: undefined,
        interaction_types_supported: undefined,
      }).filter(([, value]) => value !== undefined)
    ) as Record<string, string>;

    const answer = await round(fastify, engines, body, null, waived);

    expect(answer).toEqual({
      status: 403,
      body: { error: 'redirect_to_web', iss: ISSUER },
      step: 'initial',
      outcome: 'redirect_to_web',
    });
    expect(memory.strings.size).toBe(0);
  });

  it('sends a step the client did not list to a browser', async () => {
    const fastify = stub();
    const { engines } = fakeEngines(() => stepResult(offer('identifier')));

    const answer = await round(fastify, engines, ROUND_0);

    expect(answer.body).toEqual({ error: 'redirect_to_web', iss: ISSUER });
    expect(
      lastEvent('urn:qauth:event:authorize_challenge.redirected_to_web:v1-rc.0')
    ).toMatchObject({ reason: 'step_not_offered' });
  });

  it('never answers a throttle so: the limits run before the request checks', async () => {
    const fastify = stub();
    const { engines } = fakeEngines(
      () => stepResult(offer('password')),
      () =>
        ({
          kind: 'refused',
          reason: 'throttled',
          retryAfterSeconds: 30,
          transaction: transaction(),
        }) as RoundResult
    );

    const answer = await round(fastify, engines, {
      ...ROUND_0,
      interaction_types_supported: undefined as never,
      prompt: 'consent',
    });

    expect(answer).toEqual({
      status: 429,
      body: { error: 'temporarily_unavailable', iss: ISSUER },
      retryAfter: 30,
      step: 'initial',
      outcome: 'temporarily_unavailable',
    });
  });
});

describe('the other outcomes', () => {
  it.each<[string, Record<string, string>, number, string]>([
    [
      'response_type=token',
      { response_type: 'token' },
      400,
      'unsupported_response_type',
    ],
    [
      'acr_values',
      { acr_values: 'urn:example:loa:2' },
      400,
      'unmet_authentication_requirements',
    ],
    ['prompt=none', { prompt: 'none' }, 400, 'login_required'],
    [
      'a missing PKCE challenge',
      { code_challenge: '' },
      400,
      'invalid_request',
    ],
  ])(
    'answers %s with its own error, and no prose',
    async (_case, overrides, status, error) => {
      const fastify = stub();
      const { engines } = fakeEngines(() => stepResult(offer('password')));

      const answer = await round(fastify, engines, {
        ...ROUND_0,
        ...overrides,
      });

      expect(answer).toMatchObject({ status, body: { error, iss: ISSUER } });
      expectWire(answer);
    }
  );

  it.each<[string, RoundResult, number, string]>([
    [
      'a registration the realm does not allow',
      {
        kind: 'refused',
        reason: 'request_refused',
        code: REGISTRATION_NOT_ALLOWED,
        transaction: transaction(),
      } as RoundResult,
      400,
      'unauthorized_client',
    ],
    [
      'a transaction the engine ended',
      {
        kind: 'refused',
        reason: 'transaction_ended',
        transaction: null,
        cause: 'subject_mismatch',
      } as RoundResult,
      400,
      'invalid_session',
    ],
    [
      'a store outage',
      {
        kind: 'refused',
        reason: 'unavailable',
        transaction: transaction(),
      } as RoundResult,
      503,
      'temporarily_unavailable',
    ],
    [
      'a malformed answer',
      {
        kind: 'refused',
        reason: 'invalid_answer',
        transaction: transaction(),
      } as RoundResult,
      400,
      'invalid_request',
    ],
    [
      'a step only a browser serves',
      { kind: 'redirect', reason: 'step_not_available' } as RoundResult,
      403,
      'redirect_to_web',
    ],
  ])('answers %s', async (_case, result, status, error) => {
    const fastify = stub();
    const { engines } = fakeEngines(() => result);

    const answer = await round(fastify, engines, ROUND_0);

    expect(answer).toMatchObject({ status, body: { error } });
    expectWire(answer);
    if (status === 503) expect(answer.retryAfter).toBe(5);
  });

  it('audits an answer that named another account as subject_mismatch', async () => {
    const fastify = stub();
    const { engines } = fakeEngines(
      () =>
        ({
          kind: 'refused',
          reason: 'transaction_ended',
          transaction: null,
          cause: 'subject_mismatch',
        }) as RoundResult
    );

    const answer = await round(fastify, engines, ROUND_0);

    expect(answer).toMatchObject({
      status: 400,
      body: { error: 'invalid_session' },
    });
    expect(
      lastEvent('urn:qauth:event:authorize_challenge.session_rejected:v1-rc.0')
    ).toMatchObject({ reason: 'subject_mismatch' });
  });

  it('issues no sign-in code to a client whose flows do not list login', async () => {
    const fastify = stub();
    const { engines } = fakeEngines(
      () =>
        ({
          kind: 'complete',
          transaction: null,
          signIn: { subject: USER, amr: ['pwd'], authTime: Date.now() },
        }) as RoundResult
    );
    const registrar = {
      ...CLIENT,
      firstPartyPolicy: { flows: ['register'] },
    } as unknown as ChallengeClient;

    const answer = await createChallengeRounds(fastify, { engines }).run(
      { ...request, server: fastify } as FastifyRequest,
      {
        realm: REALM,
        client: registrar,
        body: { ...ROUND_0, prompt: 'create' },
        endUserIp: END_USER_IP,
        peerIp: '198.51.100.7',
        environment: 'production',
        receivedAt: Date.now(),
        taken: null,
        dpopJkt: null,
      }
    );

    expect(answer).toMatchObject({
      status: 400,
      body: { error: 'unauthorized_client' },
    });
    expect(mintMock).not.toHaveBeenCalled();
    expect(
      lastEvent('urn:qauth:event:authorize_challenge.client_rejected:v1-rc.0')
    ).toMatchObject({
      reason: 'flow_not_allowed',
      flow: 'login',
    });
  });

  it('binds the code to the DPoP key the round proved, and to none without a proof (FiPA draft-04 §9.5.1)', async () => {
    const complete = () =>
      ({
        kind: 'complete',
        transaction: null,
        signIn: { subject: USER, amr: ['pwd'], authTime: Date.now() },
      }) as RoundResult;

    for (const dpopJkt of ['A'.repeat(43), null]) {
      mintMock.mockClear();
      await round(
        stub(),
        fakeEngines(complete).engines,
        ROUND_0,
        null,
        CLIENT,
        dpopJkt
      );
      expect(mintMock).toHaveBeenCalledExactlyOnceWith(
        expect.anything(),
        expect.objectContaining({ dpopJkt }),
        'tx'
      );
    }
  });

  it('binds the auth_session to the DPoP key round 0 proved (FiPA draft-04 §9.6.1)', async () => {
    const fastify = stub();
    const { engines } = fakeEngines(() => stepResult(offer('password')));
    const dpopJkt = 'A'.repeat(43);

    const answer = await round(
      fastify,
      engines,
      ROUND_0,
      null,
      CLIENT,
      dpopJkt
    );

    const presented = {
      realmId: REALM.id,
      clientId: CLIENT_ID,
      handle: answer.body['auth_session'] as string,
      endUserIp: END_USER_IP,
    };
    expect(
      await takeAuthSession(fastify.redis, presented, request.log)
    ).toMatchObject({
      taken: false,
      reason: 'dpop_missing_proof',
    });
    expect(
      await takeAuthSession(
        fastify.redis,
        { ...presented, dpopJkt },
        request.log
      )
    ).toMatchObject({ taken: true, state: { dpopJkt } });
  });

  it('mints a registration code with a logout-only session and no amr or auth_time', async () => {
    const fastify = stub();
    const { engines } = fakeEngines(
      () =>
        ({
          kind: 'complete',
          transaction: null,
          signIn: { subject: USER, registered: true },
        }) as RoundResult
    );

    await round(fastify, engines, { ...ROUND_0, prompt: 'create' });

    expect(mintMock).toHaveBeenCalledWith(
      fastify,
      expect.objectContaining({
        authTime: null,
        amr: null,
        session: expect.objectContaining({
          realmId: REALM.id,
          logoutOnly: 'registration',
          ipAddress: END_USER_IP,
          userAgent: null,
        }),
      }),
      'tx'
    );
  });

  it.each([
    ['a registration', { registered: true }, { prompt: 'create' }, 'register'],
    [
      'a reset',
      { recovered: true, epoch: 1 },
      { qauth_interaction_type: PASSWORD_RESET },
      'reset',
    ],
  ] as const)(
    'sends %s on to a browser, with no code, for a client that asks for MFA of its own (#1511)',
    async (_, members, parameters, flow) => {
      const run = async (mfa: string | null) => {
        const { engines } = fakeEngines(
          () =>
            ({
              kind: 'complete',
              transaction: null,
              signIn: { subject: USER, ...members },
            }) as RoundResult
        );
        const fastify = stub();
        return createChallengeRounds(fastify, { engines }).run(
          { ...request, server: fastify } as FastifyRequest,
          {
            realm: REALM,
            client: {
              ...CLIENT,
              signInPolicy: {
                methods: null,
                mfa,
                passkeyFirst: null,
                stepUp: { freshSignInSeconds: null },
              },
            } as unknown as ChallengeClient,
            body: { ...ROUND_0, ...parameters },
            endUserIp: END_USER_IP,
            peerIp: '198.51.100.7',
            environment: 'production',
            receivedAt: Date.now(),
            taken: null,
            dpopJkt: null,
          }
        );
      };

      expect(await run('required')).toMatchObject({
        status: 403,
        body: { error: 'redirect_to_web' },
      });
      expect(mintMock).not.toHaveBeenCalled();
      expect(
        lastEvent(
          'urn:qauth:event:authorize_challenge.redirected_to_web:v1-rc.0'
        )
      ).toMatchObject({ flow, reason: 'step_not_available' });

      expect(await run('optional')).toMatchObject({ status: 200 });
      expect(mintMock).toHaveBeenCalledTimes(1);
    }
  );

  it("records on an app sign-in's session the recovery code and new credentials its sign-in took (#665, #1064)", async () => {
    const fastify = stub();
    const authTime = Date.now() - 1000;
    const { engines } = fakeEngines(
      () =>
        ({
          kind: 'complete',
          transaction: null,
          signIn: {
            subject: USER,
            amr: ['pwd'],
            authTime,
            recoveryCode: true,
            newCredentials: ['cred-new-1'],
          },
        }) as RoundResult
    );

    await round(fastify, engines, {
      ...ROUND_0,
      qauth_interaction_type: PASSWORD,
      login_hint: 'alice@example.com',
      password: 'correct horse',
    });

    expect(mintMock).toHaveBeenCalledWith(
      fastify,
      expect.objectContaining({
        authTime,
        amr: ['pwd'],
        session: expect.objectContaining({
          logoutOnly: 'app_sign_in',
          recoveryCodeUsed: true,
          newCredentialIds: ['cred-new-1'],
        }),
      }),
      'tx'
    );
  });
});

describe('a later round', () => {
  /** Run round 0 to its 403 for `o`, and take its handle as the route would. */
  async function afterRound0(o: StepOffer) {
    const fastify = stub();
    const first = fakeEngines(() => stepResult(o));
    const answer = await round(fastify, first.engines, {
      ...ROUND_0,
      login_hint: 'a@b.co',
    });
    return { fastify, taken: await take(fastify, answer.body['auth_session']) };
  }

  it('answers the step the last 403 offered, with the frozen request and transaction', async () => {
    const { fastify, taken } = await afterRound0(
      offer('password', ['password_reset'])
    );
    const { engines, advance } = fakeEngines(() =>
      stepResult(offer('password'))
    );

    const answer = await round(
      fastify,
      engines,
      { qauth_interaction_type: PASSWORD, password: 'correct horse' },
      taken
    );

    expect(answer).toMatchObject({ status: 403, step: 'password' });
    expect(advance).toHaveBeenCalledWith(
      expect.objectContaining({ clientId: CLIENT_ID }),
      expect.objectContaining({ step: PASSWORD }),
      expect.objectContaining({ loginHint: 'a@b.co' })
    );
  });

  it('takes the only step offered when the request names none', async () => {
    const { fastify, taken } = await afterRound0(offer('password'));
    const { engines, advance } = fakeEngines(() =>
      stepResult(offer('password'))
    );

    await round(fastify, engines, { password: 'correct horse' }, taken);

    expect(advance).toHaveBeenCalledWith(
      expect.anything(),
      expect.objectContaining({ step: PASSWORD }),
      expect.anything()
    );
  });

  it.each<[string, Record<string, string>, string]>([
    [
      'a step that was not offered',
      { qauth_interaction_type: EMAIL_CODE, otp: '123456' },
      'answer_not_offered',
    ],
    [
      'no step when several were offered',
      { password: 'x' },
      'interaction_type_missing',
    ],
    [
      'a malformed answer',
      { qauth_interaction_type: PASSWORD },
      'invalid_answer',
    ],
  ])(
    'refuses %s with invalid_request and ends the transaction',
    async (_case, body, reason) => {
      const { fastify, taken } = await afterRound0(
        offer('password', ['password_reset'])
      );
      const { engines, advance } = fakeEngines(() =>
        stepResult(offer('password'))
      );

      const answer = await round(fastify, engines, body, taken);

      expect(answer).toMatchObject({
        status: 400,
        body: { error: 'invalid_request' },
      });
      expectWire(answer);
      expect(advance).not.toHaveBeenCalled();
      expect(
        lastEvent(
          'urn:qauth:event:authorize_challenge.request_rejected:v1-rc.0'
        )
      ).toMatchObject({ reason });
      expect(
        await fastify.redis.get(
          REDIS_KEYS.AUTH_SESSION_TRANSACTION(REALM.id, taken.transactionId)
        )
      ).toBeNull();
    }
  );

  it('ends the transaction at the fourth wrong answer to a step', async () => {
    const wrong = offer('password', [], 'invalid_credentials');
    const { fastify, taken: first } = await afterRound0(wrong);
    let taken = first;
    const { engines } = fakeEngines(() => stepResult(wrong));
    for (let failure = 2; failure <= 3; failure += 1) {
      const answer = await round(
        fastify,
        engines,
        { password: 'wrong' },
        taken
      );
      expect(answer.body['qauth_interaction_error']).toBe(
        'invalid_credentials'
      );
      taken = await take(fastify, answer.body['auth_session']);
    }

    const answer = await round(fastify, engines, { password: 'wrong' }, taken);

    expect(answer).toMatchObject({
      status: 400,
      body: { error: 'invalid_session' },
    });
    expect(
      lastEvent('urn:qauth:event:authorize_challenge.session_rejected:v1-rc.0')
    ).toMatchObject({
      reason: 'failures_exhausted',
      transactionId: taken.transactionId,
    });
  });

  it('answers a throttle 429 with a handle, so the transaction goes on after Retry-After', async () => {
    const { fastify, taken } = await afterRound0(offer('password'));
    const throttled = fakeEngines(
      () => stepResult(offer('password')),
      () =>
        ({
          kind: 'refused',
          reason: 'throttled',
          retryAfterSeconds: 12,
          transaction: transaction(),
        }) as RoundResult
    );

    const answer = await round(
      fastify,
      throttled.engines,
      { password: 'x' },
      taken
    );

    expect(answer).toMatchObject({
      status: 429,
      retryAfter: 12,
      body: { error: 'temporarily_unavailable', iss: ISSUER },
    });
    const next = await take(fastify, answer.body['auth_session']);
    expect(next.signIn).toMatchObject({ step: { name: PASSWORD } });
  });

  it('lists the transaction under the user a factor proved', async () => {
    const { fastify, taken } = await afterRound0(offer('password'));
    const { engines } = fakeEngines(() =>
      stepResult(
        offer('password'),
        transaction({ subject: USER, authTime: Date.now() })
      )
    );

    const answer = await round(fastify, engines, { password: 'right' }, taken);

    expect((await take(fastify, answer.body['auth_session'])).userId).toBe(
      USER
    );
  });

  it('completes the transaction before the code, and issues none for one that ended meanwhile', async () => {
    const { fastify, taken } = await afterRound0(offer('password'));
    const { engines } = fakeEngines(
      () =>
        ({
          kind: 'complete',
          transaction: null,
          signIn: { subject: USER, amr: ['pwd'], authTime: Date.now() },
        }) as RoundResult
    );

    const first = await round(fastify, engines, { password: 'right' }, taken);
    expect(first).toMatchObject({
      status: 200,
      body: { authorization_code: 'code-1' },
    });
    expect(first.body).not.toHaveProperty('auth_session');

    // The same state again: its transaction completed, so no second code.
    const again = await round(fastify, engines, { password: 'right' }, taken);
    expect(again).toMatchObject({
      status: 400,
      body: { error: 'invalid_session' },
    });
    expect(mintMock).toHaveBeenCalledTimes(1);
  });
});
