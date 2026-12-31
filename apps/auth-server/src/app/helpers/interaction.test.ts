import { Writable } from 'node:stream';

import { createTestSigner } from '@qauth-labs/fastify-plugin-signer/src/testing/memory-signer';
import {
  InvalidRequestError,
  TemporarilyUnavailableError,
} from '@qauth-labs/shared-errors';
import {
  INTERACTION_API_PREFIX,
  type RestartNotice,
  stepUrn,
  WALLET_LINK_START_PATH,
} from '@qauth-labs/shared-interaction-contract';
import { base32Encode } from '@qauth-labs/shared-validation';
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
  beforeAll,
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

import { defined } from '@qauth-labs/shared-testing/defined';
import { flowWalks } from '@qauth-labs/shared-testing/flow-walk';

import { buildLoggerOptions } from '../../config/logger';
import {
  browserSessionsCookie,
  createBrowserSessionFixture,
  sessionCookie,
} from '../../testing/browser-sessions';
import { createFakeCookieSigner } from '../../testing/cookie-keys';
import { createMemoryInteractionRedis } from '../../testing/interaction-redis';
import { testSignInPolicy } from '../../testing/realm-policies';
import { supplyRequestRealm, testRealm } from '../../testing/request-realm';
import {
  INTERACTION_MAX_RECORD_BYTES,
  INTERACTION_SWEEP_GRACE_MS,
  INTERACTION_UNANSWERED_TTL_MS,
  REDIS_KEYS,
} from '../constants';
import { createInteractionExpiryJob } from '../jobs/interaction-expiry';
import errorHandler from '../plugins/error-handler';
import {
  answerInteraction,
  cancelInteraction,
  continueAtStep,
  continueInteraction,
  type InteractionDecision,
  type InteractionState,
  readInteractionPersonalData,
  readInteractionStep,
  readRecoveryCodes,
  readTotpSetupKey,
  setInteractionLocale,
  startAccountInteraction,
  startInteraction,
  startMailedPassInteraction,
  switchInteractionUser,
} from './interaction';
import {
  type CarriedSession,
  IDENTIFIER_STEP,
  interactionIdHash,
  type InteractionStep,
  type InteractionTransaction,
  keptPersonalData,
  readInteractionRecord,
  takeInteractionTurn,
  writeInteractionState,
} from './interaction-record';
import { recordPasswordChange } from './password-change-cutoff';
import { answerRouteNotFound } from './request-bounds';
import {
  readSessionCookie,
  SESSION_COOKIE_NAME,
  verifySessionCookie,
} from './session-cookie';
import { emitUserEvent } from './user-events';

type SignInTransaction = NonNullable<InteractionState['signInTransaction']>;

/**
 * THE INTERACTION RECORD AND THE FLOW COOKIE (#592, ADR-019 Decision 6), as
 * unit tests on an in-memory Redis: who may read and answer an interaction,
 * the one generic refusal, the taking of the state, the rotation at
 * authentication, the user switch, and what reaches the log and the events.
 *
 * The routes below are test routes that call the helpers as the Interaction
 * API's routes will (#616, #628); the container suite
 * (`interaction.integration.test.ts`) drives the same rules on a real Redis
 * and Postgres.
 */

const REALM = testRealm({ id: '22222222-2222-4222-8222-222222222222' });
const USER_A = '11111111-1111-4111-8111-111111111111';
const USER_B = '33333333-3333-4333-8333-333333333333';
const FLOW_COOKIE = '__Host-qauth_flow';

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

const PASSWORD_STEP: InteractionStep = {
  name: stepUrn('password'),
  params: {},
  alternatives: [stepUrn('identifier')],
};
const SELECT_ACCOUNT_STEP: InteractionStep = {
  name: stepUrn('select_account'),
  params: {},
  alternatives: [],
};
const CONSENT_STEP: InteractionStep = {
  name: stepUrn('consent'),
  params: {},
  alternatives: [],
};
const IDENTIFIER: InteractionStep = {
  name: IDENTIFIER_STEP,
  params: {},
  alternatives: [],
};
const ADD_ACCOUNT = stepUrn('add_account');
/** The consent as the record holds it: with "Not you?" and "Use another account" (#619). */
const OFFERED_CONSENT: InteractionStep = {
  ...CONSENT_STEP,
  alternatives: [IDENTIFIER_STEP, ADD_ACCOUNT],
};

/** A decision as a test sends it in a request body. */
type DecisionSpec =
  | {
      kind: 'step';
      step: InteractionStep;
      amr?: string[];
      /** The sign-in engine's transaction to keep (#616). */
      signInTransaction?: SignInTransaction | null;
      personal?: Record<string, unknown>;
      /** Why the sign-in went back to its first step (#1081). */
      restartNotice?: RestartNotice;
    }
  | {
      kind: 'authenticated';
      userId: string;
      amr: string[];
      /** Absent: the sign-in finishes the interaction (#616). */
      step?: InteractionStep;
      personal?: Record<string, unknown>;
      /** The sign-in took a recovery code (#650, #663). */
      recoveryCodeUsed?: boolean;
      /** When the answer that completed it came in, as the engines give it. */
      issuedAt?: number;
    }
  /** A registration (#640) or a reset (#642) finished the interaction. */
  | { kind: 'registered'; userId: string; sessionEpoch: number }
  | { kind: 'finished' };

/**
 * The password accounts of the realm, by identifier: what the user switch's
 * lookup of a shown identifier finds (#964).
 */
const ACCOUNTS: Record<string, string> = {
  'alice@example.com': USER_A,
  'bob@example.com': USER_B,
};

interface Harness {
  app: FastifyInstance;
  redis: ReturnType<typeof createMemoryInteractionRedis>;
  sessions: ReturnType<typeof createBrowserSessionFixture>;
  /** The states `decide` saw, in order: one per processed answer. */
  decided: InteractionState[];
  /** Run inside `decide`, for a test that acts while the engine works. */
  duringDecide: { action?: () => Promise<void> };
  logs: string[];
  /** The account lookup by identifier (`userCredentials.findByRealmProviderSub`). */
  findCredential: ReturnType<typeof vi.fn>;
}

let harness: Harness;

async function buildHarness(): Promise<Harness> {
  const logs: string[] = [];
  const stream = new Writable({
    write(chunk, _encoding, callback) {
      logs.push(chunk.toString());
      callback();
    },
  });
  const loggerOptions = buildLoggerOptions({
    LOG_LEVEL: 'debug',
    LOG_PRETTY: false,
    NODE_ENV: 'test',
  }) as Exclude<ReturnType<typeof buildLoggerOptions>, boolean | undefined>;
  const app = Fastify({ logger: { ...loggerOptions, stream } });
  app.setValidatorCompiler(validatorCompiler);
  app.setSerializerCompiler(serializerCompiler);
  await app.register(errorHandler);
  app.setNotFoundHandler(answerRouteNotFound);
  supplyRequestRealm(app, REALM);
  const sessions = createBrowserSessionFixture();
  const redis = createMemoryInteractionRedis(sessions.redis);
  app.decorate('redis', redis as unknown as FastifyInstance['redis']);
  app.decorate('sessionService', sessions.service);
  app.decorate('sessionEpochs', sessions.epochs);
  // The session cookie is signed with the realm's cookie key (#493).
  app.decorate(
    'signer',
    sessions.signer as unknown as FastifyInstance['signer']
  );
  const findCredential = vi.fn(
    async (realmId: string, providerType: string, sub: string) => {
      const userId = ACCOUNTS[sub];
      return realmId === REALM.id &&
        providerType === 'password' &&
        userId !== undefined
        ? { userId, providerType, externalSub: sub }
        : undefined;
    }
  );
  app.decorate('repositories', {
    userCredentials: { findByRealmProviderSub: findCredential },
    // The accounts the session cookie lists are read as enabled (#548).
    users: {
      findById: vi.fn(async (_realmId: string, id: string) => ({
        id,
        enabled: true,
      })),
    },
  } as unknown as FastifyInstance['repositories']);
  const decided: InteractionState[] = [];
  const duringDecide: Harness['duringDecide'] = {};

  app.post('/start', async (request, reply) => {
    const body = (request.body ?? {}) as {
      step?: InteractionStep;
      personal?: object;
      request?: object;
      /** As `/oauth/authorize` starts one for a signed-in browser (#628, #964). */
      transaction?: InteractionTransaction;
      carriedSession?: CarriedSession;
    };
    return startInteraction(request, reply, {
      request: {
        ...AUTHORIZE_REQUEST,
        ...((request.query as object) ?? {}),
        ...(body.request ?? {}),
      },
      step: body.step ?? PASSWORD_STEP,
      ...(body.personal === undefined
        ? {}
        : { personal: body.personal as never }),
      ...(body.transaction === undefined
        ? {}
        : { transaction: body.transaction }),
      ...(body.carriedSession === undefined
        ? {}
        : { carriedSession: body.carriedSession }),
    });
  });
  // As the landing of a mailed pass link starts one (#637).
  app.post('/start-mailed-pass', async (request, reply) =>
    startMailedPassInteraction(request, reply, {
      request: {
        flow: 'reset',
        passHash: 'h'.repeat(43),
        addressHmac: 'address-hmac',
      },
      step: { name: stepUrn('password_reset'), params: {}, alternatives: [] },
    })
  );
  // As a wallet link's start sends a signed-out browser to one (#620, #844).
  app.post('/start-account', async (request, reply) => {
    const body = (request.body ?? {}) as { carriedSession?: CarriedSession };
    return startAccountInteraction(request, reply, {
      request: { intent: 'sign_in', returnTo: WALLET_LINK_START_PATH },
      step: IDENTIFIER,
      ...(body.carriedSession === undefined
        ? {}
        : { carriedSession: body.carriedSession }),
    });
  });
  app.get(`${INTERACTION_API_PREFIX}/:id`, async (request) =>
    readInteractionStep(request, (request.params as { id: string }).id)
  );
  app.get(`${INTERACTION_API_PREFIX}/:id/personal`, async (request) =>
    readInteractionPersonalData(request, (request.params as { id: string }).id)
  );
  // As the Interaction API's personal read and download read a new
  // recovery-code set's codes (#650): `?read=take` or `?read=peek`.
  app.get(`${INTERACTION_API_PREFIX}/:id/shown-once`, async (request) =>
    readInteractionPersonalData(
      request,
      (request.params as { id: string }).id,
      {
        shownOnce: (request.query as { read: 'take' | 'peek' }).read,
      }
    )
  );
  app.get(`${INTERACTION_API_PREFIX}/:id/recovery-codes`, async (request) => ({
    codes: await readRecoveryCodes(
      request,
      (request.params as { id: string }).id,
      'take'
    ),
  }));
  // As the Interaction API's QR and key reads read the set-up's key (#654).
  app.get(`${INTERACTION_API_PREFIX}/:id/totp-setup-key`, async (request) =>
    readTotpSetupKey(request, (request.params as { id: string }).id)
  );
  // As the Interaction API's step read reads (#1081): it takes the notice.
  app.get(`${INTERACTION_API_PREFIX}/:id/noticed`, async (request) =>
    readInteractionStep(request, (request.params as { id: string }).id, {
      takeNotice: true,
    })
  );
  const decideBy =
    (decision: DecisionSpec) =>
    async (state: InteractionState): Promise<InteractionDecision> => {
      decided.push(state);
      const action = duringDecide.action;
      duringDecide.action = undefined;
      if (action !== undefined) await action();
      if (decision.kind === 'authenticated') {
        return {
          kind: 'authenticated',
          signIn: {
            userId: decision.userId,
            amr: decision.amr,
            identifier: 'alice@example.com',
            ...(decision.recoveryCodeUsed === undefined
              ? {}
              : { recoveryCodeUsed: decision.recoveryCodeUsed }),
            ...(decision.issuedAt === undefined
              ? {}
              : { issuedAt: decision.issuedAt }),
          },
          ...(decision.step === undefined ? {} : { step: decision.step }),
          ...(decision.personal === undefined
            ? {}
            : { personal: decision.personal }),
        };
      }
      return decision;
    };
  app.post(`${INTERACTION_API_PREFIX}/:id/answer`, async (request, reply) => {
    const { revision, decision } = request.body as {
      revision: number;
      decision: DecisionSpec;
    };
    return answerInteraction(
      request,
      reply,
      { id: (request.params as { id: string }).id, revision },
      decideBy(decision)
    );
  });
  // As the Interaction API's routes call them (#616): by the step's CSRF value.
  app.post(
    `${INTERACTION_API_PREFIX}/:id/csrf-answer`,
    async (request, reply) => {
      const { csrf, decision } = request.body as {
        csrf?: unknown;
        decision: DecisionSpec;
      };
      return answerInteraction(
        request,
        reply,
        { id: (request.params as { id: string }).id, csrf },
        decideBy(decision)
      );
    }
  );
  app.post(
    `${INTERACTION_API_PREFIX}/:id/csrf-cancel`,
    async (request, reply) =>
      cancelInteraction(request, reply, (request.params as { id: string }).id, {
        csrf: (request.body as { csrf?: unknown } | undefined)?.csrf,
      })
  );
  // As the authorization request goes on after a finish (#628): the next
  // interaction of the request, from what the finish left. The finishing
  // decision is `finished`, or the one the body names (a sign-in, #650).
  const finishingOf = (request: FastifyRequest): DecisionSpec =>
    (request.body as { decision?: DecisionSpec } | undefined)?.decision ?? {
      kind: 'finished',
    };
  app.post(
    `${INTERACTION_API_PREFIX}/:id/finish-and-continue`,
    async (request, reply) => {
      const result = await answerInteraction(
        request,
        reply,
        { id: (request.params as { id: string }).id, revision: 0 },
        decideBy(finishingOf(request))
      );
      if (result.kind !== 'finished' || result.purpose !== 'authorization')
        return result;
      const next = await continueInteraction(
        request,
        reply,
        result.continuation,
        {
          request: result.request,
          step: { name: IDENTIFIER_STEP, params: {}, alternatives: [] },
        }
      );
      return { finished: result, next };
    }
  );
  // As a refused link continues a finished authorization or account
  // interaction (#1081): the next one, at the step the finish found.
  app.post(
    `${INTERACTION_API_PREFIX}/:id/finish-and-continue-at`,
    async (request, reply) => {
      const { step } = request.body as { step: InteractionStep };
      const result = await answerInteraction(
        request,
        reply,
        { id: (request.params as { id: string }).id, revision: 0 },
        decideBy(finishingOf(request))
      );
      if (
        result.kind !== 'finished' ||
        result.purpose === 'logout' ||
        result.purpose === 'admin_enrolment' ||
        result.purpose === 'account_setup' ||
        result.purpose === 'approval' ||
        result.purpose === 'device' ||
        result.purpose === 'mailed_pass'
      ) {
        return result;
      }
      return { location: await continueAtStep(request, reply, result, step) };
    }
  );
  // As the Interaction API's language choice keeps one (#1365).
  app.post(`${INTERACTION_API_PREFIX}/:id/csrf-locale`, async (request) => {
    const { csrf, locale } = request.body as { csrf?: unknown; locale: string };
    return setInteractionLocale(
      request,
      (request.params as { id: string }).id,
      { csrf, locale }
    );
  });
  app.post(`${INTERACTION_API_PREFIX}/:id/fail`, async () => {
    throw new InvalidRequestError('the answer names a field twice');
  });
  app.post(`${INTERACTION_API_PREFIX}/:id/cancel`, async (request, reply) =>
    cancelInteraction(request, reply, (request.params as { id: string }).id)
  );
  app.post(`${INTERACTION_API_PREFIX}/:id/switch`, async (request, reply) =>
    switchInteractionUser(request, reply, (request.params as { id: string }).id)
  );
  // "Use another account" beside a consent or a sign-in asked for again (#548).
  app.post(
    `${INTERACTION_API_PREFIX}/:id/add-account`,
    async (request, reply) =>
      switchInteractionUser(
        request,
        reply,
        (request.params as { id: string }).id,
        {
          via: 'add_account',
        }
      )
  );
  // As the Interaction API's answer route makes the switch (#619): with the
  // answer's CSRF value and members, which must name a switch the step offers.
  app.post(
    `${INTERACTION_API_PREFIX}/:id/csrf-switch`,
    async (request, reply) => {
      const { via, csrf, fields } = request.body as {
        via: 'identifier' | 'add_account';
        csrf?: unknown;
        fields?: Record<string, unknown>;
      };
      return switchInteractionUser(
        request,
        reply,
        (request.params as { id: string }).id,
        {
          via,
          answer: { csrf, fields: fields ?? { type: stepUrn(via), csrf } },
          firstStep: async () => ({
            step: {
              name: IDENTIFIER_STEP,
              params: {},
              alternatives: [stepUrn('upstream')],
              alternativeParams: { [stepUrn('upstream')]: { providers: [] } },
            },
          }),
        }
      );
    }
  );
  await app.ready();
  return { app, redis, sessions, decided, duringDecide, logs, findCredential };
}

/** A browser: its cookie jar, replayed on every request. */
class Browser {
  readonly cookies = new Map<string, string>();
  /** Every cookie value the browser was ever given. */
  readonly seen: string[] = [];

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
      const name = pair.slice(0, eq);
      const value = pair.slice(eq + 1);
      if (/Max-Age=0/.test(line)) this.cookies.delete(name);
      else this.cookies.set(name, value);
      if (value.length > 0) this.seen.push(value);
    }
  }

  get header(): Record<string, string> {
    const cookie = [...this.cookies]
      .map(([name, value]) => `${name}=${value}`)
      .join('; ');
    return cookie.length === 0 ? {} : { cookie };
  }

  async request(
    method: 'GET' | 'POST',
    url: string,
    body?: object,
    query?: Record<string, string>
  ): Promise<LightMyRequestResponse> {
    const response = await harness.app.inject({
      method,
      url,
      headers: this.header,
      ...(body === undefined ? {} : { payload: body }),
      ...(query === undefined ? {} : { query }),
    });
    this.absorb(response);
    return response;
  }

  async start(
    body: object = {},
    query?: Record<string, string>
  ): Promise<string> {
    const response = await this.request('POST', '/start', body, query);
    expect(response.statusCode, response.body).toBe(200);
    return (response.json() as { id: string }).id;
  }

  answer(id: string, revision: number, decision: DecisionSpec) {
    return this.request('POST', `${INTERACTION_API_PREFIX}/${id}/answer`, {
      revision,
      decision,
    });
  }

  /** The CSRF value of the current step view, from the step read. */
  async csrf(id: string): Promise<string> {
    const read = await this.request('GET', `${INTERACTION_API_PREFIX}/${id}`);
    expect(read.statusCode, read.body).toBe(200);
    return (read.json() as { csrf: string }).csrf;
  }

  answerWithCsrf(id: string, csrf: unknown, decision: DecisionSpec) {
    return this.request('POST', `${INTERACTION_API_PREFIX}/${id}/csrf-answer`, {
      ...(csrf === undefined ? {} : { csrf }),
      decision,
    });
  }
}

/** The `request.csrf_rejected` events emitted so far. */
function csrfRejections() {
  return vi
    .mocked(emitUserEvent)
    .mock.calls.filter(
      ([, type]) => type === 'urn:qauth:event:request.csrf_rejected:v1-rc.0'
    );
}

/** The response with its per-request values blanked, for a byte-for-byte comparison. */
function comparable(response: LightMyRequestResponse) {
  const body = JSON.parse(response.body) as Record<string, unknown>;
  const headers = { ...response.headers };
  delete headers['date'];
  delete headers['content-length'];
  return {
    status: response.statusCode,
    headers,
    body: response.body.replace(JSON.stringify(body['trace_id']), '"TRACE"'),
  };
}

beforeEach(async () => {
  vi.mocked(emitUserEvent).mockClear();
  harness = await buildHarness();
});

afterEach(async () => {
  vi.useRealTimers();
  await harness.app.close();
});

describe('who may read and answer an interaction (#592)', () => {
  it('lets the id alone read the step, but not the personal data, and not answer, cancel or switch', async () => {
    const owner = new Browser();
    const id = await owner.start({
      step: IDENTIFIER,
      personal: { login_hint: 'a@x' },
    });
    const stranger = new Browser();

    const read = await stranger.request(
      'GET',
      `${INTERACTION_API_PREFIX}/${id}`
    );
    expect(read.statusCode).toBe(200);
    expect(read.json()).toMatchObject({
      step: IDENTIFIER,
      clientId: 'notes-app',
      revision: 0,
    });
    expect(read.body).not.toContain('a@x');

    for (const response of [
      await stranger.request('GET', `${INTERACTION_API_PREFIX}/${id}/personal`),
      await stranger.answer(id, 0, { kind: 'step', step: PASSWORD_STEP }),
      await stranger.request('POST', `${INTERACTION_API_PREFIX}/${id}/cancel`),
      await stranger.request('POST', `${INTERACTION_API_PREFIX}/${id}/switch`),
    ]) {
      expect(response.statusCode).toBe(410);
      expect(response.json()).toMatchObject({ code: 'interaction_expired' });
    }
    expect(harness.decided).toHaveLength(0);

    // The owner's interaction is untouched by those attempts.
    const personal = await owner.request(
      'GET',
      `${INTERACTION_API_PREFIX}/${id}/personal`
    );
    expect(personal.statusCode).toBe(200);
    expect(personal.json()).toEqual({
      step: IDENTIFIER.name,
      data: { login_hint: 'a@x' },
      current: IDENTIFIER,
    });
    expect(
      (await owner.answer(id, 0, { kind: 'step', step: PASSWORD_STEP }))
        .statusCode
    ).toBe(200);
  });

  it('lets the cookie of interaction A neither read nor answer interaction B', async () => {
    const browserA = new Browser();
    const browserB = new Browser();
    await browserA.start();
    const idB = await browserB.start({
      step: IDENTIFIER,
      personal: { login_hint: 'b@x' },
    });

    expect(
      (
        await browserA.request(
          'GET',
          `${INTERACTION_API_PREFIX}/${idB}/personal`
        )
      ).statusCode
    ).toBe(410);
    expect(
      (await browserA.answer(idB, 0, { kind: 'finished' })).statusCode
    ).toBe(410);
    expect(
      (
        await browserA.request(
          'POST',
          `${INTERACTION_API_PREFIX}/${idB}/cancel`
        )
      ).statusCode
    ).toBe(410);
    expect(harness.decided).toHaveLength(0);
    expect(
      (
        await browserB.request(
          'GET',
          `${INTERACTION_API_PREFIX}/${idB}/personal`
        )
      ).statusCode
    ).toBe(200);
  });

  it('lets one browser hold several ceremonies, each bound to its own secret', async () => {
    const browser = new Browser();
    const first = await browser.start();
    const second = await browser.start();
    expect(browser.cookies.get(FLOW_COOKIE)?.split('.')).toHaveLength(2);

    expect(
      (
        await browser.request(
          'GET',
          `${INTERACTION_API_PREFIX}/${first}/personal`
        )
      ).statusCode
    ).toBe(200);
    expect(
      (
        await browser.request(
          'GET',
          `${INTERACTION_API_PREFIX}/${second}/personal`
        )
      ).statusCode
    ).toBe(200);
    expect(
      (await browser.answer(first, 0, { kind: 'finished' })).statusCode
    ).toBe(200);
    // Finishing the first drops its secret and keeps the second's.
    expect(browser.cookies.get(FLOW_COOKIE)?.split('.')).toHaveLength(1);
    expect(
      (
        await browser.request(
          'GET',
          `${INTERACTION_API_PREFIX}/${second}/personal`
        )
      ).statusCode
    ).toBe(200);
  });

  it('stores the id only as a hash, and keys the record by the realm', async () => {
    const id = await new Browser().start();
    const keys = [...harness.redis.strings.keys()].sort();
    expect(keys).toEqual(
      [
        REDIS_KEYS.INTERACTION(REALM.id, interactionIdHash(id)),
        REDIS_KEYS.INTERACTION_TURN(REALM.id, interactionIdHash(id)),
      ].sort()
    );
    for (const [key, { value }] of harness.redis.strings) {
      expect(key).not.toContain(id);
      expect(value).not.toContain(id);
    }
  });
});

describe("a new recovery-code set's codes, shown once (#650)", () => {
  const SET_STEP: InteractionStep = {
    name: stepUrn('recovery_codes'),
    params: { count: 10 },
    alternatives: [],
  };
  const CODES = Array.from(
    { length: 10 },
    (_, index) => `abc${index}-defg-hijk-mnop`
  );
  /** The real signer, so the role each call names is held to its grant (#1869). */
  const keys = createTestSigner();
  beforeAll(async () => {
    await keys.addRealm({ issuer: REALM.issuer ?? '', id: REALM.id });
  });
  const encrypt = vi.fn<typeof keys.signer.encrypt>();
  const decrypt = vi.fn<typeof keys.signer.decrypt>();
  beforeEach(() => {
    encrypt.mockReset().mockImplementation(keys.signer.encrypt);
    decrypt.mockReset().mockImplementation(keys.signer.decrypt);
    Object.assign(harness.sessions.signer, { encrypt, decrypt });
  });
  const recordKey = (id: string) =>
    REDIS_KEYS.INTERACTION(REALM.id, interactionIdHash(id));
  /** The record as Redis holds it. */
  const raw = (id: string) =>
    defined(harness.redis.strings.get(recordKey(id))).value;
  /** Give the record the form a release before 0.4.2 wrote: its codes in clear. */
  const asEarlierRelease = (id: string) => {
    const { sealedCodes, ...rest } = JSON.parse(raw(id)) as Record<
      string,
      unknown
    >;
    expect(sealedCodes).toEqual(expect.any(String));
    defined(harness.redis.strings.get(recordKey(id))).value = JSON.stringify({
      ...rest,
      personal: { codes: CODES },
    });
  };
  const shownOnce = (
    browser: Browser,
    id: string,
    read: 'take' | 'peek' = 'take'
  ) =>
    browser.request(
      'GET',
      `${INTERACTION_API_PREFIX}/${id}/shown-once?read=${read}`
    );
  const stored = async (id: string) =>
    readInteractionRecord(
      harness.redis as unknown as FastifyInstance['redis'],
      harness.app.log,
      REALM.id,
      interactionIdHash(id)
    );
  /** An interaction at the set's step, as a round that issued one leaves it. */
  const atSet = async (owner: Browser) => {
    const id = await owner.start();
    const answered = await owner.answer(id, 0, {
      kind: 'step',
      step: SET_STEP,
      personal: { codes: CODES },
      signInTransaction: signInOf(USER_A),
    });
    expect(answered.statusCode, answered.body).toBe(200);
    return id;
  };
  /** The sign-in engine's transaction once a first factor proved `subject`. */
  const signInOf = (subject: string): SignInTransaction => {
    const now = Date.now();
    return {
      v: 1,
      realmId: REALM.id,
      clientId: AUTHORIZE_REQUEST.client_id,
      createdAt: now,
      subject,
      authTime: now,
      verified: [{ step: 'password', params: {} }],
    };
  };

  // outside replay: the set is on the page of one sign-in, which no address opens again
  it('core.recovery-code: the first read takes the codes, and a later one gets none', async () => {
    const plan = {
      from: 'offeringSet',
      events: ['SHOW', 'SHOW'],
      ends: 'offeringSet',
    };
    await flowWalks('core/recovery-code').walk(plan, async () => {
      const owner = new Browser();
      const id = await atSet(owner);
      const taken = ((await shownOnce(owner, id)).json() as { data: unknown })
        .data;
      expect(taken).toEqual({ codes: CODES });
      const later = await shownOnce(owner, id);
      expect(later.json()).toMatchObject({ code: 'already_shown' });

      // The step stays, in the graph's words: its short name, and the codes the first read took.
      const { step } = defined((await stored(id)) ?? undefined);
      expect(step.name).toBe(stepUrn('recovery_codes'));
      const { params } = step;
      // "Not you?" (#619) is the interaction's own offer, not the flow's.
      const alternatives = step.alternatives.filter(
        (name) => name !== IDENTIFIER_STEP
      );
      const current = { step: 'recovery_codes', params };
      return { kind: 'step', body: { current, alternatives, personal: taken } };
    });
  });

  it('gives the codes to the first read that takes them, and refuses every later one', async () => {
    const owner = new Browser();
    const id = await atSet(owner);
    const csrf = await owner.csrf(id);

    const first = await shownOnce(owner, id);
    expect(first.statusCode, first.body).toBe(200);
    expect((first.json() as { data: unknown }).data).toEqual({ codes: CODES });

    for (const later of [
      await shownOnce(owner, id),
      await shownOnce(owner, id, 'peek'),
    ]) {
      expect(later.statusCode).toBe(410);
      expect(later.json()).toMatchObject({ code: 'already_shown' });
      expect(later.body).not.toContain(CODES[0]);
    }
    const record = await stored(id);
    expect(JSON.stringify(record)).not.toContain(CODES[0]);
    expect(record?.personal).toEqual({});
    expect(record).not.toHaveProperty('sealedCodes');
    // The step stays, says the codes were shown, and keeps its CSRF value and revision.
    expect(record?.step).toEqual({
      ...SET_STEP,
      // "Not you?" (#619), which the interaction offers a proved account.
      alternatives: [IDENTIFIER_STEP],
      params: { count: 10, shown: true },
    });
    expect(record?.revision).toBe(1);
    expect(await owner.csrf(id)).toBe(csrf);
    const confirmed = await owner.answerWithCsrf(id, csrf, {
      kind: 'step',
      step: CONSENT_STEP,
    });
    expect(confirmed.statusCode, confirmed.body).toBe(200);
  });

  it('shares the take with the download, which refuses another step', async () => {
    const owner = new Browser();
    const id = await atSet(owner);

    const download = await owner.request(
      'GET',
      `${INTERACTION_API_PREFIX}/${id}/recovery-codes`
    );
    expect(download.statusCode, download.body).toBe(200);
    expect(download.json()).toEqual({ codes: CODES });
    expect((await shownOnce(owner, id)).json()).toMatchObject({
      code: 'already_shown',
    });
    const again = await owner.request(
      'GET',
      `${INTERACTION_API_PREFIX}/${id}/recovery-codes`
    );
    expect(again.json()).toMatchObject({ code: 'already_shown' });

    const elsewhere = await owner.start();
    const other = await owner.request(
      'GET',
      `${INTERACTION_API_PREFIX}/${elsewhere}/recovery-codes`
    );
    expect(other.statusCode).toBe(410);
    expect(other.json()).toMatchObject({ code: 'already_shown' });
  });

  it('takes nothing on a peek, and shows a read that does not ask no codes', async () => {
    const owner = new Browser();
    const id = await atSet(owner);

    const plain = await owner.request(
      'GET',
      `${INTERACTION_API_PREFIX}/${id}/personal`
    );
    expect(plain.statusCode).toBe(200);
    expect((plain.json() as { data: unknown }).data).toEqual({});
    const peek = await shownOnce(owner, id, 'peek');
    expect((peek.json() as { data: unknown }).data).toEqual({ codes: CODES });
    expect((await stored(id))?.sealedCodes).toEqual(expect.any(String));
    expect((await shownOnce(owner, id)).statusCode).toBe(200);
  });

  it('holds the codes sealed for the account while they wait, never in clear (#1869)', async () => {
    const id = await atSet(new Browser());

    for (const code of CODES) expect(raw(id)).not.toContain(code);
    const record = await stored(id);
    expect(record?.personal).toEqual({});
    const sealed = {
      realmId: REALM.id,
      ciphertext: defined(record?.sealedCodes),
      context: `recovery-codes:${REALM.id}:${USER_A}`,
    };
    const opened = await keys.signer.decrypt('web', sealed);
    expect(JSON.parse(opened.toString('utf8'))).toEqual(CODES);
    // The ciphertext is the account's: under another's context it opens for nobody.
    await expect(
      keys.signer.decrypt('web', {
        ...sealed,
        context: `recovery-codes:${REALM.id}:${USER_B}`,
      })
    ).rejects.toThrow();
    // What was handed to the signer is overwritten once it is sealed.
    const [, { plaintext }] = defined(encrypt.mock.calls[0]);
    expect(plaintext.every((byte) => byte === 0)).toBe(true);
  });

  it('shows the codes a record of an earlier release holds in clear, once (#1869)', async () => {
    const owner = new Browser();
    const id = await atSet(owner);
    asEarlierRelease(id);

    const peek = await shownOnce(owner, id, 'peek');
    expect((peek.json() as { data: unknown }).data).toEqual({ codes: CODES });
    const taken = await shownOnce(owner, id);
    expect((taken.json() as { data: unknown }).data).toEqual({ codes: CODES });
    expect(decrypt).not.toHaveBeenCalled();
    expect((await stored(id))?.personal).toEqual({});
    expect((await shownOnce(owner, id)).json()).toMatchObject({
      code: 'already_shown',
    });
  });

  it.each(['this release', 'an earlier release'])(
    'keeps the codes sealed when a record of %s is written again before they are read (#1869)',
    async (release) => {
      const owner = new Browser();
      const id = await atSet(owner);
      if (release === 'an earlier release') asEarlierRelease(id);

      const chosen = await owner.request(
        'POST',
        `${INTERACTION_API_PREFIX}/${id}/csrf-locale`,
        { csrf: await owner.csrf(id), locale: 'tr' }
      );
      expect(chosen.json()).toMatchObject({ kind: 'set' });

      for (const code of CODES) expect(raw(id)).not.toContain(code);
      const taken = await shownOnce(owner, id);
      expect((taken.json() as { data: unknown }).data).toEqual({
        codes: CODES,
      });
    }
  );

  it('fits the sealed set beside a request near its ceiling (#1869)', async () => {
    const owner = new Browser();
    // About 14.5 KiB as JSON, as in the bounds below.
    const id = await owner.start({
      request: {
        state: '"'.repeat(2048),
        nonce: '"'.repeat(2048),
        scope: 'x'.repeat(2048),
        resource: [0, 1].map((index) =>
          `https://api${index}.example.com/`.padEnd(2048, 'r')
        ),
      },
    });

    const answered = await owner.answer(id, 0, {
      kind: 'step',
      step: SET_STEP,
      personal: { codes: CODES },
      signInTransaction: signInOf(USER_A),
    });

    expect(answered.statusCode, answered.body).toBe(200);
    expect(Buffer.byteLength(raw(id), 'utf8')).toBeLessThanOrEqual(
      INTERACTION_MAX_RECORD_BYTES
    );
  });

  it('drops the sealed codes with the step when nobody read them (#1869)', async () => {
    const owner = new Browser();
    const id = await atSet(owner);

    const answered = await owner.answer(id, 1, {
      kind: 'step',
      step: CONSENT_STEP,
    });

    expect(answered.statusCode, answered.body).toBe(200);
    expect(await stored(id)).not.toHaveProperty('sealedCodes');
  });

  it('keeps the codes and gives the turn back when the signer cannot open them (#1869)', async () => {
    const owner = new Browser();
    const id = await atSet(owner);
    harness.app.log.level = 'fatal';
    decrypt.mockRejectedValueOnce(new Error('signer unreachable'));

    const failed = await shownOnce(owner, id);

    expect(failed.statusCode).toBeGreaterThanOrEqual(500);
    const next = await shownOnce(owner, id);
    expect((next.json() as { data: unknown }).data).toEqual({ codes: CODES });
  });

  it('writes no step and gives the turn back when the signer cannot seal the codes (#1869)', async () => {
    const owner = new Browser();
    const id = await owner.start();
    harness.app.log.level = 'fatal';
    encrypt.mockRejectedValueOnce(new Error('signer unreachable'));
    const round = {
      kind: 'step' as const,
      step: SET_STEP,
      personal: { codes: CODES },
      signInTransaction: signInOf(USER_A),
    };

    expect((await owner.answer(id, 0, round)).statusCode).toBe(500);
    expect((await stored(id))?.step.name).toBe(PASSWORD_STEP.name);
    for (const code of CODES) expect(raw(id)).not.toContain(code);
    expect((await owner.answer(id, 0, round)).statusCode).toBe(200);
  });

  it('refuses to keep a set of no account (#1869)', async () => {
    const owner = new Browser();
    const id = await owner.start();
    harness.app.log.level = 'fatal';

    const answered = await owner.answer(id, 0, {
      kind: 'step',
      step: SET_STEP,
      personal: { codes: CODES },
    });

    expect(answered.statusCode).toBe(500);
    for (const code of CODES) expect(raw(id)).not.toContain(code);
  });

  it('refuses the codes to a browser whose flow cookie does not bind the interaction', async () => {
    const owner = new Browser();
    const id = await atSet(owner);

    const stranger = await shownOnce(new Browser(), id);
    expect(stranger.statusCode).toBe(410);
    expect(stranger.json()).toMatchObject({ code: 'interaction_expired' });
    expect((await shownOnce(owner, id)).statusCode).toBe(200);
  });

  it('gives the codes to one of two reads at once', async () => {
    const owner = new Browser();
    const id = await atSet(owner);

    const reads = await Promise.all([
      shownOnce(owner, id),
      shownOnce(owner, id),
    ]);
    expect(reads.map((read) => read.statusCode).sort()).toEqual([200, 410]);
  });

  it('keeps the codes and gives the turn back when the take cannot be written', async () => {
    const owner = new Browser();
    const id = await atSet(owner);
    const csrf = await owner.csrf(id);
    // The next MULTI fails as a dropped connection does, Redis running none of it.
    const multi = harness.redis.multi;
    harness.redis.multi = () => {
      harness.redis.multi = multi;
      const failing: object = new Proxy(
        {},
        {
          get: (_target, name) =>
            name === 'exec'
              ? async () => {
                  throw new Error('redis down');
                }
              : () => failing,
        }
      );
      return failing as ReturnType<typeof multi>;
    };

    const failed = await shownOnce(owner, id);
    expect(failed.statusCode).toBeGreaterThanOrEqual(500);
    expect(failed.body).not.toContain(CODES[0]);
    expect((await stored(id))?.sealedCodes).toEqual(expect.any(String));
    // The turn is back: the next read takes the codes, and the confirmation ends the step.
    const next = await shownOnce(owner, id);
    expect((next.json() as { data: unknown }).data).toEqual({ codes: CODES });
    const confirmed = await owner.answerWithCsrf(id, csrf, {
      kind: 'step',
      step: CONSENT_STEP,
    });
    expect(confirmed.statusCode, confirmed.body).toBe(200);
  });

  it('refuses a read while an answer holds the turn', async () => {
    const owner = new Browser();
    const id = await atSet(owner);
    const csrf = await owner.csrf(id);
    let during: LightMyRequestResponse | undefined;
    harness.duringDecide.action = async () => {
      during = await shownOnce(owner, id);
    };

    const answered = await owner.answerWithCsrf(id, csrf, {
      kind: 'step',
      step: CONSENT_STEP,
    });
    expect(answered.statusCode, answered.body).toBe(200);
    expect(during?.statusCode).toBe(410);
    expect(during?.json()).toMatchObject({ code: 'already_shown' });
  });
});

describe("the step's CSRF value (#616)", () => {
  it('gives each step view one CSRF value, the same on every read, and another to each interaction', async () => {
    const owner = new Browser();
    const id = await owner.start();
    const first = await owner.csrf(id);
    expect(first).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(await owner.csrf(id)).toBe(first);
    // The id alone reads it: the ceremony app's server has no cookie.
    expect(await new Browser().csrf(id)).toBe(first);
    const other = new Browser();
    expect(await other.csrf(await other.start())).not.toBe(first);
  });

  it('processes an answer with the CSRF value of its step view, and refuses that value the second time', async () => {
    const owner = new Browser();
    const id = await owner.start();
    const csrf = await owner.csrf(id);

    const first = await owner.answerWithCsrf(id, csrf, {
      kind: 'step',
      step: SELECT_ACCOUNT_STEP,
    });
    expect(first.statusCode, first.body).toBe(200);
    expect(harness.decided).toHaveLength(1);
    const next = (first.json() as { view: { csrf: string } }).view.csrf;
    expect(next).not.toBe(csrf);

    const replay = await owner.answerWithCsrf(id, csrf, {
      kind: 'step',
      step: CONSENT_STEP,
    });
    expect(replay.statusCode).toBe(403);
    expect(replay.json()).toMatchObject({ code: 'forbidden' });
    expect(harness.decided).toHaveLength(1);
    expect(await owner.csrf(id)).toBe(next);
  });

  it.each([
    ['missing', undefined],
    ['wrong', 'A'.repeat(43)],
    ['malformed', 'not-a-csrf-value'],
    ['not a string', 42],
  ])(
    'refuses a %s CSRF value with a generic 403, audited, before the engine runs',
    async (_label, csrf) => {
      const owner = new Browser();
      const id = await owner.start();
      const before = csrfRejections().length;

      const response = await owner.answerWithCsrf(id, csrf, {
        kind: 'finished',
      });

      expect(response.statusCode).toBe(403);
      expect(response.json()).toEqual({
        type: expect.any(String),
        title: expect.any(String),
        status: 403,
        code: 'forbidden',
        trace_id: expect.any(String),
      });
      expect(harness.decided).toHaveLength(0);
      const rejected = csrfRejections().slice(before);
      expect(rejected).toHaveLength(1);
      expect(rejected[0]?.[2]).toEqual({ form: 'interaction' });
      expect(rejected[0]?.[3]).toMatchObject({
        realmId: REALM.id,
        clientId: 'notes-app',
      });
      // Nothing was taken: the right value still answers.
      const right = await owner.answerWithCsrf(id, await owner.csrf(id), {
        kind: 'finished',
      });
      expect(right.statusCode).toBe(200);
    }
  );

  it('refuses the CSRF value of one step view on the next step', async () => {
    const owner = new Browser();
    const id = await owner.start();
    const stepA = await owner.csrf(id);
    await owner.answerWithCsrf(id, stepA, {
      kind: 'step',
      step: SELECT_ACCOUNT_STEP,
    });
    const stepB = await owner.csrf(id);
    await owner.answerWithCsrf(id, stepB, { kind: 'step', step: CONSENT_STEP });

    // Step C is current: the values of A and B answer nothing.
    for (const stale of [stepA, stepB]) {
      expect(
        (await owner.answerWithCsrf(id, stale, { kind: 'finished' })).statusCode
      ).toBe(403);
    }
    expect(harness.decided).toHaveLength(2);
  });

  it('refuses the CSRF value of another interaction the same browser holds', async () => {
    const owner = new Browser();
    const idA = await owner.start();
    const idB = await owner.start();
    const response = await owner.answerWithCsrf(idB, await owner.csrf(idA), {
      kind: 'finished',
    });
    expect(response.statusCode).toBe(403);
    expect(harness.decided).toHaveLength(0);
  });

  it('checks the flow cookie first: without it any CSRF value gets the generic expired answer', async () => {
    const owner = new Browser();
    const id = await owner.start();
    const stranger = new Browser();
    const response = await stranger.answerWithCsrf(id, await owner.csrf(id), {
      kind: 'finished',
    });
    expect(response.statusCode).toBe(410);
    expect(csrfRejections()).toHaveLength(0);
  });

  it('keeps the CSRF value of an answer that failed, so the page can send it again', async () => {
    const owner = new Browser();
    const id = await owner.start();
    const csrf = await owner.csrf(id);
    harness.duringDecide.action = async () => {
      throw new TemporarilyUnavailableError(5);
    };
    expect(
      (await owner.answerWithCsrf(id, csrf, { kind: 'finished' })).statusCode
    ).toBe(503);
    expect(await owner.csrf(id)).toBe(csrf);
    expect(
      (await owner.answerWithCsrf(id, csrf, { kind: 'finished' })).statusCode
    ).toBe(200);
  });

  it('gives a refused answer, the same step again with its error, a new CSRF value', async () => {
    const owner = new Browser();
    const id = await owner.start();
    const csrf = await owner.csrf(id);
    const refused = await owner.answerWithCsrf(id, csrf, {
      kind: 'step',
      step: { ...PASSWORD_STEP, error: 'invalid_credentials' },
    });
    expect(refused.statusCode).toBe(200);
    const again = await owner.csrf(id);
    expect(again).not.toBe(csrf);
    expect(
      (await owner.answerWithCsrf(id, csrf, { kind: 'finished' })).statusCode
    ).toBe(403);
    expect(
      (await owner.answerWithCsrf(id, again, { kind: 'finished' })).statusCode
    ).toBe(200);
  });

  it('cancels only with the CSRF value of the current step view', async () => {
    const owner = new Browser();
    const id = await owner.start();
    const wrong = await owner.request(
      'POST',
      `${INTERACTION_API_PREFIX}/${id}/csrf-cancel`,
      {
        csrf: 'A'.repeat(43),
      }
    );
    expect(wrong.statusCode).toBe(403);
    expect(csrfRejections()).toHaveLength(1);
    const cancelled = await owner.request(
      'POST',
      `${INTERACTION_API_PREFIX}/${id}/csrf-cancel`,
      {
        csrf: await owner.csrf(id),
      }
    );
    expect(cancelled.statusCode).toBe(200);
    expect(cancelled.json()).toMatchObject({ kind: 'cancelled' });
  });
});

describe('a sign-in that finishes the interaction (#616)', () => {
  it('creates the session, ends the interaction and drops its flow secret in one answer', async () => {
    const owner = new Browser();
    const id = await owner.start();

    const answered = await owner.answerWithCsrf(id, await owner.csrf(id), {
      kind: 'authenticated',
      userId: USER_A,
      amr: ['pwd'],
    });

    expect(answered.statusCode, answered.body).toBe(200);
    const result = answered.json() as {
      kind: string;
      transaction: { userId: string; sid: string; amr: string[] };
    };
    expect(result.kind).toBe('finished');
    const sid = await verifySessionCookie(
      harness.app,
      REALM.id,
      owner.cookies.get(SESSION_COOKIE_NAME)
    );
    expect(sid).not.toBeNull();
    expect(result.transaction).toMatchObject({
      userId: USER_A,
      sid,
      amr: ['pwd'],
    });
    expect(owner.cookies.has(FLOW_COOKIE)).toBe(false);
    expect(
      (await owner.request('GET', `${INTERACTION_API_PREFIX}/${id}`)).statusCode
    ).toBe(410);
    const outcomes = vi
      .mocked(emitUserEvent)
      .mock.calls.filter(
        ([, type]) => type === 'urn:qauth:event:interaction.answered:v1-rc.0'
      )
      .map(([, , data]) => (data as { outcome: string }).outcome);
    expect(outcomes).toEqual(['finished']);
  });

  it('leaves no session when the password changed or was reset while the answer was checked', async () => {
    const changedKey = REDIS_KEYS.PASSWORD_CHANGED(REALM.id, USER_A);
    for (const overtake of [
      async () => {
        await harness.app.redis.set(changedKey, String(Date.now()));
      },
      async () => {
        await harness.app.redis.del(changedKey);
        harness.sessions.epochs.reset(REALM.id, USER_A, Date.now());
      },
    ]) {
      const owner = new Browser();
      const id = await owner.start();
      const decision: DecisionSpec = {
        kind: 'authenticated',
        userId: USER_A,
        amr: ['pwd'],
        issuedAt: Date.now(),
      };
      harness.duringDecide.action = overtake;

      const answered = await owner.answerWithCsrf(
        id,
        await owner.csrf(id),
        decision
      );

      expect(answered.statusCode, answered.body).toBe(410);
      expect(owner.cookies.has(SESSION_COOKIE_NAME)).toBe(false);
      expect(harness.logs.join('')).toContain(
        '"interactionRefused":"session_ended"'
      );
    }
  });

  it('keeps the sign-in engine transaction of a step and drops it once a sign-in completes', async () => {
    const owner = new Browser();
    const id = await owner.start();
    const transaction: SignInTransaction = {
      v: 1,
      realmId: REALM.id,
      clientId: 'notes-app',
      createdAt: Date.now(),
      identifier: 'alice@example.com',
      verified: [],
    };
    await owner.answerWithCsrf(id, await owner.csrf(id), {
      kind: 'step',
      step: PASSWORD_STEP,
      signInTransaction: transaction,
    });
    await owner.answerWithCsrf(id, await owner.csrf(id), {
      kind: 'authenticated',
      userId: USER_A,
      amr: ['pwd'],
      step: CONSENT_STEP,
    });
    await owner.answerWithCsrf(id, await owner.csrf(id), { kind: 'finished' });

    expect(harness.decided.map((state) => state.signInTransaction)).toEqual([
      null,
      transaction,
      null,
    ]);
  });
});

describe('a registration that finishes the interaction (#640)', () => {
  it('ends the interaction for the new account, with no browser session, no amr and no auth_time', async () => {
    const owner = new Browser();
    const id = await owner.start({
      step: IDENTIFIER,
      request: { prompt: 'create' },
    });

    const answered = await owner.answerWithCsrf(id, await owner.csrf(id), {
      kind: 'registered',
      userId: USER_A,
      sessionEpoch: 0,
    });

    expect(answered.statusCode, answered.body).toBe(200);
    const result = answered.json() as {
      kind: string;
      request: { prompt?: string };
      transaction: Record<string, unknown>;
    };
    expect(result.kind).toBe('finished');
    expect(result.transaction).toEqual({
      userId: USER_A,
      amr: [],
      registered: true,
      sessionEpoch: 0,
    });
    expect(result.request.prompt).toBe('create');
    // Nobody signed in: no session cookie, and the flow secret is gone.
    expect(owner.cookies.has(SESSION_COOKIE_NAME)).toBe(false);
    expect(owner.cookies.has(FLOW_COOKIE)).toBe(false);
    expect(
      (await owner.request('GET', `${INTERACTION_API_PREFIX}/${id}`)).statusCode
    ).toBe(410);
    const answeredEvents = vi
      .mocked(emitUserEvent)
      .mock.calls.filter(
        ([, type]) => type === 'urn:qauth:event:interaction.answered:v1-rc.0'
      );
    expect(
      answeredEvents.map(([, , data]) => (data as { outcome: string }).outcome)
    ).toEqual(['finished']);
    // The event names the new account.
    expect(answeredEvents[0]?.[3]).toMatchObject({ userId: USER_A });
  });

  it('refuses a registration in an interaction somebody already signed in to, and changes nothing', async () => {
    const owner = new Browser();
    const id = await owner.start({
      step: CONSENT_STEP,
      transaction: { userId: USER_B, amr: [] },
    });

    const answered = await owner.answerWithCsrf(id, await owner.csrf(id), {
      kind: 'registered',
      userId: USER_A,
      sessionEpoch: 0,
    });

    expect(answered.statusCode).toBe(500);
    // The turn was given back: the interaction stays at its step.
    const read = await owner.request('GET', `${INTERACTION_API_PREFIX}/${id}`);
    expect(read.statusCode).toBe(200);
    expect((read.json() as { revision: number }).revision).toBe(0);
  });
});

describe('the profile details of a sign-in its account no longer takes (#1506)', () => {
  const NICKNAME = {
    name: 'nickname',
    label: 'Nickname',
    help: null,
    type: 'text',
    required: false,
    editor: 'user',
    validators: [],
  };

  /** A sign-in at the profile step, begun at `createdAt`, whose account goes by Ali. */
  async function atProfile(createdAt: number, ownPasswordChange?: number) {
    const listForAccount = vi.fn(async () => [
      {
        key: 'nickname',
        source: 'self_reported',
        value: 'Ali',
        expiresAt: null,
      },
    ]);
    Object.assign(harness.app, {
      policyStore: {
        get: async () => ({
          policies: { userProfile: { fields: [NICKNAME] } },
        }),
      },
    });
    Object.assign(harness.app.repositories, {
      userAttributes: { listForAccount },
    });
    const owner = new Browser();
    const id = await owner.start();
    const answered = await owner.answer(id, 0, {
      kind: 'step',
      step: {
        name: stepUrn('profile'),
        params: { purpose: 'requested', fields: [] },
        alternatives: [],
      },
      personal: { identifier: 'alice@example.com' },
      signInTransaction: {
        v: 1,
        realmId: REALM.id,
        clientId: AUTHORIZE_REQUEST.client_id,
        createdAt,
        subject: USER_A,
        authTime: createdAt,
        identifier: 'alice@example.com',
        verified: [{ step: 'password', params: {} }],
        ...(ownPasswordChange !== undefined && { ownPasswordChange }),
      },
    });
    expect(answered.statusCode, answered.body).toBe(200);
    const personal = () =>
      owner.request('GET', `${INTERACTION_API_PREFIX}/${id}/personal`);
    return { personal, listForAccount };
  }

  it('are read while it does', async () => {
    const { personal } = await atProfile(Date.now());
    const read = await personal();
    expect(read.statusCode, read.body).toBe(200);
    expect(read.json()).toMatchObject({
      data: { identifier: 'alice@example.com', values: { nickname: 'Ali' } },
    });
  });

  it('are not read once the account is disabled or gone', async () => {
    const { personal, listForAccount } = await atProfile(Date.now());
    const findById = vi.mocked(harness.app.repositories.users.findById);
    for (const user of [{ id: USER_A, enabled: false }, undefined]) {
      findById.mockResolvedValueOnce(user as never);
      const read = await personal();
      expect(read.statusCode).toBe(410);
      expect(read.body).not.toContain('Ali');
    }
    expect(listForAccount).not.toHaveBeenCalled();
  });

  it('are read after the password update the sign-in made itself, not after another', async () => {
    const began = Date.now() - 60_000;
    const own = began + 30_000;
    const { personal } = await atProfile(began, own);
    await recordPasswordChange(harness.app, REALM.id, USER_A, own);
    expect((await personal()).statusCode).toBe(200);
    await recordPasswordChange(harness.app, REALM.id, USER_A, own + 5_000);
    expect((await personal()).statusCode).toBe(410);
  });

  it('are not read once its password was reset or changed', async () => {
    const began = Date.now() - 60_000;
    const { personal, listForAccount } = await atProfile(began);
    await recordPasswordChange(harness.app, REALM.id, USER_A, began + 30_000);
    expect((await personal()).statusCode).toBe(410);
    await recordPasswordChange(harness.app, REALM.id, USER_A, began - 2_000);
    expect((await personal()).statusCode).toBe(200);
    listForAccount.mockClear();
    harness.sessions.epochs.reset(REALM.id, USER_A, began + 30_000);
    expect((await personal()).statusCode).toBe(410);
    expect(listForAccount).not.toHaveBeenCalled();
  });
});

describe('the TOTP set-up’s secret is never kept (#653)', () => {
  const SECRET = 'JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP';
  const TOTP_SETUP: InteractionStep = {
    name: stepUrn('totp_setup'),
    params: { algorithm: 'SHA1', digits: 6, period: 30 },
    alternatives: [],
  };

  it('keeps neither the secret nor its URI in the record, and opens the held ciphertext for the read', async () => {
    // The signer opens the set-up's ciphertext to 160 bits, as the engine's port does.
    const decrypt = vi.fn(async () => Buffer.alloc(20, 7));
    Object.assign(harness.sessions.signer, { decrypt });
    const owner = new Browser();
    const id = await owner.start();
    const now = Date.now();
    const answered = await owner.answer(id, 0, {
      kind: 'step',
      step: TOTP_SETUP,
      personal: {
        identifier: 'alice@example.com',
        secret: SECRET,
        otpauth_uri: `otpauth://totp/x:alice%40example.com?secret=${SECRET}`,
      },
      signInTransaction: {
        v: 1,
        realmId: REALM.id,
        clientId: AUTHORIZE_REQUEST.client_id,
        createdAt: now,
        subject: USER_A,
        authTime: now,
        identifier: 'alice@example.com',
        verified: [{ step: 'password', params: {} }],
        totpEnrolment: { sealed: 'v1.sealed' },
      },
    });
    expect(answered.statusCode, answered.body).toBe(200);

    const stored = await readInteractionRecord(
      harness.redis as unknown as FastifyInstance['redis'],
      harness.app.log,
      REALM.id,
      interactionIdHash(id)
    );
    expect(stored?.personal).toEqual({ identifier: 'alice@example.com' });
    expect(JSON.stringify(stored)).not.toContain(SECRET);
    expect(decrypt).not.toHaveBeenCalled();

    const read = await owner.request(
      'GET',
      `${INTERACTION_API_PREFIX}/${id}/personal`
    );
    expect(read.statusCode, read.body).toBe(200);
    const shown = base32Encode(new Uint8Array(20).fill(7));
    const { data } = read.json() as { data: Record<string, string> };
    expect(data['identifier']).toBe('alice@example.com');
    expect(data['secret']).toBe(shown);
    const uri = new URL(data['otpauth_uri'] ?? '');
    expect(uri.protocol).toBe('otpauth:');
    expect(uri.searchParams.get('secret')).toBe(shown);
    expect(uri.searchParams.get('issuer')).toBe(
      new URL(REALM.issuer ?? '').host
    );
    expect(decrypt).toHaveBeenCalledWith('api', {
      realmId: REALM.id,
      ciphertext: 'v1.sealed',
      context: `totp-secret:${REALM.id}:${USER_A}`,
    });
    // The read wrote nothing back.
    const after = await readInteractionRecord(
      harness.redis as unknown as FastifyInstance['redis'],
      harness.app.log,
      REALM.id,
      interactionIdHash(id)
    );
    expect(JSON.stringify(after)).not.toContain(shown);
  });

  it('gives the QR read the URI the personal read shows, to the owner alone (#654)', async () => {
    const decrypt = vi.fn(async () => Buffer.alloc(20, 7));
    Object.assign(harness.sessions.signer, { decrypt });
    const owner = new Browser();
    const id = await owner.start();
    const now = Date.now();
    const answered = await owner.answer(id, 0, {
      kind: 'step',
      step: TOTP_SETUP,
      personal: { identifier: 'alice@example.com' },
      signInTransaction: {
        v: 1,
        realmId: REALM.id,
        clientId: AUTHORIZE_REQUEST.client_id,
        createdAt: now,
        subject: USER_A,
        authTime: now,
        identifier: 'alice@example.com',
        verified: [{ step: 'password', params: {} }],
        totpEnrolment: { sealed: 'v1.sealed' },
      },
    });
    expect(answered.statusCode, answered.body).toBe(200);

    const key = await owner.request(
      'GET',
      `${INTERACTION_API_PREFIX}/${id}/totp-setup-key`
    );
    expect(key.statusCode, key.body).toBe(200);
    const personal = await owner.request(
      'GET',
      `${INTERACTION_API_PREFIX}/${id}/personal`
    );
    const { data } = personal.json() as { data: Record<string, string> };
    expect(key.json()).toEqual({
      secret: data['secret'],
      otpauthUri: data['otpauth_uri'],
    });

    // Another browser holds no flow cookie of it: the one generic answer.
    const stranger = await new Browser().request(
      'GET',
      `${INTERACTION_API_PREFIX}/${id}/totp-setup-key`
    );
    expect(stranger.statusCode).toBe(410);
    expect(stranger.json()).toMatchObject({ code: 'interaction_expired' });
    expect(stranger.body).not.toContain(data['secret']);
  });

  it('refuses the QR and key reads while another step is current (#654)', async () => {
    const owner = new Browser();
    const id = await owner.start();
    const read = await owner.request(
      'GET',
      `${INTERACTION_API_PREFIX}/${id}/totp-setup-key`
    );
    expect(read.statusCode).toBe(410);
    expect(read.json()).toMatchObject({ code: 'already_shown' });
  });

  it('keeps the personal data of every other step as it is', () => {
    const personal = { identifier: 'alice@example.com', secret: 'not a TOTP' };
    expect(keptPersonalData(PASSWORD_STEP, personal)).toBe(personal);
    expect(keptPersonalData(TOTP_SETUP, personal)).toEqual({
      identifier: 'alice@example.com',
    });
  });
});

describe('the one generic refusal (#592)', () => {
  it('answers an unknown id, an expired id, a wrong cookie, a malformed id and a finished interaction byte for byte alike', async () => {
    const owner = new Browser();
    const finished = await owner.start();
    expect(
      (await owner.answer(finished, 0, { kind: 'finished' })).statusCode
    ).toBe(200);
    const live = await owner.start();
    const expiring = await owner.start();
    const stranger = new Browser();
    stranger.cookies.set(FLOW_COOKIE, 'A'.repeat(43));

    const unknown = await owner.request(
      'GET',
      `${INTERACTION_API_PREFIX}/${'B'.repeat(43)}/personal`
    );
    const malformed = await owner.request(
      'GET',
      `${INTERACTION_API_PREFIX}/not-an-id/personal`
    );
    const wrongCookie = await stranger.request(
      'GET',
      `${INTERACTION_API_PREFIX}/${live}/personal`
    );
    const noCookie = await new Browser().request(
      'GET',
      `${INTERACTION_API_PREFIX}/${live}/personal`
    );
    const ended = await owner.request(
      'GET',
      `${INTERACTION_API_PREFIX}/${finished}/personal`
    );
    vi.useFakeTimers({ toFake: ['Date'], now: Date.now() + 1_801_000 });
    const expired = await owner.request(
      'GET',
      `${INTERACTION_API_PREFIX}/${expiring}/personal`
    );

    const reference = comparable(unknown);
    expect(reference.status).toBe(410);
    expect(JSON.parse(unknown.body)).toEqual({
      type: 'https://docs.qauth.dev/reference/problem-types/#interaction-expired',
      title: 'Interaction expired',
      status: 410,
      code: 'interaction_expired',
      trace_id: expect.any(String),
    });
    for (const response of [malformed, wrongCookie, noCookie, ended, expired]) {
      expect(comparable(response)).toEqual(reference);
    }
  });

  it('refuses an interaction past its expiry to every operation, the id-only read included', async () => {
    const owner = new Browser();
    const id = await owner.start();
    vi.useFakeTimers({ toFake: ['Date'], now: Date.now() + 1_800_000 });

    expect(
      (await owner.request('GET', `${INTERACTION_API_PREFIX}/${id}`)).statusCode
    ).toBe(410);
    expect(
      (await owner.request('GET', `${INTERACTION_API_PREFIX}/${id}/personal`))
        .statusCode
    ).toBe(410);
    expect((await owner.answer(id, 0, { kind: 'finished' })).statusCode).toBe(
      410
    );
    expect(
      (await owner.request('POST', `${INTERACTION_API_PREFIX}/${id}/cancel`))
        .statusCode
    ).toBe(410);
    expect(
      (await owner.request('POST', `${INTERACTION_API_PREFIX}/${id}/switch`))
        .statusCode
    ).toBe(410);
    expect(harness.decided).toHaveLength(0);
  });
});

describe('answers (#592)', () => {
  it('processes exactly one of two concurrent answers to one step', async () => {
    const owner = new Browser();
    const id = await owner.start();
    const decision: DecisionSpec = { kind: 'step', step: CONSENT_STEP };

    // The engine holds the first answer that reaches it until the test lets
    // it go; the action runs once, so a second answer it saw would not wait.
    let entered!: () => void;
    const inEngine = new Promise<void>((resolve) => (entered = resolve));
    let release!: () => void;
    const released = new Promise<void>((resolve) => (release = resolve));
    harness.duringDecide.action = async () => {
      entered();
      await released;
    };

    const answers = Promise.all([
      owner.answer(id, 0, decision),
      owner.answer(id, 0, decision),
    ]);
    await Promise.race([
      inEngine,
      answers.then(() => {
        throw new Error('both answers returned without the engine holding one');
      }),
    ]);
    // While the engine works, the interaction still reads as live.
    const readMeanwhile = await owner.request(
      'GET',
      `${INTERACTION_API_PREFIX}/${id}/personal`
    );
    release();
    const [first, second] = await answers;

    expect(harness.decided).toHaveLength(1);
    expect(readMeanwhile.statusCode).toBe(200);
    const results = [first.json(), second.json()] as { kind: string }[];
    expect(results.map((result) => result.kind).sort()).toEqual([
      'stale',
      'step',
    ]);
    const read = await owner.request('GET', `${INTERACTION_API_PREFIX}/${id}`);
    expect(read.json()).toMatchObject({ step: OFFERED_CONSENT, revision: 1 });
  });

  it('refuses an answer to a step view that is no longer current, and keeps the state', async () => {
    const owner = new Browser();
    const id = await owner.start();
    expect(
      (await owner.answer(id, 0, { kind: 'step', step: CONSENT_STEP })).json()
    ).toMatchObject({
      kind: 'step',
    });

    expect((await owner.answer(id, 0, { kind: 'finished' })).json()).toEqual({
      kind: 'stale',
    });
    expect(harness.decided).toHaveLength(1);
    expect(
      (await owner.request('GET', `${INTERACTION_API_PREFIX}/${id}`)).json()
    ).toMatchObject({
      revision: 1,
    });
  });

  it('keeps the interaction at its step, answerable, when the engine fails while it decides', async () => {
    const owner = new Browser();
    const id = await owner.start();
    harness.app.log.level = 'fatal';
    const failed = await owner.answer(id, 0, {
      kind: 'step',
      step: {
        name: 'urn:qauth:ia:no_such_step:v1-rc.0',
        params: {},
        alternatives: [],
      },
    });
    expect(failed.statusCode).toBe(500);

    // Nothing changed, and the turn came back: the retry is processed.
    expect(
      (await owner.request('GET', `${INTERACTION_API_PREFIX}/${id}`)).json()
    ).toMatchObject({
      step: PASSWORD_STEP,
      revision: 0,
    });
    const retry = await owner.answer(id, 0, {
      kind: 'step',
      step: CONSENT_STEP,
    });
    expect(retry.json()).toMatchObject({ kind: 'step', view: { revision: 1 } });
  });

  it('gives a turn back that it took for a later state: a cancel racing an answer leaves the next step answerable', async () => {
    const owner = new Browser();
    const id = await owner.start();
    const idHash = interactionIdHash(id);
    const redis = harness.redis as unknown as FastifyInstance['redis'];
    // The cancel reads revision 0; before it takes the turn, an answer on
    // another node takes turn 0 and writes revision 1 with turn 1.
    harness.redis.beforeNextGetdel(
      (key) => key === REDIS_KEYS.INTERACTION_TURN(REALM.id, idHash),
      async () => {
        const silent = harness.app.log;
        expect(await takeInteractionTurn(redis, silent, REALM.id, idHash)).toBe(
          0
        );
        const record = await readInteractionRecord(
          redis,
          silent,
          REALM.id,
          idHash
        );
        if (record === null) throw new Error('no record');
        await writeInteractionState(harness.app, idHash, {
          ...record,
          step: CONSENT_STEP,
          revision: 1,
        });
      }
    );

    const cancel = await owner.request(
      'POST',
      `${INTERACTION_API_PREFIX}/${id}/cancel`
    );

    expect(cancel.json()).toEqual({ kind: 'stale' });
    // Turn 1 was given back: the owner answers the consent step.
    const next = await owner.answer(id, 1, { kind: 'finished' });
    expect(next.json()).toMatchObject({ kind: 'finished' });
  });

  it('refuses an answer whose interaction the expiry sweep took while the engine worked, and brings nothing back', async () => {
    const owner = new Browser();
    const id = await owner.start();
    const idHash = interactionIdHash(id);
    harness.duringDecide.action = async () => {
      harness.redis.strings.delete(REDIS_KEYS.INTERACTION(REALM.id, idHash));
    };

    const answered = await owner.answer(id, 0, {
      kind: 'authenticated',
      userId: USER_A,
      amr: ['pwd'],
      step: CONSENT_STEP,
    });

    expect(answered.statusCode).toBe(410);
    expect(
      harness.redis.strings.has(REDIS_KEYS.INTERACTION(REALM.id, idHash))
    ).toBe(false);
    expect(
      harness.redis.strings.has(REDIS_KEYS.INTERACTION_TURN(REALM.id, idHash))
    ).toBe(false);
    // The session created for the answer was ended: no browser holds it.
    expect(harness.sessions.service.create).toHaveBeenCalledTimes(1);
    expect(harness.sessions.service.revoke).toHaveBeenCalledWith(
      expect.objectContaining({
        realmId: REALM.id,
        reason: 'sign_out',
        actor: { type: 'system' },
      })
    );
    expect(harness.sessions.service.sessions.size).toBe(0);
  });

  it('gives the turn back and ends the new session when the authenticated state cannot be written, even if the revoke fails', async () => {
    const owner = new Browser();
    const id = await owner.start();
    harness.app.log.level = 'fatal';
    // The first revoke fails: the turn must come back all the same.
    harness.sessions.service.revoke.mockRejectedValueOnce(
      new Error('session store down')
    );

    const tooLarge = await owner.answer(id, 0, {
      kind: 'authenticated',
      userId: USER_A,
      amr: ['pwd'],
      step: SELECT_ACCOUNT_STEP,
      personal: { accounts: ['a'.repeat(70 * 1024)] },
    });

    expect(tooLarge.statusCode).toBe(500);
    expect(harness.sessions.service.revoke).toHaveBeenCalledTimes(1);
    expect(owner.cookies.has(SESSION_COOKIE_NAME)).toBe(false);
    // Nothing was written, and the turn is back: the retry is processed.
    const retry = await owner.answer(id, 0, {
      kind: 'authenticated',
      userId: USER_A,
      amr: ['pwd'],
      step: CONSENT_STEP,
    });
    expect(retry.json()).toMatchObject({ kind: 'step', view: { revision: 1 } });
    expect(harness.sessions.service.revoke).toHaveBeenCalledTimes(1);
  });

  it('leaves the browser able to go on when ending a replaced session fails', async () => {
    const owner = new Browser();
    const id = await owner.start();
    await owner.answer(id, 0, {
      kind: 'authenticated',
      userId: USER_A,
      amr: ['pwd'],
      step: PASSWORD_STEP,
    });
    harness.app.log.level = 'fatal';
    harness.sessions.service.revoke.mockRejectedValueOnce(
      new Error('session store down')
    );

    const stepUp = await owner.answer(id, 1, {
      kind: 'authenticated',
      userId: USER_A,
      amr: ['otp'],
      step: CONSENT_STEP,
    });

    expect(stepUp.statusCode).toBe(200);
    // The new flow secret reached the browser: it reads and answers on.
    expect(
      (await owner.request('GET', `${INTERACTION_API_PREFIX}/${id}/personal`))
        .statusCode
    ).toBe(200);
    expect(
      (await owner.answer(id, 2, { kind: 'finished' })).json()
    ).toMatchObject({
      kind: 'finished',
    });
  });

  it('gives the turn back when a cancel cannot delete the interaction', async () => {
    const owner = new Browser();
    const id = await owner.start();
    harness.app.log.level = 'fatal';
    // The connection drops on the delete's MULTI: Redis ran none of it.
    failNextMulti();

    const failed = await owner.request(
      'POST',
      `${INTERACTION_API_PREFIX}/${id}/cancel`
    );
    expect(failed.statusCode).toBe(500);

    const again = await owner.request(
      'POST',
      `${INTERACTION_API_PREFIX}/${id}/cancel`
    );
    expect(again.json()).toMatchObject({ kind: 'cancelled' });
  });

  it('does not finish or cancel an interaction the expiry sweep claimed first', async () => {
    for (const finish of [
      (owner: Browser, id: string) => owner.answer(id, 0, { kind: 'finished' }),
      (owner: Browser, id: string) =>
        owner.request('POST', `${INTERACTION_API_PREFIX}/${id}/cancel`),
      (owner: Browser, id: string) =>
        owner.request('POST', `${INTERACTION_API_PREFIX}/${id}/switch`),
    ]) {
      vi.mocked(emitUserEvent).mockClear();
      const owner = new Browser();
      const id = await owner.start();
      // The sweep claims the member just before the take.
      harness.redis.beforeNextGetdel(
        (key) =>
          key === REDIS_KEYS.INTERACTION_TURN(REALM.id, interactionIdHash(id)),
        async () => {
          harness.redis.sortedSets.clear();
        }
      );

      const response = await finish(owner, id);

      expect(response.statusCode).toBe(410);
      expect(response.json()).toMatchObject({ code: 'interaction_expired' });
      const types = vi.mocked(emitUserEvent).mock.calls.map(([, type]) => type);
      expect(types).toEqual(['urn:qauth:event:interaction.created:v1-rc.0']);
    }
  });

  it('refuses an answer that outlasted the expiry while the engine worked', async () => {
    const owner = new Browser();
    const id = await owner.start();
    harness.duringDecide.action = async () => {
      vi.useFakeTimers({ toFake: ['Date'], now: Date.now() + 1_800_000 });
    };

    const answered = await owner.answer(id, 0, { kind: 'finished' });

    expect(answered.statusCode).toBe(410);
    // Left for the sweep: still listed for expiry.
    expect(
      harness.redis.sortedSets.get(REDIS_KEYS.INTERACTION_EXPIRY_INDEX())?.size
    ).toBe(1);
  });

  it('finishes the interaction: the request goes back to the caller, the id is dead and its secret leaves the cookie', async () => {
    const owner = new Browser();
    const id = await owner.start();
    const finished = await owner.answer(id, 0, { kind: 'finished' });

    expect(finished.json()).toEqual({
      kind: 'finished',
      purpose: 'authorization',
      request: AUTHORIZE_REQUEST,
      transaction: { amr: [] },
      continuation: { secrets: [], expiresAt: expect.any(Number) },
    });
    expect(owner.cookies.has(FLOW_COOKIE)).toBe(false);
    expect(
      (await owner.request('GET', `${INTERACTION_API_PREFIX}/${id}`)).statusCode
    ).toBe(410);
    expect((await owner.answer(id, 0, { kind: 'finished' })).statusCode).toBe(
      410
    );
    expect(harness.redis.sortedSets.size).toBe(0);
  });

  it('continues the request in a new interaction: the same expiry, and the browser keeps its other secrets (#628)', async () => {
    const owner = new Browser();
    const other = await owner.start();
    const id = await owner.start();
    const before = await readInteractionRecord(
      harness.redis as unknown as FastifyInstance['redis'],
      harness.app.log,
      REALM.id,
      interactionIdHash(id)
    );
    vi.useFakeTimers({ toFake: ['Date'], now: Date.now() + 60_000 });
    try {
      const response = await owner.request(
        'POST',
        `${INTERACTION_API_PREFIX}/${id}/finish-and-continue`
      );
      expect(response.statusCode, response.body).toBe(200);
      const { finished, next } = response.json() as {
        finished: { continuation: { secrets: string[]; expiresAt: number } };
        next: { id: string; expiresAt: number };
      };
      // The finished interaction's secret left; the other's stayed; the new one joined.
      expect(finished.continuation.secrets).toHaveLength(1);
      expect(owner.cookies.get(FLOW_COOKIE)?.split('.')).toHaveLength(2);
      expect(owner.cookies.get(FLOW_COOKIE)).toContain(
        finished.continuation.secrets[0]
      );
      // One authorization request, one lifetime: continuing never extends it.
      expect(next.expiresAt).toBe(before?.expiresAt);
      expect(next.id).not.toBe(id);
      expect(
        (await owner.request('GET', `${INTERACTION_API_PREFIX}/${id}`))
          .statusCode
      ).toBe(410);
      expect(
        (
          await owner.request(
            'GET',
            `${INTERACTION_API_PREFIX}/${next.id}/personal`
          )
        ).statusCode
      ).toBe(200);
      expect(
        (
          await owner.request(
            'GET',
            `${INTERACTION_API_PREFIX}/${other}/personal`
          )
        ).statusCode
      ).toBe(200);
    } finally {
      vi.useRealTimers();
    }
  });
});

describe('the language a person chose (#1365)', () => {
  /** Choose `locale` for `id` with the CSRF value of its step read. */
  async function choose(owner: Browser, id: string, locale: string) {
    const csrf = await owner.csrf(id);
    const response = await owner.request(
      'POST',
      `${INTERACTION_API_PREFIX}/${id}/csrf-locale`,
      {
        csrf,
        locale,
      }
    );
    expect(response.statusCode, response.body).toBe(200);
    return response.json() as {
      kind: string;
      view: { chosenLocale?: string; revision: number };
    };
  }

  function recordOf(id: string) {
    return readInteractionRecord(
      harness.redis as unknown as FastifyInstance['redis'],
      harness.app.log,
      REALM.id,
      interactionIdHash(id)
    );
  }

  it('keeps it at the same revision and deadline, and the step read returns it', async () => {
    const owner = new Browser();
    const id = await owner.start();
    const before = await recordOf(id);
    const index = () =>
      new Map(
        harness.redis.sortedSets.get(REDIS_KEYS.INTERACTION_EXPIRY_INDEX())
      );
    const deadlines = index();
    const chosen = await choose(owner, id, 'de');
    expect(chosen).toMatchObject({
      kind: 'set',
      view: { chosenLocale: 'de', revision: 0 },
    });
    expect(await recordOf(id)).toEqual({ ...before, locale: 'de' });
    // Still the short deadline of an interaction nobody answered.
    expect(index()).toEqual(deadlines);
    expect(deadlines.size).toBe(1);
    const read = await owner.request('GET', `${INTERACTION_API_PREFIX}/${id}`);
    expect(read.json()).toMatchObject({ chosenLocale: 'de' });
    // The step still answers at its revision.
    expect((await owner.answer(id, 0, { kind: 'finished' })).statusCode).toBe(
      200
    );
  });

  it('refuses a browser the interaction is not bound to, and writes nothing', async () => {
    const owner = new Browser();
    const id = await owner.start();
    const csrf = await owner.csrf(id);
    const stranger = await new Browser().request(
      'POST',
      `${INTERACTION_API_PREFIX}/${id}/csrf-locale`,
      { csrf, locale: 'de' }
    );
    expect(stranger.statusCode).toBe(410);
    expect(await recordOf(id)).not.toHaveProperty('locale');
  });

  it('takes a choice on the page a mailed pass opened', async () => {
    const owner = new Browser();
    const started = await owner.request('POST', '/start-mailed-pass');
    const { id } = started.json() as { id: string };
    expect((await choose(owner, id, 'fr')).view.chosenLocale).toBe('fr');
    expect(await recordOf(id)).toMatchObject({
      purpose: 'mailed_pass',
      locale: 'fr',
    });
  });

  it('carries it into the next interaction of the same request, and only there', async () => {
    const owner = new Browser();
    const id = await owner.start();
    await choose(owner, id, 'de');
    const continued = await owner.request(
      'POST',
      `${INTERACTION_API_PREFIX}/${id}/finish-and-continue`
    );
    expect(continued.statusCode, continued.body).toBe(200);
    const { finished, next } = continued.json() as {
      finished: { continuation: { locale?: string } };
      next: { id: string };
    };
    expect(finished.continuation.locale).toBe('de');
    expect(await recordOf(next.id)).toMatchObject({ locale: 'de' });

    const other = await owner.start();
    const at = await owner.request(
      'POST',
      `${INTERACTION_API_PREFIX}/${other}/finish-and-continue-at`,
      { step: { name: IDENTIFIER_STEP, params: {}, alternatives: [] } }
    );
    expect(at.statusCode, at.body).toBe(200);
    const after = new URL((at.json() as { location: string }).location).pathname
      .split('/')
      .at(-1);
    // No choice was made there: the next one starts without one.
    expect(await recordOf(after as string)).not.toHaveProperty('locale');
  });

  it('carries it into the next interaction a refused link continues at', async () => {
    const owner = new Browser();
    const id = await owner.start();
    await choose(owner, id, 'en-XA');
    const at = await owner.request(
      'POST',
      `${INTERACTION_API_PREFIX}/${id}/finish-and-continue-at`,
      { step: { name: IDENTIFIER_STEP, params: {}, alternatives: [] } }
    );
    const next = new URL((at.json() as { location: string }).location).pathname
      .split('/')
      .at(-1);
    expect(await recordOf(next as string)).toMatchObject({ locale: 'en-XA' });
  });
});

describe('the restart notice (#1081)', () => {
  const noticeKeyOf = (id: string) =>
    REDIS_KEYS.INTERACTION_NOTICE(REALM.id, interactionIdHash(id));

  it('shows the notice of a state once, to the read that takes it, from the id alone', async () => {
    const owner = new Browser();
    const id = await owner.start();
    const answered = await owner.answer(id, 0, {
      kind: 'step',
      step: IDENTIFIER,
      restartNotice: 'code_burned',
    });
    expect(answered.statusCode, answered.body).toBe(200);
    // The answer's own result carries none: its step view is for the caller.
    expect(answered.json()).not.toHaveProperty('view.notice');
    // A read that does not take it leaves it for the one that does.
    const plain = await owner.request('GET', `${INTERACTION_API_PREFIX}/${id}`);
    expect(plain.json()).not.toHaveProperty('notice');
    const first = await new Browser().request(
      'GET',
      `${INTERACTION_API_PREFIX}/${id}/noticed`
    );
    expect(first.statusCode, first.body).toBe(200);
    expect(first.json()).toMatchObject({ notice: 'code_burned', revision: 1 });
    const second = await owner.request(
      'GET',
      `${INTERACTION_API_PREFIX}/${id}/noticed`
    );
    expect(second.statusCode, second.body).toBe(200);
    expect(second.json()).toMatchObject({ revision: 1 });
    expect(second.json()).not.toHaveProperty('notice');
  });

  it('drops a notice nobody read with the next state', async () => {
    const owner = new Browser();
    const id = await owner.start();
    await owner.answer(id, 0, {
      kind: 'step',
      step: IDENTIFIER,
      restartNotice: 'expired',
    });
    expect(harness.redis.strings.get(noticeKeyOf(id))?.value).toBe('1');
    const next = await owner.answer(id, 1, {
      kind: 'step',
      step: PASSWORD_STEP,
    });
    expect(next.statusCode, next.body).toBe(200);
    expect(harness.redis.strings.has(noticeKeyOf(id))).toBe(false);
    const record = await readInteractionRecord(
      harness.redis as unknown as FastifyInstance['redis'],
      harness.app.log,
      REALM.id,
      interactionIdHash(id)
    );
    expect(record).not.toHaveProperty('restartNotice');
    const read = await owner.request(
      'GET',
      `${INTERACTION_API_PREFIX}/${id}/noticed`
    );
    expect(read.json()).toMatchObject({ revision: 2 });
    expect(read.json()).not.toHaveProperty('notice');
  });

  it('gives each restart its own notice, and its own read', async () => {
    const owner = new Browser();
    const id = await owner.start();
    await owner.answer(id, 0, {
      kind: 'step',
      step: IDENTIFIER,
      restartNotice: 'code_burned',
    });
    expect(
      (
        await owner.request('GET', `${INTERACTION_API_PREFIX}/${id}/noticed`)
      ).json()
    ).toMatchObject({ notice: 'code_burned' });
    await owner.answer(id, 1, {
      kind: 'step',
      step: IDENTIFIER,
      restartNotice: 'subject_mismatch',
    });
    expect(
      (
        await owner.request('GET', `${INTERACTION_API_PREFIX}/${id}/noticed`)
      ).json()
    ).toMatchObject({ notice: 'subject_mismatch', revision: 2 });
  });

  it('keeps no notice on an authenticated state, and none past the interaction', async () => {
    const owner = new Browser();
    const id = await owner.start();
    await owner.answer(id, 0, {
      kind: 'step',
      step: IDENTIFIER,
      restartNotice: 'expired',
    });
    const signedIn = await owner.answer(id, 1, {
      kind: 'authenticated',
      userId: USER_A,
      amr: ['pwd'],
      step: CONSENT_STEP,
    });
    expect(signedIn.statusCode, signedIn.body).toBe(200);
    expect(harness.redis.strings.has(noticeKeyOf(id))).toBe(false);

    const other = await owner.start();
    await owner.answer(other, 0, {
      kind: 'step',
      step: IDENTIFIER,
      restartNotice: 'expired',
    });
    const finished = await owner.answer(other, 1, { kind: 'finished' });
    expect(finished.statusCode, finished.body).toBe(200);
    expect(harness.redis.strings.has(noticeKeyOf(other))).toBe(false);
  });
});

describe('the notice a finish leaves for the next interaction (#650)', () => {
  const noticeKeyOf = (id: string) =>
    REDIS_KEYS.INTERACTION_NOTICE(REALM.id, interactionIdHash(id));
  const recordOf = (id: string) =>
    readInteractionRecord(
      harness.redis as unknown as FastifyInstance['redis'],
      harness.app.log,
      REALM.id,
      interactionIdHash(id)
    );
  const signIn = (recoveryCodeUsed?: boolean): DecisionSpec => ({
    kind: 'authenticated',
    userId: USER_A,
    amr: ['pwd'],
    ...(recoveryCodeUsed === undefined ? {} : { recoveryCodeUsed }),
  });

  it('shows recovery_code_used once on the request’s next interaction, a consent, when a recovery code completed the sign-in', async () => {
    const owner = new Browser();
    const id = await owner.start();
    const continued = await owner.request(
      'POST',
      `${INTERACTION_API_PREFIX}/${id}/finish-and-continue`,
      { decision: signIn(true) }
    );
    expect(continued.statusCode, continued.body).toBe(200);
    const { finished, next } = continued.json() as {
      finished: { continuation: { notice?: string } };
      next: { id: string };
    };
    expect(finished.continuation.notice).toBe('recovery_code_used');
    expect(await recordOf(next.id)).toMatchObject({
      revision: 0,
      restartNotice: 'recovery_code_used',
    });
    // A read that does not take it leaves it for the one that does.
    const plain = await owner.request(
      'GET',
      `${INTERACTION_API_PREFIX}/${next.id}`
    );
    expect(plain.json()).not.toHaveProperty('notice');
    const first = await new Browser().request(
      'GET',
      `${INTERACTION_API_PREFIX}/${next.id}/noticed`
    );
    expect(first.statusCode, first.body).toBe(200);
    expect(first.json()).toMatchObject({
      notice: 'recovery_code_used',
      revision: 0,
    });
    const second = await owner.request(
      'GET',
      `${INTERACTION_API_PREFIX}/${next.id}/noticed`
    );
    expect(second.statusCode, second.body).toBe(200);
    expect(second.json()).not.toHaveProperty('notice');
    expect(harness.redis.strings.has(noticeKeyOf(next.id))).toBe(false);
  });

  it('leaves none after a sign-in without a recovery code, nor after a finish with no sign-in', async () => {
    for (const decision of [
      signIn(),
      signIn(false),
      { kind: 'finished' } as const,
    ]) {
      const owner = new Browser();
      const id = await owner.start();
      const continued = await owner.request(
        'POST',
        `${INTERACTION_API_PREFIX}/${id}/finish-and-continue`,
        decision.kind === 'finished' ? {} : { decision }
      );
      expect(continued.statusCode, continued.body).toBe(200);
      const { finished, next } = continued.json() as {
        finished: { continuation: Record<string, unknown> };
        next: { id: string };
      };
      expect(finished.continuation).not.toHaveProperty('notice');
      expect(await recordOf(next.id)).not.toHaveProperty('restartNotice');
      expect(harness.redis.strings.has(noticeKeyOf(next.id))).toBe(false);
      const read = await owner.request(
        'GET',
        `${INTERACTION_API_PREFIX}/${next.id}/noticed`
      );
      expect(read.json()).not.toHaveProperty('notice');
    }
  });

  it('carries it to the step a refused link continues at', async () => {
    const owner = new Browser();
    const id = await owner.start();
    const at = await owner.request(
      'POST',
      `${INTERACTION_API_PREFIX}/${id}/finish-and-continue-at`,
      {
        step: { name: IDENTIFIER_STEP, params: {}, alternatives: [] },
        decision: signIn(true),
      }
    );
    expect(at.statusCode, at.body).toBe(200);
    const next = new URL((at.json() as { location: string }).location).pathname
      .split('/')
      .at(-1);
    const read = await owner.request(
      'GET',
      `${INTERACTION_API_PREFIX}/${next as string}/noticed`
    );
    expect(read.json()).toMatchObject({ notice: 'recovery_code_used' });
  });
});

describe('the trace id of a refused step (#1106)', () => {
  const REFUSED: InteractionStep = {
    ...PASSWORD_STEP,
    error: 'invalid_credentials',
  };
  const recordOf = (id: string) =>
    readInteractionRecord(
      harness.redis as unknown as FastifyInstance['redis'],
      harness.app.log,
      REALM.id,
      interactionIdHash(id)
    );

  it('keeps the id of the request that refused the step, while the step holds its error', async () => {
    const owner = new Browser();
    const id = await owner.start();
    const refused = await owner.answer(id, 0, { kind: 'step', step: REFUSED });
    expect(refused.statusCode, refused.body).toBe(200);
    const { traceId } = (refused.json() as { view: { traceId?: string } }).view;
    expect(traceId).toMatch(/^req-/);
    expect((await recordOf(id))?.traceId).toBe(traceId);
    // Any reader of the id sees it beside the error.
    const read = await new Browser().request(
      'GET',
      `${INTERACTION_API_PREFIX}/${id}`
    );
    expect(read.json()).toMatchObject({ step: REFUSED, traceId });
    // The next state drops it.
    const next = await owner.answer(id, 1, {
      kind: 'step',
      step: PASSWORD_STEP,
    });
    expect(next.statusCode, next.body).toBe(200);
    expect(next.json()).not.toHaveProperty('view.traceId');
    expect(await recordOf(id)).not.toHaveProperty('traceId');
  });

  it('gives each refusal the id of its own request', async () => {
    const owner = new Browser();
    const id = await owner.start();
    const first = await owner.answer(id, 0, { kind: 'step', step: REFUSED });
    const second = await owner.answer(id, 1, { kind: 'step', step: REFUSED });
    const traceOf = (response: LightMyRequestResponse) =>
      (response.json() as { view: { traceId?: string } }).view.traceId;
    expect(traceOf(second)).toMatch(/^req-/);
    expect(traceOf(second)).not.toBe(traceOf(first));
  });

  it('keeps none for a step without an error, nor for a sign-in that proved the account', async () => {
    const owner = new Browser();
    const id = await owner.start();
    const answered = await owner.answer(id, 0, {
      kind: 'step',
      step: PASSWORD_STEP,
    });
    expect(answered.json()).not.toHaveProperty('view.traceId');
    expect(await recordOf(id)).not.toHaveProperty('traceId');
    await owner.answer(id, 1, { kind: 'step', step: REFUSED });
    const signedIn = await owner.answer(id, 2, {
      kind: 'authenticated',
      userId: USER_A,
      amr: ['pwd'],
      step: CONSENT_STEP,
    });
    expect(signedIn.statusCode, signedIn.body).toBe(200);
    expect(await recordOf(id)).not.toHaveProperty('traceId');
  });

  it('gives a next interaction that starts at a refused step the id of the request that started it', async () => {
    const owner = new Browser();
    const id = await owner.start();
    const response = await owner.request(
      'POST',
      `${INTERACTION_API_PREFIX}/${id}/finish-and-continue-at`,
      {
        step: {
          name: stepUrn('upstream_link'),
          params: {
            provider: { provider: 'oidc_corp', name: 'Corp SSO' },
            create: false,
          },
          alternatives: [],
          error: 'already_linked',
        },
      }
    );
    expect(response.statusCode, response.body).toBe(200);
    const next = new URL(
      (response.json() as { location: string }).location
    ).pathname
      .split('/')
      .at(-1) as string;
    const read = await new Browser().request(
      'GET',
      `${INTERACTION_API_PREFIX}/${next}`
    );
    expect((read.json() as { traceId?: string }).traceId).toMatch(/^req-/);
  });
});

describe('a next interaction at the step a finish found (#1081)', () => {
  const REFUSED_LINK: InteractionStep = {
    name: stepUrn('upstream_link'),
    params: {
      provider: { provider: 'oidc_corp', name: 'Corp SSO' },
      create: false,
    },
    alternatives: [],
    error: 'already_linked',
  };

  it('continues an authorization at the step: the same expiry, the browser bound to it', async () => {
    const owner = new Browser();
    const id = await owner.start();
    const before = await readInteractionRecord(
      harness.redis as unknown as FastifyInstance['redis'],
      harness.app.log,
      REALM.id,
      interactionIdHash(id)
    );
    const response = await owner.request(
      'POST',
      `${INTERACTION_API_PREFIX}/${id}/finish-and-continue-at`,
      { step: REFUSED_LINK }
    );
    expect(response.statusCode, response.body).toBe(200);
    const { location } = response.json() as { location: string };
    const next = /\/ui\/interaction\/([A-Za-z0-9_-]{43})$/.exec(
      new URL(location).pathname
    )?.[1];
    expect(next).toBeDefined();
    expect(next).not.toBe(id);
    const read = await new Browser().request(
      'GET',
      `${INTERACTION_API_PREFIX}/${next}`
    );
    expect(read.json()).toMatchObject({
      step: REFUSED_LINK,
      expiresAt: before?.expiresAt,
    });
    expect(
      (await owner.request('GET', `${INTERACTION_API_PREFIX}/${next}/personal`))
        .statusCode
    ).toBe(200);
    const record = await readInteractionRecord(
      harness.redis as unknown as FastifyInstance['redis'],
      harness.app.log,
      REALM.id,
      interactionIdHash(next as string)
    );
    expect(record?.purpose).toBe('authorization');
    expect(record?.request).toMatchObject({
      client_id: AUTHORIZE_REQUEST.client_id,
      state: AUTHORIZE_REQUEST.state,
    });
    expect(record?.transaction).toEqual({ amr: [] });
  });

  it("continues an account page's interaction as one of the account page", async () => {
    const owner = new Browser();
    const started = await owner.request('POST', '/start-account');
    const { id } = started.json() as { id: string };
    const response = await owner.request(
      'POST',
      `${INTERACTION_API_PREFIX}/${id}/finish-and-continue-at`,
      { step: REFUSED_LINK }
    );
    expect(response.statusCode, response.body).toBe(200);
    const { location } = response.json() as { location: string };
    const next = new URL(location).pathname.split('/').at(-1) as string;
    const record = await readInteractionRecord(
      harness.redis as unknown as FastifyInstance['redis'],
      harness.app.log,
      REALM.id,
      interactionIdHash(next)
    );
    expect(record).toMatchObject({
      purpose: 'account',
      request: { intent: 'sign_in', returnTo: WALLET_LINK_START_PATH },
      step: REFUSED_LINK,
    });
  });
});

describe('authentication (#592)', () => {
  it('rotates the browser session id and the flow binding', async () => {
    const owner = new Browser();
    // The browser arrives with a session cookie, perhaps one an attacker planted.
    const { session: before } = await harness.sessions.signIn({
      realmId: REALM.id,
      userId: USER_B,
    });
    owner.cookies.set(
      SESSION_COOKIE_NAME,
      defined((await sessionCookie(harness.app, before)).split('=')[1])
    );
    const id = await owner.start();
    const flowBefore = owner.cookies.get(FLOW_COOKIE);
    const beforeCookies = owner.header;

    const answered = await owner.answer(id, 0, {
      kind: 'authenticated',
      userId: USER_A,
      amr: ['pwd'],
      step: CONSENT_STEP,
    });

    expect(answered.statusCode).toBe(200);
    const sidAfter = await verifySessionCookie(
      harness.app,
      REALM.id,
      owner.cookies.get(SESSION_COOKIE_NAME)
    );
    expect(sidAfter).not.toBeNull();
    expect(sidAfter).not.toBe(before.sid);
    expect(harness.sessions.service.create).toHaveBeenCalledWith(
      expect.objectContaining({ realmId: REALM.id, userId: USER_A })
    );
    expect(owner.cookies.get(FLOW_COOKIE)).not.toBe(flowBefore);

    // The old flow secret opens nothing; the new one does.
    const old = await harness.app.inject({
      method: 'GET',
      url: `${INTERACTION_API_PREFIX}/${id}/personal`,
      headers: beforeCookies,
    });
    expect(old.statusCode).toBe(410);
    expect(
      (await owner.request('GET', `${INTERACTION_API_PREFIX}/${id}/personal`))
        .statusCode
    ).toBe(200);

    // The next answer sees the proved user, the session and the amr.
    await owner.answer(id, 1, { kind: 'finished' });
    expect(harness.decided[1]?.transaction).toEqual({
      userId: USER_A,
      sid: sidAfter,
      authTime: expect.any(Number),
      amr: ['pwd'],
    });
  });

  it('answers a retry sent with the flow secret from before authentication as expired, like an unknown interaction', async () => {
    // The browser lost the response to its authentication answer, and with it
    // the rotated flow secret: it retries with the cookie it still has.
    const owner = new Browser();
    const id = await owner.start();
    const beforeCookies = owner.header;
    const decision: DecisionSpec = {
      kind: 'authenticated',
      userId: USER_A,
      amr: ['pwd'],
      step: CONSENT_STEP,
    };
    expect((await owner.answer(id, 0, decision)).statusCode).toBe(200);

    const retry = await harness.app.inject({
      method: 'POST',
      url: `${INTERACTION_API_PREFIX}/${id}/answer`,
      headers: beforeCookies,
      payload: { revision: 0, decision },
    });
    const unknown = await harness.app.inject({
      method: 'POST',
      url: `${INTERACTION_API_PREFIX}/${'C'.repeat(43)}/answer`,
      headers: beforeCookies,
      payload: { revision: 0, decision },
    });

    expect(retry.statusCode).toBe(410);
    expect(comparable(retry)).toEqual(comparable(unknown));
    // The retry reached no engine and created no second session.
    expect(harness.decided).toHaveLength(1);
    expect(harness.sessions.service.create).toHaveBeenCalledTimes(1);
  });

  it('ends the session a first authentication created when a second one in the interaction replaces it', async () => {
    const owner = new Browser();
    const id = await owner.start();
    await owner.answer(id, 0, {
      kind: 'authenticated',
      userId: USER_A,
      amr: ['pwd'],
      step: PASSWORD_STEP,
    });
    const first = await verifySessionCookie(
      harness.app,
      REALM.id,
      owner.cookies.get(SESSION_COOKIE_NAME)
    );

    await owner.answer(id, 1, {
      kind: 'authenticated',
      userId: USER_A,
      amr: ['otp'],
      step: CONSENT_STEP,
    });

    const second = await verifySessionCookie(
      harness.app,
      REALM.id,
      owner.cookies.get(SESSION_COOKIE_NAME)
    );
    expect(second).not.toBe(first);
    expect([...harness.sessions.service.sessions.keys()]).toEqual([second]);
    await owner.answer(id, 2, { kind: 'finished' });
    expect(harness.decided.at(-1)?.transaction).toMatchObject({
      sid: second,
      amr: ['pwd', 'otp'],
    });
  });

  it('refuses a second subject in one transaction', async () => {
    const owner = new Browser();
    const id = await owner.start();
    await owner.answer(id, 0, {
      kind: 'authenticated',
      userId: USER_A,
      amr: ['pwd'],
      step: CONSENT_STEP,
    });
    harness.app.log.level = 'fatal';

    const second = await owner.answer(id, 1, {
      kind: 'authenticated',
      userId: USER_B,
      amr: ['pwd'],
      step: CONSENT_STEP,
    });

    expect(second.statusCode).toBe(500);
    expect(harness.sessions.service.create).toHaveBeenCalledTimes(1);
    // Nothing of the second user was written: the interaction stays with the first.
    await owner.answer(id, 1, { kind: 'finished' });
    expect(harness.decided.at(-1)?.transaction).toMatchObject({
      userId: USER_A,
    });
  });
});

describe('the user switch (#592)', () => {
  it('ends the interaction and starts a new one for the same request at the identifier step, with nothing carried over', async () => {
    const owner = new Browser();
    const id = await owner.start({}, { nonce: 'n-0S6_WzA2Mj' });
    await owner.answer(id, 0, {
      kind: 'authenticated',
      userId: USER_A,
      amr: ['pwd'],
      step: CONSENT_STEP,
    });
    const flowBefore = owner.cookies.get(FLOW_COOKIE);

    const switched = await owner.request(
      'POST',
      `${INTERACTION_API_PREFIX}/${id}/switch`
    );
    expect(switched.statusCode).toBe(200);
    const { kind, id: newId } = switched.json() as { kind: string; id: string };
    expect(kind).toBe('switched');
    expect(newId).not.toBe(id);

    // The old id gets the generic answer, exactly as an unknown one.
    const old = await owner.request('GET', `${INTERACTION_API_PREFIX}/${id}`);
    const unknown = await owner.request(
      'GET',
      `${INTERACTION_API_PREFIX}/${'C'.repeat(43)}`
    );
    expect(comparable(old)).toEqual(comparable(unknown));

    // The new one starts at the identifier step, for the same request, with an
    // empty transaction, bound to a new secret that replaced the old one.
    expect(
      (await owner.request('GET', `${INTERACTION_API_PREFIX}/${newId}`)).json()
    ).toMatchObject({
      step: { name: IDENTIFIER_STEP, params: {}, alternatives: [] },
      revision: 0,
    });
    expect(owner.cookies.get(FLOW_COOKIE)).not.toContain(flowBefore);
    expect(owner.cookies.get(FLOW_COOKIE)?.split('.')).toHaveLength(1);
    await owner.answer(newId, 0, { kind: 'finished' });
    const state = harness.decided.at(-1);
    expect(state?.request).toEqual({
      ...AUTHORIZE_REQUEST,
      nonce: 'n-0S6_WzA2Mj',
    });
    expect(state?.transaction).toEqual({ amr: [] });
  });

  it('keeps the absolute expiry of the authorization request: switching never extends it', async () => {
    const owner = new Browser();
    const id = await owner.start();
    const { expiresAt } = (
      await owner.request('GET', `${INTERACTION_API_PREFIX}/${id}`)
    ).json() as {
      expiresAt: number;
    };
    // Answered, so it lives past the ten minutes of an unanswered one.
    await owner.answer(id, 0, { kind: 'step', step: PASSWORD_STEP });
    vi.useFakeTimers({ toFake: ['Date'], now: Date.now() + 1_200_000 });

    const switched = await owner.request(
      'POST',
      `${INTERACTION_API_PREFIX}/${id}/switch`
    );
    const newId = (switched.json() as { id: string }).id;

    expect((switched.json() as { expiresAt: number }).expiresAt).toBe(
      expiresAt
    );
    expect(
      (await owner.request('GET', `${INTERACTION_API_PREFIX}/${newId}`)).json()
    ).toMatchObject({
      expiresAt,
    });
  });
});

/** Start an interaction and sign USER_A in on it: its id and the session it holds. */
async function signedInInteraction(
  owner: Browser
): Promise<{ id: string; sid: string }> {
  const id = await owner.start();
  await owner.answer(id, 0, {
    kind: 'authenticated',
    userId: USER_A,
    amr: ['pwd'],
    step: CONSENT_STEP,
  });
  const sid = await verifySessionCookie(
    harness.app,
    REALM.id,
    owner.cookies.get(SESSION_COOKIE_NAME)
  );
  if (sid === null) throw new Error('the authentication set no session cookie');
  return { id, sid };
}

/**
 * Make the next `MULTI` fail as a dropped connection does, Redis running none
 * of it: the one an interaction's delete sends.
 */
function failNextMulti(): void {
  const multi = harness.redis.multi;
  harness.redis.multi = () => {
    harness.redis.multi = multi;
    const failing = {
      del: () => failing,
      zrem: () => failing,
      exec: async () => {
        throw new Error('redis down');
      },
    };
    return failing as unknown as ReturnType<typeof multi>;
  };
}

describe("the user switch ends the first user's browser session (#896)", () => {
  function switchUser(owner: Browser, id: string) {
    return owner.request('POST', `${INTERACTION_API_PREFIX}/${id}/switch`);
  }

  /** The `interaction.cancelled` events emitted so far, oldest first. */
  function cancelledEvents() {
    return vi
      .mocked(emitUserEvent)
      .mock.calls.filter(
        ([, type]) => type === 'urn:qauth:event:interaction.cancelled:v1-rc.0'
      )
      .map(([, , data, options]) => ({ data, options }));
  }

  it('ends the session the interaction holds, clears its cookie, and records it on the cancelled event', async () => {
    const owner = new Browser();
    const { id, sid } = await signedInInteraction(owner);

    const switched = await switchUser(owner, id);

    expect(switched.json()).toMatchObject({ kind: 'switched' });
    // Ended as a sign-out by the session's own user, and only that user's.
    expect(harness.sessions.service.revoke).toHaveBeenCalledWith({
      realmId: REALM.id,
      sid,
      reason: 'sign_out',
      actor: { type: 'user', id: USER_A },
      userId: USER_A,
    });
    expect(
      await harness.sessions.service.get({ realmId: REALM.id, sid })
    ).toBeNull();
    expect(owner.cookies.has(SESSION_COOKIE_NAME)).toBe(false);
    expect(cancelledEvents()).toEqual([
      {
        data: expect.objectContaining({
          reason: 'user_switch',
          sessionEnded: true,
        }),
        options: expect.objectContaining({ userId: USER_A, actor: 'user' }),
      },
    ]);
  });

  it('ends no session on a switch from an interaction that is for nobody yet', async () => {
    const owner = new Browser();
    // The browser holds a session the interaction was not started for (one
    // signed in in another tab since): the switch leaves it.
    const { session } = await harness.sessions.signIn({
      realmId: REALM.id,
      userId: USER_B,
    });
    owner.cookies.set(
      SESSION_COOKIE_NAME,
      defined((await sessionCookie(harness.app, session)).split('=')[1])
    );
    const id = await owner.start();

    const switched = await switchUser(owner, id);

    expect(switched.json()).toMatchObject({ kind: 'switched' });
    expect(harness.sessions.service.revoke).not.toHaveBeenCalled();
    expect(harness.sessions.service.sessions.has(session.sid)).toBe(true);
    expect(String(switched.headers['set-cookie'])).not.toContain(
      SESSION_COOKIE_NAME
    );
    expect(cancelledEvents()[0]?.data).not.toHaveProperty('sessionEnded');
  });

  it("leaves a cookie that names a later session of another user alone, and still ends the interaction's", async () => {
    const owner = new Browser();
    const { id, sid } = await signedInInteraction(owner);
    // Another tab signed someone else in since: the cookie names that session now.
    const { session: later } = await harness.sessions.signIn({
      realmId: REALM.id,
      userId: USER_B,
    });
    owner.cookies.set(
      SESSION_COOKIE_NAME,
      defined((await sessionCookie(harness.app, later)).split('=')[1])
    );

    const switched = await switchUser(owner, id);

    expect(switched.json()).toMatchObject({ kind: 'switched' });
    expect(harness.sessions.service.sessions.has(sid)).toBe(false);
    expect(harness.sessions.service.sessions.has(later.sid)).toBe(true);
    expect(harness.sessions.service.revoke).toHaveBeenCalledTimes(1);
    expect(
      await verifySessionCookie(
        harness.app,
        REALM.id,
        owner.cookies.get(SESSION_COOKIE_NAME)
      )
    ).toBe(later.sid);
  });

  it('ends a later session of the first user that the cookie names too, and clears the cookie (#964)', async () => {
    const owner = new Browser();
    const { id, sid } = await signedInInteraction(owner);
    // The first user signed in again in another tab: the cookie names that session now.
    const { session: later } = await harness.sessions.signIn({
      realmId: REALM.id,
      userId: USER_A,
    });
    owner.cookies.set(
      SESSION_COOKIE_NAME,
      defined((await sessionCookie(harness.app, later)).split('=')[1])
    );

    const switched = await switchUser(owner, id);

    expect(switched.json()).toMatchObject({ kind: 'switched' });
    for (const ended of [sid, later.sid]) {
      expect(harness.sessions.service.revoke).toHaveBeenCalledWith({
        realmId: REALM.id,
        sid: ended,
        reason: 'sign_out',
        actor: { type: 'user', id: USER_A },
        userId: USER_A,
      });
      expect(harness.sessions.service.sessions.has(ended)).toBe(false);
    }
    expect(owner.cookies.has(SESSION_COOKIE_NAME)).toBe(false);
    expect(cancelledEvents()).toEqual([
      {
        data: expect.objectContaining({
          reason: 'user_switch',
          sessionEnded: true,
        }),
        options: expect.objectContaining({ userId: USER_A }),
      },
    ]);
  });

  it("keeps the interaction when the cookie's later session cannot be read, so a retry switches and ends it", async () => {
    const owner = new Browser();
    const { id, sid } = await signedInInteraction(owner);
    const { session: later } = await harness.sessions.signIn({
      realmId: REALM.id,
      userId: USER_A,
    });
    owner.cookies.set(
      SESSION_COOKIE_NAME,
      defined((await sessionCookie(harness.app, later)).split('=')[1])
    );
    harness.app.log.level = 'fatal';
    harness.sessions.service.get.mockRejectedValueOnce(
      new Error('session store down')
    );

    const failed = await switchUser(owner, id);

    expect(failed.statusCode).toBe(500);
    // The switch did not go on: the interaction waits at its step, the later
    // session is live and the browser keeps its cookie.
    expect(
      (await owner.request('GET', `${INTERACTION_API_PREFIX}/${id}`)).json()
    ).toMatchObject({
      step: OFFERED_CONSENT,
      revision: 1,
    });
    expect(harness.sessions.service.sessions.has(later.sid)).toBe(true);
    expect(owner.cookies.has(SESSION_COOKIE_NAME)).toBe(true);
    expect(cancelledEvents()).toEqual([]);

    const retry = await switchUser(owner, id);
    expect(retry.json()).toMatchObject({ kind: 'switched' });
    expect(harness.sessions.service.sessions.has(sid)).toBe(false);
    expect(harness.sessions.service.sessions.has(later.sid)).toBe(false);
    expect(owner.cookies.has(SESSION_COOKIE_NAME)).toBe(false);
  });

  it('keeps the interaction and its session when the session cannot be ended, so a retry switches', async () => {
    const owner = new Browser();
    const { id, sid } = await signedInInteraction(owner);
    harness.app.log.level = 'fatal';
    harness.sessions.service.revoke.mockRejectedValueOnce(
      new Error('session store down')
    );

    const failed = await switchUser(owner, id);

    expect(failed.statusCode).toBe(500);
    // Nothing moved: the interaction waits at its step with its session, and
    // the browser keeps both cookies.
    expect(
      (await owner.request('GET', `${INTERACTION_API_PREFIX}/${id}`)).json()
    ).toMatchObject({
      step: OFFERED_CONSENT,
      revision: 1,
    });
    expect(harness.sessions.service.sessions.has(sid)).toBe(true);
    expect(owner.cookies.has(SESSION_COOKIE_NAME)).toBe(true);
    expect(cancelledEvents()).toEqual([]);

    const retry = await switchUser(owner, id);
    expect(retry.json()).toMatchObject({ kind: 'switched' });
    expect(harness.sessions.service.sessions.has(sid)).toBe(false);
    expect(owner.cookies.has(SESSION_COOKIE_NAME)).toBe(false);
  });

  it('ends the session when the cookie keys cannot be read, and leaves the cookie for the next page that reads it', async () => {
    const owner = new Browser();
    const { id, sid } = await signedInInteraction(owner);
    // A signer outage (#493): the cookie's MAC cannot be checked.
    const down = createFakeCookieSigner();
    down.getCookieSecrets.mockRejectedValue(
      new TemporarilyUnavailableError(60)
    );
    (harness.app as { signer: unknown }).signer = down;

    const switched = await switchUser(owner, id);

    expect(switched.json()).toMatchObject({ kind: 'switched' });
    expect(harness.sessions.service.sessions.has(sid)).toBe(false);
    // The cookie names an ended session now: it opens nothing.
    expect(owner.cookies.has(SESSION_COOKIE_NAME)).toBe(true);
    expect(harness.logs.join('')).toContain(
      'the session cookie could not be checked at a user switch'
    );
    expect(cancelledEvents()[0]?.data).toMatchObject({ sessionEnded: true });
  });
});

describe('a user switch for a browser that was signed in when the interaction started (#964)', () => {
  function switchUser(owner: Browser, id: string) {
    return owner.request('POST', `${INTERACTION_API_PREFIX}/${id}/switch`);
  }

  describe('with several accounts on the browser (#548)', () => {
    /** A browser signed in to USER_A, then USER_B, the second active. */
    async function twoAccountBrowser() {
      const owner = new Browser();
      const { session: first } = await harness.sessions.signIn({
        realmId: REALM.id,
        userId: USER_A,
      });
      const { session: second } = await harness.sessions.signIn({
        realmId: REALM.id,
        userId: USER_B,
      });
      owner.cookies.set(
        SESSION_COOKIE_NAME,
        defined(
          (
            await browserSessionsCookie(
              harness.app,
              REALM.id,
              [second.sid, first.sid],
              second.sid
            )
          ).split('=')[1]
        )
      );
      return { owner, first, second };
    }

    it('"Not you?" signs out only the account the screen shows, and the cookie keeps the other', async () => {
      const { owner, first, second } = await twoAccountBrowser();
      const id = await owner.start({
        carriedSession: { userId: USER_B, sid: second.sid },
      });
      // USER_B signs in again during the interaction: the consent shows USER_B.
      await owner.answer(id, 0, {
        kind: 'authenticated',
        userId: USER_B,
        amr: ['pwd'],
        step: CONSENT_STEP,
      });
      const again = await verifySessionCookie(
        harness.app,
        REALM.id,
        owner.cookies.get(SESSION_COOKIE_NAME)
      );

      await switchUser(owner, id);

      for (const sid of [second.sid, again as string]) {
        expect(harness.sessions.service.sessions.has(sid)).toBe(false);
      }
      expect(harness.sessions.service.sessions.has(first.sid)).toBe(true);
      await expect(
        readSessionCookie(
          harness.app,
          REALM.id,
          owner.cookies.get(SESSION_COOKIE_NAME)
        )
      ).resolves.toEqual({
        sessionIds: [first.sid],
        activeSessionId: first.sid,
      });
    });

    it('"Use another account" (add_account) ends no session and leaves the cookie alone', async () => {
      const { owner, first, second } = await twoAccountBrowser();
      const before = owner.cookies.get(SESSION_COOKIE_NAME);
      const id = await owner.start({
        carriedSession: { userId: USER_B, sid: second.sid },
      });

      const switched = await owner.request(
        'POST',
        `${INTERACTION_API_PREFIX}/${id}/add-account`
      );

      expect(switched.statusCode, switched.body).toBe(200);
      expect(harness.sessions.service.revoke).not.toHaveBeenCalled();
      expect(harness.sessions.service.sessions.has(first.sid)).toBe(true);
      expect(harness.sessions.service.sessions.has(second.sid)).toBe(true);
      expect(owner.cookies.get(SESSION_COOKIE_NAME)).toBe(before);
    });
  });

  /** The `interaction.cancelled` events emitted so far, oldest first. */
  function cancelledEvents() {
    return vi
      .mocked(emitUserEvent)
      .mock.calls.filter(
        ([, type]) => type === 'urn:qauth:event:interaction.cancelled:v1-rc.0'
      )
      .map(([, , data, options]) => ({ data, options }));
  }

  /** A browser whose cookie names a live session of `userId`. */
  async function signedInBrowser(userId: string) {
    const owner = new Browser();
    const { session } = await harness.sessions.signIn({
      realmId: REALM.id,
      userId,
    });
    owner.cookies.set(
      SESSION_COOKIE_NAME,
      defined((await sessionCookie(harness.app, session)).split('=')[1])
    );
    return { owner, session };
  }

  /** Point the browser's session cookie at `session`, as a sign-in in another tab does. */
  async function cookieNames(owner: Browser, session: { sid: string }) {
    owner.cookies.set(
      SESSION_COOKIE_NAME,
      defined(
        (await sessionCookie(harness.app, session as never)).split('=')[1]
      )
    );
  }

  /** A sign-in engine transaction of this request, with `fields`. */
  function signInWith(fields: Partial<SignInTransaction>): SignInTransaction {
    return {
      v: 1,
      realmId: REALM.id,
      clientId: AUTHORIZE_REQUEST.client_id,
      createdAt: Date.now(),
      verified: [],
      ...fields,
    };
  }

  /**
   * Answer the identifier step with `identifier`: the password step comes
   * next, showing it with "Not you?".
   */
  async function showsIdentifier(
    owner: Browser,
    id: string,
    identifier: string
  ) {
    const answered = await owner.answer(id, 0, {
      kind: 'step',
      step: PASSWORD_STEP,
      signInTransaction: signInWith({ identifier }),
    });
    expect(answered.statusCode, answered.body).toBe(200);
  }

  /** An interaction a sign-in asked for again started for the signed-in browser. */
  function startSignInAgain(owner: Browser, session: { sid: string }) {
    return owner.start({
      step: IDENTIFIER,
      carriedSession: { userId: USER_A, sid: session.sid },
    });
  }

  /** The record of the interaction `id` names, as Redis holds it. */
  function recordOf(id: string) {
    return readInteractionRecord(
      harness.redis as unknown as FastifyInstance['redis'],
      harness.app.log,
      REALM.id,
      interactionIdHash(id)
    );
  }

  it('ends the session a consent was started for, clears its cookie, and records it about that user', async () => {
    const { owner, session } = await signedInBrowser(USER_A);
    // As `/oauth/authorize` starts a consent for a signed-in browser (#628):
    // the transaction is for the session, which is carried in.
    const id = await owner.start({
      step: CONSENT_STEP,
      transaction: {
        userId: USER_A,
        sid: session.sid,
        authTime: session.authTime,
        amr: [],
      },
      carriedSession: { userId: USER_A, sid: session.sid },
    });

    const switched = await switchUser(owner, id);

    expect(switched.json()).toMatchObject({ kind: 'switched' });
    // Ended once, as a sign-out by the session's own user.
    expect(harness.sessions.service.revoke).toHaveBeenCalledTimes(1);
    expect(harness.sessions.service.revoke).toHaveBeenCalledWith({
      realmId: REALM.id,
      sid: session.sid,
      reason: 'sign_out',
      actor: { type: 'user', id: USER_A },
      userId: USER_A,
    });
    expect(harness.sessions.service.sessions.has(session.sid)).toBe(false);
    expect(owner.cookies.has(SESSION_COOKIE_NAME)).toBe(false);
    expect(cancelledEvents()).toEqual([
      {
        data: expect.objectContaining({
          reason: 'user_switch',
          sessionEnded: true,
        }),
        options: expect.objectContaining({ userId: USER_A, actor: 'user' }),
      },
    ]);
  });

  it('ends the session a sign-in asked for again was started for, when the screen shows its account', async () => {
    const { owner, session } = await signedInBrowser(USER_A);
    // `max_age`, `prompt=login` or a dangerous scope: the person signs in
    // again, as anyone, so the session is carried in and is no subject.
    const id = await startSignInAgain(owner, session);
    // The password screen shows the account the person named: the carried-in one.
    await showsIdentifier(owner, id, 'alice@example.com');

    const switched = await switchUser(owner, id);

    expect(switched.json()).toMatchObject({ kind: 'switched' });
    expect(harness.sessions.service.sessions.has(session.sid)).toBe(false);
    expect(owner.cookies.has(SESSION_COOKIE_NAME)).toBe(false);
    // The event names the user whose session ended, though nobody signed in.
    expect(cancelledEvents()).toEqual([
      {
        data: expect.objectContaining({
          reason: 'user_switch',
          sessionEnded: true,
        }),
        options: expect.objectContaining({ userId: USER_A }),
      },
    ]);
    // The new interaction is for nobody, and carries nothing in.
    const next = await recordOf((switched.json() as { id: string }).id);
    expect(next?.transaction).toEqual({ amr: [] });
    expect(next).not.toHaveProperty('carriedSession');
  });

  it('ends a later session of the same user that the cookie names too (a sign-in again in another tab)', async () => {
    const { owner, session } = await signedInBrowser(USER_A);
    const id = await startSignInAgain(owner, session);
    await showsIdentifier(owner, id, 'alice@example.com');
    const { session: later } = await harness.sessions.signIn({
      realmId: REALM.id,
      userId: USER_A,
    });
    await cookieNames(owner, later);

    await switchUser(owner, id);

    expect(harness.sessions.service.sessions.has(session.sid)).toBe(false);
    expect(harness.sessions.service.sessions.has(later.sid)).toBe(false);
    expect(harness.sessions.service.revoke).toHaveBeenCalledTimes(2);
    expect(owner.cookies.has(SESSION_COOKIE_NAME)).toBe(false);
  });

  it('leaves a later cookie session of another user, and still ends the carried-in one', async () => {
    const { owner, session } = await signedInBrowser(USER_A);
    const id = await startSignInAgain(owner, session);
    await showsIdentifier(owner, id, 'alice@example.com');
    const { session: later } = await harness.sessions.signIn({
      realmId: REALM.id,
      userId: USER_B,
    });
    await cookieNames(owner, later);

    await switchUser(owner, id);

    expect(harness.sessions.service.sessions.has(session.sid)).toBe(false);
    expect(harness.sessions.service.sessions.has(later.sid)).toBe(true);
    expect(harness.sessions.service.revoke).toHaveBeenCalledTimes(1);
    expect(
      await verifySessionCookie(
        harness.app,
        REALM.id,
        owner.cookies.get(SESSION_COOKIE_NAME)
      )
    ).toBe(later.sid);
  });

  it.each([
    ['another account', 'bob@example.com'],
    ['no account', 'nobody@example.com'],
  ])(
    'leaves the carried-in session when the screen shows an identifier of %s: "Not you?" signs out only the account shown',
    async (_, identifier) => {
      const { owner, session } = await signedInBrowser(USER_A);
      const id = await startSignInAgain(owner, session);
      await showsIdentifier(owner, id, identifier);

      const switched = await switchUser(owner, id);

      expect(switched.json()).toMatchObject({ kind: 'switched' });
      expect(harness.findCredential).toHaveBeenCalledWith(
        REALM.id,
        'password',
        identifier
      );
      expect(harness.sessions.service.revoke).not.toHaveBeenCalled();
      expect(String(switched.headers['set-cookie'])).not.toContain(
        SESSION_COOKIE_NAME
      );
      expect(
        await verifySessionCookie(
          harness.app,
          REALM.id,
          owner.cookies.get(SESSION_COOKIE_NAME)
        )
      ).toBe(session.sid);
      expect(cancelledEvents()).toEqual([
        {
          data: expect.not.objectContaining({
            sessionEnded: expect.anything(),
          }),
          options: expect.objectContaining({ userId: null }),
        },
      ]);
    }
  );

  it('leaves the carried-in session while the screen shows no account yet', async () => {
    const { owner, session } = await signedInBrowser(USER_A);
    // A step before any identifier, such as a discoverable passkey.
    const id = await owner.start({
      carriedSession: { userId: USER_A, sid: session.sid },
    });

    await switchUser(owner, id);

    expect(harness.findCredential).not.toHaveBeenCalled();
    expect(harness.sessions.service.revoke).not.toHaveBeenCalled();
    expect(harness.sessions.service.sessions.has(session.sid)).toBe(true);
  });

  it('ends the carried-in session when the first factor proved its account, without a lookup', async () => {
    const { owner, session } = await signedInBrowser(USER_A);
    const id = await startSignInAgain(owner, session);
    // A first factor proved the account, and the next step shows it: a
    // discoverable passkey, so a subject without an identifier.
    await owner.answer(id, 0, {
      kind: 'step',
      step: PASSWORD_STEP,
      signInTransaction: signInWith({ subject: USER_A, authTime: Date.now() }),
    });

    await switchUser(owner, id);

    expect(harness.findCredential).not.toHaveBeenCalled();
    expect(harness.sessions.service.sessions.has(session.sid)).toBe(false);
    expect(owner.cookies.has(SESSION_COOKIE_NAME)).toBe(false);
  });

  it('keeps the interaction and the session when the account lookup fails, so a retry switches', async () => {
    const { owner, session } = await signedInBrowser(USER_A);
    const id = await startSignInAgain(owner, session);
    await showsIdentifier(owner, id, 'alice@example.com');
    harness.app.log.level = 'fatal';
    harness.findCredential.mockRejectedValueOnce(new Error('database down'));

    const failed = await switchUser(owner, id);

    expect(failed.statusCode).toBe(500);
    expect(
      (await owner.request('GET', `${INTERACTION_API_PREFIX}/${id}`)).json()
    ).toMatchObject({
      // A sign-in asked for again offers "Use another account" too (#619).
      step: {
        ...PASSWORD_STEP,
        alternatives: [...PASSWORD_STEP.alternatives, ADD_ACCOUNT],
      },
      revision: 1,
    });
    expect(harness.sessions.service.sessions.has(session.sid)).toBe(true);
    expect(cancelledEvents()).toEqual([]);

    const retry = await switchUser(owner, id);
    expect(retry.json()).toMatchObject({ kind: 'switched' });
    expect(harness.sessions.service.sessions.has(session.sid)).toBe(false);
  });

  it('ends no session on "Use another account" at the account chooser: the accounts it lists stay signed in', async () => {
    const { owner, session } = await signedInBrowser(USER_A);
    const id = await owner.start({
      step: SELECT_ACCOUNT_STEP,
      carriedSession: { userId: USER_A, sid: session.sid },
    });

    const switched = await switchUser(owner, id);

    expect(switched.json()).toMatchObject({ kind: 'switched' });
    expect(harness.sessions.service.revoke).not.toHaveBeenCalled();
    expect(harness.sessions.service.sessions.has(session.sid)).toBe(true);
    expect(String(switched.headers['set-cookie'])).not.toContain(
      SESSION_COOKIE_NAME
    );
    expect(
      await verifySessionCookie(
        harness.app,
        REALM.id,
        owner.cookies.get(SESSION_COOKIE_NAME)
      )
    ).toBe(session.sid);
    expect(cancelledEvents()).toEqual([
      {
        data: expect.not.objectContaining({ sessionEnded: expect.anything() }),
        options: expect.objectContaining({ userId: null }),
      },
    ]);
    // The new interaction carries nothing in either: a later "Not you?" in it
    // leaves the listed accounts too, until someone signs in there.
    expect(
      await recordOf((switched.json() as { id: string }).id)
    ).not.toHaveProperty('carriedSession');
  });

  it('ends the carried-in session and the new one when the same user signed in again during the interaction', async () => {
    const { owner, session } = await signedInBrowser(USER_A);
    const id = await owner.start({
      carriedSession: { userId: USER_A, sid: session.sid },
    });
    await owner.answer(id, 0, {
      kind: 'authenticated',
      userId: USER_A,
      amr: ['pwd'],
      step: CONSENT_STEP,
    });
    const fresh = await verifySessionCookie(
      harness.app,
      REALM.id,
      owner.cookies.get(SESSION_COOKIE_NAME)
    );
    expect(fresh).not.toBeNull();
    expect(fresh).not.toBe(session.sid);

    await switchUser(owner, id);

    for (const sid of [session.sid, fresh as string]) {
      expect(harness.sessions.service.sessions.has(sid)).toBe(false);
    }
    expect(owner.cookies.has(SESSION_COOKIE_NAME)).toBe(false);
  });

  it('leaves the carried-in session of a user someone else signed in over during the interaction', async () => {
    const { owner, session } = await signedInBrowser(USER_A);
    const id = await owner.start({
      carriedSession: { userId: USER_A, sid: session.sid },
    });
    await owner.answer(id, 0, {
      kind: 'authenticated',
      userId: USER_B,
      amr: ['pwd'],
      step: CONSENT_STEP,
    });
    const signedIn = await verifySessionCookie(
      harness.app,
      REALM.id,
      owner.cookies.get(SESSION_COOKIE_NAME)
    );

    await switchUser(owner, id);

    // "Not you?" leaves USER_B, the user the interaction is for now.
    expect(harness.sessions.service.sessions.has(signedIn as string)).toBe(
      false
    );
    expect(harness.sessions.service.sessions.has(session.sid)).toBe(true);
    expect(harness.sessions.service.revoke).toHaveBeenCalledTimes(1);
    expect(cancelledEvents()).toEqual([
      {
        data: expect.objectContaining({ sessionEnded: true }),
        options: expect.objectContaining({ userId: USER_B }),
      },
    ]);
  });
});

describe('the switch the Interaction API makes (#619)', () => {
  /** A sign-in engine transaction of this request, with `fields`. */
  function signInWith(fields: Partial<SignInTransaction>): SignInTransaction {
    return {
      v: 1,
      realmId: REALM.id,
      clientId: AUTHORIZE_REQUEST.client_id,
      createdAt: Date.now(),
      verified: [],
      ...fields,
    };
  }

  /** A browser whose cookie names a live session of `userId`. */
  async function signedInBrowser(userId: string) {
    const owner = new Browser();
    const { session } = await harness.sessions.signIn({
      realmId: REALM.id,
      userId,
    });
    owner.cookies.set(
      SESSION_COOKIE_NAME,
      defined((await sessionCookie(harness.app, session)).split('=')[1])
    );
    return { owner, session };
  }

  /** The password step after the identifier, as the engine offers it: no alternative of its own. */
  const BARE_PASSWORD: InteractionStep = {
    name: stepUrn('password'),
    params: {},
    alternatives: [],
  };

  /** Answer the identifier: the password step, the transaction holding `identifier`. */
  async function toPassword(
    owner: Browser,
    id: string,
    identifier = 'alice@example.com'
  ) {
    const answered = await owner.answer(id, 0, {
      kind: 'step',
      step: BARE_PASSWORD,
      signInTransaction: signInWith({ identifier }),
    });
    expect(answered.statusCode, answered.body).toBe(200);
  }

  function csrfSwitch(
    owner: Browser,
    id: string,
    body: { via: 'identifier' | 'add_account'; csrf?: unknown; fields?: object }
  ) {
    return owner.request(
      'POST',
      `${INTERACTION_API_PREFIX}/${id}/csrf-switch`,
      body
    );
  }

  async function alternativesOf(owner: Browser, id: string): Promise<string[]> {
    const read = await owner.request('GET', `${INTERACTION_API_PREFIX}/${id}`);
    expect(read.statusCode, read.body).toBe(200);
    return (read.json() as { step: InteractionStep }).step.alternatives;
  }

  function cancelledCount(): number {
    return vi
      .mocked(emitUserEvent)
      .mock.calls.filter(
        ([, type]) => type === 'urn:qauth:event:interaction.cancelled:v1-rc.0'
      ).length;
  }

  describe('what the steps offer', () => {
    it('offers nothing beside the identifier step of a plain sign-in', async () => {
      const owner = new Browser();
      const id = await owner.start({ step: IDENTIFIER });
      expect(await alternativesOf(owner, id)).toEqual([]);
    });

    it('offers "Not you?" beside the password once the transaction holds an identifier, known or not', async () => {
      for (const identifier of ['alice@example.com', 'nobody@example.com']) {
        const owner = new Browser();
        const id = await owner.start({ step: IDENTIFIER });
        await toPassword(owner, id, identifier);
        expect(await alternativesOf(owner, id)).toEqual([IDENTIFIER_STEP]);
      }
    });

    it('offers it after the engine’s own alternatives, and never twice', async () => {
      const owner = new Browser();
      const id = await owner.start({ step: IDENTIFIER });
      await owner.answer(id, 0, {
        kind: 'step',
        step: {
          ...BARE_PASSWORD,
          alternatives: [stepUrn('password_reset'), IDENTIFIER_STEP],
        },
        signInTransaction: signInWith({ identifier: 'alice@example.com' }),
      });
      expect(await alternativesOf(owner, id)).toEqual([
        stepUrn('password_reset'),
        IDENTIFIER_STEP,
      ]);
    });

    it('offers "Use another account" beside every step of a sign-in asked for again, its identifier step included', async () => {
      const { owner, session } = await signedInBrowser(USER_A);
      const id = await owner.start({
        step: IDENTIFIER,
        carriedSession: { userId: USER_A, sid: session.sid },
      });
      expect(await alternativesOf(owner, id)).toEqual([ADD_ACCOUNT]);
      await toPassword(owner, id);
      expect(await alternativesOf(owner, id)).toEqual([
        IDENTIFIER_STEP,
        ADD_ACCOUNT,
      ]);
    });

    it('offers no "Use another account" on the account chooser’s request (#658): its sign-in is not one asked for again', async () => {
      const { owner, session } = await signedInBrowser(USER_A);
      const id = await owner.start({
        step: IDENTIFIER,
        request: { prompt: 'select_account' },
        carriedSession: { userId: USER_A, sid: session.sid },
      });
      expect(await alternativesOf(owner, id)).toEqual([]);
      await toPassword(owner, id);
      expect(await alternativesOf(owner, id)).toEqual([IDENTIFIER_STEP]);
    });

    it.each([
      [
        'a request that asks for a set-up (#1108)',
        { qauth_action: 'setup_passkey' },
      ],
      ['a registration (#640)', { prompt: 'create' }],
    ])('offers neither on %s', async (_, request) => {
      const { owner, session } = await signedInBrowser(USER_A);
      const id = await owner.start({
        step: IDENTIFIER,
        request,
        carriedSession: { userId: USER_A, sid: session.sid },
      });
      expect(await alternativesOf(owner, id)).toEqual([]);
      await toPassword(owner, id);
      expect(await alternativesOf(owner, id)).toEqual([]);
    });

    it('offers neither beside the steps of a registration or a password reset', async () => {
      for (const flow of ['register', 'reset'] as const) {
        const owner = new Browser();
        const id = await owner.start({ step: IDENTIFIER });
        await owner.answer(id, 0, {
          kind: 'step',
          step: { name: stepUrn('email_code'), params: {}, alternatives: [] },
          signInTransaction: signInWith({
            identifier: 'alice@example.com',
            flow,
          }),
        });
        expect(await alternativesOf(owner, id)).toEqual([]);
      }
    });

    it('offers both beside a step after a sign-in asked for again, and "Not you?" after any sign-in', async () => {
      const { owner, session } = await signedInBrowser(USER_A);
      const again = await owner.start({
        step: IDENTIFIER,
        carriedSession: { userId: USER_A, sid: session.sid },
      });
      await owner.answer(again, 0, {
        kind: 'authenticated',
        userId: USER_A,
        amr: ['pwd'],
        step: { name: stepUrn('totp_setup'), params: {}, alternatives: [] },
      });
      expect(await alternativesOf(owner, again)).toEqual([
        IDENTIFIER_STEP,
        ADD_ACCOUNT,
      ]);

      const fresh = new Browser();
      const id = await fresh.start({ step: IDENTIFIER });
      await fresh.answer(id, 0, {
        kind: 'authenticated',
        userId: USER_B,
        amr: ['pwd'],
        step: { name: stepUrn('totp_setup'), params: {}, alternatives: [] },
      });
      expect(await alternativesOf(fresh, id)).toEqual([IDENTIFIER_STEP]);
    });

    it('offers both beside a consent, which is for a signed-in user (#629)', async () => {
      const { owner, session } = await signedInBrowser(USER_A);
      const consent = await owner.start({
        step: CONSENT_STEP,
        transaction: { userId: USER_A, sid: session.sid, amr: [] },
        carriedSession: { userId: USER_A, sid: session.sid },
      });
      expect(await alternativesOf(owner, consent)).toEqual([
        IDENTIFIER_STEP,
        ADD_ACCOUNT,
      ]);
    });

    it('offers neither on the account page’s sign-in (#844)', async () => {
      const { owner, session } = await signedInBrowser(USER_A);
      const response = await owner.request('POST', '/start-account', {
        carriedSession: { userId: USER_A, sid: session.sid },
      });
      const { id } = response.json() as { id: string };
      expect(await alternativesOf(owner, id)).toEqual([]);
    });
  });

  describe('the checks before a switch', () => {
    it('refuses a wrong CSRF value with the generic 403, audited, and ends nothing', async () => {
      const { owner, session } = await signedInBrowser(USER_A);
      const id = await owner.start({
        step: IDENTIFIER,
        carriedSession: { userId: USER_A, sid: session.sid },
      });
      await toPassword(owner, id);
      const stale = 'x'.repeat(43);

      const refused = await csrfSwitch(owner, id, {
        via: 'identifier',
        csrf: stale,
      });

      expect(refused.statusCode).toBe(403);
      expect(csrfRejections()).toHaveLength(1);
      expect(harness.sessions.service.sessions.has(session.sid)).toBe(true);
      expect(cancelledCount()).toBe(0);
      expect((await recordOfId(id))?.revision).toBe(1);
    });

    it('refuses a switch the step does not offer with 400 invalid_answer, and changes nothing', async () => {
      const owner = new Browser();
      const id = await owner.start({ step: IDENTIFIER });
      await toPassword(owner, id);
      const csrf = await owner.csrf(id);

      const refused = await csrfSwitch(owner, id, { via: 'add_account', csrf });

      expect(refused.statusCode).toBe(400);
      expect(cancelledCount()).toBe(0);
      expect(await owner.csrf(id)).toBe(csrf);
    });

    it('refuses a switch answer with another member', async () => {
      const owner = new Browser();
      const id = await owner.start({ step: IDENTIFIER });
      await toPassword(owner, id);
      const csrf = await owner.csrf(id);

      const refused = await csrfSwitch(owner, id, {
        via: 'identifier',
        csrf,
        fields: { type: IDENTIFIER_STEP, csrf, password: 'x' },
      });

      expect(refused.statusCode).toBe(400);
      expect(cancelledCount()).toBe(0);
    });

    it('hands an identifier back as an ordinary answer where the step does not offer the switch', async () => {
      const owner = new Browser();
      const id = await owner.start({ step: IDENTIFIER });
      const csrf = await owner.csrf(id);

      const answered = await csrfSwitch(owner, id, {
        via: 'identifier',
        csrf,
        fields: {
          type: IDENTIFIER_STEP,
          csrf,
          login_hint: 'alice@example.com',
        },
      });

      expect(answered.json()).toEqual({ kind: 'answer', revision: 0 });
      expect(cancelledCount()).toBe(0);
    });
  });

  describe('the switch', () => {
    it('"Not you?" ends the shown account’s session and starts the request again at the first step it is given', async () => {
      const { owner, session } = await signedInBrowser(USER_A);
      const id = await owner.start({
        step: IDENTIFIER,
        carriedSession: { userId: USER_A, sid: session.sid },
      });
      await toPassword(owner, id);
      const csrf = await owner.csrf(id);

      const switched = await csrfSwitch(owner, id, {
        via: 'identifier',
        csrf,
        // A client that follows the published answer sends one: ignored.
        fields: {
          type: IDENTIFIER_STEP,
          csrf,
          login_hint: 'mallory@example.com',
        },
      });

      expect(switched.statusCode, switched.body).toBe(200);
      const { kind, id: next } = switched.json() as {
        kind: string;
        id: string;
      };
      expect(kind).toBe('switched');
      expect(harness.sessions.service.sessions.has(session.sid)).toBe(false);
      const record = await recordOfId(next);
      expect(record?.step).toEqual({
        name: IDENTIFIER_STEP,
        params: {},
        alternatives: [stepUrn('upstream')],
        alternativeParams: { [stepUrn('upstream')]: { providers: [] } },
      });
      expect(record?.personal).toEqual({});
      expect(record?.carriedSession).toBeUndefined();
      expect(
        (await owner.request('GET', `${INTERACTION_API_PREFIX}/${id}`))
          .statusCode
      ).toBe(410);
    });

    it('"Use another account" ends no session', async () => {
      const { owner, session } = await signedInBrowser(USER_A);
      const id = await owner.start({
        step: IDENTIFIER,
        carriedSession: { userId: USER_A, sid: session.sid },
      });
      const csrf = await owner.csrf(id);

      const switched = await csrfSwitch(owner, id, {
        via: 'add_account',
        csrf,
      });

      expect(switched.json()).toMatchObject({ kind: 'switched' });
      expect(harness.sessions.service.revoke).not.toHaveBeenCalled();
      expect(harness.sessions.service.sessions.has(session.sid)).toBe(true);
    });
  });

  function recordOfId(id: string) {
    return readInteractionRecord(
      harness.redis as unknown as FastifyInstance['redis'],
      harness.app.log,
      REALM.id,
      interactionIdHash(id)
    );
  }
});

describe('a finish needs the browser session its sign-in started (#963)', () => {
  /** An administrator, who ends another user's session as a `user` naming its owner. */
  const ADMIN = '44444444-4444-4444-8444-444444444444';

  /** Answer the consent step a sign-in led to with a finish. */
  function finish(owner: Browser, id: string) {
    return owner.answer(id, 1, { kind: 'finished' });
  }

  /** The outcomes of the `interaction.answered` events emitted so far, oldest first. */
  function outcomes() {
    return vi
      .mocked(emitUserEvent)
      .mock.calls.filter(
        ([, type]) => type === 'urn:qauth:event:interaction.answered:v1-rc.0'
      )
      .map(([, , data]) => (data as { outcome: string }).outcome);
  }

  /** Change the session the fake service holds for `sid`. */
  function alterSession(sid: string, change: object): void {
    const { sessions } = harness.sessions.service;
    const session = sessions.get(sid);
    if (session === undefined) throw new Error('no such session');
    sessions.set(sid, { ...session, ...change });
  }

  it('finishes while the session is live, read in the realm', async () => {
    const owner = new Browser();
    const { id, sid } = await signedInInteraction(owner);

    const finished = await finish(owner, id);

    expect(finished.json()).toMatchObject({
      kind: 'finished',
      transaction: { userId: USER_A, sid },
    });
    expect(harness.sessions.service.get).toHaveBeenCalledWith({
      realmId: REALM.id,
      sid,
    });
  });

  it('finishes with no session to check when nobody signed in', async () => {
    const owner = new Browser();
    const id = await owner.start();

    expect(
      (await owner.answer(id, 0, { kind: 'finished' })).json()
    ).toMatchObject({
      kind: 'finished',
    });
    expect(harness.sessions.service.get).not.toHaveBeenCalled();
  });

  it.each<[string, (sid: string) => Promise<unknown> | void]>([
    [
      'signed out in another tab',
      (sid) =>
        harness.sessions.service.revoke({
          realmId: REALM.id,
          sid,
          reason: 'sign_out',
          actor: { type: 'user', id: USER_A },
          userId: USER_A,
        }),
    ],
    [
      'signed out everywhere',
      () =>
        harness.sessions.service.revokeAllForUser({
          realmId: REALM.id,
          userId: USER_A,
          reason: 'sign_out_everywhere',
          actor: { type: 'user', id: USER_A },
        }),
    ],
    [
      'revoked by an administrator',
      (sid) =>
        harness.sessions.service.revoke({
          realmId: REALM.id,
          sid,
          reason: 'admin',
          actor: { type: 'user', id: ADMIN },
          userId: USER_A,
        }),
    ],
    ['past its end', (sid) => alterSession(sid, { expiresAt: Date.now() - 1 })],
    [
      'gone from the store',
      (sid) => {
        harness.sessions.service.sessions.delete(sid);
      },
    ],
    ['held for another user', (sid) => alterSession(sid, { userId: USER_B })],
  ])(
    'refuses a finish after the session was %s, as an ended interaction, and keeps the interaction at its step',
    async (_how, end) => {
      const owner = new Browser();
      const { id, sid } = await signedInInteraction(owner);
      await end(sid);

      const refused = await finish(owner, id);

      expect(refused.statusCode).toBe(410);
      expect(refused.json()).toMatchObject({ code: 'interaction_expired' });
      expect(harness.logs.join('')).toContain(
        '"interactionRefused":"session_ended"'
      );
      expect(outcomes()).toEqual(['authenticated']);
      // Nothing was written and the turn is back: the interaction waits at
      // its step, every finish is refused, and a cancel still ends it.
      expect(
        (await owner.request('GET', `${INTERACTION_API_PREFIX}/${id}`)).json()
      ).toMatchObject({
        step: OFFERED_CONSENT,
        revision: 1,
      });
      expect((await finish(owner, id)).statusCode).toBe(410);
      expect(
        (
          await owner.request('POST', `${INTERACTION_API_PREFIX}/${id}/cancel`)
        ).json()
      ).toMatchObject({ kind: 'cancelled' });
    }
  );

  it('refuses a finish after a user switch ended the session and then could not delete the interaction', async () => {
    const owner = new Browser();
    const { id, sid } = await signedInInteraction(owner);
    harness.app.log.level = 'fatal';
    failNextMulti();

    const switched = await owner.request(
      'POST',
      `${INTERACTION_API_PREFIX}/${id}/switch`
    );
    expect(switched.statusCode).toBe(500);
    expect(harness.sessions.service.sessions.has(sid)).toBe(false);

    expect((await finish(owner, id)).statusCode).toBe(410);
    expect(outcomes()).toEqual(['authenticated']);
  });

  it('fails closed when the session service cannot answer: no finish, the turn comes back, and a retry finishes', async () => {
    const owner = new Browser();
    const { id } = await signedInInteraction(owner);
    harness.app.log.level = 'fatal';
    harness.sessions.service.get.mockRejectedValueOnce(
      new Error('session store down')
    );

    const failed = await finish(owner, id);

    expect(failed.statusCode).toBe(500);
    expect(outcomes()).toEqual(['authenticated']);
    expect((await finish(owner, id)).json()).toMatchObject({
      kind: 'finished',
    });
    expect(outcomes()).toEqual(['authenticated', 'finished']);
  });
});

describe('audit and logs (#592)', () => {
  it('audits create, answer and cancel by reference, and never logs or audits the id or the cookie', async () => {
    const owner = new Browser();
    const stranger = new Browser();
    const id = await owner.start();
    await stranger.request('GET', `${INTERACTION_API_PREFIX}/${id}/personal`);
    await owner.request('GET', `${INTERACTION_API_PREFIX}/${id}`);
    await owner.request('GET', `${INTERACTION_API_PREFIX}/${id}/personal`);
    await owner.answer(id, 0, {
      kind: 'authenticated',
      userId: USER_A,
      amr: ['pwd'],
      step: CONSENT_STEP,
    });
    const switched = await owner.request(
      'POST',
      `${INTERACTION_API_PREFIX}/${id}/switch`
    );
    const newId = (switched.json() as { id: string }).id;
    await owner.request('POST', `${INTERACTION_API_PREFIX}/${newId}/cancel`);
    const third = await owner.start();
    await owner.answer(third, 0, { kind: 'finished' });

    const calls = vi
      .mocked(emitUserEvent)
      .mock.calls.map(([, type, data, options]) => ({
        type,
        data,
        options,
      }));
    expect(calls.map((call) => call.type)).toEqual([
      'urn:qauth:event:interaction.created:v1-rc.0',
      'urn:qauth:event:interaction.answered:v1-rc.0',
      'urn:qauth:event:interaction.cancelled:v1-rc.0',
      'urn:qauth:event:interaction.created:v1-rc.0',
      'urn:qauth:event:interaction.cancelled:v1-rc.0',
      'urn:qauth:event:interaction.created:v1-rc.0',
      'urn:qauth:event:interaction.answered:v1-rc.0',
    ]);
    expect(calls[1]?.data).toMatchObject({
      outcome: 'authenticated',
      step: PASSWORD_STEP.name,
    });
    expect(calls[1]?.options).toMatchObject({
      userId: USER_A,
      clientId: 'notes-app',
    });
    expect(calls[2]?.data).toMatchObject({
      reason: 'user_switch',
      sessionEnded: true,
    });
    expect(calls[3]?.data).toMatchObject({
      step: IDENTIFIER_STEP,
      replaces: (calls[0]?.data as { interaction: string } | undefined)
        ?.interaction,
    });
    expect(calls[4]?.data).toMatchObject({ reason: 'user' });
    expect(calls[6]?.data).toMatchObject({ outcome: 'finished' });

    // Every id, and every flow secret the browser was given along the way.
    const flowSecrets = owner.seen
      .flatMap((value) => value.split('.'))
      .filter((value) => /^[A-Za-z0-9_-]{43}$/.test(value));
    expect(flowSecrets.length).toBeGreaterThanOrEqual(4);
    const audited = JSON.stringify(calls);
    const logged = harness.logs.join('');
    expect(logged).toContain('interaction request refused');
    for (const secret of [id, newId, third, ...flowSecrets]) {
      expect(audited).not.toContain(secret);
      expect(logged).not.toContain(secret);
    }
  });
});

describe('bounds (#592)', () => {
  /** `count` RFC 8707 resources of `length` characters each. */
  const resources = (count: number, length: number) =>
    Array.from({ length: count }, (_, index) => {
      const base = `https://api${index}.example.com/`;
      return base + 'r'.repeat(length - base.length);
    });

  it('holds a request near its ceiling, and leaves room for the steps', async () => {
    const browser = new Browser();
    // About 14.5 KiB as JSON: each `"` escapes to two bytes.
    const id = await browser.start({
      request: {
        state: '"'.repeat(2048),
        nonce: '"'.repeat(2048),
        scope: 'x'.repeat(2048),
        resource: resources(2, 2048),
      },
    });
    expect(
      (await browser.request('GET', `${INTERACTION_API_PREFIX}/${id}`))
        .statusCode
    ).toBe(200);
    // The next state still fits beside it.
    const answered = await browser.answer(id, 0, {
      kind: 'step',
      step: SELECT_ACCOUNT_STEP,
    });
    expect(answered.statusCode).toBe(200);
  });

  it('refuses a request too large to hold through a ceremony with invalid_request, and stores nothing', async () => {
    const response = await new Browser().request('POST', '/start', {
      request: {
        state: '\u0001'.repeat(2048),
        nonce: '\u0001'.repeat(2048),
        scope: '\u0001'.repeat(2048),
        resource: resources(10, 2048),
      },
    });
    expect(response.statusCode).toBe(400);
    expect(response.json()).toMatchObject({ code: 'invalid_request' });
    expect(harness.redis.strings.size).toBe(0);
    expect(harness.redis.sortedSets.size).toBe(0);
  });

  it('refuses a first step too large to hold beside the request with invalid_request, and stores nothing', async () => {
    const response = await new Browser().request('POST', '/start', {
      step: SELECT_ACCOUNT_STEP,
      personal: { accounts: ['a'.repeat(33 * 1024)] },
    });
    expect(response.statusCode).toBe(400);
    expect(response.json()).toMatchObject({ code: 'invalid_request' });
    expect(harness.redis.strings.size).toBe(0);
    expect(harness.redis.sortedSets.size).toBe(0);
  });

  it('answers any error on an Interaction API path without instance, detail or errors', async () => {
    harness.app.log.level = 'fatal';
    const response = await harness.app.inject({
      method: 'POST',
      url: `${INTERACTION_API_PREFIX}/${'D'.repeat(43)}/fail`,
    });
    expect(response.statusCode).toBe(400);
    expect(Object.keys(response.json() as object).sort()).toEqual(
      ['code', 'status', 'title', 'trace_id', 'type'].sort()
    );
    expect(response.body).not.toContain('D'.repeat(43));
  });

  it('answers a 404 on an Interaction API path, and a routed decoded spelling of one, without echoing the path', async () => {
    const id = 'E'.repeat(43);
    const missing = await harness.app.inject({
      method: 'GET',
      url: `${INTERACTION_API_PREFIX}/${id}/nowhere`,
    });
    expect(missing.statusCode).toBe(404);
    expect(Object.keys(missing.json() as object).sort()).toEqual(
      ['code', 'status', 'title', 'trace_id', 'type'].sort()
    );
    expect(missing.body).not.toContain(id);

    harness.app.log.level = 'fatal';
    const decoded = await harness.app.inject({
      method: 'POST',
      url: `/%69nteraction/v1-rc%2E0/${id}/fail`,
    });
    expect([400, 404]).toContain(decoded.statusCode);
    expect(Object.keys(decoded.json() as object).sort()).toEqual(
      ['code', 'status', 'title', 'trace_id', 'type'].sort()
    );
    expect(decoded.body).not.toContain(id);

    // A spelling no route serves: only its decoded path names the API.
    const decodedMissing = await harness.app.inject({
      method: 'GET',
      url: `/%69nteraction/v1-rc%2E0/${id}/nowhere`,
    });
    expect(decodedMissing.statusCode).toBe(404);
    expect(Object.keys(decodedMissing.json() as object).sort()).toEqual(
      ['code', 'status', 'title', 'trace_id', 'type'].sort()
    );
    expect(decodedMissing.body).not.toContain(id);
  });

  it('names no client in an event when the client_id is longer than an event holds', async () => {
    const longClientId = `https://client.example.com/${'c'.repeat(300)}`;
    await new Browser().start({ request: { client_id: longClientId } });
    const [, , , options] = vi.mocked(emitUserEvent).mock.calls[0] ?? [];
    expect(options).toMatchObject({ clientId: null });
  });
});

describe('expiry of an unanswered interaction (#592)', () => {
  const EXPIRED = 'urn:qauth:event:interaction.expired:v1-rc.0';

  /** The expiry sweep over the harness's Redis, and the events it wrote. */
  function sweep() {
    const emitted: Record<string, unknown>[] = [];
    const job = createInteractionExpiryJob({
      redis: harness.redis as unknown as FastifyInstance['redis'],
      events: {
        emitInOwnTransaction: async (event: Record<string, unknown>) => {
          emitted.push(event);
          return 'event-id';
        },
      } as unknown as FastifyInstance['repositories']['events'],
    });
    const run = () =>
      job.run({
        signal: new AbortController().signal,
        now: () => Date.now(),
        log: harness.app.log,
      });
    return { emitted, run };
  }

  /** The audit reference of the interaction the first `interaction.created` named. */
  function createdRef(): string {
    const [, , data] = vi.mocked(emitUserEvent).mock.calls[0] ?? [];
    return (data as { interaction: string }).interaction;
  }

  /** The expiry-index score of every listed interaction. */
  function indexScores(): number[] {
    return [
      ...(harness.redis.sortedSets
        .get(REDIS_KEYS.INTERACTION_EXPIRY_INDEX())
        ?.values() ?? []),
    ];
  }

  it('ends an interaction nobody answered ten minutes after it started, and the sweep audits it once', async () => {
    const owner = new Browser();
    const started = Date.now();
    const id = await owner.start();
    const { emitted, run } = sweep();

    vi.useFakeTimers({
      toFake: ['Date'],
      now: started + INTERACTION_UNANSWERED_TTL_MS - 1_000,
    });
    expect(
      (await owner.request('GET', `${INTERACTION_API_PREFIX}/${id}/personal`))
        .statusCode
    ).toBe(200);
    await run();
    expect(emitted).toHaveLength(0);

    vi.setSystemTime(started + INTERACTION_UNANSWERED_TTL_MS + 1_000);
    expect(
      (await owner.request('GET', `${INTERACTION_API_PREFIX}/${id}`)).statusCode
    ).toBe(410);
    expect(
      (await owner.answer(id, 0, { kind: 'step', step: CONSENT_STEP }))
        .statusCode
    ).toBe(410);
    await run();
    await run();

    expect(harness.decided).toHaveLength(0);
    expect(emitted).toEqual([
      expect.objectContaining({
        type: EXPIRED,
        data: { interaction: createdRef(), step: PASSWORD_STEP.name },
      }),
    ]);
    expect(harness.redis.strings.size).toBe(0);
    expect(harness.redis.sortedSets.size).toBe(0);
  });

  it('keeps an interaction to its absolute expiry once an answer is processed, and finishes it', async () => {
    const owner = new Browser();
    const started = Date.now();
    const id = await owner.start();
    const idHash = interactionIdHash(id);
    const { expiresAt } = (
      await owner.request('GET', `${INTERACTION_API_PREFIX}/${id}`)
    ).json() as { expiresAt: number };
    // Unanswered: listed by the short deadline (INTERACTION_TTL is 1800 here).
    const createdAt = expiresAt - 1_800_000;
    expect(indexScores()).toEqual([createdAt + INTERACTION_UNANSWERED_TTL_MS]);
    const { emitted, run } = sweep();

    vi.useFakeTimers({ toFake: ['Date'], now: started + 300_000 });
    const answered = await owner.answer(id, 0, {
      kind: 'step',
      step: CONSENT_STEP,
    });
    expect(answered.json()).toMatchObject({
      kind: 'step',
      view: { revision: 1, expiresAt },
    });
    // The answer moved the record, its turn and its index entry to the
    // absolute expiry, which itself did not move.
    for (const key of [
      REDIS_KEYS.INTERACTION(REALM.id, idHash),
      REDIS_KEYS.INTERACTION_TURN(REALM.id, idHash),
    ]) {
      expect(harness.redis.strings.get(key)?.deadline, key).toBe(
        expiresAt + INTERACTION_SWEEP_GRACE_MS
      );
    }
    expect(indexScores()).toEqual([expiresAt]);

    // Long past the ten minutes an unanswered one has: still live.
    vi.setSystemTime(started + 1_500_000);
    await run();
    expect(emitted).toHaveLength(0);
    expect(
      (await owner.request('GET', `${INTERACTION_API_PREFIX}/${id}/personal`))
        .statusCode
    ).toBe(200);
    const finished = await owner.answer(id, 1, { kind: 'finished' });

    expect(finished.json()).toEqual({
      kind: 'finished',
      purpose: 'authorization',
      request: AUTHORIZE_REQUEST,
      transaction: { amr: [] },
      continuation: { secrets: [], expiresAt: expect.any(Number) },
    });
    expect(vi.mocked(emitUserEvent).mock.calls.map(([, type]) => type)).toEqual(
      [
        'urn:qauth:event:interaction.created:v1-rc.0',
        'urn:qauth:event:interaction.answered:v1-rc.0',
        'urn:qauth:event:interaction.answered:v1-rc.0',
      ]
    );
    expect(harness.redis.sortedSets.size).toBe(0);
  });

  it('ends an answered interaction at its absolute expiry, and the sweep audits it once', async () => {
    const owner = new Browser();
    const id = await owner.start();
    const { expiresAt } = (
      await owner.request('GET', `${INTERACTION_API_PREFIX}/${id}`)
    ).json() as { expiresAt: number };
    await owner.answer(id, 0, { kind: 'step', step: CONSENT_STEP });
    const { emitted, run } = sweep();

    vi.useFakeTimers({ toFake: ['Date'], now: expiresAt });
    expect(
      (await owner.request('GET', `${INTERACTION_API_PREFIX}/${id}`)).statusCode
    ).toBe(410);
    await run();
    await run();

    expect(emitted).toEqual([
      expect.objectContaining({
        type: EXPIRED,
        data: { interaction: createdRef(), step: CONSENT_STEP.name },
      }),
    ]);
  });
});

describe('an interaction a mailed pass link opened (#637)', () => {
  const PASSWORD_RESET: InteractionStep = {
    name: stepUrn('password_reset'),
    params: {},
    alternatives: [],
  };

  async function startMailedPass(browser: Browser): Promise<string> {
    const response = await browser.request('POST', '/start-mailed-pass');
    expect(response.statusCode, response.body).toBe(200);
    return (response.json() as { id: string }).id;
  }

  it('holds the pass’s hash for its start, names no client, and binds this browser', async () => {
    const owner = new Browser();
    const id = await startMailedPass(owner);

    expect(owner.cookies.has(FLOW_COOKIE)).toBe(true);
    const record = await readInteractionRecord(
      harness.redis as unknown as FastifyInstance['redis'],
      harness.app.log,
      REALM.id,
      interactionIdHash(id)
    );
    expect(record).toMatchObject({
      purpose: 'mailed_pass',
      request: {
        flow: 'reset',
        passHash: 'h'.repeat(43),
        addressHmac: 'address-hmac',
      },
      step: PASSWORD_RESET,
      transaction: { amr: [] },
    });
    const read = await owner.request('GET', `${INTERACTION_API_PREFIX}/${id}`);
    expect(read.statusCode).toBe(200);
    expect(read.json()).toMatchObject({ step: PASSWORD_RESET, revision: 0 });
    expect(read.json()).not.toHaveProperty('clientId');
    const created = vi
      .mocked(emitUserEvent)
      .mock.calls.find(
        ([, type]) => type === 'urn:qauth:event:interaction.created:v1-rc.0'
      );
    expect(created?.[2]).toMatchObject({
      purpose: 'mailed_pass',
      step: PASSWORD_RESET.name,
    });
    expect(created?.[3]).toMatchObject({ clientId: null });
  });

  it('gives the engine its start, and finishes for the account it reset, with no browser session', async () => {
    const owner = new Browser();
    const id = await startMailedPass(owner);
    const EMAIL_CODE: InteractionStep = {
      name: stepUrn('email_code'),
      params: { purpose: 'recovery', length: 8 },
      alternatives: [],
    };

    // The start's next step: the engine saw the start the pass carries.
    const stepped = await owner.answerWithCsrf(id, await owner.csrf(id), {
      kind: 'step',
      step: EMAIL_CODE,
    });
    expect(stepped.statusCode, stepped.body).toBe(200);
    expect(stepped.json()).toMatchObject({
      kind: 'step',
      view: { step: EMAIL_CODE, revision: 1 },
    });
    expect(harness.decided[0]).toMatchObject({
      purpose: 'mailed_pass',
      request: {
        flow: 'reset',
        passHash: 'h'.repeat(43),
        addressHmac: 'address-hmac',
      },
      step: PASSWORD_RESET,
    });
    // No "Not you?" beside it: there is no account to leave.
    expect(
      (stepped.json() as { view: { step: { alternatives: string[] } } }).view
        .step.alternatives
    ).toEqual([]);

    const finished = await owner.answerWithCsrf(id, await owner.csrf(id), {
      kind: 'registered',
      userId: USER_A,
      sessionEpoch: 3,
    });
    expect(finished.statusCode, finished.body).toBe(200);
    expect(finished.json()).toMatchObject({
      kind: 'finished',
      purpose: 'mailed_pass',
      request: {
        flow: 'reset',
        passHash: 'h'.repeat(43),
        addressHmac: 'address-hmac',
      },
      transaction: {
        userId: USER_A,
        amr: [],
        registered: true,
        sessionEpoch: 3,
      },
    });
    // Nobody signed in: no session cookie, and the flow secret is gone.
    expect(owner.cookies.has(SESSION_COOKIE_NAME)).toBe(false);
    expect(owner.cookies.has(FLOW_COOKIE)).toBe(false);
    expect(
      (await owner.request('GET', `${INTERACTION_API_PREFIX}/${id}`)).statusCode
    ).toBe(410);
    const answered = vi
      .mocked(emitUserEvent)
      .mock.calls.filter(
        ([, type]) => type === 'urn:qauth:event:interaction.answered:v1-rc.0'
      );
    expect(
      answered.map(([, , data]) => (data as { outcome: string }).outcome)
    ).toEqual(['next_step', 'finished']);
    expect(answered[1]?.[3]).toMatchObject({ clientId: null, userId: USER_A });
  });

  it('signs nobody in: a sign-in decision changes nothing', async () => {
    const owner = new Browser();
    const id = await startMailedPass(owner);

    const refused = await owner.answerWithCsrf(id, await owner.csrf(id), {
      kind: 'authenticated',
      userId: USER_A,
      amr: ['pwd'],
    });
    expect(refused.statusCode).toBe(500);
    expect(owner.cookies.has(SESSION_COOKIE_NAME)).toBe(false);
    // The turn was given back: the interaction stays at its step.
    const read = await owner.request('GET', `${INTERACTION_API_PREFIX}/${id}`);
    expect(read.statusCode).toBe(200);
    expect(read.json()).toMatchObject({ step: PASSWORD_RESET, revision: 0 });
  });

  it('refuses another browser, cancels for its own, and has no user switch', async () => {
    const owner = new Browser();
    const id = await startMailedPass(owner);
    const stranger = new Browser();
    for (const response of [
      await stranger.answer(id, 0, { kind: 'step', step: PASSWORD_STEP }),
      await stranger.request('POST', `${INTERACTION_API_PREFIX}/${id}/cancel`),
    ]) {
      expect(response.statusCode).toBe(410);
      expect(response.json()).toMatchObject({ code: 'interaction_expired' });
    }
    expect(harness.decided).toHaveLength(0);

    const switched = await owner.request(
      'POST',
      `${INTERACTION_API_PREFIX}/${id}/switch`
    );
    expect(switched.statusCode).toBe(410);

    const cancelled = await owner.request(
      'POST',
      `${INTERACTION_API_PREFIX}/${id}/csrf-cancel`,
      {
        csrf: await owner.csrf(id),
      }
    );
    expect(cancelled.statusCode, cancelled.body).toBe(200);
    expect(cancelled.json()).toEqual({
      kind: 'cancelled',
      purpose: 'mailed_pass',
      request: {
        flow: 'reset',
        passHash: 'h'.repeat(43),
        addressHmac: 'address-hmac',
      },
    });
    expect(owner.cookies.has(FLOW_COOKIE)).toBe(false);
  });
});

describe('an account interaction (#844)', () => {
  const startAccount = async (browser: Browser, body: object = {}) => {
    const response = await browser.request('POST', '/start-account', body);
    expect(response.statusCode, response.body).toBe(200);
    return (response.json() as { id: string }).id;
  };

  it('names no client, and is created as an `account` interaction', async () => {
    const browser = new Browser();
    const id = await startAccount(browser);
    const read = await browser.request(
      'GET',
      `${INTERACTION_API_PREFIX}/${id}`
    );
    expect(read.statusCode).toBe(200);
    expect(read.json()).not.toHaveProperty('clientId');
    const created = vi
      .mocked(emitUserEvent)
      .mock.calls.find(
        ([, type]) => type === 'urn:qauth:event:interaction.created:v1-rc.0'
      );
    expect(created?.[2]).toMatchObject({
      purpose: 'account',
      step: IDENTIFIER_STEP,
    });
    expect(created?.[3]).toMatchObject({ clientId: null, userId: null });
  });

  it('gives the engine its request and the session it started for, and finishes with them', async () => {
    const browser = new Browser();
    const carriedSession = {
      userId: USER_A,
      sid: '44444444-4444-4444-8444-444444444444',
    };
    const id = await startAccount(browser, { carriedSession });
    const finished = await browser.answer(id, 0, {
      kind: 'authenticated',
      userId: USER_A,
      amr: ['pwd'],
    });
    expect(finished.statusCode, finished.body).toBe(200);
    expect(harness.decided[0]).toMatchObject({
      purpose: 'account',
      request: { intent: 'sign_in', returnTo: WALLET_LINK_START_PATH },
      carriedSession,
    });
    expect(finished.json()).toMatchObject({
      kind: 'finished',
      purpose: 'account',
      request: { intent: 'sign_in', returnTo: WALLET_LINK_START_PATH },
      transaction: { userId: USER_A, amr: ['pwd'] },
    });
    expect(browser.cookies.has(SESSION_COOKIE_NAME)).toBe(true);
  });

  it('cancels with the request it was started with', async () => {
    const browser = new Browser();
    const id = await startAccount(browser);
    const cancelled = await browser.request(
      'POST',
      `${INTERACTION_API_PREFIX}/${id}/cancel`
    );
    expect(cancelled.json()).toEqual({
      kind: 'cancelled',
      purpose: 'account',
      request: { intent: 'sign_in', returnTo: WALLET_LINK_START_PATH },
    });
  });

  it('registers nobody: a registration decision changes nothing', async () => {
    const browser = new Browser();
    const id = await startAccount(browser);
    const refused = await browser.answer(id, 0, {
      kind: 'registered',
      userId: USER_B,
      sessionEpoch: 0,
    });
    expect(refused.statusCode).toBe(500);
    const read = await browser.request(
      'GET',
      `${INTERACTION_API_PREFIX}/${id}`
    );
    expect(read.statusCode).toBe(200);
  });

  it('has no user switch: the switch gets the generic expired answer', async () => {
    const browser = new Browser();
    const id = await startAccount(browser);
    const switched = await browser.request(
      'POST',
      `${INTERACTION_API_PREFIX}/${id}/switch`
    );
    expect(switched.statusCode).toBe(410);
  });
});

describe('the first step of a realm that allows neither a password nor a passkey (#1504)', () => {
  const UPSTREAM_STEP = stepUrn('upstream');
  const PROVIDERS = {
    providers: [{ provider: 'oidc_corp', name: 'Example Corp' }],
  };
  const FIRST: InteractionStep = {
    name: IDENTIFIER_STEP,
    params: {},
    alternatives: [UPSTREAM_STEP],
    alternativeParams: { [UPSTREAM_STEP]: PROVIDERS },
  };

  /** The step and personal data of an interaction that starts at {@link FIRST} in the realm. */
  async function startedIn(signIn: Parameters<typeof testSignInPolicy>[0]) {
    harness.app.signInPolicy = testSignInPolicy(signIn);
    const browser = new Browser();
    const id = await browser.start({
      step: FIRST,
      personal: { login_hint: 'ada@example.com' },
    });
    const step = await browser.request(
      'GET',
      `${INTERACTION_API_PREFIX}/${id}`
    );
    const personal = await browser.request(
      'GET',
      `${INTERACTION_API_PREFIX}/${id}/personal`
    );
    return {
      step: (step.json() as { step: InteractionStep }).step,
      personal: personal.json() as object,
    };
  }

  it('is the upstream providers, with no address to fill in', async () => {
    const { step, personal } = await startedIn({
      methods: ['upstream', 'wallet'],
    });
    expect(step).toMatchObject({ name: UPSTREAM_STEP, params: PROVIDERS });
    expect(JSON.stringify([step, personal])).not.toContain(IDENTIFIER_STEP);
    expect(JSON.stringify(personal)).not.toContain('ada@example.com');
  });

  it('stays the identifier step in a realm that allows a password', async () => {
    const { step } = await startedIn({ methods: ['password', 'upstream'] });
    expect(step).toMatchObject({ name: IDENTIFIER_STEP });
  });
});
