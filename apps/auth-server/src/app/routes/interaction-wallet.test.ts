import { randomUUID } from 'node:crypto';

import formbody from '@fastify/formbody';
import {
  generateOid4vpResponseCode,
  hashOid4vpResponseCode,
} from '@qauth-labs/fastify-plugin-federation';
import { TemporarilyUnavailableError } from '@qauth-labs/shared-errors';
import {
  ACCOUNT_STATUS_PATH,
  ceremonyPagePath,
  INTERACTION_API_PREFIX,
  stepUrn,
  WALLET_LINK_START_PATH,
  WALLET_RETURN_PATH,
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
  assert,
  beforeEach,
  describe,
  expect,
  it,
  vi,
} from 'vitest';

/**
 * WALLET SIGN-IN AND WALLET LINK AS STEPS OF AN INTERACTION (#620; #238, #239,
 * #405), on a bare app with the Interaction API, the wallet's return leg and
 * an in-memory Redis. What a presentation proves is mocked
 * (`helpers/wallet-presentation.ts` has its own tests), and so is the sign-in
 * engine, which a wallet sign-in runs no round of. The container suites
 * (`wallet-federation*.integration.test.ts`) run the same flows against a real
 * wallet stand-in, database and engine.
 */

const { envMock } = vi.hoisted(() => ({
  envMock: {
    NODE_ENV: 'test',
    DEFAULT_REALM_NAME: 'master',
    JWT_ISSUER: 'https://auth.example.com',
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
    CEREMONY_APP_PEERS: [] as string[],
    CEREMONY_APP_PEER_RATE_LIMIT: 3,
    REDIRECT_URI_CUSTOM_SCHEMES: [] as string[],
    WALLET_FEDERATION_ENABLED: true as boolean,
    OID4VP_VERIFIER_PROFILE: 'oid4vp-1.0-base' as string | undefined,
    // The verifier-identity variables at their parsed defaults (#377): the
    // profile is resolved with the deployment's provisioned material, which
    // reads `.length` off the array forms.
    OID4VP_VERIFIER_SIGNING_KEY: undefined as string | undefined,
    OID4VP_VERIFIER_SIGNING_KEY_PATH: undefined as string | undefined,
    OID4VP_VERIFIER_CERTIFICATE_CHAIN: [] as readonly string[],
    OID4VP_VERIFIER_CERTIFICATE_CHAIN_PATH: [] as readonly string[],
    OID4VP_VERIFIER_TRUST_ANCHORS: [] as readonly string[],
    OID4VP_VERIFIER_TRUST_ANCHORS_PATH: [] as readonly string[],
    OID4VP_REQUESTED_VCT: ['urn:example:pid'] as readonly string[] | undefined,
    OID4VP_WALLET_INVOCATION_ENDPOINT: 'openid4vp://',
  },
}));

vi.mock('../../config/env', () => ({ env: envMock }));

vi.mock('../helpers/user-events', async (importOriginal) => {
  const actual =
    await importOriginal<typeof import('../helpers/user-events')>();
  const { checkedEmitUserEvent } = await import('../../testing/user-events');
  return {
    ...actual,
    emitUserEvent: vi.fn(checkedEmitUserEvent(actual.userEventFor)),
  };
});

// Device recognition has its own tests (helpers/sign-in-device.test.ts);
// here it is a seam, so these tests assert it is called (#689).
vi.mock('../helpers/sign-in-device', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../helpers/sign-in-device')>()),
  recognizeSignInDevice: vi.fn().mockResolvedValue(undefined),
}));

vi.mock('../helpers/wallet-presentation', () => ({
  resolveWalletPresentation: vi.fn(),
  linkWalletPresentation: vi.fn(),
  previewWalletLink: vi.fn(),
}));

/**
 * The engine the routes build, one stand-in: the way back to the first step
 * runs it, and a wallet's proof, which completes the sign-in unless a test
 * says otherwise.
 */
const engine = vi.hoisted(() => ({
  advance: vi.fn(),
  completeWallet: vi.fn(),
}));

vi.mock(
  '@qauth-labs/fastify-plugin-sign-in-engine',
  async (importOriginal) => ({
    ...(await importOriginal<
      typeof import('@qauth-labs/fastify-plugin-sign-in-engine')
    >()),
    createCheckedSignInEngine: vi.fn(() => engine),
    createRepositoryAccountDirectory: vi.fn(() => ({})),
    createArgon2PasswordVerifier: vi.fn(() => ({})),
  })
);

vi.mock('../helpers/password-attempts', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../helpers/password-attempts')>()),
  createServerLadderParts: vi.fn(() => ({
    identifierDigest: async () => 'h'.repeat(43),
    ladder: {},
    hardAction: {},
    hardActionArmed: async () => false,
  })),
}));

vi.mock('../helpers/account-policies', () => ({
  accountPoliciesOf: vi.fn(() => ({ requireVerifiedAccount: true })),
}));

const CODE_LOCATION =
  'https://notes.example.com/callback?code=c0de&state=af0ifjsldkj';
const finishAuthorization = vi.hoisted(() => vi.fn());

vi.mock('../helpers/authorization-interaction', async (importOriginal) => ({
  ...(await importOriginal<
    typeof import('../helpers/authorization-interaction')
  >()),
  finishAuthorization,
}));

import type { WalletProof } from '@qauth-labs/fastify-plugin-sign-in-engine';
import { defined } from '@qauth-labs/shared-testing/defined';

import {
  type BrowserSessionFixture,
  createBrowserSessionFixture,
} from '../../testing/browser-sessions';
import {
  createMemoryInteractionRedis,
  type MemoryInteractionRedis,
} from '../../testing/interaction-redis';
import { testStepReadPolicyStore } from '../../testing/realm-policies';
import { supplyRequestRealm, testRealm } from '../../testing/request-realm';
import { WALLET_RETURN_CODE_TTL_MS } from '../constants';
import {
  interactionIdHash,
  type InteractionRequest,
  type InteractionStep,
} from '../helpers/interaction-record';
import { answerRouteNotFound } from '../helpers/request-bounds';
import {
  readWalletFlowBindings,
  SESSION_COOKIE_NAME,
  WALLET_FLOW_COOKIE_MAX_BINDINGS,
  WALLET_FLOW_COOKIE_NAME,
} from '../helpers/session-cookie';
import { recognizeSignInDevice } from '../helpers/sign-in-device';
import { emitUserEvent } from '../helpers/user-events';
import type { WalletLoginFlow } from '../helpers/wallet-login-flow';
import {
  linkWalletPresentation,
  type PresentedWalletLink,
  previewWalletLink,
  resolveWalletPresentation,
  type WalletLinked,
  type WalletLinkTransaction,
} from '../helpers/wallet-presentation';
import {
  WALLET_LINK_CONFIRM_PATH,
  walletLinkConfirmPage,
  walletLinkedPage,
  walletReturnRefusalPage,
  walletSignedInPage,
} from '../helpers/wallet-ui';
import errorHandler from '../plugins/error-handler';
import interactionApi, { carriesCredential } from './interaction-api';
import interactionWallet from './interaction-wallet';

const REALM = testRealm({ id: '22222222-2222-4222-8222-222222222222' });
const OTHER_REALM = testRealm({
  id: '33333333-3333-4333-8333-333333333333',
  name: 'other',
});
const ORIGIN = 'https://auth.example.com';
const USER_ID = '11111111-1111-4111-8111-111111111111';
const OTHER_USER_ID = '55555555-5555-4555-8555-555555555555';
const CREDENTIAL_ID = '66666666-6666-4666-8666-666666666666';
const IDENTIFIER_VALUE = 'alice@example.com';
/** The page a link that ran to its result goes on to. */
const CLOSED_PAGE = `${ORIGIN}${ACCOUNT_STATUS_PATH}?result=closed`;
/** The page a sign-in that was given up ends on. */
const CANCELLED_PAGE = `${ORIGIN}${ACCOUNT_STATUS_PATH}?result=cancelled`;

const IDENTIFIER = stepUrn('identifier');
const SIGN_IN = stepUrn('sign_in');
const WALLET = stepUrn('wallet');
const WALLET_LINK = stepUrn('wallet_link');
const PRESENTATION = stepUrn('wallet_presentation');
const RESULT = stepUrn('wallet_result');

const SIGNED_IN_EVENT = 'urn:qauth:event:user.signed_in:v1-rc.0';
const SIGN_IN_FAILED_EVENT = 'urn:qauth:event:user.sign_in_failed:v1-rc.0';
const WALLET_LINKED_EVENT = 'urn:qauth:event:wallet.linked:v1-rc.0';
const WALLET_LINK_FAILED_EVENT = 'urn:qauth:event:wallet.link_failed:v1-rc.0';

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

/** The engine's first round, again: the way back from a wallet step. */
const FIRST_ROUND = {
  kind: 'step',
  transaction: {
    v: 1,
    realmId: REALM.id,
    clientId: 'notes-app',
    createdAt: Date.now(),
    verified: [],
  },
  offer: { current: { step: 'identifier', params: {} }, alternatives: [] },
  personal: {},
};

const AUTHENTICATED = {
  status: 'authenticated',
  userId: USER_ID,
  externalSub: IDENTIFIER_VALUE,
} as const;

const LINKED: WalletLinked = {
  status: 'linked',
  credentialId: CREDENTIAL_ID,
  externalSub: IDENTIFIER_VALUE,
  subjectSource: 'asserted-lookup',
  rebound: false,
};

const PRESENTED: PresentedWalletLink = {
  issuer: 'https://issuer.example',
  credentialType: 'urn:example:pid',
  claims: [['given_name', 'Alice']],
  accountIdentifier: IDENTIFIER_VALUE,
};

const NONCES = {
  cspNonce: 'test-style-nonce',
  scriptNonce: 'test-script-nonce',
};
const REFUSAL_PAGE = walletReturnRefusalPage({
  ...NONCES,
  returnPath: WALLET_RETURN_PATH,
});

let app: FastifyInstance;
let sessions: BrowserSessionFixture;
let redis: MemoryInteractionRedis;
/** The wallet flows' records: flow, signal, parked presentation. */
let store: Map<string, unknown>;
/** The Response Codes the intake minted, by digest (#405). */
let codes: Map<string, { stateHash: string; expiresAt: number }>;
let findById: ReturnType<typeof vi.fn>;
let createRow: ReturnType<typeof vi.fn>;
let updateLastLogin: ReturnType<typeof vi.fn>;
let findCredential: ReturnType<typeof vi.fn>;
/** What the account holds, and how the browser's session signed in (`amr`). */
let held: { providerType: string; realmId: string; createdAt: number }[];
let signedInBy: string[];
/** What the server logged at `warn`. */
let warnings: string[];

interface StartOptions {
  readonly request?: Partial<InteractionRequest>;
  readonly step?: InteractionStep;
}

async function buildApp(
  realm = REALM,
  start: StartOptions = {}
): Promise<FastifyInstance> {
  const instance = Fastify({ logger: false });
  instance.setValidatorCompiler(validatorCompiler);
  instance.setSerializerCompiler(serializerCompiler);
  await instance.register(formbody);
  await instance.register(errorHandler);
  instance.setNotFoundHandler(answerRouteNotFound);
  supplyRequestRealm(instance, realm);
  // The nonces `@fastify/helmet` puts on every reply.
  instance.decorateReply('cspNonce', {
    getter: () => ({ script: NONCES.scriptNonce, style: NONCES.cspNonce }),
  });
  instance.log.warn = ((_details: unknown, message?: string) => {
    if (message !== undefined) warnings.push(message);
  }) as typeof instance.log.warn;
  instance.decorate('redis', redis as unknown as FastifyInstance['redis']);
  instance.decorate('sessionUtils', {
    setSession: vi.fn(async (key: string, value: unknown) => {
      store.set(key, value);
    }),
    getSession: vi.fn(async (key: string) => store.get(key) ?? null),
    deleteSession: vi.fn(async (key: string) => {
      store.delete(key);
    }),
  } as unknown as FastifyInstance['sessionUtils']);
  instance.decorate('sessionService', sessions.service);
  instance.decorate('sessionEpochs', sessions.epochs);
  instance.decorate(
    'policyStore',
    testStepReadPolicyStore(REALM) as unknown as FastifyInstance['policyStore']
  );
  instance.decorate(
    'signer',
    sessions.signer as unknown as FastifyInstance['signer']
  );
  instance.decorate('providerRegistry', {
    has: () => true,
    resolve: vi.fn(),
    register: vi.fn(),
  } as unknown as FastifyInstance['providerRegistry']);
  instance.decorate('repositories', {
    users: { updateLastLogin, findById, ownContactAddress: async () => null },
    oauthClients: { findByClientId: vi.fn(async () => undefined) },
    userCredentials: {
      findByRealmProviderSub: findCredential,
      findAllByUserId: vi.fn(async () => held),
      findByUserIdAndType: vi.fn(async () => undefined),
    },
    // The account of the session the browser's cookie names.
    sessions: {
      findById: vi.fn(async (realmId: string, sid: string) => {
        const live = await sessions.service.get({ realmId, sid });
        return live === null
          ? undefined
          : { ...live, amr: signedInBy, newCredentialIds: [] };
      }),
    },
    realmUpstreamProviders: { listByRealm: vi.fn(async () => []) },
    oid4vpRequestStates: {
      create: createRow,
      // ONE guarded consume keyed by the code's digest, as the statement is:
      // unknown, expired and replayed are one answer.
      redeemResponseCode: vi.fn(async (_realmId: string, digest: string) => {
        const entry = codes.get(digest);
        if (entry === undefined || entry.expiresAt <= Date.now())
          return undefined;
        codes.delete(digest);
        return { stateHash: entry.stateHash };
      }),
    },
    adminGrants: {},
    userRequiredActions: {},
    realmBrandLogos: { listByRealm: vi.fn(async () => []) },
  } as unknown as FastifyInstance['repositories']);
  instance.decorate('passwordHasher', {} as FastifyInstance['passwordHasher']);
  instance.decorate('metrics', {
    securityNotices: { inc: vi.fn() },
  } as unknown as FastifyInstance['metrics']);
  instance.decorate('breachedPasswords', {
    check: async () => ({ kind: 'off' }),
    engine: { check: async () => ({ kind: 'off' }) },
  } as FastifyInstance['breachedPasswords']);
  await instance.register(async (scope) => {
    scope.post('/start', async (request, reply) => {
      const { startInteraction } = await import('../helpers/interaction');
      return startInteraction(request, reply, {
        request: { ...AUTHORIZE_REQUEST, ...start.request },
        step: start.step ?? { name: IDENTIFIER, params: {}, alternatives: [] },
      });
    });
    await scope.register(interactionApi);
    await scope.register(interactionWallet);
  });
  await instance.ready();
  return instance;
}

/** One HTTP answer of the Interaction API, as JSON. */
interface StepView {
  readonly step: string;
  readonly alternatives: readonly string[];
  readonly params: Record<string, Record<string, unknown>>;
  readonly csrf: string;
}

/** A browser on the realm origin: its cookie jar, replayed on every request. */
class Browser {
  readonly cookies = new Map<string, string>();

  absorb(response: LightMyRequestResponse): LightMyRequestResponse {
    for (const line of setCookies(response)) {
      const [pair] = line.split(';');
      assert.isDefined(pair);
      const eq = pair.indexOf('=');
      if (/Max-Age=0/.test(line)) this.cookies.delete(pair.slice(0, eq));
      else this.cookies.set(pair.slice(0, eq), pair.slice(eq + 1));
    }
    return response;
  }

  get headers(): Record<string, string> {
    const cookie = [...this.cookies]
      .map(([name, value]) => `${name}=${value}`)
      .join('; ');
    return cookie.length === 0 ? {} : { cookie };
  }

  /** Sign this browser in as `userId`, as an earlier sign-in would have. */
  async signIn(userId = USER_ID): Promise<string> {
    const { cookie, session } = await sessions.signIn({
      sid: randomUUID(),
      realmId: REALM.id,
      userId,
    });
    const [name, ...value] = cookie.split('=');
    assert.isDefined(name);
    this.cookies.set(name, value.join('='));
    return session.sid;
  }

  async get(url: string): Promise<LightMyRequestResponse> {
    return this.absorb(
      await app.inject({
        method: 'GET',
        url,
        headers: { ...this.headers, 'sec-fetch-site': 'same-origin' },
      })
    );
  }

  /** A navigation a wallet app makes: no page of this origin started it. */
  async follow(code: string | undefined): Promise<LightMyRequestResponse> {
    const query =
      code === undefined ? '' : `?response_code=${encodeURIComponent(code)}`;
    return this.absorb(
      await app.inject({
        method: 'GET',
        url: `${WALLET_RETURN_PATH}${query}`,
        headers: { ...this.headers, 'sec-fetch-site': 'none' },
      })
    );
  }

  /** Answer the page a link's return leg showed, as its form posts. */
  async confirm(
    page: LightMyRequestResponse,
    decision = 'link',
    headers: Record<string, string> = { 'sec-fetch-site': 'same-origin' }
  ): Promise<LightMyRequestResponse> {
    const token = /name="token" value="([^"]+)"/.exec(page.body)?.[1];
    assert.isDefined(token, page.body);
    return this.postConfirmation(
      new URLSearchParams({ token, decision }).toString(),
      headers
    );
  }

  async postConfirmation(
    payload: string,
    headers: Record<string, string> = { 'sec-fetch-site': 'same-origin' }
  ): Promise<LightMyRequestResponse> {
    return this.absorb(
      await app.inject({
        method: 'POST',
        url: WALLET_LINK_CONFIRM_PATH,
        headers: {
          ...this.headers,
          'content-type': 'application/x-www-form-urlencoded',
          ...headers,
        },
        payload,
      })
    );
  }

  async start(): Promise<string> {
    const response = this.absorb(
      await app.inject({ method: 'POST', url: '/start', headers: this.headers })
    );
    expect(response.statusCode, response.body).toBe(200);
    return (response.json() as { id: string }).id;
  }

  async read(id: string): Promise<StepView> {
    const response = await this.get(`${INTERACTION_API_PREFIX}/${id}`);
    expect(response.statusCode, response.body).toBe(200);
    return response.json() as StepView;
  }

  /** Answer the step `id` stands at, as the page's script does. */
  async answer(
    id: string,
    body: Record<string, unknown>
  ): Promise<LightMyRequestResponse> {
    const { csrf } = await this.read(id);
    return this.send(id, { csrf, ...body });
  }

  async send(
    id: string,
    body: Record<string, unknown>
  ): Promise<LightMyRequestResponse> {
    return this.absorb(
      await app.inject({
        method: 'POST',
        url: `${INTERACTION_API_PREFIX}/${id}/answer`,
        headers: {
          ...this.headers,
          'content-type': 'application/json',
          'sec-fetch-site': 'same-origin',
        },
        payload: JSON.stringify(body),
      })
    );
  }

  /** What this browser alone may read of the step `id` stands at. */
  async personal(id: string): Promise<unknown> {
    const response = await this.get(`${INTERACTION_API_PREFIX}/${id}/personal`);
    expect(response.statusCode, response.body).toBe(200);
    const { step, data } = response.json() as {
      step: string;
      data: Record<string, unknown>;
    };
    return data[step];
  }

  async status(id: string): Promise<LightMyRequestResponse> {
    return this.get(`${INTERACTION_API_PREFIX}/${id}/wallet-status`);
  }
}

function setCookies(response: LightMyRequestResponse): string[] {
  const header = response.headers['set-cookie'];
  return header === undefined ? [] : Array.isArray(header) ? header : [header];
}

/** Whether `response` signed the browser in. */
function signsIn(response: LightMyRequestResponse): boolean {
  return setCookies(response).some((line) =>
    line.startsWith(`${SESSION_COOKIE_NAME}=`)
  );
}

/** The one flow record stored since `known`, with its handle. */
function newFlow(known: ReadonlySet<string>): {
  handle: string;
  flow: WalletLoginFlow;
} {
  const entry = [...store].find(
    ([key]) => key.startsWith('wallet-login:') && !known.has(key)
  );
  if (entry === undefined) throw new Error('no wallet flow was stored');
  return {
    handle: entry[0].slice('wallet-login:'.length),
    flow: entry[1] as WalletLoginFlow,
  };
}

interface Presentation {
  readonly browser: Browser;
  readonly id: string;
  readonly handle: string;
  readonly flow: WalletLoginFlow;
}

/** Start a wallet sign-in and stand at `wallet_presentation`. */
async function startSignIn(
  device: 'this' | 'other',
  options: { readonly browser?: Browser; readonly loginHint?: string } = {}
): Promise<Presentation> {
  const browser = options.browser ?? new Browser();
  const id = await browser.start();
  await browser.answer(id, { type: WALLET });
  const known = new Set(store.keys());
  const response = await browser.answer(id, {
    type: WALLET,
    login_hint: options.loginHint ?? IDENTIFIER_VALUE,
    device,
  });
  expect(response.statusCode, response.body).toBe(200);
  return { browser, id, ...newFlow(known) };
}

/** Open the link's start signed in, confirm, and stand at `wallet_presentation`. */
async function startLink(
  browser = new Browser(),
  userId = USER_ID
): Promise<Presentation> {
  await browser.signIn(userId);
  const opened = await browser.get(WALLET_LINK_START_PATH);
  expect(opened.statusCode, opened.body).toBe(303);
  const id = String(opened.headers['location']).split('/').at(-1) as string;
  const known = new Set(store.keys());
  const response = await browser.answer(id, {
    type: WALLET_LINK,
    device: 'this',
  });
  expect(response.statusCode, response.body).toBe(200);
  return { browser, id, ...newFlow(known) };
}

/** What the Response Endpoint leaves once the wallet posted (`routes/oid4vp/response.ts`). */
function wallet(
  flow: Pick<WalletLoginFlow, 'stateHash'>,
  signal: 'received' | 'wallet_error' = 'received',
  at = Date.now()
): void {
  store.set(`wallet-login-signal:${flow.stateHash}`, { signal, at });
  store.set(`wallet-presentation:${flow.stateHash}`, {
    presentations: [{ format: 'dc+sd-jwt', compact: 'a.b.c' }],
    at,
  });
}

/** The Response Code the intake hands a wallet on this device, in its `redirect_uri`. */
function responseCode(
  flow: Pick<WalletLoginFlow, 'stateHash'>,
  expiresAt = Date.now() + WALLET_RETURN_CODE_TTL_MS
): string {
  const code = generateOid4vpResponseCode();
  codes.set(hashOid4vpResponseCode(code), {
    stateHash: flow.stateHash,
    expiresAt,
  });
  return code;
}

/** Stub the link as `linkWalletPresentation` completes one: its event joins the transaction. */
function linkAs(resolution: WalletLinked): void {
  vi.mocked(linkWalletPresentation).mockImplementation(
    async (_fastify, input) => {
      await input.onLinked?.({} as WalletLinkTransaction, resolution);
      return resolution;
    }
  );
}

/** The recorded events but the interaction's own (`interaction.*`), in order. */
function events(): Parameters<typeof emitUserEvent>[] {
  return vi
    .mocked(emitUserEvent)
    .mock.calls.filter(
      ([, type]) => !type.startsWith('urn:qauth:event:interaction.')
    );
}

function eventTypes(): string[] {
  return events().map(([, type]) => type);
}

/** The outcome the interaction shows, or `undefined` at another step. */
function outcomeOf(view: StepView): unknown {
  return view.params[RESULT]?.['outcome'];
}

beforeEach(async () => {
  vi.clearAllMocks();
  Object.assign(envMock, {
    WALLET_FEDERATION_ENABLED: true,
    OID4VP_VERIFIER_PROFILE: 'oid4vp-1.0-base',
    OID4VP_REQUESTED_VCT: ['urn:example:pid'],
    OID4VP_WALLET_INVOCATION_ENDPOINT: 'openid4vp://',
  });
  store = new Map();
  codes = new Map();
  warnings = [];
  sessions = createBrowserSessionFixture();
  redis = createMemoryInteractionRedis(sessions.redis);
  findById = vi.fn(async (realmId: string, id: string) => ({
    id,
    realmId,
    enabled: true,
  }));
  createRow = vi.fn(async (row: unknown) => row);
  updateLastLogin = vi.fn(async () => undefined);
  findCredential = vi.fn(async () => undefined);
  held = [{ providerType: 'password', realmId: REALM.id, createdAt: 0 }];
  signedInBy = ['pwd'];
  engine.advance.mockReset().mockResolvedValue(FIRST_ROUND);
  engine.completeWallet
    .mockReset()
    .mockImplementation(async (proof: WalletProof) => {
      const { userId, ...wallet } = proof;
      return {
        kind: 'complete',
        transaction: null,
        signIn: { subject: userId, amr: [], authTime: Date.now(), wallet },
      };
    });
  finishAuthorization.mockReset().mockResolvedValue(CODE_LOCATION);
  vi.mocked(resolveWalletPresentation)
    .mockReset()
    .mockResolvedValue({ status: 'rejected' });
  vi.mocked(linkWalletPresentation)
    .mockReset()
    .mockResolvedValue({ status: 'rejected' });
  vi.mocked(previewWalletLink).mockReset().mockResolvedValue(PRESENTED);
  app = await buildApp();
});

afterEach(async () => {
  vi.useRealTimers();
  await app.close();
});

/** Rebuild the app after a change of the environment or the interaction it starts. */
async function rebuild(realm = REALM, start: StartOptions = {}): Promise<void> {
  await app.close();
  app = await buildApp(realm, start);
}

describe('wallet sign-in: the capability check (#296, #299, #620)', () => {
  it('offers the wallet beside the first step while the flow can be served', async () => {
    const browser = new Browser();
    const id = await browser.start();
    const view = await browser.read(id);
    expect(view.step).toBe(IDENTIFIER);
    expect(view.alternatives).toContain(WALLET);
    expect(view.params[WALLET]).toEqual({});
  });

  it.each([
    ['wallet federation is off', { WALLET_FEDERATION_ENABLED: false }],
    ['no verifier profile is selected', { OID4VP_VERIFIER_PROFILE: undefined }],
    ['no credential type is set', { OID4VP_REQUESTED_VCT: undefined }],
  ])(
    'offers no wallet, and takes no answer for one, when %s',
    async (_label, change) => {
      Object.assign(envMock, change);
      await rebuild();
      const browser = new Browser();
      const id = await browser.start();
      const view = await browser.read(id);
      expect(view.alternatives).not.toContain(WALLET);

      const refused = await browser.send(id, { type: WALLET, csrf: view.csrf });
      expect(refused.statusCode).toBe(400);
      expect(refused.json()).toMatchObject({ code: 'invalid_answer' });
      expect(createRow).not.toHaveBeenCalled();
    }
  );

  it('registers neither route when wallet federation is off', async () => {
    Object.assign(envMock, { WALLET_FEDERATION_ENABLED: false });
    await rebuild();
    const browser = new Browser();
    expect(
      (await browser.follow(generateOid4vpResponseCode())).statusCode
    ).toBe(404);
    expect((await browser.get(WALLET_LINK_START_PATH)).statusCode).toBe(404);
  });

  it('says so when the realm stopped taking wallets between the offer and the start', async () => {
    const browser = new Browser();
    const id = await browser.start();
    await browser.answer(id, { type: WALLET });
    envMock.OID4VP_REQUESTED_VCT = undefined;
    await browser.answer(id, {
      type: WALLET,
      login_hint: IDENTIFIER_VALUE,
      device: 'other',
    });
    expect(outcomeOf(await browser.read(id))).toBe('unavailable');
    expect(createRow).not.toHaveBeenCalled();
    // And going on is the way back to the sign-in's first step.
    await browser.answer(id, { type: RESULT });
    expect((await browser.read(id)).step).toBe(IDENTIFIER);
  });

  it('offers no wallet where it would drop what the interaction is for: a registration', async () => {
    await rebuild(REALM, { request: { prompt: 'create' } });
    const browser = new Browser();
    expect(
      (await browser.read(await browser.start())).alternatives
    ).not.toContain(WALLET);
  });
});

describe('wallet sign-in: the asserted identifier (ADR-009 §1)', () => {
  it('shows the step for the bare path marker, and starts nothing', async () => {
    const browser = new Browser();
    const id = await browser.start();
    await browser.answer(id, { type: WALLET });
    const view = await browser.read(id);
    expect(view.step).toBe(WALLET);
    expect(view.alternatives).toEqual([SIGN_IN]);
    expect(createRow).not.toHaveBeenCalled();
  });

  it.each([
    ['no identifier', { device: 'other' }],
    ['an empty identifier', { login_hint: '', device: 'other' }],
    ['no device', { login_hint: IDENTIFIER_VALUE }],
    ['an unknown device', { login_hint: IDENTIFIER_VALUE, device: 'phone' }],
  ])(
    'refuses a start with %s: there is no usernameless wallet sign-in',
    async (_label, fields) => {
      const browser = new Browser();
      const id = await browser.start();
      await browser.answer(id, { type: WALLET });
      const response = await browser.answer(id, { type: WALLET, ...fields });
      expect(response.statusCode).toBe(400);
      expect(response.json()).toMatchObject({ code: 'invalid_answer' });
      expect(createRow).not.toHaveBeenCalled();
    }
  );

  it('normalizes the asserted identifier the way the password provider does', async () => {
    const { flow } = await startSignIn('other', {
      loginHint: '  Alice@Example.COM ',
    });
    expect(flow.assertedIdentifier).toBe(IDENTIFIER_VALUE);
  });

  it('never looks the identifier up while starting the flow, and never shows it back', async () => {
    const { browser, id } = await startSignIn('other');
    expect(findCredential).not.toHaveBeenCalled();
    expect(findById).not.toHaveBeenCalled();
    expect(JSON.stringify(await browser.personal(id))).not.toContain(
      IDENTIFIER_VALUE
    );
    expect(JSON.stringify(await browser.read(id))).not.toContain(
      IDENTIFIER_VALUE
    );
  });
});

describe('wallet sign-in: the request the page shows', () => {
  it('draws a QR code of the request for a wallet on another device, and gives no link', async () => {
    const { browser, id } = await startSignIn('other');
    const view = await browser.read(id);
    expect(view.step).toBe(PRESENTATION);
    expect(view.alternatives).toEqual([WALLET, SIGN_IN]);
    expect(view.params[PRESENTATION]).toEqual({
      purpose: 'sign_in',
      device: 'other',
      presentable: true,
      poll_interval: 3,
      expires_at: expect.stringMatching(/^\d{4}-\d{2}-\d{2}T/),
    });
    const qr = await browser.get(`${INTERACTION_API_PREFIX}/${id}/qr-code`);
    expect(qr.statusCode).toBe(200);
    expect(qr.headers['content-type']).toBe('image/svg+xml; charset=utf-8');
    expect(qr.headers['cache-control']).toBe('no-store');
    expect(qr.body).toContain('QR code of a wallet request');
    expect(await browser.personal(id)).toEqual({});
  });

  it('gives the link of the request for a wallet on this device, and draws no QR code', async () => {
    const { browser, id, flow } = await startSignIn('this');
    expect(await browser.personal(id)).toEqual({
      invocation_uri: flow.invocationUri,
    });
    expect(flow.invocationUri).toMatch(/^openid4vp:\/\//);
    expect(
      (await browser.get(`${INTERACTION_API_PREFIX}/${id}/qr-code`)).statusCode
    ).toBe(410);
  });

  it('shows neither to another browser, nor in the step read', async () => {
    const { browser, id, flow } = await startSignIn('this');
    const stranger = new Browser();
    for (const path of ['personal', 'qr-code', 'wallet-status']) {
      const response = await stranger.get(
        `${INTERACTION_API_PREFIX}/${id}/${path}`
      );
      expect(response.statusCode, path).toBe(410);
    }
    const state = new URL(flow.invocationUri).searchParams.get(
      'state'
    ) as string;
    expect(JSON.stringify(await browser.read(id))).not.toContain(state);
  });

  it.each([
    ['a script URL', "javascript:alert('x')"],
    ['a data URL', 'data:text/html,<script>1</script>'],
  ])('says a request that is %s cannot be shown', async (_label, endpoint) => {
    envMock.OID4VP_WALLET_INVOCATION_ENDPOINT = endpoint;
    const { browser, id } = await startSignIn('this');
    expect((await browser.read(id)).params[PRESENTATION]).toMatchObject({
      presentable: false,
    });
    expect(await browser.personal(id)).toEqual({});
  });

  it.each([
    ['any QR code', 4000],
    ['the largest QR code the contract holds', 1060],
  ])(
    'says a request too large for %s cannot be shown',
    async (_label, length) => {
      envMock.OID4VP_WALLET_INVOCATION_ENDPOINT = `openid4vp://${'a'.repeat(length)}`;
      const { browser, id } = await startSignIn('other');
      expect((await browser.read(id)).params[PRESENTATION]).toMatchObject({
        presentable: false,
      });
      expect(
        (await browser.get(`${INTERACTION_API_PREFIX}/${id}/qr-code`))
          .statusCode
      ).toBe(410);
    }
  );

  it('(HAIP 1.0 §5.1) stores the state hashed, with the realm, the profile, the query and the device', async () => {
    const { flow, id } = await startSignIn('this');
    const state = new URL(flow.invocationUri).searchParams.get(
      'state'
    ) as string;
    const row = createRow.mock.calls[0]?.[0] as Record<string, unknown>;
    expect(row).toMatchObject({
      realmId: REALM.id,
      stateHash: flow.stateHash,
      nonce: flow.nonce,
      verifierProfile: 'oid4vp-1.0-base',
      sameDevice: true,
      dcqlQuery: flow.dcqlQuery,
    });
    expect(JSON.stringify(row)).not.toContain(state);
    expect(flow).toMatchObject({
      realmId: REALM.id,
      sameDevice: true,
      interactionId: id,
    });
  });

  it('refuses the start, and keeps the step, while the signer is away', async () => {
    const browser = new Browser();
    const id = await browser.start();
    await browser.answer(id, { type: WALLET });
    createRow.mockRejectedValueOnce(new TemporarilyUnavailableError(60));
    const refused = await browser.answer(id, {
      type: WALLET,
      login_hint: IDENTIFIER_VALUE,
      device: 'other',
    });
    expect(refused.statusCode).toBe(503);
    expect((await browser.read(id)).step).toBe(WALLET);
  });

  it('answers a request that cannot be built as unavailable', async () => {
    const browser = new Browser();
    const id = await browser.start();
    await browser.answer(id, { type: WALLET });
    createRow.mockRejectedValueOnce(new Error('no such column'));
    await browser.answer(id, {
      type: WALLET,
      login_hint: IDENTIFIER_VALUE,
      device: 'other',
    });
    expect(outcomeOf(await browser.read(id))).toBe('unavailable');
  });

  it('counts the start of a presentation as a credential round, for the sign-in rate limit', () => {
    const start = {
      type: WALLET,
      login_hint: IDENTIFIER_VALUE,
      device: 'other',
    };
    expect(carriesCredential(start)).toBe(true);
    expect(carriesCredential({ type: WALLET })).toBe(false);
    expect(carriesCredential({ type: PRESENTATION })).toBe(false);
  });
});

describe('wallet sign-in: a wallet on another device', () => {
  it('asks how the wallet stands without completing anything', async () => {
    const { browser, id, flow } = await startSignIn('other');
    const pending = await browser.status(id);
    expect(pending.json()).toEqual({ status: 'pending' });
    expect(pending.headers['cache-control']).toBe('no-store');

    wallet(flow);
    vi.mocked(resolveWalletPresentation).mockResolvedValue(AUTHENTICATED);
    const ready = await browser.status(id);
    expect(ready.json()).toEqual({ status: 'ready' });
    expect(signsIn(ready)).toBe(false);
    expect(resolveWalletPresentation).not.toHaveBeenCalled();
    expect((await browser.read(id)).step).toBe(PRESENTATION);
  });

  it('stays at the step while no response arrived', async () => {
    const { browser, id, handle } = await startSignIn('other');
    const response = await browser.answer(id, { type: PRESENTATION });
    expect(response.json()).toMatchObject({ result: 'step' });
    expect((await browser.read(id)).step).toBe(PRESENTATION);
    expect(store.has(`wallet-login:${handle}`)).toBe(true);
    // And the request is still the one on the screen.
    expect(
      (await browser.get(`${INTERACTION_API_PREFIX}/${id}/qr-code`)).statusCode
    ).toBe(200);
  });

  it('completes the sign-in, and the request, once the credential proves the account', async () => {
    const { browser, id, handle, flow } = await startSignIn('other');
    wallet(flow);
    vi.mocked(resolveWalletPresentation).mockResolvedValue(AUTHENTICATED);
    const before = Date.now();
    const response = await browser.answer(id, { type: PRESENTATION });

    expect(response.json()).toEqual({
      result: 'redirect',
      location: CODE_LOCATION,
    });
    expect(signsIn(response)).toBe(true);
    // Every input the presentation is checked against is this server's.
    expect(resolveWalletPresentation).toHaveBeenCalledExactlyOnceWith(
      expect.anything(),
      {
        realmId: REALM.id,
        stateHash: flow.stateHash,
        assertedIdentifier: IDENTIFIER_VALUE,
        nonce: flow.nonce,
        clientId: flow.clientId,
        dcqlQuery: flow.dcqlQuery,
      }
    );
    // One new session through the session service (#488), in the realm.
    expect(sessions.service.create).toHaveBeenCalledOnce();
    const input = defined(sessions.service.create.mock.calls[0])[0];
    expect(input).toMatchObject({
      realmId: REALM.id,
      userId: USER_ID,
      // No RFC 8176 method this server names for a wallet presentation (#662),
      // and a wallet is no upstream provider (#1176).
      amr: [],
      upstream: null,
      assuranceLevel: null,
    });
    expect(input.authTime).toBeGreaterThanOrEqual(before);

    const [session] = await Promise.all(
      sessions.service.create.mock.settledResults.map((result) => result.value)
    );
    const sid = (session as { sid: string }).sid;
    expect(events()).toEqual([
      [
        expect.anything(),
        SIGNED_IN_EVENT,
        {
          method: 'wallet',
          verifierProfile: 'oid4vp-1.0-base',
          sid,
          authenticatedAt: expect.stringMatching(/^\d{4}-\d{2}-\d{2}T/),
        },
        {
          realmId: REALM.id,
          userId: USER_ID,
          clientId: 'notes-app',
          actor: 'user',
        },
      ],
    ]);
    expect(updateLastLogin).toHaveBeenCalledExactlyOnceWith(REALM.id, USER_ID);
    expect(recognizeSignInDevice).toHaveBeenCalledExactlyOnceWith(
      expect.anything(),
      expect.anything(),
      {
        realmId: REALM.id,
        userId: USER_ID,
        sid,
        authTime: expect.any(Number),
        clientId: 'notes-app',
      },
      expect.objectContaining({ sendUncounted: expect.any(Function) })
    );
    // Terminal: the flow, its signal and the interaction are gone.
    expect(store.has(`wallet-login:${handle}`)).toBe(false);
    expect(store.has(`wallet-login-signal:${flow.stateHash}`)).toBe(false);
    const again = await browser.get(`${INTERACTION_API_PREFIX}/${id}`);
    expect(again.statusCode).toBe(410);
  });

  it('creates a fresh session rather than reusing one the browser had', async () => {
    const browser = new Browser();
    const fixed = await browser.signIn();
    const { id, flow } = await startSignIn('other', { browser });
    wallet(flow);
    vi.mocked(resolveWalletPresentation).mockResolvedValue(AUTHENTICATED);
    await browser.answer(id, { type: PRESENTATION });
    const created = await defined(sessions.service.create.mock.results[0])
      .value;
    expect(created.sid).not.toBe(fixed);
    // The credential's `external_sub` is kept for the consent screen.
    await expect(sessions.sideRecord(created)).resolves.toMatchObject({
      identifier: IDENTIFIER_VALUE,
    });
  });

  // A disablement that commits while the engine reads the account is not seen
  // by the read: the session counts from before it (#748).
  it('counts the session from the time taken before the account is read (#748)', async () => {
    const { browser, id, flow } = await startSignIn('other');
    wallet(flow);
    vi.mocked(resolveWalletPresentation).mockResolvedValue(AUTHENTICATED);
    vi.useFakeTimers({ toFake: ['Date'] });
    const beforeRead = Date.now();
    engine.completeWallet.mockImplementation(
      async ({ userId, ...proved }: WalletProof) => {
        vi.setSystemTime(Date.now() + 5_000);
        return {
          kind: 'complete',
          transaction: null,
          signIn: {
            subject: userId,
            amr: [],
            authTime: Date.now(),
            wallet: proved,
          },
        };
      }
    );
    await browser.answer(id, { type: PRESENTATION });
    expect(sessions.service.create.mock.calls[0]?.[0].issuedAt).toBe(
      beforeRead
    );
  });

  it('fails with the flow still there, and signs nobody in, when the cookie keys cannot be read (#493)', async () => {
    const { browser, id, handle, flow } = await startSignIn('other');
    wallet(flow);
    vi.mocked(resolveWalletPresentation).mockResolvedValue(AUTHENTICATED);
    const { csrf } = await browser.read(id);
    vi.useFakeTimers({ toFake: ['Date'] });
    // The keys this process read are due for a refresh, and the signer is down.
    vi.setSystemTime(Date.now() + 61_000);
    sessions.signer.getCookieSecrets.mockRejectedValue(
      new TemporarilyUnavailableError(60)
    );
    const response = await browser.send(id, { type: PRESENTATION, csrf });
    expect(response.statusCode).toBe(503);
    expect(store.has(`wallet-login:${handle}`)).toBe(true);
    expect(resolveWalletPresentation).not.toHaveBeenCalled();
    expect(sessions.service.create).not.toHaveBeenCalled();
  });

  it.each([
    ['high', 'high', 'high'],
    ['substantial', 'substantial', 'substantial'],
    // Nothing established is NULL, as for a password: "no assurance" must have
    // one representation.
    ['low', 'low', null],
    ['no level at all', undefined, null],
  ] as const)(
    'carries an assurance level of %s from the presentation onto the browser session (#237)',
    async (_label, resolved, expected) => {
      const { browser, id, flow } = await startSignIn('other');
      wallet(flow);
      vi.mocked(resolveWalletPresentation).mockResolvedValue({
        ...AUTHENTICATED,
        ...(resolved === undefined ? {} : { assuranceLevel: resolved }),
      } as never);
      await browser.answer(id, { type: PRESENTATION });
      expect(sessions.service.create.mock.calls[0]?.[0].assuranceLevel).toBe(
        expected
      );
    }
  );

  it('validates a parked presentation once, however many answers are in flight (ANT-2026-IOU62CQU)', async () => {
    const { browser, id, flow } = await startSignIn('other');
    wallet(flow);
    const held: ((value: { status: 'rejected' }) => void)[] = [];
    vi.mocked(resolveWalletPresentation).mockImplementation(
      () => new Promise((resolve) => held.push(resolve))
    );
    const { csrf } = await browser.read(id);
    const answers = Array.from({ length: 5 }, () =>
      browser.send(id, { type: PRESENTATION, csrf })
    );
    await vi.waitFor(() => expect(held.length).toBeGreaterThan(0));
    await new Promise((resolve) => setTimeout(resolve, 20));
    for (const release of held) release({ status: 'rejected' });
    await Promise.all(answers);
    expect(resolveWalletPresentation).toHaveBeenCalledTimes(1);
    expect(outcomeOf(await browser.read(id))).toBe('rejected');
  });
});

describe('wallet sign-in: refusals neither enumerate nor leak (#236)', () => {
  it('gives an unresolvable presentation, a disabled or missing user and a wallet error one answer', async () => {
    const views: StepView[] = [];
    const cases: (() => void)[] = [
      () =>
        vi
          .mocked(resolveWalletPresentation)
          .mockResolvedValue({ status: 'rejected' }),
      () =>
        findById.mockResolvedValue({
          id: USER_ID,
          realmId: REALM.id,
          enabled: false,
        }),
      () => findById.mockResolvedValue(undefined),
      () => undefined,
    ];
    for (const [index, arrange] of cases.entries()) {
      vi.mocked(resolveWalletPresentation).mockResolvedValue(AUTHENTICATED);
      arrange();
      const { browser, id, flow } = await startSignIn('other');
      wallet(flow, index === 3 ? 'wallet_error' : 'received');
      const response = await browser.answer(id, { type: PRESENTATION });
      expect(signsIn(response)).toBe(false);
      views.push(await browser.read(id));
    }
    for (const view of views) {
      expect(view.step).toBe(RESULT);
      expect(view.params).toEqual(defined(views[0]).params);
      expect(view.alternatives).toEqual([SIGN_IN]);
      expect(JSON.stringify(view)).not.toContain(IDENTIFIER_VALUE);
    }
    expect(outcomeOf(defined(views[0]))).toBe('rejected');
    expect(sessions.service.create).not.toHaveBeenCalled();
    // The reason is the operator's: three refusals of a presentation, none of
    // which names the person, and nothing for a wallet's own error.
    expect(eventTypes()).toEqual([
      SIGN_IN_FAILED_EVENT,
      SIGN_IN_FAILED_EVENT,
      SIGN_IN_FAILED_EVENT,
    ]);
    expect(JSON.stringify(events().map(([, , data]) => data))).not.toContain(
      IDENTIFIER_VALUE
    );
  });

  it.each([
    [
      'its flow is gone',
      ({ handle }: Presentation) => void store.delete(`wallet-login:${handle}`),
    ],
    [
      'its flow is over',
      ({ handle, flow }: Presentation) =>
        void store.set(`wallet-login:${handle}`, {
          ...flow,
          expiresAt: Date.now() - 1,
        }),
    ],
    [
      'its flow is another realm’s (#489)',
      ({ handle, flow }: Presentation) =>
        void store.set(`wallet-login:${handle}`, {
          ...flow,
          realmId: OTHER_REALM.id,
        }),
    ],
    [
      'its flow is another interaction’s',
      ({ handle, flow }: Presentation) =>
        void store.set(`wallet-login:${handle}`, {
          ...flow,
          interactionId: 'A'.repeat(43),
        }),
    ],
    [
      'the browser lost the binder',
      ({ browser }: Presentation) =>
        void browser.cookies.delete(WALLET_FLOW_COOKIE_NAME),
    ],
    [
      'the binder is not percent-encoding (#1847)',
      ({ browser }: Presentation) =>
        void browser.cookies.set(WALLET_FLOW_COOKIE_NAME, '%zz'),
    ],
  ])('says the request expired when %s', async (_label, change) => {
    const started = await startSignIn('other');
    wallet(started.flow);
    vi.mocked(resolveWalletPresentation).mockResolvedValue(AUTHENTICATED);
    change(started);
    const response = await started.browser.answer(started.id, {
      type: PRESENTATION,
    });
    expect(signsIn(response)).toBe(false);
    expect(outcomeOf(await started.browser.read(started.id))).toBe('expired');
    expect(resolveWalletPresentation).not.toHaveBeenCalled();
    expect(sessions.service.create).not.toHaveBeenCalled();
  });

  it('(OID4VP 1.0 §14.2) treats a valid-looking but wrong binder as expired — only the browser that started a cross-device flow can fetch its outcome', async () => {
    const other = await startSignIn('other');
    const { browser, id, flow } = await startSignIn('other');
    wallet(flow);
    vi.mocked(resolveWalletPresentation).mockResolvedValue(AUTHENTICATED);
    // A binder cookie this server signed, for a flow of another browser.
    const binder = other.browser.cookies.get(WALLET_FLOW_COOKIE_NAME);
    expect(binder).toBeDefined();
    expect(binder).not.toBe(browser.cookies.get(WALLET_FLOW_COOKIE_NAME));
    browser.cookies.set(WALLET_FLOW_COOKIE_NAME, binder as string);
    const response = await browser.answer(id, { type: PRESENTATION });
    expect(signsIn(response)).toBe(false);
    expect(outcomeOf(await browser.read(id))).toBe('expired');
    expect(resolveWalletPresentation).not.toHaveBeenCalled();
    expect(sessions.service.create).not.toHaveBeenCalled();
  });

  it('(OID4VP 1.0 §14.2) takes no answer from another browser, whatever it knows', async () => {
    const { browser, id, flow } = await startSignIn('other');
    wallet(flow);
    vi.mocked(resolveWalletPresentation).mockResolvedValue(AUTHENTICATED);
    const { csrf } = await browser.read(id);
    const stranger = new Browser();
    const response = await stranger.send(id, { type: PRESENTATION, csrf });
    expect(response.statusCode).toBe(410);
    expect(resolveWalletPresentation).not.toHaveBeenCalled();
    // The browser that started it still completes it.
    expect(signsIn(await browser.answer(id, { type: PRESENTATION }))).toBe(
      true
    );
  });

  it('never completes a LINK flow as a sign-in (#238)', async () => {
    const { browser, id, handle, flow } = await startSignIn('other');
    store.set(`wallet-login:${handle}`, {
      ...flow,
      mode: 'link',
      linkUserId: USER_ID,
    });
    wallet(flow);
    vi.mocked(resolveWalletPresentation).mockResolvedValue(AUTHENTICATED);
    await browser.answer(id, { type: PRESENTATION });
    expect(outcomeOf(await browser.read(id))).toBe('rejected');
    expect(warnings).toContain(
      'a wallet LINK flow was submitted to the login path'
    );
    expect(sessions.service.create).not.toHaveBeenCalled();
  });
});

describe('wallet sign-in: leaving a presentation', () => {
  it('ends it when the person starts again, so the old code signs nobody in', async () => {
    const { browser, id, handle, flow } = await startSignIn('this');
    await browser.answer(id, { type: WALLET });
    expect((await browser.read(id)).step).toBe(WALLET);
    expect(store.has(`wallet-login:${handle}`)).toBe(false);
    wallet(flow);
    vi.mocked(resolveWalletPresentation).mockResolvedValue(AUTHENTICATED);
    const landed = await browser.follow(responseCode(flow));
    expect(landed.body).toBe(REFUSAL_PAGE);
    expect(sessions.service.create).not.toHaveBeenCalled();
  });

  it('goes back to the first step, and offers the wallet again', async () => {
    const { browser, id, handle } = await startSignIn('other');
    await browser.answer(id, { type: SIGN_IN });
    const view = await browser.read(id);
    expect(view.step).toBe(IDENTIFIER);
    expect(view.alternatives).toContain(WALLET);
    expect(store.has(`wallet-login:${handle}`)).toBe(false);
  });

  it.each(['rejected', 'expired'])(
    'starts again after a presentation that was %s',
    async (how) => {
      const { browser, id, handle, flow } = await startSignIn('other');
      if (how === 'rejected') wallet(flow, 'wallet_error');
      else store.delete(`wallet-login:${handle}`);
      await browser.answer(id, { type: PRESENTATION });
      expect(outcomeOf(await browser.read(id))).toBe(how);
      await browser.answer(id, { type: RESULT });
      expect((await browser.read(id)).step).toBe(WALLET);
    }
  );
});

describe('wallet sign-in: concurrent flows in one browser', () => {
  it('leaves both flows usable, and completes each in its own interaction', async () => {
    const browser = new Browser();
    const first = await startSignIn('other', { browser });
    const second = await startSignIn('other', { browser });
    vi.mocked(resolveWalletPresentation).mockResolvedValue(AUTHENTICATED);
    for (const { id } of [first, second]) {
      expect((await browser.status(id)).json()).toEqual({ status: 'pending' });
    }
    wallet(first.flow);
    expect(
      signsIn(await browser.answer(first.id, { type: PRESENTATION }))
    ).toBe(true);
    expect((await browser.status(second.id)).json()).toEqual({
      status: 'pending',
    });
    wallet(second.flow);
    const done = await browser.answer(second.id, { type: PRESENTATION });
    expect(done.json()).toMatchObject({ result: 'redirect' });
  });

  it('bounds the binder cookie: the oldest binding is dropped, never appended for ever', async () => {
    const browser = new Browser();
    const handles: string[] = [];
    for (let count = 0; count <= WALLET_FLOW_COOKIE_MAX_BINDINGS; count += 1) {
      handles.push((await startSignIn('other', { browser })).handle);
    }
    const bindings = await readWalletFlowBindings(
      app,
      REALM.id,
      browser.cookies.get(WALLET_FLOW_COOKIE_NAME)
    );
    expect(bindings.map((binding) => binding.handle)).toEqual(handles.slice(1));
  });
});

describe('wallet sign-in: a wallet on this device never completes by polling (#405)', () => {
  it('(OID4VP 1.0 §14.2) stays pending after the presentation arrived, until the return leg', async () => {
    const { browser, id, flow } = await startSignIn('this');
    wallet(flow);
    vi.mocked(resolveWalletPresentation).mockResolvedValue(AUTHENTICATED);
    expect((await browser.status(id)).json()).toEqual({ status: 'pending' });
    const response = await browser.answer(id, { type: PRESENTATION });
    expect(signsIn(response)).toBe(false);
    expect((await browser.read(id)).step).toBe(PRESENTATION);
    expect(resolveWalletPresentation).not.toHaveBeenCalled();
  });

  it('(HAIP 1.0 §5.1) rejects a presentation whose redirect was never followed once the code’s deadline passes', async () => {
    const { browser, id, flow } = await startSignIn('this');
    wallet(flow, 'received', Date.now() - WALLET_RETURN_CODE_TTL_MS - 1);
    vi.mocked(resolveWalletPresentation).mockResolvedValue(AUTHENTICATED);
    expect((await browser.status(id)).json()).toEqual({ status: 'ready' });
    await browser.answer(id, { type: PRESENTATION });
    expect(outcomeOf(await browser.read(id))).toBe('rejected');
    expect(resolveWalletPresentation).not.toHaveBeenCalled();
    expect(sessions.service.create).not.toHaveBeenCalled();
  });

  it('says a wallet error at once', async () => {
    const { browser, id, flow } = await startSignIn('this');
    wallet(flow, 'wallet_error');
    expect((await browser.status(id)).json()).toEqual({ status: 'ready' });
    await browser.answer(id, { type: PRESENTATION });
    expect(outcomeOf(await browser.read(id))).toBe('rejected');
  });
});

describe('the return leg (#405, ADR-013)', () => {
  it('(OID4VP 1.0 §14.2, §14.3.3) completes a sign-in only with the browser binder and a spent-once Response Code', async () => {
    const { browser, id, handle, flow } = await startSignIn('this');
    wallet(flow);
    vi.mocked(resolveWalletPresentation).mockResolvedValue(AUTHENTICATED);
    const code = responseCode(flow);
    const landed = await browser.follow(code);

    // Redeemed by DIGEST, and exactly once.
    expect(
      vi.mocked(app.repositories.oid4vpRequestStates.redeemResponseCode)
    ).toHaveBeenCalledExactlyOnceWith(REALM.id, hashOid4vpResponseCode(code));

    // The browser is signed in, in the tab the wallet opened, and told to go
    // back: the page's address is only the second way on. No redirect.
    expect(landed.statusCode).toBe(200);
    expect(signsIn(landed)).toBe(true);
    expect(sessions.service.create).toHaveBeenCalledOnce();
    expect(landed.body).toBe(
      walletSignedInPage({
        ...NONCES,
        continueTo: `${ORIGIN}${ceremonyPagePath(id)}`,
        returnPath: WALLET_RETURN_PATH,
      })
    );
    expect(landed.body).toContain('history.replaceState');
    // The binding is not dropped, and the flow is terminal.
    expect(
      setCookies(landed).some((line) =>
        line.startsWith(WALLET_FLOW_COOKIE_NAME)
      )
    ).toBe(false);
    expect(store.has(`wallet-login:${handle}`)).toBe(false);
    expect(store.has(`wallet-login-signal:${flow.stateHash}`)).toBe(false);

    // Recorded once, here, with the client the sign-in is for.
    expect(events()).toEqual([
      [
        expect.anything(),
        SIGNED_IN_EVENT,
        expect.objectContaining({
          method: 'wallet',
          verifierProfile: 'oid4vp-1.0-base',
        }),
        {
          realmId: REALM.id,
          userId: USER_ID,
          clientId: 'notes-app',
          actor: 'user',
        },
      ],
    ]);
    expect(updateLastLogin).toHaveBeenCalledOnce();
    expect(recognizeSignInDevice).toHaveBeenCalledOnce();

    // The original tab finds the step moved, and its answer completes the
    // request, with nothing recorded a second time.
    expect((await browser.status(id)).json()).toEqual({ status: 'moved' });
    expect(outcomeOf(await browser.read(id))).toBe('signed_in');
    const done = await browser.answer(id, { type: RESULT });
    expect(done.json()).toEqual({
      result: 'redirect',
      location: CODE_LOCATION,
    });
    expect(eventTypes()).toEqual([SIGNED_IN_EVENT]);
    expect(updateLastLogin).toHaveBeenCalledOnce();
    expect(recognizeSignInDevice).toHaveBeenCalledOnce();
    expect(sessions.service.create).toHaveBeenCalledOnce();
    expect(finishAuthorization).toHaveBeenCalledOnce();
  });

  it('waits for the turn the original tab’s own check holds', async () => {
    const { browser, id, flow } = await startSignIn('this');
    wallet(flow);
    vi.mocked(resolveWalletPresentation).mockResolvedValue(AUTHENTICATED);
    // The waiting tab answers between the leg's read and its take: the record
    // is written again at the next revision, and the first take is stale.
    const key = [...redis.strings.keys()].find((name) =>
      name.includes(interactionIdHash(id))
    ) as string;
    redis.beforeNextGetdel(
      (name) => name === key,
      async () => {
        await browser.answer(id, { type: PRESENTATION });
      }
    );
    const landed = await browser.follow(responseCode(flow));
    expect(signsIn(landed)).toBe(true);
    expect(outcomeOf(await browser.read(id))).toBe('signed_in');
  });

  it('refuses a malformed, unknown, expired or replayed Response Code with one identical page', async () => {
    const landings: LightMyRequestResponse[] = [];
    const { browser, flow } = await startSignIn('this');
    const redeem = vi.mocked(
      app.repositories.oid4vpRequestStates.redeemResponseCode
    );
    for (const junk of [
      undefined,
      '',
      'not-a-code',
      'A'.repeat(42),
      'A'.repeat(44),
    ]) {
      landings.push(await browser.follow(junk));
    }
    // Nothing was looked up for a value this server never minted.
    expect(redeem).not.toHaveBeenCalled();
    landings.push(await browser.follow(generateOid4vpResponseCode()));
    landings.push(await browser.follow(responseCode(flow, Date.now() - 1)));
    wallet(flow);
    vi.mocked(resolveWalletPresentation).mockResolvedValue(AUTHENTICATED);
    const code = responseCode(flow);
    expect((await browser.follow(code)).body).toContain('signed in');
    landings.push(await browser.follow(code));

    expect(landings).toHaveLength(8);
    for (const landed of landings) {
      expect(landed.statusCode).toBe(200);
      expect(landed.body).toBe(REFUSAL_PAGE);
      expect(landed.headers['cache-control']).toBe('no-store');
      expect(landed.headers['referrer-policy']).toBe('no-referrer');
      expect(setCookies(landed)).toEqual([]);
    }
    expect(eventTypes()).toEqual([SIGNED_IN_EVENT]);
  });

  it('(HAIP 1.0 §5.1) rejects a presentation whose redirect back arrives in a different browser: spends the code, discards the presentation, and the original page says rejected', async () => {
    const { browser, id, flow } = await startSignIn('this');
    wallet(flow);
    vi.mocked(resolveWalletPresentation).mockResolvedValue(AUTHENTICATED);
    const code = responseCode(flow);
    const landed = await new Browser().follow(code);
    expect(landed.body).toBe(REFUSAL_PAGE);
    expect(setCookies(landed)).toEqual([]);
    expect(warnings).toContain(
      'same-device return arrived in a foreign session'
    );
    // Spent: the same code in the right browser is refused too.
    expect((await browser.follow(code)).body).toBe(REFUSAL_PAGE);
    expect(store.has(`wallet-presentation:${flow.stateHash}`)).toBe(false);
    expect(store.get(`wallet-login-signal:${flow.stateHash}`)).toEqual({
      signal: 'return_rejected',
      at: expect.any(Number),
    });
    expect((await browser.status(id)).json()).toEqual({ status: 'ready' });
    await browser.answer(id, { type: PRESENTATION });
    expect(outcomeOf(await browser.read(id))).toBe('rejected');
    expect(resolveWalletPresentation).not.toHaveBeenCalled();
    expect(sessions.service.create).not.toHaveBeenCalled();
    expect(eventTypes()).toEqual([]);
  });

  it('refuses a browser whose binder is not percent-encoding, as one with none (#1847)', async () => {
    const { browser, flow } = await startSignIn('this');
    wallet(flow);
    browser.cookies.set(WALLET_FLOW_COOKIE_NAME, '%zz');
    const landed = await browser.follow(responseCode(flow));
    expect(landed.statusCode).toBe(200);
    expect(landed.body).toBe(REFUSAL_PAGE);
    expect(sessions.service.create).not.toHaveBeenCalled();
  });

  it('refuses a browser that holds the binder but no longer the interaction', async () => {
    const { browser, flow } = await startSignIn('this');
    wallet(flow);
    vi.mocked(resolveWalletPresentation).mockResolvedValue(AUTHENTICATED);
    browser.cookies.delete('__Host-qauth_flow');
    const landed = await browser.follow(responseCode(flow));
    expect(landed.body).toBe(REFUSAL_PAGE);
    expect(signsIn(landed)).toBe(false);
    expect(store.has(`wallet-presentation:${flow.stateHash}`)).toBe(false);
    expect(resolveWalletPresentation).not.toHaveBeenCalled();
  });

  it('sends the browser to its page after a presentation that ended without a sign-in', async () => {
    const { browser, id, flow } = await startSignIn('this');
    // The Response Endpoint hands out a code on its wallet-error path too
    // (OID4VP 1.0 §8.2, "or for Error Responses").
    wallet(flow, 'wallet_error');
    const landed = await browser.follow(responseCode(flow));
    expect(landed.statusCode).toBe(303);
    expect(landed.headers['location']).toBe(`${ORIGIN}${ceremonyPagePath(id)}`);
    expect(landed.headers['cache-control']).toBe('no-store');
    expect(landed.headers['referrer-policy']).toBe('no-referrer');
    expect(outcomeOf(await browser.read(id))).toBe('rejected');
    expect((await browser.status(id)).json()).toEqual({ status: 'moved' });
  });

  it('refuses a code whose wallet response never reached the store, and leaves the page waiting', async () => {
    const { browser, id, flow } = await startSignIn('this');
    const landed = await browser.follow(responseCode(flow));
    expect(landed.body).toBe(REFUSAL_PAGE);
    expect((await browser.read(id)).step).toBe(PRESENTATION);
  });

  it('(OID4VP 1.0 §14.2) completes the one flow the code names among several in this browser, and no other', async () => {
    const browser = new Browser();
    const first = await startSignIn('this', { browser });
    const second = await startSignIn('this', { browser });
    wallet(first.flow);
    wallet(second.flow);
    vi.mocked(resolveWalletPresentation).mockResolvedValue(AUTHENTICATED);
    const landed = await browser.follow(responseCode(second.flow));
    expect(landed.body).toContain(ceremonyPagePath(second.id));
    expect(resolveWalletPresentation).toHaveBeenCalledExactlyOnceWith(
      expect.anything(),
      expect.objectContaining({ stateHash: second.flow.stateHash })
    );
    expect(outcomeOf(await browser.read(second.id))).toBe('signed_in');
    expect((await browser.status(first.id)).json()).toEqual({
      status: 'pending',
    });
    expect(store.has(`wallet-login:${first.handle}`)).toBe(true);
  });
});

describe('wallet link: signed in, or nothing (ADR-009 §5)', () => {
  it('sends a signed-out browser to a sign-in that comes back to the link', async () => {
    const browser = new Browser();
    const opened = await browser.get(WALLET_LINK_START_PATH);
    expect(opened.statusCode).toBe(303);
    expect(opened.headers['cache-control']).toBe('no-store');
    expect(opened.headers['referrer-policy']).toBe('no-referrer');
    const location = new URL(String(opened.headers['location']));
    expect(location.origin).toBe(ORIGIN);
    expect(location.pathname).toMatch(/^\/ui\/interaction\/[A-Za-z0-9_-]{43}$/);
    expect(location.search).toBe('');
    const id = location.pathname.split('/').at(-1) as string;
    expect((await browser.read(id)).step).toBe(IDENTIFIER);
    expect(createRow).not.toHaveBeenCalled();

    // A sign-in with a wallet there comes back to the link's start.
    await browser.answer(id, { type: WALLET });
    const known = new Set(store.keys());
    await browser.answer(id, {
      type: WALLET,
      login_hint: IDENTIFIER_VALUE,
      device: 'other',
    });
    wallet(newFlow(known).flow);
    vi.mocked(resolveWalletPresentation).mockResolvedValue(AUTHENTICATED);
    const done = await browser.answer(id, { type: PRESENTATION });
    expect(done.json()).toEqual({
      result: 'redirect',
      location: `${ORIGIN}${WALLET_LINK_START_PATH}`,
    });
  });

  it('sends a browser whose session cookie is not percent-encoding to the same sign-in, and clears the cookie (#1847)', async () => {
    const browser = new Browser();
    browser.cookies.set(SESSION_COOKIE_NAME, '%zz');
    const opened = await browser.get(WALLET_LINK_START_PATH);
    expect(opened.statusCode, opened.body).toBe(303);
    expect(browser.cookies.has(SESSION_COOKIE_NAME)).toBe(false);
    const id = String(opened.headers['location']).split('/').at(-1) as string;
    expect((await browser.read(id)).step).toBe(IDENTIFIER);
  });

  it('ends that sign-in, when cancelled, on the page that says so, not back in the link', async () => {
    const browser = new Browser();
    const opened = await browser.get(WALLET_LINK_START_PATH);
    const id = String(opened.headers['location']).split('/').at(-1) as string;
    const { csrf } = await browser.read(id);
    const cancelled = await app.inject({
      method: 'POST',
      url: `${INTERACTION_API_PREFIX}/${id}/cancel`,
      headers: {
        ...browser.headers,
        'content-type': 'application/json',
        'sec-fetch-site': 'same-origin',
      },
      payload: JSON.stringify({ csrf }),
    });
    expect(cancelled.json()).toEqual({
      result: 'redirect',
      location: CANCELLED_PAGE,
    });
  });

  it('asks a signed-in person to confirm, for a wallet on this device, with no identifier', async () => {
    const browser = new Browser();
    await browser.signIn();
    const opened = await browser.get(WALLET_LINK_START_PATH);
    expect(opened.statusCode).toBe(303);
    const id = String(opened.headers['location']).split('/').at(-1) as string;
    const view = await browser.read(id);
    expect(view).toMatchObject({
      step: WALLET_LINK,
      alternatives: [],
      params: { [WALLET_LINK]: {} },
    });
    // Opening the URL started nothing at a wallet.
    expect(createRow).not.toHaveBeenCalled();
    expect((await browser.status(id)).json()).toEqual({ status: 'moved' });

    for (const fields of [
      { device: 'other' },
      { device: 'this', login_hint: IDENTIFIER_VALUE },
    ]) {
      const refused = await browser.answer(id, {
        type: WALLET_LINK,
        ...fields,
      });
      expect(refused.statusCode, JSON.stringify(fields)).toBe(400);
      expect(refused.json()).toMatchObject({ code: 'invalid_answer' });
    }
    expect(createRow).not.toHaveBeenCalled();
  });

  it('(#1507) sends a browser whose sign-in is over five minutes old to sign in again first', async () => {
    const browser = new Browser();
    await browser.signIn();
    vi.useFakeTimers({ toFake: ['Date'], now: Date.now() + 5 * 60_000 + 1 });
    try {
      const opened = await browser.get(WALLET_LINK_START_PATH);
      expect(opened.statusCode).toBe(303);
      const id = String(opened.headers['location']).split('/').at(-1) as string;
      expect((await browser.read(id)).step).toBe(IDENTIFIER);
    } finally {
      vi.useRealTimers();
    }
  });

  it('asks an account that holds a passkey to sign in with it first, and links after', async () => {
    held.push({ providerType: 'webauthn', realmId: REALM.id, createdAt: 0 });
    const browser = new Browser();
    await browser.signIn();
    const stepAt = async () => {
      const opened = await browser.get(WALLET_LINK_START_PATH);
      return (
        await browser.read(
          String(opened.headers['location']).split('/').at(-1) as string
        )
      ).step;
    };
    expect(await stepAt()).toBe(IDENTIFIER);
    signedInBy = ['pop', 'user', 'mfa'];
    expect(await stepAt()).toBe(WALLET_LINK);
  });

  it('(#1507) starts nothing from a page left open until the sign-in is no longer recent', async () => {
    const browser = new Browser();
    await browser.signIn();
    const opened = await browser.get(WALLET_LINK_START_PATH);
    const id = String(opened.headers['location']).split('/').at(-1) as string;
    vi.useFakeTimers({ toFake: ['Date'], now: Date.now() + 5 * 60_000 + 1 });
    try {
      await browser.answer(id, { type: WALLET_LINK, device: 'this' });
      expect(outcomeOf(await browser.read(id))).toBe('expired');
    } finally {
      vi.useRealTimers();
    }
    expect(createRow).not.toHaveBeenCalled();
  });

  it('says so when the realm takes no wallet credential', async () => {
    envMock.OID4VP_REQUESTED_VCT = undefined;
    const browser = new Browser();
    await browser.signIn();
    const opened = await browser.get(WALLET_LINK_START_PATH);
    const id = String(opened.headers['location']).split('/').at(-1) as string;
    expect((await browser.read(id)).params[RESULT]).toEqual({
      purpose: 'link',
      outcome: 'unavailable',
    });
    const done = await browser.answer(id, { type: RESULT });
    expect(done.json()).toEqual({ result: 'redirect', location: CLOSED_PAGE });
    expect(eventTypes()).toEqual([]);
  });

  it('binds the flow to this browser, this interaction and this user, on this device', async () => {
    const { id, flow } = await startLink();
    expect(flow).toMatchObject({
      mode: 'link',
      linkUserId: USER_ID,
      sameDevice: true,
      interactionId: id,
      realmId: REALM.id,
    });
    expect(createRow.mock.calls[0]?.[0]).toMatchObject({
      realmId: REALM.id,
      sameDevice: true,
    });
  });

  it.each([
    [
      'ended',
      async (browser: Browser) =>
        void browser.cookies.delete(SESSION_COOKIE_NAME),
    ],
    [
      'became another person’s',
      async (browser: Browser) => {
        await browser.signIn(OTHER_USER_ID);
      },
    ],
  ])('starts nothing once the browser’s session %s', async (_label, change) => {
    const browser = new Browser();
    await browser.signIn();
    const opened = await browser.get(WALLET_LINK_START_PATH);
    const id = String(opened.headers['location']).split('/').at(-1) as string;
    await change(browser);
    const refused = await browser.answer(id, {
      type: WALLET_LINK,
      device: 'this',
    });
    expect(refused.statusCode).toBe(410);
    expect(createRow).not.toHaveBeenCalled();
  });
});

describe('wallet link: the return leg (#405, ADR-013)', () => {
  it('(OID4VP 1.0 §14.2, §14.3.3) links only with the browser binder, a live session of the same user, and a spent-once Response Code', async () => {
    const { browser, id, handle, flow } = await startLink();
    const signedInAs = browser.cookies.get(SESSION_COOKIE_NAME);
    wallet(flow);
    linkAs(LINKED);
    // By polling it never completes.
    expect((await browser.status(id)).json()).toEqual({ status: 'pending' });
    await browser.answer(id, { type: PRESENTATION });
    expect(linkWalletPresentation).not.toHaveBeenCalled();

    // The return is a navigation: it shows what was presented, and links nothing.
    const scrub = {
      scriptNonce: NONCES.scriptNonce,
      returnPath: WALLET_RETURN_PATH,
    };
    const asked = await browser.follow(responseCode(flow));
    expect(asked.statusCode).toBe(200);
    const token = (store.get(`wallet-login:${handle}`) as WalletLoginFlow)
      .linkConfirmToken;
    assert.isDefined(token);
    expect(asked.body).toBe(
      walletLinkConfirmPage({
        cspNonce: NONCES.cspNonce,
        presented: PRESENTED,
        token,
        scrub,
      })
    );
    expect(asked.headers['cache-control']).toBe('no-store');
    expect(asked.headers['referrer-policy']).toBe('no-referrer');
    expect(linkWalletPresentation).not.toHaveBeenCalled();
    // The page that waits still waits, and its answer changes nothing.
    expect((await browser.status(id)).json()).toEqual({ status: 'pending' });
    expect((await browser.answer(id, { type: PRESENTATION })).statusCode).toBe(
      200
    );
    expect((await browser.read(id)).step).toBe(PRESENTATION);
    expect(linkWalletPresentation).not.toHaveBeenCalled();

    const landed = await browser.confirm(asked);
    expect(landed.statusCode).toBe(200);
    expect(landed.headers['cache-control']).toBe('no-store');
    expect(landed.headers['referrer-policy']).toBe('no-referrer');
    expect(landed.body).toBe(
      walletLinkedPage({
        cspNonce: NONCES.cspNonce,
        rebound: false,
        scrub,
      })
    );
    expect(linkWalletPresentation).toHaveBeenCalledExactlyOnceWith(
      expect.anything(),
      expect.objectContaining({
        realmId: REALM.id,
        authenticatedUserId: USER_ID,
        sameDevice: true,
        stateHash: flow.stateHash,
      })
    );
    expect(store.has(`wallet-login:${handle}`)).toBe(false);

    // The original tab shows the same, and goes on to the page that says
    // it is done. A link signs nobody in.
    expect(outcomeOf(await browser.read(id))).toBe('linked');
    const done = await browser.answer(id, { type: RESULT });
    expect(done.json()).toEqual({ result: 'redirect', location: CLOSED_PAGE });
    expect(eventTypes()).toEqual([WALLET_LINKED_EVENT]);
    expect(updateLastLogin).not.toHaveBeenCalled();
    expect(recognizeSignInDevice).not.toHaveBeenCalled();
    expect(sessions.service.create).not.toHaveBeenCalled();
    expect(browser.cookies.get(SESSION_COOKIE_NAME)).toBe(signedInAs);
  });

  it('links nothing once the account holds a stronger factor than the session proved', async () => {
    const { browser, flow } = await startLink();
    wallet(flow);
    linkAs(LINKED);
    const asked = await browser.follow(responseCode(flow));
    held.push({ providerType: 'webauthn', realmId: REALM.id, createdAt: 0 });
    await browser.confirm(asked);
    expect(linkWalletPresentation).not.toHaveBeenCalled();
  });

  it('says a credential was updated when it was this account’s already', async () => {
    const { browser, id, flow } = await startLink();
    wallet(flow);
    linkAs({ ...LINKED, rebound: true });
    const asked = await browser.follow(responseCode(flow));
    expect((await browser.confirm(asked)).body).toContain('was updated');
    expect(outcomeOf(await browser.read(id))).toBe('rebound');
  });

  it.each(['conflict', 'rejected'] as const)(
    'sends the browser to its page, which says %s',
    async (status) => {
      const { browser, id, flow } = await startLink();
      wallet(flow);
      vi.mocked(linkWalletPresentation).mockResolvedValue({ status });
      const landed = await browser.confirm(
        await browser.follow(responseCode(flow))
      );
      expect(landed.statusCode).toBe(303);
      expect(landed.headers['location']).toBe(
        `${ORIGIN}${ceremonyPagePath(id)}`
      );
      expect(outcomeOf(await browser.read(id))).toBe(status);
      expect(eventTypes()).toEqual([WALLET_LINK_FAILED_EVENT]);
      const next = await browser.answer(id, { type: RESULT });
      // A conflict ends the link; a refusal can be tried again.
      if (status === 'conflict') {
        expect(next.json()).toEqual({
          result: 'redirect',
          location: CLOSED_PAGE,
        });
      } else {
        expect((await browser.read(id)).step).toBe(WALLET_LINK);
      }
    }
  );

  it.each([
    [
      'no session',
      async (browser: Browser) =>
        void browser.cookies.delete(SESSION_COOKIE_NAME),
    ],
    [
      'another user’s session',
      async (browser: Browser) => {
        await browser.signIn(OTHER_USER_ID);
      },
    ],
  ])(
    '(HAIP 1.0 §5.1) refuses a return with %s, discards the presentation, and links nothing',
    async (_label, change) => {
      const { browser, id, handle, flow } = await startLink();
      wallet(flow);
      linkAs(LINKED);
      await change(browser);
      const landed = await browser.follow(responseCode(flow));
      expect(landed.statusCode).toBe(200);
      expect(landed.body).toBe(REFUSAL_PAGE);
      expect(linkWalletPresentation).not.toHaveBeenCalled();
      expect(store.has(`wallet-presentation:${flow.stateHash}`)).toBe(false);
      expect(store.get(`wallet-login-signal:${flow.stateHash}`)).toMatchObject({
        signal: 'return_rejected',
      });

      // The tab that waits is told to go on, and its answer ends the wait:
      // refused, the page would come back to this step and ask for ever.
      expect((await browser.status(id)).json()).toEqual({ status: 'ready' });
      expect(
        (await browser.answer(id, { type: PRESENTATION })).statusCode
      ).toBe(200);
      expect(outcomeOf(await browser.read(id))).toBe('expired');
      expect((await browser.status(id)).json()).toEqual({ status: 'moved' });
      expect(store.has(`wallet-login:${handle}`)).toBe(false);
      expect(linkWalletPresentation).not.toHaveBeenCalled();
      expect(eventTypes()).toEqual([]);
    }
  );

  it('ends a wait whose session is gone before the wallet answered, and starts no link after it', async () => {
    const { browser, id, handle, flow } = await startLink();
    browser.cookies.delete(SESSION_COOKIE_NAME);
    await browser.answer(id, { type: PRESENTATION });
    expect(outcomeOf(await browser.read(id))).toBe('expired');
    expect(store.has(`wallet-login:${handle}`)).toBe(false);
    // What the wallet still brings back finds no flow.
    wallet(flow);
    expect((await browser.follow(responseCode(flow))).body).toBe(REFUSAL_PAGE);
    await browser.answer(id, { type: RESULT });
    expect((await browser.read(id)).step).toBe(WALLET_LINK);
    expect(
      (await browser.answer(id, { type: WALLET_LINK, device: 'this' }))
        .statusCode
    ).toBe(410);
    expect(linkWalletPresentation).not.toHaveBeenCalled();
  });

  it('refuses a cross-device link flow left from before linking became same-device only', async () => {
    const { browser, id, handle, flow } = await startLink();
    store.set(`wallet-login:${handle}`, { ...flow, sameDevice: false });
    wallet(flow);
    linkAs(LINKED);
    await browser.answer(id, { type: PRESENTATION });
    expect(outcomeOf(await browser.read(id))).toBe('rejected');
    expect(linkWalletPresentation).not.toHaveBeenCalled();
  });

  it('a link’s code completes no sign-in and a sign-in’s code no link, in one browser', async () => {
    const browser = new Browser();
    const link = await startLink(browser);
    const signIn = await startSignIn('this', { browser });
    wallet(link.flow);
    wallet(signIn.flow);
    linkAs(LINKED);
    vi.mocked(resolveWalletPresentation).mockResolvedValue(AUTHENTICATED);

    await browser.confirm(await browser.follow(responseCode(link.flow)));
    expect(linkWalletPresentation).toHaveBeenCalledOnce();
    expect(resolveWalletPresentation).not.toHaveBeenCalled();
    expect((await browser.read(signIn.id)).step).toBe(PRESENTATION);

    await browser.follow(responseCode(signIn.flow));
    expect(linkWalletPresentation).toHaveBeenCalledOnce();
    expect(resolveWalletPresentation).toHaveBeenCalledOnce();
    expect(outcomeOf(await browser.read(link.id))).toBe('linked');
    expect(outcomeOf(await browser.read(signIn.id))).toBe('signed_in');
  });
});

describe('wallet link: the answer to the page its return leg shows (ADR-013 as amended 2026-12-26)', () => {
  /** A link whose browser came back, standing at the page that asks. */
  async function asked() {
    const link = await startLink();
    wallet(link.flow);
    linkAs(LINKED);
    return {
      ...link,
      page: await link.browser.follow(responseCode(link.flow)),
    };
  }

  it('drops the credential on a cancel, and the interaction says the link was not completed', async () => {
    const { browser, id, handle, flow, page } = await asked();
    const landed = await browser.confirm(page, 'cancel');
    expect(landed.statusCode).toBe(303);
    expect(landed.headers['location']).toBe(`${ORIGIN}${ceremonyPagePath(id)}`);
    expect(outcomeOf(await browser.read(id))).toBe('rejected');
    expect(linkWalletPresentation).not.toHaveBeenCalled();
    expect(store.has(`wallet-login:${handle}`)).toBe(false);
    expect(store.has(`wallet-presentation:${flow.stateHash}`)).toBe(false);
    expect((await browser.confirm(page)).body).toBe(REFUSAL_PAGE);
    expect(linkWalletPresentation).not.toHaveBeenCalled();
  });

  it.each<[string, Record<string, string>]>([
    ['another site', { 'sec-fetch-site': 'cross-site' }],
    ['a sibling origin', { 'sec-fetch-site': 'same-site' }],
    ['a bookmark', { 'sec-fetch-site': 'none' }],
    ['another origin, by Origin alone', { origin: 'https://evil.example' }],
    ['nowhere it says', {}],
  ])(
    'refuses a post from %s, and the page still works after it',
    async (_label, headers) => {
      const { browser, page } = await asked();
      const refused = await browser.confirm(page, 'link', headers);
      expect(refused.statusCode).toBe(200);
      expect(refused.body).toBe(REFUSAL_PAGE);
      expect(linkWalletPresentation).not.toHaveBeenCalled();
      expect((await browser.confirm(page)).body).toContain(
        'Wallet credential linked'
      );
    }
  );

  it.each([
    ['no body', ''],
    ['no token', 'decision=link'],
    ['an unknown token', `token=${'A'.repeat(43)}&decision=link`],
    ['two tokens', `token=a&token=b&decision=link`],
  ])('refuses a form with %s', async (_label, payload) => {
    const { browser } = await asked();
    const refused = await browser.postConfirmation(payload);
    expect(refused.statusCode).toBe(200);
    expect(refused.body).toBe(REFUSAL_PAGE);
    expect(linkWalletPresentation).not.toHaveBeenCalled();
  });

  it('refuses a decision the page does not offer', async () => {
    const { browser, page } = await asked();
    expect((await browser.confirm(page, 'yes')).body).toBe(REFUSAL_PAGE);
    expect(linkWalletPresentation).not.toHaveBeenCalled();
  });

  it('refuses a browser that does not hold the flow', async () => {
    const { page } = await asked();
    const other = new Browser();
    await other.signIn();
    expect((await other.confirm(page)).body).toBe(REFUSAL_PAGE);
    expect(linkWalletPresentation).not.toHaveBeenCalled();
  });

  it.each([
    [
      'no session',
      async (browser: Browser) =>
        void browser.cookies.delete(SESSION_COOKIE_NAME),
    ],
    [
      'another user’s session',
      async (browser: Browser) => {
        await browser.signIn(OTHER_USER_ID);
      },
    ],
  ])(
    'refuses an answer with %s, and discards the presentation',
    async (_label, change) => {
      const { browser, flow, page } = await asked();
      await change(browser);
      expect((await browser.confirm(page)).body).toBe(REFUSAL_PAGE);
      expect(linkWalletPresentation).not.toHaveBeenCalled();
      expect(store.has(`wallet-presentation:${flow.stateHash}`)).toBe(false);
    }
  );

  it('shows no page for a presentation that does not validate', async () => {
    vi.mocked(previewWalletLink).mockResolvedValue(undefined);
    const { browser, id, page } = await asked();
    expect(page.statusCode).toBe(303);
    expect(page.headers['location']).toBe(`${ORIGIN}${ceremonyPagePath(id)}`);
    expect(outcomeOf(await browser.read(id))).toBe('rejected');
    expect(eventTypes()).toEqual([WALLET_LINK_FAILED_EVENT]);
  });
});

describe('a link flow with no interaction, which an earlier release’s linking API started', () => {
  it('gets the one refusal page, and the presentation is discarded', async () => {
    const { browser, handle, flow } = await startLink();
    const { interactionId: _interactionId, ...earlier } = flow;
    store.set(`wallet-login:${handle}`, earlier);
    wallet(flow);
    linkAs(LINKED);

    const landed = await browser.follow(responseCode(flow));

    expect(landed.statusCode).toBe(200);
    expect(landed.body).toBe(REFUSAL_PAGE);
    expect(linkWalletPresentation).not.toHaveBeenCalled();
    expect(store.has(`wallet-presentation:${flow.stateHash}`)).toBe(false);
    expect(eventTypes()).toEqual([]);
  });
});
