import { interactionStepView } from '@qauth-labs/fastify-plugin-sign-in-engine';
import { InvalidRequestError } from '@qauth-labs/shared-errors';
import {
  ceremonyPagePath,
  INTERACTION_OPENAPI,
  stepUrn,
} from '@qauth-labs/shared-interaction-contract';
import {
  componentValidator,
  describeErrors,
} from '@qauth-labs/shared-interaction-contract/src/testing/schema-validator';
import {
  AGENT_TASK_TYPE,
  type AgentRootCeiling,
  type AgentTaskRequest,
} from '@qauth-labs/shared-validation';
import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

const {
  checkAuthorizationRequest,
  decideAuthorization,
  requestedGrant,
  liveBrowserSession,
  continueInteraction,
  emitUserEvent,
  mintAuthorizationCode,
  readSessionSideRecord,
  resolveWalletLoginCapabilityIn,
  tellOfAgentGrant,
  findRootAgent,
  lockRootAgent,
  env,
} = vi.hoisted(() => ({
  resolveWalletLoginCapabilityIn: vi.fn(),
  checkAuthorizationRequest: vi.fn(),
  decideAuthorization: vi.fn(),
  requestedGrant: vi.fn(),
  liveBrowserSession: vi.fn(),
  continueInteraction: vi.fn(),
  emitUserEvent: vi.fn(),
  mintAuthorizationCode: vi.fn(),
  readSessionSideRecord: vi.fn(),
  tellOfAgentGrant: vi.fn(),
  // Which agent a tree may root in is `root-agent.test.ts`'s (#1696).
  findRootAgent: vi.fn(),
  lockRootAgent: vi.fn(),
  env: {
    DYNAMIC_CLIENT_BADGE_DAYS: 30,
    SESSION_COOKIE_TTL: 86_400,
    AUTHORITY_TREE_ENABLED: false,
  },
}));

vi.mock('../../config/env', () => ({ env }));
vi.mock('./agent-grant-notice', () => ({ tellOfAgentGrant }));
vi.mock('./authorization-request', () => ({
  checkAuthorizationRequest,
  decideAuthorization,
  requestedGrant,
}));
vi.mock('./authorization-code', () => ({ mintAuthorizationCode }));
vi.mock('./browser-session', () => ({ liveBrowserSession }));
vi.mock('./interaction', () => ({ continueInteraction }));
vi.mock('./root-agent', () => ({ findRootAgent, lockRootAgent }));
vi.mock('./session-side-record', () => ({ readSessionSideRecord }));
vi.mock('./user-events', () => ({ emitUserEvent }));
vi.mock('./wallet-login-request', () => ({ resolveWalletLoginCapabilityIn }));

import { defined } from '@qauth-labs/shared-testing/defined';

import {
  testPolicyStore,
  testSignInPolicy,
} from '../../testing/realm-policies';
import { testRealm } from '../../testing/request-realm';
import { MINT_TRANSACTION } from '../constants';
import {
  authorizationInteractionStart,
  cancelAuthorization,
  CONSENT_STEP,
  type ConsentAnswer,
  consentStep,
  type ConsentStepSubject,
  finishAuthorization,
  finishConsent,
  type FinishedAuthorization,
  identifierPrefill,
  registrationInteractionStart,
  switchedSignInStep,
  unshowableTree,
  withoutCreatePrompt,
  withoutSelectAccountPrompt,
} from './authorization-interaction';
import type { InteractionRequest, InteractionStep } from './interaction-record';
import { catalogOf, catalogScopeDisplay } from './scope-catalog';
import { type TreeApproval, treeCeiling } from './tree-ceiling';

/**
 * THE AUTHORIZATION REQUEST'S INTERACTIONS (#628): the first step of each,
 * and the finish, with the endpoint's checks and decision as stand-ins
 * (`authorize.test.ts` covers them, in both modes) and the interaction store
 * a stand-in (`interaction.test.ts`).
 */

const REALM = testRealm({ id: '22222222-2222-4222-8222-222222222222' });
const ISS = 'https://auth.example.com';
const NEXT_ID = 'n'.repeat(43);

const REQUEST: InteractionRequest = {
  response_type: 'code',
  client_id: 'notes-app',
  redirect_uri: 'https://notes.example.com/callback',
  code_challenge: 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM',
  code_challenge_method: 'S256',
  state: 'af0ifjsldkj',
  scope: 'openid email',
} as InteractionRequest;

const SESSION = {
  realmId: REALM.id,
  sid: 'sid-1',
  userId: 'user-1',
  authTime: 1_700_000_000_000,
} as const;

/**
 * The client of the request, as `resolveClient` returns its row: an
 * operator-provisioned client with no verified domain, no agent, no
 * first-party profile.
 */
const CLIENT = {
  id: 'client-uuid-1',
  clientId: 'notes-app',
  name: 'Notes',
  enabled: true,
  scopes: ['openid', 'email', 'profile', 'write:notes'],
  redirectUris: ['https://notes.example.com/callback'],
  audience: null as string[] | null,
  metadata: null as Record<string, unknown> | null,
  dynamicRegisteredAt: null as number | null,
  createdAt: 1_700_000_000_000,
  provisionedByOperator: true,
  verifiedDomain: null as string | null,
  isAgent: false,
  maxAgentMode: null as string | null,
  spawnAllowlist: [] as string[],
  firstPartyProfile: null as string | null,
  firstPartyPolicy: null as Record<string, unknown> | null,
  tokenEndpointAuthMethod: 'client_secret_basic',
  grantTypes: ['authorization_code', 'refresh_token'],
  developerId: null,
  signInPolicy: null as Record<string, unknown> | null,
};

type TestClient = typeof CLIENT;

/** What the endpoint's checks found for a request of `client`. */
function targetOf(client: Partial<TestClient> = {}) {
  return {
    realm: REALM,
    iss: ISS,
    client: { ...CLIENT, ...client },
    policy: { agentStepUpEnforced: true },
    dpopJkt: null as string | null,
    agentTask: null as AgentTaskRequest | null,
    bindingCode: null as string | null,
    agentName: null as string | null,
    clientEvent: {
      realmId: REALM.id,
      clientId: CLIENT.clientId,
      actor: 'client',
    },
  };
}

const TARGET = targetOf();

/** The display data `clientDisplay` computes for {@link CLIENT} and the request's redirect URI. */
const CLIENT_DISPLAY = {
  kind: 'unverified',
  redirect: { target: 'host', host: 'notes.example.com' },
  declaredName: 'Notes',
  newClient: false,
};

/** The request of a cancel or a consent answer, on the realm's host. */
const realmRequest = {
  realm: REALM,
  ip: '192.0.2.7',
  headers: { 'user-agent': 'Firefox' },
  log: { warn: vi.fn(), info: vi.fn(), debug: vi.fn(), error: vi.fn() },
} as unknown as FastifyRequest;

/** The transaction the code, the grant and the events commit in (#549). */
const TX = { tx: true };
const upsertGrant = vi.fn();
/** The agent types among the `client_id`s of a `spawn_allowlist` (#1687). */
const agentTypesAmong = vi.fn();
const agentTypes = (...ids: string[]) =>
  ids.map((clientId) => ({ clientId, name: `The ${clientId}` }));
/** The account a registered transaction names (#640): enabled, never disabled. */
const findUser = vi.fn();
/** Its session epoch (#642): never reset, unless a test says otherwise. */
const findEpoch = vi.fn();
const transaction = vi.fn<
  (cb: (tx: unknown) => Promise<unknown>, options?: unknown) => Promise<unknown>
>(async (cb) => cb(TX));
const fastify = {
  db: { transaction },
  // The default policies: a CIMD client of any HTTPS host.
  policyStore: testPolicyStore(),
  repositories: {
    // No registered protected resource (#1087): the client's list alone.
    protectedResources: { listForRequest: async () => [] },
    realmScopes: { listByRealm: async () => [] },
    // No audience mapper (#703): the consent shows the client's own audience.
    tokenMappers: { listForToken: async () => [] },
    oauthConsents: { upsertGrant },
    oauthClients: { agentTypesAmong },
    agentAvatars: { find: async () => undefined },
    users: { findById: findUser },
    userRequiredActions: { listForUser: async () => [] },
    userSessionEpochs: { find: findEpoch },
    // The realm's upstream providers (#639): none.
    realmUpstreamProviders: {
      listByRealm: async () => [],
      find: async () => undefined,
    },
  },
  log: { warn: vi.fn(), info: vi.fn(), debug: vi.fn(), error: vi.fn() },
} as unknown as FastifyInstance;
const request = {} as FastifyRequest;
const reply = {} as FastifyReply;
/** The engine's mail, which the consent's agent notice goes out through (#1688). */
const mailer = { sendUncounted: vi.fn() };

function finished(
  transaction: FinishedAuthorization['transaction']
): FinishedAuthorization {
  return {
    request: REQUEST,
    transaction,
    continuation: { secrets: ['s'.repeat(43)], expiresAt: 1_700_000_900_000 },
  };
}

beforeEach(() => {
  vi.clearAllMocks();
  checkAuthorizationRequest.mockResolvedValue({
    kind: 'checked',
    target: TARGET,
  });
  liveBrowserSession.mockResolvedValue(SESSION);
  continueInteraction.mockResolvedValue({
    id: NEXT_ID,
    expiresAt: 1_700_000_900_000,
  });
  readSessionSideRecord.mockResolvedValue({});
  mintAuthorizationCode.mockResolvedValue({ code: 'c0de' });
  findRootAgent.mockResolvedValue({ agent: null });
  lockRootAgent.mockResolvedValue(undefined);
  upsertGrant.mockResolvedValue({});
  findEpoch.mockResolvedValue(undefined);
  findUser.mockImplementation(async (realmId: string, id: string) => ({
    id,
    realmId,
    enabled: true,
    notValidBefore: null,
  }));
});

/** A consent step's subject for a client that is no agent and has no audience. */
const SUBJECT: ConsentStepSubject = {
  clientAudience: [],
  agent: false,
  ssoMaxLifespan: null,
};

describe('identifierPrefill', () => {
  it('pre-fills the identifier with the hint', () => {
    expect(identifierPrefill('alice@example.com')).toEqual({
      login_hint: 'alice@example.com',
    });
  });

  it('pre-fills nothing without a hint, or with one the screen must not show', () => {
    expect(identifierPrefill(undefined)).toEqual({});
    for (const hint of [
      '<b>alice</b>@example.com',
      ' alice@example.com',
      'alice‮@x.com',
    ]) {
      expect(identifierPrefill(hint), hint).toEqual({});
    }
  });
});

describe('consentStep', () => {
  it('lists the scopes, marks the dangerous ones, and lists the resources', () => {
    expect(
      consentStep(
        ['email', 'write:notes'],
        ['https://api.example.com/v1'],
        SUBJECT
      )
    ).toEqual({
      name: CONSENT_STEP,
      params: {
        scopes: [
          {
            scope: 'email',
            text: 'View your email address',
            sensitive: false,
            dangerous: false,
          },
          { scope: 'write:notes', sensitive: false, dangerous: true },
        ],
        resources: ['https://api.example.com/v1'],
        remember_default: true,
      },
      alternatives: [],
    });
  });

  it('shows a request that asks for no scope', () => {
    expect(consentStep([], [], SUBJECT)).toMatchObject({
      params: { scopes: [], resources: [] },
    });
  });

  it('carries QAuth’s own text for the scopes it defines, and none for any other (#629)', () => {
    // Without the realm's scope catalog, the one every realm starts with: a
    // scope QAuth does not define has no text, and the screen shows the scope
    // value. A scope named after an Object.prototype member is no defined
    // scope either.
    const step = consentStep(
      [
        'openid',
        'profile',
        'email',
        'offline_access',
        'read:notes',
        'constructor',
        'toString',
      ],
      [],
      SUBJECT
    ) as InteractionStep;
    expect(step.params['scopes']).toEqual([
      {
        scope: 'openid',
        text: 'Verify your identity',
        sensitive: false,
        dangerous: false,
      },
      {
        scope: 'profile',
        text: 'View your basic profile information',
        sensitive: false,
        dangerous: false,
      },
      {
        scope: 'email',
        text: 'View your email address',
        sensitive: false,
        dangerous: false,
      },
      {
        scope: 'offline_access',
        text: 'Keep you signed in when you are not using the app',
        sensitive: false,
        dangerous: false,
      },
      { scope: 'read:notes', sensitive: false, dangerous: false },
      { scope: 'constructor', sensitive: false, dangerous: false },
      { scope: 'toString', sensitive: false, dangerous: false },
    ]);
  });

  it('carries the realm’s scope catalog text and flag, a registered resource’s first (#702)', () => {
    const catalog = catalogOf([
      {
        scope: 'read:notes',
        text: { en: 'Read your notes', de: 'Ihre Notizen lesen' },
        sensitive: true,
        anyClient: true,
        clientIds: [],
        system: false,
      },
      {
        scope: 'email',
        text: { en: 'See the address you sign in with' },
        sensitive: false,
        anyClient: true,
        clientIds: [],
        system: true,
      },
      {
        scope: 'write:notes',
        text: { en: 'Change <b>your</b> notes' },
        sensitive: false,
        anyClient: true,
        clientIds: [],
        system: false,
      },
    ]);
    const step = consentStep(
      ['email', 'read:notes', 'write:notes', 'agent:readonly'],
      [],
      {
        ...SUBJECT,
        catalogScope: (scope) => catalogScopeDisplay(scope, catalog, ['de-AT']),
        resourceScope: (scope) =>
          scope === 'write:notes'
            ? { text: 'Edit notes at the API', sensitive: false }
            : undefined,
      }
    ) as InteractionStep;
    expect(step.params['scopes']).toEqual([
      // A system scope's text is the realm's.
      {
        scope: 'email',
        text: 'See the address you sign in with',
        sensitive: false,
        dangerous: false,
      },
      // In the interaction's language, and flagged as the realm flags it.
      {
        scope: 'read:notes',
        text: 'Ihre Notizen lesen',
        sensitive: true,
        dangerous: false,
      },
      // The registered resource's text comes first.
      {
        scope: 'write:notes',
        text: 'Edit notes at the API',
        sensitive: false,
        dangerous: true,
      },
      // A system scope the realm left alone keeps QAuth's text.
      {
        scope: 'agent:readonly',
        text: 'Read your data, without changing it',
        sensitive: false,
        dangerous: false,
      },
    ]);
  });

  it('names the client’s configured audience only when the request names no resource', () => {
    const audience = ['https://api.example.com/', 'urn:example:notes'];
    expect(
      consentStep(['email'], [], { ...SUBJECT, clientAudience: audience })
    ).toMatchObject({
      params: { resources: [], audience },
    });
    // The resources are the tokens' audience then: the client's is not shown.
    expect(
      (
        consentStep(['email'], ['https://api.example.com/v1'], {
          ...SUBJECT,
          clientAudience: audience,
        }) as InteractionStep
      ).params
    ).not.toHaveProperty('audience');
    // Tokens for the client itself (no audience, or only QAuth API ones): none shown.
    expect(
      (
        consentStep(['email'], [], {
          ...SUBJECT,
          clientAudience: [],
        }) as InteractionStep
      ).params
    ).not.toHaveProperty('audience');
  });

  it('carries any audience the token endpoint gives the token, short of markup (#629)', () => {
    // `/oauth/token` reads up to 20 entries of up to 256 characters each: the
    // step carries them all, spaces and quotes included.
    for (const clientAudience of [
      ['urn:example:a b'],
      ['https://api.example.com/"x"'],
      [
        `https://api.example.com/${'a'.repeat(256 - 'https://api.example.com/'.length)}`,
      ],
      Array.from({ length: 20 }, (_, i) => `https://api${i}.example.com/`),
    ]) {
      expect(
        (
          consentStep(['email'], [], {
            ...SUBJECT,
            clientAudience,
          }) as InteractionStep
        ).params['audience'],
        clientAudience.join(' ').slice(0, 80)
      ).toEqual(clientAudience);
    }
  });

  it('is invalid_target for an audience the step cannot carry', () => {
    for (const clientAudience of [
      ['https://api.example.com/<script>'],
      ['urn:example:\u202Eevil'],
      [' https://api.example.com/'],
      [`https://api.example.com/${'a'.repeat(256)}`],
      Array.from({ length: 21 }, (_, i) => `https://api${i}.example.com/`),
    ]) {
      expect(
        consentStep(['email'], [], { ...SUBJECT, clientAudience }),
        clientAudience.join(' ').slice(0, 80)
      ).toBe('invalid_target');
    }
  });

  describe('for an agent type that may start others (ADR-014 §11, #1687)', () => {
    const spawnAudience = ['lead', 'reviewer', 'tester'];
    const paramsOf = (
      resources: readonly string[],
      subject: Partial<ConsentStepSubject>
    ) =>
      (
        consentStep(['email'], resources, {
          ...SUBJECT,
          agent: true,
          ...subject,
        }) as InteractionStep
      ).params;

    it('shows it and them beside the resources, which stay the request’s', () => {
      expect(
        paramsOf(['https://api.example.com/v1'], {
          // The client's own audience gives the tokens nothing then.
          clientAudience: ['https://notes.example.com'],
          spawnAudience,
        })
      ).toMatchObject({
        resources: ['https://api.example.com/v1'],
        audience: spawnAudience,
      });
    });

    it('shows them after the client’s own audience, each value once', () => {
      expect(
        paramsOf([], {
          clientAudience: ['https://api.example.com', 'reviewer'],
          spawnAudience,
        })['audience']
      ).toEqual(['https://api.example.com', 'reviewer', 'lead', 'tester']);
    });

    it('is invalid_target for an aud of more than 20 values, the resources counted', () => {
      const resources = Array.from(
        { length: 16 },
        (_, i) => `https://api${i}.example.com/`
      );
      const subject = (length: number) => ({
        ...SUBJECT,
        agent: true,
        spawnAudience: Array.from({ length }, (_, i) => `type-${i}`),
      });
      expect(consentStep(['email'], resources, subject(4))).toMatchObject({
        params: { resources, audience: subject(4).spawnAudience },
      });
      expect(consentStep(['email'], resources, subject(5))).toBe(
        'invalid_target'
      );
      // Without one, the resources alone are bounded as before.
      expect(consentStep(['email'], resources, subject(0))).toMatchObject({
        params: { resources },
      });
    });
  });

  it('names an AI agent client as one, with the realm’s maximum lifespan when it sets one', () => {
    expect(
      (
        consentStep(['email'], [], {
          ...SUBJECT,
          agent: true,
        }) as InteractionStep
      ).params['agent']
    ).toEqual({});
    expect(
      (
        consentStep(['email'], [], {
          ...SUBJECT,
          agent: true,
          ssoMaxLifespan: 86_400,
        }) as InteractionStep
      ).params['agent']
    ).toEqual({ max_lifespan: 86_400 });
    // Any other client: no agent member, whatever the realm sets.
    expect(
      (
        consentStep(['email'], [], {
          ...SUBJECT,
          ssoMaxLifespan: 86_400,
        }) as InteractionStep
      ).params
    ).not.toHaveProperty('agent');
  });

  it('is invalid_scope for scopes the step cannot show', () => {
    expect(consentStep(['odd<scope'], [], SUBJECT)).toBe('invalid_scope');
    expect(consentStep(['s'.repeat(129)], [], SUBJECT)).toBe('invalid_scope');
    expect(
      consentStep(
        Array.from({ length: 65 }, (_, i) => `s${i}`),
        [],
        SUBJECT
      )
    ).toBe('invalid_scope');
  });

  it('is invalid_target for resources the step cannot show', () => {
    const resources = Array.from(
      { length: 17 },
      (_, i) => `https://api${i}.example.com/`
    );
    expect(consentStep(['email'], resources, SUBJECT)).toBe('invalid_target');
  });
});

describe('authorizationInteractionStart', () => {
  it('starts a sign-in at the identifier step, the hint as its prefill, with no transaction and nothing carried in', async () => {
    expect(
      await authorizationInteractionStart(
        fastify,
        { kind: 'sign_in' },
        { ...REQUEST, login_hint: 'alice@example.com' },
        TARGET as never,
        null
      )
    ).toEqual({
      step: { name: stepUrn('identifier'), params: {}, alternatives: [] },
      personal: { login_hint: 'alice@example.com' },
    });
  });

  describe('the switch to a registration (#1079)', () => {
    const REGISTERING = targetOf({
      hostedFlows: ['register'],
    } as Partial<TestClient>);

    function withSignUp(allowSignUp: boolean): FastifyInstance {
      return Object.assign(Object.create(fastify), {
        policyStore: testPolicyStore({}, { accounts: { allowSignUp } }),
      }) as FastifyInstance;
    }

    it('offers it beside the identifier while the realm and the client allow a registration', async () => {
      const start = await authorizationInteractionStart(
        withSignUp(true),
        { kind: 'sign_in' },
        REQUEST,
        REGISTERING as never,
        null
      );
      expect(start).toEqual({
        step: {
          name: stepUrn('identifier'),
          params: {},
          alternatives: [stepUrn('register')],
        },
        personal: {},
      });
    });

    it.each([
      ['the realm’s sign-up is off', false, REGISTERING, REQUEST, {}],
      ['the client names no register flow', true, TARGET, REQUEST, {}],
      [
        'the request has a max_age',
        true,
        REGISTERING,
        { ...REQUEST, max_age: 300 },
        {},
      ],
      [
        'the request has prompt=login',
        true,
        REGISTERING,
        { ...REQUEST, prompt: 'login' },
        {},
      ],
      [
        'the sign-in links an upstream account (#670)',
        true,
        REGISTERING,
        REQUEST,
        { linking: true },
      ],
    ])(
      'does not offer it when %s',
      async (_, allowSignUp, target, query, options) => {
        const start = await authorizationInteractionStart(
          withSignUp(allowSignUp),
          { kind: 'sign_in' },
          query as InteractionRequest,
          target as never,
          null,
          options
        );
        expect(start).toMatchObject({
          step: { name: stepUrn('identifier'), alternatives: [] },
        });
      }
    );
  });

  it('starts a sign-in asked for again over the session the browser holds, and records it as carried in (#964)', async () => {
    // `max_age`, `prompt=login` or a dangerous scope: the person signs in
    // again, as anyone, so the session is no subject of the transaction.
    expect(
      await authorizationInteractionStart(
        fastify,
        { kind: 'sign_in' },
        REQUEST,
        TARGET as never,
        SESSION as never
      )
    ).toEqual({
      step: { name: stepUrn('identifier'), params: {}, alternatives: [] },
      personal: {},
      carriedSession: { userId: 'user-1', sid: 'sid-1' },
    });
  });

  describe('the account a sign-in asked for again pre-selects (#619)', () => {
    it('pre-fills the identifier the carried session signed in with, from its side record', async () => {
      readSessionSideRecord.mockResolvedValue({
        identifier: 'alice@example.com',
      });
      const start = await authorizationInteractionStart(
        fastify,
        { kind: 'sign_in' },
        { ...REQUEST, prompt: 'login' } as InteractionRequest,
        TARGET as never,
        SESSION as never
      );
      expect(start).toMatchObject({
        personal: { login_hint: 'alice@example.com' },
        carriedSession: { userId: 'user-1', sid: 'sid-1' },
      });
      expect(readSessionSideRecord).toHaveBeenCalledWith(fastify, SESSION);
    });

    it('pre-fills nothing when the side record cannot be read, and warns without the identifier', async () => {
      const failure = new Error('redis down');
      readSessionSideRecord.mockRejectedValueOnce(failure);
      const warn = vi.mocked(fastify.log.warn);

      const start = await authorizationInteractionStart(
        fastify,
        { kind: 'sign_in' },
        { ...REQUEST, prompt: 'login' } as InteractionRequest,
        TARGET as never,
        SESSION as never
      );

      // The sign-in still starts: no prefill, the session still carried in.
      expect(start).toMatchObject({
        personal: {},
        carriedSession: { userId: 'user-1', sid: 'sid-1' },
      });
      expect(warn).toHaveBeenCalledOnce();
      expect(warn.mock.calls[0]).toEqual([
        { err: failure, realmId: SESSION.realmId },
        expect.any(String),
      ]);
      expect(JSON.stringify(warn.mock.calls[0])).not.toContain('@');
    });

    it('pre-fills the request’s own login_hint instead, and reads no side record', async () => {
      readSessionSideRecord.mockResolvedValue({
        identifier: 'alice@example.com',
      });
      const start = await authorizationInteractionStart(
        fastify,
        { kind: 'sign_in' },
        { ...REQUEST, login_hint: 'bob@example.com' } as InteractionRequest,
        TARGET as never,
        SESSION as never
      );
      expect(start).toMatchObject({
        personal: { login_hint: 'bob@example.com' },
      });
      expect(readSessionSideRecord).not.toHaveBeenCalled();
    });

    it('pre-fills nothing when the step’s personal data cannot hold the identifier', async () => {
      readSessionSideRecord.mockResolvedValue({
        identifier: ' <b>not a display value',
      });
      const start = await authorizationInteractionStart(
        fastify,
        { kind: 'sign_in' },
        REQUEST,
        TARGET as never,
        SESSION as never
      );
      expect(start).toMatchObject({ personal: {} });
    });

    it.each([
      ['a browser that is not signed in', REQUEST, null, {}],
      [
        'a sign-in to link an upstream account (#670)',
        REQUEST,
        SESSION,
        { linking: true },
      ],
      [
        'a request that asks for a set-up (#1108)',
        { ...REQUEST, qauth_action: 'setup_passkey' },
        SESSION,
        {},
      ],
      [
        'the account chooser (#658)',
        { ...REQUEST, prompt: 'select_account' },
        SESSION,
        {},
      ],
    ])('pre-fills nothing for %s', async (_, query, session, options) => {
      readSessionSideRecord.mockResolvedValue({
        identifier: 'alice@example.com',
      });
      const start = await authorizationInteractionStart(
        fastify,
        { kind: 'sign_in' },
        query as InteractionRequest,
        TARGET as never,
        session as never,
        options
      );
      expect(start).toMatchObject({ personal: {} });
      expect(readSessionSideRecord).not.toHaveBeenCalled();
    });
  });

  describe('the first step of the interaction a user switch starts (#619)', () => {
    const REPLY = {} as FastifyReply;

    it('is the identifier step the endpoint starts the request with, with no prefill and no session', async () => {
      const start = await switchedSignInStep(
        fastify,
        realmRequest,
        REPLY,
        { ...REQUEST, login_hint: 'alice@example.com' } as InteractionRequest,
        undefined
      );
      expect(start).toEqual({
        step: { name: stepUrn('identifier'), params: {}, alternatives: [] },
      });
      expect(checkAuthorizationRequest).toHaveBeenCalledWith(
        fastify,
        realmRequest,
        {
          ...REQUEST,
          login_hint: 'alice@example.com',
        }
      );
      expect(readSessionSideRecord).not.toHaveBeenCalled();
    });

    it('still starts the sign-in for a request the checks now refuse, for the client they resolved', async () => {
      checkAuthorizationRequest.mockResolvedValueOnce({
        kind: 'refused',
        client: CLIENT,
        params: { error: 'invalid_request' },
      });
      const start = await switchedSignInStep(
        fastify,
        realmRequest,
        REPLY,
        REQUEST,
        undefined
      );
      expect(start).toMatchObject({ step: { name: stepUrn('identifier') } });
    });

    it('is the engine’s first round, as at the endpoint, while passkey sign-in is on (#651)', async () => {
      const first = {
        step: {
          name: stepUrn('webauthn_get'),
          params: {},
          alternatives: [stepUrn('identifier')],
        },
        personal: {},
        signInTransaction: { v: 1 },
      };
      const passkeyFirst = vi.fn(async () => first as never);
      const held = {
        ...REQUEST,
        login_hint: 'alice@example.com',
      } as InteractionRequest;
      const start = await switchedSignInStep(
        fastify,
        realmRequest,
        REPLY,
        held,
        passkeyFirst
      );
      expect(start).toBe(first);
      // The switch pre-fills nothing, whatever the request's `login_hint`.
      expect(passkeyFirst).toHaveBeenCalledWith(
        realmRequest,
        REPLY,
        expect.anything(),
        held,
        false
      );
    });

    it('is the identifier step when that round offers none', async () => {
      const start = await switchedSignInStep(
        fastify,
        realmRequest,
        REPLY,
        REQUEST,
        async () => null
      );
      expect(start).toMatchObject({ step: { name: stepUrn('identifier') } });
    });

    it('fails, changing nothing, when the client no longer qualifies', async () => {
      checkAuthorizationRequest.mockRejectedValueOnce(
        new InvalidRequestError('gone')
      );
      await expect(
        switchedSignInStep(fastify, realmRequest, REPLY, REQUEST, undefined)
      ).rejects.toBeInstanceOf(InvalidRequestError);
    });
  });

  it('starts a consent for the session: its user, sid and authentication time, carried in (#964)', async () => {
    const start = await authorizationInteractionStart(
      fastify,
      { kind: 'consent', scopes: ['email'], resources: [], agent: null },
      REQUEST,
      TARGET as never,
      SESSION as never
    );
    expect(start).toMatchObject({
      step: { name: CONSENT_STEP },
      personal: {},
      transaction: {
        userId: 'user-1',
        sid: 'sid-1',
        authTime: SESSION.authTime,
        amr: [],
      },
      carriedSession: { userId: 'user-1', sid: 'sid-1' },
    });
  });

  it('starts a consent with the client’s display data, from its row and the request’s redirect URI (#593)', async () => {
    const start = await authorizationInteractionStart(
      fastify,
      { kind: 'consent', scopes: ['email'], resources: [], agent: null },
      REQUEST,
      TARGET as never,
      SESSION as never
    );
    expect(start).toMatchObject({ client: CLIENT_DISPLAY });
  });

  it('starts a consent with the identifier the user signed in with, from the session’s side record (#230)', async () => {
    readSessionSideRecord.mockResolvedValue({
      identifier: 'alice@example.com',
      csrfToken: 'x',
    });
    const start = await authorizationInteractionStart(
      fastify,
      { kind: 'consent', scopes: ['email'], resources: [], agent: null },
      REQUEST,
      TARGET as never,
      SESSION as never
    );
    expect(readSessionSideRecord).toHaveBeenCalledWith(fastify, SESSION);
    // The identifier only: nothing else of the side record.
    expect(start).toMatchObject({
      personal: { identifier: 'alice@example.com' },
    });
    expect((start as { personal: unknown }).personal).toEqual({
      identifier: 'alice@example.com',
    });
    // Personal data, never in the step's params.
    expect(JSON.stringify((start as { step: unknown }).step)).not.toContain(
      'alice'
    );
  });

  it('starts a consent with no personal data when the side record holds no identifier, or one the step cannot show', async () => {
    for (const side of [
      {},
      { identifier: '<b>alice</b>@example.com' },
      { identifier: ' alice@example.com' },
      { identifier: 'alice\u202e@x.com' },
    ]) {
      readSessionSideRecord.mockResolvedValue(side);
      const start = await authorizationInteractionStart(
        fastify,
        { kind: 'consent', scopes: ['email'], resources: [], agent: null },
        REQUEST,
        TARGET as never,
        SESSION as never
      );
      expect(
        (start as { personal: unknown }).personal,
        JSON.stringify(side)
      ).toEqual({});
    }
  });

  it('refuses a consent whose redirect URI the step cannot show, as the consent page refuses to render', async () => {
    // Only a client registered before #593 can hold such a URI: an unverified
    // client's screen has nothing else the person can check.
    await expect(
      authorizationInteractionStart(
        fastify,
        { kind: 'consent', scopes: ['email'], resources: [], agent: null },
        {
          ...REQUEST,
          redirect_uri: 'https://under_score.example.com/callback',
        },
        TARGET as never,
        SESSION as never
      )
    ).rejects.toBeInstanceOf(InvalidRequestError);
  });

  it.each<[string, string[], string[], string[]]>([
    [
      'the resources of the request',
      ['https://api.example.com/v1'],
      ['https://api.example.com/v1'],
      ['notes-app', 'reviewer'],
    ],
    [
      'the client’s own audience',
      [],
      [],
      ['https://own.example.com', 'notes-app', 'reviewer'],
    ],
  ])(
    'shows an agent type and those it may start beside %s, as the code grant adds them (#1687)',
    async (_case, resources, shownResources, audience) => {
      env.AUTHORITY_TREE_ENABLED = true;
      try {
        agentTypesAmong.mockResolvedValue(agentTypes('reviewer'));
        expect(
          await authorizationInteractionStart(
            fastify,
            { kind: 'consent', scopes: ['email'], resources, agent: null },
            REQUEST,
            targetOf({
              audience: ['https://own.example.com'],
              isAgent: true,
              maxAgentMode: 'readonly',
              spawnAllowlist: ['reviewer', 'gone'],
            }) as never,
            SESSION as never
          )
        ).toMatchObject({
          step: {
            params: {
              resources: shownResources,
              audience,
              agent: {
                tree: {
                  agents: [{ client_id: 'reviewer', name: 'The reviewer' }],
                  continues: false,
                  rights: [],
                },
              },
            },
          },
        });
        expect(agentTypesAmong).toHaveBeenCalledWith(REALM.id, [
          'reviewer',
          'gone',
        ]);
      } finally {
        env.AUTHORITY_TREE_ENABLED = false;
      }
    }
  );

  describe('the tree of an agent’s approval (#1714)', () => {
    const AGENT = { isAgent: true, maxAgentMode: 'readonly' };
    const DAY = 86_400;
    /** The `agent` of the step for `client`, in a realm that ends its families after `ssoMaxLifespan`. */
    const shownAgent = async (
      session: object,
      ssoMaxLifespan: number | null,
      client: Partial<TestClient> = AGENT
    ) => {
      const start = await authorizationInteractionStart(
        fastify,
        { kind: 'consent', scopes: ['email'], resources: [], agent: null },
        REQUEST,
        {
          ...targetOf(client),
          realm: { ...REALM, ssoMaxLifespan },
          bindingCode: 'K7PX29QD',
        } as never,
        session as never
      );
      if ('error' in start) throw new Error(start.error.error);
      return start.step.params['agent'] as
        | { max_lifespan?: number; tree?: { ends_at?: string } }
        | undefined;
    };

    beforeEach(() => {
      vi.useFakeTimers({ toFake: ['Date'], now: Date.UTC(2027, 0, 1) });
      env.AUTHORITY_TREE_ENABLED = true;
    });
    afterEach(() => {
      vi.useRealTimers();
      env.AUTHORITY_TREE_ENABLED = false;
    });

    it('has the binding code, and when the refresh family will end', async () => {
      const ending = (expiresAt: number) => ({ ...SESSION, expiresAt });
      // The session that gives it ends before the realm's limit from now does.
      expect(
        await shownAgent(ending(Date.UTC(2027, 0, 20)), 30 * DAY)
      ).toMatchObject({
        max_lifespan: 30 * DAY,
        tree: {
          binding_code: 'K7PX29QD',
          ends_at: '2027-01-20T00:00:00.000Z',
        },
      });
      // And after it, where the realm shortened the limit since the sign-in.
      expect(
        await shownAgent(ending(Date.UTC(2027, 0, 20)), DAY)
      ).toMatchObject({ tree: { ends_at: '2027-01-02T00:00:00.000Z' } });
      // Nobody who just registered has a session.
      expect(
        await shownAgent(
          {
            registered: true,
            realmId: REALM.id,
            userId: 'user-1',
            finishedBy: 'registration',
          },
          DAY
        )
      ).toMatchObject({ tree: { ends_at: '2027-01-02T00:00:00.000Z' } });
    });

    it('has no end in a realm that sets no limit', async () => {
      const agent = await shownAgent(SESSION, null);
      expect(agent?.tree).toBeDefined();
      expect(agent?.tree).not.toHaveProperty('ends_at');
    });

    it('stands beside every place its tokens work, the agent itself among them where only a token mapper names one (#1887)', async () => {
      const mapped = 'https://reports.example.com/';
      const withMapper = {
        ...fastify,
        repositories: {
          ...fastify.repositories,
          tokenMappers: {
            listForToken: async () => [
              { id: 'm-1', definition: { type: 'audience', resource: mapped } },
            ],
          },
          protectedResources: {
            listForRequest: async () => [
              {
                resource: mapped,
                scopes: [],
                anyClient: true,
                clientIds: [],
                accessTokenSigningAlg: null,
                status: 'approved',
              },
            ],
          },
        },
      } as unknown as FastifyInstance;
      const audienceOf = async (
        client: Partial<TestClient>,
        resources: string[] = []
      ) => {
        const start = await authorizationInteractionStart(
          withMapper,
          { kind: 'consent', scopes: ['email'], resources, agent: null },
          REQUEST,
          targetOf(client) as never,
          SESSION as never
        );
        if ('error' in start) throw new Error(start.error.error);
        return start.step.params['audience'];
      };

      expect(await audienceOf(AGENT)).toEqual(['notes-app', mapped]);
      const own = 'https://own.example.com';
      expect(await audienceOf({ ...AGENT, audience: [own] })).toEqual([
        own,
        mapped,
      ]);
      // A request that names a resource gets no mapped one.
      expect(await audienceOf(AGENT, [own])).toBeUndefined();
      // Whose approval starts no tree sees the step as it was.
      expect(await audienceOf({})).toEqual([mapped]);
      env.AUTHORITY_TREE_ENABLED = false;
      expect(await audienceOf(AGENT)).toEqual([mapped]);
    });

    it('is not shown for a client that is no agent, nor while the Authority Tree is off', async () => {
      expect(await shownAgent(SESSION, null, {})).toBeUndefined();
      env.AUTHORITY_TREE_ENABLED = false;
      expect(await shownAgent(SESSION, null)).toEqual({});
    });
  });

  describe('unshowableTree (#1714)', () => {
    const AGENT = { isAgent: true, maxAgentMode: 'readonly' };
    /** A client whose own audience no consent step can show. */
    const UNSHOWABLE = { audience: ['https://api.example.com/<x>'] };
    const refusalFor = (client: Partial<TestClient>) =>
      unshowableTree(fastify, realmRequest, targetOf(client) as never, REQUEST);

    beforeEach(() => {
      env.AUTHORITY_TREE_ENABLED = true;
    });
    afterEach(() => {
      env.AUTHORITY_TREE_ENABLED = false;
    });

    it('refuses a tree the step cannot show whole, and records it for the client', async () => {
      requestedGrant.mockResolvedValue({ scopes: ['email'], resources: [] });
      expect(await refusalFor({ ...AGENT, ...UNSHOWABLE })).toEqual({
        error: 'invalid_target',
        error_description: "the client's audience cannot be shown for consent",
        state: REQUEST.state,
        iss: ISS,
      });
      expect(emitUserEvent.mock.calls).toEqual([
        [
          realmRequest,
          'urn:qauth:event:authorization.failed:v1-rc.0',
          { error: 'invalid_target', reason: 'consent_step_unshowable' },
          TARGET.clientEvent,
        ],
      ]);
    });

    it('refuses nothing of a tree the step can show, of another client, or while the tree is off', async () => {
      requestedGrant.mockResolvedValue({ scopes: ['email'], resources: [] });
      expect(await refusalFor(AGENT)).toBeNull();
      expect(await refusalFor(UNSHOWABLE)).toBeNull();
      env.AUTHORITY_TREE_ENABLED = false;
      expect(await refusalFor({ ...AGENT, ...UNSHOWABLE })).toBeNull();
      expect(emitUserEvent).not.toHaveBeenCalled();
    });
  });

  it('answers the error, with state and iss, for a consent the step cannot show', async () => {
    expect(
      await authorizationInteractionStart(
        fastify,
        { kind: 'consent', scopes: ['odd<scope'], resources: [], agent: null },
        REQUEST,
        TARGET as never,
        SESSION as never
      )
    ).toEqual({
      error: expect.objectContaining({
        error: 'invalid_scope',
        state: REQUEST.state,
        iss: ISS,
      }),
    });
  });

  it('answers invalid_target for a client audience the step cannot carry', async () => {
    expect(
      await authorizationInteractionStart(
        fastify,
        { kind: 'consent', scopes: ['email'], resources: [], agent: null },
        REQUEST,
        targetOf({ audience: ['https://api.example.com/<x>'] }) as never,
        SESSION as never
      )
    ).toEqual({
      error: expect.objectContaining({
        error: 'invalid_target',
        state: REQUEST.state,
        iss: ISS,
      }),
    });
  });

  it('shows the audience the token gets: no QAuth API audience, which a user token gets only when named (#509)', async () => {
    const startFor = (audience: string[]) =>
      authorizationInteractionStart(
        fastify,
        { kind: 'consent', scopes: ['email'], resources: [], agent: null },
        REQUEST,
        targetOf({ audience }) as never,
        SESSION as never
      ) as Promise<{ step: InteractionStep }>;
    const mixed = await startFor([
      'urn:qauth:aud:account:v1-rc.1',
      'https://api.example.com/',
    ]);
    expect(mixed.step.params['audience']).toEqual(['https://api.example.com/']);
    // Only QAuth API audiences: the token's `aud` is the client id, and none is shown.
    const reserved = await startFor(['urn:qauth:aud:account:v1-rc.1']);
    expect(reserved.step.params).not.toHaveProperty('audience');
  });

  it('names an agent client as one, with the realm’s maximum lifespan', async () => {
    const start = await authorizationInteractionStart(
      fastify,
      { kind: 'consent', scopes: ['email'], resources: [], agent: null },
      REQUEST,
      {
        ...targetOf({ isAgent: true, maxAgentMode: 'readonly' }),
        realm: { ...REALM, ssoMaxLifespan: 3600 },
      } as never,
      SESSION as never
    );
    expect(start).toMatchObject({
      step: { params: { agent: { max_lifespan: 3600 } } },
    });
  });
});

/**
 * ADR-019 Decision 6, #629 acceptance: "The step data never contains HTML or a
 * client-supplied URL". Everything a client supplied about itself is in its
 * row: its declared name and its metadata (registration, CIMD document). The
 * one URL of a client's is the client id URL the server fetched a CIMD
 * client's document from, on a host the realm's allowlist does not hold (#917).
 */
describe('the consent step’s data, for a hostile client (#629)', () => {
  /** Client-supplied URLs a metadata document or a registration can carry. */
  const CLIENT_URLS = {
    logo_uri: 'https://cdn.evil.example/logo.png',
    client_uri: 'https://evil.example/home',
    policy_uri: 'https://evil.example/policy',
    tos_uri: 'https://evil.example/tos',
    jwks_uri: 'https://evil.example/jwks.json',
    logoUri: 'https://cdn.evil.example/logo2.png',
    clientUri: 'https://evil.example/home2',
  };

  const HOSTILE_NAME =
    '<script>alert(1)</script><img src=x onerror=alert(2)>\u202eNotes\u2066 \u200b';

  const CIMD_URL = 'https://notes.example.com/oauth/client-metadata.json?v=2';
  /** With a fragment, which client resolution refuses: nothing of it may show. */
  const CIMD_ID = `${CIMD_URL}#frag`;

  const HOSTILE_CLIENTS: readonly (readonly [string, Partial<TestClient>])[] = [
    [
      'an operator-provisioned client',
      { name: HOSTILE_NAME, metadata: { ...CLIENT_URLS } },
    ],
    [
      'a CIMD client',
      {
        clientId: CIMD_ID,
        name: HOSTILE_NAME,
        provisionedByOperator: false,
        metadata: {
          registrationType: 'cimd',
          client_id_metadata_url: CIMD_ID,
          ...CLIENT_URLS,
        },
      },
    ],
    [
      'a dynamically registered client in its badge window',
      {
        clientId: '01890f4e-7a3b-7c1d-8e2f-000000000001',
        name: '<a href="https://evil.example/">Notes</a>',
        provisionedByOperator: false,
        dynamicRegisteredAt: Date.now() - 60_000,
        metadata: { registrationType: 'dynamic', ...CLIENT_URLS },
      },
    ],
    [
      'an agent client with an audience',
      {
        name: HOSTILE_NAME,
        isAgent: true,
        maxAgentMode: 'readonly',
        audience: ['https://api.example.com/'],
        metadata: { ...CLIENT_URLS },
      },
    ],
  ];

  const validateInteraction =
    componentValidator(INTERACTION_OPENAPI).schema('Interaction');

  /** The step read as the Interaction API builds it (`stepRead`), and the personal read. */
  async function startOf(
    client: Partial<TestClient>,
    query: Partial<InteractionRequest>,
    resources: readonly string[],
    server: FastifyInstance = fastify
  ) {
    readSessionSideRecord.mockResolvedValue({
      identifier: 'alice@example.com',
    });
    const start = await authorizationInteractionStart(
      server,
      {
        kind: 'consent',
        scopes: ['openid', 'email', 'write:notes'],
        resources: [...resources],
        agent: null,
      },
      { ...REQUEST, ...query },
      targetOf(client) as never,
      SESSION as never
    );
    if ('error' in start) throw new Error(`refused: ${start.error.error}`);
    const read = {
      ...interactionStepView(start.step),
      csrf: 'c'.repeat(43),
      ...(start.client === undefined ? {} : { client: start.client }),
      brand: { font: 'system', darkMode: 'enabled' },
      expiresAt: new Date(1_700_000_900_000).toISOString(),
    };
    return { read, personal: start.personal };
  }

  /** Every string in `value`, at any depth. */
  function stringsOf(value: unknown): string[] {
    if (typeof value === 'string') return [value];
    if (Array.isArray(value)) return value.flatMap(stringsOf);
    if (value !== null && typeof value === 'object') {
      return [
        ...Object.keys(value),
        ...Object.values(value).flatMap(stringsOf),
      ];
    }
    return [];
  }

  for (const [label, client] of HOSTILE_CLIENTS) {
    for (const [where, redirectUri] of [
      [
        'a web redirect',
        'https://notes.example.com/callback?from=https%3A%2F%2Fevil.example',
      ],
      ['a loopback redirect', 'http://127.0.0.1:53124/callback'],
      ['an app scheme', 'com.example.notes:/oauth/callback'],
    ] as const) {
      it(`carries no markup and no client URL: ${label}, ${where}`, async () => {
        const resources =
          client.audience === undefined ? ['https://api.example.com/v1'] : [];
        const { read, personal } = await startOf(
          client,
          { redirect_uri: redirectUri },
          resources
        );
        const whole = JSON.stringify({ read, personal });

        expect(
          validateInteraction(read),
          describeErrors(validateInteraction)
        ).toBe(true);
        expect(whole).not.toMatch(/[<>]/);
        expect(whole).not.toMatch(/[\u200b\u202a-\u202e\u2066-\u2069]/);
        for (const url of Object.values(CLIENT_URLS))
          expect(whole).not.toContain(url);

        // The declared name is the one member a client writes: plain text,
        // which the contract marks as declared and a screen never links. A
        // CIMD client's is also its client id URL. Any other member holds
        // nothing the client supplied.
        const { declaredName, clientIdUrl, ...verified } = read.client ?? {};
        expect(clientIdUrl).toBe(
          client.clientId === CIMD_ID ? CIMD_URL : undefined
        );
        const rest = { read: { ...read, client: verified }, personal };
        const restJson = JSON.stringify(rest);
        // Nothing else of the client's own URLs: a CIMD client id beyond its
        // host, the redirect URI beyond its host, port or scheme.
        expect(restJson).not.toContain('client-metadata.json');
        expect(restJson).not.toContain('frag');
        expect(restJson).not.toContain('callback');
        expect(restJson).not.toContain('53124');
        expect(restJson).not.toContain('evil.example');
        expect(
          typeof declaredName === 'string' ? declaredName : ''
        ).not.toMatch(/[<>]/);

        // The only URL-shaped values: the request's own resources, which the
        // step names as where the tokens may be used, and the client's
        // configured audience an operator set.
        const urls = stringsOf(rest).filter((value) => value.includes('://'));
        expect(urls.sort()).toEqual(
          [...resources, ...(client.audience ?? [])].sort()
        );
        // Where the code goes, as a host, "this device" or a scheme only.
        expect(read.client).toHaveProperty('redirect');
      });
    }
  }

  it('carries a declared name that looks like a URL as declared text only, with its markup removed', async () => {
    // #593: a declared name is stripped of markup, controls and format
    // characters, never of the characters a URL is made of. It reaches the
    // screen as text under the verified data, marked as declared; no other
    // member of the step carries anything of it.
    const { read } = await startOf(
      {
        name: '<a href="https://evil.example/login">https://evil.example/login</a>',
      },
      {},
      []
    );
    expect(read.client?.declaredName).toBe(
      'a href="https://evil.example/login"https://evil.example/login/a'
    );
    const verified = Object.entries(read.client ?? {}).filter(
      ([key]) => key !== 'declaredName'
    );
    expect(JSON.stringify({ ...read, client: verified })).not.toContain(
      'evil.example'
    );
  });

  it('shows a CIMD client by the host of its client id URL, and nothing else of it, when the realm’s allowlist holds the host', async () => {
    const server = Object.assign(Object.create(fastify), {
      policyStore: testPolicyStore(
        {},
        {
          registration: {
            cimd: {
              enabled: true,
              trustPolicy: 'allowlist',
              trustedDomains: ['notes.example.com'],
              deniedDomains: [],
            },
          },
        }
      ),
    }) as FastifyInstance;
    const { read } = await startOf(
      defined(HOSTILE_CLIENTS[1])[1],
      {},
      [],
      server
    );
    expect(read.client).toMatchObject({
      kind: 'cimd',
      verifiedDomain: {
        host: 'notes.example.com',
        registrableDomain: 'example.com',
      },
    });
    expect(read.client).not.toHaveProperty('clientIdUrl');
    expect(JSON.stringify(read)).not.toContain('client-metadata.json');
  });

  it('shows the whole client id URL beside the host in a realm that takes any host (#917)', async () => {
    const { read } = await startOf(defined(HOSTILE_CLIENTS[1])[1], {}, []);
    expect(read.client).toMatchObject({
      kind: 'cimd',
      verifiedDomain: {
        host: 'notes.example.com',
        registrableDomain: 'example.com',
      },
      clientIdUrl: CIMD_URL,
    });
  });

  it('shows the redirect as a host, "this device" or an app scheme', async () => {
    const targets = [];
    for (const redirectUri of [
      'https://notes.example.com/callback?x=1',
      'http://127.0.0.1:53124/callback',
      'http://[::1]:8080/cb',
      'com.example.notes:/oauth/callback',
    ]) {
      targets.push(
        (await startOf({}, { redirect_uri: redirectUri }, [])).read.client
          ?.redirect
      );
    }
    expect(targets).toEqual([
      { target: 'host', host: 'notes.example.com' },
      { target: 'this_device' },
      { target: 'this_device' },
      { target: 'app', scheme: 'com.example.notes' },
    ]);
  });

  it('marks a CIMD client the realm stored a short while ago as new, and an older one not (#1870)', async () => {
    const cimd = defined(HOSTILE_CLIENTS[1])[1];
    const fresh = await startOf(
      { ...cimd, createdAt: Date.now() - 60_000 },
      {},
      []
    );
    expect(fresh.read.client).toMatchObject({ kind: 'cimd', newClient: true });
    const old = await startOf(cimd, {}, []);
    expect(old.read.client).toMatchObject({ kind: 'cimd', newClient: false });
  });

  it('marks a dynamically registered client in its badge window as new', async () => {
    const { read } = await startOf(defined(HOSTILE_CLIENTS[2])[1], {}, []);
    expect(read.client).toMatchObject({ kind: 'unverified', newClient: true });
  });
});

describe('finishAuthorization', () => {
  it('decides the request again for the live session the interaction holds, and redirects with the code', async () => {
    decideAuthorization.mockResolvedValue({
      kind: 'code',
      location:
        'https://notes.example.com/callback?code=c0de&state=af0ifjsldkj&iss=x',
    });

    const location = await finishAuthorization(
      fastify,
      request,
      reply,
      finished({
        userId: 'user-1',
        sid: 'sid-1',
        authTime: SESSION.authTime,
        amr: ['pwd'],
      })
    );

    expect(location).toBe(
      'https://notes.example.com/callback?code=c0de&state=af0ifjsldkj&iss=x'
    );
    // The request as the record holds it, checked as the endpoint checks it.
    expect(checkAuthorizationRequest).toHaveBeenCalledWith(
      fastify,
      request,
      REQUEST
    );
    expect(liveBrowserSession).toHaveBeenCalledWith(
      fastify,
      REALM.id,
      'sid-1',
      'user-1'
    );
    expect(decideAuthorization).toHaveBeenCalledWith(
      fastify,
      request,
      TARGET,
      REQUEST,
      SESSION
    );
    expect(continueInteraction).not.toHaveBeenCalled();
  });

  it('decides a request whose account was chosen (#657) for that session, as one with no prompt', async () => {
    decideAuthorization.mockResolvedValue({
      kind: 'code',
      location: 'https://notes.example.com/cb',
    });
    const chosen = {
      userId: 'user-1',
      sid: 'sid-1',
      authTime: SESSION.authTime,
      amr: [],
    };

    await finishAuthorization(fastify, request, reply, {
      ...finished(chosen),
      request: { ...REQUEST, prompt: 'select_account' } as InteractionRequest,
    });

    // A next interaction of the request (a consent, a sign-in asked for
    // again) is not the chooser's.
    expect(checkAuthorizationRequest).toHaveBeenCalledWith(
      fastify,
      request,
      REQUEST
    );
    expect(liveBrowserSession).toHaveBeenCalledWith(
      fastify,
      REALM.id,
      'sid-1',
      'user-1'
    );
    expect(decideAuthorization).toHaveBeenCalledWith(
      fastify,
      request,
      TARGET,
      REQUEST,
      SESSION
    );
  });

  it('drops prompt=select_account and nothing else (#657)', () => {
    expect(
      withoutSelectAccountPrompt({
        ...REQUEST,
        prompt: 'select_account',
      } as InteractionRequest)
    ).toEqual(REQUEST);
    for (const prompt of ['login', 'consent', 'create', 'none'] as const) {
      const held = { ...REQUEST, prompt } as InteractionRequest;
      expect(withoutSelectAccountPrompt(held)).toBe(held);
    }
  });

  it('decides with no session when nobody signed in, or the session is no longer live', async () => {
    decideAuthorization.mockResolvedValue({ kind: 'sign_in' });
    liveBrowserSession.mockResolvedValue(null);
    for (const transaction of [
      { amr: [] },
      { userId: 'user-1', sid: 'sid-1', amr: ['pwd'] },
    ]) {
      decideAuthorization.mockClear();
      await finishAuthorization(fastify, request, reply, finished(transaction));
      expect(decideAuthorization).toHaveBeenCalledWith(
        fastify,
        request,
        TARGET,
        REQUEST,
        null
      );
    }
  });

  it('gives no code when another account than the hinted one signed in', async () => {
    const held = { ...REQUEST, hinted_sub: 'user-alice' } as InteractionRequest;
    const bob = {
      ...finished({ userId: 'user-1', sid: 'sid-1', amr: ['pwd'] }),
      request: held,
    };

    const location = new URL(
      await finishAuthorization(fastify, request, reply, bob)
    );

    expect(`${location.origin}${location.pathname}`).toBe(REQUEST.redirect_uri);
    expect(location.searchParams.get('error')).toBe('login_required');
    expect(location.searchParams.get('state')).toBe(REQUEST.state);
    expect(location.searchParams.get('code')).toBeNull();
    expect(decideAuthorization).not.toHaveBeenCalled();
    expect(emitUserEvent).toHaveBeenCalledWith(
      request,
      'urn:qauth:event:step_up.required:v1-rc.0',
      { reason: 'id_token_hint_other_account', error: 'login_required' },
      {
        realmId: REALM.id,
        userId: 'user-1',
        clientId: 'notes-app',
        actor: 'user',
      }
    );
  });

  it('goes on for the hinted account', async () => {
    const held = { ...REQUEST, hinted_sub: 'user-1' } as InteractionRequest;
    await finishAuthorization(fastify, request, reply, {
      ...finished({ userId: 'user-1', sid: 'sid-1', amr: ['pwd'] }),
      request: held,
    });

    expect(decideAuthorization).toHaveBeenCalledOnce();
  });

  it('redirects to the client with the error, its state and iss', async () => {
    decideAuthorization.mockResolvedValue({
      kind: 'error',
      params: { error: 'invalid_scope', state: REQUEST.state, iss: ISS },
    });

    const location = new URL(
      await finishAuthorization(fastify, request, reply, finished({ amr: [] }))
    );

    expect(`${location.origin}${location.pathname}`).toBe(REQUEST.redirect_uri);
    expect(location.searchParams.get('error')).toBe('invalid_scope');
    expect(location.searchParams.get('state')).toBe(REQUEST.state);
    expect(location.searchParams.get('iss')).toBe(ISS);
    expect(location.searchParams.get('code')).toBeNull();
  });

  it('redirects with the error of a request the checks now refuse', async () => {
    checkAuthorizationRequest.mockResolvedValue({
      kind: 'refused',
      client: TARGET.client,
      params: { error: 'invalid_request', state: REQUEST.state, iss: ISS },
    });

    const location = new URL(
      await finishAuthorization(fastify, request, reply, finished({ amr: [] }))
    );

    expect(location.searchParams.get('error')).toBe('invalid_request');
    expect(decideAuthorization).not.toHaveBeenCalled();
  });

  it.each([
    [
      'the checks now refuse',
      () =>
        checkAuthorizationRequest.mockResolvedValue({
          kind: 'refused',
          client: { ...TARGET.client, provisionedByOperator: false },
          params: { error: 'invalid_request', state: REQUEST.state, iss: ISS },
        }),
      'invalid_request',
    ],
    [
      'that is decided as an error',
      () => {
        checkAuthorizationRequest.mockResolvedValue({
          kind: 'checked',
          target: {
            ...TARGET,
            client: { ...TARGET.client, provisionedByOperator: false },
          },
        });
        decideAuthorization.mockResolvedValue({
          kind: 'error',
          params: { error: 'invalid_scope', state: REQUEST.state, iss: ISS },
        });
      },
      'invalid_scope',
    ],
  ])(
    'shows the error on the issuer for a request %s, when no operator provisioned the client',
    async (_name, arrange, error) => {
      arrange();
      const set = vi.fn().mockResolvedValue('OK');

      const location = await finishAuthorization(
        { ...fastify, redis: { set } } as never,
        { realm: REALM } as FastifyRequest,
        reply,
        finished({ amr: [] })
      );

      const id = location.slice(location.lastIndexOf('/') + 1);
      expect(id).toMatch(/^[A-Za-z0-9_-]{43}$/);
      expect(location).toBe(
        `${ISS}/interaction/v1-rc.0/authorization-error/${id}`
      );
      const [key, kept, unit, ttl] = set.mock.calls[0] ?? [];
      expect(key).toBe(`authorization-error:${REALM.id}:${id}`);
      expect([unit, ttl]).toEqual(['EX', 600]);
      const to = new URL(JSON.parse(kept as string).location);
      expect(`${to.origin}${to.pathname}`).toBe(REQUEST.redirect_uri);
      expect(to.searchParams.get('error')).toBe(error);
      expect(to.searchParams.get('state')).toBe(REQUEST.state);
    }
  );

  it('throws what the checks throw: no redirect to a URI the client no longer holds', async () => {
    const refused = new Error('redirect_uri is no longer registered');
    checkAuthorizationRequest.mockRejectedValue(refused);

    await expect(
      finishAuthorization(fastify, request, reply, finished({ amr: [] }))
    ).rejects.toBe(refused);
    expect(decideAuthorization).not.toHaveBeenCalled();
  });

  it('continues with a consent interaction, within the finished one’s lifetime and flow cookie', async () => {
    decideAuthorization.mockResolvedValue({
      kind: 'consent',
      scopes: ['email'],
      resources: [],
      agent: null,
    });
    const done = finished({ userId: 'user-1', sid: 'sid-1', amr: ['pwd'] });

    const location = await finishAuthorization(fastify, request, reply, done);

    expect(location).toBe(`${ISS}${ceremonyPagePath(NEXT_ID)}`);
    expect(continueInteraction).toHaveBeenCalledWith(
      request,
      reply,
      done.continuation,
      {
        request: REQUEST,
        step: expect.objectContaining({ name: CONSENT_STEP }),
        personal: {},
        transaction: {
          userId: 'user-1',
          sid: 'sid-1',
          authTime: SESSION.authTime,
          amr: [],
        },
        // Who the client is, computed when the consent starts (#629).
        client: CLIENT_DISPLAY,
        // The sign-in's session, which the consent is for: "Not you?" ends it (#964).
        carriedSession: { userId: 'user-1', sid: 'sid-1' },
      }
    );
  });

  it('continues with a sign-in when the session ended meanwhile, carrying no session', async () => {
    decideAuthorization.mockResolvedValue({ kind: 'sign_in' });
    liveBrowserSession.mockResolvedValue(null);

    const location = await finishAuthorization(
      fastify,
      request,
      reply,
      finished({ userId: 'user-1', sid: 'sid-1', amr: ['pwd'] })
    );

    expect(location).toBe(`${ISS}${ceremonyPagePath(NEXT_ID)}`);
    expect(continueInteraction.mock.calls[0]?.[3]).toEqual({
      request: REQUEST,
      step: { name: stepUrn('identifier'), params: {}, alternatives: [] },
      personal: {},
    });
  });

  it('redirects with the error when the consent the request needs cannot be shown', async () => {
    decideAuthorization.mockResolvedValue({
      kind: 'consent',
      scopes: ['odd<scope'],
      resources: [],
      agent: null,
    });

    const location = new URL(
      await finishAuthorization(
        fastify,
        request,
        reply,
        finished({ userId: 'user-1', sid: 'sid-1', amr: ['pwd'] })
      )
    );

    expect(location.searchParams.get('error')).toBe('invalid_scope');
    expect(continueInteraction).not.toHaveBeenCalled();
    expect(emitUserEvent).toHaveBeenCalledWith(
      request,
      'urn:qauth:event:authorization.failed:v1-rc.0',
      { error: 'invalid_scope', reason: 'consent_step_unshowable' },
      {
        realmId: REALM.id,
        userId: 'user-1',
        clientId: 'notes-app',
        actor: 'user',
      }
    );
  });
});

/** A wallet link an app asked for (#1507): the interaction after its fresh sign-in. */
describe('finishAuthorization, qauth_action=link_wallet (#1507)', () => {
  const LINK_REQUEST = {
    ...REQUEST,
    qauth_action: 'link_wallet',
  } as InteractionRequest;
  const SIGNED_IN = {
    userId: 'user-1',
    sid: 'sid-1',
    authTime: SESSION.authTime,
    amr: ['pwd'],
  } as const;

  const finish = (
    transaction: FinishedAuthorization['transaction'] = SIGNED_IN
  ) =>
    finishAuthorization(fastify, request, reply, {
      ...finished(transaction),
      request: LINK_REQUEST,
    });

  it('goes on at the wallet link page for the session the sign-in made, before the request is decided', async () => {
    resolveWalletLoginCapabilityIn.mockResolvedValue({ credentials: [] });

    const location = await finish();

    expect(location).toBe(`${ISS}${ceremonyPagePath(NEXT_ID)}`);
    expect(decideAuthorization).not.toHaveBeenCalled();
    expect(continueInteraction).toHaveBeenCalledWith(
      request,
      reply,
      finished(SIGNED_IN).continuation,
      expect.objectContaining({
        // The request still asks for the link: its interaction is the link's.
        request: LINK_REQUEST,
        step: expect.objectContaining({ name: stepUrn('wallet_link') }),
        transaction: {
          userId: 'user-1',
          sid: 'sid-1',
          authTime: SESSION.authTime,
          amr: [],
        },
        carriedSession: { userId: 'user-1', sid: 'sid-1' },
      })
    );
  });

  it('says so on the result page when wallet sign-in went off since the request started', async () => {
    resolveWalletLoginCapabilityIn.mockResolvedValue(undefined);

    await finish();

    expect(continueInteraction.mock.calls[0]?.[3]).toMatchObject({
      step: {
        name: stepUrn('wallet_result'),
        params: { outcome: 'unavailable', purpose: 'link' },
      },
    });
  });

  it('links nothing without the live session of the sign-in: the request is decided', async () => {
    resolveWalletLoginCapabilityIn.mockResolvedValue({ credentials: [] });
    decideAuthorization.mockResolvedValue({ kind: 'sign_in' });
    liveBrowserSession.mockResolvedValue(null);

    await finish();

    expect(decideAuthorization).toHaveBeenCalledWith(
      fastify,
      request,
      TARGET,
      LINK_REQUEST,
      null
    );
    expect(continueInteraction.mock.calls[0]?.[3]).toMatchObject({
      step: { name: stepUrn('identifier') },
    });
  });

  it('decides the request as any other once the link is over', async () => {
    decideAuthorization.mockResolvedValue({
      kind: 'code',
      location: 'https://notes.example.com/cb',
    });

    // What the Interaction API passes on once the wallet's result is answered.
    await finishAuthorization(
      fastify,
      request,
      reply,
      finished({ ...SIGNED_IN, amr: [] })
    );

    expect(decideAuthorization).toHaveBeenCalledWith(
      fastify,
      request,
      TARGET,
      REQUEST,
      SESSION
    );
    expect(continueInteraction).not.toHaveBeenCalled();
  });
});

/** A registration (#640): the request of `prompt=create`, and what a finish does with it. */
describe('a registration (#640)', () => {
  const NEW_USER = 'user-new';
  const CREATE_REQUEST = { ...REQUEST, prompt: 'create' } as InteractionRequest;
  const REGISTERED = { userId: NEW_USER, amr: [], registered: true } as const;

  function finishedRegistration(): FinishedAuthorization {
    return { ...finished(REGISTERED), request: CREATE_REQUEST };
  }

  it('starts at the identifier step with the hint as its prefill, carrying a signed-in session in', () => {
    expect(
      registrationInteractionStart(
        { ...CREATE_REQUEST, login_hint: 'a@b.example' },
        null
      )
    ).toEqual({
      // The way back to a sign-in (#1079) beside the address.
      step: {
        name: stepUrn('identifier'),
        params: {},
        alternatives: [stepUrn('sign_in')],
      },
      personal: { login_hint: 'a@b.example' },
    });
    expect(
      registrationInteractionStart(CREATE_REQUEST, SESSION as never)
        .carriedSession
    ).toEqual({
      userId: 'user-1',
      sid: 'sid-1',
    });
  });

  it('drops prompt=create and nothing else', () => {
    expect(withoutCreatePrompt(CREATE_REQUEST)).toEqual(REQUEST);
    const login = { ...REQUEST, prompt: 'login' } as InteractionRequest;
    expect(withoutCreatePrompt(login)).toBe(login);
  });

  it('decides the request for the new account, with no session, as an ordinary request', async () => {
    decideAuthorization.mockResolvedValue({
      kind: 'code',
      location: 'https://notes.example.com/cb',
    });

    await finishAuthorization(fastify, request, reply, finishedRegistration());

    expect(checkAuthorizationRequest).toHaveBeenCalledWith(
      fastify,
      request,
      REQUEST
    );
    expect(findUser).toHaveBeenCalledWith(REALM.id, NEW_USER);
    expect(liveBrowserSession).not.toHaveBeenCalled();
    expect(decideAuthorization).toHaveBeenCalledWith(
      fastify,
      request,
      TARGET,
      REQUEST,
      {
        registered: true,
        realmId: REALM.id,
        userId: NEW_USER,
        // A new account's epoch is 0: its code's logout-only session is a
        // registration's (#1144).
        finishedBy: 'registration',
      }
    );
  });

  for (const [name, user] of [
    ['gone', undefined],
    [
      'disabled since',
      { id: NEW_USER, enabled: false, notValidBefore: Date.now() },
    ],
  ] as const) {
    it(`decides with no subject when the new account is ${name}`, async () => {
      decideAuthorization.mockResolvedValue({ kind: 'sign_in' });
      findUser.mockResolvedValue(user);

      await finishAuthorization(
        fastify,
        request,
        reply,
        finishedRegistration()
      );

      expect(decideAuthorization).toHaveBeenCalledWith(
        fastify,
        request,
        TARGET,
        REQUEST,
        null
      );
    });
  }

  it('decides the request of a reset for the account at the epoch the reset advanced to (#642)', async () => {
    decideAuthorization.mockResolvedValue({
      kind: 'code',
      location: 'https://notes.example.com/cb',
    });
    findEpoch.mockResolvedValue({ epoch: 2, advancedAt: 1_700_000_000_000 });

    await finishAuthorization(fastify, request, reply, {
      ...finished({ ...REGISTERED, sessionEpoch: 2 }),
      request: REQUEST,
    });

    expect(findEpoch).toHaveBeenCalledWith(REALM.id, NEW_USER);
    expect(decideAuthorization).toHaveBeenCalledWith(
      fastify,
      request,
      TARGET,
      REQUEST,
      {
        registered: true,
        realmId: REALM.id,
        userId: NEW_USER,
        // The reset advanced the epoch past 0: a reset's session (#1144).
        finishedBy: 'reset',
      }
    );
  });

  for (const [name, sessionEpoch] of [
    ['a reset after a registration', undefined],
    ['a later reset', 2],
  ] as const) {
    it(`decides with no subject after ${name} of the account (#642)`, async () => {
      decideAuthorization.mockResolvedValue({ kind: 'sign_in' });
      findEpoch.mockResolvedValue({ epoch: 3, advancedAt: 1_700_000_000_000 });
      const transaction =
        sessionEpoch === undefined
          ? REGISTERED
          : { ...REGISTERED, sessionEpoch };

      await finishAuthorization(fastify, request, reply, {
        ...finished(transaction),
        request: CREATE_REQUEST,
      });

      expect(decideAuthorization).toHaveBeenCalledWith(
        fastify,
        request,
        TARGET,
        REQUEST,
        null
      );
    });
  }

  it('continues with a consent for the account: no session, no personal data, and no registration again', async () => {
    decideAuthorization.mockResolvedValue({
      kind: 'consent',
      scopes: ['openid', 'email'],
      resources: [],
      agent: null,
    });
    const done = finishedRegistration();

    await finishAuthorization(fastify, request, reply, done);

    expect(continueInteraction).toHaveBeenCalledWith(
      request,
      reply,
      done.continuation,
      {
        request: REQUEST,
        step: expect.objectContaining({ name: CONSENT_STEP }),
        personal: {},
        transaction: REGISTERED,
        client: CLIENT_DISPLAY,
      }
    );
  });

  describe('its consent answer', () => {
    /** The consent a registration's interaction held, answered `allow`, for `scopes`. */
    function consentOf(
      scopes: readonly string[],
      query: Partial<InteractionRequest> = {}
    ) {
      const step = consentStep(scopes, [], SUBJECT);
      if (typeof step === 'string') throw new Error(step);
      return {
        request: { ...CREATE_REQUEST, ...query } as InteractionRequest,
        transaction: REGISTERED,
        continuation: {
          secrets: ['s'.repeat(43)],
          expiresAt: 1_700_000_900_000,
        },
        step,
        answer: { decision: 'allow' as const, remember: true },
      };
    }

    it('mints a code that carries no auth_time and no acr, under a logout-only session (#1144)', async () => {
      const location = new URL(
        await finishConsent(
          fastify,
          realmRequest,
          reply,
          consentOf(['openid', 'email']),
          mailer
        )
      );

      expect(location.searchParams.get('code')).toBe('c0de');
      expect(liveBrowserSession).not.toHaveBeenCalled();
      expect(mintAuthorizationCode).toHaveBeenCalledWith(
        fastify,
        expect.objectContaining({
          userId: NEW_USER,
          authTime: null,
          amr: null,
          assuranceLevel: null,
          // The mint writes the registration's logout-only session, which
          // ends when a browser session the realm started now would.
          sessionExpiresAt: expect.any(Number),
          session: {
            realmId: REALM.id,
            logoutOnly: 'registration',
            expiresAt: expect.any(Number),
            ipAddress: '192.0.2.7',
            userAgent: 'Firefox',
          },
          scopes: ['openid', 'email'],
        }),
        TX
      );
    });

    for (const enforced of [true, false]) {
      it(`sends a dangerous scope to a sign-in before any code, whatever the environment (agentStepUpEnforced=${enforced})`, async () => {
        checkAuthorizationRequest.mockResolvedValue({
          kind: 'checked',
          target: { ...TARGET, policy: { agentStepUpEnforced: enforced } },
        });

        const raw = await finishConsent(
          fastify,
          realmRequest,
          reply,
          consentOf(['openid', 'write:notes'], { scope: 'openid write:notes' }),
          mailer
        );

        expect(raw).toBe(`${ISS}${ceremonyPagePath(NEXT_ID)}`);
        expect(mintAuthorizationCode).not.toHaveBeenCalled();
        // A sign-in, not a registration again, and no session to carry in.
        expect(continueInteraction.mock.calls[0]?.[3]).toEqual({
          request: { ...REQUEST, scope: 'openid write:notes' },
          step: { name: stepUrn('identifier'), params: {}, alternatives: [] },
          personal: {},
        });
      });
    }

    it('sends an account disabled since its registration to a sign-in, minting nothing', async () => {
      findUser.mockResolvedValue({
        id: NEW_USER,
        enabled: false,
        notValidBefore: Date.now(),
      });

      await finishConsent(
        fastify,
        realmRequest,
        reply,
        consentOf(['openid', 'email']),
        mailer
      );

      expect(mintAuthorizationCode).not.toHaveBeenCalled();
      expect(continueInteraction).toHaveBeenCalledOnce();
    });

    it('sends an account reset since the interaction finished to a sign-in, minting nothing (#642)', async () => {
      findEpoch.mockResolvedValue({ epoch: 1, advancedAt: Date.now() });

      await finishConsent(
        fastify,
        realmRequest,
        reply,
        consentOf(['openid', 'email']),
        mailer
      );

      expect(mintAuthorizationCode).not.toHaveBeenCalled();
      expect(continueInteraction).toHaveBeenCalledOnce();
    });
  });
});

/**
 * The answer to the consent step (#629). The endpoint’s checks,
 * the decision, the session read, the code mint, the side record and the
 * next interaction are stand-ins; the scope, audience, agent-cap and step-up
 * rules are the real ones.
 */
describe('finishConsent', () => {
  const NOW_FRESH = () => Date.now() - 5_000;
  /** Past the default step-up window, two minutes. */
  const STALE = () => Date.now() - 180_000;

  /** The live session the consent is for, signed in at `authTime`. */
  function liveSession(authTime: number) {
    return {
      realmId: REALM.id,
      sid: 'sid-1',
      userId: 'user-1',
      authTime,
      amr: ['pwd'],
      upstream: null,
      assuranceLevel: 'substantial',
      createdAt: authTime,
      lastSeenAt: authTime,
      expiresAt: authTime + 8 * 3600 * 1000,
      idleExpiresAt: null,
    };
  }

  /** The user, client and actor every event of a consent answer names. */
  const USER_EVENT = {
    realmId: REALM.id,
    userId: 'user-1',
    clientId: 'notes-app',
    actor: 'user',
  };

  /** The step the interaction held, for `scopes` at `resources`. */
  function stepFor(
    scopes: readonly string[],
    resources: readonly string[] = [],
    subject: Partial<ConsentStepSubject> = {}
  ): InteractionStep {
    const step = consentStep(scopes, resources, { ...SUBJECT, ...subject });
    if (typeof step === 'string') throw new Error(step);
    return step;
  }

  /** The ceiling of the tree an approval of no agent, no right and no word starts. */
  const LEAST: TreeApproval = {
    client: {},
    agents: [],
    agentTask: null,
    bindingCode: null,
    endsAt: null,
  };
  /** The step of an agent whose approval starts a tree, which showed `approval`. */
  const treeStepFor = (
    scopes: readonly string[],
    approval: Partial<TreeApproval> = {},
    resources: readonly string[] = [],
    subject: Partial<ConsentStepSubject> = {}
  ) =>
    stepFor(scopes, resources, {
      agent: true,
      tree: treeCeiling({ ...LEAST, ...approval }),
      ...subject,
    });

  /** The person sees a new consent step, and the answer to the old one granted nothing. */
  function expectAskedAgain(raw: string) {
    expectNothingGranted();
    expect(raw).toBe(`${ISS}${ceremonyPagePath(NEXT_ID)}`);
    expect(continueInteraction).toHaveBeenCalledOnce();
    const next = continueInteraction.mock.calls[0]?.[3] as {
      step: InteractionStep;
    };
    expect(next.step.name).toBe(CONSENT_STEP);
    return next.step.params;
  }

  /** A consent interaction that finished with `answer`, for the request `query`. */
  function answered(
    options: {
      readonly query?: Partial<InteractionRequest>;
      readonly step?: InteractionStep;
      readonly answer?: Partial<ConsentAnswer>;
      readonly transaction?: FinishedAuthorization['transaction'];
    } = {}
  ) {
    return {
      request: { ...REQUEST, ...options.query } as InteractionRequest,
      transaction: options.transaction ?? {
        userId: 'user-1',
        sid: 'sid-1',
        authTime: SESSION.authTime,
        amr: [],
      },
      continuation: { secrets: ['s'.repeat(43)], expiresAt: 1_700_000_900_000 },
      step: options.step ?? stepFor(['openid', 'email']),
      answer: { decision: 'allow' as const, remember: true, ...options.answer },
    };
  }

  /** Decide `finished` for a request of `client`, on a session signed in at `authTime`. */
  async function decide(
    finished: ReturnType<typeof answered>,
    options: {
      readonly client?: Partial<TestClient>;
      readonly authTime?: number;
      readonly dpopJkt?: string | null;
      readonly agentTask?: AgentTaskRequest | null;
      readonly agentName?: string;
    } = {}
  ) {
    const target = {
      ...targetOf(options.client),
      agentName: options.agentName ?? null,
      dpopJkt: options.dpopJkt ?? null,
      agentTask: options.agentTask ?? null,
    };
    checkAuthorizationRequest.mockResolvedValue({ kind: 'checked', target });
    liveBrowserSession.mockResolvedValue(
      liveSession(options.authTime ?? NOW_FRESH())
    );
    const location = await finishConsent(
      fastify,
      realmRequest,
      reply,
      finished,
      mailer
    );
    return { location: new URL(location), raw: location, target };
  }

  /** The events the answer emitted, by type, with their data and options. */
  function emitted(type: string) {
    return emitUserEvent.mock.calls
      .filter(([, t]) => t === type)
      .map(([, , data, options]) => ({ data, options }));
  }

  function eventTypes(): string[] {
    return emitUserEvent.mock.calls.map(([, type]) => type as string);
  }

  /** A redirect to the client's `redirect_uri` with `error`, state and iss, and no code. */
  function expectClientError(
    location: URL,
    error: string,
    redirectUri = REQUEST.redirect_uri
  ) {
    expect(`${location.origin}${location.pathname}`).toBe(redirectUri);
    expect(location.searchParams.get('error')).toBe(error);
    expect(location.searchParams.get('state')).toBe(REQUEST.state);
    expect(location.searchParams.get('iss')).toBe(ISS);
    expect(location.searchParams.get('code')).toBeNull();
  }

  /** Nothing granted: no code, no remembered grant, no consent.granted. */
  function expectNothingGranted() {
    expect(mintAuthorizationCode).not.toHaveBeenCalled();
    expect(upsertGrant).not.toHaveBeenCalled();
    expect(eventTypes()).not.toContain(
      'urn:qauth:event:consent.granted:v1-rc.0'
    );
  }

  /** The request went on at a new sign-in interaction, the identifier step. */
  function expectSignInInteraction(raw: string, carried: boolean) {
    expect(raw).toBe(`${ISS}${ceremonyPagePath(NEXT_ID)}`);
    expect(continueInteraction).toHaveBeenCalledOnce();
    expect(continueInteraction.mock.calls[0]?.[3]).toEqual({
      request: expect.objectContaining({ client_id: REQUEST.client_id }),
      step: { name: stepUrn('identifier'), params: {}, alternatives: [] },
      personal: {},
      // The session, carried in, so "Not you?" can end it (#964).
      ...(carried
        ? { carriedSession: { userId: 'user-1', sid: 'sid-1' } }
        : {}),
    });
  }

  describe('deny', () => {
    it('records consent.denied and redirects with access_denied, its description, state and iss', async () => {
      const { location } = await decide(
        answered({ answer: { decision: 'deny' } })
      );

      expectClientError(location, 'access_denied');
      expect(location.searchParams.get('error_description')).toBe(
        'User denied the authorization request.'
      );
      expect(emitted('urn:qauth:event:consent.denied:v1-rc.0')).toEqual([
        { data: { error: 'access_denied' }, options: USER_EVENT },
      ]);
      expectNothingGranted();
      // The request was checked again first: no redirect to a URI the client
      // no longer holds.
      expect(checkAuthorizationRequest).toHaveBeenCalledWith(
        fastify,
        realmRequest,
        expect.objectContaining({ client_id: REQUEST.client_id })
      );
    });

    it('stands when the checks now refuse the request: the decision still goes to the client', async () => {
      // A dpop_jkt that DPoP, switched on since, cannot read: the redirect
      // URI is still the client's.
      checkAuthorizationRequest.mockResolvedValue({
        kind: 'refused',
        client: CLIENT,
        params: { error: 'invalid_request', state: REQUEST.state, iss: ISS },
      });

      const location = new URL(
        await finishConsent(
          fastify,
          realmRequest,
          reply,
          answered({ answer: { decision: 'deny' } }),
          mailer
        )
      );

      expectClientError(location, 'access_denied');
      expect(emitted('urn:qauth:event:consent.denied:v1-rc.0')).toHaveLength(1);
    });
  });

  it('redirects an allow the checks now refuse with their error, and mints nothing', async () => {
    checkAuthorizationRequest.mockResolvedValue({
      kind: 'refused',
      client: CLIENT,
      params: { error: 'invalid_request', state: REQUEST.state, iss: ISS },
    });

    const location = new URL(
      await finishConsent(fastify, realmRequest, reply, answered(), mailer)
    );

    expectClientError(location, 'invalid_request');
    expectNothingGranted();
  });

  it('throws what the checks throw, and mints nothing', async () => {
    const refused = new Error('redirect_uri is no longer registered');
    checkAuthorizationRequest.mockRejectedValue(refused);

    await expect(
      finishConsent(fastify, realmRequest, reply, answered(), mailer)
    ).rejects.toBe(refused);
    expectNothingGranted();
    expect(emitUserEvent).not.toHaveBeenCalled();
  });

  it('throws for a transaction in which nobody signed in: a consent is always for a user', async () => {
    await expect(
      finishConsent(
        fastify,
        realmRequest,
        reply,
        answered({ transaction: { amr: [] } }),
        mailer
      )
    ).rejects.toThrow('a consent interaction is for a signed-in user');
    expect(checkAuthorizationRequest).not.toHaveBeenCalled();
    expectNothingGranted();
  });

  it('checks a request whose account was chosen (#657) as one with no prompt', async () => {
    await decide(answered({ query: { prompt: 'select_account' } }));

    expect(checkAuthorizationRequest).toHaveBeenCalledOnce();
    expect(checkAuthorizationRequest.mock.calls[0]?.[2]).not.toHaveProperty(
      'prompt'
    );
  });

  describe('allow', () => {
    it('mints the code for the scopes the step showed and remembers the grant, in one transaction', async () => {
      const authTime = NOW_FRESH();
      const session = liveSession(authTime);
      const finished = answered({
        query: {
          nonce: 'n-0S6_WzA2Mj',
          resource: ['https://api.example.com/v1'],
          // A scope the client's allowlist does not hold: the step never showed it.
          scope: 'openid email admin:all',
        },
        step: stepFor(['openid', 'email'], ['https://api.example.com/v1']),
      });

      const { location, target } = await decide(finished, {
        authTime,
        dpopJkt: 'j'.repeat(43),
      });

      expect(`${location.origin}${location.pathname}`).toBe(
        REQUEST.redirect_uri
      );
      expect(location.searchParams.get('code')).toBe('c0de');
      expect(location.searchParams.get('state')).toBe(REQUEST.state);
      expect(location.searchParams.get('iss')).toBe(ISS);
      expect(liveBrowserSession).toHaveBeenCalledWith(
        fastify,
        REALM.id,
        'sid-1',
        'user-1'
      );
      expect(transaction).toHaveBeenCalledOnce();
      expect(transaction.mock.calls[0]?.[1]).toBe(MINT_TRANSACTION);
      expect(mintAuthorizationCode).toHaveBeenCalledOnce();
      expect(mintAuthorizationCode).toHaveBeenCalledWith(
        fastify,
        {
          // A code of the redirect flow (ADR-017 Decision 10, #664).
          issuedVia: 'authorize',
          oauthClientId: CLIENT.id,
          userId: 'user-1',
          redirectUri: REQUEST.redirect_uri,
          codeChallenge: REQUEST.code_challenge,
          codeChallengeMethod: 'S256',
          nonce: 'n-0S6_WzA2Mj',
          authTime,
          // The session's sign-in methods, which the tokens assert (#662).
          amr: ['pwd'],
          // The session's sign-in went through no upstream provider (#1176).
          upstream: null,
          assuranceLevel: 'substantial',
          sessionExpiresAt: session.expiresAt,
          session: { realmId: REALM.id, sid: 'sid-1' },
          // The step's scope set, never the request's or an answer's.
          scopes: ['openid', 'email'],
          resource: ['https://api.example.com/v1'],
          state: REQUEST.state,
          dpopJkt: target.dpopJkt,
          // The answer's "remember", and whether the client is an agent (#916).
          remembered: true,
          agentClient: false,
          // The user answered the consent step, not an administrative consent (#958).
          consentBasis: 'user',
          // The request asked for nothing in `authorization_details` (#1695).
          agentTask: null,
          // The client may start no other agent (#1687).
          spawnAudience: null,
          // The request names no agent (#1696).
          agentId: null,
        },
        TX
      );
      expect(upsertGrant).toHaveBeenCalledOnce();
      expect(upsertGrant).toHaveBeenCalledWith(
        REALM.id,
        'user-1',
        CLIENT.id,
        ['openid', 'email'],
        ['https://api.example.com/v1'],
        TX
      );
      expect(emitted('urn:qauth:event:consent.granted:v1-rc.0')).toEqual([
        {
          data: { scopes: ['openid', 'email'], remembered: true },
          options: { ...USER_EVENT, tx: TX },
        },
      ]);
      expect(eventTypes()).not.toContain(
        'urn:qauth:event:step_up.elevated:v1-rc.0'
      );
      expect(continueInteraction).not.toHaveBeenCalled();
    });

    it('stores no grant when the person did not ask to remember it', async () => {
      const { location } = await decide(
        answered({ answer: { remember: false } })
      );

      expect(location.searchParams.get('code')).toBe('c0de');
      expect(upsertGrant).not.toHaveBeenCalled();
      // The code says so (#916): /oauth/token mints an agent no refresh token for it.
      expect(mintAuthorizationCode.mock.calls[0]?.[1]).toMatchObject({
        remembered: false,
      });
      expect(emitted('urn:qauth:event:consent.granted:v1-rc.0')).toEqual([
        {
          data: { scopes: ['openid', 'email'], remembered: false },
          options: { ...USER_EVENT, tx: TX },
        },
      ]);
    });

    it('mints with no nonce, no state and no DPoP key when the request had none', async () => {
      const { location } = await decide(
        answered({ query: { state: undefined } })
      );

      expect(location.searchParams.has('state')).toBe(false);
      expect(mintAuthorizationCode.mock.calls[0]?.[1]).toMatchObject({
        nonce: null,
        state: null,
        dpopJkt: null,
        resource: [],
      });
    });

    it('keeps the requested port of a loopback redirect (RFC 8252 §7.3)', async () => {
      const redirectUri = 'http://127.0.0.1:53124/callback';
      const { raw } = await decide(
        answered({ query: { redirect_uri: redirectUri } })
      );

      expect(raw.startsWith(`${redirectUri}?`)).toBe(true);
      expect(mintAuthorizationCode.mock.calls[0]?.[1]).toMatchObject({
        redirectUri,
      });
    });

    it('round-trips a state of the longest length, verbatim', async () => {
      const state = 'aZ09-._~+/=&%?#'.repeat(137).slice(0, 2048);
      const { location } = await decide(answered({ query: { state } }));

      expect(state).toHaveLength(2048);
      expect(location.searchParams.get('state')).toBe(state);
      expect(mintAuthorizationCode.mock.calls[0]?.[1]).toMatchObject({ state });
    });
  });

  describe('a new agent grant (ADR-014 §1, #1688)', () => {
    /** An agent's consent step, answered with `answer`. */
    const agentAnswered = (answer: Partial<ConsentAnswer> = {}) =>
      answered({
        query: { scope: 'email' },
        step: env.AUTHORITY_TREE_ENABLED
          ? treeStepFor(['email'])
          : stepFor(['email'], [], { agent: true }),
        answer,
      });
    const AGENT = { isAgent: true, maxAgentMode: 'readonly' } as const;
    const GRANTED = 'urn:qauth:event:consent.granted:v1-rc.0';

    beforeEach(() => {
      env.AUTHORITY_TREE_ENABLED = true;
    });
    afterEach(() => {
      env.AUTHORITY_TREE_ENABLED = false;
    });

    it.each([true, false])(
      'marks the consent and tells the owner once it has committed, remembered or not (remember=%s)',
      async (remember) => {
        const { target } = await decide(agentAnswered({ remember }), {
          client: AGENT,
        });

        expect(emitted(GRANTED)).toEqual([
          {
            data: {
              scopes: ['email'],
              remembered: remember,
              startsTree: true,
            },
            options: { ...USER_EVENT, tx: TX },
          },
        ]);
        expect(tellOfAgentGrant).toHaveBeenCalledExactlyOnceWith(
          fastify,
          realmRequest,
          mailer,
          { userId: 'user-1', client: target.client, remembered: remember }
        );
        expect(transaction.mock.settledResults[0]?.type).toBe('fulfilled');
        expect(transaction.mock.invocationCallOrder[0]).toBeLessThan(
          tellOfAgentGrant.mock.invocationCallOrder[0] as number
        );
      }
    );

    it('says and sends nothing with the tree off, or for a client that is no agent', async () => {
      await decide(answered());
      env.AUTHORITY_TREE_ENABLED = false;
      await decide(agentAnswered(), { client: AGENT });

      expect(emitted(GRANTED)).toHaveLength(2);
      for (const { data } of emitted(GRANTED))
        expect(data).not.toHaveProperty('startsTree');
      expect(tellOfAgentGrant).not.toHaveBeenCalled();
    });

    it('sends nothing for an agent that was denied, or whose code was not written', async () => {
      await decide(agentAnswered({ decision: 'deny' }), { client: AGENT });
      mintAuthorizationCode.mockResolvedValueOnce('session_ended');
      await decide(agentAnswered(), { client: AGENT });
      upsertGrant.mockRejectedValueOnce(new Error('the database is gone'));
      await expect(decide(agentAnswered(), { client: AGENT })).rejects.toThrow(
        'the database is gone'
      );

      expect(emitted(GRANTED)).toEqual([]);
      expect(tellOfAgentGrant).not.toHaveBeenCalled();
    });
  });

  describe('an agent the tree roots in (ADR-014 §13, #1696)', () => {
    const CLIENT_TYPE = { isAgent: true, maxAgentMode: 'readonly' } as const;
    const BOT = {
      id: '019b2d4e-6f7a-7b8c-9d0e-1f2a3b4c5d6e',
      realmId: REALM.id,
      handle: 'release-bot',
      displayName: 'Release bot',
    };
    const PRINCIPAL = {
      id: BOT.id,
      handle: 'release-bot',
      name: 'Release bot',
    };
    /** What the person allowed: a tree that roots in the agent, or in none. */
    const allowed = (principal: typeof PRINCIPAL | undefined = PRINCIPAL) =>
      answered({
        query: { scope: 'openid  email', agent_id: 'release-bot' },
        step: treeStepFor(
          ['openid', 'email'],
          principal === undefined ? {} : { principal }
        ),
      });
    const named = { client: CLIENT_TYPE, agentName: 'release-bot' } as const;

    beforeEach(() => {
      env.AUTHORITY_TREE_ENABLED = true;
      findRootAgent.mockResolvedValue({ agent: BOT });
    });
    afterEach(() => {
      env.AUTHORITY_TREE_ENABLED = false;
    });

    it('asks for the agent again, and mints a code for the one the step named', async () => {
      const { location } = await decide(allowed(), named);

      expect(location.searchParams.get('code')).toBe('c0de');
      expect(findRootAgent.mock.calls).toEqual([
        [
          realmRequest,
          'release-bot',
          {
            realmId: REALM.id,
            userId: 'user-1',
            scopes: ['openid', 'email'],
            details: undefined,
            client: expect.objectContaining(CLIENT_TYPE),
          },
        ],
      ]);
      expect(mintAuthorizationCode.mock.calls[0]?.[1]).toMatchObject({
        agentId: BOT.id,
        agentClient: true,
      });
      // In the transaction of the code, before anything else it locks (#1704).
      expect(lockRootAgent.mock.calls).toEqual([
        [
          fastify,
          BOT.id,
          {
            realmId: REALM.id,
            userId: 'user-1',
            scopes: ['openid', 'email'],
            details: undefined,
            client: expect.objectContaining(CLIENT_TYPE),
          },
          TX,
        ],
      ]);
      expect(lockRootAgent).toHaveBeenCalledBefore(mintAuthorizationCode);
    });

    it('locks no agent for a request that names none', async () => {
      findRootAgent.mockResolvedValue({ agent: null });
      await decide(
        answered({
          query: { scope: 'openid  email' },
          step: treeStepFor(['openid', 'email']),
        }),
        { client: CLIENT_TYPE }
      );
      expect(mintAuthorizationCode).toHaveBeenCalledOnce();
      expect(lockRootAgent).not.toHaveBeenCalled();
    });

    it('grants nothing for one that its owner deactivated while the code was being issued', async () => {
      lockRootAgent.mockResolvedValue({
        error: 'invalid_request',
        reason: 'agent_inactive',
        problem: 'not this one',
      });

      const { location } = await decide(allowed(), named);

      expectClientError(location, 'invalid_request');
      expect(emitted('urn:qauth:event:consent.denied:v1-rc.0')).toEqual([
        {
          data: { error: 'invalid_request', reason: 'agent_inactive' },
          options: USER_EVENT,
        },
      ]);
      expectNothingGranted();
    });

    it('asks for what the agent is to do too, and records what its ceiling does not hold by now (#1705)', async () => {
      const rights = {
        locations: ['https://git.example.com/a'],
        actions: ['read'],
      };
      const agentTask: AgentTaskRequest = {
        details: [{ type: AGENT_TASK_TYPE, ...rights }],
      };
      const why = {
        error: 'invalid_authorization_details',
        reason: 'outside_root_ceiling',
        outsideRights: [rights],
      };
      findRootAgent.mockResolvedValue({
        refused: { ...why, problem: 'too much' },
      });

      const { location } = await decide(allowed(), { ...named, agentTask });

      expect(findRootAgent.mock.calls[0]?.[2]).toMatchObject(agentTask);
      expectClientError(location, 'invalid_authorization_details');
      expect(location.searchParams.get('error_description')).toBe('too much');
      expect(emitted('urn:qauth:event:consent.denied:v1-rc.0')).toEqual([
        { data: why, options: USER_EVENT },
      ]);
      expectNothingGranted();
    });

    it('asks for that again under the lock, and grants nothing for a right its ceiling lost while the code was being issued', async () => {
      const rights = {
        locations: ['https://git.example.com/a'],
        actions: ['read'],
      };
      const agentTask: AgentTaskRequest = {
        details: [{ type: AGENT_TASK_TYPE, ...rights }],
      };
      const why = {
        error: 'invalid_authorization_details',
        reason: 'outside_root_ceiling',
        outsideRights: [rights],
      };
      const client = { ...CLIENT_TYPE, registeredRights: { mirror: rights } };
      const agent = {
        ...BOT,
        rootCeiling: {
          scopes: ['openid', 'email'],
          rights: { mirror: rights },
        },
      };
      findRootAgent.mockResolvedValue({ agent });
      lockRootAgent.mockResolvedValue({ ...why, problem: 'too much' });
      const step = treeStepFor(['openid', 'email'], {
        client,
        agentTask,
        principal: PRINCIPAL,
        rootCeiling: agent.rootCeiling,
      });

      const { location } = await decide(
        { ...allowed(), step },
        { ...named, client, agentTask }
      );

      expect(lockRootAgent.mock.calls[0]?.[2]).toMatchObject({
        ...agentTask,
        client,
      });
      expectClientError(location, 'invalid_authorization_details');
      expect(emitted('urn:qauth:event:consent.denied:v1-rc.0')).toEqual([
        { data: why, options: USER_EVENT },
      ]);
      expectNothingGranted();
    });

    it.each(['invalid_request', 'invalid_scope'])(
      'grants nothing for one that the person may root no tree in by now, with %s at the redirect URI',
      async (error) => {
        findRootAgent.mockResolvedValue({
          refused: { error, reason: 'agent_inactive', problem: 'not this one' },
        });

        const { location } = await decide(allowed(), named);

        expectClientError(location, error);
        expect(location.searchParams.get('error_description')).toBe(
          'not this one'
        );
        expect(emitted('urn:qauth:event:consent.denied:v1-rc.0')).toEqual([
          { data: { error, reason: 'agent_inactive' }, options: USER_EVENT },
        ]);
        expectNothingGranted();
        expect(continueInteraction).not.toHaveBeenCalled();
      }
    );

    it.each([
      [
        'another agent has the handle the request names',
        { ...PRINCIPAL, id: BOT.id.replace('1', '2') },
      ],
      ['the agent has another name', { ...PRINCIPAL, name: 'Deploy bot' }],
      ['the step named none', undefined],
    ])('grants nothing and asks again when %s', async (_what, shown) => {
      const step = allowed();
      const finished =
        shown === undefined
          ? { ...step, step: treeStepFor(['openid', 'email']) }
          : allowed(shown);
      decideAuthorization.mockResolvedValue({
        kind: 'consent',
        scopes: ['openid', 'email'],
        resources: [],
        agent: BOT,
      });

      const { raw } = await decide(finished, named);

      expect(expectAskedAgain(raw)['agent']).toMatchObject({
        tree: { principal: PRINCIPAL },
      });
    });

    it('grants nothing and asks again when its root ceiling holds a right for other adapters by now (#1705)', async () => {
      const rights = {
        locations: ['https://git.example.com/a'],
        actions: ['read'],
      };
      const agentTask: AgentTaskRequest = {
        details: [{ type: AGENT_TASK_TYPE, ...rights }],
      };
      const client = {
        ...CLIENT_TYPE,
        registeredRights: { github: rights, mirror: rights },
      };
      const agentWith = (held: AgentRootCeiling['rights']) => ({
        ...BOT,
        rootCeiling: { scopes: ['openid', 'email'], rights: held },
      });
      /** The step of an agent whose ceiling holds the right for `held`. */
      const finished = (held: AgentRootCeiling['rights']) => ({
        ...allowed(),
        step: treeStepFor(['openid', 'email'], {
          client,
          agentTask,
          principal: PRINCIPAL,
          rootCeiling: agentWith(held).rootCeiling,
        }),
      });
      const agent = agentWith({ mirror: rights });
      findRootAgent.mockResolvedValue({ agent });
      decideAuthorization.mockResolvedValue({
        kind: 'consent',
        scopes: ['openid', 'email'],
        resources: [],
        agent,
      });
      const asked = { ...named, client, agentTask };

      // The step that showed what the ceiling holds now gives the code.
      const same = await decide(finished({ mirror: rights }), asked);
      expect(same.location.searchParams.get('code')).toBe('c0de');
      mintAuthorizationCode.mockClear();
      upsertGrant.mockClear();
      emitUserEvent.mockClear();

      const { raw } = await decide(
        finished({ github: rights, mirror: rights }),
        asked
      );
      expect(expectAskedAgain(raw)['agent']).toMatchObject({
        tree: { rights: [{ adapters: ['mirror'], ...rights }] },
      });
    });
  });

  describe('the step-up gate on the mint path (ADR-007 §2, #185)', () => {
    it('records the elevation of a dangerous scope on a fresh sign-in, with the grant, in the transaction', async () => {
      const authTime = NOW_FRESH();
      await decide(
        answered({
          query: { scope: 'openid write:notes' },
          step: stepFor(['openid', 'write:notes']),
        }),
        { authTime }
      );

      expect(mintAuthorizationCode).toHaveBeenCalledOnce();
      // No scope mode: the client is no agent.
      expect(emitted('urn:qauth:event:step_up.elevated:v1-rc.0')).toEqual([
        {
          data: {
            scopes: ['openid', 'write:notes'],
            dangerousScopes: ['write:notes'],
            authenticatedAt: new Date(authTime).toISOString(),
          },
          options: { ...USER_EVENT, tx: TX },
        },
      ]);
      expect(emitted('urn:qauth:event:consent.granted:v1-rc.0')).toEqual([
        {
          data: {
            scopes: ['openid', 'write:notes'],
            remembered: true,
            dangerousScopes: ['write:notes'],
          },
          options: { ...USER_EVENT, tx: TX },
        },
      ]);
      expect(eventTypes()).toEqual([
        'urn:qauth:event:step_up.elevated:v1-rc.0',
        'urn:qauth:event:consent.granted:v1-rc.0',
      ]);
    });

    it('records the agent’s scope mode in the elevation of an agent client (#186)', async () => {
      await decide(
        answered({
          query: { scope: 'agent:exec' },
          step: stepFor(['agent:exec'], [], { agent: true }),
        }),
        {
          client: {
            isAgent: true,
            maxAgentMode: 'exec',
            scopes: ['agent:exec', 'email'],
          },
        }
      );

      expect(mintAuthorizationCode).toHaveBeenCalledOnce();
      // The code says it was approved for an agent (#916).
      expect(mintAuthorizationCode.mock.calls[0]?.[1]).toMatchObject({
        agentClient: true,
      });
      expect(
        emitted('urn:qauth:event:step_up.elevated:v1-rc.0')[0]?.data
      ).toMatchObject({
        dangerousScopes: ['agent:exec'],
        scopeMode: 'exec',
      });
    });

    describe('what an agent asks to do (ADR-014 §5, #1695)', () => {
      const AGENT_TASK: AgentTaskRequest = {
        details: [
          {
            type: AGENT_TASK_TYPE,
            purpose: 'Open the release PR',
            locations: ['https://git.example.com/acme/widgets'],
            actions: ['contents:read'],
          },
        ],
        sessionRef: 'session 7',
      };
      const client = {
        isAgent: true,
        maxAgentMode: 'readonly',
        registeredRights: {
          github: { actions: ['contents:read', 'contents:write'] },
        },
      };
      const stepShowing = (agentTask: AgentTaskRequest | null) =>
        treeStepFor(['openid', 'email'], { client, agentTask });

      beforeEach(() => {
        env.AUTHORITY_TREE_ENABLED = true;
        decideAuthorization.mockResolvedValue({
          kind: 'consent',
          scopes: ['openid', 'email'],
          resources: [],
          agent: null,
        });
      });
      afterEach(() => {
        env.AUTHORITY_TREE_ENABLED = false;
      });

      it('binds to the code what the step showed', async () => {
        const { location } = await decide(
          answered({ step: stepShowing(AGENT_TASK) }),
          { client, agentTask: AGENT_TASK }
        );

        expect(location.searchParams.get('code')).toBe('c0de');
        expect(mintAuthorizationCode.mock.calls[0]?.[1]).toMatchObject({
          agentTask: AGENT_TASK,
        });
      });

      it.each([
        ['the step showed none of it', null, AGENT_TASK],
        ['the request asks for nothing by now', AGENT_TASK, null],
        [
          'the request asks for more',
          AGENT_TASK,
          {
            ...AGENT_TASK,
            details: [
              ...defined(AGENT_TASK.details),
              {
                ...defined(AGENT_TASK.details)[0],
                actions: ['contents:write'],
              },
            ],
          } as AgentTaskRequest,
        ],
      ])(
        'grants nothing and asks again when %s (#1714)',
        async (_case, shown, agentTask) => {
          const { raw } = await decide(answered({ step: stepShowing(shown) }), {
            client,
            agentTask,
          });

          expect(expectAskedAgain(raw)['agent']).toEqual({
            tree: treeCeiling({ ...LEAST, client, agentTask }),
          });
          expect(emitted('urn:qauth:event:consent.denied:v1-rc.0')).toEqual([]);
        }
      );

      it('asks again when another credential adapter gives a right by now (#1714)', async () => {
        const { raw } = await decide(
          answered({ step: stepShowing(AGENT_TASK) }),
          {
            client: {
              ...client,
              registeredRights: { mirror: client.registeredRights.github },
            } as Partial<TestClient>,
            agentTask: AGENT_TASK,
          }
        );
        expect(expectAskedAgain(raw)['agent']).toMatchObject({
          tree: { rights: [{ adapters: ['mirror'] }] },
        });
      });

      it('asks again when its tokens would work at another place by now, and grants a tree the same places (#1714)', async () => {
        const at = (...audience: string[]) =>
          decide(
            answered({
              step: treeStepFor(['openid', 'email'], { client }, [], {
                clientAudience: ['https://a.example.com/'],
              }),
            }),
            { client: { ...client, audience } }
          );
        const { raw } = await at(
          'https://a.example.com/',
          'https://payroll.example.com/'
        );
        expect(expectAskedAgain(raw)).toMatchObject({
          audience: ['https://a.example.com/', 'https://payroll.example.com/'],
        });
        // Nor one place fewer, nor one that no step can show.
        for (const audience of [[], ['https://a.example.com/<x>']]) {
          const { location } = await at(...audience);
          expect(location.searchParams.has('code')).toBe(false);
        }
        expect(mintAuthorizationCode).not.toHaveBeenCalled();

        const { location } = await at('https://a.example.com/');
        expect(location.searchParams.get('code')).toBe('c0de');
      });

      it('asks again when the Authority Tree was switched on or off since (#1714)', async () => {
        const { raw } = await decide(
          answered({
            step: stepFor(['openid', 'email'], [], { agent: true }),
          }),
          { client }
        );
        expect(expectAskedAgain(raw)['agent']).toHaveProperty('tree');

        continueInteraction.mockClear();
        env.AUTHORITY_TREE_ENABLED = false;
        const off = await decide(answered({ step: stepShowing(AGENT_TASK) }), {
          client,
        });
        expect(expectAskedAgain(off.raw)['agent']).toEqual({});
      });
    });

    it('sends a dangerous scope on a stale sign-in to a fresh sign-in, before any code', async () => {
      const { raw } = await decide(
        answered({
          query: { scope: 'openid write:notes' },
          step: stepFor(['openid', 'write:notes']),
        }),
        { authTime: STALE() }
      );

      expect(emitted('urn:qauth:event:step_up.required:v1-rc.0')).toEqual([
        {
          data: {
            reason: 'fresh_authentication_required',
            dangerousScopes: ['write:notes'],
          },
          options: USER_EVENT,
        },
      ]);
      expectNothingGranted();
      expect(transaction).not.toHaveBeenCalled();
      expectSignInInteraction(raw, true);
    });

    it('sends prompt=login on a stale sign-in to a fresh sign-in, even for a harmless scope', async () => {
      const { raw } = await decide(answered({ query: { prompt: 'login' } }), {
        authTime: STALE(),
      });

      expect(emitted('urn:qauth:event:step_up.required:v1-rc.0')).toEqual([
        {
          data: { reason: 'fresh_authentication_required', prompt: 'login' },
          options: USER_EVENT,
        },
      ]);
      expectNothingGranted();
      expectSignInInteraction(raw, true);
    });

    it("holds a dangerous scope to the realm's own window (#1504)", async () => {
      const dangerous = () =>
        answered({
          query: { scope: 'openid write:notes' },
          step: stepFor(['openid', 'write:notes']),
        });
      const at = (freshSignInSeconds: number, authTime: number) => {
        fastify.signInPolicy = testSignInPolicy({
          stepUp: { freshSignInSeconds },
        });
        return decide(dangerous(), { authTime });
      };
      try {
        // Fresh for the default window, too old for a realm that asks for a minute.
        expectSignInInteraction((await at(60, Date.now() - 90_000)).raw, true);
        // Too old for the default window, fresh for a realm that allows ten minutes.
        const { location } = await at(600, Date.now() - 300_000);
        expect(location.searchParams.get('code')).toBe('c0de');
      } finally {
        delete (fastify as { signInPolicy?: unknown }).signInPolicy;
      }
    });

    it('holds the answer to the client’s own sign-in policy, tightened while consent was shown (#1511)', async () => {
      const policy = (members: object) => ({
        signInPolicy: {
          methods: null,
          mfa: null,
          passkeyFirst: null,
          stepUp: { freshSignInSeconds: null },
          ...members,
        },
      });
      // The live session proved a password alone.
      const { raw } = await decide(answered(), {
        client: policy({ mfa: 'required' }),
      });

      expect(emitted('urn:qauth:event:step_up.required:v1-rc.0')).toEqual([
        { data: { reason: 'client_mfa_required' }, options: USER_EVENT },
      ]);
      expectNothingGranted();
      expectSignInInteraction(raw, true);

      // What the session meets already asks nothing.
      const { location } = await decide(answered(), {
        client: policy({ methods: ['password'] }),
      });
      expect(location.searchParams.get('code')).toBe('c0de');
    });

    it('holds a dangerous scope to the client’s shorter window (#1511)', async () => {
      fastify.signInPolicy = testSignInPolicy(
        {},
        { stepUp: { freshSignInSeconds: 60 } }
      );
      try {
        const { raw } = await decide(
          answered({
            query: { scope: 'openid write:notes' },
            step: stepFor(['openid', 'write:notes']),
          }),
          { authTime: Date.now() - 90_000 }
        );
        expectNothingGranted();
        expectSignInInteraction(raw, true);
      } finally {
        delete (fastify as { signInPolicy?: unknown }).signInPolicy;
      }
    });

    it('mints a harmless scope on a stale sign-in: no over-gating', async () => {
      const { location } = await decide(answered(), { authTime: STALE() });

      expect(location.searchParams.get('code')).toBe('c0de');
      expect(eventTypes()).not.toContain(
        'urn:qauth:event:step_up.required:v1-rc.0'
      );
    });

    it('sends a sign-in older than max_age to a fresh sign-in, inside the freshness window too', async () => {
      // max_age is enforced exactly, not widened by the window.
      const { raw } = await decide(answered({ query: { max_age: 30 } }), {
        authTime: Date.now() - 90_000,
      });

      expect(emitted('urn:qauth:event:step_up.required:v1-rc.0')).toEqual([
        {
          data: { reason: 'fresh_authentication_required', maxAge: 30 },
          options: USER_EVENT,
        },
      ]);
      expectNothingGranted();
      expectSignInInteraction(raw, true);
    });

    it('mints within max_age', async () => {
      const { location } = await decide(answered({ query: { max_age: 300 } }), {
        authTime: Date.now() - 90_000,
      });

      expect(location.searchParams.get('code')).toBe('c0de');
    });

    describe('a native_backend client (ADR-017 Decision 9, #633)', () => {
      const NATIVE: Partial<TestClient> = {
        grantTypes: ['authorization_code', 'refresh_token'],
        tokenEndpointAuthMethod: 'private_key_jwt',
        firstPartyProfile: 'native_backend',
        firstPartyPolicy: { flows: ['login'] },
        isAgent: false,
        metadata: null,
      };

      it('sends a stale sign-in to a fresh sign-in, whatever prompt the request says', async () => {
        for (const prompt of [undefined, 'consent'] as const) {
          vi.clearAllMocks();
          continueInteraction.mockResolvedValue({
            id: NEXT_ID,
            expiresAt: 1_700_000_900_000,
          });
          const { raw } = await decide(answered({ query: { prompt } }), {
            client: NATIVE,
            authTime: STALE(),
          });

          expect(
            emitted('urn:qauth:event:step_up.required:v1-rc.0')[0]?.data,
            String(prompt)
          ).toMatchObject({ reason: 'native_profile_login_required' });
          expectNothingGranted();
          expectSignInInteraction(raw, true);
        }
      });

      it('mints on a fresh sign-in', async () => {
        const { location } = await decide(answered(), { client: NATIVE });

        expect(location.searchParams.get('code')).toBe('c0de');
        expect(eventTypes()).not.toContain(
          'urn:qauth:event:step_up.required:v1-rc.0'
        );
      });
    });
  });

  describe('the agent scope-mode cap (ADR-007 §2, #184)', () => {
    it('refuses a scope over the agent’s cap with invalid_scope, though its allowlist holds it', async () => {
      const { location } = await decide(
        answered({
          query: { scope: 'agent:exec' },
          step: stepFor(['agent:exec'], [], { agent: true }),
        }),
        {
          client: {
            isAgent: true,
            maxAgentMode: 'readonly',
            scopes: ['agent:readonly', 'agent:exec', 'email'],
          },
        }
      );

      expectClientError(location, 'invalid_scope');
      expect(emitted('urn:qauth:event:consent.denied:v1-rc.0')).toEqual([
        {
          data: { error: 'invalid_scope', reason: 'agent_scope_mode_exceeded' },
          options: USER_EVENT,
        },
      ]);
      expectNothingGranted();
    });

    it('refuses any agent scope for a client that is no agent, though its allowlist holds it', async () => {
      const { location } = await decide(
        answered({
          query: { scope: 'agent:readonly' },
          step: stepFor(['agent:readonly']),
        }),
        { client: { scopes: ['agent:readonly', 'email'] } }
      );

      expectClientError(location, 'invalid_scope');
      expect(
        emitted('urn:qauth:event:consent.denied:v1-rc.0')[0]?.data
      ).toEqual({
        error: 'invalid_scope',
        reason: 'agent_scope_mode_exceeded',
      });
      expectNothingGranted();
    });
  });

  it('refuses a QAuth API audience the client no longer lists with invalid_target (#509)', async () => {
    const audience = 'urn:qauth:aud:admin:v1-rc.0';
    const { location } = await decide(
      answered({
        query: { resource: [audience] },
        step: stepFor(['openid', 'email'], [audience]),
      })
    );

    expectClientError(location, 'invalid_target');
    expect(emitted('urn:qauth:event:consent.denied:v1-rc.0')).toEqual([
      {
        data: {
          error: 'invalid_target',
          reason: 'reserved_audience_not_listed',
        },
        options: USER_EVENT,
      },
    ]);
    expectNothingGranted();
  });

  describe('the agents the code may give (ADR-014 §11, #1687, #1714)', () => {
    const LEAD = {
      isAgent: true,
      maxAgentMode: 'readonly',
      spawnAllowlist: ['reviewer', 'tester'],
    };
    const TESTER = 'https://tester.example.com/';
    /** The answer to a step that showed `agents` in an audience that named the client too. */
    const answerTo = (
      agents: readonly string[],
      resources: readonly string[] = [],
      client: Record<string, unknown> = {},
      audience: readonly string[] = ['notes-app', ...agents]
    ) =>
      decide(
        answered({
          query: { resource: [...resources] },
          step: treeStepFor(
            ['openid', 'email'],
            { agents: agentTypes(...agents) },
            resources,
            { spawnAudience: audience }
          ),
        }),
        { client: { ...LEAD, ...client } }
      );
    /** What the code minted for that answer holds. */
    const minted = async (
      ...of: Parameters<typeof answerTo>
    ): Promise<unknown> => {
      const { location } = await answerTo(...of);
      expect(location.searchParams.get('code')).toBe('c0de');
      const grant = mintAuthorizationCode.mock.calls[0]?.[1];
      return (grant as { spawnAudience: unknown }).spawnAudience;
    };

    beforeEach(() => {
      env.AUTHORITY_TREE_ENABLED = true;
      agentTypesAmong.mockResolvedValue(agentTypes('reviewer', 'tester'));
      decideAuthorization.mockResolvedValue({
        kind: 'consent',
        scopes: ['openid', 'email'],
        resources: [],
        agent: null,
      });
    });
    afterEach(() => {
      env.AUTHORITY_TREE_ENABLED = false;
    });

    it('are those the step showed', async () => {
      expect(await minted(['reviewer', 'tester'])).toEqual([
        'notes-app',
        'reviewer',
        'tester',
      ]);
    });

    it.each([
      ['was listed since', ['reviewer']],
      ['was taken off the list', ['reviewer', 'tester', 'gone']],
      ['took the place of another', ['reviewer', 'gone']],
    ])(
      'are none while one %s: the person is asked again',
      async (_what, shown) => {
        const { raw } = await answerTo(shown);
        expect(expectAskedAgain(raw)).toMatchObject({
          audience: ['notes-app', 'reviewer', 'tester'],
          agent: {
            tree: {
              agents: [{ client_id: 'reviewer' }, { client_id: 'tester' }],
            },
          },
        });
        expect(realmRequest.log.warn).toHaveBeenCalled();
      }
    );

    it('hold a type the step showed as a resource of the request', async () => {
      agentTypesAmong.mockResolvedValue(agentTypes('reviewer', TESTER));
      expect(
        await minted(['reviewer', TESTER], [TESTER], {
          spawnAllowlist: ['reviewer', TESTER],
        })
      ).toEqual(['notes-app', 'reviewer', TESTER]);
    });

    it('are none while the client itself came to the audience: the person is asked again', async () => {
      agentTypesAmong.mockResolvedValue([]);
      const { raw } = await answerTo([], [], { spawnAllowlist: ['gone'] }, []);
      expect(expectAskedAgain(raw)).toMatchObject({ audience: ['notes-app'] });
    });
  });

  describe('the end of an agent’s grant (#1714)', () => {
    const AGENT = { isAgent: true, maxAgentMode: 'readonly' };
    const authTime = NOW_FRESH();
    const { expiresAt } = liveSession(authTime);
    const mintedEnd = async (endsAt: number | null) => {
      await decide(
        answered({ step: treeStepFor(['openid', 'email'], { endsAt }) }),
        { client: AGENT, authTime }
      );
      const grant = defined(mintAuthorizationCode.mock.calls[0])[1];
      return (grant as { sessionExpiresAt: number | null }).sessionExpiresAt;
    };

    beforeEach(() => {
      env.AUTHORITY_TREE_ENABLED = true;
    });
    afterEach(() => {
      env.AUTHORITY_TREE_ENABLED = false;
    });

    it('is no later than the one the step showed', async () => {
      expect(await mintedEnd(expiresAt - 60_000)).toBe(expiresAt - 60_000);
    });

    it('is the session’s where that is sooner, and where the step showed none', async () => {
      expect(await mintedEnd(expiresAt + 60_000)).toBe(expiresAt);
      mintAuthorizationCode.mockClear();
      expect(await mintedEnd(null)).toBe(expiresAt);
    });
  });

  describe('a client that changed whether it is an agent since the step (ADR-014 §11, #845)', () => {
    it('grants an agent the step did not name as one nothing, and shows the step it needs now', async () => {
      decideAuthorization.mockResolvedValue({
        kind: 'consent',
        scopes: ['openid', 'email'],
        resources: [],
        agent: null,
      });

      const { raw, target } = await decide(
        answered({ step: stepFor(['openid', 'email']) }),
        {
          client: { isAgent: true, maxAgentMode: 'readonly' },
        }
      );

      expectNothingGranted();
      expect(decideAuthorization).toHaveBeenCalledWith(
        fastify,
        realmRequest,
        target,
        expect.objectContaining({ client_id: REQUEST.client_id }),
        expect.objectContaining({ sid: 'sid-1', userId: 'user-1' })
      );
      expect(raw).toBe(`${ISS}${ceremonyPagePath(NEXT_ID)}`);
      // The new consent step names the client as the agent it is now.
      expect(continueInteraction.mock.calls[0]?.[3]).toMatchObject({
        step: { name: CONSENT_STEP, params: { agent: {} } },
      });
      expect(realmRequest.log.warn).toHaveBeenCalled();
    });

    it('grants a client the step named as an agent, and is no longer, nothing, and goes where the decision says', async () => {
      decideAuthorization.mockResolvedValue({
        kind: 'code',
        location:
          'https://notes.example.com/callback?code=n3w&state=af0ifjsldkj',
      });

      const { raw } = await decide(
        answered({ step: stepFor(['openid', 'email'], [], { agent: true }) })
      );

      expectNothingGranted();
      expect(decideAuthorization).toHaveBeenCalledOnce();
      expect(raw).toBe(
        'https://notes.example.com/callback?code=n3w&state=af0ifjsldkj'
      );
      expect(eventTypes()).not.toContain(
        'urn:qauth:event:consent.denied:v1-rc.0'
      );
    });
  });

  it('refuses a shown scope the client’s allowlist no longer holds with invalid_scope (#150)', async () => {
    // An owner removed `email` from the client since the step was shown.
    const { location } = await decide(answered(), {
      client: { scopes: ['openid'] },
    });

    expectClientError(location, 'invalid_scope');
    expect(emitted('urn:qauth:event:consent.denied:v1-rc.0')).toEqual([
      {
        data: { error: 'invalid_scope', reason: 'consent_scope_mismatch' },
        options: USER_EVENT,
      },
    ]);
    expectNothingGranted();
  });

  it('refuses a step whose resources are not the request’s with invalid_target', async () => {
    const { location } = await decide(
      answered({
        step: stepFor(['openid', 'email'], ['https://api.example.com/v1']),
      })
    );

    expectClientError(location, 'invalid_target');
    expect(emitted('urn:qauth:event:consent.denied:v1-rc.0')).toEqual([
      {
        data: { error: 'invalid_target', reason: 'consent_resource_mismatch' },
        options: USER_EVENT,
      },
    ]);
    expectNothingGranted();
  });

  it('sends the request to a sign-in when the account was disabled since, carrying no session', async () => {
    checkAuthorizationRequest.mockResolvedValue({
      kind: 'checked',
      target: TARGET,
    });
    liveBrowserSession.mockResolvedValue(null);

    const raw = await finishConsent(
      fastify,
      realmRequest,
      reply,
      answered(),
      mailer
    );

    expectNothingGranted();
    expect(decideAuthorization).not.toHaveBeenCalled();
    expectSignInInteraction(raw, false);
  });

  it('grants nothing when the session ended under the request, and sends it to a sign-in', async () => {
    mintAuthorizationCode.mockResolvedValue('session_ended');

    const { raw } = await decide(answered());

    expect(mintAuthorizationCode).toHaveBeenCalledOnce();
    expect(upsertGrant).not.toHaveBeenCalled();
    expect(eventTypes()).toEqual([
      'urn:qauth:event:authorization.failed:v1-rc.0',
    ]);
    expect(emitted('urn:qauth:event:authorization.failed:v1-rc.0')).toEqual([
      {
        data: {
          error: 'login_required',
          reason: 'session_ended_during_authorization',
        },
        options: USER_EVENT,
      },
    ]);
    expectSignInInteraction(raw, false);
  });
});

describe('cancelAuthorization', () => {
  it('checks the request again, then redirects with access_denied, its state and iss', async () => {
    const location = new URL(
      await cancelAuthorization(fastify, realmRequest, REQUEST)
    );

    expect(checkAuthorizationRequest).toHaveBeenCalledWith(
      fastify,
      realmRequest,
      REQUEST
    );
    expect(`${location.origin}${location.pathname}`).toBe(REQUEST.redirect_uri);
    expect(location.searchParams.get('error')).toBe('access_denied');
    expect(location.searchParams.get('state')).toBe(REQUEST.state);
    expect(location.searchParams.get('iss')).toBe(REALM.issuer);
  });

  it('throws what the checks throw: no redirect for a client disabled since', async () => {
    const refused = new Error('client is disabled');
    checkAuthorizationRequest.mockRejectedValue(refused);

    await expect(
      cancelAuthorization(fastify, realmRequest, REQUEST)
    ).rejects.toBe(refused);
  });
});
