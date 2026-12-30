import {
  stepUrn,
  upstreamStartPath,
} from '@qauth-labs/shared-interaction-contract';
import Fastify, { type FastifyInstance } from 'fastify';
import {
  serializerCompiler,
  validatorCompiler,
} from 'fastify-type-provider-zod';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../../config/env', () => ({
  env: {
    NODE_ENV: 'test',
    AUTHORIZE_RATE_LIMIT: 60,
    AUTHORIZE_RATE_LIMIT_LENIENT: 600,
    AUTHORIZE_RATE_WINDOW: 60,
    LOGIN_RATE_LIMIT: 5,
    LOGIN_RATE_WINDOW: 900,
  },
}));

const { advance, answerInteraction, find, start } = vi.hoisted(() => ({
  advance:
    vi.fn<
      (
        transaction: unknown,
        answer: unknown,
        context: Record<string, unknown>
      ) => Promise<unknown>
    >(),
  answerInteraction:
    vi.fn<
      (
        request: unknown,
        reply: unknown,
        answer: { readonly id: string; readonly revision: number },
        decide: (state: unknown) => Promise<unknown>
      ) => Promise<unknown>
    >(),
  find: vi.fn<(realmId: string, type: string) => Promise<unknown>>(),
  start: vi.fn<() => Promise<unknown>>(),
}));

vi.mock('../helpers/user-events', () => ({
  emitUserEvent: vi.fn(async () => undefined),
}));
// The store, the engine and the realm's providers have suites of their own:
// here only what the route hands them and answers with. The provider's start,
// what it leaves pending and the pages are the real ones.
vi.mock('../helpers/interaction', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../helpers/interaction')>()),
  answerInteraction,
  interactionFlowBinding: async () => 'f'.repeat(43),
}));
vi.mock('../helpers/interaction-engines', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../helpers/interaction-engines')>()),
  createInteractionEngines: () => ({ of: () => ({ advance }) }),
  decisionOf: (_reply: unknown, round: { readonly kind: string }) => ({
    kind: round.kind,
  }),
}));
vi.mock('../helpers/upstream-providers', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../helpers/upstream-providers')>()),
  upstreamProviderCatalog: () => ({ offered: async () => [], find }),
}));

import { defined } from '@qauth-labs/shared-testing/defined';

import { fixturePluginMethod } from '../../testing/auth-method-plugins';
import {
  testPolicyStore,
  testSignInPolicy,
} from '../../testing/realm-policies';
import { supplyRequestRealm, testRealm } from '../../testing/request-realm';
import { InteractionExpiredError } from '../helpers/interaction-expired';
import { emitUserEvent } from '../helpers/user-events';
import interactionUpstreamRoutes from './interaction-upstream';

/**
 * The start of an upstream provider an authorization request routes to (#639,
 * #670): `GET /interaction/v1-rc.0/upstream/<type>/start?interaction=<id>`
 * runs the interaction's first round and answers the waiting page. A provider
 * the realm has not, or has off, and an interaction that cannot start it
 * answer the one error page with the trace id, audited, and start nothing.
 */
describe('GET /interaction/v1-rc.0/upstream/:type/start (#639, #709)', () => {
  const REALM = testRealm({ id: 'realm-1' });
  const INTERACTION_ID = 'i'.repeat(43);
  const CEREMONY_PAGE = `${REALM.issuer}/ui/interaction/${INTERACTION_ID}`;
  const PROVIDER_URL = 'https://idp.example/authorize?client_id=q&state=s';
  const ENTRY = { provider: 'oidc_corp', name: 'Example Corp' };
  const FIRST_STEP = stepUrn('identifier');

  let app: FastifyInstance;
  /** The interaction's state, as its first round finds it. */
  let state: Record<string, unknown>;
  const redisSet = vi.fn(async (..._args: unknown[]) => 'OK');
  /** The realm's sign-in policy: every method allowed, unless a test sets another. */
  let signInPolicy: ReturnType<typeof testSignInPolicy>;

  beforeEach(async () => {
    vi.mocked(emitUserEvent).mockClear();
    redisSet.mockClear();
    signInPolicy = testSignInPolicy();
    state = {
      purpose: 'authorization',
      revision: 0,
      request: { client_id: 'app' },
      step: { name: FIRST_STEP, params: {}, alternatives: [] },
      signInTransaction: 'sealed-transaction',
    };
    start.mockReset();
    start.mockResolvedValue({
      redirectTo: PROVIDER_URL,
      transaction: { state: 's' },
      binding: 'b'.repeat(43),
    });
    find.mockReset();
    find.mockImplementation(async (_realmId, type) =>
      type === ENTRY.provider
        ? {
            entry: ENTRY,
            method: { ...fixturePluginMethod({ type }), start },
            hidden: true,
            marksVerified: true,
            trust: 't'.repeat(43),
            mapperKey: { providerType: type },
            context: async () => ({}),
          }
        : undefined
    );
    // The engine starts the provider the round is routed to, as the real one does.
    advance.mockReset();
    advance.mockImplementation(async (_transaction, _answer, context) => {
      const startUpstream = context['startUpstream'] as (
        entry: unknown
      ) => Promise<{
        readonly kind: string;
      }>;
      const started = await startUpstream(context['upstreamRoute']);
      return started.kind === 'started'
        ? { kind: 'upstream' }
        : { kind: 'step' };
    });
    answerInteraction.mockReset();
    answerInteraction.mockImplementation(
      async (_request, _reply, _answer, decide) => {
        await decide(state);
        return { kind: 'step' };
      }
    );

    app = Fastify({ logger: false, genReqId: () => 'req-639' });
    app.setValidatorCompiler(validatorCompiler);
    app.setSerializerCompiler(serializerCompiler);
    app.decorate('policyStore', testPolicyStore() as never);
    app.decorate('signInPolicy', signInPolicy);
    app.decorate('redis', { set: redisSet } as never);
    // The client, which decides whether the sign-in must be a new one.
    app.decorate('repositories', {
      oauthClients: {
        findByClientId: async () => ({
          scopes: [],
          environment: 'development',
        }),
      },
    } as never);
    app.decorateReply('cspNonce', null as never);
    app.addHook('onRequest', async (_request, reply) => {
      reply.cspNonce = { script: 'script-nonce', style: 'style-nonce' };
    });
    supplyRequestRealm(app, REALM);
    await app.register(interactionUpstreamRoutes);
    await app.ready();
  });

  afterEach(async () => {
    await app.close();
  });

  const open = (type = ENTRY.provider, interaction = INTERACTION_ID) =>
    app.inject({ method: 'GET', url: upstreamStartPath(type, interaction) });

  /** The one error page, and the refusal recorded with `reason`, once. */
  function expectRefused(
    response: Awaited<ReturnType<typeof open>>,
    reason: string
  ): void {
    expect(response.statusCode).toBe(400);
    expect(response.headers['content-type']).toContain('text/html');
    expect(response.headers['cache-control']).toBe('no-store');
    expect(response.headers.location).toBeUndefined();
    expect(response.body).toContain('We could not sign you in');
    expect(response.body).toContain('trace id: <code>req-639</code>');
    expect(response.body).not.toContain('idp.example');
    expect(vi.mocked(emitUserEvent)).toHaveBeenCalledExactlyOnceWith(
      expect.anything(),
      'urn:qauth:event:user.sign_in_failed:v1-rc.0',
      { method: 'upstream', reason },
      expect.objectContaining({ realmId: REALM.id, userId: null })
    );
  }

  it('starts a provider the realm has on, hidden or not, in the interaction’s first round', async () => {
    const response = await open();

    expect(response.statusCode).toBe(200);
    expect(response.headers['cache-control']).toBe('no-store');
    expect(find).toHaveBeenCalledWith(REALM.id, 'oidc_corp');
    // The first round, which nobody has answered: no answer, routed to the provider.
    expect(answerInteraction).toHaveBeenCalledExactlyOnceWith(
      expect.anything(),
      expect.anything(),
      { id: INTERACTION_ID, revision: 0 },
      expect.any(Function)
    );
    expect(advance).toHaveBeenCalledExactlyOnceWith(
      'sealed-transaction',
      null,
      expect.objectContaining({ upstreamRoute: ENTRY, client: { id: 'app' } })
    );
    // The waiting page: on to the provider, with the ceremony page as the way back.
    const redirect = PROVIDER_URL.replace(/&/g, '&amp;');
    expect(response.body).toContain(
      `<meta http-equiv="refresh" content="0;url=${redirect}" />`
    );
    expect(response.body).toContain('Continue to Example Corp');
    expect(response.body).toContain(`href="${CEREMONY_PAGE}"`);
    expect(vi.mocked(emitUserEvent)).not.toHaveBeenCalled();
  });

  it('keeps what the provider started, bound to the interaction and its flow cookie, for ten minutes', async () => {
    await open();

    expect(redisSet).toHaveBeenCalledExactlyOnceWith(
      expect.stringMatching(/^upstream-sign-in:realm-1:[0-9a-f]{64}$/),
      expect.any(String),
      'EX',
      600
    );
    expect(JSON.parse(String(defined(redisSet.mock.calls[0])[1]))).toEqual({
      v: 1,
      realmId: REALM.id,
      type: 'oidc_corp',
      binding: 'b'.repeat(43),
      transaction: { state: 's' },
      interactionId: INTERACTION_ID,
      revision: 1,
      flowBinding: 'f'.repeat(43),
      startedAt: expect.any(Number),
    });
  });

  it('refuses a provider the realm has not, or has off, before it reads the interaction', async () => {
    const response = await open('oidc_other');

    expectRefused(response, 'upstream_unavailable');
    expect(answerInteraction).not.toHaveBeenCalled();
  });

  it('refuses a provider while the realm does not allow upstream sign-in (#1504)', async () => {
    Object.assign(
      signInPolicy,
      testSignInPolicy({ methods: ['password', 'passkey'] })
    );

    expectRefused(await open(), 'upstream_unavailable');
    expect(answerInteraction).not.toHaveBeenCalled();
    expect(start).not.toHaveBeenCalled();
  });

  it('refuses an interaction that is gone, or is not this browser’s, with no way back to it', async () => {
    answerInteraction.mockRejectedValue(new InteractionExpiredError());
    const response = await open();

    expectRefused(response, 'interaction_expired');
    expect(response.body).not.toContain(INTERACTION_ID);
    expect(start).not.toHaveBeenCalled();
  });

  it('refuses an interaction of another purpose', async () => {
    state = { ...state, purpose: 'logout' };

    expectRefused(await open(), 'transaction_mismatch');
    expect(start).not.toHaveBeenCalled();
  });

  it('starts only the provider a requested link names, before it proved anyone (#670)', async () => {
    for (const upstreamLink of [
      { state: 'requested', provider: 'oidc_other' },
      { state: 'signing_in', provider: 'oidc_corp' },
      { state: 'choosing', provider: 'oidc_corp' },
    ]) {
      vi.mocked(emitUserEvent).mockClear();
      state = { ...state, upstreamLink };
      expectRefused(await open(), 'transaction_mismatch');
    }
    expect(start).not.toHaveBeenCalled();

    state = {
      ...state,
      upstreamLink: { state: 'requested', provider: 'oidc_corp' },
    };
    expect((await open()).statusCode).toBe(200);
    expect(start).toHaveBeenCalledOnce();
  });

  it('answers the error page, with the way back, for a provider that cannot start', async () => {
    start.mockRejectedValue(new Error('the provider is down'));
    const response = await open();

    // The engine audited it: the route records no second refusal.
    expect(response.statusCode).toBe(400);
    expect(response.body).toContain('We could not sign you in');
    expect(response.body).toContain(`href="${CEREMONY_PAGE}"`);
    expect(vi.mocked(emitUserEvent)).not.toHaveBeenCalled();
    expect(redisSet).not.toHaveBeenCalled();
  });

  it('starts nothing twice: a reload finds the interaction moved on', async () => {
    // The store answers the interaction's step without a round.
    answerInteraction.mockResolvedValue({ kind: 'step' });

    expectRefused(await open(), 'interaction_expired');
    expect(start).not.toHaveBeenCalled();
  });

  it('needs the interaction’s id', async () => {
    const response = await app.inject({
      method: 'GET',
      url: '/interaction/v1-rc.0/upstream/oidc_corp/start',
    });
    expect(response.statusCode).toBe(400);
    expect(find).not.toHaveBeenCalled();
  });
});
