import type { RealmSignInPolicy } from '@qauth-labs/fastify-plugin-sign-in-engine';
import { stepUrn } from '@qauth-labs/shared-interaction-contract';
import { defined } from '@qauth-labs/shared-testing/defined';
import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import { beforeEach, describe, expect, it, vi } from 'vitest';

import { testSignInPolicy } from '../../testing/realm-policies';
import { testRealm } from '../../testing/request-realm';
import type { AuthorizeQuery } from '../schemas/oauth';
import type { BackgroundTasks } from './background-tasks';
import { createInteractionEngines, decisionOf } from './interaction-engines';
import { passkeyFirstStarter } from './passkey-first';
import { roundEnvironment } from './round-limits';

vi.mock('./interaction-engines', () => ({
  createInteractionEngines: vi.fn(),
  decisionOf: vi.fn(),
}));
vi.mock('./round-limits', () => ({
  roundEnvironment: vi.fn(async () => 'production'),
}));
vi.mock('./account-policies', () => ({
  accountPoliciesOf: vi.fn(() => ({ requireVerifiedAccount: true })),
}));
vi.mock('./user-events', () => ({ emitUserEvent: vi.fn() }));

const REALM = testRealm({ id: 'realm-1' });
const WEBAUTHN_GET = stepUrn('webauthn_get');
const STEP = {
  name: WEBAUTHN_GET,
  params: { challenge: 'c'.repeat(43), rpId: 'auth.example.com' },
  alternatives: [stepUrn('password'), stepUrn('identifier')],
};
const TRANSACTION = { id: 'tx-1' };

const request = { headers: {}, ip: '203.0.113.7' } as unknown as FastifyRequest;
const reply = {} as FastifyReply;
const tasks = {} as BackgroundTasks;

function query(extra: Partial<AuthorizeQuery> = {}): AuthorizeQuery {
  return {
    client_id: 'client-1',
    response_type: 'code',
    ...extra,
  } as AuthorizeQuery;
}

/**
 * Passkey-first on the hosted pages (#651; ADR-017 Decision 4): a sign-in
 * with no `login_hint` starts at the engine's first round, which asks for a
 * discoverable passkey, and a registration with none at a registration's
 * first round, which offers a passkey to create (#655); one with a hint, or
 * with passkey sign-in off, starts at the identifier step, as every sign-in
 * did.
 */
describe('passkeyFirstStarter (#651)', () => {
  const advance = vi.fn();
  const of = vi.fn(() => ({ advance }));
  const forRequest = vi.fn(
    async (_request: unknown, rounds: () => Promise<unknown>) => rounds()
  );
  const warn = vi.fn();
  const fastify = (
    passkeySignIn: boolean,
    methods?: RealmSignInPolicy['methods']
  ) =>
    ({
      passkeySignIn,
      log: { warn },
      signInPolicy: testSignInPolicy(methods === undefined ? {} : { methods }),
    }) as unknown as FastifyInstance;

  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(createInteractionEngines).mockReturnValue({
      of,
      forRequest,
    } as never);
    advance.mockResolvedValue({ kind: 'step' });
    vi.mocked(decisionOf).mockReturnValue({
      kind: 'step',
      step: STEP,
      personal: {},
      signInTransaction: TRANSACTION,
    } as never);
  });

  it('starts a sign-in with no hint at the engine’s first round, which reads no account', async () => {
    const start = passkeyFirstStarter(fastify(true), tasks);

    const first = await start(request, reply, REALM, query(), false);

    expect(first).toEqual({
      step: STEP,
      personal: {},
      signInTransaction: TRANSACTION,
    });
    expect(of).toHaveBeenCalledWith(true);
    expect(advance).toHaveBeenCalledTimes(1);
    const [transaction, answer, context] = defined(advance.mock.calls[0]);
    expect(transaction).toBeNull();
    expect(answer).toBeNull();
    expect(context).toMatchObject({
      realm: { id: REALM.id },
      client: { id: 'client-1' },
      environment: 'production',
      // An authorization request's interaction: the flows may switch (#1079).
      switchFlows: true,
    });
    expect(context).not.toHaveProperty('freshSignIn');
    expect(context).not.toHaveProperty('flow');
    // The transport can start a provider, so the round offers them.
    expect(typeof context.startUpstream).toBe('function');
    expect(roundEnvironment).toHaveBeenCalledWith(
      expect.anything(),
      REALM,
      'client-1'
    );
  });

  it('starts a registration with no hint at a registration’s first round (#655)', async () => {
    const start = passkeyFirstStarter(fastify(true), tasks);

    const first = await start(
      request,
      reply,
      REALM,
      query({ prompt: 'create' }),
      false
    );

    expect(first).toEqual({
      step: STEP,
      personal: {},
      signInTransaction: TRANSACTION,
    });
    expect(advance).toHaveBeenCalledTimes(1);
    const [transaction, answer, context] = defined(advance.mock.calls[0]);
    expect(transaction).toBeNull();
    expect(answer).toBeNull();
    expect(context).toMatchObject({
      realm: { id: REALM.id },
      flow: 'register',
    });
    expect(context).not.toHaveProperty('freshSignIn');
  });

  it('asks the round for a fresh sign-in under prompt=login or max_age', async () => {
    const start = passkeyFirstStarter(fastify(true), tasks);

    await start(request, reply, REALM, query({ prompt: 'login' }), false);
    await start(request, reply, REALM, query({ max_age: 0 }), false);

    for (const call of advance.mock.calls)
      expect(call[2]).toMatchObject({ freshSignIn: true });
  });

  it('asks the first round of a set-up for a fresh sign-in that binds a passkey, with no switch to a registration (#1108)', async () => {
    const start = passkeyFirstStarter(fastify(true), tasks);

    await start(
      request,
      reply,
      REALM,
      query({ qauth_action: 'setup_passkey' }),
      false
    );

    const context = advance.mock.calls[0]?.[2];
    expect(context).toMatchObject({ freshSignIn: true, enrol: 'passkey' });
    expect(context).not.toHaveProperty('switchFlows');
  });

  it('builds the engines once, on the first request', async () => {
    const start = passkeyFirstStarter(fastify(true), tasks);

    await start(request, reply, REALM, query(), false);
    await start(request, reply, REALM, query(), false);

    expect(createInteractionEngines).toHaveBeenCalledTimes(1);
    expect(createInteractionEngines).toHaveBeenCalledWith(expect.anything(), {
      tasks,
    });
  });

  it.each([
    ['a login_hint', true, { login_hint: 'ada@example.com' }],
    [
      'a login_hint at a registration',
      true,
      { prompt: 'create', login_hint: 'ada@example.com' },
    ],
    ['passkey sign-in off', false, {}],
    ['passkey sign-in off at a registration', false, { prompt: 'create' }],
  ] as const)(
    'starts at the identifier step with %s, running no round',
    async (_, on, extra) => {
      const start = passkeyFirstStarter(fastify(on), tasks);

      const asked = query(extra as Partial<AuthorizeQuery>);
      expect(
        await start(
          request,
          reply,
          REALM,
          asked,
          asked.login_hint !== undefined
        )
      ).toBeNull();
      expect(advance).not.toHaveBeenCalled();
      expect(createInteractionEngines).not.toHaveBeenCalled();
    }
  );

  it.each([
    ['a sign-in with a login_hint', { login_hint: 'ada@example.com' }],
    ['a sign-in that pre-selects the signed-in account', {}],
    [
      'a registration with a login_hint',
      { prompt: 'create', login_hint: 'ada@example.com' },
    ],
  ] as const)(
    'runs the first round of %s in a realm that allows no password: no address leads anywhere (#1504)',
    async (_, extra) => {
      const start = passkeyFirstStarter(
        fastify(true, ['passkey', 'upstream']),
        tasks
      );

      expect(
        await start(
          request,
          reply,
          REALM,
          query(extra as Partial<AuthorizeQuery>),
          true
        )
      ).toEqual({ step: STEP, personal: {}, signInTransaction: TRANSACTION });
      expect(advance).toHaveBeenCalledOnce();
    }
  );

  it('starts at the identifier step when the first round offers no step', async () => {
    advance.mockResolvedValue({ kind: 'refused', reason: 'unavailable' });
    const start = passkeyFirstStarter(fastify(true), tasks);

    expect(await start(request, reply, REALM, query(), false)).toBeNull();
    expect(warn).toHaveBeenCalled();
    expect(decisionOf).not.toHaveBeenCalled();
  });
});
