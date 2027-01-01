import { createHash } from 'node:crypto';

import { DEFAULT_SIGN_IN_POLICY } from '@qauth-labs/fastify-plugin-sign-in-engine';
import {
  FLOW_COOKIE_NAME,
  stepUrn,
} from '@qauth-labs/shared-interaction-contract';
import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import { beforeEach, describe, expect, it, vi } from 'vitest';

import { fixturePluginMethod } from '../../testing/auth-method-plugins';
import { testSignInPolicy } from '../../testing/realm-policies';
import { testRealm } from '../../testing/request-realm';
import { flowBindingOf, mintFlowSecret } from './flow-cookie';
import { InteractionExpiredError } from './interaction-expired';
import { upstreamProviderTrustOf } from './upstream-provider-trust';
import type { UpstreamProviderCatalog } from './upstream-providers';
import {
  decideUpstreamLinkChoice,
  lookUpAccount,
  resolveUpstreamAccount,
  upstreamCallbackRateLimit,
  type UpstreamLinkChoice,
  upstreamRouteHost,
  upstreamRouteType,
} from './upstream-sign-in';
import { emitUserEvent } from './user-events';

const { answerInteraction } = vi.hoisted(() => ({
  answerInteraction:
    vi.fn<
      (
        request: unknown,
        reply: unknown,
        answer: unknown,
        decide: (state: unknown) => Promise<unknown>
      ) => Promise<unknown>
    >(),
}));
// The interaction store is `interaction.test.ts`'s: here only what a callback decides in it.
vi.mock('./interaction', async (importOriginal) => ({
  ...(await importOriginal<typeof import('./interaction')>()),
  answerInteraction,
}));

vi.mock('../../config/env', () => ({
  env: {
    NODE_ENV: 'test',
    LOGIN_RATE_LIMIT: 5,
    LOGIN_RATE_WINDOW: 900,
    REGISTRATION_RATE_LIMIT: 3,
    REGISTRATION_RATE_WINDOW: 3600,
    RATE_LIMIT_MAX: 100,
    RATE_LIMIT_WINDOW: 60,
  },
}));

vi.mock('./user-events', () => ({
  emitUserEvent: vi.fn(async () => undefined),
}));

/**
 * The callback host of the upstream sign-in flow (#639): what a provider's
 * start left pending is handed only to the browser whose flow cookie the
 * start bound, once. A callback replayed in another browser, or forged,
 * spends nothing; a callback with nothing pending, a cancel and a provider
 * error never reach the client.
 */
describe('upstreamRouteHost (#639)', () => {
  const REALM = testRealm({ id: 'realm-1' });
  const BINDING = 'b'.repeat(43);
  const INTERACTION_ID = 'i'.repeat(43);
  /** The ceremony page of the interaction the sign-in was started in: the way back. */
  const CEREMONY_PAGE = `${REALM.issuer}/ui/interaction/${INTERACTION_ID}`;
  /** The step the person picked the provider at. */
  const PICKED_AT = {
    name: stepUrn('identifier'),
    params: {},
    alternatives: [stepUrn('upstream')],
    alternativeParams: {
      [stepUrn('upstream')]: {
        providers: [{ provider: 'oidc_corp', name: 'Example Corp' }],
      },
    },
  };
  /** What the live interaction was answered with. */
  const decided: unknown[] = [];
  const method = fixturePluginMethod({ type: 'oidc_corp' });
  const store = new Map<string, string>();
  const redis = {
    get: vi.fn(async (key: string) => store.get(key) ?? null),
    getdel: vi.fn(async (key: string) => {
      const value = store.get(key) ?? null;
      store.delete(key);
      return value;
    }),
    set: vi.fn(async (key: string, value: string) => {
      store.set(key, value);
      return 'OK';
    }),
  };
  const catalog: UpstreamProviderCatalog = {
    offered: vi.fn(async () => []),
    linkable: vi.fn(async () => []),
    find: vi.fn(async (_realmId: string, type: string) =>
      type === method.type
        ? {
            entry: { provider: method.type, name: 'Example Corp' },
            method,
            hidden: false,
            marksVerified: true,
            trust: 't'.repeat(43),
            mapperKey: { providerType: method.type },
            context: async () => {
              throw new Error('no context in this test');
            },
          }
        : undefined
    ),
    // The sign-in speaks to the provider: it never takes one without its context.
    describe: vi.fn(async () => undefined),
  };
  // The realm's ceremony app error page (#1106), which a test may set.
  const policies = { errorPage: null as string | null };
  const policyStore = {
    ofRealm: vi.fn(() => ({
      policies: { ceremonyApp: { errorPage: policies.errorPage } },
    })),
  };
  const host = upstreamRouteHost(
    { redis, log: { error: vi.fn(), warn: vi.fn() }, policyStore } as never,
    {
      catalog,
      engines: () => {
        throw new Error('no engine in this test');
      },
    }
  );

  /** What a start of `type` left pending, bound to the flow cookie `secret`. */
  function park(secret: string, type = method.type): string {
    const key = `upstream-sign-in:${REALM.id}:${createHash('sha256').update(BINDING).digest('hex')}`;
    store.set(
      key,
      JSON.stringify({
        v: 1,
        realmId: REALM.id,
        type,
        binding: BINDING,
        transaction: {
          state: 'state-1',
          nonce: 'nonce-1',
          codeVerifier: 'verifier-1',
        },
        interactionId: INTERACTION_ID,
        revision: 1,
        flowBinding: flowBindingOf(secret),
      })
    );
    return key;
  }

  /** A callback request in a browser holding the flow cookie `secret`, or none. */
  function callback(secret?: string): FastifyRequest {
    return {
      headers:
        secret === undefined ? {} : { cookie: `${FLOW_COOKIE_NAME}=${secret}` },
      realm: REALM,
      id: 'req-639',
      log: { error: vi.fn(), warn: vi.fn(), info: vi.fn() },
    } as unknown as FastifyRequest;
  }

  function reply() {
    const sent: {
      status?: number;
      body?: string;
      headers: Record<string, string>;
    } = {
      headers: {},
    };
    const value = {
      cspNonce: { script: 'script-nonce', style: 'style-nonce' },
      header: vi.fn((name: string, header: string) => {
        sent.headers[name.toLowerCase()] = header;
        return value;
      }),
      code: vi.fn((status: number) => {
        sent.status = status;
        return value;
      }),
      send: vi.fn((body: string) => {
        sent.body = body;
        return value;
      }),
      redirect: vi.fn(),
    };
    return {
      reply: value as unknown as FastifyReply,
      sent,
      redirect: value.redirect,
    };
  }

  beforeEach(() => {
    store.clear();
    policies.errorPage = null;
    redis.getdel.mockClear();
    vi.mocked(emitUserEvent).mockClear();
    decided.length = 0;
    // An interaction still live: it is decided at the step the provider was picked at.
    answerInteraction.mockReset();
    answerInteraction.mockImplementation(
      async (_request, _reply, _answer, decide) => {
        const decision = await decide({
          purpose: 'authorization',
          request: { client_id: 'app' },
          step: PICKED_AT,
          personal: {},
        });
        decided.push(decision);
        return decision;
      }
    );
  });

  it('hands the pending sign-in once, to the browser whose flow cookie its start bound', async () => {
    const secret = mintFlowSecret();
    park(secret);

    expect(
      await host.peekTransaction(method, callback(secret), BINDING)
    ).toEqual({
      binding: BINDING,
      transaction: {
        state: 'state-1',
        nonce: 'nonce-1',
        codeVerifier: 'verifier-1',
      },
    });
    expect(
      await host.takeTransaction(method, callback(secret), BINDING)
    ).toMatchObject({
      binding: BINDING,
    });
    // Taken: a second callback with the same state finds nothing.
    expect(
      await host.takeTransaction(method, callback(secret), BINDING)
    ).toBeUndefined();
  });

  it('leaves it alone for a callback replayed in another browser', async () => {
    const secret = mintFlowSecret();
    const key = park(secret);

    for (const other of [mintFlowSecret(), undefined]) {
      expect(
        await host.peekTransaction(method, callback(other), BINDING)
      ).toBeUndefined();
      expect(
        await host.takeTransaction(method, callback(other), BINDING)
      ).toBeUndefined();
    }
    expect(store.has(key)).toBe(true);
    expect(redis.getdel).not.toHaveBeenCalledWith(key);
    // The browser that started it still completes it.
    expect(
      await host.takeTransaction(method, callback(secret), BINDING)
    ).toBeDefined();
  });

  describe('the callback rate limit', () => {
    interface Limit {
      readonly rateLimit: {
        readonly max: number;
        readonly timeWindow: number;
        readonly keyGenerator: (
          request: FastifyRequest
        ) => Promise<string> | string;
      };
    }
    const limitOf = (verb: 'GET' | 'POST') => {
      const route = method.routes?.find((declared) => declared.method === verb);
      if (route === undefined)
        throw new Error(`the fixture declares no ${verb} route`);
      return upstreamCallbackRateLimit(
        { redis, log: { error: vi.fn(), warn: vi.fn() } } as never,
        route
      ) as unknown as Limit;
    };
    const at = (
      secret: string | undefined,
      state: string,
      type = method.type
    ) =>
      Object.assign(callback(secret), {
        ip: '192.0.2.7',
        url: `/upstream/${type}/callback?state=${state}`,
        query: { state },
      });

    it('counts a callback of a sign-in this browser started apart from every other', async () => {
      const { rateLimit } = limitOf('GET');
      expect(rateLimit).toMatchObject({ max: 5, timeWindow: 900_000 });
      const secret = mintFlowSecret();
      const key = park(secret);

      const own = await rateLimit.keyGenerator(at(secret, BINDING));
      const others = await Promise.all(
        [
          // What another page makes this browser load: no state it could know.
          at(secret, 'made-up'),
          at(secret, 'c'.repeat(43)),
          at(secret, ''),
          // A callback of a sign-in started in another browser, or with no cookie.
          at(mintFlowSecret(), BINDING),
          at(undefined, BINDING),
          at(secret, BINDING, 'oidc_other'),
        ].map(async (request) => rateLimit.keyGenerator(request))
      );
      expect(new Set(others)).toEqual(new Set([`${own}:not-started-here`]));
      // Counting takes nothing: the callback still completes.
      expect(store.has(key)).toBe(true);
    });

    it('gives the form post, which is sent on as a GET, the general request ceiling, one count per sign-in', async () => {
      const { rateLimit } = limitOf('POST');
      expect(rateLimit).toMatchObject({
        hook: 'preHandler',
        max: 100,
        timeWindow: 60_000,
      });
      park(mintFlowSecret());
      // It comes cross-site: no flow cookie.
      const post = async (body: unknown, type?: string) =>
        rateLimit.keyGenerator(
          Object.assign(at(undefined, '', type), { body })
        );

      const own = await post({ state: BINDING });
      const others = await Promise.all([
        post({ state: 'made-up' }),
        post({ state: 'c'.repeat(43) }),
        post({}),
        post(undefined),
        post({ state: BINDING }, 'oidc_other'),
      ]);
      expect(new Set(others).size).toBe(1);
      expect(others).not.toContain(own);
    });

    it('reads the provider from the path', () => {
      expect(upstreamRouteType('/upstream/oidc_corp/callback?state=s')).toBe(
        'oidc_corp'
      );
      expect(upstreamRouteType('/other')).toBeUndefined();
      expect(upstreamRouteType(undefined)).toBeUndefined();
    });
  });

  it('never hands one to another provider, or for another binding', async () => {
    const secret = mintFlowSecret();
    park(secret, 'oidc_other');

    expect(
      await host.takeTransaction(method, callback(secret), BINDING)
    ).toBeUndefined();
    expect(
      await host.takeTransaction(method, callback(secret), 'c'.repeat(43))
    ).toBeUndefined();
    expect(
      await host.takeTransaction(method, callback(secret), undefined)
    ).toBeUndefined();
  });

  it('answers a callback with nothing pending with the error page and its trace id, audited', async () => {
    const { reply: answer, sent, redirect } = reply();
    await host.complete(
      method,
      { kind: 'failed', reason: 'transaction_mismatch' },
      callback(mintFlowSecret()),
      answer
    );

    expect(sent.status).toBe(400);
    expect(sent.body).toContain('We could not sign you in');
    expect(sent.body).toContain('<code>req-639</code>');
    expect(redirect).not.toHaveBeenCalled();
    expect(vi.mocked(emitUserEvent)).toHaveBeenCalledWith(
      expect.anything(),
      'urn:qauth:event:user.sign_in_failed:v1-rc.0',
      { method: 'upstream', reason: 'transaction_mismatch' },
      expect.objectContaining({
        realmId: REALM.id,
        userId: null,
        actor: 'user',
      })
    );
  });

  it("sends a callback with nothing pending to the realm's error page, when it names one (#1106)", async () => {
    policies.errorPage = '/ui/error';
    const request = callback(mintFlowSecret());
    const { reply: answer, sent, redirect } = reply();
    await host.complete(
      method,
      { kind: 'failed', reason: 'transaction_mismatch' },
      request,
      answer
    );

    expect(redirect).toHaveBeenCalledTimes(1);
    const [location, status] = redirect.mock.calls[0] as [string, number];
    expect(status).toBe(303);
    const url = new URL(location);
    expect(url.origin + url.pathname).toBe(`${REALM.issuer}/ui/error`);
    expect([...url.searchParams]).toEqual([
      ['code', 'interaction_expired'],
      ['trace_id', 'req-639'],
    ]);
    expect(sent.body).toBeUndefined();
    expect(sent.headers['cache-control']).toBe('no-store');
    // The refusal is logged under the request's id, which the page shows.
    expect(vi.mocked(request.log.info)).toHaveBeenCalledWith(
      {
        upstreamProvider: method.type,
        upstreamRefusal: 'transaction_mismatch',
      },
      'upstream sign-in refused'
    );
    expect(vi.mocked(emitUserEvent)).toHaveBeenCalledWith(
      expect.anything(),
      'urn:qauth:event:user.sign_in_failed:v1-rc.0',
      { method: 'upstream', reason: 'transaction_mismatch' },
      expect.objectContaining({ realmId: REALM.id })
    );
  });

  it("ends a callback whose interaction is gone at the realm's error page, or else its own, with no link to the interaction that ended (#1106)", async () => {
    answerInteraction.mockRejectedValue(new InteractionExpiredError());
    for (const errorPage of ['/ui/error', null]) {
      policies.errorPage = errorPage;
      const secret = mintFlowSecret();
      park(secret);
      const request = callback(secret);
      await host.takeTransaction(method, request, BINDING);
      const { reply: answer, sent, redirect } = reply();

      await host.complete(
        method,
        { kind: 'failed', reason: 'invalid_response' },
        request,
        answer
      );

      expect(sent.headers['cache-control']).toBe('no-store');
      if (errorPage === null) {
        expect(sent.status).toBe(400);
        expect(sent.body).toContain('<code>req-639</code>');
        expect(sent.body).not.toContain(CEREMONY_PAGE);
        expect(redirect).not.toHaveBeenCalled();
      } else {
        expect(redirect).toHaveBeenCalledExactlyOnceWith(
          `${REALM.issuer}/ui/error?code=interaction_expired&trace_id=req-639`,
          303
        );
      }
    }
  });

  it.each([
    [
      'a cancel at the provider (access_denied)',
      { kind: 'declined' },
      'declined',
      'provider_declined',
    ],
    [
      'an error the provider answered',
      { kind: 'failed', reason: 'provider_error' },
      'provider_error',
      'provider_error',
    ],
  ])(
    'goes back to the ceremony page for %s, its upstream step refused, and sends nothing to the client',
    async (_label, outcome, reason, error) => {
      const secret = mintFlowSecret();
      park(secret);
      const request = callback(secret);
      await host.takeTransaction(method, request, BINDING);
      const { reply: answer, sent, redirect } = reply();

      await host.complete(method, outcome, request, answer);

      expect(answerInteraction).toHaveBeenCalledExactlyOnceWith(
        request,
        answer,
        { id: INTERACTION_ID, revision: 1 },
        expect.any(Function)
      );
      expect(decided).toMatchObject([
        {
          kind: 'step',
          step: {
            name: stepUrn('upstream'),
            error,
            alternatives: [stepUrn('identifier')],
            params: {
              error_provider: { provider: 'oidc_corp', name: 'Example Corp' },
            },
          },
        },
      ]);
      expect(redirect).toHaveBeenCalledExactlyOnceWith(CEREMONY_PAGE, 303);
      expect(sent.body).toBeUndefined();
      expect(sent.headers['cache-control']).toBe('no-store');
      expect(vi.mocked(emitUserEvent)).toHaveBeenCalledWith(
        expect.anything(),
        'urn:qauth:event:user.sign_in_failed:v1-rc.0',
        { method: 'upstream', reason },
        expect.objectContaining({ realmId: REALM.id })
      );
    }
  );

  it('refuses a proof that comes back once the realm allows no upstream sign-in, finding no account (#1504)', async () => {
    // The host's `engines` throws in this file: a proof that reached the
    // account lookup or a round would fail the test.
    const server = {
      redis,
      log: { error: vi.fn(), warn: vi.fn() },
      policyStore,
      signInPolicy: testSignInPolicy({ methods: ['password', 'passkey'] }),
    };
    const off = upstreamRouteHost(server as never, {
      catalog,
      engines: () => {
        throw new Error('no engine in this test');
      },
    });
    const secret = mintFlowSecret();
    park(secret);
    const request = callback(secret);
    await off.takeTransaction(method, request, BINDING);
    const { reply: answer, redirect } = reply();

    const proved = {
      ...method,
      verify: async () => ({
        externalSub: 'corp-user-1',
        assuranceLevel: 'low' as const,
        rawClaims: { iss: 'https://idp.example', sub: 'corp-user-1' },
      }),
    };
    await off.complete(proved, { kind: 'result', result: {} }, request, answer);

    expect(decided).toMatchObject([
      {
        kind: 'step',
        step: { name: stepUrn('upstream'), error: 'provider_unavailable' },
      },
    ]);
    expect(redirect).toHaveBeenCalledExactlyOnceWith(CEREMONY_PAGE, 303);
    expect(vi.mocked(emitUserEvent)).toHaveBeenCalledWith(
      expect.anything(),
      'urn:qauth:event:user.sign_in_failed:v1-rc.0',
      { method: 'upstream', reason: 'upstream_unavailable' },
      expect.objectContaining({ realmId: REALM.id })
    );
  });

  it("finds the realm's provider for a copy of its method, as a plugin's routes are mounted from", async () => {
    // The provider registry mounts a plugin's routes from a frozen snapshot of
    // its method, another object than the one the catalog holds.
    const snapshot = Object.freeze({ ...method });
    const secret = mintFlowSecret();
    park(secret);
    const request = callback(secret);
    await host.takeTransaction(snapshot, request, BINDING);
    const { reply: answer, redirect } = reply();

    await host.complete(snapshot, { kind: 'declined' }, request, answer);

    expect(redirect).toHaveBeenCalledExactlyOnceWith(CEREMONY_PAGE, 303);
    expect(decided).toMatchObject([
      {
        step: {
          params: {
            error_provider: { provider: 'oidc_corp', name: 'Example Corp' },
          },
        },
      },
    ]);
  });
});

/**
 * The callback's account lookup (#639, #670): the identity's account is found
 * by the realm, the provider's type and its subject alone. The repositories
 * here hold only those two reads, so a read of an address, an attribute or a
 * password credential fails the test: nothing finds an account to sign in to,
 * or to link to, by an email address.
 */
describe('lookUpAccount (#639, #670)', () => {
  const REALM = testRealm({ id: 'realm-1' });
  const SUBJECT = { externalSub: 'corp-user-1', iss: 'https://idp.example' };
  const request = { log: { error: vi.fn() } } as unknown as FastifyRequest;

  function server(credential: Record<string, unknown> | undefined) {
    const findByRealmProviderSub = vi.fn(async () => credential);
    const findById = vi.fn(async (_realmId: string, id: string) => ({
      id,
      enabled: true,
    }));
    const fastify = {
      repositories: {
        userCredentials: { findByRealmProviderSub },
        users: { findById },
      },
    } as unknown as FastifyInstance;
    return { fastify, findByRealmProviderSub, findById };
  }

  it('reads the credential of the provider type and subject, and no other, for an unknown identity', async () => {
    const { fastify, findByRealmProviderSub, findById } = server(undefined);

    expect(
      await lookUpAccount(fastify, request, REALM, 'oidc_corp', SUBJECT)
    ).toBeNull();

    expect(findByRealmProviderSub.mock.calls).toEqual([
      [REALM.id, 'oidc_corp', 'corp-user-1'],
    ]);
    expect(findById).not.toHaveBeenCalled();
  });

  it('answers the account that holds the identity under its issuer', async () => {
    const { fastify, findByRealmProviderSub, findById } = server({
      id: 'cred-1',
      userId: 'user-1',
      disabledAt: null,
      credentialData: { kind: 'upstream', iss: SUBJECT.iss, verified: true },
    });

    expect(
      await lookUpAccount(fastify, request, REALM, 'oidc_corp', SUBJECT)
    ).toEqual({
      kind: 'account',
      userId: 'user-1',
      enabled: true,
      verified: true,
      created: false,
    });
    expect(findByRealmProviderSub.mock.calls).toEqual([
      [REALM.id, 'oidc_corp', 'corp-user-1'],
    ]);
    expect(findById.mock.calls).toEqual([[REALM.id, 'user-1']]);
  });
});

/**
 * The provider's claim mappers at a sign-in (#713): a known account's
 * attributes are refreshed once the engine took the provider's proof, a new
 * account's are kept with its choice and written with the account. Whatever
 * a mapper does, the sign-in goes on.
 */
describe('the claim mappers of an upstream sign-in (#713)', () => {
  const REALM = testRealm({ id: 'realm-1' });
  const BINDING = 'b'.repeat(43);
  const ISSUER = 'https://idp.example';
  /** The realm's row of the provider, and the trust the catalog read of it (#714). */
  const ROW = { id: 'provider-1', enabled: true, config: { issuer: ISSUER } };
  const TRUST = upstreamProviderTrustOf(ROW);
  const FIELDS = [
    {
      name: 'department',
      label: 'Department',
      help: null,
      type: 'text',
      required: false,
      editor: 'user',
      validators: [],
    },
  ];
  const DEPARTMENT = { claim: ['dept'], attribute: 'department' };
  const DEPARTMENT_ROW = {
    source: 'oidc_corp',
    attrKey: 'department',
    attrValue: 'Research',
    verified: false,
    expiresAt: null,
    provenance: null,
  };
  const method = {
    ...fixturePluginMethod({ type: 'oidc_corp' }),
    verify: async () => ({
      externalSub: 'corp-user-1',
      assuranceLevel: 'low' as const,
      rawClaims: { iss: ISSUER, sub: 'corp-user-1', dept: 'Research' },
    }),
    extractAttributes: () => [
      {
        source: 'oidc_corp',
        attrKey: 'email',
        attrValue: 'ada@example.com',
        verified: true,
      },
    ],
  };
  const provider = {
    entry: { provider: 'oidc_corp', name: 'Corp' },
    method,
    hidden: false,
    marksVerified: true,
    trust: TRUST,
    mapperKey: { providerType: 'oidc_corp' },
    context: async () => ({}),
  } as unknown as Awaited<ReturnType<UpstreamProviderCatalog['find']>> & object;
  const COMPLETE = {
    kind: 'complete',
    signIn: { subject: 'user-1', amr: [], authTime: 1 },
  };

  /** The first step of a sign-in to an existing account, as the engine offers it. */
  const FIRST_STEP = {
    kind: 'step',
    offer: { current: { step: 'identifier' }, alternatives: [] },
    personal: {},
    transaction: {},
  };

  /** The transaction a new account is created in, and a savepoint of it. */
  const SAVEPOINT = { savepoint: true };
  const TX = {
    transaction: async (run: (tx: unknown) => Promise<unknown>) =>
      run(SAVEPOINT),
  };

  /** A server whose account `user-1` holds the identity when `known`. */
  function setUp(
    known: boolean,
    round: unknown = COMPLETE,
    upstreamLink?: unknown
  ) {
    const upsertMany = vi.fn<(...args: unknown[]) => Promise<unknown[]>>(
      async () => []
    );
    const listByProvider = vi.fn(async (): Promise<unknown[]> => [
      { definition: DEPARTMENT },
    ]);
    const create = vi.fn(async () => ({ id: 'user-2' }));
    const lockTrust = vi.fn(async (..._args: unknown[]) => undefined);
    const findProvider = vi.fn(
      async (..._args: unknown[]): Promise<typeof ROW | undefined> => ROW
    );
    const error = vi.fn();
    const policies = {
      accounts: { requireVerifiedAccount: true, allowSignUp: true },
      notices: {
        newDevice: true,
        newAgentGrant: true,
        recoveryCodesFailed: true,
      },
      signIn: DEFAULT_SIGN_IN_POLICY.realm,
      password: {},
      mail: {},
      ceremonyApp: { errorPage: null },
      userProfile: { fields: FIELDS },
    };
    const store = new Map<string, string>();
    const secret = mintFlowSecret();
    store.set(
      `upstream-sign-in:${REALM.id}:${createHash('sha256').update(BINDING).digest('hex')}`,
      JSON.stringify({
        v: 1,
        realmId: REALM.id,
        type: 'oidc_corp',
        binding: BINDING,
        transaction: {},
        interactionId: 'i'.repeat(43),
        revision: 1,
        flowBinding: flowBindingOf(secret),
      })
    );
    const fastify = {
      redis: {
        get: async (key: string) => store.get(key) ?? null,
        getdel: async (key: string) => store.get(key) ?? null,
      },
      log: { error: vi.fn(), warn: vi.fn() },
      policyStore: {
        ofRealm: () => ({ policies }),
        get: async () => ({ policies }),
      },
      db: {
        transaction: async (run: (tx: unknown) => Promise<unknown>) => run(TX),
      },
      repositories: {
        userCredentials: {
          findByRealmProviderSub: async () =>
            known
              ? {
                  id: 'cred-1',
                  userId: 'user-1',
                  disabledAt: null,
                  credentialData: {
                    kind: 'upstream',
                    iss: ISSUER,
                    verified: true,
                  },
                }
              : undefined,
        },
        users: {
          findById: async (_realmId: string, id: string) => ({
            id,
            enabled: true,
          }),
          create,
        },
        oauthClients: {
          findByClientId: async () => ({
            scopes: [],
            environment: 'development',
          }),
        },
        userAttributes: { findByUserIdAndSource: async () => [], upsertMany },
        upstreamProviderMappers: { listByProvider },
        realmUpstreamProviders: { lockTrust, find: findProvider },
      },
    } as unknown as FastifyInstance;
    const request = {
      headers: { cookie: `${FLOW_COOKIE_NAME}=${secret}` },
      realm: REALM,
      id: 'req-713',
      ip: '192.0.2.1',
      server: fastify,
      log: { error, warn: vi.fn(), info: vi.fn() },
    } as unknown as FastifyRequest;
    const redirect = vi.fn();
    const reply = {
      header: vi.fn(),
      removeHeader: vi.fn(),
      code: vi.fn(),
      send: vi.fn(),
      cspNonce: { script: 's', style: 's' },
      redirect,
    } as unknown as FastifyReply;
    const decided: Record<string, unknown>[] = [];
    /** What each round of a proved provider was called with. */
    const completions: unknown[][] = [];
    let outcome: 'step' | 'stale' = 'step';
    answerInteraction.mockReset();
    answerInteraction.mockImplementation(
      async (_request, _reply, _answer, decide) => {
        decided.push(
          (await decide({
            purpose: 'authorization',
            step: { name: stepUrn('identifier'), params: {}, alternatives: [] },
            personal: {},
            request: { client_id: 'app' },
            signInTransaction: {},
            ...(upstreamLink === undefined ? {} : { upstreamLink }),
          })) as Record<string, unknown>
        );
        return { kind: outcome };
      }
    );
    const find = vi.fn(
      async (): Promise<typeof provider | undefined> => provider
    );
    const host = upstreamRouteHost(fastify, {
      catalog: {
        offered: async () => [],
        linkable: async () => [],
        find,
        describe: async () => undefined,
      },
      engines: () =>
        ({
          of: () => ({
            completeUpstream: async (...input: unknown[]) => {
              completions.push(input);
              return round;
            },
            advance: async () => FIRST_STEP,
          }),
          sendCode: () => undefined,
        }) as never,
    });
    return {
      fastify,
      request,
      completions,
      upsertMany,
      listByProvider,
      create,
      lockTrust,
      findProvider,
      find,
      error,
      decided,
      redirect,
      answerStale: () => {
        outcome = 'stale';
      },
      callBack: async () => {
        await host.takeTransaction(method, request, BINDING);
        await host.contextFor(method, request);
        await host.complete(
          method,
          { kind: 'result', result: {} },
          request,
          reply
        );
      },
    };
  }

  it("refreshes a known account's attributes once the engine took the proof", async () => {
    const at = setUp(true);
    await at.callBack();
    expect(at.listByProvider).toHaveBeenCalledExactlyOnceWith(REALM.id, {
      providerType: 'oidc_corp',
    });
    // The mapped attribute alone: the provider's own ones keep their values.
    expect(at.upsertMany.mock.calls).toEqual([
      ['user-1', [DEPARTMENT_ROW], undefined],
    ]);
    expect(at.redirect).toHaveBeenCalledOnce();
  });

  it('writes nothing where the engine refused the proof, or the answer came too late', async () => {
    const refused = setUp(true, { kind: 'refused', reason: 'invalid_answer' });
    await refused.callBack();
    expect(refused.upsertMany).not.toHaveBeenCalled();

    const stale = setUp(true);
    stale.answerStale();
    await stale.callBack();
    expect(stale.upsertMany).not.toHaveBeenCalled();
  });

  it('signs the person in though the mappers cannot be read or their values written', async () => {
    const unread = setUp(true);
    unread.listByProvider.mockRejectedValue(new Error('no database'));
    await unread.callBack();
    expect(unread.upsertMany).not.toHaveBeenCalled();
    expect(unread.error).toHaveBeenCalledOnce();
    expect(unread.redirect).toHaveBeenCalledOnce();

    const unwritten = setUp(true);
    unwritten.upsertMany.mockRejectedValue(new Error('no database'));
    await unwritten.callBack();
    expect(unwritten.error).toHaveBeenCalledOnce();
    expect(unwritten.redirect).toHaveBeenCalledOnce();
  });

  it('keeps what a new account would get with its choice, and writes nothing before it', async () => {
    const at = setUp(false);
    await at.callBack();
    expect(at.upsertMany).not.toHaveBeenCalled();
    expect(at.decided).toMatchObject([
      {
        // The page says which account at the provider it is, shortened.
        personal: { account: 'a…@example.com' },
        upstreamLink: {
          state: 'choosing',
          trust: TRUST,
          create: true,
          attributes: [{ attrKey: 'email' }],
          mapped: [{ attribute: 'department', value: 'Research' }],
        },
      },
    ]);
  });

  it('shows a requested link the account at the provider before its sign-in, offers no new account, and writes nothing', async () => {
    const at = setUp(false, COMPLETE, {
      state: 'requested',
      provider: 'oidc_corp',
    });
    await at.callBack();
    expect(at.upsertMany).not.toHaveBeenCalled();
    expect(at.decided).toMatchObject([
      {
        step: { name: stepUrn('upstream_link'), params: { create: false } },
        personal: { account: 'a…@example.com' },
        upstreamLink: {
          state: 'choosing',
          create: false,
          attributes: [],
          provider: 'oidc_corp',
          externalSub: 'corp-user-1',
          trust: TRUST,
          // What the account's list calls the identity (#1507).
          label: 'ada@example.com',
          mapped: [{ attribute: 'department', value: 'Research' }],
        },
      },
    ]);
    // The provider's own attributes stay out of the record: a link stores
    // none for the account. Beyond the label, nothing of them is held. The
    // stamp of the provider's trust is no attribute (#714).
    const [{ upstreamLink }] = at.decided as [
      { upstreamLink: Record<string, unknown> },
    ];
    expect(Object.keys(upstreamLink).sort()).toEqual(
      [
        'attributes',
        'create',
        'externalSub',
        'iss',
        'label',
        'labelVerified',
        'mapped',
        'name',
        'provider',
        'state',
        'trust',
      ].sort()
    );
  });

  it('shows no domain of an address whose verification the provider is not taken at its word for', async () => {
    const at = setUp(false, COMPLETE, {
      state: 'requested',
      provider: 'oidc_corp',
    });
    at.find.mockResolvedValue({ ...provider, marksVerified: false });
    await at.callBack();
    expect(at.decided).toMatchObject([
      {
        personal: { account: 'a…' },
        upstreamLink: { label: 'ada@example.com' },
      },
    ]);
    const [{ upstreamLink }] = at.decided as [
      { upstreamLink: Record<string, unknown> },
    ];
    expect(upstreamLink).not.toHaveProperty('labelVerified');
  });

  it('tells the engine which account it just created, whose person is shown the details (#1506)', async () => {
    const choose = (at: ReturnType<typeof setUp>) =>
      decideUpstreamLinkChoice(
        at.fastify,
        at.request,
        {} as unknown as FastifyReply,
        {
          engine: {
            completeUpstream: async (...input: unknown[]) => {
              at.completions.push(input);
              return COMPLETE;
            },
          },
          state: {
            purpose: 'authorization',
            request: { client_id: 'app' },
            step: {
              name: stepUrn('upstream_link'),
              params: {},
              alternatives: [],
            },
            upstreamLink: {
              state: 'choosing',
              provider: 'oidc_corp',
              name: 'Corp',
              externalSub: 'corp-user-1',
              iss: ISSUER,
              create: true,
              attributes: [],
            },
          },
          decision: 'create',
          receivedAt: 1,
          context: () => ({}),
          signedIn: () => undefined,
          catalog: { offered: async () => [], find: async () => provider },
        } as unknown as UpstreamLinkChoice
      );
    const created = setUp(false);
    await choose(created);
    expect(created.create).toHaveBeenCalledOnce();
    expect(created.completions.map(([, proof]) => proof)).toMatchObject([
      { created: true },
    ]);

    // A returning person's account is not new: nothing says it is.
    const returning = setUp(true);
    await returning.callBack();
    expect(returning.completions).toHaveLength(1);
    expect(returning.completions[0]?.[1]).not.toHaveProperty('created');
  });

  it('carries them from the choice of the existing account to its sign-in', async () => {
    const at = setUp(false);
    const carried = {
      provider: 'oidc_corp',
      name: 'Corp',
      externalSub: 'corp-user-1',
      iss: ISSUER,
      trust: TRUST,
      mapped: [{ attribute: 'department', value: 'Research' }],
    };
    const decision = await decideUpstreamLinkChoice(
      at.fastify,
      at.request,
      {} as unknown as FastifyReply,
      {
        engine: { advance: async () => FIRST_STEP },
        state: {
          purpose: 'authorization',
          request: { client_id: 'app' },
          step: {
            name: stepUrn('upstream_link'),
            params: {},
            alternatives: [],
          },
          upstreamLink: {
            state: 'choosing',
            ...carried,
            create: true,
            attributes: [
              {
                attrKey: 'email',
                attrValue: 'ada@example.com',
                verified: true,
              },
            ],
          },
        },
        decision: 'link',
        receivedAt: 1,
        context: () => ({}),
        catalog: { offered: async () => [], find: async () => provider },
      } as unknown as UpstreamLinkChoice
    );
    expect(decision).toMatchObject({ kind: 'step' });
    expect((decision as { upstreamLink?: unknown }).upstreamLink).toEqual({
      state: 'signing_in',
      ...carried,
    });
    expect(at.upsertMany).not.toHaveBeenCalled();
  });

  /** The provider's identity as a new account, with a mapped department. */
  const createdAccount = (
    at: ReturnType<typeof setUp>,
    trust: string | undefined = TRUST
  ) =>
    resolveUpstreamAccount(
      at.fastify,
      at.request,
      REALM,
      provider,
      { externalSub: 'corp-user-1', iss: ISSUER },
      [{ attrKey: 'email', attrValue: 'ada@example.com', verified: true }],
      trust,
      [
        { attribute: 'department', value: 'Research' },
        // Left the realm's profile schema since the callback.
        { attribute: 'nickname', value: 'Ada' },
      ]
    );
  const EMAIL_ROW = {
    source: 'oidc_corp',
    attrKey: 'email',
    attrValue: 'ada@example.com',
    verified: true,
    expiresAt: null,
    provenance: null,
  };

  it("writes a new account's mapped attributes in its transaction, after the provider's own", async () => {
    const at = setUp(false);
    expect(await createdAccount(at)).toMatchObject({
      kind: 'account',
      userId: 'user-2',
      created: true,
    });
    expect(at.upsertMany.mock.calls).toEqual([
      ['user-2', [EMAIL_ROW], TX],
      ['user-2', [DEPARTMENT_ROW], SAVEPOINT],
    ]);
  });

  it('creates the account though its mapped attributes cannot be written, or the profile schema read', async () => {
    const unwritten = setUp(false);
    unwritten.upsertMany
      .mockResolvedValueOnce([])
      .mockRejectedValueOnce(new Error('refused'));
    expect(await createdAccount(unwritten)).toMatchObject({
      userId: 'user-2',
      created: true,
    });
    expect(unwritten.error).toHaveBeenCalledOnce();

    const unread = setUp(false);
    unread.fastify.policyStore.get = async () => {
      throw new Error('no policies');
    };
    expect(await createdAccount(unread)).toMatchObject({
      userId: 'user-2',
      created: true,
    });
    expect(unread.upsertMany.mock.calls).toEqual([['user-2', [EMAIL_ROW], TX]]);
    expect(unread.error).toHaveBeenCalledOnce();
  });

  /** An admin changed what the provider trusts, or deleted it (#714). */
  describe('once what the provider trusts changed (#714)', () => {
    it('holds the trust before it writes the account', async () => {
      const at = setUp(false);
      await createdAccount(at);
      expect(at.lockTrust.mock.calls).toEqual([
        [REALM.id, 'oidc_corp', 'use', TX],
      ]);
      expect(at.findProvider.mock.calls).toEqual([[REALM.id, 'oidc_corp', TX]]);
      expect(at.lockTrust.mock.invocationCallOrder[0]).toBeLessThan(
        at.create.mock.invocationCallOrder[0] as number
      );
    });

    it.each([
      [
        'another issuer',
        { ...ROW, config: { issuer: 'https://other.example' } },
      ],
      [
        'a provider created again under the alias',
        { ...ROW, id: 'provider-2' },
      ],
      ['the provider turned off', { ...ROW, enabled: false }],
      ['no provider', undefined],
    ])(
      'creates no account from an identity proved before it: %s',
      async (_change, row) => {
        const at = setUp(false);
        at.findProvider.mockResolvedValue(row);
        expect(await createdAccount(at)).toEqual({
          kind: 'refused',
          reason: 'upstream_unavailable',
        });
        expect(at.create).not.toHaveBeenCalled();
        expect(at.upsertMany).not.toHaveBeenCalled();
      }
    );

    it('finds no account for an identity proved before it, and finds it while the trust stands', async () => {
      const at = setUp(true);
      expect(await createdAccount(at)).toMatchObject({
        userId: 'user-1',
        created: false,
      });
      at.findProvider.mockResolvedValue({
        ...ROW,
        config: { issuer: 'https://other.example' },
      });
      expect(await createdAccount(at)).toEqual({
        kind: 'refused',
        reason: 'upstream_unavailable',
      });
    });

    it('takes an identity a server before #714 kept while the provider exists', async () => {
      const kept = setUp(false);
      const resolved = resolveUpstreamAccount(
        kept.fastify,
        kept.request,
        REALM,
        provider,
        { externalSub: 'corp-user-1', iss: ISSUER },
        [],
        undefined
      );
      expect(await resolved).toMatchObject({ userId: 'user-2', created: true });
    });

    it('signs nobody in with a response verified under the earlier trust', async () => {
      const at = setUp(true);
      // Read once for the context the response is verified with, then again.
      at.find
        .mockResolvedValueOnce(provider)
        .mockResolvedValue({ ...provider, trust: 'x'.repeat(43) });
      await at.callBack();
      // Back at the ceremony page, which this engine starts over: no proof
      // reached it, and nothing was written.
      expect(at.decided).toMatchObject([
        { kind: 'step', step: { name: stepUrn('identifier') } },
      ]);
      expect(at.upsertMany).not.toHaveBeenCalled();
    });
  });
});
