import { createHash } from 'node:crypto';

import { FLOW_COOKIE_NAME, stepUrn } from '@qauth-labs/shared-interaction-contract';
import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import { beforeEach, describe, expect, it, vi } from 'vitest';

import { fixturePluginMethod } from '../../testing/auth-method-plugins';
import { testSignInPolicy } from '../../testing/realm-policies';
import { testRealm } from '../../testing/request-realm';
import { flowBindingOf, mintFlowSecret } from './flow-cookie';
import { InteractionExpiredError } from './interaction-expired';
import type { UpstreamProviderCatalog } from './upstream-providers';
import { lookUpAccount, upstreamRouteHost } from './upstream-sign-in';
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
  },
}));

vi.mock('./user-events', () => ({ emitUserEvent: vi.fn(async () => undefined) }));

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
      [stepUrn('upstream')]: { providers: [{ provider: 'oidc_corp', name: 'Example Corp' }] },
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
    find: vi.fn(async (_realmId: string, type: string) =>
      type === method.type
        ? {
            entry: { provider: method.type, name: 'Example Corp' },
            method,
            hidden: false,
            marksVerified: true,
            context: async () => {
              throw new Error('no context in this test');
            },
          }
        : undefined
    ),
  };
  // The realm's ceremony app error page (#1106), which a test may set.
  const policies = { errorPage: null as string | null };
  const policyStore = {
    ofRealm: vi.fn(() => ({ policies: { ceremonyApp: { errorPage: policies.errorPage } } })),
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
        transaction: { state: 'state-1', nonce: 'nonce-1', codeVerifier: 'verifier-1' },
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
      headers: secret === undefined ? {} : { cookie: `${FLOW_COOKIE_NAME}=${secret}` },
      realm: REALM,
      id: 'req-639',
      log: { error: vi.fn(), warn: vi.fn(), info: vi.fn() },
    } as unknown as FastifyRequest;
  }

  function reply() {
    const sent: { status?: number; body?: string; headers: Record<string, string> } = {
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
    return { reply: value as unknown as FastifyReply, sent, redirect: value.redirect };
  }

  beforeEach(() => {
    store.clear();
    policies.errorPage = null;
    redis.getdel.mockClear();
    vi.mocked(emitUserEvent).mockClear();
    decided.length = 0;
    // An interaction still live: it is decided at the step the provider was picked at.
    answerInteraction.mockReset();
    answerInteraction.mockImplementation(async (_request, _reply, _answer, decide) => {
      const decision = await decide({ purpose: 'authorization', step: PICKED_AT, personal: {} });
      decided.push(decision);
      return decision;
    });
  });

  it('hands the pending sign-in once, to the browser whose flow cookie its start bound', async () => {
    const secret = mintFlowSecret();
    park(secret);

    expect(await host.peekTransaction(method, callback(secret), BINDING)).toEqual({
      binding: BINDING,
      transaction: { state: 'state-1', nonce: 'nonce-1', codeVerifier: 'verifier-1' },
    });
    expect(await host.takeTransaction(method, callback(secret), BINDING)).toMatchObject({
      binding: BINDING,
    });
    // Taken: a second callback with the same state finds nothing.
    expect(await host.takeTransaction(method, callback(secret), BINDING)).toBeUndefined();
  });

  it('leaves it alone for a callback replayed in another browser', async () => {
    const secret = mintFlowSecret();
    const key = park(secret);

    for (const other of [mintFlowSecret(), undefined]) {
      expect(await host.peekTransaction(method, callback(other), BINDING)).toBeUndefined();
      expect(await host.takeTransaction(method, callback(other), BINDING)).toBeUndefined();
    }
    expect(store.has(key)).toBe(true);
    expect(redis.getdel).not.toHaveBeenCalledWith(key);
    // The browser that started it still completes it.
    expect(await host.takeTransaction(method, callback(secret), BINDING)).toBeDefined();
  });

  it('never hands one to another provider, or for another binding', async () => {
    const secret = mintFlowSecret();
    park(secret, 'oidc_other');

    expect(await host.takeTransaction(method, callback(secret), BINDING)).toBeUndefined();
    expect(await host.takeTransaction(method, callback(secret), 'c'.repeat(43))).toBeUndefined();
    expect(await host.takeTransaction(method, callback(secret), undefined)).toBeUndefined();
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
      expect.objectContaining({ realmId: REALM.id, userId: null, actor: 'user' })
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
      { upstreamProvider: method.type, upstreamRefusal: 'transaction_mismatch' },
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

      await host.complete(method, { kind: 'failed', reason: 'invalid_response' }, request, answer);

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
            params: { error_provider: { provider: 'oidc_corp', name: 'Example Corp' } },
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
      { kind: 'step', step: { name: stepUrn('upstream'), error: 'provider_unavailable' } },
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
      { step: { params: { error_provider: { provider: 'oidc_corp', name: 'Example Corp' } } } },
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
    const findById = vi.fn(async (_realmId: string, id: string) => ({ id, enabled: true }));
    const fastify = {
      repositories: { userCredentials: { findByRealmProviderSub }, users: { findById } },
    } as unknown as FastifyInstance;
    return { fastify, findByRealmProviderSub, findById };
  }

  it('reads the credential of the provider type and subject, and no other, for an unknown identity', async () => {
    const { fastify, findByRealmProviderSub, findById } = server(undefined);

    expect(await lookUpAccount(fastify, request, REALM, 'oidc_corp', SUBJECT)).toBeNull();

    expect(findByRealmProviderSub.mock.calls).toEqual([[REALM.id, 'oidc_corp', 'corp-user-1']]);
    expect(findById).not.toHaveBeenCalled();
  });

  it('answers the account that holds the identity under its issuer', async () => {
    const { fastify, findByRealmProviderSub, findById } = server({
      id: 'cred-1',
      userId: 'user-1',
      disabledAt: null,
      credentialData: { kind: 'upstream', iss: SUBJECT.iss, verified: true },
    });

    expect(await lookUpAccount(fastify, request, REALM, 'oidc_corp', SUBJECT)).toEqual({
      kind: 'account',
      userId: 'user-1',
      enabled: true,
      verified: true,
      created: false,
    });
    expect(findByRealmProviderSub.mock.calls).toEqual([[REALM.id, 'oidc_corp', 'corp-user-1']]);
    expect(findById.mock.calls).toEqual([[REALM.id, 'user-1']]);
  });
});
