import formbody from '@fastify/formbody';
import {
  AUTH_METHOD_CONTRACT,
  type AuthMethod,
  AuthMethodFaultError,
  type AuthMethodRoute,
  completeUpstreamStep,
  startUpstreamStep,
  UPSTREAM_STEP_URN,
  type UpstreamCallbackOutcome,
  type UpstreamStart,
} from '@qauth-labs/server-federation';
import {
  flowWalks,
  type WalkEvent,
} from '@qauth-labs/shared-testing/flow-walk';
import Fastify from 'fastify';
import { describe, expect, it, vi } from 'vitest';

import { mountAuthMethodRoutes } from './auth-method-routes';

/**
 * The walks of `federation.upstream-step` (graphs/flows/federation/upstream-step, #599): the engine's start and
 * completion of an AuthMethod, and the routes the server mounts for it, with a host that keeps the pending transaction
 * in memory. The method is a small one whose every answer a walk may change. What the sign-in does with each completion
 * is `federation.upstream-sign-in`'s, walked on the real server.
 */

const { id, walk } = flowWalks('federation/upstream-step');

const TYPE = 'oidc_corp';
const BINDING = 'the-state-of-this-start-0001';
const OTHER_BINDING = 'the-state-of-another-start-2';
/** The cookie the host binds a start to its browser with. */
const FLOW_COOKIE = 'flow=this-browser';

type Start = Awaited<ReturnType<AuthMethod['start']>>;
type Bounce = Extract<AuthMethodRoute, { kind: 'bounce' }>['handle'];

/** What a walk's method does otherwise than sign the person in. */
interface MethodAnswers {
  readonly start?: () => Promise<unknown>;
  readonly callback?: () => Promise<unknown>;
  readonly bounce?: () => Promise<unknown>;
  readonly verify?: () => Promise<unknown>;
  readonly attributes?: () => unknown;
}

const START: Start = {
  redirectTo: `https://idp.example/authorize?state=${BINDING}`,
  transaction: { nonce: 'kept-here' },
  binding: BINDING,
};
const IDENTITY = {
  externalSub: 'person-1',
  assuranceLevel: 'high',
  rawClaims: { sub: 'person-1' },
};
const emailFrom = (source: string) => [
  { source, attrKey: 'email', attrValue: 'person@example.com', verified: true },
];

function methodThat(answers: MethodAnswers): AuthMethod {
  const signedIn: UpstreamCallbackOutcome = {
    kind: 'result',
    result: { sub: 'person-1' },
  };
  return {
    contract: AUTH_METHOD_CONTRACT,
    type: TYPE,
    id: 'corp',
    display: { name: 'Corp' },
    configSchema: {
      safeParse: (value: unknown) => ({ success: true, data: value }),
    } as unknown as AuthMethod['configSchema'],
    steps: [UPSTREAM_STEP_URN],
    start: (answers.start ?? (async () => START)) as AuthMethod['start'],
    verify: (answers.verify ?? (async () => IDENTITY)) as AuthMethod['verify'],
    extractAttributes: (answers.attributes ??
      (() => emailFrom(TYPE))) as AuthMethod['extractAttributes'],
    routes: [
      {
        kind: 'callback',
        method: 'GET',
        path: '/callback',
        handle: (answers.callback ?? (async () => signedIn)) as Extract<
          AuthMethodRoute,
          { kind: 'callback' }
        >['handle'],
      },
      {
        kind: 'bounce',
        method: 'POST',
        path: '/callback',
        handle: (answers.bounce ??
          (async ({ form }: Parameters<Bounce>[0]) => ({
            to: '/callback',
            query: { code: String(form['code']), state: String(form['state']) },
          }))) as Bounce,
      },
    ],
  };
}

/** A method, its mounted routes and the host's one pending transaction. */
async function atProvider(
  answers: MethodAnswers = {},
  contextFor = async () => ({}) as never
) {
  const method = methodThat(answers);
  const verify = vi.spyOn(method, 'verify');
  const started = await startUpstreamStep(
    method,
    { uiLocales: [] },
    {} as never
  );
  let pending: UpstreamStart<unknown> | undefined = started;
  let ended: unknown;
  const ofBrowser = (cookie: string | undefined) =>
    cookie === FLOW_COOKIE ? pending : undefined;

  const app = Fastify();
  await app.register(formbody);
  mountAuthMethodRoutes(app, method, {
    contextFor,
    peekTransaction: async (_method, { headers }) => ofBrowser(headers.cookie),
    takeTransaction: async (_method, { headers }) => {
      const taken = ofBrowser(headers.cookie);
      if (taken !== undefined) pending = undefined;
      return taken;
    },
    complete: async (_method, outcome, _request, reply) => {
      ended = await completeUpstreamStep(method, outcome).catch(
        (error: unknown) => error
      );
      return reply.send('ended');
    },
  });

  return {
    started,
    verify,
    isPending: () => pending !== undefined,
    /** The provider sends the browser back, to the method's own callback. */
    async returns(
      state: string | undefined = BINDING,
      cookie: string | undefined = FLOW_COOKIE
    ) {
      ended = undefined;
      await app.inject({
        method: 'GET',
        url: `/upstream/${TYPE}/callback?${new URLSearchParams({ code: 'c1', ...(state === undefined ? {} : { state }) })}`,
        headers: cookie === undefined ? {} : { cookie },
      });
      return ended;
    },
    /** The provider posts its answer, with no cookie, and the browser follows where the bounce sends it. */
    async posts() {
      ended = undefined;
      const bounced = await app.inject({
        method: 'POST',
        url: `/upstream/${TYPE}/callback`,
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        payload: new URLSearchParams({ code: 'c1', state: BINDING }).toString(),
      });
      if (bounced.statusCode === 303) {
        await app.inject({
          method: 'GET',
          url: String(bounced.headers.location),
          headers: { cookie: FLOW_COOKIE },
        });
      }
      return { bounced, ended };
    },
  };
}

/** The end of a step as the graph writes one: the completion as it is, a fault by its code. */
const answerOf = (ended: unknown) => {
  if (ended instanceof AuthMethodFaultError) {
    expect(ended.methodType).toBe(TYPE);
    return { code: 'method_fault' };
  }
  expect(ended).not.toBeInstanceOf(Error);
  return { body: ended };
};

const RETURNED: WalkEvent[] = ['PICK', 'DONE', 'BROWSER_RETURNS'];
/** A step that ends as `ends` once the provider sent the browser back. */
const endsAs = (
  given: Readonly<Record<string, string>>,
  ends: string,
  answers: MethodAnswers,
  events: WalkEvent[] = RETURNED
) =>
  walk({ given, events, ends }, async () =>
    answerOf(await (await atProvider(answers)).returns())
  );

const answers = (value: unknown) => async () => value;
const throws = async () =>
  Promise.reject(new Error('not caught by the method'));

// outside replay: a stretch inside the server, which answers its caller with data: no address leads to it alone
describe(id, () => {
  it('hands on the identity of a person who signed in at the provider', async () => {
    await walk(
      { events: [...RETURNED, 'DONE'], ends: 'identityVerified' },
      async () => {
        const step = await atProvider();
        expect(step.started).toEqual(START);
        const ended = await step.returns();
        expect(ended).toEqual({
          kind: 'identity',
          identity: { ...IDENTITY, assuranceLevel: 'low' },
          attributes: emailFrom(TYPE),
        });
        expect(step.isPending()).toBe(false);
        return answerOf(ended);
      }
    );
    await walk(
      {
        given: { returnMode: 'formPost', bounceTarget: 'ownGetRoute' },
        events: [...RETURNED, 'DONE'],
        ends: 'identityVerified',
      },
      async () => {
        const { bounced, ended } = await (await atProvider()).posts();
        expect(bounced.statusCode).toBe(303);
        return answerOf(ended);
      }
    );
  });

  it('starts nothing the method cannot start, or answers wrongly', async () => {
    await walk(
      { events: ['PICK', 'FAIL.rejected'], ends: 'startFailed' },
      async () => {
        const unread = new Error('no discovery document');
        await expect(
          atProvider({ start: () => Promise.reject(unread) })
        ).rejects.toBe(unread);
      }
    );
    for (const wrong of [
      { redirectTo: 'http://idp.example/authorize' },
      { transaction: { expires: 1n } },
      { binding: 'short' },
    ]) {
      await walk(
        {
          given: { startAnswer: 'invalid' },
          events: ['PICK', 'DONE'],
          ends: 'methodFault',
        },
        async () => {
          const step = atProvider({ start: answers({ ...START, ...wrong }) });
          return answerOf(await step.catch((error: unknown) => error));
        }
      );
    }
  });

  it('keeps the transaction of a person who never comes back', async () => {
    await walk(
      { events: ['PICK', 'DONE', 'ABANDON'], ends: 'abandoned' },
      async () => {
        const step = await atProvider();
        expect(step.isPending()).toBe(true);
        expect(step.verify).not.toHaveBeenCalled();
      }
    );
  });

  it('sends a form post on to nothing but its own callback', async () => {
    for (const bounce of [
      answers({ to: 'https://elsewhere.example/', query: {} }),
      answers({ to: '/callback', query: ['code'] }),
      throws,
    ]) {
      await walk(
        {
          given: { returnMode: 'formPost', bounceTarget: 'elsewhere' },
          events: RETURNED,
          ends: 'methodFault',
        },
        async () => {
          const step = await atProvider({ bounce });
          const { bounced, ended } = await step.posts();
          expect(bounced.headers.location).toBeUndefined();
          expect(step.isPending()).toBe(true);
          return answerOf(ended);
        }
      );
    }
  });

  it('takes a transaction only for the browser and the start it belongs to', async () => {
    const mismatch = (
      given: Readonly<Record<string, string>>,
      comesBack: (
        step: Awaited<ReturnType<typeof atProvider>>
      ) => Promise<unknown>,
      stillPending = true
    ) =>
      walk(
        { given, events: RETURNED, ends: 'failedTransactionMismatch' },
        async () => {
          const callback = vi.fn(answers({ kind: 'declined' }));
          const step = await atProvider({ callback });
          const ended = await comesBack(step);
          expect(callback).toHaveBeenCalledTimes(stillPending ? 0 : 1);
          expect(step.isPending()).toBe(stillPending);
          return answerOf(ended);
        }
      );
    await mismatch({ arrival: 'otherBrowser' }, (step) =>
      step.returns(BINDING, 'flow=another')
    );
    await mismatch({ bindingCheck: 'differs' }, (step) =>
      step.returns(OTHER_BINDING)
    );
    await mismatch({ bindingCheck: 'differs' }, (step) => step.returns(''));
    await mismatch(
      { arrival: 'taken' },
      async (step) => {
        await step.returns();
        return step.returns();
      },
      false
    );
  });

  it("ends as the method's callback says", async () => {
    await endsAs({ providerAnswer: 'declined' }, 'declined', {
      callback: answers({ kind: 'declined' }),
    });
    for (const [providerAnswer, reason, ends] of [
      ['error', 'provider_error', 'failedProviderError'],
      ['invalid', 'invalid_response', 'failedInvalidResponse'],
      ['unreachable', 'upstream_unavailable', 'failedUpstreamUnavailable'],
    ] as const) {
      await endsAs({ providerAnswer }, ends, {
        callback: answers({ kind: 'failed', reason }),
      });
    }
  });

  it('ends as a fault when the callback throws, has no context or answers anything else', async () => {
    await endsAs({ callbackRun: 'faults' }, 'methodFault', {
      callback: throws,
    });
    await walk(
      {
        given: { callbackRun: 'faults' },
        events: RETURNED,
        ends: 'methodFault',
      },
      async () => answerOf(await (await atProvider({}, throws)).returns())
    );
    for (const outcome of [
      undefined,
      { kind: 'signed_in' },
      { kind: 'failed', reason: 'other' },
    ]) {
      await endsAs({ outcomeShape: 'invalid' }, 'methodFault', {
        callback: answers(outcome),
      });
    }
  });

  it('checks the identity and the attributes the method gives', async () => {
    await endsAs({ verifyAnswer: 'rejects' }, 'failedVerificationRefused', {
      verify: throws,
    });
    await endsAs({ verifyAnswer: 'malformed' }, 'methodFault', {
      verify: answers({ ...IDENTITY, externalSub: '' }),
    });
    await endsAs(
      { attributeSource: 'foreign' },
      'methodFault',
      { attributes: () => emailFrom('wallet') },
      [...RETURNED, 'DONE']
    );
    await endsAs(
      {},
      'methodFault',
      {
        attributes: () => {
          throw new Error('not caught by the method');
        },
      },
      [...RETURNED, 'FAIL.threw']
    );
  });
});
