import { flowWalks } from '@qauth-labs/shared-testing/flow-walk';
import { describe, expect, it } from 'vitest';

import { createActionRunner } from './account-actions';
import { type AccountApi, AccountApiError } from './account-api';

/**
 * The walks of `account.console-approval` (graphs/flows/account/console-approval,
 * #1665) on the console's action runner, with an account API that answers as each
 * walk says. The whole round through the console's own route, against the fake
 * realm, is in `approvals.flow.test.ts`; the page's side in
 * `components/account-action.browser.test.tsx`.
 */

const { id: flowId, walk } = flowWalks('account/console-approval');

const APPROVAL = '7c1e5a2b-4d3f-4b6a-9e8d-2f1a0b9c8d7e';
const REALM = 'https://id.example';
const LIFETIME_MS = 5 * 60_000;
const START = Date.parse('2027-01-02T10:00:00Z');
const PERSON = { subject: 'person', session: 'session' };
const NAME = 'agents.rootCeiling';

type Answer = () => unknown;
type Given = Readonly<Record<string, string>>;

const refusal =
  (status: number, code: string, maxAge?: number): Answer =>
  () => {
    throw new AccountApiError(status, {
      code,
      ...(maxAge === undefined ? {} : { maxAge }),
    });
  };
const noAnswer: Answer = () => {
  throw new TypeError('fetch failed');
};
const standing = (status: string) => () => ({ id: APPROVAL, status });

/** A console whose clock the walk sets, and an account API that answers as it says. */
function setUp() {
  const state = {
    now: START,
    /** How often the change was made. */
    made: 0,
    file: (() => ({
      id: APPROVAL,
      status: 'pending',
      approvalUrl: `${REALM}/approvals/account/${APPROVAL}`,
      expiresAt: new Date(START + LIFETIME_MS).toISOString(),
    })) as Answer,
    read: standing('pending') as Answer,
    change: (() => 'changed') as Answer,
    withdraw: (() => undefined) as Answer,
  };
  const api: AccountApi = {
    async call(method, path, _body, options) {
      const answer =
        path === '/approvals'
          ? state.file
          : path === `/approvals/${APPROVAL}`
            ? method === 'GET'
              ? state.read
              : state.withdraw
            : options?.approval === APPROVAL
              ? state.change
              : refusal(403, 'approval_required');
      const data = answer();
      if (answer === state.change) state.made += 1;
      return { status: 200, data };
    },
  };
  const runner = createActionRunner({
    now: () => state.now,
    realmOrigin: REALM,
    actions: {
      [NAME]: {
        approval: () => ({ operation: 'account.agents.rootCeiling.raise' }),
        run: async (client, _input, { approval }) =>
          (await client.call('PUT', '/root-ceiling', {}, { approval })).data,
      },
    },
  });
  const post = (input: Parameters<typeof runner.run>[2]) =>
    runner.run(api, PERSON, input, '/');
  const run = () => post({ action: 'run', name: NAME, input: undefined });
  /** Runs the change, which has to wait for its approval. */
  const ask = async () => {
    const asked = await run();
    if (asked.kind !== 'approve') throw new Error(`answered ${asked.kind}`);
    return asked.id;
  };
  const resume = (id: string, confirmed = false) =>
    post({ action: 'resume', id, ...(confirmed ? { confirmed } : {}) });
  const cancel = (id: string) => post({ action: 'cancel', id });
  return { state, run, ask, resume, cancel };
}

type Console = ReturnType<typeof setUp>;

/** A walk whose last answer is a 200 of the route, and whose change is made only where the graph says so. */
const walked = (
  given: Given,
  events: readonly string[],
  ends: string,
  run: (console: Console) => Promise<object>
) =>
  walk({ given, events, ends }, async () => {
    const own = setUp();
    const body = await run(own);
    expect(own.state.made).toBe(ends === 'done' ? 1 : 0);
    return { status: 200, body };
  });

/** A walk that asks once, the approval standing as `read` says. */
const asked = (given: Given, ends: string, read: Answer, fail?: string) =>
  walked(
    given,
    fail === undefined ? ['RUN', 'ASK'] : ['RUN', 'DONE', 'ASK', fail],
    ends,
    async ({ state, ask, resume }) => {
      const id = await ask();
      state.read = read;
      if (given['time'] === 'past') state.now += LIFETIME_MS;
      const answer = await resume(id);
      // Waiting again, or dropped: a second ask finds nothing.
      expect((await resume(id)).kind).toBe(
        ends === 'waiting' ? 'approve' : 'closed'
      );
      return answer;
    }
  );

describe(flowId, () => {
  it('files the approval, and waits while the person has not answered', async () => {
    await walked({}, ['RUN'], 'waiting', ({ run }) => run());
    await walked({}, ['RUN', 'OPEN'], 'waiting', ({ run }) => run());
    await asked({ approval: 'pending' }, 'waiting', standing('pending'));
    await asked({}, 'waiting', noAnswer, 'FAIL.unread');
  });

  it('makes the change once the person approved it', () =>
    asked({}, 'done', standing('approved')));

  it('asks nobody when no approval can be had', async () => {
    await walked({ filed: 'elsewhere' }, ['RUN'], 'refused.no_page', (own) => {
      own.state.file = () => ({
        id: APPROVAL,
        status: 'pending',
        approvalUrl: `https://elsewhere.example/${APPROVAL}`,
        expiresAt: new Date(START + LIFETIME_MS).toISOString(),
      });
      return own.run();
    });
    await walked({}, ['RUN', 'FAIL.unanswered'], 'refused.no_page', (own) => {
      own.state.file = noAnswer;
      return own.run();
    });
    for (const [refused, status, code] of [
      ['noPasskey', 409, 'passkey_required'],
      ['notVerified', 403, 'account_not_verified'],
      ['other', 404, 'not_found'],
    ] as const)
      await walked(
        { refusal: refused },
        ['RUN', 'FAIL.refused'],
        'refused.filing',
        async (own) => {
          own.state.file = refusal(status, code);
          const answer = await own.run();
          expect(answer).toMatchObject({ status, code });
          return answer;
        }
      );
  });

  it('makes no change that was declined, used, taken back or ran out', async () => {
    await asked(
      { approval: 'declined' },
      'refused.declined',
      standing('declined')
    );
    await asked({ approval: 'used' }, 'refused.used', standing('used'));
    for (const status of ['expired', 'withdrawn'])
      await asked({ approval: 'over' }, 'refused.expired', standing(status));
    await asked(
      { approval: 'pending', time: 'past' },
      'refused.expired',
      standing('pending')
    );
    await asked({ time: 'past' }, 'refused.expired', noAnswer, 'FAIL.unread');
    await asked({}, 'refused.expired', refusal(404, 'not_found'), 'FAIL.gone');
  });

  it('makes no change on an answer that does not say the person approved', async () => {
    await asked({ approval: 'unreadable' }, 'refused.unreadable', () => ({
      id: APPROVAL,
    }));
    await asked({}, 'refused.read', refusal(403, 'forbidden'), 'FAIL.refused');
    await asked(
      {},
      'signed_out.read',
      refusal(401, 'unauthorized'),
      'FAIL.session'
    );
  });

  it('finds no change that is gone, or that was taken while the API answered', async () => {
    await walked(
      { kept: 'gone' },
      ['RUN', 'ASK'],
      'closed.gone',
      async (own) => {
        await own.ask();
        return own.resume('an-id-of-nobody');
      }
    );
    await walked(
      { kept: 'gone' },
      ['RUN', 'CANCEL'],
      'closed.gone',
      async (own) => {
        await own.ask();
        return own.cancel('an-id-of-nobody');
      }
    );
    await walked(
      { meanwhile: 'taken' },
      ['RUN', 'ASK'],
      'closed.meanwhile',
      async (own) => {
        own.state.read = standing('approved');
        const id = await own.ask();
        const [answer, calledOff] = await Promise.all([
          own.resume(id),
          own.cancel(id),
        ]);
        expect(calledOff).toEqual({ kind: 'cancelled' });
        return answer;
      }
    );
  });

  it('is called off, whether or not the approval can be taken back', async () => {
    for (const [fail, withdraw] of [
      [undefined, () => undefined],
      ['FAIL.refused', noAnswer],
    ] as const)
      await walked(
        {},
        fail === undefined
          ? ['RUN', 'CANCEL']
          : ['RUN', 'DONE', 'CANCEL', fail],
        'cancelled',
        async (own) => {
          own.state.withdraw = withdraw;
          const id = await own.ask();
          const answer = await own.cancel(id);
          expect(await own.resume(id)).toEqual({ kind: 'closed' });
          return answer;
        }
      );
  });

  it('says why the change was not made with its approval', async () => {
    for (const [fail, ends, change] of [
      [
        'FAIL.approvalRequired',
        'refused.another_call',
        refusal(403, 'approval_required'),
      ],
      [
        'FAIL.freshSignIn',
        'sign_in_again',
        refusal(401, 'insufficient_user_authentication', 300),
      ],
      ['FAIL.session', 'signed_out.change', refusal(401, 'unauthorized')],
      ['FAIL.refused', 'refused.change', refusal(409, 'conflict')],
    ] as const)
      await walked(
        {},
        ['RUN', 'DONE', 'ASK', 'DONE', fail],
        ends,
        async (own) => {
          own.state.read = standing('approved');
          own.state.change = change;
          return own.resume(await own.ask());
        }
      );
  });

  it('goes on after a sign-in the change asked for, while the approval lasts', async () => {
    /** The change kept for a sign-in, and the id the browser comes back with. */
    const signedInAgain = async (own: Console) => {
      const { change } = own.state;
      own.state.read = standing('approved');
      own.state.change = refusal(401, 'insufficient_user_authentication', 300);
      const answer = await own.resume(await own.ask());
      if (answer.kind !== 'signInAgain') throw new Error(answer.kind);
      own.state.change = change;
      const back = new URL(answer.url, REALM).searchParams.get('returnTo');
      return String(new URL(String(back), REALM).searchParams.get('resume'));
    };
    await walked({}, ['BACK'], 'done', async (own) =>
      own.resume(await signedInAgain(own), true)
    );
    await walked({ time: 'past' }, ['BACK'], 'refused.expired', async (own) => {
      const id = await signedInAgain(own);
      own.state.now += LIFETIME_MS;
      return own.resume(id, true);
    });
    await walked({ kept: 'gone' }, ['BACK'], 'closed.gone', async (own) => {
      await signedInAgain(own);
      return own.resume('an-id-of-nobody', true);
    });
  });
});
