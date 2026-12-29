import { flowWalks } from '@qauth-labs/shared-testing/flow-walk';
import { describe, expect, it } from 'vitest';

import { flowAnswer } from '../testing/flow-answer';
import {
  account,
  answer,
  beforeNext,
  failNext,
  type FlowWalk,
  type FlowWorld,
  flowWorld,
  type Given,
  IDENTIFIER,
  MINUTE,
  PASSWORD,
  type Play,
  play,
  servedWithout,
  wrongCode,
} from '../testing/flow-world';

/**
 * The walks of `core.account-verification` (graphs/flows/core/account-verification, #568), each on the
 * engine itself over memory: a sign-in whose right password belongs to an account with an unproved
 * address. The flow is a stretch inside the engine, and no address leads to it alone. Its page is
 * replayed in a browser (binding.yaml).
 */

const { id, walk } = flowWalks('core/account-verification');

/** What the walk starts with, once the code it needs was mailed. */
async function arrange(world: FlowWorld, given: Given): Promise<void> {
  if (given['codeAge'] === 'expired') world.clock.advance(11 * MINUTE);
  if (given['resendDue'] === true) world.clock.advance(MINUTE);
  if (given['limits'] === 'held') world.limits.heldFor = 9;
  if (given['ladder'] === 'inWait') await world.lockOut('email_code');
  if (given['accountChanged'] === true) {
    beforeNext(world.addresses, 'markVerified', () =>
      world.change({ enabled: false })
    );
  }
}

const PLAYS: Readonly<Record<string, Play>> = {
  ROUND: () => null,
  RIGHT_CODE: ({ sender }) => answer('email_code', { otp: sender.last }),
  WRONG_CODE: (world) => answer('email_code', { otp: wrongCode(world) }),
  RESEND: () => answer('email_code', {}),
  MALFORMED: () => answer('email_code', { otp: '12' }),
};

const walks = (rows: Readonly<Record<string, FlowWalk>>) => {
  it.each(Object.entries(rows))('%s', async (_, row) => {
    await walk(row, async ({ given }) => {
      const world = flowWorld({ [IDENTIFIER]: account({ verified: false }) });
      // Past the free failures a transport that serves the challenge meets it before the ladder's wait.
      world.context = { ...world.context, serves: servedWithout('captcha') };
      await world.round(
        answer('password', { password: PASSWORD, login_hint: IDENTIFIER })
      );
      // The password's round mailed the first code: played again where that is what the walk is about.
      const mailing = !row.events.some((event) =>
        Object.hasOwn(PLAYS, String(event))
      );
      if (mailing) {
        world.last = undefined;
        world.sender.sent.length = 0;
        if (given['sendCaps'] === 'capped') {
          world.sender.outcome = { kind: 'capped', retryAfterSeconds: 60 };
        }
        row.meanwhile?.(world);
        await world.round(
          answer('password', { password: PASSWORD, login_hint: IDENTIFIER })
        );
      } else {
        await arrange(world, given);
        await play(world, row, PLAYS, { meanwhile: row.meanwhile });
      }
      if (row.reason !== undefined)
        expect(world.records.at(-1)?.reason).toBe(row.reason);
      row.check?.(world);
      const { last } = world;
      if (last === undefined) throw new Error('no round was played');
      if (row.ends !== 'verified') return flowAnswer(last);
      expect(world.account.verified).toBe(true);
      expect(last).toMatchObject({
        kind: 'complete',
        signIn: { amr: ['pwd'] },
      });
      const { signIn } = last as Extract<typeof last, { kind: 'complete' }>;
      return {
        kind: 'continue',
        body: { verified: 'email_code', ...signIn },
      };
    });
  });
};

const AT_CODE = 'offeringCode';
const EXPIRED = { codeAge: 'expired' } as const;
const wrong = (times: number) =>
  Array.from({ length: times }, () => 'WRONG_CODE');
const mailed = (count: number) => (world: FlowWorld) =>
  expect(world.sender.sent).toHaveLength(count);

// outside replay: the engine answers its transport with data, at no address of its own
describe(`${id}, the code`, () => {
  walks({
    'is mailed after the right password': {
      events: ['DONE'],
      ends: AT_CODE,
      check: mailed(1),
    },
    'verifies the address, and the sign-in goes on': {
      events: ['RIGHT_CODE'],
      ends: 'verified',
    },
    'is asked for again on a round with no answer, and not mailed again': {
      events: ['ROUND', 'ROUND'],
      ends: AT_CODE,
      check: mailed(1),
    },
    'is not mailed again within a minute': {
      events: ['RESEND'],
      ends: AT_CODE,
      check: mailed(1),
    },
    'is mailed again after a minute': {
      given: { resendDue: true },
      events: ['RESEND'],
      ends: AT_CODE,
      check: mailed(2),
    },
    'is not taken once it expired': {
      given: EXPIRED,
      events: ['RIGHT_CODE'],
      ends: 'codeExpired',
      reason: 'code_expired',
      check: ({ account: held }) => expect(held.verified).toBe(false),
    },
    'stays expired, whatever is typed': {
      given: EXPIRED,
      events: ['WRONG_CODE', 'ROUND', 'RIGHT_CODE', 'WRONG_CODE'],
      ends: 'codeExpired',
    },
    'is mailed again once it expired': {
      given: { ...EXPIRED, resendDue: true },
      events: ['RIGHT_CODE', 'RESEND'],
      ends: AT_CODE,
      check: mailed(2),
    },
    'has six digits': { events: ['MALFORMED'], ends: 'answerRefused' },
    'has six digits, after an expired one too': {
      given: EXPIRED,
      events: ['RIGHT_CODE', 'MALFORMED'],
      ends: 'answerRefused',
    },
  });
});

// outside replay: the engine answers its transport with data, at no address of its own
describe(`${id}, a wrong code`, () => {
  walks({
    'is refused': {
      events: wrong(1),
      ends: 'codeRefused',
      reason: 'invalid_code',
    },
    'is refused four times': {
      events: wrong(4),
      ends: 'codeRefused',
      reason: 'invalid_code',
    },
    'burns the code the fifth time': {
      events: wrong(5),
      ends: 'burned',
      reason: 'code_burned',
    },
    'may be followed by the right one': {
      events: ['WRONG_CODE', 'RIGHT_CODE'],
      ends: 'verified',
    },
    'may be followed by a round with no answer': {
      events: ['WRONG_CODE', 'ROUND'],
      ends: AT_CODE,
    },
    'may be followed by a new code': {
      given: { resendDue: true },
      events: ['WRONG_CODE', 'RESEND'],
      ends: AT_CODE,
      check: mailed(2),
    },
    'may be followed by what is no code': {
      events: ['WRONG_CODE', 'MALFORMED'],
      ends: 'answerRefused',
    },
  });
});

// outside replay: the engine answers its transport with data, at no address of its own
describe(`${id}, what holds a code back`, () => {
  const HELD = { limits: 'held' } as const;
  const WAIT = { ladder: 'inWait' } as const;
  walks({
    'is a full send cap': {
      given: { sendCaps: 'capped' },
      events: ['DONE'],
      ends: 'sendCapped',
      reason: 'send_capped',
    },
    'is a send-cap store that is down': {
      events: ['FAIL.store'],
      ends: 'unavailable',
      meanwhile: ({ context }) => failNext(context, 'sendCode'),
      check: ({ reported }) => expect(reported).toEqual(['sendCode']),
    },
    'is a limiter': {
      given: HELD,
      events: ['RIGHT_CODE'],
      ends: 'throttled',
      reason: 'rate_limited',
    },
    'is a limiter, for a wrong code alike': {
      given: HELD,
      events: ['WRONG_CODE'],
      ends: 'throttled',
      reason: 'rate_limited',
    },
    'is the ladder inside its wait': {
      given: WAIT,
      events: ['RIGHT_CODE'],
      ends: 'lockedOut',
      reason: 'locked_out',
      check: ({ limits }) => expect(limits.settled.at(-1)).toBe('withdrawn'),
    },
    'is the ladder inside its wait, for a wrong code alike': {
      given: WAIT,
      events: ['WRONG_CODE'],
      ends: 'lockedOut',
      reason: 'locked_out',
    },
    'is an account disabled meanwhile': {
      given: { accountChanged: true },
      events: ['RIGHT_CODE'],
      ends: 'ended',
      reason: 'account_disabled',
    },
  });
  describe.each(['RIGHT_CODE', 'WRONG_CODE'])(
    'is a store that is down, at %s:',
    (typed) => {
      walks({
        'the limiters': {
          events: [typed, 'FAIL.store'],
          ends: 'unavailable',
          meanwhile: ({ limits }) => failNext(limits, 'reserve'),
          check: ({ reported }) => expect(reported).toEqual(['limits']),
        },
        'the ladder': {
          events: [typed, 'DONE', 'FAIL.store'],
          ends: 'unavailable',
          meanwhile: ({ ladder }) => failNext(ladder, 'reserve'),
          check: ({ reported }) => expect(reported).toEqual(['ladder']),
        },
      });
    }
  );
  walks({
    'is an address that cannot be written, and the code stays live': {
      events: ['RIGHT_CODE', 'DONE', 'DONE', 'FAIL.store'],
      ends: 'unavailable',
      meanwhile: ({ addresses }) => failNext(addresses, 'markVerified'),
      check: ({ last }) => expect(last?.transaction?.emailCode).toBeDefined(),
    },
  });
});
