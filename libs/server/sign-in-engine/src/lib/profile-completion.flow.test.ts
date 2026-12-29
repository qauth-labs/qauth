import { flowWalks } from '@qauth-labs/shared-testing/flow-walk';
import { describe, expect, it } from 'vitest';

import { flowAnswer } from '../testing/flow-answer';
import {
  account,
  answer,
  failNext,
  type FlowWalk,
  type FlowWorld,
  flowWorld,
  type Given,
  IDENTIFIER,
  NEW_PASSWORD,
  PASSWORD,
  type Play,
  play,
  PROVIDER,
  servedWithout,
  USER,
} from '../testing/flow-world';
import type { RoundAnswer } from './round';

/**
 * The walks of `core.profile-completion` (graphs/flows/core/profile-completion, #568), each on the
 * engine itself over memory: the last thing a sign-in, a registration or a first upstream sign-in asks
 * for. The flow is a stretch inside the engine, and no address leads to it alone. Its page is replayed
 * in a browser (binding.yaml).
 */

const { id, walk } = flowWalks('core/profile-completion');

const FIELD = {
  name: 'nickname',
  label: 'Nickname',
  type: 'text',
  required: true,
  max_length: 20,
} as const;

const details = (nickname: string): RoundAnswer => ({
  ...answer('profile', { values: { nickname } }),
  encoding: 'json',
});

/** The world at the round whose end the profile details are, and the answer of that round. */
async function atLastStep(given: Given): Promise<{
  readonly world: FlowWorld;
  readonly lastStep: RoundAnswer | null;
}> {
  const world = flowWorld();
  const { profiles, context } = world;
  if (given['schemaAsks'] !== false) {
    profiles.schema = [
      { ...FIELD, required: given['requiredMissing'] === true },
    ];
  }
  if (given['stepServed'] === false) {
    world.context = { ...context, serves: servedWithout('profile', 'captcha') };
  }
  if (given['account'] === 'registered') {
    world.context = { ...world.context, flow: 'register' };
    await world.round(answer('identifier', { login_hint: IDENTIFIER }));
    await world.round(answer('email_code', { otp: world.sender.last }));
    return {
      world,
      lastStep: answer('new_password', { new_password: NEW_PASSWORD }),
    };
  }
  world.directory.accounts.set(
    IDENTIFIER,
    account({
      requiredActions:
        given['profileOwed'] === true ? ['complete_profile'] : [],
    })
  );
  if (given['account'] === 'upstream') {
    world.settings.providers = [PROVIDER];
    await world.round(null);
    await world.round(answer('upstream', { provider: PROVIDER.provider }));
    return { world, lastStep: null };
  }
  return {
    world,
    lastStep: answer('password', {
      password: PASSWORD,
      login_hint: IDENTIFIER,
    }),
  };
}

const walks = (rows: Readonly<Record<string, FlowWalk>>) => {
  it.each(Object.entries(rows))('%s', async (_, row) => {
    await walk(row, async ({ given }) => {
      const { world, lastStep } = await atLastStep(given);
      let typed = 0;
      const plays: Readonly<Record<string, Play>> = {
        STEPS_DONE: async () => {
          if (given['account'] === 'upstream') {
            await world.callback({
              provider: PROVIDER,
              account: { userId: USER, enabled: true, verified: true },
              created: true,
              address: IDENTIFIER,
            });
          } else await world.round(lastStep);
        },
        ROUND: () => null,
        // A value longer than any field takes.
        MALFORMED: () => details('x'.repeat(5000)),
        ANSWER: () => {
          // The first answer of a walk that has a refusal is longer than its field takes.
          const refused = row.events.includes('FAIL.rejected') && typed === 0;
          typed += 1;
          return details(refused ? 'x'.repeat(21) : 'Ali');
        },
      };
      const last = await play(world, row, plays, { meanwhile: row.meanwhile });
      if (row.reason !== undefined)
        expect(world.records.at(-1)?.reason).toBe(row.reason);
      row.check?.(world);
      if (row.ends === 'continued') expect(last.kind).toBe('complete');
      return flowAnswer(last);
    });
  });
};

const ASKED = ['STEPS_DONE', 'DONE'] as const;
const nothingSaved = ({ profiles }: FlowWorld) =>
  expect(profiles.saved).toEqual([]);
const purpose = (name: string) => (world: FlowWorld) =>
  expect(world.last).toMatchObject({
    offer: { current: { params: { purpose: name } } },
  });

// outside replay: the engine answers its transport with data, at no address of its own
describe(`${id}, whether the details are asked for`, () => {
  walks({
    'is no, while the schema has nothing to ask': {
      given: { schemaAsks: false },
      events: ['STEPS_DONE'],
      ends: 'continued',
    },
    'is yes, for a required field with no value': {
      events: ['STEPS_DONE'],
      ends: 'offeringProfile',
      check: purpose('missing'),
    },
    'is yes, for an account this transaction registered': {
      given: { account: 'registered', requiredMissing: false },
      events: ['STEPS_DONE'],
      ends: 'offeringProfile',
      check: purpose('sign_up'),
    },
    'is yes, for an account an upstream provider just created': {
      given: { account: 'upstream', requiredMissing: false },
      events: ['STEPS_DONE', 'ROUND'],
      ends: 'offeringProfile',
      check: purpose('first_upstream'),
    },
    'is a redirect, where the step cannot be served': {
      given: { stepServed: false },
      events: ['STEPS_DONE'],
      ends: 'redirected',
    },
    'is no, for a new account where the step cannot be served': {
      given: {
        stepServed: false,
        account: 'registered',
        requiredMissing: false,
      },
      events: ['STEPS_DONE'],
      ends: 'continued',
    },
    'is unknown while the details cannot be read': {
      events: ['STEPS_DONE', 'FAIL.store'],
      ends: 'unavailable',
      meanwhile: ({ profiles }) => failNext(profiles, 'read'),
      check: ({ reported }) => expect(reported).toEqual(['profiles']),
    },
  });
});

// outside replay: the engine answers its transport with data, at no address of its own
describe(`${id}, the person's details`, () => {
  walks({
    'are stored, once a refused field is put right': {
      events: [...ASKED, 'ANSWER', 'FAIL.rejected', 'ANSWER', 'DONE'],
      ends: 'continued',
      check: ({ profiles }) => expect(profiles.saved).toHaveLength(1),
    },
    'are refused field by field': {
      events: [...ASKED, 'ANSWER', 'FAIL.rejected'],
      ends: 'profileRefused',
      reason: 'profile_rejected',
      check: nothingSaved,
    },
    'are asked for as at first on a round with no answer': {
      events: [...ASKED, 'ANSWER', 'FAIL.rejected', 'ROUND'],
      ends: 'offeringProfile',
    },
    'clear what an admin required': {
      given: { profileOwed: true },
      events: [...ASKED, 'ANSWER'],
      ends: 'continued',
      check: (world) => expect(world.account.requiredActions).toEqual([]),
    },
    'stay owed while the action cannot be cleared': {
      given: { profileOwed: true },
      events: [...ASKED, 'ANSWER', 'DONE', 'FAIL.store'],
      ends: 'unavailable',
      meanwhile: ({ requiredActions }) => failNext(requiredActions, 'clear'),
      check: (world) => {
        expect(world.profiles.saved).toHaveLength(1);
        expect(world.account.requiredActions).toEqual(['complete_profile']);
      },
    },
    'are refused when no field could take them': {
      events: [...ASKED, 'MALFORMED'],
      ends: 'answerRefused',
      check: nothingSaved,
    },
    'are refused when no field could take them, after a refusal too': {
      events: [...ASKED, 'ANSWER', 'FAIL.rejected', 'MALFORMED'],
      ends: 'answerRefused',
    },
    'end with an account that is gone': {
      events: [...ASKED, 'ANSWER', 'FAIL.gone'],
      ends: 'ended',
      meanwhile: ({ profiles }) => {
        profiles.outcome = { kind: 'gone' };
      },
      reason: 'subject_mismatch',
    },
    'are not stored while the database is down': {
      events: [...ASKED, 'ANSWER', 'FAIL.store'],
      ends: 'unavailable',
      meanwhile: ({ profiles }) => failNext(profiles, 'save'),
      check: nothingSaved,
    },
  });
});
