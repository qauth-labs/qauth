import { flowWalks } from '@qauth-labs/shared-testing/flow-walk';
import { describe, expect, it } from 'vitest';

import { signInPolicy } from '../testing/fakes';
import { flowAnswer } from '../testing/flow-answer';
import {
  account,
  answer,
  assertion,
  beforeNext,
  creation,
  currentStep,
  failNext,
  type FlowWalk,
  type FlowWorld,
  flowWorld,
  type Given,
  IDENTIFIER,
  MINUTE,
  NEW_PASSKEY,
  PASSKEY,
  type Play,
  play,
  REALM,
  savedCodes,
  servedWithout,
  USER,
} from '../testing/flow-world';

/**
 * The walks of `core.passkey-sign-up` (graphs/flows/core/passkey-sign-up, #568), each on the engine
 * itself over memory: a registration by passkey, and the recovery code that stands in for a lost one.
 * The flow is a stretch inside the engine, and no address leads to it alone. Its pages are replayed in a
 * browser (binding.yaml).
 */

const { id, walk } = flowWalks('core/passkey-sign-up');

const turnPasskeysOff = ({ policy }: FlowWorld): void => {
  policy.policy = signInPolicy({ methods: ['password'] });
};

/** The account whose set the walk's code is of. */
const holder = { realmId: REALM, userId: USER };

async function arrange(
  given: Given
): Promise<{ readonly world: FlowWorld; readonly code: string }> {
  const world = flowWorld();
  world.directory.accounts.set(
    `passkey:${USER}`,
    account({ password: null, others: [{ type: 'passkey', disabled: false }] })
  );
  const [code = ''] = await savedCodes(world);
  const { policy, limits, passkeys, codes } = world;
  if (given['realmMethods'] === 'passkeyOnly')
    policy.policy = signInPolicy({ methods: ['passkey'] });
  if (given['realmMethods'] === 'passwordOnly') turnPasskeysOff(world);
  if (given['limits'] === 'closed') limits.heldFor = 9;
  if (given['startCap'] === 'full') {
    limits.startVerdict = { kind: 'throttled', retryAfterSeconds: 30 };
  }
  if (given['redemption'] === 'waiting') await world.lockOut('recovery_code');
  if (given['redemption'] === 'lost') codes.store.loseNextRace = true;
  if (given['fresh'] === false) {
    beforeNext(passkeys, 'verifyRegistration', () =>
      world.clock.advance(6 * MINUTE)
    );
  }
  const hosted = given['hostedPages'] !== false;
  world.context = {
    ...world.context,
    flow: given['entry'] === 'register' ? 'register' : undefined,
    switchFlows: given['switchFlows'] !== false,
    serves: hosted
      ? servedWithout()
      : servedWithout('webauthn_create', 'recovery_codes', 'recovery_code'),
  };
  return { world, code };
}

const changed = (world: FlowWorld, then: Given): void => {
  if (then['limits'] === 'closed') world.limits.heldFor = 9;
};

const walks = (rows: Readonly<Record<string, FlowWalk>>) => {
  it.each(Object.entries(rows))('%s', async (_, row) => {
    await walk(row, async ({ given }) => {
      const { world, code } = await arrange(given);
      const plays: Readonly<Record<string, Play>> = {
        ROUND: () => null,
        PASSKEY: (at) =>
          creation(
            at,
            given['credential'] === 'held' ? PASSKEY : NEW_PASSKEY,
            given['ceremony'] !== 'refused'
          ),
        ADDRESS: () => answer('identifier', { login_hint: IDENTIFIER }),
        SIGN_IN: () => answer('sign_in', {}),
        CONFIRM: async ({ codes, registrations }) => {
          if (given['confirmation'] === 'replaced') {
            const userId = registrations.createdWithPasskey[0]?.userId ?? '';
            await codes.replace({ ...holder, userId });
          }
          await world.round(answer('recovery_codes', { acknowledged: true }));
        },
        CODE: () =>
          answer('recovery_code', {
            recovery_code:
              given['lookup'] === 'nothing' ? 'aaaa-bbbb-cccc-dddd' : code,
          }),
        OTHER: () => answer('identifier', { login_hint: IDENTIFIER }),
        ASSERTION: (at) => assertion(at, NEW_PASSKEY),
        LATE_ROUND: ({ clock }) => {
          clock.advance(6 * MINUTE);
          return null;
        },
        PASSKEYS_TURNED_OFF: (at) => {
          const late =
            currentStep(at) === 'webauthn_create'
              ? creation(at, NEW_PASSKEY)
              : null;
          turnPasskeysOff(at);
          return late;
        },
      };
      const last = await play(world, row, plays, {
        first: () => null,
        changed,
        meanwhile: row.meanwhile,
      });
      if (row.reason !== undefined)
        expect(world.records.at(-1)?.reason).toBe(row.reason);
      row.check?.(world);
      if (row.ends === 'switchedToSignIn') {
        expect(world.held()).toMatchObject({ verified: [] });
        expect(world.held()?.flow).toBeUndefined();
        return {
          kind: 'continue',
          body: { transaction: 'a sign-in, nothing verified' },
        };
      }
      if (row.ends === 'signInElsewhere') {
        expect(currentStep(world)).toBe('password');
        return { kind: 'continue', body: {} };
      }
      return flowAnswer(last);
    });
  });
};

const SHOWN = ['PASSKEY', 'DONE', 'DONE', 'DONE', 'DONE'] as const;
const down =
  (port: string) =>
  ({ reported }: FlowWorld) =>
    expect(reported).toEqual([port]);
const nobodyCreated = ({ registrations }: FlowWorld) =>
  expect(registrations.createdWithPasskey).toEqual([]);
const step =
  (name: string) =>
  (world: FlowWorld): void =>
    expect(currentStep(world)).toBe(name);

// outside replay: the engine answers its transport with data, at no address of its own
describe(`${id}, the first offer of a registration`, () => {
  walks({
    'is the passkey, on a round with no answer too': {
      events: ['ROUND'],
      ends: 'offeringPasskey',
    },
    'is the address alone where the pages are not the hosted ones': {
      given: { hostedPages: false },
      events: [],
      ends: 'addressOnly',
      check: step('identifier'),
    },
    'is the address alone where the realm allows no passkey': {
      given: { realmMethods: 'passwordOnly' },
      events: [],
      ends: 'addressOnly',
      check: step('identifier'),
    },
    'takes an address in place of the passkey': {
      events: ['ADDRESS'],
      ends: 'addressOnly',
      check: step('email_code'),
    },
    'may lead back to a sign-in': {
      events: ['SIGN_IN'],
      ends: 'switchedToSignIn',
    },
    'is the address once the realm turned passkeys off': {
      events: ['PASSKEYS_TURNED_OFF'],
      ends: 'addressOnly',
      reason: 'method_not_allowed',
      check: nobodyCreated,
    },
  });
});

// outside replay: the engine answers its transport with data, at no address of its own
describe(`${id}, the passkey of a new account`, () => {
  walks({
    'creates it, and the codes are saved': {
      events: [...SHOWN, 'CONFIRM'],
      ends: 'registered',
      check: ({ registrations }) =>
        expect(registrations.createdWithPasskey).toHaveLength(1),
    },
    'is held back by a limiter': {
      given: { limits: 'closed' },
      events: ['PASSKEY'],
      ends: 'throttled',
      reason: 'rate_limited',
      check: nobodyCreated,
    },
    'is held back by a full start cap': {
      given: { startCap: 'full' },
      events: ['PASSKEY'],
      ends: 'throttled',
      reason: 'rate_limited',
      check: nobodyCreated,
    },
    'is refused without user verification': {
      given: { ceremony: 'refused' },
      events: ['PASSKEY'],
      ends: 'passkeyRefused',
      reason: 'invalid_credentials',
      check: nobodyCreated,
    },
    'ends when the realm holds it already': {
      given: { credential: 'held' },
      events: ['PASSKEY'],
      ends: 'ended',
      reason: 'registration_conflict',
      check: nobodyCreated,
    },
    'is not counted while the limiters are down': {
      events: ['PASSKEY', 'FAIL.store'],
      ends: 'unavailable',
      meanwhile: ({ limits }) => failNext(limits, 'reserve'),
      check: down('limits'),
    },
    'is not verified while the challenges are down': {
      events: ['PASSKEY', 'DONE', 'FAIL.store'],
      ends: 'unavailable',
      meanwhile: ({ passkeys }) => failNext(passkeys, 'verifyRegistration'),
      check: down('passkeys'),
    },
    'creates nothing while the database is down': {
      events: ['PASSKEY', 'DONE', 'DONE', 'FAIL.store'],
      ends: 'unavailable',
      meanwhile: ({ registrations }) =>
        failNext(registrations, 'createWithPasskey'),
      check: nobodyCreated,
    },
  });
});

// outside replay: the engine answers its transport with data, at no address of its own
describe(`${id}, the recovery codes of a new account`, () => {
  walks({
    'are owed still while they cannot be written': {
      events: ['PASSKEY', 'DONE', 'DONE', 'DONE', 'FAIL.store'],
      ends: 'unavailable',
      meanwhile: ({ codes }) => failNext(codes, 'issue'),
      check: down('recoveryCodes'),
    },
    'are new ones on a round with no confirmation': {
      events: [...SHOWN, 'ROUND'],
      ends: 'offeringSet',
    },
    'are new ones when another sign-in replaced them': {
      given: { confirmation: 'replaced' },
      events: [...SHOWN, 'CONFIRM'],
      ends: 'offeringSet',
    },
    'are not shown again past a limit': {
      events: [...SHOWN, { event: 'ROUND', then: { limits: 'closed' } }],
      ends: 'throttled',
      reason: 'rate_limited',
    },
    'are not shown again while the limiters are down': {
      events: [...SHOWN, 'ROUND', 'FAIL.store'],
      ends: 'unavailable',
      meanwhile: ({ limits }) => failNext(limits, 'reserve'),
      check: down('limits'),
    },
    'are never saved once the realm turned passkeys off': {
      events: [...SHOWN, 'PASSKEYS_TURNED_OFF'],
      ends: 'ended',
      reason: 'method_not_allowed',
    },
  });
});

// outside replay: the engine answers its transport with data, at no address of its own
describe(`${id}, a code in place of the lost passkey`, () => {
  const LOST = { entry: 'recover' } as const;
  walks({
    'is no part of any other sign-in': {
      given: LOST,
      events: ['OTHER'],
      ends: 'signInElsewhere',
    },
    'is offered': { given: LOST, events: [], ends: 'offeringRecoveryCode' },
    'is taken once': {
      given: LOST,
      events: ['CODE', 'DONE', 'DONE'],
      ends: 'offeringNewPasskey',
    },
    'is refused when no account has it': {
      given: { ...LOST, lookup: 'nothing' },
      events: ['CODE'],
      ends: 'codeRefused',
      reason: 'invalid_credentials',
    },
    'is refused when another round took it first': {
      given: { ...LOST, redemption: 'lost' },
      events: ['CODE'],
      ends: 'codeRefused',
      reason: 'invalid_credentials',
    },
    "is not checked inside the ladder's wait": {
      given: { ...LOST, redemption: 'waiting' },
      events: ['CODE'],
      ends: 'throttled',
      reason: 'locked_out',
      check: ({ limits }) => expect(limits.settled).toEqual(['withdrawn']),
    },
    'is held back by a limiter': {
      given: { ...LOST, limits: 'closed' },
      events: ['CODE'],
      ends: 'throttled',
      reason: 'rate_limited',
    },
    'is not counted while the limiters are down': {
      given: LOST,
      events: ['CODE', 'FAIL.store'],
      ends: 'unavailable',
      meanwhile: ({ limits }) => failNext(limits, 'reserve'),
      check: down('limits'),
    },
    'is not taken while its account cannot be found': {
      given: LOST,
      events: ['CODE', 'DONE', 'FAIL.store'],
      ends: 'unavailable',
      meanwhile: ({ codes }) => failNext(codes, 'findAccount'),
      check: down('recoveryCodes'),
    },
  });
});

// outside replay: the engine answers its transport with data, at no address of its own
describe(`${id}, the new passkey after a code`, () => {
  const LOST = { entry: 'recover' } as const;
  const TAKEN = ['CODE', 'DONE', 'DONE'] as const;
  const BOUND = [...TAKEN, 'PASSKEY', 'DONE', 'DONE'] as const;
  const notBound = ({ passkeys }: FlowWorld) =>
    expect(passkeys.bindings).toEqual([]);
  walks({
    'is bound, and signs in': {
      given: LOST,
      events: [...BOUND, 'ASSERTION'],
      ends: 'signedIn',
    },
    'is asked for again on a round with no answer': {
      given: LOST,
      events: [...TAKEN, 'ROUND'],
      ends: 'offeringNewPasskey',
    },
    'is refused without user verification': {
      given: { ...LOST, ceremony: 'refused' },
      events: [...TAKEN, 'PASSKEY'],
      ends: 'newPasskeyRefused',
      check: notBound,
    },
    'is not bound more than five minutes after the code': {
      given: LOST,
      events: [...TAKEN, 'LATE_ROUND'],
      ends: 'ended',
      check: notBound,
    },
    'is not bound when the five minutes pass while it is verified': {
      given: { ...LOST, fresh: false },
      events: [...TAKEN, 'PASSKEY'],
      ends: 'ended',
      check: notBound,
    },
    'is not bound once the realm turned passkeys off': {
      given: LOST,
      events: [...TAKEN, 'PASSKEYS_TURNED_OFF'],
      ends: 'ended',
      reason: 'method_not_allowed',
      check: notBound,
    },
    'does not sign in once the realm turned passkeys off': {
      given: LOST,
      events: [...BOUND, 'PASSKEYS_TURNED_OFF'],
      ends: 'ended',
      reason: 'method_not_allowed',
    },
    'is held back by a limiter': {
      given: LOST,
      events: [...TAKEN, { event: 'PASSKEY', then: { limits: 'closed' } }],
      ends: 'throttled',
      reason: 'rate_limited',
      check: notBound,
    },
    'is not counted while the limiters are down': {
      given: LOST,
      events: [...TAKEN, 'PASSKEY', 'FAIL.store'],
      ends: 'unavailable',
      meanwhile: ({ limits }) => failNext(limits, 'reserve'),
      check: notBound,
    },
    'is not bound while the database is down': {
      given: LOST,
      events: [...TAKEN, 'PASSKEY', 'DONE', 'FAIL.store'],
      ends: 'unavailable',
      meanwhile: ({ passkeys }) => failNext(passkeys, 'bind'),
      check: notBound,
    },
  });
});
