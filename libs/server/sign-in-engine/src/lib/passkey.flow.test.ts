import {
  flowWalks,
  type WalkEvent,
} from '@qauth-labs/shared-testing/flow-walk';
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
  OTHER_IDENTIFIER,
  PASSKEY,
  PASSWORD,
  type Play,
  play,
  savedCodes,
  servedWithout,
} from '../testing/flow-world';
import type { BoundFactor } from './ports';
import type { RoundResult } from './round';

/**
 * The walks of `core.passkey` (graphs/flows/core/passkey, #568), each on the engine itself over memory:
 * the passkey that signs in, the one a password still owes, and the one offered after a sign-in. The
 * flow is a stretch inside the engine, and no address leads to it alone. Its pages are replayed in a
 * browser (binding.yaml).
 */

const { id, walk } = flowWalks('core/passkey');

const OTHER_USER = '0199fa20-5e1a-7000-8000-000000000002';
const OTHER_PASSKEY = 'credential-of-another';
const LONG = 24 * 60 * MINUTE;

/** What the graph's main story leaves open, and most walks do not turn on. */
const SETTLED: Given = {
  passkeyNew: false,
  settledBeyondPassword: false,
  realmOffers: true,
};

const METHODS = {
  both: ['password', 'passkey'],
  passkeyOnly: ['passkey'],
  passwordOnly: ['password'],
} as const;

/** Brings the realm, the account and the limiters to what the graph's variables say. */
function apply(world: FlowWorld, now: Given): void {
  const { policy, limits, passkeys, clock } = world;
  policy.policy = signInPolicy({
    methods: [...METHODS[now['realmMethods'] as keyof typeof METHODS]],
    passkeyFirst: now['passkeyFirst'] !== false,
  });
  limits.heldFor = now['limits'] === 'closed' ? 9 : undefined;
  passkeys.offerAfterSignIn = async () => now['realmOffers'] !== false;
  const newUntil = clock.now() + LONG;
  const others: BoundFactor[] = [];
  if (now['passkeyBound'] === true) {
    others.push({
      type: 'passkey',
      disabled: now['passkeyUsable'] === false,
      ...(now['passkeyNew'] === true ? { newUntil } : {}),
    });
  }
  // A new one, which the sign-in does not ask for (`core.totp`).
  if (now['otherFactor'] === true)
    others.push({ type: 'totp', disabled: false, newUntil });
  world.change({
    enabled: now['accountEnabled'] !== false,
    verified: now['accountVerified'] !== false,
    others,
  });
}

function arrange(given: Given): FlowWorld {
  const world = flowWorld({
    [IDENTIFIER]: account(),
    [OTHER_IDENTIFIER]: { ...account(), userId: OTHER_USER },
  });
  // An address nobody proved is not verified inline here (`core.account-verification`).
  world.requireVerified = false;
  world.passkeys.passkeys.set(OTHER_PASSKEY, {
    id: OTHER_PASSKEY,
    userId: OTHER_USER,
    disabled: false,
  });
  // The provider refuses an assertion without user verification; this one lets it through to the step.
  if (given['assertion'] === 'unverified')
    world.passkeys.forceUserVerified = false;
  apply(world, given);
  const missing = [
    ...(given['servesGet'] === false ? (['webauthn_get'] as const) : []),
    ...(given['hostedPages'] === false
      ? (['webauthn_create', 'recovery_codes', 'recovery_code'] as const)
      : []),
  ];
  world.context = {
    ...world.context,
    ...(given['loginHint'] === 'given' ? { loginHint: IDENTIFIER } : {}),
    ...(missing.length === 0 ? {} : { serves: servedWithout(...missing) }),
  };
  return world;
}

const step =
  (name: string) =>
  (world: FlowWorld): void =>
    expect(currentStep(world)).toBe(name);

/** The ends where another flow of the engine goes on: what shows that it did. */
const GOES_ON: Readonly<
  Record<string, (world: FlowWorld, last: RoundResult, given: Given) => void>
> = {
  // No new set for a person who saved one: the sign-in completes.
  owingRecoveryCodes: (world, last, given) =>
    given['settledBeyondPassword'] === true
      ? expect(last.kind).toBe('complete')
      : expect(currentStep(world)).toBe('recovery_codes'),
  otherStepAnswered: step('password'),
  // `core.recovery-code` offers a saved code in the passkey's place, and nothing else is offered.
  passkeyUnavailable: (_, last) =>
    expect(last).toMatchObject({
      kind: 'step',
      offer: { current: { step: 'recovery_code' }, alternatives: [] },
    }),
};

const walks = (rows: Readonly<Record<string, FlowWalk>>) => {
  it.each(Object.entries(rows))('%s', async (_, row) => {
    const plan = { ...row, given: { ...SETTLED, ...row.given } };
    await walk(plan, async ({ given }) => {
      const world = arrange(given);
      // Whoever holds a passkey saved the codes that came with it.
      if (given['passkeyBound'] === true) await savedCodes(world);
      let now = given;
      const password =
        given['password'] === 'wrong' ? 'not the password at all' : PASSWORD;
      const plays: Readonly<Record<string, Play>> = {
        ROUND: () => null,
        ASSERTION: (at) =>
          assertion(
            at,
            now['assertion'] === 'refused'
              ? 'credential-unknown'
              : now['assertionAccount'] === 'other'
                ? OTHER_PASSKEY
                : PASSKEY
          ),
        PASSWORD: async (at) => {
          if (given['settledBeyondPassword'] !== true)
            return answer('password', { password });
          // A recovery code stands in for an authenticator app, which is removed in the same round.
          const [code = ''] = await savedCodes(at);
          at.change({ others: [{ type: 'totp', disabled: false }] });
          await at.round(answer('password', { password }));
          expect(currentStep(at)).toBe('totp');
          beforeNext(at.codes, 'redeem', () => at.change({ others: [] }));
          await at.round(answer('recovery_code', { recovery_code: code }));
          return undefined;
        },
        OTHER: () => answer('identifier', { login_hint: IDENTIFIER }),
        DECLINE: () => answer('webauthn_create', {}),
        REGISTRATION: (at) =>
          creation(
            at,
            given['registration'] === 'bound' ? PASSKEY : NEW_PASSKEY,
            given['registration'] !== 'refused'
          ),
        MALFORMED: (at) =>
          answer(currentStep(at), {
            webauthn_response: 7,
            password: 7,
            login_hint: 7,
          }),
      };
      const last = await play(world, plan, plays, {
        first: () => null,
        changed: (at, then) => {
          now = { ...now, ...then };
          apply(at, now);
          if (then['authAge'] === 'stale') at.clock.advance(6 * MINUTE);
        },
        meanwhile: row.meanwhile,
      });
      if (row.reason !== undefined)
        expect(world.records.at(-1)?.reason).toBe(row.reason);
      row.check?.(world);
      const goesOn = GOES_ON[row.ends];
      if (goesOn === undefined) return flowAnswer(last);
      goesOn(world, last, given);
      return { kind: 'continue', body: { next: 'another flow of the engine' } };
    });
  });
};

const down =
  (port: string) =>
  ({ reported }: FlowWorld) =>
    expect(reported).toEqual([port]);
const notVerified = ({ passkeys }: FlowWorld) =>
  expect(passkeys.calls).not.toContain('verifyAssertion');
const readsNobody = ({ directory }: FlowWorld) =>
  expect(directory.reads).toEqual([]);
const notBound = ({ passkeys }: FlowWorld) =>
  expect(passkeys.bindings).toEqual([]);
const signedInWith =
  (...amr: string[]) =>
  ({ last }: FlowWorld) =>
    expect(last).toMatchObject({ kind: 'complete', signIn: { amr } });

// outside replay: the engine answers its transport with data, at no address of its own
describe(`${id}, the first response`, () => {
  walks({
    'asks for the passkey, and again while no answer comes': {
      events: ['ROUND'],
      ends: 'offeringPasskeyFirst',
      check: (world) => {
        readsNobody(world);
        expect(world.last).toMatchObject({ offer: { required: false } });
      },
    },
    'asks a hinted person for the password, and again while no answer comes': {
      given: { loginHint: 'given' },
      events: ['ROUND'],
      ends: 'offeringPasswordFirst',
      check: readsNobody,
    },
    'asks a hinted person for the passkey where the realm allows no password': {
      given: { loginHint: 'given', realmMethods: 'passkeyOnly' },
      events: [],
      ends: 'offeringPasskeyFirst',
      check: readsNobody,
    },
    'asks for the identifier where the realm starts there, and again while no answer comes':
      {
        given: { passkeyFirst: false },
        events: ['ROUND'],
        ends: 'offeringIdentifierFirst',
        check: readsNobody,
      },
    'has no step for a client that serves none the realm allows': {
      given: { servesGet: false, realmMethods: 'passkeyOnly' },
      events: [],
      ends: 'stepNotAvailable',
      check: readsNobody,
    },
    'is the password alone for a hinted person where the realm allows no passkey':
      {
        given: { loginHint: 'given', realmMethods: 'passwordOnly' },
        events: [],
        ends: 'passwordAloneOffer',
        check: readsNobody,
      },
    'is the identifier alone where the realm allows no passkey': {
      given: { realmMethods: 'passwordOnly' },
      events: [],
      ends: 'identifierAloneOffer',
      check: readsNobody,
    },
    'is the identifier alone where the realm starts there and the client serves no passkey':
      {
        given: { servesGet: false, passkeyFirst: false },
        events: [],
        ends: 'identifierAloneOffer',
        check: readsNobody,
      },
    'is the password where only the client serves no passkey': {
      given: { servesGet: false },
      events: [],
      ends: 'passwordOnlyOffer',
      check: readsNobody,
    },
    'offers nothing while the challenges are down': {
      events: ['FAIL.store'],
      ends: 'unavailable',
      meanwhile: ({ passkeys }) => failNext(passkeys, 'startAssertion'),
      check: down('passkeys'),
    },
  });
});

// outside replay: the engine answers its transport with data, at no address of its own
describe(`${id}, an answer to the first response`, () => {
  walks({
    'may be another step than the passkey': {
      events: ['OTHER'],
      ends: 'otherStepAnswered',
    },
    'may be the identifier': {
      given: { passkeyFirst: false },
      events: ['OTHER'],
      ends: 'otherStepAnswered',
    },
    'is refused when it is no assertion': {
      events: ['MALFORMED'],
      ends: 'answerRefused',
      reason: 'invalid_answer',
    },
    'is refused when it is no identifier': {
      given: { passkeyFirst: false },
      events: ['MALFORMED'],
      ends: 'answerRefused',
      reason: 'invalid_answer',
    },
    'is refused when it is no password': {
      given: { loginHint: 'given' },
      events: ['MALFORMED'],
      ends: 'answerRefused',
      reason: 'invalid_answer',
    },
  });
});

// outside replay: the engine answers its transport with data, at no address of its own
describe(`${id}, a passkey`, () => {
  const OFF = {
    event: 'ASSERTION',
    then: { realmMethods: 'passwordOnly' },
  } as const;
  walks({
    'signs in': {
      events: ['ASSERTION'],
      ends: 'completed',
      check: signedInWith('pop', 'mfa'),
    },
    'signs in beside the identifier': {
      given: { passkeyFirst: false },
      events: ['ASSERTION'],
      ends: 'completed',
      check: signedInWith('pop', 'mfa'),
    },
    'signs in beside the password': {
      given: { loginHint: 'given' },
      events: ['ASSERTION'],
      ends: 'completed',
      check: signedInWith('pop', 'mfa'),
    },
    'is not read once the realm turned passkeys off': {
      events: [OFF],
      ends: 'identifierAloneOffer',
      reason: 'method_not_allowed',
      check: notVerified,
    },
    'is not read for a hinted person once the realm turned passkeys off': {
      given: { loginHint: 'given' },
      events: [OFF],
      ends: 'passwordAloneOffer',
      reason: 'method_not_allowed',
      check: notVerified,
    },
    'is held back by a limiter': {
      given: { limits: 'closed' },
      events: ['ASSERTION'],
      ends: 'throttled',
      reason: 'rate_limited',
      check: notVerified,
    },
    'is not counted while the limiters are down': {
      events: ['ASSERTION', 'FAIL.store'],
      ends: 'unavailable',
      meanwhile: ({ limits }) => failNext(limits, 'reserve'),
      check: down('limits'),
    },
    'is refused without user verification': {
      given: { assertion: 'unverified' },
      events: ['ASSERTION'],
      ends: 'assertionRefused',
      reason: 'invalid_credentials',
    },
    'is refused when the realm does not know it': {
      given: { assertion: 'refused' },
      events: ['ASSERTION'],
      ends: 'assertionRefused',
      reason: 'invalid_credentials',
    },
    'ends the sign-in when it is of another account than the hinted one': {
      given: { loginHint: 'given', assertionAccount: 'other' },
      events: ['ASSERTION'],
      ends: 'ended',
      reason: 'subject_mismatch',
    },
    'is not verified while the challenges are down': {
      events: ['ASSERTION', 'DONE', 'FAIL.store'],
      ends: 'unavailable',
      meanwhile: ({ passkeys }) => failNext(passkeys, 'verifyAssertion'),
      check: down('passkeys'),
    },
    'is refused when its account is disabled': {
      given: { accountEnabled: false },
      events: ['ASSERTION'],
      ends: 'assertionRefused',
      reason: 'account_disabled',
    },
    'proves nothing while the accounts cannot be read': {
      events: ['ASSERTION', 'DONE', 'DONE', 'FAIL.store'],
      ends: 'unavailable',
      meanwhile: ({ directory }) => failNext(directory, 'findByUserId'),
      check: down('accounts'),
    },
  });
});

// outside replay: the engine answers its transport with data, at no address of its own
describe(`${id}, a password beside the passkey`, () => {
  const HINTED = { loginHint: 'given' } as const;
  walks({
    'is refused when it is wrong': {
      given: { ...HINTED, password: 'wrong' },
      events: ['PASSWORD'],
      ends: 'passwordRefused',
      reason: 'invalid_credentials',
    },
    'is not read once the realm turned passwords off': {
      given: HINTED,
      events: [{ event: 'PASSWORD', then: { realmMethods: 'passkeyOnly' } }],
      ends: 'offeringPasskeyFirst',
      reason: 'method_not_allowed',
      check: ({ passwords }) => expect(passwords.verifications).toBe(0),
    },
    'is not verified while the verifier is down': {
      given: HINTED,
      events: ['PASSWORD', 'FAIL.store'],
      ends: 'unavailable',
      meanwhile: ({ passwords }) => failNext(passwords, 'verify'),
    },
    'proves nothing while the account cannot be read': {
      given: HINTED,
      events: ['PASSWORD', 'DONE', 'FAIL.store'],
      ends: 'unavailable',
      meanwhile: ({ directory }) => failNext(directory, 'findByUserId'),
      check: down('accounts'),
    },
    'completes the sign-in of an account whose passkey is new': {
      given: { ...HINTED, passkeyNew: true },
      events: ['PASSWORD'],
      ends: 'completed',
      check: signedInWith('pwd'),
    },
    'leaves nothing to ask for when the passkey is disabled': {
      given: { ...HINTED, passkeyUsable: false },
      events: ['PASSWORD'],
      ends: 'passkeyUnavailable',
    },
  });
});

// outside replay: the engine answers its transport with data, at no address of its own
describe(`${id}, the passkey a password still owes`, () => {
  const HINTED = { loginHint: 'given' } as const;
  walks({
    'is asked for again while no answer comes': {
      given: HINTED,
      events: ['PASSWORD', 'ROUND'],
      ends: 'offeringPasskey',
    },
    'completes the sign-in': {
      given: HINTED,
      events: ['PASSWORD', 'ASSERTION'],
      ends: 'completed',
      check: signedInWith('pwd', 'pop', 'mfa'),
    },
    'is refused when it is no assertion': {
      given: HINTED,
      events: ['PASSWORD', 'MALFORMED'],
      ends: 'answerRefused',
      reason: 'invalid_answer',
    },
    'is not asked for while the challenges are down': {
      given: HINTED,
      events: ['PASSWORD', 'DONE', 'DONE', 'FAIL.store'],
      ends: 'unavailable',
      // The ceremony of the first response is too old to keep by the time the password is right.
      meanwhile: ({ passwords, passkeys, clock }) =>
        beforeNext(passwords, 'verify', () => {
          clock.advance(4.5 * MINUTE);
          failNext(passkeys, 'startAssertion');
        }),
      check: down('passkeys'),
    },
    'is not read once the account was disabled': {
      given: HINTED,
      events: [
        'PASSWORD',
        { event: 'ASSERTION', then: { accountEnabled: false } },
      ],
      ends: 'ended',
      reason: 'account_disabled',
      check: notVerified,
    },
    'is not read once the realm turned passkeys off, and still owed': {
      given: HINTED,
      events: [
        'PASSWORD',
        { event: 'ASSERTION', then: { realmMethods: 'passwordOnly' } },
      ],
      ends: 'passkeyUnavailable',
      check: notVerified,
    },
    'is not read once the realm turned the proved password off': {
      given: HINTED,
      events: [
        'PASSWORD',
        { event: 'ASSERTION', then: { realmMethods: 'passkeyOnly' } },
      ],
      ends: 'ended',
      reason: 'method_not_allowed',
      check: notVerified,
    },
    'is not read while the account cannot be': {
      given: HINTED,
      events: ['PASSWORD', 'ASSERTION', 'FAIL.store'],
      ends: 'unavailable',
      meanwhile: ({ directory }) => failNext(directory, 'findByUserId'),
      check: notVerified,
    },
  });
});

// outside replay: the engine answers its transport with data, at no address of its own
describe(`${id}, the passkey offered after a password`, () => {
  const ALONE = {
    loginHint: 'given',
    passkeyBound: false,
    passkeyUsable: false,
  } as const;
  const since = (then: Given): readonly WalkEvent[] => [
    'PASSWORD',
    { event: 'REGISTRATION', then },
  ];
  /** The answer, with the offer still standing. */
  const ANSWERED = [
    'PASSWORD',
    'DONE',
    'DONE',
    'DONE',
    'REGISTRATION',
    'DONE',
  ] as const;
  walks({
    'is offered again while no answer comes': {
      given: ALONE,
      events: ['PASSWORD', 'ROUND'],
      ends: 'offeringEnrolment',
    },
    'is offered no more once the password is too old': {
      given: ALONE,
      events: ['PASSWORD', { event: 'ROUND', then: { authAge: 'stale' } }],
      ends: 'completed',
      check: signedInWith('pwd'),
    },
    'is not offered while the challenges are down, and the sign-in completes': {
      given: ALONE,
      events: ['PASSWORD', 'DONE', 'DONE', 'FAIL.store'],
      ends: 'completed',
      meanwhile: ({ passkeys }) => failNext(passkeys, 'startRegistration'),
      check: down('passkeys'),
    },
    'may be declined': {
      given: ALONE,
      events: ['PASSWORD', 'DECLINE'],
      ends: 'completed',
    },
    'is refused when it is no attestation': {
      given: ALONE,
      events: ['PASSWORD', 'MALFORMED'],
      ends: 'answerRefused',
      reason: 'invalid_answer',
    },
    'is bound new after the password alone': {
      given: ALONE,
      events: ['PASSWORD', 'REGISTRATION'],
      ends: 'owingRecoveryCodes',
      check: ({ passkeys }) =>
        expect(passkeys.bindings).toEqual([{ id: NEW_PASSKEY, isNew: true }]),
    },
    'is bound in full after a recovery code too': {
      given: { ...ALONE, settledBeyondPassword: true },
      events: ['PASSWORD', 'REGISTRATION'],
      ends: 'owingRecoveryCodes',
      check: ({ passkeys }) =>
        expect(passkeys.bindings).toEqual([{ id: NEW_PASSKEY, isNew: false }]),
    },
    'is not read once the realm turned the password off': {
      given: ALONE,
      events: since({ realmMethods: 'passkeyOnly' }),
      ends: 'ended',
      reason: 'method_not_allowed',
      check: notBound,
    },
    'is not read once the account was disabled': {
      given: ALONE,
      events: since({ accountEnabled: false }),
      ends: 'ended',
      reason: 'account_disabled',
      check: notBound,
    },
    'gives way to a passkey bound meanwhile': {
      given: { ...ALONE, passkeyUsable: true },
      events: since({ passkeyBound: true }),
      ends: 'offeringPasskey',
      check: notBound,
    },
    'is not read once the account is unclaimed': {
      given: ALONE,
      events: since({ accountVerified: false }),
      ends: 'completed',
      check: notBound,
    },
    'is not read once the password is too old': {
      given: ALONE,
      events: since({ authAge: 'stale' }),
      ends: 'completed',
      check: notBound,
    },
    'is not read once the realm turned the offer off': {
      given: ALONE,
      events: since({ realmOffers: false }),
      ends: 'completed',
      check: notBound,
    },
    'is not read while the account cannot be': {
      given: ALONE,
      events: ['PASSWORD', 'REGISTRATION', 'FAIL.store'],
      ends: 'unavailable',
      meanwhile: ({ directory }) => failNext(directory, 'findByUserId'),
      check: down('accounts'),
    },
    'is held back by a limiter': {
      given: ALONE,
      events: since({ limits: 'closed' }),
      ends: 'throttled',
      reason: 'rate_limited',
      check: notBound,
    },
    'is not counted while the limiters are down': {
      given: ALONE,
      events: [...ANSWERED, 'FAIL.store'],
      ends: 'unavailable',
      meanwhile: ({ limits }) => failNext(limits, 'reserve'),
      check: down('limits'),
    },
    'is refused without user verification': {
      given: { ...ALONE, registration: 'refused' },
      events: ['PASSWORD', 'REGISTRATION'],
      ends: 'registrationRefused',
      reason: 'invalid_credentials',
      check: notBound,
    },
    'is not verified while the challenges are down': {
      given: ALONE,
      events: [...ANSWERED, 'DONE', 'FAIL.store'],
      ends: 'unavailable',
      meanwhile: ({ passkeys }) => failNext(passkeys, 'verifyRegistration'),
      check: down('passkeys'),
    },
    'is not bound when the password gets too old while it is verified': {
      given: ALONE,
      events: [
        ...ANSWERED,
        'DONE',
        { event: 'DONE', then: { authAge: 'stale' } },
      ],
      ends: 'completed',
      meanwhile: ({ passkeys, clock }) =>
        beforeNext(passkeys, 'verifyRegistration', () =>
          clock.advance(6 * MINUTE)
        ),
      check: notBound,
    },
    'is refused when the realm holds it already': {
      given: { ...ALONE, registration: 'bound' },
      events: [...ANSWERED, 'DONE', 'DONE', 'FAIL.bound'],
      ends: 'registrationRefused',
      reason: 'invalid_credentials',
      check: notBound,
    },
    'is not bound when the write finds the account unclaimed': {
      given: ALONE,
      events: [...ANSWERED, 'DONE', 'DONE', 'FAIL.ended'],
      ends: 'ended',
      reason: 'account_unclaimed',
      meanwhile: ({ passkeys }) => {
        passkeys.bindRefusal = 'account_unclaimed';
      },
      check: notBound,
    },
    'is not bound while the database is down': {
      given: ALONE,
      events: [...ANSWERED, 'DONE', 'DONE', 'FAIL.store'],
      ends: 'unavailable',
      meanwhile: ({ passkeys }) => failNext(passkeys, 'bind'),
      check: notBound,
    },
  });
});
