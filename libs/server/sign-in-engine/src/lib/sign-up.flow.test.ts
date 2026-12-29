import { flowWalks } from '@qauth-labs/shared-testing/flow-walk';
import { describe, expect, it } from 'vitest';

import { type FakeAccount, signInPolicy } from '../testing/fakes';
import { flowAnswer } from '../testing/flow-answer';
import {
  account,
  answer,
  beforeNext,
  creation,
  currentStep,
  failNext,
  type FlowWalk,
  type FlowWorld,
  flowWorld,
  type Given,
  IDENTIFIER,
  LISTED_PASSWORD,
  MINUTE,
  NEW_PASSKEY,
  NEW_PASSWORD,
  type Play,
  play,
  servedWithout,
  wrongCode,
} from '../testing/flow-world';

/**
 * The walks of `core.sign-up` (graphs/flows/core/sign-up, #568), each on the engine itself over memory.
 * The flow is a stretch inside the engine: it answers its caller, a transport, with data, and no address
 * leads to it alone. Its pages are replayed in a browser (binding.yaml), and what the server does after
 * an account is ended is walked on it (apps/auth-server/src/app/account-replacement.flow.integration.test.ts).
 */

const { id, walk } = flowWalks('core/sign-up');

const HOLDERS: Readonly<Record<string, FakeAccount | undefined>> = {
  nobody: undefined,
  enabled: account(),
  unclaimed: account({ verified: false, unclaimed: true }),
  disabled: account({ enabled: false }),
};
const NEW_PASSWORDS: Readonly<Record<string, string>> = {
  rejected: 'too short',
  listed: LISTED_PASSWORD,
};

function hold(world: FlowWorld, holder: unknown): void {
  const held = HOLDERS[String(holder)];
  if (held === undefined) world.directory.accounts.delete(IDENTIFIER);
  else world.directory.accounts.set(IDENTIFIER, held);
}

/** Brings about what `values` say of the realm, the client, the limits and the address's holder. */
function bring(world: FlowWorld, values: Given): void {
  const { registrations, limits, sender, breachCheck, policy } = world;
  if ('realmAllows' in values || 'clientAllows' in values) {
    registrations.allows =
      values['realmAllows'] !== false && values['clientAllows'] !== false;
  }
  if ('passwordAllowed' in values) {
    const methods =
      values['passwordAllowed'] === false ? (['passkey'] as const) : undefined;
    policy.policy = signInPolicy(methods === undefined ? {} : { methods });
  }
  if (values['startCap'] === 'full') {
    limits.startVerdict = { kind: 'throttled', retryAfterSeconds: 30 };
  }
  if (values['sendCaps'] === 'capped') {
    sender.outcome = { kind: 'capped', retryAfterSeconds: 60 };
  }
  if ('holder' in values) hold(world, values['holder']);
  if (values['endOutcome'] === 'kept') world.unclaimedAccounts.keeps = true;
  if (values['endOutcome'] === 'gone') {
    beforeNext(world.unclaimedAccounts, 'end', () => hold(world, 'nobody'));
  }
  if (values['newPassword'] === 'checkFailed')
    breachCheck.failure = 'lookup_failed';
  if (values['race'] === true) {
    beforeNext(registrations, 'create', () => hold(world, 'enabled'));
  }
}

function registering(given: Given): FlowWorld {
  const world = flowWorld();
  bring(world, given);
  world.registrations.challenge = given['challenge'] === 'owed';
  if (given['challengeProvider'] === 'down')
    failNext(world.challenge, 'params');
  if (given['profileAskable'] === false) {
    world.profiles.schema = [
      {
        name: 'nickname',
        label: 'Nickname',
        type: 'text',
        required: true,
        max_length: 20,
      },
    ];
  }
  const serves = servedWithout(
    ...(given['stepsServed'] === false ? (['email_code'] as const) : []),
    ...(given['profileAskable'] === false ? (['profile'] as const) : []),
    ...(given['passkeyOffered'] === true ? [] : (['webauthn_create'] as const)),
    ...(given['captchaServed'] === false ? (['captcha'] as const) : [])
  );
  const switchFlows = given['switchFlows'] !== false;
  world.context = { ...world.context, flow: 'register', switchFlows, serves };
  return world;
}

const playsOf = (given: Given): Readonly<Record<string, Play>> => ({
  ROUND: () => null,
  ADDRESS: () => answer('identifier', { login_hint: IDENTIFIER }),
  PASSKEY: (world) => creation(world, NEW_PASSKEY),
  SIGN_IN: () => answer('sign_in', {}),
  CHALLENGE_PASSED: () => answer('captcha', { captcha_token: 'solved' }),
  RIGHT_CODE: ({ sender }) => answer('email_code', { otp: sender.last }),
  WRONG_CODE: (world) => answer('email_code', { otp: wrongCode(world) }),
  RESEND: ({ clock }) => {
    clock.advance(MINUTE);
    return answer('email_code', {});
  },
  NEW_PASSWORD: () =>
    answer('new_password', {
      new_password: NEW_PASSWORDS[String(given['newPassword'])] ?? NEW_PASSWORD,
    }),
});

/** The ends where the engine goes on in another flow: what shows that it did. */
const GOES_ON: Readonly<Record<string, (world: FlowWorld) => void>> = {
  signInHelped: (world) => {
    expect(currentStep(world)).toBe('password');
    expect(world.registrations.created).toEqual([]);
    expect(world.held()?.verified.map(({ step }) => step)).toEqual([
      'email_code',
    ]);
  },
  switchedToSignIn: (world) => {
    expect(world.held()).toMatchObject({ verified: [] });
    expect(world.held()?.flow).toBeUndefined();
  },
  passkeyAnswered: (world) => {
    expect(currentStep(world)).toBe('recovery_codes');
    expect(world.registrations.createdWithPasskey).toHaveLength(1);
  },
  passkeyAlone: (world) => {
    expect(currentStep(world)).toBe('webauthn_create');
    expect(JSON.stringify(world.last)).not.toContain('"identifier"');
  },
};

/** What the main story leaves open, as no step of it depends on it: one start for each walk. */
const REST = {
  resendDue: false,
  captchaServed: true,
  challengeProvider: 'answers',
  endOutcome: 'ended',
  switchFlows: true,
} as const;

const walks = (rows: Readonly<Record<string, FlowWalk>>) => {
  it.each(Object.entries(rows))('%s', async (_, row) => {
    await walk(
      { ...row, given: { ...REST, ...row.given } },
      async ({ given }) => {
        const world = registering(given);
        const last = await play(world, row, playsOf(given), {
          first: () => null,
          changed: bring,
          meanwhile: row.meanwhile,
        });
        if (row.reason !== undefined)
          expect(world.records.at(-1)?.reason).toBe(row.reason);
        row.check?.(world);
        const goesOn = GOES_ON[row.ends];
        if (goesOn === undefined) return flowAnswer(last);
        goesOn(world);
        return {
          kind: 'continue',
          body: {
            next: 'the next flow',
            transaction: 'as above',
            verified: 'email_code',
          },
        };
      }
    );
  });
};

const AT_CODE = ['DONE', 'ADDRESS'] as const;
const PROVED = [...AT_CODE, 'RIGHT_CODE'] as const;
const mails =
  (...kinds: readonly string[]) =>
  (world: FlowWorld) =>
    expect(world.sender.sent.map(({ registration }) => registration)).toEqual(
      kinds
    );
const down =
  (port: string) =>
  ({ reported }: FlowWorld) =>
    expect(reported).toEqual([port]);
const nobodyCreated = ({ registrations }: FlowWorld) =>
  expect(registrations.created).toEqual([]);

// outside replay: the engine answers its transport with data, at no address of its own
describe(`${id}, whether a registration may start`, () => {
  const OWED = {
    challenge: 'owed',
    captchaServed: true,
    challengeProvider: 'answers',
  } as const;
  walks({
    'is no, where a step cannot be served': {
      given: { stepsServed: false },
      events: [],
      ends: 'redirected',
    },
    'is no, where the realm does not allow it': {
      given: { realmAllows: false },
      events: ['DONE'],
      ends: 'registrationClosed',
      reason: 'registration_closed',
    },
    'is no, where a detail the realm requires cannot be asked for': {
      given: { profileAskable: false },
      events: ['DONE'],
      ends: 'redirected',
    },
    'is unknown while the gate cannot be read': {
      events: ['FAIL.store'],
      ends: 'unavailable',
      meanwhile: ({ registrations }) => failNext(registrations, 'allowed'),
      check: down('registrations'),
    },
    'is once the bot challenge is passed': {
      given: OWED,
      events: ['DONE', 'ROUND', 'CHALLENGE_PASSED', 'DONE'],
      ends: 'offeringAddress',
    },
    'is no, while the challenge is due': {
      given: OWED,
      events: ['DONE', 'ROUND'],
      ends: 'offeringChallenge',
    },
    'is no, where nobody can answer the challenge': {
      given: { ...OWED, challengeProvider: 'down' },
      events: ['DONE'],
      ends: 'unavailable',
      check: down('botChallenge'),
    },
    'is no, where the challenge cannot be served': {
      given: { ...OWED, captchaServed: false },
      events: ['DONE'],
      ends: 'registrationClosed',
      reason: 'registration_closed',
    },
  });
});

// outside replay: the engine answers its transport with data, at no address of its own
describe(`${id}, the first step`, () => {
  const HOSTED = { passkeyOffered: true, switchFlows: true } as const;
  walks({
    'is the address, on a round with no answer too': {
      events: ['DONE', 'ROUND'],
      ends: 'offeringAddress',
    },
    'is a passkey on the hosted pages, the address beside it': {
      given: HOSTED,
      events: ['DONE', 'DONE', 'ROUND'],
      ends: 'offeringPasskeyFirst',
    },
    'takes the address in place of the passkey': {
      given: HOSTED,
      events: ['DONE', 'DONE', 'ADDRESS'],
      ends: 'offeringCode',
    },
    'takes the passkey': {
      given: HOSTED,
      events: ['DONE', 'DONE', 'PASSKEY'],
      ends: 'passkeyAnswered',
    },
    'is the address alone while no ceremony can start': {
      given: HOSTED,
      events: ['DONE', 'FAIL.store'],
      ends: 'offeringAddress',
      meanwhile: ({ passkeys }) => failNext(passkeys, 'startRegistration'),
      check: down('passkeys'),
    },
    'is the passkey alone where the realm allows no password': {
      given: { ...HOSTED, passwordAllowed: false },
      events: ['DONE'],
      ends: 'passkeyAlone',
    },
    'may be the way back to a sign-in': {
      given: { switchFlows: true },
      events: ['DONE', 'SIGN_IN'],
      ends: 'switchedToSignIn',
    },
    'may be the way back to a sign-in beside the passkey': {
      given: HOSTED,
      events: ['DONE', 'DONE', 'SIGN_IN'],
      ends: 'switchedToSignIn',
    },
    'is no way back once the address is named': {
      given: { switchFlows: true },
      events: [...AT_CODE, 'SIGN_IN'],
      ends: 'answerRefused',
    },
    'ends once the realm turned the password off': {
      given: HOSTED,
      events: [
        'DONE',
        'DONE',
        'ADDRESS',
        { event: 'ROUND', then: { passwordAllowed: false } },
      ],
      ends: 'methodTurnedOff',
      reason: 'method_not_allowed',
    },
  });
});

// outside replay: the engine answers its transport with data, at no address of its own
describe(`${id}, the code`, () => {
  walks({
    'is mailed to a new address': {
      events: AT_CODE,
      ends: 'offeringCode',
      check: mails('new_address'),
    },
    'is mailed with a notice to the address of an account': {
      given: { holder: 'enabled' },
      events: AT_CODE,
      ends: 'offeringCode',
      check: mails('account_exists'),
    },
    'is mailed as to a new address for an unclaimed account': {
      given: { holder: 'unclaimed' },
      events: AT_CODE,
      ends: 'offeringCode',
      check: mails('new_address'),
    },
    'is withheld for a disabled account, and never right': {
      given: { holder: 'disabled' },
      events: [...AT_CODE, 'RIGHT_CODE'],
      ends: 'codeRefused',
      reason: 'account_disabled',
      check: mails('withheld'),
    },
    'is not mailed again on a round with no answer': {
      events: [...AT_CODE, 'ROUND'],
      ends: 'offeringCode',
      check: mails('new_address'),
    },
    'is mailed again when the person asks': {
      given: { resendDue: true },
      events: [...AT_CODE, 'RESEND'],
      ends: 'offeringCode',
      check: mails('new_address', 'new_address'),
    },
    'is refused when it is wrong': {
      events: [...AT_CODE, 'WRONG_CODE', 'WRONG_CODE'],
      ends: 'codeRefused',
      reason: 'invalid_code',
    },
    'is asked for again after a wrong one': {
      events: [...AT_CODE, 'WRONG_CODE', 'ROUND'],
      ends: 'offeringCode',
    },
    'is mailed again after a wrong one': {
      given: { resendDue: true },
      events: [...AT_CODE, 'WRONG_CODE', 'RESEND'],
      ends: 'offeringCode',
    },
    'may be right after a wrong one': {
      events: [...AT_CODE, 'WRONG_CODE', 'RIGHT_CODE'],
      ends: 'offeringNewPassword',
    },
    'is held back by a full start cap': {
      given: { startCap: 'full' },
      events: AT_CODE,
      ends: 'startThrottled',
      reason: 'rate_limited',
      check: mails(),
    },
    'is held back by a full send cap': {
      given: { sendCaps: 'capped' },
      events: AT_CODE,
      ends: 'sendCapped',
      reason: 'send_capped',
    },
    'is not mailed while the start cannot be counted': {
      events: [...AT_CODE, 'DONE', 'FAIL.store'],
      ends: 'unavailable',
      meanwhile: ({ limits }) => failNext(limits, 'reserveRegistrationStart'),
      check: down('limits'),
    },
    'is not mailed while the holder cannot be read': {
      events: [...AT_CODE, 'DONE', 'DONE', 'FAIL.store'],
      ends: 'unavailable',
      meanwhile: ({ directory }) => failNext(directory, 'findByIdentifier'),
      check: mails(),
    },
    'is not held while it cannot be mailed': {
      events: [...AT_CODE, 'DONE', 'DONE', 'DONE', 'FAIL.store'],
      ends: 'unavailable',
      meanwhile: ({ context }) => failNext(context, 'sendCode'),
      check: down('sendCode'),
    },
    'is not taken while the holder cannot be read': {
      events: [...PROVED, 'DONE', 'FAIL.store'],
      ends: 'unavailable',
      meanwhile: ({ directory }) => failNext(directory, 'findByIdentifier'),
      check: (world) => expect(world.held()?.emailCode).toBeDefined(),
    },
    'is taken though the holder cannot be read once more': {
      events: [...PROVED, 'DONE', 'DONE', 'FAIL.store'],
      ends: 'unavailable',
      meanwhile: ({ directory }) => failNext(directory, 'findByIdentifier', 1),
      check: (world) => expect(world.held()?.emailCode).toBeUndefined(),
    },
    'leads the person of an account to its sign-in': {
      given: { holder: 'enabled' },
      events: PROVED,
      ends: 'signInHelped',
    },
  });
});

// outside replay: the engine answers its transport with data, at no address of its own
describe(`${id}, the new password`, () => {
  const TYPED = [...PROVED, 'NEW_PASSWORD'] as const;
  const created = ({ registrations }: FlowWorld) =>
    expect(registrations.created).toHaveLength(1);
  walks({
    'creates the account': {
      events: TYPED,
      ends: 'registered',
      check: created,
    },
    'is asked for again on a round with no answer': {
      events: [...PROVED, 'ROUND'],
      ends: 'offeringNewPassword',
    },
    'is refused by the policy': {
      given: { newPassword: 'rejected' },
      events: [...TYPED, 'NEW_PASSWORD'],
      ends: 'newPasswordRefused',
      reason: 'password_rejected',
      check: nobodyCreated,
    },
    'is asked for again after a refusal': {
      given: { newPassword: 'rejected' },
      events: [...TYPED, 'ROUND'],
      ends: 'offeringNewPassword',
    },
    'is refused when it is listed': {
      given: { newPassword: 'listed' },
      events: TYPED,
      ends: 'newPasswordRefused',
      reason: 'password_breached',
      check: nobodyCreated,
    },
    'is taken while the list cannot be read, which is recorded': {
      given: { newPassword: 'checkFailed' },
      events: [...TYPED, 'DONE', 'DONE', 'FAIL.lookup'],
      ends: 'registered',
      reason: 'breach_check_failed',
      check: created,
    },
    'ends for an address another transaction registered': {
      given: { race: true },
      events: TYPED,
      ends: 'registrationConflict',
      reason: 'registration_conflict',
      check: nobodyCreated,
    },
    'writes nothing while the database is down': {
      events: [...TYPED, 'DONE', 'DONE', 'DONE', 'FAIL.store'],
      ends: 'unavailable',
      meanwhile: ({ registrations }) => failNext(registrations, 'create'),
      check: nobodyCreated,
    },
  });
});

// outside replay: the engine answers its transport with data, at no address of its own
describe(`${id}, an unclaimed account that holds the address`, () => {
  const UNCLAIMED = { holder: 'unclaimed', endOutcome: 'ended' } as const;
  const TYPED = [...PROVED, 'NEW_PASSWORD'] as const;
  /** The account that held it is gone, and the new one has the id the end named. */
  const replaced = ({ registrations, unclaimedAccounts }: FlowWorld) => {
    expect(unclaimedAccounts.ends).toMatchObject([
      { outcome: { kind: 'ended' } },
    ]);
    const successors = unclaimedAccounts.ends.map(({ outcome }) =>
      outcome.kind === 'ended' ? outcome.successor : null
    );
    expect(registrations.created.map(({ userId }) => userId)).toEqual(
      successors
    );
  };
  walks({
    'is only named by the mailbox': {
      given: UNCLAIMED,
      events: [...PROVED, 'ROUND'],
      ends: 'offeringNewPassword',
      check: ({ unclaimedAccounts }) =>
        expect(unclaimedAccounts.ends).toEqual([]),
    },
    'is ended by the new password': {
      given: UNCLAIMED,
      events: TYPED,
      ends: 'registered',
      check: replaced,
    },
    'is ended too when it took the address after the code': {
      events: [
        ...PROVED,
        {
          event: 'NEW_PASSWORD',
          then: { holder: 'unclaimed', endOutcome: 'ended' },
        },
      ],
      ends: 'registered',
      check: replaced,
    },
    'is ended while the list cannot be read': {
      given: { ...UNCLAIMED, newPassword: 'checkFailed' },
      events: [...TYPED, 'DONE', 'FAIL.lookup'],
      ends: 'registered',
      check: replaced,
    },
    'holds the address when the database keeps it': {
      given: { ...UNCLAIMED, endOutcome: 'kept' },
      events: TYPED,
      ends: 'registrationConflict',
      check: nobodyCreated,
    },
    'is gone already': {
      given: { ...UNCLAIMED, endOutcome: 'gone' },
      events: TYPED,
      ends: 'registered',
      check: ({ unclaimedAccounts }) =>
        expect(unclaimedAccounts.ends).toMatchObject([
          { outcome: { kind: 'kept' } },
        ]),
    },
    'stays while the database is down': {
      given: UNCLAIMED,
      events: [...TYPED, 'DONE', 'DONE', 'FAIL.store'],
      ends: 'unavailable',
      meanwhile: ({ unclaimedAccounts }) => failNext(unclaimedAccounts, 'end'),
      check: nobodyCreated,
    },
  });
});
