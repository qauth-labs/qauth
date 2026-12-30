import { flowWalks } from '@qauth-labs/shared-testing/flow-walk';
import { describe, expect, it } from 'vitest';

import type { FakeAccount } from '../testing/fakes';
import { signInPolicy } from '../testing/fakes';
import { flowAnswer } from '../testing/flow-answer';
import {
  account,
  answer,
  beforeNext,
  currentStep,
  failNext,
  type FlowWalk,
  type FlowWorld,
  flowWorld,
  type Given,
  IDENTIFIER,
  LISTED_PASSWORD,
  NEW_PASSWORD,
  OTHER_IDENTIFIER,
  PASSWORD,
  type Play,
  play,
  PROVIDER,
  servedWithout,
  wrongCode,
} from '../testing/flow-world';
import type { RoundResult } from './round';

/**
 * The walks of `core.sign-in` (graphs/flows/core/sign-in, #568), each on the engine itself over memory.
 * The flow is a stretch inside the engine: it answers its caller, a transport, with data, and no address
 * leads to it alone. Its pages are replayed in a browser (binding.yaml).
 */

const { id, walk } = flowWalks('core/sign-in');

const ACCOUNTS: Readonly<Record<string, FakeAccount | undefined>> = {
  unknown: undefined,
  passwordOnly: account(),
  passwordAndPasskey: account({
    others: [{ type: 'passkey', disabled: false }],
  }),
  passkeyOnly: account({
    password: null,
    others: [{ type: 'passkey', disabled: false }],
  }),
  passwordDisabled: account({
    password: { ...(account().password as { hash: string }), disabled: true },
  }),
  disabled: account({ enabled: false }),
  unverified: account({ verified: false }),
  passwordAndSecondFactor: account({
    others: [{ type: 'totp', disabled: false }],
  }),
};

/** The realm, the client, the account and the request the walk starts with. */
async function signingIn(given: Given): Promise<FlowWorld> {
  const held = ACCOUNTS[String(given['account'])];
  const world = flowWorld(held === undefined ? {} : { [IDENTIFIER]: held });
  world.requireVerified = given['requireVerified'] !== false;
  const { settings, policy, breachCheck, limits, registrations } = world;
  settings.mailReaches = given['mailReaches'] !== false;
  settings.providers = given['providers'] === 'listed' ? [PROVIDER] : [];
  policy.policy = signInPolicy({
    methods:
      given['passwordAllowed'] === false
        ? ['passkey']
        : ['password', 'passkey', 'upstream'],
    mfa: given['mfa'] === 'required' ? 'required' : 'off',
    passkeyFirst: given['passwordAllowed'] === false,
  });
  if (given['updateRequested'] === true) {
    const updatePasswordSource =
      given['updateSource'] === 'userReport' ? 'user_report' : 'admin';
    world.change({
      requiredActions: ['update_password'],
      updatePasswordSource,
    });
  }
  if (given['breachList'] === 'off') breachCheck.off = true;
  if (given['breachList'] === 'listed') breachCheck.listed.add(PASSWORD);
  if (given['breachList'] === 'failed') breachCheck.failure = 'lookup_failed';
  if (given['gate'] === 'limited') {
    limits.roundVerdict = { kind: 'throttled', retryAfterSeconds: 7 };
  }
  if (given['gate'] === 'requestRefused') {
    settings.request = {
      kind: 'refuse',
      code: 'unmet_authentication_requirements',
    };
  }
  if (given['gate'] === 'switchClosed') registrations.allows = false;
  if (given['gate'] === 'botChallengeDue') settings.challengeDue = true;
  if (given['gate'] === 'lockedOut') await world.lockOut('password');
  if (given['challengeProvider'] === 'down')
    failNext(world.challenge, 'params');
  world.context = {
    ...world.context,
    ...(given['loginHint'] === 'given' ? { loginHint: IDENTIFIER } : {}),
    // Past the free failures a transport that serves the challenge meets it before the ladder's wait.
    ...(given['captchaServed'] === false
      ? { serves: servedWithout('captcha') }
      : {}),
  };
  return world;
}

const NEW_PASSWORDS: Readonly<Record<string, string>> = {
  accepted: NEW_PASSWORD,
  rejected: 'too short',
  listed: LISTED_PASSWORD,
  current: PASSWORD,
  checkFailed: NEW_PASSWORD,
};

/** The rounds the graph's events stand for. */
function playsOf(given: Given): Readonly<Record<string, Play>> {
  const identifier = ({ last, context }: FlowWorld) => {
    const held = last?.transaction?.identifier ?? context.loginHint;
    return given['differentIdentifier'] === true && held !== undefined
      ? OTHER_IDENTIFIER
      : IDENTIFIER;
  };
  const password =
    given['password'] === 'wrong' ? 'not the password at all' : PASSWORD;
  return {
    ROUND: () => null,
    IDENTIFIER: (world) =>
      answer('identifier', { login_hint: identifier(world) }),
    PASSWORD: () => answer('password', { password }),
    PASSWORD_WITH_HINT: (world) =>
      answer('password', { password, login_hint: identifier(world) }),
    MALFORMED: () => answer('identifier', { login_hint: 'not an address' }),
    REGISTER: () => answer('register', {}),
    UPSTREAM: () => answer('upstream', { provider: PROVIDER.provider }),
    NEW_PASSWORD: ({ breachCheck }) => {
      if (given['newPassword'] === 'checkFailed') {
        breachCheck.off = false;
        breachCheck.failure = 'lookup_failed';
      } else if (given['newPassword'] === 'listed') breachCheck.off = false;
      return answer('new_password', {
        new_password:
          NEW_PASSWORDS[String(given['newPassword'])] ?? NEW_PASSWORD,
      });
    },
    PASSWORD_TURNED_OFF: ({ policy }) => {
      policy.policy = signInPolicy({ methods: ['passkey'] });
      return null;
    },
  };
}

const code =
  (otp: (world: FlowWorld) => string) => async (world: FlowWorld) => {
    await world.round(answer('email_code', { otp: otp(world) }));
  };
const rightCode = code(({ sender }) => sender.last);

/** The ends where the sign-in goes on in another flow of the engine: what shows that it did. */
const GOES_ON: Readonly<
  Record<string, (world: FlowWorld, last: RoundResult) => void>
> = {
  passkeyOwed: (world) => expect(currentStep(world)).toBe('webauthn_get'),
  secondFactorOwed: (world) =>
    expect(currentStep(world)).toMatch(/^totp(_setup)?$/),
  allowedMethodsOffered: (world) => {
    expect(currentStep(world)).toBe('webauthn_get');
    expect(JSON.stringify(world.last)).not.toContain('"password"');
  },
  providerPicked: (_, last) =>
    expect(last).toMatchObject({
      kind: 'upstream',
      provider: PROVIDER.provider,
    }),
  switchedToRegistration: (_, last) =>
    expect(last.transaction).toMatchObject({ flow: 'register', verified: [] }),
};

interface Walk extends FlowWalk {
  /** The rounds of an emailed code, once one is asked for: the right one unless it says otherwise. */
  readonly code?: (world: FlowWorld) => Promise<void>;
}

const walks = (rows: Readonly<Record<string, Walk>>) => {
  it.each(Object.entries(rows))('%s', async (_, row) => {
    await walk(row, async ({ given }) => {
      const world = await signingIn(given);
      const withCodes = Object.fromEntries(
        Object.entries(playsOf(given)).map(
          ([event, played]): [string, Play] => [
            event,
            async (at) => {
              const sent = await played(at);
              await at.round(sent ?? null);
              if (
                at.last?.kind === 'step' &&
                at.last.offer.current.step === 'email_code'
              ) {
                await (row.code ?? rightCode)(at);
              }
            },
          ]
        )
      );
      const last = await play(world, row, withCodes, {
        meanwhile: row.meanwhile,
      });
      if (row.reason !== undefined)
        expect(world.records.at(-1)?.reason).toBe(row.reason);
      row.check?.(world);
      const goesOn = GOES_ON[row.ends];
      if (goesOn === undefined) return flowAnswer(last);
      goesOn(world, last);
      const kind = last.kind === 'upstream' ? 'upstream' : 'continue';
      return {
        kind,
        body: { next: 'the next flow', transaction: 'a new one' },
      };
    });
  });
};

const AT_PASSWORD = ['ROUND', 'DONE', 'IDENTIFIER', 'DONE'] as const;
const SIGNED_IN = {
  events: [...AT_PASSWORD, 'PASSWORD'],
  ends: 'completed',
} as const;

// outside replay: the engine answers its transport with data, at no address of its own
describe(`${id}, the identifier and the first round`, () => {
  walks({
    'asks for the address, then the password': SIGNED_IN,
    'may start with the address': {
      events: ['IDENTIFIER', 'PASSWORD'],
      ends: 'completed',
    },
    'ignores a password that names nobody': {
      events: ['PASSWORD', 'PASSWORD', 'PASSWORD_WITH_HINT'],
      ends: 'completed',
      check: ({ passwords }) => expect(passwords.verifications).toBe(1),
    },
    'takes both in one call': {
      events: ['PASSWORD_WITH_HINT'],
      ends: 'completed',
    },
    'starts at the password with a login_hint': {
      given: { loginHint: 'given' },
      events: ['ROUND'],
      ends: 'offeringPassword',
    },
    'refuses what is no address': {
      events: ['MALFORMED'],
      ends: 'answerRefused',
    },
    'refuses what is no address on a later round': {
      events: ['ROUND', 'ROUND', 'MALFORMED'],
      ends: 'answerRefused',
    },
    'refuses what is no address at the password': {
      events: [...AT_PASSWORD, 'ROUND', 'MALFORMED'],
      ends: 'answerRefused',
    },
    'ends for another address than the one it holds': {
      given: { differentIdentifier: true },
      events: [...AT_PASSWORD, 'IDENTIFIER'],
      ends: 'ended',
      reason: 'subject_mismatch',
    },
    'takes the same address again': {
      events: [...AT_PASSWORD, 'IDENTIFIER', 'PASSWORD_WITH_HINT'],
      ends: 'completed',
    },
    'sends the person to the provider they pick': {
      given: { providers: 'listed' },
      events: ['ROUND', 'UPSTREAM'],
      ends: 'providerPicked',
    },
    'goes on without a password the realm does not allow': {
      given: { passwordAllowed: false },
      events: ['ROUND'],
      ends: 'allowedMethodsOffered',
    },
  });
});

// outside replay: the engine answers its transport with data, at no address of its own
describe(`${id}, the switch to a registration`, () => {
  walks({
    'is taken on the first round': {
      events: ['REGISTER'],
      ends: 'switchedToRegistration',
    },
    'is taken at the address step': {
      events: ['ROUND', 'REGISTER'],
      ends: 'switchedToRegistration',
    },
    'is refused once its gate is closed': {
      given: { gate: 'switchClosed' },
      events: ['REGISTER'],
      ends: 'answerRefused',
    },
    'is refused once an address is held': {
      events: [...AT_PASSWORD, 'REGISTER'],
      ends: 'answerRefused',
    },
    'is refused while its gate cannot be read': {
      events: ['REGISTER', 'DONE', 'FAIL.store'],
      ends: 'unavailable',
      meanwhile: ({ registrations }) => failNext(registrations, 'allowed'),
      check: ({ reported }) => expect(reported).toEqual(['registrations']),
    },
  });
});

// outside replay: the engine answers its transport with data, at no address of its own
describe(`${id}, what refuses a round`, () => {
  const DUE = { gate: 'botChallengeDue' } as const;
  walks({
    'is a policy that cannot be read': {
      events: ['ROUND', 'FAIL.store'],
      ends: 'unavailable',
      meanwhile: ({ policy }) => failNext(policy, 'read'),
      check: ({ reported }) => expect(reported).toEqual(['policy']),
    },
    'is a limiter': {
      given: { gate: 'limited' },
      events: ['ROUND'],
      ends: 'throttled',
      reason: 'rate_limited',
    },
    'is a request check': {
      given: { gate: 'requestRefused' },
      events: ['ROUND'],
      ends: 'requestRefused',
      reason: 'request_refused',
    },
    'is a bot challenge, before anything else': {
      given: { ...DUE, captchaServed: true, challengeProvider: 'answers' },
      events: ['PASSWORD_WITH_HINT'],
      ends: 'botChallengeDue',
      check: ({ passwords }) => expect(passwords.verifications).toBe(0),
    },
    'is a bot challenge no provider can answer': {
      given: { ...DUE, captchaServed: true, challengeProvider: 'down' },
      events: ['PASSWORD_WITH_HINT'],
      ends: 'unavailable',
      check: ({ reported }) => expect(reported).toEqual(['botChallenge']),
    },
    'is never a bot challenge the transport does not serve': {
      ...SIGNED_IN,
      given: { ...DUE, captchaServed: false },
    },
    'is the ladder inside its wait': {
      given: { gate: 'lockedOut', captchaServed: false },
      events: [...AT_PASSWORD, 'PASSWORD'],
      ends: 'lockedOut',
      reason: 'locked_out',
      check: ({ passwords }) => expect(passwords.verifications).toBe(0),
    },
    'is a ladder that cannot count': {
      events: [...AT_PASSWORD, 'PASSWORD', 'DONE', 'FAIL.store'],
      ends: 'unavailable',
      meanwhile: ({ ladder }) => failNext(ladder, 'reserve'),
      check: ({ reported }) => expect(reported).toEqual(['ladder']),
    },
    'is an account that cannot be read': {
      events: [...AT_PASSWORD, 'PASSWORD', 'DONE', 'DONE', 'FAIL.store'],
      ends: 'unavailable',
      meanwhile: ({ directory }) => failNext(directory, 'findByIdentifier'),
      check: ({ passwords }) => expect(passwords.verifications).toBe(0),
    },
    'is an account that cannot be read again': {
      events: [
        ...AT_PASSWORD,
        'PASSWORD',
        'DONE',
        'DONE',
        'DONE',
        'FAIL.store',
      ],
      ends: 'unavailable',
      meanwhile: ({ directory }) => failNext(directory, 'findByUserId'),
      check: ({ passwords }) => expect(passwords.verifications).toBe(1),
    },
  });
});

// outside replay: the engine answers its transport with data, at no address of its own
describe(`${id}, the password`, () => {
  const REFUSED = {
    events: [...AT_PASSWORD, 'PASSWORD'],
    ends: 'passwordRefused',
  } as const;
  const WRONG = { password: 'wrong' } as const;
  const WEAK = { password: 'rightWeakHash' } as const;
  const rehashFails = {
    events: [...AT_PASSWORD, 'PASSWORD', 'DONE', 'DONE', 'DONE', 'FAIL.store'],
    ends: 'completed',
    meanwhile: ({ passwordRehash }: FlowWorld) =>
      failNext(passwordRehash, 'passwordProved'),
    check: ({ reported }: FlowWorld) =>
      expect(reported).toEqual(['passwordRehash']),
  } as const;
  walks({
    'is refused for an address nobody holds, at the cost of a check': {
      ...REFUSED,
      given: { account: 'unknown' },
      reason: 'invalid_credentials',
      check: ({ passwords }) => expect(passwords.decoys).toBe(1),
    },
    'is refused when it is wrong': {
      ...REFUSED,
      given: WRONG,
      reason: 'invalid_credentials',
    },
    'is refused alike for a disabled account': {
      ...REFUSED,
      given: { account: 'disabled' },
      reason: 'account_disabled',
    },
    'is refused alike while the address is unproved and no code can arrive': {
      ...REFUSED,
      given: { account: 'unverified', mailReaches: false },
      reason: 'account_not_verified',
    },
    'may be tried again': {
      given: WRONG,
      events: [...REFUSED.events, 'PASSWORD', 'PASSWORD_WITH_HINT'],
      ends: 'passwordRefused',
    },
    'is asked for again on a round with no answer': {
      given: WRONG,
      events: [...REFUSED.events, 'ROUND'],
      ends: 'offeringPassword',
    },
    'is asked for again after the address': {
      given: WRONG,
      events: [...REFUSED.events, 'IDENTIFIER'],
      ends: 'offeringPassword',
    },
    'may be followed by what is no address': {
      given: WRONG,
      events: [...REFUSED.events, 'MALFORMED'],
      ends: 'answerRefused',
    },
    'is hashed again when its hash is weak': { ...SIGNED_IN, given: WEAK },
    'is hashed again, then looked up': {
      ...SIGNED_IN,
      given: { ...WEAK, breachList: 'notListed' },
    },
    'signs in when it cannot be hashed again': { ...rehashFails, given: WEAK },
    'is looked up when it cannot be hashed again': {
      ...rehashFails,
      given: { ...WEAK, breachList: 'notListed' },
      check: ({ breachCheck }) => expect(breachCheck.checked).toHaveLength(1),
    },
    'signs in when it is on no list': {
      ...SIGNED_IN,
      given: { breachList: 'notListed' },
    },
    'signs in when the list cannot be read, which is recorded': {
      given: { breachList: 'failed' },
      events: [...SIGNED_IN.events, 'DONE', 'DONE', 'DONE', 'FAIL.lookup'],
      ends: 'completed',
      check: ({ records }) =>
        expect(records.map(({ reason }) => reason)).toContain(
          'breach_check_failed'
        ),
    },
  });
});

// outside replay: the engine answers its transport with data, at no address of its own
describe(`${id}, what the account owes after the password`, () => {
  const UNVERIFIED = { account: 'unverified' } as const;
  const PROVED = [
    ...AT_PASSWORD,
    'PASSWORD',
    'DONE',
    'DONE',
    'DONE',
    'DONE',
  ] as const;
  const burned = async (world: FlowWorld) => {
    for (let i = 0; i < 5; i += 1) await code(wrongCode)(world);
  };
  const capped = ({ sender }: FlowWorld) => {
    sender.outcome = { kind: 'capped', retryAfterSeconds: 60 };
  };
  const mailbox = (given: Given): Readonly<Record<string, Walk>> => ({
    'when the send caps are full': {
      given,
      events: [...PROVED, 'FAIL.throttled'],
      ends: 'verificationThrottled',
      meanwhile: capped,
      reason: 'send_capped',
    },
    'when the code is burned': {
      given,
      events: [...PROVED, 'FAIL.ended'],
      ends: 'verificationEnded',
      code: burned,
      reason: 'code_burned',
    },
    'when the answer is no code': {
      given,
      events: [...PROVED, 'FAIL.invalid'],
      ends: 'answerRefused',
      code: code(() => '12'),
    },
    'when the address cannot be written': {
      given,
      events: [...PROVED, 'FAIL.store'],
      ends: 'unavailable',
      meanwhile: ({ addresses }) => failNext(addresses, 'markVerified'),
      check: ({ reported }) => expect(reported).toEqual(['addresses']),
    },
  });
  walks({
    'is its passkey': {
      ...SIGNED_IN,
      given: { account: 'passwordAndPasskey' },
      ends: 'passkeyOwed',
    },
    'is its authenticator app, whatever the policy says': {
      ...SIGNED_IN,
      given: { account: 'passwordAndSecondFactor' },
      ends: 'secondFactorOwed',
    },
    'is a second factor to set up, under the policy': {
      ...SIGNED_IN,
      given: { mfa: 'required' },
      ends: 'secondFactorOwed',
      check: (world) => expect(currentStep(world)).toBe('totp_setup'),
    },
    'is nothing for an unproved address with the gate off': {
      ...SIGNED_IN,
      given: { ...UNVERIFIED, requireVerified: false },
      check: ({ sender }) => expect(sender.sent).toEqual([]),
    },
    'is a code for an unproved address with the gate on': {
      ...SIGNED_IN,
      given: UNVERIFIED,
      check: (world) => expect(world.account.verified).toBe(true),
    },
  });
  describe('for an unproved address, ends', () => walks(mailbox(UNVERIFIED)));
  describe('before an update of the password, ends', () =>
    walks(mailbox({ updateRequested: true, updateSource: 'admin' })));
});

// outside replay: the engine answers its transport with data, at no address of its own
describe(`${id}, a password that must be replaced`, () => {
  const ASKED = { updateRequested: true, updateSource: 'admin' } as const;
  const AT_UPDATE = [
    ...AT_PASSWORD,
    'PASSWORD',
    'DONE',
    'DONE',
    'DONE',
    'DONE',
    'DONE',
  ] as const;
  const updated = (world: FlowWorld) => {
    expect(world.passwordUpdates.replaced).toHaveLength(1);
    expect(world.account.requiredActions ?? []).toEqual([]);
  };
  const kept = ({ passwordUpdates }: FlowWorld) =>
    expect(passwordUpdates.replaced).toEqual([]);
  const causeOf = (cause: string) => (world: FlowWorld) =>
    expect(world.last).toMatchObject({
      offer: { current: { params: { cause } } },
    });
  walks({
    'is asked for once the mailbox is proved, and completes the sign-in': {
      given: { ...ASKED, newPassword: 'accepted' },
      events: [...AT_UPDATE, 'NEW_PASSWORD'],
      ends: 'completed',
      check: updated,
    },
    'is asked for at once after the code that verified the address': {
      given: { ...ASKED, account: 'unverified', newPassword: 'accepted' },
      events: AT_UPDATE,
      ends: 'offeringNewPassword',
      check: (world) => {
        causeOf('admin')(world);
        expect(world.sender.sent).toHaveLength(1);
      },
    },
    'is asked for again on a round with no answer': {
      given: { ...ASKED, updateSource: 'userReport' },
      events: [...AT_UPDATE, 'ROUND'],
      ends: 'offeringNewPassword',
      check: causeOf('user_report'),
    },
    'is asked for when the breach list holds the one typed': {
      given: { breachList: 'listed' },
      events: AT_UPDATE,
      ends: 'offeringNewPassword',
      check: causeOf('breached'),
    },
    'sends the person elsewhere where no code can arrive': {
      ...SIGNED_IN,
      given: { ...ASKED, mailReaches: false },
      ends: 'redirected',
      check: ({ sender }) => expect(sender.sent).toEqual([]),
    },
    'ends once the realm turned the password off': {
      given: ASKED,
      events: [...AT_UPDATE, 'PASSWORD_TURNED_OFF'],
      ends: 'methodTurnedOff',
      reason: 'method_not_allowed',
    },
    'is refused by the policy': {
      given: { ...ASKED, newPassword: 'rejected' },
      events: [...AT_UPDATE, 'NEW_PASSWORD', 'NEW_PASSWORD'],
      ends: 'newPasswordRefused',
      reason: 'password_rejected',
      check: kept,
    },
    'is refused, and asked for again on a round with no answer': {
      given: { ...ASKED, newPassword: 'rejected' },
      events: [...AT_UPDATE, 'NEW_PASSWORD', 'ROUND'],
      ends: 'offeringNewPassword',
    },
    'is refused, and ends once the realm turned the password off': {
      given: { ...ASKED, newPassword: 'rejected' },
      events: [...AT_UPDATE, 'NEW_PASSWORD', 'PASSWORD_TURNED_OFF'],
      ends: 'methodTurnedOff',
    },
    'is refused when it is listed': {
      given: { ...ASKED, newPassword: 'listed' },
      events: [...AT_UPDATE, 'NEW_PASSWORD'],
      ends: 'newPasswordRefused',
      reason: 'password_breached',
      check: kept,
    },
    'is refused when it is the one the account has': {
      given: { ...ASKED, newPassword: 'current' },
      events: [...AT_UPDATE, 'NEW_PASSWORD'],
      ends: 'newPasswordRefused',
      reason: 'password_rejected',
      check: kept,
    },
    'is taken when the list cannot be read, which is recorded after it': {
      given: { ...ASKED, newPassword: 'checkFailed' },
      events: [...AT_UPDATE, 'NEW_PASSWORD', 'FAIL.lookup'],
      ends: 'completed',
      reason: 'breach_check_failed',
      check: updated,
    },
    'is not written for an account disabled meanwhile': {
      given: { ...ASKED, newPassword: 'accepted' },
      events: [...AT_UPDATE, 'NEW_PASSWORD', 'DONE', 'FAIL.ended'],
      ends: 'verificationEnded',
      meanwhile: (world) =>
        beforeNext(world.passwordUpdates, 'replace', () =>
          world.change({ enabled: false })
        ),
      reason: 'account_disabled',
      check: kept,
    },
    'is not written while the database is down': {
      given: { ...ASKED, newPassword: 'accepted' },
      events: [...AT_UPDATE, 'NEW_PASSWORD', 'DONE', 'FAIL.store'],
      ends: 'unavailable',
      meanwhile: ({ passwordUpdates }) => failNext(passwordUpdates, 'replace'),
      check: kept,
    },
  });
});
