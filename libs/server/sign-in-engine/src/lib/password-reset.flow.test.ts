import { flowWalks } from '@qauth-labs/shared-testing/flow-walk';
import { describe, expect, it } from 'vitest';

import type { FakeAccount } from '../testing/fakes';
import { flowAnswer } from '../testing/flow-answer';
import {
  account,
  answer,
  assertion,
  beforeNext,
  currentStep,
  failNext,
  type FlowWalk,
  type FlowWorld,
  flowWorld,
  type Given,
  IDENTIFIER,
  LISTED_PASSWORD,
  MINUTE,
  NEW_PASSWORD,
  OTHER_IDENTIFIER,
  PASSKEY,
  PASSWORD,
  type Play,
  play,
  REALM,
  savedCodes,
  servedWithout,
  USER,
  wrongCode,
} from '../testing/flow-world';
import type { BoundFactor } from './ports';

/**
 * The walks of `core.password-reset` (graphs/flows/core/password-reset, #568), each on the engine itself
 * over memory. The flow is a stretch inside the engine: it answers its caller, a transport, with data,
 * and no address leads to it alone. Its pages are replayed in a browser (binding.yaml), and what the
 * server does after a password is replaced or an account ended is walked on it
 * (apps/auth-server/src/app/account-replacement.flow.integration.test.ts).
 */

const { id, walk } = flowWalks('core/password-reset');

const HOLDERS: Readonly<Record<string, Partial<FakeAccount> | undefined>> = {
  enabled: {},
  disabled: { enabled: false },
  unclaimed: { verified: false, unclaimed: true },
  unproved: { addressProved: false },
};
const NEW_PASSWORDS: Readonly<Record<string, string>> = {
  rejected: 'too short',
  listed: LISTED_PASSWORD,
};
const OTHER_USER = '0199fa20-5e1a-7000-8000-0000000000ff';
const OTHER_PASSKEY = 'credential-of-another';

/** The authenticators beside the password that `otherFactor` and `factorStep` say. */
function factorsOf(given: Given): readonly BoundFactor[] {
  const type = given['factorStep'] === 'totp' ? 'totp' : 'passkey';
  const named = type === 'passkey' ? { credentialId: PASSKEY } : {};
  switch (given['otherFactor']) {
    case 'usable':
      return [{ type, disabled: false, ...named }];
    case 'unusable':
      return [{ type, disabled: true, ...named }];
    case 'onlyNew':
      return [
        { type, disabled: false, ...named, newUntil: Number.MAX_SAFE_INTEGER },
      ];
    default:
      return [];
  }
}

function hold(world: FlowWorld, holder: unknown): void {
  const held = HOLDERS[String(holder)];
  if (held === undefined) world.directory.accounts.delete(IDENTIFIER);
  else {
    const others = world.directory.accounts.get(IDENTIFIER)?.others ?? [];
    world.directory.accounts.set(IDENTIFIER, account({ others, ...held }));
  }
}

function bring(world: FlowWorld, values: Given): void {
  if ('resetAllows' in values)
    world.resets.allows = values['resetAllows'] !== false;
  if (values['sendCaps'] === 'capped') {
    world.sender.outcome = { kind: 'capped', retryAfterSeconds: 60 };
  }
  if ('holder' in values) hold(world, values['holder']);
  if (values['endOutcome'] === 'kept') world.unclaimedAccounts.keeps = true;
  if (values['endOutcome'] === 'gone') {
    beforeNext(world.unclaimedAccounts, 'end', () => hold(world, 'nobody'));
  }
  if (values['newPassword'] === 'checkFailed')
    world.breachCheck.failure = 'lookup_failed';
  if (values['race'] === true) {
    beforeNext(world.registrations, 'create', () => hold(world, 'enabled'));
  }
}

const secrets = new WeakMap<FlowWorld, Uint8Array>();
const recovery = new WeakMap<FlowWorld, readonly string[]>();

async function resetting(given: Given): Promise<FlowWorld> {
  const world = flowWorld({
    [IDENTIFIER]: account({ others: factorsOf(given) }),
    [OTHER_IDENTIFIER]: account({ userId: OTHER_USER }),
  });
  world.passkeys.namesCredentials = true;
  world.passkeys.passkeys.set(OTHER_PASSKEY, {
    id: OTHER_PASSKEY,
    userId: OTHER_USER,
    disabled: false,
  });
  if (given['factorStep'] === 'totp')
    secrets.set(world, world.totp.enrol(USER, { realmId: REALM }));
  if (given['recoveryOffered'] === true)
    recovery.set(world, await savedCodes(world));
  bring(world, given);
  world.context = {
    ...world.context,
    freshSignIn: given['freshSignIn'] === true,
    ...(given['stepsServed'] === false
      ? { serves: servedWithout('new_password') }
      : {}),
    ...(given['addressTaken'] === true ? {} : { flow: 'reset' as const }),
  };
  return world;
}

/** The first round: nothing yet, or the sign-in's password step answered with "Forgot password?". */
const first =
  (given: Given): Play =>
  async (world) => {
    if (given['addressTaken'] !== true) return null;
    await world.round(answer('identifier', { login_hint: IDENTIFIER }));
    return answer('password_reset', {});
  };

/** The factor the last step asks for, answered. */
function factorAnswer(world: FlowWorld, right: boolean) {
  switch (currentStep(world)) {
    case 'webauthn_get':
      return assertion(world, right ? PASSKEY : 'credential-of-nobody');
    case 'totp': {
      const code = world.totp.codeFor(secrets.get(world) ?? new Uint8Array());
      return answer('totp', {
        otp: right ? code : code.replace(/.$/, (n) => `${9 - Number(n)}`),
      });
    }
    default:
      return answer('recovery_code', {
        recovery_code: right
          ? (recovery.get(world)?.[0] ?? '')
          : 'aaaa-bbbb-cccc-dddd',
      });
  }
}

const playsOf = (given: Given): Readonly<Record<string, Play>> => ({
  ROUND: () => null,
  START: () => answer('password_reset', { login_hint: IDENTIFIER }),
  RIGHT_CODE: ({ sender }) => answer('email_code', { otp: sender.last }),
  WRONG_CODE: (world) => answer('email_code', { otp: wrongCode(world) }),
  RESEND: ({ clock }) => {
    clock.advance(MINUTE);
    return answer('email_code', {});
  },
  RIGHT_FACTOR: (world) => factorAnswer(world, true),
  WRONG_FACTOR: (world) => factorAnswer(world, false),
  OTHER_PASSKEY: (world) => assertion(world, OTHER_PASSKEY),
  NEW_PASSWORD: () =>
    answer('new_password', {
      new_password:
        given['samePassword'] === true
          ? PASSWORD
          : (NEW_PASSWORDS[String(given['newPassword'])] ?? NEW_PASSWORD),
    }),
});

/** What the main story leaves open, as no step of it depends on it: one start for each walk. */
const REST = {
  resendDue: false,
  endOutcome: 'ended',
  race: false,
  factorStep: 'passkey',
  recoveryOffered: false,
} as const;

const walks = (rows: Readonly<Record<string, FlowWalk>>) => {
  it.each(Object.entries(rows))('%s', async (_, row) => {
    await walk(
      { ...row, given: { ...REST, ...row.given } },
      async ({ given }) => {
        const world = await resetting(given);
        const last = await play(world, row, playsOf(given), {
          first: first(given),
          changed: bring,
          meanwhile: row.meanwhile,
        });
        if (row.reason !== undefined)
          expect(world.records.at(-1)?.reason).toBe(row.reason);
        row.check?.(world);
        return flowAnswer(last);
      }
    );
  });
};

const AT_CODE = ['DONE', 'START'] as const;
const PROVED = [...AT_CODE, 'RIGHT_CODE'] as const;
const TYPED = [...PROVED, 'NEW_PASSWORD'] as const;
const mails = (count: number) => (world: FlowWorld) =>
  expect(world.sender.sent).toHaveLength(count);
const down =
  (port: string) =>
  ({ reported }: FlowWorld) =>
    expect(reported).toEqual([port]);
const nothingReset = ({ resets }: FlowWorld) =>
  expect(resets.resets).toEqual([]);
const replaced = ({ resets }: FlowWorld) =>
  expect(resets.resets).toHaveLength(1);

// outside replay: the engine answers its transport with data, at no address of its own
describe(`${id}, whether a reset may start`, () => {
  walks({
    'is no, where a step cannot be served': {
      given: { stepsServed: false },
      events: [],
      ends: 'redirected',
    },
    'is no, for a request that asks for a fresh sign-in': {
      given: { freshSignIn: true },
      events: [],
      ends: 'freshSignInRequired',
    },
    'is no, where the client may not reset': {
      given: { resetAllows: false },
      events: ['DONE'],
      ends: 'resetClosed',
      reason: 'reset_closed',
    },
    'is unknown while the client cannot be read': {
      events: ['FAIL.store'],
      ends: 'unavailable',
      meanwhile: ({ resets }) => failNext(resets, 'allowed'),
      check: down('resets'),
    },
    'is yes, and the address is asked for': {
      events: ['DONE', 'ROUND'],
      ends: 'offeringStart',
    },
    'is yes, with the address of the sign-in it came from': {
      given: { addressTaken: true },
      events: ['DONE'],
      ends: 'offeringCode',
      check: mails(1),
    },
  });
});

// outside replay: the engine answers its transport with data, at no address of its own
describe(`${id}, the code`, () => {
  walks({
    'is asked for': { events: AT_CODE, ends: 'offeringCode', check: mails(1) },
    'is asked for alike for an address nobody holds': {
      given: { holder: 'nobody' },
      events: AT_CODE,
      ends: 'offeringCode',
      check: ({ sender }) => expect(sender.sent[0]?.reset).toBe('withheld'),
    },
    'is not mailed again on a round with no answer': {
      events: [...AT_CODE, 'ROUND'],
      ends: 'offeringCode',
      check: mails(1),
    },
    'is mailed again when the person asks': {
      given: { resendDue: true },
      events: [...AT_CODE, 'RESEND'],
      ends: 'offeringCode',
      check: mails(2),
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
    'is never right for a disabled account': {
      given: { holder: 'disabled' },
      events: PROVED,
      ends: 'codeRefused',
      reason: 'account_disabled',
    },
    'is never right for an address never proved': {
      given: { holder: 'unproved' },
      events: PROVED,
      ends: 'codeRefused',
      reason: 'address_unproved',
    },
    'is held back by a full send cap': {
      given: { sendCaps: 'capped' },
      events: AT_CODE,
      ends: 'sendCapped',
      reason: 'send_capped',
    },
    'is not mailed while the holder cannot be read': {
      events: [...AT_CODE, 'DONE', 'FAIL.store'],
      ends: 'unavailable',
      meanwhile: ({ directory }) => failNext(directory, 'findByIdentifier'),
      check: mails(0),
    },
    'is not held while it cannot be mailed': {
      events: [...AT_CODE, 'DONE', 'DONE', 'FAIL.store'],
      ends: 'unavailable',
      meanwhile: ({ context }) => failNext(context, 'sendCode'),
      check: down('sendCode'),
    },
    'stays live while the holder cannot be read': {
      events: [...PROVED, 'DONE', 'FAIL.store'],
      ends: 'unavailable',
      meanwhile: ({ directory }) => failNext(directory, 'findByIdentifier'),
      check: (world) => expect(world.held()?.emailCode).toBeDefined(),
    },
    'is taken though the account cannot be read once more': {
      events: [...PROVED, 'DONE', 'DONE', 'FAIL.store'],
      ends: 'unavailable',
      meanwhile: ({ directory }) => failNext(directory, 'findByUserId'),
      check: (world) => expect(world.held()?.emailCode).toBeUndefined(),
    },
    'ends for an account disabled right after it': {
      events: [...PROVED, { event: 'ROUND', then: { holder: 'disabled' } }],
      ends: 'accountEnded',
      reason: 'account_disabled',
    },
  });
});

// outside replay: the engine answers its transport with data, at no address of its own
describe(`${id}, the account's other authenticator`, () => {
  const USABLE = { otherFactor: 'usable' } as const;
  const TOTP = { ...USABLE, factorStep: 'totp' } as const;
  const CODE = { otherFactor: 'unusable', recoveryOffered: true } as const;
  const refusedOnce = [...PROVED, 'WRONG_FACTOR'] as const;
  walks({
    'is asked for, on a round with no answer too': {
      given: USABLE,
      events: [...PROVED, 'ROUND'],
      ends: 'offeringFactor',
      check: (world) => expect(currentStep(world)).toBe('webauthn_get'),
    },
    'is a passkey that answers': {
      given: USABLE,
      events: [...PROVED, 'RIGHT_FACTOR'],
      ends: 'offeringNewPassword',
    },
    'is an app whose code answers': {
      given: TOTP,
      events: [...PROVED, 'RIGHT_FACTOR'],
      ends: 'offeringNewPassword',
    },
    'is not a recovery code while the account holds a factor of its own': {
      given: { ...USABLE, recoveryOffered: true },
      events: PROVED,
      ends: 'offeringFactor',
      check: ({ last }) =>
        expect(JSON.stringify(last)).toContain('recovery_code'),
    },
    'may be a recovery code where none of them can be served': {
      given: CODE,
      events: [...PROVED, 'RIGHT_FACTOR'],
      ends: 'offeringNewPassword',
    },
    'is refused when it is wrong': {
      given: USABLE,
      events: [...refusedOnce, 'WRONG_FACTOR'],
      ends: 'factorRefused',
      reason: 'invalid_credentials',
    },
    'is asked for again after a wrong one': {
      given: TOTP,
      events: [...refusedOnce, 'ROUND'],
      ends: 'offeringFactor',
    },
    'may be right after a wrong one': {
      given: TOTP,
      events: [...refusedOnce, 'RIGHT_FACTOR'],
      ends: 'offeringNewPassword',
    },
    "is not another account's passkey": {
      given: USABLE,
      events: [...PROVED, 'OTHER_PASSKEY'],
      ends: 'otherPasskeyEnded',
      reason: 'subject_mismatch',
    },
    "is not another account's passkey after a wrong one": {
      given: USABLE,
      events: [...refusedOnce, 'OTHER_PASSKEY'],
      ends: 'otherPasskeyEnded',
    },
    'cannot be served at all': {
      given: { otherFactor: 'unusable' },
      events: PROVED,
      ends: 'redirected',
    },
    'is not asked for while it is new': {
      given: { otherFactor: 'onlyNew' },
      events: PROVED,
      ends: 'offeringNewPassword',
    },
    'cannot be checked while its store is down': {
      given: USABLE,
      events: [...PROVED, 'RIGHT_FACTOR', 'DONE', 'DONE', 'FAIL.store'],
      ends: 'unavailable',
      meanwhile: ({ passkeys }) => failNext(passkeys, 'verifyAssertion'),
      check: down('passkeys'),
    },
  });
});

// outside replay: the engine answers its transport with data, at no address of its own
describe(`${id}, the new password`, () => {
  walks({
    'replaces the old one': {
      events: TYPED,
      ends: 'recovered',
      check: replaced,
    },
    'may be the old one, stored again': {
      given: { samePassword: true },
      events: TYPED,
      ends: 'recovered',
      check: replaced,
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
      check: nothingReset,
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
      check: nothingReset,
    },
    'is taken while the list cannot be read, which is recorded': {
      given: { newPassword: 'checkFailed' },
      events: [...TYPED, 'DONE', 'DONE', 'FAIL.lookup'],
      ends: 'recovered',
      reason: 'breach_check_failed',
      check: replaced,
    },
    'ends for an account disabled right before the write': {
      events: [
        ...TYPED,
        'DONE', // the client
        'DONE', // the account, still enabled
        { event: 'DONE', then: { holder: 'disabled' } }, // the breach list
      ],
      ends: 'accountEnded',
      reason: 'account_disabled',
      meanwhile: (world) =>
        beforeNext(world.resets, 'reset', () =>
          world.change({ enabled: false })
        ),
      check: nothingReset,
    },
    'writes nothing while the database is down': {
      events: [...TYPED, 'DONE', 'DONE', 'DONE', 'FAIL.store'],
      ends: 'unavailable',
      meanwhile: ({ resets }) => failNext(resets, 'reset'),
      check: nothingReset,
    },
  });
});

// outside replay: the engine answers its transport with data, at no address of its own
describe(`${id}, an unclaimed account that holds the address`, () => {
  const UNCLAIMED = { holder: 'unclaimed' } as const;
  const created = (count: number) => (world: FlowWorld) => {
    expect(world.registrations.created).toHaveLength(count);
    nothingReset(world);
  };
  walks({
    'is only named by the code': {
      given: UNCLAIMED,
      events: [...PROVED, 'ROUND'],
      ends: 'offeringRegisterPassword',
      check: ({ unclaimedAccounts }) =>
        expect(unclaimedAccounts.ends).toEqual([]),
    },
    'is ended by the new password, and a new account created': {
      given: UNCLAIMED,
      events: TYPED,
      ends: 'registered',
      check: created(1),
    },
    'is not ended by a password the policy refuses': {
      given: { ...UNCLAIMED, newPassword: 'rejected' },
      events: [...TYPED, 'NEW_PASSWORD'],
      ends: 'registerPasswordRefused',
      reason: 'password_rejected',
      check: created(0),
    },
    'is asked about again after a refusal': {
      given: { ...UNCLAIMED, newPassword: 'rejected' },
      events: [...TYPED, 'ROUND'],
      ends: 'offeringRegisterPassword',
    },
    'is not ended by a listed password': {
      given: { ...UNCLAIMED, newPassword: 'listed' },
      events: TYPED,
      ends: 'registerPasswordRefused',
      reason: 'password_breached',
      check: created(0),
    },
    'is ended while the list cannot be read, which is recorded': {
      given: { ...UNCLAIMED, newPassword: 'checkFailed' },
      events: [...TYPED, 'DONE', 'FAIL.lookup'],
      ends: 'registered',
      reason: 'breach_check_failed',
      check: created(1),
    },
    'holds the address when the database keeps it': {
      given: { ...UNCLAIMED, endOutcome: 'kept' },
      events: TYPED,
      ends: 'accountEnded',
      reason: 'registration_conflict',
      check: created(0),
    },
    'is gone already': {
      given: { ...UNCLAIMED, endOutcome: 'gone' },
      events: TYPED,
      ends: 'registered',
      check: created(1),
    },
    'stays while the database is down': {
      given: UNCLAIMED,
      events: [...TYPED, 'DONE', 'DONE', 'FAIL.store'],
      ends: 'unavailable',
      meanwhile: ({ unclaimedAccounts }) => failNext(unclaimedAccounts, 'end'),
      check: created(0),
    },
    'is gone, and the new account not created, while the database fails between the two':
      {
        given: UNCLAIMED,
        events: [...TYPED, 'DONE', 'DONE', 'DONE', 'DONE', 'FAIL.store'],
        ends: 'unavailable',
        meanwhile: ({ registrations }) => failNext(registrations, 'create'),
        check: created(0),
      },
  });
});
