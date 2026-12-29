import { flowWalks } from '@qauth-labs/shared-testing/flow-walk';
import { describe, expect, it } from 'vitest';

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
  MINUTE,
  PASSWORD,
  type Play,
  play,
  PROVIDER,
  REALM,
  savedCodes,
  servedWithout,
  USER,
  wrongCode as wrongMailedCode,
} from '../testing/flow-world';
import type { RoundResult } from './round';
import { totpCode, totpStep } from './totp';

/**
 * The walks of `core.totp` (graphs/flows/core/totp, #568), each on the engine itself over memory: the code
 * an account with an authenticator app owes after its first factor, and the set-up of one. The flow is a
 * stretch inside the engine, and no address leads to it alone. Its pages are replayed in a browser
 * (binding.yaml).
 */

const { id, walk } = flowWalks('core/totp');

/** What the graph's main story leaves open, and most walks do not turn on. */
const PLAIN: Given = {
  totpNew: false,
  passkeyNew: false,
  passwordHeld: true,
  recoveryCodeHeld: true,
};

const ROW = `${REALM}:${USER}`;
const CEILING = 100;

interface Arranged {
  readonly world: FlowWorld;
  readonly code: string;
  /** The secret of the app the account holds, or of the one being set up. */
  secret(): Uint8Array;
}

function base32(text: string): Uint8Array {
  const bits = Array.from(text)
    .map((letter) =>
      'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'
        .indexOf(letter)
        .toString(2)
        .padStart(5, '0')
    )
    .join('');
  return Uint8Array.from(bits.match(/.{8}/g) ?? [], (byte) =>
    parseInt(byte, 2)
  );
}

/** One wrong code short of the ceiling, past the wait of the last. */
async function toTheCeiling({ ladder, clock }: FlowWorld): Promise<void> {
  for (let failures = 1; failures < CEILING;) {
    const reserved = await ladder.reserve({
      realmId: REALM,
      userId: USER,
      factor: 'totp',
    });
    if (reserved.kind === 'reserved') {
      await reserved.settle('failure');
      failures += 1;
    } else clock.advance(reserved.retryAfterSeconds * 1000);
  }
  const last = await ladder.reserve({
    realmId: REALM,
    userId: USER,
    factor: 'totp',
  });
  if (last.kind === 'wait') clock.advance(last.retryAfterSeconds * 1000);
  else await last.settle('withdrawn');
}

async function arrange(given: Given): Promise<Arranged> {
  const held = given['totp'] !== 'none';
  const world = flowWorld({
    [IDENTIFIER]: account({ verified: given['addressProved'] !== false }),
  });
  const { totp, policy, settings, clock, directory } = world;
  world.requireVerified = given['requireVerified'] !== false;
  settings.providers = [PROVIDER];
  policy.policy = signInPolicy({
    mfa: given['mfaRequired'] === true ? 'required' : 'off',
  });
  totp.armed = given['armed'] !== false;
  totp.onChange = ({ disabled }) =>
    world.change({ others: [{ type: 'totp', disabled }] });
  // Whoever holds an authenticator app saved the codes that came with it.
  const [code = ''] = held ? await savedCodes(world) : [];
  if (given['ceiling'] === 'reached') await toTheCeiling(world);
  if (given['ladder'] === 'inWait') await world.lockOut('totp');
  if (held) {
    totp.enrol(USER, { realmId: REALM });
    const row = totp.rows.get(ROW);
    if (row === undefined) throw new Error('no TOTP was bound');
    const changed = {
      ...row,
      disabled: given['totp'] === 'disabled',
      ...(given['code'] === 'replayed'
        ? { lastStep: totpStep(clock.now()) }
        : {}),
    };
    totp.rows.set(ROW, changed);
    totp.onChange(changed);
  }
  if (given['authAge'] === 'stale') {
    beforeNext(directory, 'findByUserId', () => clock.advance(6 * MINUTE));
  }
  const missing = [
    // Past the free failures the pages show a bot challenge before the ladder's wait.
    'captcha' as const,
    ...(given['servesTotp'] === false ? (['totp'] as const) : []),
    ...(given['hostedPages'] === false
      ? (['totp_setup', 'recovery_codes', 'recovery_code'] as const)
      : []),
  ];
  world.context = {
    ...world.context,
    ...(given['afterPassword'] === false ? {} : { loginHint: IDENTIFIER }),
    serves: servedWithout(...missing),
  };
  return {
    world,
    code,
    secret: () => {
      const { last } = world;
      const shown =
        last?.kind === 'step'
          ? (last.personal as { secret?: string }).secret
          : undefined;
      return shown === undefined ? totp.secretOf(USER, REALM) : base32(shown);
    },
  };
}

/** The first factor, and the recovery code that stands in for a disabled app where the walk says so. */
const firstFactor =
  ({ world, code }: Arranged, given: Given): Play =>
  async () => {
    await world.round(null);
    if (given['afterPassword'] === false) {
      await world.round(answer('upstream', { provider: PROVIDER.provider }));
      await world.callback({
        provider: PROVIDER,
        account: { userId: USER, enabled: true, verified: true },
      });
      return;
    }
    await world.round(answer('password', { password: PASSWORD }));
    if (given['codeTaken'] === true) {
      expect(currentStep(world)).toBe('recovery_code');
      await world.round(answer('recovery_code', { recovery_code: code }));
    }
  };

const goesOn = (last: RoundResult, ...amr: string[]) =>
  expect(last).toMatchObject({ kind: 'complete', signIn: { amr } });

/** The ends where another flow of the engine goes on: what shows that it did. */
const GOES_ON: Readonly<
  Record<string, (world: FlowWorld, last: RoundResult, given: Given) => void>
> = {
  proved: (_, last, given) =>
    given['afterPassword'] === false
      ? goesOn(last, 'otp')
      : goesOn(last, 'pwd', 'otp', 'mfa'),
  goesOn: (_, last) => goesOn(last, 'pwd'),
  recoveryAnswered: (_, last) => goesOn(last, 'pwd'),
  // No new set for a person who saved one: the sign-in completes.
  owingRecoveryCodes: (world, last, given) => {
    if (given['codeTaken'] === true) return goesOn(last, 'pwd', 'otp', 'mfa');
    expect(currentStep(world)).toBe('recovery_codes');
    expect(world.held()?.verified.map(({ step }) => step)).toEqual([
      'password',
      ...(given['addressProved'] === false ? ['email_code'] : []),
      'totp_setup',
      'totp',
    ]);
  },
  totpUnavailable: (_, last, given) =>
    given['servesTotp'] === false
      ? expect(last).toMatchObject({
          kind: 'redirect',
          reason: 'step_not_available',
        })
      : expect(last).toMatchObject({
          kind: 'step',
          offer: { current: { step: 'recovery_code' }, alternatives: [] },
        }),
};

interface Walk extends FlowWalk {
  /** The rounds of the code mailed to an address nobody proved: the right one unless it says otherwise. */
  readonly mailed?: (world: FlowWorld) => Promise<void>;
}

const mailedCode = async (world: FlowWorld, otp: string): Promise<void> => {
  await world.round(answer('email_code', { otp }));
};

const walks = (rows: Readonly<Record<string, Walk>>) => {
  it.each(Object.entries(rows))('%s', async (_, row) => {
    const plan = { ...row, given: { ...PLAIN, ...row.given } };
    await walk(plan, async ({ given }) => {
      const arranged = await arrange(given);
      const { world, code, secret } = arranged;
      let now = given;
      const typed = (right: boolean): string => {
        const window = [-1, 0, 1].map((offset) =>
          totpCode(secret(), totpStep(world.clock.now()) + offset)
        );
        if (right) return window[1] ?? '';
        return (
          ['000000', '111111', '222222', '333333'].find(
            (otp) => !window.includes(otp)
          ) ?? ''
        );
      };
      const plays: Readonly<Record<string, Play>> = {
        ROUND: () => null,
        CODE: (at) =>
          currentStep(at) === 'totp_setup'
            ? answer('totp_setup', { otp: typed(now['setupCode'] === 'valid') })
            : answer('totp', { otp: typed(now['code'] !== 'wrong') }),
        MALFORMED: (at) => answer(currentStep(at), { otp: '12' }),
        RECOVERY: () => answer('recovery_code', { recovery_code: code }),
      };
      const last = await play(world, plan, plays, {
        first: async (at) => {
          await firstFactor(arranged, given)(at);
          if (
            at.last?.kind === 'step' &&
            at.last.offer.current.step === 'email_code'
          ) {
            await (row.mailed ?? ((to) => mailedCode(to, to.sender.last)))(at);
          }
        },
        changed: (_at, then) => {
          now = { ...now, ...then };
        },
        meanwhile: row.meanwhile,
      });
      if (row.reason !== undefined)
        expect(world.records.at(-1)?.reason).toBe(row.reason);
      row.check?.(world);
      const goes = GOES_ON[row.ends];
      if (goes === undefined) {
        // The page names the account by the address the person typed, and by none after a provider.
        if (last.kind === 'step') {
          const named =
            given['afterPassword'] === false ? undefined : IDENTIFIER;
          expect((last.personal as { identifier?: string }).identifier).toBe(
            named
          );
        }
        return flowAnswer(last);
      }
      goes(world, last, given);
      return {
        kind: 'continue',
        body: { next: 'another flow', verified: 'what the end checks' },
      };
    });
  });
};

const down =
  (port: string) =>
  ({ reported }: FlowWorld) =>
    expect(reported).toEqual([port]);
const notices =
  (...kinds: string[]) =>
  ({ totp }: FlowWorld) =>
    expect(totp.notices.map(({ kind }) => kind)).toEqual(kinds);
const held = ({ totp }: FlowWorld) => totp.rows.get(ROW);
const notBound = (world: FlowWorld) => expect(held(world)).toBeUndefined();

// outside replay: the engine answers its transport with data, at no address of its own
describe(`${id}, the code of an authenticator app`, () => {
  walks({
    'is owed after a password, and proves the account': {
      events: ['CODE'],
      ends: 'proved',
    },
    'is owed after an identity provider too': {
      given: { afterPassword: false },
      events: ['CODE'],
      ends: 'proved',
    },
    'is asked for again while no answer comes': {
      events: ['ROUND'],
      ends: 'offeringTotp',
    },
    'is refused when it is no code': {
      events: ['MALFORMED'],
      ends: 'answerRefused',
      reason: 'invalid_answer',
    },
    'gives way to a recovery code': {
      events: ['RECOVERY'],
      ends: 'recoveryAnswered',
    },
    'is refused when it is wrong, and the person is told': {
      given: { code: 'wrong' },
      events: ['CODE'],
      ends: 'codeRefused',
      reason: 'invalid_credentials',
      check: notices('failed_after_password'),
    },
    'is refused when it was used': {
      given: { code: 'replayed' },
      events: ['CODE'],
      ends: 'codeRefused',
      reason: 'invalid_credentials',
    },
    'tells nobody of a wrong one when no password was proved': {
      given: { code: 'wrong', afterPassword: false },
      events: ['CODE'],
      ends: 'codeRefused',
      check: notices(),
    },
    'is taken after a wrong one': {
      given: { code: 'wrong' },
      events: ['CODE', { event: 'CODE', then: { code: 'right' } }],
      ends: 'proved',
    },
    'is refused after a wrong one when it is no code': {
      given: { code: 'wrong' },
      events: ['CODE', 'MALFORMED'],
      ends: 'answerRefused',
      reason: 'invalid_answer',
    },
    'gives way to a recovery code after a wrong one': {
      given: { code: 'wrong' },
      events: ['CODE', 'RECOVERY'],
      ends: 'recoveryAnswered',
    },
    "is not checked inside the ladder's wait": {
      given: { ladder: 'inWait' },
      events: ['CODE'],
      ends: 'lockedOut',
      reason: 'locked_out',
    },
    'is not checked while the ladder is down': {
      events: ['CODE', 'FAIL.store'],
      ends: 'unavailable',
      meanwhile: ({ ladder }) => failNext(ladder, 'reserve'),
      check: down('ladder'),
    },
    'is not taken while its secret cannot be read': {
      events: ['CODE', 'DONE', 'FAIL.store'],
      ends: 'unavailable',
      meanwhile: ({ totp }) => failNext(totp, 'verify'),
      check: down('totp'),
    },
    'disables the app at the ceiling, and is asked for no more': {
      given: { code: 'wrong', ceiling: 'reached' },
      events: ['CODE', 'CODE'],
      ends: 'totpUnavailable',
      check: (world) => {
        notices('failed_after_password', 'ceiling_reached')(world);
        expect(held(world)?.disabled).toBe(true);
      },
    },
    'disables nothing at the ceiling while the account has no way back': {
      given: { code: 'wrong', ceiling: 'reached', armed: false },
      events: ['CODE'],
      ends: 'codeRefused',
      check: (world) => expect(held(world)?.disabled).toBe(false),
    },
    'is not asked for when the app is disabled': {
      given: { totp: 'disabled' },
      events: [],
      ends: 'totpUnavailable',
    },
    'is not asked for by a client that does not serve it': {
      given: { servesTotp: false, hostedPages: false },
      events: [],
      ends: 'totpUnavailable',
    },
    'is not owed without an app': {
      given: { totp: 'none' },
      events: [],
      ends: 'goesOn',
    },
  });
});

// outside replay: the engine answers its transport with data, at no address of its own
describe(`${id}, the set-up the policy asks for`, () => {
  const OWED = { totp: 'none', mfaRequired: true } as const;
  walks({
    'binds the app new after the password alone': {
      given: OWED,
      events: ['CODE'],
      ends: 'owingRecoveryCodes',
      check: (world) => {
        notices('bound')(world);
        expect(held(world)).toMatchObject({ isNew: true });
      },
    },
    'binds it in full after a recovery code stood in for the disabled one': {
      given: { totp: 'disabled', codeTaken: true },
      events: ['CODE'],
      ends: 'owingRecoveryCodes',
      check: (world) => {
        expect(held(world)?.disabled).toBe(false);
        expect(held(world)?.isNew).toBeUndefined();
      },
    },
    'shows the same secret while no answer comes': {
      given: OWED,
      events: ['ROUND'],
      ends: 'offeringSetup',
      check: ({ totp }) => expect(totp.sealed).toHaveLength(1),
    },
    'is refused when it is no code': {
      given: OWED,
      events: ['MALFORMED'],
      ends: 'answerRefused',
      reason: 'invalid_answer',
    },
    'is refused with a wrong code': {
      given: { ...OWED, setupCode: 'wrong' },
      events: ['CODE'],
      ends: 'setupRefused',
      reason: 'invalid_credentials',
      check: notBound,
    },
    'goes on after a wrong code': {
      given: { ...OWED, setupCode: 'wrong' },
      events: ['CODE', { event: 'CODE', then: { setupCode: 'valid' } }],
      ends: 'owingRecoveryCodes',
    },
    'is refused after a wrong code when it is no code': {
      given: { ...OWED, setupCode: 'wrong' },
      events: ['CODE', 'MALFORMED'],
      ends: 'answerRefused',
      reason: 'invalid_answer',
    },
    'is not for a client that is not the hosted pages': {
      given: { ...OWED, hostedPages: false },
      events: [],
      ends: 'redirected',
    },
    'is not shown when the password is too old': {
      given: { ...OWED, authAge: 'stale' },
      events: [],
      ends: 'ended',
      reason: 'authentication_stale',
      check: ({ totp }) => expect(totp.sealed).toEqual([]),
    },
    'is not shown while no secret can be sealed': {
      given: OWED,
      events: ['FAIL.store'],
      ends: 'unavailable',
      meanwhile: ({ totp }) => failNext(totp, 'start'),
      check: down('totp'),
    },
    'is not checked while the limiters are down': {
      given: OWED,
      events: ['CODE', 'FAIL.store'],
      ends: 'unavailable',
      meanwhile: ({ limits }) => failNext(limits, 'reserve'),
      check: down('limits'),
    },
    'is not checked while its secret cannot be opened': {
      given: OWED,
      events: ['CODE', 'DONE', 'FAIL.store'],
      ends: 'unavailable',
      meanwhile: ({ totp }) => failNext(totp, 'check'),
      check: down('totp'),
    },
    'is not bound when the password gets too old while it is checked': {
      given: OWED,
      events: [{ event: 'CODE', then: { authAge: 'stale' } }],
      ends: 'ended',
      reason: 'authentication_stale',
      meanwhile: ({ totp, clock }) => {
        const { check } = totp;
        totp.check = async (input) => {
          const verdict = await check(input);
          clock.advance(6 * MINUTE);
          return verdict;
        };
      },
      check: notBound,
    },
    'is not bound when the write finds the account disabled': {
      given: OWED,
      events: ['CODE', 'DONE', 'DONE', 'FAIL.ended'],
      ends: 'ended',
      reason: 'account_disabled',
      meanwhile: ({ totp }) => {
        totp.bindRefusal = 'account_disabled';
      },
      check: notBound,
    },
    'is not bound while the database is down': {
      given: OWED,
      events: ['CODE', 'DONE', 'DONE', 'FAIL.store'],
      ends: 'unavailable',
      meanwhile: ({ totp }) => failNext(totp, 'bind'),
      check: notBound,
    },
  });
});

// outside replay: the engine answers its transport with data, at no address of its own
describe(`${id}, the set-up of an account whose address nobody proved`, () => {
  const UNPROVED = {
    totp: 'none',
    mfaRequired: true,
    addressProved: false,
  } as const;
  const notShown = ({ totp }: FlowWorld) => expect(totp.sealed).toEqual([]);
  walks({
    'comes after the code mailed to it': {
      given: UNPROVED,
      events: ['CODE'],
      ends: 'owingRecoveryCodes',
    },
    'waits for a limiter at that code': {
      given: UNPROVED,
      events: ['FAIL.throttled'],
      ends: 'throttled',
      reason: 'rate_limited',
      mailed: async (world) => {
        world.limits.heldFor = 9;
        await mailedCode(world, world.sender.last);
      },
      check: notShown,
    },
    'never comes once five wrong codes burned it': {
      given: UNPROVED,
      events: ['FAIL.ended'],
      ends: 'ended',
      mailed: async (world) => {
        for (let wrong = 0; wrong < 5; wrong += 1)
          await mailedCode(world, wrongMailedCode(world));
      },
      check: notShown,
    },
    'is not reached with what is no code': {
      given: UNPROVED,
      events: ['FAIL.invalid'],
      ends: 'answerRefused',
      reason: 'invalid_answer',
      mailed: (world) => mailedCode(world, '12'),
      check: notShown,
    },
    'is not reached while the limiters are down': {
      given: UNPROVED,
      events: ['FAIL.store'],
      ends: 'unavailable',
      mailed: async (world) => {
        failNext(world.limits, 'reserve');
        await mailedCode(world, world.sender.last);
      },
      check: notShown,
    },
    'is shown with the gate off, and binds nothing': {
      given: { ...UNPROVED, requireVerified: false },
      events: ['CODE'],
      ends: 'redirected',
      check: notBound,
    },
  });
});
