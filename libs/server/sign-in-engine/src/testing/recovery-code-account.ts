import {
  FIPA_STEP_NAMES,
  STEP_NAMES,
  STEP_URNS,
  type StepName,
} from '@qauth-labs/server-step-grammar';
import { vi } from 'vitest';

import {
  createSignInEngine,
  type SignInEngineDependencies,
} from '../lib/engine';
import type { LimitsHook } from '../lib/hooks';
import type { Clock } from '../lib/ports';
import type { RoundAnswer, RoundContext, RoundResult } from '../lib/round';
import type { AnyStepHandler } from '../lib/steps/handler';
import type { SignInTransaction } from '../lib/transaction';
import {
  type FakeAccount,
  FakeDirectory,
  fakeIdentifierDigest,
  FakePasswords,
  FakePolicy,
  passwordAccount,
  recordingAudit,
  signInPolicy,
} from './fakes';
import { createMemoryLadder, memoryLadderSubject } from './memory-ladder';
import {
  createMemoryRecoveryCodes,
  type MemoryRecoveryCodes,
} from './memory-recovery-codes';

/**
 * TEST SUPPORT — an account that lost its second factor, on an engine over memory (#649): what the tests
 * of the recovery codes and the walks of their flow graph (`core.recovery-code`) share.
 */

export const REALM = '0199fa20-0000-7000-8000-00000000aaaa';
export const CLIENT = 'web-client';
export const USER = '0199fa20-5e1a-7000-8000-000000000001';
export const PASSWORD = 'a quiet violet tram crosses nine rivers';
export const IDENTIFIER = 'alice@example.com';
export const T0 = 1_800_000_000_000;
export const MINUTE = 60_000;

/** The FiPA endpoint's steps: every step it may serve, so never a recovery step. */
export const FIPA_SERVES: readonly StepName[] = FIPA_STEP_NAMES;

/**
 * The hosted pages' steps but the bot challenge: past the free failures the
 * ladder's soft threshold asks for one, and a transport that does not serve
 * it meets the ladder's waits alone (ADR-017 Decision 7).
 */
export const NO_CHALLENGE: readonly StepName[] = STEP_NAMES.filter(
  (step) => step !== 'captcha'
);

export function manualClock(start = T0): Clock & { advance(ms: number): void } {
  let now = start;
  return {
    now: () => now,
    sleep: async (ms) => {
      now += ms;
    },
    advance: (ms) => {
      now += ms;
    },
  };
}

/** A passkey-bound account with a password: no passkey step is registered, so only a code goes on. */
export const passkeyAccount = (overrides: Partial<FakeAccount> = {}) =>
  passwordAccount(USER, PASSWORD, {
    others: [{ type: 'passkey', disabled: false }],
    ...overrides,
  });

/** An account with a password and TOTP. */
export const totpAccount = (disabled = false) =>
  passwordAccount(USER, PASSWORD, { others: [{ type: 'totp', disabled }] });

/** A TOTP second factor that proves `USER` for any six digits, while the account's TOTP is usable. */
export function fakeTotp() {
  const verify = vi.fn(async () => ({
    kind: 'proved' as const,
    account: { userId: USER, enabled: true, verified: true },
  }));
  const handler = {
    step: 'totp',
    role: 'second_factor',
    factor: 'totp',
    usableBy: (account: {
      factors: readonly { type: string; disabled: boolean }[];
    }) =>
      account.factors.some(
        (factor) => factor.type === 'totp' && !factor.disabled
      ),
    params: () => ({ digits: 6 }),
    verify,
  } as unknown as AnyStepHandler;
  return { handler, verify };
}

export interface Built {
  readonly engine: ReturnType<typeof createSignInEngine>;
  readonly directory: FakeDirectory;
  readonly policy: FakePolicy;
  readonly ladder: ReturnType<typeof createMemoryLadder>;
  readonly codes: MemoryRecoveryCodes;
  readonly clock: ReturnType<typeof manualClock>;
}

export function build(
  account: FakeAccount = passkeyAccount(),
  options: Partial<SignInEngineDependencies> = {}
): Built {
  const clock = manualClock();
  const directory = new FakeDirectory(new Map([[IDENTIFIER, account]]));
  const policy = new FakePolicy();
  const ladder = createMemoryLadder(clock.now);
  const codes = createMemoryRecoveryCodes(clock.now);
  const engine = createSignInEngine({
    accounts: directory,
    passwords: new FakePasswords(),
    policy,
    identifierDigest: fakeIdentifierDigest,
    requireVerifiedAccount: true,
    recoveryCodes: codes,
    hooks: { ladder },
    clock,
    ...options,
  });
  return { engine, directory, policy, ladder, codes, clock };
}

export type Ctx = RoundContext & {
  readonly records: ReturnType<typeof recordingAudit>['records'];
};

export function context(overrides: Partial<RoundContext> = {}): Ctx {
  const audit = recordingAudit();
  return {
    realm: { id: REALM },
    client: { id: CLIENT },
    audit: audit.sink,
    records: audit.records,
    ...overrides,
  };
}

export function answer(
  step: StepName,
  fields: Record<string, unknown>
): RoundAnswer {
  return { step: STEP_URNS[step], fields };
}

export const codeAnswer = (code: string) =>
  answer('recovery_code', { recovery_code: code });

/** The transaction a result keeps; fails the test when it keeps none. */
export function kept(result: RoundResult): SignInTransaction {
  if (result.transaction === null)
    throw new Error(`${result.kind} kept no transaction`);
  return result.transaction;
}

/** Round 0 with the login_hint, then the password. */
export async function signIn(
  built: Built,
  ctx: RoundContext = context()
): Promise<RoundResult> {
  const first = await built.engine.advance(null, null, {
    ...ctx,
    loginHint: IDENTIFIER,
  });
  return built.engine.advance(
    kept(first),
    answer('password', { password: PASSWORD }),
    ctx
  );
}

/** A set the person saved: issued and confirmed. */
export async function issued(built: Built): Promise<readonly string[]> {
  const { codes, setId } = await built.codes.replace({
    realmId: REALM,
    userId: USER,
  });
  await built.codes.confirm({ realmId: REALM, userId: USER, setId });
  return codes;
}

export const recoveryCounter = (built: Built) =>
  built.ladder.counter(
    REALM,
    memoryLadderSubject({ userId: USER }),
    'recovery_code'
  );

/** An account with TOTP whose policy asks for it, and no set yet. */
export function enrolled(
  serves: readonly StepName[] = STEP_NAMES,
  limits?: LimitsHook
) {
  const totp = fakeTotp();
  const built = build(totpAccount(), {
    steps: [totp.handler],
    ...(limits === undefined
      ? {}
      : { hooks: { ladder: createMemoryLadder(manualClock().now), limits } }),
  });
  built.policy.policy = signInPolicy({ mfa: 'required' });
  const ctx = context({ serves });
  return { built, ctx };
}

export async function provedTotp(
  built: Built,
  ctx: RoundContext
): Promise<RoundResult> {
  const offered = await signIn(built, ctx);
  return built.engine.advance(
    kept(offered),
    answer('totp', { otp: '123456' }),
    ctx
  );
}
