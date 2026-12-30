import {
  STEP_NAMES,
  STEP_URNS,
  type StepName,
} from '@qauth-labs/server-step-grammar';

import {
  createSignInEngine,
  type SignInEngineDependencies,
} from '../lib/engine';
import type { Clock } from '../lib/ports';
import type { RoundAnswer, RoundContext, RoundResult } from '../lib/round';
import { totpCode, totpStep } from '../lib/totp';
import type { SignInTransaction } from '../lib/transaction';
import {
  type FakeAccount,
  FakeAddresses,
  FakeCodeSender,
  FakeDirectory,
  fakeEmailCodeDigest,
  fakeIdentifierDigest,
  FakePasswords,
  FakePolicy,
  FakeRequiredActions,
  passwordAccount,
  recordingAudit,
} from './fakes';
import { createMemoryPasskeys, type MemoryPasskeys } from './memory-passkeys';
import {
  createMemoryRecoveryCodes,
  type MemoryRecoveryCodes,
} from './memory-recovery-codes';
import { createMemoryTotp, type MemoryTotp } from './memory-totp';

/**
 * TEST SUPPORT — an account that owes what an admin required of it (#700), in
 * an engine over memory, and the rounds that take it past its password.
 */

export const REALM = '0199fa20-0000-7000-8000-00000000aaaa';
export const CLIENT = 'web-client';
export const USER = '0199fa20-5e1a-7000-8000-000000000001';
export const PASSWORD = 'a quiet violet tram crosses nine rivers';
export const IDENTIFIER = 'alice@example.com';
const T0 = 1_800_000_000_000;
/** The hosted pages' steps but the bot challenge. */
export const HOSTED: readonly StepName[] = STEP_NAMES.filter(
  (step) => step !== 'captcha'
);

function manualClock(start = T0): Clock & { advance(ms: number): void } {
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

export interface Built {
  readonly engine: ReturnType<typeof createSignInEngine>;
  readonly directory: FakeDirectory;
  readonly policy: FakePolicy;
  readonly required: FakeRequiredActions;
  readonly totp: MemoryTotp;
  readonly passkeys: MemoryPasskeys;
  readonly codes: MemoryRecoveryCodes;
  readonly sender: FakeCodeSender;
  readonly clock: ReturnType<typeof manualClock>;
  readonly secret: Uint8Array | null;
}

/**
 * A verified password account owing `owes`; `totp` binds it a TOTP, with the
 * set of recovery codes its set-up issued, saved.
 */
export async function build(
  owes: FakeAccount['requiredActions'],
  options: {
    readonly totp?: boolean;
    readonly deps?: Partial<SignInEngineDependencies>;
  } = {}
): Promise<Built> {
  const clock = manualClock();
  const directory = new FakeDirectory(
    new Map([
      [IDENTIFIER, passwordAccount(USER, PASSWORD, { requiredActions: owes })],
    ])
  );
  const totp = createMemoryTotp(clock);
  totp.onChange = (row) => {
    const current = directory.accounts.get(IDENTIFIER);
    if (current === undefined) throw new Error('no account');
    directory.accounts.set(IDENTIFIER, {
      ...current,
      others: [
        ...current.others.filter((factor) => factor.type !== 'totp'),
        { type: 'totp', disabled: row.disabled },
      ],
    });
  };
  const secret =
    options.totp === true ? totp.enrol(USER, { realmId: REALM }) : null;
  const passkeys = createMemoryPasskeys([]);
  passkeys.onBind = () => {
    const current = directory.accounts.get(IDENTIFIER);
    if (current === undefined) throw new Error('no account');
    directory.accounts.set(IDENTIFIER, {
      ...current,
      others: [...current.others, { type: 'passkey', disabled: false }],
    });
  };
  const codes = createMemoryRecoveryCodes(clock.now);
  if (secret !== null) {
    const { setId } = await codes.replace({ realmId: REALM, userId: USER });
    await codes.confirm({ realmId: REALM, userId: USER, setId });
  }
  const required = new FakeRequiredActions(directory);
  const policy = new FakePolicy();
  const engine = createSignInEngine({
    accounts: directory,
    passwords: new FakePasswords(),
    policy,
    identifierDigest: fakeIdentifierDigest,
    requireVerifiedAccount: true,
    emailCodes: {
      digest: fakeEmailCodeDigest,
      addresses: new FakeAddresses(directory),
    },
    recoveryCodes: codes,
    totp,
    passkeys,
    requiredActions: required,
    clock,
    ...options.deps,
  });
  return {
    engine,
    directory,
    policy,
    required,
    totp,
    passkeys,
    codes,
    sender: new FakeCodeSender(),
    clock,
    secret,
  };
}

export type Ctx = RoundContext & {
  readonly records: ReturnType<typeof recordingAudit>['records'];
};

export function context(
  built: Built,
  overrides: Partial<RoundContext> = {}
): Ctx {
  const audit = recordingAudit();
  return {
    realm: { id: REALM },
    client: { id: CLIENT },
    audit: audit.sink,
    records: audit.records,
    sendCode: built.sender.send,
    serves: HOSTED,
    ...overrides,
  };
}

export function answer(
  step: StepName,
  fields: Record<string, unknown>
): RoundAnswer {
  return { step: STEP_URNS[step], fields };
}

export function kept(result: RoundResult): SignInTransaction {
  if (result.transaction === null)
    throw new Error(`${result.kind} kept no transaction`);
  return result.transaction;
}

export function stepOf(result: RoundResult): StepName {
  if (result.kind !== 'step') throw new Error(`a ${result.kind}, not a step`);
  return result.offer.current.step;
}

export function paramsOf(result: RoundResult): Record<string, unknown> {
  if (result.kind !== 'step') throw new Error(`a ${result.kind}, not a step`);
  return result.offer.current.params as Record<string, unknown>;
}

/** Round 0 with the login_hint, then the password. */
export async function signIn(built: Built, ctx: Ctx): Promise<RoundResult> {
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

/** RFC 4648 §6's base32, unpadded: what the set-up step shows. */
function base32Decode(text: string): Uint8Array {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  const out: number[] = [];
  let buffer = 0;
  let bits = 0;
  for (const char of text) {
    buffer = (buffer << 5) | alphabet.indexOf(char);
    bits += 5;
    if (bits >= 8) {
      out.push((buffer >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return new Uint8Array(out);
}

/** Answer the set-up offered in `offered` with the right first code. */
export async function firstCode(
  built: Built,
  offered: RoundResult,
  ctx: Ctx
): Promise<RoundResult> {
  if (offered.kind !== 'step') throw new Error('no set-up');
  const secret = String(
    (offered.personal as { readonly secret?: unknown }).secret
  );
  return built.engine.advance(
    kept(offered),
    answer('totp_setup', {
      otp: totpCode(base32Decode(secret), totpStep(built.clock.now())),
    }),
    ctx
  );
}

export const owed = (built: Built) =>
  built.directory.accounts.get(IDENTIFIER)?.requiredActions ?? [];
