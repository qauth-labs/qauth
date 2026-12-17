import {
  FIPA_STEP_NAMES,
  STEP_NAMES,
  STEP_URNS,
  type StepName,
} from '@qauth-labs/server-step-grammar';
import { describe, expect, it } from 'vitest';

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
} from '../testing/fakes';
import {
  createMemoryPasskeys,
  fakeRegistration,
  type MemoryPasskeys,
} from '../testing/memory-passkeys';
import {
  createMemoryRecoveryCodes,
  type MemoryRecoveryCodes,
} from '../testing/memory-recovery-codes';
import { createMemoryTotp, type MemoryTotp } from '../testing/memory-totp';
import { createSignInEngine, type SignInEngineDependencies } from './engine';
import type { Clock } from './ports';
import type { RoundAnswer, RoundContext, RoundResult } from './round';
import { totpCode, totpStep } from './totp';
import type { SignInTransaction } from './transaction';

/**
 * The required actions an admin asks for (#700; ADR-020 §3, ADR-017 step 8):
 * `setup_mfa` and `setup_passkey` are asked for after every factor the
 * sign-in needs, before the optional passkey offer, as the TOTP set-up and a
 * passkey registration with no skip; one the account has met is cleared and
 * asks nothing; and the sign-in never completes while one is owed.
 */

const REALM = '0199fa20-0000-7000-8000-00000000aaaa';
const CLIENT = 'web-client';
const USER = '0199fa20-5e1a-7000-8000-000000000001';
const PASSWORD = 'a quiet violet tram crosses nine rivers';
const IDENTIFIER = 'alice@example.com';
const T0 = 1_800_000_000_000;
/** The hosted pages' steps but the bot challenge. */
const HOSTED: readonly StepName[] = STEP_NAMES.filter((step) => step !== 'captcha');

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

interface Built {
  readonly engine: ReturnType<typeof createSignInEngine>;
  readonly directory: FakeDirectory;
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
async function build(
  owes: FakeAccount['requiredActions'],
  options: {
    readonly totp?: boolean;
    readonly deps?: Partial<SignInEngineDependencies>;
  } = {}
): Promise<Built> {
  const clock = manualClock();
  const directory = new FakeDirectory(
    new Map([[IDENTIFIER, passwordAccount(USER, PASSWORD, { requiredActions: owes })]])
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
  const secret = options.totp === true ? totp.enrol(USER, { realmId: REALM }) : null;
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
  const engine = createSignInEngine({
    accounts: directory,
    passwords: new FakePasswords(),
    policy: new FakePolicy(),
    identifierDigest: fakeIdentifierDigest,
    requireVerifiedAccount: true,
    emailCodes: { digest: fakeEmailCodeDigest, addresses: new FakeAddresses(directory) },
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
    required,
    totp,
    passkeys,
    codes,
    sender: new FakeCodeSender(),
    clock,
    secret,
  };
}

type Ctx = RoundContext & { readonly records: ReturnType<typeof recordingAudit>['records'] };

function context(built: Built, overrides: Partial<RoundContext> = {}): Ctx {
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

function answer(step: StepName, fields: Record<string, unknown>): RoundAnswer {
  return { step: STEP_URNS[step], fields };
}

function kept(result: RoundResult): SignInTransaction {
  if (result.transaction === null) throw new Error(`${result.kind} kept no transaction`);
  return result.transaction;
}

function stepOf(result: RoundResult): StepName {
  if (result.kind !== 'step') throw new Error(`a ${result.kind}, not a step`);
  return result.offer.current.step;
}

function paramsOf(result: RoundResult): Record<string, unknown> {
  if (result.kind !== 'step') throw new Error(`a ${result.kind}, not a step`);
  return result.offer.current.params as Record<string, unknown>;
}

/** Round 0 with the login_hint, then the password. */
async function signIn(built: Built, ctx: Ctx): Promise<RoundResult> {
  const first = await built.engine.advance(null, null, { ...ctx, loginHint: IDENTIFIER });
  return built.engine.advance(kept(first), answer('password', { password: PASSWORD }), ctx);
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
async function firstCode(built: Built, offered: RoundResult, ctx: Ctx): Promise<RoundResult> {
  if (offered.kind !== 'step') throw new Error('no set-up');
  const secret = String((offered.personal as { readonly secret?: unknown }).secret);
  return built.engine.advance(
    kept(offered),
    answer('totp_setup', {
      otp: totpCode(base32Decode(secret), totpStep(built.clock.now())),
    }),
    ctx
  );
}

const owed = (built: Built) => built.directory.accounts.get(IDENTIFIER)?.requiredActions ?? [];

describe('setup_mfa required by an admin (#700)', () => {
  it('gives an account with no second factor the TOTP set-up after its password, never a code, and clears it once bound', async () => {
    const built = await build(['setup_mfa']);
    const ctx = context(built);

    const offered = await signIn(built, ctx);
    expect(offered).toMatchObject({
      kind: 'step',
      offer: { current: { step: 'totp_setup' }, alternatives: [] },
    });
    expect(built.sender.sent).toEqual([]);
    expect(built.required.cleared).toEqual([]);

    const bound = await firstCode(built, offered, ctx);
    expect(built.totp.rows.get(`${REALM}:${USER}`)).toMatchObject({ disabled: false });
    expect(built.required.cleared).toEqual([{ realmId: REALM, userId: USER, action: 'setup_mfa' }]);
    expect(owed(built)).toEqual([]);
    // The first TOTP issues the recovery codes, then the sign-in completes.
    expect(stepOf(bound)).toBe('recovery_codes');
    const done = await built.engine.advance(
      kept(bound),
      answer('recovery_codes', { acknowledged: true }),
      ctx
    );
    expect(done).toMatchObject({ kind: 'complete', signIn: { subject: USER } });
  });

  it('asks an account that holds a TOTP for its code first, and then asks nothing more', async () => {
    const built = await build(['setup_mfa'], { totp: true });
    const ctx = context(built);

    const offered = await signIn(built, ctx);
    expect(stepOf(offered)).toBe('totp');
    expect(built.required.cleared).toEqual([]);

    if (built.secret === null) throw new Error('no TOTP');
    const done = await built.engine.advance(
      kept(offered),
      answer('totp', { otp: totpCode(built.secret, totpStep(built.clock.now())) }),
      ctx
    );
    expect(done).toMatchObject({
      kind: 'complete',
      signIn: { subject: USER, amr: ['pwd', 'otp', 'mfa'] },
    });
    expect(built.required.cleared).toEqual([{ realmId: REALM, userId: USER, action: 'setup_mfa' }]);
  });

  it('redirects where the transport cannot serve the set-up, and never completes', async () => {
    const built = await build(['setup_mfa']);
    const ctx = context(built, { serves: FIPA_STEP_NAMES });

    const result = await signIn(built, ctx);

    expect(result).toEqual({ kind: 'redirect', reason: 'step_not_available', transaction: null });
    expect(built.totp.rows.size).toBe(0);
    expect(built.required.cleared).toEqual([]);
    expect(owed(built)).toEqual(['setup_mfa']);
  });

  it('redirects in an engine built without TOTP', async () => {
    const built = await build(['setup_mfa'], { deps: { totp: undefined } });
    const result = await signIn(built, context(built));
    expect(result).toEqual({ kind: 'redirect', reason: 'step_not_available', transaction: null });
  });

  it('completes once met in an engine built without the port to clear it, which leaves it listed', async () => {
    const built = await build(['setup_mfa'], { totp: true, deps: { requiredActions: undefined } });
    const ctx = context(built);
    const offered = await signIn(built, ctx);
    if (built.secret === null) throw new Error('no TOTP');
    const done = await built.engine.advance(
      kept(offered),
      answer('totp', { otp: totpCode(built.secret, totpStep(built.clock.now())) }),
      ctx
    );
    expect(done).toMatchObject({ kind: 'complete' });
    expect(owed(built)).toEqual(['setup_mfa']);
  });
});

describe('setup_passkey required by an admin (#700)', () => {
  it('asks for a passkey with no skip after the password, binds it, and clears the action', async () => {
    const built = await build(['setup_passkey']);
    const ctx = context(built);

    const offered = await signIn(built, ctx);
    expect(stepOf(offered)).toBe('webauthn_create');
    expect(paramsOf(offered)).toMatchObject({ optional: false });

    // No response declines nothing: the step stays.
    const empty = await built.engine.advance(kept(offered), answer('webauthn_create', {}), ctx);
    expect(empty).toMatchObject({ kind: 'refused', reason: 'invalid_answer' });
    expect(built.required.cleared).toEqual([]);

    const again = await built.engine.advance(kept(empty), null, ctx);
    expect(stepOf(again)).toBe('webauthn_create');
    const bound = await built.engine.advance(
      kept(again),
      answer('webauthn_create', {
        webauthn_response: fakeRegistration('credential-new', paramsOf(again)),
      }),
      ctx
    );
    expect(built.passkeys.passkeys.get('credential-new')).toMatchObject({ userId: USER });
    expect(built.required.cleared).toEqual([
      { realmId: REALM, userId: USER, action: 'setup_passkey' },
    ]);
    expect(stepOf(bound)).toBe('recovery_codes');
    const done = await built.engine.advance(
      kept(bound),
      answer('recovery_codes', { acknowledged: true }),
      ctx
    );
    expect(done).toMatchObject({ kind: 'complete', signIn: { subject: USER, amr: ['pwd'] } });
  });

  it('is asked of an account with a TOTP only after its TOTP step', async () => {
    const built = await build(['setup_passkey'], { totp: true });
    const ctx = context(built);

    const offered = await signIn(built, ctx);
    expect(stepOf(offered)).toBe('totp');

    if (built.secret === null) throw new Error('no TOTP');
    const next = await built.engine.advance(
      kept(offered),
      answer('totp', { otp: totpCode(built.secret, totpStep(built.clock.now())) }),
      ctx
    );
    expect(stepOf(next)).toBe('webauthn_create');
    expect(paramsOf(next)).toMatchObject({ optional: false });
  });

  it('is not offered by the realm’s word: an admin asked for it', async () => {
    const built = await build(['setup_passkey']);
    built.passkeys.offerAfterSignIn = async () => false;
    const offered = await signIn(built, context(built));
    expect(stepOf(offered)).toBe('webauthn_create');
  });

  it('redirects where the transport cannot serve it, and never completes', async () => {
    const built = await build(['setup_passkey']);
    const ctx = context(built, {
      serves: HOSTED.filter((step) => step !== 'webauthn_create'),
    });
    const result = await signIn(built, ctx);
    expect(result).toEqual({ kind: 'redirect', reason: 'step_not_available', transaction: null });
    expect(owed(built)).toEqual(['setup_passkey']);
  });

  it('redirects in an engine built without passkeys', async () => {
    const built = await build(['setup_passkey'], { deps: { passkeys: undefined } });
    const result = await signIn(built, context(built));
    expect(result).toEqual({ kind: 'redirect', reason: 'step_not_available', transaction: null });
  });
});

describe('both actions at once (#700)', () => {
  it('sets up the TOTP first, then the passkey, and clears each', async () => {
    const built = await build(['setup_mfa', 'setup_passkey']);
    const ctx = context(built);

    const offered = await signIn(built, ctx);
    expect(stepOf(offered)).toBe('totp_setup');
    const afterTotp = await firstCode(built, offered, ctx);
    expect(stepOf(afterTotp)).toBe('webauthn_create');
    expect(built.required.cleared.map((entry) => entry.action)).toEqual(['setup_mfa']);
  });
});
