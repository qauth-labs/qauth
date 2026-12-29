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
  FakeBreachList,
  FakeCodeSender,
  FakeDirectory,
  fakeEmailCodeDigest,
  fakeIdentifierDigest,
  FakePasswords,
  FakePasswordUpdates,
  FakePolicy,
  type FakeProfileField,
  FakeProfiles,
  FakeRegistrations,
  FakeRequiredActions,
  FakeResets,
  FakeSessionEpochs,
  FakeUnclaimedAccounts,
  passwordAccount,
  recordingAudit,
} from '../testing/fakes';
import {
  createMemoryPasskeys,
  fakeRegistration,
} from '../testing/memory-passkeys';
import { createMemoryRecoveryCodes } from '../testing/memory-recovery-codes';
import { createMemoryTotp } from '../testing/memory-totp';
import { createSignInEngine, type SignInEngineDependencies } from './engine';
import type { Clock } from './ports';
import type {
  RoundAnswer,
  RoundContext,
  RoundResult,
  UpstreamProof,
} from './round';
import { totpCode, totpStep } from './totp';
import { readSignInTransaction, type SignInTransaction } from './transaction';

/**
 * The person's profile details (#1506; ADR-020 §3 and its appendix's "Profile
 * completion" and "First upstream sign-in";
 * `graphs/flows/core/profile-completion/flow.yaml`): the `profile` step comes
 * last, once for an account with a required field that has no value, for one
 * an admin asked, and for one this transaction created.
 */

const REALM = '0199fa20-0000-7000-8000-00000000aaaa';
const CLIENT = 'notes-web';
const USER = '0199fa20-5e1a-7000-8000-000000000001';
const PASSWORD = 'a quiet violet tram crosses nine rivers';
const NEW_PASSWORD = 'seven amber kites over the old harbour';
const ADDRESS = 'alice@example.com';
const T0 = 1_800_000_000_000;
const CORP = { provider: 'oidc_corp', name: 'Example Corp' };
/** The hosted pages' steps but the bot challenge. */
const HOSTED: readonly StepName[] = STEP_NAMES.filter(
  (step) => step !== 'captcha'
);

const DEPARTMENT: FakeProfileField = {
  name: 'department',
  label: 'Department',
  type: 'text',
  required: true,
  max_length: 20,
};
const NICKNAME: FakeProfileField = {
  name: 'nickname',
  label: 'Nickname',
  type: 'text',
  required: false,
};
const BADGE: FakeProfileField = {
  name: 'badge',
  label: 'Badge number',
  type: 'text',
  required: true,
  adminOnly: true,
};
/** The step's fields for the schema above: never the admin's. */
const SHOWN = [DEPARTMENT, NICKNAME];

function manualClock(start = T0): Clock {
  let now = start;
  return {
    now: () => now,
    sleep: async (ms) => {
      now += ms;
    },
  };
}

function build(
  account: FakeAccount | null = passwordAccount(USER, PASSWORD),
  options: {
    readonly schema?: readonly FakeProfileField[];
    readonly totp?: boolean;
    readonly deps?: Partial<SignInEngineDependencies>;
  } = {}
) {
  const clock = manualClock();
  const directory = new FakeDirectory(
    new Map(account === null ? [] : [[ADDRESS, account]])
  );
  const totp = createMemoryTotp(clock);
  const secret =
    options.totp === true ? totp.enrol(USER, { realmId: REALM }) : null;
  const passkeys = createMemoryPasskeys([]);
  const registrations = new FakeRegistrations(directory);
  registrations.passkeys = passkeys;
  const profiles = new FakeProfiles(
    options.schema ?? [DEPARTMENT, NICKNAME, BADGE]
  );
  const required = new FakeRequiredActions(directory);
  const epochs = new FakeSessionEpochs();
  const engine = createSignInEngine({
    accounts: directory,
    passwords: new FakePasswords(),
    policy: new FakePolicy(),
    identifierDigest: fakeIdentifierDigest,
    requireVerifiedAccount: true,
    emailCodes: {
      digest: fakeEmailCodeDigest,
      addresses: new FakeAddresses(directory),
    },
    passwordUpdates: new FakePasswordUpdates(directory),
    breachCheck: new FakeBreachList(new Set()),
    recoveryCodes: createMemoryRecoveryCodes(clock.now),
    totp,
    registrations,
    resets: new FakeResets(directory, epochs, () => clock.now()),
    sessionEpochs: epochs,
    unclaimedAccounts: new FakeUnclaimedAccounts(directory),
    upstream: { offered: async () => [CORP] },
    requiredActions: required,
    profiles,
    clock,
    ...options.deps,
  });
  return {
    engine,
    directory,
    profiles,
    required,
    registrations,
    passkeys,
    clock,
    secret,
    sender: new FakeCodeSender(),
  };
}
type Built = ReturnType<typeof build>;

type Ctx = RoundContext & {
  readonly records: ReturnType<typeof recordingAudit>['records'];
};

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
/** The details as a page's JSON answer carries them; a form post's `values.<name>` is the grammar's test. */
const profileAnswer = (values: Record<string, string>): RoundAnswer => ({
  ...answer('profile', { values }),
  encoding: 'json',
});

/** The transaction a result keeps, through its stored form; fails the test when it keeps none. */
function kept(result: RoundResult): SignInTransaction {
  if (result.transaction === null)
    throw new Error(`${result.kind} kept no transaction`);
  const read = readSignInTransaction(
    JSON.parse(JSON.stringify(result.transaction))
  );
  if (read === null) throw new Error('the kept transaction does not read back');
  return read;
}

function stepOf(result: RoundResult): StepName {
  if (result.kind !== 'step') throw new Error(`a ${result.kind}, not a step`);
  return result.offer.current.step;
}

/** Round 0 with the login_hint, then the password. */
async function signIn(built: Built, ctx: Ctx): Promise<RoundResult> {
  const first = await built.engine.advance(null, null, {
    ...ctx,
    loginHint: ADDRESS,
  });
  return built.engine.advance(
    kept(first),
    answer('password', { password: PASSWORD }),
    ctx
  );
}

/** A registration of the address, or a reset of its unclaimed account, up to its new password. */
async function throughNewPassword(
  built: Built,
  ctx: Ctx
): Promise<RoundResult> {
  const code = await built.engine.advance(null, null, {
    ...ctx,
    loginHint: ADDRESS,
  });
  expect(stepOf(code)).toBe('email_code');
  const password = await built.engine.advance(
    kept(code),
    answer('email_code', { otp: built.sender.last }),
    ctx
  );
  return built.engine.advance(
    kept(password),
    answer('new_password', { new_password: NEW_PASSWORD }),
    ctx
  );
}

const reasons = (ctx: Ctx) =>
  ctx.records.map((record) => [record.outcome, record.step, record.reason]);

describe('a required field with no value (#1506)', () => {
  it('is asked for after the password, alone and with no skip, and the next sign-in asks nothing', async () => {
    const built = build();
    const ctx = context(built);

    const asked = await signIn(built, ctx);
    expect(asked).toMatchObject({
      kind: 'step',
      offer: {
        current: {
          step: 'profile',
          params: { purpose: 'missing', fields: SHOWN },
        },
        alternatives: [],
      },
      personal: { identifier: ADDRESS, values: {} },
    });

    const done = await built.engine.advance(
      kept(asked),
      profileAnswer({ department: 'Ports', nickname: '' }),
      ctx
    );
    expect(done).toMatchObject({
      kind: 'complete',
      signIn: { subject: USER, amr: ['pwd'] },
    });
    expect(built.profiles.values.get(USER)).toEqual({ department: 'Ports' });
    expect(reasons(ctx).at(-1)).toEqual(['passed', 'profile', undefined]);

    expect(await signIn(built, context(built))).toMatchObject({
      kind: 'complete',
    });
    expect(built.profiles.saved).toHaveLength(1);
  });

  it('takes a form post’s `values.<name>` fields, a blank one left out', async () => {
    const built = build();
    const ctx = context(built);
    const asked = await signIn(built, ctx);

    const done = await built.engine.advance(
      kept(asked),
      answer('profile', {
        'values.department': 'Ports',
        'values.nickname': '',
      }),
      ctx
    );
    expect(done).toMatchObject({ kind: 'complete', signIn: { subject: USER } });
    expect(built.profiles.saved).toEqual([
      expect.objectContaining({ values: { department: 'Ports' } }),
    ]);
  });

  it('comes after every factor the sign-in needs, and is not read before', async () => {
    const built = build(
      passwordAccount(USER, PASSWORD, {
        others: [{ type: 'totp', disabled: false }],
      }),
      { totp: true }
    );
    const ctx = context(built);

    const second = await signIn(built, ctx);
    expect(stepOf(second)).toBe('totp');
    // An answer sent ahead of its step stores nothing.
    const eager = await built.engine.advance(
      kept(second),
      profileAnswer({ department: 'Ports' }),
      ctx
    );
    expect(stepOf(eager)).toBe('totp');
    expect(built.profiles.reads).toEqual([]);
    expect(built.profiles.saved).toEqual([]);

    if (built.secret === null) throw new Error('no TOTP');
    const code = totpCode(built.secret, totpStep(built.clock.now()));
    const next = await built.engine.advance(
      kept(eager),
      answer('totp', { otp: code }),
      ctx
    );
    // The TOTP still owes its recovery codes: they come before the details.
    expect(stepOf(next)).toBe('recovery_codes');
    const asked = await built.engine.advance(
      kept(next),
      answer('recovery_codes', { acknowledged: true }),
      ctx
    );
    expect(stepOf(asked)).toBe('profile');
  });

  it('names each refused field, keeps what the person typed, and stores nothing', async () => {
    const built = build();
    const ctx = context(built);
    const asked = await signIn(built, ctx);

    const long = 'x'.repeat(21);
    const refused = await built.engine.advance(
      kept(asked),
      profileAnswer({ department: long, nickname: ' Al ' }),
      ctx
    );
    expect(refused).toMatchObject({
      kind: 'step',
      offer: {
        current: {
          step: 'profile',
          error: 'profile_rejected',
          params: { rejected: [{ field: 'department', code: 'too_long' }] },
        },
      },
      personal: { values: { department: long, nickname: 'Al' } },
    });
    expect(built.profiles.values.get(USER)).toBeUndefined();
    expect(reasons(ctx).at(-1)).toEqual([
      'refused',
      'profile',
      'profile_rejected',
    ]);

    // Left out, it is asked for again; the round after it takes a right one.
    const empty = await built.engine.advance(
      kept(refused),
      answer('profile', {}),
      ctx
    );
    expect(empty).toMatchObject({
      offer: {
        current: {
          params: { rejected: [{ field: 'department', code: 'required' }] },
        },
      },
    });
    const done = await built.engine.advance(
      kept(empty),
      profileAnswer({ department: 'Ports' }),
      ctx
    );
    expect(done).toMatchObject({ kind: 'complete' });
  });

  it('never shows a field only an admin edits, and refuses an answer for it', async () => {
    const built = build();
    const ctx = context(built);
    const asked = await signIn(built, ctx);
    expect(JSON.stringify(asked)).not.toContain('badge');

    const refused = await built.engine.advance(
      kept(asked),
      profileAnswer({ department: 'Ports', badge: '7' }),
      ctx
    );
    expect(refused).toMatchObject({
      offer: {
        current: {
          params: { rejected: [{ field: 'badge', code: 'read_only' }] },
        },
      },
    });
    // The page shows no field the form does not list.
    expect(refused.kind === 'step' && refused.personal).toEqual({
      identifier: ADDRESS,
      values: { department: 'Ports' },
    });
    expect(built.profiles.values.get(USER)).toBeUndefined();
  });

  it('refuses an answer outside the step’s schema as malformed, and keeps the step', async () => {
    const built = build();
    const ctx = context(built);
    const asked = await signIn(built, ctx);
    const malformed = await built.engine.advance(
      kept(asked),
      profileAnswer({ 'not a name': 'x' }),
      ctx
    );
    expect(malformed).toMatchObject({
      kind: 'refused',
      reason: 'invalid_answer',
    });
    expect(stepOf(await built.engine.advance(kept(malformed), null, ctx))).toBe(
      'profile'
    );
  });

  it('answers a redirect where the transport cannot serve the step, and never completes', async () => {
    const built = build();
    const result = await signIn(
      built,
      context(built, { serves: FIPA_STEP_NAMES })
    );
    expect(result).toEqual({
      kind: 'redirect',
      reason: 'step_not_available',
      transaction: null,
    });
  });

  it('asks nothing of an account that has every value, or in a realm with no field to edit', async () => {
    const built = build();
    built.profiles.values.set(USER, { department: 'Ports' });
    expect(await signIn(built, context(built))).toMatchObject({
      kind: 'complete',
    });

    const adminOnly = build(undefined, { schema: [BADGE] });
    expect(await signIn(adminOnly, context(adminOnly))).toMatchObject({
      kind: 'complete',
    });
  });

  it('refuses the round while the details cannot be read or stored, closed', async () => {
    const failing = build();
    failing.profiles.read = async () => {
      throw new Error('down');
    };
    expect(await signIn(failing, context(failing))).toMatchObject({
      kind: 'refused',
      reason: 'unavailable',
    });

    const built = build();
    const ctx = context(built);
    const asked = await signIn(built, ctx);
    built.profiles.save = async () => {
      throw new Error('down');
    };
    const refused = await built.engine.advance(
      kept(asked),
      profileAnswer({ department: 'Ports' }),
      ctx
    );
    expect(refused).toMatchObject({ kind: 'refused', reason: 'unavailable' });
  });

  it('ends the sign-in when the account is gone by its answer', async () => {
    const built = build();
    const ctx = context(built);
    const asked = await signIn(built, ctx);
    built.profiles.outcome = { kind: 'gone' };
    await built.engine.advance(
      kept(asked),
      profileAnswer({ department: 'Ports' }),
      ctx
    );
    expect(reasons(ctx)).toContainEqual([
      'ended',
      'profile',
      'subject_mismatch',
    ]);
  });
});

describe('complete_profile required by an admin (#1506)', () => {
  it('shows the values the account has, though none is missing, and is cleared once answered', async () => {
    const built = build(
      passwordAccount(USER, PASSWORD, { requiredActions: ['complete_profile'] })
    );
    built.profiles.values.set(USER, { department: 'Ports', nickname: 'Al' });
    const ctx = context(built);

    const asked = await signIn(built, ctx);
    expect(asked).toMatchObject({
      offer: { current: { step: 'profile', params: { purpose: 'requested' } } },
      personal: { values: { department: 'Ports', nickname: 'Al' } },
    });
    const refused = await built.engine.advance(
      kept(asked),
      profileAnswer({ department: '' }),
      ctx
    );
    expect(refused).toMatchObject({
      offer: { current: { error: 'profile_rejected' } },
    });
    expect(built.required.cleared).toEqual([]);

    const done = await built.engine.advance(
      kept(refused),
      profileAnswer({ department: 'Harbour' }),
      ctx
    );
    expect(done).toMatchObject({ kind: 'complete' });
    expect(built.profiles.values.get(USER)).toEqual({
      department: 'Harbour',
      nickname: 'Al',
    });
    expect(built.required.cleared).toEqual([
      { realmId: REALM, userId: USER, action: 'complete_profile' },
    ]);
  });

  it('stays owed, and asks nothing, once the realm has no field the person edits', async () => {
    const built = build(
      passwordAccount(USER, PASSWORD, {
        requiredActions: ['complete_profile'],
      }),
      { schema: [] }
    );
    expect(await signIn(built, context(built))).toMatchObject({
      kind: 'complete',
    });
    expect(built.required.cleared).toEqual([]);
  });
});

describe('a registration (#1506)', () => {
  it('asks once the account exists, though every field is optional, and a field can be skipped', async () => {
    const built = build(null, { schema: [NICKNAME] });
    const ctx = context(built, { flow: 'register' });

    const asked = await throughNewPassword(built, ctx);
    const created = built.registrations.created[0]?.userId;
    expect(created).toBeDefined();
    expect(asked).toMatchObject({
      offer: {
        current: {
          step: 'profile',
          params: { purpose: 'sign_up', fields: [NICKNAME] },
        },
      },
      personal: { identifier: ADDRESS, values: {} },
    });

    const done = await built.engine.advance(
      kept(asked),
      profileAnswer({ nickname: '' }),
      ctx
    );
    expect(done).toEqual({
      kind: 'complete',
      transaction: null,
      signIn: { subject: created, identifier: ADDRESS, registered: true },
    });
    // The next sign-in asks nothing: no required field is empty.
    const next = context(built);
    const first = await built.engine.advance(null, null, {
      ...next,
      loginHint: ADDRESS,
    });
    expect(
      await built.engine.advance(
        kept(first),
        answer('password', { password: NEW_PASSWORD }),
        next
      )
    ).toMatchObject({ kind: 'complete' });
  });

  it('goes on for the account it created though the realm closes sign-up meanwhile', async () => {
    const built = build(null);
    const ctx = context(built, { flow: 'register' });
    const asked = await throughNewPassword(built, ctx);
    built.registrations.allows = false;

    const refused = await built.engine.advance(
      kept(asked),
      profileAnswer({}),
      ctx
    );
    expect(refused).toMatchObject({
      offer: { current: { error: 'profile_rejected' } },
    });
    const done = await built.engine.advance(
      kept(refused),
      profileAnswer({ department: 'Ports' }),
      ctx
    );
    expect(done).toMatchObject({
      kind: 'complete',
      signIn: { registered: true },
    });
    expect(built.registrations.created).toHaveLength(1);
  });

  it('ends when the account was disabled before the answer, and stores nothing', async () => {
    const built = build(null);
    const ctx = context(built, { flow: 'register' });
    const asked = await throughNewPassword(built, ctx);
    const account = built.directory.accounts.get(ADDRESS);
    if (account === undefined) throw new Error('no account');
    built.directory.accounts.set(ADDRESS, { ...account, enabled: false });
    await built.engine.advance(
      kept(asked),
      profileAnswer({ department: 'Ports' }),
      ctx
    );
    expect(reasons(ctx)).toContainEqual([
      'ended',
      'profile',
      'account_disabled',
    ]);
    expect(built.profiles.saved).toEqual([]);
  });

  it('is sent on, with nothing mailed or created, where the step cannot be served and a field is required', async () => {
    const serves = FIPA_STEP_NAMES.filter((step) => step !== 'captcha');
    const built = build(null);
    const ctx = context(built, { flow: 'register', serves });
    expect(
      await built.engine.advance(null, null, { ...ctx, loginHint: ADDRESS })
    ).toEqual({
      kind: 'redirect',
      reason: 'step_not_available',
      transaction: null,
    });
    expect(built.sender.sent).toEqual([]);

    // With optional fields alone it completes, and asks for none.
    const optional = build(null, { schema: [NICKNAME, BADGE] });
    const done = await throughNewPassword(
      optional,
      context(optional, { flow: 'register', serves })
    );
    expect(done).toMatchObject({
      kind: 'complete',
      signIn: { registered: true },
    });
  });

  it('asks after the recovery codes of an account a passkey created', async () => {
    const passkeys = createMemoryPasskeys([]);
    const built = build(null, { deps: { passkeys } });
    built.registrations.passkeys = passkeys;
    const ctx = context(built, { flow: 'register' });
    const first = await built.engine.advance(null, null, ctx);
    expect(stepOf(first)).toBe('webauthn_create');
    const params = first.kind === 'step' ? first.offer.current.params : {};
    const codes = await built.engine.advance(
      kept(first),
      answer('webauthn_create', {
        webauthn_response: fakeRegistration('credential-new', params, {
          userVerified: true,
        }),
      }),
      ctx
    );
    expect(stepOf(codes)).toBe('recovery_codes');
    const asked = await built.engine.advance(
      kept(codes),
      answer('recovery_codes', { acknowledged: true }),
      ctx
    );
    expect(asked).toMatchObject({
      offer: { current: { step: 'profile', params: { purpose: 'sign_up' } } },
    });
    expect(asked.kind === 'step' && asked.personal).toEqual({ values: {} });
    const done = await built.engine.advance(
      kept(asked),
      profileAnswer({ department: 'Ports' }),
      ctx
    );
    expect(done).toMatchObject({
      kind: 'complete',
      signIn: { registered: true },
    });
  });

  it('asks for a reset that registered a new account, and not for one of a password', async () => {
    const unclaimed = build(
      passwordAccount(USER, PASSWORD, { verified: false, unclaimed: true })
    );
    const ctx = context(unclaimed, { flow: 'reset' });
    const asked = await throughNewPassword(unclaimed, ctx);
    expect(asked).toMatchObject({
      offer: { current: { step: 'profile', params: { purpose: 'sign_up' } } },
    });
    const done = await unclaimed.engine.advance(
      kept(asked),
      profileAnswer({ department: 'Ports' }),
      ctx
    );
    expect(done).toMatchObject({
      kind: 'complete',
      signIn: { registered: true },
    });

    const claimed = build();
    expect(
      await throughNewPassword(claimed, context(claimed, { flow: 'reset' }))
    ).toMatchObject({
      kind: 'complete',
      signIn: { recovered: true },
    });
    expect(claimed.profiles.reads).toEqual([]);
  });
});

describe('a sign-in through an upstream provider (#1506)', () => {
  const upstreamAccount: FakeAccount = {
    userId: USER,
    enabled: true,
    verified: true,
    admin: false,
    password: null,
    others: [],
  };

  async function callback(
    built: Built,
    ctx: Ctx,
    proof: Partial<UpstreamProof>
  ) {
    const starting = {
      ...ctx,
      startUpstream: async () => ({
        kind: 'started' as const,
        redirectTo: 'https://idp.example.com/authorize?state=s',
      }),
    };
    const first = await built.engine.advance(null, null, starting);
    const pick = await built.engine.advance(
      kept(first),
      answer('upstream', { provider: CORP.provider }),
      starting
    );
    return built.engine.completeUpstream(
      kept(pick),
      {
        provider: CORP,
        account: { userId: USER, enabled: true, verified: true },
        ...proof,
      },
      ctx
    );
  }

  it('shows a new account what the provider sent, asks for the rest, and writes to that account only', async () => {
    const built = build(upstreamAccount);
    built.profiles.provided.set(USER, { nickname: 'Al' });
    const ctx = context(built);

    const asked = await callback(built, ctx, { created: true });
    expect(asked).toMatchObject({
      offer: {
        current: {
          step: 'profile',
          params: { purpose: 'first_upstream', fields: SHOWN },
        },
        alternatives: [],
      },
      personal: { values: { nickname: 'Al' } },
    });
    const done = await built.engine.advance(
      kept(asked),
      profileAnswer({ department: 'Ports', nickname: 'Al' }),
      ctx
    );
    expect(done).toMatchObject({
      kind: 'complete',
      signIn: { subject: USER, amr: [], upstream: CORP.provider },
    });
    expect([...built.profiles.values]).toEqual([
      [USER, { department: 'Ports', nickname: 'Al' }],
    ]);
  });

  it('asks an account it did not create only for what is missing', async () => {
    const built = build(upstreamAccount);
    expect(await callback(built, context(built), {})).toMatchObject({
      offer: { current: { step: 'profile', params: { purpose: 'missing' } } },
    });
    built.profiles.values.set(USER, { department: 'Ports' });
    expect(await callback(built, context(built), {})).toMatchObject({
      kind: 'complete',
    });
  });
});

describe('the stored transaction of a new account (#1506)', () => {
  it('reads back only beside the account and the step that created it', async () => {
    const built = build(null);
    const asked = await throughNewPassword(
      built,
      context(built, { flow: 'register' })
    );
    const stored = kept(asked);
    expect(stored).toMatchObject({ flow: 'register', newAccount: true });
    expect(stored.authTime).toBeUndefined();

    for (const change of [
      { subject: undefined },
      { newAccount: undefined },
      { newAccount: false },
      { flow: undefined },
      {
        verified: stored.verified.filter(
          (step) => step.step !== 'new_password'
        ),
      },
    ]) {
      expect(readSignInTransaction({ ...stored, ...change })).toBeNull();
    }
  });
});
