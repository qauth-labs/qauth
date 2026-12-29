import { STEP_URNS, type StepName } from '@qauth-labs/server-step-grammar';
import { describe, expect, it, vi } from 'vitest';

import {
  type FakeAccount,
  FakeAddresses,
  FakeCodeSender,
  FakeDirectory,
  fakeEmailCodeDigest,
  fakeIdentifierDigest,
  FakePasswords,
  FakePolicy,
  passwordAccount,
  recordingAudit,
  signInPolicy,
} from '../testing/fakes';
import {
  createMemoryPasskeys,
  fakeAssertion,
  fakeRegistration,
} from '../testing/memory-passkeys';
import { createMemoryRecoveryCodes } from '../testing/memory-recovery-codes';
import { createMemoryTotp } from '../testing/memory-totp';
import { createProofOfWorkProvider } from './bot-challenge';
import { createSignInEngine, type SignInEngineDependencies } from './engine';
import type { Clock, SignInAccount, UpstreamProviderEntry } from './ports';
import type {
  RoundAnswer,
  RoundContext,
  RoundResult,
  UpstreamProof,
  UpstreamStarter,
} from './round';
import { SIGN_IN_NOT_FRESH } from './round';
import { createCaptchaStep } from './steps/captcha';
import type { AnyStepHandler } from './steps/handler';
import type { SignInTransaction } from './transaction';

/**
 * The `upstream` step (#639): the realm's upstream identity providers
 * offered beside the identifier step, a pick or the request's routing
 * parameter sending the browser to one, and its callback proving the
 * account, which ranks with the password (ADR-017 Decision 4, decided
 * 2026-10-23 in #810) before rule 8 goes on as after any first factor.
 */

const REALM = '0199fa20-0000-7000-8000-00000000aaaa';
const CLIENT = 'web-app';
const USER = '0199fa20-5e1a-7000-8000-000000000001';
const ADDRESS = 'alice@example.com';
const T0 = 1_800_000_000_000;
const CORP: UpstreamProviderEntry = {
  provider: 'oidc_corp',
  name: 'Example Corp',
};
const PARTNER: UpstreamProviderEntry = {
  provider: 'oidc_partner',
  name: 'Partner SSO',
};
const HIDDEN: UpstreamProviderEntry = {
  provider: 'oidc_staff',
  name: 'Example Corp Staff',
};
const PROVIDER_URL = 'https://idp.example.com/authorize?state=s';
const PASSKEY_PARAMS = {
  challenge: 'C'.repeat(43),
  rpId: 'auth.example.com',
  userVerification: 'required',
};
const WEBAUTHN_RESPONSE = JSON.stringify({
  id: 'credential',
  rawId: 'credential',
  type: 'public-key',
  response: {
    clientDataJSON: 'e30',
    authenticatorData: 'AAAA',
    signature: 'AAAA',
  },
  clientExtensionResults: {},
});

function manualClock(start = T0): Clock {
  let now = start;
  return {
    now: () => now,
    sleep: async (ms) => {
      now += ms;
    },
  };
}

/** An account an upstream provider created: no password, verified unless said otherwise. */
function upstreamAccount(overrides: Partial<FakeAccount> = {}): FakeAccount {
  return {
    userId: USER,
    enabled: true,
    verified: true,
    admin: false,
    password: null,
    others: [],
    ...overrides,
  };
}

/** A passkey handler that proves `userId`, discoverable, as #651's will be. */
function fakePasskey(userId: string): AnyStepHandler {
  const handler = {
    step: 'webauthn_get',
    role: 'first_factor',
    factor: 'passkey',
    discoverable: true,
    usableBy: (account: SignInAccount) =>
      account.factors.some(
        (bound) => bound.type === 'passkey' && !bound.disabled
      ),
    params: () => PASSKEY_PARAMS,
    personal: () => ({}),
    verify: async () => ({
      kind: 'proved' as const,
      account: { userId, enabled: true, verified: true },
    }),
  };
  return handler as unknown as AnyStepHandler;
}

interface Built {
  readonly engine: ReturnType<typeof createSignInEngine>;
  readonly directory: FakeDirectory;
  readonly addresses: FakeAddresses;
  readonly policy: FakePolicy;
  readonly sender: FakeCodeSender;
  readonly offered: ReturnType<typeof vi.fn>;
}

function build(
  account: FakeAccount = upstreamAccount(),
  options: Partial<SignInEngineDependencies> & {
    readonly providers?: readonly UpstreamProviderEntry[];
  } = {}
): Built {
  const directory = new FakeDirectory(new Map([[`upstream:${USER}`, account]]));
  const addresses = new FakeAddresses(directory);
  const policy = new FakePolicy();
  const { providers = [CORP, PARTNER], ...rest } = options;
  const offered = vi.fn(async () => providers);
  const engine = createSignInEngine({
    accounts: directory,
    passwords: new FakePasswords(),
    policy,
    identifierDigest: fakeIdentifierDigest,
    requireVerifiedAccount: true,
    emailCodes: { digest: fakeEmailCodeDigest, addresses },
    upstream: { offered },
    clock: manualClock(),
    ...rest,
  });
  return {
    engine,
    directory,
    addresses,
    policy,
    sender: new FakeCodeSender(),
    offered,
  };
}

type Ctx = RoundContext & {
  readonly records: ReturnType<typeof recordingAudit>['records'];
  readonly started: UpstreamProviderEntry[];
};

function context(
  built: Built,
  overrides: Partial<RoundContext> = {},
  outcome: Awaited<ReturnType<UpstreamStarter>> = {
    kind: 'started',
    redirectTo: PROVIDER_URL,
  }
): Ctx {
  const audit = recordingAudit();
  const started: UpstreamProviderEntry[] = [];
  return {
    realm: { id: REALM },
    client: { id: CLIENT },
    audit: audit.sink,
    records: audit.records,
    sendCode: built.sender.send,
    startUpstream: async (provider) => {
      started.push(provider);
      return outcome;
    },
    started,
    ...overrides,
  };
}

function answer(step: StepName, fields: Record<string, unknown>): RoundAnswer {
  return { step: STEP_URNS[step], fields };
}

/** The transaction a result keeps; fails the test when it keeps none. */
function kept(result: RoundResult): SignInTransaction {
  if (result.transaction === null)
    throw new Error(`${result.kind} kept no transaction`);
  return result.transaction;
}

/** Round 0, then the pick of `provider`: the transaction the callback completes. */
async function picked(
  built: Built,
  ctx: Ctx,
  provider = CORP
): Promise<SignInTransaction> {
  const first = await built.engine.advance(null, null, ctx);
  const pick = await built.engine.advance(
    kept(first),
    answer('upstream', { provider: provider.provider }),
    ctx
  );
  expect(pick.kind).toBe('upstream');
  return kept(pick);
}

const proof = (overrides: Partial<UpstreamProof> = {}): UpstreamProof => ({
  provider: CORP,
  account: { userId: USER, enabled: true, verified: true },
  address: ADDRESS,
  ...overrides,
});

describe('the upstream step offered (#639)', () => {
  it('lists the realm’s providers beside the identifier step, nobody named yet', async () => {
    const built = build();
    const ctx = context(built);
    const first = await built.engine.advance(null, null, ctx);
    expect(first).toMatchObject({
      kind: 'step',
      offer: {
        current: { step: 'identifier' },
        alternatives: [
          { step: 'upstream', params: { providers: [CORP, PARTNER] } },
        ],
      },
    });
    expect(built.offered).toHaveBeenCalledWith({
      realmId: REALM,
      clientId: CLIENT,
    });
    expect(ctx.started).toEqual([]);
  });

  it('is not offered without a starter, a provider, or a transport that serves it', async () => {
    const cases: [Built, Partial<RoundContext>][] = [
      [build(), { startUpstream: undefined }],
      [build(undefined, { providers: [] }), {}],
      [build(), { serves: ['identifier', 'password'] }],
    ];
    for (const [built, overrides] of cases) {
      const first = await built.engine.advance(
        null,
        null,
        context(built, overrides)
      );
      expect(first).toMatchObject({
        kind: 'step',
        offer: { current: { step: 'identifier' }, alternatives: [] },
      });
    }
  });

  it('is not offered once an identifier names somebody', async () => {
    const built = build(passwordAccount(USER, 'correct horse battery staple'));
    const ctx = context(built, { loginHint: ADDRESS });
    const first = await built.engine.advance(null, null, ctx);
    expect(first).toMatchObject({
      kind: 'step',
      offer: { current: { step: 'password' } },
    });
    expect(JSON.stringify(first)).not.toContain('upstream');
  });

  it('leaves out and reports a provider outside the step’s schema', async () => {
    const reported: string[] = [];
    const built = build(undefined, {
      providers: [
        { provider: 'Not A Type', name: 'Bad' },
        CORP,
      ] as UpstreamProviderEntry[],
      onUnavailable: (error) => reported.push(error.port),
    });
    const first = await built.engine.advance(null, null, context(built));
    expect(first).toMatchObject({
      kind: 'step',
      offer: {
        alternatives: [{ step: 'upstream', params: { providers: [CORP] } }],
      },
    });
    expect(reported).toEqual(['upstream']);
  });

  it('lists at most sixteen providers', async () => {
    const many = Array.from({ length: 20 }, (_, index) => ({
      provider: `oidc_p${index}`,
      name: `Provider ${index}`,
    }));
    const built = build(undefined, { providers: many });
    const first = await built.engine.advance(null, null, context(built));
    if (first.kind !== 'step') throw new Error('not a step');
    expect(first.offer.alternatives[0]?.params).toEqual({
      providers: many.slice(0, 16),
    });
  });

  it('leaves out the provider the round withholds, with no report, and the step when none is left (#1080)', async () => {
    const reported: string[] = [];
    const built = build(undefined, {
      onUnavailable: (error) => reported.push(error.port),
    });
    const first = await built.engine.advance(
      null,
      null,
      context(built, { withheldUpstream: CORP.provider })
    );
    expect(first).toMatchObject({
      kind: 'step',
      offer: {
        alternatives: [{ step: 'upstream', params: { providers: [PARTNER] } }],
      },
    });
    expect(reported).toEqual([]);

    const alone = build(undefined, { providers: [CORP] });
    const none = await alone.engine.advance(
      null,
      null,
      context(alone, { withheldUpstream: CORP.provider })
    );
    expect(none).toMatchObject({
      kind: 'step',
      offer: { current: { step: 'identifier' }, alternatives: [] },
    });
  });

  it('refuses a directory that answers no list as a store fault', async () => {
    const built = build(undefined, {
      providers: 'nope' as unknown as UpstreamProviderEntry[],
    });
    const first = await built.engine.advance(null, null, context(built));
    expect(first).toMatchObject({ kind: 'refused', reason: 'unavailable' });
  });
});

describe('picking an upstream provider (#639)', () => {
  it('starts the provider picked and keeps which one may complete the step', async () => {
    const built = build();
    const ctx = context(built);
    const first = await built.engine.advance(null, null, ctx);
    const pick = await built.engine.advance(
      kept(first),
      answer('upstream', { provider: 'oidc_partner' }),
      ctx
    );
    expect(pick).toMatchObject({
      kind: 'upstream',
      provider: 'oidc_partner',
      redirectTo: PROVIDER_URL,
      offer: { current: { step: 'identifier' } },
    });
    expect(kept(pick).upstream).toEqual({ provider: 'oidc_partner' });
    expect(kept(pick).subject).toBeUndefined();
    expect(ctx.started).toEqual([PARTNER]);
  });

  it('refuses a provider the step did not list, starting none', async () => {
    const built = build();
    const ctx = context(built);
    const first = await built.engine.advance(null, null, ctx);
    const pick = await built.engine.advance(
      kept(first),
      answer('upstream', { provider: 'oidc_staff' }),
      ctx
    );
    expect(pick).toMatchObject({ kind: 'refused', reason: 'invalid_answer' });
    expect(ctx.started).toEqual([]);
    expect(ctx.records).toContainEqual({
      outcome: 'refused',
      step: 'upstream',
      reason: 'invalid_answer',
    });
  });

  it('refuses the provider the round withholds, starting none, and starts another (#1080)', async () => {
    const built = build();
    const ctx = context(built, { withheldUpstream: CORP.provider });
    const first = await built.engine.advance(null, null, ctx);
    const withheld = await built.engine.advance(
      kept(first),
      answer('upstream', { provider: CORP.provider }),
      ctx
    );
    expect(withheld).toMatchObject({
      kind: 'refused',
      reason: 'invalid_answer',
    });
    expect(ctx.started).toEqual([]);

    const other = await built.engine.advance(
      kept(first),
      answer('upstream', { provider: PARTNER.provider }),
      ctx
    );
    expect(other).toMatchObject({
      kind: 'upstream',
      provider: PARTNER.provider,
    });
    expect(ctx.started).toEqual([PARTNER]);
    const done = await built.engine.completeUpstream(
      kept(other),
      proof({ provider: PARTNER }),
      ctx
    );
    expect(done).toMatchObject({ kind: 'complete', signIn: { subject: USER } });
  });

  it('offers the step again with provider_unavailable when the provider cannot start, naming it', async () => {
    const built = build();
    const ctx = context(built, {}, { kind: 'unavailable' });
    const first = await built.engine.advance(null, null, ctx);
    const pick = await built.engine.advance(
      kept(first),
      answer('upstream', { provider: 'oidc_corp' }),
      ctx
    );
    expect(pick).toMatchObject({
      kind: 'step',
      offer: {
        current: {
          step: 'upstream',
          error: 'provider_unavailable',
          // The page says which provider (#1081); the list is the same as before.
          params: {
            providers: [CORP, PARTNER],
            error_provider: { provider: CORP.provider, name: CORP.name },
          },
        },
      },
    });
    expect(kept(pick).upstream).toBeUndefined();
    expect(ctx.records).toContainEqual({
      outcome: 'refused',
      step: 'upstream',
      reason: 'provider_unavailable',
    });
  });

  it('starts the routed provider at round 0, a hidden one included, and never later', async () => {
    const built = build();
    const ctx = context(built, { upstreamRoute: HIDDEN });
    const routed = await built.engine.advance(null, null, ctx);
    expect(routed).toMatchObject({
      kind: 'upstream',
      provider: 'oidc_staff',
      // The way back lists only the providers the realm shows.
      offer: {
        current: { step: 'identifier' },
        alternatives: [
          { step: 'upstream', params: { providers: [CORP, PARTNER] } },
        ],
      },
    });
    expect(kept(routed).upstream).toEqual({ provider: 'oidc_staff' });

    const later = await built.engine.advance(kept(routed), null, ctx);
    expect(later).toMatchObject({
      kind: 'step',
      offer: { current: { step: 'identifier' } },
    });
    expect(ctx.started).toEqual([HIDDEN]);
  });
});

describe('the upstream provider’s callback (#639)', () => {
  it('completes an account without a passkey through the provider alone, with no amr', async () => {
    const built = build();
    const ctx = context(built);
    const done = await built.engine.completeUpstream(
      await picked(built, ctx),
      proof(),
      ctx
    );
    expect(done).toMatchObject({
      kind: 'complete',
      signIn: { subject: USER, amr: [] },
    });
    if (done.kind !== 'complete') throw new Error('not complete');
    expect(done.signIn.identifier).toBeUndefined();
    expect(ctx.records).toContainEqual({
      outcome: 'passed',
      step: 'upstream',
      userId: USER,
    });
  });

  it('completes the callback when a bot challenge came due after the pick: the proof is not thrown away (#643)', async () => {
    let due = false;
    const built = build(upstreamAccount(), {
      steps: [
        createCaptchaStep(createProofOfWorkProvider({ difficulty: () => 4 })),
      ],
      hooks: { botChallenge: async () => ({ kind: due ? 'due' : 'not_due' }) },
    });
    const ctx = context(built);
    const transaction = await picked(built, ctx);
    const other = await picked(built, ctx);
    due = true;
    const done = await built.engine.completeUpstream(transaction, proof(), ctx);
    expect(done).toMatchObject({ kind: 'complete', signIn: { subject: USER } });
    // A round that carries no proof meets the challenge as any other.
    expect(await built.engine.advance(other, null, ctx)).toMatchObject({
      kind: 'step',
      offer: { current: { step: 'captcha' } },
    });
  });

  it('asks an account with a passkey for it, MFA off: upstream ranks below a passkey', async () => {
    const account = upstreamAccount({
      others: [{ type: 'passkey', disabled: false }],
    });
    const built = build(account, { steps: [fakePasskey(USER)] });
    const ctx = context(built);
    const next = await built.engine.completeUpstream(
      await picked(built, ctx),
      proof(),
      ctx
    );
    expect(next).toMatchObject({
      kind: 'step',
      offer: { current: { step: 'webauthn_get' }, alternatives: [] },
    });
    expect(kept(next).subject).toBe(USER);
    const done = await built.engine.advance(
      kept(next),
      answer('webauthn_get', { webauthn_response: WEBAUTHN_RESPONSE }),
      ctx
    );
    expect(done).toMatchObject({ kind: 'complete', signIn: { subject: USER } });
  });

  it('asks for the passkey after another provider on a passkey-first sign-in that withholds one (#1080)', async () => {
    const passkeys = createMemoryPasskeys([
      { id: 'credential-1', userId: USER, disabled: false },
    ]);
    const codes = createMemoryRecoveryCodes(() => T0);
    const set = await codes.replace({ realmId: REALM, userId: USER });
    await codes.confirm({ realmId: REALM, userId: USER, setId: set.setId });
    const built = build(
      upstreamAccount({ others: [{ type: 'passkey', disabled: false }] }),
      {
        passkeys,
        recoveryCodes: codes,
      }
    );
    // The sign-in to the account an identity of CORP joins: a fresh one.
    const ctx = context(built, {
      withheldUpstream: CORP.provider,
      freshSignIn: true,
    });

    const first = await built.engine.advance(null, null, ctx);
    if (first.kind !== 'step') throw new Error(`a ${first.kind}, not a step`);
    expect(first.offer.current).toMatchObject({ step: 'webauthn_get' });
    expect(first.offer.alternatives).toContainEqual({
      step: 'upstream',
      params: { providers: [PARTNER] },
    });
    const pick = await built.engine.advance(
      kept(first),
      answer('upstream', { provider: PARTNER.provider }),
      ctx
    );
    expect(pick).toMatchObject({
      kind: 'upstream',
      provider: PARTNER.provider,
    });
    const next = await built.engine.completeUpstream(
      kept(pick),
      proof({ provider: PARTNER }),
      ctx
    );

    if (next.kind !== 'step') throw new Error(`a ${next.kind}, not a step`);
    expect(next.offer.current).toMatchObject({ step: 'webauthn_get' });
    expect(kept(next).subject).toBe(USER);
    const done = await built.engine.advance(
      kept(next),
      answer('webauthn_get', {
        webauthn_response: fakeAssertion(
          'credential-1',
          next.offer.current.params
        ),
      }),
      ctx
    );
    expect(done).toMatchObject({ kind: 'complete', signIn: { subject: USER } });
  });

  it('never completes a passkey account the transport cannot ask for its passkey', async () => {
    const account = upstreamAccount({
      others: [{ type: 'passkey', disabled: true }],
    });
    const built = build(account);
    const ctx = context(built);
    const next = await built.engine.completeUpstream(
      await picked(built, ctx),
      proof(),
      ctx
    );
    expect(next).toMatchObject({
      kind: 'redirect',
      reason: 'step_not_available',
    });
  });

  it('lets a recovery code stand in for the disabled passkey after the provider, and completes (#655)', async () => {
    const clock = manualClock();
    const recoveryCodes = createMemoryRecoveryCodes(clock.now);
    const set = await recoveryCodes.replace({ realmId: REALM, userId: USER });
    await recoveryCodes.confirm({
      realmId: REALM,
      userId: USER,
      setId: set.setId,
    });
    const account = upstreamAccount({
      others: [{ type: 'passkey', disabled: true }],
    });
    const built = build(account, { clock, recoveryCodes });
    const ctx = context(built);
    const next = await built.engine.completeUpstream(
      await picked(built, ctx),
      proof(),
      ctx
    );
    expect(next).toMatchObject({
      kind: 'step',
      offer: { current: { step: 'recovery_code' } },
    });

    // The provider named the account: the code stands in for its passkey, as
    // after any first factor, and binds no new one.
    const done = await built.engine.advance(
      kept(next),
      answer('recovery_code', { recovery_code: set.codes[0] }),
      ctx
    );
    expect(done).toMatchObject({
      kind: 'complete',
      signIn: { subject: USER, amr: [] },
    });
  });

  it('applies the MFA policy as after any first factor', async () => {
    const built = build();
    built.policy.policy = signInPolicy({ mfa: 'required' });
    const ctx = context(built);
    const next = await built.engine.completeUpstream(
      await picked(built, ctx),
      proof(),
      ctx
    );
    // No second factor is bound and none can be set up here: the sign-in cannot complete.
    expect(next.kind).not.toBe('complete');
  });

  it('draws no TOTP secret for an upstream sign-in under an MFA policy (#653)', async () => {
    const clock = manualClock();
    const totp = createMemoryTotp(clock);
    const built = build(upstreamAccount(), {
      clock,
      totp,
      recoveryCodes: createMemoryRecoveryCodes(clock.now),
    });
    built.policy.policy = signInPolicy({ mfa: 'required' });
    const ctx = context(built);
    const next = await built.engine.completeUpstream(
      await picked(built, ctx),
      proof(),
      ctx
    );
    // An authenticator app makes no mfa after the provider, and this engine
    // has no passkeys to set up instead (#1466): the account is sent on, and
    // binds nothing it could not use.
    expect(next).toMatchObject({
      kind: 'redirect',
      reason: 'step_not_available',
    });
    expect(totp.sealed).toEqual([]);
    expect(totp.rows.size).toBe(0);
  });

  // #1343: an imported account may have no password and owe `setup_mfa`.
  it.each([
    [
      'sets up the authenticator app an admin required, named by the address',
      ADDRESS,
      'step',
    ],
    [
      'cannot name the app of an account whose provider has no address',
      undefined,
      'redirect',
    ],
  ] as const)('%s', async (_name, address, kind) => {
    const clock = manualClock();
    const totp = createMemoryTotp(clock);
    const built = build(upstreamAccount({ requiredActions: ['setup_mfa'] }), {
      clock,
      totp,
      recoveryCodes: createMemoryRecoveryCodes(clock.now),
    });
    const ctx = context(built);
    const next = await built.engine.completeUpstream(
      await picked(built, ctx),
      proof({ address }),
      ctx
    );
    expect(next).toMatchObject(
      kind === 'step'
        ? {
            kind,
            offer: { current: { step: 'totp_setup' } },
            personal: { identifier: ADDRESS },
          }
        : { kind, reason: 'step_not_available' }
    );
  });

  it.each([
    ['another provider', proof({ provider: PARTNER })],
    ['a provider outside the step’s list', proof({ provider: HIDDEN })],
  ])('refuses the proof of %s, naming nobody', async (_name, other) => {
    const built = build();
    const ctx = context(built);
    const transaction = await picked(built, ctx);
    const refused = await built.engine.completeUpstream(
      transaction,
      other,
      ctx
    );
    expect(refused).toMatchObject({
      kind: 'refused',
      reason: 'invalid_answer',
    });
    expect(kept(refused).subject).toBeUndefined();
    expect(ctx.records).toContainEqual({
      outcome: 'refused',
      step: 'upstream',
      reason: 'invalid_answer',
    });
  });

  it('refuses a proof no pick sent, or one already taken', async () => {
    const built = build();
    const ctx = context(built);
    expect(
      await built.engine.completeUpstream(null, proof(), ctx)
    ).toMatchObject({
      kind: 'refused',
      reason: 'invalid_answer',
    });
    const first = await built.engine.advance(null, null, ctx);
    expect(
      await built.engine.completeUpstream(kept(first), proof(), ctx)
    ).toMatchObject({
      kind: 'refused',
      reason: 'invalid_answer',
    });
    const done = await built.engine.completeUpstream(
      await picked(built, ctx),
      proof(),
      ctx
    );
    expect(done.kind).toBe('complete');
  });

  it('refuses a disabled account', async () => {
    const built = build();
    const ctx = context(built);
    const refused = await built.engine.completeUpstream(
      await picked(built, ctx),
      proof({ account: { userId: USER, enabled: false, verified: true } }),
      ctx
    );
    expect(refused).toMatchObject({
      kind: 'refused',
      reason: 'invalid_answer',
    });
    expect(ctx.records).toContainEqual({
      outcome: 'refused',
      step: 'upstream',
      reason: 'account_disabled',
    });
  });

  it('verifies the address of an account the provider did not vouch for, inline', async () => {
    const built = build(upstreamAccount({ verified: false }));
    const ctx = context(built);
    const next = await built.engine.completeUpstream(
      await picked(built, ctx),
      proof({ account: { userId: USER, enabled: true, verified: false } }),
      ctx
    );
    expect(next).toMatchObject({
      kind: 'step',
      offer: {
        current: { step: 'email_code', params: { purpose: 'verify_account' } },
      },
      personal: { identifier: ADDRESS },
    });
    expect(built.sender.sent).toMatchObject([{ address: ADDRESS }]);
    const done = await built.engine.advance(
      kept(next),
      answer('email_code', { otp: built.sender.last }),
      ctx
    );
    expect(done).toMatchObject({ kind: 'complete', signIn: { subject: USER } });
    expect(built.addresses.calls).toEqual([
      {
        realmId: REALM,
        userId: USER,
        identifier: ADDRESS,
        upstream: 'oidc_corp',
      },
    ]);
  });

  it('cannot verify an account the provider gave no address for', async () => {
    const built = build(upstreamAccount({ verified: false }));
    const ctx = context(built);
    const next = await built.engine.completeUpstream(
      await picked(built, ctx),
      proof({
        account: { userId: USER, enabled: true, verified: false },
        address: undefined,
      }),
      ctx
    );
    expect(next).toMatchObject({
      kind: 'redirect',
      reason: 'step_not_available',
    });
    expect(built.sender.sent).toEqual([]);
  });
});

describe('the provider a completed sign-in names (#1176)', () => {
  it('names the provider whose proof signed the person in, and adds no amr value', async () => {
    const built = build();
    const ctx = context(built);
    const done = await built.engine.completeUpstream(
      await picked(built, ctx, PARTNER),
      proof({ provider: PARTNER }),
      ctx
    );
    expect(done).toMatchObject({
      kind: 'complete',
      signIn: { subject: USER, amr: [], upstream: 'oidc_partner' },
    });
  });

  it('keeps naming the provider after the passkey the account is asked for, beside its amr', async () => {
    const account = upstreamAccount({
      others: [{ type: 'passkey', disabled: false }],
    });
    const built = build(account, { steps: [fakePasskey(USER)] });
    const ctx = context(built);
    const next = await built.engine.completeUpstream(
      await picked(built, ctx),
      proof(),
      ctx
    );
    const done = await built.engine.advance(
      kept(next),
      answer('webauthn_get', { webauthn_response: WEBAUTHN_RESPONSE }),
      ctx
    );
    expect(done).toMatchObject({
      kind: 'complete',
      signIn: { subject: USER, amr: ['pop', 'mfa'], upstream: 'oidc_corp' },
    });
  });

  it('names none for a sign-in sent to a provider that came back and finished with a password', async () => {
    const password = 'correct horse battery staple';
    const built = build();
    built.directory.accounts.clear();
    built.directory.accounts.set(ADDRESS, passwordAccount(USER, password));
    const ctx = context(built);
    // The request routed the person to the provider, or they picked it, and
    // they came back without its proof: the transaction still names it.
    const sent = await picked(built, ctx);
    expect(sent.upstream).toEqual({ provider: 'oidc_corp' });
    const named = await built.engine.advance(
      sent,
      answer('identifier', { login_hint: ADDRESS }),
      ctx
    );
    expect(named).toMatchObject({
      kind: 'step',
      offer: { current: { step: 'password' } },
    });
    const done = await built.engine.advance(
      kept(named),
      answer('password', { password }),
      ctx
    );
    expect(done).toMatchObject({
      kind: 'complete',
      signIn: { subject: USER, amr: ['pwd'] },
    });
    if (done.kind !== 'complete') throw new Error('not complete');
    expect(done.signIn).not.toHaveProperty('upstream');
  });
});

describe('the passkey an MFA policy asks of an account with only an upstream identity (#1466)', () => {
  /** An engine with passkeys and recovery codes, whose bound passkeys the account then holds. */
  function buildMfa(
    account: FakeAccount = upstreamAccount(),
    options: Parameters<typeof build>[1] = {}
  ) {
    const clock = manualClock();
    const passkeys = createMemoryPasskeys(
      account.others
        .filter((factor) => factor.type === 'passkey')
        .map((factor) => ({
          id: 'credential-old',
          userId: USER,
          disabled: factor.disabled,
        }))
    );
    const recoveryCodes = createMemoryRecoveryCodes(clock.now);
    const totp = createMemoryTotp(clock);
    const built = build(account, {
      clock,
      passkeys,
      recoveryCodes,
      totp,
      ...options,
    });
    built.policy.policy = signInPolicy({ mfa: 'required' });
    passkeys.onBind = () => {
      const held = built.directory.accounts.get(`upstream:${USER}`) ?? account;
      built.directory.accounts.set(`upstream:${USER}`, {
        ...held,
        others: [...held.others, { type: 'passkey', disabled: false }],
      });
    };
    return { built, clock, passkeys, recoveryCodes, totp };
  }

  /** The current step's params of a result that offers `step`; fails the test otherwise. */
  function paramsOf(result: RoundResult, step: StepName): unknown {
    if (result.kind !== 'step') throw new Error(`a ${result.kind}, not a step`);
    expect(result.offer.current.step).toBe(step);
    return result.offer.current.params;
  }

  const create = (params: unknown, id = 'credential-new') =>
    answer('webauthn_create', {
      webauthn_response: fakeRegistration(id, params),
    });
  const assert = (params: unknown, id = 'credential-new') =>
    answer('webauthn_get', { webauthn_response: fakeAssertion(id, params) });

  it.each(['required', 'required_for_admins'] as const)(
    'binds a passkey with no way past it, and completes only once it answers: %s',
    async (mfa) => {
      const { built, passkeys, totp } = buildMfa(
        upstreamAccount({ admin: true })
      );
      built.policy.policy = signInPolicy({ mfa });
      const ctx = context(built);
      const asked = await built.engine.completeUpstream(
        await picked(built, ctx),
        proof(),
        ctx
      );
      const options = paramsOf(asked, 'webauthn_create');
      expect(options).toMatchObject({ optional: false });
      expect(asked).toMatchObject({ offer: { alternatives: [] } });
      // An answer with no response declines nothing.
      expect(
        await built.engine.advance(
          kept(asked),
          answer('webauthn_create', {}),
          ctx
        )
      ).toMatchObject({ kind: 'refused', reason: 'invalid_answer' });

      const bound = await built.engine.advance(
        kept(asked),
        create(options),
        ctx
      );
      // The registration proves no possession: the new passkey is asked for.
      const request = paramsOf(bound, 'webauthn_get');
      expect(bound).toMatchObject({ offer: { alternatives: [] } });
      expect(passkeys.passkeys.get('credential-new')).toMatchObject({
        userId: USER,
      });
      expect(passkeys.bindings).toEqual([
        { id: 'credential-new', isNew: false },
      ]);
      // A round with no answer asks again, and binds nothing more.
      const again = await built.engine.advance(kept(bound), null, ctx);
      paramsOf(again, 'webauthn_get');

      const codes = await built.engine.advance(
        kept(again),
        assert(request),
        ctx
      );
      // The account's first set of recovery codes comes with its first factor.
      paramsOf(codes, 'recovery_codes');
      const done = await built.engine.advance(
        kept(codes),
        answer('recovery_codes', { acknowledged: true }),
        ctx
      );
      expect(done).toMatchObject({
        kind: 'complete',
        signIn: { subject: USER, amr: ['pop', 'mfa'], upstream: 'oidc_corp' },
      });
      expect(totp.sealed).toEqual([]);
      expect(built.sender.sent).toEqual([]);
    }
  );

  it('asks nothing of an account the policy requires no second factor of', async () => {
    const { built } = buildMfa();
    built.policy.policy = signInPolicy({ mfa: 'required_for_admins' });
    const ctx = context(built);
    const done = await built.engine.completeUpstream(
      await picked(built, ctx),
      proof(),
      ctx
    );
    expect(done).toMatchObject({ kind: 'complete', signIn: { amr: [] } });
  });

  it('asks the next sign-in for the passkey a person who left had bound', async () => {
    const { built } = buildMfa();
    const ctx = context(built);
    const asked = await built.engine.completeUpstream(
      await picked(built, ctx),
      proof(),
      ctx
    );
    await built.engine.advance(
      kept(asked),
      create(paramsOf(asked, 'webauthn_create')),
      ctx
    );
    const next = await built.engine.completeUpstream(
      await picked(built, ctx),
      proof(),
      ctx
    );
    paramsOf(next, 'webauthn_get');
  });

  it.each([
    [
      'the realm allows no passkey',
      { methods: ['password', 'upstream'] as const },
      {},
    ],
    [
      'the transport cannot ask for the new passkey',
      {},
      {
        serves: [
          'identifier',
          'upstream',
          'webauthn_create',
          'recovery_codes',
        ] as const,
      },
    ],
    [
      'the transport cannot show the recovery codes',
      {},
      {
        serves: [
          'identifier',
          'upstream',
          'webauthn_create',
          'webauthn_get',
        ] as const,
      },
    ],
  ])('starts no registration where %s', async (_name, policy, overrides) => {
    const { built, passkeys, totp } = buildMfa();
    built.policy.policy = signInPolicy({ mfa: 'required', ...policy });
    const ctx = context(built, overrides);
    const next = await built.engine.completeUpstream(
      await picked(built, ctx),
      proof(),
      ctx
    );
    expect(next).toMatchObject({
      kind: 'redirect',
      reason: 'step_not_available',
    });
    expect(passkeys.calls).not.toContain('startRegistration');
    expect(totp.sealed).toEqual([]);
  });

  it('verifies an unverified address first, and binds only then', async () => {
    const { built, passkeys } = buildMfa(upstreamAccount({ verified: false }));
    const ctx = context(built);
    const next = await built.engine.completeUpstream(
      await picked(built, ctx),
      proof({ account: { userId: USER, enabled: true, verified: false } }),
      ctx
    );
    expect(next).toMatchObject({
      kind: 'step',
      offer: { current: { step: 'email_code' } },
    });
    expect(passkeys.calls).not.toContain('startRegistration');
    const asked = await built.engine.advance(
      kept(next),
      answer('email_code', { otp: built.sender.last }),
      ctx
    );
    paramsOf(asked, 'webauthn_create');
  });

  it('binds none to an account nobody verified while the gate is off', async () => {
    const { built, passkeys } = buildMfa(upstreamAccount({ verified: false }), {
      requireVerifiedAccount: false,
    });
    const ctx = context(built);
    const next = await built.engine.completeUpstream(
      await picked(built, ctx),
      proof({ account: { userId: USER, enabled: true, verified: false } }),
      ctx
    );
    expect(next).toMatchObject({
      kind: 'redirect',
      reason: 'step_not_available',
    });
    expect(passkeys.calls).not.toContain('startRegistration');
  });

  it('ends the sign-in when the provider’s proof is too old to bind one', async () => {
    const { built, clock, passkeys } = buildMfa();
    const ctx = context(built);
    const asked = await built.engine.completeUpstream(
      await picked(built, ctx),
      proof(),
      ctx
    );
    const options = paramsOf(asked, 'webauthn_create');
    await clock.sleep(5 * 60_000 + 1);
    const late = await built.engine.advance(kept(asked), create(options), ctx);
    expect(late).toMatchObject({
      kind: 'refused',
      reason: 'transaction_ended',
    });
    expect(passkeys.bindings).toEqual([]);
  });

  it.each([
    ['a disabled passkey', { others: [{ type: 'passkey', disabled: true }] }],
    [
      'a disabled authenticator app',
      { others: [{ type: 'totp', disabled: true }] },
    ],
    [
      // The rules that read settled factors alone pass it by (#1064).
      'a disabled authenticator app that is still new',
      {
        password: { hash: null, disabled: false },
        others: [{ type: 'totp', disabled: true, newUntil: T0 + 86_400_000 }],
      },
    ],
  ] satisfies [string, Partial<FakeAccount>][])(
    'sets up none in place of %s',
    async (_name, held) => {
      const { built, passkeys } = buildMfa(upstreamAccount(held));
      built.policy.policy = signInPolicy({
        mfa: 'required',
        methods: ['passkey', 'upstream'],
      });
      const ctx = context(built);
      const next = await built.engine.completeUpstream(
        await picked(built, ctx),
        proof(),
        ctx
      );
      expect(next).toMatchObject({
        kind: 'redirect',
        reason: 'step_not_available',
      });
      expect(passkeys.calls).not.toContain('startRegistration');
    }
  );

  it('binds a new passkey once a recovery code stood in for the lost one, and takes no second code for it', async () => {
    const { built, passkeys, recoveryCodes } = buildMfa(
      upstreamAccount({ others: [{ type: 'passkey', disabled: false }] })
    );
    const set = await recoveryCodes.replace({ realmId: REALM, userId: USER });
    await recoveryCodes.confirm({
      realmId: REALM,
      userId: USER,
      setId: set.setId,
    });
    const ctx = context(built);
    const owed = await built.engine.completeUpstream(
      await picked(built, ctx),
      proof(),
      ctx
    );
    paramsOf(owed, 'webauthn_get');
    const asked = await built.engine.advance(
      kept(owed),
      answer('recovery_code', { recovery_code: set.codes[0] }),
      ctx
    );
    const bound = await built.engine.advance(
      kept(asked),
      create(paramsOf(asked, 'webauthn_create')),
      ctx
    );
    const request = paramsOf(bound, 'webauthn_get');
    expect(bound).toMatchObject({ offer: { alternatives: [] } });
    // The lost one signs in no more, here or anywhere.
    expect(passkeys.passkeys.get('credential-old')).toMatchObject({
      disabled: true,
    });
    expect(passkeys.passkeys.get('credential-new')).toMatchObject({
      disabled: false,
    });
    const done = await built.engine.advance(kept(bound), assert(request), ctx);
    expect(done).toMatchObject({
      kind: 'complete',
      signIn: { amr: ['pop', 'mfa'] },
    });
  });

  it('asks an account that holds an authenticator app for it first, then for a passkey', async () => {
    const { built, totp } = buildMfa(
      upstreamAccount({ others: [{ type: 'totp', disabled: false }] })
    );
    const secret = totp.enrol(USER, { realmId: REALM });
    const ctx = context(built);
    const owed = await built.engine.completeUpstream(
      await picked(built, ctx),
      proof(),
      ctx
    );
    paramsOf(owed, 'totp');
    const asked = await built.engine.advance(
      kept(owed),
      answer('totp', { otp: totp.codeFor(secret) }),
      ctx
    );
    paramsOf(asked, 'webauthn_create');
  });
});

describe('the passkey an account with no factor of its own asks for (#844)', () => {
  it('is bound after the provider alone, with no mailbox asked for: such an account has no password', async () => {
    const passkeys = createMemoryPasskeys([]);
    const codes = createMemoryRecoveryCodes(() => T0);
    // The account's first set is saved, so the binding owes no new one.
    const set = await codes.replace({ realmId: REALM, userId: USER });
    await codes.confirm({ realmId: REALM, userId: USER, setId: set.setId });
    const built = build(upstreamAccount(), { passkeys, recoveryCodes: codes });
    const ctx = context(built, { enrol: 'passkey' });

    // A provider that gave no address: nothing could prove a mailbox.
    const offered = await built.engine.completeUpstream(
      await picked(built, ctx),
      proof({ address: undefined, fresh: true }),
      ctx
    );
    if (offered.kind !== 'step')
      throw new Error(`a ${offered.kind}, not a step`);
    expect(offered.offer.current).toMatchObject({ step: 'webauthn_create' });
    const done = await built.engine.advance(
      kept(offered),
      answer('webauthn_create', {
        webauthn_response: fakeRegistration(
          'credential-new',
          offered.offer.current.params
        ),
      }),
      ctx
    );

    expect(done).toMatchObject({ kind: 'complete', signIn: { subject: USER } });
    expect(passkeys.passkeys.get('credential-new')).toMatchObject({
      userId: USER,
    });
    expect(built.sender.sent).toEqual([]);
  });
});

describe('a sign-in that must be a new one', () => {
  it('is refused for a provider’s proof alone that shows none, and nothing is bound', async () => {
    const passkeys = createMemoryPasskeys([]);
    const built = build(upstreamAccount(), { passkeys });
    for (const extra of [{ newSignIn: true }, { enrol: 'passkey' as const }]) {
      const ctx = context(built, extra);
      const refused = await built.engine.completeUpstream(
        await picked(built, ctx),
        proof(),
        ctx
      );
      expect(refused).toMatchObject({
        kind: 'refused',
        reason: 'request_refused',
        code: SIGN_IN_NOT_FRESH,
      });
    }
    expect(passkeys.passkeys.size).toBe(0);
  });

  it('completes for a proof that shows one, which is not silent', async () => {
    const built = build(upstreamAccount());
    const ctx = context(built, { newSignIn: true });
    const done = await built.engine.completeUpstream(
      await picked(built, ctx),
      proof({ fresh: true }),
      ctx
    );
    if (done.kind !== 'complete') throw new Error(`a ${done.kind}`);
    expect(done.signIn).not.toHaveProperty('silent');
  });

  it('completes for a proof that shows none beside a factor of the account', async () => {
    const totp = createMemoryTotp(manualClock());
    const built = build(
      upstreamAccount({ others: [{ type: 'totp', disabled: false }] }),
      { totp }
    );
    const secret = totp.enrol(USER, { realmId: REALM });
    const ctx = context(built, { newSignIn: true });
    const owed = await built.engine.completeUpstream(
      await picked(built, ctx),
      proof(),
      ctx
    );
    const done = await built.engine.advance(
      kept(owed),
      answer('totp', { otp: totp.codeFor(secret) }),
      ctx
    );
    if (done.kind !== 'complete') throw new Error(`a ${done.kind}`);
    expect(done.signIn).not.toHaveProperty('silent');
  });

  it('completes for a proof that shows none beside a recovery code, which is spent once', async () => {
    const clock = manualClock();
    const recoveryCodes = createMemoryRecoveryCodes(clock.now);
    const set = await recoveryCodes.replace({ realmId: REALM, userId: USER });
    await recoveryCodes.confirm({
      realmId: REALM,
      userId: USER,
      setId: set.setId,
    });
    const account = upstreamAccount({
      others: [{ type: 'passkey', disabled: true }],
    });
    const built = build(account, { clock, recoveryCodes });
    const ctx = context(built, { newSignIn: true });
    const owed = await built.engine.completeUpstream(
      await picked(built, ctx),
      proof(),
      ctx
    );
    const done = await built.engine.advance(
      kept(owed),
      answer('recovery_code', { recovery_code: set.codes[0] }),
      ctx
    );
    if (done.kind !== 'complete') throw new Error(`a ${done.kind}`);
    expect(done.signIn).not.toHaveProperty('silent');
  });

  it('is not asked of an ordinary sign-in, which says that it is silent', async () => {
    const built = build(upstreamAccount());
    const ctx = context(built);
    const done = await built.engine.completeUpstream(
      await picked(built, ctx),
      proof(),
      ctx
    );
    expect(done).toMatchObject({ kind: 'complete', signIn: { silent: true } });
  });
});
