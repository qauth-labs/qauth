import {
  FIPA_STEP_NAMES,
  STEP_NAMES,
  STEP_URNS,
  type StepName,
  type StepOffer,
} from '@qauth-labs/server-step-grammar';
import { describe, expect, it, vi } from 'vitest';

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
  FakeRegistrations,
  FakeRequiredActions,
  FakeResets,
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
import {
  createSignInEngine,
  REGISTRATION_NOT_ALLOWED,
  RESET_NOT_ALLOWED,
  type SignInEngineDependencies,
} from './engine';
import {
  type ClientSignInPolicy,
  type RealmSignInPolicy,
  SIGN_IN_METHODS,
  type SignInMethod,
  type UpstreamProviderEntry,
} from './ports';
import type { RoundAnswer, RoundContext, RoundResult } from './round';
import type { SignInTransaction } from './transaction';

/**
 * The realm's allowed methods and passkey-first (#1504; ADR-020 §2 B,
 * ADR-017 Decision 4): what a method the realm turned off changes on every
 * round, and what it never says about an account.
 */

const REALM = '0199fa20-0000-7000-8000-00000000aaaa';
const CLIENT = 'web-client';
const USER = '0199fa20-5e1a-7000-8000-000000000001';
const PASSWORD = 'a quiet violet tram crosses nine rivers';
const KNOWN = 'alice@example.com';
const UNKNOWN = 'nobody@example.com';
const PASSKEY = 'credential-alice';
const T0 = 1_800_000_000_000;
const CORP: UpstreamProviderEntry = {
  provider: 'oidc_corp',
  name: 'Example Corp',
};

/** The hosted pages' steps but the bot challenge. */
const HOSTED: readonly StepName[] = STEP_NAMES.filter(
  (step) => step !== 'captcha'
);
const FIPA: readonly StepName[] = FIPA_STEP_NAMES;

/** The method each step belongs to, as the realm's list names it. */
const METHODS_OF: Readonly<Partial<Record<StepName, SignInMethod>>> = {
  password: 'password',
  password_reset: 'password',
  webauthn_get: 'passkey',
  webauthn_create: 'passkey',
  upstream: 'upstream',
};

/** Every set of methods a realm can allow: the fifteen that name at least one. */
const COMBINATIONS: readonly (readonly SignInMethod[])[] = Array.from(
  { length: 2 ** SIGN_IN_METHODS.length - 1 },
  (_, index) =>
    SIGN_IN_METHODS.filter((_method, bit) => ((index + 1) & (1 << bit)) !== 0)
);

function build(
  account: FakeAccount = passwordAccount(USER, PASSWORD),
  options: Partial<SignInEngineDependencies> = {}
) {
  let now = T0;
  const clock = {
    now: () => now,
    sleep: async (ms: number) => {
      now += ms;
    },
  };
  const directory = new FakeDirectory(new Map([[KNOWN, account]]));
  const passwords = new FakePasswords();
  const policy = new FakePolicy();
  const holds = account.others.some((factor) => factor.type === 'passkey');
  const passkeys = createMemoryPasskeys(
    holds ? [{ id: PASSKEY, userId: USER, disabled: false }] : []
  );
  const codes = createMemoryRecoveryCodes(clock.now);
  const totp = createMemoryTotp(clock);
  const registrations = new FakeRegistrations(directory);
  registrations.passkeys = passkeys;
  const resets = new FakeResets(directory);
  const updates = new FakePasswordUpdates(directory);
  const actions = new FakeRequiredActions(directory);
  const offered = vi.fn(async () => [CORP]);
  const engine = createSignInEngine({
    accounts: directory,
    passwords,
    policy,
    identifierDigest: fakeIdentifierDigest,
    requireVerifiedAccount: true,
    emailCodes: {
      digest: fakeEmailCodeDigest,
      addresses: new FakeAddresses(directory),
    },
    passwordUpdates: updates,
    breachCheck: new FakeBreachList(),
    registrations,
    resets,
    recoveryCodes: codes,
    passkeys,
    totp,
    requiredActions: actions,
    upstream: { offered },
    clock,
    ...options,
  });
  return {
    engine,
    directory,
    passwords,
    policy,
    passkeys,
    codes,
    totp,
    registrations,
    resets,
    updates,
    actions,
    offered,
    sender: new FakeCodeSender(),
  };
}
type Built = ReturnType<typeof build>;

/** Set the realm's sign-in policy, as an admin's save would between two rounds. */
function realm(built: Built, members: Partial<RealmSignInPolicy>): void {
  built.policy.policy = signInPolicy(members);
}

type Ctx = RoundContext & {
  readonly records: ReturnType<typeof recordingAudit>['records'];
};

/** A round of the hosted pages, which can send the browser to a provider. */
function hosted(built: Built, overrides: Partial<RoundContext> = {}): Ctx {
  const audit = recordingAudit();
  return {
    realm: { id: REALM },
    client: { id: CLIENT },
    audit: audit.sink,
    records: audit.records,
    sendCode: built.sender.send,
    serves: HOSTED,
    startUpstream: async () => ({
      kind: 'started',
      redirectTo: 'https://idp.example.com/authorize?state=s',
    }),
    ...overrides,
  };
}

/** A round of the authorization challenge endpoint: no provider, and no recovery step. */
function fipa(built: Built, overrides: Partial<RoundContext> = {}): Ctx {
  return {
    ...hosted(built),
    startUpstream: undefined,
    serves: FIPA,
    ...overrides,
  };
}

const answer = (
  step: StepName,
  fields: Record<string, unknown>
): RoundAnswer => ({
  step: STEP_URNS[step],
  fields,
});
const passwordAnswer = (password: string, identifier?: string) =>
  answer('password', {
    password,
    ...(identifier === undefined ? {} : { login_hint: identifier }),
  });

function kept(result: RoundResult): SignInTransaction {
  if (result.transaction === null)
    throw new Error(`${result.kind} kept no transaction`);
  return result.transaction;
}

function offerOf(result: RoundResult): StepOffer {
  if (result.kind !== 'step') throw new Error(`a ${result.kind}, not a step`);
  return result.offer;
}

/** The steps a result offers, the current one first; none for any other result. */
function stepsOf(result: RoundResult): StepName[] {
  if (result.kind !== 'step') return [];
  return [result.offer.current, ...result.offer.alternatives].map(
    (entry) => entry.step
  );
}

function paramsOf(result: RoundResult, step: StepName): unknown {
  const offer = offerOf(result);
  const found = [offer.current, ...offer.alternatives].find(
    (entry) => entry.step === step
  );
  if (found === undefined) throw new Error(`${step} was not offered`);
  return found.params;
}

const assertion = (result: RoundResult) =>
  answer('webauthn_get', {
    webauthn_response: fakeAssertion(PASSKEY, paramsOf(result, 'webauthn_get')),
  });

/** What the browser could tell two results apart by: all of it but fresh randomness and the address it sent. */
function visible(result: RoundResult): string {
  return JSON.stringify({ ...result, transaction: null })
    .replaceAll(/"challenge":"[A-Za-z0-9_-]+"/g, '"challenge":"…"')
    .replaceAll(KNOWN, '<address>')
    .replaceAll(UNKNOWN, '<address>');
}

describe('a policy the engine cannot read whole', () => {
  it.each([
    ['no methods', { methods: [] }],
    ['a method it does not know', { methods: ['password', 'sms'] }],
    ['methods that are no list', { methods: 'password' }],
    ['a passkey-first that is no boolean', { passkeyFirst: 'yes' }],
    ['no step-up window', { stepUp: undefined }],
    [
      'a step-up window that is no number of seconds',
      { stepUp: { freshSignInSeconds: 1.5 } },
    ],
  ])(
    'refuses the round for %s, with no credential checked',
    async (_, members) => {
      const built = build();
      realm(built, members as unknown as Partial<RealmSignInPolicy>);
      const result = await built.engine.advance(
        null,
        passwordAnswer(PASSWORD, KNOWN),
        hosted(built)
      );
      expect(result).toMatchObject({ kind: 'refused', reason: 'unavailable' });
      expect(built.passwords.verifications).toBe(0);
    }
  );
});

describe('a client’s own policy the engine cannot read whole (#1511)', () => {
  it.each([
    ['no methods', { methods: [] }],
    ['a method it does not know', { methods: ['sms'] }],
    ['an MFA mode it does not know', { mfa: 'always' }],
    ['a member left out', { passkeyFirst: undefined }],
    [
      'a step-up window that is no number of seconds',
      { stepUp: { freshSignInSeconds: '60' } },
    ],
  ])(
    'refuses the round for %s, with no credential checked',
    async (_, members) => {
      const built = build();
      built.policy.policy = signInPolicy(
        {},
        members as unknown as Partial<ClientSignInPolicy>
      );
      const result = await built.engine.advance(
        null,
        passwordAnswer(PASSWORD, KNOWN),
        hosted(built)
      );
      expect(result).toMatchObject({ kind: 'refused', reason: 'unavailable' });
      expect(built.passwords.verifications).toBe(0);
    }
  );
});

describe('a client stricter than its realm (#1511)', () => {
  it('offers only the methods both allow, and refuses the rest unverified', async () => {
    const built = build();
    built.policy.policy = signInPolicy(
      {},
      { methods: ['passkey', 'upstream'] }
    );
    const ctx = hosted(built);
    const first = await built.engine.advance(null, null, ctx);
    expect(stepsOf(first)).toEqual([
      'webauthn_get',
      'upstream',
      'recovery_code',
    ]);

    const refused = await built.engine.advance(
      kept(first),
      passwordAnswer(PASSWORD, KNOWN),
      hosted(built)
    );
    expect(stepsOf(refused)).not.toContain('password');
    expect(built.passwords.verifications).toBe(0);
  });

  it('does not bring back a method the realm turned off', async () => {
    const built = build();
    built.policy.policy = signInPolicy(
      { methods: ['password'] },
      { methods: ['passkey'] }
    );
    const first = await built.engine.advance(null, null, hosted(built));
    expect(stepsOf(first)).not.toContain('webauthn_get');
    expect(stepsOf(first)).not.toContain('password');
    // The challenge endpoint has nothing to offer: it sends the person to the pages.
    expect(await built.engine.advance(null, null, fipa(built))).toMatchObject({
      kind: 'redirect',
      reason: 'step_not_available',
    });
  });

  it('starts at a passkey where the client asks for one first and the realm does not', async () => {
    const built = build();
    built.policy.policy = signInPolicy(
      { passkeyFirst: false },
      { passkeyFirst: true }
    );
    expect(
      offerOf(await built.engine.advance(null, null, hosted(built))).current
        .step
    ).toBe('webauthn_get');
  });

  it('is read on every round: a password proved before the client turned it off signs no one in', async () => {
    const built = build(
      passwordAccount(USER, PASSWORD, {
        others: [{ type: 'passkey', disabled: false }],
      })
    );
    const ctx = hosted(built, { loginHint: KNOWN });
    const first = await built.engine.advance(null, null, ctx);
    const proved = await built.engine.advance(
      kept(first),
      passwordAnswer(PASSWORD),
      ctx
    );
    expect(offerOf(proved).current.step).toBe('webauthn_get');

    built.policy.policy = signInPolicy({}, { methods: ['passkey'] });
    const ended = await built.engine.advance(
      kept(proved),
      assertion(proved),
      ctx
    );
    expect(ended.kind).toBe('refused');
    expect(ended.transaction).toBeNull();
    expect(ctx.records.at(-1)).toMatchObject({ reason: 'method_not_allowed' });
  });
});

describe('the first step, under every combination of methods', () => {
  const cases = COMBINATIONS.flatMap((methods) =>
    [true, false].map((passkeyFirst) => ({
      name: `${methods.join('+')}, passkey-first ${passkeyFirst ? 'on' : 'off'}`,
      methods,
      passkeyFirst,
    }))
  );

  it('covers the fifteen sets with passkey-first on and off', () => {
    expect(cases).toHaveLength(30);
  });

  it.each(cases)(
    'offers only what the realm allows, and the same to every address: $name',
    async ({ methods, passkeyFirst }) => {
      // The known account holds a password and a passkey: whatever the realm
      // turned off, the account has it.
      const account = passwordAccount(USER, PASSWORD, {
        others: [{ type: 'passkey', disabled: false }],
      });
      for (const transport of [hosted, fipa]) {
        for (const overrides of [{}, { loginHint: true }] as const) {
          const seen: string[][] = [];
          for (const address of [KNOWN, UNKNOWN]) {
            const built = build(account);
            realm(built, { methods, passkeyFirst });
            const ctx = transport(
              built,
              'loginHint' in overrides ? { loginHint: address } : {}
            );
            const first = await built.engine.advance(null, null, ctx);
            // Nothing of an account decides it: none was read.
            expect(built.directory.reads).toEqual([]);

            const offered = stepsOf(first);
            for (const step of offered) {
              const method = METHODS_OF[step];
              if (method !== undefined) expect(methods, step).toContain(method);
            }
            const answers = [visible(first)];
            if (first.kind === 'step') {
              // The address, then a wrong password: still the same answers.
              const named = await built.engine.advance(
                kept(first),
                answer('identifier', { login_hint: address }),
                ctx
              );
              answers.push(visible(named));
              if (named.kind === 'step') {
                const wrong = await built.engine.advance(
                  kept(named),
                  passwordAnswer('not the password at all, no'),
                  ctx
                );
                answers.push(visible(wrong));
              }
            }
            seen.push(answers);
          }
          expect(seen[0]).toEqual(seen[1]);
        }
      }
    }
  );
});

describe('passkey-first, as the realm sets it', () => {
  it('starts at a passkey by default, with the password and the address beside it', async () => {
    const built = build();
    const first = await built.engine.advance(null, null, hosted(built));
    expect(stepsOf(first)).toEqual([
      'webauthn_get',
      'password',
      'identifier',
      'upstream',
      'recovery_code',
    ]);
  });

  it('starts at the address when it is off, with the passkey beside it for an account with none', async () => {
    const built = build();
    realm(built, { passkeyFirst: false });
    const first = await built.engine.advance(null, null, hosted(built));
    expect(stepsOf(first)).toEqual([
      'identifier',
      'webauthn_get',
      'upstream',
      'recovery_code',
    ]);
    expect(
      stepsOf(await built.engine.advance(null, null, fipa(built)))
    ).toEqual(['identifier', 'webauthn_get']);
    // The address leads to the password, as ever.
    const named = await built.engine.advance(
      kept(first),
      answer('identifier', { login_hint: KNOWN }),
      hosted(built)
    );
    expect(offerOf(named).current.step).toBe('password');
  });

  it('keeps the address and the password one step away after a passkey picked there was refused', async () => {
    const built = build();
    realm(built, { passkeyFirst: false });
    const ctx = hosted(built);
    const first = await built.engine.advance(null, null, ctx);
    // The account holds no passkey: its assertion is refused like any other.
    const refused = await built.engine.advance(
      kept(first),
      assertion(first),
      ctx
    );
    expect(offerOf(refused).current).toMatchObject({
      step: 'webauthn_get',
      error: 'invalid_credentials',
    });
    // The passkey-first offer, which the pages draw with the address form.
    expect(stepsOf(refused)).toEqual([
      'webauthn_get',
      'password',
      'identifier',
      'upstream',
      'recovery_code',
    ]);
    const named = await built.engine.advance(
      kept(refused),
      answer('identifier', { login_hint: KNOWN }),
      ctx
    );
    expect(offerOf(named).current.step).toBe('password');
    // A round with no answer starts at the address again.
    expect(
      offerOf(await built.engine.advance(kept(refused), null, ctx)).current.step
    ).toBe('identifier');
  });

  it('is read on every round: a transaction that began before the change starts again at the address', async () => {
    const built = build();
    const ctx = hosted(built);
    const first = await built.engine.advance(null, null, ctx);
    expect(offerOf(first).current.step).toBe('webauthn_get');
    realm(built, { passkeyFirst: false });
    expect(
      offerOf(await built.engine.advance(kept(first), null, ctx)).current.step
    ).toBe('identifier');
  });

  it('asks for no address where only a passkey could follow it', async () => {
    const built = build();
    realm(built, { methods: ['passkey'] });
    expect(
      stepsOf(await built.engine.advance(null, null, hosted(built)))
    ).toEqual(['webauthn_get', 'recovery_code']);
  });
});

describe('a realm that allows no password', () => {
  it.each([
    ['the hosted pages', hosted],
    ['the challenge endpoint', fipa],
  ] as const)(
    'refuses a correct one sent unasked, unverified and audited: %s',
    async (_, at) => {
      const built = build();
      realm(built, { methods: ['passkey', 'upstream', 'wallet'] });
      const ctx = at(built);
      const result = await built.engine.advance(
        null,
        passwordAnswer(PASSWORD, KNOWN),
        ctx
      );
      expect(result.kind).toBe('step');
      expect(stepsOf(result)).not.toContain('password');
      expect(built.passwords.verifications).toBe(0);
      expect(built.directory.reads).toEqual([]);
      expect(ctx.records).toEqual([
        expect.objectContaining({
          outcome: 'refused',
          step: 'password',
          reason: 'method_not_allowed',
        }),
      ]);
    }
  );

  it('refuses a correct one on the round after it was turned off', async () => {
    const built = build();
    const ctx = hosted(built, { loginHint: KNOWN });
    const first = await built.engine.advance(null, null, ctx);
    expect(offerOf(first).current.step).toBe('password');

    realm(built, { methods: ['passkey', 'upstream', 'wallet'] });
    const refused = await built.engine.advance(
      kept(first),
      passwordAnswer(PASSWORD),
      ctx
    );
    expect(refused.kind).toBe('step');
    expect(stepsOf(refused)).not.toContain('password');
    expect(stepsOf(refused)).not.toContain('password_reset');
    expect(built.passwords.verifications).toBe(0);
    expect(ctx.records.at(-1)).toMatchObject({
      outcome: 'refused',
      reason: 'method_not_allowed',
    });
  });

  it('ends a transaction that proved it before it was turned off, whatever it still owes', async () => {
    const built = build(
      passwordAccount(USER, PASSWORD, {
        others: [{ type: 'totp', disabled: false }],
      })
    );
    const secret = built.totp.enrol(USER);
    realm(built, { mfa: 'required' });
    const ctx = hosted(built, { loginHint: KNOWN });
    const first = await built.engine.advance(null, null, ctx);
    const second = await built.engine.advance(
      kept(first),
      passwordAnswer(PASSWORD),
      ctx
    );
    expect(offerOf(second).current.step).toBe('totp');

    realm(built, { mfa: 'required', methods: ['passkey'] });
    const ended = await built.engine.advance(
      kept(second),
      answer('totp', { otp: built.totp.codeFor(secret) }),
      ctx
    );
    expect(ended).toMatchObject({
      kind: 'refused',
      reason: 'transaction_ended',
      transaction: null,
    });
    expect(ctx.records.at(-1)).toMatchObject({
      outcome: 'ended',
      step: 'password',
      reason: 'method_not_allowed',
    });
  });

  it('asks nobody for a new password, and keeps the action for the day it is allowed again', async () => {
    const account = passwordAccount(USER, PASSWORD, {
      others: [{ type: 'passkey', disabled: false }],
      requiredActions: ['update_password'],
    });
    const built = build(account);
    realm(built, { methods: ['passkey'] });
    const ctx = hosted(built);
    const first = await built.engine.advance(null, null, ctx);
    const next = await built.engine.advance(kept(first), assertion(first), ctx);
    expect(offerOf(next).current.step).toBe('recovery_codes');
    const done = await built.engine.advance(
      kept(next),
      answer('recovery_codes', { acknowledged: true }),
      ctx
    );
    expect(done).toMatchObject({ kind: 'complete', signIn: { subject: USER } });
    expect(built.actions.cleared).toEqual([]);
    expect(built.directory.accounts.get(KNOWN)?.requiredActions).toEqual([
      'update_password',
    ]);
  });

  it('starts and finishes no reset, mailing nothing', async () => {
    const built = build();
    const ctx = hosted(built, { flow: 'reset', loginHint: KNOWN });
    const code = await built.engine.advance(null, null, ctx);
    expect(offerOf(code).current.step).toBe('email_code');
    const mailed = built.sender.sent.length;

    realm(built, { methods: ['passkey'] });
    expect(await built.engine.advance(null, null, ctx)).toMatchObject({
      kind: 'refused',
      reason: 'request_refused',
      code: RESET_NOT_ALLOWED,
    });
    // One already under way ends: its code proves nothing any more.
    expect(
      await built.engine.advance(
        kept(code),
        answer('email_code', { otp: built.sender.last }),
        ctx
      )
    ).toMatchObject({
      kind: 'refused',
      reason: 'transaction_ended',
      transaction: null,
    });
    expect(built.sender.sent).toHaveLength(mailed);
    expect(built.resets.resets).toEqual([]);
  });
});

describe('a realm that allows no passkey', () => {
  const both = () =>
    passwordAccount(USER, PASSWORD, {
      others: [{ type: 'passkey', disabled: false }],
    });

  it('refuses an assertion offered before it was turned off', async () => {
    const built = build(both());
    const ctx = hosted(built);
    const first = await built.engine.advance(null, null, ctx);
    realm(built, { methods: ['password'] });
    const refused = await built.engine.advance(
      kept(first),
      assertion(first),
      ctx
    );
    expect(stepsOf(refused)).toEqual(['identifier']);
    expect(ctx.records.at(-1)).toMatchObject({
      outcome: 'refused',
      step: 'webauthn_get',
      reason: 'method_not_allowed',
    });
  });

  it('still counts the passkey an account holds: its password alone never signs in', async () => {
    const built = build(both());
    realm(built, { methods: ['password'] });
    const page = hosted(built, { loginHint: KNOWN });
    const first = await built.engine.advance(null, null, page);
    expect(stepsOf(first)).not.toContain('webauthn_get');
    const next = await built.engine.advance(
      kept(first),
      passwordAnswer(PASSWORD),
      page
    );
    expect(next.kind).not.toBe('complete');
    expect(stepsOf(next)).not.toContain('webauthn_get');
    // The challenge endpoint serves no recovery code: it hands over to the pages.
    const app = fipa(built);
    const direct = await built.engine.advance(
      null,
      passwordAnswer(PASSWORD, KNOWN),
      app
    );
    expect(direct.kind).toBe('redirect');
  });

  it('offers none to set up after a password sign-in, asked for or not, and keeps the action', async () => {
    for (const requiredActions of [[], ['setup_passkey']] as const) {
      const built = build(passwordAccount(USER, PASSWORD, { requiredActions }));
      realm(built, { methods: ['password'] });
      const ctx = hosted(built, { loginHint: KNOWN });
      const first = await built.engine.advance(null, null, ctx);
      const done = await built.engine.advance(
        kept(first),
        passwordAnswer(PASSWORD),
        ctx
      );
      expect(done).toMatchObject({
        kind: 'complete',
        signIn: { subject: USER },
      });
      expect(built.passkeys.calls).toEqual([]);
      expect(built.directory.accounts.get(KNOWN)?.requiredActions).toEqual(
        requiredActions
      );
    }
  });
});

describe('a realm that allows no upstream sign-in', () => {
  it('lists no provider, starts none the request routes to, and reads none', async () => {
    const built = build();
    realm(built, { methods: ['password', 'passkey', 'wallet'] });
    const first = await built.engine.advance(null, null, hosted(built));
    expect(stepsOf(first)).not.toContain('upstream');
    const startUpstream = vi.fn(
      async () => ({ kind: 'started', redirectTo: 'x' }) as const
    );
    const routed = await built.engine.advance(
      null,
      null,
      hosted(built, { startUpstream, upstreamRoute: CORP })
    );
    expect(routed.kind).toBe('step');
    expect(startUpstream).not.toHaveBeenCalled();
    expect(built.offered).not.toHaveBeenCalled();
  });

  it('refuses the proof of a provider the person was at when it was turned off', async () => {
    const built = build();
    const ctx = hosted(built);
    const first = await built.engine.advance(null, null, ctx);
    const picked = await built.engine.advance(
      kept(first),
      answer('upstream', { provider: CORP.provider }),
      ctx
    );
    expect(picked.kind).toBe('upstream');
    realm(built, { methods: ['password', 'passkey'] });
    const back = await built.engine.completeUpstream(
      kept(picked),
      {
        provider: CORP,
        account: { userId: USER, enabled: true, verified: true },
      },
      ctx
    );
    expect(back.kind).toBe('refused');
    expect(ctx.records.at(-1)).toMatchObject({
      outcome: 'refused',
      step: 'upstream',
      reason: 'method_not_allowed',
    });
  });
});

describe('a registration, under the methods the realm allows', () => {
  const start = (built: Built, overrides: Partial<RoundContext> = {}) =>
    built.engine.advance(
      null,
      null,
      hosted(built, { flow: 'register', ...overrides })
    );

  it('asks for an address alone while it allows no passkey', async () => {
    const built = build();
    realm(built, { methods: ['password'] });
    expect(stepsOf(await start(built))).toEqual(['identifier']);
  });

  it('asks for a passkey alone while it allows no password, and takes no address', async () => {
    const built = build();
    realm(built, { methods: ['passkey'] });
    const ctx = hosted(built, { flow: 'register', loginHint: UNKNOWN });
    const first = await built.engine.advance(null, null, ctx);
    expect(stepsOf(first)).toEqual(['webauthn_create']);
    const addressed = await built.engine.advance(
      kept(first),
      answer('identifier', { login_hint: UNKNOWN }),
      ctx
    );
    expect(stepsOf(addressed)).toEqual(['webauthn_create']);
    expect(kept(addressed).identifier).toBeUndefined();
    expect(built.sender.sent).toEqual([]);

    const created = await built.engine.advance(
      kept(addressed),
      answer('webauthn_create', {
        webauthn_response: fakeRegistration(
          'credential-new',
          paramsOf(addressed, 'webauthn_create')
        ),
      }),
      ctx
    );
    expect(offerOf(created).current.step).toBe('recovery_codes');
    expect(built.registrations.createdWithPasskey).toHaveLength(1);
    expect(built.registrations.created).toEqual([]);
  });

  it('is closed while it allows neither, or a passkey the transport cannot register', async () => {
    const built = build();
    realm(built, { methods: ['upstream', 'wallet'] });
    expect(await start(built)).toMatchObject({
      kind: 'refused',
      reason: 'request_refused',
      code: REGISTRATION_NOT_ALLOWED,
    });
    realm(built, { methods: ['passkey'] });
    expect(
      await built.engine.advance(
        null,
        null,
        fipa(built, { flow: 'register', loginHint: UNKNOWN })
      )
    ).toMatchObject({ kind: 'refused', code: REGISTRATION_NOT_ALLOWED });
    expect(built.registrations.created).toEqual([]);
  });

  it('ends one that holds an address once the password is turned off', async () => {
    const built = build();
    const ctx = hosted(built, { flow: 'register', loginHint: UNKNOWN });
    const first = await built.engine.advance(null, null, ctx);
    expect(kept(first).identifier).toBe(UNKNOWN);
    realm(built, { methods: ['passkey'] });
    const ended = await built.engine.advance(
      kept(first),
      answer('email_code', { otp: '00000000' }),
      ctx
    );
    expect(ended).toMatchObject({
      kind: 'refused',
      reason: 'transaction_ended',
      transaction: null,
    });
    expect(built.registrations.created).toEqual([]);
  });
});
