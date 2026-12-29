import { STEP_URNS, type StepName } from '@qauth-labs/server-step-grammar';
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
  passwordAccount,
  recordingAudit,
  signInPolicy,
} from '../testing/fakes';
import {
  createMemoryPasskeys,
  fakeAssertion,
} from '../testing/memory-passkeys';
import { createMemoryRecoveryCodes } from '../testing/memory-recovery-codes';
import { createSignInEngine, type SignInEngineDependencies } from './engine';
import type {
  RoundAnswer,
  RoundContext,
  RoundResult,
  WalletProof,
} from './round';
import { readSignInTransaction, type SignInTransaction } from './transaction';

/**
 * A sign-in a wallet's credential proved (#620): outside the factors' ranking
 * (ADR-017 Decision 4), and held to the MFA policy and to what an admin
 * required of the account as any other sign-in.
 */

const REALM = '0199fa20-0000-7000-8000-00000000aaaa';
const CLIENT = 'web-app';
const USER = '0199fa20-5e1a-7000-8000-000000000001';
const ADDRESS = 'alice@example.com';
const T0 = 1_800_000_000_000;
const PROOF: WalletProof = {
  userId: USER,
  verifierProfile: 'oid4vp-1.0-base',
  assuranceLevel: 'substantial',
};

function build(
  account: FakeAccount,
  policy = signInPolicy(),
  options: Partial<SignInEngineDependencies> = {}
) {
  let now = T0;
  const directory = new FakeDirectory(new Map([[ADDRESS, account]]));
  const reader = new FakePolicy(policy);
  const engine = createSignInEngine({
    accounts: directory,
    passwords: new FakePasswords(),
    policy: reader,
    identifierDigest: fakeIdentifierDigest,
    requireVerifiedAccount: true,
    emailCodes: {
      digest: fakeEmailCodeDigest,
      addresses: new FakeAddresses(directory),
    },
    clock: {
      now: () => now,
      sleep: async (ms) => {
        now += ms;
      },
    },
    ...options,
  });
  const { sink, records } = recordingAudit();
  const context: RoundContext = {
    realm: { id: REALM },
    client: { id: CLIENT },
    audit: sink,
    sendCode: new FakeCodeSender().send,
  };
  return { engine, reader, context, records };
}

const held = (result: RoundResult): SignInTransaction => {
  if (!('transaction' in result) || result.transaction === null) {
    throw new Error(`a ${result.kind} that keeps no transaction`);
  }
  return result.transaction;
};
const stepOf = (result: RoundResult): string =>
  result.kind === 'step' ? result.offer.current.step : result.kind;
const answer = (
  step: StepName,
  fields: Record<string, unknown>
): RoundAnswer => ({
  step: STEP_URNS[step],
  fields,
  encoding: 'json',
});
const passkeyAccount = (): FakeAccount => ({
  ...passwordAccount(USER, 'correct horse'),
  others: [{ type: 'passkey', disabled: false }],
});

describe('a sign-in a wallet proved', () => {
  it('completes at once while no second factor is asked for, whatever the account holds', async () => {
    const built = build(passkeyAccount(), signInPolicy(), {
      passkeys: createMemoryPasskeys([
        { id: 'c1', userId: USER, disabled: false },
      ]),
    });
    const done = await built.engine.completeWallet(PROOF, built.context);
    expect(done).toMatchObject({
      kind: 'complete',
      signIn: {
        subject: USER,
        amr: [],
        wallet: {
          verifierProfile: 'oid4vp-1.0-base',
          assuranceLevel: 'substantial',
        },
      },
    });
  });

  it.each([
    ['its passkey', 'webauthn_get', passkeyAccount()],
    [
      'its password when it holds nothing stronger',
      'password',
      passwordAccount(USER, 'x'),
    ],
  ])(
    'asks for %s where the sign-in must prove the strongest factor',
    async (_label, step, held) => {
      const built = build(held, signInPolicy(), {
        passkeys: createMemoryPasskeys([
          { id: 'c1', userId: USER, disabled: false },
        ]),
      });
      const context: RoundContext = {
        ...built.context,
        freshSignIn: true,
        strongestFactor: true,
      };
      expect(stepOf(await built.engine.completeWallet(PROOF, context))).toBe(
        step
      );
    }
  );

  it('completes once the strongest factor is proved', async () => {
    const built = build(passkeyAccount(), signInPolicy(), {
      passkeys: createMemoryPasskeys([
        { id: 'c1', userId: USER, disabled: false },
      ]),
    });
    const context: RoundContext = { ...built.context, strongestFactor: true };
    const next = await built.engine.completeWallet(PROOF, context);
    if (next.kind !== 'step') throw new Error(`a ${next.kind}, not a step`);
    const done = await built.engine.advance(
      held(next),
      answer('webauthn_get', {
        webauthn_response: fakeAssertion('c1', next.offer.current.params),
      }),
      context
    );
    expect(done).toMatchObject({ kind: 'complete', signIn: { subject: USER } });
  });

  it('asks again for the settled passkey after a new one, however often, and names no new one', async () => {
    const passkeys = createMemoryPasskeys([
      { id: 'settled', userId: USER, disabled: false },
      { id: 'new', userId: USER, disabled: false },
    ]);
    passkeys.namesCredentials = true;
    const account: FakeAccount = {
      ...passwordAccount(USER, 'correct horse'),
      others: [
        { type: 'passkey', disabled: false, credentialId: 'settled' },
        {
          type: 'passkey',
          disabled: false,
          credentialId: 'new',
          newUntil: T0 + 86_400_000,
        },
      ],
    };
    const built = build(account, signInPolicy(), { passkeys });
    const context: RoundContext = { ...built.context, strongestFactor: true };
    const use = (id: string, at: RoundResult) => {
      if (at.kind !== 'step') throw new Error(`a ${at.kind}, not a step`);
      return built.engine.advance(
        held(at),
        answer('webauthn_get', {
          webauthn_response: fakeAssertion(id, at.offer.current.params),
        }),
        context
      );
    };
    let next = await built.engine.completeWallet(PROOF, context);
    for (let tries = 0; tries < 2; tries += 1) {
      next = await use('new', next);
      expect(stepOf(next)).toBe('webauthn_get');
    }
    const done = await use('settled', next);
    expect(done).toMatchObject({ kind: 'complete', signIn: { subject: USER } });
    expect(done).not.toHaveProperty('signIn.newCredentials');
  });

  it('is a sign-in whatever flow and hint the request began with', async () => {
    const built = build(passwordAccount(USER, 'correct horse'));
    const done = await built.engine.completeWallet(PROOF, {
      ...built.context,
      flow: 'register',
      switchFlows: true,
      loginHint: 'somebody-else@example.com',
    });
    expect(done).toMatchObject({ kind: 'complete', signIn: { subject: USER } });
  });

  it('asks for the passkey where the realm requires a second factor', async () => {
    const codes = createMemoryRecoveryCodes(() => T0);
    const set = await codes.replace({ realmId: REALM, userId: USER });
    await codes.confirm({ realmId: REALM, userId: USER, setId: set.setId });
    const built = build(passkeyAccount(), signInPolicy({ mfa: 'required' }), {
      passkeys: createMemoryPasskeys([
        { id: 'c1', userId: USER, disabled: false },
      ]),
      recoveryCodes: codes,
    });
    const next = await built.engine.completeWallet(PROOF, built.context);
    if (next.kind !== 'step') throw new Error(`a ${next.kind}, not a step`);
    expect(next.offer.current.step).toBe('webauthn_get');
    // A password beside the wallet is no second factor, so it is not offered.
    expect(next.offer.alternatives.map((step) => step.step)).not.toContain(
      'password'
    );
    // What the transport stores is read back whole.
    const stored = readSignInTransaction(
      JSON.parse(JSON.stringify(held(next)))
    );
    expect(stored).toEqual(held(next));
    const done = await built.engine.advance(
      stored,
      answer('webauthn_get', {
        webauthn_response: fakeAssertion('c1', next.offer.current.params),
      }),
      built.context
    );
    expect(done).toMatchObject({
      kind: 'complete',
      signIn: { subject: USER, wallet: { assuranceLevel: 'substantial' } },
    });
  });

  it('asks a password-only account for its password before any set-up', async () => {
    const built = build(
      passwordAccount(USER, 'correct horse'),
      signInPolicy({ mfa: 'required' })
    );
    expect(
      stepOf(await built.engine.completeWallet(PROOF, built.context))
    ).toBe('password');
  });

  it('asks an admin, and nobody else, under required_for_admins of the realm or the client', async () => {
    for (const policy of [
      signInPolicy({ mfa: 'required_for_admins' }),
      signInPolicy({}, 'required_for_admins'),
    ]) {
      const admin = build(
        { ...passwordAccount(USER, 'correct horse'), admin: true },
        policy
      );
      expect(
        stepOf(await admin.engine.completeWallet(PROOF, admin.context))
      ).toBe('password');
      const person = build(passwordAccount(USER, 'correct horse'), policy);
      expect(
        stepOf(await person.engine.completeWallet(PROOF, person.context))
      ).toBe('complete');
    }
  });

  // A sign-out that commits while the account is read is not seen by the read.
  it('counts the sign-in from before the account is read (#748)', async () => {
    let now = T0;
    const directory = new FakeDirectory(
      new Map([[ADDRESS, passwordAccount(USER, 'correct horse')]])
    );
    const read = directory.findByUserId.bind(directory);
    directory.findByUserId = async (realmId, userId) => {
      now += 5_000;
      return read(realmId, userId);
    };
    const { engine, context } = build(
      passwordAccount(USER, 'correct horse'),
      signInPolicy(),
      {
        accounts: directory,
        clock: { now: () => now, sleep: async () => undefined },
      }
    );
    const done = await engine.completeWallet(PROOF, context);
    expect(done).toMatchObject({ kind: 'complete', signIn: { authTime: T0 } });
  });

  it('proves a factor the account holds before a set-up an admin required', async () => {
    for (const action of ['setup_mfa', 'setup_passkey'] as const) {
      const built = build({
        ...passwordAccount(USER, 'correct horse'),
        requiredActions: [action],
      });
      const next = await built.engine.completeWallet(PROOF, built.context);
      expect(stepOf(next)).toBe('password');
    }
  });

  it('refuses a disabled account, and a wallet the realm or the client does not take', async () => {
    const disabled = build({
      ...passwordAccount(USER, 'correct horse'),
      enabled: false,
    });
    expect(
      await disabled.engine.completeWallet(PROOF, disabled.context)
    ).toMatchObject({
      kind: 'refused',
      reason: 'transaction_ended',
      cause: 'account_disabled',
    });
    const off = build(
      passwordAccount(USER, 'correct horse'),
      signInPolicy({ methods: ['password'] })
    );
    expect(await off.engine.completeWallet(PROOF, off.context)).toMatchObject({
      kind: 'refused',
      cause: 'method_not_allowed',
    });
  });

  it('ends a sign-in under way once the realm takes no wallet', async () => {
    const built = build(
      passwordAccount(USER, 'correct horse'),
      signInPolicy({ mfa: 'required' })
    );
    const next = await built.engine.completeWallet(PROOF, built.context);
    built.reader.policy = signInPolicy({
      mfa: 'required',
      methods: ['password'],
    });
    expect(
      await built.engine.advance(held(next), null, built.context)
    ).toMatchObject({
      kind: 'refused',
      cause: 'method_not_allowed',
    });
  });

  it('reads back no wallet beside a flow, a provider or an unproved account', () => {
    const base = {
      v: 1,
      realmId: REALM,
      clientId: CLIENT,
      createdAt: T0,
      verified: [],
      subject: USER,
      authTime: T0,
      wallet: { verifierProfile: 'oid4vp-1.0-base' },
    };
    expect(readSignInTransaction(base)).toMatchObject({ wallet: base.wallet });
    expect(readSignInTransaction({ ...base, flow: 'reset' })).toBeNull();
    expect(
      readSignInTransaction({ ...base, upstream: { provider: 'oidc_corp' } })
    ).toBeNull();
    expect(
      readSignInTransaction({
        ...base,
        subject: undefined,
        authTime: undefined,
      })
    ).toBeNull();
  });
});
