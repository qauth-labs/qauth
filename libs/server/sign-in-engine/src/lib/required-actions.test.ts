import { FIPA_STEP_NAMES } from '@qauth-labs/server-step-grammar';
import { describe, expect, it } from 'vitest';

import { fakeRegistration } from '../testing/memory-passkeys';
import {
  answer,
  build,
  context,
  firstCode,
  HOSTED,
  kept,
  owed,
  paramsOf,
  REALM,
  signIn,
  stepOf,
  USER,
} from '../testing/required-action-account';
import { totpCode, totpStep } from './totp';

/**
 * The required actions an admin asks for (#700; ADR-020 §3, ADR-017 step 8):
 * `setup_mfa` and `setup_passkey` are asked for after every factor the
 * sign-in needs, before the optional passkey offer, as the TOTP set-up and a
 * passkey registration with no skip; one the account has met is cleared and
 * asks nothing; and the sign-in never completes while one is owed.
 */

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
    expect(built.totp.rows.get(`${REALM}:${USER}`)).toMatchObject({
      disabled: false,
    });
    expect(built.required.cleared).toEqual([
      { realmId: REALM, userId: USER, action: 'setup_mfa' },
    ]);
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
      answer('totp', {
        otp: totpCode(built.secret, totpStep(built.clock.now())),
      }),
      ctx
    );
    expect(done).toMatchObject({
      kind: 'complete',
      signIn: { subject: USER, amr: ['pwd', 'otp', 'mfa'] },
    });
    expect(built.required.cleared).toEqual([
      { realmId: REALM, userId: USER, action: 'setup_mfa' },
    ]);
  });

  it('redirects where the transport cannot serve the set-up, and never completes', async () => {
    const built = await build(['setup_mfa']);
    const ctx = context(built, { serves: FIPA_STEP_NAMES });

    const result = await signIn(built, ctx);

    expect(result).toEqual({
      kind: 'redirect',
      reason: 'step_not_available',
      transaction: null,
    });
    expect(built.totp.rows.size).toBe(0);
    expect(built.required.cleared).toEqual([]);
    expect(owed(built)).toEqual(['setup_mfa']);
  });

  it('redirects in an engine built without TOTP', async () => {
    const built = await build(['setup_mfa'], { deps: { totp: undefined } });
    const result = await signIn(built, context(built));
    expect(result).toEqual({
      kind: 'redirect',
      reason: 'step_not_available',
      transaction: null,
    });
  });

  it('completes once met in an engine built without the port to clear it, which leaves it listed', async () => {
    const built = await build(['setup_mfa'], {
      totp: true,
      deps: { requiredActions: undefined },
    });
    const ctx = context(built);
    const offered = await signIn(built, ctx);
    if (built.secret === null) throw new Error('no TOTP');
    const done = await built.engine.advance(
      kept(offered),
      answer('totp', {
        otp: totpCode(built.secret, totpStep(built.clock.now())),
      }),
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
    const empty = await built.engine.advance(
      kept(offered),
      answer('webauthn_create', {}),
      ctx
    );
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
    expect(built.passkeys.passkeys.get('credential-new')).toMatchObject({
      userId: USER,
    });
    expect(built.required.cleared).toEqual([
      { realmId: REALM, userId: USER, action: 'setup_passkey' },
    ]);
    expect(stepOf(bound)).toBe('recovery_codes');
    const done = await built.engine.advance(
      kept(bound),
      answer('recovery_codes', { acknowledged: true }),
      ctx
    );
    expect(done).toMatchObject({
      kind: 'complete',
      signIn: { subject: USER, amr: ['pwd'] },
    });
  });

  it('is asked of an account with a TOTP only after its TOTP step', async () => {
    const built = await build(['setup_passkey'], { totp: true });
    const ctx = context(built);

    const offered = await signIn(built, ctx);
    expect(stepOf(offered)).toBe('totp');

    if (built.secret === null) throw new Error('no TOTP');
    const next = await built.engine.advance(
      kept(offered),
      answer('totp', {
        otp: totpCode(built.secret, totpStep(built.clock.now())),
      }),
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
    expect(result).toEqual({
      kind: 'redirect',
      reason: 'step_not_available',
      transaction: null,
    });
    expect(owed(built)).toEqual(['setup_passkey']);
  });

  it('redirects in an engine built without passkeys', async () => {
    const built = await build(['setup_passkey'], {
      deps: { passkeys: undefined },
    });
    const result = await signIn(built, context(built));
    expect(result).toEqual({
      kind: 'redirect',
      reason: 'step_not_available',
      transaction: null,
    });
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
    expect(built.required.cleared.map((entry) => entry.action)).toEqual([
      'setup_mfa',
    ]);
  });
});
