import { PASSWORD_NORMALIZATION_NFC } from '@qauth-labs/shared-validation';
import { describe, expect, it, vi } from 'vitest';

import { checkNewPassword, readPasswordMinLength } from './new-password';
import type {
  BreachedPasswordCheck,
  NewPasswordCheck,
  PasswordUpdates,
} from './ports';

const REALM = '0193b8d2-6f1e-7c3a-9a41-2d5e8f0b7c61';
const INPUT = {
  realmId: REALM,
  identifier: 'ada@example.com',
  password: 'correct horse',
};

/** A policy port that answers `result`. */
function policy(result: unknown): Pick<PasswordUpdates, 'check'> {
  return {
    check: vi.fn<PasswordUpdates['check']>(
      async () => result as NewPasswordCheck
    ),
  };
}

const ACCEPTED = {
  kind: 'accepted',
  password: 'correct horse',
  normalization: PASSWORD_NORMALIZATION_NFC,
};

/** A breach list that answers `verdict`. */
function breachList(verdict: unknown): BreachedPasswordCheck {
  return {
    check: vi.fn(async () => verdict),
  } as unknown as BreachedPasswordCheck;
}

describe('checkNewPassword', () => {
  it('accepts a password the policy accepts and the breach list does not hold', async () => {
    const verdict = await checkNewPassword(
      {
        updates: policy(ACCEPTED),
        breachCheck: breachList({ kind: 'not_listed' }),
      },
      INPUT
    );
    expect(verdict).toEqual(ACCEPTED);
  });

  it('passes the policy the address as a context word', async () => {
    const updates = policy(ACCEPTED);
    await checkNewPassword({ updates, breachCheck: undefined }, INPUT);
    expect(updates.check).toHaveBeenCalledWith(INPUT);
  });

  it('refuses with the policy’s reasons, and never asks the breach list', async () => {
    const breachCheck = breachList({ kind: 'listed' });
    const verdict = await checkNewPassword(
      {
        updates: policy({
          kind: 'rejected',
          reasons: ['too_short', 'too_weak'],
        }),
        breachCheck,
      },
      INPUT
    );
    expect(verdict).toEqual({
      kind: 'rejected',
      reasons: ['too_short', 'too_weak'],
      cause: 'password_rejected',
    });
    expect(breachCheck.check).not.toHaveBeenCalled();
  });

  it('refuses a listed password as blocklisted', async () => {
    const verdict = await checkNewPassword(
      {
        updates: policy(ACCEPTED),
        breachCheck: breachList({ kind: 'listed' }),
      },
      INPUT
    );
    expect(verdict).toEqual({
      kind: 'rejected',
      reasons: ['blocklisted'],
      cause: 'password_breached',
    });
  });

  it('accepts when the breach list fails, and says why', async () => {
    const failing = {
      check: vi.fn(async () => {
        throw new Error('down');
      }),
    } as unknown as BreachedPasswordCheck;
    const verdict = await checkNewPassword(
      { updates: policy(ACCEPTED), breachCheck: failing },
      INPUT
    );
    expect(verdict).toEqual({ ...ACCEPTED, breachCheckFailed: 'unavailable' });
  });

  it.each([
    ['no verdict', undefined],
    ['an unknown kind', { kind: 'maybe' }],
    ['a password not in NFC', { ...ACCEPTED, normalization: 'none' }],
    ['no reasons', { kind: 'rejected', reasons: [] }],
    ['an unknown reason', { kind: 'rejected', reasons: ['too_short', 'nope'] }],
    [
      'a repeated reason',
      { kind: 'rejected', reasons: ['too_short', 'too_short'] },
    ],
  ])('throws on a policy port that answers %s', async (_, result) => {
    await expect(
      checkNewPassword(
        { updates: policy(result), breachCheck: undefined },
        INPUT
      )
    ).rejects.toThrow(/password policy/);
  });

  it('runs the policy check through the caller’s guard', async () => {
    const guard = vi.fn(async (check: () => Promise<NewPasswordCheck>) =>
      check()
    );
    await checkNewPassword(
      { updates: policy(ACCEPTED), breachCheck: undefined },
      INPUT,
      guard
    );
    expect(guard).toHaveBeenCalledTimes(1);
  });
});

describe('readPasswordMinLength', () => {
  it('reads the realm’s minimum', async () => {
    await expect(
      readPasswordMinLength({ minLength: async () => 15 }, REALM)
    ).resolves.toBe(15);
  });

  it.each([7, 257, 12.5, Number.NaN])('throws on %s', async (value) => {
    await expect(
      readPasswordMinLength({ minLength: async () => value }, REALM)
    ).rejects.toThrow(/minimum password length/);
  });
});
