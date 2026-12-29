import { describe, expect, it } from 'vitest';

import { FRESH_SIGN_IN_SECONDS, freshSignInOwed } from './passkeys';

/** The recent sign-in the console asks of a passkey's rename (#686, ACC-02). */
describe('the sign-in a rename needs', () => {
  const now = 1_800_000_000;

  it('is met by a sign-in of the last five minutes with the account’s strongest factor', () => {
    expect(
      freshSignInOwed({ authTime: now - 10, amr: ['pwd'] }, 'pwd', now)
    ).toBeUndefined();
    expect(
      freshSignInOwed(
        { authTime: now - FRESH_SIGN_IN_SECONDS, amr: ['pop', 'pwd'] },
        'pop',
        now
      )
    ).toBeUndefined();
    // A clock a little ahead of the console's.
    expect(
      freshSignInOwed({ authTime: now + 30, amr: ['otp'] }, 'otp', now)
    ).toBeUndefined();
  });

  it('asks for a sign-in that recent when the session’s is older, undated or dated ahead', () => {
    expect(
      freshSignInOwed(
        { authTime: now - FRESH_SIGN_IN_SECONDS - 1, amr: ['pwd'] },
        'pwd',
        now
      )
    ).toBe(FRESH_SIGN_IN_SECONDS);
    expect(freshSignInOwed({ amr: ['pwd'] }, 'pwd', now)).toBe(
      FRESH_SIGN_IN_SECONDS
    );
    expect(
      freshSignInOwed({ authTime: now + 120, amr: ['pwd'] }, 'pwd', now)
    ).toBe(FRESH_SIGN_IN_SECONDS);
  });

  it('asks for a sign-in now when the session’s did not use the strongest factor', () => {
    expect(
      freshSignInOwed({ authTime: now - 10, amr: ['pwd'] }, 'pop', now)
    ).toBe(0);
    expect(freshSignInOwed({ authTime: now - 10 }, 'pwd', now)).toBe(0);
  });
});
