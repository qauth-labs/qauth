import { describe, expect, it } from 'vitest';

import { signInPolicy } from '../testing/fakes';
import { effectiveSignInPolicy } from './effective-policy';
import { MFA_MODES, type MfaMode } from './ports';

/** The stricter of the realm's and the client's sign-in policy (#1511). */

describe('effectiveSignInPolicy', () => {
  it('is the realm’s own when the client sets nothing', () => {
    const policy = signInPolicy({
      methods: ['passkey'],
      mfa: 'required',
      passkeyFirst: false,
    });
    expect(effectiveSignInPolicy(policy)).toEqual(policy.realm);
  });

  it('takes the stricter value of each member from either side', () => {
    expect(
      effectiveSignInPolicy(
        signInPolicy(
          {
            methods: ['password', 'passkey', 'upstream'],
            mfa: 'optional',
            passkeyFirst: false,
            stepUp: { freshSignInSeconds: 300 },
          },
          {
            methods: ['passkey', 'upstream'],
            mfa: 'required',
            passkeyFirst: true,
            stepUp: { freshSignInSeconds: 60 },
          }
        )
      )
    ).toEqual({
      methods: ['passkey', 'upstream'],
      mfa: 'required',
      passkeyFirst: true,
      stepUp: { freshSignInSeconds: 60 },
    });
  });

  it('never loosens: a value the realm tightened past changes nothing', () => {
    const realm = {
      methods: ['passkey'] as const,
      mfa: 'required' as const,
      passkeyFirst: true,
      stepUp: { freshSignInSeconds: 60 },
    };
    expect(
      effectiveSignInPolicy(
        signInPolicy(realm, {
          methods: ['password', 'passkey', 'wallet'],
          mfa: 'off',
          passkeyFirst: false,
          stepUp: { freshSignInSeconds: 3600 },
        })
      )
    ).toEqual(realm);
  });

  it('allows no method when the realm has turned off every one the client allows', () => {
    expect(
      effectiveSignInPolicy(
        signInPolicy({ methods: ['password'] }, { methods: ['passkey'] })
      ).methods
    ).toEqual([]);
  });

  it('ranks every pair of MFA modes, whichever side sets the stricter', () => {
    const order: MfaMode[] = [
      'off',
      'optional',
      'required_for_admins',
      'required',
    ];
    expect([...order].sort()).toEqual([...MFA_MODES].sort());
    for (const [i, realm] of order.entries()) {
      for (const [j, client] of order.entries()) {
        expect(
          effectiveSignInPolicy(signInPolicy({ mfa: realm }, client)).mfa,
          `${realm} and ${client}`
        ).toBe(order[Math.max(i, j)]);
      }
    }
  });
});
