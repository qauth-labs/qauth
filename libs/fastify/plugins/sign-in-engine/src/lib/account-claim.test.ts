import { describe, expect, it } from 'vitest';

import {
  accountClaimed,
  accountUnclaimed,
  addressesProved,
} from './account-claim';

const password = (verified: boolean, isPrimary = true) => ({
  providerType: 'password',
  credentialData: { password_hash: 'h', email_verified: verified },
  isPrimary,
});
const upstream = (verified: boolean) => ({
  providerType: 'oidc:acme',
  credentialData: {
    kind: 'upstream',
    iss: 'https://idp.acme.example',
    verified,
  },
  isPrimary: false,
});
const passkey = {
  providerType: 'webauthn',
  credentialData: {},
  isPrimary: false,
};
const wallet = { providerType: 'wallet', credentialData: {}, isPrimary: true };

describe('the claim of an account (#641; ADR-017 Decision 8)', () => {
  it('reads an address proved when every password and upstream credential proves it', () => {
    expect(addressesProved([password(true), upstream(true), passkey])).toBe(
      true
    );
    expect(addressesProved([password(false), passkey])).toBe(false);
    expect(addressesProved([password(true), upstream(false)])).toBe(false);
    expect(addressesProved([passkey])).toBe(true);
    // A password whose data is not one proves nothing.
    expect(
      addressesProved([{ providerType: 'password', credentialData: {} }])
    ).toBe(false);
  });

  it('claims an account an operator verified, whatever its credentials say (#1052)', () => {
    expect(accountClaimed({ operatorVerifiedAt: 1 }, [password(false)])).toBe(
      true
    );
    expect(
      accountClaimed({ operatorVerifiedAt: null }, [password(false)])
    ).toBe(false);
    expect(accountClaimed({}, [password(true)])).toBe(true);
  });

  it('reads unclaimed only an unverified account its password created', () => {
    expect(accountUnclaimed({}, [password(false)])).toBe(true);
    expect(accountUnclaimed({}, [password(false), passkey])).toBe(true);
    // Proved, or verified by an operator.
    expect(accountUnclaimed({}, [password(true)])).toBe(false);
    expect(accountUnclaimed({ operatorVerifiedAt: 1 }, [password(false)])).toBe(
      false
    );
    // An admin changed the address its owner had proved: claimed, and unverified.
    expect(accountUnclaimed({ claimedAt: 1 }, [password(false)])).toBe(false);
    expect(accountClaimed({ claimedAt: 1 }, [password(false)])).toBe(false);
    // An admin made it, or a wallet created it: a later password is not its primary.
    expect(accountUnclaimed({}, [password(false, false)])).toBe(false);
    expect(accountUnclaimed({}, [wallet, password(false, false)])).toBe(false);
    // No password at all.
    expect(accountUnclaimed({}, [passkey])).toBe(false);
    expect(accountUnclaimed({}, [upstream(false)])).toBe(false);
  });
});
