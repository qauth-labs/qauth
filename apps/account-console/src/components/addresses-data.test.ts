import { describe, expect, it } from 'vitest';

import {
  addressChangeStartedOf,
  addressCodeOf,
  addressConfirmInputOf,
  addressesOf,
  addressStartInputOf,
  addressUseOf,
  changeBlocked,
  emailAddressOf,
  signInAddressChanged,
} from './addresses-data';

const PASSWORD = {
  signInAddress: 'person@example.com',
  contactAddress: 'person@example.com',
  signInAddressChange: 'allowed',
} as const;

describe('what the address page reads (#690)', () => {
  it('reads the addresses as the account contract states them, nothing else', () => {
    expect(addressesOf({ ...PASSWORD, extra: 1 })).toEqual(PASSWORD);
    expect(
      addressesOf({
        signInAddress: null,
        contactAddress: null,
        signInAddressChange: 'blocked',
      })
    ).toEqual({
      signInAddress: null,
      contactAddress: null,
      signInAddressChange: 'blocked',
    });
    for (const bad of [
      { ...PASSWORD, signInAddressChange: 'maybe' },
      { ...PASSWORD, signInAddress: undefined },
      { ...PASSWORD, contactAddress: '<b>@example.com' },
      { ...PASSWORD, signInAddress: 'no-at-sign' },
      { ...PASSWORD, signInAddress: `${'a'.repeat(250)}@example.com` },
      null,
      [],
    ]) {
      expect(addressesOf(bad), JSON.stringify(bad)).toBeUndefined();
    }
  });

  it('changes the sign-in address of an account that has one, else the contact address', () => {
    expect(addressUseOf(PASSWORD)).toBe('sign_in');
    expect(
      addressUseOf({
        signInAddress: null,
        contactAddress: null,
        signInAddressChange: 'allowed',
      })
    ).toBe('contact');
    expect(changeBlocked({ ...PASSWORD, signInAddressChange: 'blocked' })).toBe(
      true
    );
    // A contact address is never blocked.
    expect(
      changeBlocked({
        signInAddress: null,
        contactAddress: null,
        signInAddressChange: 'blocked',
      })
    ).toBe(false);
  });

  it('reads a started change, and the confirmation that ends the console’s own refresh token', () => {
    const started = {
      use: 'sign_in',
      address: 'new@example.com',
      expiresAt: '2026-12-21T09:40:00Z',
    };
    expect(addressChangeStartedOf({ ...started, code: '12345678' })).toEqual(
      started
    );
    expect(addressChangeStartedOf({ ...started, use: 'both' })).toBeUndefined();
    expect(
      addressChangeStartedOf({ ...started, expiresAt: 'soon' })
    ).toBeUndefined();
    expect(signInAddressChanged(PASSWORD)).toBe(true);
    expect(
      signInAddressChanged({
        signInAddress: null,
        contactAddress: 'new@example.com',
        signInAddressChange: 'allowed',
      })
    ).toBe(false);
    expect(signInAddressChanged(undefined)).toBe(false);
  });
});

describe('what the address page sends (#690)', () => {
  it('takes a typed address with its surrounding spaces out, and refuses what is none', () => {
    expect(emailAddressOf('  new@example.com ')).toBe('new@example.com');
    for (const bad of [
      '',
      'new',
      'new@',
      '@example.com',
      'a b@example.com',
      'a@b@c',
      7,
    ]) {
      expect(emailAddressOf(bad), String(bad)).toBeUndefined();
    }
  });

  it('takes the start’s input as the new address alone', () => {
    expect(addressStartInputOf({ address: 'new@example.com' })).toEqual({
      address: 'new@example.com',
    });
    for (const bad of [
      { address: ' new@example.com' },
      { address: 'new@example.com', use: 'sign_in' },
      { address: 7 },
      {},
      'new@example.com',
    ]) {
      expect(addressStartInputOf(bad), JSON.stringify(bad)).toBeUndefined();
    }
  });

  it('takes a typed code with its spaces and dashes out, as eight digits', () => {
    expect(addressCodeOf(' 4071 8263 ')).toBe('40718263');
    expect(addressCodeOf('4071-8263')).toBe('40718263');
    for (const bad of ['4071826', '407182634', '4071826a', 40718263]) {
      expect(addressCodeOf(bad), String(bad)).toBeUndefined();
    }
    expect(addressConfirmInputOf({ code: '40718263' })).toEqual({
      code: '40718263',
    });
    for (const bad of [
      { code: '4071 8263' },
      { code: '40718263', address: 'a@b' },
      {},
    ]) {
      expect(addressConfirmInputOf(bad), JSON.stringify(bad)).toBeUndefined();
    }
  });
});
