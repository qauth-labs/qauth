import { describe, expect, it } from 'vitest';

import {
  linkAccountInputOf,
  LINKED_SIGN_INS_PREVIEWS,
  linkedAccountOf,
  linkedSignInsOf,
  linkedSince,
  linkedWalletOf,
  linkStartOf,
  removeLinkInputOf,
} from './linked-sign-ins-data';
import { ACCOUNT_PREVIEWS, type SignInMethods, signInMethodsOf } from './sign-in-methods-data';

/** What the linked sign-ins page reads of the account API, and what it sends (#1507). */

const ACCOUNT = {
  id: '019a2b3c-4d5e-7f60-8a9b-0c1d2e3f4b01',
  provider: 'oidc_work',
  providerName: 'Example Work',
  label: 'ada@work.example',
  createdAt: '2026-11-18T16:45:12Z',
};

const WALLET = {
  id: '019a2b3c-4d5e-7f60-8a9b-0c1d2e3f4b03',
  credentialType: 'urn:eudi:pid:1',
  issuer: 'https://pid.example',
  linkedAt: '2026-12-01T10:00:00Z',
};

const METHODS: SignInMethods = {
  password: { set: true, changedAt: null, minLength: 15, maxLength: 256 },
  passkeys: { count: 0, available: true },
  totp: { enabled: false },
  recoveryCodes: { remaining: 0 },
  linkedAccounts: {
    count: 2,
    providers: [
      { provider: 'oidc_work', name: 'Example Work' },
      { provider: 'oidc_school', name: 'Example School' },
    ],
  },
  wallets: { count: 1, available: true },
};

const NO_PASSWORD: SignInMethods = {
  ...METHODS,
  password: { ...METHODS.password, set: false },
};

const list = (...items: unknown[]) => ({ items, nextCursor: null });

describe('the linked sign-ins the page reads', () => {
  it('keeps what the contract states, and offers the providers not linked yet', () => {
    expect(linkedSignInsOf(list({ ...ACCOUNT, extra: 'x' }), METHODS, list(WALLET))).toEqual({
      accounts: [
        {
          id: ACCOUNT.id,
          provider: 'oidc_work',
          providerName: 'Example Work',
          label: 'ada@work.example',
          linkedAt: ACCOUNT.createdAt,
        },
      ],
      offersProviders: true,
      providers: [{ provider: 'oidc_school', name: 'Example School' }],
      wallets: { items: [WALLET], linkable: true },
      more: false,
      removable: true,
      onlyWayIn: false,
      passkeysOffered: true,
    });
    expect(linkedSignInsOf(list(), METHODS, { items: [], nextCursor: 'next' })?.more).toBe(true);
  });

  it('reads no wallets, and has none to show, while the realm offers no wallet sign-in', () => {
    const off = { ...METHODS, wallets: { count: 1, available: false } };
    expect(linkedSignInsOf(list(ACCOUNT), off, undefined)).not.toHaveProperty('wallets');
    // With it on, a missing answer is not an account with no wallet.
    expect(linkedSignInsOf(list(ACCOUNT), METHODS, undefined)).toBeUndefined();
  });

  it('says whether one can be removed, and whether it is the only way in', () => {
    const one = { ...NO_PASSWORD, linkedAccounts: { ...METHODS.linkedAccounts, count: 1 } };
    const read = (methods: SignInMethods) => {
      const links = linkedSignInsOf(list(ACCOUNT), methods, list());
      return { removable: links?.removable, onlyWayIn: links?.onlyWayIn };
    };
    expect(read(one)).toEqual({ removable: false, onlyWayIn: true });
    // An authenticator app confirms a removal, and signs in to nothing on its own.
    expect(read({ ...one, totp: { enabled: true } })).toEqual({
      removable: true,
      onlyWayIn: true,
    });
    expect(read({ ...one, passkeys: { count: 1, available: true } })).toEqual({
      removable: true,
      onlyWayIn: false,
    });
    expect(read(NO_PASSWORD)).toEqual({ removable: false, onlyWayIn: false });
  });

  it('reads nothing that is not what the contract states', () => {
    for (const account of [
      { ...ACCOUNT, id: 'not-a-uuid' },
      { ...ACCOUNT, provider: 'Oidc Work' },
      { ...ACCOUNT, providerName: '' },
      { ...ACCOUNT, label: 'x'.repeat(255) },
      { ...ACCOUNT, createdAt: 'yesterday' },
      null,
    ]) {
      expect(linkedAccountOf(account)).toBeUndefined();
      expect(linkedSignInsOf(list(account), METHODS, list())).toBeUndefined();
    }
    for (const wallet of [
      { ...WALLET, id: 1 },
      { ...WALLET, issuer: 'x'.repeat(513) },
      { ...WALLET, linkedAt: undefined },
    ]) {
      expect(linkedWalletOf(wallet)).toBeUndefined();
      expect(linkedSignInsOf(list(), METHODS, list(wallet))).toBeUndefined();
    }
    expect(linkedSignInsOf({ items: [], nextCursor: 1 }, METHODS, list())).toBeUndefined();
    // What is absent stays absent.
    expect(linkedWalletOf({ id: WALLET.id, linkedAt: WALLET.linkedAt })).toEqual({
      id: WALLET.id,
      linkedAt: WALLET.linkedAt,
    });
  });
});

describe('what a link’s action noted', () => {
  const links = LINKED_SIGN_INS_PREVIEWS.linked;
  const account = links.accounts[0];
  const wallet = links.wallets.items[0];

  it('tells a new account of the provider from the ones the person had', () => {
    const start = { kind: 'account', provider: account.provider, name: 'Example Work' } as const;
    expect(linkedSince({ ...start, known: [] }, links)).toBe(true);
    expect(linkedSince({ ...start, known: [account.id] }, links)).toBe(false);
    // Another provider's account is not the one that was asked for.
    expect(linkedSince({ ...start, provider: 'oidc_school', known: [] }, links)).toBe(false);
  });

  it('counts a wallet linked again, which keeps its id and moves its time', () => {
    const known = { id: wallet.id, linkedAt: wallet.linkedAt };
    expect(linkedSince({ kind: 'wallet', known: [] }, links)).toBe(true);
    expect(linkedSince({ kind: 'wallet', known: [known] }, links)).toBe(false);
    expect(
      linkedSince(
        { kind: 'wallet', known: [{ ...known, linkedAt: '2026-10-01T00:00:00Z' }] },
        links
      )
    ).toBe(true);
  });

  it('is read back only as the action wrote it', () => {
    const noted = { kind: 'account', provider: 'oidc_work', name: 'Example Work', known: [] };
    expect(linkStartOf(noted)).toEqual(noted);
    const wallets = { kind: 'wallet', known: [{ id: WALLET.id, linkedAt: WALLET.linkedAt }] };
    expect(linkStartOf(wallets)).toEqual(wallets);
    for (const value of [
      undefined,
      { ...noted, kind: 'other' },
      { ...noted, provider: 'Not one' },
      { ...noted, known: ['x'] },
      { kind: 'wallet', known: [WALLET.id] },
      { kind: 'wallet' },
    ]) {
      expect(linkStartOf(value)).toBeUndefined();
    }
  });
});

describe('the page’s inputs', () => {
  it('are a provider’s type, or a link’s id, and nothing else', () => {
    expect(linkAccountInputOf({ provider: 'oidc_work' })).toEqual({ provider: 'oidc_work' });
    expect(removeLinkInputOf({ id: ACCOUNT.id })).toEqual({ id: ACCOUNT.id });
    for (const value of [undefined, {}, { provider: 'a&b' }, { provider: 'oidc_work', x: 1 }]) {
      expect(linkAccountInputOf(value)).toBeUndefined();
    }
    for (const value of [undefined, {}, { id: '../x' }, { id: ACCOUNT.id, x: 1 }]) {
      expect(removeLinkInputOf(value)).toBeUndefined();
    }
  });
});

describe('the links of the sign-in methods', () => {
  const answered = {
    ...ACCOUNT_PREVIEWS['with-totp'],
    linkedAccounts: {
      count: 1,
      providers: [{ provider: 'oidc_work', providerName: 'Example Work' }],
    },
    wallets: { count: 0, available: true },
  };

  it('are read as the contract states them', () => {
    expect(signInMethodsOf(answered)).toMatchObject({
      linkedAccounts: { count: 1, providers: [{ provider: 'oidc_work', name: 'Example Work' }] },
      wallets: { count: 0, available: true },
    });
    for (const wrong of [
      { ...answered, linkedAccounts: undefined },
      { ...answered, wallets: { count: 0 } },
      { ...answered, linkedAccounts: { count: -1, providers: [] } },
      { ...answered, linkedAccounts: { count: 0, providers: [{ provider: 'X' }] } },
    ]) {
      expect(signInMethodsOf(wrong)).toBeUndefined();
    }
  });
});
