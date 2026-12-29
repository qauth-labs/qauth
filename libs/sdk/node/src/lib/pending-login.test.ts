import { afterEach, describe, expect, it, vi } from 'vitest';

import {
  clearLoginCookie,
  readCookie,
  serializeLoginCookie,
} from './cookie.js';
import {
  asPendingLogin,
  createMemoryPendingLoginStore,
  type PendingLogin,
} from './pending-login.js';
import {
  codeChallengeS256,
  generateCodeVerifier,
  isCodeVerifier,
} from './pkce.js';
import { safeReturnTo } from './return-to.js';

/** The pieces a pending login is made of (#598): the store, the cookie, PKCE and returnTo. */

afterEach(() => {
  vi.useRealTimers();
});

const LOGIN: PendingLogin = {
  issuer: 'https://as.example.com',
  clientId: 'client-0001',
  state: 's',
  nonce: 'n',
  codeVerifier: 'v'.repeat(43),
  redirectUri: 'https://app.example.com/callback',
  returnTo: '/',
  scope: 'openid',
  expiresAt: 0,
};

describe('the memory store', () => {
  it('hands a pending login out once', async () => {
    const store = createMemoryPendingLoginStore();
    await store.set('k', LOGIN, 60);
    expect(store.take('k')).toEqual(LOGIN);
    expect(store.take('k')).toBeUndefined();
  });

  it('drops a pending login past its life', async () => {
    const store = createMemoryPendingLoginStore();
    await store.set('k', LOGIN, 60);
    vi.setSystemTime(Date.now() + 60_000);
    expect(store.take('k')).toBeUndefined();
  });

  it('keeps at most maxEntries, dropping the oldest', async () => {
    const store = createMemoryPendingLoginStore({ maxEntries: 2 });
    await store.set('a', LOGIN, 60);
    await store.set('b', LOGIN, 60);
    await store.set('c', LOGIN, 60);
    expect(store.take('a')).toBeUndefined();
    expect(store.take('b')).toEqual(LOGIN);
    expect(store.take('c')).toEqual(LOGIN);
  });

  it('drops expired pending logins before it pushes a live one out', async () => {
    const store = createMemoryPendingLoginStore({ maxEntries: 2 });
    await store.set('a', LOGIN, 60);
    await store.set('b', LOGIN, 600);
    vi.setSystemTime(Date.now() + 61_000);
    await store.set('c', LOGIN, 600);
    expect(store.take('b')).toEqual(LOGIN);
    expect(store.take('c')).toEqual(LOGIN);
  });

  it('refuses a size that is not a positive integer', () => {
    expect(() => createMemoryPendingLoginStore({ maxEntries: 0 })).toThrow(
      RangeError
    );
  });
});

describe('asPendingLogin', () => {
  it('reads a stored record back', () => {
    expect(asPendingLogin(JSON.parse(JSON.stringify(LOGIN)))).toEqual(LOGIN);
  });

  it.each([
    ['nothing', undefined],
    ['a string', 'login'],
    ['no state', { ...LOGIN, state: undefined }],
    ['no issuer', { ...LOGIN, issuer: undefined }],
    ['no client', { ...LOGIN, clientId: undefined }],
    ['a numeric verifier', { ...LOGIN, codeVerifier: 1 }],
    ['a string expiry', { ...LOGIN, expiresAt: '0' }],
    ['a fractional max_age', { ...LOGIN, maxAge: 1.5 }],
    [
      'a resource that is not a list',
      { ...LOGIN, resource: 'https://r.example' },
    ],
  ])('refuses %s', (_name, value) => {
    expect(asPendingLogin(value)).toBeUndefined();
  });
});

describe('the login cookie', () => {
  const cookie = { name: '__Host-qauth-login', secure: true };

  it('is host-only, HttpOnly, SameSite=Lax and Secure', () => {
    expect(serializeLoginCookie(cookie, 'key', 600)).toBe(
      '__Host-qauth-login=key; Path=/; Max-Age=600; HttpOnly; SameSite=Lax; Secure'
    );
    expect(clearLoginCookie(cookie)).toContain('Max-Age=0');
  });

  it('is read from a Cookie header', () => {
    expect(readCookie('a=1; __Host-qauth-login=key; b=2', cookie.name)).toBe(
      'key'
    );
    expect(readCookie('a=1', cookie.name)).toBeUndefined();
    expect(readCookie(null, cookie.name)).toBeUndefined();
    expect(readCookie('__Host-qauth-login=', cookie.name)).toBeUndefined();
  });

  it('is not read when the header names it twice', () => {
    expect(
      readCookie('__Host-qauth-login=a; __Host-qauth-login=b', cookie.name)
    ).toBeUndefined();
  });

  it('reads a name as the browser sent it, stripping SP and HTAB alone', () => {
    // Only SP and HTAB are stripped: a name a browser sent with 0xA0 before it
    // (which Node decodes as U+00A0) is another cookie, one a sibling host may
    // set, never the `__Host-` one.
    expect(
      readCookie('a=1;\u00a0__Host-qauth-login=planted', cookie.name)
    ).toBeUndefined();
    expect(
      readCookie(
        '\u00a0__Host-qauth-login=planted; __Host-qauth-login=key',
        cookie.name
      )
    ).toBe('key');
    expect(readCookie('a=1;\t__Host-qauth-login=key\t', cookie.name)).toBe(
      'key'
    );
  });
});

describe('PKCE S256', () => {
  it('computes the challenge of RFC 7636 Appendix B', async () => {
    await expect(
      codeChallengeS256('dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk')
    ).resolves.toBe('E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM');
  });

  it('makes 43-character verifiers', () => {
    const verifier = generateCodeVerifier();
    expect(verifier).toHaveLength(43);
    expect(isCodeVerifier(verifier)).toBe(true);
  });

  it('refuses a verifier that is too short', async () => {
    await expect(codeChallengeS256('short')).rejects.toBeInstanceOf(TypeError);
  });
});

describe('safeReturnTo', () => {
  it.each([
    ['/', '/'],
    ['/dashboard?tab=2#top', '/dashboard?tab=2#top'],
    ['/a/../b', '/b'],
    ['/%2F%2Fevil.example', '/%2F%2Fevil.example'],
  ])('keeps %j as %j', (value, expected) => {
    expect(safeReturnTo(value)).toBe(expected);
  });

  it.each([
    'https://evil.example',
    '//evil.example',
    '/\\evil.example',
    '/\t/evil.example',
    '/\n/evil.example',
    '/.//evil.example',
    '/x y',
    'x',
    '',
    `/${'a'.repeat(2048)}`,
  ])('refuses %j', (value) => {
    expect(safeReturnTo(value)).toBeUndefined();
  });
});
