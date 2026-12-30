import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { firstPartyStoreContract } from '../../testing/first-party-store-contract.js';
import {
  asFirstPartyRecord,
  createMemoryFirstPartyStore,
  createRedisFirstPartyStore,
  FIRST_PARTY_RECORD_FORMAT,
  type FirstPartyRecord,
} from './store';

/**
 * The first-party stores (#717): the memory store against the contract every
 * store passes, the commands the Redis store sends, and what is read back
 * from a store as untrusted data. The Redis store runs the same contract
 * against a real Redis in the auth server's integration suite.
 */

const ISSUER = 'https://as.example.com';
const CLIENT = 'client-0001';

const RECORD: FirstPartyRecord = {
  format: FIRST_PARTY_RECORD_FORMAT,
  issuer: ISSUER,
  clientId: CLIENT,
  signIn: {
    codeVerifier: 'verifier-1',
    scope: 'openid',
    redirectUri: 'com.example.app:/callback',
    expiresAt: 1_800_000_000,
    register: false,
    authSession: 'handle-1',
    step: { type: 'password', alternatives: [] },
  },
  webLeg: {
    codeVerifier: 'verifier-2',
    scope: 'openid',
    redirectUri: 'com.example.app:/callback',
    expiresAt: 1_800_000_000,
    state: 'state-1',
  },
  tokens: { accessToken: 'at-1', tokenType: 'Bearer', refreshToken: 'rt-1' },
  lastAuthSession: 'handle-0',
};

describe('the memory store', () => {
  beforeEach(() => void vi.useFakeTimers());
  afterEach(() => void vi.useRealTimers());

  for (const check of firstPartyStoreContract) {
    it(`passes the store contract: ${check.name}`, async () => {
      await check.run({
        makeStore: () => createMemoryFirstPartyStore(),
        elapse: async (ms) => {
          await vi.advanceTimersByTimeAsync(ms);
        },
      });
    });
  }

  it('keeps at most maxEntries records, dropping the one written longest ago', async () => {
    const store = createMemoryFirstPartyStore({ maxEntries: 2 });
    await store.set('a', RECORD, 60);
    await store.set('b', RECORD, 60);
    await store.set('a', RECORD, 60);
    await store.set('c', RECORD, 60);
    expect(store.get('a')).toBeDefined();
    expect(store.get('b')).toBeUndefined();
    expect(store.get('c')).toBeDefined();
  });

  it('keeps records with tokens however many sign-ins without any are started', async () => {
    const { tokens: _tokens, ...pending } = RECORD;
    const store = createMemoryFirstPartyStore({ maxEntries: 2 });
    await store.set('signed-in', RECORD, 3600);
    for (const key of ['a', 'b', 'c', 'd']) await store.set(key, pending, 60);
    expect(store.get('signed-in')).toBeDefined();
    expect(store.get('b')).toBeUndefined();
    expect(store.get('d')).toBeDefined();
    // A sign-in that finishes becomes a record with tokens, and is there once.
    expect(store.replace('d', RECORD, 3600)).toBe(true);
    for (const key of ['e', 'f', 'g']) await store.set(key, pending, 60);
    expect(store.get('d')).toEqual(RECORD);
    expect(store.delete('d')).toEqual(RECORD);
    expect(store.get('d')).toBeUndefined();
    expect(store.get('signed-in')).toBeDefined();
  });

  it('drops expired records before one that is live', async () => {
    const store = createMemoryFirstPartyStore({ maxEntries: 2 });
    await store.set('long', RECORD, 3600);
    await store.set('short', RECORD, 60);
    await vi.advanceTimersByTimeAsync(61_000);
    await store.set('new', RECORD, 3600);
    expect(store.get('long')).toBeDefined();
    expect(store.get('new')).toBeDefined();
  });

  it('refuses a maxEntries that is not a positive integer', () => {
    expect(() => createMemoryFirstPartyStore({ maxEntries: 0 })).toThrow(
      RangeError
    );
  });
});

describe('the Redis store', () => {
  it('keeps records and locks under its prefix, each with an expiry', async () => {
    const calls: unknown[][] = [];
    const store = createRedisFirstPartyStore(
      {
        get: async () => null,
        eval: async (script, keys, ...args) => {
          calls.push([/'(SET|DEL|GET)'/.exec(script)?.[1], keys, ...args]);
          return 'OK';
        },
      },
      { keyPrefix: 'shop:' }
    );
    await store.set('k', RECORD, 59.2);
    await store.replace('k', RECORD, 60);
    const token = await store.lock('k', 1500);
    await store.delete('k');
    expect(calls).toEqual([
      ['SET', 1, 'shop:first-party:k', JSON.stringify(RECORD), '60'],
      ['SET', 1, 'shop:first-party:k', JSON.stringify(RECORD), '60'],
      ['SET', 1, 'shop:first-party-lock:k', token, '1500'],
      ['GET', 1, 'shop:first-party:k'],
    ]);
  });

  it('reads a value that is not JSON as no record', async () => {
    const store = createRedisFirstPartyStore({
      get: async () => '{',
      eval: async () => null,
    });
    expect(await store.get('k')).toBeUndefined();
    expect(await store.lock('k', 1000)).toBeUndefined();
    expect(await store.replace('k', RECORD, 60)).toBe(false);
  });
});

describe('a record read back', () => {
  const read = (value: unknown) => asFirstPartyRecord(value, ISSUER, CLIENT);

  it('is taken whole when it has its shape', () => {
    expect(read(JSON.parse(JSON.stringify(RECORD)))).toEqual(RECORD);
  });

  it('keeps no member this SDK does not know', () => {
    expect(read({ ...RECORD, extra: 1 })).toEqual(RECORD);
  });

  it.each([
    ['no object', 'text'],
    ['another format', { ...RECORD, format: 'qauth-first-party/1-rc.9' }],
    ['another issuer', { ...RECORD, issuer: 'https://other.example.com' }],
    ['another client', { ...RECORD, clientId: 'client-0002' }],
    [
      'a sign-in without its handle',
      { ...RECORD, signIn: { ...RECORD.signIn, authSession: '' } },
    ],
    [
      'a sign-in with an unknown step',
      { ...RECORD, signIn: { ...RECORD.signIn, step: {} } },
    ],
    [
      'a leg without its state',
      { ...RECORD, webLeg: { ...RECORD.webLeg, state: undefined } },
    ],
    [
      'a leg without its verifier',
      { ...RECORD, webLeg: { ...RECORD.webLeg, codeVerifier: 1 } },
    ],
    [
      'tokens without an access token',
      { ...RECORD, tokens: { tokenType: 'Bearer' } },
    ],
    [
      'bound tokens without their key',
      { ...RECORD, tokens: { ...RECORD.tokens, tokenType: 'DPoP' } },
    ],
    [
      'a key that is not one',
      { ...RECORD, tokens: { ...RECORD.tokens, dpop: { kty: 'EC' } } },
    ],
  ])('is no record: %s', (_, value) => {
    expect(read(value)).toBeUndefined();
  });
});
