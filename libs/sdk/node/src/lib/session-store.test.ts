import { afterEach, describe, expect, it, vi } from 'vitest';

import { sessionStoreContract } from '../testing/session-store-contract.js';
import {
  asSessionRecord,
  createMemorySessionStore,
  createRedisSessionStore,
  SESSION_RECORD_FORMAT,
  type SessionRecord,
} from './session-store.js';

/**
 * The session stores (#676): the memory store against the contract every
 * store passes (the Redis store runs the same list against a real Redis in
 * the auth server's integration suite), the record a shared store hands back
 * read as untrusted, and the commands the Redis store sends.
 */

afterEach(() => {
  vi.useRealTimers();
});

const RECORD: SessionRecord = {
  format: SESSION_RECORD_FORMAT,
  issuer: 'https://as.example.com',
  clientId: 'client-0001',
  sub: 'user-0001',
  sid: 'sid-1',
  tokens: { accessToken: 'at', tokenType: 'Bearer', refreshToken: 'rt' },
  createdAt: 1,
  expiresAt: 2,
};

describe('the memory store', () => {
  for (const check of sessionStoreContract) {
    it(`passes the store contract: ${check.name}`, async () => {
      vi.useFakeTimers({ toFake: ['Date'] });
      await check.run({
        makeStore: () => createMemorySessionStore(),
        elapse: async (ms) => {
          vi.setSystemTime(Date.now() + ms);
        },
      });
    });
  }

  it('keeps at most maxEntries, dropping the oldest and its sid entry', async () => {
    const store = createMemorySessionStore({ maxEntries: 2 });
    await store.set('a', RECORD, 60);
    await store.set('b', RECORD, 60);
    await store.set('c', RECORD, 60);
    expect(store.get('a')).toBeUndefined();
    expect(store.findBySid('sid-1')).toEqual(['b', 'c']);
  });

  it('refuses a maxEntries that is not a positive integer', () => {
    expect(() => createMemorySessionStore({ maxEntries: 0 })).toThrow(
      RangeError
    );
    expect(() => createMemorySessionStore({ maxEntries: 1.5 })).toThrow(
      RangeError
    );
  });
});

describe('a stored record', () => {
  it('is read back when it has the shape of a session record', () => {
    expect(asSessionRecord(RECORD)).toEqual(RECORD);
    expect(asSessionRecord(JSON.parse(JSON.stringify(RECORD)))).toEqual(RECORD);
  });

  it.each([
    ['another format', { ...RECORD, format: 'qauth-session/0' }],
    ['no tokens', { ...RECORD, tokens: undefined }],
    [
      'an empty access token',
      { ...RECORD, tokens: { ...RECORD.tokens, accessToken: '' } },
    ],
    [
      'a refresh token that is not a string',
      { ...RECORD, tokens: { ...RECORD.tokens, refreshToken: 1 } },
    ],
    ['an expiry that is not a number', { ...RECORD, expiresAt: '2' }],
    ['an empty sid', { ...RECORD, sid: '' }],
    [
      'a sid back-channel logout would not look up',
      { ...RECORD, sid: 's'.repeat(2049) },
    ],
    ['no issuer', { ...RECORD, issuer: undefined }],
    ['no client', { ...RECORD, clientId: '' }],
    ['claims that are not an object', { ...RECORD, claims: 'x' }],
    [
      'a DPoP token type without a key',
      { ...RECORD, tokens: { ...RECORD.tokens, tokenType: 'DPoP' } },
    ],
    ['a malformed DPoP key', { ...RECORD, dpop: { algorithm: 'ES256' } }],
    ['an array', [RECORD]],
    ['null', null],
  ])('is refused with %s', (_name, value) => {
    expect(asSessionRecord(value)).toBeUndefined();
  });
});

describe('the Redis store', () => {
  /** A client that records each command and answers from `replies`, in order. */
  function recordingClient(replies: unknown[] = []) {
    const commands: { name: string; args: unknown[] }[] = [];
    const strings = new Map<string, string>();
    return {
      commands,
      strings,
      client: {
        async get(key: string) {
          commands.push({ name: 'get', args: [key] });
          return strings.get(key) ?? null;
        },
        async eval(script: string, numberOfKeys: number, ...args: string[]) {
          commands.push({
            name: 'eval',
            args: [script, numberOfKeys, ...args],
          });
          return replies.shift();
        },
      },
    };
  }

  it('writes a record, its sid entry and its expiry in one script, under the prefix', async () => {
    const redis = recordingClient([1]);
    const store = createRedisSessionStore(redis.client, {
      keyPrefix: '{app}:',
    });
    await store.set('id-1', RECORD, 90.2);
    const write = redis.commands.at(-1);
    expect(write?.name).toBe('eval');
    expect(write?.args.slice(1)).toEqual([
      2,
      '{app}:session:id-1',
      '{app}:sid:sid-1',
      JSON.stringify(RECORD),
      '91',
      'id-1',
    ]);
  });

  it('reads a record back as untrusted: one of another shape is no session', async () => {
    const redis = recordingClient();
    const store = createRedisSessionStore(redis.client);
    redis.strings.set('qauth:session:good', JSON.stringify(RECORD));
    redis.strings.set(
      'qauth:session:odd',
      JSON.stringify({ ...RECORD, format: 'x' })
    );
    redis.strings.set('qauth:session:junk', '{not json');
    expect(await store.get('good')).toEqual(RECORD);
    expect(await store.get('odd')).toBeUndefined();
    expect(await store.get('junk')).toBeUndefined();
  });

  it('reports a replace that found no record', async () => {
    const store = createRedisSessionStore(recordingClient([0, 1]).client);
    expect(await store.replace('id-1', RECORD, 60)).toBe(false);
    expect(await store.replace('id-1', RECORD, 60)).toBe(true);
  });

  it('lists only ids whose record still has the sid, and prunes the rest', async () => {
    const redis = recordingClient([['live', 'gone', 'moved'], 2]);
    redis.strings.set('qauth:session:live', JSON.stringify(RECORD));
    redis.strings.set(
      'qauth:session:moved',
      JSON.stringify({ ...RECORD, sid: 'sid-2' })
    );
    const store = createRedisSessionStore(redis.client);
    expect(await store.findBySid('sid-1')).toEqual(['live']);
    expect(redis.commands.at(-1)?.args.slice(1)).toEqual([
      1,
      'qauth:sid:sid-1',
      'gone',
      'moved',
    ]);
  });

  it('prunes a long list in calls of at most 1 000 ids', async () => {
    const gone = Array.from({ length: 8_500 }, (_, index) => `gone-${index}`);
    const redis = recordingClient([[...gone, 'live']]);
    redis.strings.set('qauth:session:live', JSON.stringify(RECORD));
    const store = createRedisSessionStore(redis.client);
    expect(await store.findBySid('sid-1')).toEqual(['live']);
    // Each prune: the script, the number of keys, the key, and the ids.
    const prunes = redis.commands
      .filter(({ name }) => name === 'eval')
      .slice(1);
    const pruned = prunes.map(({ args }) => args.slice(3));
    expect(Math.max(...pruned.map((ids) => ids.length))).toBeLessThanOrEqual(
      1_000
    );
    expect(pruned.flat()).toEqual(gone);
  });

  it('returns the live ids when the prune fails', async () => {
    const redis = recordingClient([['gone', 'live']]);
    redis.strings.set('qauth:session:live', JSON.stringify(RECORD));
    let evals = 0;
    const store = createRedisSessionStore({
      get: redis.client.get,
      eval: async (...args) => {
        evals += 1;
        if (evals > 1) throw new Error('READONLY');
        return redis.client.eval(...args);
      },
    });
    expect(await store.findBySid('sid-1')).toEqual(['live']);
  });

  it('takes a lock only on OK, and releases it with the token it took', async () => {
    // A lock held elsewhere answers the script's Lua `false`: nil over RESP2,
    // 0 from ioredis 6 over RESP3, `false` from a client that maps booleans.
    const redis = recordingClient(['OK', null, 0, false, 1]);
    const store = createRedisSessionStore(redis.client);
    const token = await store.lock('id-1', 5_000);
    expect(token).toMatch(/^[A-Za-z0-9_-]{22}$/);
    expect(await store.lock('id-1', 5_000)).toBeUndefined();
    expect(await store.lock('id-1', 5_000)).toBeUndefined();
    expect(await store.lock('id-1', 5_000)).toBeUndefined();
    await store.unlock('id-1', token as string);
    expect(redis.commands.at(-1)?.args.slice(1)).toEqual([
      1,
      'qauth:lock:id-1',
      token,
    ]);
  });

  it('expires a record no sooner than its session', async () => {
    const redis = recordingClient([1]);
    const store = createRedisSessionStore(redis.client);
    await store.set(
      'id-1',
      { ...RECORD, sid: undefined } as unknown as SessionRecord,
      0.2
    );
    expect(redis.commands.at(-1)?.args.slice(1, 3)).toEqual([
      1,
      'qauth:session:id-1',
    ]);
    expect(redis.commands.at(-1)?.args.at(-1)).toBe('1');
  });
});
