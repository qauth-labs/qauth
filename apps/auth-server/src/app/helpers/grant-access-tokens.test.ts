import type { FastifyInstance } from 'fastify';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import {
  recordDelegatedAccessToken,
  recordGrantAccessToken,
  revokeGrantAccessTokens,
} from './grant-access-tokens';

/**
 * The access tokens a grant issued (#627, ADR-017 Decision 10): recorded at
 * issuance against the code and the refresh family, denylisted on a replay.
 */

const CODE_ID = '0199f2b4-7c3e-7a51-9d2b-3a6c8e1f0a41';
const FAMILY_ID = '0199f2b4-7c3e-7a51-9d2b-3a6c8e1f0a42';
const DEVICE_ID = '0199f2b4-7c3e-7a51-9d2b-3a6c8e1f0a43';
const CODE_KEY = `code-access-tokens:${CODE_ID}`;
const FAMILY_KEY = `refresh-family-access-tokens:${FAMILY_ID}`;
const DEVICE_KEY = `device-access-tokens:${DEVICE_ID}`;
const NOW_MS = 1_800_000_000_000;
const NOW = NOW_MS / 1000;

/**
 * An in-memory Redis with the semantics the helpers rely on: hashes, `EXPIRE`
 * with `NX` and `GT` (a key without an expiry counts as infinite for `GT`, as
 * in Redis 7), `MULTI`/`EXEC` and `SETEX`.
 */
function fakeRedis() {
  const hashes = new Map<string, Map<string, string>>();
  const expiries = new Map<string, number>();
  const denylist = new Map<string, number>();
  const values = new Map<string, string>();
  const multi = () => {
    const ops: (() => unknown)[] = [];
    const chain = {
      hgetall(key: string) {
        ops.push(() => Object.fromEntries(hashes.get(key) ?? []));
        return chain;
      },
      hset(key: string, field: string, value: string) {
        ops.push(() => {
          const hash = hashes.get(key) ?? new Map<string, string>();
          hash.set(field, value);
          hashes.set(key, hash);
          return 1;
        });
        return chain;
      },
      expire(key: string, seconds: number, mode: 'NX' | 'GT') {
        ops.push(() => {
          const current = expiries.get(key);
          if (mode === 'NX' && current !== undefined) return 0;
          if (mode === 'GT' && (current === undefined || seconds <= current))
            return 0;
          expiries.set(key, seconds);
          return 1;
        });
        return chain;
      },
      set(key: string, value: string, _ex: 'EX', seconds: number) {
        ops.push(() => {
          values.set(key, value);
          expiries.set(key, seconds);
          return 'OK';
        });
        return chain;
      },
      exec: async () => ops.map((op) => [null, op()]),
    };
    return chain;
  };
  return {
    hashes,
    expiries,
    denylist,
    client: {
      multi: vi.fn(multi),
      get: vi.fn(async (key: string) => values.get(key) ?? null),
      hgetall: vi.fn(async (key: string) =>
        Object.fromEntries(hashes.get(key) ?? [])
      ),
      hdel: vi.fn(async (key: string, ...fields: string[]) => {
        const hash = hashes.get(key);
        return fields.filter((field) => hash?.delete(field)).length;
      }),
      setex: vi.fn(async (key: string, ttl: number, _value: string) => {
        denylist.set(key, ttl);
        return 'OK';
      }),
    },
  };
}

function setup() {
  const redis = fakeRedis();
  const claims = new Map<string, { jti?: string; exp?: number }>();
  const fastify = {
    redis: redis.client,
    jwtUtils: {
      decodeTokenUnsafe: vi.fn((token: string) => claims.get(token) ?? {}),
    },
    log: { warn: vi.fn(), error: vi.fn() },
  } as unknown as FastifyInstance;
  /** A signed token with this `jti`, expiring `lifetime` seconds from now. */
  const token = (jti: string, lifetime: number) => {
    claims.set(jti, { jti, exp: NOW + lifetime });
    return jti;
  };
  return { fastify, redis, token, claims };
}

beforeEach(() => {
  vi.useFakeTimers({ now: NOW_MS, toFake: ['Date'] });
});

afterEach(() => {
  vi.useRealTimers();
});

describe('recordGrantAccessToken', () => {
  it('records the token under the code and the family, each expiring with the token', async () => {
    const { fastify, redis, token } = setup();

    await recordGrantAccessToken(fastify, token('jti-1', 900), {
      authorizationCodeId: CODE_ID,
      refreshFamilyId: FAMILY_ID,
    });

    expect(Object.fromEntries(redis.hashes.get(CODE_KEY) ?? [])).toEqual({
      'jti-1': String(NOW + 900),
    });
    expect(Object.fromEntries(redis.hashes.get(FAMILY_KEY) ?? [])).toEqual({
      'jti-1': String(NOW + 900),
    });
    expect(redis.expiries.get(CODE_KEY)).toBe(900);
    expect(redis.expiries.get(FAMILY_KEY)).toBe(900);
  });

  it('lengthens the record for a later token and never shortens it', async () => {
    const { fastify, redis, token } = setup();
    const family = { refreshFamilyId: FAMILY_ID };

    await recordGrantAccessToken(fastify, token('jti-1', 900), family);
    await recordGrantAccessToken(fastify, token('jti-2', 1800), family);
    await recordGrantAccessToken(fastify, token('jti-3', 60), family);

    expect([...(redis.hashes.get(FAMILY_KEY)?.keys() ?? [])]).toEqual([
      'jti-1',
      'jti-2',
      'jti-3',
    ]);
    expect(redis.expiries.get(FAMILY_KEY)).toBe(1800);
  });

  it.each([
    ['a code', CODE_KEY, { authorizationCodeId: CODE_ID }],
    ['a device code', DEVICE_KEY, { deviceAuthorizationId: DEVICE_ID }],
    ['a refresh family', FAMILY_KEY, { refreshFamilyId: FAMILY_ID }],
  ])(
    'removes the expired tokens of %s and keeps the live ones (#1869)',
    async (_grant, key, grant) => {
      const { fastify, redis, token } = setup();
      await recordGrantAccessToken(fastify, token('jti-short', 60), grant);
      await recordGrantAccessToken(fastify, token('jti-long', 900), grant);
      // The first expired a minute ago, to the second; the other is still live.
      vi.setSystemTime(NOW_MS + 120_000);

      await recordGrantAccessToken(fastify, token('jti-new', 960), grant);

      expect(Object.fromEntries(redis.hashes.get(key) ?? [])).toEqual({
        'jti-long': String(NOW + 900),
        'jti-new': String(NOW + 960),
      });
      expect(fastify.log.warn).not.toHaveBeenCalled();
    }
  );

  it('keeps a token that expired less than a minute ago, for a node whose clock is behind', async () => {
    const { fastify, redis, token } = setup();
    const family = { refreshFamilyId: FAMILY_ID };
    await recordGrantAccessToken(fastify, token('jti-1', 60), family);
    vi.setSystemTime(NOW_MS + 119_000);

    await recordGrantAccessToken(fastify, token('jti-2', 900), family);

    expect([...(redis.hashes.get(FAMILY_KEY)?.keys() ?? [])]).toEqual([
      'jti-1',
      'jti-2',
    ]);
  });

  it('removes more expired tokens than one call can carry', async () => {
    const { fastify, redis, token } = setup();
    // What a family refreshed for months left under an earlier release.
    redis.hashes.set(
      FAMILY_KEY,
      new Map(
        Array.from({ length: 200_000 }, (_, index) => [
          `jti-old-${index}`,
          String(NOW - 3_600),
        ])
      )
    );

    await recordGrantAccessToken(fastify, token('jti-new', 900), {
      refreshFamilyId: FAMILY_ID,
    });

    expect([...(redis.hashes.get(FAMILY_KEY)?.keys() ?? [])]).toEqual([
      'jti-new',
    ]);
    expect(fastify.log.warn).not.toHaveBeenCalled();
  });

  it('sends no removal while every recorded token is live', async () => {
    const { fastify, redis, token } = setup();
    const family = { refreshFamilyId: FAMILY_ID };

    await recordGrantAccessToken(fastify, token('jti-1', 900), family);
    await recordGrantAccessToken(fastify, token('jti-2', 900), family);

    expect(redis.client.hdel).not.toHaveBeenCalled();
  });

  it('keeps the token recorded when the expired ones cannot be removed, and removes them the next time', async () => {
    const { fastify, redis, token } = setup();
    const family = { refreshFamilyId: FAMILY_ID };
    await recordGrantAccessToken(fastify, token('jti-1', 60), family);
    vi.setSystemTime(NOW_MS + 121_000);
    redis.client.hdel.mockRejectedValueOnce(new Error('connection refused'));

    await recordGrantAccessToken(fastify, token('jti-2', 900), family);

    expect([...(redis.hashes.get(FAMILY_KEY)?.keys() ?? [])]).toEqual([
      'jti-1',
      'jti-2',
    ]);
    expect(fastify.log.warn).toHaveBeenCalledExactlyOnceWith(
      expect.objectContaining({ key: FAMILY_KEY }),
      expect.stringContaining('Could not remove the expired access tokens')
    );

    await recordGrantAccessToken(fastify, token('jti-3', 900), family);
    expect([...(redis.hashes.get(FAMILY_KEY)?.keys() ?? [])]).toEqual([
      'jti-2',
      'jti-3',
    ]);
  });

  it('records nothing for a grant it cannot name', async () => {
    const { fastify, redis, token } = setup();

    await recordGrantAccessToken(fastify, token('jti-1', 900), {
      refreshFamilyId: null,
    });

    expect(redis.client.multi).not.toHaveBeenCalled();
  });

  it('logs and goes on when Redis fails, so issuance does not depend on it', async () => {
    const { fastify, redis, token } = setup();
    redis.client.multi.mockImplementationOnce(() => {
      throw new Error('connection refused');
    });

    await expect(
      recordGrantAccessToken(fastify, token('jti-1', 900), {
        authorizationCodeId: CODE_ID,
      })
    ).resolves.toBeUndefined();
    expect(fastify.log.warn).toHaveBeenCalledWith(
      expect.objectContaining({ authorizationCodeId: CODE_ID }),
      expect.stringContaining('will not revoke it')
    );
  });

  it('logs a command the transaction refused', async () => {
    const { fastify, redis, token } = setup();
    redis.client.multi.mockImplementationOnce(() => {
      const chain = {
        hgetall: () => chain,
        hset: () => chain,
        expire: () => chain,
        set: () => chain,
        exec: async () => [[new Error('WRONGTYPE'), null]],
      };
      return chain as never;
    });

    await recordGrantAccessToken(fastify, token('jti-1', 900), {
      authorizationCodeId: CODE_ID,
    });

    expect(fastify.log.warn).toHaveBeenCalledTimes(1);
  });

  it('logs a token without a jti instead of recording it', async () => {
    const { fastify, redis, claims } = setup();
    claims.set('no-jti', { exp: NOW + 900 });

    await recordGrantAccessToken(fastify, 'no-jti', {
      authorizationCodeId: CODE_ID,
    });

    expect(redis.hashes.size).toBe(0);
    expect(fastify.log.warn).toHaveBeenCalledTimes(1);
  });
});

describe('recordDelegatedAccessToken', () => {
  it('records a delegated token, and one exchanged for that, against the first grant', async () => {
    const { fastify, redis, token } = setup();
    await recordGrantAccessToken(fastify, token('jti-1', 900), {
      authorizationCodeId: CODE_ID,
      refreshFamilyId: FAMILY_ID,
    });

    await recordDelegatedAccessToken(fastify, token('jti-2', 600), 'jti-1');
    await recordDelegatedAccessToken(fastify, token('jti-3', 300), 'jti-2');

    for (const key of [CODE_KEY, FAMILY_KEY]) {
      expect([...(redis.hashes.get(key)?.keys() ?? [])]).toEqual([
        'jti-1',
        'jti-2',
        'jti-3',
      ]);
    }
    expect(redis.expiries.get('access-token-grant:jti-3')).toBe(300);
  });

  it('records nothing for a subject token of no recorded grant, or one without a jti', async () => {
    const { fastify, redis, token } = setup();

    await recordDelegatedAccessToken(
      fastify,
      token('jti-2', 600),
      'jti-unknown'
    );
    await recordDelegatedAccessToken(fastify, token('jti-3', 600), undefined);

    expect(redis.client.multi).not.toHaveBeenCalled();
    expect(fastify.log.warn).not.toHaveBeenCalled();
  });

  it('logs and goes on when the grant cannot be read', async () => {
    const { fastify, redis, token } = setup();
    redis.client.get.mockRejectedValueOnce(new Error('connection refused'));

    await expect(
      recordDelegatedAccessToken(fastify, token('jti-2', 600), 'jti-1')
    ).resolves.toBeUndefined();
    expect(fastify.log.warn).toHaveBeenCalledOnce();
  });
});

describe('revokeGrantAccessTokens', () => {
  it('finds a token recorded while it revokes the ones it read', async () => {
    const { fastify, redis, token } = setup();
    await recordGrantAccessToken(fastify, token('jti-1', 900), {
      refreshFamilyId: FAMILY_ID,
    });
    redis.client.setex.mockImplementationOnce(
      async (key: string, ttl: number) => {
        // An exchange that passed its first check records its token now.
        await recordDelegatedAccessToken(fastify, token('jti-2', 600), 'jti-1');
        redis.denylist.set(key, ttl);
        return 'OK';
      }
    );

    expect(
      await revokeGrantAccessTokens(fastify, { refreshFamilyId: FAMILY_ID })
    ).toBe(2);
    expect([...redis.denylist.keys()]).toEqual([
      'revoked-access-token:jti-1',
      'revoked-access-token:jti-2',
    ]);
  });

  it('denylists every unexpired token of the code and the family, each for its remaining life', async () => {
    const { fastify, redis, token } = setup();
    // The redemption's token is in both records; a rotation's in the family's.
    await recordGrantAccessToken(fastify, token('jti-code', 900), {
      authorizationCodeId: CODE_ID,
      refreshFamilyId: FAMILY_ID,
    });
    await recordGrantAccessToken(fastify, token('jti-rotated', 1200), {
      refreshFamilyId: FAMILY_ID,
    });
    redis.hashes.get(FAMILY_KEY)?.set('jti-expired', String(NOW - 1));

    const revoked = await revokeGrantAccessTokens(fastify, {
      authorizationCodeId: CODE_ID,
      refreshFamilyId: FAMILY_ID,
    });

    expect(revoked).toBe(2);
    expect(Object.fromEntries(redis.denylist)).toEqual({
      'revoked-access-token:jti-code': 900,
      'revoked-access-token:jti-rotated': 1200,
    });
  });

  it('revokes nothing, and says so, for a grant with no recorded token', async () => {
    const { fastify, redis } = setup();

    expect(
      await revokeGrantAccessTokens(fastify, { authorizationCodeId: CODE_ID })
    ).toBe(0);
    expect(redis.denylist.size).toBe(0);
  });

  it('answers undefined and logs an error when Redis fails, never a count', async () => {
    const { fastify, redis, token } = setup();
    await recordGrantAccessToken(fastify, token('jti-1', 900), {
      refreshFamilyId: FAMILY_ID,
    });
    redis.client.setex.mockRejectedValueOnce(new Error('connection refused'));

    expect(
      await revokeGrantAccessTokens(fastify, { refreshFamilyId: FAMILY_ID })
    ).toBeUndefined();
    expect(fastify.log.error).toHaveBeenCalledWith(
      expect.objectContaining({ refreshFamilyId: FAMILY_ID }),
      expect.stringContaining('stay valid until they expire')
    );
  });
});
