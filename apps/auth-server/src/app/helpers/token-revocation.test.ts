import type { FastifyInstance } from 'fastify';
import { describe, expect, it, vi } from 'vitest';

import {
  isJtiRevoked,
  revokedTokenOwner,
  revokeJti,
  revokeJtis,
} from './token-revocation';

/**
 * The access-token denylist (#491) and, since #607, the owner its entries
 * name: the realm and client a revoked token was issued in and to, which the
 * search box reads to find a revoked `jti` for an admin of that realm or the
 * client's developer only.
 */

const REALM_ID = '0199f2b4-7c3e-7a51-9d2b-3a6c8e1f0a41';

function fakeRedis() {
  const values = new Map<string, string>();
  const ttls = new Map<string, number>();
  return {
    values,
    ttls,
    fastify: {
      redis: {
        setex: vi.fn(async (key: string, ttl: number, value: string) => {
          values.set(key, value);
          ttls.set(key, ttl);
          return 'OK';
        }),
        get: vi.fn(async (key: string) => values.get(key) ?? null),
        exists: vi.fn(async (key: string) => (values.has(key) ? 1 : 0)),
      },
    } as unknown as FastifyInstance,
  };
}

describe('revokeJti', () => {
  it('keeps the owner as the entry, for the token’s remaining life', async () => {
    const { fastify, values, ttls } = fakeRedis();
    await revokeJti(fastify, 'jti-1', 59.2, {
      realmId: REALM_ID,
      clientId: 'app',
    });

    expect(
      JSON.parse(values.get('revoked-access-token:jti-1') ?? 'null')
    ).toEqual({
      realmId: REALM_ID,
      clientId: 'app',
    });
    expect(ttls.get('revoked-access-token:jti-1')).toBe(60);
    expect(await isJtiRevoked(fastify, 'jti-1')).toBe(true);
  });

  it('keeps a bare marker without an owner, which the denylist still reads as revoked', async () => {
    const { fastify, values } = fakeRedis();
    await revokeJti(fastify, 'jti-2', 30);

    expect(values.get('revoked-access-token:jti-2')).toBe('1');
    expect(await isJtiRevoked(fastify, 'jti-2')).toBe(true);
  });

  it('writes nothing for an expired token or an empty jti', async () => {
    const { fastify, values } = fakeRedis();
    await revokeJti(fastify, 'jti-3', 0, {
      realmId: REALM_ID,
      clientId: 'app',
    });
    await revokeJti(fastify, '', 30, { realmId: REALM_ID, clientId: 'app' });

    expect(values.size).toBe(0);
  });
});

describe('revokeJtis', () => {
  const owner = { realmId: REALM_ID, clientId: 'app' };

  /** A Redis whose pipeline answers each command as `answer` says. */
  function fakePipeline(
    answer: (key: string) => [Error | null, unknown] = () => [null, 'OK']
  ) {
    const setex = vi.fn();
    const exec = vi.fn(async () =>
      setex.mock.calls.map(([key]) => answer(key))
    );
    const pipeline = vi.fn(() => ({ setex, exec }));
    return {
      setex,
      pipeline,
      fastify: { redis: { pipeline } } as unknown as FastifyInstance,
    };
  }

  it('writes each token’s entry as revokeJti does, in one pipeline, and none of one that has expired', async () => {
    const { fastify, setex, pipeline } = fakePipeline();

    await revokeJtis(fastify, [
      { jti: 'jti-1', ttlSeconds: 59.2, owner },
      { jti: 'jti-2', ttlSeconds: 0, owner },
      { jti: 'jti-3', ttlSeconds: 30 },
    ]);

    expect(pipeline).toHaveBeenCalledOnce();
    expect(setex.mock.calls).toEqual([
      ['revoked-access-token:jti-1', 60, JSON.stringify(owner)],
      ['revoked-access-token:jti-3', 30, '1'],
    ]);
  });

  it('asks Redis nothing when no token is left to write', async () => {
    const { fastify, pipeline } = fakePipeline();
    await revokeJtis(fastify, []);
    await revokeJtis(fastify, [{ jti: 'jti-1', ttlSeconds: -1, owner }]);
    expect(pipeline).not.toHaveBeenCalled();
  });

  it('fails when one entry was not written, though the pipeline itself went through', async () => {
    const failure = new Error('READONLY');
    const { fastify } = fakePipeline((key) =>
      key.endsWith('jti-2') ? [failure, undefined] : [null, 'OK']
    );
    await expect(
      revokeJtis(fastify, [
        { jti: 'jti-1', ttlSeconds: 30, owner },
        { jti: 'jti-2', ttlSeconds: 30, owner },
      ])
    ).rejects.toBe(failure);
  });
});

describe('revokedTokenOwner', () => {
  it('reads the owner an entry names', async () => {
    const { fastify } = fakeRedis();
    await revokeJti(fastify, 'jti-1', 60, {
      realmId: REALM_ID,
      clientId: 'app',
    });

    expect(await revokedTokenOwner(fastify, 'jti-1')).toEqual({
      realmId: REALM_ID,
      clientId: 'app',
    });
  });

  it('names no owner for a token that is not revoked, a bare marker or a value that does not parse', async () => {
    const { fastify, values } = fakeRedis();
    values.set('revoked-access-token:marker', '1');
    values.set('revoked-access-token:garbled', '{"realmId":');
    values.set(
      'revoked-access-token:partial',
      JSON.stringify({ realmId: REALM_ID })
    );
    values.set('revoked-access-token:array', '[1]');

    for (const jti of ['absent', 'marker', 'garbled', 'partial', 'array', '']) {
      expect(await revokedTokenOwner(fastify, jti), jti).toBeUndefined();
    }
  });
});
