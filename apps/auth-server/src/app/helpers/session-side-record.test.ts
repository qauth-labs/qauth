import type { FastifyInstance } from 'fastify';
import { beforeEach, describe, expect, it, vi } from 'vitest';

// The fixture signs session cookies, which reads the cookie secret.
vi.mock('../../config/env', () => ({
  env: { SESSION_COOKIE_SECRET: 'test-secret-at-least-32-characters-long-padding' },
}));

import { createMemorySessionRedis, type MemorySessionRedis } from '../../testing/browser-sessions';
import {
  deleteSessionSideRecord,
  readSessionSideRecord,
  writeSessionSideRecord,
} from './session-side-record';

const SESSION = {
  realmId: '22222222-2222-4222-8222-222222222222',
  sid: '0190a5c8-0000-7000-8000-00000000000a',
  expiresAt: Date.now() + 3_600_000,
};
const KEY = `browser-session-side:${SESSION.realmId}:${SESSION.sid}`;

let redis: MemorySessionRedis;
let fastify: FastifyInstance;

beforeEach(() => {
  redis = createMemorySessionRedis();
  fastify = { redis } as unknown as FastifyInstance;
});

describe('session side record', () => {
  it('reads an absent record as an empty one', async () => {
    await expect(readSessionSideRecord(fastify, SESSION)).resolves.toEqual({});
  });

  it('keeps each value in its own field, keyed by the realm and the sid', async () => {
    await writeSessionSideRecord(fastify, SESSION, { identifier: 'alice@example.com' });
    await writeSessionSideRecord(fastify, SESSION, { apiCsrfToken: 'api-token' });

    // A later write sets only what it names.
    await expect(readSessionSideRecord(fastify, SESSION)).resolves.toEqual({
      identifier: 'alice@example.com',
      apiCsrfToken: 'api-token',
    });
    expect([...(redis.hashes.get(KEY)?.keys() ?? [])].sort()).toEqual([
      'apiCsrfToken',
      'identifier',
    ]);
  });

  it('expires with the session absolute end on every write, never later', async () => {
    await writeSessionSideRecord(fastify, SESSION, { apiCsrfToken: 'a' });
    expect(redis.expiries.get(KEY)).toBe(SESSION.expiresAt);

    await writeSessionSideRecord(
      fastify,
      { ...SESSION, expiresAt: SESSION.expiresAt },
      { identifier: 'b' }
    );
    expect(redis.expiries.get(KEY)).toBe(SESSION.expiresAt);
  });

  it('sends nothing for an empty update', async () => {
    await writeSessionSideRecord(fastify, SESSION, {});

    expect(redis.multi).not.toHaveBeenCalled();
  });

  it('leaves out a field it does not write', async () => {
    // As a record a server of an earlier release wrote still holds.
    redis.hashes.set(
      KEY,
      new Map([
        ['identifier', 'alice@example.com'],
        ['csrfToken', 'consent-token'],
        ['consentScopes:app-1', '["openid"]'],
      ])
    );

    await expect(readSessionSideRecord(fastify, SESSION)).resolves.toEqual({
      identifier: 'alice@example.com',
    });
  });

  it('deletes the whole record', async () => {
    await writeSessionSideRecord(fastify, SESSION, { apiCsrfToken: 'a' });

    await deleteSessionSideRecord(fastify, SESSION.realmId, SESSION.sid);

    expect(redis.hashes.has(KEY)).toBe(false);
  });

  it('fails a write whose MULTI reports a failed command', async () => {
    redis.multi.mockReturnValueOnce({
      hset() {
        return this;
      },
      sadd() {
        return this;
      },
      pexpireat() {
        return this;
      },
      exec: vi.fn().mockResolvedValue([[new Error('WRONGTYPE'), null]]),
    } as never);

    await expect(writeSessionSideRecord(fastify, SESSION, { apiCsrfToken: 'a' })).rejects.toThrow(
      'WRONGTYPE'
    );
  });
});
