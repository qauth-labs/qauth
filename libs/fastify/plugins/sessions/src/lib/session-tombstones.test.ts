import {
  sessionCacheKey,
  sessionTombstoneKey,
} from '@qauth-labs/server-sessions';
import { describe, expect, it, vi } from 'vitest';

import { tombstoneEndedSessions } from './session-tombstones';

const REALM = '0199a000-0000-7000-8000-00000000000a';
const SID = '0199a000-0000-7000-8000-0000000000c1';
const OTHER = '0199a000-0000-7000-8000-0000000000c2';

/** A Redis double that records each write, and fails the keys `failing` names. */
function redisDouble(
  failing: (key: string) => 'reject' | 'hang' | undefined = () => undefined
) {
  const writes: [string, string, string, number][] = [];
  const deleted: string[] = [];
  const answer = (key: string) => {
    const failure = failing(key);
    if (failure === 'reject') return Promise.reject(new Error('down'));
    if (failure === 'hang') return new Promise<never>(() => undefined);
    return undefined;
  };
  return {
    writes,
    deleted,
    redis: {
      mget: vi.fn(async () => []),
      set: vi.fn(async (key: string, value: string, mode: 'PX', ms: number) => {
        await answer(key);
        writes.push([key, value, mode, ms]);
        return 'OK';
      }),
      del: vi.fn(async (...keys: string[]) => {
        deleted.push(...keys);
        return keys.length;
      }),
    },
  };
}

describe('the tombstones of sessions ended outside the session service (#699)', () => {
  it('writes the tombstone, twice the cache time, then drops the cache entry, of each session', async () => {
    const { redis, writes, deleted } = redisDouble();
    const failed = await tombstoneEndedSessions(redis, [
      { realmId: REALM, sid: SID },
      { realmId: REALM, sid: OTHER },
    ]);
    expect(failed).toBe(0);
    expect(writes).toEqual([
      [sessionTombstoneKey(REALM, SID), '1', 'PX', 120_000],
      [sessionTombstoneKey(REALM, OTHER), '1', 'PX', 120_000],
    ]);
    expect(deleted).toEqual([
      sessionCacheKey(REALM, SID),
      sessionCacheKey(REALM, OTHER),
    ]);
  });

  it('follows the cache time it is given', async () => {
    const { redis, writes } = redisDouble();
    await tombstoneEndedSessions(redis, [{ realmId: REALM, sid: SID }], {
      cacheTtlSeconds: 5,
    });
    expect(writes[0]?.[3]).toBe(10_000);
  });

  it('writes nothing for no session', async () => {
    const { redis } = redisDouble();
    expect(await tombstoneEndedSessions(redis, [])).toBe(0);
    expect(redis.set).not.toHaveBeenCalled();
  });

  it('counts a write that fails or does not answer in time, and throws nothing', async () => {
    const { redis, writes } = redisDouble((key) =>
      key === sessionTombstoneKey(REALM, SID)
        ? 'reject'
        : key === sessionTombstoneKey(REALM, OTHER)
          ? 'hang'
          : undefined
    );
    const third = '0199a000-0000-7000-8000-0000000000c3';
    const failed = await tombstoneEndedSessions(
      redis,
      [
        { realmId: REALM, sid: SID },
        { realmId: REALM, sid: OTHER },
        { realmId: REALM, sid: third },
      ],
      { timeoutMs: 20 }
    );
    expect(failed).toBe(2);
    expect(writes.map(([key]) => key)).toEqual([
      sessionTombstoneKey(REALM, third),
    ]);
  });
});
