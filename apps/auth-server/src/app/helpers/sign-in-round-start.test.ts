import type { FastifyRequest } from 'fastify';
import { describe, expect, it, vi } from 'vitest';

import { REDIS_KEYS } from '../constants/redis-keys';
import { endSignInsInProgress, redisNow } from './password-change-cutoff';
import {
  noteOwnChange,
  noteRoundStart,
  roundOvertaken,
  roundStartOf,
} from './sign-in-round-start';

vi.mock('../../config/env', () => ({ env: { NODE_ENV: 'test' } }));

const START = 1_800_000_000_000;

/** A server whose Redis keeps its own clock, and a request to it. */
function harness() {
  const values = new Map<string, string>();
  const clock = { now: START };
  const server = {
    redis: {
      time: async () => [
        String(Math.floor(clock.now / 1000)),
        String((clock.now % 1000) * 1000 + 999),
      ],
      get: async (key: string) => values.get(key) ?? null,
      set: async (key: string, value: string) => {
        const previous = values.get(key) ?? null;
        values.set(key, value);
        return previous;
      },
    },
    sessionEpochs: { lastReset: vi.fn(async () => null) },
  };
  const request = { server } as unknown as FastifyRequest;
  return { server: request.server, request, values, clock };
}

describe('the start of a sign-in round', () => {
  it('is read from the clock of Redis, in milliseconds, and kept once', async () => {
    const h = harness();
    h.clock.now = START + 7;
    expect(await redisNow(h.server)).toBe(START + 7);
    expect(roundStartOf(h.request)).toBeUndefined();
    await noteRoundStart(h.request);
    h.clock.now = START + 50;
    await noteRoundStart(h.request);
    expect(roundStartOf(h.request)).toBe(START + 7);
  });

  it('is overtaken by a change of the account from then on, and by no earlier one', async () => {
    const h = harness();
    await endSignInsInProgress(h.server, 'realm-1', 'user-1');
    h.clock.now += 1;
    await noteRoundStart(h.request);
    expect(await roundOvertaken(h.request, 'realm-1', 'user-1')).toBe(false);
    const cutoff = await endSignInsInProgress(h.server, 'realm-1', 'user-1');
    expect(cutoff).toEqual({ at: START + 1, previous: START });
    expect(h.values.get(REDIS_KEYS.PASSWORD_CHANGED('realm-1', 'user-1'))).toBe(
      String(START + 1)
    );
    expect(await roundOvertaken(h.request, 'realm-1', 'user-1')).toBe(true);
    expect(await roundOvertaken(h.request, 'realm-1', 'user-2')).toBe(false);
  });

  it('is not overtaken by the change the round made itself, but by a later one', async () => {
    const h = harness();
    await noteRoundStart(h.request);
    h.clock.now += 10;
    noteOwnChange(
      h.request,
      (await endSignInsInProgress(h.server, 'realm-1', 'user-1')).at
    );
    expect(await roundOvertaken(h.request, 'realm-1', 'user-1')).toBe(false);
    h.clock.now += 10;
    await endSignInsInProgress(h.server, 'realm-1', 'user-1');
    expect(await roundOvertaken(h.request, 'realm-1', 'user-1')).toBe(true);
  });

  it('gives two changes of one millisecond a time each, so neither passes for the other', async () => {
    const h = harness();
    expect(await endSignInsInProgress(h.server, 'realm-1', 'user-1')).toEqual({
      at: START,
      previous: null,
    });
    // Another change in the same millisecond, then the first one's second write.
    expect(await endSignInsInProgress(h.server, 'realm-1', 'user-1')).toEqual({
      at: START + 1,
      previous: START,
    });
    expect(await endSignInsInProgress(h.server, 'realm-1', 'user-1')).toEqual({
      at: START + 2,
      previous: START + 1,
    });
  });

  it('asks nothing for a request that runs no round', async () => {
    const h = harness();
    await endSignInsInProgress(h.server, 'realm-1', 'user-1');
    expect(await roundOvertaken(h.request, 'realm-1', 'user-1')).toBe(false);
  });
});
