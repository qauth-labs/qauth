import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import {
  INTROSPECTION_CACHE_MAX_AGE_MS,
  IntrospectionAnswerCache,
  introspectionCacheKey,
  verifiedTokenCacheKey,
} from './introspection-cache';

const NOW_MS = Date.UTC(2026, 11, 8, 12, 0, 0);
const NOW = NOW_MS / 1000;

describe('IntrospectionAnswerCache (#750)', () => {
  beforeEach(() => {
    vi.useFakeTimers();
    vi.setSystemTime(NOW_MS);
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  function cache(maxEntries?: number) {
    return new IntrospectionAnswerCache({
      maxAgeMs: INTROSPECTION_CACHE_MAX_AGE_MS,
      maxEntries,
    });
  }

  it('keeps an active answer for 60 seconds when the token lives longer', async () => {
    const kept = cache();
    const answer = { active: true, exp: NOW + 900 };
    await kept.answerOnce('k', async () => answer);

    vi.setSystemTime(NOW_MS + 59_999);
    expect(kept.get('k')).toBe(answer);
    vi.setSystemTime(NOW_MS + 60_000);
    expect(kept.get('k')).toBeUndefined();
  });

  it('never keeps an active answer past the exp it reports', async () => {
    const kept = cache();
    await kept.answerOnce('k', async () => ({ active: true, exp: NOW + 10 }));

    vi.setSystemTime(NOW_MS + 9_999);
    expect(kept.get('k')).toBeDefined();
    vi.setSystemTime(NOW_MS + 10_000);
    expect(kept.get('k')).toBeUndefined();
  });

  it('keeps no active answer without a numeric exp, nor one already past it', async () => {
    const kept = cache();
    await kept.answerOnce('none', async () => ({ active: true }));
    await kept.answerOnce('text', async () => ({
      active: true,
      exp: String(NOW + 900),
    }));
    await kept.answerOnce('past', async () => ({ active: true, exp: NOW }));
    expect(kept.size).toBe(0);
  });

  it('keeps an inactive answer for the full age: it only refuses', async () => {
    const kept = cache();
    await kept.answerOnce('k', async () => ({ active: false }));

    vi.setSystemTime(NOW_MS + 59_999);
    expect(kept.get('k')).toEqual({ active: false });
    vi.setSystemTime(NOW_MS + 60_000);
    expect(kept.get('k')).toBeUndefined();
  });

  it('keeps nothing of a call that failed, and makes it again next time', async () => {
    const kept = cache();
    await expect(
      kept.answerOnce('k', async () => {
        throw new Error('AS down');
      })
    ).rejects.toThrow('AS down');
    expect(kept.get('k')).toBeUndefined();

    const answer = { active: true, exp: NOW + 900 };
    await expect(kept.answerOnce('k', async () => answer)).resolves.toBe(
      answer
    );
  });

  it('shares one call between the requests that ask while it is under way', async () => {
    const kept = cache();
    let release: (answer: Record<string, unknown>) => void = () => undefined;
    const introspect = vi.fn(
      () =>
        new Promise<Record<string, unknown>>((resolve) => {
          release = resolve;
        })
    );
    const first = kept.answerOnce('k', introspect);
    const second = kept.answerOnce('k', introspect);
    release({ active: true, exp: NOW + 900 });

    await expect(first).resolves.toEqual({ active: true, exp: NOW + 900 });
    await expect(second).resolves.toEqual({ active: true, exp: NOW + 900 });
    expect(introspect).toHaveBeenCalledTimes(1);
  });

  it('drops the answer kept longest once full', async () => {
    const kept = cache(2);
    for (const key of ['a', 'b', 'c']) {
      await kept.answerOnce(key, async () => ({ active: false }));
    }
    expect(kept.size).toBe(2);
    expect(kept.get('a')).toBeUndefined();
    expect(kept.get('b')).toBeDefined();
    expect(kept.get('c')).toBeDefined();
  });

  it('forgets an answer on request', async () => {
    const kept = cache();
    await kept.answerOnce('k', async () => ({ active: false }));
    kept.forget('k');
    expect(kept.get('k')).toBeUndefined();
  });
});

describe('introspectionCacheKey', () => {
  it('is the SHA-256 digest of the whole token, base64url', async () => {
    // SHA-256("abc"), RFC 6234 §8.5.
    expect(await introspectionCacheKey('abc')).toBe(
      'ungWv48Bz-pBQUDeXa4iI7ADYaOWF3qctBD_YfIAFa0'
    );
  });

  it('tells apart two tokens that differ only in their signature', async () => {
    const signingInput = 'eyJhbGciOiJFZERTQSJ9.eyJzdWIiOiJ1In0';
    expect(await introspectionCacheKey(`${signingInput}.c2lnLTE`)).not.toBe(
      await introspectionCacheKey(`${signingInput}.c2lnLTI`)
    );
  });
});

describe('verifiedTokenCacheKey', () => {
  it('is one key for a token however its signature is written, and never a whole token’s', async () => {
    const signingInput = 'eyJhbGciOiJFZERTQSJ9.eyJzdWIiOiJ1In0';
    const key = await verifiedTokenCacheKey(`${signingInput}.c2lnLTE`);
    expect(await verifiedTokenCacheKey(`${signingInput}.c2lnLTI`)).toBe(key);
    expect(await introspectionCacheKey(signingInput)).not.toBe(key);
    expect(
      await verifiedTokenCacheKey(
        'eyJhbGciOiJFZERTQSJ9.eyJzdWIiOiJ2In0.c2lnLTE'
      )
    ).not.toBe(key);
  });
});
