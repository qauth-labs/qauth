import { describe, expect, it } from 'vitest';

import {
  createStepReadLimit,
  MAX_COUNTED_BROWSERS,
  STEP_READ_WINDOW_MS,
  STEP_READS_PER_WINDOW,
} from './step-read-limit';

describe('the step-read limit', () => {
  it('allows the authorization endpoint’s budget a minute per browser by default', () => {
    expect(STEP_READS_PER_WINDOW).toBe(60);
    expect(STEP_READ_WINDOW_MS).toBe(60_000);
    const limit = createStepReadLimit({ now: () => 0 });
    for (let read = 0; read < 60; read += 1) {
      expect(limit('192.0.2.1').allowed).toBe(true);
    }
    expect(limit('192.0.2.1').allowed).toBe(false);
  });

  it('counts each browser apart, and starts a new window when one ends', () => {
    let time = 1_000;
    const limit = createStepReadLimit({ limit: 1, windowMs: 10_000, now: () => time });
    expect(limit('a').allowed).toBe(true);
    expect(limit('b').allowed).toBe(true);
    time = 4_000;
    expect(limit('a')).toEqual({ allowed: false, retryAfterSeconds: 7, firstRefusal: true });
    time = 10_999;
    expect(limit('a')).toEqual({ allowed: false, retryAfterSeconds: 1, firstRefusal: false });
    time = 11_000;
    expect(limit('a').allowed).toBe(true);
  });

  it('marks the first refusal of each window alone', () => {
    let time = 0;
    const limit = createStepReadLimit({ limit: 0, windowMs: 1_000, now: () => time });
    const firsts = [];
    for (let read = 0; read < 5; read += 1) {
      const decision = limit('a');
      firsts.push(!decision.allowed && decision.firstRefusal);
    }
    time = 1_000;
    const next = limit('a');
    firsts.push(!next.allowed && next.firstRefusal);
    expect(firsts).toEqual([true, false, false, false, false, true]);
  });

  it('counts the browsers of no known address together', () => {
    const limit = createStepReadLimit({ limit: 1, now: () => 0 });
    expect(limit(undefined).allowed).toBe(true);
    expect(limit('').allowed).toBe(false);
  });

  it('holds a bounded number of browsers, forgetting the oldest window first', () => {
    expect(MAX_COUNTED_BROWSERS).toBe(10_000);
    let time = 0;
    const limit = createStepReadLimit({ limit: 1, maxBrowsers: 2, now: () => time });
    expect(limit('a').allowed).toBe(true);
    time = 1;
    expect(limit('b').allowed).toBe(true);
    time = 2;
    // A third browser: `a`'s window, the oldest, is forgotten.
    expect(limit('c').allowed).toBe(true);
    expect(limit('b').allowed).toBe(false);
    expect(limit('c').allowed).toBe(false);
    expect(limit('a').allowed).toBe(true);
  });
});
