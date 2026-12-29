import { describe, expect, it } from 'vitest';

import {
  browserKey,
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
    const limit = createStepReadLimit({
      limit: 1,
      windowMs: 10_000,
      now: () => time,
    });
    expect(limit('a').allowed).toBe(true);
    expect(limit('b').allowed).toBe(true);
    time = 4_000;
    expect(limit('a')).toEqual({
      allowed: false,
      retryAfterSeconds: 7,
      firstRefusal: true,
    });
    time = 10_999;
    expect(limit('a')).toEqual({
      allowed: false,
      retryAfterSeconds: 1,
      firstRefusal: false,
    });
    time = 11_000;
    expect(limit('a').allowed).toBe(true);
  });

  it('marks the first refusal of each window alone', () => {
    let time = 0;
    const limit = createStepReadLimit({
      limit: 0,
      windowMs: 1_000,
      now: () => time,
    });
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

  it('counts an IPv6 client by its /64, so stepping through its addresses gains nothing', () => {
    const allow = createStepReadLimit({ limit: 2, maxBrowsers: 2 });
    expect(allow('2001:db8:1:2::1')).toEqual({ allowed: true });
    expect(allow('2001:db8:1:2:ffff:ffff:ffff:fffe')).toEqual({
      allowed: true,
    });
    expect(allow('2001:0db8:0001:0002::3').allowed).toBe(false);
    // Another /64 is another browser.
    expect(allow('2001:db8:1:3::1')).toEqual({ allowed: true });
  });

  it('counts an IPv4-mapped client by its IPv4 address, in either written form', () => {
    const allow = createStepReadLimit({ limit: 1 });
    expect(allow('::ffff:c000:201')).toEqual({ allowed: true });
    // Another IPv4 address in the same form is another browser, not one /64.
    expect(allow('::ffff:c000:202')).toEqual({ allowed: true });
    expect(allow('::ffff:192.0.2.1').allowed).toBe(false);
    expect(allow('192.0.2.2').allowed).toBe(false);
  });

  it('keys a browser by its IPv4 address, its IPv6 /64, or as given', () => {
    expect(browserKey('192.0.2.7')).toBe('192.0.2.7');
    expect(browserKey('::ffff:192.0.2.7')).toBe('192.0.2.7');
    expect(browserKey('::FFFF:192.0.2.7')).toBe('192.0.2.7');
    expect(browserKey('::ffff:c000:207')).toBe('192.0.2.7');
    expect(browserKey('0:0:0:0:0:FFFF:C000:0207')).toBe('192.0.2.7');
    expect(browserKey('2001:DB8:0:0:1::1')).toBe('2001:db8:0:0::/64');
    expect(browserKey('2001:db8::1')).toBe('2001:db8:0:0::/64');
    expect(browserKey('fe80::1%eth0')).toBe('fe80:0:0:0::/64');
    expect(browserKey('::1')).toBe('0:0:0:0::/64');
    expect(browserKey('2001:db8:1:2:3:4:192.0.2.1')).toBe('2001:db8:1:2::/64');
    expect(browserKey('1:2:3:4:5:6:7:8')).toBe('1:2:3:4::/64');
    for (const odd of ['1::2::3', '1:2:3', 'g::1', '1:2:3:4:5:6:7:8:9']) {
      expect(browserKey(odd), odd).toBe(odd);
    }
    expect(browserKey(undefined)).toBe('unknown');
    expect(browserKey('')).toBe('unknown');
  });

  it('counts the browsers of no known address together', () => {
    const limit = createStepReadLimit({ limit: 1, now: () => 0 });
    expect(limit(undefined).allowed).toBe(true);
    expect(limit('').allowed).toBe(false);
  });

  it('holds a bounded number of browsers, forgetting the oldest window first', () => {
    expect(MAX_COUNTED_BROWSERS).toBe(10_000);
    let time = 0;
    const limit = createStepReadLimit({
      limit: 1,
      maxBrowsers: 2,
      now: () => time,
    });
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
