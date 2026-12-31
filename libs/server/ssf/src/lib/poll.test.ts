import { describe, expect, it } from 'vitest';

import {
  pollLimit,
  pollRequestSchema,
  pollResponseSchema,
  pollSetErrors,
} from './poll';

/** The poll endpoint's request and answer (RFC 8936 §2.2, §2.3, #1659). */

const accepts = (body: unknown) => pollRequestSchema.safeParse(body).success;

describe('pollRequestSchema', () => {
  it('takes the requests of RFC 8936 §2.4', () => {
    for (const body of [
      {},
      { returnImmediately: true },
      { ack: ['a', 'b'], maxEvents: 0, returnImmediately: true },
      { ack: ['a'], returnImmediately: false },
      {
        ack: ['a'],
        setErrs: { b: { err: 'authentication_failed', description: 'no' } },
        returnImmediately: true,
      },
      { ack: [], setErrs: {} },
    ]) {
      expect(accepts(body), JSON.stringify(body)).toBe(true);
    }
  });

  it('refuses anything else', () => {
    for (const body of [
      null,
      [],
      { maxEvents: -1 },
      { maxEvents: 1.5 },
      { maxEvents: '1' },
      { returnImmediately: 'true' },
      { ack: 'a' },
      { ack: [1] },
      { ack: [''] },
      { ack: Array.from({ length: 1001 }, (_, n) => `${n}`) },
      { setErrs: [] },
      { setErrs: { a: 'invalid_key' } },
      { setErrs: { a: { description: 'no code' } } },
      {
        setErrs: Object.fromEntries(
          Array.from({ length: 1001 }, (_, n) => [`j${n}`, { err: 'x' }])
        ),
      },
    ]) {
      expect(accepts(body), JSON.stringify(body)?.slice(0, 60)).toBe(false);
    }
  });
});

describe('pollLimit', () => {
  it.each([
    [{}, 100],
    [{ maxEvents: 0 }, 0],
    [{ maxEvents: 7 }, 7],
    [{ maxEvents: 5000 }, 100],
  ])('reads %o as %i SETs', (request, limit) => {
    expect(pollLimit(request)).toBe(limit);
  });
});

describe('pollSetErrors', () => {
  it('names each error by its code, and one it does not know by none of the receiver’s words', () => {
    expect(
      pollSetErrors({
        setErrs: {
          a: { err: 'invalid_key', description: 'secret details' },
          b: { err: 'Something else entirely' },
        },
      })
    ).toEqual([
      { jti: 'a', errorClass: 'set_invalid_key' },
      { jti: 'b', errorClass: 'set_refused' },
    ]);
    expect(pollSetErrors({})).toEqual([]);
  });
});

describe('pollResponseSchema', () => {
  it('holds the SETs by their jti', () => {
    const answer = { sets: { a: 'h.p.s' }, moreAvailable: false };
    expect(pollResponseSchema.parse(answer)).toEqual(answer);
  });
});
