import { describe, expect, it } from 'vitest';

import { sessionEndInputOf, sessionsOf } from './sessions-data';

/**
 * The sessions as the page reads them from the account API's answer (#688):
 * only what the contract states, with this browser's session marked by the
 * API, or by the console's own sign-in when the token names none.
 */

const A = '3f2a9c1e-7b4d-4e8f-9a6b-1c2d3e4f5a6b';
const B = '7c1e5a2b-4d3f-4b6a-9e8d-2f1a0b9c8d7e';

const item = (id: string, extra: Record<string, unknown> = {}) => ({
  id,
  current: false,
  createdAt: '2026-12-18T22:05:10Z',
  lastSeenAt: '2026-12-20T23:41:00.123Z',
  device: { label: 'Safari on iPhone' },
  ...extra,
});

describe('sessionsOf', () => {
  it('reads each session, with its location when there is one, and whether there are more', () => {
    expect(
      sessionsOf({
        items: [
          item(A, {
            current: true,
            location: { country: 'DE', region: 'Berlin' },
          }),
          item(B),
        ],
        nextCursor: 'next',
      })
    ).toEqual({
      items: [
        {
          id: A,
          current: true,
          createdAt: '2026-12-18T22:05:10Z',
          lastSeenAt: '2026-12-20T23:41:00.123Z',
          device: 'Safari on iPhone',
          location: { country: 'DE', region: 'Berlin' },
        },
        {
          id: B,
          current: false,
          createdAt: '2026-12-18T22:05:10Z',
          lastSeenAt: '2026-12-20T23:41:00.123Z',
          device: 'Safari on iPhone',
        },
      ],
      more: true,
    });
  });

  it('keeps only what the page shows', () => {
    const read = sessionsOf({
      items: [item(A, { ipAddress: '192.0.2.1' })],
      nextCursor: null,
    });
    expect(JSON.stringify(read)).not.toContain('192.0.2.1');
  });

  it('marks the console’s own session when the API marks none, and trusts the API’s mark', () => {
    const unmarked = { items: [item(A), item(B)], nextCursor: null };
    expect(
      sessionsOf(unmarked, B.toUpperCase())?.items.map((s) => s.current)
    ).toEqual([false, true]);
    expect(sessionsOf(unmarked)?.items.map((s) => s.current)).toEqual([
      false,
      false,
    ]);
    const marked = {
      items: [item(A, { current: true }), item(B)],
      nextCursor: null,
    };
    expect(sessionsOf(marked, B)?.items.map((s) => s.current)).toEqual([
      true,
      false,
    ]);
  });

  it('refuses an answer that is not the contract’s', () => {
    for (const answer of [
      null,
      { items: 'none', nextCursor: null },
      { items: [], nextCursor: 3 },
      { items: [item('not-an-id')], nextCursor: null },
      { items: [item(A, { current: 'yes' })], nextCursor: null },
      { items: [item(A, { createdAt: 'yesterday' })], nextCursor: null },
      { items: [item(A, { device: { label: '' } })], nextCursor: null },
      {
        items: [item(A, { device: { label: 'x'.repeat(97) } })],
        nextCursor: null,
      },
      { items: [item(A, { location: { country: 'de' } })], nextCursor: null },
      {
        items: [item(A, { location: { region: 'Berlin' } })],
        nextCursor: null,
      },
      {
        items: [
          item(A, { location: { country: 'DE', region: 'x'.repeat(65) } }),
        ],
        nextCursor: null,
      },
      {
        items: [item(A, { current: true }), item(B, { current: true })],
        nextCursor: null,
      },
      { items: Array.from({ length: 101 }, () => item(A)), nextCursor: null },
    ]) {
      expect(sessionsOf(answer)).toBeUndefined();
    }
  });
});

describe('sessionEndInputOf', () => {
  it('takes a session id alone', () => {
    expect(sessionEndInputOf({ sessionId: A })).toEqual({ sessionId: A });
    expect(sessionEndInputOf({ sessionId: A.toUpperCase() })).toBeUndefined();
    expect(
      sessionEndInputOf({ sessionId: '../password/change' })
    ).toBeUndefined();
    expect(sessionEndInputOf({ sessionId: A, other: true })).toBeUndefined();
    expect(sessionEndInputOf([A])).toBeUndefined();
  });
});
