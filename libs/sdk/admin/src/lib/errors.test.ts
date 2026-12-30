import { describe, expect, it } from 'vitest';

import { cleanServerText, problemOf } from './errors';

describe('cleanServerText', () => {
  it('takes time that grows with the text and no faster', () => {
    const text = 'eyJ'.repeat(100_000);
    const start = performance.now();
    expect(cleanServerText(text)).toHaveLength(1_001);
    // Milliseconds; the square of the text's length would be many seconds.
    expect(performance.now() - start).toBeLessThan(1_000);
  });

  it.each([
    ['a.b.eyJh.p.s.c', 'a.b.[redacted].c'],
    ['Bearer=xeyJh.p.s', 'Bearer=x[redacted]'],
    ['eyJh.p.s eyJh..', '[redacted] [redacted]'],
    ['eyJa.eyJb.eyJc.eyJd.e.f', '[redacted].[redacted]'],
    ['eyJh.p and eyJh', 'eyJh.p and eyJh'],
  ])('cleans %s', (text, clean) => {
    expect(cleanServerText(text)).toBe(clean);
  });

  it('replaces the request credentials and anything shaped like a JWS', () => {
    expect(
      cleanServerText('token opaque-secret-value refused', [
        'opaque-secret-value',
      ])
    ).toBe('token [redacted] refused');
    expect(
      cleanServerText('saw eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJ4In0.c2ln here')
    ).toBe('saw [redacted] here');
  });

  it('escapes controls, line separators and bidirectional overrides', () => {
    const text = cleanServerText(
      `a\r\nb${String.fromCharCode(0x2028)}c${String.fromCharCode(0x202e)}d`
    );
    expect(text).toBe('a\\u{d}\\u{a}b\\u{2028}c\\u{202e}d');
  });

  it('bounds the length', () => {
    expect(cleanServerText('x'.repeat(5_000))).toHaveLength(1_001);
  });
});

describe('problemOf', () => {
  it('reads an RFC 9457 problem', () => {
    const read = problemOf(
      409,
      JSON.stringify({
        code: 'conflict',
        title: 'Conflict',
        detail: 'stale',
        trace_id: 't-1',
        errors: [{ pointer: '/a', message: 'm' }, 7],
      }),
      new Headers(),
      []
    );
    expect(read).toEqual({
      status: 409,
      code: 'conflict',
      title: 'Conflict',
      detail: 'stale',
      traceId: 't-1',
      errors: [{ pointer: '/a', message: 'm' }],
    });
  });

  it('answers the status alone for another body', () => {
    expect(problemOf(500, '[1,2]', new Headers(), [])).toEqual({
      status: 500,
      errors: [],
    });
  });
});
