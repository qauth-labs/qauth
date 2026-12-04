import { describe, expect, it, vi } from 'vitest';

import { appendAuthorizeParams } from './pending-authorization';

describe('appendAuthorizeParams', () => {
  /** The query string `params` become. */
  const queryOf = (params: Record<string, unknown>) => {
    const search = new URLSearchParams();
    appendAuthorizeParams(search, params);
    return search.toString();
  };

  it('carries strings, numbers, booleans and flat lists of them, in order', () => {
    expect(
      queryOf({
        client_id: 'app',
        max_age: 300,
        resource: ['https://a.example/', 'https://b.example/'],
        flag: true,
      })
    ).toBe(
      'client_id=app&max_age=300&resource=https%3A%2F%2Fa.example%2F&resource=https%3A%2F%2Fb.example%2F&flag=true'
    );
  });

  it('leaves out undefined, null, objects and nested lists WITHOUT converting them', () => {
    const toString = vi.fn(() => 'x');
    // Shaped like the attack: `String()` of this walks every level.
    let nested: unknown = [{ toString }];
    for (let i = 0; i < 100; i += 1) nested = [nested, ''];

    expect(
      queryOf({ a: undefined, b: null, c: { toString }, dpop_jkt: nested, d: [null, 'kept'] })
    ).toBe('dpop_jkt=&d=kept');
    expect(toString).not.toHaveBeenCalled();
  });
});
