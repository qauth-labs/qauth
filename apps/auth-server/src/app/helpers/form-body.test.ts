import { describe, expect, it } from 'vitest';

import { FORM_BODY_MAX_FIELDS, parseFormBody } from './form-body';

describe('parseFormBody', () => {
  it('decodes the fields, a repeated one as an array', () => {
    expect({
      ...parseFormBody('a=1+2&b=%C3%BC&r=x&r=y&empty=&bare&bad=%zz'),
    }).toEqual({
      a: '1 2',
      b: 'ü',
      r: ['x', 'y'],
      empty: '',
      bare: '',
      bad: '%zz',
    });
    expect({ ...parseFormBody('') }).toEqual({});
  });

  it('returns an object without a prototype', () => {
    expect(Object.getPrototypeOf(parseFormBody('__proto__=x'))).toBeNull();
  });

  it('refuses a form with too many fields', () => {
    const form = (count: number) =>
      Array.from({ length: count }, (_, i) => `k${i}=v`).join('&');
    expect(Object.keys(parseFormBody(form(FORM_BODY_MAX_FIELDS)))).toHaveLength(
      FORM_BODY_MAX_FIELDS
    );
    expect(() => parseFormBody(form(FORM_BODY_MAX_FIELDS + 1))).toThrow(
      'too many fields'
    );
  });
});
