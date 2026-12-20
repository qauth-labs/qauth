import { describe, expect, it } from 'vitest';

import {
  applyUpstreamClaimMapper,
  checkUpstreamClaimMapper,
  MAX_UPSTREAM_VALUE_LENGTH,
} from './upstream-mappers';

const CLAIMS = {
  name: 'Ada Lovelace',
  locale: 'EN-gb',
  address: { locality: ' London ' },
  groups: ['engineering', 'leads'],
  employee_number: 4711,
  verified_member: true,
  empty: '',
};

describe('upstream claim mappers, the language in the other direction (#703)', () => {
  it('takes a mapper from a claim path to an attribute', () => {
    expect(
      checkUpstreamClaimMapper({
        claim: ['address', 'locality'],
        attribute: 'city',
        transform: 'trim',
      })
    ).toEqual({
      ok: true,
      mapper: { claim: ['address', 'locality'], attribute: 'city', transform: 'trim' },
    });
  });

  it('refuses a bad mapper', () => {
    expect(checkUpstreamClaimMapper('x')).toEqual({
      ok: false,
      problems: [{ path: [], code: 'not_a_mapper' }],
    });
    expect(
      checkUpstreamClaimMapper({
        claim: 'name',
        attribute: 'Full Name',
        transform: 'eval',
        code: 'x',
      })
    ).toEqual({
      ok: false,
      problems: [
        { path: ['code'], code: 'unknown_member' },
        { path: ['claim'], code: 'invalid_claim' },
        { path: ['attribute'], code: 'invalid_attribute' },
        { path: ['transform'], code: 'invalid_transform' },
      ],
    });
    expect(checkUpstreamClaimMapper({})).toEqual({
      ok: false,
      problems: [
        { path: ['claim'], code: 'missing' },
        { path: ['attribute'], code: 'missing' },
      ],
    });
  });

  it('refuses an attribute the server reads itself, as the token mappers do', () => {
    for (const attribute of ['email', 'emailVerified', 'sub', 'phoneNumberVerified']) {
      expect(checkUpstreamClaimMapper({ claim: ['email'], attribute })).toEqual({
        ok: false,
        problems: [{ path: ['attribute'], code: 'reserved_attribute' }],
      });
    }
  });

  it('reads a claim, with each transform, and gives nothing for a missing claim', () => {
    const read = (claim: string[], transform?: 'trim' | 'lowercase' | 'uppercase' | 'first') =>
      applyUpstreamClaimMapper(CLAIMS, {
        claim,
        attribute: 'x',
        ...(transform ? { transform } : {}),
      });
    expect(read(['name'])).toBe('Ada Lovelace');
    expect(read(['address', 'locality'], 'trim')).toBe('London');
    expect(read(['locale'], 'lowercase')).toBe('en-gb');
    expect(read(['locale'], 'uppercase')).toBe('EN-GB');
    expect(read(['groups'], 'first')).toBe('engineering');
    expect(read(['employee_number'])).toBe('4711');
    expect(read(['verified_member'])).toBe('true');
    for (const transform of [undefined, 'trim', 'lowercase', 'uppercase', 'first'] as const) {
      expect(read(['missing'], transform), String(transform)).toBeUndefined();
      expect(read(['address', 'missing'], transform), String(transform)).toBeUndefined();
    }
  });

  it('gives nothing for a list, an object, an empty string or a value too long to store', () => {
    expect(applyUpstreamClaimMapper(CLAIMS, { claim: ['groups'], attribute: 'x' })).toBeUndefined();
    expect(
      applyUpstreamClaimMapper(CLAIMS, { claim: ['address'], attribute: 'x' })
    ).toBeUndefined();
    expect(applyUpstreamClaimMapper(CLAIMS, { claim: ['empty'], attribute: 'x' })).toBeUndefined();
    const long = { v: 'x'.repeat(MAX_UPSTREAM_VALUE_LENGTH + 1) };
    expect(applyUpstreamClaimMapper(long, { claim: ['v'], attribute: 'x' })).toBeUndefined();
    const fits = { v: 'x'.repeat(MAX_UPSTREAM_VALUE_LENGTH) };
    expect(applyUpstreamClaimMapper(fits, { claim: ['v'], attribute: 'x' })).toBe(fits.v);
  });
});
