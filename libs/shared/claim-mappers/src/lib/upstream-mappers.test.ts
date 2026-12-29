import { describe, expect, it } from 'vitest';

import {
  applyUpstreamClaimMapper,
  checkUpstreamClaimMapper,
  DEFAULT_UPSTREAM_CLAIM_MAPPERS,
  isReservedAttribute,
  mapUpstreamClaims,
  MAX_UPSTREAM_VALUE_LENGTH,
} from './upstream-mappers';

/** What `input` is refused for: each problem's member and code. */
function refusals(input: unknown): unknown {
  const check = checkUpstreamClaimMapper(input);
  return check.ok
    ? []
    : check.problems.map(({ path, code }) => ({ path, code }));
}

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
      mapper: {
        claim: ['address', 'locality'],
        attribute: 'city',
        transform: 'trim',
      },
    });
  });

  it('refuses a bad mapper', () => {
    expect(refusals('x')).toEqual([{ path: [], code: 'not_a_mapper' }]);
    expect(
      refusals({
        claim: 'name',
        attribute: 'Full Name',
        transform: 'eval',
        code: 'x',
      })
    ).toEqual([
      { path: ['code'], code: 'unknown_member' },
      { path: ['claim'], code: 'invalid_claim' },
      { path: ['attribute'], code: 'invalid_attribute' },
      { path: ['transform'], code: 'invalid_transform' },
    ]);
    expect(refusals({})).toEqual([
      { path: ['claim'], code: 'missing' },
      { path: ['attribute'], code: 'missing' },
    ]);
  });

  it('refuses sub, the address, a role, a group and a verified flag as the attribute (#713)', () => {
    for (const attribute of [
      'sub',
      'email',
      'eMail',
      'clientId',
      'qauthTier',
      'role',
      'roles',
      'realmRoles',
      'clientRoles',
      'realmAccess',
      'resourceAccess',
      'group',
      'groups',
      'verified',
      'emailVerified',
      'phoneNumberVerified',
      'verifiedAt',
    ]) {
      expect(isReservedAttribute(attribute), attribute).toBe(true);
      expect(refusals({ claim: ['department'], attribute }), attribute).toEqual(
        [{ path: ['attribute'], code: 'reserved_attribute' }]
      );
    }
  });

  it("refuses an attribute outside the realm's profile schema, when it is given (#713)", () => {
    const mapper = { claim: ['department'], attribute: 'department' };
    expect(
      checkUpstreamClaimMapper(mapper, {
        profileFields: new Set(['department']),
      })
    ).toEqual({
      ok: true,
      mapper,
    });
    const check = checkUpstreamClaimMapper(mapper, {
      profileFields: new Set(['locale']),
    });
    expect(check).toMatchObject({
      ok: false,
      problems: [{ path: ['attribute'], code: 'unknown_attribute' }],
    });
  });

  it('takes name, and a word that only holds the name of a role or a group', () => {
    for (const attribute of ['name', 'jobRole', 'bloodGroup', 'department']) {
      expect(isReservedAttribute(attribute), attribute).toBe(false);
      expect(refusals({ claim: ['x'], attribute }), attribute).toEqual([]);
    }
  });

  it('reads a claim, with each transform, and gives nothing for a missing claim', () => {
    const read = (
      claim: string[],
      transform?: 'trim' | 'lowercase' | 'uppercase' | 'first'
    ) =>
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
    for (const transform of [
      undefined,
      'trim',
      'lowercase',
      'uppercase',
      'first',
    ] as const) {
      expect(read(['missing'], transform), String(transform)).toBeUndefined();
      expect(
        read(['address', 'missing'], transform),
        String(transform)
      ).toBeUndefined();
    }
  });

  it('gives nothing for a list, an object, an empty string or a value too long to store', () => {
    expect(
      applyUpstreamClaimMapper(CLAIMS, { claim: ['groups'], attribute: 'x' })
    ).toBeUndefined();
    expect(
      applyUpstreamClaimMapper(CLAIMS, { claim: ['address'], attribute: 'x' })
    ).toBeUndefined();
    expect(
      applyUpstreamClaimMapper(CLAIMS, { claim: ['empty'], attribute: 'x' })
    ).toBeUndefined();
    const long = { v: 'x'.repeat(MAX_UPSTREAM_VALUE_LENGTH + 1) };
    expect(
      applyUpstreamClaimMapper(long, { claim: ['v'], attribute: 'x' })
    ).toBeUndefined();
    const fits = { v: 'x'.repeat(MAX_UPSTREAM_VALUE_LENGTH) };
    expect(
      applyUpstreamClaimMapper(fits, { claim: ['v'], attribute: 'x' })
    ).toBe(fits.v);
  });
});

describe("a provider's mappers over one sign-in's claims (#713)", () => {
  const any = () => true;
  const STANDARD = {
    name: ' Ada Lovelace ',
    given_name: 'Ada',
    family_name: 'Lovelace',
    picture: 'https://idp.example.com/ada.png',
    locale: 'en-GB',
  };

  it('maps the standard claims by default', () => {
    expect(mapUpstreamClaims(STANDARD, [], any)).toEqual([
      { attribute: 'name', value: 'Ada Lovelace' },
      { attribute: 'givenName', value: 'Ada' },
      { attribute: 'familyName', value: 'Lovelace' },
      { attribute: 'picture', value: 'https://idp.example.com/ada.png' },
      { attribute: 'locale', value: 'en-GB' },
    ]);
    for (const mapper of DEFAULT_UPSTREAM_CLAIM_MAPPERS) {
      expect(checkUpstreamClaimMapper(mapper), mapper.attribute).toEqual({
        ok: true,
        mapper,
      });
    }
  });

  it('gives only what the realm takes', () => {
    expect(
      mapUpstreamClaims(STANDARD, [], (attribute) => attribute === 'locale')
    ).toEqual([{ attribute: 'locale', value: 'en-GB' }]);
  });

  it("puts a provider's own mapper in a default's place, its missing claim included", () => {
    const own = [{ claim: ['preferred_locale'], attribute: 'locale' }];
    const mapped = mapUpstreamClaims(
      { ...STANDARD, preferred_locale: 'fr' },
      own,
      any
    );
    expect(mapped[0]).toEqual({ attribute: 'locale', value: 'fr' });
    expect(
      mapped.filter(({ attribute }) => attribute === 'locale')
    ).toHaveLength(1);
    expect(
      mapUpstreamClaims(STANDARD, own, any).some(
        ({ attribute }) => attribute === 'locale'
      )
    ).toBe(false);
  });

  it('takes the first mapper to an attribute that gives a value the realm accepts', () => {
    const own = [
      { claim: ['missing'], attribute: 'department' },
      { claim: ['unit'], attribute: 'department' },
      { claim: ['team'], attribute: 'department', transform: 'uppercase' },
      { claim: ['org'], attribute: 'department' },
    ];
    expect(
      mapUpstreamClaims(
        { unit: 'refused', team: 'orders', org: 'later' },
        own,
        (_, value) => value !== 'refused'
      )
    ).toEqual([{ attribute: 'department', value: 'ORDERS' }]);
  });

  it('gives nothing for a stored mapper that no longer passes the check', () => {
    expect(
      mapUpstreamClaims(
        { groups: ['admins'], id: 'x' },
        [
          { claim: ['groups'], attribute: 'groups', transform: 'first' },
          { claim: ['id'], attribute: 'sub' },
          'not a mapper',
        ],
        any
      )
    ).toEqual([]);
  });

  it('gives nothing for claims that are no object', () => {
    for (const claims of [undefined, null, 'x', ['name']]) {
      expect(mapUpstreamClaims(claims, [], any)).toEqual([]);
    }
  });
});
