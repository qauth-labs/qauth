import { describe, expect, expectTypeOf, it } from 'vitest';

import {
  PQC_SIGNATURE_MEMBER,
  PQC_SIGNATURE_MEMBER_SUFFIX,
  type PqcSignatureMemberOf,
  pqcSignatureMemberOf,
} from './hybrid-constants';

describe('pqcSignatureMemberOf (ADR-022 §3, #1233)', () => {
  it.each([
    ['access_token', 'access_token_pqc_signature'],
    ['id_token', 'id_token_pqc_signature'],
    ['logout_token', 'logout_token_pqc_signature'],
  ])('names the signature member of %s %s', (member, expected) => {
    expect(pqcSignatureMemberOf(member)).toBe(expected);
  });

  it('appends the suffix to the token member, which ends in the signature member of introspection', () => {
    expect(PQC_SIGNATURE_MEMBER_SUFFIX).toBe(`_${PQC_SIGNATURE_MEMBER}`);
    expect(
      pqcSignatureMemberOf('access_token').endsWith(PQC_SIGNATURE_MEMBER)
    ).toBe(true);
  });

  it('types the member as the literal name, so a schema keyed by it has that member', () => {
    expectTypeOf(
      pqcSignatureMemberOf('access_token')
    ).toEqualTypeOf<'access_token_pqc_signature'>();
    expectTypeOf<
      PqcSignatureMemberOf<'id_token'>
    >().toEqualTypeOf<'id_token_pqc_signature'>();
  });
});
