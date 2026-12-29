import { describe, expect, it } from 'vitest';

import { issuerPqcRequirementOf, pqcAlgsOf } from './issuer-pqc';

/** What another issuer's JWKS requires of a token (ADR-022 §4 and its #1195 amendment, #1235). */
describe('issuerPqcRequirementOf', () => {
  const ed = { kty: 'OKP', crv: 'Ed25519', kid: 'ed-1', alg: 'EdDSA', x: 'x' };
  const mlDsa = { kty: 'AKP', kid: 'ml-1', alg: 'ML-DSA-87', pub: 'p' };
  const slhDsa = {
    kty: 'AKP',
    kid: 'slh-1',
    alg: 'SLH-DSA-SHA2-128f',
    pub: 'q',
  };

  it('requires nothing of an issuer that publishes no post-quantum key', () => {
    expect(issuerPqcRequirementOf([ed], ed)).toEqual({
      requiresMlDsa: false,
      requiresHashBased: false,
      keys: [],
    });
  });

  it('requires every post-quantum algorithm the set publishes when the key names no set', () => {
    expect(issuerPqcRequirementOf([ed, mlDsa, slhDsa], ed)).toMatchObject({
      requiresMlDsa: true,
      requiresHashBased: true,
      keys: [
        { kid: 'ml-1', alg: 'ML-DSA-87', pub: 'p' },
        { kid: 'slh-1', alg: 'SLH-DSA-SHA2-128f', pub: 'q' },
      ],
    });
  });

  it('requires exactly what the key’s pqc_algs names, [] naming none', () => {
    const keys = [mlDsa, slhDsa];
    expect(
      issuerPqcRequirementOf([...keys, { ...ed, pqc_algs: ['ML-DSA-87'] }], {
        ...ed,
        pqc_algs: ['ML-DSA-87'],
      })
    ).toMatchObject({ requiresMlDsa: true, requiresHashBased: false });
    expect(issuerPqcRequirementOf(keys, { ...ed, pqc_algs: [] })).toMatchObject(
      {
        requiresMlDsa: false,
        requiresHashBased: false,
      }
    );
  });

  it('reads a pqc_algs it cannot read as absent, so the stricter rule applies', () => {
    expect(pqcAlgsOf('ML-DSA-87')).toBeUndefined();
    expect(pqcAlgsOf([1])).toBeUndefined();
    expect(
      pqcAlgsOf(Array.from({ length: 9 }, () => 'ML-DSA-87'))
    ).toBeUndefined();
    expect(
      issuerPqcRequirementOf([mlDsa], { ...ed, pqc_algs: 'none' })
    ).toMatchObject({
      requiresMlDsa: true,
    });
  });

  it('counts an ML-DSA or SLH-DSA key whose pub it cannot read, with no key to verify with (#1235)', () => {
    const { pub: _ml, ...unreadableMlDsa } = mlDsa;
    const { pub: _slh, ...unreadableSlhDsa } = slhDsa;
    expect(
      issuerPqcRequirementOf([ed, unreadableMlDsa, unreadableSlhDsa], ed)
    ).toEqual({
      requiresMlDsa: true,
      requiresHashBased: true,
      keys: [],
    });
  });

  it('ignores a key that is not an AKP key of a known algorithm', () => {
    const odd = [
      { kty: 'AKP', kid: 'x', alg: 'FALCON-512', pub: 'p' },
      { kty: 'OKP', kid: 'y', alg: 'ML-DSA-65', pub: 'p' },
    ];
    expect(issuerPqcRequirementOf([ed, ...odd], ed)).toEqual({
      requiresMlDsa: false,
      requiresHashBased: false,
      keys: [],
    });
  });
});
