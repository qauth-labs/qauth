import { describe, expect, it } from 'vitest';

import {
  issuerPqcRefusalMessage,
  issuerPqcRequirementOf,
  pqcAlgsOf,
} from './issuer-pqc';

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
      namesUncheckableAlgorithm: false,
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

  // #1852: a name this version does not know requires its signature all the
  // same, from an issuer that publishes no post-quantum key too.
  it.each([
    ['an unknown SLH-DSA set alone', ['SLH-DSA-SHA2-256f'], true, true],
    ['an unknown algorithm alone', ['FALCON-1024'], false, true],
    ['an empty name', [''], false, true],
    ['a name of 40 characters', ['X'.repeat(40)], false, true],
    ['a set no carrier signs with', ['ML-DSA-44'], false, true],
    [
      'a known ML-DSA set and an unknown SLH-DSA one',
      ['ML-DSA-87', 'SLH-DSA-SHA2-256f'],
      true,
      true,
    ],
    [
      'a known ML-DSA set and another algorithm',
      ['ML-DSA-87', 'FALCON-1024'],
      false,
      false,
    ],
    ['a known SLH-DSA set alone', ['SLH-DSA-SHA2-128f'], true, false],
  ])(
    'requires the ML-DSA signature of a key that names %s',
    (_name, pqcAlgs, requiresHashBased, namesUncheckableAlgorithm) => {
      const key = { ...ed, pqc_algs: pqcAlgs };

      expect(issuerPqcRequirementOf([key], key)).toEqual({
        requiresMlDsa: true,
        requiresHashBased,
        namesUncheckableAlgorithm,
        keys: [],
      });
    }
  );

  it('gives a pqc_algs it cannot read the answer of a key without one', () => {
    const keys = [mlDsa, slhDsa];
    for (const unreadable of [
      'ML-DSA-87',
      null,
      [1],
      Array.from({ length: 9 }, () => 'FALCON-1024'),
    ]) {
      const key = { ...ed, pqc_algs: unreadable };
      expect(issuerPqcRequirementOf([key, ...keys], key)).toEqual(
        issuerPqcRequirementOf([ed, ...keys], ed)
      );
      expect(issuerPqcRequirementOf([key], key)).toEqual(
        issuerPqcRequirementOf([ed], ed)
      );
    }
  });

  it('counts an ML-DSA or SLH-DSA key whose pub it cannot read, with no key to verify with (#1235)', () => {
    const { pub: _ml, ...unreadableMlDsa } = mlDsa;
    const { pub: _slh, ...unreadableSlhDsa } = slhDsa;
    expect(
      issuerPqcRequirementOf([ed, unreadableMlDsa, unreadableSlhDsa], ed)
    ).toEqual({
      requiresMlDsa: true,
      requiresHashBased: true,
      namesUncheckableAlgorithm: false,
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
      namesUncheckableAlgorithm: false,
      keys: [],
    });
  });
});

describe('issuerPqcRefusalMessage', () => {
  const requirementOf = (pqcAlgs: string[]) =>
    issuerPqcRequirementOf([], { kty: 'OKP', pqc_algs: pqcAlgs });

  it('says that the issuer names an algorithm QAuth cannot check only where that is the reason', () => {
    expect(
      issuerPqcRefusalMessage(requirementOf(['FALCON-1024']), 'no signature')
    ).toBe(
      'no signature (the issuer names a post-quantum algorithm that QAuth cannot check)'
    );
    expect(
      issuerPqcRefusalMessage(
        requirementOf(['ML-DSA-87', 'FALCON-1024']),
        'no signature'
      )
    ).toBe('no signature');
  });
});
