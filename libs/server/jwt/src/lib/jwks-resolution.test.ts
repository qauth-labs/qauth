import { describe, expect, it } from 'vitest';

import {
  assertDistinctJwksKeyIds,
  type PublishedJwk,
  selectJwksKey,
} from './jwks-resolution';

const okp = (kid?: string): PublishedJwk => ({
  kty: 'OKP',
  crv: 'Ed25519',
  x: 'x-bytes',
  use: 'sig',
  alg: 'EdDSA',
  ...(kid !== undefined ? { kid } : {}),
});

const akp = (kid?: string): PublishedJwk => ({
  kty: 'AKP',
  pub: 'pub-bytes',
  use: 'sig',
  alg: 'ML-DSA-65',
  ...(kid !== undefined ? { kid } : {}),
});

describe('selectJwksKey — resolution is keyed on (kid, alg), never kid alone (#248 F9)', () => {
  it('resolves an ML-DSA-87 AKP entry by its own alg, and never as ML-DSA-65 (#1198)', () => {
    const akp87: PublishedJwk = {
      kty: 'AKP',
      pub: 'pub-bytes',
      use: 'sig',
      alg: 'ML-DSA-87',
      kid: 'mldsa87-2026',
    };
    const keys = [okp('ed-2026'), akp('mldsa65-2026'), akp87];

    expect(selectJwksKey(keys, { kid: 'mldsa87-2026', alg: 'ML-DSA-87' })).toBe(
      akp87
    );
    expect(
      selectJwksKey(keys, { kid: 'mldsa87-2026', alg: 'ML-DSA-65' })
    ).toBeUndefined();
    expect(
      selectJwksKey(keys, { kid: 'mldsa65-2026', alg: 'ML-DSA-87' })
    ).toBeUndefined();
    // An ML-DSA-87 entry published under another kty is refused, as for ML-DSA-65.
    // Not a shape this server publishes, so the type has to be forced.
    const lying = {
      ...okp('mldsa87-2026'),
      alg: 'ML-DSA-87',
    } as unknown as PublishedJwk;
    expect(
      selectJwksKey([lying], { kid: 'mldsa87-2026', alg: 'ML-DSA-87' })
    ).toBeUndefined();
  });

  it('resolves the OKP and AKP entries of a hybrid JWKS to different keys', () => {
    const keys = [okp('ed-2026'), akp('mldsa-2026')];

    expect(selectJwksKey(keys, { kid: 'ed-2026', alg: 'EdDSA' })).toBe(keys[0]);
    expect(selectJwksKey(keys, { kid: 'mldsa-2026', alg: 'ML-DSA-65' })).toBe(
      keys[1]
    );
  });

  it('REFUSES a kid/alg mismatch — the algorithm-confusion case kid-alone allows', () => {
    // This is the whole point of the finding: an ML-DSA kid asked for as EdDSA
    // must not resolve to the ML-DSA key (nor to the Ed25519 one).
    const keys = [okp('ed-2026'), akp('mldsa-2026')];

    expect(
      selectJwksKey(keys, { kid: 'mldsa-2026', alg: 'EdDSA' })
    ).toBeUndefined();
    expect(
      selectJwksKey(keys, { kid: 'ed-2026', alg: 'ML-DSA-65' })
    ).toBeUndefined();
  });

  it('distinguishes same-kid entries by algorithm instead of returning the first match', () => {
    // A JWKS this server would refuse to publish (see assertDistinctJwksKeyIds),
    // but a FEDERATED one may look like this — resolution must still be exact.
    const keys = [okp('shared'), akp('shared')];

    expect(selectJwksKey(keys, { kid: 'shared', alg: 'EdDSA' })).toBe(keys[0]);
    expect(selectJwksKey(keys, { kid: 'shared', alg: 'ML-DSA-65' })).toBe(
      keys[1]
    );
  });

  it('resolves a retired key by its own kid alongside the active one', () => {
    const keys = [okp('ed-2026'), okp('ed-2025'), akp('mldsa-2026')];

    expect(selectJwksKey(keys, { kid: 'ed-2025', alg: 'EdDSA' })).toBe(keys[1]);
    expect(selectJwksKey(keys, { kid: 'ed-2026', alg: 'EdDSA' })).toBe(keys[0]);
  });

  it('returns undefined for an unknown kid rather than falling back to any key', () => {
    expect(
      selectJwksKey([okp('ed-2026'), akp('mldsa-2026')], {
        kid: 'ed-2024',
        alg: 'EdDSA',
      })
    ).toBeUndefined();
  });

  it('resolves an unkeyed selector to the unkeyed entry', () => {
    const single = [okp(), akp()];
    expect(selectJwksKey(single, { alg: 'EdDSA' })).toBe(single[0]);
    expect(selectJwksKey(single, { alg: 'ML-DSA-65' })).toBe(single[1]);
  });

  it('keeps unkeyed tokens verifiable once rotation publishes a kid-bearing key', () => {
    // The rotation-compatibility case. An unkeyed selector must address ONLY
    // the un-`kid`-ed entry — treating it as a wildcard over the algorithm
    // would make the selector ambiguous the moment the first retired key is
    // published, breaking every still-valid token signed before a `kid` was
    // configured.
    const rotating = [okp(), okp('ed-2025')];
    expect(selectJwksKey(rotating, { alg: 'EdDSA' })).toBe(rotating[0]);

    const rotatingPqc = [akp(), akp('mldsa-2025')];
    expect(selectJwksKey(rotatingPqc, { alg: 'ML-DSA-65' })).toBe(
      rotatingPqc[0]
    );
  });

  it('fails closed for an unkeyed selector when every entry carries a kid', () => {
    expect(
      selectJwksKey([okp('ed-2026'), okp('ed-2025')], { alg: 'EdDSA' })
    ).toBeUndefined();
  });

  it('rejects an entry whose kty contradicts its alg (tampered/malformed JWKS)', () => {
    // Deliberately ill-typed: only an external/tampered JWKS can look like this,
    // which is exactly the input `selectJwksKey` has to survive.
    const lying = {
      ...akp('mldsa-2026'),
      kty: 'OKP',
    } as unknown as PublishedJwk;
    expect(
      selectJwksKey([lying], { kid: 'mldsa-2026', alg: 'ML-DSA-65' })
    ).toBeUndefined();

    const alsoLying = {
      ...okp('ed-2026'),
      kty: 'AKP',
    } as unknown as PublishedJwk;
    expect(
      selectJwksKey([alsoLying], { kid: 'ed-2026', alg: 'EdDSA' })
    ).toBeUndefined();
  });

  it('returns undefined for an empty JWKS', () => {
    expect(selectJwksKey([], { kid: 'ed-2026', alg: 'EdDSA' })).toBeUndefined();
  });

  it('resolves an ES384 entry only as an EC P-384 key (#1245)', () => {
    const p384: PublishedJwk = {
      kty: 'EC',
      crv: 'P-384',
      x: 'x-bytes',
      y: 'y-bytes',
      use: 'sig',
      alg: 'ES384',
      kid: 'ec-2026',
    };
    expect(
      selectJwksKey([okp('ed-2026'), p384], { kid: 'ec-2026', alg: 'ES384' })
    ).toBe(p384);
    // Never as EdDSA, and an EdDSA kid never as ES384.
    expect(
      selectJwksKey([p384], { kid: 'ec-2026', alg: 'EdDSA' })
    ).toBeUndefined();
    expect(
      selectJwksKey([okp('ed-2026')], { kid: 'ed-2026', alg: 'ES384' })
    ).toBeUndefined();
    // An entry that says ES384 on another curve or key type is refused.
    const p256 = { ...p384, crv: 'P-256' } as unknown as PublishedJwk;
    expect(
      selectJwksKey([p256], { kid: 'ec-2026', alg: 'ES384' })
    ).toBeUndefined();
    const okpLying = {
      ...okp('ec-2026'),
      alg: 'ES384',
    } as unknown as PublishedJwk;
    expect(
      selectJwksKey([okpLying], { kid: 'ec-2026', alg: 'ES384' })
    ).toBeUndefined();
  });
});

describe('assertDistinctJwksKeyIds — the JWKS this server publishes (#248 F9)', () => {
  it('accepts an active + retired + AKP set with distinct kids', () => {
    expect(() =>
      assertDistinctJwksKeyIds([
        okp('ed-2026'),
        okp('ed-2025'),
        akp('mldsa-2026'),
        akp('mldsa-2025'),
      ])
    ).not.toThrow();
  });

  it('rejects a kid reused ACROSS the OKP and AKP halves', () => {
    // Stock JOSE clients do select on kid alone, so a kid shared by two
    // algorithms is a trap even though selectJwksKey itself copes.
    expect(() =>
      assertDistinctJwksKeyIds([okp('key-1'), akp('key-1')])
    ).toThrow(/duplicate kid 'key-1'/);
  });

  it('rejects a kid reused between an active and a retired key of the same algorithm', () => {
    expect(() =>
      assertDistinctJwksKeyIds([okp('ed-2026'), okp('ed-2026')])
    ).toThrow(/duplicate kid 'ed-2026'/);
  });

  it('allows the legacy single-key shape with no kid at all', () => {
    expect(() => assertDistinctJwksKeyIds([okp()])).not.toThrow();
    expect(() => assertDistinctJwksKeyIds([okp(), akp()])).not.toThrow();
  });

  it('rejects two un-kid-ed keys of the same algorithm (mutually unaddressable)', () => {
    expect(() => assertDistinctJwksKeyIds([okp(), okp()])).toThrow(
      /without a kid/
    );
  });
});
