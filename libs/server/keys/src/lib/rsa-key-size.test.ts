import { generateKeyPairSync } from 'node:crypto';

import { describe, expect, it } from 'vitest';

import {
  isShortRsaKey,
  RECOMMENDED_RSA_MODULUS_BITS,
  rsaModulusBits,
} from './rsa-key-size';

function rsaJwk(modulusLength: number): Record<string, unknown> {
  const { publicKey } = generateKeyPairSync('rsa', { modulusLength });
  return publicKey.export({ format: 'jwk' }) as Record<string, unknown>;
}

describe('rsaModulusBits', () => {
  it.each([2048, 3072])('reads a %i-bit modulus from n', (bits) => {
    expect(rsaModulusBits(rsaJwk(bits))).toBe(bits);
  });

  it('counts the bits of the first octet, not whole octets', () => {
    // 0x01 then 255 octets: a 2041-bit value.
    const n = Buffer.concat([
      Buffer.from([0x01]),
      Buffer.alloc(255, 0xff),
    ]).toString('base64url');
    expect(rsaModulusBits({ kty: 'RSA', n, e: 'AQAB' })).toBe(2041);
  });

  it('skips a leading zero octet', () => {
    const n = Buffer.concat([
      Buffer.from([0x00]),
      Buffer.alloc(384, 0xff),
    ]).toString('base64url');
    expect(rsaModulusBits({ kty: 'RSA', n, e: 'AQAB' })).toBe(3072);
  });

  it('is undefined for a key that is not RSA, or an n that is no base64url', () => {
    expect(
      rsaModulusBits({ kty: 'OKP', crv: 'Ed25519', x: 'AAAA' })
    ).toBeUndefined();
    expect(rsaModulusBits({ kty: 'RSA', e: 'AQAB' })).toBeUndefined();
    expect(
      rsaModulusBits({ kty: 'RSA', n: 'not base64url!', e: 'AQAB' })
    ).toBeUndefined();
    expect(
      rsaModulusBits({ kty: 'RSA', n: 'AAAA', e: 'AQAB' })
    ).toBeUndefined();
  });
});

describe('isShortRsaKey', () => {
  it(`is true below ${RECOMMENDED_RSA_MODULUS_BITS} bits and false from there`, () => {
    expect(RECOMMENDED_RSA_MODULUS_BITS).toBe(3072);
    expect(isShortRsaKey(rsaJwk(2048))).toBe(true);
    expect(isShortRsaKey(rsaJwk(3072))).toBe(false);
    const n = Buffer.concat([
      Buffer.from([0x7f]),
      Buffer.alloc(383, 0xff),
    ]).toString('base64url');
    expect(isShortRsaKey({ kty: 'RSA', n, e: 'AQAB' })).toBe(true);
  });

  it('is false for a key that is not RSA', () => {
    expect(
      isShortRsaKey({ kty: 'EC', crv: 'P-384', x: 'AAAA', y: 'AAAA' })
    ).toBe(false);
  });
});
