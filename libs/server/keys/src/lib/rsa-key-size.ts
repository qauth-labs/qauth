/**
 * The size of RSA keys (#1251).
 *
 * QAuth generates RSA keys of 3072 bits (`RSA_SIGNING_KEY_MODULUS_BITS` in
 * `@qauth-labs/core-crypto`), the interim classical size CNSA 1.0 and the
 * Chrome Root Program's post of 4 December 2026 name. Keys of 2048 bits up to
 * that size, which an operator imported or configured or an earlier release
 * generated, are still accepted (`MIN_RSA_MODULUS_BITS` is the floor), and
 * the boot logs one warning for each of them in use. Refusing them is a later
 * release's decision, under ADR-018's rules for removed behaviour.
 */

import { RSA_SIGNING_KEY_MODULUS_BITS } from '@qauth-labs/core-crypto';

/**
 * RSA keys shorter than this many bits are accepted, with a warning at boot:
 * the size QAuth generates.
 */
export const RECOMMENDED_RSA_MODULUS_BITS = RSA_SIGNING_KEY_MODULUS_BITS;

/**
 * The modulus length in bits of an RSA public JWK, from its `n` member, or
 * `undefined` when the JWK is not RSA or `n` is no base64url string.
 */
export function rsaModulusBits(
  jwk: Readonly<Record<string, unknown>>
): number | undefined {
  if (jwk['kty'] !== 'RSA') return undefined;
  const n = jwk['n'];
  if (typeof n !== 'string' || !/^[A-Za-z0-9_-]+$/.test(n)) return undefined;
  const modulus = Buffer.from(n, 'base64url');
  // `n` holds the fewest octets (RFC 7518 §2); skip any leading zero octet a
  // non-conforming producer wrote anyway.
  let start = 0;
  while (start < modulus.length && modulus[start] === 0) start += 1;
  const lead = modulus[start];
  if (lead === undefined) return undefined;
  return (modulus.length - start - 1) * 8 + (32 - Math.clz32(lead));
}

/** Whether an RSA public JWK is shorter than {@link RECOMMENDED_RSA_MODULUS_BITS}. */
export function isShortRsaKey(jwk: Readonly<Record<string, unknown>>): boolean {
  const bits = rsaModulusBits(jwk);
  return bits !== undefined && bits < RECOMMENDED_RSA_MODULUS_BITS;
}
