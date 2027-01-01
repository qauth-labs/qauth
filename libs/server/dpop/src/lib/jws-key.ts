import { timingSafeEqual } from 'node:crypto';

import type { JWK } from 'jose';

/**
 * What the verifiers of this library share: the rules for a key that a JWT
 * carries in its own `jwk` header, and a few checks of its parts. Internal: the
 * package exports the limit alone.
 */

/**
 * The largest RSA modulus a proof key may have, in bits. Anyone may send a
 * proof, and verifying under a larger key costs several times as much.
 */
export const MAX_DPOP_RSA_MODULUS_BITS = 4096;

/** The longest RSA public exponent a proof key may have, in bytes. */
const MAX_RSA_EXPONENT_BYTES = 4;

/** Base64url with no padding (RFC 7515 §2). */
const BASE64URL = /^[A-Za-z0-9_-]+$/;

/** A compact JWS: three base64url parts, none empty. */
export const COMPACT_JWS = /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/;

/** JWK members that only a private or a symmetric key has (RFC 7518 §6, RFC 8037 §2). */
const PRIVATE_KEY_MEMBERS = [
  'd',
  'p',
  'q',
  'dp',
  'dq',
  'qi',
  'oth',
  'k',
  'priv',
] as const;

export function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

export function sameText(a: string, b: string): boolean {
  const left = Buffer.from(a, 'utf8');
  const right = Buffer.from(b, 'utf8');
  return left.length === right.length && timingSafeEqual(left, right);
}

/** Whether a `jwk` header holds more than a public key: a private member, or a symmetric key. */
export function hasPrivateMember(jwk: Record<string, unknown>): boolean {
  return (
    jwk['kty'] === 'oct' || PRIVATE_KEY_MEMBERS.some((member) => member in jwk)
  );
}

/** A base64url value in its one canonical form, decoded: no padding, no stray bits. */
function canonicalBytes(value: unknown): Buffer | undefined {
  if (typeof value !== 'string' || !BASE64URL.test(value)) return undefined;
  const bytes = Buffer.from(value, 'base64url');
  return bytes.toString('base64url') === value ? bytes : undefined;
}

/**
 * The members RFC 7638 §3.2 hashes for the key's type, or `undefined` when one
 * is missing or not in canonical base64url, or an RSA key is over
 * {@link MAX_DPOP_RSA_MODULUS_BITS} bits or has a longer exponent than four
 * bytes. Base64url that decodes to the same bytes in several spellings would
 * give one key several thumbprints; only the canonical spelling is accepted,
 * and nothing else the client put in the `jwk` reaches the import or the
 * caller.
 */
export function publicKeyMembers(
  jwk: Record<string, unknown>
): JWK | undefined {
  const { kty, crv, x, y, n, e } = jwk;
  switch (kty) {
    case 'EC':
      return typeof crv === 'string' && canonicalBytes(x) && canonicalBytes(y)
        ? { crv, kty, x: x as string, y: y as string }
        : undefined;
    case 'OKP':
      return typeof crv === 'string' && canonicalBytes(x)
        ? { crv, kty, x: x as string }
        : undefined;
    case 'RSA': {
      const modulus = canonicalBytes(n);
      const exponent = canonicalBytes(e);
      if (modulus === undefined || exponent === undefined) return undefined;
      const first = modulus.findIndex((byte) => byte !== 0);
      if (
        first === -1 ||
        modulus.length - first > MAX_DPOP_RSA_MODULUS_BITS / 8
      )
        return undefined;
      if (exponent.length > MAX_RSA_EXPONENT_BYTES) return undefined;
      return { e: e as string, kty, n: n as string };
    }
    default:
      return undefined;
  }
}
