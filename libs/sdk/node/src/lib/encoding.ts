import { base64url } from 'jose';

/**
 * Byte and text helpers on WebCrypto alone, so the package runs wherever
 * `crypto.getRandomValues`, `crypto.subtle` and `fetch` exist: Node 22 and
 * later, and other runtimes with WebCrypto (#598).
 */

const encoder = new TextEncoder();

/** `bytes` as base64url without padding. */
export function base64urlEncode(bytes: Uint8Array): string {
  return base64url.encode(bytes);
}

/** `length` random bytes from the platform's CSPRNG, as base64url: 32 bytes give 43 characters. */
export function randomToken(length = 32): string {
  return base64urlEncode(crypto.getRandomValues(new Uint8Array(length)));
}

/** SHA-256 of `text`'s UTF-8 bytes. */
export async function sha256(text: string): Promise<Uint8Array> {
  return new Uint8Array(
    await crypto.subtle.digest('SHA-256', encoder.encode(text))
  );
}

/**
 * Whether `a` and `b` are the same string, in time that depends only on
 * their lengths, not on where they first differ.
 */
export function timingSafeEqual(a: string, b: string): boolean {
  const left = encoder.encode(a);
  const right = encoder.encode(b);
  let difference = left.length ^ right.length;
  const length = Math.max(left.length, right.length);
  for (let i = 0; i < length; i += 1) {
    difference |= (left[i] ?? 0) ^ (right[i] ?? 0);
  }
  return difference === 0;
}

/** A value in `application/x-www-form-urlencoded` form (RFC 6749 Appendix B). */
export function formEncode(value: string): string {
  return new URLSearchParams({ v: value }).toString().slice(2);
}
