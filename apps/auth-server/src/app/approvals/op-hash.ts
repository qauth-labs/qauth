import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';

import { canonicalizeJson } from '@qauth-labs/fastify-plugin-db';

/**
 * WHAT AN APPROVAL IS BOUND TO (ADR-019 Decision 7, ADR-014 §14, issues #512
 * and #1655).
 *
 * An approval is given for one exact request. Each kind of approval writes
 * its request as a JSON value of its own, such as the admin API's canonical
 * request (`admin/approvals/canonical-request.ts`), and binds the approval to
 * `op_hash`: the SHA-256 of the value's RFC 8785 form, the canonicalizer the
 * admin audit log hashes with, and of a nonce of the server's. The challenge
 * an approver's factor signs is derived from it (`./factor.ts`).
 *
 * The value is hashed with the nonce and never without it: a digest without
 * the nonce would let anyone with a copy of the stored approvals test guesses
 * of the request, a secret it may hold included, against it (#901).
 */

/** A JSON value, as the canonicalizer takes it. */
export type CanonicalValue =
  | string
  | number
  | boolean
  | null
  | readonly CanonicalValue[]
  | { readonly [member: string]: CanonicalValue };

/** A request that has no canonical form: a value outside JSON, or one the approval store cannot keep. */
export class CanonicalRequestError extends Error {
  override readonly name = 'CanonicalRequestError';
}

/** The length of the server's nonce. */
export const APPROVAL_NONCE_BYTES = 32;

/** Whether `value` is a plain object, as the canonicalizer takes one. */
export function isPlainObject(
  value: unknown
): value is Record<string, unknown> {
  if (typeof value !== 'object' || value === null || Array.isArray(value))
    return false;
  const prototype = Object.getPrototypeOf(value);
  return prototype === Object.prototype || prototype === null;
}

const sha256 = (text: string): Buffer =>
  createHash('sha256').update(text, 'utf8').digest();

/**
 * `op_hash`: SHA-256 of the RFC 8785 form of `value` with the nonce,
 * base64url. An object takes the nonce as its `nonce` member, so it may have
 * none of its own: two objects that differ in it alone would hash alike. Any
 * other value is hashed as the array of itself and the nonce, which is the
 * form of no object.
 *
 * @throws {CanonicalRequestError} when the nonce is not
 *   {@link APPROVAL_NONCE_BYTES} long, or the object has a `nonce` member
 * @throws {TypeError} when `value` is outside the I-JSON model the
 *   canonicalizer takes
 */
export function opHashOf(value: CanonicalValue, nonce: Buffer): Buffer {
  if (nonce.length !== APPROVAL_NONCE_BYTES) {
    throw new CanonicalRequestError(
      `the nonce is ${APPROVAL_NONCE_BYTES} bytes`
    );
  }
  const encoded = nonce.toString('base64url');
  if (!isPlainObject(value)) return sha256(canonicalizeJson([value, encoded]));
  if (Object.hasOwn(value, 'nonce')) {
    throw new CanonicalRequestError(
      "the nonce member of an approved request is the server's"
    );
  }
  return sha256(canonicalizeJson({ ...value, nonce: encoded }));
}

/** A fresh server nonce. */
export function newApprovalNonce(): Buffer {
  return randomBytes(APPROVAL_NONCE_BYTES);
}

/** Whether two digests are the same, compared in constant time. */
export function sameDigest(a: Buffer, b: Buffer): boolean {
  return a.length === b.length && timingSafeEqual(a, b);
}
