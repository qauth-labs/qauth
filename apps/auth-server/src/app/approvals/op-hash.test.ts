import { createHash } from 'node:crypto';

import { describe, expect, it } from 'vitest';

import {
  APPROVAL_NONCE_BYTES,
  CanonicalRequestError,
  type CanonicalValue,
  newApprovalNonce,
  opHashOf,
  sameDigest,
} from './op-hash';

/**
 * The hash an approval is bound to (#1655), over any JSON value. The values of
 * the admin API's canonical request are recorded in
 * `admin/approvals/canonical-request.test.ts`.
 */

const NONCE = Buffer.alloc(APPROVAL_NONCE_BYTES, 7);
const ENCODED = NONCE.toString('base64url');
const sha256 = (text: string) =>
  createHash('sha256').update(text, 'utf8').digest();

describe('op_hash (#1655)', () => {
  it('is the SHA-256 of the canonical object, the nonce among its members', () => {
    expect(opHashOf({ z: [1, null], a: { c: true, b: 'é' } }, NONCE)).toEqual(
      sha256(`{"a":{"b":"é","c":true},"nonce":"${ENCODED}","z":[1,null]}`)
    );
  });

  it('hashes a value that is no object as the array of it and the nonce', () => {
    expect(opHashOf('text', NONCE)).toEqual(sha256(`["text","${ENCODED}"]`));
    expect(opHashOf(['text'], NONCE)).toEqual(
      sha256(`[["text"],"${ENCODED}"]`)
    );
  });

  it('gives each JSON value a hash of its own', () => {
    const values: CanonicalValue[] = [
      null,
      false,
      0,
      '',
      '0',
      [],
      [null],
      {},
      { value: null },
      { value: [] },
    ];
    const hashes = values.map((value) =>
      opHashOf(value, NONCE).toString('base64url')
    );
    expect(new Set(hashes).size).toBe(values.length);
  });

  it("refuses an object with a nonce member, which the server's would replace", () => {
    for (const nonce of ['mine', null]) {
      expect(() => opHashOf({ a: 1, nonce }, NONCE)).toThrow(
        CanonicalRequestError
      );
    }
    // Only the value's own members meet the nonce.
    expect(opHashOf({ inner: { nonce: 'mine' } }, NONCE)).toHaveLength(32);
  });

  it('refuses what has no canonical form, rather than hash it as empty', () => {
    for (const value of [undefined, new Date(0), new Map([['a', 1]])]) {
      expect(() => opHashOf(value as never, NONCE)).toThrow(TypeError);
    }
  });

  it('takes a nonce of 32 bytes alone, and makes a fresh one each time', () => {
    expect(() => opHashOf({}, Buffer.alloc(16))).toThrow(CanonicalRequestError);
    expect(newApprovalNonce()).toHaveLength(APPROVAL_NONCE_BYTES);
    expect(newApprovalNonce().equals(newApprovalNonce())).toBe(false);
  });
});

describe('the comparison of two digests (#1655)', () => {
  it('tells equal digests from different ones, of any length', () => {
    const digest = opHashOf({ a: 1 }, NONCE);
    expect(sameDigest(digest, Buffer.from(digest))).toBe(true);
    expect(sameDigest(digest, opHashOf({ a: 2 }, NONCE))).toBe(false);
    expect(sameDigest(digest, digest.subarray(1))).toBe(false);
  });
});
