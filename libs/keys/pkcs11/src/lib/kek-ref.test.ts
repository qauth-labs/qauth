import { describe, expect, it } from 'vitest';

import { formatKekRef, MAX_KEY_ID_BYTES, parseKekRef } from './kek-ref';

describe('the kekRef of the PKCS#11 provider', () => {
  it('names the key label and its CKA_ID in lowercase hex', () => {
    expect(formatKekRef('qauth-kek', Buffer.from([0x01]))).toBe(
      'pkcs11:qauth-kek#01'
    );
    expect(formatKekRef('qauth-kek', Buffer.from([0x0a, 0xff]))).toBe(
      'pkcs11:qauth-kek#0aff'
    );
  });

  it('parses what it formats, splitting at the last #', () => {
    for (const label of ['qauth-kek', 'kek#2026', 'a b', '#']) {
      const id = Buffer.from([0x00, 0x2a]);
      expect(parseKekRef(formatKekRef(label, id))).toEqual({
        label,
        version: '002a',
      });
    }
  });

  it('refuses an empty or overlong CKA_ID', () => {
    expect(() => formatKekRef('qauth-kek', Buffer.alloc(0))).toThrow(
      RangeError
    );
    expect(() =>
      formatKekRef('qauth-kek', Buffer.alloc(MAX_KEY_ID_BYTES + 1))
    ).toThrow(RangeError);
    expect(
      formatKekRef('qauth-kek', Buffer.alloc(MAX_KEY_ID_BYTES))
    ).toHaveLength('pkcs11:qauth-kek#'.length + MAX_KEY_ID_BYTES * 2);
  });

  it.each([
    'contract-unknown-kek-ref',
    'vault:transit/keys/qauth-kek#v1',
    'pkcs11:qauth-kek',
    'pkcs11:#01',
    'pkcs11:qauth-kek#',
    'pkcs11:qauth-kek#1',
    'pkcs11:qauth-kek#0A',
    'pkcs11:qauth-kek#0g',
    `pkcs11:qauth-kek#${'00'.repeat(MAX_KEY_ID_BYTES + 1)}`,
  ])('is not this provider’s: %s', (kekRef) => {
    expect(parseKekRef(kekRef)).toBeUndefined();
  });
});
