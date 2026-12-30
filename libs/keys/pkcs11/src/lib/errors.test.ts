import {
  isKeyCustodyError,
  KekAccessDeniedError,
  KekUnavailableError,
  KeyDecryptionError,
} from '@qauth-labs/server-keys';
import { InvalidConfigurationError } from '@qauth-labs/shared-errors';
import { describe, expect, it } from 'vitest';

import {
  CKR,
  ckrName,
  describePkcs11Failure,
  isPinRefused,
  isSessionLost,
  mayBeRefusedCiphertext,
  Pkcs11CallError,
  pkcs11CallError,
  Pkcs11KeyRefusedError,
  Pkcs11LoginHeldError,
  returned,
  toKeyCustodyError,
} from './errors';
import { formatOf } from './wrapping';

/** What pkcs11js throws for a PKCS#11 failure: the return value's name and number. */
function bindingError(name: string, code: number): Error {
  const error = new Error(name) as Error & { code: number; method: string };
  error.name = 'Pkcs11Error';
  error.code = code;
  error.method = 'C_Login';
  return error;
}

describe('a failed PKCS#11 call', () => {
  it('keeps the function and the return value, never the binding message', () => {
    const error = pkcs11CallError(
      'C_Login',
      bindingError('CKR_PIN_INCORRECT', 0xa0)
    );

    expect(error).toBeInstanceOf(Pkcs11CallError);
    expect(error.message).toBe('C_Login returned CKR_PIN_INCORRECT');
    expect(error.operation).toBe('C_Login');
    expect(error.returnValue).toBe(CKR.CKR_PIN_INCORRECT);
  });

  it('names a return value it does not know by its hex', () => {
    expect(ckrName(0x80000001)).toBe('CKR 0x80000001');
    expect(
      pkcs11CallError(
        'C_Decrypt',
        bindingError('CKR_VENDOR_DEFINED', 0x80000001)
      ).message
    ).toBe('C_Decrypt returned CKR 0x80000001');
  });

  it('keeps only the first line of another failure, cut short', () => {
    const error = pkcs11CallError(
      'load',
      new Error(`${'x'.repeat(300)}\nsecond line`)
    );

    expect(error.returnValue).toBeUndefined();
    expect(error.message).toBe(`load failed: ${'x'.repeat(200)}`);
  });

  it('keeps a failure that is already one', () => {
    const error = new Pkcs11CallError('C_Encrypt', CKR.CKR_DEVICE_ERROR);
    expect(pkcs11CallError('C_Decrypt', error)).toBe(error);
    expect(returned(error, CKR.CKR_GENERAL_ERROR, CKR.CKR_DEVICE_ERROR)).toBe(
      true
    );
    expect(returned(new Error('x'), CKR.CKR_DEVICE_ERROR)).toBe(false);
  });
});

describe('the mapping onto key-custody errors', () => {
  it.each([
    ['CKR_SESSION_HANDLE_INVALID', true],
    ['CKR_SESSION_CLOSED', true],
    ['CKR_USER_NOT_LOGGED_IN', true],
    ['CKR_OBJECT_HANDLE_INVALID', true],
    ['CKR_KEY_HANDLE_INVALID', true],
    ['CKR_DEVICE_REMOVED', true],
    ['CKR_TOKEN_NOT_PRESENT', true],
    ['CKR_CRYPTOKI_NOT_INITIALIZED', true],
    ['CKR_OPERATION_ACTIVE', true],
    ['CKR_PIN_INCORRECT', false],
    ['CKR_GENERAL_ERROR', false],
  ] as const)('%s drops the session: %s', (name, lost) => {
    expect(isSessionLost(new Pkcs11CallError('C_Decrypt', CKR[name]))).toBe(
      lost
    );
  });

  it.each([
    'CKR_PIN_INCORRECT',
    'CKR_PIN_LOCKED',
    'CKR_PIN_EXPIRED',
    'CKR_SLOT_ID_INVALID',
    'CKR_MECHANISM_INVALID',
    'CKR_MECHANISM_PARAM_INVALID',
    'CKR_KEY_FUNCTION_NOT_PERMITTED',
    'CKR_KEY_TYPE_INCONSISTENT',
    'CKR_USER_ANOTHER_ALREADY_LOGGED_IN',
    'CKR_CANT_LOCK',
  ] as const)('%s is access denied', (name) => {
    const error = toKeyCustodyError(new Pkcs11CallError('C_Login', CKR[name]));
    expect(error).toBeInstanceOf(KekAccessDeniedError);
    expect(
      mayBeRefusedCiphertext(new Pkcs11CallError('C_Decrypt', CKR[name]))
    ).toBe(false);
  });

  it.each([
    'CKR_DEVICE_ERROR',
    'CKR_DEVICE_MEMORY',
    'CKR_HOST_MEMORY',
    'CKR_SESSION_HANDLE_INVALID',
    'CKR_TOKEN_NOT_PRESENT',
    'CKR_FUNCTION_CANCELED',
    'CKR_GENERAL_ERROR',
    'CKR_FUNCTION_FAILED',
  ] as const)('%s is unavailable', (name) => {
    expect(
      toKeyCustodyError(new Pkcs11CallError('C_Encrypt', CKR[name]))
    ).toBeInstanceOf(KekUnavailableError);
  });

  it.each([
    'CKR_GENERAL_ERROR',
    'CKR_FUNCTION_FAILED',
    'CKR_ENCRYPTED_DATA_INVALID',
    'CKR_ENCRYPTED_DATA_LEN_RANGE',
    'CKR_WRAPPED_KEY_INVALID',
    'CKR_WRAPPED_KEY_LEN_RANGE',
    'CKR_DATA_LEN_RANGE',
  ] as const)(
    'a decryption that returns %s may be a refused ciphertext',
    (name) => {
      expect(
        mayBeRefusedCiphertext(new Pkcs11CallError('C_Decrypt', CKR[name]))
      ).toBe(true);
    }
  );

  it.each([
    'CKR_DEVICE_ERROR',
    'CKR_SESSION_CLOSED',
    'CKR_DEVICE_MEMORY',
    'CKR_OPERATION_ACTIVE',
  ] as const)(
    'a decryption that returns %s is an outage, not a refused ciphertext',
    (name) => {
      expect(
        mayBeRefusedCiphertext(new Pkcs11CallError('C_Decrypt', CKR[name]))
      ).toBe(false);
    }
  );

  it('maps a library that does not load, a refused key and a refused setting to access denied', () => {
    for (const error of [
      new Pkcs11CallError('load', undefined, 'cannot open shared object file'),
      new Pkcs11KeyRefusedError(
        'The token holds no secret key labelled qauth-kek.'
      ),
      new InvalidConfigurationError(
        'The file KEK_PKCS11_PIN_PATH names is empty.',
        {}
      ),
      new Pkcs11LoginHeldError(
        new Pkcs11CallError('C_Login', CKR.CKR_PIN_INCORRECT),
        'KEK_PKCS11_PIN_PATH'
      ),
    ]) {
      const mapped = toKeyCustodyError(error);
      expect(mapped).toBeInstanceOf(KekAccessDeniedError);
      expect(mapped.cause).toBe(error);
      expect(describePkcs11Failure(error)).toBe(error.message);
    }
  });

  it.each([
    ['CKR_PIN_INCORRECT', true],
    ['CKR_PIN_INVALID', true],
    ['CKR_PIN_LEN_RANGE', true],
    ['CKR_PIN_EXPIRED', true],
    ['CKR_PIN_LOCKED', true],
    ['CKR_USER_PIN_NOT_INITIALIZED', false],
    ['CKR_DEVICE_ERROR', false],
  ] as const)(
    'a login that returns %s is a refused PIN: %s',
    (name, refused) => {
      expect(isPinRefused(new Pkcs11CallError('C_Login', CKR[name]))).toBe(
        refused
      );
    }
  );

  it('says why no login is tried, naming the refusal and not the PIN', () => {
    const held = new Pkcs11LoginHeldError(
      new Pkcs11CallError('C_Login', CKR.CKR_PIN_INCORRECT),
      'KEK_PKCS11_PIN_PATH'
    );
    expect(held.message).toBe(
      'C_Login returned CKR_PIN_INCORRECT; no new login is tried until the file KEK_PKCS11_PIN_PATH names changes, so a wrong PIN cannot lock the token'
    );
  });

  it('keeps a key-custody error, and maps anything else to unavailable', () => {
    const refused = new KeyDecryptionError({
      detail: 'malformed wrapped data key',
    });
    expect(toKeyCustodyError(refused)).toBe(refused);
    const other = toKeyCustodyError(new TypeError('boom'));
    expect(isKeyCustodyError(other, 'KEK_UNAVAILABLE')).toBe(true);
    expect(describePkcs11Failure(new TypeError('boom'))).toBeUndefined();
  });
});

describe('the wrapped formats', () => {
  it('reads AES-GCM and AES key wrap by first byte and length', () => {
    expect(formatOf(Buffer.alloc(61, 0x01))).toBe('aes-gcm');
    expect(formatOf(Buffer.alloc(73, 0x02))).toBe('aes-key-wrap');
    for (const bytes of [
      Buffer.alloc(0),
      Buffer.alloc(61, 0x02),
      Buffer.alloc(73, 0x01),
      Buffer.alloc(60, 0x01),
      Buffer.alloc(62, 0x01),
      Buffer.alloc(72, 0x02),
      Buffer.alloc(74, 0x02),
    ]) {
      expect(formatOf(bytes)).toBeUndefined();
    }
  });
});
