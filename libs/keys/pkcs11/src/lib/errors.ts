import {
  isKeyCustodyError,
  KekAccessDeniedError,
  KekUnavailableError,
  type KeyCustodyError,
} from '@qauth-labs/server-keys';
import { InvalidConfigurationError } from '@qauth-labs/shared-errors';

/**
 * The PKCS#11 failures the provider meets, and how each maps onto the typed
 * errors of key custody (ADR-019 Decision 9, #579).
 *
 * - The stored bytes do not open under the key and the associated data: the
 *   HSM refuses the decryption or the unwrap while the session stays usable.
 *   Tokens report it differently (`CKR_ENCRYPTED_DATA_INVALID`,
 *   `CKR_WRAPPED_KEY_INVALID`, or SoftHSM's `CKR_GENERAL_ERROR`), so the
 *   provider decides it at the call: a refusal that is neither an outage nor
 *   a refused caller, while the session still answers, is
 *   `KeyDecryptionError` (`wrapping.ts`). Never retried.
 * - A dropped session (`CKR_SESSION_HANDLE_INVALID`, `CKR_SESSION_CLOSED`, a
 *   logged-out user, handles that no longer exist, a removed device or a
 *   library that was finalized): the session is opened again and the call
 *   made once more (`hsm.ts`). If that fails too, it maps as below.
 * - The HSM refuses the caller or the key cannot be used: a wrong, expired or
 *   locked PIN, a key the token does not hold or that may not do the
 *   operation, a mechanism or parameter the token does not take, a slot that
 *   does not exist, a library that does not load: `KekAccessDeniedError`. An
 *   operator has to act.
 * - Everything else (the device or its memory failed, the token is not
 *   present, the library is busy): `KekUnavailableError`. The same call may
 *   succeed later.
 *
 * The error kept as the `cause` names the PKCS#11 function and its return
 * value, for the signer's own log. It never holds an argument of the call:
 * not the PIN, not a data key, not a wrapped key.
 */

/** PKCS#11 return values the provider branches on, by name (`CK_RV`). */
export const CKR = Object.freeze({
  CKR_HOST_MEMORY: 0x02,
  CKR_SLOT_ID_INVALID: 0x03,
  CKR_GENERAL_ERROR: 0x05,
  CKR_FUNCTION_FAILED: 0x06,
  CKR_CANT_LOCK: 0x0a,
  CKR_ATTRIBUTE_SENSITIVE: 0x11,
  CKR_ATTRIBUTE_TYPE_INVALID: 0x12,
  CKR_ATTRIBUTE_VALUE_INVALID: 0x13,
  CKR_DATA_LEN_RANGE: 0x21,
  CKR_DEVICE_ERROR: 0x30,
  CKR_DEVICE_MEMORY: 0x31,
  CKR_DEVICE_REMOVED: 0x32,
  CKR_ENCRYPTED_DATA_INVALID: 0x40,
  CKR_ENCRYPTED_DATA_LEN_RANGE: 0x41,
  CKR_FUNCTION_CANCELED: 0x50,
  CKR_FUNCTION_NOT_SUPPORTED: 0x54,
  CKR_KEY_HANDLE_INVALID: 0x60,
  CKR_KEY_SIZE_RANGE: 0x62,
  CKR_KEY_TYPE_INCONSISTENT: 0x63,
  CKR_KEY_FUNCTION_NOT_PERMITTED: 0x68,
  CKR_KEY_NOT_WRAPPABLE: 0x69,
  CKR_KEY_UNEXTRACTABLE: 0x6a,
  CKR_MECHANISM_INVALID: 0x70,
  CKR_MECHANISM_PARAM_INVALID: 0x71,
  CKR_OBJECT_HANDLE_INVALID: 0x82,
  CKR_OPERATION_ACTIVE: 0x90,
  CKR_PIN_INCORRECT: 0xa0,
  CKR_PIN_INVALID: 0xa1,
  CKR_PIN_LEN_RANGE: 0xa2,
  CKR_PIN_EXPIRED: 0xa3,
  CKR_PIN_LOCKED: 0xa4,
  CKR_SESSION_CLOSED: 0xb0,
  CKR_SESSION_COUNT: 0xb1,
  CKR_SESSION_HANDLE_INVALID: 0xb3,
  CKR_TEMPLATE_INCOMPLETE: 0xd0,
  CKR_TEMPLATE_INCONSISTENT: 0xd1,
  CKR_TOKEN_NOT_PRESENT: 0xe0,
  CKR_TOKEN_NOT_RECOGNIZED: 0xe1,
  CKR_UNWRAPPING_KEY_HANDLE_INVALID: 0xf0,
  CKR_UNWRAPPING_KEY_SIZE_RANGE: 0xf1,
  CKR_UNWRAPPING_KEY_TYPE_INCONSISTENT: 0xf2,
  CKR_USER_ALREADY_LOGGED_IN: 0x100,
  CKR_USER_NOT_LOGGED_IN: 0x101,
  CKR_USER_PIN_NOT_INITIALIZED: 0x102,
  CKR_USER_TYPE_INVALID: 0x103,
  CKR_USER_ANOTHER_ALREADY_LOGGED_IN: 0x104,
  CKR_WRAPPED_KEY_INVALID: 0x110,
  CKR_WRAPPED_KEY_LEN_RANGE: 0x112,
  CKR_WRAPPING_KEY_HANDLE_INVALID: 0x113,
  CKR_WRAPPING_KEY_SIZE_RANGE: 0x114,
  CKR_WRAPPING_KEY_TYPE_INCONSISTENT: 0x115,
  CKR_BUFFER_TOO_SMALL: 0x150,
  CKR_CRYPTOKI_NOT_INITIALIZED: 0x190,
  CKR_CRYPTOKI_ALREADY_INITIALIZED: 0x191,
});

/** A PKCS#11 function failed: its name and return value, never an argument. */
export class Pkcs11CallError extends Error {
  /** The PKCS#11 function, such as `C_Decrypt`. */
  readonly operation: string;
  /** The return value, such as `0xb3`; `undefined` when the binding gave none. */
  readonly returnValue: number | undefined;

  constructor(
    operation: string,
    returnValue: number | undefined,
    detail?: string
  ) {
    super(
      returnValue === undefined
        ? `${operation} failed${detail === undefined ? '' : `: ${detail}`}`
        : `${operation} returned ${ckrName(returnValue)}`
    );
    this.name = 'Pkcs11CallError';
    this.operation = operation;
    this.returnValue = returnValue;
  }
}

/**
 * A call whose failure leaves the session holding what it must not, such as
 * a session object with a data key in it: the session is closed, which
 * destroys its session objects, and the call is made once more on a new one.
 */
export class Pkcs11SessionRetiredError extends Pkcs11CallError {
  constructor(failed: Pkcs11CallError) {
    super(failed.operation, failed.returnValue);
    this.message = failed.message;
    this.name = 'Pkcs11SessionRetiredError';
  }
}

/** The token or its key cannot be the KEK, for example a key that can leave the HSM. */
export class Pkcs11KeyRefusedError extends Error {
  constructor(reason: string) {
    super(reason);
    this.name = 'Pkcs11KeyRefusedError';
  }
}

/** The token refused the PIN, and the PIN file has not changed since: no new login is tried. */
export class Pkcs11LoginHeldError extends Error {
  constructor(refused: Pkcs11CallError, variable: string) {
    super(
      `${refused.message}; no new login is tried until the file ${variable} names changes, so a wrong PIN cannot lock the token`
    );
    this.name = 'Pkcs11LoginHeldError';
  }
}

/** Return values by which the token refuses the PIN itself. */
const PIN_REFUSED: ReadonlySet<number> = new Set([
  CKR.CKR_PIN_INCORRECT,
  CKR.CKR_PIN_INVALID,
  CKR.CKR_PIN_LEN_RANGE,
  CKR.CKR_PIN_EXPIRED,
  CKR.CKR_PIN_LOCKED,
]);

/** Whether `error` is a login the token refused for its PIN; another try would count against it. */
export function isPinRefused(error: unknown): error is Pkcs11CallError {
  return (
    error instanceof Pkcs11CallError &&
    error.returnValue !== undefined &&
    PIN_REFUSED.has(error.returnValue)
  );
}

const NAMES: ReadonlyMap<number, string> = new Map(
  Object.entries(CKR).map(([name, value]) => [value, name])
);

/** The name of a return value, or its hex for one the provider does not name. */
export function ckrName(returnValue: number): string {
  return NAMES.get(returnValue) ?? `CKR 0x${returnValue.toString(16)}`;
}

/** The longest part of a binding message kept, such as a library loader's reason. */
const MAX_DETAIL_LENGTH = 200;

/**
 * Turn what the binding threw into a {@link Pkcs11CallError}.
 *
 * pkcs11js reports a PKCS#11 failure with the return value as `code`, and a
 * failure of its own, such as a library that does not load, as a message. The
 * arguments of the call are in neither; this keeps only the code, or the
 * message's first line, cut short.
 */
export function pkcs11CallError(
  operation: string,
  error: unknown
): Pkcs11CallError {
  if (error instanceof Pkcs11CallError) return error;
  if (error instanceof Error) {
    const code = (error as { code?: unknown }).code;
    if (error.name === 'Pkcs11Error' && typeof code === 'number' && code > 0) {
      return new Pkcs11CallError(operation, code);
    }
    const [firstLine = ''] = error.message.split('\n', 1);
    return new Pkcs11CallError(
      operation,
      undefined,
      firstLine.slice(0, MAX_DETAIL_LENGTH)
    );
  }
  return new Pkcs11CallError(operation, undefined);
}

/** Whether `error` is a PKCS#11 call that returned one of `returnValues`. */
export function returned(error: unknown, ...returnValues: number[]): boolean {
  return (
    error instanceof Pkcs11CallError &&
    error.returnValue !== undefined &&
    returnValues.includes(error.returnValue)
  );
}

/**
 * Return values after which the session, or the library's state, is gone:
 * the provider opens a new session and makes the call once more. Object
 * handles count too: a token may drop them with the session that found them.
 */
const SESSION_LOST: ReadonlySet<number> = new Set([
  CKR.CKR_SESSION_HANDLE_INVALID,
  CKR.CKR_SESSION_CLOSED,
  CKR.CKR_USER_NOT_LOGGED_IN,
  CKR.CKR_OBJECT_HANDLE_INVALID,
  CKR.CKR_KEY_HANDLE_INVALID,
  CKR.CKR_WRAPPING_KEY_HANDLE_INVALID,
  CKR.CKR_UNWRAPPING_KEY_HANDLE_INVALID,
  CKR.CKR_DEVICE_REMOVED,
  CKR.CKR_DEVICE_ERROR,
  CKR.CKR_TOKEN_NOT_PRESENT,
  CKR.CKR_CRYPTOKI_NOT_INITIALIZED,
  // An operation the session never finished, such as a decryption whose
  // last call failed on this side: every later one would return this, so
  // the session is replaced.
  CKR.CKR_OPERATION_ACTIVE,
]);

/** Whether `error` says the session was dropped, so a new one may succeed. */
export function isSessionLost(error: unknown): boolean {
  if (error instanceof Pkcs11SessionRetiredError) return true;
  return (
    error instanceof Pkcs11CallError &&
    error.returnValue !== undefined &&
    SESSION_LOST.has(error.returnValue)
  );
}

/** Return values after which an operator has to act. */
const ACCESS_DENIED: ReadonlySet<number> = new Set([
  CKR.CKR_SLOT_ID_INVALID,
  // A library that cannot lock across threads: it cannot serve the signer.
  CKR.CKR_CANT_LOCK,
  CKR.CKR_ATTRIBUTE_SENSITIVE,
  CKR.CKR_ATTRIBUTE_TYPE_INVALID,
  CKR.CKR_ATTRIBUTE_VALUE_INVALID,
  CKR.CKR_FUNCTION_NOT_SUPPORTED,
  CKR.CKR_KEY_HANDLE_INVALID,
  CKR.CKR_KEY_SIZE_RANGE,
  CKR.CKR_KEY_TYPE_INCONSISTENT,
  CKR.CKR_KEY_FUNCTION_NOT_PERMITTED,
  CKR.CKR_KEY_NOT_WRAPPABLE,
  CKR.CKR_KEY_UNEXTRACTABLE,
  CKR.CKR_MECHANISM_INVALID,
  CKR.CKR_MECHANISM_PARAM_INVALID,
  CKR.CKR_OBJECT_HANDLE_INVALID,
  CKR.CKR_PIN_INCORRECT,
  CKR.CKR_PIN_INVALID,
  CKR.CKR_PIN_LEN_RANGE,
  CKR.CKR_PIN_EXPIRED,
  CKR.CKR_PIN_LOCKED,
  CKR.CKR_TEMPLATE_INCOMPLETE,
  CKR.CKR_TEMPLATE_INCONSISTENT,
  CKR.CKR_TOKEN_NOT_RECOGNIZED,
  CKR.CKR_UNWRAPPING_KEY_HANDLE_INVALID,
  CKR.CKR_UNWRAPPING_KEY_SIZE_RANGE,
  CKR.CKR_UNWRAPPING_KEY_TYPE_INCONSISTENT,
  CKR.CKR_USER_NOT_LOGGED_IN,
  CKR.CKR_USER_PIN_NOT_INITIALIZED,
  CKR.CKR_USER_TYPE_INVALID,
  CKR.CKR_USER_ANOTHER_ALREADY_LOGGED_IN,
  CKR.CKR_WRAPPING_KEY_HANDLE_INVALID,
  CKR.CKR_WRAPPING_KEY_SIZE_RANGE,
  CKR.CKR_WRAPPING_KEY_TYPE_INCONSISTENT,
]);

/**
 * Return values that say the HSM, its connection or its memory failed, not
 * the data: a failed decryption that returns one is an outage, never a
 * refused ciphertext.
 */
const OUTAGE: ReadonlySet<number> = new Set([
  ...SESSION_LOST,
  CKR.CKR_HOST_MEMORY,
  CKR.CKR_DEVICE_MEMORY,
  CKR.CKR_FUNCTION_CANCELED,
  CKR.CKR_SESSION_COUNT,
  CKR.CKR_BUFFER_TOO_SMALL,
]);

/**
 * Whether a failed decryption or unwrap may be the HSM refusing the bytes:
 * neither an outage nor a refusal of the caller or the key.
 */
export function mayBeRefusedCiphertext(error: unknown): boolean {
  return (
    error instanceof Pkcs11CallError &&
    error.returnValue !== undefined &&
    !OUTAGE.has(error.returnValue) &&
    !ACCESS_DENIED.has(error.returnValue)
  );
}

/** The key-custody error for a failed PKCS#11 call, a refused key or a refused setting. */
export function toKeyCustodyError(error: unknown): KeyCustodyError {
  if (isKeyCustodyError(error)) return error;
  if (
    error instanceof Pkcs11KeyRefusedError ||
    error instanceof Pkcs11LoginHeldError ||
    error instanceof InvalidConfigurationError
  ) {
    return new KekAccessDeniedError({ cause: error });
  }
  if (error instanceof Pkcs11CallError) {
    // No return value: the binding itself failed, such as a library that
    // does not load. An operator has to act.
    if (
      error.returnValue === undefined ||
      ACCESS_DENIED.has(error.returnValue)
    ) {
      return new KekAccessDeniedError({ cause: error });
    }
    return new KekUnavailableError({ cause: error });
  }
  return new KekUnavailableError({ cause: error });
}

/** A short, secret-free account of a PKCS#11 failure, for the health reason. */
export function describePkcs11Failure(error: unknown): string | undefined {
  if (
    error instanceof Pkcs11CallError ||
    error instanceof Pkcs11KeyRefusedError ||
    error instanceof Pkcs11LoginHeldError ||
    error instanceof InvalidConfigurationError
  ) {
    return error.message;
  }
  return undefined;
}
