import { statSync } from 'node:fs';
import { isAbsolute } from 'node:path';

import type { KekEnv, KekWarning } from '@qauth-labs/server-keys/custody';
import { InvalidConfigurationError } from '@qauth-labs/shared-errors';

import { readPinFile } from './pin-file';

/**
 * The settings of the PKCS#11 KEK provider (ADR-019 Decision 9, #579), read
 * from the provider context's environment.
 *
 * - `KEK_PKCS11_MODULE`, required: the absolute path of the HSM vendor's
 *   PKCS#11 library, such as `/usr/lib/softhsm/libsofthsm2.so`. It is native
 *   code the signer loads into its own process.
 * - `KEK_PKCS11_SLOT`, required: the ID of the slot that holds the token, in
 *   decimal or as `0x` hex, as `pkcs11-tool --list-slots` prints it.
 * - `KEK_PKCS11_KEY_LABEL`, required: the `CKA_LABEL` of the AES-256 key that
 *   is the KEK. Each version of the key carries the label and its own
 *   `CKA_ID`.
 * - `KEK_PKCS11_PIN_PATH`, required: a file holding the token's user PIN.
 * - `KEK_PKCS11_MECHANISM`, optional: `aes-gcm` (the default) or
 *   `aes-key-wrap`, the fallback for an HSM without AES-GCM (README).
 *
 * The PIN is never read from a variable: any other `KEK_PKCS11_*` variable,
 * such as `KEK_PKCS11_PIN`, is refused, without its value in the error.
 */

/** The `KEK_PROVIDER` value that selects this provider. */
export const PKCS11_KEK_PROVIDER = 'pkcs11';

/** The variables this provider reads. */
export const MODULE_VARIABLE = 'KEK_PKCS11_MODULE';
export const SLOT_VARIABLE = 'KEK_PKCS11_SLOT';
export const KEY_LABEL_VARIABLE = 'KEK_PKCS11_KEY_LABEL';
export const PIN_PATH_VARIABLE = 'KEK_PKCS11_PIN_PATH';
export const MECHANISM_VARIABLE = 'KEK_PKCS11_MECHANISM';

const SETTINGS: readonly string[] = [
  MODULE_VARIABLE,
  SLOT_VARIABLE,
  KEY_LABEL_VARIABLE,
  PIN_PATH_VARIABLE,
  MECHANISM_VARIABLE,
];
const PREFIX = 'KEK_PKCS11_';

/** Variables that would hold the PIN itself, with the file variable to use instead. */
const PIN_VARIABLES: ReadonlySet<string> = new Set([
  'KEK_PKCS11_PIN',
  'KEK_PKCS11_USER_PIN',
]);

/** The variables of the default provider, which this one does not read. */
const LOCAL_KEK_VARIABLES = [
  'KEK',
  'KEK_PATH',
  'KEK_PREVIOUS',
  'KEK_PREVIOUS_PATH',
];

/**
 * How the provider wraps a data key under the HSM key (README, "Mechanisms").
 *
 * - `aes-gcm`: `CKM_AES_GCM` through `C_Encrypt` and `C_Decrypt`, with the
 *   key's associated data as the GCM additional data. The default.
 * - `aes-key-wrap`: `CKM_AES_KEY_WRAP` (RFC 3394) through `C_WrapKey` and
 *   `C_UnwrapKey`, for an HSM without AES-GCM. The HSM takes no associated
 *   data; the provider binds it itself.
 */
export type Pkcs11Mechanism = 'aes-gcm' | 'aes-key-wrap';
export const PKCS11_MECHANISMS: readonly Pkcs11Mechanism[] = [
  'aes-gcm',
  'aes-key-wrap',
];
export const DEFAULT_PKCS11_MECHANISM: Pkcs11Mechanism = 'aes-gcm';

/** What {@link readPkcs11Settings} returns. */
export interface Pkcs11Settings {
  /** The absolute path of the PKCS#11 library. */
  readonly modulePath: string;
  /** The slot ID. */
  readonly slot: bigint;
  /** The `CKA_LABEL` of the KEK. */
  readonly keyLabel: string;
  /** The file that holds the user PIN; read again at every login. */
  readonly pinPath: string;
  readonly mechanism: Pkcs11Mechanism;
}

/** The largest slot ID: a `CK_ULONG` is at most 64 bits. */
const MAX_SLOT = 2n ** 64n - 1n;
const SLOT = /^(?:[0-9]{1,20}|0[xX][0-9a-fA-F]{1,16})$/;

/** A label: 1 to 64 characters, none of them a control character. */
const MAX_LABEL_LENGTH = 64;
// eslint-disable-next-line no-control-regex -- refusing control characters is the point
const CONTROL = /[\u0000-\u001f\u007f-\u009f]/;

/** Mode bits that let group or others write a file. */
const WRITABLE_BY_OTHERS = 0o022;

/** A blank value counts as unset, since Docker Compose passes an absent variable as `''`. */
function setting(env: KekEnv, variable: string): string | undefined {
  const value = env[variable]?.trim();
  return value ? value : undefined;
}

function required(env: KekEnv, variable: string, what: string): string {
  const value = setting(env, variable);
  if (value === undefined) {
    throw new InvalidConfigurationError(
      `KEK_PROVIDER=${PKCS11_KEK_PROVIDER} needs ${variable}: ${what}.`,
      { variable }
    );
  }
  return value;
}

/** Check the PKCS#11 library file: absolute, a regular file, not writable by others. */
function checkModule(path: string, warn: (warning: KekWarning) => void): void {
  if (!isAbsolute(path)) {
    throw new InvalidConfigurationError(
      `${MODULE_VARIABLE} must be an absolute path: the library is loaded by path, never searched for.`,
      { variable: MODULE_VARIABLE, path }
    );
  }
  let mode: number;
  try {
    // Follows a symbolic link: vendors install versioned names behind one.
    const stat = statSync(path);
    if (!stat.isFile()) {
      throw new InvalidConfigurationError(
        `${MODULE_VARIABLE} must name a regular file.`,
        {
          variable: MODULE_VARIABLE,
          path,
        }
      );
    }
    mode = stat.mode;
  } catch (error) {
    if (error instanceof InvalidConfigurationError) throw error;
    const code = (error as NodeJS.ErrnoException).code;
    throw new InvalidConfigurationError(
      code === 'ENOENT'
        ? `The file ${MODULE_VARIABLE} names does not exist.`
        : `The file ${MODULE_VARIABLE} names could not be read. See this error's "details" for the reason.`,
      { variable: MODULE_VARIABLE, path, code }
    );
  }
  // The library runs in the process that holds the keys: whoever can write it
  // can run code there.
  if (process.platform !== 'win32' && (mode & WRITABLE_BY_OTHERS) !== 0) {
    warn({
      variable: MODULE_VARIABLE,
      message: `${MODULE_VARIABLE} names a library that group or others can write (mode ${(mode & 0o777).toString(8)}). It runs inside the signer: let only its owner write it, for example with \`chmod 755\`.`,
    });
  }
}

/** Check the PIN file once, reading it without keeping the PIN. */
function checkPinFile(path: string, warn: (warning: KekWarning) => void): void {
  if (!isAbsolute(path)) {
    throw new InvalidConfigurationError(
      `${PIN_PATH_VARIABLE} must be an absolute path.`,
      {
        variable: PIN_PATH_VARIABLE,
        path,
      }
    );
  }
  readPinFile(path, PIN_PATH_VARIABLE, warn).fill(0);
}

function parseSlot(value: string): bigint {
  const slot = SLOT.test(value) ? BigInt(value) : undefined;
  if (slot === undefined || slot > MAX_SLOT) {
    throw new InvalidConfigurationError(
      `${SLOT_VARIABLE} must be the ID of a slot, in decimal or as 0x hex, as \`pkcs11-tool --list-slots\` prints it. See this error's "details" for the value.`,
      { variable: SLOT_VARIABLE, value }
    );
  }
  return slot;
}

function parseLabel(value: string): string {
  if (value.length > MAX_LABEL_LENGTH || CONTROL.test(value)) {
    throw new InvalidConfigurationError(
      `${KEY_LABEL_VARIABLE} must be a key label of at most ${MAX_LABEL_LENGTH} characters, with no control characters. See this error's "details" for the value.`,
      { variable: KEY_LABEL_VARIABLE, value }
    );
  }
  return value;
}

function parseMechanism(value: string | undefined): Pkcs11Mechanism {
  if (value === undefined) return DEFAULT_PKCS11_MECHANISM;
  const mechanism = PKCS11_MECHANISMS.find((name) => name === value);
  if (mechanism === undefined) {
    throw new InvalidConfigurationError(
      `${MECHANISM_VARIABLE} must be ${PKCS11_MECHANISMS.join(' or ')}. See this error's "details" for the value.`,
      { variable: MECHANISM_VARIABLE, value }
    );
  }
  return mechanism;
}

/**
 * Read and check the provider's settings. Checks the library file and reads
 * the PIN file once, without keeping the PIN; it neither loads the library nor
 * talks to the HSM.
 *
 * @param warn - receives a warning for each variable of the default provider
 *   that is set, since this provider ignores it, for a PIN file that group or
 *   others can read and for a library that group or others can write
 * @throws InvalidConfigurationError naming the variable at fault
 */
export function readPkcs11Settings(
  env: KekEnv,
  warn: (warning: KekWarning) => void
): Pkcs11Settings {
  const unknown = Object.keys(env)
    .filter(
      (name) =>
        name.startsWith(PREFIX) &&
        !SETTINGS.includes(name) &&
        setting(env, name) !== undefined
    )
    .sort();
  if (unknown.some((name) => PIN_VARIABLES.has(name))) {
    throw new InvalidConfigurationError(
      `KEK_PROVIDER=${PKCS11_KEK_PROVIDER} never reads the PIN from a variable, where it would show in the process environment. Write it to a file readable only by the signer and set ${PIN_PATH_VARIABLE} instead. Remove the variables this error's "details" names.`,
      { variables: unknown }
    );
  }
  if (unknown.length > 0) {
    throw new InvalidConfigurationError(
      `KEK_PROVIDER=${PKCS11_KEK_PROVIDER} reads only ${SETTINGS.join(', ')}. Remove the variables this error's "details" names.`,
      { variables: unknown }
    );
  }

  const modulePath = required(
    env,
    MODULE_VARIABLE,
    "the absolute path of the HSM's PKCS#11 library, for example /usr/lib/softhsm/libsofthsm2.so"
  );
  checkModule(modulePath, warn);
  const slot = parseSlot(
    required(
      env,
      SLOT_VARIABLE,
      'the ID of the slot that holds the token, for example 0'
    )
  );
  const keyLabel = parseLabel(
    required(
      env,
      KEY_LABEL_VARIABLE,
      'the label of the AES-256 key that wraps every stored key, for example qauth-kek'
    )
  );
  const pinPath = required(
    env,
    PIN_PATH_VARIABLE,
    "a file holding the token's user PIN"
  );
  checkPinFile(pinPath, warn);
  const mechanism = parseMechanism(setting(env, MECHANISM_VARIABLE));

  for (const variable of LOCAL_KEK_VARIABLES) {
    if (setting(env, variable) !== undefined) {
      warn({
        variable,
        message: `${variable} is set, but KEK_PROVIDER=${PKCS11_KEK_PROVIDER} does not read it: keys are wrapped and unwrapped by the HSM key in ${KEY_LABEL_VARIABLE}. Keys wrapped under the local KEK do not open with this provider. Remove ${variable}.`,
      });
    }
  }

  return Object.freeze({ modulePath, slot, keyLabel, pinPath, mechanism });
}
