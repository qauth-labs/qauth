import { statSync } from 'node:fs';

import { KekUnavailableError } from '@qauth-labs/server-keys';
import type { KekWarning } from '@qauth-labs/server-keys/custody';

import type { Handle, Pkcs11, Pkcs11Binding, Template } from './binding';
import {
  CKR,
  isPinRefused,
  isSessionLost,
  Pkcs11CallError,
  pkcs11CallError,
  Pkcs11KeyRefusedError,
  Pkcs11LoginHeldError,
  returned,
} from './errors';
import { formatKekRef, MAX_KEY_ID_BYTES } from './kek-ref';
import { readPinFile } from './pin-file';
import { KEY_LABEL_VARIABLE, PIN_PATH_VARIABLE } from './settings';

/**
 * The HSM side of the PKCS#11 KEK provider (ADR-019 Decision 9, #579): the
 * vendor library, one session per provider and the versions of the KEK.
 *
 * A signer worker creates one provider and so holds one session. Calls on a
 * session run one at a time, since a PKCS#11 session runs one operation at a
 * time. When the HSM drops the session (a restart, a failover, an idle
 * timeout, a network HSM that lost its connection), the next call opens a new
 * one, logs in again, finds the keys again and is made once more.
 */

/** Make a PKCS#11 call, turning what the binding throws into a {@link Pkcs11CallError}. */
export function call<T>(operation: string, run: () => T): T {
  try {
    return run();
  } catch (error) {
    throw pkcs11CallError(operation, error);
  }
}

/** {@link call} for the binding's asynchronous functions, which run off the event loop. */
export async function callAsync<T>(
  operation: string,
  run: () => Promise<T>
): Promise<T> {
  try {
    return await run();
  } catch (error) {
    throw pkcs11CallError(operation, error);
  }
}

/** A `CK_ULONG` the binding returns as bytes in the platform's order (little-endian on every target QAuth builds for). */
export function ulongOf(bytes: Buffer): bigint {
  let value = 0n;
  for (let i = bytes.length - 1; i >= 0; i--)
    value = (value << 8n) | BigInt(bytes.readUInt8(i));
  return value;
}

// ---------------------------------------------------------------------------
// The library: loaded and initialized once per process and path.
// ---------------------------------------------------------------------------

interface LoadedModule {
  readonly pkcs11: Pkcs11;
  readonly binding: Pkcs11Binding;
  refs: number;
  /** Whether this process's `C_Initialize` initialized the library, so `C_Finalize` is ours to call. */
  initializedHere: boolean;
}

/**
 * Libraries loaded in this process, by path. A library is initialized once
 * per process (a second `C_Initialize` returns
 * `CKR_CRYPTOKI_ALREADY_INITIALIZED`), so every provider that names the same
 * path shares one, and the last to close finalizes it.
 */
const modules = new Map<string, LoadedModule>();

/** One provider's use of a loaded library. */
export interface ModuleLease {
  readonly pkcs11: Pkcs11;
  /** Initialize the library again, after something finalized it under the provider. */
  reinitialize(): void;
  /** Give the library back; the last lease finalizes and unloads it. */
  release(): void;
}

function initialize(entry: LoadedModule): void {
  try {
    // The library may be called from several threads: the binding runs its
    // asynchronous calls on Node's thread pool.
    entry.pkcs11.C_Initialize({ flags: entry.binding.CKF_OS_LOCKING_OK });
    entry.initializedHere = true;
  } catch (error) {
    const callError = pkcs11CallError('C_Initialize', error);
    if (!returned(callError, CKR.CKR_CRYPTOKI_ALREADY_INITIALIZED))
      throw callError;
  }
}

/**
 * Load and initialize the library at `path`, or share the one already loaded.
 *
 * @throws Pkcs11CallError when the library does not load or initialize
 */
export function acquireModule(
  binding: Pkcs11Binding,
  path: string
): ModuleLease {
  let entry = modules.get(path);
  if (entry === undefined) {
    const pkcs11 = new binding.PKCS11();
    call('load', () => pkcs11.load(path));
    const created: LoadedModule = {
      pkcs11,
      binding,
      refs: 0,
      initializedHere: false,
    };
    try {
      initialize(created);
    } catch (error) {
      try {
        pkcs11.close();
      } catch {
        // Unloading is best effort; the error to report is the first one.
      }
      throw error;
    }
    entry = created;
    modules.set(path, entry);
  }
  entry.refs++;
  const loaded = entry;
  let released = false;
  return Object.freeze({
    pkcs11: loaded.pkcs11,
    reinitialize: () => initialize(loaded),
    release: () => {
      if (released) return;
      released = true;
      loaded.refs--;
      if (loaded.refs > 0) return;
      modules.delete(path);
      try {
        if (loaded.initializedHere) loaded.pkcs11.C_Finalize();
      } catch {
        // Finalizing is best effort: the process is done with the library.
      }
      try {
        loaded.pkcs11.close();
      } catch {
        // As above.
      }
    },
  });
}

// ---------------------------------------------------------------------------
// The KEK: every secret key with the label, one version per CKA_ID.
// ---------------------------------------------------------------------------

/** One version of the KEK on the token. */
export interface KeyVersion {
  /** The `CKA_ID`, in lowercase hex: the version a `kekRef` names. */
  readonly version: string;
  readonly kekRef: string;
  readonly handle: Handle;
  /** Why the key cannot be the KEK; empty when it can. */
  readonly unusable: readonly string[];
  /** Why the key can leave the HSM; empty when it cannot. */
  readonly canLeave: readonly string[];
  /** Why the key's value may have existed outside the HSM; empty when it has not. */
  readonly copiedOut: readonly string[];
}

/** The versions of the KEK found in one scan. */
export interface KeyVersions {
  /** The version with the highest `CKA_ID`, usable or not: the one that wraps. */
  readonly latest: KeyVersion | undefined;
  readonly byVersion: ReadonlyMap<string, KeyVersion>;
  readonly scannedAt: number;
}

/** Whether a failed attribute read says the attribute cannot be read, not that the token failed. */
function unreadable(error: unknown): boolean {
  return returned(
    error,
    CKR.CKR_ATTRIBUTE_TYPE_INVALID,
    CKR.CKR_ATTRIBUTE_SENSITIVE
  );
}

/** A `CK_BBOOL` that is true: any byte other than zero. A missing value is not. */
function isTrue(value: Buffer | undefined): boolean {
  return value !== undefined && value.some((byte) => byte !== 0);
}

/** A `CK_BBOOL` that is false; a missing value is not. */
function isFalse(value: Buffer | undefined): boolean {
  return (
    value !== undefined && value.length > 0 && value.every((byte) => byte === 0)
  );
}

/** Whether a `CK_ULONG` attribute is `expected`; a missing value is not. */
function isUlong(value: Buffer | undefined, expected: bigint): boolean {
  return value !== undefined && ulongOf(value) === expected;
}

/** The key ID as a number, for ordering: `0x0002` and `0x02` are the same version. */
function idOrder(id: Buffer): bigint {
  let value = 0n;
  for (const byte of id) value = (value << 8n) | BigInt(byte);
  return value;
}

/** Find every secret key labelled `label` and read what decides whether it can be the KEK. */
function scanKeys(
  pkcs11: Pkcs11,
  binding: Pkcs11Binding,
  session: Handle,
  label: string,
  now: number
): KeyVersions {
  const template: Template = [
    { type: binding.CKA_CLASS, value: binding.CKO_SECRET_KEY },
    { type: binding.CKA_LABEL, value: label },
  ];
  call('C_FindObjectsInit', () => pkcs11.C_FindObjectsInit(session, template));
  const handles: Handle[] = [];
  try {
    for (;;) {
      const found = call('C_FindObjects', () =>
        pkcs11.C_FindObjects(session, 32)
      );
      handles.push(...found);
      if (found.length < 32) break;
    }
  } finally {
    call('C_FindObjectsFinal', () => pkcs11.C_FindObjectsFinal(session));
  }

  const read = handles.map((handle) => {
    // The ID alone first: a key whose other attributes cannot be read is
    // refused alone, not the whole label.
    const [idAttribute] = call('C_GetAttributeValue', () =>
      pkcs11.C_GetAttributeValue(session, handle, [{ type: binding.CKA_ID }])
    );
    if (idAttribute === undefined)
      throw new Pkcs11CallError('C_GetAttributeValue', undefined);
    const id = Buffer.from(idAttribute.value);
    let values: Buffer[];
    try {
      values = call('C_GetAttributeValue', () =>
        pkcs11.C_GetAttributeValue(session, handle, [
          { type: binding.CKA_KEY_TYPE },
          { type: binding.CKA_VALUE_LEN },
          { type: binding.CKA_TOKEN },
          { type: binding.CKA_PRIVATE },
          { type: binding.CKA_SENSITIVE },
          { type: binding.CKA_EXTRACTABLE },
        ])
      ).map((attribute) => attribute.value);
    } catch (error) {
      // Only an attribute the token does not give refuses the key; a device
      // or session failure fails the scan, and the last scan stays.
      if (!unreadable(error)) throw error;
      return {
        handle,
        id,
        unusable: [
          `has attributes the token does not give (${(error as Error).message})`,
        ],
        canLeave: [],
        copiedOut: [],
      };
    }
    const [keyType, valueLength, token, isPrivate, sensitive, extractable] =
      values;
    // Whether the value was ever outside the HSM. Not every token keeps
    // these, so a token that does not give them only skips the warning.
    let copiedOut: string[] = [];
    try {
      const [alwaysSensitive, neverExtractable] = call(
        'C_GetAttributeValue',
        () =>
          pkcs11.C_GetAttributeValue(session, handle, [
            { type: binding.CKA_ALWAYS_SENSITIVE },
            { type: binding.CKA_NEVER_EXTRACTABLE },
          ])
      ).map((attribute) => attribute.value);
      copiedOut = [
        ...(isTrue(alwaysSensitive) ? [] : ['CKA_ALWAYS_SENSITIVE is false']),
        ...(isTrue(neverExtractable) ? [] : ['CKA_NEVER_EXTRACTABLE is false']),
      ];
    } catch (error) {
      if (!unreadable(error)) throw error;
    }
    return {
      handle,
      id,
      unusable: [
        ...(id.length === 0 ? ['has no CKA_ID'] : []),
        ...(id.length > MAX_KEY_ID_BYTES
          ? [`has a CKA_ID longer than ${MAX_KEY_ID_BYTES} bytes`]
          : []),
        ...(!isUlong(keyType, BigInt(binding.CKK_AES))
          ? ['is not an AES key']
          : []),
        ...(!isUlong(valueLength, 32n) ? ['is not 256 bits long'] : []),
        ...(isTrue(token) ? [] : ['is a session object, not a token object']),
        ...(isTrue(isPrivate)
          ? []
          : ['is a public object, usable without logging in']),
      ],
      canLeave: [
        ...(isFalse(extractable) ? [] : ['CKA_EXTRACTABLE is true']),
        ...(isTrue(sensitive) ? [] : ['CKA_SENSITIVE is false']),
      ],
      copiedOut,
    };
  });

  // Two keys with the same version: neither can say which one a row needs.
  const counts = new Map<bigint, number>();
  for (const key of read)
    counts.set(idOrder(key.id), (counts.get(idOrder(key.id)) ?? 0) + 1);

  const byVersion = new Map<string, KeyVersion>();
  let latest: { order: bigint; key: KeyVersion } | undefined;
  for (const key of read) {
    const order = idOrder(key.id);
    const unusable = [
      ...key.unusable,
      ...((counts.get(order) ?? 0) > 1
        ? ['shares its CKA_ID with another key of the label']
        : []),
    ];
    const valid = key.id.length > 0 && key.id.length <= MAX_KEY_ID_BYTES;
    const version = valid
      ? key.id.toString('hex')
      : `(CKA_ID ${key.id.length} bytes)`;
    const entry: KeyVersion = Object.freeze({
      version,
      kekRef: valid ? formatKekRef(label, key.id) : '',
      handle: key.handle,
      unusable: Object.freeze(unusable),
      canLeave: Object.freeze(key.canLeave),
      copiedOut: Object.freeze(key.copiedOut),
    });
    if (valid) byVersion.set(version, entry);
    if (latest === undefined || order > latest.order)
      latest = { order, key: entry };
  }
  return Object.freeze({ latest: latest?.key, byVersion, scannedAt: now });
}

// ---------------------------------------------------------------------------
// The session.
// ---------------------------------------------------------------------------

/** How often the versions are scanned again, so a new version wraps without a restart. */
export const KEY_SCAN_MAX_AGE_MS = 5 * 60 * 1000;
/** The shortest time between two scans that an unknown version starts. */
export const UNKNOWN_VERSION_RESCAN_MS = 10 * 1000;
/** How often the same warning about a key is repeated. */
const WARN_EVERY_MS = 15 * 60 * 1000;
/**
 * After a session fails to open, the calls in the next `OPEN_BACKOFF_MS` fail
 * at once with the same error, doubling up to `MAX_OPEN_BACKOFF_MS` while it
 * keeps failing: opening calls the library on the event loop, and an HSM that
 * does not answer would block the signer for the library's timeout at every
 * call.
 */
export const OPEN_BACKOFF_MS = 1000;
export const MAX_OPEN_BACKOFF_MS = 30 * 1000;

/**
 * Logins the token refused for the PIN, by library, slot and PIN file, with
 * the state of the file then. No provider of the process logs in again until
 * the file changes: each try counts against the token's retry limit, and a
 * locked PIN needs the security officer.
 */
const refusedLogins = new Map<
  string,
  { readonly file: string; readonly error: Pkcs11CallError }
>();

/** What changes when the PIN file is rewritten or replaced. */
function fileState(path: string): string {
  try {
    const stat = statSync(path, { bigint: true });
    return `${stat.dev}:${stat.ino}:${stat.size}:${stat.mtimeNs}:${stat.ctimeNs}`;
  } catch {
    return 'missing';
  }
}

/** What a call gets: the open session and the KEK's versions. */
export interface SessionContext {
  readonly pkcs11: Pkcs11;
  readonly binding: Pkcs11Binding;
  readonly session: Handle;
  /** The version that wraps; refused when it cannot be the KEK. */
  wrappingKey(): KeyVersion;
  /** The version a row names, or `undefined` when the token holds no such version. */
  unwrappingKey(version: string): KeyVersion | undefined;
}

export interface HsmSessionOptions {
  readonly binding: Pkcs11Binding;
  readonly modulePath: string;
  readonly slot: bigint;
  readonly keyLabel: string;
  readonly pinPath: string;
  readonly warn: (warning: KekWarning) => void;
  readonly now?: () => number;
}

export interface HsmSession {
  /**
   * Run `task` on the session, after the calls before it. Opens the session
   * and logs in first when there is none; when the task finds the session
   * dropped, opens a new one and runs the task once more.
   */
  run<T>(task: (context: SessionContext) => Promise<T>): Promise<T>;
  /**
   * Refuse new calls, wait for the ones already queued, then close the
   * session and give the library back.
   */
  close(): Promise<void>;
}

export function createHsmSession(options: HsmSessionOptions): HsmSession {
  const { binding, keyLabel } = options;
  const now = options.now ?? Date.now;
  let lease: ModuleLease | undefined;
  let session: Handle | undefined;
  let keys: KeyVersions | undefined;
  let reinitialize = false;
  let closing = false;
  let closed = false;
  let tail: Promise<unknown> = Promise.resolve();
  let openFailure:
    | { error: unknown; delay: number; retryAt: number }
    | undefined;
  let wrappingVersion: string | undefined;
  const warnedAt = new Map<string, number>();
  const loginKey = `${options.modulePath}\0${options.slot}\0${options.pinPath}`;

  function warnOnce(message: string): void {
    const at = now();
    const last = warnedAt.get(message);
    if (last !== undefined && at - last < WARN_EVERY_MS) return;
    warnedAt.set(message, at);
    options.warn({ variable: KEY_LABEL_VARIABLE, message });
  }

  function findSlot(pkcs11: Pkcs11): Handle {
    const slots = call('C_GetSlotList', () => pkcs11.C_GetSlotList(false));
    const slot = slots.find((handle) => ulongOf(handle) === options.slot);
    if (slot === undefined)
      throw new Pkcs11CallError('C_GetSlotList', CKR.CKR_SLOT_ID_INVALID);
    return slot;
  }

  function login(pkcs11: Pkcs11, handle: Handle): void {
    const file = fileState(options.pinPath);
    const refused = refusedLogins.get(loginKey);
    if (refused !== undefined && refused.file === file) {
      throw new Pkcs11LoginHeldError(refused.error, PIN_PATH_VARIABLE);
    }
    // Read at every login, so a rewritten file is used without a restart.
    const pin = readPinFile(options.pinPath, PIN_PATH_VARIABLE);
    try {
      // The binding takes the PIN as a string: it stays in the heap until
      // collected, and goes nowhere else.
      pkcs11.C_Login(handle, binding.CKU_USER, pin.toString('utf8'));
      refusedLogins.delete(loginKey);
    } catch (error) {
      const callError = pkcs11CallError('C_Login', error);
      // The login is the application's, not the session's: another session
      // of this process may have logged in already.
      if (returned(callError, CKR.CKR_USER_ALREADY_LOGGED_IN)) return;
      if (isPinRefused(callError))
        refusedLogins.set(loginKey, { file, error: callError });
      throw callError;
    } finally {
      pin.fill(0);
    }
  }

  function open(): void {
    if (lease === undefined) lease = acquireModule(binding, options.modulePath);
    const { pkcs11 } = lease;
    if (reinitialize) {
      call('C_Initialize', () => lease?.reinitialize());
      reinitialize = false;
    }
    const slot = findSlot(pkcs11);
    // Read-only: the provider writes nothing to the token. The key-wrap
    // fallback creates session objects only, which a read-only session may.
    const handle = call('C_OpenSession', () =>
      pkcs11.C_OpenSession(slot, binding.CKF_SERIAL_SESSION)
    );
    try {
      login(pkcs11, handle);
      keys = scanKeys(pkcs11, binding, handle, keyLabel, now());
    } catch (error) {
      try {
        pkcs11.C_CloseSession(handle);
      } catch {
        // The error to report is the first one.
      }
      throw error;
    }
    session = handle;
  }

  /** Open a session unless one is open, failing at once while a failed open backs off. */
  function ensureOpen(): void {
    if (session !== undefined) return;
    if (openFailure !== undefined && now() < openFailure.retryAt)
      throw openFailure.error;
    try {
      open();
      openFailure = undefined;
    } catch (error) {
      // A library finalized under the provider is initialized again at once.
      const finalized = returned(error, CKR.CKR_CRYPTOKI_NOT_INITIALIZED);
      if (finalized) reinitialize = true;
      const delay =
        openFailure === undefined
          ? OPEN_BACKOFF_MS
          : Math.min(openFailure.delay * 2, MAX_OPEN_BACKOFF_MS);
      openFailure = {
        error,
        delay,
        retryAt: finalized ? now() : now() + delay,
      };
      throw error;
    }
  }

  function drop(error: unknown): void {
    if (session !== undefined && lease !== undefined) {
      try {
        lease.pkcs11.C_CloseSession(session);
      } catch {
        // Usually already gone: that is why it is dropped.
      }
    }
    session = undefined;
    keys = undefined;
    if (returned(error, CKR.CKR_CRYPTOKI_NOT_INITIALIZED)) reinitialize = true;
  }

  /** Warn about a key whose value has been outside the HSM: that copy is as secret as the KEK. */
  function warnIfCopiedOut(key: KeyVersion): void {
    if (key.copiedOut.length === 0) return;
    warnOnce(
      `The key labelled ${keyLabel} with CKA_ID ${key.version} has had its value outside the HSM (${key.copiedOut.join(', ')}): it was imported, or was once extractable or not sensitive. Any copy of that value opens every key it wraps, so it must be kept as safe as the KEK.`
    );
  }

  function rescan(): KeyVersions {
    if (lease === undefined || session === undefined)
      throw new Error('No open session');
    keys = scanKeys(lease.pkcs11, binding, session, keyLabel, now());
    return keys;
  }

  function context(): SessionContext {
    if (lease === undefined || session === undefined)
      throw new Error('No open session');
    return {
      pkcs11: lease.pkcs11,
      binding,
      session,
      wrappingKey() {
        let current = keys ?? rescan();
        if (now() - current.scannedAt >= KEY_SCAN_MAX_AGE_MS)
          current = rescan();
        const key = current.latest;
        if (key === undefined) {
          throw new Pkcs11KeyRefusedError(
            `The token holds no secret key labelled ${keyLabel}.`
          );
        }
        if (key.unusable.length > 0) {
          throw new Pkcs11KeyRefusedError(
            `The newest key labelled ${keyLabel} (CKA_ID ${key.version}) ${key.unusable.join(', ')}: the KEK is an AES-256 token key with a CKA_ID of its own, so it wraps nothing.`
          );
        }
        if (key.canLeave.length > 0) {
          throw new Pkcs11KeyRefusedError(
            `The newest key labelled ${keyLabel} (CKA_ID ${key.version}) can leave the HSM (${key.canLeave.join(', ')}): a KEK must not, so it wraps nothing.`
          );
        }
        warnIfCopiedOut(key);
        if (wrappingVersion !== undefined && wrappingVersion !== key.version) {
          options.warn({
            variable: KEY_LABEL_VARIABLE,
            message: `New keys are now wrapped under the key labelled ${keyLabel} with CKA_ID ${key.version}, no longer ${wrappingVersion}: a new version of the KEK was added to the token. If no operator added it, treat the token as compromised.`,
          });
        }
        wrappingVersion = key.version;
        return key;
      },
      unwrappingKey(version: string) {
        let current = keys ?? rescan();
        const age = now() - current.scannedAt;
        // A known version is read again as often as the wrapping one, so a
        // key refused once opens rows again once an operator fixed it.
        if (
          age >= KEY_SCAN_MAX_AGE_MS ||
          (!current.byVersion.has(version) && age >= UNKNOWN_VERSION_RESCAN_MS)
        ) {
          current = rescan();
        }
        const key = current.byVersion.get(version);
        if (key === undefined) return undefined;
        if (key.unusable.length > 0) {
          throw new Pkcs11KeyRefusedError(
            `The key labelled ${keyLabel} with CKA_ID ${key.version} ${key.unusable.join(', ')}.`
          );
        }
        if (key.canLeave.length > 0) {
          // Unwraps go on, so the stored keys still open and the KEK
          // rotation (#545) can move them to a key that cannot leave.
          warnOnce(
            `The key labelled ${keyLabel} with CKA_ID ${key.version} can leave the HSM (${key.canLeave.join(', ')}). Unwraps go on so the stored keys still open, but wraps are refused while it is the newest version: add a version that cannot leave and re-wrap the stored keys (the KEK rotation, #545).`
          );
        } else {
          warnIfCopiedOut(key);
        }
        return key;
      },
    };
  }

  function closedError(): KekUnavailableError {
    return new KekUnavailableError({
      cause: new Error('The PKCS#11 KEK provider is closed'),
    });
  }

  async function execute<T>(
    task: (context: SessionContext) => Promise<T>
  ): Promise<T> {
    for (let attempt = 0; ; attempt++) {
      if (closed) throw closedError();
      try {
        ensureOpen();
        return await task(context());
      } catch (error) {
        if (!isSessionLost(error)) throw error;
        drop(error);
        if (attempt > 0) throw error;
      }
    }
  }

  return Object.freeze({
    run<T>(task: (context: SessionContext) => Promise<T>): Promise<T> {
      if (closing) return Promise.reject(closedError());
      const result = tail.then(() => execute(task));
      tail = result.then(
        () => undefined,
        () => undefined
      );
      return result;
    },
    async close(): Promise<void> {
      if (closing) return;
      closing = true;
      // A call on the thread pool may still be inside the library.
      await tail;
      closed = true;
      drop(undefined);
      lease?.release();
      lease = undefined;
    },
  });
}
