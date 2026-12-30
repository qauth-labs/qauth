import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import {
  type Handle,
  loadBinding,
  type Pkcs11,
  type Pkcs11Binding,
} from '../lib/binding';
import { CKR, pkcs11CallError, returned } from '../lib/errors';
import { acquireModule, call, type ModuleLease, ulongOf } from '../lib/hsm';

/**
 * SoftHSM for the provider's tests (#579): a software token behind the same
 * PKCS#11 interface as a real HSM.
 *
 * The suite needs SoftHSM's library and the built pkcs11js binding. Without
 * either it skips locally and fails on CI, like the container suites: a CI
 * run that skipped would report the contract green while checking nothing.
 * CI installs `softhsm2` and runs the package's `binding` target first.
 *
 * Tokens are made through PKCS#11 itself, in a directory of their own, so
 * `softhsm2-util` is not needed and no token of the machine is touched.
 */

/** Where distributions install SoftHSM's library. `SOFTHSM2_MODULE` names another. */
const MODULE_CANDIDATES = [
  '/usr/lib/softhsm/libsofthsm2.so', // Debian, Ubuntu, Alpine
  '/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so',
  '/usr/lib/aarch64-linux-gnu/softhsm/libsofthsm2.so',
  '/usr/lib64/pkcs11/libsofthsm2.so', // Fedora, RHEL
  '/opt/homebrew/lib/softhsm/libsofthsm2.so', // macOS, Homebrew
  '/usr/local/lib/softhsm/libsofthsm2.so', // FreeBSD, a source build
];

const SO_PIN = 'qauth-test-so-pin';

function isCiLane(): boolean {
  const ci = process.env['CI'];
  if (ci === undefined || ci === '') return false;
  return ci !== '0' && ci.toLowerCase() !== 'false';
}

/** The SoftHSM library on this machine, or `undefined`. */
export function findSoftHsmModule(): string | undefined {
  const named = process.env['SOFTHSM2_MODULE'];
  if (named !== undefined && named !== '')
    return existsSync(named) ? named : undefined;
  return MODULE_CANDIDATES.find((path) => existsSync(path));
}

/** A key to put on a token. */
export interface TestKey {
  readonly label: string;
  /** The `CKA_ID`, in hex. */
  readonly id: string;
  /** `aes` (the default), `generic`, a generic secret, or `des3`. */
  readonly type?: 'aes' | 'generic' | 'des3';
  /** The key's length in bytes; 32 by default. Not for `des3`. */
  readonly bytes?: number;
  readonly extractable?: boolean;
  readonly sensitive?: boolean;
  /** `false` makes a public object, usable without logging in. */
  readonly private?: boolean;
  /** Import this value instead of generating the key in the token. AES only. */
  readonly value?: Buffer;
}

/** An initialized token in a slot of its own. */
export interface TestToken {
  readonly slot: bigint;
  readonly label: string;
  readonly userPin: string;
  /** A file holding the user PIN, as `KEK_PKCS11_PIN_PATH` names it. */
  readonly pinFile: string;
  generateKey(key: TestKey): void;
  /** Destroy the keys with this label and `CKA_ID` (hex). */
  destroyKeys(label: string, id: string): void;
  /** Close every session of this process with the token, as an HSM that drops them. */
  dropSessions(): void;
}

export interface SoftHsm {
  readonly modulePath: string;
  readonly binding: Pkcs11Binding;
  /** The library instance every provider of this process shares, for counting its calls. */
  readonly pkcs11: Pkcs11;
  readonly dir: string;
  createToken(label: string, userPin: string): TestToken;
  /** Write `content` to a new file in the SoftHSM directory, with mode `mode`. */
  writeFile(content: string, mode?: number): string;
  /** Finalize the library under every provider, as a library that was reset. */
  finalize(): void;
  stop(): void;
}

/**
 * Start SoftHSM for this test file: a configuration and token directory of
 * its own, the library loaded and initialized.
 *
 * Call it once per file, before any provider loads the library: SoftHSM reads
 * `SOFTHSM2_CONF` when it is initialized.
 *
 * @returns `undefined` when the suite should skip
 * @throws when SoftHSM or the binding is missing and `CI` is set
 */
export function startSoftHsm(): SoftHsm | undefined {
  const modulePath = findSoftHsmModule();
  let binding: Pkcs11Binding | undefined;
  let missing: string | undefined;
  if (modulePath === undefined) {
    missing = `SoftHSM's library (install softhsm2, or name it with SOFTHSM2_MODULE)`;
  } else {
    try {
      binding = loadBinding();
    } catch {
      missing = 'the pkcs11js binding (`pnpm exec nx run keys-pkcs11:binding`)';
    }
  }
  if (modulePath === undefined || binding === undefined) {
    if (isCiLane()) {
      throw new Error(
        `The PKCS#11 provider's SoftHSM suite needs ${missing}, but CI is set. It must never skip on CI: it is the only run of the KEK provider contract against a PKCS#11 token.`
      );
    }
    return undefined;
  }

  const dir = mkdtempSync(join(tmpdir(), 'qauth-softhsm-'));
  const tokens = join(dir, 'tokens');
  mkdirSync(tokens);
  const conf = join(dir, 'softhsm2.conf');
  writeFileSync(
    conf,
    `directories.tokendir = ${tokens}\nobjectstore.backend = file\nlog.level = ERROR\nslots.removable = false\n`
  );
  process.env['SOFTHSM2_CONF'] = conf;

  const lease: ModuleLease = acquireModule(binding, modulePath);
  const { pkcs11 } = lease;
  const b = binding;
  let files = 0;

  function writeFile(content: string, mode = 0o600): string {
    const path = join(dir, `file-${files++}`);
    writeFileSync(path, content, { mode });
    return path;
  }

  function slotOf(label: string): Handle | undefined {
    return call('C_GetSlotList', () => pkcs11.C_GetSlotList(true)).find(
      (slot) => pkcs11.C_GetTokenInfo(slot).label.trim() === label
    );
  }

  function withSession<T>(slot: Handle, run: (session: Handle) => T): T {
    const session = pkcs11.C_OpenSession(
      slot,
      b.CKF_SERIAL_SESSION | b.CKF_RW_SESSION
    );
    try {
      return run(session);
    } finally {
      pkcs11.C_CloseSession(session);
    }
  }

  function login(session: Handle, userType: number, pin: string): void {
    try {
      pkcs11.C_Login(session, userType, pin);
    } catch (error) {
      if (
        !returned(
          pkcs11CallError('C_Login', error),
          CKR.CKR_USER_ALREADY_LOGGED_IN
        )
      )
        throw error;
    }
  }

  return {
    modulePath,
    binding,
    pkcs11,
    dir,
    writeFile,

    createToken(label: string, userPin: string): TestToken {
      const free = call('C_GetSlotList', () => pkcs11.C_GetSlotList(true)).find(
        (slot) =>
          (pkcs11.C_GetTokenInfo(slot).flags & b.CKF_TOKEN_INITIALIZED) === 0
      );
      if (free === undefined) throw new Error('SoftHSM has no free slot');
      pkcs11.C_InitToken(free, SO_PIN, label.padEnd(32, ' '));
      const created = slotOf(label);
      if (created === undefined)
        throw new Error(`The token ${label} was not found after its init`);
      withSession(created, (session) => {
        login(session, b.CKU_SO, SO_PIN);
        pkcs11.C_InitPIN(session, userPin);
        pkcs11.C_Logout(session);
      });
      // SoftHSM numbers a new token's slot from its serial only when the
      // library is next initialized: settle it now, so the slot ID the test
      // hands the provider survives a re-initialization.
      pkcs11.C_Finalize();
      lease.reinitialize();
      const slot = slotOf(label);
      if (slot === undefined)
        throw new Error(`The token ${label} was not found after a restart`);
      const pinFile = writeFile(`${userPin}\n`);
      const slotId = ulongOf(slot);

      return {
        slot: slotId,
        label,
        userPin,
        pinFile,
        generateKey(key: TestKey): void {
          const type = key.type ?? 'aes';
          const keyType = {
            aes: b.CKK_AES,
            generic: b.CKK_GENERIC_SECRET,
            des3: b.CKK_DES3,
          }[type];
          const common = [
            { type: b.CKA_CLASS, value: b.CKO_SECRET_KEY },
            { type: b.CKA_KEY_TYPE, value: keyType },
            { type: b.CKA_TOKEN, value: true },
            { type: b.CKA_PRIVATE, value: key.private ?? true },
            { type: b.CKA_LABEL, value: key.label },
            { type: b.CKA_ID, value: Buffer.from(key.id, 'hex') },
            { type: b.CKA_SENSITIVE, value: key.sensitive ?? true },
            { type: b.CKA_EXTRACTABLE, value: key.extractable ?? false },
            ...(type === 'aes'
              ? [
                  { type: b.CKA_ENCRYPT, value: true },
                  { type: b.CKA_DECRYPT, value: true },
                  { type: b.CKA_WRAP, value: true },
                  { type: b.CKA_UNWRAP, value: true },
                ]
              : []),
          ];
          withSession(slot, (session) => {
            login(session, b.CKU_USER, userPin);
            if (key.value !== undefined) {
              pkcs11.C_CreateObject(session, [
                ...common,
                { type: b.CKA_VALUE, value: key.value },
              ]);
              return;
            }
            const mechanism = {
              aes: b.CKM_AES_KEY_GEN,
              generic: b.CKM_GENERIC_SECRET_KEY_GEN,
              des3: b.CKM_DES3_KEY_GEN,
            }[type];
            pkcs11.C_GenerateKey(session, { mechanism }, [
              ...common,
              ...(type === 'des3'
                ? []
                : [{ type: b.CKA_VALUE_LEN, value: key.bytes ?? 32 }]),
            ]);
          });
        },
        destroyKeys(keyLabel: string, id: string): void {
          withSession(slot, (session) => {
            login(session, b.CKU_USER, userPin);
            pkcs11.C_FindObjectsInit(session, [
              { type: b.CKA_LABEL, value: keyLabel },
              { type: b.CKA_ID, value: Buffer.from(id, 'hex') },
            ]);
            const found = pkcs11.C_FindObjects(session, 32);
            pkcs11.C_FindObjectsFinal(session);
            for (const handle of found) pkcs11.C_DestroyObject(session, handle);
          });
        },
        dropSessions(): void {
          pkcs11.C_CloseAllSessions(slot);
        },
      };
    },

    finalize(): void {
      pkcs11.C_Finalize();
    },

    stop(): void {
      lease.release();
      rmSync(dir, { recursive: true, force: true });
    },
  };
}
