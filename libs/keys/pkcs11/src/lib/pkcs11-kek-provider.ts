import { randomBytes, timingSafeEqual } from 'node:crypto';

import {
  isKeyCustodyError,
  KekUnavailableError,
  KeyDecryptionError,
  UnknownKekRefError,
} from '@qauth-labs/server-keys';
import {
  DATA_KEY_BYTES,
  encodeKeyAad,
  type KekProvider,
  type KekProviderContext,
  type KekProviderHealth,
  type KekProviderModule,
  type KekWarning,
  KEY_AAD_VERSION,
  type KeyAad,
  type WrappedDataKey,
} from '@qauth-labs/server-keys/custody';

import { loadBinding, type Pkcs11Binding } from './binding';
import { describePkcs11Failure, toKeyCustodyError } from './errors';
import { createHsmSession } from './hsm';
import { parseKekRef } from './kek-ref';
import {
  PKCS11_KEK_PROVIDER,
  type Pkcs11Settings,
  readPkcs11Settings,
} from './settings';
import { formatOf, unwrapDataKey, wrapDataKey } from './wrapping';

/**
 * The associated data {@link KekProvider.health} wraps a random probe under,
 * the same as the other adapters'.
 */
const HEALTH_AAD: KeyAad = Object.freeze({
  realmId: 'qauth-kek-health',
  purpose: 'kek_health',
  scopeId: null,
  kid: 'kek-health',
  algorithm: 'A256GCM',
  version: KEY_AAD_VERSION,
});

function sameBytes(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && timingSafeEqual(a, b);
}

/** Run a provider call, turning every failure into a key-custody error. */
async function custody<T>(run: () => Promise<T>): Promise<T> {
  try {
    return await run();
  } catch (error) {
    throw toKeyCustodyError(error);
  }
}

/** The health reason for a failure: what failed, never a secret. */
function healthReason(error: unknown): string {
  const custodyError = toKeyCustodyError(error);
  const detail = describePkcs11Failure(custodyError.cause);
  return detail === undefined
    ? custodyError.code
    : `${custodyError.code}: ${detail}`;
}

export interface Pkcs11KekProviderOptions {
  readonly settings: Pkcs11Settings;
  readonly binding: Pkcs11Binding;
  readonly warn: (warning: KekWarning) => void;
  readonly now?: () => number;
}

/**
 * A KEK provider whose KEK is an AES-256 key in an HSM, reached through the
 * vendor's PKCS#11 library (ADR-019 Decision 9, #579). The key never leaves
 * the HSM: it wraps and unwraps the data keys there.
 */
export function createPkcs11KekProvider(
  options: Pkcs11KekProviderOptions
): KekProvider {
  const { settings } = options;
  const session = createHsmSession({
    binding: options.binding,
    modulePath: settings.modulePath,
    slot: settings.slot,
    keyLabel: settings.keyLabel,
    pinPath: settings.pinPath,
    warn: options.warn,
    ...(options.now !== undefined ? { now: options.now } : {}),
  });

  async function wrap(
    dataKey: Uint8Array,
    aad: KeyAad
  ): Promise<WrappedDataKey> {
    if (!(dataKey instanceof Uint8Array) || dataKey.length !== DATA_KEY_BYTES) {
      throw new TypeError(`A data key is ${DATA_KEY_BYTES} bytes`);
    }
    const encodedAad = encodeKeyAad(aad);
    return custody(() =>
      session.run(async (context) => {
        const key = context.wrappingKey();
        const wrapped = await wrapDataKey(
          context,
          key,
          settings.mechanism,
          dataKey,
          encodedAad
        );
        // Open it once before it is stored: a row the HSM cannot open again
        // would lose its key.
        let opened: Uint8Array;
        try {
          opened = await unwrapDataKey(context, key, wrapped, encodedAad);
        } catch (error) {
          if (isKeyCustodyError(error, 'KEY_DECRYPTION_FAILED')) {
            throw new KekUnavailableError({ cause: error });
          }
          throw error;
        }
        try {
          if (!sameBytes(opened, dataKey)) {
            throw new KekUnavailableError({
              cause: new Error(
                'The HSM opened the wrapped data key to other bytes'
              ),
            });
          }
        } finally {
          opened.fill(0);
        }
        return Object.freeze({ wrapped, kekRef: key.kekRef });
      })
    );
  }

  return Object.freeze({
    name: PKCS11_KEK_PROVIDER,

    wrap,

    async unwrap(
      wrapped: Uint8Array,
      aad: KeyAad,
      kekRef: string
    ): Promise<Uint8Array> {
      const parsed = parseKekRef(kekRef);
      if (parsed === undefined || parsed.label !== settings.keyLabel) {
        throw new UnknownKekRefError(kekRef);
      }
      let encodedAad: Buffer;
      try {
        encodedAad = encodeKeyAad(aad);
      } catch (error) {
        throw new KeyDecryptionError({
          detail: 'unusable associated data',
          cause: error,
        });
      }
      if (!(wrapped instanceof Uint8Array) || formatOf(wrapped) === undefined) {
        throw new KeyDecryptionError({ detail: 'malformed wrapped data key' });
      }
      return custody(() =>
        session.run(async (context) => {
          const key = context.unwrappingKey(parsed.version);
          if (key === undefined) throw new UnknownKekRefError(kekRef);
          return unwrapDataKey(context, key, wrapped, encodedAad);
        })
      );
    },

    async health(): Promise<KekProviderHealth> {
      const probe = randomBytes(DATA_KEY_BYTES);
      try {
        const { kekRef } = await wrap(probe, HEALTH_AAD);
        return Object.freeze({
          ok: true,
          provider: PKCS11_KEK_PROVIDER,
          kekRef,
        });
      } catch (error) {
        return Object.freeze({
          ok: false,
          provider: PKCS11_KEK_PROVIDER,
          reason: healthReason(error),
        });
      } finally {
        probe.fill(0);
      }
    },

    /**
     * Wait for the calls already made, then close the session; the last
     * provider of the library finalizes it. Calls made after it fail.
     */
    close(): Promise<void> {
      return session.close();
    },
  });
}

/**
 * The adapter's entry point: `KEK_PROVIDER=pkcs11` makes the key library's
 * `loadKekProvider` import this package and call it.
 *
 * Reads the `KEK_PKCS11_*` settings (`settings.ts`), checks the library and
 * PIN files and loads the binding. It neither loads the HSM's library nor
 * opens a session, so an HSM outage does not stop the boot; the first wrap or
 * unwrap opens the session and logs in.
 *
 * @throws InvalidConfigurationError when a setting is missing or invalid, or
 *   the binding is not built
 */
export const createKekProvider: KekProviderModule['createKekProvider'] = (
  context: KekProviderContext
) => {
  const settings = readPkcs11Settings(context.env, context.warn);
  return createPkcs11KekProvider({
    settings,
    binding: loadBinding(),
    warn: context.warn,
  });
};
