import {
  registerSignatureBackend,
  type SignatureAlgorithm,
  type SignatureBackend,
} from '@qauth-labs/core-crypto';
import {
  mlDsaNativeBackend,
  type NativeAddonStatus,
  nativeAddonStatus,
} from '@qauth-labs/crypto-native';

/**
 * THE ML-DSA-65 BACKEND AT BOOT (issue #1196).
 *
 * Two implementations can sign and verify ML-DSA-65 behind
 * `@qauth-labs/core-crypto`'s `getSignatureBackend`: the native binding
 * (`@qauth-labs/crypto-native`, ADR-005's primary path), which the auth-server
 * image builds for its own platform and ships with its `.sha256` sidecar, and
 * the pure-TypeScript `@noble/post-quantum` backend. This step runs in
 * `main.ts` before anything imports a key: it loads the binding with its
 * checksum checked first, registers it when it loads, and logs which backend
 * serves ML-DSA-65, so an operator can read in the log which one signs.
 *
 * A binding that is found but refused, because its bytes do not match its
 * sidecar, its sidecar is missing or it fails to load, stops the boot: that is
 * a tampered or broken installation, whatever SIGNING_ALGORITHM_MODE says. A
 * host with no binding at all keeps the TypeScript backend.
 *
 * It lives in the signer's plugin library because the auth server may not
 * import a server library such as crypto-native itself.
 */

/** Which implementation serves ML-DSA-65 in this process. */
export type MlDsaBackendName = 'native' | 'typescript';

/** The boot was refused: a native binding is present and cannot be trusted or loaded. */
export class MlDsaBackendBootError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'MlDsaBackendBootError';
  }
}

/** What {@link bootMlDsaBackend} logs to. */
export interface MlDsaBackendBootLogger {
  info(fields: Record<string, unknown>, message: string): void;
  warn(fields: Record<string, unknown>, message: string): void;
}

/** Options for {@link bootMlDsaBackend}. */
export interface MlDsaBackendBootOptions {
  readonly log: MlDsaBackendBootLogger;
  /** The operator's algorithms (SIGNING_ALGORITHM_MODE), for the log line. */
  readonly enabledSignatureAlgorithms: readonly SignatureAlgorithm[];
  /** What became of the binding: this process's unless a test gives another. */
  readonly status?: NativeAddonStatus;
  /** Where the native backend is installed: core-crypto's registry unless a test gives another. */
  readonly register?: (backend: SignatureBackend) => void;
}

/**
 * Load the native ML-DSA-65 binding, register it when it loads, and log which
 * backend serves ML-DSA-65.
 *
 * The log message is `ML-DSA-65 backend: native` or `ML-DSA-65 backend:
 * typescript`; its fields name the binding, its SHA-256 and whether its
 * checksum was verified, or the binding names that were looked for.
 *
 * @returns the backend that serves ML-DSA-65 from now on
 * @throws MlDsaBackendBootError when a binding is present and refused
 */
export function bootMlDsaBackend(options: MlDsaBackendBootOptions): MlDsaBackendName {
  const status = options.status ?? nativeAddonStatus();
  const mlDsaEnabled = options.enabledSignatureAlgorithms.includes('ML-DSA-65');

  switch (status.state) {
    case 'refused':
      throw new MlDsaBackendBootError(
        `The native ML-DSA-65 binding ${status.file} is present but was refused: ` +
          `${status.reasons.join('; ')}. A binding that does not match its checksum ` +
          'sidecar is never loaded; restore the image or the build it came from.'
      );
    case 'loaded':
      (options.register ?? registerSignatureBackend)(mlDsaNativeBackend);
      options.log.info(
        {
          mlDsaBackend: 'native',
          binding: status.file,
          sha256: status.digest,
          integrity: status.integrity,
          mlDsaEnabled,
        },
        'ML-DSA-65 backend: native'
      );
      if (status.integrity === 'unverified') {
        options.log.warn(
          { variable: 'QAUTH_NATIVE_ADDON_INTEGRITY', binding: status.file },
          'The native ML-DSA-65 binding has no checksum sidecar and was loaded unverified ' +
            '(QAUTH_NATIVE_ADDON_INTEGRITY=permissive); never run a deployment so'
        );
      }
      return 'native';
    case 'absent':
      options.log.info(
        { mlDsaBackend: 'typescript', lookedFor: status.expected, mlDsaEnabled },
        'ML-DSA-65 backend: typescript'
      );
      return 'typescript';
  }
}
