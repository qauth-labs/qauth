import {
  getSignatureBackend,
  isMlDsaAlgorithm,
  ML_DSA_ALGORITHMS,
  registerSignatureBackend,
  type SignatureAlgorithm,
  type SignatureBackend,
} from '@qauth-labs/core-crypto';
import {
  NATIVE_ML_DSA_BACKENDS,
  type NativeAddonStatus,
  nativeAddonStatus,
} from '@qauth-labs/crypto-native';

/**
 * THE ML-DSA-65 BACKEND AT BOOT (issues #1196, #1197).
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
 * The native binding signs wherever it loads (#1197). A process that signs
 * ML-DSA-65, one that holds the `signer` role while SIGNING_ALGORITHM_MODE
 * enables ML-DSA-65, refuses to start without it, unless the operator names
 * the weaker choice, `ML_DSA_BACKEND=typescript`: `@noble/post-quantum` has
 * not been independently audited and does not claim constant-time execution,
 * and signing handles the private key. A process that only verifies keeps the
 * TypeScript backend where no binding is installed.
 *
 * A binding that is found but refused, because its bytes do not match its
 * sidecar, its sidecar is missing or it fails to load, stops the boot: that is
 * a tampered or broken installation, whatever SIGNING_ALGORITHM_MODE and
 * ML_DSA_BACKEND say.
 *
 * The one binding serves both parameter sets, ML-DSA-65 and ML-DSA-87
 * (#1198): the step registers one backend for each, from the same
 * implementation, so a realm's choice of partner never changes which one
 * signs. The log line keeps its name, `ML-DSA-65 backend: …`, and its
 * `algorithms` field lists the sets it serves.
 *
 * The backend it registers counts the signatures it makes, which the metrics
 * report per backend with the backend in use ({@link mlDsaBackendReport},
 * {@link mlDsaSignatureCount}).
 *
 * It lives in the signer's plugin library because the auth server may not
 * import a server library such as crypto-native itself.
 */

/** Which implementation serves ML-DSA-65 in this process. */
export type MlDsaBackendName = 'native' | 'typescript';

/** The values of ML_DSA_BACKEND: which ML-DSA backend may sign. */
export type MlDsaBackendSetting = 'native' | 'typescript';

/** The boot was refused: the native binding is refused, or missing where this process signs. */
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
  /** The operator's algorithms (SIGNING_ALGORITHM_MODE). */
  readonly enabledSignatureAlgorithms: readonly SignatureAlgorithm[];
  /** Whether this process holds the `signer` role, and with it the private keys. */
  readonly holdsSigner: boolean;
  /** ML_DSA_BACKEND. */
  readonly setting: MlDsaBackendSetting;
  /** What became of the binding: this process's unless a test gives another. */
  readonly status?: NativeAddonStatus;
  /** Where the backend is installed: core-crypto's registry unless a test gives another. */
  readonly register?: (backend: SignatureBackend) => void;
}

/** What the boot chose, for the metrics. */
export interface MlDsaBackendReport {
  readonly backend: MlDsaBackendName;
  /**
   * The native binding's checksum check: `verified`, `unverified` (loaded
   * under `QAUTH_NATIVE_ADDON_INTEGRITY=permissive` without a sidecar), or
   * `none` for the TypeScript backend, which has no binding to check.
   */
  readonly integrity: 'verified' | 'unverified' | 'none';
  /** Whether this process signs ML-DSA: it holds the signer and an ML-DSA set is enabled. */
  readonly signs: boolean;
}

/** The variable that allows the TypeScript backend to sign. */
const SETTING_VARIABLE = 'ML_DSA_BACKEND';

let report: MlDsaBackendReport | undefined;
const signatures: Record<MlDsaBackendName, number> = {
  native: 0,
  typescript: 0,
};

/**
 * The backend as the registry hands it out: every call goes to `backend`, and
 * each signature it makes is counted under `name`. Keys stay the backend's own
 * (#248 F2: a key carries the tag of the backend that made it), so nothing
 * that reads a key can tell the wrapper from the backend.
 */
function countingBackend(
  backend: SignatureBackend,
  name: MlDsaBackendName
): SignatureBackend {
  return Object.freeze({
    algorithm: backend.algorithm,
    generateKeyPair: (options) => backend.generateKeyPair(options),
    sign: (privateKey, message) => {
      const signature = backend.sign(privateKey, message);
      signatures[name] += 1;
      return signature;
    },
    verify: (publicKey, message, signature) =>
      backend.verify(publicKey, message, signature),
    exportKey: (key) => backend.exportKey(key),
    importKey: (encoded, kind, options) =>
      backend.importKey(encoded, kind, options),
  } satisfies SignatureBackend);
}

/**
 * Load the native ML-DSA-65 binding, register the backend that serves
 * ML-DSA-65, and log which one it is.
 *
 * The log message is `ML-DSA-65 backend: native` or `ML-DSA-65 backend:
 * typescript`; its fields name the binding, its SHA-256 and whether its
 * checksum was verified, or the binding names that were looked for, and
 * whether this process signs ML-DSA-65. A process that signs with the
 * TypeScript backend also logs a warning.
 *
 * @returns the backend that serves ML-DSA-65 from now on
 * @throws MlDsaBackendBootError when a binding is present and refused, or
 *   when this process signs ML-DSA-65, no binding is installed and
 *   ML_DSA_BACKEND is not `typescript`
 */
export function bootMlDsaBackend(
  options: MlDsaBackendBootOptions
): MlDsaBackendName {
  const status = options.status ?? nativeAddonStatus();
  const register = options.register ?? registerSignatureBackend;
  // The parameter sets the operator enabled, each served by the same choice.
  const algorithms =
    options.enabledSignatureAlgorithms.filter(isMlDsaAlgorithm);
  const mlDsaEnabled = algorithms.length > 0;
  const signs = options.holdsSigner && mlDsaEnabled;

  switch (status.state) {
    case 'refused':
      throw new MlDsaBackendBootError(
        `The native ML-DSA-65 binding ${status.file} is present but was refused: ` +
          `${status.reasons.join('; ')}. A binding that does not match its checksum ` +
          'sidecar is never loaded; restore the image or the build it came from.'
      );
    case 'loaded':
      // Every set the binding has, enabled or not: the registry's own gate
      // still refuses a set the operator did not enable.
      for (const algorithm of ML_DSA_ALGORITHMS) {
        register(countingBackend(NATIVE_ML_DSA_BACKENDS[algorithm], 'native'));
      }
      report = Object.freeze({
        backend: 'native',
        integrity: status.integrity,
        signs,
      });
      options.log.info(
        {
          mlDsaBackend: 'native',
          binding: status.file,
          sha256: status.digest,
          integrity: status.integrity,
          mlDsaEnabled,
          algorithms,
          signs,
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
      if (signs && options.setting !== 'typescript') {
        throw new MlDsaBackendBootError(
          'This process signs ML-DSA-65 (it holds the signer role and SIGNING_ALGORITHM_MODE ' +
            'enables ML-DSA-65), but no native ML-DSA-65 binding is installed for this host ' +
            `(looked for ${status.expected.join(', ')}). Run the published image, which ships ` +
            'the binding, or build it for this host. To sign with the TypeScript backend ' +
            'instead, set ML_DSA_BACKEND=typescript: a weaker choice, as @noble/post-quantum ' +
            'has not been independently audited and does not claim constant-time execution.'
        );
      }
      // Nothing to wrap for a set that is off: the registry refuses it anyway.
      for (const algorithm of algorithms) {
        register(
          countingBackend(
            getSignatureBackend(algorithm, options.enabledSignatureAlgorithms),
            'typescript'
          )
        );
      }
      report = Object.freeze({
        backend: 'typescript',
        integrity: 'none',
        signs,
      });
      options.log.info(
        {
          mlDsaBackend: 'typescript',
          lookedFor: status.expected,
          mlDsaEnabled,
          algorithms,
          signs,
        },
        'ML-DSA-65 backend: typescript'
      );
      if (signs) {
        options.log.warn(
          { variable: SETTING_VARIABLE, mlDsaBackend: 'typescript' },
          'ML_DSA_BACKEND=typescript: this process signs ML-DSA-65 with @noble/post-quantum, ' +
            'which has not been independently audited and does not claim constant-time ' +
            'execution; install the native binding, which the published image ships, to sign ' +
            'with the formally verified backend'
        );
      }
      return 'typescript';
  }
}

/**
 * What {@link bootMlDsaBackend} chose in this process, or `undefined` when it
 * has not run (a process not started from `main.ts`, such as a test's app).
 */
export function mlDsaBackendReport(): MlDsaBackendReport | undefined {
  return report;
}

/** How many ML-DSA signatures, of either set, `backend` has made in this process since the boot. */
export function mlDsaSignatureCount(backend: MlDsaBackendName): number {
  return signatures[backend];
}

/**
 * Forget what {@link bootMlDsaBackend} chose and counted. For tests, which
 * boot the step more than once in one process; pair it with core-crypto's
 * `resetSignatureBackends`.
 */
export function resetMlDsaBackendBoot(): void {
  report = undefined;
  signatures.native = 0;
  signatures.typescript = 0;
}
