import { createRequire } from 'node:module';
import { arch, platform } from 'node:os';
import { basename } from 'node:path';

import {
  type AddonIntegrityMode,
  resolveIntegrityMode,
  verifyAddonIntegrity,
} from './addon-integrity';

/**
 * Raw napi addon surface (see `src/lib.rs`). Names are camelCased by napi-rs
 * from the Rust `snake_case`.
 */
export interface NativeMlDsaAddon {
  /** ML-DSA-44 (#1241): `aws_lc_rs::signature::ML_DSA_44_SIGNING` from the seed. */
  mldsa44PublicKeyFromSeed(seed: Uint8Array): Uint8Array;
  mldsa44Sign(seed: Uint8Array, message: Uint8Array): Uint8Array;
  mldsa44Verify(
    publicKey: Uint8Array,
    message: Uint8Array,
    signature: Uint8Array
  ): boolean;
  mldsa65PublicKeyFromSeed(seed: Uint8Array): Uint8Array;
  mldsa65Sign(seed: Uint8Array, message: Uint8Array): Uint8Array;
  mldsa65Verify(
    publicKey: Uint8Array,
    message: Uint8Array,
    signature: Uint8Array
  ): boolean;
  /** ML-DSA-87 (#1198): `aws_lc_rs::signature::ML_DSA_87_SIGNING` from the seed. */
  mldsa87PublicKeyFromSeed(seed: Uint8Array): Uint8Array;
  mldsa87Sign(seed: Uint8Array, message: Uint8Array): Uint8Array;
  mldsa87Verify(
    publicKey: Uint8Array,
    message: Uint8Array,
    signature: Uint8Array
  ): boolean;
}

/**
 * What became of the native binding on this host (#1196).
 *
 * - `loaded`: a binding was found, passed its integrity check (or, under
 *   `QAUTH_NATIVE_ADDON_INTEGRITY=permissive`, had no sidecar) and loaded.
 * - `absent`: no binding is built for this host under any name it is looked
 *   for by. The pure-TS backend serves ML-DSA-44, ML-DSA-65 and ML-DSA-87.
 * - `refused`: a binding was found but was not loaded: its checksum did not
 *   match its sidecar, its sidecar is missing or malformed in `enforce` mode,
 *   or it failed to load. A tampering signal or a broken installation, never
 *   a plain miss.
 */
export type NativeAddonStatus =
  | {
      readonly state: 'loaded';
      /** File name of the loaded binding, such as `qauth-crypto-native.linux-x64-gnu.node`. */
      readonly file: string;
      /** SHA-256 of the loaded bytes, lowercase hex. */
      readonly digest: string;
      readonly integrity: 'verified' | 'unverified';
      /** Why the load is unverified, or why a candidate before it failed. */
      readonly diagnostics: readonly string[];
    }
  | {
      readonly state: 'absent';
      /** The file names looked for, most specific first. */
      readonly expected: readonly string[];
    }
  | {
      readonly state: 'refused';
      /** File name of the binding that was found and refused. */
      readonly file: string;
      readonly reasons: readonly string[];
    };

/** The host facts a binding's file name is chosen from. */
export interface AddonHost {
  /** `process.platform`, as `os.platform()` reports it. */
  readonly platform: string;
  /** `process.arch`, as `os.arch()` reports it. */
  readonly arch: string;
  /** The C library of a Linux host; ignored elsewhere. */
  readonly libc?: 'gnu' | 'musl';
}

/** The diagnostic report fields {@link libcOfReport} reads. */
interface ReportHeader {
  readonly header?: { readonly glibcVersionRuntime?: unknown };
}

/**
 * The C library a Linux Node.js runs on, from its diagnostic report: a Node.js
 * linked against glibc (Debian, and so the auth-server image) reports
 * `header.glibcVersionRuntime`, one linked against musl (Alpine) does not.
 */
export function libcOfReport(report: unknown): 'gnu' | 'musl' {
  const header = (report as ReportHeader | null | undefined)?.header;
  return typeof header?.glibcVersionRuntime === 'string' ? 'gnu' : 'musl';
}

/** This process's C library, read once from its diagnostic report. */
function hostLibc(): 'gnu' | 'musl' {
  // `excludeNetwork` (Node.js 20.13 and later) is missing from the typings.
  const report = process.report as NodeJS.ProcessReport & {
    excludeNetwork: boolean;
  };
  // The report would otherwise list the network interfaces, which costs a
  // lookup per interface; restore the setting for whoever reads a report later.
  const excludeNetwork = report.excludeNetwork;
  report.excludeNetwork = true;
  try {
    return libcOfReport(report.getReport());
  } finally {
    report.excludeNetwork = excludeNetwork;
  }
}

/**
 * The binding's file names for a host, most specific first. They are the names
 * `napi build --platform` writes: `linux-x64-gnu`, `linux-arm64-musl`,
 * `darwin-arm64`, `win32-x64-msvc`, and so on.
 */
export function addonFileNames(host: AddonHost): readonly string[] {
  const abi =
    host.platform === 'linux'
      ? (host.libc ?? 'gnu')
      : host.platform === 'win32'
        ? 'msvc'
        : '';
  const triple = `${host.platform}-${host.arch}`;
  return [
    `qauth-crypto-native.${triple}${abi ? `-${abi}` : ''}.node`,
    `qauth-crypto-native.${triple}.node`,
  ];
}

/** Candidate module specifiers for these file names, most specific first. */
function addonCandidates(names: readonly string[]): readonly string[] {
  // In the auth server's bundle this module runs from the bundle's file, and
  // the build puts the .node beside it: `.`. From source, `napi build` writes
  // the .node to the package root, one level up from `src/`: `..`. A compiled
  // layout may sit one level deeper: `../..`. A binding that is not found
  // degrades to the pure-TS backend, so every layout is searched; each costs
  // one resolve attempt on the miss path.
  return ['.', '..', '../..'].flatMap((dir) =>
    names.map((name) => `${dir}/${name}`)
  );
}

/** How {@link loadNativeAddon} finds and loads a candidate; tests give their own. */
export interface AddonLoader {
  /** Resolve a candidate specifier to a file path, or throw when there is none. */
  resolve(specifier: string): string;
  /** `dlopen` the file. Called only after its integrity check passed. */
  load(path: string): NativeMlDsaAddon;
  /** Report an unverified load, once. */
  warn(message: string): void;
}

const nodeRequire = createRequire(__filename);

const NODE_LOADER: AddonLoader = {
  resolve: (specifier) => nodeRequire.resolve(specifier),
  load: (path) => nodeRequire(path) as NativeMlDsaAddon,
  warn: (message) => console.warn(`[qauth:crypto-native] ${message}`),
};

/** A load attempt's outcome: the status, and the addon when it loaded. */
export interface AddonLoadOutcome {
  readonly status: NativeAddonStatus;
  readonly addon: NativeMlDsaAddon | null;
}

/**
 * Find, verify and load the binding for a host.
 *
 * **Integrity is verified before `dlopen`** (#277, F4): each candidate is
 * resolved to a path, hashed, and compared against its `.node.sha256` sidecar
 * from the reproducible/attested CI build. Only a `verified` (or, under
 * `QAUTH_NATIVE_ADDON_INTEGRITY=permissive`, an `unverified`) candidate is ever
 * `require()`-ed — a checksum mismatch is refused in every mode, because a
 * tampered shared object executes with full process privileges the moment it is
 * loaded.
 *
 * A host with no binding under any of its names has no native backend
 * (`absent`): callers fall back to the pure-TS `@noble/post-quantum` backend
 * (#243). A binding that is found and not loaded is `refused`.
 */
export function loadNativeAddon(
  names: readonly string[],
  mode: AddonIntegrityMode,
  loader: AddonLoader = NODE_LOADER
): AddonLoadOutcome {
  const reasons: string[] = [];
  for (const candidate of addonCandidates(names)) {
    let resolved: string;
    try {
      resolved = loader.resolve(candidate);
    } catch {
      // Not built for this host under this name; try the next candidate.
      continue;
    }

    const integrity = verifyAddonIntegrity(resolved, mode);
    if (integrity.status === 'rejected') {
      // FAIL CLOSED, and stop. A rejection means a candidate was found and its
      // checksum did not match (or its manifest was malformed) — that is a
      // tampering signal about this installation, not a "wrong filename for
      // this host" miss. Trying the next candidate could load a DIFFERENT
      // addon and silently paper over the violation, so refuse the native
      // backend outright.
      reasons.push(integrity.reason);
      return {
        status: { state: 'refused', file: basename(resolved), reasons },
        addon: null,
      };
    }
    if (integrity.status === 'unverified') {
      reasons.push(integrity.reason);
      // Loud, once, on an unverified native load.
      loader.warn(integrity.reason);
    }

    try {
      const addon = loader.load(resolved);
      return {
        status: {
          state: 'loaded',
          file: basename(resolved),
          digest: integrity.digest,
          integrity: integrity.status,
          diagnostics: reasons,
        },
        addon,
      };
    } catch (cause) {
      // FAIL CLOSED, and stop, as for a rejection: a binding that is there and
      // does not load is a broken installation, and loading a later candidate
      // would hide it.
      reasons.push(`failed to load ${resolved}: ${(cause as Error).message}`);
      return {
        status: { state: 'refused', file: basename(resolved), reasons },
        addon: null,
      };
    }
  }
  return { status: { state: 'absent', expected: names }, addon: null };
}

let outcome: AddonLoadOutcome | undefined;

/**
 * This process's binding, loaded on first use rather than at import, so that
 * importing the package runs no native code: the auth server loads it as a
 * boot step (#1196), where a refusal stops the boot.
 *
 * @throws If `QAUTH_NATIVE_ADDON_INTEGRITY` holds an unknown value.
 */
function processOutcome(): AddonLoadOutcome {
  outcome ??= loadNativeAddon(
    addonFileNames({
      platform: platform(),
      arch: arch(),
      libc: platform() === 'linux' ? hostLibc() : undefined,
    }),
    resolveIntegrityMode()
  );
  return outcome;
}

/** What became of the native binding in this process; loads it on the first call. */
export function nativeAddonStatus(): NativeAddonStatus {
  return processOutcome().status;
}

/** Whether the native ML-DSA addon is available (and integrity-verified). */
export function isNativeAddonAvailable(): boolean {
  return processOutcome().addon !== null;
}

/**
 * Diagnostics for why the addon was not loaded, or why it loaded unverified.
 * Empty when a verified addon loaded cleanly.
 */
export function nativeAddonLoadDiagnostics(): readonly string[] {
  const status = nativeAddonStatus();
  switch (status.state) {
    case 'loaded':
      return status.diagnostics;
    case 'refused':
      return status.reasons;
    case 'absent':
      return [];
  }
}

/** The loaded addon, or throw a clear error if it was not loadable on this host. */
export function requireAddon(): NativeMlDsaAddon {
  const { addon } = processOutcome();
  if (addon === null) {
    const reasons = nativeAddonLoadDiagnostics();
    const detail = reasons.length > 0 ? ` Reasons: ${reasons.join('; ')}` : '';
    throw new Error(
      'The native ML-DSA addon is not available on this platform. Run ' +
        '`pnpm nx run crypto-native:build-native` in this repo, install a ' +
        'provenance-attested prebuild, or use the @noble/post-quantum backend ' +
        `(#243).${detail}`
    );
  }
  return addon;
}
