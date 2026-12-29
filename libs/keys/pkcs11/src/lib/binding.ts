import { createRequire } from 'node:module';

import { InvalidConfigurationError } from '@qauth-labs/shared-errors';
import type * as Pkcs11js from 'pkcs11js';

/**
 * The PKCS#11 binding: pkcs11js, a native addon that calls the HSM vendor's
 * library (#579, the package README says why this one).
 *
 * The addon is compiled by the package's `binding` target, not at install
 * (`allowBuilds` in `pnpm-workspace.yaml`), so it is loaded here, when the
 * provider is created, and a missing build is a configuration error that says
 * how to build it.
 */
export type Pkcs11Binding = typeof Pkcs11js;
export type Pkcs11 = Pkcs11js.PKCS11;
export type Handle = Pkcs11js.Handle;
export type Mechanism = Pkcs11js.Mechanism;
export type Template = Pkcs11js.Template;
export type AesGCM = Pkcs11js.AesGCM;

let loaded: Pkcs11Binding | undefined;

/**
 * Load pkcs11js once per process.
 *
 * @throws InvalidConfigurationError when the addon is not built for this Node
 */
export function loadBinding(): Pkcs11Binding {
  if (loaded !== undefined) return loaded;
  try {
    loaded = createRequire(__filename)('pkcs11js') as Pkcs11Binding;
  } catch (error) {
    throw new InvalidConfigurationError(
      'KEK_PROVIDER=pkcs11 needs the pkcs11js binding compiled for this Node: run `pnpm exec nx run keys-pkcs11:binding` in the repository, then build the package again (`keys-pkcs11:bundle`), with python3, make and a C++ compiler installed. See the package README, "Installing".',
      { package: 'pkcs11js', reason: firstLine(error) }
    );
  }
  return loaded;
}

function firstLine(error: unknown): string {
  const [line = ''] = (
    error instanceof Error ? error.message : String(error)
  ).split('\n', 1);
  return line.slice(0, 200);
}
