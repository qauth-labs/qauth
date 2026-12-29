import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import {
  kekProviderPackage,
  type KekWarning,
  loadKekProvider,
} from '@qauth-labs/server-keys/custody';
import { InvalidConfigurationError } from '@qauth-labs/shared-errors';
import { afterAll, describe, expect, it } from 'vitest';

import * as adapter from './index';
import { loadBinding } from './lib/binding';

const packageJson = JSON.parse(
  readFileSync(join(__dirname, '../package.json'), 'utf8')
) as {
  name: string;
};

const dir = mkdtempSync(join(tmpdir(), 'qauth-pkcs11-entry-'));
afterAll(() => rmSync(dir, { recursive: true, force: true }));

function file(name: string, content: string, mode: number): string {
  const path = join(dir, name);
  writeFileSync(path, content, { mode });
  return path;
}

const SETTINGS = {
  KEK_PROVIDER: 'pkcs11',
  // Never loaded: creating the provider loads no PKCS#11 library.
  KEK_PKCS11_MODULE: file('libvendor-pkcs11.so', 'not loaded', 0o755),
  KEK_PKCS11_SLOT: '0',
  KEK_PKCS11_KEY_LABEL: 'qauth-kek',
  KEK_PKCS11_PIN_PATH: file('pin', 'entry-point-test-pin\n', 0o600),
};

/** Whether this machine has the binding built; CI's unit job builds it. */
const bindingBuilt = (() => {
  try {
    loadBinding();
    return true;
  } catch {
    return false;
  }
})();

/**
 * The boot path: the signer's wiring calls the key library's `loadKekProvider`,
 * which imports `@qauth-labs/keys-<KEK_PROVIDER>` and calls its
 * `createKekProvider`. The import is replaced by this package's own entry
 * point, since the key library does not depend on it.
 */
function boot(env: Record<string, string>, warnings: KekWarning[] = []) {
  return loadKekProvider(
    {
      env: { NODE_ENV: 'production', ...env },
      warn: (warning) => warnings.push(warning),
    },
    async (specifier) => {
      expect(specifier).toBe(packageJson.name);
      return adapter;
    }
  );
}

describe('the package as KEK_PROVIDER=pkcs11 loads it', () => {
  it('is the package the key library imports for pkcs11', () => {
    expect(kekProviderPackage(adapter.PKCS11_KEK_PROVIDER)).toBe(
      packageJson.name
    );
    expect(packageJson.name).toBe('@qauth-labs/keys-pkcs11');
  });

  it.runIf(bindingBuilt)(
    'gives the loader a provider under its own name, without loading the HSM library',
    async () => {
      const provider = await boot(SETTINGS);

      expect(provider.name).toBe('pkcs11');
    }
  );

  it.skipIf(bindingBuilt)(
    'stops the boot, saying how to build the binding, when it is not built',
    async () => {
      const error = await boot(SETTINGS).then(
        () => undefined,
        (reason: unknown) => reason
      );

      expect(error).toBeInstanceOf(InvalidConfigurationError);
      expect((error as Error).message).toMatch(
        /needs the pkcs11js binding compiled for this Node/
      );
    }
  );

  it('stops the boot with a clear message when KEK_PKCS11_MODULE is missing', async () => {
    const error = await boot({ ...SETTINGS, KEK_PKCS11_MODULE: '' }).then(
      () => undefined,
      (reason: unknown) => reason
    );

    expect(error).toBeInstanceOf(InvalidConfigurationError);
    expect((error as Error).message).toMatch(
      /^KEK_PROVIDER=pkcs11 needs KEK_PKCS11_MODULE: /
    );
  });

  it.runIf(bindingBuilt)('passes the warnings on to the boot log', async () => {
    const warnings: KekWarning[] = [];

    await boot({ ...SETTINGS, KEK_PATH: '/k' }, warnings);

    expect(warnings.map((warning) => warning.variable)).toEqual(['KEK_PATH']);
  });

  it('exports the factory and the provider name only', () => {
    expect(Object.keys(adapter).sort()).toEqual([
      'PKCS11_KEK_PROVIDER',
      'createKekProvider',
    ]);
  });
});
