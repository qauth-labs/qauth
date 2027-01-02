import {
  CREDENTIAL_ADAPTER_CONTRACT,
  credentialAdapterManifest,
} from '@qauth-labs/plugin-sdk/credential-adapter';
import { describe, expect, it, vi } from 'vitest';

import { fakeAdapter } from '../testing/fake-platform';
import {
  CredentialAdapterPackageError,
  loadCredentialAdapters,
  type LoadCredentialAdaptersOptions,
  skippedCredentialAdapterMessage,
} from './adapter-loader';

/** Which listed packages become an adapter of this process (#1716). */

const PACKAGE = '@example/qauth-adapter-fake';
const OTHER = '@example/qauth-adapter-other';

/** What a package ships: its adapter, and a manifest that says so unless it says otherwise. */
const shipped = (adapter: unknown, manifest?: unknown) => ({
  module: { credentialAdapter: adapter },
  manifest:
    manifest ?? credentialAdapterManifest({ credentialAdapter: adapter }),
});

function load(
  packages: Readonly<Record<string, { module: unknown; manifest: unknown }>>,
  options: Partial<LoadCredentialAdaptersOptions> = {}
) {
  const importPackage = vi.fn(async (name: string) => packages[name]?.module);
  const readManifest = vi.fn(async (name: string) =>
    JSON.stringify(packages[name]?.manifest)
  );
  const loading = loadCredentialAdapters({
    packages: Object.keys(packages),
    authorityTreeEnabled: true,
    pluginApiEnabled: true,
    importPackage,
    readManifest,
    ...options,
  });
  return { loading, importPackage, readManifest };
}

const problemsOf = async (loading: Promise<unknown>) => {
  const error = await loading.then(
    () => undefined,
    (thrown: unknown) => thrown
  );
  expect(error).toBeInstanceOf(CredentialAdapterPackageError);
  return (error as CredentialAdapterPackageError).problems;
};

describe('the credential adapters of a deployment', () => {
  it('loads each listed package, by the name of its adapter', async () => {
    const adapter = fakeAdapter();
    const other = fakeAdapter({ name: 'other-host' });
    const { loading } = load({
      [PACKAGE]: shipped(adapter),
      // A CommonJS package arrives under `default`.
      [OTHER]: {
        ...shipped(other),
        module: { default: { credentialAdapter: other } },
      },
    });
    const { adapters, skipped } = await loading;
    expect([...adapters]).toEqual([
      ['fake-host', { package: PACKAGE, adapter }],
      ['other-host', { package: OTHER, adapter: other }],
    ]);
    expect(skipped).toEqual([]);
  });

  it.each([
    [
      'plugin-api-off',
      { pluginApiEnabled: false },
      'the experimental plugin API is off. Set PLUGIN_API_ENABLED=true',
    ],
    [
      'authority-tree-off',
      { authorityTreeEnabled: false },
      'the Authority Tree is off, and only its agents get credentials. Set AUTHORITY_TREE_ENABLED=true',
    ],
    [
      'authority-tree-off',
      { authorityTreeEnabled: false, pluginApiEnabled: false },
      'the Authority Tree is off',
    ],
  ] as const)(
    'reads nothing of a package with a switch off, and says %s',
    async (reason, switches, words) => {
      const { loading, importPackage, readManifest } = load(
        { [PACKAGE]: shipped(fakeAdapter()) },
        switches
      );
      const { adapters, skipped } = await loading;
      expect(adapters.size).toBe(0);
      expect(skipped).toEqual([{ package: PACKAGE, reason }]);
      expect(importPackage).not.toHaveBeenCalled();
      expect(readManifest).not.toHaveBeenCalled();
      const [only] = skipped;
      const message = only && skippedCredentialAdapterMessage(only);
      expect(message).toContain(PACKAGE);
      expect(message).toContain(words);
    }
  );

  it('refuses a package of another contract by its manifest, before any code of a package runs', async () => {
    const { loading, importPackage } = load({
      [OTHER]: shipped(fakeAdapter({ name: 'other-host' })),
      [PACKAGE]: shipped(fakeAdapter(), {
        ...credentialAdapterManifest({ credentialAdapter: fakeAdapter() }),
        contract: 'qauth-credential-adapter/0',
      }),
    });
    expect(await problemsOf(loading)).toEqual([
      `its qauth-plugin.json is refused: it is written against the contract qauth-credential-adapter/0, and this version of QAuth implements ${CREDENTIAL_ADAPTER_CONTRACT}`,
    ]);
    expect(importPackage).not.toHaveBeenCalled();
  });

  it('refuses a sign-in plugin', async () => {
    const { loading } = load({
      [PACKAGE]: { module: {}, manifest: { contract: 'qauth-auth-method/1' } },
    });
    expect((await problemsOf(loading)).join()).toContain(
      `contract must be ${CREDENTIAL_ADAPTER_CONTRACT}`
    );
  });

  it.each<[string, unknown, RegExp]>([
    ['exports none', {}, /^it exports no credentialAdapter$/],
    [
      'has code of another contract',
      { credentialAdapter: { ...fakeAdapter(), contract: 'other/1' } },
      /^contract must be /,
    ],
    [
      'breaks the contract',
      { credentialAdapter: { ...fakeAdapter(), vend: undefined } },
      /^vend must be a function$/,
    ],
    [
      'is not what its manifest says',
      { credentialAdapter: fakeAdapter({ deletable: false }) },
      /does not describe its code \(deletable\)/,
    ],
  ])('refuses a package that %s', async (_, module, problem) => {
    const { manifest } = shipped(fakeAdapter());
    const { loading } = load({ [PACKAGE]: { module, manifest } });
    expect((await problemsOf(loading)).join('\n')).toMatch(problem);
  });

  it('refuses a second adapter of a name, and runs the code of neither', async () => {
    const { loading, importPackage } = load({
      [PACKAGE]: shipped(fakeAdapter()),
      [OTHER]: shipped(fakeAdapter()),
    });
    expect(await problemsOf(loading)).toEqual([
      `its name fake-host is the name of ${PACKAGE}: two adapters cannot share one`,
    ]);
    expect(importPackage).not.toHaveBeenCalled();
  });

  it('refuses a manifest that is not JSON, and a package whose code throws', async () => {
    const packages = { [PACKAGE]: shipped(fakeAdapter()) };
    expect(
      await problemsOf(
        load(packages, { readManifest: async () => '{' }).loading
      )
    ).toEqual(['its qauth-plugin.json is not JSON']);
    expect(
      await problemsOf(
        load(packages, {
          importPackage: async () => {
            throw new Error('boom\n    at secret stack line');
          },
        }).loading
      )
    ).toEqual(['importing it failed: boom']);
  });

  it('refuses a package that is not installed, through the real reader', async () => {
    const loading = loadCredentialAdapters({
      packages: ['@qauth-labs/no-such-adapter-1716'],
      authorityTreeEnabled: true,
      pluginApiEnabled: true,
    });
    expect(await problemsOf(loading)).toEqual([
      'it is not installed: install it with the deployment, or remove it from AGENT_CREDENTIAL_ADAPTERS',
    ]);
  });
});
