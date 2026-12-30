import { randomBytes } from 'node:crypto';
import { mkdir, rm, writeFile } from 'node:fs/promises';
import { join, resolve } from 'node:path';

import {
  AUTH_METHOD_CONTRACT,
  AUTH_METHOD_PLUGIN_MANIFEST_FILE,
  authMethodPluginManifest,
  UPSTREAM_OIDC_METHOD_ID,
} from '@qauth-labs/plugin-sdk';
import { afterEach, assert, describe, expect, it, vi } from 'vitest';

import { createSampleAuthMethod } from '../../testing/sample-auth-method.fixture';
import {
  AuthMethodPluginError,
  describeAuthMethodPlugins,
  type DescribeAuthMethodPluginsOptions,
  MAX_AUTH_METHOD_PLUGIN_MANIFEST_BYTES,
  type ReadAuthMethodPluginManifest,
  skippedAuthMethodPluginMessage,
} from './plugin-manifest';

/**
 * The plugins as their manifests describe them (#950): which listed packages
 * count, and what of a manifest fails the boot. Most manifests are served by
 * a fake reader; the real one reads packages written into `node_modules`.
 */

const FIRST_PARTY = '@qauth-labs/plugin-first';
const THIRD_PARTY = '@example/qauth-plugin-corp-sso';

/** The manifest of a sample method under `type` and `id`. */
const manifestOf = (type: string, id = type) =>
  authMethodPluginManifest({
    authMethod: { ...createSampleAuthMethod({ type }), id },
  });

/** A fake reader over manifests by package name; a name it does not hold is "not installed". */
function readerOf(manifests: Record<string, unknown>) {
  return vi.fn<ReadAuthMethodPluginManifest>(async (name) => {
    if (Object.hasOwn(manifests, name)) return JSON.stringify(manifests[name]);
    const error = new Error(
      `Cannot find package '${name}' imported from /app/main.js`
    );
    (error as NodeJS.ErrnoException).code = 'ERR_MODULE_NOT_FOUND';
    throw error;
  });
}

const describeThird = (
  manifest: unknown,
  options: Partial<DescribeAuthMethodPluginsOptions> = {}
) =>
  describeAuthMethodPlugins({
    packages: [THIRD_PARTY],
    pluginApiEnabled: true,
    firstParty: [],
    readManifest: readerOf({ [THIRD_PARTY]: manifest }),
    ...options,
  });

async function refusal(
  promise: Promise<unknown>
): Promise<AuthMethodPluginError> {
  const error = await promise.then(
    () => undefined,
    (reason: unknown) => reason
  );
  if (!(error instanceof AuthMethodPluginError)) {
    throw new Error(`expected an AuthMethodPluginError, got ${String(error)}`);
  }
  return error;
}

describe('describeAuthMethodPlugins (#950)', () => {
  it('describes nothing when no package is listed', async () => {
    const readManifest = readerOf({});
    expect(
      await describeAuthMethodPlugins({
        packages: [],
        pluginApiEnabled: false,
        firstParty: [FIRST_PARTY],
        readManifest,
      })
    ).toEqual({ described: [], skipped: [] });
    expect(readManifest).not.toHaveBeenCalled();
  });

  // Acceptance criterion of #600: with the switch off, a third-party plugin
  // does not load, and the boot can say why.
  it('reads nothing of a third-party package while the plugin API is off', async () => {
    const readManifest = readerOf({ [THIRD_PARTY]: manifestOf('corp_sso') });
    const plugins = await describeThird(undefined, {
      pluginApiEnabled: false,
      readManifest,
    });
    expect(plugins).toEqual({
      described: [],
      skipped: [{ package: THIRD_PARTY, reason: 'plugin-api-off' }],
    });
    expect(readManifest).not.toHaveBeenCalled();
    const [skipped] = plugins.skipped;
    assert.isDefined(skipped);
    expect(skippedAuthMethodPluginMessage(skipped)).toBe(
      `The AuthMethod plugin ${THIRD_PARTY} is not loaded: it is not a first-party plugin, and the experimental plugin API is off. Set PLUGIN_API_ENABLED=true to load it, or remove it from AUTH_METHOD_PLUGINS`
    );
  });

  it('reads the switch as on only when it is exactly true', async () => {
    const { described } = await describeThird(manifestOf('corp_sso'), {
      pluginApiEnabled: 'true' as unknown as boolean,
    });
    expect(described).toEqual([]);
  });

  // Acceptance criterion of #600: first-party plugins load with the switch off.
  it('counts a first-party package with the switch off, and a third-party one with it on', async () => {
    const plugins = (pluginApiEnabled: boolean) =>
      describeAuthMethodPlugins({
        packages: [FIRST_PARTY, THIRD_PARTY],
        pluginApiEnabled,
        firstParty: [FIRST_PARTY],
        readManifest: readerOf({
          [FIRST_PARTY]: manifestOf('first_sso'),
          [THIRD_PARTY]: manifestOf('corp_sso'),
        }),
      });
    const off = await plugins(false);
    expect(
      off.described.map((plugin) => [plugin.package, plugin.firstParty])
    ).toEqual([[FIRST_PARTY, true]]);
    expect(off.skipped.map((skipped) => skipped.package)).toEqual([
      THIRD_PARTY,
    ]);
    const on = await plugins(true);
    expect(
      on.described.map((plugin) => [plugin.package, plugin.firstParty])
    ).toEqual([
      [FIRST_PARTY, true],
      [THIRD_PARTY, false],
    ]);
    expect(on.skipped).toEqual([]);
  });

  it('answers what the manifest says, frozen, with the package', async () => {
    const { format: _format, ...manifest } = manifestOf('corp_sso', 'corp-sso');
    const [plugin] = (await describeThird(manifestOf('corp_sso', 'corp-sso')))
      .described;
    assert.isDefined(plugin);
    expect(plugin).toEqual({
      package: THIRD_PARTY,
      firstParty: false,
      ...manifest,
    });
    expect(plugin.secretPaths).toEqual(['clientSecret']);
    expect(Object.isFrozen(plugin)).toBe(true);
    expect(Object.isFrozen(plugin.configSchema)).toBe(true);
    expect(Object.isFrozen(plugin.configSchema['properties'])).toBe(true);
  });

  it('refuses a manifest written against another contract version, before any other check', async () => {
    const error = await refusal(
      describeThird({
        ...manifestOf('corp_sso'),
        contract: 'qauth-auth-method/0',
        type: 'Bad',
      })
    );
    expect(error.packageName).toBe(THIRD_PARTY);
    expect(error.problems).toEqual([
      `it is written against the contract qauth-auth-method/0, and this server implements ${AUTH_METHOD_CONTRACT}: install a version of the plugin built for ${AUTH_METHOD_CONTRACT}`,
    ]);
    for (const manifest of [
      { ...manifestOf('corp_sso'), contract: undefined },
      [],
      null,
      'x',
    ]) {
      expect((await refusal(describeThird(manifest))).problems).toEqual([
        `its qauth-plugin.json names no contract version: it must declare contract ${AUTH_METHOD_CONTRACT}`,
      ]);
    }
  });

  it('refuses a manifest that breaks its format, naming each problem', async () => {
    const error = await refusal(
      describeThird({
        ...manifestOf('corp_sso'),
        secretPaths: 'clientSecret',
        type: 'Bad',
      })
    );
    expect(error.problems.length).toBeGreaterThanOrEqual(2);
    for (const problem of error.problems) {
      expect(problem).toMatch(/^its qauth-plugin\.json is refused: /);
    }
    const format = await refusal(
      describeThird({
        ...manifestOf('corp_sso'),
        format: 'qauth-plugin-manifest/0',
      })
    );
    expect(format.problems.join('\n')).toContain('format');
    const reserved = await refusal(
      describeThird({ ...manifestOf('corp_sso'), type: 'password' })
    );
    expect(reserved.problems.join('\n')).toMatch(/type password is reserved/);
  });

  it('refuses a manifest that is not JSON, or that cannot be read', async () => {
    const notJson = await refusal(
      describeThird(undefined, { readManifest: async () => '{ "format": ' })
    );
    expect(notJson.problems).toEqual(['its qauth-plugin.json is not JSON']);
    const unreadable = await refusal(
      describeThird(undefined, {
        readManifest: async () => {
          throw new Error('EACCES: permission denied\n  more');
        },
      })
    );
    expect(unreadable.problems).toEqual([
      'its qauth-plugin.json cannot be read: EACCES: permission denied',
    ]);
  });

  it('refuses a package listed twice', async () => {
    const error = await refusal(
      describeThird(manifestOf('corp_sso'), {
        packages: [THIRD_PARTY, THIRD_PARTY],
      })
    );
    expect(error.problems).toEqual(['AUTH_METHOD_PLUGINS lists it twice']);
  });

  // Fail boot on a duplicate id.
  it('refuses two plugins with the same id, or the same type', async () => {
    const both = (first: unknown, third: unknown) =>
      refusal(
        describeAuthMethodPlugins({
          packages: [FIRST_PARTY, THIRD_PARTY],
          pluginApiEnabled: true,
          firstParty: [FIRST_PARTY],
          readManifest: readerOf({
            [FIRST_PARTY]: first,
            [THIRD_PARTY]: third,
          }),
        })
      );
    const sameId = await both(
      manifestOf('first_sso', 'corp'),
      manifestOf('corp_sso', 'corp')
    );
    expect(sameId.packageName).toBe(THIRD_PARTY);
    expect(sameId.problems).toEqual([
      `its id corp is the id of ${FIRST_PARTY}: two plugins cannot share an id`,
    ]);
    const sameType = await both(
      manifestOf('corp_sso', 'first'),
      manifestOf('corp_sso', 'second')
    );
    expect(sameType.problems).toEqual([
      `its type corp_sso is the type of ${FIRST_PARTY}: two plugins cannot share a type`,
    ]);
  });

  it("refuses the generic upstream OIDC client's id, and a type in its namespace", async () => {
    const problems = async (type: string, id: string) =>
      (await refusal(describeThird({ ...manifestOf('corp_sso'), type, id })))
        .problems;
    expect(await problems('corp_sso', UPSTREAM_OIDC_METHOD_ID)).toEqual([
      "its id oidc is the generic upstream OpenID Connect client's, which no plugin may take",
    ]);
    // The aliases' namespace, and the rest of the prefix the rank reads as
    // the generic client's (#671), which no alias makes.
    for (const type of [
      'oidc_corp',
      'oidc_0',
      `oidc_${'a'.repeat(58)}`,
      'oidc_',
      'oidc__corp',
    ]) {
      expect(await problems(type, 'corp')).toEqual([
        `its type ${type} is in the generic upstream OpenID Connect client's namespace (oidc_<alias>), which no plugin may take`,
      ]);
    }
    // A first-party package is held to it too.
    const firstParty = await refusal(
      describeThird(
        { ...manifestOf('corp_sso'), type: 'oidc_corp', id: 'oidc' },
        { pluginApiEnabled: false, firstParty: [THIRD_PARTY] }
      )
    );
    expect(firstParty.problems).toHaveLength(2);
    // A type outside the namespace, such as `oidcx` or `corp_oidc`, counts.
    for (const type of ['oidcx', 'corp_oidc']) {
      const { described } = await describeThird(manifestOf(type, 'corp'));
      expect(described.map((plugin) => plugin.type)).toEqual([type]);
    }
  });
});

describe('describeAuthMethodPlugins: an installed package (#950)', () => {
  const written: string[] = [];

  afterEach(async () => {
    await Promise.all(
      written
        .splice(0)
        .map((directory) => rm(directory, { recursive: true, force: true }))
    );
  });

  /** Write a package whose code throws as it is imported, with `manifest` as its file. */
  async function install(manifest: string | undefined): Promise<string> {
    const name = `qauth-plugin-manifest-fixture-${randomBytes(6).toString('hex')}`;
    const directory = resolve(__dirname, '../../node_modules', name);
    written.push(directory);
    await mkdir(join(directory, 'dist'), { recursive: true });
    await writeFile(
      join(directory, 'package.json'),
      JSON.stringify({
        name,
        version: '0.1.0',
        type: 'module',
        // As a published plugin's: the manifest is no export of the package.
        exports: { '.': { import: './dist/index.js' } },
      })
    );
    await writeFile(
      join(directory, 'dist', 'index.js'),
      "throw new Error('plugin code ran');\n"
    );
    if (manifest !== undefined) {
      await writeFile(
        join(directory, AUTH_METHOD_PLUGIN_MANIFEST_FILE),
        manifest
      );
    }
    return name;
  }

  const describeInstalled = (name: string) =>
    describeAuthMethodPlugins({
      packages: [name],
      pluginApiEnabled: true,
      firstParty: [],
    });

  it('reads the manifest beside its package.json, and runs none of its code', async () => {
    const name = await install(
      JSON.stringify(manifestOf('corp_sso', 'corp-sso'))
    );
    const { described } = await describeInstalled(name);
    expect(described).toMatchObject([
      { package: name, id: 'corp-sso', type: 'corp_sso' },
    ]);
    await expect(import(/* @vite-ignore */ name)).rejects.toThrow(
      'plugin code ran'
    );
  });

  it('refuses a package that ships no manifest, saying what to install', async () => {
    const error = await refusal(describeInstalled(await install(undefined)));
    expect(error.problems).toEqual([
      `it ships no qauth-plugin.json, the manifest the server reads in place of its code: install a version of the plugin built for ${AUTH_METHOD_CONTRACT}`,
    ]);
  });

  it('refuses a manifest larger than the bound, unread', async () => {
    const error = await refusal(
      describeInstalled(
        await install(' '.repeat(MAX_AUTH_METHOD_PLUGIN_MANIFEST_BYTES + 1))
      )
    );
    expect(error.problems).toEqual([
      `its qauth-plugin.json is larger than ${MAX_AUTH_METHOD_PLUGIN_MANIFEST_BYTES} bytes`,
    ]);
  });

  it('refuses a package that is not installed', async () => {
    const error = await refusal(
      describeInstalled('@qauth-labs/no-such-plugin-950')
    );
    expect(error.packageName).toBe('@qauth-labs/no-such-plugin-950');
    expect(error.problems).toEqual([
      'it is not installed: install it with the deployment, or remove it from AUTH_METHOD_PLUGINS',
    ]);
  });
});
