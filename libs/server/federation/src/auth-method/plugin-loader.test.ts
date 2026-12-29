import {
  AUTH_METHOD_CONTRACT,
  authMethodPluginManifest,
  defineUpstreamOidcPreset,
} from '@qauth-labs/plugin-sdk';
import { assert, describe, expect, it, vi } from 'vitest';
import { z } from 'zod';

import { createSampleAuthMethod } from '../../testing/sample-auth-method.fixture';
import {
  type BuildUpstreamOidcPreset,
  type ImportAuthMethodPlugin,
  loadAuthMethodPlugins,
} from './plugin-loader';
import {
  AuthMethodPluginError,
  describeAuthMethodPlugins,
  type DescribeAuthMethodPluginsOptions,
} from './plugin-manifest';

/**
 * The plugin loader (#600): what of a described package's code fails the
 * boot. Packages are served by a fake importer, each with the manifest its
 * build would ship; the real `import()` is exercised for a package that is
 * not installed. Which packages count at all is `plugin-manifest.test.ts`'s.
 */

const FIRST_PARTY = '@qauth-labs/plugin-first';
const THIRD_PARTY = '@example/qauth-plugin-corp-sso';

/** A fake importer over named modules; a name it does not hold is "not installed". */
function importerOf(modules: Record<string, unknown>) {
  return vi.fn<ImportAuthMethodPlugin>(async (name) => {
    if (Object.hasOwn(modules, name)) return modules[name];
    const error = new Error(
      `Cannot find package '${name}' imported from /app/main.js`
    );
    (error as NodeJS.ErrnoException).code = 'ERR_MODULE_NOT_FOUND';
    throw error;
  });
}

const sample = (type: string, id = type) => ({
  ...createSampleAuthMethod({ type }),
  id,
});

/**
 * The plugins of `modules` as their manifests describe them, every package
 * counted. A module that breaks the contract has no manifest of its own: it
 * ships the one of a method that keeps it, `corp_sso`.
 */
async function describedOf(
  modules: Record<string, unknown>,
  options: Partial<DescribeAuthMethodPluginsOptions> = {}
) {
  const { described } = await describeAuthMethodPlugins({
    packages: Object.keys(modules),
    pluginApiEnabled: true,
    firstParty: [FIRST_PARTY],
    readManifest: async (name) => {
      const module = modules[name] as Record<string, unknown>;
      try {
        return JSON.stringify(
          authMethodPluginManifest(
            (module['default'] ?? module) as Record<string, unknown>
          )
        );
      } catch {
        return JSON.stringify(
          authMethodPluginManifest({ authMethod: sample('corp_sso') })
        );
      }
    },
    ...options,
  });
  return described;
}

/** Describe the packages of `modules` and load their code. */
async function loadModules(
  modules: Record<string, unknown>,
  buildUpstreamOidcPreset?: BuildUpstreamOidcPreset
) {
  return loadAuthMethodPlugins({
    described: await describedOf(modules),
    importPackage: importerOf(modules),
    ...(buildUpstreamOidcPreset === undefined
      ? {}
      : { buildUpstreamOidcPreset }),
  });
}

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

describe('loadAuthMethodPlugins (#600)', () => {
  it('loads nothing when no plugin is described', async () => {
    const importPackage = importerOf({});
    expect(
      await loadAuthMethodPlugins({ described: [], importPackage })
    ).toEqual([]);
    expect(importPackage).not.toHaveBeenCalled();
  });

  it('loads each described package, in order', async () => {
    const installed = await loadModules({
      [FIRST_PARTY]: { authMethod: sample('first_sso') },
      [THIRD_PARTY]: { authMethod: sample('corp_sso') },
    });
    expect(
      installed.map(({ package: name, firstParty, id, type, secretPaths }) => ({
        name,
        firstParty,
        id,
        type,
        secretPaths,
      }))
    ).toEqual([
      {
        name: FIRST_PARTY,
        firstParty: true,
        id: 'first_sso',
        type: 'first_sso',
        secretPaths: ['clientSecret'],
      },
      {
        name: THIRD_PARTY,
        firstParty: false,
        id: 'corp_sso',
        type: 'corp_sso',
        secretPaths: ['clientSecret'],
      },
    ]);
  });

  it('keeps a frozen snapshot of the method, not the object the package exported', async () => {
    const exported = sample('corp_sso');
    const [plugin] = await loadModules({
      [THIRD_PARTY]: { authMethod: exported },
    });
    assert.isDefined(plugin);
    expect(plugin.method).not.toBe(exported);
    expect(Object.isFrozen(plugin.method)).toBe(true);
    (exported as { type: string }).type = 'wallet';
    expect(plugin.method.type).toBe('corp_sso');
  });

  it('reads the method of a CommonJS package under default', async () => {
    const installed = await loadModules({
      [THIRD_PARTY]: { default: { authMethod: sample('corp_sso') } },
    });
    expect(installed.map((plugin) => plugin.type)).toEqual(['corp_sso']);
  });

  // Acceptance criterion (unit half): a wrong contract version fails the boot.
  it('refuses code written against another contract version, before any other check', async () => {
    const error = await refusal(
      loadModules({
        // It breaks other rules too: the version is what it is told.
        [THIRD_PARTY]: {
          authMethod: {
            ...sample('corp_sso'),
            contract: 'qauth-auth-method/0',
            routes: [],
          },
        },
      })
    );
    expect(error.packageName).toBe(THIRD_PARTY);
    expect(error.problems).toEqual([
      `it is written against the contract qauth-auth-method/0, and this server implements ${AUTH_METHOD_CONTRACT}: install a version of the plugin built for ${AUTH_METHOD_CONTRACT}`,
    ]);
  });

  it.each<[string, unknown, RegExp]>([
    [
      'exports no authMethod',
      { createAuthMethod: () => undefined },
      /it exports no authMethod/,
    ],
    [
      'exports a value that is not an object',
      { authMethod: 'corp_sso' },
      /it exports no authMethod/,
    ],
    [
      'declares no contract',
      { authMethod: { ...sample('corp_sso'), contract: undefined } },
      /names no contract version/,
    ],
    [
      'breaks the contract',
      { authMethod: { ...sample('corp_sso'), type: 'Corp SSO' } },
      /type must match/,
    ],
    [
      'takes a reserved type',
      { authMethod: { ...sample('password'), type: 'password' } },
      /type password is reserved/,
    ],
    [
      'marks a secret it cannot keep write-only',
      {
        authMethod: {
          ...sample('corp_sso'),
          configSchema: z.object({
            keys: z.array(z.string().meta({ writeOnly: true })),
          }),
        },
      },
      /cannot be kept write-only/,
    ],
  ])('refuses a package that %s', async (_case, module, problem) => {
    const error = await refusal(loadModules({ [THIRD_PARTY]: module }));
    expect(error.problems.join('\n')).toMatch(problem);
    expect(error.message).toContain(THIRD_PARTY);
  });

  it('refuses a package that is not installed, naming it', async () => {
    const described = await describedOf({
      [THIRD_PARTY]: { authMethod: sample('corp_sso') },
    });
    const error = await refusal(
      loadAuthMethodPlugins({ described, importPackage: importerOf({}) })
    );
    expect(error.problems).toEqual([
      'it is not installed: install it with the deployment, or remove it from AUTH_METHOD_PLUGINS',
    ]);
  });

  it('refuses a package that is not installed through the real import()', async () => {
    const described = await describedOf({
      '@qauth-labs/no-such-plugin-600': { authMethod: sample('corp_sso') },
    });
    const error = await refusal(loadAuthMethodPlugins({ described }));
    expect(error.packageName).toBe('@qauth-labs/no-such-plugin-600');
    expect(error.problems[0]).toMatch(/^it is not installed/);
  });

  it('refuses a package whose own code throws as it is imported, with its first line only', async () => {
    const described = await describedOf({
      [THIRD_PARTY]: { authMethod: sample('corp_sso') },
    });
    const error = await refusal(
      loadAuthMethodPlugins({
        described,
        importPackage: async () => {
          throw new Error('boom at import\n    at secret stack line');
        },
      })
    );
    expect(error.problems).toEqual(['importing it failed: boom at import']);
  });

  // The admin side reads the manifest and sign-in runs the code (#950): two
  // that disagree would configure one plugin and run another.
  it('refuses code its manifest does not describe, naming the members', async () => {
    const described = await describedOf({
      [THIRD_PARTY]: { authMethod: sample('corp_sso') },
    });
    const load = (authMethod: unknown) =>
      refusal(
        loadAuthMethodPlugins({
          described,
          importPackage: importerOf({ [THIRD_PARTY]: { authMethod } }),
        })
      );
    const drift = (members: string) => [
      `its qauth-plugin.json does not describe its code (${members}): the admin API reads the manifest and sign-in runs the code, so build the package again and ship the manifest its build writes`,
    ];
    expect((await load(sample('corp_sso', 'other'))).problems).toEqual(
      drift('id')
    );
    expect((await load(sample('other_sso', 'corp_sso'))).problems).toEqual(
      drift('type')
    );
    expect(
      (
        await load({
          ...sample('corp_sso'),
          secretDestinationMembers: ['issuer'],
        })
      ).problems
    ).toEqual(drift('secretDestinationMembers'));
    // A secret the manifest does not mark would be sent, and shown, as a
    // plain member.
    expect(
      (
        await load({
          ...sample('corp_sso'),
          configSchema: z.object({
            clientSecret: z.string().meta({ writeOnly: true }),
            signingSecret: z.string().meta({ writeOnly: true }),
          }),
        })
      ).problems
    ).toEqual(drift('secretPaths'));
  });
});

describe('loadAuthMethodPlugins: a package that exports an upstream OpenID Connect preset (#671)', () => {
  const configSchema = z.strictObject({
    clientId: z.string().min(1),
    clientSecret: z.string().min(1).meta({ writeOnly: true }),
  });
  const preset = defineUpstreamOidcPreset({
    id: 'corp-idp',
    type: 'corp_idp',
    display: { name: 'Corp IdP' },
    origins: ['https://idp.example.com'],
    configSchema,
    upstreamConfig: (config) => ({
      issuer: 'https://idp.example.com',
      clientId: config.clientId,
      clientAuthentication: {
        method: 'client_secret_basic',
        clientSecret: config.clientSecret,
      },
    }),
    responseMembers: { profile: (value) => value },
  });

  /** Stands in for the server's client: a sample method under the preset's id and type. */
  const builder = () =>
    vi.fn<BuildUpstreamOidcPreset>((given) => ({
      ...sample(given.type, given.id),
      display: given.display,
    }));

  const load = (module: unknown, build?: BuildUpstreamOidcPreset) =>
    loadModules({ [THIRD_PARTY]: module }, build);

  it("builds the method with the server's builder and records how it was built", async () => {
    const build = builder();
    const [plugin] = await load({ upstreamOidcPreset: preset }, build);
    assert.isDefined(plugin);
    expect(build).toHaveBeenCalledTimes(1);
    expect(build).toHaveBeenCalledWith(preset);
    expect(plugin).toMatchObject({
      package: THIRD_PARTY,
      id: 'corp-idp',
      type: 'corp_idp',
      kind: 'upstream-oidc-preset',
      responseMembers: ['profile'],
      secretPaths: ['clientSecret'],
    });
    expect(Object.isFrozen(plugin.method)).toBe(true);

    // A package that builds its own method is the other kind, with no members.
    const [plain] = await load({ authMethod: sample('corp_sso') }, build);
    expect(plain).toMatchObject({ kind: 'auth-method', responseMembers: [] });
  });

  it('reads a CommonJS preset package under default too', async () => {
    const installed = await load(
      { default: { upstreamOidcPreset: preset } },
      builder()
    );
    expect(installed.map((plugin) => plugin.kind)).toEqual([
      'upstream-oidc-preset',
    ]);
  });

  // The signer signs for the client the manifest names (#1073).
  it('refuses a preset whose manifest names other client assertions than its code', async () => {
    const described = await describedOf({
      [THIRD_PARTY]: { upstreamOidcPreset: preset },
    });
    const error = await refusal(
      loadAuthMethodPlugins({
        described,
        importPackage: importerOf({
          [THIRD_PARTY]: {
            upstreamOidcPreset: {
              ...preset,
              clientAssertions: [
                { clientIdMember: 'clientId', algorithm: 'RS256' },
              ],
            },
          },
        }),
        buildUpstreamOidcPreset: builder(),
      })
    );
    expect(error.problems[0]).toContain(
      'does not describe its code (clientAssertions)'
    );
  });

  it('refuses a package that exports both an authMethod and a preset', async () => {
    const error = await refusal(
      load(
        { authMethod: sample('corp_sso'), upstreamOidcPreset: preset },
        builder()
      )
    );
    expect(error.problems).toEqual([
      'it exports both authMethod and upstreamOidcPreset: a plugin package exports one of them',
    ]);
  });

  it('refuses a preset when the server builds none', async () => {
    const error = await refusal(load({ upstreamOidcPreset: preset }));
    expect(error.problems).toEqual([
      'it exports an upstreamOidcPreset, and this server builds no upstream OpenID Connect preset',
    ]);
  });

  it('refuses a preset that fails its checks before it is built, naming each problem', async () => {
    const build = builder();
    const error = await refusal(
      load(
        {
          upstreamOidcPreset: {
            ...preset,
            type: 'oidc_corp',
            origins: ['http://idp.example.com'],
          },
        },
        build
      )
    );
    expect(error.problems).toEqual([
      "type oidc_corp is in the generic upstream OpenID Connect client's namespace (oidc_<alias>), which no preset may take",
      'origins[0] must be a bare https origin, such as https://idp.example.com',
    ]);
    expect(build).not.toHaveBeenCalled();

    const versioned = await refusal(
      load(
        { upstreamOidcPreset: { ...preset, contract: 'qauth-auth-method/0' } },
        build
      )
    );
    expect(versioned.problems).toEqual([
      `it is written against the contract qauth-auth-method/0, and this server implements ${AUTH_METHOD_CONTRACT}: install a version of the plugin built for ${AUTH_METHOD_CONTRACT}`,
    ]);
    expect(
      (await refusal(load({ upstreamOidcPreset: 'corp' }, build))).problems
    ).toEqual([expect.stringContaining('it exports no authMethod')]);
  });

  it("refuses a preset the builder cannot build, with each of the builder's reasons", async () => {
    const error = await refusal(
      load({ upstreamOidcPreset: preset }, () => {
        throw new TypeError(
          'The preset cannot be built:\n- one problem\n- another'
        );
      })
    );
    expect(error.problems).toEqual([
      'its upstreamOidcPreset cannot be built: one problem',
      'its upstreamOidcPreset cannot be built: another',
    ]);
  });

  it('holds the built method to the whole contract, as a package-built one', async () => {
    const error = await refusal(
      load({ upstreamOidcPreset: preset }, () => ({
        ...sample('corp_idp'),
        type: 'Corp IdP',
      }))
    );
    expect(error.problems.join('\n')).toMatch(/type must match/);
    const notAMethod = await refusal(
      load(
        { upstreamOidcPreset: preset },
        () => 'corp' as unknown as ReturnType<BuildUpstreamOidcPreset>
      )
    );
    expect(notAMethod.problems.join('\n')).toMatch(/not an object/);
  });
});
