import { randomUUID } from 'node:crypto';

import type { RealmAuthMethodPluginState } from '@qauth-labs/fastify-plugin-db';
import {
  EXAMPLE_TENANT_PRESET_ID,
  EXAMPLE_TENANT_PRESET_PACKAGE,
  exampleTenantIssuer,
  exampleTenantPresetPackage,
} from '@qauth-labs/fastify-plugin-federation/src/testing/upstream-oidc-fixtures';
import { createTestSigner } from '@qauth-labs/fastify-plugin-signer/src/testing/memory-signer';
import { defined } from '@qauth-labs/shared-testing/defined';
import Fastify, { type FastifyInstance, type FastifyRequest } from 'fastify';
import {
  serializerCompiler,
  validatorCompiler,
} from 'fastify-type-provider-zod';
import {
  afterAll,
  afterEach,
  beforeAll,
  beforeEach,
  describe,
  expect,
  it,
} from 'vitest';

import { fixturePluginPackages } from '../../../testing/auth-method-plugins';
import {
  INSTALLED_PLUGIN_ID,
  INSTALLED_PLUGIN_TYPE,
  type InstalledFixturePlugin,
  installFixturePluginPackage,
} from '../../../testing/installed-auth-method-plugin';
import {
  SIGNED_SECRET_PRESET_ID,
  SIGNED_SECRET_PRESET_PACKAGE,
  SIGNED_SECRET_PRESET_TYPE,
  signedSecretPresetPackage,
} from '../../../testing/signed-secret-preset';
import {
  type AdminOperation,
  OPERATION_REGISTRY,
} from '../../helpers/admin-operations';
import {
  type AuthMethodPluginDescriptions,
  authMethodPluginSecretCipher,
  type AuthMethodPluginTestSupport,
  loadDeploymentAuthMethodPlugins,
} from '../../helpers/auth-method-plugins';
import type { AdminOperationRoute } from '../pipeline';
import { sealValue } from '../secrets/sealed-values';
import { PLUGIN_OPERATION_IDS } from './operations';
import { pluginRoutes, pluginSealScope, pluginSecretMember } from './routes';

/**
 * CONFIGURING A PLUGIN FROM ITS MANIFEST (#950): the configure and the enable
 * of the admin API through their own handlers, in a process that loads no
 * plugin code. One plugin is a package on disk whose code throws as it is
 * imported, so a test that passes never ran it. The signer is a real
 * in-memory one; the admin pipeline, with its token, approval and audit
 * stages, and the realm's stored row are stood in for. The routes behind the
 * pipeline run against real containers in
 * `auth-method-plugins-admin.integration.test.ts`.
 */

const SIGNER = createTestSigner();
const REALM = randomUUID();
const SECRET = 'installed-client-secret-never-shown';
const CONFIG = { issuer: 'https://idp.example', clientId: 'qauth' };
const UPDATE = OPERATION_REGISTRY.get(
  PLUGIN_OPERATION_IDS.update
) as AdminOperation;

/** The manifests of `packages`, as an admin process reads them. */
async function describedBy(
  packages: readonly string[],
  testSupport?: AuthMethodPluginTestSupport
): Promise<AuthMethodPluginDescriptions> {
  const { descriptions, runtime } = await loadDeploymentAuthMethodPlugins(
    { info: () => undefined, warn: () => undefined },
    { packages, pluginApiEnabled: true, nodeEnv: 'test', loadCode: false },
    testSupport
  );
  expect(runtime.installed).toEqual([]);
  return descriptions;
}

describe('a configure checked against the manifest (#950)', () => {
  let throwing: InstalledFixturePlugin;
  let app: FastifyInstance | undefined;
  /** Each state the handlers stored, in order. */
  let saved: RealmAuthMethodPluginState[] = [];

  beforeAll(async () => {
    await SIGNER.addRealm({ issuer: 'https://alpha.example.com', id: REALM });
    throwing = await installFixturePluginPackage({ throwsOnImport: true });
  });

  afterAll(async () => {
    await throwing.remove();
  });

  beforeEach(() => {
    saved = [];
  });

  afterEach(async () => {
    await app?.close();
    app = undefined;
  });

  /**
   * The plugin routes over `plugins`, and a realm that never configured one,
   * or whose stored row is `stored`, at version 1.
   */
  async function boot(
    plugins: AuthMethodPluginDescriptions,
    stored?: Record<string, unknown>
  ): Promise<void> {
    const instance = Fastify({ logger: false });
    app = instance;
    instance.setValidatorCompiler(validatorCompiler);
    instance.setSerializerCompiler(serializerCompiler);
    instance.decorate('signer', SIGNER.signer);
    instance.decorate('authMethodPluginDescriptions', plugins);
    instance.decorate('adminApi', {
      registry: OPERATION_REGISTRY,
      routeOf: () =>
        ({
          method: 'POST',
          url: '/admin/v1-rc.0/realms/:realmId/plugins/:plugin/config',
          sealScope: (params) => pluginSealScope(plugins, params),
        }) satisfies AdminOperationRoute,
    });
    let row: Record<string, unknown> | undefined =
      stored === undefined
        ? undefined
        : { realmId: REALM, ...stored, version: 1 };
    const versionBefore = stored === undefined ? 0 : 1;
    instance.decorate('repositories', {
      realmAuthMethodPlugins: {
        find: async () => row,
        save: async (
          realmId: string,
          pluginId: string,
          state: RealmAuthMethodPluginState
        ) => {
          saved.push(state);
          const { binding, assertionClient: _client, ...stored } = state;
          row = {
            realmId,
            pluginId,
            ...stored,
            pluginPackage: binding?.package ?? null,
            pluginType: binding?.type ?? null,
            version: versionBefore + saved.length,
          };
          return row;
        },
      },
    } as never);
    instance.decorateRequest('adminPipeline', null);
    instance.addHook('onRequest', async (request) => {
      request.adminPipeline = {
        authority: { targetRealm: { id: REALM } },
        transaction: {},
      } as unknown as typeof request.adminPipeline;
      Object.assign(request, {
        adminOperation: { operationId: request.routeOptions.config.operation },
      });
    });
    await instance.register(pluginRoutes);
    await instance.ready();
  }

  function post(
    plugin: string,
    action: 'config' | 'enable',
    payload: Record<string, unknown>
  ) {
    if (app === undefined) throw new Error('not booted');
    return app.inject({
      method: 'POST',
      url: `/admin/v1-rc.0/realms/${REALM}/plugins/${plugin}/${action}`,
      headers: { 'if-match': `"${String(payload['version'])}"` },
      payload,
    });
  }

  /** `value` sealed for the secret member `path` of `plugin`, as `secrets.seal` seals it. */
  async function sealed(
    plugins: AuthMethodPluginDescriptions,
    plugin: string,
    path: string,
    value: string
  ) {
    const params = { realmId: REALM, plugin };
    const scope = pluginSealScope(plugins, params) ?? null;
    return {
      sealed: await sealValue(
        { signer: SIGNER.signer },
        REALM,
        UPDATE,
        pluginSecretMember(path),
        { params, scope },
        value
      ),
    };
  }

  // Acceptance criterion: a configure with a bad config is still refused.
  it.each([
    [
      'a member of another format',
      { ...CONFIG, issuer: 'not a url' },
      SECRET,
      'issuer: invalid_format',
    ],
    [
      'a missing member',
      { issuer: CONFIG.issuer },
      SECRET,
      'clientId: invalid_type',
    ],
    [
      'a member that is too long',
      { ...CONFIG, clientId: 'x'.repeat(65) },
      SECRET,
      'clientId: too_big',
    ],
    [
      'a secret that is too long',
      CONFIG,
      's'.repeat(257),
      'clientSecret: too_big',
    ],
    // #1840: the plugin's schema is a plain object, which ignores the member.
    [
      'a secret under a name the schema does not have',
      { ...CONFIG, clientSecert: SECRET },
      SECRET,
      '(root): unrecognized_keys',
    ],
  ])(
    'refuses %s, naming it and no value',
    async (_case, config, secret, issue) => {
      const plugins = await describedBy([throwing.packageName]);
      await boot(plugins);
      const response = await post(INSTALLED_PLUGIN_ID, 'config', {
        version: 0,
        config,
        secrets: {
          clientSecret: await sealed(
            plugins,
            INSTALLED_PLUGIN_ID,
            'clientSecret',
            secret
          ),
        },
      });
      expect(response.statusCode, response.body).toBe(400);
      expect(response.json<{ message: string }>().message).toBe(
        `The configuration does not pass the plugin's config schema (${issue})`
      );
      expect(response.body).not.toContain(secret);
      expect(saved).toEqual([]);
    }
  );

  it('refuses a config without the secret the schema requires', async () => {
    await boot(await describedBy([throwing.packageName]));
    const response = await post(INSTALLED_PLUGIN_ID, 'config', {
      version: 0,
      config: CONFIG,
    });
    expect(response.statusCode).toBe(400);
    expect(response.body).toContain('clientSecret: invalid_type');
    expect(saved).toEqual([]);
  });

  it('stores a good config with its secret sealed, and enables it', async () => {
    const plugins = await describedBy([throwing.packageName]);
    await boot(plugins);
    const configured = await post(INSTALLED_PLUGIN_ID, 'config', {
      version: 0,
      config: CONFIG,
      secrets: {
        clientSecret: await sealed(
          plugins,
          INSTALLED_PLUGIN_ID,
          'clientSecret',
          SECRET
        ),
      },
    });
    expect(configured.statusCode, configured.body).toBe(200);
    expect(configured.json()).toMatchObject({
      name: INSTALLED_PLUGIN_ID,
      displayName: 'Installed fixture provider',
      enabled: false,
      config: CONFIG,
      secrets: [{ path: 'clientSecret', set: true }],
      version: 1,
    });
    const enabled = await post(INSTALLED_PLUGIN_ID, 'enable', { version: 1 });
    expect(enabled.statusCode, enabled.body).toBe(200);
    expect(enabled.json()).toMatchObject({ enabled: true, version: 2 });

    const binding = {
      package: throwing.packageName,
      type: INSTALLED_PLUGIN_TYPE,
    };
    expect(saved).toEqual([
      expect.objectContaining({
        enabled: false,
        config: CONFIG,
        binding,
        assertionClient: null,
      }),
      expect.objectContaining({
        enabled: true,
        config: CONFIG,
        binding,
        assertionClient: null,
      }),
    ]);
    expect(
      JSON.stringify([configured.json(), enabled.json(), saved])
    ).not.toContain(SECRET);
    // What sign-in opens on the web role: the same secret, under the plugin's context.
    await expect(
      authMethodPluginSecretCipher({ signer: SIGNER.signer }).open(
        REALM,
        { id: INSTALLED_PLUGIN_ID, ...binding },
        'clientSecret',
        defined(defined(saved[1]).secrets['clientSecret'])
      )
    ).resolves.toBe(SECRET);
  });

  // #1840: an approval keeps and shows the members it is filed with.
  it('refuses a member the schema does not name before an approval is filed', async () => {
    const plugins = await describedBy([throwing.packageName]);
    await boot(plugins);
    const load = (config: unknown) =>
      Promise.resolve(
        defined(UPDATE.loadState)(
          {
            server: app,
            adminPipeline: { authority: { targetRealm: { id: REALM } } },
          } as unknown as FastifyRequest,
          {
            method: 'POST',
            params: { plugin: INSTALLED_PLUGIN_ID },
            query: {},
            body: { version: 0, config },
          }
        )
      );
    // The secret the config lacks travels apart: no word of it here.
    await expect(load(CONFIG)).resolves.toMatchObject({ version: 0 });
    const refused = await load({ ...CONFIG, clientSecert: SECRET }).catch(
      (error: unknown) => error
    );
    expect(refused).toMatchObject({ statusCode: 400 });
    expect(String(refused)).toContain('((root): unrecognized_keys)');
    expect(String(refused)).not.toContain(SECRET);
    expect(String(refused)).not.toContain('clientSecert');
    // A config whose members are all named, and too long to show whole, is
    // still the display's to refuse.
    await expect(
      load({ ...CONFIG, issuer: `${CONFIG.issuer}/${'é'.repeat(5_000)}` })
    ).rejects.toMatchObject({ statusCode: 422 });
  });

  // #1840: what an earlier release stored is checked when it is turned on.
  it('refuses to enable a stored config with a member the schema does not name, until a configure leaves it out', async () => {
    const plugins = await describedBy([throwing.packageName]);
    const binding = {
      id: INSTALLED_PLUGIN_ID,
      package: throwing.packageName,
      type: INSTALLED_PLUGIN_TYPE,
    };
    const secrets = {
      clientSecret: await authMethodPluginSecretCipher({
        signer: SIGNER.signer,
      }).seal(REALM, binding, 'clientSecret', SECRET),
    };
    await boot(plugins, {
      pluginId: INSTALLED_PLUGIN_ID,
      pluginPackage: throwing.packageName,
      pluginType: INSTALLED_PLUGIN_TYPE,
      enabled: false,
      config: { ...CONFIG, tenant: 'a-value-of-no-member' },
      secrets,
    });
    const refused = await post(INSTALLED_PLUGIN_ID, 'enable', { version: 1 });
    expect(refused.statusCode, refused.body).toBe(400);
    expect(refused.body).toContain('(root): unrecognized_keys');
    expect(refused.body).not.toContain('a-value-of-no-member');
    expect(saved).toEqual([]);

    const configured = await post(INSTALLED_PLUGIN_ID, 'config', {
      version: 1,
      config: CONFIG,
    });
    expect(configured.statusCode, configured.body).toBe(200);
    const enabled = await post(INSTALLED_PLUGIN_ID, 'enable', { version: 2 });
    expect(enabled.statusCode, enabled.body).toBe(200);
    expect(saved[1]).toMatchObject({ enabled: true, config: CONFIG, secrets });
  });

  // #1840: what only the preset's code checked before, at every sign-in.
  describe('a secret repeated in a plain member', () => {
    const preset = () =>
      describedBy(
        [SIGNED_SECRET_PRESET_PACKAGE],
        fixturePluginPackages({
          [SIGNED_SECRET_PRESET_PACKAGE]: signedSecretPresetPackage(),
        })
      );
    const REFUSAL =
      'The configuration repeats a secret in the clear (servicesId contains the value of clientSecret)';
    const repeating = { servicesId: `com.example.${SECRET}` };

    it('is refused for a preset, naming the two members and no value', async () => {
      const plugins = await preset();
      await boot(plugins);
      const clientSecret = await sealed(
        plugins,
        SIGNED_SECRET_PRESET_ID,
        'clientSecret',
        SECRET
      );
      const response = await post(SIGNED_SECRET_PRESET_ID, 'config', {
        version: 0,
        config: repeating,
        secrets: { clientSecret },
      });
      expect(response.statusCode, response.body).toBe(400);
      expect(response.json<{ message: string }>().message).toBe(REFUSAL);
      expect(response.body).not.toContain(SECRET);
      expect(saved).toEqual([]);

      // A secret kept from before counts as one set now.
      const kept = await post(SIGNED_SECRET_PRESET_ID, 'config', {
        version: 0,
        config: { servicesId: 'com.example.signin' },
        secrets: { clientSecret },
      });
      expect(kept.statusCode, kept.body).toBe(200);
      const again = await post(SIGNED_SECRET_PRESET_ID, 'config', {
        version: 1,
        config: repeating,
      });
      expect(again.statusCode, again.body).toBe(400);
      expect(again.json<{ message: string }>().message).toBe(REFUSAL);
      expect(saved).toHaveLength(1);
    });

    // Acceptance criterion: a preset whose issuer URL contains the client secret.
    it.each([
      ['tenant', { tenant: SECRET, clientId: 'qauth' }],
      [
        'tokenEndpoint',
        {
          tenant: 'alpha',
          clientId: 'qauth',
          tokenEndpoint: `${exampleTenantIssuer('alpha')}/${SECRET}/token`,
        },
      ],
    ])(
      "is refused in a preset's provider URL, through %s",
      async (member, config) => {
        const plugins = await describedBy(
          [EXAMPLE_TENANT_PRESET_PACKAGE],
          fixturePluginPackages({
            [EXAMPLE_TENANT_PRESET_PACKAGE]: exampleTenantPresetPackage(),
          })
        );
        await boot(plugins);
        const response = await post(EXAMPLE_TENANT_PRESET_ID, 'config', {
          version: 0,
          config,
          secrets: {
            clientSecret: await sealed(
              plugins,
              EXAMPLE_TENANT_PRESET_ID,
              'clientSecret',
              SECRET
            ),
          },
        });
        expect(response.statusCode, response.body).toBe(400);
        expect(response.body).toContain(
          `(${member} contains the value of clientSecret)`
        );
        expect(response.body).not.toContain(SECRET);
        expect(saved).toEqual([]);
      }
    );

    it('keeps a stored config that has one from being enabled', async () => {
      const binding = {
        id: SIGNED_SECRET_PRESET_ID,
        package: SIGNED_SECRET_PRESET_PACKAGE,
        type: SIGNED_SECRET_PRESET_TYPE,
      };
      await boot(await preset(), {
        pluginId: SIGNED_SECRET_PRESET_ID,
        pluginPackage: SIGNED_SECRET_PRESET_PACKAGE,
        pluginType: SIGNED_SECRET_PRESET_TYPE,
        enabled: false,
        config: repeating,
        secrets: {
          clientSecret: await authMethodPluginSecretCipher({
            signer: SIGNER.signer,
          }).seal(REALM, binding, 'clientSecret', SECRET),
        },
      });
      const response = await post(SIGNED_SECRET_PRESET_ID, 'enable', {
        version: 1,
      });
      expect(response.statusCode, response.body).toBe(400);
      expect(response.json<{ message: string }>().message).toBe(REFUSAL);
      expect(response.body).not.toContain(SECRET);
      expect(saved).toEqual([]);
    });

    it('is not looked for in a plugin that is no preset, whose code alone knows where its secret goes', async () => {
      const plugins = await describedBy([throwing.packageName]);
      await boot(plugins);
      const response = await post(INSTALLED_PLUGIN_ID, 'config', {
        version: 0,
        config: { ...CONFIG, clientId: `id-${SECRET}` },
        secrets: {
          clientSecret: await sealed(
            plugins,
            INSTALLED_PLUGIN_ID,
            'clientSecret',
            SECRET
          ),
        },
      });
      expect(response.statusCode, response.body).toBe(200);
    });
  });

  // #1073: the client the signer signs for, read from the members the manifest names.
  describe("a preset's client assertions", () => {
    const preset = () =>
      describedBy(
        [SIGNED_SECRET_PRESET_PACKAGE],
        fixturePluginPackages({
          [SIGNED_SECRET_PRESET_PACKAGE]: signedSecretPresetPackage(),
        })
      );

    it("stores the client id, the assertion issuer and the algorithm of the realm's config", async () => {
      await boot(await preset());
      const config = { servicesId: 'com.example.signin', teamId: 'TEAM123456' };
      const configured = await post(SIGNED_SECRET_PRESET_ID, 'config', {
        version: 0,
        config,
      });
      expect(configured.statusCode, configured.body).toBe(200);
      expect(saved[0]).toMatchObject({
        binding: {
          package: SIGNED_SECRET_PRESET_PACKAGE,
          type: SIGNED_SECRET_PRESET_TYPE,
        },
        assertionClient: {
          clientId: 'com.example.signin',
          assertionIssuer: 'TEAM123456',
          algorithm: 'ES256',
        },
      });
      // Without the issuer the signer signs with the client id as `iss`.
      const again = await post(SIGNED_SECRET_PRESET_ID, 'config', {
        version: 1,
        config: { servicesId: 'com.example.signin' },
      });
      expect(again.statusCode, again.body).toBe(200);
      expect(saved[1]?.assertionClient).toEqual({
        clientId: 'com.example.signin',
        algorithm: 'ES256',
      });
    });

    it('stores none for a config that authenticates with a client secret', async () => {
      const plugins = await preset();
      await boot(plugins);
      const configured = await post(SIGNED_SECRET_PRESET_ID, 'config', {
        version: 0,
        config: { servicesId: 'com.example.signin', teamId: 'TEAM123456' },
        secrets: {
          clientSecret: await sealed(
            plugins,
            SIGNED_SECRET_PRESET_ID,
            'clientSecret',
            SECRET
          ),
        },
      });
      expect(configured.statusCode, configured.body).toBe(200);
      expect(saved[0]?.assertionClient).toBeNull();
    });
  });
});
