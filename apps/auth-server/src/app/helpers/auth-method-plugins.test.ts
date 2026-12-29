import { types } from 'node:util';

import type { RealmAuthMethodPlugin } from '@qauth-labs/fastify-plugin-db';
import {
  AuthMethodConfigError,
  rankAttributeSource,
  UPSTREAM_PRESET_PROVENANCE,
} from '@qauth-labs/fastify-plugin-federation';
import {
  EXAMPLE_PRESET_ID,
  EXAMPLE_PRESET_PACKAGE,
  EXAMPLE_PRESET_SECRET_PATH,
  EXAMPLE_PRESET_TYPE,
  examplePresetPackage,
} from '@qauth-labs/fastify-plugin-federation/src/testing/upstream-oidc-fixtures';
import { AUTH_METHOD_PLUGIN_SECRET_CONTEXT_PREFIX } from '@qauth-labs/fastify-plugin-signer';
import type { FastifyInstance, FastifyRequest } from 'fastify';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';

import { redactLoggedUrl } from '../../config/logger';
import {
  fixturePluginMethod,
  fixturePluginPackages,
} from '../../testing/auth-method-plugins';
import {
  INSTALLED_PLUGIN_CODE_RAN,
  INSTALLED_PLUGIN_ID,
  INSTALLED_PLUGIN_TYPE,
  type InstalledFixturePlugin,
  installFixturePluginPackage,
} from '../../testing/installed-auth-method-plugin';
import { testRealm } from '../../testing/request-realm';
import {
  importedPackages,
  SDK_PRESET_ID,
  SDK_PRESET_MEMBER,
  SDK_PRESET_PACKAGE,
  SDK_PRESET_SOURCE,
  SDK_PRESET_TYPE,
  writeSdkPresetPackage,
  type WrittenSdkPresetPackage,
} from '../../testing/sdk-preset-package';
import {
  SIGNED_SECRET_PRESET_ID,
  SIGNED_SECRET_PRESET_PACKAGE,
  signedSecretPresetPackage,
} from '../../testing/signed-secret-preset';
import {
  pluginConfigBodySchema,
  pluginResource,
} from '../admin/plugins/routes';
import {
  AUTH_METHOD_PLUGIN_SIGNER_CALLER,
  authMethodPluginContext,
  AuthMethodPluginDisabledError,
  authMethodPluginEnabledIn,
  authMethodPluginSecretCipher,
  authMethodPluginSecretContext,
  authMethodPluginStateMismatch,
  FIRST_PARTY_AUTH_METHOD_PLUGINS,
  loadDeploymentAuthMethodPlugins,
} from './auth-method-plugins';
import { upstreamAttributeProvenance } from './upstream-attribute-provenance';

/**
 * The plugin runtime (#600): what a plugin is handed, and what the boot logs.
 */

const REALM = testRealm({
  id: '0190f5a8-7c3e-7d10-8a4b-3c2d1e0f9a8b',
  name: 'alpha',
  issuer: 'https://auth.example.com',
});
const SECRET = 'fixture-client-secret-value';
const CIPHERTEXT = 'v1.kid-1.aXZhaXZhaXZhaXZh.Y2lwaGVydGV4dGNpcGhlcnRleHQ';
const PLUGIN_PACKAGE = '@example/qauth-plugin-corp-sso';
/** What names the fixture plugin's secrets: its id, its package and its type (#949). */
const CORP = { id: 'corp', package: PLUGIN_PACKAGE, type: 'corp_sso' } as const;

const silent = () => ({ info: vi.fn(), warn: vi.fn() });

async function corpPlugin() {
  const { runtime } = await loadDeploymentAuthMethodPlugins(
    silent(),
    {
      packages: [PLUGIN_PACKAGE],
      pluginApiEnabled: true,
      nodeEnv: 'test',
      loadCode: true,
    },
    {
      ...fixturePluginPackages({
        [PLUGIN_PACKAGE]: {
          authMethod: fixturePluginMethod({ type: 'corp_sso', id: 'corp' }),
        },
      }),
    }
  );
  return runtime;
}

/** A server with everything a plugin must never reach beside what it may. */
async function server(row: Partial<RealmAuthMethodPlugin> | undefined) {
  const runtime = await corpPlugin();
  const db = { name: 'the database handle', query: vi.fn() };
  const redis = { name: 'the Redis handle', get: vi.fn() };
  const signer = {
    signClientAssertion: vi.fn(async () => 'signed-assertion'),
    getUpstreamJwks: vi.fn(async () => ({ keys: [] })),
    decrypt: vi.fn(async () => Buffer.from(SECRET, 'utf8')),
    encrypt: vi.fn(async () => CIPHERTEXT),
    signJws: vi.fn(),
    getCookieSecrets: vi.fn(),
  };
  const egress = { request: vi.fn(), validateDestination: vi.fn() };
  const stored: RealmAuthMethodPlugin | undefined =
    row === undefined
      ? undefined
      : {
          realmId: REALM.id,
          pluginId: 'corp',
          pluginPackage: PLUGIN_PACKAGE,
          pluginType: 'corp_sso',
          enabled: true,
          config: { issuer: 'https://idp.example', clientId: 'qauth' },
          secrets: { clientSecret: CIPHERTEXT },
          version: 1,
          assertionClientId: null,
          assertionIssuer: null,
          assertionAlgorithm: null,
          displayName: null,
          displayOrder: 0,
          hidden: false,
          marksVerified: true,
          iconName: null,
          iconSha256: null,
          createdAt: 0,
          updatedAt: 0,
          ...row,
        };
  const find = vi.fn(async () => stored);
  const fastify = {
    authMethodPlugins: runtime,
    repositories: { realmAuthMethodPlugins: { find } },
    signer,
    egress,
    db,
    dbPool: db,
    redis,
  } as unknown as FastifyInstance;
  const child = {
    debug: vi.fn(),
    info: vi.fn(),
    warn: vi.fn(),
    error: vi.fn(),
  };
  const request = {
    realm: REALM,
    log: { child: vi.fn(() => child) },
  } as unknown as FastifyRequest;
  return { fastify, request, runtime, signer, egress, db, redis, find, child };
}

/** Every value reachable from `root` through own properties and prototypes. */
function reachable(root: unknown): unknown[] {
  const seen = new Set<unknown>();
  const queue: unknown[] = [root];
  while (queue.length > 0) {
    const value = queue.shift();
    if (
      (typeof value !== 'object' && typeof value !== 'function') ||
      value === null
    )
      continue;
    if (seen.has(value)) continue;
    seen.add(value);
    for (const key of Reflect.ownKeys(value)) {
      const descriptor = Object.getOwnPropertyDescriptor(value, key);
      if (descriptor && 'value' in descriptor) queue.push(descriptor.value);
    }
    const prototype = Object.getPrototypeOf(value) as unknown;
    if (prototype !== Object.prototype && prototype !== Function.prototype)
      queue.push(prototype);
  }
  return [...seen];
}

describe('the plugin context (#600)', () => {
  // Acceptance criterion: the plugin context exposes no database handle and
  // no key material.
  it('holds the config, the egress client, the signer and a logger, and nothing that reaches the database or a key', async () => {
    const { fastify, request, runtime, signer, egress, db, redis } =
      await server({});
    const method = runtime.ofType('corp_sso')?.method;
    if (method === undefined)
      throw new Error('the fixture plugin did not load');

    const context = await authMethodPluginContext(fastify, request, method);

    expect(Object.keys(context).sort()).toEqual([
      'config',
      'egress',
      'log',
      'routeUrl',
      'signer',
    ]);
    expect(Object.keys(context.egress)).toEqual(['request']);
    expect(Object.keys(context.signer).sort()).toEqual([
      'getUpstreamJwks',
      'signClientAssertion',
    ]);
    expect(Object.keys(context.log).sort()).toEqual([
      'debug',
      'error',
      'info',
      'warn',
    ]);

    const values = reachable(context);
    for (const forbidden of [fastify, db, redis, signer, egress, request]) {
      expect(values).not.toContain(forbidden);
    }
    for (const value of values) {
      if (typeof value === 'function') {
        expect([
          'decrypt',
          'encrypt',
          'signJws',
          'getCookieSecrets',
          'validateDestination',
        ]).not.toContain(value.name.replace(/^bound /, ''));
      }
      expect(types.isKeyObject(value)).toBe(false);
      expect(types.isCryptoKey(value)).toBe(false);
    }
    expect(JSON.stringify(context.config)).not.toMatch(/PRIVATE KEY/);
  });

  it("decrypts the realm's secret members under the plugin's own context, as the api signer caller", async () => {
    const { fastify, request, runtime, signer } = await server({});
    const method = runtime.ofType('corp_sso')?.method;
    if (method === undefined)
      throw new Error('the fixture plugin did not load');

    const context = await authMethodPluginContext(fastify, request, method);

    expect(context.config).toEqual({
      issuer: 'https://idp.example',
      clientId: 'qauth',
      clientSecret: SECRET,
    });
    expect(Object.isFrozen(context.config)).toBe(true);
    expect(signer.decrypt).toHaveBeenCalledWith(
      AUTH_METHOD_PLUGIN_SIGNER_CALLER,
      {
        realmId: REALM.id,
        ciphertext: CIPHERTEXT,
        context: authMethodPluginSecretContext(CORP, 'clientSecret'),
      }
    );
    expect(AUTH_METHOD_PLUGIN_SIGNER_CALLER).toBe('api');
    expect(authMethodPluginSecretContext(CORP, 'clientSecret')).toBe(
      'auth-method-plugin:corp:@example/qauth-plugin-corp-sso:corp_sso:clientSecret'
    );
  });

  it('seals a plugin secret as local and opens it as api, under the plugin secret prefix', async () => {
    const { fastify, signer } = await server({});
    const cipher = authMethodPluginSecretCipher(fastify);

    expect(await cipher.seal(REALM.id, CORP, 'clientSecret', SECRET)).toBe(
      CIPHERTEXT
    );
    expect(await cipher.open(REALM.id, CORP, 'clientSecret', CIPHERTEXT)).toBe(
      SECRET
    );

    const context = authMethodPluginSecretContext(CORP, 'clientSecret');
    expect(context.startsWith(AUTH_METHOD_PLUGIN_SECRET_CONTEXT_PREFIX)).toBe(
      true
    );
    expect(signer.encrypt).toHaveBeenCalledWith('local', {
      realmId: REALM.id,
      plaintext: Buffer.from(SECRET, 'utf8'),
      context,
    });
    expect(signer.decrypt).toHaveBeenCalledWith('api', {
      realmId: REALM.id,
      ciphertext: CIPHERTEXT,
      context,
    });
  });

  it('binds the signer to the realm, the plugin and the api caller', async () => {
    const { fastify, request, runtime, signer } = await server({});
    const method = runtime.ofType('corp_sso')?.method;
    if (method === undefined)
      throw new Error('the fixture plugin did not load');
    const context = await authMethodPluginContext(fastify, request, method);

    await context.signer.signClientAssertion({
      audience: 'https://idp.example',
      claims: { jti: 'j', exp: Math.floor(Date.now() / 1000) + 60 },
    });
    await context.signer.getUpstreamJwks();

    expect(signer.signClientAssertion).toHaveBeenCalledWith(
      'api',
      expect.objectContaining({ realmId: REALM.id, providerId: 'corp_sso' })
    );
    expect(signer.getUpstreamJwks).toHaveBeenCalledWith(
      'api',
      REALM.id,
      'corp_sso'
    );
    expect(context.routeUrl('/callback')).toBe(
      'https://auth.example.com/upstream/corp_sso/callback'
    );
  });

  it('logs through a child logger that names the plugin', async () => {
    const { fastify, request, runtime, child } = await server({});
    const method = runtime.ofType('corp_sso')?.method;
    if (method === undefined)
      throw new Error('the fixture plugin did not load');
    const context = await authMethodPluginContext(fastify, request, method);

    context.log.info({ code: 'abc' }, 'callback reached');

    expect(request.log.child).toHaveBeenCalledWith({
      authMethodPlugin: 'corp',
    });
    expect(child.info).toHaveBeenCalledWith(
      { authMethod: { code: '[Redacted]' } },
      'callback reached'
    );
  });

  it("redacts the plugin's own secrets in its log lines, by name and by value", async () => {
    const { fastify, request, runtime, child } = await server({});
    const method = runtime.ofType('corp_sso')?.method;
    if (method === undefined)
      throw new Error('the fixture plugin did not load');
    const context = await authMethodPluginContext(fastify, request, method);

    context.log.warn(
      { clientSecret: 'by-name', sent: `secret=${SECRET}` },
      `sent ${SECRET}`
    );

    expect(child.warn).toHaveBeenCalledWith(
      { authMethod: { clientSecret: '[Redacted]', sent: 'secret=[Redacted]' } },
      'sent [Redacted]'
    );
  });

  it.each<[string, Partial<RealmAuthMethodPlugin> | undefined]>([
    ['has no row for the plugin', undefined],
    ['has the plugin off', { enabled: false }],
  ])('builds no context when the realm %s', async (_case, row) => {
    const { fastify, request, runtime, signer } = await server(row);
    const method = runtime.ofType('corp_sso')?.method;
    if (method === undefined)
      throw new Error('the fixture plugin did not load');

    await expect(
      authMethodPluginContext(fastify, request, method)
    ).rejects.toBeInstanceOf(AuthMethodPluginDisabledError);
    expect(signer.decrypt).not.toHaveBeenCalled();
    expect(await authMethodPluginEnabledIn(fastify, REALM.id, CORP)).toBe(
      false
    );
  });

  // #949: a state is the plugin's that wrote it, its package and its type.
  it.each<[string, Partial<RealmAuthMethodPlugin>]>([
    [
      'another package wrote under the same id',
      { pluginPackage: '@example/another-corp-sso', pluginType: 'corp_sso' },
    ],
    [
      'this package wrote under another type',
      { pluginPackage: PLUGIN_PACKAGE, pluginType: 'corp_sso_v1' },
    ],
    [
      'a release before #949 wrote, naming no package',
      { pluginPackage: null, pluginType: null },
    ],
  ])(
    'builds no context, and opens no secret, from an enabled state %s',
    async (_case, binding) => {
      const { fastify, request, runtime, signer } = await server({
        enabled: true,
        ...binding,
      });
      const method = runtime.ofType('corp_sso')?.method;
      if (method === undefined)
        throw new Error('the fixture plugin did not load');

      await expect(
        authMethodPluginContext(fastify, request, method)
      ).rejects.toBeInstanceOf(AuthMethodPluginDisabledError);
      expect(signer.decrypt).not.toHaveBeenCalled();
      expect(await authMethodPluginEnabledIn(fastify, REALM.id, CORP)).toBe(
        false
      );
    }
  );

  it('names why a state is not the plugin, or nothing when the package and the type match', () => {
    const plugin = { package: PLUGIN_PACKAGE, type: 'corp_sso' };
    expect(
      authMethodPluginStateMismatch(plugin, {
        pluginPackage: PLUGIN_PACKAGE,
        pluginType: 'corp_sso',
      })
    ).toBeNull();
    expect(
      authMethodPluginStateMismatch(plugin, {
        pluginPackage: '@example/b',
        pluginType: 'corp_sso',
      })
    ).toBe('package_changed');
    // The package is named first: both differ.
    expect(
      authMethodPluginStateMismatch(plugin, {
        pluginPackage: '@example/b',
        pluginType: 'b_sso',
      })
    ).toBe('package_changed');
    expect(
      authMethodPluginStateMismatch(plugin, {
        pluginPackage: PLUGIN_PACKAGE,
        pluginType: 'b_sso',
      })
    ).toBe('type_changed');
    expect(
      authMethodPluginStateMismatch(plugin, {
        pluginPackage: null,
        pluginType: null,
      })
    ).toBe('package_unrecorded');
  });

  // #949, acceptance: a version bump of the same package needs nothing.
  it('builds the context of a new version of the same package from the state the old one wrote', async () => {
    const { fastify, request, signer } = await server({});
    // The new version: another method object, the same package, id and type.
    const { runtime: upgraded } = await loadDeploymentAuthMethodPlugins(
      silent(),
      {
        packages: [PLUGIN_PACKAGE],
        pluginApiEnabled: true,
        nodeEnv: 'test',
        loadCode: true,
      },
      {
        ...fixturePluginPackages({
          [PLUGIN_PACKAGE]: {
            authMethod: fixturePluginMethod({ type: 'corp_sso', id: 'corp' }),
          },
        }),
      }
    );
    const server2 = {
      ...fastify,
      authMethodPlugins: upgraded,
    } as unknown as FastifyInstance;
    const method = upgraded.ofType('corp_sso')?.method;
    if (method === undefined)
      throw new Error('the fixture plugin did not load');

    const context = await authMethodPluginContext(server2, request, method);
    expect(context.config).toMatchObject({ clientSecret: SECRET });
    expect(signer.decrypt).toHaveBeenCalledWith('api', {
      realmId: REALM.id,
      ciphertext: CIPHERTEXT,
      context: authMethodPluginSecretContext(CORP, 'clientSecret'),
    });
  });

  it('builds no context for a method that is no loaded plugin', async () => {
    const { fastify, request } = await server({});
    await expect(
      authMethodPluginContext(
        fastify,
        request,
        fixturePluginMethod({ type: 'other_sso' })
      )
    ).rejects.toBeInstanceOf(AuthMethodPluginDisabledError);
  });

  it("refuses a stored config the plugin's schema refuses, naming members, never values", async () => {
    const { fastify, request, runtime } = await server({ secrets: {} });
    const method = runtime.ofType('corp_sso')?.method;
    if (method === undefined)
      throw new Error('the fixture plugin did not load');

    const error = await authMethodPluginContext(fastify, request, method).catch(
      (reason: unknown) => reason
    );
    expect(error).toBeInstanceOf(AuthMethodConfigError);
    expect((error as AuthMethodConfigError).issues).toEqual([
      'clientSecret: invalid_type',
    ]);
  });
});

describe('a preset plugin on the generic OpenID Connect client (#951)', () => {
  /**
   * A signer whose ciphertexts open only under the context they were sealed
   * with, as the real one's do: what the admin API seals, the plugin's
   * context opens, and nothing else.
   */
  function sealingSigner() {
    const sealed = new Map<
      string,
      { context: string | undefined; plaintext: Buffer }
    >();
    return {
      encrypt: vi.fn(
        async (
          _caller: string,
          request: { plaintext: Uint8Array; context?: string }
        ) => {
          const ciphertext = `v1.kid-1.${`n${sealed.size}`.padEnd(16, 'A')}.Y2lwaGVydGV4dGNpcGhlcnRleHQ`;
          sealed.set(ciphertext, {
            context: request.context,
            plaintext: Buffer.from(request.plaintext),
          });
          return ciphertext;
        }
      ),
      decrypt: vi.fn(
        async (
          _caller: string,
          request: { ciphertext: string; context?: string }
        ) => {
          const entry = sealed.get(request.ciphertext);
          if (entry === undefined || entry.context !== request.context) {
            throw new Error('the ciphertext does not open under this context');
          }
          return entry.plaintext;
        }
      ),
      signClientAssertion: vi.fn(),
      getUpstreamJwks: vi.fn(async () => ({ keys: [] })),
    };
  }

  // Acceptance: a preset plugin built on the generic client loads from the
  // first-party list with PLUGIN_API_ENABLED off.
  it('loads from the first-party list with the plugin API off, and logs it as first-party', async () => {
    const log = silent();
    const { runtime } = await loadDeploymentAuthMethodPlugins(
      log,
      {
        packages: [EXAMPLE_PRESET_PACKAGE],
        pluginApiEnabled: false,
        nodeEnv: 'test',
        loadCode: true,
      },
      {
        ...fixturePluginPackages({
          [EXAMPLE_PRESET_PACKAGE]: examplePresetPackage(),
        }),
        firstParty: [EXAMPLE_PRESET_PACKAGE],
      }
    );
    expect(log.warn).not.toHaveBeenCalled();
    expect(log.info).toHaveBeenCalledWith(
      expect.objectContaining({
        authMethodPlugin: EXAMPLE_PRESET_PACKAGE,
        id: EXAMPLE_PRESET_ID,
        type: EXAMPLE_PRESET_TYPE,
        firstParty: true,
      }),
      `AuthMethod plugin ${EXAMPLE_PRESET_PACKAGE} loaded: ${EXAMPLE_PRESET_ID} (${EXAMPLE_PRESET_TYPE})`
    );
    expect(runtime.find(EXAMPLE_PRESET_ID)?.secretPaths).toEqual([
      EXAMPLE_PRESET_SECRET_PATH,
    ]);
  });

  // Acceptance: its client secret is write-only end to end.
  it('keeps its client secret write-only from the seal to the context', async () => {
    const { descriptions, runtime } = await loadDeploymentAuthMethodPlugins(
      silent(),
      {
        packages: [EXAMPLE_PRESET_PACKAGE],
        pluginApiEnabled: false,
        nodeEnv: 'test',
        loadCode: true,
      },
      {
        ...fixturePluginPackages({
          [EXAMPLE_PRESET_PACKAGE]: examplePresetPackage(),
        }),
        firstParty: [EXAMPLE_PRESET_PACKAGE],
      }
    );
    const plugin = runtime.find(EXAMPLE_PRESET_ID);
    if (plugin === undefined) throw new Error('the preset did not load');
    const signer = sealingSigner();
    const plainConfig = {
      clientId: 'qauth',
      clientAuthentication: { method: 'client_secret_basic' },
    };

    // The admin API refuses the secret among the plain members, nested or dotted.
    const body = pluginConfigBodySchema(descriptions.installed);
    for (const config of [
      {
        ...plainConfig,
        clientAuthentication: {
          method: 'client_secret_basic',
          clientSecret: SECRET,
        },
      },
      { ...plainConfig, [EXAMPLE_PRESET_SECRET_PATH]: SECRET },
    ]) {
      expect(body.safeParse({ version: 0, config }).success).toBe(false);
    }

    // It seals the value for the member, under the plugin's own context...
    const sealed = await authMethodPluginSecretCipher({
      signer,
    } as unknown as FastifyInstance).seal(
      REALM.id,
      plugin,
      EXAMPLE_PRESET_SECRET_PATH,
      SECRET
    );
    expect(signer.encrypt).toHaveBeenCalledWith('local', {
      realmId: REALM.id,
      plaintext: Buffer.from(SECRET, 'utf8'),
      context: `auth-method-plugin:${EXAMPLE_PRESET_ID}:${EXAMPLE_PRESET_PACKAGE}:${EXAMPLE_PRESET_TYPE}:${EXAMPLE_PRESET_SECRET_PATH}`,
    });
    expect(
      body.safeParse({
        version: 0,
        config: plainConfig,
        secrets: { [EXAMPLE_PRESET_SECRET_PATH]: { sealed } },
      }).success
    ).toBe(true);

    // ...the realm's row holds the ciphertext apart, and the API shows neither.
    const row: RealmAuthMethodPlugin = {
      realmId: REALM.id,
      pluginId: plugin.id,
      pluginPackage: EXAMPLE_PRESET_PACKAGE,
      pluginType: EXAMPLE_PRESET_TYPE,
      enabled: true,
      config: plainConfig,
      secrets: { [EXAMPLE_PRESET_SECRET_PATH]: sealed },
      version: 1,
      assertionClientId: null,
      assertionIssuer: null,
      assertionAlgorithm: null,
      displayName: null,
      displayOrder: 0,
      hidden: false,
      marksVerified: true,
      iconName: null,
      iconSha256: null,
      createdAt: 0,
      updatedAt: 0,
    };
    const described = descriptions.find(EXAMPLE_PRESET_ID);
    if (described === undefined)
      throw new Error('the preset was not described');
    const resource = pluginResource(described, row);
    expect(resource).toMatchObject({
      name: EXAMPLE_PRESET_ID,
      type: EXAMPLE_PRESET_TYPE,
      firstParty: true,
      config: plainConfig,
      secrets: [{ path: EXAMPLE_PRESET_SECRET_PATH, set: true }],
    });
    expect(JSON.stringify(resource)).not.toContain(SECRET);
    expect(JSON.stringify(resource)).not.toContain(sealed);

    // ...and only the plugin's context gets it back, in place, as the api caller.
    const child = {
      debug: vi.fn(),
      info: vi.fn(),
      warn: vi.fn(),
      error: vi.fn(),
    };
    const fastify = {
      authMethodPlugins: runtime,
      repositories: {
        realmAuthMethodPlugins: { find: vi.fn(async () => row) },
      },
      signer,
      egress: { request: vi.fn(), validateDestination: vi.fn() },
    } as unknown as FastifyInstance;
    const request = {
      realm: REALM,
      log: { child: vi.fn(() => child) },
    } as unknown as FastifyRequest;
    const context = await authMethodPluginContext(
      fastify,
      request,
      plugin.method
    );
    expect(context.config).toEqual({
      clientId: 'qauth',
      clientAuthentication: {
        method: 'client_secret_basic',
        clientSecret: SECRET,
      },
      formPost: false,
    });
    expect(signer.decrypt).toHaveBeenCalledWith('api', {
      realmId: REALM.id,
      ciphertext: sealed,
      context: `auth-method-plugin:${EXAMPLE_PRESET_ID}:${EXAMPLE_PRESET_PACKAGE}:${EXAMPLE_PRESET_TYPE}:${EXAMPLE_PRESET_SECRET_PATH}`,
    });
    context.log.warn(
      { clientSecret: SECRET, note: `sent ${SECRET}` },
      `sent ${SECRET}`
    );
    expect(JSON.stringify(child.warn.mock.calls)).not.toContain(SECRET);

    // A ciphertext sealed for another plugin, another package behind the same
    // id (#949), or another member, never opens as this one.
    const cipher = authMethodPluginSecretCipher({
      signer,
    } as unknown as FastifyInstance);
    for (const foreign of [
      {
        id: 'corp',
        package: EXAMPLE_PRESET_PACKAGE,
        type: EXAMPLE_PRESET_TYPE,
      },
      {
        id: EXAMPLE_PRESET_ID,
        package: '@example/another-preset',
        type: EXAMPLE_PRESET_TYPE,
      },
      {
        id: EXAMPLE_PRESET_ID,
        package: EXAMPLE_PRESET_PACKAGE,
        type: 'another_type',
      },
    ]) {
      const other = await cipher.seal(
        REALM.id,
        foreign,
        EXAMPLE_PRESET_SECRET_PATH,
        SECRET
      );
      const misplaced = {
        ...row,
        secrets: { [EXAMPLE_PRESET_SECRET_PATH]: other },
      };
      (
        fastify.repositories.realmAuthMethodPlugins.find as ReturnType<
          typeof vi.fn
        >
      ).mockResolvedValue(misplaced);
      await expect(
        authMethodPluginContext(fastify, request, plugin.method)
      ).rejects.toThrow('does not open');
    }
  });
});

// #1073, #950: the admin API stored the client from the config as it was sent,
// and the signer signs for that one.
describe("a preset's stored assertion client", () => {
  const CONFIG = { servicesId: 'com.example.signin', teamId: 'TEAM123456' };
  const STORED = {
    assertionClientId: CONFIG.servicesId,
    assertionIssuer: CONFIG.teamId,
    assertionAlgorithm: 'ES256',
  } as const;

  /** The context of the signed-secret preset for a realm whose row is `row`. */
  async function contextOf(row: Partial<RealmAuthMethodPlugin>) {
    const { runtime } = await loadDeploymentAuthMethodPlugins(
      silent(),
      {
        packages: [SIGNED_SECRET_PRESET_PACKAGE],
        pluginApiEnabled: true,
        nodeEnv: 'test',
        loadCode: true,
      },
      fixturePluginPackages({
        [SIGNED_SECRET_PRESET_PACKAGE]: signedSecretPresetPackage(),
      })
    );
    const plugin = runtime.find(SIGNED_SECRET_PRESET_ID);
    if (plugin === undefined) throw new Error('the preset did not load');
    const { fastify, request } = await server({
      pluginId: plugin.id,
      pluginPackage: plugin.package,
      pluginType: plugin.type,
      config: CONFIG,
      secrets: {},
      ...row,
    });
    Object.assign(fastify, { authMethodPlugins: runtime });
    return authMethodPluginContext(fastify, request, plugin.method);
  }

  it('is the one its parsed config names', async () => {
    await expect(contextOf(STORED)).resolves.toMatchObject({ config: CONFIG });
  });

  it.each([
    [
      'another client id',
      { ...STORED, assertionClientId: ` ${CONFIG.servicesId}` },
    ],
    ['another assertion issuer', { ...STORED, assertionIssuer: null }],
    ['another algorithm', { ...STORED, assertionAlgorithm: 'RS256' as const }],
    [
      'none',
      {
        assertionClientId: null,
        assertionIssuer: null,
        assertionAlgorithm: null,
      },
    ],
  ])('refuses the config when the row holds %s', async (_case, row) => {
    const error = await contextOf(row).catch((thrown: unknown) => thrown);
    expect(error).toBeInstanceOf(AuthMethodConfigError);
    expect((error as AuthMethodConfigError).issues).toEqual([
      'the client stored for the signer is not the one the parsed config names: configure the plugin again, with a client id its schema does not change',
    ]);
  });
});

describe('loadDeploymentAuthMethodPlugins (#600)', () => {
  it('ships an empty first-party list: every provider plugin lives in its own repository (#671)', () => {
    expect(FIRST_PARTY_AUTH_METHOD_PLUGINS).toEqual([]);
    expect(Object.isFrozen(FIRST_PARTY_AUTH_METHOD_PLUGINS)).toBe(true);
  });

  it('logs why a third-party plugin is not loaded while the plugin API is off', async () => {
    const log = silent();
    const readManifest = vi.fn(fixturePluginPackages({}).readManifest);
    const importPackage = vi.fn(fixturePluginPackages({}).importPackage);
    const { runtime } = await loadDeploymentAuthMethodPlugins(
      log,
      {
        packages: [PLUGIN_PACKAGE],
        pluginApiEnabled: false,
        nodeEnv: 'test',
        loadCode: true,
      },
      { importPackage, readManifest }
    );

    expect(runtime.installed).toEqual([]);
    expect(importPackage).not.toHaveBeenCalled();
    expect(readManifest).not.toHaveBeenCalled();
    expect(log.warn).toHaveBeenCalledWith(
      { authMethodPlugin: PLUGIN_PACKAGE, reason: 'plugin-api-off' },
      expect.stringContaining(
        'the experimental plugin API is off. Set PLUGIN_API_ENABLED=true'
      )
    );
    expect(log.info).not.toHaveBeenCalled();
  });

  it('logs each plugin it loads, with its id, type and contract', async () => {
    const log = silent();
    const { runtime } = await loadDeploymentAuthMethodPlugins(
      log,
      {
        packages: [PLUGIN_PACKAGE],
        pluginApiEnabled: false,
        nodeEnv: 'test',
        loadCode: true,
      },
      {
        firstParty: [PLUGIN_PACKAGE],
        ...fixturePluginPackages({
          [PLUGIN_PACKAGE]: {
            authMethod: fixturePluginMethod({ type: 'corp_sso', id: 'corp' }),
          },
        }),
      }
    );

    expect(runtime.find('corp')?.type).toBe('corp_sso');
    expect(runtime.ofType('corp_sso')?.id).toBe('corp');
    expect(log.info).toHaveBeenCalledWith(
      {
        authMethodPlugin: PLUGIN_PACKAGE,
        id: 'corp',
        type: 'corp_sso',
        kind: 'auth-method',
        firstParty: true,
        contract: 'qauth-auth-method/1-rc.1',
        codeLoaded: true,
      },
      `AuthMethod plugin ${PLUGIN_PACKAGE} loaded: corp (corp_sso)`
    );
    expect(log.warn).not.toHaveBeenCalled();
  });

  // The admin API's process (#950): it describes a plugin and runs none of it.
  it('reads the manifests alone when the process does not serve sign-in, and says so', async () => {
    const log = silent();
    const packages = fixturePluginPackages({
      [PLUGIN_PACKAGE]: {
        authMethod: fixturePluginMethod({ type: 'corp_sso', id: 'corp' }),
      },
    });
    const importPackage = vi.fn(packages.importPackage);
    const { descriptions, runtime } = await loadDeploymentAuthMethodPlugins(
      log,
      {
        packages: [PLUGIN_PACKAGE],
        pluginApiEnabled: true,
        nodeEnv: 'test',
        loadCode: false,
      },
      { ...packages, importPackage }
    );

    expect(importPackage).not.toHaveBeenCalled();
    expect(runtime.installed).toEqual([]);
    expect(descriptions.installed.map((plugin) => plugin.package)).toEqual([
      PLUGIN_PACKAGE,
    ]);
    const plugin = descriptions.find('corp');
    expect(plugin).toMatchObject({
      type: 'corp_sso',
      displayName: 'Fixture provider',
      secretPaths: ['clientSecret'],
    });
    // Data at every depth: nothing of the plugin's code is reachable from it.
    expect(JSON.parse(JSON.stringify(plugin))).toEqual(plugin);
    expect(descriptions.find('other')).toBeUndefined();
    expect(log.info).toHaveBeenCalledWith(
      expect.objectContaining({
        authMethodPlugin: PLUGIN_PACKAGE,
        codeLoaded: false,
      }),
      `AuthMethod plugin ${PLUGIN_PACKAGE} read from its manifest: corp (corp_sso). Its code is not loaded in this process`
    );
    expect(log.warn).not.toHaveBeenCalled();
  });

  it('refuses the test support outside NODE_ENV=test', async () => {
    await expect(
      loadDeploymentAuthMethodPlugins(
        silent(),
        {
          packages: [],
          pluginApiEnabled: false,
          nodeEnv: 'production',
          loadCode: true,
        },
        { firstParty: [PLUGIN_PACKAGE] }
      )
    ).rejects.toThrow(/refused unless NODE_ENV is test/);
  });
});

describe('a plugin installed as a package (#1009)', () => {
  // No importer: the loader's own import() resolves the package in
  // node_modules, as a deployment's does.
  let installed: InstalledFixturePlugin;

  beforeAll(async () => {
    installed = await installFixturePluginPackage();
  });

  afterAll(async () => {
    await installed.remove();
  });

  it('loads with the plugin API on', async () => {
    const log = silent();
    const { runtime } = await loadDeploymentAuthMethodPlugins(log, {
      packages: [installed.packageName],
      pluginApiEnabled: true,
      nodeEnv: 'test',
      loadCode: true,
    });

    expect(
      runtime.installed.map((plugin) => [
        plugin.package,
        plugin.id,
        plugin.type,
      ])
    ).toEqual([
      [installed.packageName, INSTALLED_PLUGIN_ID, INSTALLED_PLUGIN_TYPE],
    ]);
    // Its secret member is read from the schema it built with the server's Zod.
    expect(runtime.ofType(INSTALLED_PLUGIN_TYPE)?.secretPaths).toEqual([
      'clientSecret',
    ]);
    expect(log.info).toHaveBeenCalledWith(
      expect.objectContaining({
        authMethodPlugin: installed.packageName,
        firstParty: false,
      }),
      `AuthMethod plugin ${installed.packageName} loaded: ${INSTALLED_PLUGIN_ID} (${INSTALLED_PLUGIN_TYPE})`
    );
    expect(log.warn).not.toHaveBeenCalled();
  });

  it('is skipped with the plugin API off, and the boot says why', async () => {
    const log = silent();
    const { runtime } = await loadDeploymentAuthMethodPlugins(log, {
      packages: [installed.packageName],
      pluginApiEnabled: false,
      nodeEnv: 'test',
      loadCode: true,
    });

    expect(runtime.installed).toEqual([]);
    expect(log.warn).toHaveBeenCalledWith(
      { authMethodPlugin: installed.packageName, reason: 'plugin-api-off' },
      `The AuthMethod plugin ${installed.packageName} is not loaded: it is not a first-party plugin, and the experimental plugin API is off. Set PLUGIN_API_ENABLED=true to load it, or remove it from AUTH_METHOD_PLUGINS`
    );
    expect(log.info).not.toHaveBeenCalled();
  });
});

// Acceptance criterion (#950): a process that serves the admin API alone
// never imports plugin code. No importer stands in: the package is on disk,
// and its code throws as it is imported.
describe('an installed package whose import throws (#950)', () => {
  let installed: InstalledFixturePlugin;

  beforeAll(async () => {
    installed = await installFixturePluginPackage({ throwsOnImport: true });
  });

  afterAll(async () => {
    await installed.remove();
  });

  const load = (loadCode: boolean) =>
    loadDeploymentAuthMethodPlugins(silent(), {
      packages: [installed.packageName],
      pluginApiEnabled: true,
      nodeEnv: 'production',
      loadCode,
    });

  it('is described to the admin API, and refused where sign-in runs its code', async () => {
    const { descriptions, runtime } = await load(false);
    expect(descriptions.find(INSTALLED_PLUGIN_ID)).toMatchObject({
      package: installed.packageName,
      type: INSTALLED_PLUGIN_TYPE,
      secretPaths: ['clientSecret'],
    });
    expect(runtime.installed).toEqual([]);

    await expect(load(true)).rejects.toThrow(
      `importing it failed: ${INSTALLED_PLUGIN_CODE_RAN}`
    );
  });
});

describe('a preset package that imports only the plugin SDK (#671)', () => {
  // The package as a provider plugin in its own repository writes it, loaded
  // through the server's loader and built on the server's client.
  let written: WrittenSdkPresetPackage;

  beforeAll(async () => {
    written = await writeSdkPresetPackage();
  });

  afterAll(async () => {
    await written.remove();
  });

  it('imports the plugin SDK and its peer Zod, and nothing of the server', () => {
    expect(importedPackages(SDK_PRESET_SOURCE)).toEqual([
      '@qauth-labs/plugin-sdk',
      'zod',
    ]);
  });

  it("loads with the plugin API on, its method built on the server's client, and says how it was built", async () => {
    const log = silent();
    const { runtime } = await loadDeploymentAuthMethodPlugins(
      log,
      {
        packages: [SDK_PRESET_PACKAGE],
        pluginApiEnabled: true,
        nodeEnv: 'test',
        loadCode: true,
      },
      {
        importPackage: written.importPackage,
        readManifest: written.readManifest,
      }
    );

    const plugin = runtime.ofType(SDK_PRESET_TYPE);
    expect(plugin).toMatchObject({
      package: SDK_PRESET_PACKAGE,
      id: SDK_PRESET_ID,
      kind: 'upstream-oidc-preset',
      firstParty: false,
      secretPaths: ['clientSecret'],
      responseMembers: [SDK_PRESET_MEMBER],
    });
    // The server's client: its callback and its form_post bounce.
    expect(
      plugin?.method.routes.map((route) => `${route.method} ${route.path}`)
    ).toEqual(['GET /callback', 'POST /callback']);
    expect(log.info).toHaveBeenCalledWith(
      expect.objectContaining({
        authMethodPlugin: SDK_PRESET_PACKAGE,
        kind: 'upstream-oidc-preset',
        firstParty: false,
      }),
      `AuthMethod plugin ${SDK_PRESET_PACKAGE} loaded: ${SDK_PRESET_ID} (${SDK_PRESET_TYPE})`
    );
    expect(log.warn).not.toHaveBeenCalled();
  });

  it('is skipped with the plugin API off, and the boot says why', async () => {
    const log = silent();
    const importPackage = vi.fn(written.importPackage);
    const { runtime } = await loadDeploymentAuthMethodPlugins(
      log,
      {
        packages: [SDK_PRESET_PACKAGE],
        pluginApiEnabled: false,
        nodeEnv: 'test',
        loadCode: true,
      },
      { importPackage, readManifest: written.readManifest }
    );

    expect(runtime.installed).toEqual([]);
    expect(importPackage).not.toHaveBeenCalled();
    expect(log.warn).toHaveBeenCalledWith(
      { authMethodPlugin: SDK_PRESET_PACKAGE, reason: 'plugin-api-off' },
      `The AuthMethod plugin ${SDK_PRESET_PACKAGE} is not loaded: it is not a first-party plugin, and the experimental plugin API is off. Set PLUGIN_API_ENABLED=true to load it, or remove it from AUTH_METHOD_PLUGINS`
    );
    expect(log.info).not.toHaveBeenCalled();
  });

  it('censors the response member its form_post bounce carries in the request log, once it loads', async () => {
    const url = `/upstream/${SDK_PRESET_TYPE}/callback?state=s&${SDK_PRESET_MEMBER}=${encodeURIComponent(JSON.stringify({ name: 'Ada' }))}`;
    await loadDeploymentAuthMethodPlugins(
      silent(),
      {
        packages: [SDK_PRESET_PACKAGE],
        pluginApiEnabled: true,
        nodeEnv: 'test',
        loadCode: true,
      },
      {
        importPackage: written.importPackage,
        readManifest: written.readManifest,
      }
    );

    const logged = redactLoggedUrl(url);
    expect(logged).not.toContain('Ada');
    expect(logged).toContain('state=s');
  });

  it("records on the preset-built method's attributes how it was built, and nothing on a plain plugin's", async () => {
    const corp = fixturePluginPackages({
      [PLUGIN_PACKAGE]: {
        authMethod: fixturePluginMethod({ type: 'corp_sso', id: 'corp' }),
      },
    });
    const { runtime } = await loadDeploymentAuthMethodPlugins(
      silent(),
      {
        packages: [SDK_PRESET_PACKAGE, PLUGIN_PACKAGE],
        pluginApiEnabled: true,
        nodeEnv: 'test',
        loadCode: true,
      },
      {
        importPackage: (name) =>
          name === PLUGIN_PACKAGE
            ? corp.importPackage(name)
            : written.importPackage(name),
        readManifest: (name) =>
          name === PLUGIN_PACKAGE
            ? corp.readManifest(name)
            : written.readManifest(name),
      }
    );

    const fastify = { authMethodPlugins: runtime };
    expect(upstreamAttributeProvenance(fastify, SDK_PRESET_TYPE)).toBe(
      UPSTREAM_PRESET_PROVENANCE
    );
    expect(upstreamAttributeProvenance(fastify, 'corp_sso')).toBeNull();
    expect(upstreamAttributeProvenance(fastify, 'oidc_corp')).toBeNull();
    // A process without the plugin runtime records none.
    expect(upstreamAttributeProvenance({}, SDK_PRESET_TYPE)).toBeNull();
    // The rank reads it from the row, on any role.
    expect(
      rankAttributeSource(SDK_PRESET_TYPE, UPSTREAM_PRESET_PROVENANCE)
    ).toBe(rankAttributeSource('oidc_corp'));
    expect(rankAttributeSource('corp_sso', null)).toBe(0);
  });
});
