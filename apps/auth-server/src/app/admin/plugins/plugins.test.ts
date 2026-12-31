import {
  EXAMPLE_TENANT_PRESET_ID,
  EXAMPLE_TENANT_PRESET_PACKAGE,
  EXAMPLE_TENANT_PRESET_TYPE,
  exampleTenantIssuer,
  exampleTenantPresetPackage,
} from '@qauth-labs/fastify-plugin-federation/src/testing/upstream-oidc-fixtures';
import { BadRequestError } from '@qauth-labs/shared-errors';
import { defined } from '@qauth-labs/shared-testing/defined';
import { assert, describe, expect, it } from 'vitest';
import { z } from 'zod';

import {
  fixturePluginMethod,
  fixturePluginPackages,
} from '../../../testing/auth-method-plugins';
import {
  SIGNED_SECRET_PRESET_PACKAGE,
  signedSecretPreset,
  signedSecretPresetPackage,
} from '../../../testing/signed-secret-preset';
import { OPERATION_REGISTRY } from '../../helpers/admin-operations';
import { ADMIN_SCOPES } from '../../helpers/admin-scopes';
import { loadDeploymentAuthMethodPlugins } from '../../helpers/auth-method-plugins';
import type { AdminRateLimitCheck } from '../pipeline';
import { secretMemberSchemaProblem } from '../secrets/secret-members';
import { type PluginApprovalState, pluginUpdateLines } from './approval-lines';
import { PLUGIN_OPERATION_IDS } from './operations';
import {
  newUrlDestinations,
  pluginConfigBodySchema,
  pluginResource,
  pluginSecretMember,
  pluginStateBodySchema,
  requireKeptSecretsAtDestination,
  requireKeptSecretsStay,
} from './routes';

/**
 * The plugin operations of the admin API (#600), without a listener: their
 * classes, what an approver is shown, the body a configure request may send
 * and the representation. The routes behind the pipeline are exercised
 * against real containers in `auth-method-plugins-admin.integration.test.ts`.
 */

const SECRET = 'fixture-client-secret-value';
/** A value as secrets.seal answers one. */
const SEALED = 'v1.kid-1.aXZhaXZhaXZhaXZh.Y2lwaGVydGV4dGNpcGhlcnRleHQ';

async function installed() {
  const { descriptions } = await loadDeploymentAuthMethodPlugins(
    { info: () => undefined, warn: () => undefined },
    {
      packages: ['@example/corp'],
      pluginApiEnabled: true,
      nodeEnv: 'test',
      loadCode: false,
    },
    {
      ...fixturePluginPackages({
        '@example/corp': {
          authMethod: fixturePluginMethod({ type: 'corp_sso', id: 'corp' }),
        },
      }),
    }
  );
  return descriptions.installed;
}

describe('the plugin operations (#600)', () => {
  // Acceptance criterion (unit half): enabling or configuring a plugin is a
  // security operation, which qauth:admin:write never reaches.
  it('makes enabling, configuring and disabling security operations with credential-path, reading a read', () => {
    const shape = Object.values(PLUGIN_OPERATION_IDS).map((id) => {
      const operation = OPERATION_REGISTRY.get(id);
      return [id, operation?.class, operation?.effects, operation?.permissions];
    });
    expect(shape).toEqual([
      ['plugins.list', 'read', [], ['plugins.read']],
      ['plugins.get', 'read', [], ['plugins.read']],
      ['plugins.update', 'security', ['credential-path'], ['plugins.security']],
      ['plugins.enable', 'security', ['credential-path'], ['plugins.security']],
      [
        'plugins.disable',
        'security',
        ['credential-path'],
        ['plugins.security'],
      ],
    ]);
    const security = OPERATION_REGISTRY.permissions.get('plugins.security');
    expect(security?.class).toBe('security');
    expect(ADMIN_SCOPES.security).toBe('qauth:admin:security');
  });

  // #984: the plugin operations take their secrets by the shared rule.
  it('declares the secrets of a configure secret members, sealed with secrets.seal', () => {
    expect(
      OPERATION_REGISTRY.get(PLUGIN_OPERATION_IDS.update)?.secretMembers
    ).toEqual(['/secrets/*']);
    // Their own seal and its permission gave way to the shared one.
    expect(OPERATION_REGISTRY.get('plugins.secrets.seal')).toBeUndefined();
    expect(OPERATION_REGISTRY.get('secrets.seal')?.permissions).toEqual([
      'secrets.seal',
    ]);
    expect(OPERATION_REGISTRY.permissions.isGrantable('plugins.write')).toBe(
      false
    );
    expect(pluginSecretMember('clientSecret')).toBe('/secrets/clientSecret');
  });

  const PATH = {
    realmId: '0190f5a8-7c3e-7d10-8a4b-3c2d1e0f9a8b',
    plugin: 'corp',
  };

  /** The realm's state of the plugin a request was filed against. */
  const stateWith = (
    overrides: Partial<PluginApprovalState> = {}
  ): PluginApprovalState => ({
    plugin: 'corp',
    package: '@example/corp',
    type: 'corp_sso',
    enabled: false,
    config: {},
    secretsSet: [],
    mismatch: null,
    version: 3,
    ...overrides,
  });

  const shown = (
    operationId: string,
    body: unknown,
    state?: PluginApprovalState
  ) => {
    const render = OPERATION_REGISTRY.get(operationId)?.render;
    if (render === undefined) throw new Error(`${operationId} has no renderer`);
    return render({
      operationId,
      method: 'POST',
      params: PATH,
      query: {},
      body,
      state,
    });
  };

  it('shows an approver which secret a configure request sets or clears, never its value', () => {
    const rendered = shown(
      PLUGIN_OPERATION_IDS.update,
      {
        version: 3,
        config: { issuer: 'https://idp.example', clientId: 'qauth' },
        secrets: { clientSecret: { sealed: SEALED }, oldKey: null },
      },
      stateWith({ secretsSet: ['clientSecret', 'otherKey'] })
    );
    expect(rendered).toEqual({
      title:
        'Replace the configuration of the sign-in plugin corp in the realm',
      fields: [
        { label: 'replaces the state of version', value: '3' },
        { label: 'config.clientId added', value: '"qauth"' },
        { label: 'config.issuer added', value: '"https://idp.example"' },
        {
          label: 'secret clientSecret',
          value: 'set to a new sealed value (not shown)',
          before: 'set (not shown)',
        },
        { label: 'secret oldKey', value: 'cleared', before: 'not set' },
        { label: 'secrets kept', value: 'otherKey' },
      ],
    });
    expect(JSON.stringify(rendered)).not.toContain(SEALED);
  });

  it('shows each member a configure changes or removes beside what the realm holds, and names the rest', () => {
    const { fields } = shown(
      PLUGIN_OPERATION_IDS.update,
      {
        version: 3,
        config: { issuer: 'https://new.example', clientId: 'qauth' },
      },
      stateWith({
        enabled: true,
        config: {
          issuer: 'https://idp.example',
          clientId: 'qauth',
          allowedTenants: ['a'],
        },
      })
    );
    expect(fields).toEqual([
      { label: 'replaces the state of version', value: '3' },
      { label: 'config.allowedTenants removed', value: '["a"]' },
      {
        label: 'config.issuer',
        before: '"https://idp.example"',
        value: '"https://new.example"',
      },
      { label: 'config members kept as they are', value: 'clientId' },
    ]);
  });

  it('shows a long config value whole, over as many lines as it takes', () => {
    const domains = Array.from(
      { length: 120 },
      (_, index) => `tenant-${index}.example`
    );
    const before = [...domains.slice(0, 119)];
    const { fields } = shown(
      PLUGIN_OPERATION_IDS.update,
      { version: 3, config: { domains } },
      stateWith({ config: { domains: before } })
    );
    const joined = (label: string) =>
      (fields ?? [])
        .filter((field) => field.label.startsWith(label))
        .map(({ value }) => value)
        .join('');
    expect(joined('config.domains before')).toBe(JSON.stringify(before));
    expect(joined('config.domains after')).toBe(JSON.stringify(domains));
  });

  it('refuses a configure whose lines do not fit an approval', () => {
    const config = Object.fromEntries(
      Array.from({ length: 60 }, (_, index) => [`member${index}`, index])
    );
    expect(
      pluginUpdateLines(stateWith(), { version: 3, config }).problems
    ).toHaveLength(1);
    expect(
      pluginUpdateLines(stateWith(), { version: 3, config: { member: 1 } })
        .problems
    ).toEqual([]);
  });

  it('shows what an enable turns on, and the version a disable acts on', () => {
    expect(
      shown(
        PLUGIN_OPERATION_IDS.enable,
        { version: 4 },
        stateWith({
          version: 4,
          config: { issuer: 'https://idp.example' },
          secretsSet: ['clientSecret'],
        })
      )
    ).toEqual({
      title: 'Enable the sign-in plugin corp in the realm',
      fields: [
        { label: 'acts on the state of version', value: '4' },
        { label: 'package', value: '@example/corp' },
        { label: 'type', value: 'corp_sso' },
        { label: 'config.issuer', value: '"https://idp.example"' },
        { label: 'secrets set', value: 'clientSecret' },
      ],
    });
    expect(shown(PLUGIN_OPERATION_IDS.disable, { version: 4 })).toEqual({
      title: 'Disable the sign-in plugin corp in the realm',
      fields: [{ label: 'acts on the state of version', value: '4' }],
    });
  });
});

describe('the enable and disable body (#600)', () => {
  it.each(['enable', 'disable'] as const)(
    'takes the version of the state a %s acts on, and nothing else',
    (action) => {
      const schema = pluginStateBodySchema(action);
      expect(schema.safeParse({ version: 0 }).success).toBe(true);
      expect(schema.safeParse({ version: 3 }).success).toBe(true);
      // The version is part of the request an approval binds.
      for (const body of [
        undefined,
        null,
        {},
        { version: -1 },
        { version: 1.5 },
        { version: 1, enabled: true },
      ]) {
        expect(schema.safeParse(body).success, JSON.stringify(body)).toBe(
          false
        );
      }
    }
  );
});

describe('the configure body (#600)', () => {
  it('takes plain members under config and sealed secrets by path, set or cleared', async () => {
    const schema = pluginConfigBodySchema(await installed());
    expect(
      schema.safeParse({
        version: 0,
        config: { issuer: 'https://idp.example', clientId: 'qauth' },
        secrets: { clientSecret: { sealed: SEALED } },
      }).success
    ).toBe(true);
    expect(
      schema.safeParse({
        version: 2,
        config: {},
        secrets: { clientSecret: null },
      }).success
    ).toBe(true);
    // The version it replaces is part of the request an approval binds.
    expect(
      schema.safeParse({ config: {}, secrets: { clientSecret: null } }).success
    ).toBe(false);
  });

  it('holds every secret member to the sealed-value schema, as the boot check reads it', async () => {
    expect(
      secretMemberSchemaProblem(
        pluginConfigBodySchema(await installed()),
        '/secrets/*'
      )
    ).toBeUndefined();
  });

  it('refuses a secret in the clear, so the request an approval stores holds none', async () => {
    const schema = pluginConfigBodySchema(await installed());
    for (const value of [
      SECRET,
      { sealed: SECRET },
      { sealed: SEALED, value: SECRET },
    ]) {
      expect(
        schema.safeParse({
          version: 0,
          config: {},
          secrets: { clientSecret: value },
        }).success
      ).toBe(false);
    }
  });

  it("refuses an installed plugin's secret member under config, so no approval holds one in the clear", async () => {
    const schema = pluginConfigBodySchema(await installed());
    for (const config of [
      { clientSecret: SECRET },
      { clientSecret: SECRET, a: 1 },
    ]) {
      const parsed = schema.safeParse({ version: 0, config });
      expect(parsed.success).toBe(false);
      expect(parsed.error?.issues.map((issue) => issue.message)).toEqual([
        'config holds a secret member: seal it with secrets.seal and send it under secrets',
      ]);
    }
  });

  it.each([
    [
      'a member other than version, config and secrets',
      { version: 0, config: {}, code: 'x' },
    ],
    [
      'an empty sealed value',
      { version: 0, config: {}, secrets: { clientSecret: { sealed: '' } } },
    ],
    [
      'a secret that is not sealed',
      { version: 0, config: {}, secrets: { clientSecret: 42 } },
    ],
    ['a config that is not an object', { version: 0, config: ['a'] }],
    [
      'a config too large',
      { version: 0, config: { blob: 'x'.repeat(17 * 1024) } },
    ],
    ['a negative version', { version: -1, config: {} }],
  ])('refuses %s', async (_case, body) => {
    expect(
      pluginConfigBodySchema(await installed()).safeParse(body).success
    ).toBe(false);
  });
});

describe('a configure that changes where the plugin sends (#600)', () => {
  const before = {
    issuer: 'https://idp.example',
    tokenEndpoint: 'https://idp.example/token',
    clientId: 'qauth',
    mtls: { certUrls: ['https://certs.example/a'] },
  };

  it('names each URL member that is new or names another origin', () => {
    expect(
      newUrlDestinations(before, {
        ...before,
        tokenEndpoint: 'https://attacker.example/token',
      })
    ).toEqual(['tokenEndpoint']);
    expect(
      newUrlDestinations(before, {
        ...before,
        jwksUri: 'http://idp.example/jwks',
      })
    ).toEqual(['jwksUri']);
    expect(
      newUrlDestinations(before, {
        ...before,
        mtls: {
          certUrls: ['https://certs.example/a', 'https://other.example/b'],
        },
      })
    ).toEqual(['mtls.certUrls[1]']);
    // A URL member that was not a URL before is new too.
    expect(
      newUrlDestinations(
        { ...before, clientId: 'qauth' },
        { ...before, clientId: 'https://x.example' }
      )
    ).toEqual(['clientId']);
    // A member whose name spells another one's path stands for itself alone.
    const nested = { endpoints: { token: 'https://idp.example/token' } };
    expect(
      newUrlDestinations(nested, {
        endpoints: { token: 'https://other.example/token' },
        'endpoints.token': 'https://idp.example/token',
      })
    ).toEqual(['endpoints.token', '["endpoints.token"]']);
    expect(
      newUrlDestinations(
        { list: ['https://idp.example/a'] },
        {
          list: ['https://other.example/a'],
          'list[0]': 'https://idp.example/a',
        }
      )
    ).toEqual(['list[0]', '["list[0]"]']);
    // Two endpoints swapped each name another origin.
    expect(
      newUrlDestinations(
        { a: 'https://one.example', b: 'https://two.example' },
        { a: 'https://two.example', b: 'https://one.example' }
      )
    ).toEqual(['a', 'b']);
  });

  it('lets a configure keep the origins, change a path or a plain member, or drop a URL', () => {
    expect(newUrlDestinations(before, before)).toEqual([]);
    expect(
      newUrlDestinations(before, {
        ...before,
        tokenEndpoint: 'https://idp.example/oauth2/token',
        issuer: 'https://idp.example/',
        clientId: 'other',
      })
    ).toEqual([]);
    const without: Record<string, unknown> = { ...before };
    delete without['tokenEndpoint'];
    expect(newUrlDestinations(before, without)).toEqual([]);
    // Not a destination: another scheme, or not a URL at all.
    expect(
      newUrlDestinations(before, {
        ...before,
        logo: 'data:image/png;base64,AA',
        note: 'see docs',
      })
    ).toEqual([]);
  });
});

describe('a configure that changes a member the plugin sends its secrets by (#1031, #950)', () => {
  const REALM_ID = '0190f5a8-7c3e-7d10-8a4b-3c2d1e0f9a8b';
  const STORED = { tenant: 'alpha', clientId: 'qauth' };
  const TOKEN = `${exampleTenantIssuer('alpha')}/oauth/token`;
  const REFUSAL =
    'The configuration sends the plugin to a new destination (a member that decides where the plugin sends its secrets changes), and the stored secret "clientSecret" was set for the old one: seal it again with secrets.seal and send it under secrets';

  async function described(packageName: string, module: unknown) {
    const { descriptions } = await loadDeploymentAuthMethodPlugins(
      { info: () => undefined, warn: () => undefined },
      {
        packages: [packageName],
        pluginApiEnabled: true,
        nodeEnv: 'test',
        loadCode: false,
      },
      fixturePluginPackages({ [packageName]: module })
    );
    const [plugin] = descriptions.installed;
    if (plugin === undefined)
      throw new Error(`${packageName} was not described`);
    return plugin;
  }

  const tenantPreset = () =>
    described(EXAMPLE_TENANT_PRESET_PACKAGE, exampleTenantPresetPackage());

  /** The realm's row of the tenant preset, its client secret stored. */
  function rowWith(config: Record<string, unknown>) {
    return {
      realmId: REALM_ID,
      pluginId: EXAMPLE_TENANT_PRESET_ID,
      pluginPackage: EXAMPLE_TENANT_PRESET_PACKAGE,
      pluginType: EXAMPLE_TENANT_PRESET_TYPE,
      enabled: true,
      config,
      secrets: { clientSecret: SEALED },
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
  }

  function refusal(run: () => void): string | undefined {
    try {
      run();
    } catch (error) {
      expect(error).toBeInstanceOf(BadRequestError);
      return (error as Error).message;
    }
    return undefined;
  }

  it('refuses a new tenant or token endpoint path while the stored secret is kept, naming it and no value', async () => {
    const plugin = await tenantPreset();
    expect(plugin.secretDestinationMembers).toEqual([
      'tenant',
      'tokenEndpoint',
    ]);
    for (const [stored, config] of [
      [STORED, { ...STORED, tenant: 'beta' }],
      [STORED, { ...STORED, tokenEndpoint: TOKEN }],
      [
        { ...STORED, tokenEndpoint: TOKEN },
        { ...STORED, tokenEndpoint: `${TOKEN}-2` },
      ],
      [{ ...STORED, tokenEndpoint: TOKEN }, STORED],
    ]) {
      expect(
        refusal(() =>
          requireKeptSecretsAtDestination(
            plugin,
            rowWith(defined(stored)),
            defined(config),
            {}
          )
        )
      ).toBe(REFUSAL);
    }
  });

  it('keeps the stored secret when neither changes, or the secret is set again', async () => {
    const plugin = await tenantPreset();
    const withToken = { ...STORED, tokenEndpoint: TOKEN };
    expect(() =>
      requireKeptSecretsAtDestination(
        plugin,
        rowWith(withToken),
        { ...withToken, clientId: 'qauth-2' },
        {}
      )
    ).not.toThrow();
    // A secret the request sets is not kept, wherever the config now sends it.
    expect(() =>
      requireKeptSecretsAtDestination(
        plugin,
        rowWith(STORED),
        { ...STORED, tenant: 'beta' },
        { clientSecret: { sealed: SEALED } }
      )
    ).not.toThrow();
    // Nothing stored, nothing kept.
    expect(() =>
      requireKeptSecretsAtDestination(
        plugin,
        undefined,
        { ...STORED, tenant: 'beta' },
        {}
      )
    ).not.toThrow();
  });

  const CORP_CONFIG = { issuer: 'https://idp.example', clientId: 'qauth' };

  /** The realm's row of the fixture plugin `corp`, its client secret stored. */
  function corpRow(config: Record<string, unknown>) {
    return {
      ...rowWith(config),
      pluginId: 'corp',
      pluginPackage: '@example/corp',
      pluginType: 'corp_sso',
    };
  }

  const corpWith = (members: Record<string, unknown>) =>
    described('@example/corp', {
      authMethod: {
        ...fixturePluginMethod({ type: 'corp_sso', id: 'corp' }),
        ...members,
      },
    });

  // Review of #1056: a secret member the plugin routes by, replaced while
  // another secret is kept, moves the kept one as a plain member does.
  it('counts a secret member the plugin routes by, set or cleared, as a new destination', async () => {
    const routed = await corpWith({
      configSchema: z.object({
        issuer: z.url(),
        clientId: z.string().min(1),
        clientSecret: z.string().min(1).meta({ writeOnly: true }),
        routing: z
          .object({
            key: z.string().min(1).meta({ writeOnly: true }).optional(),
          })
          .optional(),
        note: z.string().meta({ writeOnly: true }).optional(),
      }),
      secretDestinationMembers: ['routing'],
    });
    expect(routed.secretPaths).toEqual(['clientSecret', 'routing.key', 'note']);
    const row = {
      ...corpRow(CORP_CONFIG),
      secrets: { clientSecret: SEALED, 'routing.key': SEALED },
    };
    const configure = (changes: Record<string, unknown>) =>
      refusal(() =>
        requireKeptSecretsAtDestination(routed, row, CORP_CONFIG, changes)
      );
    expect(configure({ 'routing.key': { sealed: SEALED } })).toBe(REFUSAL);
    expect(configure({ 'routing.key': null })).toBe(REFUSAL);
    // Another secret the plugin does not route by, or none at all, moves nothing.
    expect(configure({ note: { sealed: SEALED } })).toBeUndefined();
    expect(configure({})).toBeUndefined();
    // Nothing is stored under the member: clearing it changes nothing.
    expect(
      refusal(() =>
        requireKeptSecretsAtDestination(
          routed,
          corpRow(CORP_CONFIG),
          CORP_CONFIG,
          {
            'routing.key': null,
          }
        )
      )
    ).toBeUndefined();
  });

  // The server's client sends a preset's secret where the preset's code says,
  // which the admin side cannot read (#950).
  it('takes any change for a new destination in a preset that names no member', async () => {
    const { secretDestinationMembers: _named, ...preset } =
      signedSecretPreset();
    const plugin = await described(SIGNED_SECRET_PRESET_PACKAGE, {
      upstreamOidcPreset: preset,
    });
    expect(plugin.secretDestinationMembers).toBeUndefined();
    const row = {
      ...rowWith({ servicesId: 'com.example.signin' }),
      pluginId: plugin.id,
      pluginPackage: plugin.package,
      pluginType: plugin.type,
    };
    const configure = (config: Record<string, unknown>) =>
      refusal(() => requireKeptSecretsAtDestination(plugin, row, config, {}));
    expect(
      configure({ servicesId: 'com.example.signin', teamId: 'TEAM123456' })
    ).toBe(REFUSAL);
    expect(configure({ servicesId: 'com.example.signin' })).toBeUndefined();

    // One that says no member moves it is taken at its word.
    const named = await described(
      SIGNED_SECRET_PRESET_PACKAGE,
      signedSecretPresetPackage()
    );
    expect(
      refusal(() =>
        requireKeptSecretsAtDestination(
          named,
          row,
          { servicesId: 'com.example.signin', teamId: 'TEAM123456' },
          {}
        )
      )
    ).toBeUndefined();
  });

  it('holds every plugin to the URL rule too, which naming members never lifts', async () => {
    const moved = { ...CORP_CONFIG, issuer: 'https://attacker.example' };
    const urlRule =
      'The configuration sends the plugin to a new destination (a member that holds a URL is new or names another origin), and the stored secret "clientSecret" was set for the old one: seal it again with secrets.seal and send it under secrets';
    const none = await corpWith({ secretDestinationMembers: [] });
    const [plain] = await installed();
    assert.isDefined(plain);
    expect(plain.secretDestinationMembers).toBeUndefined();
    for (const plugin of [none, plain]) {
      const row = corpRow(CORP_CONFIG);
      expect(
        refusal(() => requireKeptSecretsAtDestination(plugin, row, moved, {}))
      ).toBe(undefined);
      expect(
        refusal(() => requireKeptSecretsStay(plugin, row, moved, {}))
      ).toBe(urlRule);
      // Nothing moved, or the secret set again: kept, or not kept at all.
      expect(
        refusal(() => requireKeptSecretsStay(plugin, row, CORP_CONFIG, {}))
      ).toBeUndefined();
      expect(
        refusal(() =>
          requireKeptSecretsStay(plugin, row, moved, {
            clientSecret: { sealed: SEALED },
          })
        )
      ).toBeUndefined();
    }
  });
});

describe('the plugin representation (#600)', () => {
  it('shows a plugin a realm never configured as off, with no config and no secret set', async () => {
    const [plugin] = await installed();
    assert.isDefined(plugin);
    expect(pluginResource(plugin, undefined)).toEqual({
      name: 'corp',
      type: 'corp_sso',
      package: '@example/corp',
      firstParty: false,
      contract: 'qauth-auth-method/1-rc.1',
      displayName: 'Fixture provider',
      enabled: false,
      config: {},
      secrets: [{ path: 'clientSecret', set: false }],
      configuredBy: null,
      mismatch: null,
      version: 0,
    });
  });

  it('never shows a member the plugin now marks secret, even one stored as plain before', async () => {
    const [plugin] = await installed();
    assert.isDefined(plugin);
    const resource = pluginResource(plugin, {
      realmId: '0190f5a8-7c3e-7d10-8a4b-3c2d1e0f9a8b',
      pluginId: 'corp',
      pluginPackage: '@example/corp',
      pluginType: 'corp_sso',
      enabled: false,
      config: { clientId: 'qauth', clientSecret: SECRET },
      secrets: {},
      version: 2,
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
    });
    expect(resource.config).toEqual({ clientId: 'qauth' });
    expect(JSON.stringify(resource)).not.toContain(SECRET);
  });

  it('says a secret holds a value and never shows it, nor its ciphertext', async () => {
    const [plugin] = await installed();
    assert.isDefined(plugin);
    const ciphertext = 'v1.kid-1.aXY.Y2lwaGVydGV4dA';
    const resource = pluginResource(plugin, {
      realmId: '0190f5a8-7c3e-7d10-8a4b-3c2d1e0f9a8b',
      pluginId: 'corp',
      pluginPackage: '@example/corp',
      pluginType: 'corp_sso',
      enabled: true,
      config: { issuer: 'https://idp.example', clientId: 'qauth' },
      secrets: { clientSecret: ciphertext },
      version: 3,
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
    });
    expect(resource).toMatchObject({
      enabled: true,
      config: { issuer: 'https://idp.example', clientId: 'qauth' },
      secrets: [{ path: 'clientSecret', set: true }],
      configuredBy: { package: '@example/corp', type: 'corp_sso' },
      mismatch: null,
      version: 3,
    });
    expect(JSON.stringify(resource)).not.toContain(ciphertext);
  });

  // #949: a state another package or type wrote is not this plugin's.
  it.each([
    [
      'another package wrote',
      '@example/other-corp',
      'corp_sso',
      'package_changed',
    ],
    [
      'this package wrote under another type',
      '@example/corp',
      'corp_sso_v1',
      'type_changed',
    ],
    ['a release before #949 wrote', null, null, 'package_unrecorded'],
  ] as const)(
    'shows a state %s as off, holding no secret, and says why',
    async (_case, pluginPackage, pluginType, mismatch) => {
      const [plugin] = await installed();
      assert.isDefined(plugin);
      const resource = pluginResource(plugin, {
        realmId: '0190f5a8-7c3e-7d10-8a4b-3c2d1e0f9a8b',
        pluginId: 'corp',
        pluginPackage,
        pluginType,
        enabled: true,
        config: { issuer: 'https://idp.example', clientId: 'qauth' },
        secrets: { clientSecret: 'v1.kid-1.aXY.Y2lwaGVydGV4dA' },
        version: 4,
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
      });
      expect(resource).toMatchObject({
        name: 'corp',
        package: '@example/corp',
        type: 'corp_sso',
        enabled: false,
        config: { issuer: 'https://idp.example', clientId: 'qauth' },
        secrets: [{ path: 'clientSecret', set: false }],
        configuredBy:
          pluginPackage === null
            ? null
            : { package: pluginPackage, type: pluginType },
        mismatch,
        version: 4,
      });
    }
  );

  it('keeps the state of a new version of the same package, under the same type', async () => {
    const [plugin] = await installed();
    // What a version bump changes: never the package or the type.
    const upgraded = {
      ...defined(plugin),
      displayName: 'Fixture provider 2',
    };
    const resource = pluginResource(upgraded, {
      realmId: '0190f5a8-7c3e-7d10-8a4b-3c2d1e0f9a8b',
      pluginId: 'corp',
      pluginPackage: '@example/corp',
      pluginType: 'corp_sso',
      enabled: true,
      config: { issuer: 'https://idp.example', clientId: 'qauth' },
      secrets: { clientSecret: 'v1.kid-1.aXY.Y2lwaGVydGV4dA' },
      version: 5,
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
    });
    expect(resource).toMatchObject({
      displayName: 'Fixture provider 2',
      enabled: true,
      secrets: [{ path: 'clientSecret', set: true }],
      mismatch: null,
    });
  });
});

describe('the plugin routes in the admin OpenAPI document (#600)', () => {
  it("pass the API conventions against the server's own registry", async () => {
    const [
      { default: Fastify },
      { default: swagger },
      zod,
      { adminOpenapiOptions },
      pipeline,
    ] = await Promise.all([
      import('fastify'),
      import('@fastify/swagger'),
      import('fastify-type-provider-zod'),
      import('../openapi-options'),
      import('../pipeline'),
    ]);
    const { checkApiConventions } =
      await import('../../api-conventions/openapi-conventions');
    const { authMethodPluginDescriptions } =
      await import('../../helpers/auth-method-plugins');
    const { pluginRoutes } = await import('./routes');

    const app = Fastify({ logger: false });
    try {
      app.setValidatorCompiler(zod.validatorCompiler);
      app.setSerializerCompiler(zod.serializerCompiler);
      app.decorate(
        'authMethodPluginDescriptions',
        authMethodPluginDescriptions(await installed())
      );
      await app.register(swagger, adminOpenapiOptions);
      const uncounted: AdminRateLimitCheck = async () => ({
        isAllowed: true,
        key: 'uncounted',
      });
      await app.register(pipeline.adminPipeline, {
        registry: OPERATION_REGISTRY,
        refusalsByAddress: uncounted,
        tokenRefusalsByAddress: uncounted,
        callsBySubject: uncounted,
        routes: async (scope) => {
          await scope.register(pluginRoutes);
        },
      });
      await app.ready();

      const document = app.swagger() as { paths: Record<string, unknown> };
      expect(Object.keys(document.paths).sort()).toEqual([
        '/admin/v1-rc.0/realms/{realmId}/plugins',
        '/admin/v1-rc.0/realms/{realmId}/plugins/{plugin}',
        '/admin/v1-rc.0/realms/{realmId}/plugins/{plugin}/config',
        '/admin/v1-rc.0/realms/{realmId}/plugins/{plugin}/disable',
        '/admin/v1-rc.0/realms/{realmId}/plugins/{plugin}/enable',
      ]);
      const report = checkApiConventions(document, {
        operations: OPERATION_REGISTRY,
      });
      expect(report.violations).toEqual([]);
      expect(report.checkedOperations).toBe(5);
    } finally {
      await app.close();
    }
  });
});
