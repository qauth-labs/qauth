import { CONFIG_KEY_REGISTRY, type ConfigKey } from '@qauth-labs/server-config';
import { EXPERIMENTAL_ITEMS } from '@qauth-labs/shared-stability';
import { describe, expect, it, vi } from 'vitest';

vi.mock('../../../config/env', () => ({
  env: {
    NODE_ENV: 'test',
    WALLET_FEDERATION_ENABLED: false,
    PLUGIN_API_ENABLED: false,
  },
}));

import { defined } from '@qauth-labs/shared-testing/defined';

import { OPERATION_REGISTRY } from '../../helpers/admin-operations';
import {
  PERMISSION_REGISTRY,
  withinCallerRealm,
} from '../../helpers/admin-permissions';
import { BUILT_IN_ROLES } from '../../helpers/admin-roles';
import { scopesOf } from '../change-preview';
import type { AdminRateLimitCheck } from '../pipeline';
import { SERVER_INFO_OPERATION_IDS } from './operations';
import {
  buildServerInfo,
  deploymentSwitches,
  isDeploymentSwitch,
} from './server-info';

/**
 * The server-info operation (#677, ADR-020 §3): a read under
 * `qauth:admin:read` that only an operator-realm admin may make, since it
 * describes the whole deployment; its answer lists the deployment switches
 * and never a secret, a realm seed or a setting of a development stack; and
 * its route passes the API conventions.
 */

const SERVER_INFO_PATH = '/admin/v1-rc.0/realms/{realmId}/server-info';

type Doc = {
  paths: Record<string, Record<string, Record<string, unknown>>>;
  components?: { schemas?: Record<string, Record<string, unknown>> };
};

/** The admin OpenAPI document with the server-info route alone. */
async function serverInfoDocument(): Promise<Doc> {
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
  const { serverInfoRoutes } = await import('./routes');

  const app = Fastify({ logger: false });
  try {
    app.setValidatorCompiler(zod.validatorCompiler);
    app.setSerializerCompiler(zod.serializerCompiler);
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
        await scope.register(serverInfoRoutes);
      },
    });
    await app.ready();
    return structuredClone(app.swagger()) as unknown as Doc;
  } finally {
    await app.close();
  }
}

/** A registry entry, with the fields a test does not care about filled in. */
function key(
  overrides: Partial<ConfigKey> & Pick<ConfigKey, 'name'>
): ConfigKey {
  return {
    tier: 'advanced',
    role: 'deployment',
    seeds: undefined,
    secret: false,
    default: 'false',
    since: '0.1.0',
    aliases: [],
    docs: `What ${overrides.name} does.`,
    owner: 'core',
    experimentalValues: [],
    developmentOnly: false,
    digest: 'shared',
    digestRoles: undefined,
    ...overrides,
  } as ConfigKey;
}

describe('the server-info operation (#677)', () => {
  it('is a read that needs serverInfo.read, under qauth:admin:read', () => {
    const operation = OPERATION_REGISTRY.get(SERVER_INFO_OPERATION_IDS.get);
    expect(operation).toMatchObject({
      class: 'read',
      effects: [],
      permissions: ['serverInfo.read'],
    });
    expect(PERMISSION_REGISTRY.get('serverInfo.read')?.class).toBe('read');
    expect(scopesOf(operation?.permissions ?? [], PERMISSION_REGISTRY)).toEqual(
      ['qauth:admin:read']
    );
  });

  it('is open to every built-in role that reads in the operator realm, and to no realm-local admin', () => {
    for (const role of Object.values(BUILT_IN_ROLES)) {
      if (!role.classes.includes('read')) continue;
      expect(role.permissionIds, role.name).toContain('serverInfo.read');
    }
    expect(PERMISSION_REGISTRY.isOperatorRealmOnly('serverInfo.read')).toBe(
      true
    );
    const held = new Set(BUILT_IN_ROLES['security-admin'].permissionIds);
    expect(
      withinCallerRealm(held, true, PERMISSION_REGISTRY).has('serverInfo.read')
    ).toBe(true);
    expect(
      withinCallerRealm(held, false, PERMISSION_REGISTRY).has('serverInfo.read')
    ).toBe(false);
  });

  describe('its answer', () => {
    it('lists the deployment switches with the values this process runs', () => {
      const registry = [
        key({ name: 'WIDGETS_ENABLED', default: 'true' }),
        key({ name: 'GADGETS_ENABLED' }),
      ];
      expect(
        deploymentSwitches(registry, {
          WIDGETS_ENABLED: false,
          GADGETS_ENABLED: true,
        })
      ).toEqual([
        {
          name: 'WIDGETS_ENABLED',
          enabled: false,
          enabledByDefault: true,
          description: 'What WIDGETS_ENABLED does.',
        },
        {
          name: 'GADGETS_ENABLED',
          enabled: true,
          enabledByDefault: false,
          description: 'What GADGETS_ENABLED does.',
        },
      ]);
    });

    it('lists no secret, no realm seed, no development key and nothing but an on/off switch', () => {
      const registry = [
        key({ name: 'SECRET_ENABLED', secret: true }),
        key({
          name: 'SEED_ENABLED',
          role: 'realm-seed',
          seeds: 'widgets.enabled',
        }),
        key({ name: 'DEV_ENABLED', developmentOnly: true }),
        key({ name: 'WIDGET_COUNT', default: '3' }),
        key({ name: 'WIDGET_HOST', default: null }),
        key({
          name: 'COMPUTED_ENABLED',
          default: { computed: 'on in production' },
        }),
      ];
      const config = {
        SECRET_ENABLED: true,
        SEED_ENABLED: true,
        DEV_ENABLED: true,
        WIDGET_COUNT: 3,
        WIDGET_HOST: 'widgets.example.com',
        COMPUTED_ENABLED: true,
      };
      expect(registry.filter(isDeploymentSwitch)).toEqual([]);
      expect(deploymentSwitches(registry, config)).toEqual([]);
    });

    it('leaves out a switch the parsed configuration does not hold as a boolean', () => {
      const registry = [key({ name: 'WIDGETS_ENABLED' })];
      expect(deploymentSwitches(registry, {})).toEqual([]);
      expect(deploymentSwitches(registry, { WIDGETS_ENABLED: 'true' })).toEqual(
        []
      );
    });

    it("lists the registry's own switches, none of them a secret", () => {
      const switches = CONFIG_KEY_REGISTRY.filter(isDeploymentSwitch);
      expect(switches.map((entry) => entry.name)).toEqual(
        expect.arrayContaining([
          'WEBAUTHN_ENABLED',
          'ADMIN_API_ENABLED',
          'DPOP_ENABLED',
        ])
      );
      expect(switches.every((entry) => !entry.secret)).toBe(true);
    });

    it('carries the version and each experimental feature with its docs link', () => {
      const item = EXPERIMENTAL_ITEMS.find(
        (entry) => entry.id === 'plugin-api'
      );
      if (item === undefined)
        throw new Error('plugin-api is missing from the registry');
      const info = buildServerInfo({
        version: '0.4.0',
        registry: [],
        config: {},
        experimental: [item],
        agentBearerLeafResources: ['https://mcp.example.com/notes'],
      });
      expect(info).toEqual({
        version: '0.4.0',
        switches: [],
        agentBearerLeafResources: ['https://mcp.example.com/notes'],
        experimental: [
          {
            feature: 'plugin-api',
            title: item.title,
            description: item.description,
            docs: expect.stringMatching(
              /^https:\/\/docs\.qauth\.dev\/.+#plugin-api$/
            ),
          },
        ],
      });
    });
  });

  describe('in the admin OpenAPI document', () => {
    it('is an experimental read of the deployment that passes the API conventions', async () => {
      const document = await serverInfoDocument();
      expect(Object.keys(document.paths)).toEqual([SERVER_INFO_PATH]);
      const get = defined(document.paths[SERVER_INFO_PATH]?.['get']);
      expect(get).toMatchObject({
        operationId: SERVER_INFO_OPERATION_IDS.get,
        'x-qauth-class': 'read',
        'x-qauth-permission': 'serverInfo.read',
        'x-qauth-stability': 'experimental',
      });
      expect(Object.keys(get['responses'] as object)).toEqual(
        expect.arrayContaining(['200', '400', '401', '403', '404'])
      );
      expect(document.components?.schemas?.['AdminServerInfo']).toMatchObject({
        required: [
          'version',
          'switches',
          'agentBearerLeafResources',
          'experimental',
        ],
      });
      const { checkApiConventions } =
        await import('../../api-conventions/openapi-conventions');
      const report = checkApiConventions(document, {
        operations: OPERATION_REGISTRY,
      });
      expect(report.violations).toEqual([]);
      expect(report.checkedOperations).toBe(1);
    });
  });
});
