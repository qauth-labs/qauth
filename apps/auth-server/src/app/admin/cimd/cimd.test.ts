import { describe, expect, it, vi } from 'vitest';

vi.mock('../../../config/env', () => ({
  env: {
    NODE_ENV: 'test',
    WALLET_FEDERATION_ENABLED: false,
    PLUGIN_API_ENABLED: false,
  },
}));

const { validateCimdUrl } = vi.hoisted(() => ({ validateCimdUrl: vi.fn() }));
vi.mock('../../helpers/cimd-validation', () => ({ validateCimdUrl }));

const REALM = { id: '018f2d6e-8a8b-7c3d-9e0f-1a2b3c4d5e6f', name: 'acme' };
vi.mock('../pipeline', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../pipeline')>()),
  requestAdminCaller: () => ({ targetRealm: REALM }),
  adminTransaction: () => {
    throw new Error('the validation reads nothing in the admin transaction');
  },
}));

import { defined } from '@qauth-labs/shared-testing/defined';

import { OPERATION_REGISTRY } from '../../helpers/admin-operations';
import { PERMISSION_REGISTRY } from '../../helpers/admin-permissions';
import { BUILT_IN_ROLES } from '../../helpers/admin-roles';
import { scopesOf } from '../change-preview';
import type { AdminRateLimitCheck } from '../pipeline';
import { CIMD_OPERATION_IDS } from './operations';

/**
 * The admin API's CIMD validator (#604, ADR-020 §3): a read under
 * `clients.read` that runs the developer API's validator against the realm
 * the path names, before the call's admin transaction so its fetch holds no
 * database connection, and answers its findings alone; and its route passes
 * the API conventions.
 */

const CIMD_VALIDATE_PATH = '/admin/v1-rc.0/realms/{realmId}/cimd/validate';

type Doc = {
  paths: Record<string, Record<string, Record<string, unknown>>>;
};

/** The admin OpenAPI document with the validator's route alone. */
async function cimdDocument(): Promise<Doc> {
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
  const { cimdRoutes } = await import('./routes');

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
        await scope.register(cimdRoutes);
      },
    });
    await app.ready();
    return structuredClone(app.swagger()) as unknown as Doc;
  } finally {
    await app.close();
  }
}

describe('the CIMD validator of the admin API (#604)', () => {
  it('is a read that needs clients.read, under qauth:admin:read', () => {
    const operation = OPERATION_REGISTRY.get(CIMD_OPERATION_IDS.validate);
    expect(operation).toMatchObject({
      class: 'read',
      effects: [],
      permissions: ['clients.read'],
    });
    expect(scopesOf(operation?.permissions ?? [], PERMISSION_REGISTRY)).toEqual(
      ['qauth:admin:read']
    );
  });

  it('is open to every built-in role that reads, in its own realm too', () => {
    for (const role of Object.values(BUILT_IN_ROLES)) {
      if (!role.classes.includes('read')) continue;
      expect(role.permissionIds, role.name).toContain('clients.read');
    }
    expect(PERMISSION_REGISTRY.isOperatorRealmOnly('clients.read')).toBe(false);
  });

  it("runs the validator on the path's realm before the call's transaction, and answers only its findings", async () => {
    const [{ default: Fastify }, zod] = await Promise.all([
      import('fastify'),
      import('fastify-type-provider-zod'),
    ]);
    const { cimdRoutes } = await import('./routes');
    validateCimdUrl.mockResolvedValueOnce({
      verdict: 'refused',
      findings: [
        {
          code: 'redirect_uri_http_not_loopback',
          severity: 'error',
          field: 'redirect_uris[0]',
          message:
            'The redirect URI uses plain http to a host that is not a loopback address.',
          hint: 'Use https.',
          reason: 'the engine’s own words, never answered',
        },
      ],
      document: { client_id: 'never answered' },
    });

    const app = Fastify({ logger: false });
    try {
      app.setValidatorCompiler(zod.validatorCompiler);
      app.setSerializerCompiler(zod.serializerCompiler);
      app.decorate('adminApi', { registry: OPERATION_REGISTRY } as never);
      await app.register(cimdRoutes);
      const response = await app.inject({
        method: 'POST',
        url: `/admin/v1-rc.0/realms/${REALM.id}/cimd/validate`,
        payload: { url: 'https://app.example.com/oauth/client.json' },
      });

      expect(response.statusCode).toBe(200);
      expect(response.headers['cache-control']).toBe('no-store');
      expect(response.json()).toEqual({
        verdict: 'refused',
        findings: [
          {
            code: 'redirect_uri_http_not_loopback',
            severity: 'error',
            field: 'redirect_uris[0]',
            message:
              'The redirect URI uses plain http to a host that is not a loopback address.',
            hint: 'Use https.',
          },
        ],
      });
      expect(validateCimdUrl).toHaveBeenCalledWith(
        expect.anything(),
        REALM,
        'https://app.example.com/oauth/client.json'
      );
    } finally {
      await app.close();
    }
  });

  it('refuses a body that is not one URL, before anything is fetched', async () => {
    const [{ default: Fastify }, zod] = await Promise.all([
      import('fastify'),
      import('fastify-type-provider-zod'),
    ]);
    const { cimdRoutes } = await import('./routes');
    validateCimdUrl.mockClear();
    const app = Fastify({ logger: false });
    try {
      app.setValidatorCompiler(zod.validatorCompiler);
      app.setSerializerCompiler(zod.serializerCompiler);
      app.decorate('adminApi', { registry: OPERATION_REGISTRY } as never);
      await app.register(cimdRoutes);
      for (const payload of [
        {},
        { url: '' },
        { url: 'https://a.example/c', extra: 1 },
      ]) {
        const response = await app.inject({
          method: 'POST',
          url: `/admin/v1-rc.0/realms/${REALM.id}/cimd/validate`,
          payload,
        });
        expect(response.statusCode, JSON.stringify(payload)).toBe(400);
      }
      expect(validateCimdUrl).not.toHaveBeenCalled();
    } finally {
      await app.close();
    }
  });

  describe('in the admin OpenAPI document', () => {
    it('is an experimental read that passes the API conventions', async () => {
      const document = await cimdDocument();
      expect(Object.keys(document.paths)).toEqual([CIMD_VALIDATE_PATH]);
      const post = defined(document.paths[CIMD_VALIDATE_PATH]?.['post']);
      expect(post).toMatchObject({
        operationId: CIMD_OPERATION_IDS.validate,
        'x-qauth-class': 'read',
        'x-qauth-permission': 'clients.read',
        'x-qauth-stability': 'experimental',
      });
      expect(Object.keys(post['responses'] as object)).toEqual(
        expect.arrayContaining(['200', '400', '401', '403', '404'])
      );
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
