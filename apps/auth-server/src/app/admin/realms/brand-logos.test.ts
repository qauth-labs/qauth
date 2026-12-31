import { defined } from '@qauth-labs/shared-testing/defined';
import type { FastifyRequest } from 'fastify';
import { describe, expect, it, vi } from 'vitest';

import { OPERATION_REGISTRY } from '../../helpers/admin-operations';
import { BUILT_IN_ROLES } from '../../helpers/admin-roles';
import { UnprocessableContentError } from '../../helpers/api-request-errors';
import { ContentTooLargeError } from '../../helpers/interaction-errors';
import { PngImageError } from '../images/png-upload';
import type { AdminRateLimitCheck } from '../pipeline';
import { BRAND_LOGO_MAX_UPLOAD_BYTES } from './brand-logo-image';
import {
  BRAND_LOGO_OPERATION_IDS,
  NO_BRAND_LOGO_VERSION,
} from './brand-logo-operations';
import {
  auditedLogo,
  BRAND_LOGO_UPLOAD_BODY_LIMIT,
  logoRefusal,
} from './brand-logo-routes';

/**
 * The brand logo operations of the admin API (#695), without a listener:
 * their classification and permissions, who holds those, how a refused
 * upload is answered, what the audit row records, and the routes against
 * the API conventions. The routes behind the pipeline, the stored rows and
 * the audit log are exercised against real containers in
 * `admin-brand-logos.integration.test.ts`.
 */

const REALM = '018f2d6e-8a8b-7c3d-9e0f-1a2b3c4d5e6f';

const operation = (id: string) => {
  const found = OPERATION_REGISTRY.get(id);
  if (found === undefined) throw new Error(`${id} is not registered`);
  return found;
};

describe('the brand logo operations in the registry (#695)', () => {
  it('reads with realms.read, and uploads and deletes as writes with realms.policies.write', () => {
    expect(
      Object.values(BRAND_LOGO_OPERATION_IDS).map((id) => {
        const entry = operation(id);
        return [entry.id, entry.class, entry.effects, entry.permissions];
      })
    ).toEqual([
      ['realms.brand.logos.list', 'read', [], ['realms.read']],
      ['realms.brand.logos.get', 'read', [], ['realms.read']],
      ['realms.brand.logos.put', 'write', [], ['realms.policies.write']],
      ['realms.brand.logos.delete', 'write', [], ['realms.policies.write']],
    ]);
    for (const id of Object.values(BRAND_LOGO_OPERATION_IDS)) {
      expect(operation(id).classify, id).toBeUndefined();
      expect(operation(id).render, id).toBeUndefined();
      expect(operation(id).loadState, id).toEqual(
        id === BRAND_LOGO_OPERATION_IDS.put ? expect.any(Function) : undefined
      );
    }
  });

  it('binds an upload to the logo it replaces: its SHA-256, or none', async () => {
    const put = operation(BRAND_LOGO_OPERATION_IDS.put);
    const TX = { name: 'tx' };
    const listByRealm = vi.fn(async () => [
      { scheme: 'dark', sha256: 'd'.repeat(64) },
      { scheme: 'light', sha256: 'a'.repeat(64) },
    ]);
    const request = {
      adminPipeline: {
        authority: { targetRealm: { id: REALM } },
        transaction: TX,
      },
      server: { repositories: { realmBrandLogos: { listByRealm } } },
    } as unknown as FastifyRequest;
    const input = (scheme: string) => ({
      method: 'PUT',
      params: { realmId: REALM, scheme },
      query: {},
      body: {},
    });

    const light = await put.loadState?.(request, input('light'));
    expect(put.stateVersion?.(light)).toBe('a'.repeat(64));
    expect(listByRealm).toHaveBeenCalledWith(REALM, TX);
    listByRealm.mockResolvedValueOnce([]);
    const none = await put.loadState?.(request, input('light'));
    expect(put.stateVersion?.(none)).toBe(NO_BRAND_LOGO_VERSION);
  });

  it('reads its logo only behind the admin pipeline', async () => {
    const put = operation(BRAND_LOGO_OPERATION_IDS.put);
    await expect(
      put.loadState?.({} as FastifyRequest, {
        method: 'PUT',
        params: {},
        query: {},
        body: {},
      })
    ).rejects.toThrow(/behind the admin pipeline/);
  });

  it('lets an editor upload and a viewer only read', () => {
    expect(BUILT_IN_ROLES.editor.permissionIds).toContain(
      'realms.policies.write'
    );
    expect(BUILT_IN_ROLES.viewer.permissionIds).toContain('realms.read');
    expect(BUILT_IN_ROLES.viewer.permissionIds).not.toContain(
      'realms.policies.write'
    );
  });
});

describe('the refusal of an upload (#695)', () => {
  it('answers an image over 256 KiB with 413', () => {
    const answer = logoRefusal(new PngImageError('too_large', 'big'));
    expect(answer).toBeInstanceOf(ContentTooLargeError);
    expect(answer).toMatchObject({ statusCode: 413, message: 'big' });
  });

  it.each([
    'unsupported_type',
    'malformed',
    'dimensions',
    'stored_too_large',
  ] as const)('answers %s with 422, naming /image', (reason) => {
    const answer = logoRefusal(new PngImageError(reason, 'why'));
    expect(answer).toBeInstanceOf(UnprocessableContentError);
    expect((answer as UnprocessableContentError).fields).toEqual([
      { pointer: '/image', message: 'why' },
    ]);
  });

  it('leaves any other error as it is', () => {
    const error = new Error('boom');
    expect(logoRefusal(error)).toBe(error);
  });

  it('takes a body just above the base64 of 256 KiB', () => {
    const base64 = Math.ceil(BRAND_LOGO_MAX_UPLOAD_BYTES / 3) * 4;
    expect(BRAND_LOGO_UPLOAD_BODY_LIMIT).toBe(base64 + 1024);
  });
});

describe('the audit record of a logo (#695)', () => {
  it('holds its dimensions, size and digest, and never its bytes', () => {
    const recorded = auditedLogo({
      scheme: 'light',
      mediaType: 'image/png',
      width: 10,
      height: 20,
      size: 300,
      sha256: 'a'.repeat(64),
      updatedAt: 1,
      image: Buffer.from('bytes'),
    } as Parameters<typeof auditedLogo>[0]);
    expect(recorded).toEqual({
      scheme: 'light',
      mediaType: 'image/png',
      width: 10,
      height: 20,
      size: 300,
      sha256: 'a'.repeat(64),
    });
  });
});

describe('the brand logo routes in the admin OpenAPI document (#695)', () => {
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
    const { brandLogoRoutes } = await import('./brand-logo-routes');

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
          await scope.register(brandLogoRoutes);
        },
      });
      await app.ready();

      const document = app.swagger() as unknown as {
        paths: Record<string, Record<string, Record<string, unknown>>>;
      };
      expect(Object.keys(document.paths).sort()).toEqual([
        '/admin/v1-rc.0/realms/{realmId}/brand/logos',
        '/admin/v1-rc.0/realms/{realmId}/brand/logos/{scheme}',
      ]);
      const one = defined(
        document.paths['/admin/v1-rc.0/realms/{realmId}/brand/logos/{scheme}']
      );
      expect(one['put']).toMatchObject({
        operationId: 'realms.brand.logos.put',
        'x-qauth-class': 'write',
        'x-qauth-permission': 'realms.policies.write',
      });
      expect(Object.keys(defined(one['put'])['responses'] as object)).toEqual(
        expect.arrayContaining([
          '200',
          '400',
          '401',
          '403',
          '404',
          '412',
          '413',
          '415',
          '422',
          '428',
        ])
      );
      expect(one['put']).not.toHaveProperty('x-qauth-effects');
      expect(one['delete']).toMatchObject({
        operationId: 'realms.brand.logos.delete',
      });
      expect(one['get']).toMatchObject({
        operationId: 'realms.brand.logos.get',
        'x-qauth-class': 'read',
        'x-qauth-permission': 'realms.read',
      });
      const report = checkApiConventions(document, {
        operations: OPERATION_REGISTRY,
      });
      expect(report.violations).toEqual([]);
      expect(report.checkedOperations).toBe(4);
    } finally {
      await app.close();
    }
  });
});
