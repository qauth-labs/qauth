import type { FastifyRequest } from 'fastify';
import { describe, expect, it, vi } from 'vitest';

import {
  OTHER_FORMATS,
  rgbaPng,
  textChunk,
} from '../../../testing/png-fixtures';
import { ClientManagedByDocumentError } from '../../helpers/admin-client-errors';
import { OPERATION_REGISTRY } from '../../helpers/admin-operations';
import { PngImageError, type PngImageRefusal } from '../images/png-upload';
import type { AdminRateLimitCheck } from '../pipeline';
import {
  CLIENT_LOGO_MAX_DIMENSION,
  CLIENT_LOGO_MAX_UPLOAD_BYTES,
  reencodedClientLogo,
} from './logo-image';
import {
  CLIENT_LOGO_OPERATION_IDS,
  NO_CLIENT_LOGO_VERSION,
} from './logo-operations';
import {
  auditedClientLogo,
  CLIENT_LOGO_UPLOAD_BODY_LIMIT,
} from './logo-routes';

/**
 * The client logo operations of the admin API (#1511), without a listener:
 * their classification and permissions, the bounds of an upload, what the
 * audit row records, and the routes against the API conventions. The check of
 * a picture itself is held by `../realms/brand-logo-image.test.ts`, and the
 * routes behind the pipeline by `admin-client-logo.integration.test.ts`.
 */

const REALM = '018f2d6e-8a8b-7c3d-9e0f-1a2b3c4d5e6f';
const CLIENT = '018f0000-0000-7000-8000-000000000002';

const operation = (id: string) => {
  const found = OPERATION_REGISTRY.get(id);
  if (found === undefined) throw new Error(`${id} is not registered`);
  return found;
};

/** A client's row, as `readClientState` maps it. */
const clientRow = (overrides: Record<string, unknown> = {}) => ({
  spawnAllowlist: [],
  registeredRights: {},
  eventAudiences: null,
  id: CLIENT,
  clientId: 'shop',
  name: 'Shop',
  metadata: null,
  dynamicRegisteredAt: null,
  grantTypes: ['authorization_code'],
  responseTypes: ['code'],
  redirectUris: [],
  postLogoutRedirectUris: [],
  scopes: [],
  clientCredentialsScopes: null,
  jwks: null,
  signInPolicy: null,
  suspendedAt: null,
  lastUsedAt: null,
  createdAt: 0,
  updatedAt: 0,
  ...overrides,
});

describe('the client logo operations in the registry (#1511)', () => {
  it('reads with clients.read, and uploads and deletes as writes with clients.write', () => {
    expect(
      Object.values(CLIENT_LOGO_OPERATION_IDS).map((id) => {
        const entry = operation(id);
        return [entry.id, entry.class, entry.effects, entry.permissions];
      })
    ).toEqual([
      ['clients.logo.get', 'read', [], ['clients.read']],
      ['clients.logo.put', 'write', [], ['clients.write']],
      ['clients.logo.delete', 'write', [], ['clients.write']],
    ]);
  });

  describe('binding an upload', () => {
    const TX = { name: 'tx' };
    const DOCUMENT_CLIENT = {
      clientId: 'https://app.example.com/client.json',
      metadata: { registrationType: 'cimd' },
    };
    const put = operation(CLIENT_LOGO_OPERATION_IDS.put);
    const input = {
      method: 'PUT',
      params: { realmId: REALM, clientId: CLIENT },
      query: {},
      body: {},
    };
    const requestOf = (
      client: Record<string, unknown>,
      find: () => Promise<unknown>
    ) =>
      ({
        adminPipeline: {
          authority: { targetRealm: { id: REALM } },
          transaction: TX,
        },
        server: {
          repositories: {
            oauthClients: { findById: async () => clientRow(client) },
            oauthClientLogos: { find },
          },
        },
      }) as unknown as FastifyRequest;

    it('names the logo it replaces: its SHA-256, or none', async () => {
      const find = vi.fn(async (): Promise<unknown> => ({
        sha256: 'a'.repeat(64),
      }));
      const held = await put.loadState?.(requestOf({}, find), input);
      expect(put.stateVersion?.(held)).toBe('a'.repeat(64));
      expect(find).toHaveBeenCalledWith(REALM, CLIENT, TX);
      find.mockResolvedValueOnce(undefined);
      const none = await put.loadState?.(requestOf({}, find), input);
      expect(put.stateVersion?.(none)).toBe(NO_CLIENT_LOGO_VERSION);
    });

    it('refuses a client its metadata document describes', async () => {
      const find = vi.fn(async () => undefined);
      await expect(
        put.loadState?.(requestOf(DOCUMENT_CLIENT, find), input)
      ).rejects.toThrow(ClientManagedByDocumentError);
      expect(find).not.toHaveBeenCalled();
    });

    it('reads its client only behind the admin pipeline', async () => {
      await expect(
        put.loadState?.({} as FastifyRequest, input)
      ).rejects.toThrow(/behind the admin pipeline/);
    });
  });
});

describe('the bounds of an uploaded client logo (#1511)', () => {
  const refusalOf = (bytes: Buffer): PngImageRefusal | undefined => {
    try {
      reencodedClientLogo(bytes.toString('base64'));
      return undefined;
    } catch (error) {
      if (error instanceof PngImageError) return error.reason;
      throw error;
    }
  };

  it('refuses every other image type, and one over the size limit unread', () => {
    for (const [type, bytes] of Object.entries(OTHER_FORMATS)) {
      expect(refusalOf(bytes), type).toBe('unsupported_type');
    }
    expect(refusalOf(Buffer.alloc(CLIENT_LOGO_MAX_UPLOAD_BYTES + 1))).toBe(
      'too_large'
    );
    expect(refusalOf(rgbaPng(CLIENT_LOGO_MAX_DIMENSION + 1, 1))).toBe(
      'dimensions'
    );
  });

  it('keeps a PNG of its own of an upload it takes, without what lay beside the pixels', () => {
    const upload = rgbaPng(2, 3, {
      before: [textChunk('Comment', 'who made it')],
    });
    const kept = reencodedClientLogo(upload.toString('base64'));
    expect(kept).toMatchObject({ width: 2, height: 3 });
    expect(kept.image.includes('who made it')).toBe(false);
  });

  it('takes a body just above the base64 of 256 KiB', () => {
    expect(CLIENT_LOGO_UPLOAD_BODY_LIMIT).toBe(
      Math.ceil(CLIENT_LOGO_MAX_UPLOAD_BYTES / 3) * 4 + 1024
    );
  });
});

describe('the audit record of a client logo (#1511)', () => {
  it('names the client and holds the logo’s dimensions, size and digest, and never its bytes', () => {
    const recorded = auditedClientLogo({ id: CLIENT, client_id: 'shop' }, {
      width: 10,
      height: 20,
      size: 300,
      sha256: 'a'.repeat(64),
      updatedAt: 1,
      image: Buffer.from('bytes'),
    } as Parameters<typeof auditedClientLogo>[1]);
    expect(recorded).toEqual({
      client: { id: CLIENT, client_id: 'shop' },
      logo: {
        mediaType: 'image/png',
        width: 10,
        height: 20,
        size: 300,
        sha256: 'a'.repeat(64),
      },
    });
  });
});

describe('the client logo routes in the admin OpenAPI document (#1511)', () => {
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
    const { clientLogoRoutes } = await import('./logo-routes');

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
          await scope.register(clientLogoRoutes);
        },
      });
      await app.ready();

      const document = app.swagger() as unknown as {
        paths: Record<string, Record<string, Record<string, unknown>>>;
      };
      expect(Object.keys(document.paths)).toEqual([
        '/admin/v1-rc.0/realms/{realmId}/clients/{clientId}/logo',
      ]);
      const report = checkApiConventions(document, {
        operations: OPERATION_REGISTRY,
      });
      expect(report.violations).toEqual([]);
      expect(report.checkedOperations).toBe(3);
    } finally {
      await app.close();
    }
  });
});
