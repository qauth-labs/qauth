import Fastify, { type FastifyInstance } from 'fastify';
import {
  serializerCompiler,
  validatorCompiler,
} from 'fastify-type-provider-zod';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { supplyRequestRealm, testRealm } from '../../testing/request-realm';
import { routeSurfaceProblem } from '../helpers/route-surface';
import {
  upstreamProviderIconDigest,
  upstreamProviderIconPath,
} from '../helpers/upstream-provider-icons';
import upstreamIconRoutes from './interaction-upstream-icon';

/** `GET /interaction/v1-rc.0/upstream/:type/icon/:digest` (#714): a PNG of the realm origin. */
describe('the icon route of an upstream provider (#714)', () => {
  const REALM = testRealm({ id: 'realm-1' });
  const STORED = Buffer.from([0x89, 0x50, 0x4e, 0x47]);
  const DIGEST = 'ab'.repeat(32);
  const findImage = vi.fn(
    async (_realmId: string, _provider: unknown, sha256: string) =>
      sha256 === DIGEST ? STORED : undefined
  );
  let app: FastifyInstance;

  beforeEach(async () => {
    findImage.mockClear();
    app = Fastify({ logger: false });
    app.setValidatorCompiler(validatorCompiler);
    app.setSerializerCompiler(serializerCompiler);
    app.setErrorHandler(async (error, _request, reply) =>
      reply.code((error as { statusCode?: number }).statusCode ?? 500).send({})
    );
    app.decorate('repositories', {
      upstreamProviderIcons: { findImage },
    } as never);
    app.decorate('authMethodPlugins', {
      installed: [],
      ofType: (type: string) =>
        type === 'corp_sso' ? { id: 'corp-sso' } : undefined,
    } as never);
    supplyRequestRealm(app, REALM);
    // As the realm resolver refuses to boot on a route that names none.
    app.addHook('onRoute', (route) => {
      const problem = routeSurfaceProblem(route);
      if (problem !== undefined) throw new Error(problem);
    });
    await app.register(upstreamIconRoutes);
    await app.ready();
  });

  afterEach(async () => {
    await app.close();
  });

  it('serves the uploaded icon as a PNG that is cached for good and runs nothing', async () => {
    const response = await app.inject(
      upstreamProviderIconPath('oidc_corp', DIGEST)
    );
    expect(response.statusCode).toBe(200);
    expect(response.rawPayload).toEqual(STORED);
    expect(response.headers).toMatchObject({
      'content-type': 'image/png',
      'cache-control': 'public, max-age=31536000, immutable',
      'x-content-type-options': 'nosniff',
      'content-security-policy':
        "default-src 'none'; frame-ancestors 'none'; sandbox",
    });
    expect(findImage.mock.calls).toEqual([
      [REALM.id, { providerType: 'oidc_corp' }, DIGEST],
    ]);
  });

  it('serves a plugin’s icon by the plugin’s id, and a built-in one without a read', async () => {
    expect(
      (await app.inject(upstreamProviderIconPath('corp_sso', DIGEST)))
        .statusCode
    ).toBe(200);
    expect(findImage.mock.calls).toEqual([
      [REALM.id, { pluginId: 'corp-sso' }, DIGEST],
    ]);
    findImage.mockClear();

    const builtIn = upstreamProviderIconDigest({
      iconName: 'globe',
      iconSha256: null,
    }) as string;
    const response = await app.inject(
      upstreamProviderIconPath('oidc_corp', builtIn)
    );
    expect(response.statusCode).toBe(200);
    expect(response.rawPayload.subarray(1, 4).toString('latin1')).toBe('PNG');
    expect(findImage).not.toHaveBeenCalled();
  });

  it('answers 404 for a digest the provider does not hold and a type no provider has', async () => {
    const other = await app.inject(
      upstreamProviderIconPath('oidc_corp', 'cd'.repeat(32))
    );
    expect(other.statusCode).toBe(404);
    const unknown = await app.inject(
      upstreamProviderIconPath('nobody', DIGEST)
    );
    expect(unknown.statusCode).toBe(404);
    const malformed = await app.inject(
      '/interaction/v1-rc.0/upstream/oidc_corp/icon/..%2Fx'
    );
    expect(malformed.statusCode).toBe(400);
  });
});
