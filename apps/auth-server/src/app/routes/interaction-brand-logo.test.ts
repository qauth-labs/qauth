import Fastify, { type FastifyInstance } from 'fastify';
import {
  serializerCompiler,
  validatorCompiler,
} from 'fastify-type-provider-zod';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { supplyRequestRealm, testRealm } from '../../testing/request-realm';
import { brandLogoPath } from '../helpers/realm-brand';
import { routeSurfaceProblem } from '../helpers/route-surface';
import brandLogoRoutes from './interaction-brand-logo';

/** `GET /interaction/v1-rc.0/brand/logo/:digest` (#1599): a PNG of the realm origin. */
describe('the logo route of a realm’s brand (#1599)', () => {
  const REALM = testRealm({ id: 'realm-1' });
  const STORED = Buffer.from([0x89, 0x50, 0x4e, 0x47]);
  const DIGEST = 'ab'.repeat(32);
  const findImage = vi.fn(async (realmId: string, sha256: string) =>
    realmId === REALM.id && sha256 === DIGEST ? STORED : undefined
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
    app.decorate('repositories', { realmBrandLogos: { findImage } } as never);
    supplyRequestRealm(app, REALM);
    // As the realm resolver refuses to boot on a route that names none.
    app.addHook('onRoute', (route) => {
      const problem = routeSurfaceProblem(route);
      if (problem !== undefined) throw new Error(problem);
    });
    await app.register(brandLogoRoutes);
    await app.ready();
  });

  afterEach(async () => {
    await app.close();
  });

  it('serves a logo of the request’s realm as a PNG that is cached for good and runs nothing', async () => {
    const response = await app.inject(brandLogoPath(DIGEST));
    expect(response.statusCode).toBe(200);
    expect(response.rawPayload).toEqual(STORED);
    expect(response.headers).toMatchObject({
      'content-type': 'image/png',
      'cache-control': 'public, max-age=31536000, immutable',
      'x-content-type-options': 'nosniff',
      'content-security-policy':
        "default-src 'none'; frame-ancestors 'none'; sandbox",
    });
    expect(findImage.mock.calls).toEqual([[REALM.id, DIGEST]]);
  });

  it('answers 404 for a digest the realm has no logo of, and 400 for what is none', async () => {
    const missing = await app.inject(brandLogoPath('cd'.repeat(32)));
    expect(missing.statusCode).toBe(404);
    expect(missing.headers['cache-control'] ?? '').not.toMatch(
      /public|immutable/
    );
    findImage.mockClear();
    for (const digest of ['not-a-digest', 'AB'.repeat(32), 'ab'.repeat(33)]) {
      expect((await app.inject(brandLogoPath(digest))).statusCode, digest).toBe(
        400
      );
    }
    expect(findImage).not.toHaveBeenCalled();
  });
});
