import Fastify, { type FastifyInstance } from 'fastify';
import {
  serializerCompiler,
  validatorCompiler,
} from 'fastify-type-provider-zod';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { supplyRequestRealm, testRealm } from '../../testing/request-realm';
import { clientLogoPath } from '../helpers/client-logo-path';
import { routeSurfaceProblem } from '../helpers/route-surface';
import clientLogoRoutes from './interaction-client-logo';

/** `GET /interaction/v1-rc.0/client/:clientId/logo/:digest` (#1511): a PNG of the realm origin. */
describe('the logo route of a client (#1511)', () => {
  const REALM = testRealm({ id: 'realm-1' });
  const CLIENT = '018f0000-0000-7000-8000-000000000002';
  const STORED = Buffer.from([0x89, 0x50, 0x4e, 0x47]);
  const DIGEST = 'ab'.repeat(32);
  const findImage = vi.fn(
    async (_realmId: string, clientId: string, sha256: string) =>
      clientId === CLIENT && sha256 === DIGEST ? STORED : undefined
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
    app.decorate('repositories', { oauthClientLogos: { findImage } } as never);
    supplyRequestRealm(app, REALM);
    // As the realm resolver refuses to boot on a route that names none.
    app.addHook('onRoute', (route) => {
      const problem = routeSurfaceProblem(route);
      if (problem !== undefined) throw new Error(problem);
    });
    await app.register(clientLogoRoutes);
    await app.ready();
  });

  afterEach(async () => {
    await app.close();
  });

  it('serves the logo of a client of the request’s realm as a PNG that is cached for good and runs nothing', async () => {
    const response = await app.inject(clientLogoPath(CLIENT, DIGEST));
    expect(response.statusCode).toBe(200);
    expect(response.rawPayload).toEqual(STORED);
    expect(response.headers).toMatchObject({
      'content-type': 'image/png',
      'cache-control': 'public, max-age=31536000, immutable',
      'x-content-type-options': 'nosniff',
      'content-security-policy':
        "default-src 'none'; frame-ancestors 'none'; sandbox",
    });
    expect(findImage.mock.calls).toEqual([[REALM.id, CLIENT, DIGEST]]);
  });

  it('answers 404 for a digest or a client that holds none, and 400 for what names neither', async () => {
    for (const path of [
      clientLogoPath(CLIENT, 'cd'.repeat(32)),
      clientLogoPath('018f0000-0000-7000-8000-000000000009', DIGEST),
    ]) {
      const response = await app.inject(path);
      expect(response.statusCode, path).toBe(404);
      expect(response.headers['cache-control'] ?? '', path).not.toMatch(
        /public|immutable/
      );
    }
    findImage.mockClear();
    for (const path of [
      clientLogoPath(CLIENT, 'not-a-digest'),
      clientLogoPath('portal', DIGEST),
    ]) {
      expect((await app.inject(path)).statusCode, path).toBe(400);
    }
    expect(findImage).not.toHaveBeenCalled();
  });
});
