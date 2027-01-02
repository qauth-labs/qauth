import Fastify, { type FastifyInstance } from 'fastify';
import {
  serializerCompiler,
  validatorCompiler,
} from 'fastify-type-provider-zod';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

const { env } = vi.hoisted(() => ({
  env: { AUTHORITY_TREE_ENABLED: true } as Record<string, unknown>,
}));
vi.mock('../../config/env', () => ({ env }));

import { supplyRequestRealm, testRealm } from '../../testing/request-realm';
import { agentAvatarPath } from '../helpers/root-agent-display';
import { routeSurfaceProblem } from '../helpers/route-surface';
import agentAvatarRoutes from './interaction-agent-avatar';

/** `GET /interaction/v1-rc.0/agent/:agentId/avatar/:digest` (#1696): a PNG of the realm origin. */
describe('the picture of the agent a tree roots in (#1696)', () => {
  const REALM = testRealm({ id: 'realm-1' });
  const BOT = '019b2d4e-6f7a-7b8c-9d0e-1f2a3b4c5d6e';
  const STORED = Buffer.from([0x89, 0x50, 0x4e, 0x47]);
  const DIGEST = 'ab'.repeat(32);
  const findImage = vi.fn(async (_realmId: string, agentId: string) =>
    agentId === BOT ? { image: STORED, sha256: DIGEST } : undefined
  );
  let app: FastifyInstance;

  async function start(on: boolean) {
    env['AUTHORITY_TREE_ENABLED'] = on;
    app = Fastify({ logger: false });
    app.setValidatorCompiler(validatorCompiler);
    app.setSerializerCompiler(serializerCompiler);
    app.setErrorHandler(async (error, _request, reply) =>
      reply.code((error as { statusCode?: number }).statusCode ?? 500).send({})
    );
    app.decorate('repositories', { agentAvatars: { findImage } } as never);
    supplyRequestRealm(app, REALM);
    // As the realm resolver refuses to boot on a route that names none.
    app.addHook('onRoute', (route) => {
      const problem = routeSurfaceProblem(route);
      if (problem !== undefined) throw new Error(problem);
    });
    await app.register(agentAvatarRoutes);
    await app.ready();
  }

  beforeEach(() => {
    findImage.mockClear();
  });
  afterEach(async () => {
    await app.close();
  });

  it('serves the picture of an agent of the request’s realm as a PNG that no shared cache keeps and that runs nothing', async () => {
    await start(true);
    const response = await app.inject(agentAvatarPath(BOT, DIGEST));
    expect(response.statusCode).toBe(200);
    expect(response.rawPayload).toEqual(STORED);
    expect(response.headers).toMatchObject({
      'content-type': 'image/png',
      'cache-control': 'private, max-age=86400, immutable',
      'x-content-type-options': 'nosniff',
      'content-security-policy':
        "default-src 'none'; frame-ancestors 'none'; sandbox",
    });
    expect(findImage.mock.calls).toEqual([[REALM.id, BOT]]);
  });

  it('answers the same 404 for an agent that is not there and for a picture it does not have', async () => {
    await start(true);
    const answers = [];
    for (const path of [
      agentAvatarPath(BOT, 'cd'.repeat(32)),
      agentAvatarPath(BOT.replace('1', '2'), DIGEST),
    ]) {
      const { statusCode, body, headers } = await app.inject(path);
      expect(headers['cache-control'] ?? '', path).not.toMatch(/immutable/);
      answers.push({ statusCode, body });
    }
    expect(answers).toEqual([
      { statusCode: 404, body: '{}' },
      { statusCode: 404, body: '{}' },
    ]);
  });

  it('answers 400 for what names neither, and reads nothing', async () => {
    await start(true);
    for (const path of [
      agentAvatarPath(BOT, 'not-a-digest'),
      agentAvatarPath('release-bot', DIGEST),
    ])
      expect((await app.inject(path)).statusCode, path).toBe(400);
    expect(findImage).not.toHaveBeenCalled();
  });

  it('is a path that does not exist while the Authority Tree is off', async () => {
    await start(false);
    const response = await app.inject(agentAvatarPath(BOT, DIGEST));
    expect(response.statusCode).toBe(404);
    expect(findImage).not.toHaveBeenCalled();
  });
});
