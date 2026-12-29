import Fastify, { type FastifyInstance } from 'fastify';
import fp from 'fastify-plugin';
import { afterEach, describe, expect, it, vi } from 'vitest';

vi.mock('../../config/env', () => ({
  env: { RATE_LIMIT_ENABLED: true, RATE_LIMIT_MAX: 100, RATE_LIMIT_WINDOW: 60 },
}));

import { rateLimitPlugin } from './rate-limit';

/**
 * WHICH COUNT A REQUEST SPENDS, on a bare Fastify with a stand-in for the
 * Redis script: a `HEAD` spends its `GET` route's, and the forms of one
 * endpoint share one when the route says so.
 */

const apps: FastifyInstance[] = [];

afterEach(async () => {
  for (const app of apps.splice(0)) await app.close();
});

type Counted = (error: Error | null, result: [number, number]) => void;

async function buildApp() {
  const counts = new Map<string, number>();
  const redis = {
    defineCommand: () => undefined,
    rateLimit: (
      key: string,
      window: number,
      _max: number,
      _c: boolean,
      _e: boolean,
      cb: Counted
    ) => {
      const count = (counts.get(key) ?? 0) + 1;
      counts.set(key, count);
      cb(null, [count, window]);
    },
  };
  const app = Fastify({ logger: false });
  apps.push(app);
  await app.register(
    fp(async (scope) => void scope.decorate('redis', redis as never), {
      name: '@qauth-labs/fastify-plugin-cache',
    })
  );
  await app.register(rateLimitPlugin);
  const rateLimit = { max: 3, timeWindow: 60_000 };
  const handler = async () => ({ ok: true });
  app.get('/document', { config: { rateLimit } }, handler);
  app.post('/document', { config: { rateLimit } }, handler);
  const together = { rateLimit, countMethodsTogether: true };
  app.get('/form', { config: together }, handler);
  app.post('/form', { config: together }, handler);
  return app;
}

describe('the count a request spends', () => {
  it("counts a HEAD with its route's GET", async () => {
    const app = await buildApp();
    for (const method of ['GET', 'HEAD', 'GET'] as const) {
      expect((await app.inject({ method, url: '/document' })).statusCode).toBe(
        200
      );
    }
    expect(
      (await app.inject({ method: 'HEAD', url: '/document' })).statusCode
    ).toBe(429);
    expect(
      (await app.inject({ method: 'GET', url: '/document' })).statusCode
    ).toBe(429);
    // Another operation at the same path keeps its own.
    expect(
      (await app.inject({ method: 'POST', url: '/document' })).statusCode
    ).toBe(200);
  });

  it('counts every method of a route together when the route asks for it', async () => {
    const app = await buildApp();
    for (const method of ['GET', 'POST', 'HEAD'] as const) {
      expect((await app.inject({ method, url: '/form' })).statusCode).toBe(200);
    }
    for (const method of ['GET', 'POST', 'HEAD'] as const) {
      expect(
        (await app.inject({ method, url: '/form' })).statusCode,
        method
      ).toBe(429);
    }
  });
});
