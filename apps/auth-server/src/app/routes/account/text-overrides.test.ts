import rateLimit from '@fastify/rate-limit';
import Fastify, { type FastifyInstance } from 'fastify';
import {
  serializerCompiler,
  validatorCompiler,
} from 'fastify-type-provider-zod';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';

import { realmRateLimitKey } from '../../helpers/realm-rate-limit';
import {
  registerAccountTextOverrideRoutes,
  TEXT_OVERRIDES_RATE_LIMIT,
} from './text-overrides';

// The token guard has tests of its own (`account-operation-guard.test.ts`), and the route behind
// it `realm-brand.integration.test.ts`; here every call passes it.
vi.mock('../../helpers/account-operation-guard', () => ({
  accountOperation: () => ({ guard: async () => undefined, schema: {} }),
}));

/**
 * `GET /text-overrides` (#1599) has a rate-limit bucket of its own: a console reads it for every
 * page, for everybody, from one address, and must not spend what the pages' own calls have.
 */
describe('the text overrides’ rate-limit bucket (#1599)', () => {
  const texts = { en: { 'account.name': 'Example ID' } };
  let app: FastifyInstance;

  beforeAll(async () => {
    app = Fastify({ logger: false });
    app.setValidatorCompiler(validatorCompiler);
    app.setSerializerCompiler(serializerCompiler);
    app.decorate('policyStore', {
      get: async () => ({ policies: { localization: { overrides: texts } } }),
    } as never);
    app.decorateRequest('realm', null);
    app.addHook('onRequest', async (request) => {
      (request as { realm: unknown }).realm = { id: 'realm-1' };
    });
    // The global bucket, as plugins/rate-limit.ts registers it (in memory here).
    await app.register(rateLimit, {
      max: 2,
      timeWindow: 60_000,
      keyGenerator: realmRateLimitKey,
    });
    // An operation on the global bucket, as the console's sections read them.
    app.get('/profile', async () => ({}));
    registerAccountTextOverrideRoutes(app);
    await app.ready();
  });

  afterAll(async () => {
    await app.close();
  });

  const status = async (url: string) =>
    (await app.inject({ method: 'GET', url })).statusCode;

  it('never spends the bucket the console’s other reads share', async () => {
    for (let i = 0; i < 10; i++) {
      const response = await app.inject({
        method: 'GET',
        url: '/text-overrides',
      });
      expect(response.statusCode).toBe(200);
      expect(response.json()).toEqual({ overrides: texts });
      expect(response.headers['x-ratelimit-limit']).toBe(
        String(TEXT_OVERRIDES_RATE_LIMIT.max)
      );
    }
    // The other reads still have their whole budget of two.
    expect(await status('/profile')).toBe(200);
    expect(await status('/profile')).toBe(200);
    expect(await status('/profile')).toBe(429);
    expect(await status('/text-overrides')).toBe(200);
  });
});
