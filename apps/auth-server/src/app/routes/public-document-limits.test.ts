import rateLimit from '@fastify/rate-limit';
import Fastify, { type FastifyInstance } from 'fastify';
import {
  serializerCompiler,
  validatorCompiler,
} from 'fastify-type-provider-zod';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../../config/env', () => ({ env: { SSF_TRANSMITTER_ENABLED: true } }));

import { testPolicyStore } from '../../testing/realm-policies';
import { supplyRequestRealm, testRealm } from '../../testing/request-realm';
import { realmRateLimitKey } from '../helpers/realm-rate-limit';
import signatureRoute from './pqc/signature';
import ssfRoutes from './ssf';
import wellKnownRoutes from './well-known';

/**
 * The public documents a resource server refreshes, and the post-quantum
 * signatures it asks for, each have a count of their own: whatever one of them
 * is asked, the others and the rest of the API keep their whole budget.
 */
const SIGNATURE = `/pqc/signature?digest=${'A'.repeat(43)}`;
const DOCUMENTS = [
  '/.well-known/jwks.json',
  '/.well-known/openid-configuration',
  '/.well-known/oauth-authorization-server',
  '/.well-known/ssf-configuration',
  '/ssf/jwks.json',
];
/** The general limit of this server. */
const GENERAL = 2;

describe('the rate limits of the public documents and signatures', () => {
  let app: FastifyInstance;

  beforeEach(async () => {
    app = Fastify({ logger: false });
    app.setValidatorCompiler(validatorCompiler);
    app.setSerializerCompiler(serializerCompiler);
    app.decorate('repositories', {
      realmScopes: { listByRealm: async () => [] },
    } as never);
    app.decorate('jwtUtils', {
      getJwks: async () => ({ keys: [] }),
      getIdTokenSigningAlgValuesSupported: async () => ['EdDSA'],
    } as never);
    app.decorate('signer', { getJwks: async () => ({ keys: [] }) } as never);
    app.decorate('redis', { get: async () => null } as never);
    app.decorate('ssf', {} as never);
    app.decorate('policyStore', testPolicyStore() as never);
    supplyRequestRealm(
      app,
      testRealm({
        id: 'realm-1',
        issuer: 'https://auth.example.com',
        ssfTransmitterEnabled: true,
      } as never)
    );
    // The general limit, as plugins/rate-limit.ts registers it (in memory here).
    await app.register(rateLimit, {
      max: GENERAL,
      timeWindow: 60_000,
      keyGenerator: realmRateLimitKey,
    });
    app.get('/other', async () => ({}));
    await app.register(wellKnownRoutes);
    await app.register(signatureRoute, { prefix: '/pqc' });
    await app.register(ssfRoutes, { prefix: '/ssf' });
    await app.ready();
  });

  afterEach(async () => {
    await app.close();
  });

  const get = (url: string) => app.inject({ method: 'GET', url });

  it('counts each apart from the others and from the general limit', async () => {
    for (const url of [SIGNATURE, ...DOCUMENTS]) {
      for (let n = 0; n < GENERAL * 5; n += 1) {
        expect((await get(url)).statusCode, `${url} ${n}`).not.toBe(429);
      }
    }
    for (let n = 0; n < GENERAL; n += 1)
      expect((await get('/other')).statusCode).toBe(200);
    expect((await get('/other')).statusCode).toBe(429);
  });

  it('still limits each: 600 signatures and 300 documents a minute for one address', async () => {
    expect((await get(SIGNATURE)).headers['x-ratelimit-limit']).toBe('600');
    for (const url of DOCUMENTS) {
      expect((await get(url)).headers['x-ratelimit-limit'], url).toBe('300');
    }
    for (let n = 1; n < 600; n += 1) await get(SIGNATURE);
    expect((await get(SIGNATURE)).statusCode).toBe(429);
    expect((await get('/.well-known/jwks.json')).statusCode).toBe(200);
  });
});
