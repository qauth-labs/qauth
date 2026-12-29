import rateLimit from '@fastify/rate-limit';
import {
  extractJwsSigningInput,
  getSignatureBackend,
  jwsSigningInputDigest,
  PQC_ALG_ML_DSA_65,
} from '@qauth-labs/core-crypto';
import { jwtPlugin, type TokenRealm } from '@qauth-labs/fastify-plugin-jwt';
import { createTestSigner } from '@qauth-labs/fastify-plugin-signer/src/testing/memory-signer';
import Fastify, { type FastifyInstance } from 'fastify';
import {
  serializerCompiler,
  validatorCompiler,
} from 'fastify-type-provider-zod';
import { afterEach, describe, expect, it, vi } from 'vitest';

// The error handler's logger imports `config/env`, which validates required
// env at module load. Stub it so the unit run needs no real environment.
vi.mock('../../../config/env', () => ({
  env: {
    NODE_ENV: 'test',
    DATABASE_URL: 'postgresql://test:test@localhost:5432/test',
    EMAIL_FROM_ADDRESS: 'noreply@example.com',
    EMAIL_BASE_URL: 'http://localhost:3000',
    DEFAULT_REALM_NAME: 'master',
  },
}));

import { supplyRequestRealm, testRealm } from '../../../testing/request-realm';
import { PROBLEM_TYPE_BASE } from '../../api-conventions/problem';
import { REDIS_KEYS } from '../../constants/redis-keys';
import {
  issueAccessToken,
  lookupPqcSignature,
} from '../../helpers/hybrid-token';
import {
  PQC_SIGNATURE_ENDPOINT_PATH,
  PQC_SIGNATURE_STORE_UNAVAILABLE_EVENT,
} from '../../helpers/pqc-signature-store';
import { PQC_SIGNATURE_RATE_LIMIT } from '../../helpers/realm-rate-limit';
import errorHandler from '../../plugins/error-handler';
import signatureRoute from './signature';

/**
 * THE REFERENCE ENDPOINT (ADR-022 §2, #1232) on the real signer and JWT
 * plugin, an in-memory Redis and the app's error handler. The container suite
 * (`pqc-signature-endpoint.integration.test.ts`) drives the same answers
 * against a real Redis and the token endpoint.
 */

const ISSUER = 'https://acme.auth.example.com';
const OTHER_ISSUER = 'https://beta.auth.example.com';
const PAYLOAD = { sub: 'user-1', clientId: 'client-1', scope: 'read' };
const PROBLEM_CONTENT_TYPE = /^application\/problem\+json(?:;|$)/;
const noble = getSignatureBackend('ML-DSA-65', ['ML-DSA-65']);

/** The store `issueAccessToken` writes to, in memory, honouring nothing but get and setex. */
function createRedisDouble() {
  const store = new Map<string, string>();
  return {
    store,
    setex: vi.fn(async (key: string, _ttl: number, value: string) => {
      store.set(key, value);
      return 'OK';
    }),
    get: vi.fn(async (key: string) => store.get(key) ?? null),
  };
}

const apps: FastifyInstance[] = [];

afterEach(async () => {
  vi.useRealTimers();
  await Promise.all(apps.splice(0).map((app) => app.close()));
});

/**
 * A server with hybrid signing on and the reference endpoint, answering for
 * the realm `served` (the first realm by default). Two realms hold hybrid
 * pairs, so a token of one can be asked for on the other's issuer.
 */
async function buildApp(
  options: {
    served?: 'first' | 'second';
    rateLimited?: boolean;
    hashBased?: boolean;
  } = {}
) {
  const signer = createTestSigner({ hybridSigning: true });
  const realm: TokenRealm = {
    id: await signer.addRealm({
      issuer: ISSUER,
      ...(options.hashBased === true ? { hashBased: true } : {}),
    }),
    issuer: ISSUER,
  };
  const other: TokenRealm = {
    id: await signer.addRealm({ issuer: OTHER_ISSUER }),
    issuer: OTHER_ISSUER,
  };
  const served = options.served === 'second' ? other : realm;

  const app = Fastify({ logger: false });
  apps.push(app);
  app.setValidatorCompiler(validatorCompiler);
  app.setSerializerCompiler(serializerCompiler);
  const redis = createRedisDouble();
  app.decorate('redis', redis as never);
  supplyRequestRealm(app, testRealm({ id: served.id, issuer: served.issuer }));
  await app.register(jwtPlugin, {
    signer: signer.signer,
    requestRealm: () => realm,
    accessTokenLifespan: 900,
    refreshTokenLifespan: 3600,
    hybridSigningEnabled: true,
    enabledSignatureAlgorithms: [
      'EdDSA',
      PQC_ALG_ML_DSA_65,
      'SLH-DSA-SHA2-128f',
    ],
    pqcSignatureLookup: (keys) => lookupPqcSignature(app, keys),
  });
  // The error handler first, as the app registers it (#365).
  await app.register(errorHandler);
  // The rate limiter, as the app registers it before the routes, when asked.
  if (options.rateLimited === true) {
    await app.register(rateLimit, { global: true, max: 1, timeWindow: 60_000 });
  }
  await app.register(signatureRoute, { prefix: '/pqc' });
  await app.ready();
  return { app, redis, realm, other };
}

function fetchSignature(app: FastifyInstance, query: string) {
  return app.inject({
    method: 'GET',
    url: `${PQC_SIGNATURE_ENDPOINT_PATH}${query}`,
  });
}

/** The `max-age` of a `Cache-Control` value, or `undefined` when it has none. */
function maxAgeOf(cacheControl: unknown): number | undefined {
  const match = /(?:^|,\s*)max-age=(\d+)(?:,|$)/.exec(String(cacheControl));
  return match ? Number(match[1]) : undefined;
}

describe('GET /pqc/signature (ADR-022 §2, #1232)', () => {
  it('answers the signature of a hybrid token by its digest, with no credentials, and it verifies with the realm key', async () => {
    const { app, realm } = await buildApp();
    const token = await issueAccessToken(app, realm, PAYLOAD);

    const response = await fetchSignature(
      app,
      `?digest=${jwsSigningInputDigest(token)}`
    );
    expect(response.statusCode, response.body).toBe(200);
    expect(response.headers['content-type']).toMatch(/^application\/json/);
    const body = response.json<Record<string, unknown>>();
    expect(Object.keys(body).sort()).toEqual(['pqc_alg', 'pqc_signature']);
    expect(body['pqc_alg']).toBe(PQC_ALG_ML_DSA_65);

    // With the ML-DSA-65 key the realm's JWKS publishes under the token's
    // signed `pqc_kid`: what any verifier can obtain.
    const header = JSON.parse(
      Buffer.from(token.split('.')[0] ?? '', 'base64url').toString('utf8')
    ) as Record<string, unknown>;
    const jwks = await app.jwtUtils.getJwks(realm);
    const key = jwks.keys.find(
      (candidate) => candidate['kid'] === header['pqc_kid']
    );
    expect(key?.['kty']).toBe('AKP');
    const publicKey = noble.importKey(String(key?.['pub']), 'public');
    expect(() =>
      noble.verify(
        publicKey,
        extractJwsSigningInput(token),
        new Uint8Array(Buffer.from(String(body['pqc_signature']), 'base64url'))
      )
    ).not.toThrow();
  });

  it('answers the hash-based signature beside it for a token of a three-key set, each verifying with the realm key (#1248)', async () => {
    const { app, realm } = await buildApp({ hashBased: true });
    const token = await issueAccessToken(app, realm, PAYLOAD);

    const response = await fetchSignature(
      app,
      `?digest=${jwsSigningInputDigest(token)}`
    );
    expect(response.statusCode, response.body).toBe(200);
    const body = response.json<Record<string, unknown>>();
    expect(Object.keys(body).sort()).toEqual([
      'pqc_alg',
      'pqc_hbs_alg',
      'pqc_hbs_signature',
      'pqc_signature',
    ]);
    expect(body['pqc_hbs_alg']).toBe('SLH-DSA-SHA2-128f');
    // FIPS 205: 17088 bytes, 22784 characters of base64url.
    expect(body['pqc_hbs_signature']).toHaveLength(22784);

    // With the SLH-DSA key the realm's JWKS publishes under the token's
    // signed `pqc_hbs_kid`.
    const header = JSON.parse(
      Buffer.from(token.split('.')[0] ?? '', 'base64url').toString('utf8')
    ) as Record<string, unknown>;
    const jwks = await app.jwtUtils.getJwks(realm);
    const key = jwks.keys.find(
      (candidate) => candidate['kid'] === header['pqc_hbs_kid']
    );
    expect(key).toMatchObject({ kty: 'AKP', alg: 'SLH-DSA-SHA2-128f' });
    const slh = getSignatureBackend('SLH-DSA-SHA2-128f', ['SLH-DSA-SHA2-128f']);
    expect(() =>
      slh.verify(
        slh.importKey(String(key?.['pub']), 'public'),
        extractJwsSigningInput(token),
        new Uint8Array(
          Buffer.from(String(body['pqc_hbs_signature']), 'base64url')
        )
      )
    ).not.toThrow();
  });

  it('lets a cache keep the answer until the token expires, never longer', async () => {
    vi.useFakeTimers({ toFake: ['Date'] });
    vi.setSystemTime(new Date('2027-01-04T09:00:00.000Z'));
    const { app, realm } = await buildApp();
    const token = await issueAccessToken(app, realm, PAYLOAD);
    const { exp } = app.jwtUtils.decodeTokenUnsafe(token);
    const digest = jwsSigningInputDigest(token);

    for (const elapsedMs of [0, 400, 299_600, 899_000, 899_999]) {
      vi.setSystemTime(
        new Date(Date.parse('2027-01-04T09:00:00.000Z') + elapsedMs)
      );
      const response = await fetchSignature(app, `?digest=${digest}`);
      expect(response.statusCode, `${elapsedMs} ms`).toBe(200);
      const cacheControl = String(response.headers['cache-control']);
      expect(cacheControl).toMatch(/^public, max-age=\d+, immutable$/);
      const maxAge = maxAgeOf(cacheControl) ?? Number.POSITIVE_INFINITY;
      expect(maxAge, `${elapsedMs} ms`).toBeLessThanOrEqual(
        Number(exp) - Date.now() / 1000
      );
      expect(maxAge, `${elapsedMs} ms`).toBeGreaterThan(
        Number(exp) - Date.now() / 1000 - 1
      );
    }
  });

  it("answers 404 from the token's exp on, while the store still holds the entry", async () => {
    vi.useFakeTimers({ toFake: ['Date'] });
    vi.setSystemTime(new Date('2027-01-04T09:00:00.000Z'));
    const { app, redis, realm } = await buildApp();
    const token = await issueAccessToken(app, realm, PAYLOAD);
    const { exp } = app.jwtUtils.decodeTokenUnsafe(token);
    const digest = jwsSigningInputDigest(token);

    vi.setSystemTime(new Date(Number(exp) * 1000));
    expect(redis.store.has(REDIS_KEYS.PQC_SIGNATURE(digest))).toBe(true);
    const response = await fetchSignature(app, `?digest=${digest}`);
    expect(response.statusCode).toBe(404);
    expect(response.headers['content-type']).toMatch(PROBLEM_CONTENT_TYPE);
    expect(response.json()).toMatchObject({ code: 'not_found', status: 404 });
  });

  it('answers 404 as a problem document, never cached, for a digest it keeps nothing for', async () => {
    const { app } = await buildApp();
    const response = await fetchSignature(app, `?digest=${'A'.repeat(43)}`);
    expect(response.statusCode).toBe(404);
    expect(response.headers['content-type']).toMatch(PROBLEM_CONTENT_TYPE);
    expect(response.headers['cache-control']).toBe('no-store');
    expect(response.json()).toMatchObject({
      type: `${PROBLEM_TYPE_BASE}not-found`,
      status: 404,
      code: 'not_found',
      instance: PQC_SIGNATURE_ENDPOINT_PATH,
    });
  });

  it("answers 404 on another realm's issuer: a realm serves the signatures of its own tokens", async () => {
    const { app, realm } = await buildApp({ served: 'second' });
    const token = await issueAccessToken(app, realm, PAYLOAD);
    const response = await fetchSignature(
      app,
      `?digest=${jwsSigningInputDigest(token)}`
    );
    expect(response.statusCode).toBe(404);
  });

  it('answers 404 for an entry written under a jti before #1232, which has no digest', async () => {
    const { app, redis, realm } = await buildApp();
    const token = await issueAccessToken(app, realm, PAYLOAD);
    const digest = jwsSigningInputDigest(token);
    const entry = redis.store.get(REDIS_KEYS.PQC_SIGNATURE(digest)) ?? '';
    redis.store.delete(REDIS_KEYS.PQC_SIGNATURE(digest));
    const { jti } = app.jwtUtils.decodeTokenUnsafe(token);
    redis.store.set(REDIS_KEYS.PQC_SIGNATURE(String(jti)), entry);

    expect((await fetchSignature(app, `?digest=${digest}`)).statusCode).toBe(
      404
    );
  });

  it.each([
    ['no digest', ''],
    ['an empty digest', '?digest='],
    ['42 characters', `?digest=${'A'.repeat(42)}`],
    ['44 characters', `?digest=${'A'.repeat(44)}`],
    ['a padded digest', `?digest=${'A'.repeat(42)}A%3D`],
    ['the standard base64 alphabet', `?digest=${'%2B'.repeat(42)}A`],
    ['a last character with bits beyond the 256', `?digest=${'A'.repeat(42)}B`],
    ['two digests', `?digest=${'A'.repeat(43)}&digest=${'A'.repeat(43)}`],
  ])('answers 400 as a problem document for %s', async (_name, query) => {
    const { app, redis } = await buildApp();
    const response = await fetchSignature(app, query);
    expect(response.statusCode, response.body).toBe(400);
    expect(response.headers['content-type']).toMatch(PROBLEM_CONTENT_TYPE);
    expect(response.json()).toMatchObject({ status: 400 });
    // Refused by the query validation, before the handler runs, and still
    // kept by no cache.
    expect(response.headers['cache-control']).toBe('no-store');
    // Refused before the store is read.
    expect(redis.get).not.toHaveBeenCalled();
  });

  it("marks the rate limiter's 429 no-store too, which the handler never sees", async () => {
    const { app, realm } = await buildApp({ rateLimited: true });
    const digest = jwsSigningInputDigest(
      await issueAccessToken(app, realm, PAYLOAD)
    );

    for (let n = 0; n < PQC_SIGNATURE_RATE_LIMIT.max; n += 1) {
      expect((await fetchSignature(app, `?digest=${digest}`)).statusCode).toBe(
        200
      );
    }
    const limited = await fetchSignature(app, `?digest=${digest}`);

    expect(limited.statusCode, limited.body).toBe(429);
    expect(limited.headers['cache-control']).toBe('no-store');
  });

  it('answers 503 with Retry-After, never 404, when the store cannot be read', async () => {
    const { app, redis } = await buildApp();
    const outage = new Error('ECONNREFUSED');
    redis.get.mockRejectedValue(outage);
    const logged = vi.spyOn(app.log, 'error');

    const response = await fetchSignature(app, `?digest=${'A'.repeat(43)}`);
    expect(response.statusCode).toBe(503);
    expect(response.headers['retry-after']).toBe('5');
    expect(response.headers['cache-control']).toBe('no-store');
    expect(response.json()).toMatchObject({
      code: 'service_unavailable',
      status: 503,
    });
    expect(logged).toHaveBeenCalledWith(
      expect.objectContaining({
        event: PQC_SIGNATURE_STORE_UNAVAILABLE_EVENT,
        err: outage,
      }),
      expect.any(String)
    );
  });

  it('answers a revoked token as a live one: it is not a status endpoint', async () => {
    const { app, redis, realm } = await buildApp();
    const token = await issueAccessToken(app, realm, PAYLOAD);
    const { jti } = app.jwtUtils.decodeTokenUnsafe(token);
    // What revocation writes (RFC 7009): the endpoint never reads it.
    redis.store.set(REDIS_KEYS.REVOKED_ACCESS_TOKEN(String(jti)), '1');

    const response = await fetchSignature(
      app,
      `?digest=${jwsSigningInputDigest(token)}`
    );
    expect(response.statusCode).toBe(200);
    expect(redis.get.mock.calls.map(([key]) => key)).toEqual([
      REDIS_KEYS.PQC_SIGNATURE(jwsSigningInputDigest(token)),
    ]);
  });
});
