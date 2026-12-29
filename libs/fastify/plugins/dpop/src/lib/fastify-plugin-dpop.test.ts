import { randomUUID } from 'node:crypto';

import { CACHE_PLUGIN_NAME } from '@qauth-labs/fastify-plugin-cache';
import Fastify, { type FastifyInstance, type FastifyRequest } from 'fastify';
import fp from 'fastify-plugin';
import {
  calculateJwkThumbprint,
  CompactSign,
  exportJWK,
  generateKeyPair,
  type JWK,
} from 'jose';
import { describe, expect, it } from 'vitest';

import { createHmacDpopNonceSource, DpopProofError } from '../index';
import {
  createDpopService,
  DPOP_REPLAY_KEY_PREFIX,
  dpopPlugin,
  type DpopPluginOptions,
  type DpopRequestCheck,
  type DpopService,
} from './fastify-plugin-dpop';

const ORIGIN = 'https://auth.example.com';

/** An in-memory `SET key value PX ms NX`, recording every key, or one that fails. */
function fakeRedis(options: { failing?: boolean } = {}) {
  const keys = new Map<string, number>();
  return {
    keys,
    async set(key: string, _value: string, _mode: 'PX', ttl: number) {
      if (options.failing) throw new Error('connection refused');
      if (keys.has(key)) return null;
      keys.set(key, ttl);
      return 'OK' as const;
    },
  };
}

async function buildApp(options: {
  enabled: boolean;
  redis?: ReturnType<typeof fakeRedis>;
  check?: DpopRequestCheck;
  baseUrl?: DpopPluginOptions['baseUrl'];
  nonces?: DpopPluginOptions['nonces'];
}): Promise<FastifyInstance> {
  const app = Fastify({ logger: false });
  await app.register(
    fp(
      async (instance) => {
        instance.decorate('redis', (options.redis ?? fakeRedis()) as never);
      },
      { name: CACHE_PLUGIN_NAME }
    )
  );
  await app.register(dpopPlugin, {
    enabled: options.enabled,
    baseUrl: options.baseUrl ?? ORIGIN,
    ...(options.nonces === undefined ? {} : { nonces: options.nonces }),
  });
  app.setErrorHandler((error, _request, reply) => {
    if (error instanceof DpopProofError) {
      if (error.nonce !== undefined) reply.header('DPoP-Nonce', error.nonce);
      return reply.code(400).send({ error: error.error, reason: error.reason });
    }
    return reply.code(500).send({ error: String(error) });
  });
  app.post('/oauth/token', async (request) => {
    if (app.dpop === null) return { dpop: null };
    const { thumbprint } = await app.dpop.verifyRequest(request, options.check);
    return { thumbprint };
  });
  await app.ready();
  return app;
}

/** What the service reads of a request to the token endpoint, for a call without the route. */
function tokenRequest(headers: Record<string, string>): FastifyRequest {
  return {
    method: 'POST',
    url: '/oauth/token',
    headers,
  } as unknown as FastifyRequest;
}

interface ProofKey {
  readonly privateKey: CryptoKey;
  readonly jwk: JWK;
  readonly thumbprint: string;
}

async function proofKey(): Promise<ProofKey> {
  const { privateKey, publicKey } = await generateKeyPair('ES256', {
    extractable: true,
  });
  const jwk = await exportJWK(publicKey);
  return {
    privateKey,
    jwk,
    thumbprint: await calculateJwkThumbprint(jwk, 'sha256'),
  };
}

async function proof(
  key: ProofKey,
  claims: Record<string, unknown> = {}
): Promise<string> {
  const payload = {
    jti: randomUUID(),
    htm: 'POST',
    htu: `${ORIGIN}/oauth/token`,
    iat: Math.floor(Date.now() / 1000),
    ...claims,
  };
  return new CompactSign(new TextEncoder().encode(JSON.stringify(payload)))
    .setProtectedHeader({ typ: 'dpop+jwt', alg: 'ES256', jwk: key.jwk })
    .sign(key.privateKey);
}

describe('dpopPlugin (#480)', () => {
  it('decorates fastify.dpop with null while DPOP_ENABLED is off, and reads no header', async () => {
    const app = await buildApp({ enabled: false });
    try {
      expect(app.dpop).toBeNull();
      const response = await app.inject({
        method: 'POST',
        url: '/oauth/token',
        headers: { dpop: 'not-a-proof' },
      });
      expect(response.json()).toEqual({ dpop: null });
    } finally {
      await app.close();
    }
  });

  it('verifies a proof against the configured origin and the request path', async () => {
    const redis = fakeRedis();
    const app = await buildApp({ enabled: true, redis });
    try {
      const key = await proofKey();
      const response = await app.inject({
        method: 'POST',
        // The query is not part of `htu` (RFC 9449 §4.3 step 9).
        url: '/oauth/token?x=1',
        headers: { dpop: await proof(key) },
      });
      expect(response.statusCode).toBe(200);
      expect(response.json()).toEqual({ thumbprint: key.thumbprint });
      expect([...redis.keys.keys()]).toEqual([
        expect.stringMatching(
          new RegExp(`^${DPOP_REPLAY_KEY_PREFIX}[A-Za-z0-9_-]{43}$`)
        ),
      ]);
      expect(app.dpop?.algorithms).toContain('ES256');
    } finally {
      await app.close();
    }
  });

  it('requires a nonce of the source of the request’s own server when the check asks for one (RFC 9449 §8)', async () => {
    const sources = {
      a: createHmacDpopNonceSource({ secret: Buffer.alloc(32, 1) }),
      b: createHmacDpopNonceSource({ secret: Buffer.alloc(32, 2) }),
    };
    const app = await buildApp({
      enabled: true,
      check: { requireNonce: true },
      nonces: (request) =>
        request.headers['x-server'] === 'b' ? sources.b : sources.a,
    });
    try {
      const key = await proofKey();
      const send = async (
        server: string,
        claims: Record<string, unknown> = {}
      ) =>
        app.inject({
          method: 'POST',
          url: '/oauth/token',
          headers: { dpop: await proof(key, claims), 'x-server': server },
        });

      const missing = await send('a');
      expect(missing.json()).toEqual({
        error: 'use_dpop_nonce',
        reason: 'nonce-required',
      });
      expect(missing.headers['dpop-nonce']).toBe(sources.a.current());

      const accepted = await send('a', { nonce: sources.a.current() });
      expect(accepted.json()).toEqual({ thumbprint: key.thumbprint });

      // The caller is handed the nonce of the client's next proof.
      const verified = await app.dpop?.verifyRequest(
        tokenRequest({
          dpop: await proof(key, { nonce: sources.a.current() }),
          'x-server': 'a',
        }),
        { requireNonce: true }
      );
      expect(verified?.nextNonce).toBe(sources.a.current());

      // Another server's nonce is none of this one's.
      const foreign = await send('b', { nonce: sources.a.current() });
      expect(foreign.json()).toEqual({
        error: 'use_dpop_nonce',
        reason: 'nonce-invalid',
      });
      expect(foreign.headers['dpop-nonce']).toBe(sources.b.current());
    } finally {
      await app.close();
    }
  });

  it('asks no nonce of a check that requires none, and hands none out (RFC 9449 §11.3)', async () => {
    const app = await buildApp({
      enabled: true,
      nonces: () => {
        throw new Error('no nonce is asked for');
      },
    });
    try {
      const key = await proofKey();
      const verified = await app.dpop?.verifyRequest(
        tokenRequest({ dpop: await proof(key) })
      );
      expect(verified?.thumbprint).toBe(key.thumbprint);
      expect(verified?.nextNonce).toBeUndefined();
    } finally {
      await app.close();
    }
  });

  it('refuses a replayed proof', async () => {
    const app = await buildApp({ enabled: true });
    try {
      const dpop = await proof(await proofKey());
      const first = await app.inject({
        method: 'POST',
        url: '/oauth/token',
        headers: { dpop },
      });
      const second = await app.inject({
        method: 'POST',
        url: '/oauth/token',
        headers: { dpop },
      });
      expect(first.statusCode).toBe(200);
      expect(second.json()).toEqual({
        error: 'invalid_dpop_proof',
        reason: 'replayed',
      });
    } finally {
      await app.close();
    }
  });

  it("compares htu with the configured origin, never the request's Host", async () => {
    const app = await buildApp({ enabled: true });
    try {
      const key = await proofKey();
      const response = await app.inject({
        method: 'POST',
        url: '/oauth/token',
        headers: {
          host: 'evil.example',
          dpop: await proof(key, { htu: 'https://evil.example/oauth/token' }),
        },
      });
      expect(response.json()).toEqual({
        error: 'invalid_dpop_proof',
        reason: 'htu',
      });
    } finally {
      await app.close();
    }
  });

  it("compares htu with each request's own base when baseUrl is a function (#490)", async () => {
    // One server, two issuers: which one a request belongs to is the caller's
    // decision (the auth server's request realm), here a test header.
    const app = await buildApp({
      enabled: true,
      baseUrl: (request) =>
        request.headers['x-test-realm'] === 'b'
          ? 'https://b.example.com/'
          : ORIGIN,
    });
    try {
      const key = await proofKey();
      const atB = await app.inject({
        method: 'POST',
        url: '/oauth/token',
        headers: {
          'x-test-realm': 'b',
          dpop: await proof(key, { htu: 'https://b.example.com/oauth/token' }),
        },
      });
      expect(atB.json()).toEqual({ thumbprint: key.thumbprint });
      // A proof for the other issuer is refused at B, and the reverse.
      const forAAtB = await app.inject({
        method: 'POST',
        url: '/oauth/token',
        headers: { 'x-test-realm': 'b', dpop: await proof(key) },
      });
      expect(forAAtB.json()).toEqual({
        error: 'invalid_dpop_proof',
        reason: 'htu',
      });
      const forBAtA = await app.inject({
        method: 'POST',
        url: '/oauth/token',
        headers: {
          dpop: await proof(key, { htu: 'https://b.example.com/oauth/token' }),
        },
      });
      expect(forBAtA.json()).toEqual({
        error: 'invalid_dpop_proof',
        reason: 'htu',
      });
    } finally {
      await app.close();
    }
  });

  it('compares htu with an issuer that carries a path, as discovery publishes the endpoint', async () => {
    const app = await buildApp({ enabled: true, baseUrl: `${ORIGIN}/tenant/` });
    try {
      const key = await proofKey();
      const withPath = await app.inject({
        method: 'POST',
        url: '/oauth/token',
        headers: {
          dpop: await proof(key, { htu: `${ORIGIN}/tenant/oauth/token` }),
        },
      });
      expect(withPath.json()).toEqual({ thumbprint: key.thumbprint });
      const withoutPath = await app.inject({
        method: 'POST',
        url: '/oauth/token',
        headers: { dpop: await proof(key) },
      });
      expect(withoutPath.json()).toEqual({
        error: 'invalid_dpop_proof',
        reason: 'htu',
      });
    } finally {
      await app.close();
    }
  });

  it('refuses a request without a proof', async () => {
    const app = await buildApp({ enabled: true });
    try {
      const response = await app.inject({
        method: 'POST',
        url: '/oauth/token',
      });
      expect(response.json()).toEqual({
        error: 'invalid_dpop_proof',
        reason: 'missing-proof',
      });
    } finally {
      await app.close();
    }
  });

  it('refuses every proof while Redis fails', async () => {
    const app = await buildApp({
      enabled: true,
      redis: fakeRedis({ failing: true }),
    });
    try {
      const response = await app.inject({
        method: 'POST',
        url: '/oauth/token',
        headers: { dpop: await proof(await proofKey()) },
      });
      expect(response.json()).toEqual({
        error: 'invalid_dpop_proof',
        reason: 'replay-store-unavailable',
      });
    } finally {
      await app.close();
    }
  });

  it('passes the expected thumbprint through: a proof under another key is refused', async () => {
    const bound = await proofKey();
    const app = await buildApp({
      enabled: true,
      check: { expectedThumbprint: bound.thumbprint },
    });
    try {
      const other = await app.inject({
        method: 'POST',
        url: '/oauth/token',
        headers: { dpop: await proof(await proofKey()) },
      });
      expect(other.json()).toEqual({
        error: 'invalid_dpop_proof',
        reason: 'key-mismatch',
      });
      const same = await app.inject({
        method: 'POST',
        url: '/oauth/token',
        headers: { dpop: await proof(bound) },
      });
      expect(same.json()).toEqual({ thumbprint: bound.thumbprint });
    } finally {
      await app.close();
    }
  });

  it('passes the access token through: a proof without its ath is refused', async () => {
    const app = await buildApp({
      enabled: true,
      check: { accessToken: 'the-token' },
    });
    try {
      const response = await app.inject({
        method: 'POST',
        url: '/oauth/token',
        headers: { dpop: await proof(await proofKey()) },
      });
      expect(response.json()).toEqual({
        error: 'invalid_dpop_proof',
        reason: 'ath',
      });
    } finally {
      await app.close();
    }
  });

  it('refuses to boot with an origin that is not an absolute http(s) URL', async () => {
    const app = Fastify({ logger: false });
    await app.register(
      fp(
        async (instance) => {
          instance.decorate('redis', fakeRedis() as never);
        },
        { name: CACHE_PLUGIN_NAME }
      )
    );
    await expect(
      (async () => {
        await app.register(dpopPlugin, {
          enabled: true,
          baseUrl: 'auth.example.com',
        });
        await app.ready();
      })()
    ).rejects.toThrow('must be an absolute http(s) URL');
    await app.close();
  });
});

describe('createDpopService (#520)', () => {
  const ADMIN_BASE = 'https://admin.auth.example.com/';

  /**
   * Check `dpop` with `service` as a request for GET /admin/v1-rc.0/realms/r1
   * (the method, URL and header are all the service reads): the proof's
   * thumbprint, or the refusal's error and reason.
   */
  async function check(
    service: DpopService,
    dpop: string
  ): Promise<{ thumbprint: string } | { error: string; reason: string }> {
    const request = {
      method: 'GET',
      url: '/admin/v1-rc.0/realms/r1',
      headers: { dpop },
    } as unknown as FastifyRequest;
    try {
      return { thumbprint: (await service.verifyRequest(request)).thumbprint };
    } catch (error) {
      if (!(error instanceof DpopProofError)) throw error;
      return { error: error.error, reason: error.reason };
    }
  }

  it('compares htu with its own base URL, without its trailing slash, and the request path', async () => {
    const redis = fakeRedis();
    const service = createDpopService(redis, { baseUrl: ADMIN_BASE });
    const key = await proofKey();
    const admin = await check(
      service,
      await proof(key, {
        htm: 'GET',
        htu: 'https://admin.auth.example.com/admin/v1-rc.0/realms/r1',
      })
    );
    expect(admin).toEqual({ thumbprint: key.thumbprint });
    // A proof for the same path under the issuer's origin names another URL.
    const issuer = await check(
      service,
      await proof(key, { htm: 'GET', htu: `${ORIGIN}/admin/v1-rc.0/realms/r1` })
    );
    expect(issuer).toEqual({ error: 'invalid_dpop_proof', reason: 'htu' });
    // Recorded in the one store the server's own proofs go to.
    expect([...redis.keys.keys()]).toEqual([
      expect.stringMatching(new RegExp(`^${DPOP_REPLAY_KEY_PREFIX}`)),
    ]);
  });

  it('holds iat to the window it is given, and keeps a used proof longer than twice the window', async () => {
    const now = Date.now();
    const redis = fakeRedis();
    const service = createDpopService(redis, {
      baseUrl: ADMIN_BASE,
      iatWindowSeconds: 30,
      now: () => now,
    });
    const key = await proofKey();
    const htu = 'https://admin.auth.example.com/admin/v1-rc.0/realms/r1';
    const iat = Math.floor(now / 1000);
    const old = await check(
      service,
      await proof(key, { htm: 'GET', htu, iat: iat - 31 })
    );
    expect(old).toEqual({ error: 'invalid_dpop_proof', reason: 'iat' });
    const fresh = await check(
      service,
      await proof(key, { htm: 'GET', htu, iat: iat - 29 })
    );
    expect(fresh).toEqual({ thumbprint: key.thumbprint });
    const [ttl] = [...redis.keys.values()];
    expect(ttl).toBeGreaterThanOrEqual(2 * 30 * 1000);
  });

  it('refuses a base URL that is not an absolute http(s) URL when it is built', () => {
    expect(() =>
      createDpopService(fakeRedis(), { baseUrl: 'admin.example.com' })
    ).toThrow(TypeError);
  });
});
