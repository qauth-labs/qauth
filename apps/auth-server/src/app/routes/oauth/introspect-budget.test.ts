import rateLimit from '@fastify/rate-limit';
import type { FastifyInstance } from 'fastify';
import Fastify from 'fastify';
import {
  serializerCompiler,
  validatorCompiler,
  type ZodTypeProvider,
} from 'fastify-type-provider-zod';
import { afterEach, describe, expect, it, vi } from 'vitest';

import {
  CLIENT_ASSERTION_TYPE,
  clientAssertionKey,
  clientJwks,
  signClientAssertion,
} from '../../../testing/client-assertion';
import { clientSecretsStub } from '../../../testing/client-secrets';
import { supplyRequestRealm, testRealm } from '../../../testing/request-realm';
import { realmIssuer } from '../../helpers/realm-url';

/**
 * THE INTROSPECTION BUDGETS (#750), on a Fastify app with the rate limiter in
 * memory: every authenticated client has a budget of its own, whatever
 * address it shares, and an address is counted only for the requests whose
 * client authentication fails.
 */

vi.mock('../../helpers/user-events', async (importOriginal) => {
  const actual =
    await importOriginal<typeof import('../../helpers/user-events')>();
  return { ...actual, emitUserEvent: vi.fn().mockResolvedValue(undefined) };
});

vi.mock('../../helpers/timing', () => ({
  ensureMinimumResponseTime: vi.fn().mockResolvedValue(undefined),
}));

vi.mock('../../../config/env', () => ({
  env: {
    DATABASE_URL: 'postgresql://test:test@localhost:5432/test',
    EMAIL_FROM_ADDRESS: 'noreply@example.com',
    EMAIL_BASE_URL: 'http://localhost:3000',
    // Small numbers, so a test reaches each limit in a few requests.
    INTROSPECT_RATE_LIMIT: 2,
    INTROSPECT_CLIENT_RATE_LIMIT: 3,
    INTROSPECT_RATE_WINDOW: 60,
  },
}));

import errorHandler from '../../plugins/error-handler';
import introspectRoute from './introspect';

const REALM = testRealm({ id: 'realm-1' });
const SECRET = 'right-secret';
const RESOURCE_SERVER_ADDRESS = '203.0.113.7';

/** Confidential introspection clients, by client_id; `rs-small` has a budget of its own. */
const CLIENTS: Record<string, Record<string, unknown>> = {
  'rs-a': { id: 'row-a', clientId: 'rs-a' },
  'rs-b': { id: 'row-b', clientId: 'rs-b' },
  'rs-small': {
    id: 'row-small',
    clientId: 'rs-small',
    introspectionRateLimit: 1,
  },
};

const apps: FastifyInstance[] = [];

afterEach(async () => {
  await Promise.all(apps.splice(0).map(async (app) => app.close()));
});

async function buildApp() {
  const app = Fastify({ logger: false }).withTypeProvider<ZodTypeProvider>();
  apps.push(app);
  app.setValidatorCompiler(validatorCompiler);
  app.setSerializerCompiler(serializerCompiler);

  const findByClientId = vi.fn(async (_realmId: string, clientId: string) => {
    const client = CLIENTS[clientId];
    return client === undefined
      ? undefined
      : {
          ...client,
          clientSecretHash: 'hashed',
          enabled: true,
          grantTypes: ['client_credentials'],
          scopes: [],
          audience: null,
        };
  });
  const verifyPassword = vi.fn(
    async (_hash: string, secret: string) => secret === SECRET
  );
  app.decorate('repositories', {
    oauthClientSecrets: clientSecretsStub(),
    oauthClients: { findByClientId },
    users: { findById: vi.fn() },
  } as unknown as FastifyInstance['repositories']);
  app.decorate('passwordHasher', {
    verifyPassword,
  } as unknown as FastifyInstance['passwordHasher']);
  // Every token is the caller's own client_credentials token.
  app.decorate('jwtUtils', {
    verifyOwnAccessToken: vi.fn(async (_realm: unknown, token: string) => {
      const now = Math.floor(Date.now() / 1000);
      return {
        sub: token,
        clientId: token,
        jti: `jti-${token}`,
        exp: now + 600,
        iat: now,
        iss: REALM.issuer,
      };
    }),
    isHybridSigningEnabled: () => false,
  } as unknown as FastifyInstance['jwtUtils']);
  const redisSet = vi.fn().mockResolvedValue('OK');
  app.decorate('redis', {
    exists: vi.fn().mockResolvedValue(0),
    set: redisSet,
    get: vi.fn().mockResolvedValue(null),
    del: vi.fn().mockResolvedValue(1),
  } as unknown as FastifyInstance['redis']);
  supplyRequestRealm(app, REALM);
  await app.register(errorHandler);
  await app.register(rateLimit, { global: false });
  await app.register(introspectRoute);
  await app.ready();

  /** An introspection by `clientId` (with `secret`) of its own token, from `address`. */
  const introspect = (
    clientId: string,
    secret = SECRET,
    address = RESOURCE_SERVER_ADDRESS
  ) =>
    app.inject({
      method: 'POST',
      url: '/introspect',
      remoteAddress: address,
      headers: { 'content-type': 'application/json' },
      payload: { token: clientId, client_id: clientId, client_secret: secret },
    });
  return { app, introspect, verifyPassword, redisSet };
}

describe('POST /oauth/introspect — the introspection budgets (#750)', () => {
  it('counts each authenticated client against its own budget, not the address they share', async () => {
    const { introspect } = await buildApp();
    for (let call = 0; call < 3; call += 1) {
      const answer = await introspect('rs-a');
      expect(answer.statusCode, answer.body).toBe(200);
      expect(answer.json()).toMatchObject({ active: true });
    }

    const over = await introspect('rs-a');
    expect(over.statusCode).toBe(429);
    expect(Number(over.headers['retry-after'])).toBeGreaterThan(0);

    // Another resource server at the same address still has its whole budget.
    for (let call = 0; call < 3; call += 1) {
      expect((await introspect('rs-b')).statusCode).toBe(200);
    }
  });

  it('refuses a client past its budget before checking its secret', async () => {
    const { introspect, verifyPassword } = await buildApp();
    for (let call = 0; call < 3; call += 1) {
      expect((await introspect('rs-a')).statusCode).toBe(200);
    }
    expect(verifyPassword).toHaveBeenCalledTimes(3);

    // A flood with the right secret, past the budget, hashes nothing more.
    for (let call = 0; call < 5; call += 1) {
      expect((await introspect('rs-a')).statusCode).toBe(429);
    }
    expect(verifyPassword).toHaveBeenCalledTimes(3);
  });

  it('refuses a private_key_jwt client past its budget before verifying its assertion (#626)', async () => {
    const key = await clientAssertionKey();
    const unregisteredKey = await clientAssertionKey();
    CLIENTS['rs-pkjwt'] = {
      id: 'row-pkjwt',
      clientId: 'rs-pkjwt',
      tokenEndpointAuthMethod: 'private_key_jwt',
      jwks: clientJwks(key),
    };
    try {
      const { app, verifyPassword, redisSet } = await buildApp();
      const introspectWith = (assertion: string) =>
        app.inject({
          method: 'POST',
          url: '/introspect',
          remoteAddress: RESOURCE_SERVER_ADDRESS,
          headers: { 'content-type': 'application/json' },
          payload: {
            token: 'rs-pkjwt',
            client_assertion_type: CLIENT_ASSERTION_TYPE,
            client_assertion: assertion,
          },
        });
      const burnedJtis = () =>
        redisSet.mock.calls.filter(([key]) =>
          String(key).startsWith('client-assertion:jti:')
        ).length;

      for (let call = 0; call < 3; call += 1) {
        const answer = await introspectWith(
          await signClientAssertion(key, 'rs-pkjwt', realmIssuer(REALM))
        );
        expect(answer.statusCode, answer.body).toBe(200);
      }
      expect(burnedJtis()).toBe(3);

      // Past its budget, the client is refused before its assertion's
      // signature is verified: one signed with a key it never registered is
      // answered 429, not 401, and burns no `jti`.
      const over = await introspectWith(
        await signClientAssertion(
          unregisteredKey,
          'rs-pkjwt',
          realmIssuer(REALM)
        )
      );
      expect(over.statusCode).toBe(429);
      expect(burnedJtis()).toBe(3);
      expect(verifyPassword).not.toHaveBeenCalled();
    } finally {
      delete CLIENTS['rs-pkjwt'];
    }
  });

  it("never spends a client's budget on a request that does not authenticate as it", async () => {
    const { introspect } = await buildApp();
    // Wrong secrets naming rs-a, from two other addresses, each below its
    // count of refusals.
    expect(
      (await introspect('rs-a', 'wrong-secret', '198.51.100.1')).statusCode
    ).toBe(401);
    expect(
      (await introspect('rs-a', 'wrong-secret', '198.51.100.2')).statusCode
    ).toBe(401);
    // rs-a still has its whole budget.
    for (let call = 0; call < 3; call += 1) {
      expect((await introspect('rs-a')).statusCode).toBe(200);
    }
    expect((await introspect('rs-a')).statusCode).toBe(429);
  });

  it("takes a client's own budget over the deployment's", async () => {
    const { introspect } = await buildApp();
    expect((await introspect('rs-small')).statusCode).toBe(200);
    expect((await introspect('rs-small')).statusCode).toBe(429);
    expect((await introspect('rs-a')).statusCode).toBe(200);
  });

  it('counts an address only for refused client authentications, and past that count refuses it before checking any secret', async () => {
    const { introspect, verifyPassword } = await buildApp();
    expect((await introspect('rs-a', 'wrong-secret')).statusCode).toBe(401);
    expect((await introspect('rs-a', 'wrong-secret')).statusCode).toBe(401);
    expect(verifyPassword).toHaveBeenCalledTimes(2);

    // The address is past INTROSPECT_RATE_LIMIT refusals: refused before the
    // secret check, even with the right secret.
    const refused = await introspect('rs-b');
    expect(refused.statusCode).toBe(429);
    expect(verifyPassword).toHaveBeenCalledTimes(2);

    // Another address is not.
    expect((await introspect('rs-b', SECRET, '198.51.100.9')).statusCode).toBe(
      200
    );
  });

  it('never counts a request that authenticates against its address', async () => {
    const { introspect } = await buildApp();
    // Six authenticated requests from one address, three times its count of
    // refusals: each client stays within its own budget.
    for (const clientId of ['rs-a', 'rs-a', 'rs-a', 'rs-b', 'rs-b', 'rs-b']) {
      expect((await introspect(clientId)).statusCode).toBe(200);
    }
    // And a refusal after them, naming a client within its budget, is the
    // first the address has.
    expect((await introspect('rs-small', 'wrong-secret')).statusCode).toBe(401);
    expect((await introspect('rs-small', 'wrong-secret')).statusCode).toBe(401);
    expect((await introspect('rs-small', 'wrong-secret')).statusCode).toBe(429);
  });
});
