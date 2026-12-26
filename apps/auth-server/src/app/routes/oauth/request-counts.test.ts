/**
 * WHAT THE OAUTH ENDPOINTS THAT COUNT FOR THEMSELVES COUNT, through a real
 * Fastify and `@fastify/rate-limit` (in memory): the introspection endpoint's
 * counts per address, and the authorization challenge endpoint's limit over
 * the requests it refuses before their body is read.
 */
import { connect, type Socket } from 'node:net';

import formbody from '@fastify/formbody';
import rateLimit from '@fastify/rate-limit';
import { JWTInvalidError } from '@qauth-labs/shared-errors';
import type { FastifyInstance } from 'fastify';
import Fastify from 'fastify';
import { serializerCompiler, validatorCompiler } from 'fastify-type-provider-zod';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { clientSecretsStub } from '../../../testing/client-secrets';
import { supplyRequestRealm, testRealm } from '../../../testing/request-realm';
import { OAUTH_FORM_BODY_LIMIT_BYTES } from '../../constants';
import { emitUserEvent } from '../../helpers/user-events';

vi.mock('../../helpers/user-events', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../helpers/user-events')>()),
  emitUserEvent: vi.fn().mockResolvedValue(undefined),
}));
vi.mock('../../helpers/timing', () => ({
  ensureMinimumResponseTime: vi.fn().mockResolvedValue(undefined),
}));
vi.mock('../../helpers/authorization-challenge-round', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../helpers/authorization-challenge-round')>()),
  createChallengeRounds: () => ({ run: vi.fn() }),
}));
vi.mock('../../../config/env', () => ({
  env: {
    INTROSPECT_RATE_LIMIT: 3,
    INTROSPECT_CLIENT_RATE_LIMIT: 5,
    INTROSPECT_RATE_WINDOW: 60,
    FIRST_PARTY_LOGIN_ENABLED: true,
    FIRST_PARTY_BACKEND_PEERS: [],
    TOKEN_RATE_LIMIT: 3,
    TOKEN_RATE_LIMIT_LENIENT: 3,
    TOKEN_RATE_WINDOW: 60,
  },
}));

import errorHandler from '../../plugins/error-handler';
import authorizeChallengeRoute from './authorize-challenge';
import introspectRoute from './introspect';

const LIMIT = 3;
const FORM = { 'content-type': 'application/x-www-form-urlencoded' };

let app: FastifyInstance;
const clients = new Map<string, Record<string, unknown>>();
const findByClientId = vi.fn(async (_realmId: string, clientId: string) => clients.get(clientId));
const verifyPassword = vi.fn(async () => true);

/** A confidential client with a secret; `extra` says how it came to be. */
function client(clientId: string, extra: Record<string, unknown> = {}) {
  clients.set(clientId, {
    id: `row-${clientId}`,
    clientId,
    enabled: true,
    suspended: false,
    tokenEndpointAuthMethod: 'client_secret_post',
    audience: null,
    dynamicRegisteredAt: null,
    metadata: null,
    introspectionRateLimit: null,
    ...extra,
  });
}

beforeEach(async () => {
  clients.clear();
  vi.clearAllMocks();
  app = Fastify({ logger: false });
  app.setValidatorCompiler(validatorCompiler);
  app.setSerializerCompiler(serializerCompiler);
  app.decorate('repositories', {
    oauthClientSecrets: { ...clientSecretsStub(), touchLastUsed: vi.fn(async () => undefined) },
    oauthClients: { findByClientId },
  } as never);
  app.decorate('passwordHasher', { verifyPassword } as never);
  // A token that does not verify: every answered call is `active: false`.
  app.decorate('jwtUtils', {
    verifyOwnAccessToken: vi.fn().mockRejectedValue(new JWTInvalidError()),
  } as never);
  app.decorate('metrics', { firstPartySteps: { inc: vi.fn() } } as never);
  await app.register(rateLimit, { global: false });
  supplyRequestRealm(app, testRealm({ id: 'realm-1' }));
  await app.register(errorHandler);
  await app.register(formbody);
  await app.register(introspectRoute);
  await app.register(authorizeChallengeRoute);
});

afterEach(async () => {
  await app.close();
});

function introspect(payload: string, headers: Record<string, string> = FORM) {
  return app.inject({ method: 'POST', url: '/introspect', headers, payload });
}

function introspectAs(clientId: string) {
  return introspect(
    new URLSearchParams({ token: 'x', client_id: clientId, client_secret: 'secret' }).toString()
  );
}

describe('the introspection endpoint counts an address for every refused request', () => {
  const good = () => introspectAs('notes-rs');

  it.each([
    ['a body the schema refuses', 'a&b&c', FORM, 400],
    ['a body over the limit', 'a'.repeat(OAUTH_FORM_BODY_LIMIT_BYTES + 1), FORM, 413],
    ['a media type it does not take', '<a/>', { 'content-type': 'application/xml' }, 415],
    [
      'a client identifier outside its characters',
      'token=x',
      { ...FORM, authorization: `Basic ${Buffer.from('a%00b:secret').toString('base64')}` },
      401,
    ],
  ])('counts %s, and past the count reads no body', async (_name, payload, headers, status) => {
    client('notes-rs');
    for (let n = 0; n < LIMIT; n += 1) {
      const refused = await introspect(payload, headers);
      expect(refused.statusCode, refused.body).toBeGreaterThanOrEqual(400);
      if (n < LIMIT - 1) expect(refused.statusCode, refused.body).toBe(status);
    }
    const next = await introspect(payload, headers);
    expect(next.statusCode, next.body).toBe(429);
    expect(Number(next.headers['retry-after'])).toBeGreaterThan(0);
    // The address's refusals cover every request from it.
    expect((await good()).statusCode).toBe(429);
    expect(findByClientId).not.toHaveBeenCalled();
  });

  it('counts a body its sender never completed', async () => {
    client('notes-rs');
    await app.listen({ host: '127.0.0.1', port: 0 });
    const { port } = app.server.address() as { port: number };
    for (let n = 0; n < LIMIT; n += 1) {
      await new Promise<void>((resolve, reject) => {
        const socket = connect(port, '127.0.0.1', () => {
          socket.write(
            'POST /introspect HTTP/1.1\r\nHost: localhost\r\n' +
              'Content-Type: application/x-www-form-urlencoded\r\nContent-Length: 1000\r\n\r\ntoken=',
            () => setTimeout(() => socket.destroy(), 50)
          );
        });
        socket.on('close', () => resolve());
        socket.on('error', reject);
      });
    }
    await vi.waitFor(async () => expect((await good()).statusCode).toBe(429), {
      timeout: 5_000,
      interval: 100,
    });
  });

  it('counts nothing for a client whose requests are right', async () => {
    client('notes-rs', { introspectionRateLimit: 100 });
    for (let n = 0; n < LIMIT * 3; n += 1) expect((await good()).statusCode).toBe(200);
  });
});

describe('the introspection endpoint bounds what it reads', () => {
  it('reads no body of an address that keeps calling past a budget', async () => {
    client('spent', { introspectionRateLimit: 1 });
    client('operators-rs', { introspectionRateLimit: 100 });
    expect((await introspectAs('spent')).statusCode).toBe(200);
    for (let n = 0; n < 5; n += 1) {
      // Until then, another client behind the address is not affected.
      expect((await introspectAs('operators-rs')).statusCode).toBe(200);
      expect((await introspectAs('spent')).statusCode).toBe(429);
    }
    findByClientId.mockClear();
    expect((await introspectAs('spent')).statusCode).toBe(429);
    expect(findByClientId).not.toHaveBeenCalled();
  });

  it('holds a bounded number of unfinished bodies per address, and gives each place back', async () => {
    client('operators-rs', { introspectionRateLimit: 100 });
    await app.listen({ host: '127.0.0.1', port: 0 });
    const { port } = app.server.address() as { port: number };
    let arrived = 0;
    app.server.on('request', () => {
      arrived += 1;
    });
    const body = 'token=x&client_id=operators-rs&client_secret=secret';
    const sockets = await Promise.all(
      Array.from(
        { length: 500 },
        () =>
          new Promise<Socket>((resolve, reject) => {
            const socket = connect(port, '127.0.0.1', () => {
              socket.write(
                'POST /introspect HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n' +
                  'Content-Type: application/x-www-form-urlencoded\r\n' +
                  `Content-Length: ${body.length}\r\n\r\n`
              );
              resolve(socket);
            });
            socket.on('error', reject);
          })
      )
    );
    await vi.waitFor(() => expect(arrived).toBe(500), { timeout: 10_000 });
    const over = await introspectAs('operators-rs');
    expect(over.statusCode, over.body).toBe(429);
    expect(over.headers['retry-after']).toBe('1');
    // One body completes, and its place is free.
    const first = sockets[0] as Socket;
    const closed = new Promise((resolve) => first.once('close', resolve));
    first.resume();
    first.write(body);
    await closed;
    expect((await introspectAs('operators-rs')).statusCode).toBe(200);
    for (const socket of sockets) socket.destroy();
  }, 30_000);
});

describe('the introspection endpoint counts self-registered clients per address', () => {
  const registered = { dynamicRegisteredAt: 1_797_206_400_000 };

  it('counts the secret checks of all of them together, and refuses before the next', async () => {
    for (const id of ['one', 'two', 'three', 'four']) client(id, registered);
    client('operators-rs');
    for (const id of ['one', 'two', 'three']) {
      expect((await introspectAs(id)).statusCode).toBe(200);
    }
    verifyPassword.mockClear();
    const fourth = await introspectAs('four');
    expect(fourth.statusCode, fourth.body).toBe(429);
    expect(Number(fourth.headers['retry-after'])).toBeGreaterThan(0);
    expect(verifyPassword).not.toHaveBeenCalled();
    // A resource server the operator set up keeps its own budget.
    expect((await introspectAs('operators-rs')).statusCode).toBe(200);
  });

  it('leaves one an operator gave a budget to that budget', async () => {
    client('vouched', { ...registered, introspectionRateLimit: 100 });
    for (let n = 0; n < LIMIT * 2; n += 1) {
      expect((await introspectAs('vouched')).statusCode).toBe(200);
    }
  });
});

describe('the authorization challenge endpoint counts what it refuses before the body', () => {
  it.each([
    ['an Origin header', { ...FORM, origin: 'https://spa.example.com' }],
    ['a JSON body', { 'content-type': 'application/json' }],
  ])('answers 429 past the limit for %s, and records nothing more', async (_name, headers) => {
    const send = () =>
      app.inject({ method: 'POST', url: '/authorize-challenge', headers, payload: '{}' });
    for (let n = 0; n < LIMIT; n += 1) expect((await send()).statusCode).toBe(400);
    expect(emitUserEvent).toHaveBeenCalledTimes(LIMIT);
    expect((await send()).statusCode).toBe(429);
    expect(emitUserEvent).toHaveBeenCalledTimes(LIMIT);
  });
});
