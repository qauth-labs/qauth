import { jwsSigningInputDigest } from '@qauth-labs/core-crypto';
import { jwtPlugin } from '@qauth-labs/fastify-plugin-jwt';
import { createTestSigner } from '@qauth-labs/fastify-plugin-signer/src/testing/memory-signer';
import {
  InvalidClientError,
  JWTExpiredError,
  JWTInvalidError,
  PqcSignatureUnavailableError,
  ResourceRegistrationsUnavailableError,
} from '@qauth-labs/shared-errors';
import type { FastifyInstance } from 'fastify';
import Fastify from 'fastify';
import {
  serializerCompiler,
  validatorCompiler,
  type ZodTypeProvider,
} from 'fastify-type-provider-zod';
import {
  afterEach,
  beforeAll,
  beforeEach,
  describe,
  expect,
  it,
  type Mock,
  vi,
} from 'vitest';

import {
  CLIENT_AUTHENTICATION_TYP,
  clientAssertionFields,
  type ClientAssertionKey,
  clientAssertionKey,
  clientJwks,
} from '../../../testing/client-assertion';
import { clientSecretsStub } from '../../../testing/client-secrets';
import { supplyRequestRealm, testRealm } from '../../../testing/request-realm';
import { MIN_RESPONSE_TIME_MS, REDIS_KEYS } from '../../constants';
import { realmIssuer } from '../../helpers/realm-url';
import { ensureMinimumResponseTime } from '../../helpers/timing';
import { emitUserEvent } from '../../helpers/user-events';

vi.mock('../../helpers/user-events', async (importOriginal) => {
  const actual =
    await importOriginal<typeof import('../../helpers/user-events')>();
  const { checkedEmitUserEvent } = await import('../../../testing/user-events');
  return {
    ...actual,
    emitUserEvent: vi.fn(checkedEmitUserEvent(actual.userEventFor)),
  };
});

const emitUserEventMock = vi.mocked(emitUserEvent);

beforeEach(() => {
  emitUserEventMock.mockClear();
});

vi.mock('../../helpers/timing', () => ({
  ensureMinimumResponseTime: vi.fn().mockResolvedValue(undefined),
}));

vi.mock('../../../config/env', () => ({
  env: {
    DATABASE_URL: 'postgresql://test:test@localhost:5432/test',
    EMAIL_FROM_ADDRESS: 'noreply@example.com',
    EMAIL_BASE_URL: 'http://localhost:3000',
    INTROSPECT_RATE_LIMIT: 60,
    INTROSPECT_CLIENT_RATE_LIMIT: 600,
    INTROSPECT_RATE_WINDOW: 60,
  },
}));

import { defined } from '@qauth-labs/shared-testing/defined';

import { env } from '../../../config/env';
import errorHandler from '../../plugins/error-handler';
import { introspectResponseSchema } from '../../schemas/oauth';
import introspectRoute from './introspect';

/** What a test hands the captured handler: only the realm is read by the stub itself. */
type StubRequest = Record<string, unknown> & {
  realm?: ReturnType<typeof testRealm>;
};
type StubHandler = (request: StubRequest, reply: unknown) => Promise<unknown>;

interface TestContext {
  handler?: StubHandler;
}

const REALM = testRealm({ id: 'realm-1' });

function createFastifyStub() {
  const ctx: TestContext = {};

  const fastify: Record<string, unknown> = {
    withTypeProvider: () => ({
      post: (
        _url: string,
        opts: {
          preHandler?: ((
            request: StubRequest,
            reply: unknown
          ) => Promise<void>)[];
        },
        handler: StubHandler
      ) => {
        ctx.handler = async (request, reply) => {
          // The realm resolver's decoration (#486): a request reaches its
          // handler with the realm of its host.
          request.realm ??= REALM;
          // The route's own first step, client authentication (#750), as
          // Fastify runs it before the handler.
          for (const hook of opts.preHandler ?? []) await hook(request, reply);
          return handler(request, reply);
        };
        return fastify;
      },
    }),
    repositories: {
      oauthClientSecrets: clientSecretsStub(),
      oauthClients: {
        findByClientId: vi.fn(),
      },
      // A user subject is reported active only while its account is enabled.
      // The lookup is realm-scoped (#489): the realm id comes first.
      users: {
        findById: vi.fn(async (realmId: string, id: string) => ({
          id,
          realmId,
          enabled: true,
        })),
      },
    },
    passwordHasher: {
      verifyPassword: vi.fn(),
    },
    jwtUtils: {
      verifyOwnAccessToken: vi.fn(),
      // Classical deployment by default (#275): no PQC material is looked up
      // and no `pqc_signature` appears in the response.
      isHybridSigningEnabled: () => false,
    },
    redis: {
      // Default: nothing is revoked. Individual tests override `exists`.
      exists: vi.fn().mockResolvedValue(0),
      setex: vi.fn().mockResolvedValue('OK'),
      get: vi.fn().mockResolvedValue(null),
      // The introspection marker: every token is new to its caller.
      set: vi.fn().mockResolvedValue('OK'),
      del: vi.fn().mockResolvedValue(1),
    },
    log: {
      debug: vi.fn(),
      info: vi.fn(),
      warn: vi.fn(),
      error: vi.fn(),
    },
  };

  return { fastify: fastify as unknown as FastifyInstance, ctx };
}

describe('POST /oauth/introspect route', () => {
  it('returns active: true for valid token and client', async () => {
    const { fastify, ctx } = createFastifyStub();
    await introspectRoute(fastify);

    const handler = ctx.handler;
    expect(handler).toBeDefined();

    const client = {
      id: 'client-1',
      clientId: 'client-123',
      clientSecretHash: 'hashed-secret',
      enabled: true,
    };

    const findByClientIdMock = fastify.repositories.oauthClients
      .findByClientId as unknown as Mock;
    const verifyPasswordMock = fastify.passwordHasher
      .verifyPassword as unknown as Mock;
    const verifyAccessTokenMock = fastify.jwtUtils
      .verifyOwnAccessToken as unknown as Mock;

    findByClientIdMock.mockResolvedValue(client);
    verifyPasswordMock.mockResolvedValue(true);
    const userUuid = '019dbc24-7a2d-724d-bf26-1923f21f2234';
    verifyAccessTokenMock.mockResolvedValue({
      sub: userUuid,
      email: 'user@example.com',
      email_verified: true,
      clientId: client.clientId,
      exp: 1234567890,
      iat: 1234567800,
      iss: 'https://auth.example.com',
    });

    const request = {
      body: {
        token: 'valid-token',
        client_id: client.clientId,
        client_secret: 'secret',
      },
      ip: '127.0.0.1',
      headers: {
        'user-agent': 'vitest',
      },
    };

    const replyBody: unknown[] = [];
    const reply = {
      send: (body: unknown) => {
        replyBody.push(body);
        return body;
      },
    };

    if (!handler) {
      throw new Error('Introspect handler was not registered');
    }

    const result = await handler(request, reply);

    expect(result).toEqual({
      active: true,
      sub: userUuid,
      client_id: client.clientId,
      exp: 1234567890,
      iat: 1234567800,
      iss: 'https://auth.example.com',
      token_type: 'Bearer',
    });

    // A user token: its confirmed user is the event's subject.
    expect(emitUserEventMock).toHaveBeenCalledWith(
      request,
      'urn:qauth:event:token.introspected:v1-rc.0',
      { tokenClientId: client.clientId },
      expect.objectContaining({
        realmId: 'realm-1',
        userId: userUuid,
        clientId: client.clientId,
        actor: 'client',
      })
    );
  });

  it("authenticates the caller in the request's realm and records that realm (#487)", async () => {
    const { fastify, ctx } = createFastifyStub();
    await introspectRoute(fastify);

    const client = {
      id: 'client-1',
      clientId: 'client-123',
      clientSecretHash: 'hashed-secret',
      enabled: true,
    };
    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue(client);
    (
      fastify.passwordHasher.verifyPassword as unknown as Mock
    ).mockResolvedValue(true);
    (
      fastify.jwtUtils.verifyOwnAccessToken as unknown as Mock
    ).mockResolvedValue({
      sub: client.clientId,
      clientId: client.clientId,
      exp: 1234567890,
      iat: 1234567800,
      iss: 'https://auth.example.com',
    });

    const handler = ctx.handler;
    if (!handler) throw new Error('Introspect handler was not registered');
    await handler(
      {
        body: {
          token: 'valid-token',
          client_id: client.clientId,
          client_secret: 'secret',
        },
        ip: '127.0.0.1',
        headers: { 'user-agent': 'vitest' },
        realm: testRealm({ id: 'realm-tenant' }),
      },
      { send: (body: unknown) => body }
    );

    expect(
      fastify.repositories.oauthClients.findByClientId
    ).toHaveBeenCalledWith('realm-tenant', client.clientId);
    expect(emitUserEventMock).toHaveBeenCalledWith(
      expect.anything(),
      'urn:qauth:event:token.introspected:v1-rc.0',
      expect.anything(),
      expect.objectContaining({
        realmId: 'realm-tenant',
        clientId: client.clientId,
      })
    );
  });

  it("pins the token issuer to the request realm's issuer, not JWT_ISSUER (ADR-019 Decision 1, #490)", async () => {
    const { fastify, ctx } = createFastifyStub();
    await introspectRoute(fastify);

    const client = {
      id: 'client-1',
      clientId: 'client-123',
      clientSecretHash: 'hashed-secret',
      enabled: true,
    };
    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue(client);
    (
      fastify.passwordHasher.verifyPassword as unknown as Mock
    ).mockResolvedValue(true);
    (
      fastify.jwtUtils.verifyOwnAccessToken as unknown as Mock
    ).mockResolvedValue({
      sub: client.clientId,
      clientId: client.clientId,
      exp: 1234567890,
      iat: 1234567800,
      iss: 'https://b.example.com',
    });

    const handler = ctx.handler;
    if (!handler) throw new Error('Introspect handler was not registered');
    await handler(
      {
        body: {
          token: 'valid-token',
          client_id: client.clientId,
          client_secret: 'secret',
        },
        ip: '127.0.0.1',
        headers: { 'user-agent': 'vitest' },
        realm: testRealm({ id: 'realm-b', issuer: 'https://b.example.com' }),
      },
      { send: (body: unknown) => body }
    );

    expect(fastify.jwtUtils.verifyOwnAccessToken).toHaveBeenCalledWith(
      { id: 'realm-b', issuer: 'https://b.example.com' },
      'valid-token'
    );
  });

  it('reports a DPoP-bound token as DPoP with its cnf.jkt (RFC 9449 §6.2, #480)', async () => {
    const { fastify, ctx } = createFastifyStub();
    await introspectRoute(fastify);
    const client = {
      id: 'client-1',
      clientId: 'client-123',
      clientSecretHash: 'hashed-secret',
      enabled: true,
    };
    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue(client);
    (
      fastify.passwordHasher.verifyPassword as unknown as Mock
    ).mockResolvedValue(true);
    const jkt = '0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I';
    (
      fastify.jwtUtils.verifyOwnAccessToken as unknown as Mock
    ).mockResolvedValue({
      sub: '019dbc24-7a2d-724d-bf26-1923f21f2234',
      clientId: client.clientId,
      exp: 1234567890,
      iat: 1234567800,
      iss: 'https://auth.example.com',
      cnf: { jkt },
    });

    const result = await defined(ctx.handler)(
      {
        body: {
          token: 'bound-token',
          client_id: client.clientId,
          client_secret: 'secret',
        },
        ip: '127.0.0.1',
        headers: {},
      },
      { send: (body: unknown) => body }
    );

    // The resource server checks the request's proof against it; introspection
    // itself checks none (RFC 9449 §6.2).
    expect(result).toMatchObject({
      active: true,
      token_type: 'DPoP',
      cnf: { jkt },
    });
  });

  describe('disabled users', () => {
    const client = {
      id: 'client-1',
      clientId: 'client-123',
      clientSecretHash: 'hashed-secret',
      enabled: true,
    };
    const userUuid = '019dbc24-7a2d-724d-bf26-1923f21f2234';

    async function introspect(
      fastify: FastifyInstance,
      ctx: TestContext,
      sub: string,
      realm = REALM,
      iat = 1234567800
    ) {
      await introspectRoute(fastify);
      (
        fastify.repositories.oauthClients.findByClientId as unknown as Mock
      ).mockResolvedValue(client);
      (
        fastify.passwordHasher.verifyPassword as unknown as Mock
      ).mockResolvedValue(true);
      (
        fastify.jwtUtils.verifyOwnAccessToken as unknown as Mock
      ).mockResolvedValue({
        sub,
        clientId: client.clientId,
        exp: 1234567890,
        iat,
        iss: 'https://auth.example.com',
      });
      const handler = ctx.handler;
      if (!handler) throw new Error('Introspect handler was not registered');
      return handler(
        {
          body: {
            token: 'valid-token',
            client_id: client.clientId,
            client_secret: 'secret',
          },
          ip: '127.0.0.1',
          headers: { 'user-agent': 'vitest' },
          realm,
        },
        { send: (body: unknown) => body }
      );
    }

    it('reports the token of a user disabled since it was minted as inactive', async () => {
      const { fastify, ctx } = createFastifyStub();
      (
        fastify.repositories.users.findById as unknown as Mock
      ).mockResolvedValue({
        id: userUuid,
        enabled: false,
      });

      await expect(introspect(fastify, ctx, userUuid)).resolves.toEqual({
        active: false,
      });
      // The user is looked up in the request's realm (#489).
      expect(fastify.repositories.users.findById).toHaveBeenCalledWith(
        REALM.id,
        userUuid
      );
      expect(emitUserEventMock).toHaveBeenCalledWith(
        expect.anything(),
        'urn:qauth:event:token.introspection_failed:v1-rc.0',
        { error: 'invalid_token', reason: 'user_disabled' },
        expect.objectContaining({ userId: userUuid, clientId: client.clientId })
      );
    });

    // A token minted before the account was last disabled stays inactive
    // after it is enabled again, answered as a disabled user's token is.
    it('reports a token minted before its user was last disabled as inactive, as for a disabled user (#748)', async () => {
      const notValidBefore = Date.now() - 60_000;
      const iat = Math.floor((notValidBefore - 60_000) / 1000);
      const answer = async (enabled: boolean) => {
        const { fastify, ctx } = createFastifyStub();
        (
          fastify.repositories.users.findById as unknown as Mock
        ).mockResolvedValue({
          id: userUuid,
          enabled,
          notValidBefore,
        });
        return introspect(fastify, ctx, userUuid, REALM, iat);
      };

      const disabled = await answer(false);
      emitUserEventMock.mockClear();
      const stale = await answer(true);

      expect(stale).toEqual({ active: false });
      expect(stale).toEqual(disabled);
      expect(emitUserEventMock).toHaveBeenCalledExactlyOnceWith(
        expect.anything(),
        'urn:qauth:event:token.introspection_failed:v1-rc.0',
        { error: 'invalid_token', reason: 'issued_before_disablement' },
        expect.objectContaining({ userId: userUuid, clientId: client.clientId })
      );
    });

    // A token issued to a client before that client was last suspended stays
    // inactive once the suspension lifts (#1111), whatever its user's state.
    it('reports a token issued before its client was last suspended as inactive (#1111)', async () => {
      const suspendedAt = Date.now() - 60_000;
      const answer = async (iatMs: number) => {
        const { fastify, ctx } = createFastifyStub();
        (
          fastify.repositories.users.findById as unknown as Mock
        ).mockResolvedValue({
          id: userUuid,
          enabled: true,
          notValidBefore: null,
        });
        emitUserEventMock.mockClear();
        await introspectRoute(fastify);
        // The caller is the token's client, read once: its row carries the time.
        const suspended = { ...client, notValidBefore: suspendedAt };
        (
          fastify.repositories.oauthClients.findByClientId as unknown as Mock
        ).mockResolvedValue(suspended);
        (
          fastify.passwordHasher.verifyPassword as unknown as Mock
        ).mockResolvedValue(true);
        (
          fastify.jwtUtils.verifyOwnAccessToken as unknown as Mock
        ).mockResolvedValue({
          sub: userUuid,
          clientId: client.clientId,
          exp: Math.floor(Date.now() / 1000) + 600,
          iat: Math.floor(iatMs / 1000),
          iss: 'https://auth.example.com',
        });
        const handler = ctx.handler;
        if (!handler) throw new Error('Introspect handler was not registered');
        return handler(
          {
            body: {
              token: 'valid-token',
              client_id: client.clientId,
              client_secret: 'secret',
            },
            ip: '127.0.0.1',
            headers: { 'user-agent': 'vitest' },
            realm: REALM,
          },
          { send: (body: unknown) => body }
        );
      };

      await expect(answer(suspendedAt - 60_000)).resolves.toEqual({
        active: false,
      });
      expect(emitUserEventMock).toHaveBeenCalledExactlyOnceWith(
        expect.anything(),
        'urn:qauth:event:token.introspection_failed:v1-rc.0',
        { error: 'invalid_token', reason: 'issued_before_client_suspension' },
        expect.objectContaining({ userId: userUuid, clientId: client.clientId })
      );
      await expect(answer(suspendedAt + 60_000)).resolves.toMatchObject({
        active: true,
      });
    });

    it('reports a token minted after its user was last disabled and enabled again as active (#748)', async () => {
      const { fastify, ctx } = createFastifyStub();
      (
        fastify.repositories.users.findById as unknown as Mock
      ).mockResolvedValue({
        id: userUuid,
        enabled: true,
        notValidBefore: Date.now() - 600_000,
      });

      await expect(
        introspect(fastify, ctx, userUuid, REALM, Math.floor(Date.now() / 1000))
      ).resolves.toMatchObject({ active: true, sub: userUuid });
      expect(emitUserEventMock).toHaveBeenCalledWith(
        expect.anything(),
        'urn:qauth:event:token.introspected:v1-rc.0',
        expect.anything(),
        expect.objectContaining({ userId: userUuid })
      );
    });

    it('reports the token of a user that no longer exists as inactive', async () => {
      const { fastify, ctx } = createFastifyStub();
      (
        fastify.repositories.users.findById as unknown as Mock
      ).mockResolvedValue(undefined);

      await expect(introspect(fastify, ctx, userUuid)).resolves.toEqual({
        active: false,
      });
      // An unknown subject names no user: the event has no subject.
      expect(emitUserEventMock).toHaveBeenCalledWith(
        expect.anything(),
        'urn:qauth:event:token.introspection_failed:v1-rc.0',
        { error: 'invalid_token', reason: 'subject_unknown' },
        expect.objectContaining({ userId: null, clientId: client.clientId })
      );
    });

    it("reports the token of another realm's user as inactive, like an unknown subject (#489)", async () => {
      // The user exists, but in realm-1 only: the realm-scoped lookup finds no
      // row for it in any other realm, as for an id that names no user.
      const userRealm = REALM.id;
      const otherRealm = testRealm({ id: 'realm-other' });
      const users = (fastify: FastifyInstance) =>
        (
          fastify.repositories.users.findById as unknown as Mock
        ).mockImplementation(async (realmId: string, id: string) =>
          realmId === userRealm && id === userUuid
            ? { id, realmId, enabled: true }
            : undefined
        );

      // Control: in its own realm the token is active.
      const home = createFastifyStub();
      users(home.fastify);
      await expect(
        introspect(home.fastify, home.ctx, userUuid)
      ).resolves.toMatchObject({
        active: true,
      });

      // The event of a call, without its request.
      const lastEvent = () => emitUserEventMock.mock.calls.at(-1)?.slice(1);

      emitUserEventMock.mockClear();
      const foreign = createFastifyStub();
      users(foreign.fastify);
      const foreignAnswer = await introspect(
        foreign.fastify,
        foreign.ctx,
        userUuid,
        otherRealm
      );
      const foreignEvent = lastEvent();
      expect(foreign.fastify.repositories.users.findById).toHaveBeenCalledWith(
        otherRealm.id,
        userUuid
      );

      emitUserEventMock.mockClear();
      const unknown = createFastifyStub();
      users(unknown.fastify);
      const unknownAnswer = await introspect(
        unknown.fastify,
        unknown.ctx,
        '019dbc24-7a2d-724d-bf26-1923f21f2299',
        otherRealm
      );

      // The same answer, and the same event, as for a subject that names no user.
      expect(foreignAnswer).toEqual({ active: false });
      expect(foreignAnswer).toEqual(unknownAnswer);
      expect(foreignEvent).toEqual(lastEvent());
      expect(foreignEvent).toEqual([
        'urn:qauth:event:token.introspection_failed:v1-rc.0',
        { error: 'invalid_token', reason: 'subject_unknown' },
        expect.objectContaining({ realmId: otherRealm.id, userId: null }),
      ]);
    });

    it('never looks up a client_credentials subject (sub = client_id) as a user', async () => {
      // A dynamically registered client's id is a random UUID, so the UUID
      // shape alone does not mark a user subject.
      const { fastify, ctx } = createFastifyStub();
      client.clientId = userUuid;
      try {
        await expect(introspect(fastify, ctx, userUuid)).resolves.toMatchObject(
          {
            active: true,
          }
        );
        expect(fastify.repositories.users.findById).not.toHaveBeenCalled();
      } finally {
        client.clientId = 'client-123';
      }
    });
  });

  it('returns active: false for a signature-valid token whose jti is revoked (RFC 7009)', async () => {
    const { fastify, ctx } = createFastifyStub();
    await introspectRoute(fastify);

    const client = {
      id: 'client-1',
      clientId: 'client-123',
      clientSecretHash: 'hashed-secret',
      enabled: true,
      audience: null,
    };

    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue(client);
    (
      fastify.passwordHasher.verifyPassword as unknown as Mock
    ).mockResolvedValue(true);
    (
      fastify.jwtUtils.verifyOwnAccessToken as unknown as Mock
    ).mockResolvedValue({
      sub: '019dbc24-7a2d-724d-bf26-1923f21f2234',
      clientId: client.clientId,
      jti: 'revoked-jti',
      exp: 1234567890,
      iat: 1234567800,
      iss: 'https://auth.example.com',
    });
    // The token's jti is on the denylist.
    (fastify.redis.exists as unknown as Mock).mockResolvedValue(1);

    const replyBody: unknown[] = [];
    const reply = { send: (b: unknown) => (replyBody.push(b), b) };

    const result = await defined(ctx.handler)(
      {
        body: {
          token: 'revoked-token',
          client_id: client.clientId,
          client_secret: 'secret',
        },
        ip: '127.0.0.1',
        headers: { 'user-agent': 'vitest' },
      },
      reply
    );

    expect(fastify.redis.exists).toHaveBeenCalledWith(
      'revoked-access-token:revoked-jti'
    );
    expect(result).toEqual({ active: false });
    expect(emitUserEventMock).toHaveBeenCalledWith(
      expect.anything(),
      'urn:qauth:event:token.introspection_failed:v1-rc.0',
      { error: 'invalid_token', reason: 'token_revoked' },
      // Inactive before the user check: the event has no subject.
      { realmId: 'realm-1', clientId: client.clientId, actor: 'client' }
    );
  });

  it('records no user subject when sub is not UUID-shaped (client_credentials)', async () => {
    // client_credentials tokens have sub === clientId (a slug): the token
    // has no user, so the success event has no user subject. The token's
    // client is the event's `tokenClientId`.
    const { fastify, ctx } = createFastifyStub();
    await introspectRoute(fastify);

    const handler = ctx.handler;
    expect(handler).toBeDefined();

    const client = {
      id: '019dbc24-7bc9-725c-81c3-71bd0c78c4ad',
      clientId: 'resource-server',
      clientSecretHash: 'hashed-secret',
      enabled: true,
      audience: ['api.example.com'],
    };
    const callerClientId = 'caller-machine';

    const findByClientIdMock = fastify.repositories.oauthClients
      .findByClientId as unknown as Mock;
    const verifyPasswordMock = fastify.passwordHasher
      .verifyPassword as unknown as Mock;
    const verifyAccessTokenMock = fastify.jwtUtils
      .verifyOwnAccessToken as unknown as Mock;

    findByClientIdMock.mockResolvedValue(client);
    verifyPasswordMock.mockResolvedValue(true);
    verifyAccessTokenMock.mockResolvedValue({
      sub: callerClientId,
      clientId: callerClientId,
      scope: 'api:read',
      aud: 'api.example.com',
      exp: 1234567890,
      iat: 1234567800,
      iss: 'https://auth.example.com',
    });

    const request = {
      body: {
        token: 'cc-token',
        client_id: client.clientId,
        client_secret: 'secret',
      },
      ip: '127.0.0.1',
      headers: { 'user-agent': 'vitest' },
    };
    const reply = { send: (body: unknown) => body };

    if (!handler) throw new Error('Introspect handler was not registered');

    const result = (await handler(request, reply)) as {
      active: boolean;
      sub: string;
    };
    expect(result.active).toBe(true);
    expect(result.sub).toBe(callerClientId);

    expect(emitUserEventMock).toHaveBeenCalledWith(
      request,
      'urn:qauth:event:token.introspected:v1-rc.0',
      { tokenClientId: callerClientId },
      expect.objectContaining({
        userId: null,
        clientId: client.clientId,
        actor: 'client',
      })
    );
  });

  it('records no user subject when sub is non-UUID but differs from clientId (forward-compat: service-account / prefixed subs)', async () => {
    // Guards against a future grant type that emits sub !== clientId but
    // still non-UUID (service accounts, prefixed identifiers). The fix
    // must be shape-gated, not coupled to sub-equals-clientId.
    const { fastify, ctx } = createFastifyStub();
    await introspectRoute(fastify);

    const handler = ctx.handler;
    expect(handler).toBeDefined();

    const client = {
      id: '019dbc24-8aaa-7aaa-aaaa-aaaaaaaaaaaa',
      clientId: 'resource-server',
      clientSecretHash: 'hashed-secret',
      enabled: true,
      audience: ['api.example.com'],
    };

    const findByClientIdMock = fastify.repositories.oauthClients
      .findByClientId as unknown as Mock;
    const verifyPasswordMock = fastify.passwordHasher
      .verifyPassword as unknown as Mock;
    const verifyAccessTokenMock = fastify.jwtUtils
      .verifyOwnAccessToken as unknown as Mock;

    findByClientIdMock.mockResolvedValue(client);
    verifyPasswordMock.mockResolvedValue(true);
    verifyAccessTokenMock.mockResolvedValue({
      sub: 'svc:billing-reporter',
      clientId: 'caller-machine',
      scope: 'api:read',
      aud: 'api.example.com',
      exp: 1234567890,
      iat: 1234567800,
      iss: 'https://auth.example.com',
    });

    const request = {
      body: {
        token: 'svc-token',
        client_id: client.clientId,
        client_secret: 'secret',
      },
      ip: '127.0.0.1',
      headers: { 'user-agent': 'vitest' },
    };
    const reply = { send: (body: unknown) => body };

    if (!handler) throw new Error('Introspect handler was not registered');

    const result = (await handler(request, reply)) as { active: boolean };
    expect(result.active).toBe(true);

    expect(emitUserEventMock).toHaveBeenCalledWith(
      request,
      'urn:qauth:event:token.introspected:v1-rc.0',
      { tokenClientId: 'caller-machine' },
      expect.objectContaining({ userId: null, clientId: client.clientId })
    );
  });

  it('returns active: false for expired token', async () => {
    const { fastify, ctx } = createFastifyStub();
    await introspectRoute(fastify);

    const handler = ctx.handler;
    expect(handler).toBeDefined();

    const client = {
      id: 'client-1',
      clientId: 'client-123',
      clientSecretHash: 'hashed-secret',
      enabled: true,
    };

    const findByClientIdMock = fastify.repositories.oauthClients
      .findByClientId as unknown as Mock;
    const verifyPasswordMock = fastify.passwordHasher
      .verifyPassword as unknown as Mock;
    const verifyAccessTokenMock = fastify.jwtUtils
      .verifyOwnAccessToken as unknown as Mock;

    findByClientIdMock.mockResolvedValue(client);
    verifyPasswordMock.mockResolvedValue(true);
    verifyAccessTokenMock.mockRejectedValue(
      new JWTExpiredError('JWT token has expired')
    );

    const request = {
      body: {
        token: 'expired-token',
        client_id: client.clientId,
        client_secret: 'secret',
      },
      ip: '127.0.0.1',
      headers: {
        'user-agent': 'vitest',
      },
    };

    const replyBody: unknown[] = [];
    const reply = {
      send: (body: unknown) => {
        replyBody.push(body);
        return body;
      },
    };

    if (!handler) {
      throw new Error('Introspect handler was not registered');
    }

    const result = await handler(request, reply);

    expect(result).toEqual({ active: false });

    expect(emitUserEventMock).toHaveBeenCalledWith(
      request,
      'urn:qauth:event:token.introspection_failed:v1-rc.0',
      { error: 'invalid_token', reason: 'token_expired' },
      { realmId: 'realm-1', clientId: client.clientId, actor: 'client' }
    );
  });

  it('returns active: false for token issued to a different client', async () => {
    const { fastify, ctx } = createFastifyStub();
    await introspectRoute(fastify);

    const handler = ctx.handler;
    expect(handler).toBeDefined();

    const client = {
      id: 'client-1',
      clientId: 'client-123',
      clientSecretHash: 'hashed-secret',
      enabled: true,
    };

    const findByClientIdMock = fastify.repositories.oauthClients
      .findByClientId as unknown as Mock;
    const verifyPasswordMock = fastify.passwordHasher
      .verifyPassword as unknown as Mock;
    const verifyAccessTokenMock = fastify.jwtUtils
      .verifyOwnAccessToken as unknown as Mock;

    findByClientIdMock.mockResolvedValue(client);
    verifyPasswordMock.mockResolvedValue(true);
    verifyAccessTokenMock.mockResolvedValue({
      sub: 'user-1',
      email: 'user@example.com',
      email_verified: true,
      clientId: 'other-client',
      exp: 1234567890,
      iat: 1234567800,
      iss: 'https://auth.example.com',
    });

    const request = {
      body: {
        token: 'cross-client-token',
        client_id: client.clientId,
        client_secret: 'secret',
      },
      ip: '127.0.0.1',
      headers: {
        'user-agent': 'vitest',
      },
    };

    const replyBody: unknown[] = [];
    const reply = {
      send: (body: unknown) => {
        replyBody.push(body);
        return body;
      },
    };

    if (!handler) {
      throw new Error('Introspect handler was not registered');
    }

    const result = await handler(request, reply);

    expect(result).toEqual({ active: false });
    expect(emitUserEventMock).toHaveBeenCalledWith(
      request,
      'urn:qauth:event:token.introspection_failed:v1-rc.0',
      { error: 'invalid_token', reason: 'client_not_authorized' },
      { realmId: 'realm-1', clientId: client.clientId, actor: 'client' }
    );
  });

  it('returns active: true when the introspecting client is authoritative for the token audience (string aud)', async () => {
    const { fastify, ctx } = createFastifyStub();
    await introspectRoute(fastify);

    const handler = ctx.handler;
    expect(handler).toBeDefined();

    // Resource-server-style client: no minted scopes, but listed as
    // authoritative for "api.example.com".
    const client = {
      id: 'client-rs',
      clientId: 'resource-server',
      clientSecretHash: 'hashed-secret',
      enabled: true,
      audience: ['api.example.com'],
    };

    const findByClientIdMock = fastify.repositories.oauthClients
      .findByClientId as unknown as Mock;
    const verifyPasswordMock = fastify.passwordHasher
      .verifyPassword as unknown as Mock;
    const verifyAccessTokenMock = fastify.jwtUtils
      .verifyOwnAccessToken as unknown as Mock;

    findByClientIdMock.mockResolvedValue(client);
    verifyPasswordMock.mockResolvedValue(true);
    verifyAccessTokenMock.mockResolvedValue({
      sub: 'user-1',
      clientId: 'caller-app',
      scope: 'api:read',
      aud: 'api.example.com',
      exp: 1234567890,
      iat: 1234567800,
      iss: 'https://auth.example.com',
    });

    const request = {
      body: {
        token: 'caller-token',
        client_id: client.clientId,
        client_secret: 'secret',
      },
      ip: '127.0.0.1',
      headers: { 'user-agent': 'vitest' },
    };

    const reply = { send: (body: unknown) => body };

    if (!handler) throw new Error('Introspect handler was not registered');

    const result = await handler(request, reply);

    expect(result).toEqual({
      active: true,
      sub: 'user-1',
      client_id: 'caller-app',
      exp: 1234567890,
      iat: 1234567800,
      iss: 'https://auth.example.com',
      aud: 'api.example.com',
      scope: 'api:read',
      token_type: 'Bearer',
    });
  });

  it('returns active: true when every member of an array aud is in the client audience list', async () => {
    const { fastify, ctx } = createFastifyStub();
    await introspectRoute(fastify);

    const handler = ctx.handler;
    expect(handler).toBeDefined();

    const client = {
      id: 'client-rs',
      clientId: 'resource-server',
      clientSecretHash: 'hashed-secret',
      enabled: true,
      audience: ['api.example.com', 'admin.example.com'],
    };

    const findByClientIdMock = fastify.repositories.oauthClients
      .findByClientId as unknown as Mock;
    const verifyPasswordMock = fastify.passwordHasher
      .verifyPassword as unknown as Mock;
    const verifyAccessTokenMock = fastify.jwtUtils
      .verifyOwnAccessToken as unknown as Mock;

    findByClientIdMock.mockResolvedValue(client);
    verifyPasswordMock.mockResolvedValue(true);
    verifyAccessTokenMock.mockResolvedValue({
      sub: 'user-1',
      clientId: 'caller-app',
      aud: ['api.example.com', 'admin.example.com'],
      exp: 1234567890,
      iat: 1234567800,
      iss: 'https://auth.example.com',
    });

    const request = {
      body: {
        token: 'caller-token',
        client_id: client.clientId,
        client_secret: 'secret',
      },
      ip: '127.0.0.1',
      headers: { 'user-agent': 'vitest' },
    };

    const reply = { send: (body: unknown) => body };

    if (!handler) throw new Error('Introspect handler was not registered');

    const result = (await handler(request, reply)) as { active: boolean };
    expect(result.active).toBe(true);
  });

  it('returns active: false when token aud is not in the introspecting client audience list', async () => {
    const { fastify, ctx } = createFastifyStub();
    await introspectRoute(fastify);

    const handler = ctx.handler;
    expect(handler).toBeDefined();

    // Client is authoritative only for "other.example.com" — cross-audience
    // introspection must be rejected even though the client authenticates.
    const client = {
      id: 'client-rs',
      clientId: 'resource-server',
      clientSecretHash: 'hashed-secret',
      enabled: true,
      audience: ['other.example.com'],
    };

    const findByClientIdMock = fastify.repositories.oauthClients
      .findByClientId as unknown as Mock;
    const verifyPasswordMock = fastify.passwordHasher
      .verifyPassword as unknown as Mock;
    const verifyAccessTokenMock = fastify.jwtUtils
      .verifyOwnAccessToken as unknown as Mock;

    findByClientIdMock.mockResolvedValue(client);
    verifyPasswordMock.mockResolvedValue(true);
    verifyAccessTokenMock.mockResolvedValue({
      sub: 'user-1',
      clientId: 'caller-app',
      aud: 'api.example.com',
      exp: 1234567890,
      iat: 1234567800,
      iss: 'https://auth.example.com',
    });

    const request = {
      body: {
        token: 'caller-token',
        client_id: client.clientId,
        client_secret: 'secret',
      },
      ip: '127.0.0.1',
      headers: { 'user-agent': 'vitest' },
    };

    const reply = { send: (body: unknown) => body };

    if (!handler) throw new Error('Introspect handler was not registered');

    const result = await handler(request, reply);
    expect(result).toEqual({ active: false });
  });

  // #509: QAuth itself is the only resource server for its API families, so a
  // family audience in a client's list never lets it read another client's
  // family token.
  it.each([
    ['the family audience alone', ['urn:qauth:aud:account:v1-rc.1']],
    [
      'the family audience beside its own',
      ['urn:qauth:aud:account:v1-rc.1', 'api.example.com'],
    ],
  ])(
    'returns active: false for another client’s family token when the client lists %s',
    async (_label, audience) => {
      const { fastify, ctx } = createFastifyStub();
      await introspectRoute(fastify);
      if (!ctx.handler)
        throw new Error('Introspect handler was not registered');

      (
        fastify.repositories.oauthClients.findByClientId as unknown as Mock
      ).mockResolvedValue({
        id: 'client-family',
        clientId: 'account-console',
        clientSecretHash: 'hashed-secret',
        enabled: true,
        audience,
      });
      (
        fastify.passwordHasher.verifyPassword as unknown as Mock
      ).mockResolvedValue(true);
      (
        fastify.jwtUtils.verifyOwnAccessToken as unknown as Mock
      ).mockResolvedValue({
        sub: 'user-1',
        clientId: 'caller-app',
        aud: 'urn:qauth:aud:account:v1-rc.1',
        exp: 1234567890,
        iat: 1234567800,
        iss: 'https://auth.example.com',
      });

      const result = await ctx.handler(
        {
          body: {
            token: 'family-token',
            client_id: 'account-console',
            client_secret: 'secret',
          },
          ip: '127.0.0.1',
          headers: { 'user-agent': 'vitest' },
        },
        { send: (body: unknown) => body }
      );
      expect(result).toEqual({ active: false });
    }
  );

  it('still lets a client introspect its own family token', async () => {
    const { fastify, ctx } = createFastifyStub();
    await introspectRoute(fastify);
    if (!ctx.handler) throw new Error('Introspect handler was not registered');

    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue({
      id: 'client-family',
      clientId: 'account-console',
      clientSecretHash: 'hashed-secret',
      enabled: true,
      audience: ['urn:qauth:aud:account:v1-rc.1'],
    });
    (
      fastify.passwordHasher.verifyPassword as unknown as Mock
    ).mockResolvedValue(true);
    (
      fastify.jwtUtils.verifyOwnAccessToken as unknown as Mock
    ).mockResolvedValue({
      sub: 'user-1',
      clientId: 'account-console',
      aud: 'urn:qauth:aud:account:v1-rc.1',
      exp: 1234567890,
      iat: 1234567800,
      iss: 'https://auth.example.com',
    });

    const result = (await ctx.handler(
      {
        body: {
          token: 'own-token',
          client_id: 'account-console',
          client_secret: 'secret',
        },
        ip: '127.0.0.1',
        headers: { 'user-agent': 'vitest' },
      },
      { send: (body: unknown) => body }
    )) as { active: boolean };
    expect(result.active).toBe(true);
  });

  it('returns active: false for cross-client introspection when the client has no audience configured', async () => {
    const { fastify, ctx } = createFastifyStub();
    await introspectRoute(fastify);

    const handler = ctx.handler;
    expect(handler).toBeDefined();

    // Regression guard: pre-audience-bound behaviour is preserved when a
    // client has no `audience` configured — cross-client is rejected.
    const client = {
      id: 'client-1',
      clientId: 'client-123',
      clientSecretHash: 'hashed-secret',
      enabled: true,
      audience: null,
    };

    const findByClientIdMock = fastify.repositories.oauthClients
      .findByClientId as unknown as Mock;
    const verifyPasswordMock = fastify.passwordHasher
      .verifyPassword as unknown as Mock;
    const verifyAccessTokenMock = fastify.jwtUtils
      .verifyOwnAccessToken as unknown as Mock;

    findByClientIdMock.mockResolvedValue(client);
    verifyPasswordMock.mockResolvedValue(true);
    verifyAccessTokenMock.mockResolvedValue({
      sub: 'user-1',
      clientId: 'other-client',
      aud: 'api.example.com',
      exp: 1234567890,
      iat: 1234567800,
      iss: 'https://auth.example.com',
    });

    const request = {
      body: {
        token: 'cross-client-token',
        client_id: client.clientId,
        client_secret: 'secret',
      },
      ip: '127.0.0.1',
      headers: { 'user-agent': 'vitest' },
    };

    const reply = { send: (body: unknown) => body };

    if (!handler) throw new Error('Introspect handler was not registered');

    const result = await handler(request, reply);
    expect(result).toEqual({ active: false });
  });

  it('throws InvalidClientError for invalid client credentials', async () => {
    const { fastify, ctx } = createFastifyStub();
    await introspectRoute(fastify);

    const handler = ctx.handler;
    expect(handler).toBeDefined();

    const client = {
      id: 'client-1',
      clientId: 'client-123',
      clientSecretHash: 'hashed-secret',
      enabled: true,
    };

    const findByClientIdMock = fastify.repositories.oauthClients
      .findByClientId as unknown as Mock;
    const verifyPasswordMock = fastify.passwordHasher
      .verifyPassword as unknown as Mock;
    const verifyAccessTokenMock = fastify.jwtUtils
      .verifyOwnAccessToken as unknown as Mock;

    findByClientIdMock.mockResolvedValue(client);
    verifyPasswordMock.mockResolvedValue(false);
    verifyAccessTokenMock.mockResolvedValue({
      sub: 'user-1',
      email: 'user@example.com',
      email_verified: true,
      clientId: client.clientId,
      exp: 1234567890,
      iat: 1234567800,
      iss: 'https://auth.example.com',
    });

    const request = {
      body: {
        token: 'any-token',
        client_id: client.clientId,
        client_secret: 'wrong-secret',
      },
      ip: '127.0.0.1',
      headers: {
        'user-agent': 'vitest',
      },
    };

    const reply = {
      send: () => {
        throw new Error('send should not be called on invalid credentials');
      },
    };

    if (!handler) {
      throw new Error('Introspect handler was not registered');
    }

    await expect(handler(request, reply)).rejects.toThrow(InvalidClientError);
    // The caller did not authenticate: the event names no client, and the
    // catch-all records no second failure.
    expect(emitUserEventMock).toHaveBeenCalledTimes(1);
    expect(emitUserEventMock).toHaveBeenCalledWith(
      request,
      'urn:qauth:event:token.introspection_failed:v1-rc.0',
      { error: 'invalid_client', reason: 'client_authentication_failed' },
      { realmId: 'realm-1', actor: 'client' }
    );
  });

  it('returns active: false for invalid token format', async () => {
    const { fastify, ctx } = createFastifyStub();
    await introspectRoute(fastify);

    const handler = ctx.handler;
    expect(handler).toBeDefined();

    const client = {
      id: 'client-1',
      clientId: 'client-123',
      clientSecretHash: 'hashed-secret',
      enabled: true,
    };

    const findByClientIdMock = fastify.repositories.oauthClients
      .findByClientId as unknown as Mock;
    const verifyPasswordMock = fastify.passwordHasher
      .verifyPassword as unknown as Mock;
    const verifyAccessTokenMock = fastify.jwtUtils
      .verifyOwnAccessToken as unknown as Mock;

    findByClientIdMock.mockResolvedValue(client);
    verifyPasswordMock.mockResolvedValue(true);
    verifyAccessTokenMock.mockRejectedValue(
      new JWTInvalidError('Invalid JWT token')
    );

    const request = {
      body: {
        token: 'invalid-token',
        client_id: client.clientId,
        client_secret: 'secret',
      },
      ip: '127.0.0.1',
      headers: {
        'user-agent': 'vitest',
      },
    };

    const replyBody: unknown[] = [];
    const reply = {
      send: (body: unknown) => {
        replyBody.push(body);
        return body;
      },
    };

    if (!handler) {
      throw new Error('Introspect handler was not registered');
    }

    const result = await handler(request, reply);

    expect(result).toEqual({ active: false });

    expect(emitUserEventMock).toHaveBeenCalledWith(
      request,
      'urn:qauth:event:token.introspection_failed:v1-rc.0',
      { error: 'invalid_token', reason: 'token_invalid' },
      { realmId: 'realm-1', clientId: client.clientId, actor: 'client' }
    );
  });

  it('returns active: false for invalid signature', async () => {
    const { fastify, ctx } = createFastifyStub();
    await introspectRoute(fastify);

    const handler = ctx.handler;
    expect(handler).toBeDefined();

    const client = {
      id: 'client-1',
      clientId: 'client-123',
      clientSecretHash: 'hashed-secret',
      enabled: true,
    };

    const findByClientIdMock = fastify.repositories.oauthClients
      .findByClientId as unknown as Mock;
    const verifyPasswordMock = fastify.passwordHasher
      .verifyPassword as unknown as Mock;
    const verifyAccessTokenMock = fastify.jwtUtils
      .verifyOwnAccessToken as unknown as Mock;

    findByClientIdMock.mockResolvedValue(client);
    verifyPasswordMock.mockResolvedValue(true);
    verifyAccessTokenMock.mockRejectedValue(
      new JWTInvalidError('Invalid JWT token: signature verification failed')
    );

    const request = {
      body: {
        token:
          'eyJhbGciOiJFUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyLTEifQ.fake-sig',
        client_id: client.clientId,
        client_secret: 'secret',
      },
      ip: '127.0.0.1',
      headers: {
        'user-agent': 'vitest',
      },
    };

    const reply = {
      send: (body: unknown) => body,
    };

    if (!handler) {
      throw new Error('Introspect handler was not registered');
    }

    const result = await handler(request, reply);

    expect(result).toEqual({ active: false });

    expect(emitUserEventMock).toHaveBeenCalledWith(
      request,
      'urn:qauth:event:token.introspection_failed:v1-rc.0',
      { error: 'invalid_token', reason: 'token_invalid' },
      { realmId: 'realm-1', clientId: client.clientId, actor: 'client' }
    );
  });

  describe('the ML-DSA-65 half of a hybrid token (#1187)', () => {
    /** Drive the handler with the own-token check refusing as `refusal`. */
    async function introspectRefused(refusal: Error) {
      const { fastify, ctx } = createFastifyStub();
      await introspectRoute(fastify);
      const client = {
        id: 'client-1',
        clientId: 'client-123',
        clientSecretHash: 'hashed-secret',
        enabled: true,
      };
      (
        fastify.repositories.oauthClients.findByClientId as unknown as Mock
      ).mockResolvedValue(client);
      (
        fastify.passwordHasher.verifyPassword as unknown as Mock
      ).mockResolvedValue(true);
      (
        fastify.jwtUtils.verifyOwnAccessToken as unknown as Mock
      ).mockRejectedValue(refusal);
      const request = {
        body: {
          token: 'ed25519-only-token',
          client_id: client.clientId,
          client_secret: 'secret',
        },
        ip: '127.0.0.1',
        headers: { 'user-agent': 'vitest' },
      };
      vi.mocked(ensureMinimumResponseTime).mockClear();
      if (!ctx.handler)
        throw new Error('Introspect handler was not registered');
      const result = await ctx.handler(request, {
        send: (body: unknown) => body,
      });
      return { result, request, client };
    }

    it.each([
      [
        'nothing is stored for it',
        'Invalid token: no ML-DSA signature is stored for it',
      ],
      [
        'its stored signature does not verify',
        'Invalid token: its ML-DSA signature does not verify',
      ],
    ])('reports a token as inactive when %s', async (_case, message) => {
      const { result, request, client } = await introspectRefused(
        new JWTInvalidError(message)
      );
      expect(result).toEqual({ active: false });
      expect(emitUserEventMock).toHaveBeenCalledWith(
        request,
        'urn:qauth:event:token.introspection_failed:v1-rc.0',
        { error: 'invalid_token', reason: 'token_invalid' },
        { realmId: 'realm-1', clientId: client.clientId, actor: 'client' }
      );
      expect(ensureMinimumResponseTime).toHaveBeenCalledWith(
        expect.any(Number),
        MIN_RESPONSE_TIME_MS.INTROSPECT
      );
    });

    it.each([
      [
        'the signature store',
        new PqcSignatureUnavailableError({ cause: new Error('ECONNREFUSED') }),
        'pqc_signature_unavailable',
      ],
      // A plain ML-DSA token, whose audiences must have asked for it (#1850).
      [
        'the registered resources',
        new ResourceRegistrationsUnavailableError({
          cause: new Error('ECONNREFUSED'),
        }),
        'resource_registrations_unavailable',
      ],
    ])(
      'reports a token as inactive when %s cannot be read, and says why',
      async (_store, outage, reason) => {
        const { result, request, client } = await introspectRefused(outage);
        // Fails closed: never `active: true` on one signature, never a 5xx.
        expect(result).toEqual({ active: false });
        expect(emitUserEventMock).toHaveBeenCalledWith(
          request,
          'urn:qauth:event:token.introspection_failed:v1-rc.0',
          { error: 'invalid_token', reason },
          { realmId: 'realm-1', clientId: client.clientId, actor: 'client' }
        );
        // The response timing floor holds on this path too.
        expect(ensureMinimumResponseTime).toHaveBeenCalledWith(
          expect.any(Number),
          MIN_RESPONSE_TIME_MS.INTROSPECT
        );
      }
    );
  });

  describe('token.introspected is recorded once per token and introspecting client', () => {
    const USER = '019dbc24-7a2d-724d-bf26-1923f21f2234';
    const JTI = 'jti-introspected-once';
    // The client the token was issued to, and a resource server that is
    // authoritative for the token's audience.
    const ISSUED_TO = {
      id: 'client-1',
      clientId: 'client-123',
      clientSecretHash: 'hashed-secret',
      enabled: true,
      audience: null,
    };
    const RESOURCE_SERVER = {
      id: 'client-2',
      clientId: 'https://rs.example.com/client.json',
      clientSecretHash: 'hashed-secret',
      enabled: true,
      audience: ['api.example.com'],
    };

    /**
     * A stub whose Redis keeps `SET … NX` keys, and a token that lives 300 s
     * more, with `claims` over its own.
     */
    async function introspection(claims: Record<string, unknown> = {}) {
      const { fastify, ctx } = createFastifyStub();
      const keys = new Map<string, number>();
      const redis = fastify.redis as unknown as Record<string, Mock>;
      // `NX` is honoured and `EX` is read as seconds, so a call without
      // either behaves as Redis would and the tests below catch it.
      redis['set'] = vi.fn(
        async (key: string, _value: string, ...args: (string | number)[]) => {
          if (args.includes('NX') && keys.has(key)) return null;
          const ex = args.indexOf('EX');
          keys.set(
            key,
            ex === -1 ? Number.POSITIVE_INFINITY : Number(args[ex + 1])
          );
          return 'OK';
        }
      );
      redis['del'] = vi.fn(async (key: string) => (keys.delete(key) ? 1 : 0));
      await introspectRoute(fastify);
      const clients = [ISSUED_TO, RESOURCE_SERVER];
      (
        fastify.repositories.oauthClients.findByClientId as unknown as Mock
      ).mockImplementation(async (_realmId: string, clientId: string) =>
        clients.find((c) => c.clientId === clientId)
      );
      (
        fastify.passwordHasher.verifyPassword as unknown as Mock
      ).mockResolvedValue(true);
      const exp = Math.floor(Date.now() / 1000) + 300;
      (
        fastify.jwtUtils.verifyOwnAccessToken as unknown as Mock
      ).mockResolvedValue({
        sub: USER,
        clientId: ISSUED_TO.clientId,
        aud: 'api.example.com',
        jti: JTI,
        exp,
        iat: exp - 900,
        iss: 'https://auth.example.com',
        ...claims,
      });
      const introspect = async (caller: { clientId: string }) => {
        if (!ctx.handler)
          throw new Error('Introspect handler was not registered');
        return (await ctx.handler(
          {
            body: {
              token: 'valid-token',
              client_id: caller.clientId,
              client_secret: 'secret',
            },
            ip: '127.0.0.1',
            headers: { 'user-agent': 'vitest' },
          },
          { send: (body: unknown) => body }
        )) as { active: boolean };
      };
      return { fastify, keys, redis, introspect };
    }

    function introspectedEvents() {
      return emitUserEventMock.mock.calls.filter(
        ([, type]) => type === 'urn:qauth:event:token.introspected:v1-rc.0'
      );
    }

    it('records the first introspection by a resource server and not its repeats', async () => {
      const { keys, redis, introspect } = await introspection();

      for (let i = 0; i < 3; i++) {
        expect((await introspect(RESOURCE_SERVER)).active).toBe(true);
      }

      expect(introspectedEvents()).toHaveLength(1);
      expect(introspectedEvents()[0]?.[3]).toEqual(
        expect.objectContaining({
          clientId: RESOURCE_SERVER.clientId,
          userId: USER,
        })
      );
      // The marker is the realm's, the token's and the caller's, and lives
      // as long as the token does.
      const marker = REDIS_KEYS.INTROSPECTED(
        'realm-1',
        JTI,
        RESOURCE_SERVER.clientId
      );
      expect(redis['set']).toHaveBeenCalledWith(
        marker,
        '1',
        'EX',
        expect.any(Number),
        'NX'
      );
      expect([...keys.keys()]).toEqual([marker]);
      expect(keys.get(marker)).toBeGreaterThanOrEqual(299);
      expect(keys.get(marker)).toBeLessThanOrEqual(300);
    });

    it('records the same token again for another introspecting client', async () => {
      const { introspect } = await introspection();

      await introspect(RESOURCE_SERVER);
      await introspect(ISSUED_TO);
      await introspect(RESOURCE_SERVER);
      await introspect(ISSUED_TO);

      expect(
        introspectedEvents().map(([, , , options]) => options?.clientId)
      ).toEqual([RESOURCE_SERVER.clientId, ISSUED_TO.clientId]);
    });

    it('records every introspection while Redis does not answer, and still answers active', async () => {
      const { fastify, redis, introspect } = await introspection();
      defined(redis['set']).mockRejectedValue(new Error('ECONNRESET'));

      expect((await introspect(RESOURCE_SERVER)).active).toBe(true);
      expect((await introspect(RESOURCE_SERVER)).active).toBe(true);

      expect(introspectedEvents()).toHaveLength(2);
      expect(fastify.log.warn).toHaveBeenCalledTimes(2);
    });

    it('records every introspection of a token with no jti', async () => {
      const { redis, introspect } = await introspection({ jti: undefined });

      await introspect(RESOURCE_SERVER);
      await introspect(RESOURCE_SERVER);

      expect(introspectedEvents()).toHaveLength(2);
      expect(redis['set']).not.toHaveBeenCalled();
    });

    it('records every introspection of a token with no exp, setting no marker', async () => {
      const { redis, introspect } = await introspection({ exp: undefined });

      await introspect(RESOURCE_SERVER);
      await introspect(RESOURCE_SERVER);

      expect(introspectedEvents()).toHaveLength(2);
      expect(redis['set']).not.toHaveBeenCalled();
    });

    it('sets no marker for an introspection that answers inactive', async () => {
      const { fastify, redis, introspect } = await introspection();
      (fastify.redis.exists as unknown as Mock).mockResolvedValue(1);

      expect((await introspect(RESOURCE_SERVER)).active).toBe(false);

      expect(redis['set']).not.toHaveBeenCalled();
      expect(introspectedEvents()).toHaveLength(0);
    });

    it('takes the marker back when the event could not be written, so the next one records it', async () => {
      const { keys, introspect } = await introspection();
      emitUserEventMock.mockRejectedValueOnce(
        new Error('connection terminated')
      );

      await expect(introspect(RESOURCE_SERVER)).rejects.toThrow(
        'connection terminated'
      );
      expect(keys.size).toBe(0);

      expect((await introspect(RESOURCE_SERVER)).active).toBe(true);
      expect(introspectedEvents()).toHaveLength(2);
      expect(keys.size).toBe(1);
    });
  });

  // It builds and loads a Fastify instance of its own: well under a second
  // alone, but past Vitest's 5 s default while every project's suite runs
  // at once (`nx run-many -t test --all`).
  it(
    'returns 400 for missing or empty token',
    { timeout: 30_000 },
    async () => {
      const app = Fastify({
        logger: false,
      }).withTypeProvider<ZodTypeProvider>();
      app.setValidatorCompiler(validatorCompiler);
      app.setSerializerCompiler(serializerCompiler);

      app.decorate('repositories', {
        oauthClientSecrets: clientSecretsStub(),
        oauthClients: { findByClientId: vi.fn() },
      } as unknown as FastifyInstance['repositories']);
      app.decorate('passwordHasher', {
        verifyPassword: vi.fn(),
      } as unknown as FastifyInstance['passwordHasher']);
      app.decorate('jwtUtils', {
        verifyOwnAccessToken: vi.fn(),
      } as unknown as FastifyInstance['jwtUtils']);

      supplyRequestRealm(app, REALM);
      // The error handler first, as the app registers it: a route registered
      // before it keeps Fastify's default handler (#365).
      await app.register(errorHandler);
      await app.register(introspectRoute);

      try {
        const response = await app.inject({
          method: 'POST',
          url: '/introspect',
          headers: {
            'content-type': 'application/json',
          },
          payload: {
            token: '',
            client_id: 'client-123',
            client_secret: 'secret',
          },
        });

        // RFC 7662 §2.3 / RFC 6749 §5.2: the OAuth error body, nothing QAuth adds.
        expect(response.statusCode).toBe(400);
        expect(response.headers['content-type']).toMatch(
          /^application\/json(?:;|$)/
        );
        const json = response.json() as Record<string, unknown>;
        expect(json).toMatchObject({ error: 'invalid_request' });
        for (const member of ['code', 'statusCode']) {
          expect(json).not.toHaveProperty(member);
        }
      } finally {
        await app.close();
      }
    }
  );
});

describe('POST /oauth/introspect — PQC reference delivery (ADR-005 / #275)', () => {
  const userUuid = '019dbc24-7a2d-724d-bf26-1923f21f2234';

  /** Drive the route handler for an authorized, valid-token introspection. */
  /**
   * A compact JWS whose PROTECTED HEADER advertises `pqc_alg`. The PQC lookup
   * is gated on the token's (already-verified) header rather than on the
   * server's current issuance posture, so a stub token must carry a realistic
   * header for the hybrid path to be exercised at all.
   */
  function tokenWithHeader(header: Record<string, unknown>): string {
    const encode = (o: unknown) =>
      Buffer.from(JSON.stringify(o)).toString('base64url');
    return `${encode(header)}.${encode({ sub: userUuid })}.c2ln`;
  }

  const HYBRID_TOKEN = tokenWithHeader({
    alg: 'EdDSA',
    pqc_ver: 'urn:qauth:jws:parallel-hybrid:v1-rc.0',
    pqc_alg: 'ML-DSA-65',
    pqc_kid: 'mldsa-1',
  });

  async function introspectValidToken(
    fastify: FastifyInstance,
    ctx: TestContext,
    token = 'valid-token'
  ) {
    const client = {
      id: 'client-1',
      clientId: 'client-123',
      clientSecretHash: 'hashed-secret',
      enabled: true,
    };
    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue(client);
    (
      fastify.passwordHasher.verifyPassword as unknown as Mock
    ).mockResolvedValue(true);
    (
      fastify.jwtUtils.verifyOwnAccessToken as unknown as Mock
    ).mockResolvedValue({
      sub: userUuid,
      clientId: client.clientId,
      jti: 'jti-1',
      exp: 1234567890,
      iat: 1234567800,
      iss: 'https://auth.example.com',
    });

    const request = {
      body: { token, client_id: client.clientId, client_secret: 'secret' },
      ip: '127.0.0.1',
      headers: { 'user-agent': 'vitest' },
    };
    const reply = { send: (body: unknown) => body };
    if (!ctx.handler) throw new Error('Introspect handler was not registered');
    return (await ctx.handler(request, reply)) as Record<string, unknown>;
  }

  it('returns the detached pqcSignature when the server issues hybrid tokens', async () => {
    const { fastify, ctx } = createFastifyStub();
    fastify.jwtUtils.isHybridSigningEnabled = () => true;
    (fastify.redis.get as unknown as Mock).mockResolvedValue(
      JSON.stringify({
        pqcSignature: 'BASE64URL_ML_DSA_SIG',
        pqcAlg: 'ML-DSA-65',
      })
    );
    await introspectRoute(fastify);

    const result = await introspectValidToken(fastify, ctx, HYBRID_TOKEN);

    expect(result['active']).toBe(true);
    expect(result['pqc_signature']).toBe('BASE64URL_ML_DSA_SIG');
    expect(result['pqc_alg']).toBe('ML-DSA-65');
    // Looked up by the digest of the VERIFIED token's signing input (ADR-022
    // §2, #1232), never by client-supplied input.
    expect(fastify.redis.get).toHaveBeenCalledWith(
      REDIS_KEYS.PQC_SIGNATURE(jwsSigningInputDigest(HYBRID_TOKEN))
    );
  });

  it('returns the hash-based signature beside it for a token whose set has an SLH-DSA key (#1248)', async () => {
    const { fastify, ctx } = createFastifyStub();
    fastify.jwtUtils.isHybridSigningEnabled = () => true;
    (fastify.redis.get as unknown as Mock).mockResolvedValue(
      JSON.stringify({
        pqcSignature: 'BASE64URL_ML_DSA_SIG',
        pqcAlg: 'ML-DSA-65',
        pqcHbsSignature: 'BASE64URL_SLH_DSA_SIG',
        pqcHbsAlg: 'SLH-DSA-SHA2-128f',
      })
    );
    await introspectRoute(fastify);

    const token = tokenWithHeader({
      alg: 'EdDSA',
      pqc_ver: 'urn:qauth:jws:parallel-hybrid:v1-rc.1',
      pqc_alg: 'ML-DSA-65',
      pqc_kid: 'mldsa-1',
      pqc_hbs_alg: 'SLH-DSA-SHA2-128f',
      pqc_hbs_kid: 'slh-1',
    });
    const result = await introspectValidToken(fastify, ctx, token);

    expect(result).toMatchObject({
      active: true,
      pqc_signature: 'BASE64URL_ML_DSA_SIG',
      pqc_alg: 'ML-DSA-65',
      pqc_hbs_signature: 'BASE64URL_SLH_DSA_SIG',
      pqc_hbs_alg: 'SLH-DSA-SHA2-128f',
    });
  });

  it('answers no hash-based members for an entry written before #1248, which has none', async () => {
    const { fastify, ctx } = createFastifyStub();
    fastify.jwtUtils.isHybridSigningEnabled = () => true;
    (fastify.redis.get as unknown as Mock).mockResolvedValue(
      JSON.stringify({
        pqcSignature: 'BASE64URL_ML_DSA_SIG',
        pqcAlg: 'ML-DSA-65',
      })
    );
    await introspectRoute(fastify);

    const result = await introspectValidToken(fastify, ctx, HYBRID_TOKEN);

    expect(result['pqc_signature']).toBe('BASE64URL_ML_DSA_SIG');
    expect(result).not.toHaveProperty('pqc_hbs_signature');
    expect(result).not.toHaveProperty('pqc_hbs_alg');
  });

  it('omits the PQC fields entirely on a classical deployment', async () => {
    const { fastify, ctx } = createFastifyStub();
    (fastify.redis.get as unknown as Mock).mockResolvedValue(null);
    await introspectRoute(fastify);

    const result = await introspectValidToken(fastify, ctx);

    expect(result['active']).toBe(true);
    expect(result).not.toHaveProperty('pqc_signature');
    expect(result).not.toHaveProperty('pqc_alg');
  });

  it('still serves stored PQC material after HYBRID_SIGNING_ENABLED is turned OFF', async () => {
    // Rollback safety. Since #248 F1 a signed `pqc_alg` is BINDING, so a token
    // minted while the flag was on is REJECTED by every PQC-aware verifier if
    // introspection stops returning its detached signature. Gating retrieval on
    // the current issuance posture would therefore make flipping the flag off a
    // hard outage for one full token lifetime, rather than a graceful rollback.
    // The TTL-bounded store drains on its own; retrieval must not be gated.
    const { fastify, ctx } = createFastifyStub();
    // Issuance is OFF...
    fastify.jwtUtils.isHybridSigningEnabled = () => false;
    // ...but a token minted before the flip still has its signature stored.
    (fastify.redis.get as unknown as Mock).mockResolvedValue(
      JSON.stringify({
        pqcSignature: 'BASE64URL_ML_DSA_SIG',
        pqcAlg: 'ML-DSA-65',
      })
    );
    await introspectRoute(fastify);

    const result = await introspectValidToken(fastify, ctx, HYBRID_TOKEN);

    expect(result['active']).toBe(true);
    expect(result['pqc_signature']).toBe('BASE64URL_ML_DSA_SIG');
    expect(result['pqc_alg']).toBe('ML-DSA-65');
  });

  it('a store miss degrades gracefully: still active, just no PQC material', async () => {
    const { fastify, ctx } = createFastifyStub();
    fastify.jwtUtils.isHybridSigningEnabled = () => true;
    (fastify.redis.get as unknown as Mock).mockResolvedValue(null);
    await introspectRoute(fastify);

    const result = await introspectValidToken(fastify, ctx);

    expect(result['active']).toBe(true);
    expect(result).not.toHaveProperty('pqc_signature');
  });

  it('a Redis OUTAGE degrades to a miss rather than failing introspection', async () => {
    // This read only hands the signature out: with hybrid signing on, the
    // own-token check (stubbed here) decided `active` with the signature
    // verified, and fails closed on an outage itself (#1187). So an outage of
    // this second read must not turn a valid introspection into a 500. The
    // PQC-aware resource server still fails closed on its own: since #248 F1
    // a token whose signed header advertises `pqc_alg` is rejected when the
    // detached signature is absent.
    const { fastify, ctx } = createFastifyStub();
    fastify.jwtUtils.isHybridSigningEnabled = () => true;
    (fastify.redis.get as unknown as Mock).mockRejectedValue(
      new Error("READONLY You can't write against a read only replica.")
    );
    await introspectRoute(fastify);

    const result = await introspectValidToken(fastify, ctx, HYBRID_TOKEN);

    expect(result['active']).toBe(true);
    expect(result).not.toHaveProperty('pqc_signature');
  });

  it('a corrupt store entry is treated as a miss, never surfaced', async () => {
    const { fastify, ctx } = createFastifyStub();
    fastify.jwtUtils.isHybridSigningEnabled = () => true;
    (fastify.redis.get as unknown as Mock).mockResolvedValue('{not json');
    await introspectRoute(fastify);

    const result = await introspectValidToken(fastify, ctx);

    expect(result['active']).toBe(true);
    expect(result).not.toHaveProperty('pqc_signature');
  });
});

describe('POST /oauth/introspect — an RS256 access token (#1177)', () => {
  /**
   * The route's stub, with the real JWT plugin's own check over a realm that
   * holds an EdDSA and an RS256 `token_signing` key, and a token signed with
   * each.
   */
  async function introspectSigned() {
    // The signer takes UUID realm ids only.
    const realmRow = testRealm({ id: '0192b000-0000-7000-8000-000000001177' });
    const issuer = realmIssuer(realmRow);
    const signer = createTestSigner();
    await signer.addRealm({ id: realmRow.id, issuer, rs256: true });
    const plugin = Fastify({ logger: false });
    await plugin.register(jwtPlugin, {
      signer: signer.signer,
      requestRealm: () => ({ id: realmRow.id, issuer }),
      accessTokenLifespan: 900,
      refreshTokenLifespan: 86400,
    });
    await plugin.ready();
    const realm = { id: realmRow.id, issuer };
    const payload = {
      sub: '019dbc24-7a2d-724d-bf26-1923f21f2234',
      clientId: 'client-123',
    };
    const rsa = await plugin.jwtUtils.signAccessToken(
      realm,
      { ...payload, aud: 'https://legacy.example/api' },
      { algorithm: 'RS256' }
    );
    const own = await plugin.jwtUtils.signAccessToken(realm, payload);

    const { fastify, ctx } = createFastifyStub();
    (
      fastify.jwtUtils.verifyOwnAccessToken as unknown as Mock
    ).mockImplementation(plugin.jwtUtils.verifyOwnAccessToken);
    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue({
      id: 'client-1',
      clientId: 'client-123',
      clientSecretHash: 'hashed-secret',
      enabled: true,
    });
    (
      fastify.passwordHasher.verifyPassword as unknown as Mock
    ).mockResolvedValue(true);
    await introspectRoute(fastify);
    const introspect = async (token: string) => {
      if (!ctx.handler)
        throw new Error('Introspect handler was not registered');
      return (await ctx.handler(
        {
          realm: realmRow,
          body: { token, client_id: 'client-123', client_secret: 'secret' },
          ip: '127.0.0.1',
          headers: { 'user-agent': 'vitest' },
        },
        { send: (body: unknown) => body }
      )) as Record<string, unknown>;
    };
    return { rsa, own, introspect, close: () => plugin.close() };
  }

  it('answers active: false for it: the token is for the resource that asked for it, not for QAuth', async () => {
    const { rsa, own, introspect, close } = await introspectSigned();
    try {
      expect(await introspect(rsa)).toEqual({ active: false });
      // The same realm's token of its own algorithm is active: the check is real.
      expect(await introspect(own)).toMatchObject({ active: true });
    } finally {
      await close();
    }
  });
});

/**
 * `private_key_jwt` at the introspection endpoint (#626): a client registered
 * for it authenticates with an RFC 7523 §2.2 assertion, under the token
 * endpoint's rules, and learns about its own tokens only, as before.
 */
describe('POST /oauth/introspect — private_key_jwt client authentication (RFC 7662 §2.1, RFC 7523 §2.2, #626)', () => {
  const BACKEND_ID = 'pkjwt-backend';
  const SECRET_CLIENT_ID = 'client-123';
  const ISSUER_ID = realmIssuer(REALM);
  const CIMD_ID = 'https://app.example.com/client.json';
  let key: ClientAssertionKey;
  let secretClientKey: ClientAssertionKey;

  beforeAll(async () => {
    key = await clientAssertionKey();
    secretClientKey = await clientAssertionKey();
  });

  /**
   * A stub that knows the backend, a secret client (which lists a key too, so
   * only its registered method refuses an assertion), and a materialised CIMD
   * client, with a Redis that honours `SET … NX`.
   */
  async function setUp() {
    const { fastify, ctx } = createFastifyStub();
    await introspectRoute(fastify);
    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockImplementation(async (_realmId: string, clientId: string) => {
      if (clientId === BACKEND_ID) {
        return {
          id: 'client-row-backend',
          clientId: BACKEND_ID,
          clientSecretHash: 'hashed-secret',
          enabled: true,
          audience: null,
          tokenEndpointAuthMethod: 'private_key_jwt',
          jwks: clientJwks(key),
        };
      }
      if (clientId === SECRET_CLIENT_ID) {
        return {
          id: 'client-row-secret',
          clientId: SECRET_CLIENT_ID,
          clientSecretHash: 'hashed-secret',
          enabled: true,
          audience: null,
          tokenEndpointAuthMethod: 'client_secret_basic',
          jwks: clientJwks(secretClientKey),
        };
      }
      if (clientId === CIMD_ID) {
        return {
          id: 'client-row-cimd',
          clientId: CIMD_ID,
          clientSecretHash: 'unused',
          enabled: true,
          audience: null,
          tokenEndpointAuthMethod: 'private_key_jwt',
          jwks: clientJwks(key),
          metadata: { registrationType: 'cimd' },
        };
      }
      return undefined;
    });
    (
      fastify.passwordHasher.verifyPassword as unknown as Mock
    ).mockResolvedValue(true);
    const written = new Set<string>();
    (fastify.redis.set as unknown as Mock).mockImplementation(
      async (redisKey: string, _value: string, ...options: unknown[]) => {
        if (options.includes('NX') && written.has(redisKey)) return null;
        written.add(redisKey);
        return 'OK';
      }
    );
    return { fastify, ctx };
  }

  /** A client_credentials token issued to `clientId`. */
  function tokenOf(fastify: FastifyInstance, clientId: string): void {
    const now = Math.floor(Date.now() / 1000);
    (
      fastify.jwtUtils.verifyOwnAccessToken as unknown as Mock
    ).mockResolvedValue({
      sub: clientId,
      clientId,
      jti: `jti-${clientId}`,
      exp: now + 600,
      iat: now,
      iss: ISSUER_ID,
    });
  }

  function introspectAs(
    ctx: TestContext,
    body: Record<string, string>,
    headers: Record<string, string> = {}
  ): Promise<unknown> {
    return defined(ctx.handler)(
      {
        id: 'req-1',
        body,
        ip: '127.0.0.1',
        headers: { 'user-agent': 'vitest', ...headers },
      },
      { send: (answer: unknown) => answer, header: vi.fn() }
    );
  }

  /** The refusal every failure answers: the bare `invalid_client`, no reason on the wire. */
  async function expectBareInvalidClient(
    pending: Promise<unknown>
  ): Promise<void> {
    const error = await pending.then(
      () => undefined,
      (caught: unknown) => caught
    );
    expect(error).toBeInstanceOf(InvalidClientError);
    expect((error as InvalidClientError).errorDescription).toBeUndefined();
  }

  it('reports its own token active to a private_key_jwt client that authenticates with an assertion', async () => {
    const { fastify, ctx } = await setUp();
    tokenOf(fastify, BACKEND_ID);

    const answer = await introspectAs(ctx, {
      token: 'backend-token',
      ...(await clientAssertionFields(key, BACKEND_ID, ISSUER_ID)),
    });

    expect(answer).toMatchObject({ active: true, client_id: BACKEND_ID });
    expect(fastify.passwordHasher.verifyPassword).not.toHaveBeenCalled();
  });

  it("reports another client's token inactive to a private_key_jwt client (RFC 7662 §2.2)", async () => {
    const { fastify, ctx } = await setUp();
    tokenOf(fastify, SECRET_CLIENT_ID);

    const answer = await introspectAs(ctx, {
      token: 'secret-client-token',
      ...(await clientAssertionFields(key, BACKEND_ID, ISSUER_ID)),
    });

    expect(answer).toEqual({ active: false });
  });

  it('refuses an assertion whose aud is the token endpoint URL (RFC 7523 §3, §3.2)', async () => {
    const { fastify, ctx } = await setUp();
    tokenOf(fastify, BACKEND_ID);

    await expectBareInvalidClient(
      introspectAs(ctx, {
        token: 'backend-token',
        ...(await clientAssertionFields(key, BACKEND_ID, ISSUER_ID, {
          audience: `${ISSUER_ID}/oauth/token`,
        })),
      })
    );
    expect(fastify.jwtUtils.verifyOwnAccessToken).not.toHaveBeenCalled();
    // The reason goes to the operator's log, never to the caller.
    expect(fastify.log.warn).toHaveBeenCalledWith(
      expect.objectContaining({
        endpoint: '/oauth/introspect',
        reason: 'client_assertion signature or claims are invalid',
      }),
      'client authentication refused'
    );
    expect(emitUserEventMock).toHaveBeenCalledWith(
      expect.anything(),
      'urn:qauth:event:token.introspection_failed:v1-rc.0',
      { error: 'invalid_client', reason: 'client_authentication_failed' },
      { realmId: 'realm-1', actor: 'client' }
    );
  });

  it('refuses an assertion whose aud holds the issuer next to another value (RFC 7523 §3, §3.2)', async () => {
    const { fastify, ctx } = await setUp();
    tokenOf(fastify, BACKEND_ID);

    await expectBareInvalidClient(
      introspectAs(ctx, {
        token: 'backend-token',
        ...(await clientAssertionFields(key, BACKEND_ID, ISSUER_ID, {
          audience: [ISSUER_ID, 'https://rs.example.com'],
        })),
      })
    );
    expect(fastify.jwtUtils.verifyOwnAccessToken).not.toHaveBeenCalled();
  });

  it('refuses a replayed jti: the second presentation of one assertion (RFC 7523 §3, §3.2)', async () => {
    const { fastify, ctx } = await setUp();
    tokenOf(fastify, BACKEND_ID);
    const fields = await clientAssertionFields(key, BACKEND_ID, ISSUER_ID);

    expect(
      await introspectAs(ctx, { token: 'backend-token', ...fields })
    ).toMatchObject({
      active: true,
    });
    await expectBareInvalidClient(
      introspectAs(ctx, { token: 'backend-token', ...fields })
    );
  });

  it('refuses an assertion from a client registered for a secret, and a secret from a client registered for private_key_jwt', async () => {
    const { fastify, ctx } = await setUp();

    // Signed with a key the secret client lists: only its method refuses it.
    await expectBareInvalidClient(
      introspectAs(ctx, {
        token: 'whatever',
        ...(await clientAssertionFields(
          secretClientKey,
          SECRET_CLIENT_ID,
          ISSUER_ID
        )),
      })
    );
    expect(fastify.log.warn).toHaveBeenCalledWith(
      expect.objectContaining({
        reason: 'client is not registered for private_key_jwt',
      }),
      'client authentication refused'
    );
    // The stub's hasher accepts any secret: only the method refuses it.
    await expectBareInvalidClient(
      introspectAs(ctx, {
        token: 'whatever',
        client_id: BACKEND_ID,
        client_secret: 'secret',
      })
    );
    expect(fastify.passwordHasher.verifyPassword).not.toHaveBeenCalled();
  });

  it('refuses a CIMD client, however well it signs: introspection takes stored clients only (#626)', async () => {
    const { fastify, ctx } = await setUp();
    tokenOf(fastify, CIMD_ID);

    await expectBareInvalidClient(
      introspectAs(ctx, {
        token: 'cimd-token',
        ...(await clientAssertionFields(key, CIMD_ID, ISSUER_ID)),
      })
    );
    expect(fastify.jwtUtils.verifyOwnAccessToken).not.toHaveBeenCalled();
    // Refused before the signature check: its jti is not spent.
    expect(fastify.redis.set).not.toHaveBeenCalled();
  });

  it('refuses a request that presents a secret and an assertion with invalid_client, checking neither (RFC 6749 §2.3)', async () => {
    const { fastify, ctx } = await setUp();
    const assertion = await clientAssertionFields(key, BACKEND_ID, ISSUER_ID);
    const basic = `Basic ${Buffer.from(`${SECRET_CLIENT_ID}:secret`).toString('base64')}`;

    await expectBareInvalidClient(
      introspectAs(
        ctx,
        { token: 'whatever', ...assertion },
        { authorization: basic }
      )
    );
    await expectBareInvalidClient(
      introspectAs(ctx, {
        token: 'whatever',
        client_secret: 'secret',
        ...assertion,
      })
    );
    expect(fastify.passwordHasher.verifyPassword).not.toHaveBeenCalled();
    expect(fastify.redis.set).not.toHaveBeenCalled();
  });
});

describe('POST /oauth/introspect — a token of an Authority Tree (ADR-014 §2, §6, #1690)', () => {
  const USER = '019dbc24-7a2d-724d-bf26-1923f21f2234';
  const TREE = '6f1c2a7e-3b4d-4e5f-9a6b-7c8d9e0f1a2b';
  const NODE = '0192f1c4-7777-7000-8000-000000000001';
  const ROOT = '0192f1c4-7777-7000-8000-000000000002';
  const CHILD = '0192f1c4-7777-7000-8000-000000000003';
  const JTI = '0192f1c4-7777-7000-8000-000000000004';
  const AGENT = {
    id: 'client-1',
    clientId: 'agent',
    clientSecretHash: 'hashed-secret',
    enabled: true,
    audience: null,
  };
  const STRANGER = { ...AGENT, id: 'client-2', clientId: 'stranger' };
  const TOKEN = {
    sub: USER,
    clientId: AGENT.clientId,
    aud: 'https://api.example.com',
    jti: JTI,
    exp: 1_800_000_900,
    iat: 1_800_000_000,
    iss: 'https://auth.example.com',
    token_use: 'access',
    treeId: TREE,
  };
  /** What is answered of {@link TOKEN} without its tree. */
  const WITHOUT_TREE = {
    active: true,
    sub: USER,
    client_id: AGENT.clientId,
    aud: TOKEN.aud,
    exp: TOKEN.exp,
    iat: TOKEN.iat,
    iss: TOKEN.iss,
    token_type: 'Bearer',
  };
  const BOT = {
    id: '019b2d4e-6f7a-7b8c-9d0e-1f2a3b4c5d6e',
    handle: 'release-bot',
    displayName: 'Release bot',
    ownerUserId: TOKEN.sub,
  };
  const PATH = {
    nodeId: NODE,
    parentJti: null,
    depth: 0,
    revokedAt: null,
    agentId: null as string | null,
    ancestors: [],
  };

  const settings = env as { AUTHORITY_TREE_ENABLED?: boolean };
  beforeEach(() => {
    settings.AUTHORITY_TREE_ENABLED = true;
    vi.mocked(ensureMinimumResponseTime).mockClear();
  });
  afterEach(() => {
    delete settings.AUTHORITY_TREE_ENABLED;
  });

  /**
   * An introspection of {@link TOKEN}, with `claims` over its own, by `caller`,
   * where the ledger says `path` of it.
   */
  async function setup({
    claims = {},
    path = PATH,
    caller = AGENT,
  }: {
    readonly claims?: Record<string, unknown>;
    readonly path?: unknown;
    readonly caller?: typeof AGENT;
  } = {}) {
    const { fastify, ctx } = createFastifyStub();
    const findPath = vi.fn().mockResolvedValue(path ?? undefined);
    Object.assign(fastify.repositories, { agentTokenLedger: { findPath } });
    await introspectRoute(fastify);
    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockImplementation(async (_realmId: string, clientId: string) =>
      [AGENT, STRANGER].find((client) => client.clientId === clientId)
    );
    (
      fastify.passwordHasher.verifyPassword as unknown as Mock
    ).mockResolvedValue(true);
    (
      fastify.jwtUtils.verifyOwnAccessToken as unknown as Mock
    ).mockResolvedValue({ ...TOKEN, ...claims });
    const introspect = () =>
      defined(ctx.handler)(
        {
          body: {
            token: 'valid-token',
            client_id: caller.clientId,
            client_secret: 'secret',
          },
          ip: '127.0.0.1',
          headers: { 'user-agent': 'vitest' },
        },
        { send: (body: unknown) => body }
      );
    return { fastify, findPath, introspect };
  }

  it('answers a token with nothing above it at depth 0, with an empty chain and no parent', async () => {
    const { findPath, introspect } = await setup();

    expect(await introspect()).toStrictEqual({
      ...WITHOUT_TREE,
      scope: undefined,
      jti: JTI,
      tree_id: TREE,
      token_use: 'access',
      qauth_delegation: {
        node_id: NODE,
        depth: 0,
        revoked: false,
        chain: [],
      },
    });
    expect(findPath.mock.calls).toEqual([[REALM.id, JTI]]);
  });

  it('names the agent the tree roots in by its id and its handle now, whatever the depth (#1696)', async () => {
    const { fastify, introspect } = await setup({
      path: { ...PATH, depth: 2, parentJti: CHILD, agentId: BOT.id },
    });
    const findById = vi.fn().mockResolvedValue(BOT);
    Object.assign(fastify.repositories, { agents: { findById } });

    expect(await introspect()).toMatchObject({
      qauth_delegation: {
        depth: 2,
        agent: { id: BOT.id, handle: 'release-bot' },
      },
    });
    expect(findById.mock.calls).toEqual([[REALM.id, BOT.id]]);
    // Nothing else of the agent: whoever introspects a token is not its owner.
    const answer = (await introspect()) as {
      qauth_delegation: { agent: object };
    };
    expect(Object.keys(answer.qauth_delegation.agent)).toEqual([
      'id',
      'handle',
    ]);
  });

  it('answers what the person approved the agent for, as the token carries it (RFC 9396 §9.2, #1695)', async () => {
    const authorizationDetails = [
      { type: 'https://schemas.qauth.dev/agent-task/v1-rc.0', purpose: 'Look' },
    ];
    const { introspect } = await setup({ claims: { authorizationDetails } });

    const answer = await introspect();

    expect(answer).toMatchObject({
      authorization_details: authorizationDetails,
    });
    expect(introspectResponseSchema.parse(answer)).toEqual(answer);

    settings.AUTHORITY_TREE_ENABLED = false;
    expect(await introspect()).not.toHaveProperty('authorization_details');
  });

  it("answers the token's own act, whatever its actors say, and the tokens above it with their times in seconds", async () => {
    const act = {
      sub: 'aide',
      sub_profile: 'ai_agent',
      act: { sub: 'agent', iss: 'https://auth.example.com' },
    };
    const { introspect } = await setup({
      claims: { act },
      path: {
        ...PATH,
        depth: 2,
        parentJti: CHILD,
        ancestors: [
          {
            jti: ROOT,
            clientId: 'agent',
            instanceJkt: 'r'.repeat(43),
            scope: ['read', 'write'],
            issuedAt: 1_799_999_000_000,
          },
          {
            jti: CHILD,
            clientId: 'agent',
            instanceJkt: null,
            scope: [],
            issuedAt: 1_799_999_500_000,
          },
        ],
      },
    });

    const answer = await introspect();

    // No key and no scope of theirs: the caller is no node of the tree.
    expect(answer).toMatchObject({
      act,
      qauth_delegation: {
        parent_jti: CHILD,
        depth: 2,
        chain: [
          { jti: ROOT, client_id: 'agent', issued_at: 1_799_999_000 },
          { jti: CHILD, client_id: 'agent', issued_at: 1_799_999_500 },
        ],
      },
    });
    // The response schema lets all of it through.
    expect(introspectResponseSchema.parse(answer)).toEqual(answer);
  });

  it.each([
    [
      'its row is revoked',
      { path: { ...PATH, revokedAt: 1_800_000_100_000 } },
      'authority_tree_token_revoked',
    ],
    [
      'the ledger has no row of it',
      { path: null },
      'authority_tree_token_unknown',
    ],
    [
      'it has no jti to find a row by',
      { claims: { jti: undefined } },
      'authority_tree_token_unknown',
    ],
  ])(
    'answers a token inactive when %s, and records why',
    async (_, by, reason) => {
      const { fastify, introspect } = await setup(by);

      expect(await introspect()).toStrictEqual({ active: false });
      expect(emitUserEventMock.mock.calls).toEqual([
        [
          expect.anything(),
          'urn:qauth:event:token.introspection_failed:v1-rc.0',
          { error: 'invalid_token', reason },
          {
            realmId: REALM.id,
            clientId: AGENT.clientId,
            actor: 'client',
            userId: USER,
          },
        ],
      ]);
      // No marker: it was not introspected as an active token.
      expect(fastify.redis.set).not.toHaveBeenCalled();
      expect(ensureMinimumResponseTime).toHaveBeenCalledWith(
        expect.any(Number),
        MIN_RESPONSE_TIME_MS.INTROSPECT
      );
    }
  );

  it('answers a caller that may not introspect the token with active false, and reads no ledger (RFC 7662 §2.2)', async () => {
    const { findPath, introspect } = await setup({ caller: STRANGER });

    expect(await introspect()).toStrictEqual({ active: false });
    expect(findPath).not.toHaveBeenCalled();
    expect(emitUserEventMock.mock.calls.map(([, , data]) => data)).toEqual([
      { error: 'invalid_token', reason: 'client_not_authorized' },
    ]);
  });

  it('reads no ledger for a token the denylist has', async () => {
    const { fastify, findPath, introspect } = await setup();
    (fastify.redis.exists as unknown as Mock).mockResolvedValue(1);

    expect(await introspect()).toStrictEqual({ active: false });
    expect(findPath).not.toHaveBeenCalled();
  });

  it.each([
    ['in no tree', true, { treeId: undefined }],
    ['of a tree while the switch is off', false, {}],
  ])(
    'answers a token %s as without a tree, and reads no ledger',
    async (_, on, claims) => {
      settings.AUTHORITY_TREE_ENABLED = on;
      const { findPath, introspect } = await setup({
        claims: { act: { sub: 'agent' }, ...claims },
      });

      expect(await introspect()).toEqual(WITHOUT_TREE);
      expect(findPath).not.toHaveBeenCalled();
    }
  );

  it('answers no token active while the ledger cannot be read', async () => {
    const { findPath, introspect } = await setup();
    findPath.mockRejectedValue(new Error('the database is down'));

    await expect(introspect()).rejects.toThrow('the database is down');
  });
});

describe('POST /oauth/introspect — asked by a node of an Authority Tree (ADR-014 §2, ADR-015 Decision 3, #1724)', () => {
  const USER = '019dbc24-7a2d-724d-bf26-1923f21f2234';
  const TREE = '6f1c2a7e-3b4d-4e5f-9a6b-7c8d9e0f1a2b';
  const OTHER_TREE = '7f1c2a7e-3b4d-4e5f-9a6b-7c8d9e0f1a2b';
  const ROOT = '0192f1c4-7777-7000-8000-000000000002';
  const CHILD = '0192f1c4-7777-7000-8000-000000000003';
  const JTI = '0192f1c4-7777-7000-8000-000000000004';
  const OWN_JTI = '0192f1c4-7777-7000-8000-000000000005';
  const KEY = 'n'.repeat(43);
  const ISSUER_ID = realmIssuer(REALM);
  /** The headers a node proves itself with. Each test says what the guard makes of them. */
  const PROOF = { authorization: 'DPoP own-token', dpop: 'a-proof' };
  const AGENT_TYPE = 'agent-type';
  /** An agent client that no operator gave a mode. */
  const PLAIN_AGENT = 'plain-agent';
  const GATEWAY = 'gateway';

  let key: ClientAssertionKey;
  beforeAll(async () => {
    key = await clientAssertionKey();
  });

  const settings = env as { AUTHORITY_TREE_ENABLED?: boolean };
  beforeEach(() => {
    settings.AUTHORITY_TREE_ENABLED = true;
    vi.mocked(ensureMinimumResponseTime).mockClear();
  });
  afterEach(() => {
    delete settings.AUTHORITY_TREE_ENABLED;
  });

  const BARE = [
    { jti: ROOT, client_id: 'lead', issued_at: 1_799_999_000 },
    { jti: CHILD, client_id: AGENT_TYPE, issued_at: 1_799_999_500 },
  ];
  /** As {@link BARE}, for a node: the one above without a key and a scope has neither. */
  const FULL = [
    { ...BARE[0], jkt: 'r'.repeat(43), scope: 'read write' },
    BARE[1],
  ];

  /** The row of the token the node proves itself with. */
  const ROW = {
    jti: OWN_JTI,
    realmId: REALM.id,
    treeId: TREE,
    nodeId: '0192f1c4-7777-7000-8000-000000000001',
    userId: USER,
    clientId: AGENT_TYPE,
    instanceJkt: KEY,
    revokedAt: null,
  };
  const CLAIMS = {
    sub: USER,
    clientId: AGENT_TYPE,
    jti: OWN_JTI,
    treeId: TREE,
    iat: 1_800_000_000,
    cnf: { jkt: KEY },
  };

  /**
   * The route, asked about a token of {@link TREE} that is for the gateway too. The
   * guard takes the access token in the request's header as `own` says, and the ledger
   * has `row` of it.
   */
  async function setup({
    own = async () => CLAIMS,
    row = ROW,
  }: {
    readonly own?: () => Promise<unknown>;
    readonly row?: unknown;
  } = {}) {
    const { fastify, ctx } = createFastifyStub();
    const verifyRequestAccessToken = vi.fn(own);
    const findByJti = vi.fn(async () => row ?? undefined);
    const findPath = vi.fn(async () => ({
      nodeId: ROW.nodeId,
      parentJti: CHILD,
      depth: 1,
      revokedAt: null,
      agentId: null,
      ancestors: [
        {
          jti: ROOT,
          clientId: 'lead',
          instanceJkt: 'r'.repeat(43),
          scope: ['read', 'write'],
          issuedAt: 1_799_999_000_000,
        },
        {
          jti: CHILD,
          clientId: AGENT_TYPE,
          instanceJkt: null,
          scope: [],
          issuedAt: 1_799_999_500_000,
        },
      ],
    }));
    Object.assign(fastify, { verifyRequestAccessToken });
    Object.assign(fastify.repositories, {
      agentTokenLedger: { findByJti, findPath },
    });
    await introspectRoute(fastify);
    const client = {
      clientSecretHash: 'hashed-secret',
      enabled: true,
      audience: null,
    };
    const clients: Record<string, object> = {
      [AGENT_TYPE]: {
        ...client,
        id: 'row-agent-type',
        clientId: AGENT_TYPE,
        isAgent: true,
        maxAgentMode: 'exec',
        tokenEndpointAuthMethod: 'private_key_jwt',
        jwks: clientJwks(key),
      },
      [PLAIN_AGENT]: {
        ...client,
        id: 'row-plain-agent',
        clientId: PLAIN_AGENT,
        isAgent: true,
        maxAgentMode: null,
        audience: ['https://api.example.com'],
      },
      [GATEWAY]: {
        ...client,
        id: 'row-gateway',
        clientId: GATEWAY,
        isAgent: false,
        audience: ['https://api.example.com'],
      },
    };
    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockImplementation(
      async (_realmId: string, clientId: string) => clients[clientId]
    );
    (
      fastify.passwordHasher.verifyPassword as unknown as Mock
    ).mockResolvedValue(true);
    const verifyOwnAccessToken = fastify.jwtUtils
      .verifyOwnAccessToken as unknown as Mock;
    verifyOwnAccessToken.mockResolvedValue({
      sub: USER,
      clientId: AGENT_TYPE,
      aud: 'https://api.example.com',
      jti: JTI,
      exp: 1_800_000_900,
      iat: 1_800_000_000,
      iss: ISSUER_ID,
      token_use: 'access',
      treeId: TREE,
    });
    const introspect = async (
      headers: Readonly<Record<string, string>> = {},
      caller = AGENT_TYPE
    ) =>
      (await defined(ctx.handler)(
        {
          id: 'req-1',
          body: {
            token: 'asked-token',
            ...(caller === AGENT_TYPE
              ? await clientAssertionFields(key, AGENT_TYPE, ISSUER_ID, {
                  typ: CLIENT_AUTHENTICATION_TYP,
                })
              : { client_id: caller, client_secret: 'secret' }),
          },
          ip: '127.0.0.1',
          headers: { 'user-agent': 'vitest', ...headers },
        },
        { send: (body: unknown) => body, header: vi.fn() }
      )) as Record<string, unknown>;
    return {
      introspect,
      findByJti,
      findPath,
      verifyOwnAccessToken,
      verifyRequestAccessToken,
    };
  }

  const chainOf = (answer: Record<string, unknown>) =>
    (answer['qauth_delegation'] as { chain: unknown }).chain;

  it('tells a node of the tree the key and the scope of each token above, where it has one', async () => {
    const { introspect } = await setup();

    const answer = await introspect(PROOF);

    expect(chainOf(answer)).toStrictEqual(FULL);
    expect(introspectResponseSchema.parse(answer)).toEqual(answer);
  });

  it('tells a node of another tree of the same type and person neither', async () => {
    const { introspect, findByJti } = await setup({
      own: async () => ({ ...CLAIMS, treeId: OTHER_TREE }),
      row: { ...ROW, treeId: OTHER_TREE },
    });

    expect(chainOf(await introspect(PROOF))).toStrictEqual(BARE);
    expect(findByJti.mock.calls).toEqual([[REALM.id, OWN_JTI]]);
  });

  it('tells its agent type alone neither, and reads no token of it', async () => {
    const { introspect, verifyRequestAccessToken } = await setup();

    expect(chainOf(await introspect())).toStrictEqual(BARE);
    expect(verifyRequestAccessToken).not.toHaveBeenCalled();
  });

  it.each([
    ['both', PROOF],
    ['the token', { authorization: PROOF.authorization }],
    ['the proof', { dpop: PROOF.dpop }],
  ])(
    'answers a client that is no agent as before when it passes on %s of somebody else',
    async (_, headers) => {
      const { introspect, verifyRequestAccessToken } = await setup();

      expect(chainOf(await introspect(headers, GATEWAY))).toStrictEqual(BARE);
      expect(verifyRequestAccessToken).not.toHaveBeenCalled();
    }
  );

  it.each([
    ['a token and a proof', PROOF],
    ['a token without a proof', { authorization: PROOF.authorization }],
    ['a token under the scheme in lower case', { authorization: 'dpop own' }],
    ['the scheme without a token', { authorization: 'DPoP' }],
    ['a proof without a token', { dpop: PROOF.dpop }],
    ['a proof with a Bearer token', { ...PROOF, authorization: 'Bearer own' }],
    ['an empty proof', { dpop: '' }],
  ])(
    'refuses an agent that sends %s and is not let in, before it reads the token that is asked about',
    async (_, headers) => {
      const refusal = new JWTInvalidError('Invalid DPoP key binding');
      const { introspect, findPath, verifyOwnAccessToken } = await setup({
        own: () => Promise.reject(refusal),
      });

      await expect(introspect(headers)).rejects.toBe(refusal);

      expect(verifyOwnAccessToken).not.toHaveBeenCalled();
      expect(findPath).not.toHaveBeenCalled();
      // The agent type did authenticate: the event names it, and no person.
      expect(emitUserEventMock.mock.calls).toEqual([
        [
          expect.anything(),
          'urn:qauth:event:token.introspection_failed:v1-rc.0',
          { error: 'invalid_token' },
          { realmId: REALM.id, clientId: AGENT_TYPE, actor: 'client' },
        ],
      ]);
      expect(ensureMinimumResponseTime).toHaveBeenCalledWith(
        expect.any(Number),
        MIN_RESPONSE_TIME_MS.INTROSPECT
      );
    }
  );

  it.each([
    [
      'whose row is revoked',
      { row: { ...ROW, revokedAt: 1_800_000_000_000 } },
      'authority_tree_token_revoked',
    ],
    ['the ledger has no row of', { row: null }, 'authority_tree_token_unknown'],
    [
      'whose row names another key',
      { row: { ...ROW, instanceJkt: 'x'.repeat(43) } },
      'authority_tree_key_mismatch',
    ],
    [
      'of another agent type',
      { own: async () => ({ ...CLAIMS, clientId: 'lead' }) },
      'token_of_another_client',
    ],
  ])(
    'refuses a node that proves a token %s, and says why in the event alone',
    async (_, by, reason) => {
      const { introspect, findPath, verifyOwnAccessToken } = await setup(by);

      const refused = await introspect(PROOF).catch((error: unknown) => error);

      expect(refused).toBeInstanceOf(JWTInvalidError);
      expect((refused as Error).message).not.toContain(reason);
      expect(verifyOwnAccessToken).not.toHaveBeenCalled();
      expect(findPath).not.toHaveBeenCalled();
      expect(emitUserEventMock.mock.calls.map(([, , data]) => data)).toEqual([
        { error: 'invalid_token', reason },
      ]);
    }
  );

  it('refuses an agent client without a mode that asks as a node, and answers it as before when it does not', async () => {
    const { introspect, verifyOwnAccessToken, verifyRequestAccessToken } =
      await setup();

    await expect(introspect(PROOF, PLAIN_AGENT)).rejects.toBeInstanceOf(
      InvalidClientError
    );
    expect(verifyRequestAccessToken).not.toHaveBeenCalled();
    expect(verifyOwnAccessToken).not.toHaveBeenCalled();
    expect(emitUserEventMock.mock.calls.map(([, , data]) => data)).toEqual([
      { error: 'invalid_client', reason: 'client_authentication_failed' },
    ]);

    expect(chainOf(await introspect({}, PLAIN_AGENT))).toStrictEqual(BARE);
  });

  it('reads neither header while the switch is off', async () => {
    settings.AUTHORITY_TREE_ENABLED = false;
    const { introspect, verifyRequestAccessToken } = await setup({
      own: () => Promise.reject(new JWTInvalidError('refused')),
    });

    const answer = await introspect(PROOF);

    expect(answer).toEqual(await introspect());
    expect(answer).toMatchObject({ active: true });
    expect(answer).not.toHaveProperty('qauth_delegation');
    expect(verifyRequestAccessToken).not.toHaveBeenCalled();
  });
});
