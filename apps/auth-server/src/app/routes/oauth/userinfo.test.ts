import {
  InvalidRequestError,
  JWTExpiredError,
  JWTInvalidError,
  MissingAccessTokenError,
} from '@qauth-labs/shared-errors';
import { defined } from '@qauth-labs/shared-testing/defined';
import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import Fastify from 'fastify';
import {
  serializerCompiler,
  validatorCompiler,
  type ZodTypeProvider,
} from 'fastify-type-provider-zod';
import { beforeEach, describe, expect, it, type Mock, vi } from 'vitest';

import { testPolicyStore } from '../../../testing/realm-policies';
import { supplyRequestRealm, testRealm } from '../../../testing/request-realm';
import { emitUserEvent } from '../../helpers/user-events';
import errorHandler, { type ErrorFormat } from '../../plugins/error-handler';
import userinfoRoute from './userinfo';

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
    USERINFO_RATE_LIMIT: 60,
    USERINFO_RATE_WINDOW: 60,
  },
}));

const ISSUER = 'http://localhost:3000';

/**
 * The realm the realm resolver (#486) decorated every request with. Its issuer
 * is the one the tokens name: userinfo refuses a token whose `iss` is not the
 * request realm's before anything else (#489), so every fixture carries
 * `iss: ISSUER`.
 */
const REALM = testRealm({ id: 'realm-1', issuer: ISSUER });

type Handler = (
  request: FastifyRequest,
  reply: FastifyReply
) => Promise<unknown>;

/** One wrapper per handler, so GET and POST still share one handler reference. */
const realmWrappers = new WeakMap<Handler, Handler>();

/** A request keeps the realm it names; any other gets {@link REALM}. */
function withRequestRealm(handler: Handler): Handler {
  let wrapped = realmWrappers.get(handler);
  if (wrapped === undefined) {
    wrapped = (request, reply) => {
      request.realm ??= REALM;
      return handler(request, reply);
    };
    realmWrappers.set(handler, wrapped);
  }
  return wrapped;
}
const USERINFO_URL = `${ISSUER}/oauth/userinfo`;
/**
 * The audience of a token from a client's own code flow with no `resource`:
 * `resolveAudience` falls back to the client_id. Every fixture that is not
 * about the audience rule carries it, so it reaches the claim logic.
 */
const OWN_AUDIENCE = { clientId: 'client-1', aud: 'client-1' };
interface TestContext {
  handler?: (request: FastifyRequest, reply: FastifyReply) => Promise<unknown>;
  options?: {
    preHandler?: (
      request: FastifyRequest,
      reply: FastifyReply
    ) => Promise<void>;
    config?: { errorFormat?: ErrorFormat };
  };
  postHandler?: (
    request: FastifyRequest,
    reply: FastifyReply
  ) => Promise<unknown>;
  postOptions?: {
    preHandler?: (
      request: FastifyRequest,
      reply: FastifyReply
    ) => Promise<void>;
    config?: { errorFormat?: ErrorFormat };
  };
}

type RouteRegistrar = {
  get: (
    url: string,
    opts: TestContext['options'],
    handler: (request: FastifyRequest, reply: FastifyReply) => Promise<unknown>
  ) => RouteRegistrar;
  post: (
    url: string,
    opts: TestContext['postOptions'],
    handler: (request: FastifyRequest, reply: FastifyReply) => Promise<unknown>
  ) => RouteRegistrar;
};

function createFastifyStub() {
  const ctx: TestContext = {};

  const fastify: FastifyInstance & {
    withTypeProvider: () => RouteRegistrar;
    requireJwt: (request: FastifyRequest, reply: FastifyReply) => Promise<void>;
    repositories: {
      users: {
        findById: Mock;
      };
      userAttributes: {
        findVerifiedByUserIdAndKey: Mock;
        listForAccount: Mock;
      };
    };
  } = {
    withTypeProvider: () => {
      const route: RouteRegistrar = {
        get: (
          _url: string,
          opts: TestContext['options'],
          handler: (
            request: FastifyRequest,
            reply: FastifyReply
          ) => Promise<unknown>
        ) => {
          ctx.handler = withRequestRealm(handler);
          ctx.options = opts;
          return route;
        },
        post: (
          _url: string,
          opts: TestContext['postOptions'],
          handler: (
            request: FastifyRequest,
            reply: FastifyReply
          ) => Promise<unknown>
        ) => {
          ctx.postHandler = withRequestRealm(handler);
          ctx.postOptions = opts;
          return route;
        },
      };
      return route;
    },
    requireJwt: vi.fn(),
    jwtUtils: {},
    // The realm's policies, with the default profile schema (#1094).
    policyStore: testPolicyStore(),
    repositories: {
      users: {
        findById: vi.fn() as unknown as Mock,
      },
      // The token's client (#1111): one never suspended, unless a case says
      // otherwise.
      oauthClients: {
        findByClientId: vi.fn().mockResolvedValue({
          clientId: 'client-1',
          notValidBefore: null,
          suspended: false,
        }) as unknown as Mock,
      },
      // The client's and the scopes' token mappers (#703): none, unless a
      // case says otherwise.
      tokenMappers: {
        listForToken: vi.fn().mockResolvedValue([]) as unknown as Mock,
      },
      // #229: email claims resolve from verified attributes under the email
      // scope; the default fixture mirrors the pre-#229 user values. The
      // display name (#1094) is read of every row: none, unless a case says so.
      userAttributes: {
        listForAccount: vi.fn().mockResolvedValue([]) as unknown as Mock,
        findVerifiedByUserIdAndKey: vi.fn().mockResolvedValue([
          {
            id: 'attr-1',
            userId: 'user-1',
            source: 'self_reported',
            attrKey: 'email',
            attrValue: 'user@example.com',
            verified: true,
            expiresAt: null,
            createdAt: 1,
            updatedAt: 1,
          },
        ]) as unknown as Mock,
      },
    },
  } as unknown as FastifyInstance & {
    withTypeProvider: () => RouteRegistrar;
    requireJwt: (request: FastifyRequest, reply: FastifyReply) => Promise<void>;
    repositories: {
      users: {
        findById: Mock;
      };
      userAttributes: {
        findVerifiedByUserIdAndKey: Mock;
        listForAccount: Mock;
      };
    };
  };

  return { fastify, ctx };
}

/**
 * The error format the real `GET /oauth/userinfo` route declares, for the
 * stand-in routes below that answer through the real error handler (#513).
 */
async function userinfoErrorConfig(): Promise<{ errorFormat?: ErrorFormat }> {
  const { fastify, ctx } = createFastifyStub();
  await userinfoRoute(fastify);
  return { errorFormat: ctx.options?.config?.errorFormat };
}

/**
 * An RFC 6750 §3.1 `invalid_token` refusal as it reaches the wire: a 401 with
 * the Bearer challenge, and the OAuth body, `error` and nothing QAuth adds.
 */
function expectInvalidTokenAnswer(response: {
  statusCode: number;
  headers: Record<string, unknown>;
  json: () => unknown;
}): void {
  expect(response.statusCode).toBe(401);
  expect(response.headers['content-type']).toMatch(/^application\/json(?:;|$)/);
  expect(response.headers['www-authenticate']).toMatch(
    /^Bearer realm="OAuth", error="invalid_token"(?:,|$)/
  );
  const json = response.json() as Record<string, unknown>;
  expect(json).toMatchObject({ error: 'invalid_token' });
  for (const member of ['code', 'statusCode']) {
    expect(json).not.toHaveProperty(member);
  }
}

describe('GET /userinfo route', () => {
  it('registers route with requireJwt as preHandler', async () => {
    const { fastify, ctx } = createFastifyStub();

    await userinfoRoute(fastify);

    expect(ctx.handler).toBeDefined();
    expect(ctx.options?.preHandler).toBe(fastify.requireJwt);
  });

  it('answers errors in the OAuth format on GET and POST (RFC 6750 §3, #513)', async () => {
    const { fastify, ctx } = createFastifyStub();

    await userinfoRoute(fastify);

    expect(ctx.options?.config?.errorFormat).toBe('oauth');
    expect(ctx.postOptions?.config?.errorFormat).toBe('oauth');
  });

  it('returns userinfo for existing user and jwt payload — `sub` is unconditional (OIDC Core §5.3.2)', async () => {
    const { fastify, ctx } = createFastifyStub();
    await userinfoRoute(fastify);

    const handler = ctx.handler;
    expect(handler).toBeDefined();

    const findByIdMock = fastify.repositories.users.findById as unknown as Mock;
    findByIdMock.mockResolvedValue({
      id: 'user-1',
      enabled: true,
      email: 'user@example.com',
      emailVerified: true,
    });

    const request = {
      jwtPayload: {
        iss: ISSUER,
        ...OWN_AUDIENCE,
        sub: 'user-1',
        email: 'user@example.com',
        email_verified: true,
        // OIDC §5.4: email claims require the `email` scope on the token.
        scope: 'openid email',
      },
      ip: '127.0.0.1',
      realm: REALM,
      headers: {
        authorization: 'Bearer token',
        'user-agent': 'vitest',
      },
    } as unknown as FastifyRequest;

    const reply = {
      send: (body: unknown) => body,
    } as unknown as FastifyReply;

    if (!handler) {
      throw new Error('Userinfo handler was not registered');
    }

    const result = await handler(request, reply);

    expect(result).toEqual({
      sub: 'user-1',
      email: 'user@example.com',
      email_verified: true,
    });
    // The subject is looked up in the request's realm (#489).
    expect(findByIdMock).toHaveBeenCalledWith(REALM.id, 'user-1');

    expect(emitUserEventMock).toHaveBeenCalledWith(
      request,
      'urn:qauth:event:userinfo.served:v1-rc.0',
      {},
      expect.objectContaining({
        userId: 'user-1',
        clientId: 'client-1',
        actor: 'client',
      })
    );
  });

  it("adds the claims of the token's mappers, never over the server's own (#703)", async () => {
    const { fastify, ctx } = createFastifyStub();
    const warn = vi.fn();
    Object.assign(fastify, { log: { warn } });
    Object.assign(fastify.repositories, {
      protectedResources: { listForRequest: vi.fn().mockResolvedValue([]) },
      tokenMappers: {
        listForToken: vi.fn().mockResolvedValue([
          {
            id: 'tier',
            definition: {
              type: 'constant',
              claim: ['tier'],
              tokens: ['userinfo'],
              value: 'gold',
            },
          },
          {
            id: 'access-only',
            definition: {
              type: 'constant',
              claim: ['team'],
              tokens: ['access_token'],
              value: 'x',
            },
          },
          // A stored mapper the reserved list refuses now: it adds nothing.
          {
            id: 'forged',
            definition: {
              type: 'constant',
              claim: ['email'],
              tokens: ['userinfo'],
              value: 'forged@example.com',
            },
          },
        ]),
      },
    });
    await userinfoRoute(fastify);
    (fastify.repositories.users.findById as unknown as Mock).mockResolvedValue({
      id: 'user-1',
      enabled: true,
    });

    const result = await ctx.handler?.(
      {
        jwtPayload: {
          iss: ISSUER,
          ...OWN_AUDIENCE,
          sub: 'user-1',
          scope: 'openid email',
        },
        ip: '127.0.0.1',
        realm: REALM,
        headers: { authorization: 'Bearer token', 'user-agent': 'vitest' },
      } as unknown as FastifyRequest,
      { send: (body: unknown) => body } as unknown as FastifyReply
    );

    expect(result).toEqual({
      sub: 'user-1',
      email: 'user@example.com',
      email_verified: true,
      tier: 'gold',
    });
    // The token's client's mappers, and those of the scopes it was granted.
    expect(
      (
        fastify.repositories as unknown as {
          tokenMappers: { listForToken: Mock };
        }
      ).tokenMappers.listForToken
    ).toHaveBeenCalledWith(REALM.id, {
      oauthClientId: undefined,
      scopes: ['openid', 'email'],
    });
    expect(warn).toHaveBeenCalledTimes(1);
  });

  it('returns the name claim derived from first/last name', async () => {
    const { fastify, ctx } = createFastifyStub();
    await userinfoRoute(fastify);

    const handler = ctx.handler;
    expect(handler).toBeDefined();

    const findByIdMock = fastify.repositories.users.findById as unknown as Mock;
    findByIdMock.mockResolvedValue({
      id: 'user-3',
      enabled: true,
      email: 'ada@example.com',
      emailVerified: true,
      firstName: 'Ada',
      lastName: 'Lovelace',
    });
    // #229: the email claim is resolver-sourced from the verified attribute.
    (
      fastify.repositories.userAttributes.findVerifiedByUserIdAndKey as Mock
    ).mockResolvedValue([
      {
        id: 'attr-3',
        userId: 'user-3',
        source: 'self_reported',
        attrKey: 'email',
        attrValue: 'ada@example.com',
        verified: true,
        expiresAt: null,
        createdAt: 1,
        updatedAt: 1,
      },
    ]);

    const request = {
      // `profile` releases the name claim; `email` releases the email claims.
      jwtPayload: {
        sub: 'user-3',
        scope: 'openid profile email',
        iss: ISSUER,
        ...OWN_AUDIENCE,
      },
      ip: '127.0.0.1',
      realm: REALM,
      headers: { authorization: 'Bearer token', 'user-agent': 'vitest' },
    } as unknown as FastifyRequest;

    const reply = { send: (body: unknown) => body } as unknown as FastifyReply;

    if (!handler) {
      throw new Error('Userinfo handler was not registered');
    }

    const result = await handler(request, reply);

    expect(result).toEqual({
      sub: 'user-3',
      email: 'ada@example.com',
      email_verified: true,
      name: 'Ada Lovelace',
    });
  });

  it('omits email and name when the token grants only openid (OIDC §5.4)', async () => {
    const { fastify, ctx } = createFastifyStub();
    await userinfoRoute(fastify);

    const handler = ctx.handler;
    const findByIdMock = fastify.repositories.users.findById as unknown as Mock;
    findByIdMock.mockResolvedValue({
      id: 'user-4',
      enabled: true,
      email: 'grace@example.com',
      emailVerified: true,
      firstName: 'Grace',
      lastName: 'Hopper',
    });

    const request = {
      jwtPayload: {
        sub: 'user-4',
        scope: 'openid',
        iss: ISSUER,
        ...OWN_AUDIENCE,
      },
      ip: '127.0.0.1',
      realm: REALM,
      headers: { authorization: 'Bearer token', 'user-agent': 'vitest' },
    } as unknown as FastifyRequest;
    const reply = { send: (body: unknown) => body } as unknown as FastifyReply;

    if (!handler) throw new Error('Userinfo handler was not registered');
    const result = await handler(request, reply);

    // Only `sub` is released — no email, email_verified, or name.
    expect(result).toEqual({ sub: 'user-4' });
    // #229: without the `email` scope the resolver query is skipped entirely.
    expect(
      fastify.repositories.userAttributes.findVerifiedByUserIdAndKey
    ).not.toHaveBeenCalled();
  });

  it('includes email but not name when the token grants openid email only', async () => {
    const { fastify, ctx } = createFastifyStub();
    await userinfoRoute(fastify);

    const handler = ctx.handler;
    const findByIdMock = fastify.repositories.users.findById as unknown as Mock;
    findByIdMock.mockResolvedValue({
      id: 'user-5',
      enabled: true,
      email: 'katherine@example.com',
      emailVerified: true,
      firstName: 'Katherine',
      lastName: 'Johnson',
    });
    (
      fastify.repositories.userAttributes.findVerifiedByUserIdAndKey as Mock
    ).mockResolvedValue([
      {
        id: 'attr-5',
        userId: 'user-5',
        source: 'self_reported',
        attrKey: 'email',
        attrValue: 'katherine@example.com',
        verified: true,
        expiresAt: null,
        createdAt: 1,
        updatedAt: 1,
      },
    ]);

    const request = {
      jwtPayload: {
        sub: 'user-5',
        scope: 'openid email',
        iss: ISSUER,
        ...OWN_AUDIENCE,
      },
      ip: '127.0.0.1',
      realm: REALM,
      headers: { authorization: 'Bearer token', 'user-agent': 'vitest' },
    } as unknown as FastifyRequest;
    const reply = { send: (body: unknown) => body } as unknown as FastifyReply;

    if (!handler) throw new Error('Userinfo handler was not registered');
    const result = await handler(request, reply);

    // #229: email present implies verified (presence IS the signal).
    expect(result).toEqual({
      sub: 'user-5',
      email: 'katherine@example.com',
      email_verified: true,
    });
  });

  it('includes name but not email when the token grants openid profile only', async () => {
    const { fastify, ctx } = createFastifyStub();
    await userinfoRoute(fastify);

    const handler = ctx.handler;
    const findByIdMock = fastify.repositories.users.findById as unknown as Mock;
    findByIdMock.mockResolvedValue({
      id: 'user-6',
      enabled: true,
      email: 'dorothy@example.com',
      emailVerified: true,
      firstName: 'Dorothy',
      lastName: 'Vaughan',
    });

    const request = {
      jwtPayload: {
        sub: 'user-6',
        scope: 'openid profile',
        iss: ISSUER,
        ...OWN_AUDIENCE,
      },
      ip: '127.0.0.1',
      realm: REALM,
      headers: { authorization: 'Bearer token', 'user-agent': 'vitest' },
    } as unknown as FastifyRequest;
    const reply = { send: (body: unknown) => body } as unknown as FastifyReply;

    if (!handler) throw new Error('Userinfo handler was not registered');
    const result = await handler(request, reply);

    expect(result).toEqual({ sub: 'user-6', name: 'Dorothy Vaughan' });
  });

  it('returns the name the person gave before the one an admin gave, and none without `profile` (#1094)', async () => {
    const { fastify, ctx } = createFastifyStub();
    await userinfoRoute(fastify);
    (fastify.repositories.users.findById as unknown as Mock).mockResolvedValue({
      id: 'user-6',
      enabled: true,
      firstName: 'Dorothy',
      lastName: 'Vaughan',
    });
    (
      fastify.repositories.userAttributes.listForAccount as unknown as Mock
    ).mockResolvedValue([
      {
        key: 'name',
        source: 'self_reported',
        value: 'Dot',
        verified: false,
        expiresAt: null,
      },
    ]);
    const call = (scope: string) =>
      ctx.handler?.(
        {
          jwtPayload: { sub: 'user-6', scope, iss: ISSUER, ...OWN_AUDIENCE },
          ip: '127.0.0.1',
          realm: REALM,
          headers: { authorization: 'Bearer token', 'user-agent': 'vitest' },
        } as unknown as FastifyRequest,
        { send: (body: unknown) => body } as unknown as FastifyReply
      );

    expect(await call('openid profile')).toEqual({
      sub: 'user-6',
      name: 'Dot',
    });
    expect(await call('openid')).toEqual({ sub: 'user-6' });
  });

  it('refuses a token whose subject names no user (401 invalid_token, RFC 6750 §3.1)', async () => {
    const { fastify, ctx } = createFastifyStub();
    await userinfoRoute(fastify);

    const handler = ctx.handler;
    expect(handler).toBeDefined();

    const findByIdMock = fastify.repositories.users.findById as unknown as Mock;
    findByIdMock.mockResolvedValue(null);

    const request = {
      jwtPayload: {
        iss: ISSUER,
        ...OWN_AUDIENCE,
        sub: 'missing-user',
      },
      ip: '127.0.0.1',
      realm: REALM,
      headers: {
        authorization: 'Bearer token',
        'user-agent': 'vitest',
      },
    } as unknown as FastifyRequest;

    const reply = {
      send: () => {
        throw new Error('send should not be called when user is missing');
      },
    } as unknown as FastifyReply;

    if (!handler) {
      throw new Error('Userinfo handler was not registered');
    }

    // A deleted user's token: not a 404, which RFC 6750 §3.1 does not define
    // for a protected resource, but the invalid-token refusal.
    await expect(handler(request, reply)).rejects.toBeInstanceOf(
      JWTInvalidError
    );

    // An unconfirmed subject is not the event's subject: it names no user.
    expect(emitUserEventMock).toHaveBeenCalledWith(
      request,
      'urn:qauth:event:userinfo.request_failed:v1-rc.0',
      { error: 'invalid_token', reason: 'subject_not_a_user' },
      expect.objectContaining({ userId: null })
    );
  });

  it('refuses the token of a user disabled since it was minted (401, no claims)', async () => {
    const { fastify, ctx } = createFastifyStub();
    await userinfoRoute(fastify);

    (fastify.repositories.users.findById as unknown as Mock).mockResolvedValue({
      id: 'user-7',
      enabled: false,
      firstName: 'Ada',
      lastName: null,
    });

    const request = {
      jwtPayload: {
        sub: 'user-7',
        scope: 'openid email profile',
        iss: ISSUER,
        ...OWN_AUDIENCE,
      },
      ip: '127.0.0.1',
      realm: REALM,
      headers: { authorization: 'Bearer token', 'user-agent': 'vitest' },
    } as unknown as FastifyRequest;
    const reply = {
      send: () => {
        throw new Error('send should not be called for a disabled user');
      },
    } as unknown as FastifyReply;

    const handler = ctx.handler;
    if (!handler) throw new Error('Userinfo handler was not registered');

    await expect(handler(request, reply)).rejects.toThrow(JWTInvalidError);
    expect(
      fastify.repositories.userAttributes.findVerifiedByUserIdAndKey
    ).not.toHaveBeenCalled();
    expect(emitUserEventMock).toHaveBeenCalledWith(
      request,
      'urn:qauth:event:userinfo.request_failed:v1-rc.0',
      { error: 'invalid_token', reason: 'user_disabled' },
      expect.objectContaining({ userId: 'user-7' })
    );
  });

  describe('a token minted before its user was last disabled (#748)', () => {
    /** The user of every case: disabled once, `notValidBefore` ms ago. */
    function withUser(
      fastify: FastifyInstance,
      enabled: boolean,
      notValidBefore: number
    ): void {
      (
        fastify.repositories.users.findById as unknown as Mock
      ).mockResolvedValue({
        id: 'user-7',
        enabled,
        notValidBefore,
        firstName: 'Ada',
        lastName: null,
      });
    }

    function tokenIssuedAt(iat: number) {
      return {
        sub: 'user-7',
        scope: 'openid email profile',
        iss: ISSUER,
        iat,
        ...OWN_AUDIENCE,
      };
    }

    async function call(enabled: boolean, notValidBefore: number, iat: number) {
      const { fastify, ctx } = createFastifyStub();
      withUser(fastify, enabled, notValidBefore);
      await userinfoRoute(fastify);
      const handler = ctx.handler;
      if (!handler) throw new Error('Userinfo handler was not registered');
      const request = {
        jwtPayload: tokenIssuedAt(iat),
        ip: '127.0.0.1',
        realm: REALM,
        headers: { authorization: 'Bearer token', 'user-agent': 'vitest' },
      } as unknown as FastifyRequest;
      const reply = {
        send: (body: unknown) => body,
      } as unknown as FastifyReply;
      const outcome = await handler(request, reply).catch(
        (error: unknown) => error
      );
      return { fastify, request, outcome };
    }

    /** The answer of the real error handler to a request with that token. */
    async function wire(enabled: boolean, notValidBefore: number, iat: number) {
      const app = Fastify({ logger: false });
      app.setValidatorCompiler(validatorCompiler);
      app.setSerializerCompiler(serializerCompiler);
      await app.register(errorHandler);
      supplyRequestRealm(app, REALM);

      const { fastify, ctx } = createFastifyStub();
      withUser(fastify, enabled, notValidBefore);
      await userinfoRoute(fastify);
      const handler = ctx.handler;
      if (!handler) throw new Error('Userinfo handler was not registered');
      app.get(
        '/oauth/userinfo',
        {
          config: { errorFormat: ctx.options?.config?.errorFormat },
          preHandler: async (request) => {
            (request as unknown as { jwtPayload: unknown }).jwtPayload =
              tokenIssuedAt(iat);
          },
        },
        handler
      );

      try {
        return await app.inject({
          method: 'GET',
          url: '/oauth/userinfo',
          headers: { authorization: 'Bearer token' },
        });
      } finally {
        await app.close();
      }
    }

    it('refuses it once the user is enabled again (401 invalid_token, no claims) (#748)', async () => {
      const notValidBefore = Date.now() - 60_000;
      const iat = Math.floor((notValidBefore - 60_000) / 1000);

      const disabled = await call(false, notValidBefore, iat);
      emitUserEventMock.mockClear();
      const { fastify, request, outcome } = await call(
        true,
        notValidBefore,
        iat
      );

      expect(outcome).toBeInstanceOf(JWTInvalidError);
      const { name, message, statusCode } = disabled.outcome as JWTInvalidError;
      expect(outcome).toMatchObject({ name, message, statusCode });
      expect(
        fastify.repositories.userAttributes.findVerifiedByUserIdAndKey
      ).not.toHaveBeenCalled();
      expect(emitUserEventMock).toHaveBeenCalledExactlyOnceWith(
        request,
        'urn:qauth:event:userinfo.request_failed:v1-rc.0',
        { error: 'invalid_token', reason: 'issued_before_disablement' },
        expect.objectContaining({ userId: 'user-7' })
      );
    });

    it('answers it on the wire exactly as the token of a disabled user (#748)', async () => {
      const notValidBefore = Date.now() - 60_000;
      const iat = Math.floor((notValidBefore - 60_000) / 1000);

      const disabled = await wire(false, notValidBefore, iat);
      const stale = await wire(true, notValidBefore, iat);

      expectInvalidTokenAnswer(stale);
      expect(stale.statusCode).toBe(disabled.statusCode);
      expect(stale.headers['www-authenticate']).toBe(
        disabled.headers['www-authenticate']
      );
      expect(stale.headers['content-type']).toBe(
        disabled.headers['content-type']
      );
      expect(stale.body).toBe(disabled.body);
    });

    it('refuses a token issued before its client was last suspended, also once lifted (#1111)', async () => {
      const suspendedAt = Date.now() - 60_000;
      const { fastify, ctx } = createFastifyStub();
      withUser(fastify, true, null as unknown as number);
      (
        fastify.repositories as unknown as {
          oauthClients: { findByClientId: Mock };
        }
      ).oauthClients.findByClientId.mockResolvedValue({
        clientId: 'client-1',
        notValidBefore: suspendedAt,
      });
      await userinfoRoute(fastify);
      const handler = ctx.handler;
      if (!handler) throw new Error('Userinfo handler was not registered');
      const ask = async (iat: number) => {
        emitUserEventMock.mockClear();
        const request = {
          jwtPayload: tokenIssuedAt(iat),
          ip: '127.0.0.1',
          realm: REALM,
          headers: { authorization: 'Bearer token', 'user-agent': 'vitest' },
        } as unknown as FastifyRequest;
        const reply = {
          send: (body: unknown) => body,
        } as unknown as FastifyReply;
        return {
          request,
          outcome: await handler(request, reply).catch(
            (error: unknown) => error
          ),
        };
      };

      const before = await ask(Math.floor((suspendedAt - 60_000) / 1000));
      expect(before.outcome).toBeInstanceOf(JWTInvalidError);
      expect(emitUserEventMock).toHaveBeenCalledExactlyOnceWith(
        before.request,
        'urn:qauth:event:userinfo.request_failed:v1-rc.0',
        { error: 'invalid_token', reason: 'issued_before_client_suspension' },
        expect.objectContaining({ userId: 'user-7' })
      );
      expect(
        (
          fastify.repositories as unknown as {
            oauthClients: { findByClientId: Mock };
          }
        ).oauthClients.findByClientId
      ).toHaveBeenCalledWith(REALM.id, 'client-1');

      const after = await ask(Math.floor((suspendedAt + 60_000) / 1000));
      expect(after.outcome).toMatchObject({ sub: 'user-7' });
    });

    it('answers a token minted after the user was enabled again (#748)', async () => {
      const { outcome } = await call(
        true,
        Date.now() - 600_000,
        Math.floor(Date.now() / 1000)
      );

      expect(outcome).toEqual({
        sub: 'user-7',
        email: 'user@example.com',
        email_verified: true,
        name: 'Ada',
      });
    });
  });

  it('omits BOTH email claims when no verified email attribute exists (email scope granted) — BREAKING #229 (OIDC Core §5.3.2)', async () => {
    const { fastify, ctx } = createFastifyStub();
    await userinfoRoute(fastify);

    const handler = ctx.handler;
    expect(handler).toBeDefined();

    const findByIdMock = fastify.repositories.users.findById as unknown as Mock;
    findByIdMock.mockResolvedValue({
      id: 'user-2',
      enabled: true,
      email: null,
      emailVerified: false,
    });
    // No verified email attribute (covers both the unverified-only and the
    // zero-attribute user — the verified=true SQL filter is proven at the
    // repository integration layer).
    (
      fastify.repositories.userAttributes.findVerifiedByUserIdAndKey as Mock
    ).mockResolvedValue([]);

    const request = {
      jwtPayload: {
        iss: ISSUER,
        ...OWN_AUDIENCE,
        sub: 'user-2',
        // The `email` scope IS granted, but with no verified attribute BOTH
        // claims are omitted entirely (never null) — OIDC Core §5.3.2.
        scope: 'openid email',
      },
      ip: '127.0.0.1',
      realm: REALM,
      headers: {
        authorization: 'Bearer token',
        'user-agent': 'vitest',
      },
    } as unknown as FastifyRequest;

    const reply = {
      send: (body: unknown) => body,
    } as unknown as FastifyReply;

    if (!handler) {
      throw new Error('Userinfo handler was not registered');
    }

    const result = await handler(request, reply);

    expect(result).toEqual({ sub: 'user-2' });
    // Omitted means the KEYS are absent, not undefined/null-valued.
    expect('email' in (result as Record<string, unknown>)).toBe(false);
    expect('email_verified' in (result as Record<string, unknown>)).toBe(false);
  });

  it('throws JWTInvalidError when jwt payload is missing', async () => {
    const { fastify, ctx } = createFastifyStub();
    await userinfoRoute(fastify);

    const handler = ctx.handler;
    expect(handler).toBeDefined();

    const request = {
      // No jwtPayload
      ip: '127.0.0.1',
      realm: REALM,
      headers: {
        authorization: 'Bearer token',
        'user-agent': 'vitest',
      },
    } as unknown as FastifyRequest;

    const reply = {
      send: () => {
        throw new Error(
          'send should not be called when jwt payload is missing'
        );
      },
    } as unknown as FastifyReply;

    if (!handler) {
      throw new Error('Userinfo handler was not registered');
    }

    await expect(handler(request, reply)).rejects.toThrow(JWTInvalidError);

    expect(emitUserEventMock).toHaveBeenCalledWith(
      request,
      'urn:qauth:event:userinfo.request_failed:v1-rc.0',
      { error: 'invalid_token', reason: 'missing_token' },
      expect.objectContaining({ userId: null })
    );
  });

  it('returns 401 for invalid or malformed access token signature', async () => {
    const app = Fastify({ logger: false }).withTypeProvider<ZodTypeProvider>();
    app.setValidatorCompiler(validatorCompiler);
    app.setSerializerCompiler(serializerCompiler);

    await app.register(errorHandler);

    app.get(
      '/oauth/userinfo',
      {
        config: await userinfoErrorConfig(),
        preHandler: async () => {
          throw new JWTInvalidError('Invalid JWT token');
        },
      },
      async () => ({ sub: 'user-1' })
    );

    try {
      const response = await app.inject({
        method: 'GET',
        url: '/oauth/userinfo',
        headers: {
          authorization: 'Bearer invalid-or-malformed-token',
          'user-agent': 'vitest',
        },
      });

      expectInvalidTokenAnswer(response);
    } finally {
      await app.close();
    }
  });

  it('returns 401 for expired token', async () => {
    const app = Fastify({ logger: false }).withTypeProvider<ZodTypeProvider>();
    app.setValidatorCompiler(validatorCompiler);
    app.setSerializerCompiler(serializerCompiler);

    await app.register(errorHandler);

    app.get(
      '/oauth/userinfo',
      {
        config: await userinfoErrorConfig(),
        preHandler: async () => {
          throw new JWTExpiredError('JWT token has expired');
        },
      },
      async () => ({ sub: 'user-1' })
    );

    try {
      const response = await app.inject({
        method: 'GET',
        url: '/oauth/userinfo',
        headers: {
          authorization: 'Bearer expired-token',
          'user-agent': 'vitest',
        },
      });

      expectInvalidTokenAnswer(response);
    } finally {
      await app.close();
    }
  });

  // RFC 6750 §3.1: a request that "lacks any authentication information" is
  // answered with no error code in the challenge. The body of an OAuth
  // protected resource still needs an `error`: `invalid_token`.
  it('returns 401 for missing token, with a challenge that names no error', async () => {
    const app = Fastify({ logger: false }).withTypeProvider<ZodTypeProvider>();
    app.setValidatorCompiler(validatorCompiler);
    app.setSerializerCompiler(serializerCompiler);

    await app.register(errorHandler);

    app.get(
      '/oauth/userinfo',
      {
        config: await userinfoErrorConfig(),
        // What `requireJwt` throws for a request without a credential.
        preHandler: async () => {
          throw new MissingAccessTokenError(
            'Missing or malformed Authorization header'
          );
        },
      },
      async () => ({ sub: 'user-1' })
    );

    try {
      const response = await app.inject({
        method: 'GET',
        url: '/oauth/userinfo',
        headers: {
          'user-agent': 'vitest',
        },
      });

      expect(response.statusCode).toBe(401);
      expect(response.headers['www-authenticate']).toBe('Bearer realm="OAuth"');
      expect(response.json()).toEqual({
        error: 'invalid_token',
        error_description: 'Missing or malformed Authorization header',
      });
    } finally {
      await app.close();
    }
  });
});

describe('POST /userinfo route (OIDC Core §5.3.1)', () => {
  const FORM = 'application/x-www-form-urlencoded';

  function withUser(fastify: FastifyInstance): void {
    (fastify.repositories.users.findById as unknown as Mock).mockResolvedValue({
      id: 'user-1',
      enabled: true,
      firstName: null,
      lastName: null,
    });
  }

  it('registers a POST route with a token-resolution preHandler and the shared handler', async () => {
    const { fastify, ctx } = createFastifyStub();
    await userinfoRoute(fastify);

    expect(ctx.postHandler).toBeDefined();
    expect(typeof ctx.postOptions?.preHandler).toBe('function');
    // The POST preHandler is NOT the bare requireJwt — it also accepts a
    // form-encoded body token — so it must be a distinct function.
    expect(ctx.postOptions?.preHandler).not.toBe(fastify.requireJwt);
    // Both methods share ONE handler reference.
    expect(ctx.postHandler).toBe(ctx.handler);
  });

  it('accepts the Bearer header and returns the same claims as GET', async () => {
    const { fastify, ctx } = createFastifyStub();
    (fastify as unknown as { jwtUtils: unknown }).jwtUtils = {
      extractCredentialFromHeader: vi
        .fn()
        .mockReturnValue({ scheme: 'Bearer', token: 'header.token' }),
    };
    (fastify.requireJwt as unknown as Mock).mockImplementation(
      async (req: { jwtPayload?: unknown }) => {
        req.jwtPayload = {
          sub: 'user-1',
          scope: 'openid email',
          iss: ISSUER,
          ...OWN_AUDIENCE,
        };
      }
    );
    withUser(fastify);
    await userinfoRoute(fastify);

    const request = {
      method: 'POST',
      headers: { authorization: 'Bearer header.token', 'content-type': FORM },
      body: {},
      query: {},
      ip: '127.0.0.1',
      realm: REALM,
    } as unknown as FastifyRequest;
    const reply = { send: (body: unknown) => body } as unknown as FastifyReply;

    await defined(ctx.postOptions?.preHandler)(request, reply);
    const result = await defined(ctx.postHandler)(request, reply);

    expect(fastify.requireJwt).toHaveBeenCalled();
    expect(result).toEqual({
      sub: 'user-1',
      email: 'user@example.com',
      email_verified: true,
    });
  });

  it('accepts a form-encoded access_token body and returns the same claims (RFC 6750 §2.2)', async () => {
    const { fastify, ctx } = createFastifyStub();
    (fastify as unknown as { jwtUtils: unknown }).jwtUtils = {
      // No Authorization header on the body-token path.
      extractCredentialFromHeader: vi.fn().mockReturnValue(null),
    };
    (fastify.requireJwt as unknown as Mock).mockImplementation(
      async (req: {
        headers: Record<string, string>;
        jwtPayload?: unknown;
      }) => {
        // The body token MUST be normalised to a Bearer credential so the
        // shared verification path handles it identically to the header method.
        expect(req.headers['authorization']).toBe('Bearer body.token');
        req.jwtPayload = {
          sub: 'user-1',
          scope: 'openid email',
          iss: ISSUER,
          ...OWN_AUDIENCE,
        };
      }
    );
    withUser(fastify);
    await userinfoRoute(fastify);

    const request = {
      method: 'POST',
      headers: { 'content-type': FORM },
      body: { access_token: 'body.token' },
      query: {},
      ip: '127.0.0.1',
      realm: REALM,
    } as unknown as FastifyRequest;
    const reply = { send: (body: unknown) => body } as unknown as FastifyReply;

    await defined(ctx.postOptions?.preHandler)(request, reply);
    const result = await defined(ctx.postHandler)(request, reply);

    expect(result).toEqual({
      sub: 'user-1',
      email: 'user@example.com',
      email_verified: true,
    });
  });

  it('rejects when neither a header nor a body token is present (missing token → 401)', async () => {
    const { fastify, ctx } = createFastifyStub();
    (fastify as unknown as { jwtUtils: unknown }).jwtUtils = {
      extractCredentialFromHeader: vi.fn().mockReturnValue(null),
    };
    (fastify.requireJwt as unknown as Mock).mockRejectedValue(
      new JWTInvalidError('Missing or malformed Authorization header')
    );
    await userinfoRoute(fastify);

    const request = {
      method: 'POST',
      headers: { 'content-type': FORM },
      body: {},
      query: {},
      ip: '127.0.0.1',
      realm: REALM,
    } as unknown as FastifyRequest;
    const reply = {} as unknown as FastifyReply;

    await expect(
      defined(ctx.postOptions?.preHandler)(request, reply)
    ).rejects.toThrow(JWTInvalidError);
  });

  it('rejects the token being supplied by more than one method (RFC 6750 §2.2)', async () => {
    const { fastify, ctx } = createFastifyStub();
    (fastify as unknown as { jwtUtils: unknown }).jwtUtils = {
      extractCredentialFromHeader: vi
        .fn()
        .mockReturnValue({ scheme: 'Bearer', token: 'header.token' }),
    };
    await userinfoRoute(fastify);

    const request = {
      method: 'POST',
      headers: { authorization: 'Bearer header.token', 'content-type': FORM },
      body: { access_token: 'body.token' },
      query: {},
      ip: '127.0.0.1',
      realm: REALM,
    } as unknown as FastifyRequest;
    const reply = {} as unknown as FastifyReply;

    await expect(
      defined(ctx.postOptions?.preHandler)(request, reply)
    ).rejects.toThrow(InvalidRequestError);
    expect(fastify.requireJwt).not.toHaveBeenCalled();
  });

  it('does not accept a token from the query string (RFC 6750 §2.3)', async () => {
    const { fastify, ctx } = createFastifyStub();
    (fastify as unknown as { jwtUtils: unknown }).jwtUtils = {
      extractCredentialFromHeader: vi.fn().mockReturnValue(null),
    };
    await userinfoRoute(fastify);

    const request = {
      method: 'POST',
      headers: { 'content-type': FORM },
      body: {},
      query: { access_token: 'query.token' },
      ip: '127.0.0.1',
      realm: REALM,
    } as unknown as FastifyRequest;
    const reply = {} as unknown as FastifyReply;

    await expect(
      defined(ctx.postOptions?.preHandler)(request, reply)
    ).rejects.toThrow(InvalidRequestError);
    expect(fastify.requireJwt).not.toHaveBeenCalled();
  });

  it('ignores a body access_token when the content-type is not form-encoded', async () => {
    const { fastify, ctx } = createFastifyStub();
    (fastify as unknown as { jwtUtils: unknown }).jwtUtils = {
      extractCredentialFromHeader: vi.fn().mockReturnValue(null),
    };
    // With no valid token source, requireJwt throws the missing-token error.
    (fastify.requireJwt as unknown as Mock).mockImplementation(
      async (req: { headers: Record<string, string> }) => {
        // The JSON body token must NOT have been promoted to an Authorization
        // header (RFC 6750 §2.2 restricts the body method to form-encoding).
        expect(req.headers['authorization']).toBeUndefined();
        throw new JWTInvalidError('Missing or malformed Authorization header');
      }
    );
    await userinfoRoute(fastify);

    const request = {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: { access_token: 'body.token' },
      query: {},
      ip: '127.0.0.1',
      realm: REALM,
    } as unknown as FastifyRequest;
    const reply = {} as unknown as FastifyReply;

    await expect(
      defined(ctx.postOptions?.preHandler)(request, reply)
    ).rejects.toThrow(JWTInvalidError);
  });
});

/**
 * The audience rule (NOIEWQ7H): `requireJwt` proves only that this server issued
 * the token and that it is live. Userinfo must also refuse a token minted for
 * another resource server, or that server could read the user's claims with
 * the token it was handed (`docs/security/threat-model.md`, RFC 8707).
 */
describe('/userinfo — the token must be addressed to userinfo (RFC 8707)', () => {
  async function callWith(jwtPayload: Record<string, unknown>, realm = REALM) {
    const { fastify, ctx } = createFastifyStub();
    (fastify.repositories.users.findById as unknown as Mock).mockResolvedValue({
      id: 'user-1',
      enabled: true,
      firstName: null,
      lastName: null,
    });
    await userinfoRoute(fastify);
    const handler = ctx.handler;
    if (!handler) throw new Error('Userinfo handler was not registered');
    const request = {
      jwtPayload: {
        sub: 'user-1',
        scope: 'openid email',
        iss: ISSUER,
        ...jwtPayload,
      },
      ip: '127.0.0.1',
      headers: { authorization: 'Bearer token', 'user-agent': 'vitest' },
      realm,
    } as unknown as FastifyRequest;
    const reply = { send: (body: unknown) => body } as unknown as FastifyReply;
    return { fastify, run: () => handler(request, reply) };
  }

  function expectRefusedBeforeAnyLookup(fastify: FastifyInstance) {
    expect(fastify.repositories.users.findById).not.toHaveBeenCalled();
    expect(
      fastify.repositories.userAttributes.findVerifiedByUserIdAndKey
    ).not.toHaveBeenCalled();
    expect(emitUserEventMock).toHaveBeenCalledWith(
      expect.anything(),
      'urn:qauth:event:userinfo.request_failed:v1-rc.0',
      { error: 'invalid_token', reason: 'audience_mismatch' },
      expect.objectContaining({ userId: null })
    );
  }

  it('refuses a token bound by `resource` to another resource server', async () => {
    const { fastify, run } = await callWith({
      clientId: 'client-1',
      aud: 'https://mcp.example.com/',
    });

    await expect(run()).rejects.toThrow(JWTInvalidError);
    expectRefusedBeforeAnyLookup(fastify);
  });

  it('refuses a token minted for another client and held by it (the agent case)', async () => {
    // A front end's token, minted with `aud` = the agent it hands it to. The
    // agent is the audience, not userinfo, and the token's client is not the
    // agent; it must exchange the token instead (RFC 8693).
    const { fastify, run } = await callWith({
      clientId: 'workspace-app',
      aud: ['research-agent'],
    });

    await expect(run()).rejects.toThrow(JWTInvalidError);
    expectRefusedBeforeAnyLookup(fastify);
  });

  it('refuses a token with no audience or no client_id (fail closed)', async () => {
    const noAud = await callWith({ clientId: 'client-1', aud: undefined });
    await expect(noAud.run()).rejects.toThrow(JWTInvalidError);
    expectRefusedBeforeAnyLookup(noAud.fastify);

    const noClient = await callWith({ clientId: undefined, aud: 'client-1' });
    await expect(noClient.run()).rejects.toThrow(JWTInvalidError);
    expectRefusedBeforeAnyLookup(noClient.fastify);
  });

  it("accepts the token from a client's own code flow (`aud` = its client_id, OIDC Core §5.3)", async () => {
    const { run } = await callWith({ clientId: 'client-1', aud: 'client-1' });

    await expect(run()).resolves.toEqual({
      sub: 'user-1',
      email: 'user@example.com',
      email_verified: true,
    });
  });

  it('accepts a token whose `aud` is its `client_id`, for the system client too', async () => {
    const { run } = await callWith({
      clientId: 'system',
      aud: 'system',
      scope: undefined,
    });

    await expect(run()).resolves.toEqual({ sub: 'user-1' });
  });

  it('accepts the token of the developer portal, with the developer audience (#509)', async () => {
    const { run } = await callWith({
      clientId: 'system',
      aud: 'urn:qauth:aud:developer:v1-rc.1',
      scope: undefined,
    });

    await expect(run()).resolves.toEqual({ sub: 'user-1' });
  });

  it.each(['urn:qauth:aud:developer:v1-rc.1', 'urn:qauth:aud:account:v1-rc.1'])(
    'refuses an API family token (%s) issued to any client but the system client',
    async (aud) => {
      const { run } = await callWith({ clientId: 'client-1', aud });
      await expect(run()).rejects.toThrow(JWTInvalidError);
    }
  );

  it('refuses a system client token for another family', async () => {
    const { run } = await callWith({
      clientId: 'system',
      aud: 'urn:qauth:aud:account:v1-rc.1',
    });
    await expect(run()).rejects.toThrow(JWTInvalidError);
  });

  it('accepts a token whose audience lists the userinfo endpoint beside a resource server', async () => {
    const { run } = await callWith({
      clientId: 'client-1',
      aud: ['https://mcp.example.com/', USERINFO_URL],
    });

    await expect(run()).resolves.toMatchObject({
      sub: 'user-1',
      email: 'user@example.com',
    });
  });

  it('accepts a multi-audience token that includes the client itself', async () => {
    const { run } = await callWith({
      clientId: 'client-1',
      aud: ['client-1', 'https://mcp.example.com/'],
    });

    await expect(run()).resolves.toMatchObject({ sub: 'user-1' });
  });

  it("takes the userinfo URL from the request realm's issuer, not JWT_ISSUER (#490)", async () => {
    const realmB = testRealm({
      id: 'realm-b',
      issuer: 'https://b.example.com',
    });
    // A token of realm B names B's issuer, which is all userinfo admits there
    // (#489), so the audience is what the two calls differ in.
    const issuedByB = { clientId: 'client-1', iss: 'https://b.example.com' };

    const accepted = await callWith(
      { ...issuedByB, aud: 'https://b.example.com/oauth/userinfo' },
      realmB
    );
    await expect(accepted.run()).resolves.toMatchObject({ sub: 'user-1' });

    const refused = await callWith({ ...issuedByB, aud: USERINFO_URL }, realmB);
    await expect(refused.run()).rejects.toThrow(JWTInvalidError);
    expectRefusedBeforeAnyLookup(refused.fastify);
  });

  it('refuses a token whose client the realm does not hold, also when its `act` names an admin of that client (#1850)', async () => {
    // A resource that asked for plain ML-DSA tokens, as the audience and the
    // client of a token: no client has its name.
    const resource = 'https://pq.example.com/api';
    for (const act of [
      undefined,
      { sub: 'someone', client_id: resource },
      { sub: 'someone', iss: ISSUER, client_id: resource },
    ]) {
      emitUserEventMock.mockClear();
      const { fastify, run } = await callWith({
        clientId: resource,
        aud: resource,
        ...(act === undefined ? {} : { act }),
      });
      (
        fastify.repositories.oauthClients.findByClientId as unknown as Mock
      ).mockResolvedValue(undefined);
      await expect(run()).rejects.toBeInstanceOf(JWTInvalidError);
      expect(
        fastify.repositories.userAttributes.findVerifiedByUserIdAndKey
      ).not.toHaveBeenCalled();
      expect(emitUserEventMock).toHaveBeenCalledWith(
        expect.anything(),
        'urn:qauth:event:userinfo.request_failed:v1-rc.0',
        { error: 'invalid_token', reason: 'client_unknown' },
        expect.objectContaining({ userId: 'user-1' })
      );
    }
  });

  it('refuses the userinfo URL of another issuer', async () => {
    const { fastify, run } = await callWith({
      clientId: 'client-1',
      aud: 'https://other-issuer.example.com/oauth/userinfo',
    });

    await expect(run()).rejects.toThrow(JWTInvalidError);
    expectRefusedBeforeAnyLookup(fastify);
  });

  it('applies the same rule to POST (shared handler)', async () => {
    const { fastify, ctx } = createFastifyStub();
    (fastify as unknown as { jwtUtils: unknown }).jwtUtils = {
      extractCredentialFromHeader: vi.fn().mockReturnValue(null),
    };
    (fastify.requireJwt as unknown as Mock).mockImplementation(
      async (req: { jwtPayload?: unknown }) => {
        req.jwtPayload = {
          sub: 'user-1',
          iss: ISSUER,
          scope: 'openid email',
          clientId: 'client-1',
          aud: 'https://mcp.example.com/',
        };
      }
    );
    await userinfoRoute(fastify);

    const request = {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: { access_token: 'body.token' },
      query: {},
      ip: '127.0.0.1',
      realm: REALM,
    } as unknown as FastifyRequest;
    const reply = { send: (body: unknown) => body } as unknown as FastifyReply;

    const preHandler = ctx.postOptions?.preHandler;
    const postHandler = ctx.postHandler;
    if (!preHandler || !postHandler)
      throw new Error('POST /userinfo was not registered');
    await preHandler(request, reply);
    await expect(postHandler(request, reply)).rejects.toThrow(JWTInvalidError);
    expectRefusedBeforeAnyLookup(fastify);
  });
});

/**
 * The issuer rule (#489): `requireJwt` pins the deployment's issuer, not the
 * request realm's. A token is valid only at the realm whose issuer it names;
 * presented at another realm's host it is refused before any user lookup, so a
 * user id of one realm is never read in another.
 */
describe("/userinfo — the token must name the request realm's issuer (#489)", () => {
  /** A second realm, on its own host and issuer. */
  const TENANT_REALM = testRealm({
    id: 'realm-tenant',
    issuer: 'https://tenant.example.com',
  });

  it.each([
    {
      name: 'a token of realm-1 presented at the tenant realm',
      realm: TENANT_REALM,
      iss: ISSUER,
    },
    {
      name: "a token naming the tenant realm's issuer presented at realm-1",
      realm: REALM,
      iss: 'https://tenant.example.com',
    },
  ])(
    'refuses $name before any user lookup (401 invalid_token)',
    async ({ realm, iss }) => {
      const { fastify, ctx } = createFastifyStub();
      // The subject exists: only the issuer refuses the token.
      (
        fastify.repositories.users.findById as unknown as Mock
      ).mockResolvedValue({
        id: 'user-1',
        enabled: true,
        firstName: null,
        lastName: null,
      });
      await userinfoRoute(fastify);
      const handler = ctx.handler;
      if (!handler) throw new Error('Userinfo handler was not registered');

      const request = {
        jwtPayload: {
          sub: 'user-1',
          scope: 'openid email',
          iss,
          ...OWN_AUDIENCE,
        },
        ip: '127.0.0.1',
        realm,
        headers: { authorization: 'Bearer token', 'user-agent': 'vitest' },
      } as unknown as FastifyRequest;
      const reply = {
        send: () => {
          throw new Error(
            'send should not be called for a token of another realm'
          );
        },
      } as unknown as FastifyReply;

      await expect(handler(request, reply)).rejects.toBeInstanceOf(
        JWTInvalidError
      );
      expect(fastify.repositories.users.findById).not.toHaveBeenCalled();
      expect(
        fastify.repositories.userAttributes.findVerifiedByUserIdAndKey
      ).not.toHaveBeenCalled();
      expect(emitUserEventMock).toHaveBeenCalledTimes(1);
      expect(emitUserEventMock).toHaveBeenCalledWith(
        request,
        'urn:qauth:event:userinfo.request_failed:v1-rc.0',
        { error: 'invalid_token', reason: 'issuer_mismatch' },
        expect.objectContaining({ userId: null })
      );
    }
  );

  it('answers a token of another realm 401 with a Bearer invalid_token challenge on the wire', async () => {
    const app = Fastify({ logger: false });
    app.setValidatorCompiler(validatorCompiler);
    app.setSerializerCompiler(serializerCompiler);
    await app.register(errorHandler);
    supplyRequestRealm(app, TENANT_REALM);

    const { fastify, ctx } = createFastifyStub();
    await userinfoRoute(fastify);
    const handler = ctx.handler;
    if (!handler) throw new Error('Userinfo handler was not registered');

    app.get(
      '/oauth/userinfo',
      {
        config: { errorFormat: ctx.options?.config?.errorFormat },
        preHandler: async (request) => {
          (request as unknown as { jwtPayload: unknown }).jwtPayload = {
            sub: 'user-1',
            iss: ISSUER,
            scope: 'openid email',
            ...OWN_AUDIENCE,
          };
        },
      },
      handler
    );

    try {
      const response = await app.inject({
        method: 'GET',
        url: '/oauth/userinfo',
        headers: { authorization: 'Bearer realm-1.token' },
      });

      expectInvalidTokenAnswer(response);
      expect(fastify.repositories.users.findById).not.toHaveBeenCalled();
    } finally {
      await app.close();
    }
  });
});

/**
 * #754: a `client_credentials` token carries `sub = client_id`. With no
 * `resource` and no client audience its `aud` is the client_id too, so it
 * passes the audience rule above — and userinfo then read the client_id as a
 * `users.id` (a 500 from PostgreSQL for a non-UUID id). `sub === client_id` is
 * the positive mark of a token with no end-user; it is refused before any
 * lookup, with the same 401 `invalid_token` as every other invalid token.
 */
describe('/userinfo — the token subject must be a user (#754)', () => {
  async function callWith(jwtPayload: Record<string, unknown>) {
    const { fastify, ctx } = createFastifyStub();
    await userinfoRoute(fastify);
    const handler = ctx.handler;
    if (!handler) throw new Error('Userinfo handler was not registered');
    const request = {
      jwtPayload: { scope: 'reports:read', iss: ISSUER, ...jwtPayload },
      ip: '127.0.0.1',
      realm: REALM,
      headers: { authorization: 'Bearer token', 'user-agent': 'vitest' },
    } as unknown as FastifyRequest;
    const reply = { send: (body: unknown) => body } as unknown as FastifyReply;
    return { fastify, run: () => handler(request, reply) };
  }

  function expectRefusedAsNoUser(fastify: FastifyInstance, tokenSub: string) {
    expect(fastify.repositories.users.findById).not.toHaveBeenCalled();
    expect(
      fastify.repositories.userAttributes.findVerifiedByUserIdAndKey
    ).not.toHaveBeenCalled();
    expect(emitUserEventMock).toHaveBeenCalledTimes(1);
    expect(emitUserEventMock).toHaveBeenCalledWith(
      expect.anything(),
      'urn:qauth:event:userinfo.request_failed:v1-rc.0',
      { error: 'invalid_token', reason: 'subject_not_a_user' },
      // The machine token's subject is its own client: recorded as the client.
      expect.objectContaining({ userId: null, clientId: tokenSub })
    );
  }

  it('refuses a client_credentials token whose client_id is not a UUID, before any lookup', async () => {
    const { fastify, run } = await callWith({
      sub: 'reporting-service',
      clientId: 'reporting-service',
      aud: 'reporting-service',
    });

    await expect(run()).rejects.toBeInstanceOf(JWTInvalidError);
    expectRefusedAsNoUser(fastify, 'reporting-service');
  });

  it('refuses a client_credentials token whose client_id is a UUID (the shape cannot decide)', async () => {
    const clientId = '019a0b9e-4c2f-7d31-9f6e-2b8c4d5e6f70';
    const { fastify, run } = await callWith({
      sub: clientId,
      clientId,
      aud: clientId,
    });

    await expect(run()).rejects.toThrow(JWTInvalidError);
    expectRefusedAsNoUser(fastify, clientId);
  });

  it('refuses a client_credentials token addressed to the userinfo endpoint', async () => {
    const { fastify, run } = await callWith({
      sub: 'reporting-service',
      clientId: 'reporting-service',
      aud: USERINFO_URL,
    });

    await expect(run()).rejects.toThrow(JWTInvalidError);
    expectRefusedAsNoUser(fastify, 'reporting-service');
  });

  it('applies the same rule to POST (shared handler)', async () => {
    const { fastify, ctx } = createFastifyStub();
    (fastify as unknown as { jwtUtils: unknown }).jwtUtils = {
      extractCredentialFromHeader: vi.fn().mockReturnValue(null),
    };
    (fastify.requireJwt as unknown as Mock).mockImplementation(
      async (req: { jwtPayload?: unknown }) => {
        req.jwtPayload = {
          sub: 'reporting-service',
          iss: ISSUER,
          scope: 'reports:read',
          clientId: 'reporting-service',
          aud: 'reporting-service',
        };
      }
    );
    await userinfoRoute(fastify);

    const request = {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: { access_token: 'body.token' },
      query: {},
      ip: '127.0.0.1',
      realm: REALM,
    } as unknown as FastifyRequest;
    const reply = { send: (body: unknown) => body } as unknown as FastifyReply;

    const preHandler = ctx.postOptions?.preHandler;
    const postHandler = ctx.postHandler;
    if (!preHandler || !postHandler)
      throw new Error('POST /userinfo was not registered');
    await preHandler(request, reply);
    await expect(postHandler(request, reply)).rejects.toThrow(JWTInvalidError);
    expectRefusedAsNoUser(fastify, 'reporting-service');
  });

  it('answers 401 with a Bearer invalid_token challenge on the wire', async () => {
    const app = Fastify({ logger: false });
    app.setValidatorCompiler(validatorCompiler);
    app.setSerializerCompiler(serializerCompiler);
    await app.register(errorHandler);
    supplyRequestRealm(app, REALM);

    const { fastify, ctx } = createFastifyStub();
    await userinfoRoute(fastify);
    const handler = ctx.handler;
    if (!handler) throw new Error('Userinfo handler was not registered');

    app.get(
      '/oauth/userinfo',
      {
        config: { errorFormat: ctx.options?.config?.errorFormat },
        preHandler: async (request) => {
          (request as unknown as { jwtPayload: unknown }).jwtPayload = {
            sub: 'reporting-service',
            iss: ISSUER,
            clientId: 'reporting-service',
            aud: 'reporting-service',
          };
        },
      },
      handler
    );

    try {
      const response = await app.inject({
        method: 'GET',
        url: '/oauth/userinfo',
        headers: { authorization: 'Bearer machine.token' },
      });

      expectInvalidTokenAnswer(response);
    } finally {
      await app.close();
    }
  });

  it("still answers a user's token whose client_id differs from its subject", async () => {
    const { fastify, run } = await callWith({
      sub: '019a0b9e-4c2f-7d31-9f6e-2b8c4d5e6f71',
      clientId: 'client-1',
      aud: 'client-1',
      scope: 'openid',
    });
    (fastify.repositories.users.findById as unknown as Mock).mockResolvedValue({
      id: '019a0b9e-4c2f-7d31-9f6e-2b8c4d5e6f71',
      enabled: true,
      firstName: null,
      lastName: null,
    });

    await expect(run()).resolves.toEqual({
      sub: '019a0b9e-4c2f-7d31-9f6e-2b8c4d5e6f71',
    });
    // Looked up in the request's realm (#489).
    expect(fastify.repositories.users.findById).toHaveBeenCalledWith(
      REALM.id,
      '019a0b9e-4c2f-7d31-9f6e-2b8c4d5e6f71'
    );
  });
});
