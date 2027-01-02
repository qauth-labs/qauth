import {
  InvalidClientError,
  JWTInvalidError,
  JWTKeyUncheckedError,
  PqcSignatureUnavailableError,
} from '@qauth-labs/shared-errors';
import type { FastifyInstance } from 'fastify';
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
  CLIENT_ASSERTION_TYPE,
  clientAssertionFields,
  type ClientAssertionKey,
  clientAssertionKey,
  clientJwks,
  signClientAssertion,
} from '../../../testing/client-assertion';
import { clientSecretsStub } from '../../../testing/client-secrets';
import { testRealm } from '../../../testing/request-realm';
import { realmIssuer } from '../../helpers/realm-url';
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

const { ENV } = vi.hoisted(() => ({
  ENV: {
    DATABASE_URL: 'postgresql://test:test@localhost:5432/test',
    EMAIL_FROM_ADDRESS: 'noreply@example.com',
    EMAIL_BASE_URL: 'http://localhost:3000',
    INTROSPECT_RATE_LIMIT: 60,
    INTROSPECT_RATE_WINDOW: 60,
    AUTHORITY_TREE_ENABLED: false,
  },
}));
vi.mock('../../../config/env', () => ({ env: ENV }));

import { defined } from '@qauth-labs/shared-testing/defined';

import revokeRoute from './revoke';

/** What a test hands the captured handler: only the realm is read by the stub itself. */
type StubRequest = Record<string, unknown> & {
  realm?: ReturnType<typeof testRealm>;
};
type StubHandler = (request: StubRequest, reply: unknown) => Promise<unknown>;

interface TestContext {
  handler?: StubHandler;
}

const ISSUER = 'https://auth.example.com';
const REALM = testRealm({ id: 'realm-1' });

/** The transaction the stub's `db.transaction` hands its callback. */
const TX = { tx: 'refresh-revocation' };

function createFastifyStub() {
  const ctx: TestContext = {};
  // The transactions whose callback returned: what a real database commits.
  const committed: unknown[] = [];

  const fastify: Record<string, unknown> = {
    db: {
      transaction: vi.fn(
        async (callback: (tx: unknown) => Promise<unknown>) => {
          const result = await callback(TX);
          committed.push(TX);
          return result;
        }
      ),
    },
    withTypeProvider: () => ({
      post: (_url: string, _opts: unknown, handler: StubHandler) => {
        ctx.handler = (request, reply) => {
          // The realm resolver's decoration (#486): a request reaches its
          // handler with the realm of its host.
          request.realm ??= REALM;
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
      refreshTokens: {
        findByTokenHashIncludingRevoked: vi.fn(),
        revokeFamily: vi.fn().mockResolvedValue(1),
        lockForRevocation: vi.fn().mockResolvedValue(undefined),
        findLogoutOnlySessionLeftBy: vi.fn().mockResolvedValue(undefined),
      },
      agentTokenLedger: {
        findByJti: vi.fn(),
        endTree: vi.fn(),
        listRevoked: vi.fn().mockResolvedValue([]),
      },
      users: {
        // The realm's users: `user-1` only.
        findById: vi.fn(async (_realmId: string, id: string) =>
          id === 'user-1' ? { id: 'user-1' } : undefined
        ),
      },
    },
    passwordHasher: {
      verifyPassword: vi.fn().mockResolvedValue(true),
    },
    jwtUtils: {
      verifyOwnAccessToken: vi.fn(),
      hashRefreshToken: (t: string) => `hash:${t}`,
    },
    redis: {
      setex: vi.fn().mockResolvedValue('OK'),
      del: vi.fn().mockResolvedValue(1),
      exists: vi.fn().mockResolvedValue(0),
      // `SET … NX` as Redis answers it: the burn of a client assertion's
      // `jti` (RFC 7523 §3) fails for a key already written.
      set: vi.fn(async (key: string, value: string, ...options: unknown[]) => {
        if (options.includes('NX') && written.has(key)) return null;
        written.set(key, value);
        return 'OK';
      }),
    },
    sessionService: { revoke: vi.fn().mockResolvedValue({ outcome: 'ended' }) },
    log: { debug: vi.fn(), info: vi.fn(), warn: vi.fn(), error: vi.fn() },
  };
  const written = new Map<string, string>();

  return { fastify: fastify as unknown as FastifyInstance, ctx, committed };
}

const client = {
  id: 'client-row-1',
  clientId: 'client-123',
  clientSecretHash: 'hashed-secret',
  enabled: true,
  audience: null,
};

function makeReply() {
  const replies: unknown[] = [];
  let statusCode = 200;
  const reply = {
    code(c: number) {
      statusCode = c;
      return reply;
    },
    send(body: unknown) {
      replies.push(body);
      return body;
    },
    get statusCode() {
      return statusCode;
    },
  };
  return { reply, replies };
}

describe('POST /oauth/revoke route (RFC 7009)', () => {
  it('revokes the family of an owned refresh token and returns 200', async () => {
    const { fastify, ctx, committed } = createFastifyStub();
    await revokeRoute(fastify);

    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue(client);
    (
      fastify.repositories.refreshTokens
        .findByTokenHashIncludingRevoked as unknown as Mock
    ).mockResolvedValue({
      id: 'rt-1',
      oauthClientId: client.id,
      familyId: 'fam-1',
      userId: 'user-1',
    });

    const { reply } = makeReply();
    await defined(ctx.handler)(
      {
        body: {
          token: 'rt-token',
          client_id: client.clientId,
          client_secret: 'secret',
        },
        ip: '127.0.0.1',
        headers: { 'user-agent': 'vitest' },
      },
      reply
    );

    expect(reply.statusCode).toBe(200);
    expect(
      fastify.repositories.refreshTokens.revokeFamily
    ).toHaveBeenCalledWith('fam-1', 'client_revocation', TX);
    // No hint was sent, so the event carries none. The token's user is the
    // subject, which an SSF stream matches on (#540). It commits with the
    // family's revocation (ADR-019 Decision 8), and is recorded once.
    expect(emitUserEventMock).toHaveBeenCalledTimes(1);
    expect(emitUserEventMock).toHaveBeenCalledWith(
      expect.anything(),
      'urn:qauth:event:token.revoked:v1-rc.0',
      {},
      expect.objectContaining({
        tx: TX,
        realmId: 'realm-1',
        userId: 'user-1',
        clientId: client.clientId,
        actor: 'client',
      })
    );
    expect(committed).toEqual([TX]);
  });

  it('revokes no family when its event cannot be recorded: both are one transaction', async () => {
    const { fastify, ctx, committed } = createFastifyStub();
    await revokeRoute(fastify);

    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue(client);
    (
      fastify.repositories.refreshTokens
        .findByTokenHashIncludingRevoked as unknown as Mock
    ).mockResolvedValue({
      id: 'rt-1',
      oauthClientId: client.id,
      familyId: 'fam-1',
      userId: 'user-1',
    });
    const failure = new Error('event store down');
    emitUserEventMock.mockRejectedValueOnce(failure);

    const { reply } = makeReply();
    await expect(
      defined(ctx.handler)(
        {
          body: {
            token: 'rt-token',
            client_id: client.clientId,
            client_secret: 'secret',
          },
          ip: '127.0.0.1',
          headers: { 'user-agent': 'vitest' },
        },
        reply
      )
    ).rejects.toBe(failure);
    // The revocation ran in the transaction the failed event was written in,
    // and that transaction did not commit: the family stays as it was.
    expect(
      fastify.repositories.refreshTokens.revokeFamily
    ).toHaveBeenCalledWith('fam-1', 'client_revocation', TX);
    expect(emitUserEventMock.mock.calls[0]?.[3]).toMatchObject({ tx: TX });
    expect(committed).toEqual([]);
  });

  describe('the logout-only session of a native app’s sign-in', () => {
    const LOGOUT_ONLY_SID = '01a00000-0000-7000-8000-000000000001';

    async function revokeFamilyToken(
      setUp: (fastify: FastifyInstance) => void
    ): Promise<{ fastify: FastifyInstance; statusCode: number }> {
      const { fastify, ctx } = createFastifyStub();
      await revokeRoute(fastify);
      vi.mocked(
        fastify.repositories.oauthClients.findByClientId as unknown as Mock
      ).mockResolvedValue(client);
      (
        fastify.repositories.refreshTokens
          .findByTokenHashIncludingRevoked as unknown as Mock
      ).mockResolvedValue({
        id: 'rt-1',
        oauthClientId: client.id,
        familyId: 'fam-1',
        userId: 'user-1',
      });
      setUp(fastify);
      const { reply } = makeReply();
      await defined(ctx.handler)(
        {
          body: {
            token: 'rt-token',
            client_id: client.clientId,
            client_secret: 'secret',
          },
          ip: '127.0.0.1',
          headers: { 'user-agent': 'vitest' },
        },
        reply
      );
      return { fastify, statusCode: reply.statusCode };
    }
    const leftBy = (fastify: FastifyInstance) =>
      fastify.repositories.refreshTokens
        .findLogoutOnlySessionLeftBy as unknown as Mock;

    it('ends with its last refresh token, as a sign-out by its user', async () => {
      const { fastify, statusCode } = await revokeFamilyToken((server) =>
        leftBy(server).mockResolvedValue({
          id: LOGOUT_ONLY_SID,
          userId: 'user-1',
        })
      );
      expect(statusCode).toBe(200);
      expect(leftBy(fastify)).toHaveBeenCalledWith('realm-1', 'fam-1');
      expect(fastify.sessionService.revoke).toHaveBeenCalledWith({
        realmId: 'realm-1',
        sid: LOGOUT_ONLY_SID,
        reason: 'sign_out',
        actor: { type: 'user', id: 'user-1' },
        userId: 'user-1',
      });
      expect(emitUserEventMock).toHaveBeenLastCalledWith(
        expect.anything(),
        'urn:qauth:event:user.signed_out:v1-rc.0',
        { sid: LOGOUT_ONLY_SID },
        {
          realmId: 'realm-1',
          userId: 'user-1',
          clientId: client.clientId,
          actor: 'user',
        }
      );
    });

    it('ends on a retry too, when the family was revoked already', async () => {
      const { fastify } = await revokeFamilyToken((server) => {
        (
          server.repositories.refreshTokens.revokeFamily as unknown as Mock
        ).mockResolvedValue(0);
        leftBy(server).mockResolvedValue({
          id: LOGOUT_ONLY_SID,
          userId: 'user-1',
        });
      });
      expect(fastify.sessionService.revoke).toHaveBeenCalledTimes(1);
    });

    it('is recorded once: another request that ended it first recorded it', async () => {
      await revokeFamilyToken((server) => {
        leftBy(server).mockResolvedValue({
          id: LOGOUT_ONLY_SID,
          userId: 'user-1',
        });
        (server.sessionService.revoke as unknown as Mock).mockResolvedValue({
          outcome: 'already_ended',
        });
      });
      expect(emitUserEventMock).toHaveBeenCalledTimes(1);
    });

    it('stays while it keeps another live token, and so does a browser’s session', async () => {
      const { fastify } = await revokeFamilyToken(() => undefined);
      expect(fastify.sessionService.revoke).not.toHaveBeenCalled();
    });
  });

  it('takes a public client by its client_id alone, for its own tokens only', async () => {
    const PUBLIC = {
      ...client,
      clientSecretHash: null,
      tokenEndpointAuthMethod: 'none',
    };
    for (const [owner, revoked] of [
      [PUBLIC.id, 1],
      ['client-row-2', 0],
    ] as const) {
      const { fastify, ctx } = createFastifyStub();
      await revokeRoute(fastify);
      (
        fastify.repositories.oauthClients.findByClientId as unknown as Mock
      ).mockResolvedValue(PUBLIC);
      (
        fastify.repositories.refreshTokens
          .findByTokenHashIncludingRevoked as unknown as Mock
      ).mockResolvedValue({
        id: 'rt-1',
        oauthClientId: owner,
        familyId: 'fam-1',
        userId: 'user-1',
      });
      (
        fastify.jwtUtils.verifyOwnAccessToken as unknown as Mock
      ).mockRejectedValue(new JWTInvalidError('not a JWT'));
      const { reply } = makeReply();
      await defined(ctx.handler)(
        {
          body: { token: 'rt-token', client_id: PUBLIC.clientId },
          ip: '127.0.0.1',
          headers: {},
        },
        reply
      );
      expect(reply.statusCode).toBe(200);
      expect(
        fastify.repositories.refreshTokens.revokeFamily
      ).toHaveBeenCalledTimes(revoked);
    }
  });

  it('names no user when the family was revoked already, so no second SET is sent (§2.2)', async () => {
    const { fastify, ctx } = createFastifyStub();
    await revokeRoute(fastify);

    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue(client);
    (
      fastify.repositories.refreshTokens
        .findByTokenHashIncludingRevoked as unknown as Mock
    ).mockResolvedValue({
      id: 'rt-1',
      oauthClientId: client.id,
      familyId: 'fam-1',
      userId: 'user-1',
    });
    (
      fastify.repositories.refreshTokens.revokeFamily as unknown as Mock
    ).mockResolvedValue(0);

    const { reply } = makeReply();
    await defined(ctx.handler)(
      {
        body: {
          token: 'rt-token',
          client_id: client.clientId,
          client_secret: 'secret',
        },
        ip: '127.0.0.1',
        headers: { 'user-agent': 'vitest' },
      },
      reply
    );

    expect(reply.statusCode).toBe(200);
    // The request is still recorded, as one that revoked nothing of a user's.
    expect(emitUserEventMock).toHaveBeenCalledTimes(1);
    expect(emitUserEventMock).toHaveBeenCalledWith(
      expect.anything(),
      'urn:qauth:event:token.revoked:v1-rc.0',
      {},
      expect.objectContaining({ tx: TX, userId: null })
    );
    // Nor is the access-token path tried: the refresh token was found.
    expect(fastify.jwtUtils.verifyOwnAccessToken).not.toHaveBeenCalled();
  });

  it("authenticates the client in the request's realm and records that realm (#487)", async () => {
    const { fastify, ctx } = createFastifyStub();
    await revokeRoute(fastify);

    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue(client);
    (
      fastify.repositories.refreshTokens
        .findByTokenHashIncludingRevoked as unknown as Mock
    ).mockResolvedValue({
      id: 'rt-1',
      oauthClientId: client.id,
      familyId: 'fam-1',
    });

    const handler = ctx.handler;
    if (!handler) throw new Error('Handler missing');
    const { reply } = makeReply();
    await handler(
      {
        body: {
          token: 'rt-token',
          client_id: client.clientId,
          client_secret: 'secret',
        },
        ip: '127.0.0.1',
        headers: { 'user-agent': 'vitest' },
        realm: testRealm({ id: 'realm-tenant' }),
      },
      reply
    );

    expect(
      fastify.repositories.oauthClients.findByClientId
    ).toHaveBeenCalledWith('realm-tenant', client.clientId);
    expect(emitUserEventMock).toHaveBeenCalledWith(
      expect.anything(),
      'urn:qauth:event:token.revoked:v1-rc.0',
      {},
      expect.objectContaining({ realmId: 'realm-tenant' })
    );
  });

  it('revokes an owned refresh token even when the hint says access_token (§2.1)', async () => {
    const { fastify, ctx } = createFastifyStub();
    await revokeRoute(fastify);

    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue(client);
    // Not a JWT, so the hinted access-token lookup finds nothing.
    (
      fastify.jwtUtils.verifyOwnAccessToken as unknown as Mock
    ).mockRejectedValue(new JWTInvalidError('bad jwt'));
    (
      fastify.repositories.refreshTokens
        .findByTokenHashIncludingRevoked as unknown as Mock
    ).mockResolvedValue({
      id: 'rt-1',
      oauthClientId: client.id,
      familyId: 'fam-1',
    });

    const handler = ctx.handler;
    if (!handler) throw new Error('Handler missing');
    const { reply } = makeReply();
    await handler(
      {
        body: {
          token: 'rt-token',
          token_type_hint: 'access_token',
          client_id: client.clientId,
          client_secret: 'secret',
        },
        ip: '127.0.0.1',
        headers: { 'user-agent': 'vitest' },
      },
      reply
    );

    expect(reply.statusCode).toBe(200);
    expect(
      fastify.repositories.refreshTokens.revokeFamily
    ).toHaveBeenCalledWith('fam-1', 'client_revocation', TX);
    expect(emitUserEventMock).toHaveBeenCalledWith(
      expect.anything(),
      'urn:qauth:event:token.revoked:v1-rc.0',
      { typeHint: 'access_token' },
      expect.objectContaining({ clientId: client.clientId, actor: 'client' })
    );
  });

  it('is a no-op (still 200) when the refresh token belongs to a different client', async () => {
    const { fastify, ctx } = createFastifyStub();
    await revokeRoute(fastify);

    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue(client);
    (
      fastify.repositories.refreshTokens
        .findByTokenHashIncludingRevoked as unknown as Mock
    ).mockResolvedValue({
      id: 'rt-2',
      oauthClientId: 'some-other-client',
      familyId: 'fam-2',
    });
    // Not a JWT either, so the access-token fallback verify rejects.
    (
      fastify.jwtUtils.verifyOwnAccessToken as unknown as Mock
    ).mockRejectedValue(new JWTInvalidError('bad'));

    const { reply } = makeReply();
    await defined(ctx.handler)(
      {
        body: {
          token: 'rt-token',
          client_id: client.clientId,
          client_secret: 'secret',
        },
        ip: '127.0.0.1',
        headers: { 'user-agent': 'vitest' },
      },
      reply
    );

    expect(reply.statusCode).toBe(200);
    // Cross-client revocation must NOT touch the family.
    expect(
      fastify.repositories.refreshTokens.revokeFamily
    ).not.toHaveBeenCalled();
  });

  it('returns 200 with no revocation for an unknown/invalid token', async () => {
    const { fastify, ctx } = createFastifyStub();
    await revokeRoute(fastify);

    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue(client);
    (
      fastify.repositories.refreshTokens
        .findByTokenHashIncludingRevoked as unknown as Mock
    ).mockResolvedValue(undefined);
    (
      fastify.jwtUtils.verifyOwnAccessToken as unknown as Mock
    ).mockRejectedValue(new JWTInvalidError('bad jwt'));

    const { reply } = makeReply();
    await defined(ctx.handler)(
      {
        body: {
          token: 'garbage',
          client_id: client.clientId,
          client_secret: 'secret',
        },
        ip: '127.0.0.1',
        headers: { 'user-agent': 'vitest' },
      },
      reply
    );

    expect(reply.statusCode).toBe(200);
    expect(
      fastify.repositories.refreshTokens.revokeFamily
    ).not.toHaveBeenCalled();
    expect(fastify.redis.setex).not.toHaveBeenCalled();
  });

  it('fails, rather than answering 200, when the access token could not be checked (#491)', async () => {
    const { fastify, ctx } = createFastifyStub();
    await revokeRoute(fastify);

    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue(client);
    (
      fastify.repositories.refreshTokens
        .findByTokenHashIncludingRevoked as unknown as Mock
    ).mockResolvedValue(undefined);
    // Verification reads the realm's keys from the key store; it is down.
    const outage = new Error('connection refused');
    (
      fastify.jwtUtils.verifyOwnAccessToken as unknown as Mock
    ).mockRejectedValue(outage);

    const { reply } = makeReply();
    await expect(
      defined(ctx.handler)(
        {
          body: {
            token: 'a.b.c',
            client_id: client.clientId,
            client_secret: 'secret',
          },
          ip: '127.0.0.1',
          headers: { 'user-agent': 'vitest' },
        },
        reply
      )
    ).rejects.toBe(outage);
    expect(fastify.redis.setex).not.toHaveBeenCalled();
  });

  it('fails with 503, rather than answering 200, when the ML-DSA-65 signature store cannot be read (#1187)', async () => {
    const { fastify, ctx } = createFastifyStub();
    await revokeRoute(fastify);

    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue(client);
    (
      fastify.repositories.refreshTokens
        .findByTokenHashIncludingRevoked as unknown as Mock
    ).mockResolvedValue(undefined);
    const outage = new PqcSignatureUnavailableError({
      cause: new Error('ECONNREFUSED'),
    });
    (
      fastify.jwtUtils.verifyOwnAccessToken as unknown as Mock
    ).mockRejectedValue(outage);

    const { reply } = makeReply();
    await expect(
      defined(ctx.handler)(
        {
          body: {
            token: 'a.b.c',
            client_id: client.clientId,
            client_secret: 'secret',
          },
          ip: '127.0.0.1',
          headers: { 'user-agent': 'vitest' },
        },
        reply
      )
    ).rejects.toMatchObject({ statusCode: 503 });
    expect(fastify.redis.setex).not.toHaveBeenCalled();
  });

  it('fails with 503, rather than answering 200, when the signing key cannot be checked now', async () => {
    const { fastify, ctx } = createFastifyStub();
    await revokeRoute(fastify);

    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue(client);
    (
      fastify.jwtUtils.verifyOwnAccessToken as unknown as Mock
    ).mockRejectedValue(new JWTKeyUncheckedError());

    const { reply } = makeReply();
    await expect(
      defined(ctx.handler)(
        {
          body: {
            token: 'a.b.c',
            client_id: client.clientId,
            client_secret: 'secret',
          },
          ip: '127.0.0.1',
          headers: { 'user-agent': 'vitest' },
        },
        reply
      )
    ).rejects.toMatchObject({
      statusCode: 503,
      retryAfterSeconds: expect.any(Number),
    });
    expect(fastify.redis.setex).not.toHaveBeenCalled();
    expect(emitUserEventMock).not.toHaveBeenCalled();
  });

  it('denylists the jti of an owned access token with its remaining TTL', async () => {
    const { fastify, ctx } = createFastifyStub();
    await revokeRoute(fastify);

    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue(client);
    // No refresh-token row → falls through to the access-token path.
    (
      fastify.repositories.refreshTokens
        .findByTokenHashIncludingRevoked as unknown as Mock
    ).mockResolvedValue(undefined);
    const futureExp = Math.floor(Date.now() / 1000) + 600;
    (
      fastify.jwtUtils.verifyOwnAccessToken as unknown as Mock
    ).mockResolvedValue({
      sub: 'user-1',
      clientId: client.clientId,
      jti: 'jti-123',
      exp: futureExp,
    });

    const { reply } = makeReply();
    await defined(ctx.handler)(
      {
        body: {
          token: 'access-token',
          token_type_hint: 'access_token',
          client_id: client.clientId,
          client_secret: 'secret',
        },
        ip: '127.0.0.1',
        headers: { 'user-agent': 'vitest' },
      },
      reply
    );

    expect(reply.statusCode).toBe(200);
    // Verified in the request's realm: its keys, its issuer pinned (#490, #491).
    expect(fastify.jwtUtils.verifyOwnAccessToken).toHaveBeenCalledWith(
      { id: 'realm-1', issuer: ISSUER },
      'access-token'
    );
    expect(fastify.redis.setex).toHaveBeenCalledTimes(1);
    const [key, ttl] = defined(
      (fastify.redis.setex as unknown as Mock).mock.calls[0]
    );
    expect(key).toBe('revoked-access-token:jti-123');
    expect(ttl).toBeGreaterThan(0);
    expect(ttl).toBeLessThanOrEqual(600);
    // The token's `sub` is one of the realm's users: the event's subject.
    expect(fastify.repositories.users.findById).toHaveBeenCalledWith(
      'realm-1',
      'user-1'
    );
    expect(emitUserEventMock).toHaveBeenCalledWith(
      expect.anything(),
      'urn:qauth:event:token.revoked:v1-rc.0',
      { typeHint: 'access_token' },
      expect.objectContaining({ userId: 'user-1' })
    );
  });

  it('leaves the access token as it was when its user cannot be looked up', async () => {
    const { fastify, ctx } = createFastifyStub();
    await revokeRoute(fastify);

    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue(client);
    (
      fastify.repositories.refreshTokens
        .findByTokenHashIncludingRevoked as unknown as Mock
    ).mockResolvedValue(undefined);
    (
      fastify.jwtUtils.verifyOwnAccessToken as unknown as Mock
    ).mockResolvedValue({
      sub: 'user-1',
      clientId: client.clientId,
      jti: 'jti-123',
      exp: Math.floor(Date.now() / 1000) + 600,
    });
    const outage = new Error('database down');
    (
      fastify.repositories.users.findById as unknown as Mock
    ).mockRejectedValueOnce(outage);

    const { reply } = makeReply();
    await expect(
      defined(ctx.handler)(
        {
          body: {
            token: 'access-token',
            token_type_hint: 'access_token',
            client_id: client.clientId,
            client_secret: 'secret',
          },
          ip: '127.0.0.1',
          headers: { 'user-agent': 'vitest' },
        },
        reply
      )
    ).rejects.toBe(outage);
    // Not denylisted without its event: the client may try again.
    expect(fastify.redis.setex).not.toHaveBeenCalled();
    expect(emitUserEventMock).not.toHaveBeenCalled();
  });

  it.each([
    ['a client’s own token, whose sub is its client_id', () => client.clientId],
    ['a token whose sub names no user of the realm', () => 'someone-else'],
  ])('names no user for %s (#540)', async (_label, sub) => {
    const { fastify, ctx } = createFastifyStub();
    await revokeRoute(fastify);

    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue(client);
    (
      fastify.repositories.refreshTokens
        .findByTokenHashIncludingRevoked as unknown as Mock
    ).mockResolvedValue(undefined);
    (
      fastify.jwtUtils.verifyOwnAccessToken as unknown as Mock
    ).mockResolvedValue({
      sub: sub(),
      clientId: client.clientId,
      jti: 'jti-own',
      exp: Math.floor(Date.now() / 1000) + 600,
    });

    const { reply } = makeReply();
    await defined(ctx.handler)(
      {
        body: {
          token: 'access-token',
          token_type_hint: 'access_token',
          client_id: client.clientId,
          client_secret: 'secret',
        },
        ip: '127.0.0.1',
        headers: { 'user-agent': 'vitest' },
      },
      reply
    );

    expect(reply.statusCode).toBe(200);
    expect(fastify.redis.setex).toHaveBeenCalledTimes(1);
    expect(emitUserEventMock).toHaveBeenCalledWith(
      expect.anything(),
      'urn:qauth:event:token.revoked:v1-rc.0',
      { typeHint: 'access_token' },
      expect.objectContaining({ userId: null })
    );
  });

  it('does NOT denylist an access token issued to a different client', async () => {
    const { fastify, ctx } = createFastifyStub();
    await revokeRoute(fastify);

    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue(client);
    (
      fastify.repositories.refreshTokens
        .findByTokenHashIncludingRevoked as unknown as Mock
    ).mockResolvedValue(undefined);
    (
      fastify.jwtUtils.verifyOwnAccessToken as unknown as Mock
    ).mockResolvedValue({
      sub: 'user-1',
      clientId: 'a-different-client',
      jti: 'jti-999',
      exp: Math.floor(Date.now() / 1000) + 600,
    });

    const { reply } = makeReply();
    await defined(ctx.handler)(
      {
        body: {
          token: 'access-token',
          token_type_hint: 'access_token',
          client_id: client.clientId,
          client_secret: 'secret',
        },
        ip: '127.0.0.1',
        headers: { 'user-agent': 'vitest' },
      },
      reply
    );

    expect(reply.statusCode).toBe(200);
    expect(fastify.redis.setex).not.toHaveBeenCalled();
  });

  it('rejects with invalid_client when client authentication fails', async () => {
    const { fastify, ctx } = createFastifyStub();
    await revokeRoute(fastify);

    (
      fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockResolvedValue(client);
    (
      fastify.passwordHasher.verifyPassword as unknown as Mock
    ).mockResolvedValue(false);

    const { reply } = makeReply();
    await expect(
      defined(ctx.handler)(
        {
          body: {
            token: 'whatever',
            client_id: client.clientId,
            client_secret: 'wrong',
          },
          ip: '127.0.0.1',
          headers: { 'user-agent': 'vitest' },
        },
        reply
      )
    ).rejects.toBeInstanceOf(InvalidClientError);
    // The caller did not authenticate: the event names no client.
    expect(emitUserEventMock).toHaveBeenCalledWith(
      expect.anything(),
      'urn:qauth:event:token.revocation_failed:v1-rc.0',
      { error: 'invalid_client', reason: 'client_authentication_failed' },
      { realmId: 'realm-1', actor: 'client' }
    );
  });
});

/**
 * A token of an Authority Tree (ADR-014 §6, #1702): it ends its node in the ledger,
 * and the denylist follows the commit. What the ledger marks is its own, and the
 * walks of `revoke.flow.test.ts` say what the endpoint then answers.
 */
describe('POST /oauth/revoke, a token of an Authority Tree (#1702)', () => {
  const TREE = '6f1c2a7e-3b4d-4e5f-9a6b-7c8d9e0f1a2b';
  const ROW = {
    jti: 'jti-tree',
    treeId: TREE,
    nodeId: 'node-1',
    userId: 'user-of-the-tree',
  };

  beforeEach(() => {
    ENV.AUTHORITY_TREE_ENABLED = true;
  });
  afterEach(() => {
    ENV.AUTHORITY_TREE_ENABLED = false;
  });

  /** Revoke a token of the tree, whose ledger has `row` and ends `marked` tokens. */
  async function revokeTreeToken({
    row = ROW,
    marked = 2,
    claims = {},
    setUp,
  }: {
    row?: typeof ROW | null;
    marked?: number;
    claims?: Record<string, unknown>;
    setUp?: (fastify: FastifyInstance) => void;
  } = {}) {
    const stub = createFastifyStub();
    const { fastify, ctx } = stub;
    await revokeRoute(fastify);
    const { oauthClients, refreshTokens, agentTokenLedger } =
      fastify.repositories;
    vi.mocked(oauthClients.findByClientId as Mock).mockResolvedValue(client);
    vi.mocked(
      refreshTokens.findByTokenHashIncludingRevoked as Mock
    ).mockResolvedValue(undefined);
    vi.mocked(fastify.jwtUtils.verifyOwnAccessToken as Mock).mockResolvedValue({
      sub: 'user-1',
      clientId: client.clientId,
      treeId: TREE,
      jti: ROW.jti,
      exp: Math.floor(Date.now() / 1000) + 600,
      ...claims,
    });
    vi.mocked(agentTokenLedger.findByJti as Mock).mockResolvedValue(
      row ?? undefined
    );
    vi.mocked(agentTokenLedger.endTree as Mock).mockResolvedValue(marked);
    setUp?.(fastify);
    const { reply } = makeReply();
    const answer = defined(ctx.handler)(
      {
        body: {
          token: 'access-token',
          client_id: client.clientId,
          client_secret: 'secret',
        },
        ip: '127.0.0.1',
        headers: { 'user-agent': 'vitest' },
      },
      reply
    );
    return { ...stub, reply, answer };
  }

  it('ends the node of the token, in the lock order and with its event in one transaction, and then writes the denylist (RFC 7009 §2)', async () => {
    const { fastify, committed, reply, answer } = await revokeTreeToken();
    await answer;

    expect(reply.statusCode).toBe(200);
    const { refreshTokens, agentTokenLedger } = fastify.repositories;
    expect(agentTokenLedger.findByJti).toHaveBeenCalledWith('realm-1', ROW.jti);
    expect(refreshTokens.lockForRevocation).toHaveBeenCalledExactlyOnceWith(
      ROW.userId,
      TX
    );
    expect(agentTokenLedger.endTree).toHaveBeenCalledExactlyOnceWith(
      {
        realmId: 'realm-1',
        treeId: TREE,
        nodeId: ROW.nodeId,
        jti: ROW.jti,
        endedBy: `client:${client.clientId}`,
        reason: 'client_revocation',
      },
      TX
    );
    expect(fastify.db.transaction).toHaveBeenCalledWith(expect.anything(), {
      isolationLevel: 'read committed',
    });
    expect(emitUserEventMock).toHaveBeenCalledExactlyOnceWith(
      expect.anything(),
      'urn:qauth:event:token.revoked:v1-rc.0',
      {},
      expect.objectContaining({ tx: TX, userId: 'user-1' })
    );
    expect(committed).toEqual([TX]);
    expect(agentTokenLedger.listRevoked).toHaveBeenCalledExactlyOnceWith(
      expect.objectContaining({ tree: { realmId: 'realm-1', treeId: TREE } })
    );
  });

  it('writes no denylist before the commit: a walk whose event cannot be recorded ends nothing', async () => {
    const failure = new Error('event store down');
    emitUserEventMock.mockRejectedValueOnce(failure);
    const { fastify, committed, answer } = await revokeTreeToken();

    await expect(answer).rejects.toBe(failure);

    expect(committed).toEqual([]);
    expect(
      fastify.repositories.agentTokenLedger.listRevoked
    ).not.toHaveBeenCalled();
  });

  it('names no user when everything had ended, and writes the denylist again for the retry', async () => {
    const { fastify, reply, answer } = await revokeTreeToken({ marked: 0 });
    await answer;

    expect(reply.statusCode).toBe(200);
    expect(emitUserEventMock).toHaveBeenCalledExactlyOnceWith(
      expect.anything(),
      'urn:qauth:event:token.revoked:v1-rc.0',
      {},
      expect.objectContaining({ userId: null })
    );
    expect(
      fastify.repositories.agentTokenLedger.listRevoked
    ).toHaveBeenCalledOnce();
  });

  it('answers 503 once the ledger has committed and the denylist cannot be written', async () => {
    const { committed, answer } = await revokeTreeToken({
      setUp: ({ repositories }) =>
        vi
          .mocked(repositories.agentTokenLedger.listRevoked)
          .mockRejectedValue(new Error('unreachable')),
    });
    await expect(answer).rejects.toMatchObject({
      statusCode: 503,
      retryAfterSeconds: 5,
    });
    expect(committed).toEqual([TX]);
  });

  it.each([
    ['with the switch off', { on: false }],
    ['that carries no tree_id', { claims: { treeId: undefined } }],
    ['the ledger has no row of', { row: null }],
  ])(
    'puts a token %s on the denylist by itself, as one in no tree',
    async (
      _,
      {
        on = true,
        ...given
      }: {
        on?: boolean;
        claims?: Record<string, unknown>;
        row?: null;
      }
    ) => {
      ENV.AUTHORITY_TREE_ENABLED = on;
      const { fastify, reply, answer } = await revokeTreeToken(given);
      await answer;

      expect(reply.statusCode).toBe(200);
      expect(fastify.redis.setex).toHaveBeenCalledExactlyOnceWith(
        `revoked-access-token:${ROW.jti}`,
        expect.any(Number),
        JSON.stringify({ realmId: 'realm-1', clientId: client.clientId })
      );
      expect(
        fastify.repositories.agentTokenLedger.endTree
      ).not.toHaveBeenCalled();
      expect(fastify.db.transaction).not.toHaveBeenCalled();
    }
  );

  /** Revoke a refresh token of the tree, whose family had `live` tokens. */
  async function revokeTreeRefreshToken({
    live = 1,
    setUp,
  }: { live?: number; setUp?: (fastify: FastifyInstance) => void } = {}) {
    const stub = createFastifyStub();
    const { fastify, ctx } = stub;
    await revokeRoute(fastify);
    const { oauthClients, refreshTokens } = fastify.repositories;
    vi.mocked(oauthClients.findByClientId as Mock).mockResolvedValue(client);
    vi.mocked(
      refreshTokens.findByTokenHashIncludingRevoked as Mock
    ).mockResolvedValue({
      id: 'rt-1',
      userId: 'user-1',
      oauthClientId: client.id,
      familyId: 'family-1',
      treeId: TREE,
    });
    vi.mocked(refreshTokens.revokeFamily as Mock).mockResolvedValue(live);
    setUp?.(fastify);
    const { reply } = makeReply();
    const answer = defined(ctx.handler)(
      {
        body: {
          token: 'refresh-token',
          client_id: client.clientId,
          client_secret: 'secret',
        },
        ip: '127.0.0.1',
        headers: { 'user-agent': 'vitest' },
      },
      reply
    );
    return { ...stub, reply, answer };
  }

  it.each([
    ['the family was live', 1],
    ['it had ended, for a retry', 0],
    ['it had ended, with the switch off', 0],
  ])(
    'puts the tree of a refresh token on the denylist once its end has committed: %s (#1711)',
    async (name, live) => {
      ENV.AUTHORITY_TREE_ENABLED = !name.endsWith('off');
      const { fastify, committed, reply, answer } =
        await revokeTreeRefreshToken({
          live,
          setUp: ({ repositories }) =>
            vi
              .mocked(repositories.agentTokenLedger.listRevoked)
              .mockImplementation(async () => {
                expect(committed).toEqual([TX]);
                return [];
              }),
        });
      await answer;

      expect(reply.statusCode).toBe(200);
      // The database ends the tree with the family: the route asks for no walk.
      const { agentTokenLedger } = fastify.repositories;
      expect(agentTokenLedger.endTree).not.toHaveBeenCalled();
      expect(agentTokenLedger.listRevoked).toHaveBeenCalledExactlyOnceWith(
        expect.objectContaining({ tree: { realmId: 'realm-1', treeId: TREE } })
      );
      expect(fastify.db.transaction).toHaveBeenCalledWith(expect.anything(), {
        isolationLevel: 'read committed',
      });
    }
  );

  it('answers 503 for a refresh token whose tree ended and is not on the denylist, with all the rest done (#1711)', async () => {
    const { fastify, committed, answer } = await revokeTreeRefreshToken({
      setUp: ({ repositories }) =>
        vi
          .mocked(repositories.agentTokenLedger.listRevoked)
          .mockRejectedValue(new Error('unreachable')),
    });

    await expect(answer).rejects.toMatchObject({
      statusCode: 503,
      retryAfterSeconds: 5,
    });

    expect(committed).toEqual([TX]);
    expect(
      fastify.repositories.refreshTokens.findLogoutOnlySessionLeftBy
    ).toHaveBeenCalledOnce();
  });

  it('reads the ledger for no token of another client', async () => {
    const { fastify, reply, answer } = await revokeTreeToken({
      claims: { clientId: 'someone-else' },
    });
    await answer;

    expect(reply.statusCode).toBe(200);
    expect(
      fastify.repositories.agentTokenLedger.findByJti
    ).not.toHaveBeenCalled();
    expect(fastify.redis.setex).not.toHaveBeenCalled();
  });
});

/**
 * `private_key_jwt` at the revocation endpoint (#626): a client registered for
 * it authenticates with an RFC 7523 §2.2 assertion, under the token
 * endpoint's rules, and revokes only its own tokens.
 */
describe('POST /oauth/revoke — private_key_jwt client authentication (RFC 7009 §2.1, RFC 7523 §2.2, #626)', () => {
  const BACKEND_ID = 'pkjwt-backend';
  const ISSUER_ID = realmIssuer(REALM);
  let key: ClientAssertionKey;
  let unregisteredKey: ClientAssertionKey;
  let secretClientKey: ClientAssertionKey;

  beforeAll(async () => {
    key = await clientAssertionKey();
    unregisteredKey = await clientAssertionKey();
    secretClientKey = await clientAssertionKey();
  });

  /** The backend: registered for `private_key_jwt`, with `key`'s public half. */
  function backend() {
    return {
      id: 'client-row-backend',
      clientId: BACKEND_ID,
      clientSecretHash: 'hashed-secret',
      enabled: true,
      audience: null,
      grantTypes: ['authorization_code', 'refresh_token'],
      scopes: [],
      tokenEndpointAuthMethod: 'private_key_jwt',
      jwks: clientJwks(key),
    };
  }

  /** A stub that knows the backend and the secret client {@link client}. */
  async function setUp() {
    const stub = createFastifyStub();
    await revokeRoute(stub.fastify);
    (
      stub.fastify.repositories.oauthClients.findByClientId as unknown as Mock
    ).mockImplementation(async (_realmId: string, clientId: string) => {
      if (clientId === BACKEND_ID) return backend();
      if (clientId === client.clientId) {
        // It lists a key too, so only its registered method refuses an assertion.
        return {
          ...client,
          tokenEndpointAuthMethod: 'client_secret_basic',
          jwks: clientJwks(secretClientKey),
        };
      }
      return undefined;
    });
    return stub;
  }

  /** The backend's refresh token, `rt-backend`, whose family is `fam-backend`. */
  function storeBackendRefreshToken(fastify: FastifyInstance) {
    (
      fastify.repositories.refreshTokens
        .findByTokenHashIncludingRevoked as unknown as Mock
    ).mockImplementation(async (_realmId: string, hash: string) =>
      hash === 'hash:rt-backend'
        ? {
            id: 'rt-1',
            oauthClientId: 'client-row-backend',
            familyId: 'fam-backend',
            userId: 'user-1',
          }
        : undefined
    );
  }

  function revokeAs(
    ctx: TestContext,
    body: Record<string, string>,
    headers: Record<string, string> = {}
  ) {
    const { reply } = makeReply();
    const pending = defined(ctx.handler)(
      {
        id: 'req-1',
        body,
        ip: '127.0.0.1',
        headers: { 'user-agent': 'vitest', ...headers },
      },
      reply
    );
    return { pending, reply };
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

  it('a private_key_jwt client revokes its own refresh token, authenticated by an assertion', async () => {
    const { fastify, ctx, committed } = await setUp();
    storeBackendRefreshToken(fastify);

    const { pending, reply } = revokeAs(ctx, {
      token: 'rt-backend',
      ...(await clientAssertionFields(key, BACKEND_ID, ISSUER_ID)),
    });
    await pending;

    expect(reply.statusCode).toBe(200);
    expect(
      fastify.repositories.refreshTokens.revokeFamily
    ).toHaveBeenCalledWith('fam-backend', 'client_revocation', TX);
    expect(committed).toEqual([TX]);
    expect(emitUserEventMock).toHaveBeenCalledWith(
      expect.anything(),
      'urn:qauth:event:token.revoked:v1-rc.0',
      {},
      expect.objectContaining({
        userId: 'user-1',
        clientId: BACKEND_ID,
        actor: 'client',
      })
    );
    // No secret was checked: the assertion is the client's only credential.
    expect(fastify.passwordHasher.verifyPassword).not.toHaveBeenCalled();
  });

  it('a private_key_jwt client revokes its own access token, and may leave client_id out (RFC 7521 §4.2)', async () => {
    const { fastify, ctx } = await setUp();
    (
      fastify.repositories.refreshTokens
        .findByTokenHashIncludingRevoked as unknown as Mock
    ).mockResolvedValue(undefined);
    (
      fastify.jwtUtils.verifyOwnAccessToken as unknown as Mock
    ).mockResolvedValue({
      sub: BACKEND_ID,
      clientId: BACKEND_ID,
      jti: 'jti-backend',
      exp: Math.floor(Date.now() / 1000) + 600,
    });

    const { pending, reply } = revokeAs(ctx, {
      token: 'access-token',
      token_type_hint: 'access_token',
      ...(await clientAssertionFields(key, BACKEND_ID, ISSUER_ID)),
    });
    await pending;

    expect(reply.statusCode).toBe(200);
    expect(fastify.redis.setex).toHaveBeenCalledTimes(1);
  });

  it('revokes nothing of another client: a refresh token of the secret client is a no-op that still answers 200', async () => {
    const { fastify, ctx } = await setUp();
    (
      fastify.repositories.refreshTokens
        .findByTokenHashIncludingRevoked as unknown as Mock
    ).mockResolvedValue({
      id: 'rt-2',
      oauthClientId: client.id,
      familyId: 'fam-secret-client',
      userId: 'user-1',
    });
    (
      fastify.jwtUtils.verifyOwnAccessToken as unknown as Mock
    ).mockRejectedValue(new JWTInvalidError('not a JWT'));

    const { pending, reply } = revokeAs(ctx, {
      token: 'rt-of-the-secret-client',
      ...(await clientAssertionFields(key, BACKEND_ID, ISSUER_ID)),
    });
    await pending;

    expect(reply.statusCode).toBe(200);
    expect(
      fastify.repositories.refreshTokens.revokeFamily
    ).not.toHaveBeenCalled();
  });

  it('refuses an assertion whose aud is the token endpoint URL (RFC 7523 §3, §3.2)', async () => {
    const { fastify, ctx } = await setUp();
    storeBackendRefreshToken(fastify);

    const { pending } = revokeAs(ctx, {
      token: 'rt-backend',
      ...(await clientAssertionFields(key, BACKEND_ID, ISSUER_ID, {
        audience: `${ISSUER_ID}/oauth/token`,
      })),
    });

    await expectBareInvalidClient(pending);
    expect(
      fastify.repositories.refreshTokens.revokeFamily
    ).not.toHaveBeenCalled();
    // The reason goes to the operator's log, never to the caller.
    expect(fastify.log.warn).toHaveBeenCalledWith(
      expect.objectContaining({
        endpoint: '/oauth/revoke',
        reason: 'client_assertion signature or claims are invalid',
      }),
      'client authentication refused'
    );
    expect(emitUserEventMock).toHaveBeenCalledWith(
      expect.anything(),
      'urn:qauth:event:token.revocation_failed:v1-rc.0',
      { error: 'invalid_client', reason: 'client_authentication_failed' },
      { realmId: 'realm-1', actor: 'client' }
    );
  });

  it('refuses an assertion whose aud holds the issuer next to another value (RFC 7523 §3, §3.2)', async () => {
    const { fastify, ctx } = await setUp();
    storeBackendRefreshToken(fastify);

    const { pending } = revokeAs(ctx, {
      token: 'rt-backend',
      ...(await clientAssertionFields(key, BACKEND_ID, ISSUER_ID, {
        audience: [ISSUER_ID, 'https://rs.example.com'],
      })),
    });

    await expectBareInvalidClient(pending);
    expect(
      fastify.repositories.refreshTokens.revokeFamily
    ).not.toHaveBeenCalled();
  });

  it('refuses a replayed jti: the second presentation of one assertion (RFC 7523 §3, §3.2)', async () => {
    const { fastify, ctx } = await setUp();
    storeBackendRefreshToken(fastify);
    const fields = await clientAssertionFields(key, BACKEND_ID, ISSUER_ID);

    await revokeAs(ctx, { token: 'rt-backend', ...fields }).pending;
    const { pending } = revokeAs(ctx, { token: 'rt-backend', ...fields });

    await expectBareInvalidClient(pending);
    expect(
      fastify.repositories.refreshTokens.revokeFamily
    ).toHaveBeenCalledTimes(1);
  });

  it('refuses an assertion signed with a key the client did not register (RFC 7523 §3, §3.2)', async () => {
    const { fastify, ctx } = await setUp();
    storeBackendRefreshToken(fastify);

    const { pending } = revokeAs(ctx, {
      token: 'rt-backend',
      client_assertion_type: CLIENT_ASSERTION_TYPE,
      client_assertion: await signClientAssertion(
        unregisteredKey,
        BACKEND_ID,
        ISSUER_ID
      ),
    });

    await expectBareInvalidClient(pending);
    expect(
      fastify.repositories.refreshTokens.revokeFamily
    ).not.toHaveBeenCalled();
  });

  it('refuses an assertion from a client registered for a secret, and a secret from a client registered for private_key_jwt', async () => {
    const { fastify, ctx } = await setUp();

    // Signed with a key the secret client lists: only its method refuses it.
    await expectBareInvalidClient(
      revokeAs(ctx, {
        token: 'whatever',
        ...(await clientAssertionFields(
          secretClientKey,
          client.clientId,
          ISSUER_ID
        )),
      }).pending
    );
    expect(fastify.log.warn).toHaveBeenCalledWith(
      expect.objectContaining({
        reason: 'client is not registered for private_key_jwt',
      }),
      'client authentication refused'
    );
    await expectBareInvalidClient(
      revokeAs(ctx, {
        token: 'whatever',
        client_id: BACKEND_ID,
        client_secret: 'secret',
      }).pending
    );
    const basic = `Basic ${Buffer.from(`${BACKEND_ID}:secret`).toString('base64')}`;
    await expectBareInvalidClient(
      revokeAs(ctx, { token: 'whatever' }, { authorization: basic }).pending
    );
    // Neither falls back to the other mechanism: no secret is hashed.
    expect(fastify.passwordHasher.verifyPassword).not.toHaveBeenCalled();
  });

  it('refuses a request that presents a secret and an assertion with invalid_client, checking neither (RFC 6749 §2.3)', async () => {
    const { fastify, ctx } = await setUp();
    storeBackendRefreshToken(fastify);
    const assertion = await clientAssertionFields(key, BACKEND_ID, ISSUER_ID);
    const basic = `Basic ${Buffer.from(`${client.clientId}:secret`).toString('base64')}`;

    await expectBareInvalidClient(
      revokeAs(
        ctx,
        { token: 'rt-backend', ...assertion },
        { authorization: basic }
      ).pending
    );
    await expectBareInvalidClient(
      revokeAs(ctx, {
        token: 'rt-backend',
        client_secret: 'secret',
        ...assertion,
      }).pending
    );

    expect(fastify.passwordHasher.verifyPassword).not.toHaveBeenCalled();
    expect(fastify.redis.set).not.toHaveBeenCalled();
    expect(
      fastify.repositories.refreshTokens.revokeFamily
    ).not.toHaveBeenCalled();
  });

  it('refuses half an assertion pair, or none at all, rather than treating the caller as public', async () => {
    const { fastify, ctx } = await setUp();
    const { client_assertion } = await clientAssertionFields(
      key,
      BACKEND_ID,
      ISSUER_ID
    );

    await expectBareInvalidClient(
      revokeAs(ctx, { token: 'x', client_assertion }).pending
    );
    await expectBareInvalidClient(
      revokeAs(ctx, {
        token: 'x',
        client_assertion_type: CLIENT_ASSERTION_TYPE,
      }).pending
    );
    await expectBareInvalidClient(
      revokeAs(ctx, { token: 'x', client_id: BACKEND_ID }).pending
    );
    expect(
      fastify.repositories.refreshTokens.findByTokenHashIncludingRevoked
    ).not.toHaveBeenCalled();
  });
});
