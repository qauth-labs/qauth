import type { FastifyInstance } from 'fastify';
import { describe, expect, it, vi } from 'vitest';

import { adminSearch, developerSearch, looksLikeJwt, searchQuerySchema } from './search';

/**
 * The search box (#607): one query, typed results in groups. The admin search
 * reads only the realm its call names; the developer search reads only the
 * caller's own clients, the live sessions that signed in to them and the
 * revoked tokens issued to them.
 */

const REALM_ID = '0199f2b4-7c3e-7a51-9d2b-3a6c8e1f0a41';
const OTHER_REALM_ID = '0199f2b4-7c3e-7a51-9d2b-3a6c8e1f0a49';
const DEVELOPER = '0199f2b4-7c3e-7a51-9d2b-3a6c8e1f0a51';
const SID = '0199f2b4-7c3e-7a51-9d2b-3a6c8e1f0a61';
const FUTURE = Date.now() + 3_600_000;

function client(id: string, clientId: string, name: string) {
  return { id, clientId, name, enabled: true, developerId: DEVELOPER };
}

const OWN = [
  client('0199f2b4-7c3e-7a51-9d2b-3a6c8e1f0a71', 'billing-app', 'Billing'),
  client('0199f2b4-7c3e-7a51-9d2b-3a6c8e1f0a72', 'reports', 'Reports dashboard'),
];

function stubServer(options: {
  session?: { revokedAt: number | null; expiresAt: number } | undefined;
  sessionClients?: readonly string[];
  denylist?: Record<string, string>;
}) {
  const repositories = {
    users: {
      pageForAdmin: vi.fn(async () => [
        {
          id: '0199f2b4-7c3e-7a51-9d2b-3a6c8e1f0a81',
          firstName: 'Ada',
          lastName: 'Lovelace',
          enabled: true,
        },
      ]),
    },
    userCredentials: {
      listSummariesByUserIds: vi.fn(async () => [
        {
          userId: '0199f2b4-7c3e-7a51-9d2b-3a6c8e1f0a81',
          isPrimary: false,
          identifier: 'other@example.com',
        },
        {
          userId: '0199f2b4-7c3e-7a51-9d2b-3a6c8e1f0a81',
          isPrimary: true,
          identifier: 'ada@example.com',
        },
      ]),
    },
    oauthClients: {
      pageByRealm: vi.fn(async () => [
        client('0199f2b4-7c3e-7a51-9d2b-3a6c8e1f0a91', 'any', 'Any'),
      ]),
      listByDeveloper: vi.fn(async () => OWN),
    },
    sessions: {
      findById: vi.fn(async () =>
        options.session === undefined
          ? undefined
          : { id: SID, userId: '0199f2b4-7c3e-7a51-9d2b-3a6c8e1f0a81', ...options.session }
      ),
      listClientsForSession: vi.fn(async () =>
        (options.sessionClients ?? []).map((oauthClientId) => ({ sessionId: SID, oauthClientId }))
      ),
    },
  };
  const fastify = {
    repositories,
    redis: {
      get: vi.fn(async (key: string) => options.denylist?.[key] ?? null),
    },
  } as unknown as FastifyInstance;
  return { fastify, repositories };
}

const query = (q: string) => searchQuerySchema.parse({ q });

describe('searchQuerySchema', () => {
  it('refuses a JWT, or the start of one, and takes anything else', () => {
    expect(looksLikeJwt('eyJhbGciOiJFUzM4NCJ9.eyJzdWIiOiJ4In0.c2ln')).toBe(true);
    expect(looksLikeJwt('  eyJhbGciOi.')).toBe(true);
    expect(looksLikeJwt('eyJ-not-a-token')).toBe(false);
    expect(searchQuerySchema.safeParse({ q: 'eyJhbGciOiJFUzM4NCJ9.e30.c2ln' }).success).toBe(false);
    expect(searchQuerySchema.safeParse({ q: ' ' }).success).toBe(false);
    expect(searchQuerySchema.parse({ q: ' ada ', limit: '3' })).toEqual({ q: 'ada', limit: 3 });
  });
});

describe('adminSearch', () => {
  it('reads the realm it names, each account with its primary identifier', async () => {
    const { fastify, repositories } = stubServer({});
    const result = await adminSearch(fastify, REALM_ID, query('ada'), { includeClients: true });

    expect(repositories.users.pageForAdmin).toHaveBeenCalledWith(
      REALM_ID,
      { limit: 5 },
      { search: 'ada' },
      undefined
    );
    expect(repositories.oauthClients.pageByRealm).toHaveBeenCalledWith(
      REALM_ID,
      { limit: 5 },
      { search: 'ada' },
      undefined
    );
    expect(result.users).toEqual([
      {
        id: '0199f2b4-7c3e-7a51-9d2b-3a6c8e1f0a81',
        name: 'Ada Lovelace',
        identifier: 'ada@example.com',
        enabled: true,
      },
    ]);
    expect(result.sessions).toEqual([]);
    expect(result.tokens).toEqual([]);
  });

  it('leaves the clients and tokens out for a caller without clients.read', async () => {
    const { fastify, repositories } = stubServer({});
    const result = await adminSearch(fastify, REALM_ID, query('ada'), { includeClients: false });

    expect(result).not.toHaveProperty('clients');
    expect(result).not.toHaveProperty('tokens');
    expect(repositories.oauthClients.pageByRealm).not.toHaveBeenCalled();
    expect(fastify.redis.get).not.toHaveBeenCalled();
  });

  it('finds a session by its whole sid, in its state', async () => {
    const { fastify, repositories } = stubServer({
      session: { revokedAt: Date.now(), expiresAt: FUTURE },
    });
    const result = await adminSearch(fastify, REALM_ID, query(SID), { includeClients: false });

    expect(repositories.sessions.findById).toHaveBeenCalledWith(REALM_ID, SID, undefined);
    expect(result.sessions).toEqual([
      expect.objectContaining({ sid: SID, state: 'revoked', userId: expect.any(String) }),
    ]);
  });

  it('finds a revoked jti only when the realm issued it', async () => {
    const denylist = {
      'revoked-access-token:jti-here': JSON.stringify({ realmId: REALM_ID, clientId: 'app' }),
      'revoked-access-token:jti-there': JSON.stringify({
        realmId: OTHER_REALM_ID,
        clientId: 'app',
      }),
      'revoked-access-token:jti-old': '1',
    };
    const { fastify } = stubServer({ denylist });
    const find = (q: string) => adminSearch(fastify, REALM_ID, query(q), { includeClients: true });

    expect((await find('jti-here')).tokens).toEqual([
      { jti: 'jti-here', clientId: 'app', revoked: true },
    ]);
    expect((await find('jti-there')).tokens).toEqual([]);
    expect((await find('jti-old')).tokens).toEqual([]);
  });
});

describe('developerSearch', () => {
  it('finds only the caller’s own clients, by part of a client_id or name', async () => {
    const { fastify, repositories } = stubServer({});
    const result = await developerSearch(fastify, REALM_ID, DEVELOPER, query('DASH'));

    expect(repositories.oauthClients.listByDeveloper).toHaveBeenCalledWith(REALM_ID, DEVELOPER);
    expect(repositories.oauthClients.pageByRealm).not.toHaveBeenCalled();
    expect(result.clients.map((row) => row.clientId)).toEqual(['reports']);
  });

  it('finds a live session only when it signed in to one of the caller’s clients', async () => {
    const live = { revokedAt: null, expiresAt: FUTURE };
    const own = stubServer({ session: live, sessionClients: [OWN[1].id, 'someone-else'] });
    const others = stubServer({ session: live, sessionClients: ['someone-else'] });
    const ended = stubServer({
      session: { revokedAt: Date.now(), expiresAt: FUTURE },
      sessionClients: [OWN[1].id],
    });

    expect((await developerSearch(own.fastify, REALM_ID, DEVELOPER, query(SID))).sessions).toEqual([
      { sid: SID, state: 'live', expiresAt: expect.any(String), clientIds: ['reports'] },
    ]);
    expect(
      (await developerSearch(others.fastify, REALM_ID, DEVELOPER, query(SID))).sessions
    ).toEqual([]);
    expect(
      (await developerSearch(ended.fastify, REALM_ID, DEVELOPER, query(SID))).sessions
    ).toEqual([]);
  });

  it('finds a revoked jti only when it was issued to one of the caller’s clients', async () => {
    const denylist = {
      'revoked-access-token:mine': JSON.stringify({ realmId: REALM_ID, clientId: 'billing-app' }),
      'revoked-access-token:theirs': JSON.stringify({ realmId: REALM_ID, clientId: 'any' }),
      'revoked-access-token:elsewhere': JSON.stringify({
        realmId: OTHER_REALM_ID,
        clientId: 'billing-app',
      }),
    };
    const { fastify } = stubServer({ denylist });
    const find = async (q: string) =>
      (await developerSearch(fastify, REALM_ID, DEVELOPER, query(q))).tokens;

    expect(await find('mine')).toEqual([{ jti: 'mine', clientId: 'billing-app', revoked: true }]);
    expect(await find('theirs')).toEqual([]);
    expect(await find('elsewhere')).toEqual([]);
  });
});
