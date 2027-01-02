import rateLimit from '@fastify/rate-limit';
import {
  JWTInvalidError,
  TooManyRequestsError,
} from '@qauth-labs/shared-errors';
import Fastify, { type FastifyInstance } from 'fastify';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../../../config/env', () => ({
  env: {
    RATE_LIMIT_MAX: 3,
    RATE_LIMIT_WINDOW: 60,
    AUTHORITY_TREE_ENABLED: true,
  },
}));

import { supplyRequestRealm, testRealm } from '../../../testing/request-realm';
import { API_FAMILY_AUDIENCES } from '../../api-conventions/families';
import {
  ACCOUNT_ROUTE_CONFIG,
  EMERGENCY_ROUTE_CONFIG,
  registerAccountRequestCounts,
} from '../../helpers/account-request-counts';
import { realmRateLimitKey } from '../../helpers/realm-rate-limit';

/**
 * What the account API counts: a console calls it for everybody from one
 * address, so each sign-in has its own count, and only requests with no good
 * token count for the address.
 */
const LIMIT = 3;

/** What sets a token the realm signed apart from a person's own of the account API. */
const OTHERS: Readonly<Record<string, object>> = {
  ofTree: { treeId: 'tree-1' },
  delegated: { act: { sub: 'somebody' } },
  ofApi: { aud: 'https://api.example.com' },
  ofBoth: { aud: [API_FAMILY_AUDIENCES.account, 'https://api.example.com'] },
};

describe('the account API’s request counts', () => {
  let app: FastifyInstance;
  const parsed = vi.fn();

  beforeEach(async () => {
    parsed.mockClear();
    app = Fastify({ logger: false });
    app.decorate('jwtUtils', {
      extractCredentialFromHeader: (header: string | undefined) =>
        header === undefined
          ? null
          : { scheme: 'Bearer', token: header.slice(7) },
      // `good:<sub>:<sid>:<client>` is a token the realm signed for the account API, and
      // one of `OTHERS` in place of `good` another that it signed; any other is not.
      verifyOwnAccessToken: async (_realm: unknown, token: string) => {
        const [kind = '', sub, sid, clientId = 'console'] = token.split(':');
        if (kind !== 'good' && !Object.hasOwn(OTHERS, kind))
          throw new JWTInvalidError();
        return {
          sub,
          sid,
          clientId,
          aud: API_FAMILY_AUDIENCES.account,
          exp: Math.floor(Date.now() / 1000) + 60,
          jti: 'token-1',
          ...OTHERS[kind],
        };
      },
    } as never);
    supplyRequestRealm(
      app,
      testRealm({ id: 'realm-1', issuer: 'https://auth.example.com' })
    );
    await app.register(rateLimit, {
      max: LIMIT,
      timeWindow: 60_000,
      keyGenerator: realmRateLimitKey,
    });
    app.setErrorHandler((error, _request, reply) =>
      reply.code(error instanceof TooManyRequestsError ? 429 : 500).send({})
    );
    app.addHook('preValidation', async (request) => {
      if (request.body !== undefined) parsed();
    });
    await app.register(async (account) => {
      registerAccountRequestCounts(account);
      account.post(
        '/account/anything',
        { config: ACCOUNT_ROUTE_CONFIG },
        async () => ({})
      );
      account.post(
        '/account/stop',
        { config: EMERGENCY_ROUTE_CONFIG },
        async () => ({})
      );
    });
    await app.ready();
  });

  afterEach(async () => {
    await app.close();
  });

  const call = (token?: string, url = '/account/anything') =>
    app.inject({
      method: 'POST',
      url,
      payload: { a: 1 },
      ...(token === undefined
        ? {}
        : { headers: { authorization: `Bearer ${token}` } }),
    });

  it('gives each person, and each sign-in of one, a count of its own', async () => {
    for (let n = 0; n < LIMIT; n += 1)
      expect((await call('good:ada:s1')).statusCode).toBe(200);
    const spent = await call('good:ada:s1');
    expect(spent.statusCode).toBe(429);
    expect(Number(spent.headers['retry-after'])).toBeGreaterThan(0);

    expect((await call('good:ada:s2')).statusCode).toBe(200);
    expect((await call('good:bob:s3')).statusCode).toBe(200);
  });

  it('counts another application’s tokens of the person apart, though neither names a sign-in', async () => {
    for (let n = 0; n < LIMIT; n += 1) await call('good:ada::other-app');
    expect((await call('good:ada::other-app')).statusCode).toBe(429);
    expect((await call('good:ada::console')).statusCode).toBe(200);
  });

  it('neither counts nor refuses the emergency stop of a person with a good token (#1727)', async () => {
    const stop = (token?: string) => call(token, '/account/stop');
    for (let n = 0; n < 2 * LIMIT; n += 1)
      expect((await stop('good:ada:s1')).statusCode).toBe(200);
    // It used nothing up.
    for (let n = 0; n < LIMIT; n += 1)
      expect((await call('good:ada:s1')).statusCode).toBe(200);
    expect((await call('good:ada:s1')).statusCode).toBe(429);
    for (let n = 0; n < LIMIT; n += 1) await stop('forged');
    expect((await stop('forged')).statusCode).toBe(429);
    expect((await stop()).statusCode).toBe(429);

    const answer = await stop('good:ada:s1');
    expect(answer.statusCode).toBe(200);
  });

  it.each(Object.keys(OTHERS))(
    'counts a call to the emergency stop with a token it does not take: %s (#1727)',
    async (kind) => {
      const stop = (token: string) => call(token, '/account/stop');
      for (let n = 0; n < LIMIT; n += 1)
        expect((await stop(`${kind}:ada:s1:agent`)).statusCode).toBe(200);
      expect((await stop(`${kind}:ada:s1:agent`)).statusCode).toBe(429);
      expect((await stop('good:ada:s1')).statusCode).toBe(200);
    }
  );

  it('counts requests without a good token for the address, and then reads no body', async () => {
    for (let n = 0; n < LIMIT; n += 1)
      await call(n === 0 ? undefined : 'forged');
    parsed.mockClear();
    expect((await call('forged')).statusCode).toBe(429);
    expect((await call()).statusCode).toBe(429);
    expect(parsed).not.toHaveBeenCalled();
    // A person with a good token at the same address is not refused for them.
    expect((await call('good:ada:s1')).statusCode).toBe(200);
  });
});
