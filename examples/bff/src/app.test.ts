import type { FastifyInstance } from 'fastify';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { buildBff, SIGN_IN_REQUESTS_PER_MINUTE } from './app.js';

/**
 * The rate limit on the sign-in routes. The limiter answers before the route
 * runs, so no QAuth is needed: nothing listens at the issuer below, and a
 * request within the limit fails for another reason than the limit.
 */

const TOO_MANY = 429;

let bff: FastifyInstance;

beforeEach(async () => {
  bff = await buildBff({
    issuer: 'http://localhost:1',
    clientId: 'examples-bff',
    clientSecret: 'throwaway test client secret',
    origin: 'http://localhost:4001',
    apiUrl: 'http://localhost:4000',
  });
});

afterEach(async () => {
  await bff.close();
});

/** The status of each of `count` requests to `url`, sent one after another from one address. */
async function statuses(url: string, count: number): Promise<number[]> {
  const seen: number[] = [];
  for (let sent = 0; sent < count; sent++)
    seen.push((await bff.inject({ method: 'GET', url })).statusCode);
  return seen;
}

describe('the rate limit of the BFF', () => {
  it.each(['/login', '/callback'])(
    'answers 429 to one request more than the limit on %s',
    async (url) => {
      const within = await statuses(url, SIGN_IN_REQUESTS_PER_MINUTE);
      expect(within).not.toContain(TOO_MANY);

      const refused = await bff.inject({ method: 'GET', url });
      expect(refused.statusCode).toBe(TOO_MANY);
      expect(Number(refused.headers['retry-after'])).toBeGreaterThan(0);
    }
  );

  it('counts each address on its own', async () => {
    await statuses('/login', SIGN_IN_REQUESTS_PER_MINUTE + 1);
    const other = await bff.inject({
      method: 'GET',
      url: '/login',
      remoteAddress: '192.0.2.7',
    });
    expect(other.statusCode).not.toBe(TOO_MANY);
  });

  it('does not count /me', async () => {
    const more = SIGN_IN_REQUESTS_PER_MINUTE + 1;
    expect(await statuses('/me', more)).toEqual(Array(more).fill(401));
    expect(await statuses('/login', 1)).not.toContain(TOO_MANY);

    // Nor does a used-up limit reach it.
    expect((await statuses('/login', more)).at(-1)).toBe(TOO_MANY);
    expect(await statuses('/me', 1)).toEqual([401]);
  });
});
