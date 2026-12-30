import { describe, expect, it } from 'vitest';

import { serverPath, wireConfig } from '../../config';
import { expectProblem } from '../../helpers/error-shape';

/**
 * The account API's profile and its change (#698; ADR-020 fork E and §3).
 * Each needs an access token with the account API audience, which only an
 * operator can give a client, and the wire suite's seed provisions no such
 * client. So these tests check what every caller can reach: a request with no
 * token is refused with the 401 problem and the bare Bearer challenge of a
 * bearer-protected resource (RFC 6750 §3.1), uncacheable, and names no field
 * and no group. Nothing changes.
 */

const { baseUrl } = wireConfig();

function request(method: 'GET' | 'PATCH', path: string): Promise<Response> {
  return fetch(serverPath(baseUrl, path), { method, redirect: 'manual' });
}

/** The 401 of a request that presented no credentials: a bare challenge, and no data. */
async function expectUnauthorized(response: Response): Promise<void> {
  expect(response.headers.get('www-authenticate') ?? '').toMatch(/^Bearer\b/);
  expect(response.headers.get('www-authenticate') ?? '').not.toMatch(/error=/);
  expect(response.headers.get('cache-control')).toBe('no-store');
  const problem = await expectProblem(response, {
    status: 401,
    code: 'unauthorized',
  });
  for (const field of ['fields', 'groups', 'errors']) {
    expect(problem).not.toHaveProperty(field);
  }
}

describe('[GET /account/v1-rc.1/profile] the profile', () => {
  it('answers a request without an access token with 401 and a bare Bearer challenge', async () => {
    await expectUnauthorized(await request('GET', '/account/v1-rc.1/profile'));
  });
});

describe('[PATCH /account/v1-rc.1/profile] its change', () => {
  it('answers a request without an access token with 401 and a bare Bearer challenge', async () => {
    await expectUnauthorized(
      await request('PATCH', '/account/v1-rc.1/profile')
    );
  });
});
