import { describe, expect, it } from 'vitest';

import { serverPath, wireConfig } from '../../config';
import { expectProblem } from '../../helpers/error-shape';

/**
 * The account API's notification preferences (#693; ADR-020 §3 "Emails").
 * The read needs an access token with the account API audience, which only an
 * operator can give a client, and the wire suite's seed provisions no such
 * client. So this checks what every caller can reach: a request with no token
 * is refused with the 401 problem and the bare Bearer challenge of a
 * bearer-protected resource (RFC 6750 §3.1), uncacheable, and says nothing of
 * any account's notices.
 */

const { baseUrl } = wireConfig();

describe('[GET /account/v1-rc.1/notification-preferences] the security notices the account gets', () => {
  it('answers a request without an access token with 401 and a bare Bearer challenge', async () => {
    const response = await fetch(
      serverPath(baseUrl, '/account/v1-rc.1/notification-preferences'),
      {
        redirect: 'manual',
      }
    );

    expect(response.headers.get('www-authenticate') ?? '').toMatch(/^Bearer\b/);
    expect(response.headers.get('www-authenticate') ?? '').not.toMatch(
      /error=/
    );
    expect(response.headers.get('cache-control')).toBe('no-store');
    const problem = await expectProblem(response, {
      status: 401,
      code: 'unauthorized',
    });
    for (const field of ['delivery', 'notices'])
      expect(problem).not.toHaveProperty(field);
  });
});
