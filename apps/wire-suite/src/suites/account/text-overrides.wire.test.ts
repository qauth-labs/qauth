import { describe, expect, it } from 'vitest';

import { serverPath, wireConfig } from '../../config';
import { expectProblem } from '../../helpers/error-shape';

/**
 * The account API's text overrides (#1599; ADR-020 fork F). The read needs an
 * access token with the account API audience, which only an operator can give a
 * client, and the wire suite's seed provisions no such client. So this checks
 * what every caller can reach: a request with no token is refused with the 401
 * problem and the bare Bearer challenge of a bearer-protected resource
 * (RFC 6750 §3.1), uncacheable, and names none of the realm's texts.
 */

const { baseUrl } = wireConfig();

describe('[GET /account/v1-rc.1/text-overrides] the realm’s own texts for its account console', () => {
  it('answers a request without an access token with 401 and a bare Bearer challenge', async () => {
    const response = await fetch(
      serverPath(baseUrl, '/account/v1-rc.1/text-overrides'),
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
    expect(problem).not.toHaveProperty('overrides');
  });
});
