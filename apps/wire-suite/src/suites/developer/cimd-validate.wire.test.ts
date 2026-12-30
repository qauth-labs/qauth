import { describe, expect, it } from 'vitest';

import { serverPath, wireConfig } from '../../config';
import { expectProblem } from '../../helpers/error-shape';

/**
 * The developer API's CIMD validator (#604, ADR-020 §3). It needs an access
 * token with the developer API audience, which only an operator can give a
 * client, and the wire suite's seed provisions no such client. So this test
 * checks what every caller can reach: a request with no token is refused with
 * the 401 problem and the bare Bearer challenge of a bearer-protected resource
 * (RFC 6750 §3.1), and the validator fetches nothing and answers no finding.
 */

const { baseUrl } = wireConfig();

describe('[POST /developer/v1-rc.1/cimd/validate] the CIMD validator', () => {
  it('answers a request without an access token with 401 and a bare Bearer challenge', async () => {
    const response = await fetch(
      serverPath(baseUrl, '/developer/v1-rc.1/cimd/validate'),
      {
        method: 'POST',
        redirect: 'manual',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          url: 'https://client.example.com/oauth/client.json',
        }),
      }
    );

    expect(response.headers.get('www-authenticate') ?? '').toMatch(/^Bearer\b/);
    expect(response.headers.get('www-authenticate') ?? '').not.toMatch(
      /error=/
    );
    const problem = await expectProblem(response, {
      status: 401,
      code: 'unauthorized',
    });
    expect(problem).not.toHaveProperty('findings');
    expect(problem).not.toHaveProperty('verdict');
  });
});
