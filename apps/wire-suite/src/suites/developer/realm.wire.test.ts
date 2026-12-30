import { describe, expect, it } from 'vitest';

import { serverPath, wireConfig } from '../../config';
import { expectProblem } from '../../helpers/error-shape';

/**
 * The developer API's realm (#715), which the developer portal's flow test
 * console reads: the realm the developer works in, whether it is a paired
 * sandbox, and the environments whose clients the console runs there. It
 * needs an access token with the developer API audience, which only an
 * operator can give a client, and the wire suite's seed provisions no such
 * client. So this test checks what every caller can reach: a request with no
 * token is refused with the 401 problem and the bare Bearer challenge of a
 * bearer-protected resource (RFC 6750 §3.1), and nothing of the realm is
 * answered.
 */

const { baseUrl } = wireConfig();

describe('[GET /developer/v1-rc.1/realm] the realm the developer works in', () => {
  it('answers a request without an access token with 401 and a bare Bearer challenge', async () => {
    const response = await fetch(
      serverPath(baseUrl, '/developer/v1-rc.1/realm'),
      {
        redirect: 'manual',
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
    expect(problem).not.toHaveProperty('issuer');
    expect(problem).not.toHaveProperty('flowTestEnvironments');
  });
});
