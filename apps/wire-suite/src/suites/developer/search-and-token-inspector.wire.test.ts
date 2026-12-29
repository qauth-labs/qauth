import { describe, expect, it } from 'vitest';

import { serverPath, wireConfig } from '../../config';
import { expectProblem } from '../../helpers/error-shape';

/**
 * The developer API's search box and token inspector (#607, ADR-020 §5). Both
 * need an access token with the developer API audience, which only an
 * operator can give a client, and the wire suite's seed provisions no such
 * client. So these tests check what every caller can reach: a request with no
 * token is refused with the 401 problem and the bare Bearer challenge of a
 * bearer-protected resource (RFC 6750 §3.1), and nothing is searched or read.
 */

const { baseUrl } = wireConfig();

/** A compact JWS of no realm: its shape alone, which the inspector never reads without a token. */
const PASTED =
  'eyJhbGciOiJFUzM4NCIsInR5cCI6ImF0K2p3dCJ9.eyJzdWIiOiJ4In0.c2lnbmF0dXJl';

describe('[GET /developer/v1-rc.1/search] the search box', () => {
  it('answers a request without an access token with 401 and a bare Bearer challenge', async () => {
    const response = await fetch(
      serverPath(baseUrl, '/developer/v1-rc.1/search?q=client'),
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
    expect(problem).not.toHaveProperty('clients');
  });
});

describe('[POST /developer/v1-rc.1/tokens/inspect] the token inspector', () => {
  it('answers a request without an access token with 401 and a bare Bearer challenge', async () => {
    const response = await fetch(
      serverPath(baseUrl, '/developer/v1-rc.1/tokens/inspect'),
      {
        method: 'POST',
        redirect: 'manual',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ token: PASTED }),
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
    expect(problem).not.toHaveProperty('key');
    expect(JSON.stringify(problem)).not.toContain(PASTED);
  });
});
