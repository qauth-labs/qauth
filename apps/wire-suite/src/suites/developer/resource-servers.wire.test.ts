import { describe, expect, it } from 'vitest';

import { serverPath, wireConfig } from '../../config';
import { expectProblem } from '../../helpers/error-shape';

/**
 * The developer API's resource servers (#605, ADR-020 §3). Every operation
 * needs an access token with the developer API audience, which only an
 * operator can give a client, and the wire suite's seed provisions no such
 * client. So these tests check what every caller can reach: a request with no
 * token is refused with the 401 problem and the bare Bearer challenge of a
 * bearer-protected resource (RFC 6750 §3.1), and the answer shows no
 * resource server.
 */

const { baseUrl } = wireConfig();

const SOME_ID = '018f2d6e-8a8b-7c3d-9e0f-1a2b3c4d5e81';

/** A request with no access token, and the refusal every caller gets for it. */
async function expectUnauthorized(
  method: string,
  path: string,
  body?: unknown
): Promise<void> {
  const response = await fetch(serverPath(baseUrl, path), {
    method,
    redirect: 'manual',
    headers:
      body === undefined
        ? {}
        : {
            'content-type':
              method === 'PATCH'
                ? 'application/merge-patch+json'
                : 'application/json',
            ...(method === 'PATCH' ? { 'if-match': '"x"' } : {}),
          },
    ...(body === undefined ? {} : { body: JSON.stringify(body) }),
  });
  expect(response.headers.get('www-authenticate') ?? '').toMatch(/^Bearer\b/);
  expect(response.headers.get('www-authenticate') ?? '').not.toMatch(/error=/);
  const problem = await expectProblem(response, {
    status: 401,
    code: 'unauthorized',
  });
  expect(problem).not.toHaveProperty('resource');
  expect(problem).not.toHaveProperty('items');
}

const REGISTRATION = {
  resource: 'https://mcp.example.com/mcp',
  name: 'Example MCP server',
  scopes: [{ scope: 'notes:read', text: { en: 'Read your notes' } }],
};

describe('[GET /developer/v1-rc.1/resource-servers] the list of a developer’s resource servers', () => {
  it('answers a request without an access token with 401 and a bare Bearer challenge', async () => {
    await expectUnauthorized('GET', '/developer/v1-rc.1/resource-servers');
  });
});

describe('[POST /developer/v1-rc.1/resource-servers] the registration of a resource server', () => {
  it('answers a request without an access token with 401 and a bare Bearer challenge', async () => {
    await expectUnauthorized(
      'POST',
      '/developer/v1-rc.1/resource-servers',
      REGISTRATION
    );
  });
});

describe('[GET /developer/v1-rc.1/resource-servers/{resourceServerId}] a developer’s resource server', () => {
  it('answers a request without an access token with 401 and a bare Bearer challenge', async () => {
    await expectUnauthorized(
      'GET',
      `/developer/v1-rc.1/resource-servers/${SOME_ID}`
    );
  });
});

describe('[PATCH /developer/v1-rc.1/resource-servers/{resourceServerId}] a change of a resource server', () => {
  it('answers a request without an access token with 401 and a bare Bearer challenge', async () => {
    await expectUnauthorized(
      'PATCH',
      `/developer/v1-rc.1/resource-servers/${SOME_ID}`,
      {
        name: 'Renamed',
      }
    );
  });
});

describe('[DELETE /developer/v1-rc.1/resource-servers/{resourceServerId}] the deletion of a resource server', () => {
  it('answers a request without an access token with 401 and a bare Bearer challenge', async () => {
    await expectUnauthorized(
      'DELETE',
      `/developer/v1-rc.1/resource-servers/${SOME_ID}`
    );
  });
});
