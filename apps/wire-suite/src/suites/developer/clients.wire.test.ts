import { describe, expect, it } from 'vitest';

import { serverPath, wireConfig } from '../../config';
import { expectProblem } from '../../helpers/error-shape';

/**
 * The developer API's clients (#524), with their secrets (#606), API keys and
 * sessions (#625). Every operation needs an access token with the developer
 * API audience. These tests check what every caller can reach: a request with
 * no token is refused with the 401 problem and the bare Bearer challenge of a
 * bearer-protected resource (RFC 6750 §3.1), and the answer names no client,
 * no secret and no session. Nothing is changed. The integration suites of the
 * auth server hold each operation with a token.
 */

const { baseUrl } = wireConfig();

const CLIENT =
  '/developer/v1-rc.1/clients/018f2d6e-8a8b-7c3d-9e0f-1a2b3c4d5e81';
const MEMBER_ID = '018f2d6e-8a8b-7c3d-9e0f-1a2b3c4d5e82';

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
  for (const field of ['items', 'client_id', 'client_secret', 'key']) {
    expect(problem).not.toHaveProperty(field);
  }
}

const REFUSED =
  'answers a request without an access token with 401 and a bare Bearer challenge';

describe('[GET /developer/v1-rc.1/clients] the list of a developer’s clients', () => {
  it(REFUSED, async () => {
    await expectUnauthorized('GET', '/developer/v1-rc.1/clients');
  });
});

describe('[POST /developer/v1-rc.1/clients] the creation of a client', () => {
  it(REFUSED, async () => {
    await expectUnauthorized('POST', '/developer/v1-rc.1/clients', {
      client_name: 'Wire test app',
      redirect_uris: ['https://app.example.com/callback'],
    });
  });
});

describe('[GET /developer/v1-rc.1/clients/{clientId}] a developer’s client', () => {
  it(REFUSED, async () => {
    await expectUnauthorized('GET', CLIENT);
  });
});

describe('[PATCH /developer/v1-rc.1/clients/{clientId}] a change of a client', () => {
  it(REFUSED, async () => {
    await expectUnauthorized('PATCH', CLIENT, { client_name: 'Renamed' });
  });
});

describe('[DELETE /developer/v1-rc.1/clients/{clientId}] the deletion of a client', () => {
  it(REFUSED, async () => {
    await expectUnauthorized('DELETE', CLIENT);
  });
});

describe('[POST /developer/v1-rc.1/clients/{clientId}/regenerate-secret] a new client secret in one step', () => {
  it(REFUSED, async () => {
    await expectUnauthorized('POST', `${CLIENT}/regenerate-secret`);
  });
});

describe('[GET /developer/v1-rc.1/clients/{clientId}/secrets] the secrets of a client', () => {
  it(REFUSED, async () => {
    await expectUnauthorized('GET', `${CLIENT}/secrets`);
  });
});

describe('[POST /developer/v1-rc.1/clients/{clientId}/secrets] a second secret', () => {
  it(REFUSED, async () => {
    await expectUnauthorized('POST', `${CLIENT}/secrets`, {
      label: 'Wire test',
    });
  });
});

describe('[DELETE /developer/v1-rc.1/clients/{clientId}/secrets/{secretId}] the retirement of a secret', () => {
  it(REFUSED, async () => {
    await expectUnauthorized('DELETE', `${CLIENT}/secrets/${MEMBER_ID}`);
  });
});

describe('[GET /developer/v1-rc.1/clients/{clientId}/api-keys] the API keys of a client', () => {
  it(REFUSED, async () => {
    await expectUnauthorized('GET', `${CLIENT}/api-keys`);
  });
});

describe('[POST /developer/v1-rc.1/clients/{clientId}/api-keys] a new API key', () => {
  it(REFUSED, async () => {
    await expectUnauthorized('POST', `${CLIENT}/api-keys`, {
      name: 'Wire test',
    });
  });
});

describe('[DELETE /developer/v1-rc.1/clients/{clientId}/api-keys/{keyId}] the revocation of an API key', () => {
  it(REFUSED, async () => {
    await expectUnauthorized('DELETE', `${CLIENT}/api-keys/${MEMBER_ID}`);
  });
});

describe('[GET /developer/v1-rc.1/clients/{clientId}/refresh-families] the live refresh families of a client', () => {
  it(REFUSED, async () => {
    await expectUnauthorized('GET', `${CLIENT}/refresh-families`);
  });
});

describe('[DELETE /developer/v1-rc.1/clients/{clientId}/refresh-families/{familyId}] the revocation of one family', () => {
  it(REFUSED, async () => {
    await expectUnauthorized(
      'DELETE',
      `${CLIENT}/refresh-families/${MEMBER_ID}`
    );
  });
});

describe('[GET /developer/v1-rc.1/clients/{clientId}/sessions] the sessions signed in to a client', () => {
  it(REFUSED, async () => {
    await expectUnauthorized('GET', `${CLIENT}/sessions`);
  });
});

describe('[DELETE /developer/v1-rc.1/clients/{clientId}/sessions/{sessionId}] the end of one session', () => {
  it(REFUSED, async () => {
    await expectUnauthorized('DELETE', `${CLIENT}/sessions/${MEMBER_ID}`);
  });
});

describe('[POST /developer/v1-rc.1/clients/{clientId}/sessions/revoke-all] the end of all of a client’s access', () => {
  it(REFUSED, async () => {
    await expectUnauthorized('POST', `${CLIENT}/sessions/revoke-all`, {
      confirm: 'wire-test',
    });
  });
});
