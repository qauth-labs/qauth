import { randomUUID } from 'node:crypto';

import { beforeAll, describe, expect, it } from 'vitest';

import { serverPath, wireConfig } from '../../config';
import {
  authorizationRequest,
  authorizeAs,
  newBrowser,
  SEEDED_REDIRECT_URI,
  type SignedInBrowser,
} from '../../fixtures/authorization';
import { expectOAuthError } from '../../helpers/error-shape';
import { getJsonObject } from '../../helpers/http';
import { interactionIdOf } from '../../helpers/interaction';
import { call } from '../../helpers/operations';

/**
 * The authorization endpoint, as a browser and a client see it: what it
 * refuses before any user interaction, how it answers a request it can send
 * back to the client, and the RFC 9207 issuer on every answer it sends there.
 */

const { baseUrl } = wireConfig();

/** The issuer the discovery documents publish, which every `iss` must repeat. */
async function publishedIssuer(): Promise<string> {
  const { body } = await getJsonObject(
    serverPath(baseUrl, '/.well-known/oauth-authorization-server')
  );
  return body['issuer'] as string;
}

/**
 * Assert that a response refused the request on the issuer: a 400 with the
 * RFC 6749 §5.2 body, and no `Location`, so the browser is sent nowhere.
 */
async function expectRefusedWithoutRedirect(
  response: Response,
  error = 'invalid_request'
) {
  expect(
    response.headers.get('location'),
    'the refusal must not redirect'
  ).toBeNull();
  return expectOAuthError(response, { status: 400, error });
}

/** The redirect an operator-provisioned client gets, read as an authorization response. */
function redirectResponse(response: Response): URL {
  expect(response.status, 'an authorization response is a 302').toBe(302);
  const location = response.headers.get('location');
  expect(location, 'the 302 names a Location').not.toBeNull();
  const url = new URL(location as string);
  expect(url.origin + url.pathname, 'sent to the registered redirect URI').toBe(
    SEEDED_REDIRECT_URI
  );
  return url;
}

/**
 * Assert that a request error of a client and redirect URI that check out went
 * back to the client (RFC 6749 §4.1.2.1): `invalid_request` with a description
 * in the characters §4.1.2.1 allows, the request's `state`, `iss`, and no code.
 */
function expectRequestErrorAtClient(response: Response, state: string): URL {
  const url = redirectResponse(response);
  expect(url.searchParams.get('error')).toBe('invalid_request');
  expect(url.searchParams.get('error_description')).toMatch(
    /^[\x20-\x21\x23-\x5b\x5d-\x7e]+$/
  );
  expect(url.searchParams.get('state')).toBe(state);
  expect(url.searchParams.get('iss')).toBe(baseUrl);
  expect(url.searchParams.has('code')).toBe(false);
  return url;
}

describe('[GET /oauth/authorize] RFC 7636 §4.4.1 — an authorization request without a valid PKCE challenge', () => {
  it('sends a request with no code_challenge back to the client with invalid_request, issuing no code (§4.4.1; RFC 6749 §4.1.2.1)', async () => {
    const { params, state } = authorizationRequest({ code_challenge: null });

    expectRequestErrorAtClient(
      await call('GET /oauth/authorize', { query: params }),
      state
    );
  });

  it('refuses the plain transform, accepting S256 only (§4.2, §4.4.1)', async () => {
    const request = authorizationRequest();
    request.params.set('code_challenge', request.pkce.verifier);
    request.params.set('code_challenge_method', 'plain');

    expectRequestErrorAtClient(
      await call('GET /oauth/authorize', { query: request.params }),
      request.state
    );
  });

  it('refuses a challenge sent without its method rather than reading it as plain (§4.3)', async () => {
    const { params, state } = authorizationRequest({
      code_challenge_method: null,
    });

    expectRequestErrorAtClient(
      await call('GET /oauth/authorize', { query: params }),
      state
    );
  });

  it('[POST /oauth/authorize] refuses a form-encoded POST with no code_challenge identically to GET (OIDC Core 1.0 §3.1.2.1)', async () => {
    const { params, state } = authorizationRequest({ code_challenge: null });

    const viaGet = expectRequestErrorAtClient(
      await call('GET /oauth/authorize', { query: params }),
      state
    );
    const viaPost = expectRequestErrorAtClient(
      await call('POST /oauth/authorize', { form: params }),
      state
    );

    expect(viaPost.href).toBe(viaGet.href);
  });
});

describe('[GET /oauth/authorize] RFC 6749 §4.1.2.1 — a request whose client or redirect URI does not check out', () => {
  it('refuses a redirect_uri the client did not register and never redirects to it (§4.1.2.1, §3.1.2.2)', async () => {
    const { params } = authorizationRequest({
      redirect_uri: 'https://wire-suite.example/callback',
    });

    await expectRefusedWithoutRedirect(
      await call('GET /oauth/authorize', { query: params })
    );
  });

  it('refuses another path on the registered loopback host: only the port may vary (§3.1.2.3; RFC 8252 §7.3)', async () => {
    const { params } = authorizationRequest({
      redirect_uri: 'http://127.0.0.1:9/wire-suite/elsewhere',
    });

    await expectRefusedWithoutRedirect(
      await call('GET /oauth/authorize', { query: params })
    );
  });

  it('refuses a client_id that names no client, without redirecting (§4.1.2.1)', async () => {
    const { params } = authorizationRequest({
      client_id: `wire-suite-${randomUUID()}`,
    });

    await expectRefusedWithoutRedirect(
      await call('GET /oauth/authorize', { query: params })
    );
  });

  // Another error in the request changes nothing: the client and its redirect
  // URI are validated before any error is redirected.
  it.each([
    [
      'a client_id that names no client',
      { client_id: `wire-suite-${randomUUID()}` },
    ],
    [
      'a redirect_uri the client did not register',
      { redirect_uri: 'https://wire-suite.example/callback' },
    ],
    ['no redirect_uri', { redirect_uri: null }],
  ])(
    'refuses %s without redirecting when code_challenge is missing too (§4.1.2.1)',
    async (_label, overrides) => {
      const { params } = authorizationRequest({
        ...overrides,
        code_challenge: null,
      });

      await expectRefusedWithoutRedirect(
        await call('GET /oauth/authorize', { query: params })
      );
    }
  );
});

describe('[GET /oauth/authorize] RFC 6749 §4.1.2.1 — a request error of a client and redirect URI that check out', () => {
  it('sends an unknown response_type back to the client with invalid_request, state and iss (§4.1.2.1)', async () => {
    const { params, state } = authorizationRequest({ response_type: 'token' });

    expectRequestErrorAtClient(
      await call('GET /oauth/authorize', { query: params }),
      state
    );
  });
});

describe('[GET /oauth/authorize] OIDC Core 1.0 §3.1.2.1 — login_hint, at most 254 bytes', () => {
  // 127 two-byte characters: 254 bytes of UTF-8, the longest identifier the
  // sign-in takes; one more character makes 255.
  const longestHint = 'é'.repeat(127);

  it('takes a login_hint of 254 bytes and sends the browser to sign in (§3.1.2.1)', async () => {
    const { params } = authorizationRequest({ login_hint: longestHint });

    const response = await call('GET /oauth/authorize', { query: params });

    expect(response.status).toBe(302);
    const location = new URL(response.headers.get('location') ?? '', baseUrl);
    expect(
      interactionIdOf(location),
      'a ceremony page of the issuer, not the client'
    ).toBeDefined();
    expect(location.searchParams.get('error')).toBeNull();
  });

  it('sends a login_hint over 254 bytes back to the client with invalid_request (§3.1.2.1; RFC 6749 §4.1.2.1)', async () => {
    const { params, state } = authorizationRequest({
      login_hint: `${longestHint}a`,
    });

    expectRequestErrorAtClient(
      await call('GET /oauth/authorize', { query: params }),
      state
    );
  });
});

describe('[GET /oauth/authorize] OIDC Core 1.0 §3.1.2.1 — ui_locales, at most 255 characters', () => {
  // Three tags and one malformed one, 255 characters in all: a tag the
  // server cannot read is skipped, never refused; one more character is.
  const prefix = 'tr de-DE en ';
  const longestLocales = `${prefix}${'x'.repeat(255 - prefix.length)}`;

  it('takes a ui_locales of 255 characters, a malformed tag in it, and sends the browser to sign in (§3.1.2.1)', async () => {
    const { params } = authorizationRequest({ ui_locales: longestLocales });

    const response = await call('GET /oauth/authorize', { query: params });

    expect(response.status).toBe(302);
    const location = new URL(response.headers.get('location') ?? '', baseUrl);
    expect(
      interactionIdOf(location),
      'a ceremony page of the issuer, not the client'
    ).toBeDefined();
    expect(location.searchParams.get('error')).toBeNull();
  });

  it('sends a ui_locales over 255 characters back to the client with invalid_request (§3.1.2.1; RFC 6749 §4.1.2.1)', async () => {
    const { params, state } = authorizationRequest({
      ui_locales: `${longestLocales}x`,
    });

    expectRequestErrorAtClient(
      await call('GET /oauth/authorize', { query: params }),
      state
    );
  });
});

describe("[GET /oauth/authorize] RFC 6749 §3.1 — qauth_binding_code and agent_id, parameters of the server's own", () => {
  // The server reads them only while its Authority Tree is on, and discovery
  // publishes `authorization_details_types_supported` exactly then.
  async function treeIsOn(): Promise<boolean> {
    const { body } = await getJsonObject(
      serverPath(baseUrl, '/.well-known/oauth-authorization-server')
    );
    return 'authorization_details_types_supported' in body;
  }

  it.for([
    ['qauth_binding_code', 'not a code'],
    ['agent_id', 'no agent'],
  ] as const)(
    'ignores a malformed %s while the server does not read it, and sends the browser to sign in (§3.1)',
    async ([name, value], context) => {
      if (await treeIsOn()) context.skip();
      const { params } = authorizationRequest({ [name]: value });

      const response = await call('GET /oauth/authorize', { query: params });

      expect(response.status).toBe(302);
      const location = new URL(response.headers.get('location') ?? '', baseUrl);
      expect(
        interactionIdOf(location),
        'a ceremony page of the issuer, not the client'
      ).toBeDefined();
      expect(location.searchParams.get('error')).toBeNull();
    }
  );

  it.for([
    ['qauth_binding_code', 'K7Q2'],
    ['agent_id', 'release-bot'],
  ] as const)(
    'sends a %s of a client that is no agent type back with invalid_request while the server reads it (§4.1.2.1)',
    async ([name, value], context) => {
      if (!(await treeIsOn())) context.skip();
      const { params, state } = authorizationRequest({ [name]: value });

      expectRequestErrorAtClient(
        await call('GET /oauth/authorize', { query: params }),
        state
      );
    }
  );
});

describe("[GET /oauth/authorize] OIDC Core 1.0 §3.1.2.1 — the browser's accounts: prompt=select_account and id_token_hint", () => {
  it('sends the browser to sign in for prompt=select_account, never issuing a code (§3.1.2.1)', async () => {
    const { params } = authorizationRequest({ prompt: 'select_account' });

    const response = await call('GET /oauth/authorize', { query: params });

    expect(response.status).toBe(302);
    const location = new URL(response.headers.get('location') ?? '', baseUrl);
    expect(
      interactionIdOf(location),
      'a ceremony page of the issuer, not the client'
    ).toBeDefined();
    expect(location.searchParams.has('code')).toBe(false);
  });

  it('ignores an id_token_hint that does not verify, and sends the browser to sign in (§3.1.2.1)', async () => {
    const { params } = authorizationRequest({
      id_token_hint: 'e30.e30.not-a-signature',
    });

    const response = await call('GET /oauth/authorize', { query: params });

    expect(response.status).toBe(302);
    const location = new URL(response.headers.get('location') ?? '', baseUrl);
    expect(
      interactionIdOf(location),
      'a ceremony page of the issuer, not the client'
    ).toBeDefined();
  });

  it('sends an id_token_hint over 8192 characters back to the client with invalid_request (§3.1.2.1; RFC 6749 §4.1.2.1)', async () => {
    const { params, state } = authorizationRequest({
      id_token_hint: 'a'.repeat(8193),
    });

    expectRequestErrorAtClient(
      await call('GET /oauth/authorize', { query: params }),
      state
    );
  });
});

describe('[GET /oauth/authorize] RFC 9207 §2 — iss on every authorization response', () => {
  it('adds the iss equal to the published issuer to a login_required error under prompt=none (§2, §2.3; OIDC Core 1.0 §3.1.2.1)', async () => {
    const request = authorizationRequest({ prompt: 'none' });

    const url = redirectResponse(
      await call('GET /oauth/authorize', { query: request.params })
    );

    expect(url.searchParams.get('error')).toBe('login_required');
    expect(url.searchParams.get('state')).toBe(request.state);
    expect(url.searchParams.get('iss')).toBe(await publishedIssuer());
    expect(url.searchParams.get('iss')).toBe(baseUrl);
    expect(url.searchParams.has('code')).toBe(false);
  });

  it('[POST /oauth/authorize] answers a form-encoded POST identically to GET, iss included (OIDC Core 1.0 §3.1.2.1)', async () => {
    const { params } = authorizationRequest({ prompt: 'none' });

    const viaGet = redirectResponse(
      await call('GET /oauth/authorize', { query: params })
    );
    const viaPost = redirectResponse(
      await call('POST /oauth/authorize', { form: params })
    );

    expect([...viaPost.searchParams].sort()).toEqual(
      [...viaGet.searchParams].sort()
    );
    expect(viaPost.searchParams.get('iss')).toBe(baseUrl);
  });

  describe('with a signed-in user', () => {
    let session: SignedInBrowser;

    beforeAll(async () => {
      session = await newBrowser();
    });

    // `prompt=consent` shows the consent step whatever the user allowed
    // before, so this test does not depend on the order the tests run in.
    it('adds iss to the access_denied error the user’s denial sends back (§2; RFC 6749 §4.1.2.1)', async () => {
      const request = authorizationRequest({ prompt: 'consent' });

      const response = await authorizeAs(session, request, {
        decision: 'deny',
        rememberConsent: false,
      });

      expect(response.pages).toContain('consent');
      expect(response.params.get('error')).toBe('access_denied');
      expect(response.params.get('state')).toBe(request.state);
      expect(response.params.get('iss')).toBe(baseUrl);
      expect(response.params.has('code')).toBe(false);
    });

    it('adds iss on the success response, beside the code and the unchanged state (§2; RFC 6749 §4.1.2)', async () => {
      const request = authorizationRequest();

      const response = await authorizeAs(session, request);

      expect(response.params.get('code')).toMatch(/\S/);
      expect(response.params.get('state')).toBe(request.state);
      expect(response.params.get('iss')).toBe(baseUrl);
      expect(response.params.has('error')).toBe(false);
    });
  });
});

describe('[GET /oauth/authorize] RFC 6749 §4.1.2.1 — a set-up (qauth_action) a client may not ask for', () => {
  // Only a client whose audience lists the account API may send a person to
  // add a passkey (#1108); the seeded client lists none.
  it('refuses qauth_action=setup_passkey with unauthorized_client, sent back with state and iss and no code (§4.1.2.1)', async () => {
    const request = authorizationRequest({ qauth_action: 'setup_passkey' });

    const url = redirectResponse(
      await call('GET /oauth/authorize', { query: request.params })
    );

    expect(url.searchParams.get('error')).toBe('unauthorized_client');
    expect(url.searchParams.get('state')).toBe(request.state);
    expect(url.searchParams.get('iss')).toBe(baseUrl);
    expect(url.searchParams.has('code')).toBe(false);
  });

  // The same rule for a wallet's link (#1507), whether or not the server
  // offers wallet sign-in: the client is refused first.
  it('refuses qauth_action=link_wallet with unauthorized_client, sent back with state and iss and no code (§4.1.2.1)', async () => {
    const request = authorizationRequest({ qauth_action: 'link_wallet' });

    const url = redirectResponse(
      await call('GET /oauth/authorize', { query: request.params })
    );

    expect(url.searchParams.get('error')).toBe('unauthorized_client');
    expect(url.searchParams.get('state')).toBe(request.state);
    expect(url.searchParams.get('iss')).toBe(baseUrl);
    expect(url.searchParams.has('code')).toBe(false);
  });
});

describe('[GET /oauth/authorize] OpenID Connect Prompt Create 1.0 §4.1 — a request to register', () => {
  it('refuses prompt=create without the openid scope with invalid_request, sent back with state and iss (§4.1)', async () => {
    const request = authorizationRequest({
      prompt: 'create',
      scope: 'profile email',
    });

    const url = redirectResponse(
      await call('GET /oauth/authorize', { query: request.params })
    );

    expect(url.searchParams.get('error')).toBe('invalid_request');
    expect(url.searchParams.get('state')).toBe(request.state);
    expect(url.searchParams.get('iss')).toBe(baseUrl);
    expect(url.searchParams.has('code')).toBe(false);
  });

  it('refuses prompt=create with unauthorized_client for a client the operator did not allow to register users, once discovery lists create (§4.1; RFC 6749 §4.1.2.1)', async (context) => {
    const { body } = await getJsonObject(
      serverPath(baseUrl, '/.well-known/openid-configuration')
    );
    const values = body['prompt_values_supported'];
    if (!Array.isArray(values) || !values.includes('create')) context.skip();
    const request = authorizationRequest({ prompt: 'create' });

    const url = redirectResponse(
      await call('GET /oauth/authorize', { query: request.params })
    );

    expect(url.searchParams.get('error')).toBe('unauthorized_client');
    expect(url.searchParams.get('state')).toBe(request.state);
    expect(url.searchParams.get('iss')).toBe(baseUrl);
    expect(url.searchParams.has('code')).toBe(false);
  });

  it('refuses prompt=create with invalid_request while discovery does not list create (§4.1, §4.2)', async (context) => {
    const { body } = await getJsonObject(
      serverPath(baseUrl, '/.well-known/openid-configuration')
    );
    const values = body['prompt_values_supported'];
    // A deployment that allows sign-up lists `create`; the client's own
    // permission then decides, which the test above checks.
    if (Array.isArray(values) && values.includes('create')) context.skip();
    const request = authorizationRequest({ prompt: 'create' });

    const url = redirectResponse(
      await call('GET /oauth/authorize', { query: request.params })
    );

    expect(url.searchParams.get('error')).toBe('invalid_request');
    expect(url.searchParams.get('state')).toBe(request.state);
    expect(url.searchParams.get('iss')).toBe(baseUrl);
    expect(url.searchParams.has('code')).toBe(false);
  });
});
