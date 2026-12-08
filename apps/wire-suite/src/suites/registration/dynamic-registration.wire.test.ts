import { randomUUID } from 'node:crypto';

import { describe, expect, it } from 'vitest';

import { serverPath, wireConfig } from '../../config';
import { authorizationRequest } from '../../fixtures/authorization';
import { createSignInAccount } from '../../fixtures/users';
import { expectOAuthError } from '../../helpers/error-shape';
import { getJsonObject } from '../../helpers/http';
import { call } from '../../helpers/operations';

/**
 * Registration on a default deployment, as the documentation describes it:
 * RFC 7591 dynamic registration is open (no initial access token), its scopes
 * capped to the realm's allowlist, and client ID metadata documents are on
 * (`CIMD_ENABLED` defaults to true), so a URL `client_id` is resolved by
 * fetching its document.
 *
 * The suite takes its working clients from `seed/clients.json` only. The
 * clients registered here exist to prove registration itself: one is used
 * only to show that the secret it was issued authenticates.
 */

const { baseUrl } = wireConfig();

const DISCOVERY_DOCUMENTS = [
  '/.well-known/oauth-authorization-server',
  '/.well-known/openid-configuration',
];

function register(metadata: Record<string, unknown>): Promise<Response> {
  return call('POST /oauth/register', { json: metadata });
}

async function readRegistration(response: Response): Promise<Record<string, unknown>> {
  const text = await response.text();
  expect(response.status, text).toBe(201);
  expect(response.headers.get('content-type') ?? '').toMatch(/^application\/json\b/i);
  expect(response.headers.get('cache-control') ?? '', 'RFC 7591 §3.2.1 no-store').toMatch(
    /no-store/i
  );
  return JSON.parse(text) as Record<string, unknown>;
}

describe('[POST /oauth/register] RFC 7591 §3 — open dynamic registration on a default deployment', () => {
  it('registers a confidential client and answers 201 with its client_id and secret, never cached (§3.1, §3.2.1)', async () => {
    const before = Math.floor(Date.now() / 1000) - 5;

    const client = await readRegistration(
      await register({
        client_name: `wire-suite registration ${randomUUID()}`,
        grant_types: ['client_credentials'],
        response_types: [],
        token_endpoint_auth_method: 'client_secret_post',
        scope: 'openid email wire:read',
      })
    );

    expect(client['client_id']).toBeTypeOf('string');
    expect(client['client_secret']).toBeTypeOf('string');
    // 0: the secret does not expire (§3.2.1).
    expect(client['client_secret_expires_at']).toBe(0);
    expect(client['client_id_issued_at'] as number).toBeGreaterThanOrEqual(before);
    expect(client['token_endpoint_auth_method']).toBe('client_secret_post');
    expect(client['grant_types']).toEqual(['client_credentials']);
    // The realm's allowlist caps the scope: a scope outside it is dropped (§2).
    expect(String(client['scope']).split(' ').sort()).toEqual(['email', 'openid']);
  });

  it('issues a secret that authenticates with the method it was registered for (§3.2.1; RFC 6749 §2.3.1)', async () => {
    const client = await readRegistration(
      await register({
        grant_types: ['client_credentials'],
        response_types: [],
        token_endpoint_auth_method: 'client_secret_post',
        scope: 'openid',
      })
    );
    const revokeAs = (secret: string) =>
      call('POST /oauth/revoke', {
        form: {
          token: 'wire-suite-not-a-token',
          client_id: client['client_id'] as string,
          client_secret: secret,
        },
      });

    const accepted = await revokeAs(client['client_secret'] as string);
    expect(accepted.status, await accepted.text()).toBe(200);

    await expectOAuthError(await revokeAs('wire-suite-wrong-secret'), {
      status: 401,
      error: 'invalid_client',
    });
  });

  it('registers a client that names no method as a public client, with no secret (§2, §3.2.1)', async () => {
    const client = await readRegistration(
      await register({ redirect_uris: ['http://127.0.0.1:9/wire-suite/registered-callback'] })
    );

    expect(client['token_endpoint_auth_method']).toBe('none');
    expect(client).not.toHaveProperty('client_secret');
    expect(client['grant_types']).toEqual(['authorization_code', 'refresh_token']);
    expect(client['response_types']).toEqual(['code']);
    expect(client['redirect_uris']).toEqual(['http://127.0.0.1:9/wire-suite/registered-callback']);
  });
});

// Only a verified account owns an agent (ADR-015 Decision 8, #846): an agent
// client registered with a developer's access token makes the developer its
// owner. With a mail sink the suite verifies every account it signs in, which
// then owns the client; without one the target signs in unverified accounts
// (REQUIRE_VERIFIED_ACCOUNT=false), and such an account is refused, whatever
// that setting says.
describe('[POST /oauth/register] RFC 7591 §3 — an agent client registered with an access token', () => {
  it('registers it to a verified account, and refuses it with 403 access_denied to one whose address is unconfirmed (§3.2.1, §3.2.2)', async () => {
    const user = await createSignInAccount();
    const login = await call('POST /auth/login', {
      json: { email: user.email, password: user.password },
    });
    const signedIn = await login.text();
    expect(login.status, signedIn).toBe(200);
    const token = (JSON.parse(signedIn) as { access_token: string }).access_token;

    const response = await call('POST /oauth/register', {
      headers: { authorization: `Bearer ${token}` },
      json: {
        client_name: `wire-suite agent ${randomUUID()}`,
        redirect_uris: ['http://127.0.0.1:9/wire-suite/agent-callback'],
        is_agent: true,
      },
    });

    if (wireConfig().mailUrl !== undefined) {
      const client = await readRegistration(response);
      expect(client['is_agent']).toBe(true);
    } else {
      await expectOAuthError(response, { status: 403, error: 'access_denied' });
    }
  });
});

// A client's own backchannel_logout_uri never uses the egress allowlist
// (ADR-019 Decision 8): the server refuses a loopback address at
// registration, before it opens any connection, so the test needs no network
// beyond the server.
describe('[POST /oauth/register] OpenID Connect Back-Channel Logout 1.0 §2.2 — a client registers its backchannel_logout_uri', () => {
  it('refuses a backchannel_logout_uri that resolves to a loopback address with 400 invalid_client_metadata, and registers nothing (§2.2; RFC 7591 §3.2.2)', async () => {
    const error = await expectOAuthError(
      await register({
        client_name: `wire-suite back-channel logout ${randomUUID()}`,
        redirect_uris: ['https://app.example/wire-suite/callback'],
        backchannel_logout_uri: 'https://127.0.0.1/wire-suite/backchannel-logout',
      }),
      { status: 400, error: 'invalid_client_metadata' }
    );

    expect(error.error_description).toBe(
      'backchannel_logout_uri must name a host that resolves, and only to public addresses'
    );
  });
});

/**
 * Every algorithm a QAuth realm may sign ID tokens with (#1241): the
 * classical ones and the plain ML-DSA sets (RFC 9964). A realm signs with
 * those it holds an active key of, and discovery lists those first. While a
 * realm moves from one classical algorithm to the other, discovery also
 * lists the old one as long as its retired key verifies, so the first one
 * listed is the one registered here.
 */
const ID_TOKEN_ALGORITHMS = ['RS256', 'ES384', 'EdDSA', 'ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87'];

async function advertisedIdTokenAlgorithms(): Promise<string[]> {
  const { body } = await getJsonObject(serverPath(baseUrl, '/.well-known/openid-configuration'));
  const advertised = body['id_token_signing_alg_values_supported'];
  expect(Array.isArray(advertised), 'discovery lists the ID-token algorithms').toBe(true);
  return advertised as string[];
}

describe('[POST /oauth/register] OpenID Connect Dynamic Client Registration 1.0 §2 — a client registers its id_token_signed_response_alg', () => {
  it('registers an algorithm discovery advertises, and echoes it (§2; RFC 7591 §3.2.1)', async () => {
    const [algorithm] = await advertisedIdTokenAlgorithms();

    const client = await readRegistration(
      await register({
        client_name: `wire-suite ID token algorithm ${randomUUID()}`,
        redirect_uris: ['https://app.example/wire-suite/callback'],
        id_token_signed_response_alg: algorithm,
      })
    );

    expect(client['id_token_signed_response_alg']).toBe(algorithm);
  });

  it('echoes no algorithm for a client that registers none: the realm decides (§2)', async () => {
    const client = await readRegistration(
      await register({
        client_name: `wire-suite no ID token algorithm ${randomUUID()}`,
        redirect_uris: ['https://app.example/wire-suite/callback'],
      })
    );

    expect(client).not.toHaveProperty('id_token_signed_response_alg');
  });

  it('refuses an algorithm the realm does not sign ID tokens with, and none, with 400 invalid_client_metadata (§2; RFC 7591 §3.2.2)', async () => {
    const advertised = await advertisedIdTokenAlgorithms();
    const unsigned = ID_TOKEN_ALGORITHMS.filter((algorithm) => !advertised.includes(algorithm));
    // A default realm holds no ML-DSA key, so at least one is left.
    expect(unsigned.length, JSON.stringify(advertised)).toBeGreaterThan(0);

    for (const algorithm of [unsigned[0], 'none']) {
      await expectOAuthError(
        await register({
          client_name: `wire-suite refused ID token algorithm ${randomUUID()}`,
          redirect_uris: ['https://app.example/wire-suite/callback'],
          id_token_signed_response_alg: algorithm,
        }),
        { status: 400, error: 'invalid_client_metadata' }
      );
    }
  });
});

describe('RFC 8414 §2 — client ID metadata documents, on by default', () => {
  it.each(DISCOVERY_DOCUMENTS)(
    'advertises client_id_metadata_document_supported as true in %s (§2)',
    async (path) => {
      const { body } = await getJsonObject(serverPath(baseUrl, path));

      expect(body['client_id_metadata_document_supported']).toBe(true);
    }
  );
});

// The server resolves a URL client_id by fetching its metadata document, and
// fetches nothing from a loopback address unless an operator allows it, so
// the first request is refused before any lookup or connection, and the
// second fails at the name lookup (`.invalid` never resolves, RFC 6761 §6.4):
// the tests need no network beyond the server. Since CIMD -03 (#1178) the two
// differ: a document the server may not use is refused as `invalid_client`,
// one it cannot fetch now is `503`, and neither leaves the server.
describe('[GET /oauth/authorize] RFC 6749 §4.1.2.1 — a URL client_id whose metadata document the server cannot use', () => {
  it('refuses a document it may not fetch with 400 invalid_client, unlike a client_id that names no client, and never redirects (§4.1.2.1)', async () => {
    const asUrl = authorizationRequest({
      client_id: `https://127.0.0.1/wire-suite/${randomUUID()}/client.json`,
    });
    const asName = authorizationRequest({ client_id: `wire-suite-${randomUUID()}` });

    const urlResponse = await call('GET /oauth/authorize', { query: asUrl.params });
    const nameResponse = await call('GET /oauth/authorize', { query: asName.params });
    expect(urlResponse.headers.get('location')).toBeNull();
    expect(nameResponse.headers.get('location')).toBeNull();

    await expectOAuthError(urlResponse, { status: 400, error: 'invalid_client' });
    await expectOAuthError(nameResponse, { status: 400, error: 'invalid_request' });
  });

  it('answers a document it cannot fetch now with 503 temporarily_unavailable and Retry-After, and never redirects (§4.1.2.1)', async () => {
    const { params } = authorizationRequest({
      client_id: `https://wire-suite-${randomUUID()}.invalid/client.json`,
    });

    const response = await call('GET /oauth/authorize', { query: params });

    expect(response.headers.get('location')).toBeNull();
    expect(Number(response.headers.get('retry-after'))).toBeGreaterThan(0);
    await expectOAuthError(response, { status: 503, error: 'temporarily_unavailable' });
  });
});
