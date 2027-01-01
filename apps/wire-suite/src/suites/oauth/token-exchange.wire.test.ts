import { randomUUID } from 'node:crypto';

import { describe, expect, it } from 'vitest';

import { type SeededClient, serverPath, wireConfig } from '../../config';
import { authorizationRequest } from '../../fixtures/authorization';
import { basicAuthorization } from '../../fixtures/clients';
import { developerToken } from '../../fixtures/developer';
import { signInAccount } from '../../fixtures/users';
import { Browser } from '../../helpers/browser';
import { expectOAuthError } from '../../helpers/error-shape';
import { getJsonObject } from '../../helpers/http';
import { call } from '../../helpers/operations';

/**
 * An AI agent exchanges the token a person's approval gave it (RFC 8693), and
 * `spawn_assertion`, a parameter of the server's own on that request: how an agent
 * starts another under a DPoP key of that one's own. The server reads it only while
 * its Authority Tree is on, and discovery publishes
 * `authorization_details_types_supported` exactly then. The same holds for
 * `authorization_details` (RFC 9396 §6), what the agent may do of what the token says.
 */

const { baseUrl } = wireConfig();

const REDIRECT_URI = 'http://127.0.0.1:9/wire-suite/token-exchange-callback';
const SCOPE = 'openid email';
const TOKEN_EXCHANGE = 'urn:ietf:params:oauth:grant-type:token-exchange';
const ACCESS_TOKEN = 'urn:ietf:params:oauth:token-type:access_token';

async function treeIsOn(): Promise<boolean> {
  const { body } = await getJsonObject(
    serverPath(baseUrl, '/.well-known/oauth-authorization-server')
  );
  return 'authorization_details_types_supported' in body;
}

/** A confidential agent client, and the access token its owner's approval gave it. */
async function approvedAgent(): Promise<{
  agent: SeededClient;
  accessToken: string;
}> {
  const user = signInAccount();
  const registered = await call('POST /oauth/register', {
    headers: { authorization: `Bearer ${await developerToken(user)}` },
    json: {
      client_name: `wire-suite token exchange ${randomUUID()}`,
      redirect_uris: [REDIRECT_URI],
      grant_types: ['authorization_code', TOKEN_EXCHANGE],
      token_endpoint_auth_method: 'client_secret_basic',
      scope: SCOPE,
      is_agent: true,
    },
  });
  const registration = await registered.text();
  expect(registered.status, registration).toBe(201);
  const client = JSON.parse(registration) as Record<string, string>;
  const agent = {
    id: client['client_id'] ?? '',
    secret: client['client_secret'] ?? '',
  };

  const request = authorizationRequest({
    client_id: agent.id,
    redirect_uri: REDIRECT_URI,
    scope: SCOPE,
  });
  const { params } = await new Browser().authorize(
    request.url,
    request.redirectUri,
    { credentials: user }
  );
  const redeemed = await call('POST /oauth/token', {
    headers: { authorization: basicAuthorization(agent) },
    form: {
      grant_type: 'authorization_code',
      code: params.get('code') ?? '',
      redirect_uri: request.redirectUri,
      code_verifier: request.pkce.verifier,
    },
  });
  const tokens = await redeemed.text();
  expect(redeemed.status, tokens).toBe(200);
  return {
    agent,
    accessToken: String(
      (JSON.parse(tokens) as Record<string, unknown>)['access_token']
    ),
  };
}

/** The answer when the agent exchanges its token, with what else the request sends. */
async function exchange(
  more: Readonly<Record<string, string>> = {}
): Promise<Response> {
  const { agent, accessToken } = await approvedAgent();
  return call('POST /oauth/token', {
    headers: { authorization: basicAuthorization(agent) },
    form: {
      grant_type: TOKEN_EXCHANGE,
      subject_token: accessToken,
      subject_token_type: ACCESS_TOKEN,
      ...more,
    },
  });
}

async function expectExchanged(response: Response): Promise<void> {
  const text = await response.text();
  expect(response.status, text).toBe(200);
  const body = JSON.parse(text) as Record<string, unknown>;
  expect(body['access_token']).toBeTypeOf('string');
  expect(body['issued_token_type']).toBe(ACCESS_TOKEN);
  expect(body).not.toHaveProperty('refresh_token');
}

describe('[POST /oauth/token] RFC 8693 §2 — an agent exchanges a token', () => {
  it('answers with an access token, its issued_token_type and no refresh token (§2.2.1)', async () => {
    await expectExchanged(await exchange());
  });

  it('ignores a malformed spawn_assertion while the server does not read it (RFC 6749 §3.2)', async (context) => {
    if (await treeIsOn()) context.skip();
    await expectExchanged(await exchange({ spawn_assertion: 'not a JWT' }));
  });

  it('refuses a spawn_assertion for a token that is bound to no key with invalid_request while the server reads it (§2.2.2)', async (context) => {
    if (!(await treeIsOn())) context.skip();
    await expectOAuthError(await exchange({ spawn_assertion: 'not a JWT' }), {
      status: 400,
      error: 'invalid_request',
    });
  });

  it('ignores malformed authorization_details while the server does not read them (RFC 6749 §3.2)', async (context) => {
    if (await treeIsOn()) context.skip();
    await expectExchanged(await exchange({ authorization_details: '[{' }));
  });

  it('refuses the authorization_details of an agent that may have none with invalid_authorization_details while the server reads them (RFC 9396 §6)', async (context) => {
    if (!(await treeIsOn())) context.skip();
    await expectOAuthError(
      await exchange({
        authorization_details: JSON.stringify([
          {
            type: 'https://schemas.qauth.dev/agent-task/v1-rc.0',
            locations: ['https://git.example.com/acme/widgets'],
            actions: ['contents:read'],
          },
        ]),
      }),
      { status: 400, error: 'invalid_authorization_details' }
    );
  });
});
