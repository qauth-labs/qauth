import { randomUUID } from 'node:crypto';

import { describe, expect, it } from 'vitest';

import { wireConfig } from '../../config';
import { type AuthorizationRequest, authorizationRequest } from '../../fixtures/authorization';
import { createSignInAccount, type WireUser } from '../../fixtures/users';
import { Browser } from '../../helpers/browser';
import { STEPS } from '../../helpers/interaction';
import { call } from '../../helpers/operations';

/**
 * An AI agent client sees the consent step on every request (ADR-015
 * Decision 11), and "Remember this decision" decides its refresh token (#916):
 * a code allowed with the box unticked gets the access token alone, whatever
 * consent is stored.
 *
 * Only a verified account owns an agent (ADR-015 Decision 8, #846), and the
 * suite verifies the accounts it signs in only with a mail sink
 * (`QAUTH_WIRE_MAIL_URL`), so the suite runs only with one.
 */

const REDIRECT_URI = 'http://127.0.0.1:9/wire-suite/agent-consent-callback';
const SCOPE = 'openid email';

/** A public agent client registered by `owner`, with the refresh_token grant; its client_id. */
async function registerAgent(owner: WireUser): Promise<string> {
  const login = await call('POST /auth/login', {
    json: { email: owner.email, password: owner.password },
  });
  const signedIn = await login.text();
  expect(login.status, signedIn).toBe(200);
  const token = (JSON.parse(signedIn) as { access_token: string }).access_token;

  const response = await call('POST /oauth/register', {
    headers: { authorization: `Bearer ${token}` },
    json: {
      client_name: `wire-suite agent consent ${randomUUID()}`,
      redirect_uris: [REDIRECT_URI],
      grant_types: ['authorization_code', 'refresh_token'],
      scope: SCOPE,
      is_agent: true,
    },
  });
  const text = await response.text();
  expect(response.status, text).toBe(201);
  const client = JSON.parse(text) as Record<string, unknown>;
  expect(client['is_agent']).toBe(true);
  expect(client['grant_types']).toContain('refresh_token');
  return client['client_id'] as string;
}

/** The token response of a public client's code exchange, which must succeed. */
async function exchange(
  clientId: string,
  request: AuthorizationRequest,
  code: string
): Promise<Record<string, unknown>> {
  const response = await call('POST /oauth/token', {
    form: {
      grant_type: 'authorization_code',
      code,
      redirect_uri: request.redirectUri,
      code_verifier: request.pkce.verifier,
      client_id: clientId,
    },
  });
  const text = await response.text();
  expect(response.status, text).toBe(200);
  return JSON.parse(text) as Record<string, unknown>;
}

/** An agent of its own, and a browser that signs in as its owner. */
async function newAgent() {
  const user = await createSignInAccount();
  return { user, agent: await registerAgent(user), browser: new Browser() };
}

/**
 * Authorize `agent` in `browser`, allow its consent step with "Remember this
 * decision" ticked or not, and exchange the code: the step's params and the
 * tokens.
 */
async function allow(
  { user, agent, browser }: Awaited<ReturnType<typeof newAgent>>,
  rememberConsent: boolean
): Promise<{ consent: Record<string, unknown>; tokens: Record<string, unknown> }> {
  const request = authorizationRequest({
    client_id: agent,
    redirect_uri: REDIRECT_URI,
    scope: SCOPE,
  });
  const response = await browser.authorize(request.url, request.redirectUri, {
    credentials: user,
    rememberConsent,
  });
  const code = response.params.get('code');
  if (!code) throw new Error(`the authorization returned no code: ${response.url.href}`);
  const consent = response.steps.find((shown) => shown.step === STEPS.consent)?.params[
    STEPS.consent
  ];
  if (consent === undefined) {
    throw new Error(`no consent step was shown: ${response.pages.join(', ')}`);
  }
  return { consent, tokens: await exchange(agent, request, code) };
}

describe.skipIf(wireConfig().mailUrl === undefined)(
  '[GET /interaction/v1-rc.0/{interactionId}] [POST /interaction/v1-rc.0/{interactionId}/answer] [POST /oauth/token] RFC 6749 §6 — an AI agent client’s refresh token follows "Remember this decision"',
  () => {
    it('names the client as an AI agent and starts the box ticked: a code allowed with it unticked gets no refresh token, one allowed with it ticked does (OIDC Core 1.0 §3.1.2.4)', async () => {
      const session = await newAgent();

      const unticked = await allow(session, false);
      expect(unticked.consent).toHaveProperty('agent');
      expect(unticked.consent['remember_default']).toBe(true);
      expect(unticked.tokens['access_token']).toBeTypeOf('string');
      expect(unticked.tokens).not.toHaveProperty('refresh_token');

      const ticked = await allow(session, true);
      expect(ticked.tokens['refresh_token']).toBeTypeOf('string');
    });

    it('asks again under a covering stored consent, which does not stand in for the box: unticked, the code gets no refresh token (OIDC Core 1.0 §3.1.2.4)', async () => {
      const session = await newAgent();
      await allow(session, true);

      const unticked = await allow(session, false);
      expect(unticked.consent).toHaveProperty('agent');
      expect(unticked.tokens['access_token']).toBeTypeOf('string');
      expect(unticked.tokens).not.toHaveProperty('refresh_token');

      const ticked = await allow(session, true);
      expect(ticked.tokens['refresh_token']).toBeTypeOf('string');
    });
  }
);
