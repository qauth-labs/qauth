import { randomUUID } from 'node:crypto';

import { describe, expect, it } from 'vitest';

import { wireConfig } from '../../config';
import { type AuthorizationRequest, authorizationRequest } from '../../fixtures/authorization';
import { createSignInAccount, type WireUser } from '../../fixtures/users';
import { Browser } from '../../helpers/browser';
import { call } from '../../helpers/operations';

/**
 * An AI agent client sees the consent screen on every request (ADR-015
 * Decision 11), so "Remember this decision" decides its refresh token (#916).
 * While no stored consent covers the request, the page keeps the box, and a
 * code allowed with it unticked gets the access token alone. Once one covers
 * it, the page shows no box: it says the earlier consent keeps working until
 * revoked, and its code gets a refresh token.
 *
 * Only a verified account owns an agent (ADR-015 Decision 8, #846), and the
 * suite verifies the accounts it signs in only with a mail sink
 * (`QAUTH_WIRE_MAIL_URL`), so the suite runs only with one.
 */

const REDIRECT_URI = 'http://127.0.0.1:9/wire-suite/agent-consent-callback';
const SCOPE = 'openid email';
const BOX = 'name="allow_forever"';
const STORED_CONSENT_LINE =
  'Your earlier consent already covers this access. It keeps working until you revoke it.';
const STORED_CONSENT_FIELD = '<input type="hidden" name="stored_consent" value="1" />';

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
 * Authorize `agent` in `browser`, allow its consent page with "Remember this
 * decision" ticked or not, and exchange the code: the page and the tokens.
 */
async function allow(
  { user, agent, browser }: Awaited<ReturnType<typeof newAgent>>,
  rememberConsent: boolean
): Promise<{ page: string; tokens: Record<string, unknown> }> {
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
  const page = response.pageHtml[response.pages.indexOf('consent')];
  if (page === undefined)
    throw new Error(`no consent page was shown: ${response.pages.join(', ')}`);
  return { page, tokens: await exchange(agent, request, code) };
}

describe.skipIf(wireConfig().mailUrl === undefined)(
  '[GET /ui/consent] [POST /ui/consent] [POST /oauth/token] RFC 6749 §6 — an AI agent client’s refresh token follows "Remember this decision"',
  () => {
    it('keeps the box while no stored consent covers the request: a code allowed with it unticked gets no refresh token, one allowed with it ticked does (OIDC Core 1.0 §3.1.2.4)', async () => {
      const session = await newAgent();

      const unticked = await allow(session, false);
      expect(unticked.page).toContain('This app is an AI agent.');
      expect(unticked.page).toContain(BOX);
      expect(unticked.page).not.toContain(STORED_CONSENT_FIELD);
      expect(unticked.tokens['access_token']).toBeTypeOf('string');
      expect(unticked.tokens).not.toHaveProperty('refresh_token');

      // Unticked, nothing was stored: the next page keeps the box.
      const ticked = await allow(session, true);
      expect(ticked.page).toContain(BOX);
      expect(ticked.tokens['refresh_token']).toBeTypeOf('string');
    });

    it('shows no box under a covering stored consent, says it keeps working until revoked, and the code gets a refresh token (OIDC Core 1.0 §3.1.2.4)', async () => {
      const session = await newAgent();
      await allow(session, true);

      // The browser would untick a box; the page has none to untick.
      const covered = await allow(session, false);
      expect(covered.page).toContain('This app is an AI agent.');
      expect(covered.page).not.toContain(BOX);
      expect(covered.page).toContain(STORED_CONSENT_LINE);
      expect(covered.page).toContain(STORED_CONSENT_FIELD);
      expect(covered.tokens['refresh_token']).toBeTypeOf('string');
    });
  }
);
