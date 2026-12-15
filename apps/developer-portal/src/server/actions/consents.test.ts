import { beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../config', () => ({
  env: {
    AUTH_SERVER_URL: 'http://localhost:3001',
  },
}));

vi.mock('../auth-server-client', () => ({
  authServerClient: {
    listConsents: vi.fn(),
    revokeConsent: vi.fn(),
  },
}));

// #710: the token comes from the server-side session store, which these
// tests stand in for.
vi.mock('./session.server', () => ({
  readAccessToken: vi.fn(),
}));

const { mockSetResponseHeader } = vi.hoisted(() => ({
  mockSetResponseHeader: vi.fn(),
}));

vi.mock('@tanstack/react-start/server', () => ({
  setResponseHeader: mockSetResponseHeader,
}));

import { authServerClient } from '../auth-server-client';
import { listConsentsHandler, revokeConsentHandler } from './consents.server';
import { readAccessToken } from './session.server';

const validSession = { accessToken: 'dev-token' };

const CONSENT = {
  id: '11111111-1111-4111-8111-111111111111',
  clientId: 'app-client-id',
  client: { kind: 'unverified' as const, declaredName: 'Some App', newClient: false },
  scopes: ['openid'],
  grantedAt: 1_700_000_000_000,
};

/**
 * The consent server functions (issue #366).
 *
 * The point of these handlers is that the developer's access token is read on
 * the SERVER, from the signed HttpOnly portal session, and attached to the
 * auth-server call there. The page they replaced tried to authenticate from the
 * browser with an auth-server session cookie a portal user never holds — so the
 * assertions below are mostly about which credential goes where.
 */
describe('consent server functions', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('lists consents with the PORTAL session token as a Bearer credential', async () => {
    vi.mocked(readAccessToken).mockResolvedValue(validSession.accessToken);
    vi.mocked(authServerClient.listConsents).mockResolvedValue({
      ok: true,
      data: { consents: [CONSENT] },
    });

    const result = await listConsentsHandler();

    // The token came from the portal's server-side session, never the browser.
    expect(readAccessToken).toHaveBeenCalledOnce();
    expect(authServerClient.listConsents).toHaveBeenCalledWith('dev-token');
    expect(result).toEqual({ ok: true, data: { consents: [CONSENT] } });
  });

  it('marks the consent list uncacheable', async () => {
    vi.mocked(readAccessToken).mockResolvedValue(validSession.accessToken);
    vi.mocked(authServerClient.listConsents).mockResolvedValue({
      ok: true,
      data: { consents: [] },
    });

    await listConsentsHandler();

    expect(mockSetResponseHeader).toHaveBeenCalledWith('Cache-Control', 'no-store');
  });

  it('revokes through the auth-server with the same credential', async () => {
    vi.mocked(readAccessToken).mockResolvedValue(validSession.accessToken);
    vi.mocked(authServerClient.revokeConsent).mockResolvedValue({ ok: true, data: null });

    const result = await revokeConsentHandler({ data: { id: CONSENT.id } });

    expect(authServerClient.revokeConsent).toHaveBeenCalledWith('dev-token', CONSENT.id);
    expect(result).toEqual({ ok: true, data: null });
  });

  it('answers UNAUTHENTICATED with no session, without calling the auth-server', async () => {
    vi.mocked(readAccessToken).mockResolvedValue(null);

    const list = await listConsentsHandler();
    const revoke = await revokeConsentHandler({ data: { id: CONSENT.id } });

    expect(list.ok).toBe(false);
    expect(revoke.ok).toBe(false);
    expect(!list.ok && list.error.code).toBe('UNAUTHENTICATED');
    expect(authServerClient.listConsents).not.toHaveBeenCalled();
    expect(authServerClient.revokeConsent).not.toHaveBeenCalled();
  });

  it('treats an ended session as unauthenticated rather than sending a stale token', async () => {
    vi.mocked(readAccessToken).mockResolvedValue(null);

    const result = await listConsentsHandler();

    expect(result.ok).toBe(false);
    expect(authServerClient.listConsents).not.toHaveBeenCalled();
  });

  it('propagates an auth-server error instead of masking it as an empty list', async () => {
    // The old page rendered a failure as "no applications", which reads as
    // "you have revoked everything" — the most dangerous possible wrong answer
    // on a consent screen.
    vi.mocked(readAccessToken).mockResolvedValue(validSession.accessToken);
    vi.mocked(authServerClient.listConsents).mockResolvedValue({
      ok: false,
      error: { code: 'UNKNOWN', message: 'Internal error', status: 500 },
    });

    const result = await listConsentsHandler();

    expect(result.ok).toBe(false);
    expect(!result.ok && result.error.status).toBe(500);
  });
});
