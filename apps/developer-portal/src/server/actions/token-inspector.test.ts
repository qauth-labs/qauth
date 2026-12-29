import { beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../auth-server-client', () => ({
  authServerClient: {
    inspectToken: vi.fn(),
  },
}));

vi.mock('./session.server', () => ({
  readAccessToken: vi.fn(),
}));

const { mockSetResponseHeader } = vi.hoisted(() => ({
  mockSetResponseHeader: vi.fn(),
}));

vi.mock('@tanstack/react-start/server', () => ({
  setResponseHeader: mockSetResponseHeader,
}));

import type { TokenInspection } from '../auth-server-client';
import { authServerClient } from '../auth-server-client';
import { readAccessToken } from './session.server';
import { inspectTokenHandler } from './token-inspector.server';

const TOKEN = 'eyJhbGciOiJFUzM4NCJ9.eyJzdWIiOiJ4In0.c2lnbmF0dXJl';

const INSPECTION: TokenInspection = {
  issuedByRealm: true,
  tokenType: 'access_token',
  key: {
    kid: 'k1',
    algorithm: 'ES384',
    purpose: 'token_signing',
    state: 'active',
  },
  subject: 'user-1',
  client_id: 'app-1',
  audience: [],
  scopes: ['openid'],
  jti: 'jti-1',
  sid: null,
  treeId: null,
  issuedAt: '2026-12-01T10:00:00.000Z',
  expiresAt: '2026-12-01T10:15:00.000Z',
  expired: false,
  revocation: { token: false, session: null, key: false },
};

function failure(code: string, status: number) {
  // The words of a failed call, as the auth-server sends them: none may reach the page.
  return {
    ok: false as const,
    error: {
      code,
      message: 'words of the auth-server',
      details: ['more words'],
      status,
    },
  };
}

describe('the token inspector server function (#607)', () => {
  beforeEach(() => {
    vi.resetAllMocks();
  });

  it('inspects with the portal session token as a Bearer credential, never cached', async () => {
    vi.mocked(readAccessToken).mockResolvedValue('dev-token');
    vi.mocked(authServerClient.inspectToken).mockResolvedValue({
      ok: true,
      data: INSPECTION,
    });

    const result = await inspectTokenHandler({ data: { token: TOKEN } });

    expect(result).toEqual({ kind: 'inspected', inspection: INSPECTION });
    expect(authServerClient.inspectToken).toHaveBeenCalledWith(
      'dev-token',
      TOKEN
    );
    expect(mockSetResponseHeader).toHaveBeenCalledWith(
      'Cache-Control',
      'no-store'
    );
    // What it answers is the API's reading of the token, never the token.
    expect(JSON.stringify(result)).not.toContain(TOKEN);
  });

  it('answers unauthenticated without a session, and calls nothing', async () => {
    vi.mocked(readAccessToken).mockResolvedValue(null);

    expect(await inspectTokenHandler({ data: { token: TOKEN } })).toEqual({
      kind: 'unauthenticated',
    });
    expect(authServerClient.inspectToken).not.toHaveBeenCalled();
  });

  it.each([
    ['NOT_FOUND', 404, { kind: 'not-issued' }],
    ['RATE_LIMITED', 429, { kind: 'limited' }],
    ['UNAUTHENTICATED', 401, { kind: 'unauthenticated' }],
    ['FORBIDDEN', 403, { kind: 'failed' }],
    ['VALIDATION_ERROR', 400, { kind: 'failed' }],
    ['NETWORK_ERROR', 0, { kind: 'failed' }],
    ['UNKNOWN', 500, { kind: 'failed' }],
  ])(
    'answers %s (%i) as one kind and nothing more',
    async (code, status, answer) => {
      vi.mocked(readAccessToken).mockResolvedValue('dev-token');
      vi.mocked(authServerClient.inspectToken).mockResolvedValue(
        failure(code, status)
      );

      expect(await inspectTokenHandler({ data: { token: TOKEN } })).toEqual(
        answer
      );
    }
  );
});
