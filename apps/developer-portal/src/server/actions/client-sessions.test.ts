import { beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../config', () => ({
  env: {
    AUTH_SERVER_URL: 'http://localhost:3001',
    PORTAL_SESSION_SECRET: 'test-secret-minimum-32-chars-long!!',
    PORTAL_SESSION_TTL: 900,
  },
}));

vi.mock('../auth-server-client', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../auth-server-client')>();
  return {
    ...actual,
    authServerClient: {
      listClientRefreshFamilies: vi.fn(),
      revokeClientRefreshFamily: vi.fn(),
      listClientSessions: vi.fn(),
      endClientSession: vi.fn(),
      revokeAllClientAccess: vi.fn(),
    },
  };
});

vi.mock('../session-cookie', () => ({
  SESSION_COOKIE_NAME: '__Host-qauth_portal_session',
  readSessionCookie: vi.fn(),
}));

const { mockGetRequestHeader, mockSetResponseHeader } = vi.hoisted(() => ({
  mockGetRequestHeader: vi.fn(),
  mockSetResponseHeader: vi.fn(),
}));

vi.mock('@tanstack/react-start/server', () => ({
  getRequestHeader: mockGetRequestHeader,
  setResponseHeader: mockSetResponseHeader,
}));

import { authServerClient } from '../auth-server-client';
import { readSessionCookie } from '../session-cookie';
import {
  normalizeEndSessionInput,
  normalizeListInput,
  normalizeRevokeAllInput,
  normalizeRevokeFamilyInput,
} from './client-sessions';
import {
  endClientSessionHandler,
  listClientRefreshFamiliesHandler,
  listClientSessionsHandler,
  revokeAllClientAccessHandler,
  revokeClientRefreshFamilyHandler,
} from './client-sessions.server';

const validSession = {
  accessToken: 'dev-token',
  refreshToken: 'rt',
  expiresAt: Date.now() + 60_000,
};
const expiredSession = { accessToken: 'old', refreshToken: 'rt', expiresAt: Date.now() - 1000 };
const EMPTY_PAGE = { ok: true as const, data: { items: [], nextCursor: null } };

beforeEach(() => {
  vi.clearAllMocks();
  mockGetRequestHeader.mockReturnValue('cookie-header');
});

describe('client sessions handlers (#625)', () => {
  it('lists families and sessions with the session token, a page at a time, never cached', async () => {
    vi.mocked(readSessionCookie).mockReturnValue(validSession);
    vi.mocked(authServerClient.listClientRefreshFamilies).mockResolvedValue(EMPTY_PAGE);
    vi.mocked(authServerClient.listClientSessions).mockResolvedValue(EMPTY_PAGE);

    await listClientRefreshFamiliesHandler({ data: { clientId: 'row-1', cursor: 'next' } });
    await listClientSessionsHandler({ data: { clientId: 'row-1' } });

    expect(authServerClient.listClientRefreshFamilies).toHaveBeenCalledWith(
      'dev-token',
      'row-1',
      'next'
    );
    expect(authServerClient.listClientSessions).toHaveBeenCalledWith(
      'dev-token',
      'row-1',
      undefined
    );
    expect(mockSetResponseHeader).toHaveBeenCalledTimes(2);
    expect(mockSetResponseHeader).toHaveBeenCalledWith('Cache-Control', 'no-store');
  });

  it('revokes a family, ends a session and revokes all with the session token', async () => {
    vi.mocked(readSessionCookie).mockReturnValue(validSession);
    vi.mocked(authServerClient.revokeClientRefreshFamily).mockResolvedValue({
      ok: true,
      data: null,
    });
    vi.mocked(authServerClient.endClientSession).mockResolvedValue({ ok: true, data: null });
    vi.mocked(authServerClient.revokeAllClientAccess).mockResolvedValue({
      ok: true,
      data: { revokedRefreshTokens: 1, endedSessions: 1 },
    });

    await revokeClientRefreshFamilyHandler({ data: { clientId: 'row-1', familyId: 'f-1' } });
    await endClientSessionHandler({ data: { clientId: 'row-1', sessionId: 's-1' } });
    await revokeAllClientAccessHandler({ data: { clientId: 'row-1', confirm: 'app-1' } });

    expect(authServerClient.revokeClientRefreshFamily).toHaveBeenCalledWith(
      'dev-token',
      'row-1',
      'f-1'
    );
    expect(authServerClient.endClientSession).toHaveBeenCalledWith('dev-token', 'row-1', 's-1');
    expect(authServerClient.revokeAllClientAccess).toHaveBeenCalledWith(
      'dev-token',
      'row-1',
      'app-1'
    );
  });

  it('answers UNAUTHENTICATED with no network call when the session has expired', async () => {
    vi.mocked(readSessionCookie).mockReturnValue(expiredSession);
    const results = [
      await listClientRefreshFamiliesHandler({ data: { clientId: 'row-1' } }),
      await listClientSessionsHandler({ data: { clientId: 'row-1' } }),
      await revokeClientRefreshFamilyHandler({ data: { clientId: 'row-1', familyId: 'f-1' } }),
      await endClientSessionHandler({ data: { clientId: 'row-1', sessionId: 's-1' } }),
      await revokeAllClientAccessHandler({ data: { clientId: 'row-1', confirm: 'app-1' } }),
    ];
    for (const result of results) {
      expect(!result.ok && result.error.code).toBe('UNAUTHENTICATED');
    }
    for (const method of Object.values(authServerClient)) {
      expect(method).not.toHaveBeenCalled();
    }
  });
});

describe('client sessions inputs (#625)', () => {
  it('takes a list with or without a cursor', () => {
    expect(normalizeListInput({ clientId: 'c' })).toEqual({ clientId: 'c' });
    expect(normalizeListInput({ clientId: 'c', cursor: 'abc' })).toEqual({
      clientId: 'c',
      cursor: 'abc',
    });
  });

  it('refuses a missing client, an empty cursor or one far too long', () => {
    expect(() => normalizeListInput({})).toThrow();
    expect(() => normalizeListInput({ clientId: 'c', cursor: '' })).toThrow();
    expect(() => normalizeListInput({ clientId: 'c', cursor: 'x'.repeat(1025) })).toThrow();
    expect(() => normalizeListInput({ clientId: 'c', cursor: 7 })).toThrow();
  });

  it('needs every member of a revocation as text', () => {
    expect(normalizeRevokeFamilyInput({ clientId: 'c', familyId: 'f' })).toEqual({
      clientId: 'c',
      familyId: 'f',
    });
    expect(normalizeEndSessionInput({ clientId: 'c', sessionId: 's' })).toEqual({
      clientId: 'c',
      sessionId: 's',
    });
    expect(normalizeRevokeAllInput({ clientId: 'c', confirm: 'app-1' })).toEqual({
      clientId: 'c',
      confirm: 'app-1',
    });
    expect(() => normalizeRevokeFamilyInput({ clientId: 'c' })).toThrow();
    expect(() => normalizeEndSessionInput({ clientId: 'c', sessionId: 1 })).toThrow();
    expect(() => normalizeRevokeAllInput({ clientId: 'c', confirm: '' })).toThrow();
    expect(() => normalizeRevokeAllInput(null)).toThrow();
  });
});
