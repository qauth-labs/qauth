import { beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../auth-server-client', () => ({
  authServerClient: {
    searchRealm: vi.fn(),
    listClients: vi.fn(),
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

import type { OAuthClient, SearchResults } from '../auth-server-client';
import { authServerClient } from '../auth-server-client';
import { searchHandler } from './search.server';
import { readAccessToken } from './session.server';

const NO_RESULTS: SearchResults = { clients: [], sessions: [], tokens: [] };

describe('the search server function (#607)', () => {
  beforeEach(() => {
    vi.resetAllMocks();
  });

  it('searches with the portal session token as a Bearer credential, never cached', async () => {
    vi.mocked(readAccessToken).mockResolvedValue('dev-token');
    const answer: SearchResults = {
      clients: [
        { id: 'row-1', client_id: 'app-1', name: 'App', enabled: true },
      ],
      sessions: [],
      tokens: [],
    };
    vi.mocked(authServerClient.searchRealm).mockResolvedValue({
      ok: true,
      data: answer,
    });

    const result = await searchHandler({ data: { q: 'app', limit: 20 } });

    expect(result).toEqual({ ok: true, data: { ...answer, clientPages: {} } });
    expect(authServerClient.searchRealm).toHaveBeenCalledWith(
      'dev-token',
      'app',
      20
    );
    expect(mockSetResponseHeader).toHaveBeenCalledWith(
      'Cache-Control',
      'no-store'
    );
    // Clients carry their record id already: the client list is not read.
    expect(authServerClient.listClients).not.toHaveBeenCalled();
  });

  it('answers UNAUTHENTICATED without a session, and calls nothing', async () => {
    vi.mocked(readAccessToken).mockResolvedValue(null);

    const result = await searchHandler({ data: { q: 'app' } });

    expect(result).toMatchObject({
      ok: false,
      error: { code: 'UNAUTHENTICATED' },
    });
    expect(authServerClient.searchRealm).not.toHaveBeenCalled();
  });

  it('passes a failed search on as it is, and reads no client list', async () => {
    vi.mocked(readAccessToken).mockResolvedValue('dev-token');
    const failed = {
      ok: false as const,
      error: { code: 'VALIDATION_ERROR', message: 'Bad Request', status: 400 },
    };
    vi.mocked(authServerClient.searchRealm).mockResolvedValue(failed);

    expect(await searchHandler({ data: { q: 'app' } })).toEqual(failed);
    expect(authServerClient.listClients).not.toHaveBeenCalled();
  });

  it('finds the page of each client a session or a token names', async () => {
    vi.mocked(readAccessToken).mockResolvedValue('dev-token');
    vi.mocked(authServerClient.searchRealm).mockResolvedValue({
      ok: true,
      data: {
        ...NO_RESULTS,
        sessions: [
          {
            sid: '0190c1b0-0000-7000-8000-000000000001',
            state: 'live',
            expiresAt: '2026-12-15T07:30:00.000Z',
            clientIds: ['app-1', 'app-2'],
          },
        ],
        tokens: [{ jti: 'jti-1', client_id: 'app-3', revoked: true }],
      },
    });
    vi.mocked(authServerClient.listClients).mockResolvedValue({
      ok: true,
      data: {
        clients: [
          { id: 'row-1', clientId: 'app-1' },
          { id: 'row-3', clientId: 'app-3' },
          { id: 'row-9', clientId: 'unrelated' },
        ] as OAuthClient[],
      },
    });

    const result = await searchHandler({ data: { q: 'app' } });

    expect(result).toMatchObject({
      ok: true,
      data: { clientPages: { 'app-1': 'row-1', 'app-3': 'row-3' } },
    });
  });

  it('leaves its rows without a link when the client list cannot be read', async () => {
    vi.mocked(readAccessToken).mockResolvedValue('dev-token');
    vi.mocked(authServerClient.searchRealm).mockResolvedValue({
      ok: true,
      data: {
        ...NO_RESULTS,
        tokens: [{ jti: 'jti-1', client_id: 'app-3', revoked: true }],
      },
    });
    vi.mocked(authServerClient.listClients).mockResolvedValue({
      ok: false,
      error: { code: 'NETWORK_ERROR', message: 'down', status: 0 },
    });

    const result = await searchHandler({ data: { q: 'jti-1' } });

    expect(result).toMatchObject({ ok: true, data: { clientPages: {} } });
  });
});
