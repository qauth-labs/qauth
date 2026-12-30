import { beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../auth-server-client', () => ({
  authServerClient: {
    listClients: vi.fn(),
    getClient: vi.fn(),
    createClient: vi.fn(),
    updateClient: vi.fn(),
    deleteClient: vi.fn(),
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
import { normalizeCreateInput, normalizeUpdateInput } from './clients';
import {
  createClientHandler,
  deleteClientHandler,
  getClientHandler,
  listClientsHandler,
  updateClientHandler,
} from './clients.server';
import { readAccessToken } from './session.server';

const validSession = { accessToken: 'dev-token' };
const DEVICE_CODE_GRANT = 'urn:ietf:params:oauth:grant-type:device_code';

beforeEach(() => {
  vi.clearAllMocks();
});

describe('listClientsHandler', () => {
  it('forwards the bearer token from the session cookie', async () => {
    vi.mocked(readAccessToken).mockResolvedValue(validSession.accessToken);
    vi.mocked(authServerClient.listClients).mockResolvedValue({
      ok: true,
      data: { clients: [] },
    });

    const result = await listClientsHandler();
    expect(result.ok).toBe(true);
    expect(authServerClient.listClients).toHaveBeenCalledWith('dev-token');
  });

  it('returns UNAUTHENTICATED without a network call when no session exists', async () => {
    vi.mocked(readAccessToken).mockResolvedValue(null);

    const result = await listClientsHandler();
    expect(result.ok).toBe(false);
    if (!result.ok) expect(result.error.code).toBe('UNAUTHENTICATED');
    expect(authServerClient.listClients).not.toHaveBeenCalled();
  });

  it('returns UNAUTHENTICATED when the session has ended', async () => {
    vi.mocked(readAccessToken).mockResolvedValue(null);

    const result = await listClientsHandler();
    expect(result.ok).toBe(false);
    if (!result.ok) expect(result.error.code).toBe('UNAUTHENTICATED');
    expect(authServerClient.listClients).not.toHaveBeenCalled();
  });
});

describe('getClientHandler', () => {
  it('passes the id through to the client', async () => {
    vi.mocked(readAccessToken).mockResolvedValue(validSession.accessToken);
    vi.mocked(authServerClient.getClient).mockResolvedValue({
      ok: false,
      error: { code: 'NOT_FOUND', message: 'x', status: 404 },
    });

    const result = await getClientHandler({ data: { id: 'row-1' } });
    expect(authServerClient.getClient).toHaveBeenCalledWith(
      'dev-token',
      'row-1'
    );
    expect(result.ok).toBe(false);
  });
});

describe('createClientHandler', () => {
  it('sets Cache-Control: no-store on a successful (secret-bearing) response', async () => {
    vi.mocked(readAccessToken).mockResolvedValue(validSession.accessToken);
    vi.mocked(authServerClient.createClient).mockResolvedValue({
      ok: true,
      data: { clientId: 'c', clientSecret: 's' } as never,
    });

    const result = await createClientHandler({ data: { name: 'My App' } });
    expect(result.ok).toBe(true);
    expect(mockSetResponseHeader).toHaveBeenCalledWith(
      'Cache-Control',
      'no-store'
    );
  });

  it('does not set no-store on a failed create', async () => {
    vi.mocked(readAccessToken).mockResolvedValue(validSession.accessToken);
    vi.mocked(authServerClient.createClient).mockResolvedValue({
      ok: false,
      error: { code: 'VALIDATION_ERROR', message: 'bad', status: 400 },
    });

    await createClientHandler({ data: { name: 'x' } });
    expect(mockSetResponseHeader).not.toHaveBeenCalled();
  });
});

describe('updateClientHandler', () => {
  it('forwards id and patch', async () => {
    vi.mocked(readAccessToken).mockResolvedValue(validSession.accessToken);
    vi.mocked(authServerClient.updateClient).mockResolvedValue({
      ok: true,
      data: { name: 'New' } as never,
    });

    await updateClientHandler({
      data: { id: 'row-1', patch: { name: 'New' } },
    });
    expect(authServerClient.updateClient).toHaveBeenCalledWith(
      'dev-token',
      'row-1',
      { name: 'New' },
      undefined
    );
  });

  it('forwards the ETag the form was filled from as If-Match (#524)', async () => {
    vi.mocked(readAccessToken).mockResolvedValue(validSession.accessToken);
    vi.mocked(authServerClient.updateClient).mockResolvedValue({
      ok: true,
      data: { name: 'New' } as never,
    });

    await updateClientHandler({
      data: { id: 'row-1', patch: { name: 'New' }, ifMatch: '"v1"' },
    });
    expect(authServerClient.updateClient).toHaveBeenCalledWith(
      'dev-token',
      'row-1',
      { name: 'New' },
      '"v1"'
    );
  });
});

describe('deleteClientHandler', () => {
  it('returns ok on a successful delete', async () => {
    vi.mocked(readAccessToken).mockResolvedValue(validSession.accessToken);
    vi.mocked(authServerClient.deleteClient).mockResolvedValue({
      ok: true,
      data: null,
    });

    const result = await deleteClientHandler({ data: { id: 'row-1' } });
    expect(result.ok).toBe(true);
    expect(authServerClient.deleteClient).toHaveBeenCalledWith(
      'dev-token',
      'row-1'
    );
  });

  it('returns UNAUTHENTICATED when not logged in', async () => {
    vi.mocked(readAccessToken).mockResolvedValue(null);
    const result = await deleteClientHandler({ data: { id: 'row-1' } });
    expect(result.ok).toBe(false);
    if (!result.ok) expect(result.error.code).toBe('UNAUTHENTICATED');
    expect(authServerClient.deleteClient).not.toHaveBeenCalled();
  });
});

describe('GET handlers set no-store', () => {
  it('listClientsHandler marks the list non-cacheable', async () => {
    vi.mocked(readAccessToken).mockResolvedValue(validSession.accessToken);
    vi.mocked(authServerClient.listClients).mockResolvedValue({
      ok: true,
      data: { clients: [] },
    });
    await listClientsHandler();
    expect(mockSetResponseHeader).toHaveBeenCalledWith(
      'Cache-Control',
      'no-store'
    );
  });

  it('getClientHandler marks the response non-cacheable', async () => {
    vi.mocked(readAccessToken).mockResolvedValue(validSession.accessToken);
    vi.mocked(authServerClient.getClient).mockResolvedValue({
      ok: true,
      data: {} as never,
    });
    await getClientHandler({ data: { id: 'row-1' } });
    expect(mockSetResponseHeader).toHaveBeenCalledWith(
      'Cache-Control',
      'no-store'
    );
  });
});

describe('ended-session short-circuit applies to mutations too', () => {
  it('updateClientHandler returns UNAUTHENTICATED without a network call', async () => {
    vi.mocked(readAccessToken).mockResolvedValue(null);
    const result = await updateClientHandler({
      data: { id: 'row-1', patch: { name: 'x' } },
    });
    expect(result.ok).toBe(false);
    if (!result.ok) expect(result.error.code).toBe('UNAUTHENTICATED');
    expect(authServerClient.updateClient).not.toHaveBeenCalled();
  });
});

describe('normalizeCreateInput — input caps & enum validation', () => {
  it('accepts a minimal valid payload', () => {
    expect(normalizeCreateInput({ name: '  My App  ' })).toEqual({
      name: 'My App',
    });
  });

  it('rejects a missing/blank name', () => {
    expect(() => normalizeCreateInput({ name: '   ' })).toThrow(
      /name is required/i
    );
  });

  it('rejects an over-length name', () => {
    expect(() => normalizeCreateInput({ name: 'a'.repeat(256) })).toThrow(
      /at most 255/i
    );
  });

  it('rejects an over-length description', () => {
    expect(() =>
      normalizeCreateInput({ name: 'ok', description: 'd'.repeat(2001) })
    ).toThrow(/at most 2000/i);
  });

  it('rejects too many redirect URIs', () => {
    const redirectUris = Array.from(
      { length: 51 },
      (_, i) => `https://app.example.com/cb${i}`
    );
    expect(() => normalizeCreateInput({ name: 'ok', redirectUris })).toThrow(
      /at most 50 entries/i
    );
  });

  it('rejects an over-length redirect URI', () => {
    expect(() =>
      normalizeCreateInput({
        name: 'ok',
        redirectUris: [`https://x/${'a'.repeat(2001)}`],
      })
    ).toThrow(/at most 2000 characters/i);
  });

  it('rejects too many scopes', () => {
    const scopes = Array.from({ length: 101 }, (_, i) => `scope${i}`);
    expect(() => normalizeCreateInput({ name: 'ok', scopes })).toThrow(
      /at most 100 entries/i
    );
  });

  it('surfaces an unknown grant type instead of silently dropping it', () => {
    expect(() =>
      normalizeCreateInput({
        name: 'ok',
        grantTypes: ['authorization_code', 'password'],
      })
    ).toThrow(/unknown grant type/i);
  });

  it('sends the response types the grants allow: code with authorization_code, none without', () => {
    expect(
      normalizeCreateInput({
        name: 'tv',
        grantTypes: [DEVICE_CODE_GRANT, 'refresh_token'],
      })
    ).toEqual({
      name: 'tv',
      grantTypes: [DEVICE_CODE_GRANT, 'refresh_token'],
      responseTypes: [],
    });
    expect(
      normalizeCreateInput({
        name: 'web',
        grantTypes: ['authorization_code', 'refresh_token'],
      })
    ).toEqual({
      name: 'web',
      grantTypes: ['authorization_code', 'refresh_token'],
      responseTypes: ['code'],
    });
  });

  it('surfaces an unknown token endpoint auth method', () => {
    expect(() =>
      normalizeCreateInput({ name: 'ok', tokenEndpointAuthMethod: 'magic' })
    ).toThrow(/unknown token endpoint auth method/i);
  });
});

describe('normalizeUpdateInput — input caps & enum validation', () => {
  it('passes a short ETag through as ifMatch, and drops anything else', () => {
    expect(
      normalizeUpdateInput({ id: 'row-1', name: 'x', ifMatch: '"v1"' })
    ).toEqual({
      id: 'row-1',
      patch: { name: 'x' },
      ifMatch: '"v1"',
    });
    for (const ifMatch of [42, '', 'x'.repeat(257)]) {
      expect(normalizeUpdateInput({ id: 'row-1', name: 'x', ifMatch })).toEqual(
        {
          id: 'row-1',
          patch: { name: 'x' },
        }
      );
    }
  });

  it('rejects an over-length name', () => {
    expect(() =>
      normalizeUpdateInput({ id: 'row-1', name: 'a'.repeat(256) })
    ).toThrow(/at most 255/i);
  });

  it('clears the description when an empty string is given', () => {
    expect(normalizeUpdateInput({ id: 'row-1', description: '' })).toEqual({
      id: 'row-1',
      patch: { description: null },
    });
  });

  it('sends the response types the new grants allow, so a client can drop authorization_code', () => {
    expect(
      normalizeUpdateInput({ id: 'row-1', grantTypes: [DEVICE_CODE_GRANT] })
    ).toEqual({
      id: 'row-1',
      patch: { grantTypes: [DEVICE_CODE_GRANT], responseTypes: [] },
    });
  });

  it('surfaces an unknown grant type', () => {
    expect(() =>
      normalizeUpdateInput({ id: 'row-1', grantTypes: ['nope'] })
    ).toThrow(/unknown grant type/i);
  });
});
