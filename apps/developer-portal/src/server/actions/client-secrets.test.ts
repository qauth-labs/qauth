import { beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../auth-server-client', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../auth-server-client')>();
  return {
    ...actual,
    authServerClient: {
      listClientSecrets: vi.fn(),
      addClientSecret: vi.fn(),
      retireClientSecret: vi.fn(),
    },
  };
});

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
import {
  normalizeAddClientSecretInput,
  normalizeRetireClientSecretInput,
  SecretInputError,
} from './client-secrets';
import {
  addClientSecretHandler,
  listClientSecretsHandler,
  retireClientSecretHandler,
} from './client-secrets.server';
import { readAccessToken } from './session.server';

const validSession = { accessToken: 'dev-token' };

beforeEach(() => {
  vi.clearAllMocks();
});

describe('client secret handlers (#606)', () => {
  it('lists with the session token and marks the answer non-cacheable', async () => {
    vi.mocked(readAccessToken).mockResolvedValue(validSession.accessToken);
    vi.mocked(authServerClient.listClientSecrets).mockResolvedValue({
      ok: true,
      data: { secrets: [] },
    });
    await listClientSecretsHandler({ data: { clientId: 'row-1' } });
    expect(authServerClient.listClientSecrets).toHaveBeenCalledWith(
      'dev-token',
      'row-1'
    );
    expect(mockSetResponseHeader).toHaveBeenCalledWith(
      'Cache-Control',
      'no-store'
    );
  });

  it('adds with the session token and marks the one-time value non-cacheable', async () => {
    vi.mocked(readAccessToken).mockResolvedValue(validSession.accessToken);
    vi.mocked(authServerClient.addClientSecret).mockResolvedValue({
      ok: true,
      data: {
        id: 's',
        label: 'l',
        createdAt: 1,
        lastUsedAt: null,
        clientSecret: 'v',
      },
    });
    const result = await addClientSecretHandler({
      data: { clientId: 'row-1', input: { label: 'Rotation' } },
    });
    expect(result.ok).toBe(true);
    expect(authServerClient.addClientSecret).toHaveBeenCalledWith(
      'dev-token',
      'row-1',
      {
        label: 'Rotation',
      }
    );
    expect(mockSetResponseHeader).toHaveBeenCalledWith(
      'Cache-Control',
      'no-store'
    );
  });

  it('retires with the session token', async () => {
    vi.mocked(readAccessToken).mockResolvedValue(validSession.accessToken);
    vi.mocked(authServerClient.retireClientSecret).mockResolvedValue({
      ok: true,
      data: null,
    });
    await retireClientSecretHandler({
      data: { clientId: 'row-1', secretId: 's-1' },
    });
    expect(authServerClient.retireClientSecret).toHaveBeenCalledWith(
      'dev-token',
      'row-1',
      's-1'
    );
  });

  it('answers UNAUTHENTICATED with no network call when the session has ended', async () => {
    vi.mocked(readAccessToken).mockResolvedValue(null);
    const results = [
      await listClientSecretsHandler({ data: { clientId: 'row-1' } }),
      await addClientSecretHandler({ data: { clientId: 'row-1', input: {} } }),
      await retireClientSecretHandler({
        data: { clientId: 'row-1', secretId: 's-1' },
      }),
    ];
    for (const result of results) {
      expect(!result.ok && result.error.code).toBe('UNAUTHENTICATED');
    }
    expect(authServerClient.listClientSecrets).not.toHaveBeenCalled();
    expect(authServerClient.addClientSecret).not.toHaveBeenCalled();
    expect(authServerClient.retireClientSecret).not.toHaveBeenCalled();
  });
});

describe('normalizeAddClientSecretInput', () => {
  it('trims the label', () => {
    expect(
      normalizeAddClientSecretInput({ clientId: 'c', label: '  Rotation  ' })
    ).toEqual({
      clientId: 'c',
      input: { label: 'Rotation' },
    });
  });

  it('leaves an absent or blank label to the server', () => {
    expect(normalizeAddClientSecretInput({ clientId: 'c' })).toEqual({
      clientId: 'c',
      input: {},
    });
    expect(
      normalizeAddClientSecretInput({ clientId: 'c', label: '   ' })
    ).toEqual({
      clientId: 'c',
      input: {},
    });
  });

  it('refuses a label longer than 64 characters, or holding a control or an invisible formatting character', () => {
    expect(() =>
      normalizeAddClientSecretInput({ clientId: 'c', label: 'x'.repeat(65) })
    ).toThrow(SecretInputError);
    expect(() =>
      normalizeAddClientSecretInput({ clientId: 'c', label: 'a\u0007b' })
    ).toThrow(SecretInputError);
    expect(() =>
      normalizeAddClientSecretInput({ clientId: 'c', label: 'prod\u202Eved' })
    ).toThrow(SecretInputError);
  });

  it('refuses an input with no client id', () => {
    expect(() => normalizeAddClientSecretInput({ label: 'x' })).toThrow();
  });
});

describe('normalizeRetireClientSecretInput', () => {
  it('takes the client and the secret', () => {
    expect(
      normalizeRetireClientSecretInput({ clientId: 'c', secretId: 's' })
    ).toEqual({
      clientId: 'c',
      secretId: 's',
    });
  });

  it('refuses an input with no secret id', () => {
    expect(() => normalizeRetireClientSecretInput({ clientId: 'c' })).toThrow();
  });
});
