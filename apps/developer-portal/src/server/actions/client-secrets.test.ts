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
      listClientSecrets: vi.fn(),
      addClientSecret: vi.fn(),
      retireClientSecret: vi.fn(),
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
  normalizeAddClientSecretInput,
  normalizeRetireClientSecretInput,
  SecretInputError,
} from './client-secrets';
import {
  addClientSecretHandler,
  listClientSecretsHandler,
  retireClientSecretHandler,
} from './client-secrets.server';

const validSession = {
  accessToken: 'dev-token',
  refreshToken: 'rt',
  expiresAt: Date.now() + 60_000,
};
const expiredSession = { accessToken: 'old', refreshToken: 'rt', expiresAt: Date.now() - 1000 };

beforeEach(() => {
  vi.clearAllMocks();
  mockGetRequestHeader.mockReturnValue('cookie-header');
});

describe('client secret handlers (#606)', () => {
  it('lists with the session token and marks the answer non-cacheable', async () => {
    vi.mocked(readSessionCookie).mockReturnValue(validSession);
    vi.mocked(authServerClient.listClientSecrets).mockResolvedValue({
      ok: true,
      data: { secrets: [] },
    });
    await listClientSecretsHandler({ data: { clientId: 'row-1' } });
    expect(authServerClient.listClientSecrets).toHaveBeenCalledWith('dev-token', 'row-1');
    expect(mockSetResponseHeader).toHaveBeenCalledWith('Cache-Control', 'no-store');
  });

  it('adds with the session token and marks the one-time value non-cacheable', async () => {
    vi.mocked(readSessionCookie).mockReturnValue(validSession);
    vi.mocked(authServerClient.addClientSecret).mockResolvedValue({
      ok: true,
      data: { id: 's', label: 'l', createdAt: 1, lastUsedAt: null, clientSecret: 'v' },
    });
    const result = await addClientSecretHandler({
      data: { clientId: 'row-1', input: { label: 'Rotation' } },
    });
    expect(result.ok).toBe(true);
    expect(authServerClient.addClientSecret).toHaveBeenCalledWith('dev-token', 'row-1', {
      label: 'Rotation',
    });
    expect(mockSetResponseHeader).toHaveBeenCalledWith('Cache-Control', 'no-store');
  });

  it('retires with the session token', async () => {
    vi.mocked(readSessionCookie).mockReturnValue(validSession);
    vi.mocked(authServerClient.retireClientSecret).mockResolvedValue({ ok: true, data: null });
    await retireClientSecretHandler({ data: { clientId: 'row-1', secretId: 's-1' } });
    expect(authServerClient.retireClientSecret).toHaveBeenCalledWith('dev-token', 'row-1', 's-1');
  });

  it('answers UNAUTHENTICATED with no network call when the session has expired', async () => {
    vi.mocked(readSessionCookie).mockReturnValue(expiredSession);
    const results = [
      await listClientSecretsHandler({ data: { clientId: 'row-1' } }),
      await addClientSecretHandler({ data: { clientId: 'row-1', input: {} } }),
      await retireClientSecretHandler({ data: { clientId: 'row-1', secretId: 's-1' } }),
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
    expect(normalizeAddClientSecretInput({ clientId: 'c', label: '  Rotation  ' })).toEqual({
      clientId: 'c',
      input: { label: 'Rotation' },
    });
  });

  it('leaves an absent or blank label to the server', () => {
    expect(normalizeAddClientSecretInput({ clientId: 'c' })).toEqual({ clientId: 'c', input: {} });
    expect(normalizeAddClientSecretInput({ clientId: 'c', label: '   ' })).toEqual({
      clientId: 'c',
      input: {},
    });
  });

  it('refuses a label longer than 64 characters, or holding a control or an invisible formatting character', () => {
    expect(() => normalizeAddClientSecretInput({ clientId: 'c', label: 'x'.repeat(65) })).toThrow(
      SecretInputError
    );
    expect(() => normalizeAddClientSecretInput({ clientId: 'c', label: 'a\u0007b' })).toThrow(
      SecretInputError
    );
    expect(() => normalizeAddClientSecretInput({ clientId: 'c', label: 'prod\u202Eved' })).toThrow(
      SecretInputError
    );
  });

  it('refuses an input with no client id', () => {
    expect(() => normalizeAddClientSecretInput({ label: 'x' })).toThrow();
  });
});

describe('normalizeRetireClientSecretInput', () => {
  it('takes the client and the secret', () => {
    expect(normalizeRetireClientSecretInput({ clientId: 'c', secretId: 's' })).toEqual({
      clientId: 'c',
      secretId: 's',
    });
  });

  it('refuses an input with no secret id', () => {
    expect(() => normalizeRetireClientSecretInput({ clientId: 'c' })).toThrow();
  });
});
