import { beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../config', () => ({
  env: {
    AUTH_SERVER_URL: 'http://localhost:3001',
  },
}));

vi.mock('../auth-server-client', () => ({
  authServerClient: {
    validateCimd: vi.fn(),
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

import { CIMD_URL_MAX_LENGTH, cimdUrlOf } from '../../components/cimd-url';
import { authServerClient } from '../auth-server-client';
import { validateCimdHandler } from './cimd.server';
import { readAccessToken } from './session.server';

const URL_ = 'https://app.example.com/oauth/client.json';

describe('the CIMD validator server function (#604)', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('validates with the portal session token as a Bearer credential, never cached', async () => {
    vi.mocked(readAccessToken).mockResolvedValue('dev-token');
    const answer = { verdict: 'accepted' as const, findings: [] };
    vi.mocked(authServerClient.validateCimd).mockResolvedValue({ ok: true, data: answer });

    const result = await validateCimdHandler({ data: { url: URL_ } });

    expect(result).toEqual({ ok: true, data: answer });
    expect(authServerClient.validateCimd).toHaveBeenCalledWith('dev-token', URL_);
    expect(mockSetResponseHeader).toHaveBeenCalledWith('Cache-Control', 'no-store');
  });

  it('answers UNAUTHENTICATED without a session, and calls nothing', async () => {
    vi.mocked(readAccessToken).mockResolvedValue(null);

    const result = await validateCimdHandler({ data: { url: URL_ } });

    expect(result).toMatchObject({ ok: false, error: { code: 'UNAUTHENTICATED' } });
    expect(authServerClient.validateCimd).not.toHaveBeenCalled();
  });

  it('sends a URL trimmed, and none that is empty, too long or not a string', () => {
    expect(cimdUrlOf(`  ${URL_}  `)).toBe(URL_);
    expect(cimdUrlOf('')).toBeUndefined();
    expect(cimdUrlOf('   ')).toBeUndefined();
    expect(cimdUrlOf('x'.repeat(CIMD_URL_MAX_LENGTH + 1))).toBeUndefined();
    expect(cimdUrlOf(['a'])).toBeUndefined();
  });
});
