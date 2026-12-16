import { beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../config', () => ({
  env: {
    AUTH_SERVER_URL: 'http://localhost:3001',
  },
}));

vi.mock('../auth-server-client', () => ({
  authServerClient: {
    userinfo: vi.fn(),
  },
}));

// #710: the token comes from the server-side session store, which these
// tests stand in for.
vi.mock('./session.server', () => ({
  readAccessToken: vi.fn(),
}));

import { authServerClient } from '../auth-server-client';
import { currentUserHandler } from './current-user.server';
import { readAccessToken } from './session.server';

describe('currentUserHandler', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it("returns the developer's userinfo for the session's access token", async () => {
    vi.mocked(readAccessToken).mockResolvedValue('at');
    vi.mocked(authServerClient.userinfo).mockResolvedValue({
      ok: true,
      data: { sub: 'user-id', email: 'test@example.com', email_verified: true },
    });

    const result = await currentUserHandler();
    expect(result).toEqual({
      user: { sub: 'user-id', email: 'test@example.com', email_verified: true },
    });
    expect(authServerClient.userinfo).toHaveBeenCalledWith('at');
  });

  it('returns null without hitting userinfo when the request has no live session', async () => {
    vi.mocked(readAccessToken).mockResolvedValue(null);

    const result = await currentUserHandler();
    expect(result).toBeNull();
    expect(authServerClient.userinfo).not.toHaveBeenCalled();
  });

  it('returns null when userinfo refuses the token', async () => {
    vi.mocked(readAccessToken).mockResolvedValue('at');
    vi.mocked(authServerClient.userinfo).mockResolvedValue({
      ok: false,
      error: { code: 'UNAUTHENTICATED', message: 'invalid_token', status: 401 },
    });

    const result = await currentUserHandler();
    expect(result).toBeNull();
    expect(authServerClient.userinfo).toHaveBeenCalledOnce();
  });
});
