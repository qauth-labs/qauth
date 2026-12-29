import { beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../auth-server-client', () => ({
  authServerClient: {
    listResourceServers: vi.fn(),
    getResourceServer: vi.fn(),
    createResourceServer: vi.fn(),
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

import { authServerClient, type ResourceServer } from '../auth-server-client';
import { UNAUTHENTICATED } from './clients';
import {
  createResourceServerHandler,
  getResourceServerHandler,
  listResourceServersHandler,
} from './resource-servers.server';
import { readAccessToken } from './session.server';

const SERVER: ResourceServer = {
  id: '0190b9f2-6a1e-7c3d-9a40-2b7d5e1f0b01',
  resource: 'https://mcp.example.com/notes',
  name: 'Notes',
  scopes: [
    { scope: 'notes:read', text: { en: 'Read your notes' }, sensitive: false },
  ],
  status: 'pending',
  createdAt: 1,
  updatedAt: 1,
};

describe('the resource server server functions (#605)', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('read with the portal session token, never cached', async () => {
    vi.mocked(readAccessToken).mockResolvedValue('dev-token');
    vi.mocked(authServerClient.listResourceServers).mockResolvedValue({
      ok: true,
      data: { resourceServers: [SERVER] },
    });
    vi.mocked(authServerClient.getResourceServer).mockResolvedValue({
      ok: true,
      data: SERVER,
    });

    await expect(listResourceServersHandler()).resolves.toEqual({
      ok: true,
      data: { resourceServers: [SERVER] },
    });
    await expect(
      getResourceServerHandler({ data: { id: SERVER.id } })
    ).resolves.toEqual({
      ok: true,
      data: SERVER,
    });
    expect(authServerClient.listResourceServers).toHaveBeenCalledWith(
      'dev-token'
    );
    expect(authServerClient.getResourceServer).toHaveBeenCalledWith(
      'dev-token',
      SERVER.id
    );
    expect(mockSetResponseHeader).toHaveBeenCalledWith(
      'Cache-Control',
      'no-store'
    );
  });

  it('registers with the portal session token', async () => {
    vi.mocked(readAccessToken).mockResolvedValue('dev-token');
    vi.mocked(authServerClient.createResourceServer).mockResolvedValue({
      ok: true,
      data: SERVER,
    });
    const input = {
      resource: SERVER.resource,
      name: 'Notes',
      scopes: [{ scope: 'notes:read', text: { en: 'Read your notes' } }],
    };
    await expect(createResourceServerHandler({ data: input })).resolves.toEqual(
      {
        ok: true,
        data: SERVER,
      }
    );
    expect(authServerClient.createResourceServer).toHaveBeenCalledWith(
      'dev-token',
      input
    );
  });

  it('calls nothing without a session', async () => {
    vi.mocked(readAccessToken).mockResolvedValue(null);
    await expect(listResourceServersHandler()).resolves.toBe(UNAUTHENTICATED);
    await expect(
      getResourceServerHandler({ data: { id: SERVER.id } })
    ).resolves.toBe(UNAUTHENTICATED);
    await expect(
      createResourceServerHandler({
        data: { resource: SERVER.resource, name: 'Notes', scopes: [] },
      })
    ).resolves.toBe(UNAUTHENTICATED);
    expect(authServerClient.listResourceServers).not.toHaveBeenCalled();
    expect(authServerClient.getResourceServer).not.toHaveBeenCalled();
    expect(authServerClient.createResourceServer).not.toHaveBeenCalled();
  });
});
