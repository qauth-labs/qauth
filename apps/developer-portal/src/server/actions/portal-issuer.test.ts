import { beforeEach, describe, expect, it, vi } from 'vitest';

const portalAuth = vi.fn();
vi.mock('../portal-auth', () => ({ portalAuth: () => portalAuth() }));

import { portalIssuerHandler } from './portal-issuer.server';

describe('portalIssuerHandler', () => {
  beforeEach(() => portalAuth.mockReset());

  it('answers the issuer of the realm the portal signs developers in to', async () => {
    portalAuth.mockReturnValue({
      settings: { issuer: 'https://auth.example.org/realms/dev' },
    });
    await expect(portalIssuerHandler()).resolves.toEqual({
      issuer: 'https://auth.example.org/realms/dev',
    });
  });

  it('answers none when the portal signs nobody in', async () => {
    portalAuth.mockReturnValue(undefined);
    await expect(portalIssuerHandler()).resolves.toEqual({ issuer: null });
  });
});
