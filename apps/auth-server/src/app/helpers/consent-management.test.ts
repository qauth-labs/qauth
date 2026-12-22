import { NotFoundError } from '@qauth-labs/shared-errors';
import type { FastifyInstance, FastifyRequest } from 'fastify';
import { beforeEach, describe, expect, it, vi } from 'vitest';

// The event emitter's module imports `config/env`, which validates required
// env at module load; stub it so the unit run needs no real environment.
vi.mock('../../config/env', () => ({
  env: {
    DATABASE_URL: 'postgresql://test:test@localhost:5432/test',
    EMAIL_FROM_ADDRESS: 'noreply@example.com',
    EMAIL_BASE_URL: 'http://localhost:3000',
    DEFAULT_REALM_NAME: 'master',
  },
}));

vi.mock('./user-events', async (importOriginal) => {
  const actual = await importOriginal<typeof import('./user-events')>();
  const { checkedEmitUserEvent } = await import('../../testing/user-events');
  return { ...actual, emitUserEvent: vi.fn(checkedEmitUserEvent(actual.userEventFor)) };
});

import { listConsentsForUser, revokeConsentForUser } from './consent-management';
import { emitUserEvent } from './user-events';

/**
 * Who may see and revoke a consent, and what a revocation takes with it
 * (#150, #366, #691): the rules every surface shares, whatever token or
 * cookie authenticated its caller.
 */

const emitUserEventMock = vi.mocked(emitUserEvent);

const REALM_ID = 'realm-1';

const CONSENT_ROW = {
  id: '11111111-1111-4111-8111-111111111111',
  clientClientId: 'app-client-id',
  clientName: 'Some App',
  scopes: ['openid', 'profile'],
  grantedAt: 1_700_000_000_000,
  oauthClientId: 'client-row-1',
  realmId: REALM_ID,
};

/** A server whose realm-1 holds one active consent, `user-1`'s. */
function makeFastify() {
  const oauthConsents = {
    listActiveForUserWithClient: vi.fn(async (realmId: string, userId: string) =>
      realmId === REALM_ID && userId === 'user-1' ? [CONSENT_ROW] : []
    ),
    revoke: vi.fn().mockResolvedValue(undefined),
  };
  const authorizationCodes = { invalidateForUserAndClient: vi.fn().mockResolvedValue(0) };
  const refreshTokens = { revokeAllForUserAndClient: vi.fn().mockResolvedValue(2) };
  const transaction = vi.fn(async (run: (tx: unknown) => Promise<unknown>) => run('tx'));
  const fastify = {
    repositories: { oauthConsents, authorizationCodes, refreshTokens },
    db: { transaction },
  } as unknown as FastifyInstance;
  return { fastify, oauthConsents, authorizationCodes, refreshTokens, transaction };
}

const REQUEST = {
  ip: '127.0.0.1',
  headers: { 'user-agent': 'vitest' },
} as unknown as FastifyRequest;

beforeEach(() => {
  emitUserEventMock.mockClear();
});

describe('listConsentsForUser', () => {
  it("lists the user's active consents of the realm", async () => {
    const { fastify } = makeFastify();

    expect(await listConsentsForUser(fastify, REALM_ID, 'user-1')).toEqual([
      {
        id: CONSENT_ROW.id,
        clientId: 'app-client-id',
        clientName: 'Some App',
        scopes: ['openid', 'profile'],
        grantedAt: CONSENT_ROW.grantedAt,
      },
    ]);
    expect(await listConsentsForUser(fastify, REALM_ID, 'user-2')).toEqual([]);
    expect(await listConsentsForUser(fastify, 'realm-2', 'user-1')).toEqual([]);
  });
});

describe('revokeConsentForUser', () => {
  it('revokes the consent and records it, naming the public client_id', async () => {
    const { fastify, oauthConsents } = makeFastify();

    await revokeConsentForUser(fastify, REQUEST, REALM_ID, 'user-1', CONSENT_ROW.id);

    expect(oauthConsents.revoke).toHaveBeenCalledExactlyOnceWith(REALM_ID, CONSENT_ROW.id, 'tx');
    // In the revocation's transaction.
    expect(emitUserEventMock).toHaveBeenCalledExactlyOnceWith(
      expect.anything(),
      'urn:qauth:event:consent.revoked:v1-rc.0',
      { consentId: CONSENT_ROW.id, revokedRefreshCount: 2 },
      { tx: 'tx', realmId: REALM_ID, userId: 'user-1', clientId: 'app-client-id', actor: 'user' }
    );
  });

  it('spends the unredeemed codes, then revokes the refresh tokens, in the same transaction', async () => {
    // A withdrawn grant must stop refreshing too. A code redeemed after the
    // sweep would mint a refresh token the grant no longer covers; one in
    // flight holds its code row locked until its refresh token is committed,
    // so the sweep must come second.
    const { fastify, authorizationCodes, refreshTokens, transaction } = makeFastify();

    await revokeConsentForUser(fastify, REQUEST, REALM_ID, 'user-1', CONSENT_ROW.id);

    expect(transaction).toHaveBeenCalledOnce();
    expect(authorizationCodes.invalidateForUserAndClient).toHaveBeenCalledExactlyOnceWith(
      'user-1',
      CONSENT_ROW.oauthClientId,
      'tx'
    );
    expect(refreshTokens.revokeAllForUserAndClient).toHaveBeenCalledExactlyOnceWith(
      'user-1',
      CONSENT_ROW.oauthClientId,
      'consent_revoked',
      'tx'
    );
    expect(authorizationCodes.invalidateForUserAndClient).toHaveBeenCalledBefore(
      refreshTokens.revokeAllForUserAndClient
    );
  });

  it('still revokes the refresh tokens when another tab already revoked the consent', async () => {
    const { fastify, oauthConsents, refreshTokens } = makeFastify();
    oauthConsents.revoke.mockRejectedValue(new NotFoundError('OAuthConsent', CONSENT_ROW.id));

    await revokeConsentForUser(fastify, REQUEST, REALM_ID, 'user-1', CONSENT_ROW.id);

    expect(refreshTokens.revokeAllForUserAndClient).toHaveBeenCalledOnce();
  });

  it.each([
    ["another user's consent", REALM_ID, 'user-2', CONSENT_ROW.id],
    ['a consent of another realm (#489)', 'realm-2', 'user-1', CONSENT_ROW.id],
    ['an id nobody holds', REALM_ID, 'user-1', '22222222-2222-4222-8222-222222222222'],
  ])('reports %s as not found, and changes nothing', async (_case, realmId, userId, consentId) => {
    const { fastify, oauthConsents, authorizationCodes, refreshTokens } = makeFastify();

    await expect(
      revokeConsentForUser(fastify, REQUEST, realmId, userId, consentId)
    ).rejects.toEqual(new NotFoundError('OAuthConsent', consentId));

    expect(oauthConsents.revoke).not.toHaveBeenCalled();
    expect(authorizationCodes.invalidateForUserAndClient).not.toHaveBeenCalled();
    expect(refreshTokens.revokeAllForUserAndClient).not.toHaveBeenCalled();
    expect(emitUserEventMock).not.toHaveBeenCalled();
  });
});
