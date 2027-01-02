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
  return {
    ...actual,
    emitUserEvent: vi.fn(checkedEmitUserEvent(actual.userEventFor)),
  };
});

import {
  type ConsentRevocationCaller,
  revokeConsentForUser,
} from './consent-management';
import { emitUserEvent } from './user-events';

/**
 * Who may revoke a consent, and what a revocation takes with it
 * (#150, #366, #691): the rules every surface shares, whatever token
 * authenticated its caller.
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
    // The one consent asked for, never the user's whole list.
    findActiveSummaryForUser: vi.fn(
      async (realmId: string, userId: string, id: string) =>
        realmId === REALM_ID && userId === 'user-1' && id === CONSENT_ROW.id
          ? CONSENT_ROW
          : undefined
    ),
    revoke: vi.fn().mockResolvedValue(undefined),
  };
  const authorizationCodes = {
    invalidateForUserAndClient: vi.fn().mockResolvedValue(0),
  };
  const refreshTokens = {
    revokeAllForUserAndClient: vi
      .fn()
      .mockResolvedValue({ revokedCount: 2, treeIds: [] }),
  };
  const agentTokenLedger = {
    listRevoked: vi.fn().mockResolvedValue([]),
    listUnannounced: vi.fn().mockResolvedValue([]),
    endTree: vi.fn().mockResolvedValue(3),
  };
  const transaction = vi.fn(async (run: (tx: unknown) => Promise<unknown>) =>
    run('tx')
  );
  const fastify = {
    repositories: {
      oauthConsents,
      authorizationCodes,
      refreshTokens,
      agentTokenLedger,
    },
    db: { transaction },
    log: { error: vi.fn() },
  } as unknown as FastifyInstance;
  return {
    fastify,
    oauthConsents,
    authorizationCodes,
    refreshTokens,
    agentTokenLedger,
    transaction,
  };
}

const REQUEST = {
  ip: '127.0.0.1',
  headers: { 'user-agent': 'vitest' },
} as unknown as FastifyRequest;

beforeEach(() => {
  emitUserEventMock.mockClear();
});

describe('revokeConsentForUser', () => {
  it('revokes the consent and records it, naming the public client_id', async () => {
    const { fastify, oauthConsents } = makeFastify();

    await revokeConsentForUser(
      fastify,
      REQUEST,
      REALM_ID,
      'user-1',
      CONSENT_ROW.id
    );

    expect(oauthConsents.revoke).toHaveBeenCalledExactlyOnceWith(
      REALM_ID,
      CONSENT_ROW.id,
      'tx'
    );
    // In the revocation's transaction.
    expect(emitUserEventMock).toHaveBeenCalledExactlyOnceWith(
      expect.anything(),
      'urn:qauth:event:consent.revoked:v1-rc.0',
      { consentId: CONSENT_ROW.id, revokedRefreshCount: 2 },
      {
        tx: 'tx',
        realmId: REALM_ID,
        userId: 'user-1',
        clientId: 'app-client-id',
        actor: 'user',
      }
    );
  });

  it('spends the unredeemed codes, then revokes the refresh tokens, in the same transaction', async () => {
    // A withdrawn grant must stop refreshing too. A code redeemed after the
    // sweep would mint a refresh token the grant no longer covers; one in
    // flight holds its code row locked until its refresh token is committed,
    // so the sweep must come second.
    const { fastify, authorizationCodes, refreshTokens, transaction } =
      makeFastify();

    await revokeConsentForUser(
      fastify,
      REQUEST,
      REALM_ID,
      'user-1',
      CONSENT_ROW.id
    );

    expect(transaction).toHaveBeenCalledOnce();
    expect(
      authorizationCodes.invalidateForUserAndClient
    ).toHaveBeenCalledExactlyOnceWith(
      'user-1',
      CONSENT_ROW.oauthClientId,
      'tx'
    );
    expect(
      refreshTokens.revokeAllForUserAndClient
    ).toHaveBeenCalledExactlyOnceWith(
      'user-1',
      CONSENT_ROW.oauthClientId,
      'consent_revoked',
      'tx'
    );
    expect(
      authorizationCodes.invalidateForUserAndClient
    ).toHaveBeenCalledBefore(refreshTokens.revokeAllForUserAndClient);
  });

  it('still revokes the refresh tokens when another tab already revoked the consent', async () => {
    const { fastify, oauthConsents, refreshTokens } = makeFastify();
    oauthConsents.revoke.mockRejectedValue(
      new NotFoundError('OAuthConsent', CONSENT_ROW.id)
    );

    await revokeConsentForUser(
      fastify,
      REQUEST,
      REALM_ID,
      'user-1',
      CONSENT_ROW.id
    );

    expect(refreshTokens.revokeAllForUserAndClient).toHaveBeenCalledOnce();
  });

  describe('of an agent, whose Authority Trees end with its refresh tokens (#1711)', () => {
    /** Withdraw a consent that two trees grew from. */
    function withdraw(options?: ConsentRevocationCaller) {
      const stub = makeFastify();
      stub.refreshTokens.revokeAllForUserAndClient.mockResolvedValue({
        revokedCount: 2,
        treeIds: ['tree-1', 'tree-2'],
      });
      return {
        ...stub,
        withdrawn: () =>
          revokeConsentForUser(
            stub.fastify,
            REQUEST,
            REALM_ID,
            'user-1',
            CONSENT_ROW.id,
            options
          ),
      };
    }

    it('puts each tree on the denylist, once the consent has gone', async () => {
      const { withdrawn, transaction, agentTokenLedger } = withdraw();
      let committed = false;
      transaction.mockImplementation(async (run) => {
        const result = await run('tx');
        committed = true;
        return result;
      });
      agentTokenLedger.listRevoked.mockImplementation(async () => {
        expect(committed).toBe(true);
        return [];
      });

      await withdrawn();

      expect(transaction).toHaveBeenCalledWith(expect.anything(), {
        isolationLevel: 'read committed',
      });
      expect(
        agentTokenLedger.listRevoked.mock.calls.map(([page]) => page.tree)
      ).toEqual([
        { realmId: REALM_ID, treeId: 'tree-1' },
        { realmId: REALM_ID, treeId: 'tree-2' },
      ]);
    });

    it('leaves the end of a tree to the database where the person withdraws, and tells of each once all are on the denylist', async () => {
      const { withdrawn, agentTokenLedger } = withdraw();
      await withdrawn();
      expect(agentTokenLedger.endTree).not.toHaveBeenCalled();
      const { listRevoked, listUnannounced } = agentTokenLedger;
      expect(listUnannounced).toHaveBeenCalledTimes(2);
      expect(Math.max(...listRevoked.mock.invocationCallOrder)).toBeLessThan(
        Math.min(...listUnannounced.mock.invocationCallOrder)
      );
    });

    it.each<[string, string, string, ConsentRevocationCaller]>([
      [
        'an agent with a token the person delegated',
        'client:an-agent',
        'tx',
        { act: { sub: 'an-agent' } },
      ],
      [
        'an admin',
        'admin:admin-1',
        'admin-tx',
        {
          tx: 'admin-tx' as unknown as ConsentRevocationCaller['tx'],
          actor: { type: 'user', id: 'admin-1' },
        },
      ],
      [
        'an admin with an act-chain token',
        'admin:admin-1',
        'tx',
        {
          act: {
            sub: 'admin-1',
            iss: 'https://auth.example.com',
            client_id: 'admin-console',
          },
        },
      ],
    ])(
      'ends each tree in the name of %s, in the transaction that withdraws the consent (#1736)',
      async (_, endedBy, tx, options) => {
        const { withdrawn, agentTokenLedger, refreshTokens } =
          withdraw(options);

        await withdrawn();

        expect(agentTokenLedger.endTree.mock.calls).toEqual(
          ['tree-1', 'tree-2'].map((treeId) => [
            {
              realmId: REALM_ID,
              treeId,
              endedBy,
              reason: 'consent_revoked',
            },
            tx,
          ])
        );
        expect(refreshTokens.revokeAllForUserAndClient).toHaveBeenCalledBefore(
          agentTokenLedger.endTree
        );
      }
    );

    it('asks to try again when the denylist cannot be written', async () => {
      const { withdrawn, agentTokenLedger, oauthConsents } = withdraw();
      agentTokenLedger.listRevoked.mockRejectedValue(new Error('unreachable'));

      await expect(withdrawn()).rejects.toMatchObject({
        statusCode: 503,
        retryAfterSeconds: 5,
      });

      expect(oauthConsents.revoke).toHaveBeenCalledOnce();
    });

    it.each<[string, ConsentRevocationCaller]>([
      [
        'in the admin API’s transaction, which has not committed yet',
        { tx: 'admin-tx' as unknown as ConsentRevocationCaller['tx'] },
      ],
      [
        'with an act-chain token, whose audit row reads the answer',
        {
          act: {
            sub: 'admin-1',
            iss: 'https://auth.example.com',
            client_id: 'admin-console',
          },
        },
      ],
    ])(
      'leaves the denylist to the repair job for an admin %s',
      async (_, options) => {
        const { withdrawn, agentTokenLedger } = withdraw(options);
        agentTokenLedger.listRevoked.mockRejectedValue(
          new Error('unreachable')
        );

        await expect(withdrawn()).resolves.toBe(CONSENT_ROW);

        expect(agentTokenLedger.listRevoked).not.toHaveBeenCalled();
      }
    );
  });

  it.each([
    ["another user's consent", REALM_ID, 'user-2', CONSENT_ROW.id],
    ['a consent of another realm (#489)', 'realm-2', 'user-1', CONSENT_ROW.id],
    [
      'an id nobody holds',
      REALM_ID,
      'user-1',
      '22222222-2222-4222-8222-222222222222',
    ],
  ])(
    'reports %s as not found, and changes nothing',
    async (_case, realmId, userId, consentId) => {
      const { fastify, oauthConsents, authorizationCodes, refreshTokens } =
        makeFastify();

      await expect(
        revokeConsentForUser(fastify, REQUEST, realmId, userId, consentId)
      ).rejects.toEqual(new NotFoundError('OAuthConsent', consentId));

      expect(oauthConsents.revoke).not.toHaveBeenCalled();
      expect(
        authorizationCodes.invalidateForUserAndClient
      ).not.toHaveBeenCalled();
      expect(refreshTokens.revokeAllForUserAndClient).not.toHaveBeenCalled();
      expect(emitUserEventMock).not.toHaveBeenCalled();
    }
  );
});
