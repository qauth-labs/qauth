import { BadRequestError, NotFoundError } from '@qauth-labs/shared-errors';
import { DEFAULT_DISPLAY_NAME_FIELD, type ProfileField } from '@qauth-labs/shared-user-profile';
import type { FastifyInstance, FastifyRequest } from 'fastify';
import { describe, expect, it, vi } from 'vitest';

import {
  CLIENT_ACCESS_REVOKE_REASON,
  type ClientSessionsTarget,
  confirmsClient,
  endClientSession,
  pageClientRefreshFamilies,
  pageClientSessions,
  revokeAllClientAccess,
  revokeClientRefreshFamily,
} from './client-sessions';

/**
 * The service of a client's sessions and refresh families (#625): who may
 * act on which client, what a list shows, and what each revocation does,
 * against repositories that record their calls. The container-backed suite
 * (`client-sessions.integration.test.ts`) runs the same through both APIs.
 */

const REALM = '0190a000-0000-7000-8000-000000000001';
const CLIENT = '0190a000-0000-7000-8000-0000000000c1';
const OWNER = '0190a000-0000-7000-8000-0000000000d1';
const OTHER_DEVELOPER = '0190a000-0000-7000-8000-0000000000d2';
const USER = '0190a000-0000-7000-8000-0000000000e1';
const FAMILY = '0190a000-0000-7000-8000-0000000000f1';
const SESSION = '0190a000-0000-7000-8000-0000000000a1';
const OTHER_CLIENT = '0190a000-0000-7000-8000-0000000000c2';
const T0 = Date.UTC(2026, 11, 1, 12, 0, 0);

const TX = { tx: true };

function harness(
  options: {
    developerId?: string | null;
    clientRealm?: string;
    /** The realm's user profile fields: none, unless a case says otherwise. */
    fields?: readonly ProfileField[];
  } = {}
) {
  const client = {
    id: CLIENT,
    realmId: options.clientRealm ?? REALM,
    clientId: 'reports',
    developerId: options.developerId === undefined ? OWNER : options.developerId,
  };
  const repositories = {
    oauthClients: {
      findById: vi.fn(async (realmId: string, id: string) =>
        realmId === client.realmId && id === client.id ? client : undefined
      ),
      findByIdForAdminUpdate: vi.fn(async (realmId: string, id: string) =>
        realmId === client.realmId && id === client.id ? client : undefined
      ),
    },
    users: {
      findProfileNames: vi.fn(async (_realmId: string, ids: readonly string[]) =>
        ids.includes(USER) ? [{ id: USER, firstName: 'Ada', lastName: 'Lovelace' }] : []
      ),
    },
    // The display name the user gave (#1094), which only a realm with the field reads.
    userAttributes: {
      listOfKey: vi.fn(async (_realmId: string, _ids: readonly string[], key: string) => [
        { userId: USER, key, source: 'self_reported', value: 'Countess Ada' },
      ]),
    },
    // The user shared their profile with the client: their consent holds `profile`.
    oauthConsents: {
      listUsersGranting: vi.fn(
        async (_realmId: string, _clientId: string, ids: readonly string[]) => [...ids]
      ),
    },
    refreshTokens: {
      pageLiveFamiliesOfClient: vi.fn(async () => [
        {
          familyId: FAMILY,
          userId: USER,
          scopes: ['openid', 'profile'],
          createdAt: T0,
          lastUsedAt: null,
          expiresAt: T0 + 86_400_000,
        },
      ]),
      revokeFamilyOfClient: vi.fn(async () => 2),
      revokeClientFamiliesOfSignIn: vi.fn(async () => 1),
      revokeAllForClient: vi.fn(async () => 7),
    },
    sessions: {
      listForClient: vi.fn(async () => [
        {
          session: {
            id: SESSION,
            realmId: REALM,
            userId: USER,
            authTime: T0,
            createdAt: T0,
            expiresAt: T0 + 3_600_000,
            ipAddress: '192.0.2.1',
            userAgent: 'agent',
          },
          clients: [
            {
              sessionId: SESSION,
              oauthClientId: OTHER_CLIENT,
              firstSeenAt: T0,
              clientId: 'mail',
              clientName: 'Mail',
            },
            {
              sessionId: SESSION,
              oauthClientId: CLIENT,
              firstSeenAt: T0 + 5_000,
              clientId: 'reports',
              clientName: 'Reports',
            },
          ],
        },
      ]),
      endClientSession: vi.fn(async () => ({
        session: { id: SESSION, realmId: REALM, userId: USER, authTime: T0 },
        client: { sessionId: SESSION, oauthClientId: CLIENT, firstSeenAt: T0 },
      })),
      endClientSessions: vi.fn(async () => ({ ended: [{}, {}], last: SESSION, selected: 2 })),
    },
    authorizationCodes: { invalidateForClient: vi.fn(async () => 0) },
    events: { emit: vi.fn(async () => 'event-id'), emitInOwnTransaction: vi.fn() },
  };
  const fastify = {
    repositories,
    policyStore: {
      get: async () => ({ policies: { userProfile: { fields: options.fields ?? [] } } }),
    },
    db: { transaction: vi.fn(async (work: (tx: unknown) => Promise<unknown>) => work(TX)) },
  } as unknown as FastifyInstance;
  const request = {
    server: fastify,
    headers: {},
    id: 'trace-1',
    ip: '192.0.2.9',
  } as unknown as FastifyRequest;
  return { fastify, request, repositories };
}

const developer = (developerId = OWNER): ClientSessionsTarget => ({
  realmId: REALM,
  clientId: CLIENT,
  caller: { kind: 'developer', developerId },
});

const admin = (): ClientSessionsTarget => ({
  realmId: REALM,
  clientId: CLIENT,
  caller: { kind: 'admin', actor: { type: 'user', id: OTHER_DEVELOPER } },
  tx: TX as never,
});

const PAGE = { list: 'developer.clients', limit: 20, cursor: undefined };

describe('who may act on a client’s sessions (#625)', () => {
  it('answers 404 for another developer’s client, and reads or revokes nothing of it', async () => {
    const { fastify, request, repositories } = harness();
    const stranger = developer(OTHER_DEVELOPER);

    await expect(pageClientRefreshFamilies(fastify, stranger, PAGE)).rejects.toBeInstanceOf(
      NotFoundError
    );
    await expect(pageClientSessions(fastify, stranger, PAGE)).rejects.toBeInstanceOf(NotFoundError);
    await expect(
      revokeClientRefreshFamily(fastify, request, stranger, FAMILY)
    ).rejects.toBeInstanceOf(NotFoundError);
    await expect(endClientSession(fastify, request, stranger, SESSION)).rejects.toBeInstanceOf(
      NotFoundError
    );
    await expect(
      revokeAllClientAccess(fastify, request, stranger, 'reports')
    ).rejects.toBeInstanceOf(NotFoundError);
    expect(repositories.refreshTokens.pageLiveFamiliesOfClient).not.toHaveBeenCalled();
    expect(repositories.sessions.listForClient).not.toHaveBeenCalled();
    expect(repositories.refreshTokens.revokeFamilyOfClient).not.toHaveBeenCalled();
    expect(repositories.sessions.endClientSession).not.toHaveBeenCalled();
    expect(repositories.refreshTokens.revokeAllForClient).not.toHaveBeenCalled();
    expect(repositories.events.emit).not.toHaveBeenCalled();
  });

  it('answers 404 for a client no developer owns, to a developer', async () => {
    const { fastify } = harness({ developerId: null });

    await expect(pageClientSessions(fastify, developer(), PAGE)).rejects.toBeInstanceOf(
      NotFoundError
    );
  });

  it('looks the client up in the target’s realm only: one of another realm is 404, to an admin too', async () => {
    const { fastify, repositories } = harness({
      clientRealm: '0190a000-0000-7000-8000-000000000002',
    });

    await expect(pageClientSessions(fastify, admin(), PAGE)).rejects.toBeInstanceOf(NotFoundError);
    expect(repositories.oauthClients.findById).toHaveBeenCalledWith(REALM, CLIENT, TX);
  });

  it('lets an admin act on a client of the realm whoever owns it', async () => {
    const { fastify } = harness({ developerId: OTHER_DEVELOPER });

    await expect(pageClientSessions(fastify, admin(), PAGE)).resolves.toMatchObject({
      items: [{ sessionId: SESSION }],
    });
  });
});

describe('what the lists show', () => {
  it('shows a family by its id, its user by id and display name, and never a token or a hash', async () => {
    const { fastify, repositories } = harness();

    const page = await pageClientRefreshFamilies(fastify, developer(), PAGE);

    expect(page).toEqual({
      items: [
        {
          familyId: FAMILY,
          user: { id: USER, displayName: 'Ada Lovelace' },
          scopes: ['openid', 'profile'],
          createdAt: '2026-12-01T12:00:00.000Z',
          lastUsedAt: null,
          expiresAt: '2026-12-02T12:00:00.000Z',
        },
      ],
      nextCursor: null,
    });
    expect(repositories.refreshTokens.pageLiveFamiliesOfClient).toHaveBeenCalledWith(
      REALM,
      CLIENT,
      { limit: 21 },
      undefined
    );
    expect(JSON.stringify(page)).not.toMatch(/hash|token"/i);
  });

  it('shows a session with this client’s first use only: never its address, agent or other clients', async () => {
    const { fastify } = harness();

    const page = await pageClientSessions(fastify, developer(), PAGE);

    expect(page.items).toEqual([
      {
        sessionId: SESSION,
        user: { id: USER, displayName: 'Ada Lovelace' },
        signedInAt: '2026-12-01T12:00:00.000Z',
        firstSeenAt: '2026-12-01T12:00:05.000Z',
        expiresAt: '2026-12-01T13:00:00.000Z',
      },
    ]);
    const shown = JSON.stringify(page);
    expect(shown).not.toContain('192.0.2.1');
    expect(shown).not.toContain('agent');
    expect(shown).not.toContain('mail');
    expect(shown).not.toContain(OTHER_CLIENT);
  });

  it('shows a developer the name only of a user who shared their profile with the client', async () => {
    const { fastify, repositories } = harness();
    repositories.oauthConsents.listUsersGranting.mockResolvedValue([]);

    const families = await pageClientRefreshFamilies(fastify, developer(), PAGE);
    const sessions = await pageClientSessions(fastify, developer(), PAGE);

    expect(families.items[0].user).toEqual({ id: USER, displayName: null });
    expect(sessions.items[0].user).toEqual({ id: USER, displayName: null });
    expect(repositories.oauthConsents.listUsersGranting).toHaveBeenCalledWith(
      REALM,
      CLIENT,
      [USER],
      'profile',
      undefined
    );
    // The names of the others are never read.
    expect(repositories.users.findProfileNames).not.toHaveBeenCalled();
  });

  it('shows an admin every user’s name, whatever they shared with the client', async () => {
    const { fastify, repositories } = harness();
    repositories.oauthConsents.listUsersGranting.mockResolvedValue([]);

    const page = await pageClientRefreshFamilies(fastify, admin(), PAGE);

    expect(page.items[0].user).toEqual({ id: USER, displayName: 'Ada Lovelace' });
    expect(repositories.oauthConsents.listUsersGranting).not.toHaveBeenCalled();
  });

  it('shows the name the person gave, as their name claim says it (#1094)', async () => {
    const { fastify, repositories } = harness({ fields: [DEFAULT_DISPLAY_NAME_FIELD] });

    const page = await pageClientSessions(fastify, developer(), PAGE);

    expect(page.items[0].user).toEqual({ id: USER, displayName: 'Countess Ada' });
    expect(repositories.userAttributes.listOfKey).toHaveBeenCalledWith(
      REALM,
      [USER],
      'name',
      undefined
    );
  });

  it('shows no display name for an account without one', async () => {
    const { fastify, repositories } = harness();
    repositories.users.findProfileNames.mockResolvedValueOnce([
      { id: USER, firstName: null, lastName: null } as never,
    ]);

    const page = await pageClientRefreshFamilies(fastify, developer(), PAGE);

    expect(page.items[0].user).toEqual({ id: USER, displayName: null });
  });

  it('binds a list’s cursor to its list: a sessions cursor does not page the families', async () => {
    const { fastify, repositories } = harness();
    const [row] = await repositories.sessions.listForClient();
    repositories.sessions.listForClient.mockResolvedValueOnce([
      row,
      { ...row, session: { ...row.session, id: FAMILY } },
    ]);

    const page = await pageClientSessions(fastify, developer(), { ...PAGE, limit: 1 });

    expect(page.items).toHaveLength(1);
    expect(page.nextCursor).not.toBeNull();
    await expect(
      pageClientRefreshFamilies(fastify, developer(), {
        ...PAGE,
        cursor: page.nextCursor ?? undefined,
      })
    ).rejects.toMatchObject({ statusCode: 400 });
  });
});

describe('what a revocation does', () => {
  it('revokes one family of the client in its own transaction, and records it', async () => {
    const { fastify, request, repositories } = harness();

    await revokeClientRefreshFamily(fastify, request, developer(), FAMILY);

    expect(repositories.refreshTokens.revokeFamilyOfClient).toHaveBeenCalledWith(
      REALM,
      CLIENT,
      FAMILY,
      CLIENT_ACCESS_REVOKE_REASON,
      TX
    );
    expect(repositories.events.emit).toHaveBeenCalledWith(
      TX,
      expect.objectContaining({
        type: 'urn:qauth:event:client.access_revoked:v1-rc.0',
        realm: REALM,
        subject: { type: 'client', id: 'reports' },
        actor: { type: 'user', id: OWNER },
        data: {
          target: 'refresh_family',
          refreshFamilyId: FAMILY,
          revokedRefreshCount: 2,
          endedSessionCount: 0,
        },
      })
    );
  });

  it('answers 404 for a family the client holds no live token of, and records nothing', async () => {
    const { fastify, request, repositories } = harness();
    repositories.refreshTokens.revokeFamilyOfClient.mockResolvedValueOnce(0);

    await expect(
      revokeClientRefreshFamily(fastify, request, developer(), FAMILY)
    ).rejects.toBeInstanceOf(NotFoundError);
    expect(repositories.events.emit).not.toHaveBeenCalled();
  });

  it("ends the client's part of one session and revokes the families its sign-in opened for the client", async () => {
    const { fastify, request, repositories } = harness();

    await endClientSession(fastify, request, admin(), SESSION);

    expect(repositories.sessions.endClientSession).toHaveBeenCalledWith(
      REALM,
      SESSION,
      CLIENT,
      'admin',
      TX
    );
    expect(repositories.refreshTokens.revokeClientFamiliesOfSignIn).toHaveBeenCalledWith(
      USER,
      CLIENT,
      { sessionId: SESSION, authTime: T0 },
      CLIENT_ACCESS_REVOKE_REASON,
      TX
    );
    // The admin's own transaction: none opened here.
    expect(fastify.db.transaction).not.toHaveBeenCalled();
    expect(repositories.events.emit).toHaveBeenCalledWith(
      TX,
      expect.objectContaining({
        actor: { type: 'user', id: OTHER_DEVELOPER },
        data: { target: 'session', sid: SESSION, revokedRefreshCount: 1, endedSessionCount: 1 },
      })
    );
  });

  it('names a developer’s end of a session client_owner, and answers 404 for one not live for the client', async () => {
    const { fastify, request, repositories } = harness();
    repositories.sessions.endClientSession.mockResolvedValueOnce(undefined as never);

    await expect(endClientSession(fastify, request, developer(), SESSION)).rejects.toBeInstanceOf(
      NotFoundError
    );
    expect(repositories.sessions.endClientSession).toHaveBeenCalledWith(
      REALM,
      SESSION,
      CLIENT,
      'client_owner',
      TX
    );
    expect(repositories.refreshTokens.revokeClientFamiliesOfSignIn).not.toHaveBeenCalled();
  });

  it('refuses a developer’s revocation of all unless the confirmation is the client_id, and revokes nothing', async () => {
    const { fastify, request, repositories } = harness();

    for (const typed of [undefined, 'Reports', 'reports ', 'REPORTS']) {
      await expect(
        revokeAllClientAccess(fastify, request, developer(), typed)
      ).rejects.toBeInstanceOf(BadRequestError);
    }
    expect(repositories.authorizationCodes.invalidateForClient).not.toHaveBeenCalled();
    expect(repositories.refreshTokens.revokeAllForClient).not.toHaveBeenCalled();
    expect(repositories.sessions.endClientSessions).not.toHaveBeenCalled();
  });

  it('revokes all: codes first, then every family, then the client’s part of every session, batch by batch', async () => {
    const { fastify, request, repositories } = harness();
    repositories.sessions.endClientSessions
      .mockResolvedValueOnce({
        ended: Array.from({ length: 500 }, () => ({})),
        last: SESSION,
        selected: 500,
      } as never)
      .mockResolvedValueOnce({ ended: [{}], last: FAMILY, selected: 1 } as never);

    const revoked = await revokeAllClientAccess(fastify, request, developer(), 'reports');

    expect(revoked).toEqual({ revokedRefreshTokens: 7, endedSessions: 501 });
    expect(repositories.authorizationCodes.invalidateForClient).toHaveBeenCalledWith(CLIENT, TX);
    expect(repositories.refreshTokens.revokeAllForClient).toHaveBeenCalledWith(
      CLIENT,
      CLIENT_ACCESS_REVOKE_REASON,
      TX
    );
    expect(repositories.sessions.endClientSessions.mock.calls).toEqual([
      [REALM, CLIENT, 'client_owner', { after: null, limit: 500 }, TX],
      [REALM, CLIENT, 'client_owner', { after: SESSION, limit: 500 }, TX],
    ]);
    // The client's row first, then its codes, the session batches, and the
    // client's token lock last, so no batch waits for a code whose
    // redemption waits for that lock.
    const order = [
      repositories.oauthClients.findByIdForAdminUpdate.mock.invocationCallOrder[0],
      repositories.authorizationCodes.invalidateForClient.mock.invocationCallOrder[0],
      repositories.sessions.endClientSessions.mock.invocationCallOrder[0],
      repositories.sessions.endClientSessions.mock.invocationCallOrder[1],
      repositories.refreshTokens.revokeAllForClient.mock.invocationCallOrder[0],
    ];
    expect([...order].sort((a, b) => a - b)).toEqual(order);
    expect(repositories.oauthClients.findByIdForAdminUpdate).toHaveBeenCalledWith(
      REALM,
      CLIENT,
      TX
    );
    expect(repositories.events.emit).toHaveBeenCalledWith(
      TX,
      expect.objectContaining({
        data: { target: 'all', revokedRefreshCount: 7, endedSessionCount: 501 },
      })
    );
  });

  it('takes no confirmation from an admin, whose call is approved instead', async () => {
    const { fastify, request } = harness();

    await expect(revokeAllClientAccess(fastify, request, admin())).resolves.toEqual({
      revokedRefreshTokens: 7,
      endedSessions: 2,
    });
  });

  it('confirms by the exact client_id only', () => {
    expect(confirmsClient({ clientId: 'reports' }, 'reports')).toBe(true);
    expect(confirmsClient({ clientId: 'reports' }, 'reports\n')).toBe(false);
    expect(confirmsClient({ clientId: 'reports' }, '')).toBe(false);
  });
});
