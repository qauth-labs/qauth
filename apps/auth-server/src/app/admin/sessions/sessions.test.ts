import { getEventType } from '@qauth-labs/shared-events';
import { describe, expect, it, vi } from 'vitest';

vi.mock('../../../config/env', () => ({
  env: {
    DYNAMIC_CLIENT_BADGE_DAYS: 30,
    SESSION_COOKIE_TTL: 86_400,
    NODE_ENV: 'test',
  },
}));

import {
  OPERATION_REGISTRY,
  type RenderInput,
} from '../../helpers/admin-operations';
import { RESERVED_OPERATIONS } from '../../helpers/admin-operations-reserved';
import type { RealmSignOut } from '../../helpers/realm-sign-out';
import type { DataServer, DataTransaction } from '../users/account-data';
import { REALM_SESSION_OPERATION_DEFINITIONS } from './operations';
import {
  adminRealmSessionListSchema,
  adminRealmSessionRevocationOf,
  adminRealmSessionRevocationSchema,
  pageRealmSessions,
} from './sessions';
import { startRealmSignOut } from './sign-out';

/**
 * A realm's sessions in the admin API (#1510): what each operation is, what a
 * page shows, what an approver is shown, and what a sign-out does in the
 * admin call's transaction. The routes run against real containers in
 * `admin-realm-sessions.integration.test.ts`.
 */

const REALM = '0190f0a0-0000-7000-8000-0000000000aa';
const USER = '0190f0a0-0000-7000-8000-000000000001';
const SID = '0190f0a0-0000-7000-8000-0000000000c1';
const CLIENT_ROW = '0190f0a0-0000-7000-8000-0000000000d1';
const RUN = '0190f0a0-0000-7000-8000-0000000000bb';
const NOW = Date.UTC(2026, 11, 1);
const TX = { the: 'admin transaction' } as unknown as DataTransaction;
const SETTINGS = {
  defaultMaxLifespanSeconds: 86_400,
  lastSeenIntervalSeconds: 60,
};

const row = (overrides: Record<string, unknown> = {}) => ({
  id: SID,
  realmId: REALM,
  userId: USER,
  kind: 'browser',
  authTime: NOW - 5000,
  createdAt: NOW - 4000,
  lastSeenAt: NOW - 1000,
  expiresAt: NOW + 86_400_000,
  ipAddress: '192.0.2.1',
  userAgent: 'Secret Browser',
  revokedAt: null,
  revokedReason: null,
  ...overrides,
});

const CLIENT = {
  id: CLIENT_ROW,
  clientId: 'shop',
  name: 'Shop',
  metadata: null,
  dynamicRegisteredAt: null,
  provisionedByOperator: false,
  verifiedDomain: null,
};

function dataServer(sessions: Record<string, unknown>) {
  const names = vi.fn(async () => [
    { id: USER, firstName: 'Ada', lastName: 'Lovelace' },
  ]);
  return {
    names,
    server: {
      repositories: {
        sessions,
        users: { findProfileNames: names },
        oauthClients: {
          findByClientId: async (_realm: string, clientId: string) =>
            clientId === 'shop' ? CLIENT : undefined,
          findByIds: async () => [CLIENT],
          findById: async () => CLIENT,
        },
      },
    } as unknown as DataServer,
  };
}

describe('the operations on a realm’s sessions (#1510)', () => {
  it('makes the list and the progress reads, and the sign-out a bulk revocation', () => {
    expect(
      REALM_SESSION_OPERATION_DEFINITIONS.map((operation) => [
        operation.id,
        operation.class,
        operation.effects,
        operation.permissions,
      ])
    ).toEqual([
      ['realms.sessions.list', 'read', [], ['realms.sessions.read']],
      [
        'realms.sessions.revokeAll',
        'security',
        ['bulk-revocation'],
        ['realms.sessions.security'],
      ],
      ['realms.sessionRevocations.get', 'read', [], ['realms.sessions.read']],
    ]);
    const reserved = RESERVED_OPERATIONS.find(
      (entry) => entry.id === 'realms.sessions.revokeAll'
    );
    expect(reserved).toMatchObject({ effects: ['bulk-revocation'] });
    expect(
      OPERATION_REGISTRY.get('realms.sessions.revokeAll')?.classify
    ).toBeUndefined();
  });

  it('shows an approver the bound of the sign-out and what ends', () => {
    const render = (body: unknown) =>
      OPERATION_REGISTRY.get('realms.sessions.revokeAll')?.render?.({
        body,
      } as RenderInput);
    for (const body of [undefined, null, {}]) {
      const all = render(body);
      expect(all?.fields?.[0]).toEqual({
        label: 'sessions',
        value: 'all of them',
      });
      expect(all?.fields?.[1]?.value).toContain(
        'Every session of the realm ends'
      );
    }
    const since = render({ activeSince: '2026-11-30T09:00:00Z' });
    expect(since?.fields?.[0]).toEqual({
      label: 'sessions',
      value: 'used since 2026-11-30T09:00:00Z',
    });
    expect(since?.fields?.[1]?.value).toContain('used since that time ends');
  });

  it('has a reason of its own in user.session_revoked', () => {
    const type = getEventType('urn:qauth:event:user.session_revoked:v1-rc.0');
    expect(
      type?.data.safeParse({ sid: SID, reason: 'realm_signed_out' }).success
    ).toBe(true);
  });
});

describe('realms.sessions.list (#1510)', () => {
  it('shows a live session by its person’s name, never an address, an IP or a browser', async () => {
    const listLiveForRealm = vi.fn(async () => [
      {
        session: row(),
        clients: [{ oauthClientId: CLIENT_ROW, firstSeenAt: NOW - 3000 }],
      },
    ]);
    const { server } = dataServer({ listLiveForRealm });

    const page = await pageRealmSessions(
      server,
      REALM,
      {
        state: 'live',
        limit: 20,
        cursor: undefined,
        now: NOW,
        settings: SETTINGS,
      },
      TX
    );

    expect(adminRealmSessionListSchema.parse(page)).toEqual(page);
    expect(page.items).toMatchObject([
      {
        sessionId: SID,
        state: 'live',
        user: { id: USER, displayName: 'Ada Lovelace' },
        clients: [{ client_id: 'shop' }],
        end: null,
      },
    ]);
    expect(JSON.stringify(page)).not.toMatch(/192\.0\.2\.1|Secret Browser/);
    expect(listLiveForRealm).toHaveBeenCalledExactlyOnceWith(
      REALM,
      { limit: 21, now: NOW, defaultMaxLifespanMs: 86_400_000 },
      TX
    );
  });

  it('shows where the back-channel logout of an ended session stands, client by client', async () => {
    const delivery = (overrides: Record<string, unknown>) => ({
      status: 'pending',
      attempts: 2,
      nextAttemptAt: NOW + 60_000,
      lastStatusCode: 500,
      lastErrorClass: 'http_status',
      finishedAt: null,
      ...overrides,
    });
    const { server } = dataServer({
      listEndedForRealm: async () => [
        row({ revokedAt: NOW - 500, revokedReason: 'admin' }),
      ],
      listLogoutDeliveries: async () => [
        {
          sessionId: SID,
          clientId: 'shop',
          queuedAt: NOW - 400,
          delivery: null,
        },
        {
          sessionId: SID,
          clientId: 'gone',
          queuedAt: NOW - 400,
          delivery: delivery({}),
        },
        {
          sessionId: SID,
          clientId: 'shop',
          queuedAt: NOW - 400,
          delivery: delivery({
            status: 'delivered',
            lastStatusCode: 200,
            finishedAt: NOW,
          }),
        },
      ],
    });

    const page = await pageRealmSessions(
      server,
      REALM,
      {
        state: 'ended',
        limit: 20,
        cursor: undefined,
        now: NOW,
        settings: SETTINGS,
      },
      TX
    );

    expect(adminRealmSessionListSchema.parse(page)).toEqual(page);
    expect(page.items[0]?.end).toMatchObject({
      reason: 'admin',
      logoutDeliveries: [
        {
          client: { client_id: 'shop' },
          status: 'queued',
          attempts: 0,
          nextAttemptAt: null,
        },
        {
          client: { client_id: 'gone' },
          status: 'pending',
          attempts: 2,
          nextAttemptAt: new Date(NOW + 60_000).toISOString(),
          lastStatusCode: 500,
          lastError: 'http_status',
        },
        // Over: the row still holds a next attempt, which never comes.
        {
          status: 'delivered',
          nextAttemptAt: null,
          finishedAt: new Date(NOW).toISOString(),
        },
      ],
    });
  });

  it('pages each list by its own time, and refuses the cursor of the other', async () => {
    const second = '0190f0a0-0000-7000-8000-0000000000c2';
    const listLiveForRealm = vi.fn(async () => [
      { session: row(), clients: [] },
      { session: row({ id: second }), clients: [] },
    ]);
    const listEndedForRealm = vi.fn(async () => []);
    const { server } = dataServer({ listLiveForRealm, listEndedForRealm });
    const read = (state: 'live' | 'ended', cursor?: string) =>
      pageRealmSessions(
        server,
        REALM,
        { state, limit: 1, cursor, now: NOW, settings: SETTINGS },
        TX
      );

    const first = await read('live');
    expect(first.items).toHaveLength(1);
    const cursor = first.nextCursor as string;
    expect(cursor).toEqual(expect.any(String));
    await read('live', cursor);
    expect(listLiveForRealm).toHaveBeenLastCalledWith(
      REALM,
      expect.objectContaining({ after: { createdAt: NOW - 4000, id: SID } }),
      TX
    );
    await expect(read('ended', cursor)).rejects.toMatchObject({
      statusCode: 400,
    });
  });
});

describe('a realm-wide sign-out in the admin call’s transaction (#1510)', () => {
  it('spends the codes, then revokes the families, then writes the record, all in the transaction', async () => {
    const order: string[] = [];
    const invalidateForRealm = vi.fn(async () => void order.push('codes'));
    const revokeFamiliesOfRealmActiveSince = vi.fn(async () => {
      order.push('families');
      return { families: 3, tokens: 5 };
    });
    const start = vi.fn(async (input: object) => {
      order.push('record');
      return { id: RUN, ...input } as unknown as RealmSignOut;
    });
    const activeSince = NOW - 3_600_000;
    const requestedBy = { type: 'user', id: USER } as const;

    await startRealmSignOut(
      {
        repositories: {
          authorizationCodes: { invalidateForRealm },
          refreshTokens: { revokeFamiliesOfRealmActiveSince },
          realmSessionRevocations: { start },
        } as never,
      },
      { realmId: REALM, reason: 'admin', activeSince, requestedBy },
      SETTINGS,
      TX as never,
      NOW
    );

    expect(order).toEqual(['codes', 'families', 'record']);
    expect(invalidateForRealm).toHaveBeenCalledExactlyOnceWith(
      REALM,
      activeSince,
      TX
    );
    expect(revokeFamiliesOfRealmActiveSince).toHaveBeenCalledExactlyOnceWith(
      REALM,
      activeSince,
      'realm_signed_out',
      TX
    );
    expect(start).toHaveBeenCalledExactlyOnceWith(
      {
        realmId: REALM,
        reason: 'admin',
        activeSince,
        seenSince: activeSince - 60_000,
        createdThrough: NOW + 5000,
        requestedBy,
        families: 3,
      },
      TX
    );
  });

  it('answers the record without its cursor', () => {
    const answer = adminRealmSessionRevocationOf({
      id: RUN,
      realmId: REALM,
      reason: 'key_retired',
      retiredKid: 'kid-1',
      activeSince: NOW - 1000,
      createdThrough: NOW,
      requestedBy: { type: 'user', id: USER },
      state: 'running',
      total: 250,
      ended: 100,
      families: 9,
      cursor: SID,
      createdAt: NOW,
      updatedAt: NOW,
      finishedAt: null,
    });
    expect(adminRealmSessionRevocationSchema.parse(answer)).toEqual(answer);
    expect(answer).toMatchObject({
      state: 'running',
      total: 250,
      ended: 100,
      refreshFamilies: 9,
    });
    expect(JSON.stringify(answer)).not.toContain(SID);
  });
});
