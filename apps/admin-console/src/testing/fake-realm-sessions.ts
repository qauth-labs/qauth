/**
 * TEST SUPPORT: a realm's sessions (#1510) as the fake operator realm
 * (`fake-operator-realm.ts`, through `fake-administration.ts`) answers them,
 * for the console's realm sessions page: `realms.sessions.list`, live or
 * ended, `realms.sessions.revokeAll`, and `realms.sessionRevocations.get`. The
 * live sessions are the accounts' own (`fake-users.ts`); the ended ones are
 * the operator realm's, one for each state a back-channel logout has, with
 * fixed dates, so a screen reads the same on every run. Two sign-outs of the
 * operator realm are on record: one that goes on, and one a key's emergency
 * retirement started.
 *
 * The rules are the admin API's, kept to what a screen shows: a sign-out
 * without `activeSince` ends every session, and with it those used since; a
 * time in the future is refused; it answers 202 with its record, which is
 * running until it is first read again. A record of another realm is not
 * found. Erasable TypeScript only. Never shipped.
 */

import type { AdministrationRoute } from './fake-administration.ts';
import type { FakeClient, FakeLiveSession } from './fake-users.ts';

type FakeEndReason = 'sign_out' | 'admin' | 'key_retired' | 'idle';

interface FakeDelivery {
  readonly client: FakeClient;
  readonly status: 'queued' | 'pending' | 'delivered' | 'failed';
  readonly queuedAt: string;
  readonly attempts: number;
  readonly nextAttemptAt: string | null;
  readonly lastStatusCode: number | null;
  readonly lastError: string | null;
  readonly finishedAt: string | null;
}

interface FakeEnd {
  readonly at: string;
  readonly reason: FakeEndReason;
  readonly logoutDeliveries: readonly FakeDelivery[];
}

/** An ended session, as `realms.sessions.list` answers it. */
interface FakeEndedSession {
  readonly sessionId: string;
  readonly user: { readonly id: string; readonly displayName: string | null };
  readonly kind: FakeLiveSession['kind'];
  readonly signedInAt: string;
  readonly createdAt: string;
  readonly lastSeenAt: string;
  readonly expiresAt: string;
  readonly end: FakeEnd;
}

/** A realm-wide sign-out, as `realms.sessionRevocations.get` answers it. */
interface FakeRevocation {
  readonly id: string;
  readonly reason: 'admin' | 'key_retired';
  readonly retiredKid: string | null;
  readonly activeSince: string | null;
  readonly state: 'running' | 'completed';
  readonly total: number;
  readonly ended: number;
  readonly refreshFamilies: number;
  readonly requestedBy: { readonly type: 'user'; readonly userId: string };
  readonly startedAt: string;
  readonly updatedAt: string;
  readonly finishedAt: string | null;
}

export interface FakeRealmSessionsOptions {
  readonly operatorRealmId: string;
  readonly adminSubject: string;
  /** The operator realm's key retired in an emergency, which the seeded sign-out names. */
  readonly retiredKid: string;
  /** The realm's live sessions, newest first. */
  readonly live: (realmId: string) => readonly FakeLiveSession[];
  /** End the realm's live sessions used since `since`, or every one: those that ended. */
  readonly end: (
    realmId: string,
    since: string | null
  ) => readonly FakeLiveSession[];
}

export interface FakeRealmSessions {
  /** The session request `method` `rest` is, on `realmId`, or `undefined`. */
  route(
    method: string,
    rest: readonly string[],
    realmId: string,
    body: unknown,
    query: URLSearchParams
  ): AdministrationRoute | undefined;
  /** Sign the realm out for the retirement of `kid`: the sign-out's record, as it began. */
  retired(realmId: string, kid: string, since: string): FakeRevocation;
}

/** The operator realm's two sign-outs on record. */
export const RUNNING_SIGN_OUT_ID = 'f3000000-0000-4000-8000-000000000001';
export const RETIREMENT_SIGN_OUT_ID = 'f3000000-0000-4000-8000-000000000002';

/** The ended sessions of the operator realm, the last ended first. */
export const ENDED_SESSION_IDS = {
  pending: 'e3000000-0000-4000-8000-0000000000a1',
  delivered: 'e3000000-0000-4000-8000-0000000000a2',
  failed: 'e3000000-0000-4000-8000-0000000000a3',
  none: 'e3000000-0000-4000-8000-0000000000a4',
} as const;

const REVOKE_ALL_TITLE = 'Sign a whole realm out';

const json = (
  status: number,
  body: unknown,
  headers: Record<string, string> = {}
): Response =>
  new Response(JSON.stringify(body), {
    status,
    headers: {
      'content-type': 'application/json',
      'cache-control': 'no-store',
      ...headers,
    },
  });

const problem = (status: number, code: string, title: string): Response =>
  new Response(
    JSON.stringify({
      type: 'about:blank',
      title,
      status,
      code,
      traceId: 'fake-trace-0011',
    }),
    { status, headers: { 'content-type': 'application/problem+json' } }
  );

/** An app an admin registered, named by the domain the admin set. */
const appOf = (host: string, clientId: string): FakeClient => ({
  client_id: clientId,
  kind: 'admin_registered',
  verifiedDomain: {
    host,
    registrableDomain: 'example.com',
    sharedHosting: false,
  },
  newClient: false,
});

const NOTES = appOf('notes.example.com', 'notes');
const MAIL = appOf('mail.example.com', 'mail');

const GRACE = {
  id: 'e1000000-0000-4000-8000-000000000001',
  displayName: 'Grace Hopper',
};
const ALAN = {
  id: 'e1000000-0000-4000-8000-000000000002',
  displayName: 'Alan Turing',
};

/** The operator realm's ended sessions, seeded with fixed dates. */
const ENDED: readonly FakeEndedSession[] = [
  {
    sessionId: ENDED_SESSION_IDS.pending,
    user: GRACE,
    kind: 'browser',
    signedInAt: '2026-11-18T09:00:00.000Z',
    createdAt: '2026-11-18T09:00:00.000Z',
    lastSeenAt: '2026-11-19T16:00:00.000Z',
    expiresAt: '2026-12-18T09:00:00.000Z',
    end: {
      at: '2026-11-19T16:30:00.000Z',
      reason: 'admin',
      logoutDeliveries: [
        {
          client: NOTES,
          status: 'delivered',
          queuedAt: '2026-11-19T16:30:00.000Z',
          attempts: 1,
          nextAttemptAt: null,
          lastStatusCode: 200,
          lastError: null,
          finishedAt: '2026-11-19T16:31:00.000Z',
        },
        {
          client: MAIL,
          status: 'pending',
          queuedAt: '2026-11-19T16:30:00.000Z',
          attempts: 2,
          nextAttemptAt: '2026-11-19T17:00:00.000Z',
          lastStatusCode: 503,
          lastError: 'http_status',
          finishedAt: null,
        },
      ],
    },
  },
  {
    sessionId: ENDED_SESSION_IDS.delivered,
    user: ALAN,
    kind: 'browser',
    signedInAt: '2026-11-15T08:00:00.000Z',
    createdAt: '2026-11-15T08:00:00.000Z',
    lastSeenAt: '2026-11-15T10:00:00.000Z',
    expiresAt: '2026-12-15T08:00:00.000Z',
    end: {
      at: '2026-11-15T10:05:00.000Z',
      reason: 'sign_out',
      logoutDeliveries: [
        {
          client: NOTES,
          status: 'delivered',
          queuedAt: '2026-11-15T10:05:00.000Z',
          attempts: 1,
          nextAttemptAt: null,
          lastStatusCode: 204,
          lastError: null,
          finishedAt: '2026-11-15T10:05:00.000Z',
        },
      ],
    },
  },
  {
    sessionId: ENDED_SESSION_IDS.none,
    user: ALAN,
    kind: 'browser',
    signedInAt: '2026-11-01T08:00:00.000Z',
    createdAt: '2026-11-01T08:00:00.000Z',
    lastSeenAt: '2026-11-01T09:00:00.000Z',
    expiresAt: '2026-12-01T08:00:00.000Z',
    end: {
      at: '2026-11-08T09:00:00.000Z',
      reason: 'idle',
      logoutDeliveries: [],
    },
  },
  {
    sessionId: ENDED_SESSION_IDS.failed,
    user: { id: 'e1000000-0000-4000-8000-000000000003', displayName: null },
    kind: 'app_sign_in',
    signedInAt: '2026-10-12T08:00:00.000Z',
    createdAt: '2026-10-12T08:00:00.000Z',
    lastSeenAt: '2026-10-12T08:00:00.000Z',
    expiresAt: '2026-11-11T08:00:00.000Z',
    end: {
      at: '2026-10-20T08:00:00.000Z',
      reason: 'key_retired',
      logoutDeliveries: [
        {
          client: MAIL,
          status: 'failed',
          queuedAt: '2026-10-20T08:00:00.000Z',
          attempts: 8,
          nextAttemptAt: null,
          lastStatusCode: null,
          lastError: 'timeout',
          finishedAt: '2026-10-21T08:00:00.000Z',
        },
      ],
    },
  },
];

/** Every realm's sessions and sign-outs, seeded with fixed dates. */
export function createFakeRealmSessions(
  options: FakeRealmSessionsOptions
): FakeRealmSessions {
  const { operatorRealmId, adminSubject } = options;
  const requestedBy = { type: 'user' as const, userId: adminSubject };
  const ended = new Map<string, FakeEndedSession[]>([
    [operatorRealmId, [...ENDED]],
  ]);
  const revocations = new Map<
    string,
    { readonly realmId: string; record: FakeRevocation }
  >([
    [
      RUNNING_SIGN_OUT_ID,
      {
        realmId: operatorRealmId,
        record: {
          id: RUNNING_SIGN_OUT_ID,
          reason: 'admin',
          retiredKid: null,
          activeSince: '2026-11-19T12:00:00.000Z',
          state: 'running',
          total: 1200,
          ended: 300,
          refreshFamilies: 1450,
          requestedBy,
          startedAt: '2026-11-19T16:30:00.000Z',
          updatedAt: '2026-11-19T16:30:00.000Z',
          finishedAt: null,
        },
      },
    ],
    [
      RETIREMENT_SIGN_OUT_ID,
      {
        realmId: operatorRealmId,
        record: {
          id: RETIREMENT_SIGN_OUT_ID,
          reason: 'key_retired',
          retiredKid: options.retiredKid,
          activeSince: '2026-06-10T08:00:00.000Z',
          state: 'completed',
          total: 84,
          ended: 83,
          refreshFamilies: 91,
          requestedBy,
          startedAt: '2026-10-20T08:00:00.000Z',
          updatedAt: '2026-10-20T08:00:00.000Z',
          finishedAt: '2026-10-20T08:01:00.000Z',
        },
      },
    ],
  ]);

  /** End the realm's sessions and put the sign-out on record, running until it is read again. */
  function start(
    realmId: string,
    reason: FakeRevocation['reason'],
    retiredKid: string | null,
    activeSince: string | null
  ): FakeRevocation {
    const now = new Date().toISOString();
    const gone = options.end(realmId, activeSince);
    ended.set(realmId, [
      ...gone.map(({ user, session }): FakeEndedSession => ({
        sessionId: session.sessionId,
        user,
        kind: session.kind,
        signedInAt: session.signedInAt,
        createdAt: session.createdAt,
        lastSeenAt: session.lastSeenAt,
        expiresAt: session.expiresAt,
        end: {
          at: now,
          reason,
          logoutDeliveries: session.clients
            .filter((client) => client.kind === 'admin_registered')
            .map((client) => ({
              client: {
                client_id: client.client_id,
                kind: client.kind,
                verifiedDomain: client.verifiedDomain,
                declaredName: client.declaredName,
                newClient: client.newClient,
              },
              status: 'queued',
              queuedAt: now,
              attempts: 0,
              nextAttemptAt: null,
              lastStatusCode: null,
              lastError: null,
              finishedAt: null,
            })),
        },
      })),
      ...(ended.get(realmId) ?? []),
    ]);
    const record: FakeRevocation = {
      id: crypto.randomUUID(),
      reason,
      retiredKid,
      activeSince,
      state: 'running',
      total: gone.length,
      ended: 0,
      refreshFamilies: gone.length,
      requestedBy,
      startedAt: now,
      updatedAt: now,
      finishedAt: null,
    };
    revocations.set(record.id, { realmId, record });
    return record;
  }

  function list(realmId: string, query: URLSearchParams): Response {
    const state = query.get('state') ?? 'live';
    if (state !== 'live' && state !== 'ended') {
      return problem(400, 'invalid_request', 'Bad Request');
    }
    const items: readonly unknown[] =
      state === 'live'
        ? options.live(realmId).map(({ user, session }) => ({
            sessionId: session.sessionId,
            state,
            user,
            kind: session.kind,
            signedInAt: session.signedInAt,
            createdAt: session.createdAt,
            lastSeenAt: session.lastSeenAt,
            expiresAt: session.expiresAt,
            clients: session.clients,
            end: null,
          }))
        : (ended.get(realmId) ?? []).map((session) => ({
            ...session,
            state,
            clients: [],
          }));
    const limit = Number(query.get('limit') ?? '50');
    const offset = Number(
      /^o:(\d+)$/.exec(query.get('cursor') ?? '')?.[1] ?? '0'
    );
    return json(200, {
      items: items.slice(offset, offset + limit),
      nextCursor:
        offset + limit < items.length ? `o:${String(offset + limit)}` : null,
    });
  }

  function read(realmId: string, id: string): Response {
    const held = revocations.get(id);
    if (held === undefined || held.realmId !== realmId) {
      return problem(404, 'not_found', 'Not Found');
    }
    // One a check started completes as it is first read; the seeded one goes on.
    if (held.record.state === 'running' && id !== RUNNING_SIGN_OUT_ID) {
      const now = new Date().toISOString();
      held.record = {
        ...held.record,
        state: 'completed',
        ended: held.record.total,
        updatedAt: now,
        finishedAt: now,
      };
    }
    return json(200, held.record);
  }

  function route(
    method: string,
    rest: readonly string[],
    realmId: string,
    body: unknown,
    query: URLSearchParams
  ): AdministrationRoute | undefined {
    const [resource, id] = rest;
    const plain = (
      operation: string,
      run: () => Response
    ): AdministrationRoute => ({
      operation,
      security: false,
      params: {},
      title: operation,
      run,
    });
    if (resource === 'sessions' && id === undefined && method === 'GET') {
      return plain('realms.sessions.list', () => list(realmId, query));
    }
    if (
      resource === 'session-revocations' &&
      id !== undefined &&
      method === 'GET'
    ) {
      return plain('realms.sessionRevocations.get', () => read(realmId, id));
    }
    if (resource !== 'sessions' || id !== 'revoke-all' || method !== 'POST')
      return undefined;
    const request = (body ?? {}) as Record<string, unknown>;
    const since = request['activeSince'];
    const check = (): Response | undefined => {
      const allowed =
        typeof request === 'object' &&
        Object.keys(request).every((member) => member === 'activeSince') &&
        (since === undefined ||
          (typeof since === 'string' && Date.parse(since) <= Date.now()));
      return allowed
        ? undefined
        : problem(400, 'invalid_request', 'Bad Request');
    };
    return {
      operation: 'realms.sessions.revokeAll',
      security: true,
      params: {},
      title: REVOKE_ALL_TITLE,
      check,
      run: () => {
        const refused = check();
        if (refused !== undefined) return refused;
        const record = start(
          realmId,
          'admin',
          null,
          typeof since === 'string' ? since : null
        );
        return json(202, record, {
          location: `/admin/v1-rc.0/realms/${realmId}/session-revocations/${record.id}`,
        });
      },
    };
  }

  return {
    route,
    retired: (realmId, kid, since) => start(realmId, 'key_retired', kid, since),
  };
}

/** The approval page's title of a realm's sign-out, or `undefined` for any other operation. */
export function realmSessionsTitleOf(operation: string): string | undefined {
  return operation === 'realms.sessions.revokeAll'
    ? REVOKE_ALL_TITLE
    : undefined;
}
