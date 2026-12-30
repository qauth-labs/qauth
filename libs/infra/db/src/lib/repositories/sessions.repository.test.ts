import { defined } from '@qauth-labs/shared-testing/defined';
import { drizzle } from 'drizzle-orm/node-postgres';
import type { Pool } from 'pg';
import {
  afterEach,
  assert,
  beforeEach,
  describe,
  expect,
  it,
  vi,
} from 'vitest';

import type { Database, NewSession, SessionsRepository } from '../../types';
import type { DbClient } from '../db';
import {
  createSessionsRepository,
  SESSION_LOGOUT_DELIVERIES_MAX,
} from './sessions.repository';

/**
 * SQL-shape tests for the browser sessions repository (issue #468).
 *
 * ADR-019 Decision 1: every lookup by a session or user id also takes the
 * realm id. These tests run every method against a client that records the
 * SQL instead of executing it, so the rule is checked without Docker. The
 * container-backed suite (`sessions.integration.test.ts`) covers the
 * constraints and the index.
 */

interface CapturedQuery {
  readonly text: string;
  readonly values: readonly unknown[];
}

const REALM_ID = '0190a000-0000-7000-8000-000000000001';
const SESSION_ID = '0190a000-0000-7000-8000-0000000000aa';

/** A session's idle end as the queries spell it, lowercased: a browser session's only (#1144). */
const IDLE_END = `(case when "sessions"."kind" = 'browser' then "sessions"."last_seen_at" + "realms"."sso_idle_timeout" * 1000 end)`;
const USER_ID = '0190a000-0000-7000-8000-0000000000bb';
const CLIENT_ID = '0190a000-0000-7000-8000-0000000000cc';
const OTHER_SESSION = '0190a000-0000-7000-8000-0000000000ab';
const NOW = 1_800_000_000_000;

/** The statement of `allowLongStatement` (#1548). */
const RAISED_LIMITS = /^select set_config\(name, /;

/** An insert that returns the row it wrote: the client answers it with one row of no values. */
const INSERT_RETURNING = /^insert\b[\s\S]*\breturning\b/i;

/**
 * A `pg` client that records queries instead of running them. Every query but
 * an insert that returns its row answers no rows, unless `respond` gives rows (in drizzle's array row mode,
 * or as objects for a raw `execute`) for its text. The statement that raises a
 * transaction's time limits (#1548) is left out of the recording; `respond`
 * sees it.
 */
function createRecordingDb(
  respond: (text: string) => unknown[] | undefined = () => undefined
): {
  db: DbClient;
  queries: CapturedQuery[];
} {
  const queries: CapturedQuery[] = [];

  const client = {
    query: (
      config: { text?: string; values?: unknown[] } | string,
      values?: unknown[]
    ) => {
      const text = typeof config === 'string' ? config : (config.text ?? '');
      const params =
        typeof config === 'string'
          ? (values ?? [])
          : (config.values ?? values ?? []);
      if (!RAISED_LIMITS.test(text)) queries.push({ text, values: params });
      const rows = respond(text) ?? (INSERT_RETURNING.test(text) ? [[]] : []);
      return Promise.resolve({
        rows,
        rowCount: rows.length,
        fields: [],
        command: '',
        oid: 0,
      });
    },
  };

  return {
    db: drizzle(client as unknown as Pool) as unknown as DbClient,
    queries,
  };
}

/** Transaction control, which {@link run} leaves out. */
const TRANSACTION_CONTROL = /^(begin|commit|rollback)\b/i;

/** The statements of a recording, without transaction control. */
function statementsOf(queries: readonly CapturedQuery[]): CapturedQuery[] {
  return queries.filter(
    (query) => !TRANSACTION_CONTROL.test(query.text.trim())
  );
}

/** A `sessions` row as `RETURNING *` gives it, in column order. */
const SESSION_ROW: unknown[] = [
  SESSION_ID,
  REALM_ID,
  USER_ID,
  String(NOW - 5_000),
  ['pwd'],
  false,
  [],
  // `upstream` (#1176): a password sign-in names no provider.
  null,
  null,
  // `silent_sign_in`: it says nothing of a sign-in with no provider.
  null,
  '192.0.2.1',
  'test-agent',
  String(NOW + 86_400_000),
  String(NOW),
  'sign_out',
  String(NOW - 10_000),
  String(NOW - 10_000),
  // `kind` (#1144), the last column.
  'browser',
];

/** The same row, live: not revoked. */
const LIVE_ROW: unknown[] = SESSION_ROW.map((value, index) =>
  index === 13 || index === 14 ? null : value
);

const NEW_SESSION: NewSession = {
  realmId: REALM_ID,
  userId: USER_ID,
  authTime: NOW - 5_000,
  amr: ['pwd'],
  assuranceLevel: null,
  ipAddress: '192.0.2.1',
  userAgent: 'test-agent',
  expiresAt: NOW + 86_400_000,
};

/**
 * One call per repository method. Typed over `keyof SessionsRepository`, so a
 * new method does not compile until it is listed here, and the test below
 * fails if the factory returns one this map does not know.
 */
/** A credential a session's sign-in bound or proved while it was new (#1064). */
const CREDENTIAL_ID = '0190f5a8-7c3e-7d10-8a4b-3c2d1e0f00c1';

const CALLS: Record<
  keyof SessionsRepository,
  (repo: SessionsRepository) => Promise<unknown>
> = {
  create: (repo) => repo.create(NEW_SESSION),
  findById: (repo) => repo.findById(REALM_ID, SESSION_ID),
  lockLive: (repo) => repo.lockLive(REALM_ID, SESSION_ID, {} as never),
  updateLastSeen: (repo) =>
    repo.updateLastSeen(REALM_ID, SESSION_ID, { minIntervalMs: 60_000 }),
  revoke: (repo) => repo.revoke(REALM_ID, SESSION_ID, 'sign_out'),
  listActiveForUser: (repo) => repo.listActiveForUser(REALM_ID, USER_ID),
  listNamingCredential: (repo) =>
    repo.listNamingCredential(REALM_ID, USER_ID, CREDENTIAL_ID),
  nameNewCredential: (repo) =>
    repo.nameNewCredential(REALM_ID, SESSION_ID, USER_ID, CREDENTIAL_ID),
  // In a transaction of the recording client, as it requires.
  recordClient: (repo) =>
    recordingDb.transaction((tx) =>
      repo.recordClient(REALM_ID, SESSION_ID, CLIENT_ID, tx)
    ),
  listClientsForSession: (repo) =>
    repo.listClientsForSession(REALM_ID, SESSION_ID),
  listClientsForUser: (repo) => repo.listClientsForUser(REALM_ID, USER_ID),
  listSessionsForClient: (repo) =>
    repo.listSessionsForClient(REALM_ID, CLIENT_ID),
  listForUser: (repo) => repo.listForUser(REALM_ID, USER_ID, { limit: 10 }),
  listLiveForUser: (repo) =>
    repo.listLiveForUser(REALM_ID, USER_ID, {
      limit: 10,
      now: NOW,
      defaultMaxLifespanMs: 86_400_000,
    }),
  countLiveForUser: (repo) =>
    repo.countLiveForUser(REALM_ID, USER_ID, {
      now: NOW,
      defaultMaxLifespanMs: 86_400_000,
    }),
  listLiveForRealm: (repo) =>
    repo.listLiveForRealm(REALM_ID, {
      limit: 10,
      now: NOW,
      defaultMaxLifespanMs: 86_400_000,
    }),
  listEndedForRealm: (repo) => repo.listEndedForRealm(REALM_ID, { limit: 10 }),
  countLiveForRealm: (repo) =>
    repo.countLiveForRealm(REALM_ID, {
      now: NOW,
      defaultMaxLifespanMs: 86_400_000,
    }),
  listLogoutDeliveries: (repo) =>
    repo.listLogoutDeliveries(REALM_ID, [SESSION_ID]),
  listForClient: (repo) =>
    repo.listForClient(REALM_ID, CLIENT_ID, { limit: 10 }),
  endClientSession: (repo) =>
    repo.endClientSession(REALM_ID, SESSION_ID, CLIENT_ID, 'admin'),
  endClientSessions: (repo) =>
    repo.endClientSessions(REALM_ID, CLIENT_ID, 'client_owner', {
      after: null,
      limit: 100,
    }),
  revokeForUser: (repo) =>
    repo.revokeForUser(REALM_ID, USER_ID, 'sign_out_everywhere'),
  revokeRealmBatch: (repo) =>
    repo.revokeRealmBatch(REALM_ID, 'key_retired', {
      createdThrough: NOW,
      limit: 100,
    }),
  revokeLapsedBatch: (repo) =>
    repo.revokeLapsedBatch({
      now: NOW,
      defaultMaxLifespanMs: 86_400_000,
      limit: 100,
    }),
  deleteEnded: (repo) => repo.deleteEnded({ before: NOW, limit: 100 }),
};

/** Set by {@link run} to the recording client of the call it makes. */
let recordingDb: DbClient;

/**
 * Make one call against a recording client that answers no rows, and return
 * its one statement (transaction control left out).
 */
async function run(method: keyof SessionsRepository): Promise<CapturedQuery> {
  const { db, queries } = createRecordingDb();
  recordingDb = db;
  await CALLS[method](createSessionsRepository(db));
  const statements = statementsOf(queries);
  expect(statements).toHaveLength(1);
  return defined(statements[0]);
}

/**
 * Never called: it only has to compile. Each line passes a bare id where the
 * realm id belongs, and `typecheck` fails if any of them stops being an error.
 */
export function bareIdsDoNotCompile(repo: SessionsRepository): void {
  // @ts-expect-error a session id alone does not find a session
  void repo.findById(SESSION_ID);
  // @ts-expect-error a session id alone does not touch a session
  void repo.updateLastSeen(SESSION_ID);
  // @ts-expect-error a session id and a reason do not end a session
  void repo.revoke(SESSION_ID, 'sign_out');
  // @ts-expect-error a user id alone does not list sessions
  void repo.listActiveForUser(USER_ID);
  // @ts-expect-error a session id alone does not list its clients
  void repo.listClientsForSession(SESSION_ID);
  // @ts-expect-error a user id alone does not list the clients of their sessions
  void repo.listClientsForUser(USER_ID);
  // @ts-expect-error a client id alone does not list its sessions
  void repo.listSessionsForClient(CLIENT_ID);
  // @ts-expect-error a user id alone does not list a page of sessions
  void repo.listForUser(USER_ID, { limit: 10 });
  // @ts-expect-error a client id alone does not list a page of sessions
  void repo.listForClient(CLIENT_ID, { limit: 10 });
  // @ts-expect-error a user id alone does not list the user's live sessions
  void repo.listLiveForUser(USER_ID, {
    limit: 10,
    now: NOW,
    defaultMaxLifespanMs: 1,
  });
  // @ts-expect-error a user id alone does not count the user's live sessions
  void repo.countLiveForUser(USER_ID, { now: NOW, defaultMaxLifespanMs: 1 });
  // @ts-expect-error a page alone does not list a realm's live sessions
  void repo.listLiveForRealm({ limit: 10, now: NOW, defaultMaxLifespanMs: 1 });
  // @ts-expect-error session ids alone do not read their logout deliveries
  void repo.listLogoutDeliveries([SESSION_ID]);
  // @ts-expect-error a user id alone does not end the user's sessions
  void repo.revokeForUser(USER_ID, 'sign_out_everywhere');
  // @ts-expect-error a batch of a realm's sessions names the realm
  void repo.revokeRealmBatch('key_retired', {
    createdThrough: NOW,
    limit: 100,
  });
  // @ts-expect-error a session and a client alone do not end the client's part
  void repo.endClientSession(SESSION_ID, CLIENT_ID, 'admin');
  // @ts-expect-error a client alone does not end its part of every session
  void repo.endClientSessions(CLIENT_ID, 'admin', { after: null, limit: 100 });
}

/**
 * Never called: `recordClient` takes the transaction that mints the code, and
 * one without it, or with the root client in its place, does not compile.
 */
export function recordClientNeedsATransaction(
  repo: SessionsRepository,
  root: Database
): void {
  // @ts-expect-error the share lock must last until the code's transaction ends
  void repo.recordClient(REALM_ID, SESSION_ID, CLIENT_ID);
  // @ts-expect-error on the root client the share lock ends with the statement
  void repo.recordClient(REALM_ID, SESSION_ID, CLIENT_ID, root);
}

/** The isolation level a caller's transaction reports, as `current_setting` answers it. */
function isolationLevel(
  level: string
): (text: string) => unknown[] | undefined {
  return (text) =>
    text.toLowerCase().includes("current_setting('transaction_isolation')")
      ? [{ level }]
      : undefined;
}

describe('createSessionsRepository', () => {
  beforeEach(() => {
    vi.useFakeTimers();
    vi.setSystemTime(NOW);
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  it('exposes the session methods and the client registry methods, and nothing else', () => {
    const { db } = createRecordingDb();
    const methods = Object.keys(createSessionsRepository(db)).sort();

    expect(methods).toEqual(Object.keys(CALLS).sort());
  });

  it.each(['findById', 'updateLastSeen', 'revoke'] as const)(
    '%s names the session by realm and id together',
    async (method) => {
      const query = await run(method);
      const text = query.text.toLowerCase();

      expect(text).toContain('where ("sessions"."realm_id" = $');
      expect(text).toMatch(
        /"sessions"\."realm_id" = \$\d+ and "sessions"\."id" = \$\d+/
      );
      expect(query.values).toEqual(
        expect.arrayContaining([REALM_ID, SESSION_ID])
      );
    }
  );

  it('create takes the realm from the input and writes it', async () => {
    const query = await run('create');

    expect(query.text.toLowerCase()).toContain('insert into "sessions"');
    expect(query.values).toContain(REALM_ID);
    expect(query.values).toContain(USER_ID);
  });

  it('create leaves the id to the database and starts the session live', async () => {
    const { db, queries } = createRecordingDb();
    const smuggled = {
      ...NEW_SESSION,
      id: '0190a000-0000-7000-8000-0000000000ff',
      revokedAt: NOW,
      revokedReason: 'admin',
    } as NewSession;

    await createSessionsRepository(db).create(smuggled);

    const [query] = queries;
    assert.isDefined(query);
    expect(query.text.toLowerCase()).toMatch(/values \(default, /);
    expect(query.values).not.toContain('0190a000-0000-7000-8000-0000000000ff');
    expect(query.values).not.toContain('admin');
    expect(query.values).not.toContain(NOW);
  });

  it('updateLastSeen writes only a live row seen at least the interval ago', async () => {
    const query = await run('updateLastSeen');
    const text = query.text.toLowerCase();

    expect(text).toContain('update "sessions" set "last_seen_at" = $1');
    expect(text).toContain('"sessions"."revoked_at" is null');
    expect(text).toContain('"sessions"."expires_at" > $');
    expect(text).toContain('"sessions"."last_seen_at" <= $');
    expect(query.values).toEqual([
      NOW,
      REALM_ID,
      SESSION_ID,
      NOW,
      NOW - 60_000,
    ]);
  });

  it('updateLastSeen without an interval always writes a live row', async () => {
    const { db, queries } = createRecordingDb();

    await createSessionsRepository(db).updateLastSeen(REALM_ID, SESSION_ID);

    expect(queries[0]?.values).toEqual([NOW, REALM_ID, SESSION_ID, NOW, NOW]);
  });

  it('revoke ends only a session not yet revoked, with its reason', async () => {
    const query = await run('revoke');
    const text = query.text.toLowerCase();

    expect(text).toContain('set "revoked_at" = $1, "revoked_reason" = $2');
    expect(text).toContain('"sessions"."revoked_at" is null');
    expect(query.values).toEqual([NOW, 'sign_out', REALM_ID, SESSION_ID]);
    expect(text).not.toContain('"sessions"."user_id"');
  });

  it('revoke with a user ends only that user’s session', async () => {
    const { db, queries } = createRecordingDb();

    await createSessionsRepository(db).revoke(
      REALM_ID,
      SESSION_ID,
      'sign_out',
      {
        userId: USER_ID,
      }
    );

    const update = defined(statementsOf(queries)[0]);
    expect(update.text.toLowerCase()).toContain('"sessions"."user_id" = $5');
    expect(update.values).toEqual([
      NOW,
      'sign_out',
      REALM_ID,
      SESSION_ID,
      USER_ID,
    ]);
  });

  it('revoke deletes the ended session’s registry rows in the same transaction, in a later statement', async () => {
    const { db, queries } = createRecordingDb((text) =>
      text.toLowerCase().startsWith('update "sessions"')
        ? [SESSION_ROW]
        : undefined
    );

    const ended = await createSessionsRepository(db).revoke(
      REALM_ID,
      SESSION_ID,
      'sign_out'
    );

    expect(ended?.session.id).toBe(SESSION_ID);
    expect(ended?.clients).toEqual([]);
    expect(
      queries.map((query) =>
        query.text.toLowerCase().split(' ').slice(0, 3).join(' ')
      )
    ).toEqual([
      'begin isolation level',
      'update "sessions" set',
      'delete from "session_clients"',
      'update "authorization_codes" set',
      'commit',
    ]);
    // READ COMMITTED whatever the server's default: the DELETE needs a
    // snapshot taken after the UPDATE got the row.
    expect(queries[0]?.text.toLowerCase()).toBe(
      'begin isolation level read committed'
    );
    const remove = defined(queries[2]);
    expect(remove.text.toLowerCase()).toContain(
      'where "session_clients"."session_id" = $1'
    );
    expect(remove.text.toLowerCase()).toContain('returning');
    expect(remove.values).toEqual([SESSION_ID]);
  });

  it('revoke spends the ended session’s unredeemed codes in the same transaction', async () => {
    const { db, queries } = createRecordingDb((text) =>
      text.toLowerCase().startsWith('update "sessions"')
        ? [SESSION_ROW]
        : undefined
    );

    await createSessionsRepository(db).revoke(REALM_ID, SESSION_ID, 'sign_out');

    const spend = queries.find((query) =>
      query.text.toLowerCase().startsWith('update "authorization_codes"')
    );
    expect(spend?.text.toLowerCase()).toContain(
      'set "used" = $1, "used_at" = $2'
    );
    expect(spend?.text.toLowerCase()).toContain(
      'where ("authorization_codes"."session_id" = $3 and "authorization_codes"."used" = $4)'
    );
    expect(spend?.values).toEqual([true, NOW, SESSION_ID, false]);
  });

  it('revoke deletes nothing and spends no code when it ended no session', async () => {
    const { db, queries } = createRecordingDb();

    await createSessionsRepository(db).revoke(REALM_ID, SESSION_ID, 'sign_out');

    expect(
      queries.some((query) =>
        /session_clients|authorization_codes/.test(query.text.toLowerCase())
      )
    ).toBe(false);
  });

  it('revoke returns the registry rows it deleted', async () => {
    const { db } = createRecordingDb((text) => {
      const lower = text.toLowerCase();
      if (lower.startsWith('update "sessions"')) return [SESSION_ROW];
      if (lower.startsWith('delete from "session_clients"')) {
        return [[SESSION_ID, CLIENT_ID, String(NOW - 1_000)]];
      }
      if (lower.includes('from "oauth_clients"'))
        return [[CLIENT_ID, REALM_ID, 'app', 'App']];
      return undefined;
    });

    const ended = await createSessionsRepository(db).revoke(
      REALM_ID,
      SESSION_ID,
      'sign_out'
    );

    expect(ended?.clients).toEqual([
      {
        sessionId: SESSION_ID,
        oauthClientId: CLIENT_ID,
        firstSeenAt: NOW - 1_000,
        clientId: 'app',
        clientName: 'App',
      },
    ]);
  });

  describe('back-channel logout notices (OpenID Connect Back-Channel Logout 1.0, #624)', () => {
    const LOGOUT_CLIENT = '0190a000-0000-7000-8000-0000000000ce';

    /** A revocation of the session, which served CLIENT_ID and LOGOUT_CLIENT. */
    function recording() {
      return createRecordingDb((text) => {
        const lower = text.toLowerCase();
        if (lower.startsWith('update "sessions"')) return [SESSION_ROW];
        if (lower.startsWith('delete from "session_clients"')) {
          return [
            [SESSION_ID, CLIENT_ID, String(NOW - 2_000)],
            [SESSION_ID, LOGOUT_CLIENT, String(NOW - 1_000)],
          ];
        }
        if (
          lower.startsWith('select') &&
          lower.includes('from "oauth_clients"')
        ) {
          return [
            [CLIENT_ID, REALM_ID, 'app', 'App', null],
            [
              LOGOUT_CLIENT,
              REALM_ID,
              'rp',
              'RP',
              'https://rp.example/backchannel',
            ],
          ];
        }
        return undefined;
      });
    }

    it('queues one user.client_session_ended event per client with a backchannel_logout_uri, in the revocation’s transaction', async () => {
      const { db, queries } = recording();

      const ended = await createSessionsRepository(db).revoke(
        REALM_ID,
        SESSION_ID,
        'sign_out'
      );

      // Both clients are still returned; only the one with a URI is notified.
      expect(ended?.clients.map((client) => client.clientId)).toEqual([
        'app',
        'rp',
      ]);
      const verbs = queries.map((query) =>
        query.text.toLowerCase().split(' ').slice(0, 3).join(' ')
      );
      expect(verbs).toEqual([
        'begin isolation level',
        'update "sessions" set',
        'delete from "session_clients"',
        'select "id", "realm_id",',
        'update "authorization_codes" set',
        'insert into "events"',
        'commit',
      ]);
      const insert = queries.find((query) =>
        query.text.toLowerCase().startsWith('insert into "events"')
      );
      expect(insert?.values).toContain(
        'urn:qauth:event:user.client_session_ended:v1-rc.0'
      );
      expect(insert?.values).toContain(REALM_ID);
      expect(insert?.values).toContain(USER_ID);
      expect(insert?.values).toContain('rp');
      expect(insert?.values).not.toContain('app');
      const data = insert?.values.find(
        (value) => typeof value === 'string' && value.includes(SESSION_ID)
      );
      expect(JSON.parse(String(data))).toEqual({
        sid: SESSION_ID,
        reason: 'sign_out',
      });
    });

    it('writes the notices through the event store repository it is given', async () => {
      const { db } = recording();
      const emit = vi.fn(async () => 'event-id');

      await createSessionsRepository(db, { events: { emit } }).revokeForUser(
        REALM_ID,
        USER_ID,
        'sign_out_everywhere'
      );

      // revokeForUser locks first: the recording answers no row to the lock,
      // so nothing ends and nothing is queued.
      expect(emit).not.toHaveBeenCalled();

      const recorded = recording();
      await createSessionsRepository(recorded.db, { events: { emit } }).revoke(
        REALM_ID,
        SESSION_ID,
        'admin'
      );
      expect(emit).toHaveBeenCalledTimes(1);
      expect(emit).toHaveBeenCalledWith(expect.anything(), {
        type: 'urn:qauth:event:user.client_session_ended:v1-rc.0',
        realm: REALM_ID,
        subject: { type: 'user', id: USER_ID },
        client: { id: 'rp' },
        // The row as the UPDATE returned it names the reason it was ended with.
        data: { sid: SESSION_ID, reason: 'sign_out' },
      });
    });

    it('a revocation whose emit fails ends nothing: the notice commits with the end or not at all', async () => {
      const { db, queries } = recording();
      const emit = vi.fn(async () => {
        throw new Error('event store down');
      });

      await expect(
        createSessionsRepository(db, { events: { emit } }).revoke(
          REALM_ID,
          SESSION_ID,
          'sign_out'
        )
      ).rejects.toThrow('event store down');
      expect(
        queries.some((query) => query.text.toLowerCase() === 'commit')
      ).toBe(false);
      expect(
        queries.some((query) => query.text.toLowerCase() === 'rollback')
      ).toBe(true);
    });
  });

  describe("ending one client's part of a session (#625)", () => {
    const LOGOUT_CLIENT = '0190a000-0000-7000-8000-0000000000ce';

    /** The session, live, which served LOGOUT_CLIENT among others. */
    function recording() {
      return createRecordingDb((text) => {
        const lower = text.toLowerCase();
        if (
          lower.startsWith('select') &&
          lower.includes('for no key update of "sessions"')
        ) {
          return [LIVE_ROW];
        }
        if (lower.startsWith('delete from "session_clients"')) {
          return [[SESSION_ID, LOGOUT_CLIENT, String(NOW - 1_000)]];
        }
        if (
          lower.startsWith('select') &&
          lower.includes('from "oauth_clients"')
        ) {
          return [
            [
              LOGOUT_CLIENT,
              REALM_ID,
              'rp',
              'RP',
              'https://rp.example/backchannel',
            ],
          ];
        }
        return undefined;
      });
    }

    it('locks the realm’s unrevoked session that served the client, and touches nothing of another client', async () => {
      const { db, queries } = recording();
      const emit = vi.fn(async () => 'event-id');

      const ended = await createSessionsRepository(db, {
        events: { emit },
      }).endClientSession(REALM_ID, SESSION_ID, LOGOUT_CLIENT, 'client_owner');

      expect(ended?.session.id).toBe(SESSION_ID);
      expect(ended?.client?.clientId).toBe('rp');
      const verbs = statementsOf(queries).map((query) =>
        query.text.toLowerCase().split(' ').slice(0, 3).join(' ')
      );
      // No UPDATE of the session: it stays live for every other client.
      expect(verbs).toEqual([
        'select "id", "realm_id",',
        'delete from "session_clients"',
        'update "authorization_codes" set',
        'select "id", "realm_id",',
      ]);
      const [lock, remove, codes] = statementsOf(queries);
      assert.isDefined(lock);
      assert.isDefined(remove);
      assert.isDefined(codes);
      expect(lock.text.toLowerCase()).toContain(
        '"session_clients"."oauth_client_id" = $'
      );
      expect(lock.text.toLowerCase()).toContain('"sessions"."realm_id" = $');
      expect(lock.text.toLowerCase()).toContain(
        '"sessions"."revoked_at" is null'
      );
      expect(lock.values).toEqual(
        expect.arrayContaining([REALM_ID, SESSION_ID, LOGOUT_CLIENT])
      );
      // No key update: a code redemption's foreign-key check on the session
      // passes it, so that redemption and this end cannot wait on each other.
      expect(lock.text.toLowerCase().trim()).toMatch(
        /for no key update of "sessions"$/
      );
      expect(remove.text.toLowerCase()).toContain(
        '"session_clients"."oauth_client_id" = $'
      );
      expect(remove.values).toContain(LOGOUT_CLIENT);
      expect(codes.text.toLowerCase()).toContain(
        '"authorization_codes"."oauth_client_id" = $'
      );
      expect(codes.values).toContain(LOGOUT_CLIENT);
      expect(emit).toHaveBeenCalledTimes(1);
      expect(emit).toHaveBeenCalledWith(expect.anything(), {
        type: 'urn:qauth:event:user.client_session_ended:v1-rc.0',
        realm: REALM_ID,
        subject: { type: 'user', id: USER_ID },
        client: { id: 'rp' },
        data: { sid: SESSION_ID, reason: 'client_owner' },
      });
    });

    it('answers undefined, and writes nothing, for a session that did not serve the client', async () => {
      const { db, queries } = createRecordingDb();
      const emit = vi.fn(async () => 'event-id');

      const ended = await createSessionsRepository(db, {
        events: { emit },
      }).endClientSession(REALM_ID, SESSION_ID, CLIENT_ID, 'admin');

      expect(ended).toBeUndefined();
      expect(statementsOf(queries)).toHaveLength(1);
      expect(emit).not.toHaveBeenCalled();
    });

    it('ends a batch in session id order after the last one, and says where the next starts', async () => {
      const { db, queries } = recording();
      const emit = vi.fn(async () => 'event-id');

      const batch = await createSessionsRepository(db, {
        events: { emit },
      }).endClientSessions(REALM_ID, LOGOUT_CLIENT, 'admin', {
        after: OTHER_SESSION,
        limit: 50,
      });

      expect(batch).toMatchObject({ last: SESSION_ID, selected: 1 });
      expect(batch.ended.map((part) => part.session.id)).toEqual([SESSION_ID]);
      const lock = defined(statementsOf(queries)[0]);
      expect(lock.text.toLowerCase()).toContain('"sessions"."id" > $');
      expect(lock.text.toLowerCase()).toContain('order by "sessions"."id" asc');
      expect(lock.values).toEqual(expect.arrayContaining([OTHER_SESSION, 50]));
      expect(emit).toHaveBeenCalledWith(
        expect.anything(),
        expect.objectContaining({ data: { sid: SESSION_ID, reason: 'admin' } })
      );
    });

    it('notifies no client without a backchannel_logout_uri', async () => {
      const { db } = createRecordingDb((text) => {
        const lower = text.toLowerCase();
        if (
          lower.startsWith('select') &&
          lower.includes('for no key update of "sessions"')
        ) {
          return [LIVE_ROW];
        }
        if (lower.startsWith('delete from "session_clients"')) {
          return [[SESSION_ID, CLIENT_ID, String(NOW - 1_000)]];
        }
        if (
          lower.startsWith('select') &&
          lower.includes('from "oauth_clients"')
        ) {
          return [[CLIENT_ID, REALM_ID, 'app', 'App', null]];
        }
        return undefined;
      });
      const emit = vi.fn(async () => 'event-id');

      const ended = await createSessionsRepository(db, {
        events: { emit },
      }).endClientSession(REALM_ID, SESSION_ID, CLIENT_ID, 'admin');

      expect(ended?.client?.clientId).toBe('app');
      expect(emit).not.toHaveBeenCalled();
    });
  });

  it('revoke names each client it returns by its client_id, and leaves out one not of the session’s realm', async () => {
    const OTHER_CLIENT = '0190a000-0000-7000-8000-0000000000cd';
    const { db, queries } = createRecordingDb((text) => {
      const lower = text.toLowerCase();
      if (lower.startsWith('update "sessions"')) return [SESSION_ROW];
      if (lower.startsWith('delete from "session_clients"')) {
        return [
          [SESSION_ID, CLIENT_ID, String(NOW - 1_000)],
          [SESSION_ID, OTHER_CLIENT, String(NOW - 2_000)],
        ];
      }
      if (
        lower.startsWith('select') &&
        lower.includes('from "oauth_clients"')
      ) {
        return [
          [CLIENT_ID, REALM_ID, 'app', 'App'],
          [
            OTHER_CLIENT,
            '0190a000-0000-7000-8000-000000000002',
            'foreign',
            'Foreign',
          ],
        ];
      }
      return undefined;
    });

    const ended = await createSessionsRepository(db).revoke(
      REALM_ID,
      SESSION_ID,
      'sign_out'
    );

    expect(ended?.clients.map((client) => client.clientId)).toEqual(['app']);
    const lookup = queries.find((query) =>
      query.text.toLowerCase().includes('from "oauth_clients"')
    );
    // The ids go as ONE array parameter, whatever their number.
    expect(lookup?.text.toLowerCase()).toContain(
      'where "oauth_clients"."id" = any($1::uuid[])'
    );
    expect(lookup?.values).toEqual([[CLIENT_ID, OTHER_CLIENT]]);
    expect(
      queries.map((query) =>
        query.text.toLowerCase().split(' ').slice(0, 2).join(' ')
      )
    ).toEqual([
      'begin isolation',
      'update "sessions"',
      'delete from',
      'select "id",',
      'update "authorization_codes"',
      'commit',
    ]);
  });

  it.each([
    'revoke',
    'endClientSession',
    'endClientSessions',
    'revokeForUser',
    'revokeRealmBatch',
    'revokeLapsedBatch',
    'countLiveForRealm',
  ] as const)(
    '%s raises its transaction’s time limits before anything else (#1548)',
    async (method) => {
      // A revocation given up at a request's lock limit would leave the
      // sessions live, and a password change goes on without it.
      const texts: string[] = [];
      const { db } = createRecordingDb((text) => {
        texts.push(text);
        return undefined;
      });
      recordingDb = db;

      await CALLS[method](createSessionsRepository(db));

      expect(texts[0]).toMatch(/^begin/);
      expect(texts[1]).toMatch(RAISED_LIMITS);
    }
  );

  it('revoke inside a caller’s transaction checks it is READ COMMITTED, then runs as a savepoint of it', async () => {
    const level = isolationLevel('read committed');
    const { db, queries } = createRecordingDb((text) =>
      text.toLowerCase().startsWith('update "sessions"')
        ? [SESSION_ROW]
        : level(text)
    );

    await db.transaction((tx) =>
      createSessionsRepository(db).revoke(
        REALM_ID,
        SESSION_ID,
        'sign_out',
        {},
        tx
      )
    );

    expect(
      queries.map((query) => query.text.toLowerCase().split(' ')[0])
    ).toEqual([
      'begin',
      'select',
      'savepoint',
      'update',
      'delete',
      'update',
      'release',
      'commit',
    ]);
  });

  it.each(['repeatable read', 'serializable'])(
    'revoke refuses a caller’s transaction at %s and writes nothing',
    async (level) => {
      const { db, queries } = createRecordingDb(isolationLevel(level));

      await expect(
        db.transaction((tx) =>
          createSessionsRepository(db).revoke(
            REALM_ID,
            SESSION_ID,
            'sign_out',
            {},
            tx
          )
        )
      ).rejects.toThrow(`sessions.revoke needs a READ COMMITTED transaction`);
      expect(
        queries.some((query) => /^(update|delete)\b/i.test(query.text.trim()))
      ).toBe(false);
    }
  );

  it('recordClient locks the live session for share, then adds the row once', async () => {
    const { db, queries } = createRecordingDb((text) =>
      text.toLowerCase().startsWith('select') ? [[SESSION_ID]] : undefined
    );

    const recorded = await db.transaction((tx) =>
      createSessionsRepository(db).recordClient(
        REALM_ID,
        SESSION_ID,
        CLIENT_ID,
        tx
      )
    );

    expect(recorded).toBe(true);
    const statements = statementsOf(queries);
    expect(statements).toHaveLength(2);
    const [lock, insert] = statements.map((query) => ({
      ...query,
      text: query.text.toLowerCase(),
    }));
    assert.isDefined(lock);
    assert.isDefined(insert);
    // The client must be one of the session's realm (ADR-019 Decision 1).
    expect(lock.text).toContain(
      'inner join "oauth_clients" on ("oauth_clients"."id" = $1 and "oauth_clients"."realm_id" = "sessions"."realm_id")'
    );
    expect(lock.text).toMatch(
      /"sessions"\."realm_id" = \$2 and "sessions"\."id" = \$3/
    );
    expect(lock.text).toContain('"sessions"."revoked_at" is null');
    expect(lock.text).toContain('"sessions"."expires_at" > $4');
    // Only the session row is locked, not the client's.
    expect(lock.text.trim()).toMatch(/for share of "sessions"$/);
    expect(lock.values).toEqual([CLIENT_ID, REALM_ID, SESSION_ID, NOW]);
    expect(insert.text).toContain('insert into "session_clients"');
    expect(insert.text).toContain('on conflict do nothing');
    expect(insert.values).toEqual([SESSION_ID, CLIENT_ID]);
  });

  it('recordClient writes nothing and answers false when no live session matches', async () => {
    const { db, queries } = createRecordingDb();

    expect(
      await db.transaction((tx) =>
        createSessionsRepository(db).recordClient(
          REALM_ID,
          SESSION_ID,
          CLIENT_ID,
          tx
        )
      )
    ).toBe(false);
    expect(statementsOf(queries)).toHaveLength(1);
  });

  it.each([
    [
      'listClientsForSession',
      '"session_clients"."session_id" = $3',
      SESSION_ID,
    ],
    ['listClientsForUser', '"sessions"."user_id" = $3', USER_ID],
    [
      'listSessionsForClient',
      '"session_clients"."oauth_client_id" = $3',
      CLIENT_ID,
    ],
  ] as const)(
    '%s reads the registry of the realm’s live sessions only, oldest first',
    async (method, filter, id) => {
      const query = await run(method);
      const text = query.text.toLowerCase();

      expect(text).toContain(
        'from "session_clients" inner join "sessions" on "sessions"."id" = "session_clients"."session_id"'
      );
      expect(text).toContain(
        'where ("sessions"."realm_id" = $1 and "sessions"."revoked_at" is null and ' +
          `"sessions"."expires_at" > $2 and ${filter})`
      );
      expect(text).toContain(
        'order by "session_clients"."first_seen_at" asc, "session_clients"."session_id" asc, "session_clients"."oauth_client_id" asc'
      );
      expect(query.values).toEqual([REALM_ID, NOW, id]);
    }
  );

  it('listActiveForUser lists the live sessions of one user in one realm, newest first', async () => {
    const query = await run('listActiveForUser');
    const text = query.text.toLowerCase();

    expect(text).toMatch(
      /"sessions"\."realm_id" = \$1 and "sessions"\."user_id" = \$2/
    );
    expect(text).toContain('"sessions"."revoked_at" is null');
    expect(text).toContain('"sessions"."expires_at" > $3');
    expect(text).toContain(
      'order by "sessions"."created_at" desc, "sessions"."id" desc'
    );
    expect(query.values).toEqual([REALM_ID, USER_ID, NOW]);
  });

  it('listNamingCredential lists the sessions of one user in one realm that name a credential, ended ones too (#1064)', async () => {
    const query = await run('listNamingCredential');
    const text = query.text.toLowerCase();
    const where = text.slice(text.indexOf(' where '));

    expect(where).toMatch(
      /"sessions"\."realm_id" = \$1 and "sessions"\."user_id" = \$2 and "sessions"\."new_credential_ids" @> \$3::jsonb/
    );
    // A session that ended still names what its sign-in opened.
    expect(where).not.toContain('revoked_at');
    expect(where).not.toContain('expires_at');
    expect(text).toContain(
      'order by "sessions"."created_at" desc, "sessions"."id" desc'
    );
    expect(query.values).toEqual([
      REALM_ID,
      USER_ID,
      JSON.stringify([CREDENTIAL_ID]),
    ]);
  });

  it('nameNewCredential appends a credential to one session of one user, once and within the bound (#1109)', async () => {
    const query = await run('nameNewCredential');
    const text = query.text.toLowerCase();

    // Appended unless named already, which leaves the list as it is.
    expect(text).toMatch(
      /^update "sessions" set "new_credential_ids" = case when "sessions"\."new_credential_ids" @> \$1::jsonb then "sessions"\."new_credential_ids" else "sessions"\."new_credential_ids" \|\| \$2::jsonb end where/
    );
    expect(text).toContain(
      'where ("sessions"."realm_id" = $3 and "sessions"."id" = $4 and "sessions"."user_id" = $5 and ' +
        '("sessions"."new_credential_ids" @> $6::jsonb or ' +
        'jsonb_array_length("sessions"."new_credential_ids") < $7))'
    );
    // A session that ended is named too: the families of its sign-in outlive it.
    expect(text).not.toContain('revoked_at');
    expect(text).not.toContain('expires_at');
    const named = JSON.stringify([CREDENTIAL_ID]);
    expect(query.values).toEqual([
      named,
      named,
      REALM_ID,
      SESSION_ID,
      USER_ID,
      named,
      16,
    ]);
  });
});

describe('session lists and bulk revocations (#550)', () => {
  beforeEach(() => {
    vi.useFakeTimers();
    vi.setSystemTime(NOW);
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  const AFTER = { createdAt: NOW - 60_000, id: SESSION_ID };

  it('listForUser reads one page of the user’s sessions in the realm, newest first, after a position', async () => {
    const { db, queries } = createRecordingDb();

    expect(
      await createSessionsRepository(db).listForUser(REALM_ID, USER_ID, {
        limit: 10,
        after: AFTER,
      })
    ).toEqual([]);

    expect(queries).toHaveLength(1);
    const text = defined(queries[0]).text.toLowerCase();
    expect(text).toContain('from "sessions" where');
    expect(text).not.toContain('join');
    expect(text).toContain(
      '"sessions"."realm_id" = $1 and "sessions"."user_id" = $2 and ' +
        '("sessions"."created_at" < $3 or ("sessions"."created_at" = $4 and "sessions"."id" < $5))'
    );
    expect(text).toContain(
      'order by "sessions"."created_at" desc, "sessions"."id" desc limit $6'
    );
    expect(queries[0]?.values).toEqual([
      REALM_ID,
      USER_ID,
      NOW - 60_000,
      NOW - 60_000,
      SESSION_ID,
      10,
    ]);
  });

  it('listLiveForUser reads one page of the user’s live sessions in the realm, most recently used first, after a position (#1110)', async () => {
    const { db, queries } = createRecordingDb();

    expect(
      await createSessionsRepository(db).listLiveForUser(REALM_ID, USER_ID, {
        limit: 10,
        now: NOW,
        defaultMaxLifespanMs: 86_400_000,
        after: { lastSeenAt: NOW - 60_000, id: SESSION_ID },
      })
    ).toEqual([]);

    expect(queries).toHaveLength(1);
    const text = defined(queries[0]).text.toLowerCase();
    expect(text).toContain(
      'inner join "realms" on "realms"."id" = "sessions"."realm_id"'
    );
    expect(text).toContain(
      '"sessions"."realm_id" = $1 and "sessions"."user_id" = $2 and "sessions"."revoked_at" is null'
    );
    // Both ends, as revokeLapsedBatch judges them, and both left behind.
    expect(text).toContain(
      'least("sessions"."expires_at", "sessions"."created_at" + coalesce("realms"."sso_max_lifespan" * 1000, $3::bigint)) > $4::bigint'
    );
    // A browser session's idle end alone: a logout-only one has none (#1144),
    // and a realm without an idle limit gives NULL.
    expect(text).toContain(`(${IDLE_END} is null or ${IDLE_END} > $5::bigint)`);
    expect(text).toContain(
      '("sessions"."last_seen_at" < $6 or ("sessions"."last_seen_at" = $7 and "sessions"."id" < $8))'
    );
    expect(text).toContain(
      'order by "sessions"."last_seen_at" desc, "sessions"."id" desc limit $9'
    );
    expect(queries[0]?.values).toEqual([
      REALM_ID,
      USER_ID,
      86_400_000,
      NOW,
      NOW,
      NOW - 60_000,
      NOW - 60_000,
      SESSION_ID,
      10,
    ]);
  });

  it('countLiveForUser counts the sessions listLiveForUser lists, by the same rule (#692)', async () => {
    const { db, queries } = createRecordingDb();
    const repo = createSessionsRepository(db);
    const at = { now: NOW, defaultMaxLifespanMs: 86_400_000 };

    expect(await repo.countLiveForUser(REALM_ID, USER_ID, at)).toBe(0);
    await repo.listLiveForUser(REALM_ID, USER_ID, { ...at, limit: 10 });

    const where = (text: string) =>
      /where (.*?)(?: order by .*)?$/s.exec(text)?.[1];
    expect(queries[0]?.text).toMatch(
      /^select count\(\*\) from "sessions" inner join "realms"/
    );
    expect(where(defined(queries[0]).text)).toBe(
      where(defined(queries[1]).text)
    );
    expect(queries[0]?.values).toEqual([
      REALM_ID,
      USER_ID,
      86_400_000,
      NOW,
      NOW,
    ]);
  });

  it('listLiveForRealm reads one page of the realm’s live sessions, newest first, by listLiveForUser’s rule (#1510)', async () => {
    const { db, queries } = createRecordingDb();
    const at = { now: NOW, defaultMaxLifespanMs: 86_400_000 };

    await createSessionsRepository(db).listLiveForRealm(REALM_ID, {
      ...at,
      limit: 10,
      after: { createdAt: NOW - 60_000, id: SESSION_ID },
    });

    const text = defined(queries[0]).text.toLowerCase();
    expect(text).toContain(
      'where (("sessions"."realm_id" = $1 and "sessions"."revoked_at" is null'
    );
    expect(text).toContain(`(${IDLE_END} is null or ${IDLE_END} > $4::bigint)`);
    expect(text).toContain(
      '("sessions"."created_at" < $5 or ("sessions"."created_at" = $6 and "sessions"."id" < $7))'
    );
    expect(text).toMatch(
      /order by "sessions"\."created_at" desc, "sessions"\."id" desc limit \$8$/
    );
  });

  it('listEndedForRealm reads the realm’s ended sessions, the last one ended first (#1510)', async () => {
    const { db, queries } = createRecordingDb();

    await createSessionsRepository(db).listEndedForRealm(REALM_ID, {
      limit: 5,
      after: { revokedAt: NOW - 1, id: SESSION_ID },
    });

    const text = defined(queries[0]).text.toLowerCase();
    expect(text).toContain('"realm_id" = $1');
    expect(text).toContain('"revoked_at" is not null');
    expect(text).toMatch(
      /order by "sessions"\."revoked_at" desc, "sessions"\."id" desc limit \$5$/
    );
    expect(queries[0]?.values).toEqual([
      REALM_ID,
      NOW - 1,
      NOW - 1,
      SESSION_ID,
      5,
    ]);
  });

  it('listLogoutDeliveries reads through the function of migration 0127, and no more sessions than it does (#1510)', async () => {
    const { db, queries } = createRecordingDb((text) =>
      text.includes('session_logout_deliveries')
        ? [
            {
              session_id: SESSION_ID,
              client_id: 'app',
              queued_at: String(NOW),
              status: 'failed',
              attempt_count: 3,
              next_attempt_at: String(NOW + 1),
              last_status_code: 503,
              last_error_class: 'http_status',
              finished_at: String(NOW + 2),
            },
            {
              session_id: SESSION_ID,
              client_id: 'other',
              queued_at: String(NOW),
              status: null,
              attempt_count: null,
              next_attempt_at: null,
              last_status_code: null,
              last_error_class: null,
              finished_at: null,
            },
          ]
        : undefined
    );
    const repo = createSessionsRepository(db);

    expect(await repo.listLogoutDeliveries(REALM_ID, [SESSION_ID])).toEqual([
      {
        sessionId: SESSION_ID,
        clientId: 'app',
        queuedAt: NOW,
        delivery: {
          status: 'failed',
          attempts: 3,
          nextAttemptAt: NOW + 1,
          lastStatusCode: 503,
          lastErrorClass: 'http_status',
          finishedAt: NOW + 2,
        },
      },
      {
        sessionId: SESSION_ID,
        clientId: 'other',
        queuedAt: NOW,
        delivery: null,
      },
    ]);
    expect(queries[0]?.values).toEqual([REALM_ID, [SESSION_ID]]);
    expect(await repo.listLogoutDeliveries(REALM_ID, [])).toEqual([]);
    expect(queries).toHaveLength(1);
    await expect(
      repo.listLogoutDeliveries(
        REALM_ID,
        Array.from(
          { length: SESSION_LOGOUT_DELIVERIES_MAX + 1 },
          () => SESSION_ID
        )
      )
    ).rejects.toThrow(RangeError);
  });

  it('listForClient reads the sessions whose registry names the client, in the realm', async () => {
    const { db, queries } = createRecordingDb();

    await createSessionsRepository(db).listForClient(REALM_ID, CLIENT_ID, {
      limit: 5,
    });

    const text = defined(queries[0]).text.toLowerCase();
    expect(text).toContain(
      'inner join "session_clients" on "session_clients"."session_id" = "sessions"."id"'
    );
    // A session a previous release revoked may keep registry rows: it is
    // not listed.
    expect(text).toContain(
      'where ("sessions"."realm_id" = $1 and ("session_clients"."oauth_client_id" = $2 and "sessions"."revoked_at" is null))'
    );
    expect(queries[0]?.values).toEqual([REALM_ID, CLIENT_ID, 5]);
  });

  it('a list reads the registry of the sessions on the page, with their clients', async () => {
    const { db, queries } = createRecordingDb((text) => {
      const lower = text.toLowerCase();
      if (lower.includes('from "sessions"')) return [LIVE_ROW];
      if (lower.includes('from "session_clients"')) {
        return [[SESSION_ID, CLIENT_ID, String(NOW - 1_000)]];
      }
      if (lower.includes('from "oauth_clients"'))
        return [[CLIENT_ID, REALM_ID, 'app', 'App']];
      return undefined;
    });

    const [listed] = await createSessionsRepository(db).listForUser(
      REALM_ID,
      USER_ID,
      {
        limit: 10,
      }
    );
    assert.isDefined(listed);

    expect(listed.session.id).toBe(SESSION_ID);
    expect(listed.clients).toEqual([
      {
        sessionId: SESSION_ID,
        oauthClientId: CLIENT_ID,
        firstSeenAt: NOW - 1_000,
        clientId: 'app',
        clientName: 'App',
      },
    ]);
    expect(queries[1]?.text.toLowerCase()).toContain(
      'where "session_clients"."session_id" = any($1::uuid[])'
    );
    expect(queries[1]?.values).toEqual([[SESSION_ID]]);
  });

  it('a list shows a revoked session without clients, and reads no registry row for it', async () => {
    const { db, queries } = createRecordingDb((text) =>
      text.toLowerCase().includes('from "sessions"') ? [SESSION_ROW] : undefined
    );

    const [listed] = await createSessionsRepository(db).listForUser(
      REALM_ID,
      USER_ID,
      {
        limit: 10,
      }
    );
    assert.isDefined(listed);

    expect(listed.session.revokedReason).toBe('sign_out');
    expect(listed.clients).toEqual([]);
    expect(queries).toHaveLength(1);
  });

  it('revokeForUser locks the user’s unrevoked sessions in id order, then ends them as revoke ends one', async () => {
    const { db, queries } = createRecordingDb((text) => {
      const lower = text.toLowerCase();
      if (lower.startsWith('select "id" from "sessions"'))
        return [[SESSION_ID]];
      if (lower.startsWith('update "sessions"')) return [SESSION_ROW];
      return undefined;
    });

    const ended = await createSessionsRepository(db).revokeForUser(
      REALM_ID,
      USER_ID,
      'reset',
      {
        exceptId: OTHER_SESSION,
        createdBefore: NOW - 1_000,
      }
    );

    expect(ended.map((session) => session.session.id)).toEqual([SESSION_ID]);
    expect(
      queries.map((query) =>
        query.text.toLowerCase().split(' ').slice(0, 3).join(' ')
      )
    ).toEqual([
      'begin isolation level',
      'select "id" from',
      'update "sessions" set',
      'delete from "session_clients"',
      'update "authorization_codes" set',
      'commit',
    ]);
    expect(queries[0]?.text.toLowerCase()).toBe(
      'begin isolation level read committed'
    );
    const lock = defined(queries[1]);
    expect(lock.text.toLowerCase()).toContain(
      'where ("sessions"."revoked_at" is null and ("sessions"."realm_id" = $1 and ' +
        '"sessions"."user_id" = $2 and "sessions"."id" <> $3 and "sessions"."created_at" < $4))'
    );
    expect(lock.text.toLowerCase().trim()).toMatch(
      /order by "sessions"\."id" asc for update$/
    );
    expect(lock.values).toEqual([
      REALM_ID,
      USER_ID,
      OTHER_SESSION,
      NOW - 1_000,
    ]);
    const update = defined(queries[2]);
    expect(update.text.toLowerCase()).toContain(
      'set "revoked_at" = $1, "revoked_reason" = $2'
    );
    expect(update.text.toLowerCase()).toContain(
      'where ("sessions"."id" = any($3::uuid[]) and "sessions"."revoked_at" is null)'
    );
    expect(update.values).toEqual([NOW, 'reset', [SESSION_ID]]);
  });

  it('revokeForUser writes nothing more when it locks no session', async () => {
    const { db, queries } = createRecordingDb();

    expect(
      await createSessionsRepository(db).revokeForUser(
        REALM_ID,
        USER_ID,
        'sign_out_everywhere'
      )
    ).toEqual([]);
    expect(statementsOf(queries)).toHaveLength(1);
  });

  it.each(['repeatable read', 'serializable'])(
    'revokeForUser refuses a caller’s transaction at %s and writes nothing',
    async (level) => {
      const { db, queries } = createRecordingDb(isolationLevel(level));

      await expect(
        db.transaction((tx) =>
          createSessionsRepository(db).revokeForUser(
            REALM_ID,
            USER_ID,
            'sign_out_everywhere',
            {},
            tx
          )
        )
      ).rejects.toThrow(
        'sessions.revokeForUser needs a READ COMMITTED transaction'
      );
      expect(
        queries.some((query) => /^(update|delete)\b/i.test(query.text.trim()))
      ).toBe(false);
    }
  );

  it('revokeRealmBatch locks one batch of the realm in id order after the last one, created by the run’s start', async () => {
    const { db, queries } = createRecordingDb((text) =>
      text.toLowerCase().startsWith('select "id" from "sessions"')
        ? [[SESSION_ID], [OTHER_SESSION]]
        : undefined
    );

    const batch = await createSessionsRepository(db).revokeRealmBatch(
      REALM_ID,
      'key_retired',
      {
        after: SESSION_ID,
        createdThrough: NOW - 5,
        activeSince: NOW - 3_600_000,
        limit: 2,
      }
    );

    // The recording client answers the UPDATE with no row: the batch still
    // reports what it selected, and the next one starts after it.
    expect(batch).toEqual({ ended: [], last: OTHER_SESSION, selected: 2 });
    const lock = defined(statementsOf(queries)[0]);
    expect(lock.text.toLowerCase()).toContain(
      'where ("sessions"."revoked_at" is null and ("sessions"."realm_id" = $1 and ' +
        '"sessions"."id" > $2 and "sessions"."created_at" <= $3 and "sessions"."last_seen_at" >= $4))'
    );
    expect(lock.text.toLowerCase().trim()).toMatch(
      /order by "sessions"\."id" asc limit \$5 for update$/
    );
    expect(lock.values).toEqual([
      REALM_ID,
      SESSION_ID,
      NOW - 5,
      NOW - 3_600_000,
      2,
    ]);
    expect(queries[0]?.text.toLowerCase()).toBe(
      'begin isolation level read committed'
    );
  });

  it('revokeRealmBatch reports an empty batch, which ends the run', async () => {
    const { db } = createRecordingDb();

    expect(
      await createSessionsRepository(db).revokeRealmBatch(REALM_ID, 'admin', {
        createdThrough: NOW,
        limit: 500,
      })
    ).toEqual({ ended: [], last: null, selected: 0 });
  });

  it('revokeLapsedBatch judges both ends with the realm’s lifetimes and SESSION_COOKIE_TTL, and marks the sessions at the batch’s time', async () => {
    const { db, queries } = createRecordingDb((text) =>
      text.toLowerCase().startsWith('select "sessions"."id"')
        ? [[SESSION_ID]]
        : undefined
    );

    await createSessionsRepository(db).revokeLapsedBatch({
      now: NOW,
      defaultMaxLifespanMs: 86_400_000,
      limit: 50,
    });

    const [lock, update] = statementsOf(queries).map((query) => ({
      ...query,
      text: query.text.toLowerCase(),
    }));
    assert.isDefined(lock);
    assert.isDefined(update);
    expect(lock.text).toContain(
      'inner join "realms" on "realms"."id" = "sessions"."realm_id"'
    );
    const absolute =
      'least("sessions"."expires_at", "sessions"."created_at" + coalesce("realms"."sso_max_lifespan" * 1000,';
    expect(lock.text).toContain(absolute);
    // A browser session's idle end alone: a logout-only one has none (#1144).
    expect(lock.text).toContain(`(${IDLE_END} is not null and ${IDLE_END} <=`);
    expect(lock.text.trim()).toMatch(/limit \$\d+ for update of "sessions"$/);
    expect(lock.values).toEqual(expect.arrayContaining([86_400_000, NOW, 50]));
    expect(update.text).toMatch(
      /^update "sessions" set "revoked_at" = \$1, "revoked_reason" = case when/
    );
    expect(update.values[0]).toBe(NOW);
    expect(update.text).toContain("then 'idle' else 'expired' end");
    expect(update.text).toContain('from "realms"');
    expect(update.text).toContain('returning');
  });

  it('deleteEnded selects rows revoked before the cut-off, then deletes them if that still holds', async () => {
    const { db, queries } = createRecordingDb((text) =>
      text.toLowerCase().startsWith('select') ? [[SESSION_ID]] : [[SESSION_ID]]
    );

    expect(
      await createSessionsRepository(db).deleteEnded({
        before: NOW,
        after: OTHER_SESSION,
        limit: 1,
      })
    ).toEqual({ deleted: 1, last: SESSION_ID, selected: 1 });

    const [select, remove] = queries.map((query) => ({
      ...query,
      text: query.text.toLowerCase(),
    }));
    assert.isDefined(select);
    assert.isDefined(remove);
    expect(select.text).toContain(
      'where ("sessions"."id" > $1 and "sessions"."revoked_at" < $2)'
    );
    expect(select.text).not.toContain('expires_at');
    expect(select.values).toEqual([OTHER_SESSION, NOW, 1]);
    expect(remove.text).toContain('delete from "sessions"');
    expect(remove.text).toContain(
      'where ("sessions"."id" = any($1::uuid[]) and "sessions"."revoked_at" < $2)'
    );
  });

  /** A recording client whose `UPDATE "sessions"` fails with `error` the first `times` times. */
  function failingUpdates(
    error: object,
    times: number,
    respond?: (text: string) => unknown[] | undefined
  ) {
    const { db, queries } = createRecordingDb(
      (text) =>
        respond?.(text) ??
        (text.toLowerCase().startsWith('select "id" from "sessions"')
          ? [[SESSION_ID]]
          : undefined)
    );
    let failures = 0;
    const client = (
      db as unknown as { $client: { query: (...args: unknown[]) => unknown } }
    ).$client;
    const query = client.query;
    client.query = (config: unknown, values?: unknown) => {
      const text =
        typeof config === 'string'
          ? config
          : ((config as { text?: string }).text ?? '');
      if (
        text.toLowerCase().startsWith('update "sessions"') &&
        failures < times
      ) {
        failures += 1;
        return Promise.reject(Object.assign(new Error('failed'), error));
      }
      return query(config, values);
    };
    return { db, queries, failures: () => failures };
  }

  it('runs a bulk revocation again when Postgres aborts it as a deadlock, up to three times', async () => {
    const twice = failingUpdates({ code: '40P01' }, 2);

    await createSessionsRepository(twice.db).revokeForUser(
      REALM_ID,
      USER_ID,
      'reset'
    );

    expect(twice.failures()).toBe(2);
    expect(
      twice.queries.filter((query) => /^rollback/i.test(query.text))
    ).toHaveLength(2);
    expect(
      twice.queries.filter((query) => /^commit/i.test(query.text))
    ).toHaveLength(1);

    const always = failingUpdates({ code: '40P01' }, 3);
    await expect(
      createSessionsRepository(always.db).revokeRealmBatch(REALM_ID, 'admin', {
        createdThrough: NOW,
        limit: 10,
      })
    ).rejects.toMatchObject({ cause: { code: '40P01' } });
    expect(always.failures()).toBe(3);
  });

  it('does not run a bulk revocation again for any other error, or inside a caller’s transaction', async () => {
    const other = failingUpdates({ code: '23503' }, 1);
    await expect(
      createSessionsRepository(other.db).revokeForUser(
        REALM_ID,
        USER_ID,
        'reset'
      )
    ).rejects.toMatchObject({ cause: { code: '23503' } });
    expect(other.failures()).toBe(1);

    const inCaller = failingUpdates(
      { code: '40P01' },
      1,
      isolationLevel('read committed')
    );
    await expect(
      inCaller.db.transaction((tx) =>
        createSessionsRepository(inCaller.db).revokeForUser(
          REALM_ID,
          USER_ID,
          'reset',
          {},
          tx
        )
      )
    ).rejects.toMatchObject({ cause: { code: '40P01' } });
    expect(inCaller.failures()).toBe(1);
  });
});
