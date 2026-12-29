/**
 * Real-Postgres integration tests for the browser session tables (issue
 * #468).
 *
 * The rules under test live in the DDL, so only a database can prove them:
 * the composite foreign key that keeps a session in its user's realm, the
 * cascades from users and clients, the CHECKs, and the partial index the
 * list-by-user query runs on. The sibling unit suite pins the SQL each
 * repository method sends.
 *
 * The client registry (issue #549) is proven here too: one row per session and
 * client, none for a session that is not live, revocation deleting the rows,
 * and the share lock that keeps a code minted during a revocation from
 * leaving a row behind.
 *
 * Requires Docker; self-skips without it, same as the sibling suites.
 */
import { monitorEventLoopDelay } from 'node:perf_hooks';

import { requireDockerOrSkip } from '@qauth-labs/shared-testing';
import { defined } from '@qauth-labs/shared-testing/defined';
import { drizzle } from 'drizzle-orm/node-postgres';
import type { Pool } from 'pg';
import {
  afterAll,
  assert,
  beforeAll,
  beforeEach,
  describe,
  expect,
  it,
} from 'vitest';

import type { NewSession, SessionsRepository } from '../../types';
import type { DbClient } from '../db';
import { type IntegrationDb, setupIntegrationDb } from './integration-setup';
import { createSessionsRepository } from './sessions.repository';

const HOUR = 3_600_000;

describe('sessions integration (real Postgres)', () => {
  let ctx: IntegrationDb | undefined;
  let dockerUp = false;
  let repo: SessionsRepository;

  beforeAll(async () => {
    dockerUp = await requireDockerOrSkip();
    if (!dockerUp) return;
    ctx = await setupIntegrationDb();
    repo = createSessionsRepository(ctx.database.db);
  }, 180_000);

  afterAll(async () => {
    await ctx?.teardown();
  });

  beforeEach(async (testCtx) => {
    if (!dockerUp || !ctx) {
      testCtx.skip();
      return;
    }
    await ctx.reset();
  });

  function pool(): Pool {
    if (!ctx) throw new Error('no ctx');
    return ctx.database.pool;
  }

  async function one(
    statement: string,
    params: unknown[] = []
  ): Promise<string> {
    const { rows } = await pool().query(statement, params);
    return rows[0].id as string;
  }

  async function seedRealm(): Promise<string> {
    return one(`INSERT INTO realms (name) VALUES ($1) RETURNING id`, [
      `realm-${Math.random().toString(36).slice(2)}`,
    ]);
  }

  async function seedUser(realmId: string): Promise<string> {
    return one(`INSERT INTO users (realm_id) VALUES ($1) RETURNING id`, [
      realmId,
    ]);
  }

  async function seedClient(realmId: string): Promise<string> {
    return one(
      `INSERT INTO oauth_clients (realm_id, client_id, client_secret_hash, name, redirect_uris)
       VALUES ($1, $2, 'h', 'app', '["https://app.example.com/cb"]')
       RETURNING id`,
      [realmId, `client-${Math.random().toString(36).slice(2)}`]
    );
  }

  function session(
    realmId: string,
    userId: string,
    overrides: Partial<NewSession> = {}
  ) {
    const now = Date.now();
    return {
      realmId,
      userId,
      authTime: now,
      amr: ['pwd'],
      ipAddress: '192.0.2.1',
      userAgent: 'test-agent',
      expiresAt: now + HOUR,
      ...overrides,
    };
  }

  async function count(
    table: string,
    where: string,
    params: unknown[]
  ): Promise<number> {
    const { rows } = await pool().query(
      `SELECT count(*)::int AS n FROM "${table}" WHERE ${where}`,
      params
    );
    return rows[0].n as number;
  }

  describe('realm binding', () => {
    it('refuses a session whose realm differs from its user realm', async () => {
      const realmA = await seedRealm();
      const realmB = await seedRealm();
      const userOfA = await seedUser(realmA);

      await expect(repo.create(session(realmB, userOfA))).rejects.toMatchObject(
        {
          cause: { code: '23503', constraint: 'sessions_user_realm_fk' },
        }
      );
      await expect(
        pool().query(
          `INSERT INTO sessions (realm_id, user_id, auth_time, expires_at) VALUES ($1, $2, 1, 2)`,
          [realmB, userOfA]
        )
      ).rejects.toMatchObject({
        code: '23503',
        constraint: 'sessions_user_realm_fk',
      });
      expect(await count('sessions', 'true', [])).toBe(0);
    });

    it('refuses to move a session to another realm, and a user with sessions to another realm', async () => {
      const realmA = await seedRealm();
      const realmB = await seedRealm();
      const user = await seedUser(realmA);
      const created = await repo.create(session(realmA, user));

      await expect(
        pool().query(`UPDATE sessions SET realm_id = $1 WHERE id = $2`, [
          realmB,
          created.id,
        ])
      ).rejects.toMatchObject({
        code: '23503',
        constraint: 'sessions_user_realm_fk',
      });
      await expect(
        pool().query(`UPDATE users SET realm_id = $1 WHERE id = $2`, [
          realmB,
          user,
        ])
      ).rejects.toMatchObject({
        code: '23503',
        constraint: 'sessions_user_realm_fk',
      });
    });

    it('finds, touches, ends and lists a session only in its own realm', async () => {
      const realmA = await seedRealm();
      const realmB = await seedRealm();
      const user = await seedUser(realmA);
      const created = await repo.create(session(realmA, user));

      expect(await repo.findById(realmB, created.id)).toBeUndefined();
      expect(await repo.updateLastSeen(realmB, created.id)).toBe(false);
      expect(await repo.revoke(realmB, created.id, 'admin')).toBeUndefined();
      expect(await repo.listActiveForUser(realmB, user)).toEqual([]);

      expect(await repo.findById(realmA, created.id)).toEqual(created);
    });
  });

  describe('cascades', () => {
    it('deleting a user deletes the user sessions and their client rows', async () => {
      const realm = await seedRealm();
      const user = await seedUser(realm);
      const other = await seedUser(realm);
      const client = await seedClient(realm);
      const gone = await repo.create(session(realm, user));
      const kept = await repo.create(session(realm, other));
      await pool().query(
        `INSERT INTO session_clients (session_id, oauth_client_id) VALUES ($1, $3), ($2, $3)`,
        [gone.id, kept.id, client]
      );

      await pool().query(`DELETE FROM users WHERE id = $1`, [user]);

      expect(await count('sessions', 'user_id = $1', [user])).toBe(0);
      expect(await count('session_clients', 'session_id = $1', [gone.id])).toBe(
        0
      );
      expect(await repo.findById(realm, kept.id)).toEqual(kept);
      expect(await count('session_clients', 'session_id = $1', [kept.id])).toBe(
        1
      );
    });

    it('deleting a client deletes its session_clients rows and keeps the sessions', async () => {
      const realm = await seedRealm();
      const user = await seedUser(realm);
      const gone = await seedClient(realm);
      const kept = await seedClient(realm);
      const created = await repo.create(session(realm, user));
      await pool().query(
        `INSERT INTO session_clients (session_id, oauth_client_id) VALUES ($1, $2), ($1, $3)`,
        [created.id, gone, kept]
      );

      await pool().query(`DELETE FROM oauth_clients WHERE id = $1`, [gone]);

      const { rows } = await pool().query(
        `SELECT oauth_client_id FROM session_clients WHERE session_id = $1`,
        [created.id]
      );
      expect(rows).toEqual([{ oauth_client_id: kept }]);
      expect(await repo.findById(realm, created.id)).toEqual(created);
    });

    it('deleting a realm deletes its sessions and their client rows', async () => {
      const realm = await seedRealm();
      const other = await seedRealm();
      const created = await repo.create(session(realm, await seedUser(realm)));
      const kept = await repo.create(session(other, await seedUser(other)));
      await pool().query(
        `INSERT INTO session_clients (session_id, oauth_client_id) VALUES ($1, $2)`,
        [created.id, await seedClient(realm)]
      );

      await pool().query(`DELETE FROM realms WHERE id = $1`, [realm]);

      expect(await count('sessions', 'realm_id = $1', [realm])).toBe(0);
      expect(
        await count('session_clients', 'session_id = $1', [created.id])
      ).toBe(0);
      expect(await repo.findById(other, kept.id)).toEqual(kept);
    });

    it('records a client once per session', async () => {
      const realm = await seedRealm();
      const user = await seedUser(realm);
      const client = await seedClient(realm);
      const created = await repo.create(session(realm, user));
      await pool().query(
        `INSERT INTO session_clients (session_id, oauth_client_id) VALUES ($1, $2)`,
        [created.id, client]
      );

      await expect(
        pool().query(
          `INSERT INTO session_clients (session_id, oauth_client_id) VALUES ($1, $2)`,
          [created.id, client]
        )
      ).rejects.toMatchObject({
        code: '23505',
        constraint: 'session_clients_pk',
      });
    });
  });

  it('ends all of a user’s sessions without holding the event loop, however many there are', async () => {
    const SESSIONS = 12_000;
    const realmId = await seedRealm();
    const userId = await seedUser(realmId);
    const clientId = await seedClient(realmId);
    await pool().query(
      `WITH made AS (
         INSERT INTO sessions (realm_id, user_id, auth_time, amr, expires_at)
         SELECT $1, $2, $3::bigint, '["pwd"]', $3::bigint + 3600000 FROM generate_series(1, $4::int)
         RETURNING id
       )
       INSERT INTO session_clients (session_id, oauth_client_id) SELECT id, $5 FROM made`,
      [realmId, userId, Date.now(), SESSIONS, clientId]
    );

    const delay = monitorEventLoopDelay({ resolution: 10 });
    delay.enable();
    const ended = await repo.revokeForUser(
      realmId,
      userId,
      'sign_out_everywhere'
    );
    // One more turn, so a stop that ended with the call is counted.
    await new Promise((resolve) => setTimeout(resolve, 50));
    delay.disable();

    expect(ended).toHaveLength(SESSIONS);
    expect(ended.every(({ clients }) => clients.length === 1)).toBe(true);
    expect(await count('session_clients', 'true', [])).toBe(0);
    expect(delay.max / 1e6).toBeLessThan(2_000);
  }, 120_000);

  describe('checks', () => {
    async function seedSession(): Promise<string> {
      const realm = await seedRealm();
      const user = await seedUser(realm);
      return (await repo.create(session(realm, user))).id;
    }

    it('accepts every listed revocation reason and refuses any other', async () => {
      const id = await seedSession();
      for (const reason of [
        'sign_out',
        'sign_out_everywhere',
        'admin',
        'reset',
        'key_retired',
        'browser_limit',
        'idle',
        'expired',
        'account_disabled',
      ]) {
        await pool().query(
          `UPDATE sessions SET revoked_at = 1, revoked_reason = $2 WHERE id = $1`,
          [id, reason]
        );
      }
      await expect(
        pool().query(
          `UPDATE sessions SET revoked_at = 1, revoked_reason = 'logout' WHERE id = $1`,
          [id]
        )
      ).rejects.toMatchObject({
        code: '23514',
        constraint: 'sessions_revoked_reason_valid',
      });
    });

    it('sets revoked_at and revoked_reason together', async () => {
      const id = await seedSession();

      await expect(
        pool().query(`UPDATE sessions SET revoked_at = 1 WHERE id = $1`, [id])
      ).rejects.toMatchObject({
        code: '23514',
        constraint: 'sessions_revoked_pair',
      });
      await expect(
        pool().query(
          `UPDATE sessions SET revoked_reason = 'admin' WHERE id = $1`,
          [id]
        )
      ).rejects.toMatchObject({
        code: '23514',
        constraint: 'sessions_revoked_pair',
      });
    });

    it('takes amr as an array and assurance_level as substantial, high or NULL', async () => {
      const id = await seedSession();

      await expect(
        pool().query(`UPDATE sessions SET amr = '"pwd"' WHERE id = $1`, [id])
      ).rejects.toMatchObject({
        code: '23514',
        constraint: 'sessions_amr_is_array',
      });
      await expect(
        pool().query(
          `UPDATE sessions SET assurance_level = 'low' WHERE id = $1`,
          [id]
        )
      ).rejects.toMatchObject({
        code: '23514',
        constraint: 'sessions_assurance_level_valid',
      });
      for (const level of ['substantial', 'high', null]) {
        await pool().query(
          `UPDATE sessions SET assurance_level = $2 WHERE id = $1`,
          [id, level]
        );
      }
    });

    it('requires auth_time', async () => {
      const realm = await seedRealm();
      const user = await seedUser(realm);

      await expect(
        pool().query(
          `INSERT INTO sessions (realm_id, user_id, expires_at) VALUES ($1, $2, 1)`,
          [realm, user]
        )
      ).rejects.toMatchObject({ code: '23502', column: 'auth_time' });
    });
  });

  describe('repository', () => {
    it('creates a live session with a uuidv7 id and the given authentication', async () => {
      const realm = await seedRealm();
      const user = await seedUser(realm);
      const input = session(realm, user, {
        authTime: 1_800_000_000_000,
        amr: ['hwk', 'user'],
        assuranceLevel: 'high',
      });

      const created = await repo.create(input);

      expect(created.id).toMatch(
        /^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-/
      );
      expect(created).toMatchObject({
        realmId: realm,
        userId: user,
        authTime: 1_800_000_000_000,
        amr: ['hwk', 'user'],
        assuranceLevel: 'high',
        ipAddress: '192.0.2.1',
        userAgent: 'test-agent',
        expiresAt: input.expiresAt,
        revokedAt: null,
        revokedReason: null,
      });
    });

    it('writes last_seen_at at most once per interval, and never on an ended session', async () => {
      const realm = await seedRealm();
      const user = await seedUser(realm);
      const created = await repo.create(session(realm, user));
      await pool().query(
        `UPDATE sessions SET last_seen_at = $2 WHERE id = $1`,
        [created.id, Date.now() - 2 * 60_000]
      );

      // Several nodes touch the session in the same interval: one writes.
      const writes = await Promise.all(
        Array.from({ length: 5 }, () =>
          repo.updateLastSeen(realm, created.id, { minIntervalMs: 60_000 })
        )
      );
      expect(writes.filter(Boolean)).toHaveLength(1);
      const seen = (await repo.findById(realm, created.id))?.lastSeenAt ?? 0;
      expect(Date.now() - seen).toBeLessThan(60_000);

      const expired = await repo.create(
        session(realm, user, { expiresAt: Date.now() - 1 })
      );
      expect(await repo.updateLastSeen(realm, expired.id)).toBe(false);

      await repo.revoke(realm, created.id, 'sign_out');
      expect(await repo.updateLastSeen(realm, created.id)).toBe(false);
    });

    it('revokes a session once and keeps the first reason', async () => {
      const realm = await seedRealm();
      const user = await seedUser(realm);
      const created = await repo.create(session(realm, user));

      const ended = await repo.revoke(realm, created.id, 'sign_out_everywhere');
      expect(ended?.session).toMatchObject({
        id: created.id,
        revokedReason: 'sign_out_everywhere',
      });
      expect(ended?.session.revokedAt).toEqual(expect.any(Number));
      expect(ended?.clients).toEqual([]);

      expect(await repo.revoke(realm, created.id, 'admin')).toBeUndefined();
      expect(await repo.findById(realm, created.id)).toEqual(ended?.session);
    });

    it('lists only the user live sessions, newest first', async () => {
      const realm = await seedRealm();
      const user = await seedUser(realm);
      const other = await seedUser(realm);
      const older = await repo.create(session(realm, user));
      const newer = await repo.create(session(realm, user));
      const revoked = await repo.create(session(realm, user));
      await repo.revoke(realm, revoked.id, 'sign_out');
      await repo.create(session(realm, user, { expiresAt: Date.now() - 1 }));
      await repo.create(session(realm, other));

      const listed = await repo.listActiveForUser(realm, user);

      expect(listed.map((s) => s.id)).toEqual([newer.id, older.id]);
    });
  });

  describe('active-session index', () => {
    /** Every index a plan node scans, depth first. */
    function indexNames(plan: Record<string, unknown>): string[] {
      const own =
        typeof plan['Index Name'] === 'string'
          ? [plan['Index Name'] as string]
          : [];
      const children =
        (plan['Plans'] as Record<string, unknown>[] | undefined) ?? [];
      return [...own, ...children.flatMap(indexNames)];
    }

    function nodeTypes(plan: Record<string, unknown>): string[] {
      const children =
        (plan['Plans'] as Record<string, unknown>[] | undefined) ?? [];
      return [plan['Node Type'] as string, ...children.flatMap(nodeTypes)];
    }

    it('serves the list-by-user query', async () => {
      // Two realms of 500 users, each with ten sessions of which eight are
      // revoked: enough rows that the planner prefers an index, and enough
      // revoked ones that the partial index is the narrower choice.
      const realmA = await seedRealm();
      const realmB = await seedRealm();
      const now = Date.now();
      for (const realm of [realmA, realmB]) {
        await pool().query(
          `INSERT INTO users (realm_id) SELECT $1 FROM generate_series(1, 500)`,
          [realm]
        );
      }
      await pool().query(
        `INSERT INTO sessions (realm_id, user_id, auth_time, expires_at, revoked_at, revoked_reason)
         SELECT u.realm_id, u.id, $1, $2,
                CASE WHEN g <= 8 THEN $1::bigint END,
                CASE WHEN g <= 8 THEN 'sign_out' END
           FROM users u CROSS JOIN generate_series(1, 10) g`,
        [now, now + HOUR]
      );
      await pool().query('ANALYZE users; ANALYZE sessions');
      const user = await one(
        `SELECT id FROM users WHERE realm_id = $1 LIMIT 1`,
        [realmA]
      );

      // Run the repository's own statement through a client that records it.
      const captured: { text: string; values: unknown[] }[] = [];
      const recording = {
        query: (
          config: { text: string; values?: unknown[] },
          values?: unknown[]
        ) => {
          captured.push({
            text: config.text,
            values: config.values ?? values ?? [],
          });
          return pool().query(config, values);
        },
      };
      const recorded = createSessionsRepository(
        drizzle(recording as unknown as Pool) as unknown as DbClient
      );
      expect(await recorded.listActiveForUser(realmA, user)).toHaveLength(2);
      expect(captured).toHaveLength(1);

      const { rows } = await pool().query(
        `EXPLAIN (FORMAT JSON) ${defined(captured[0]).text}`,
        defined(captured[0]).values
      );
      const plan = rows[0]['QUERY PLAN'][0].Plan as Record<string, unknown>;

      expect(indexNames(plan)).toEqual(['idx_sessions_realm_user_active']);
      expect(nodeTypes(plan)).not.toContain('Seq Scan');
    });
  });

  describe('the sweep’s and the purge’s indexes (#913)', () => {
    const DAY = 24 * HOUR;

    interface Scan {
      readonly node: string;
      readonly relation: string | undefined;
      readonly index: string | undefined;
      /** The part of the condition the index itself answers. */
      readonly bound: string | undefined;
    }

    /** Every scan of a plan, depth first: its node type, its table, its index and its bound. */
    function scansOf(plan: Record<string, unknown>): Scan[] {
      const node = plan['Node Type'] as string;
      const own: Scan[] = node.endsWith('Scan')
        ? [
            {
              node,
              relation: plan['Relation Name'] as string | undefined,
              index: plan['Index Name'] as string | undefined,
              bound: plan['Index Cond'] as string | undefined,
            },
          ]
        : [];
      const children =
        (plan['Plans'] as Record<string, unknown>[] | undefined) ?? [];
      return [...own, ...children.flatMap(scansOf)];
    }

    /** The indexes of `sessions` a plan scans. */
    function sessionIndexesOf(scans: Scan[]): string[] {
      return scans
        .map((scan) => scan.index)
        .filter(
          (index): index is string =>
            index !== undefined &&
            (index.startsWith('idx_sessions_') || index === 'sessions_pkey')
        );
    }

    /**
     * One realm's sessions as a deployment holds them between two runs: per
     * user of a thousand, twenty sessions ended within the retention and two
     * live, one of them past its end, which the next sweep marks; and for one
     * user in fifty, a session ended before the retention, which the next
     * purge deletes. ANALYZEd, so the planner sees those proportions.
     */
    async function seedDeployment(now: number): Promise<void> {
      const realm = await seedRealm();
      await pool().query(
        `INSERT INTO users (realm_id) SELECT $1 FROM generate_series(1, 1000)`,
        [realm]
      );
      await pool().query(
        `INSERT INTO sessions (realm_id, user_id, auth_time, expires_at, revoked_at, revoked_reason)
         SELECT u.realm_id, u.id, $1::bigint,
                CASE WHEN g = 21 THEN $1::bigint - 1 ELSE $1::bigint + $3::bigint END,
                CASE WHEN g <= 20 THEN $1::bigint - g * $3::bigint
                     WHEN g = 23 THEN $1::bigint - 31 * $4::bigint END,
                CASE WHEN g <= 20 OR g = 23 THEN 'sign_out' END
           FROM (SELECT id, realm_id, row_number() OVER (ORDER BY id) AS n
                   FROM users WHERE realm_id = $2) u
          CROSS JOIN generate_series(1, 23) g
          WHERE g <= 22 OR u.n % 50 = 0`,
        [now, realm, HOUR, DAY]
      );
      await pool().query('ANALYZE users; ANALYZE realms; ANALYZE sessions');
    }

    /**
     * A sessions repository on one connection of its own that records every
     * statement it sends, so a test can EXPLAIN the repository's own SQL.
     * Its transactions run on that connection too.
     */
    async function recordingRepository<T>(
      use: (
        recorded: SessionsRepository,
        captured: { text: string; values: unknown[] }[]
      ) => Promise<T>
    ): Promise<T> {
      const client = await pool().connect();
      try {
        const captured: { text: string; values: unknown[] }[] = [];
        const recording = {
          query: (
            config: { text: string; values?: unknown[] },
            values?: unknown[]
          ) => {
            captured.push({
              text: config.text,
              values: config.values ?? values ?? [],
            });
            return client.query(config, values);
          },
        };
        return await use(
          createSessionsRepository(
            drizzle(recording as unknown as Pool) as unknown as DbClient
          ),
          captured
        );
      } finally {
        client.release();
      }
    }

    async function planOf(statement: {
      text: string;
      values: unknown[];
    }): Promise<Record<string, unknown>> {
      const { rows } = await pool().query(
        `EXPLAIN (FORMAT JSON) ${statement.text}`,
        statement.values
      );
      return rows[0]['QUERY PLAN'][0].Plan as Record<string, unknown>;
    }

    it('the sweep reads the live sessions in id order through idx_sessions_active_id, not the table', async () => {
      const now = Date.now();
      await seedDeployment(now);

      const select = await recordingRepository(async (recorded, captured) => {
        const batch = await recorded.revokeLapsedBatch({
          now,
          defaultMaxLifespanMs: 4 * HOUR,
          limit: 100,
        });
        expect(batch.ended).toHaveLength(100);
        expect(
          batch.ended.every(
            ({ session }) => session.revokedReason === 'expired'
          )
        ).toBe(true);
        return captured.find((statement) =>
          /^select\b[\s\S]*\bfor update\b/i.test(statement.text)
        );
      });
      if (select === undefined)
        throw new Error('the sweep sent no locking select');

      const scans = scansOf(await planOf(select));
      expect(sessionIndexesOf(scans)).toEqual(['idx_sessions_active_id']);
      expect(
        scans.filter(
          (scan) => scan.relation === 'sessions' && scan.node === 'Seq Scan'
        )
      ).toEqual([]);
    });

    it('the purge reads only the sessions ended before the cut-off, through an index bounded by it', async () => {
      const now = Date.now();
      await seedDeployment(now);

      const select = await recordingRepository(async (recorded, captured) => {
        const batch = await recorded.deleteEnded({
          before: now - 30 * DAY,
          limit: 100,
        });
        expect(batch.deleted).toBe(20);
        return captured.find((statement) => /^select\b/i.test(statement.text));
      });
      if (select === undefined) throw new Error('the purge sent no select');

      const scans = scansOf(await planOf(select));
      // Its own index, or the one of a realm's ended sessions (#1510): that one
      // holds the id the purge selects as well, so where there are few realms
      // Postgres skips from realm to realm in it and reads no table row.
      const [index, ...others] = sessionIndexesOf(scans);
      expect([
        'idx_sessions_revoked_at',
        'idx_sessions_realm_revoked',
      ]).toContain(index);
      expect(others).toEqual([]);
      expect(scans.find((scan) => scan.index === index)?.bound).toMatch(
        /\brevoked_at < /
      );
      expect(scans.map((scan) => scan.node)).not.toContain('Seq Scan');
    });
  });

  describe('client registry (#549)', () => {
    function db(): DbClient {
      if (!ctx) throw new Error('no ctx');
      return ctx.database.db;
    }

    /** `recordClient` in a transaction of its own, as a code mint runs it. */
    function record(
      realmId: string,
      sessionId: string,
      clientId: string
    ): Promise<boolean> {
      return db().transaction((tx) =>
        repo.recordClient(realmId, sessionId, clientId, tx)
      );
    }

    async function registry(
      sessionId: string
    ): Promise<{ oauth_client_id: string }[]> {
      const { rows } = await pool().query(
        `SELECT oauth_client_id FROM session_clients WHERE session_id = $1 ORDER BY oauth_client_id`,
        [sessionId]
      );
      return rows;
    }

    it('records a client once per live session and keeps the first time', async () => {
      const realm = await seedRealm();
      const created = await repo.create(session(realm, await seedUser(realm)));
      const client = await seedClient(realm);

      expect(await record(realm, created.id, client)).toBe(true);
      const [first] = await repo.listClientsForSession(realm, created.id);
      expect(await record(realm, created.id, client)).toBe(true);

      expect(await repo.listClientsForSession(realm, created.id)).toEqual([
        first,
      ]);
      expect(first).toEqual({
        sessionId: created.id,
        oauthClientId: client,
        firstSeenAt: expect.any(Number),
      });
    });

    it('records nothing for a revoked or expired session, one of another realm, or a client of another realm', async () => {
      const realm = await seedRealm();
      const other = await seedRealm();
      const user = await seedUser(realm);
      const client = await seedClient(realm);
      const foreignClient = await seedClient(other);
      const revoked = await repo.create(session(realm, user));
      await repo.revoke(realm, revoked.id, 'sign_out');
      const expired = await repo.create(
        session(realm, user, { expiresAt: Date.now() - 1 })
      );
      const live = await repo.create(session(realm, user));

      expect(await record(realm, revoked.id, client)).toBe(false);
      expect(await record(realm, expired.id, client)).toBe(false);
      expect(await record(other, live.id, client)).toBe(false);
      expect(await record(realm, live.id, foreignClient)).toBe(false);
      expect(await count('session_clients', 'true', [])).toBe(0);
      // The live session and a client of its realm: recorded.
      expect(await record(realm, live.id, client)).toBe(true);
    });

    it('revoking a session deletes and returns its rows, and leaves other sessions’ rows', async () => {
      const realm = await seedRealm();
      const user = await seedUser(realm);
      const clientA = await seedClient(realm);
      const clientB = await seedClient(realm);
      const ended = await repo.create(session(realm, user));
      const kept = await repo.create(session(realm, user));
      await record(realm, ended.id, clientA);
      await record(realm, ended.id, clientB);
      await record(realm, kept.id, clientA);

      const revoked = await repo.revoke(realm, ended.id, 'sign_out');
      expect(revoked?.session.id).toBe(ended.id);
      expect(revoked?.clients.map((row) => row.oauthClientId).sort()).toEqual(
        [clientA, clientB].sort()
      );
      expect(revoked?.clients.every((row) => row.sessionId === ended.id)).toBe(
        true
      );

      expect(await registry(ended.id)).toEqual([]);
      expect(await registry(kept.id)).toEqual([{ oauth_client_id: clientA }]);
      // The session row stays, soft-ended, until a purge deletes it.
      expect(await repo.findById(realm, ended.id)).toMatchObject({
        revokedReason: 'sign_out',
      });
    });

    it('a revocation that waits on a code mint deletes and returns the row the mint wrote', async () => {
      const realm = await seedRealm();
      const created = await repo.create(session(realm, await seedUser(realm)));
      const client = await seedClient(realm);
      let revocation: ReturnType<SessionsRepository['revoke']> | undefined;

      await db().transaction(async (tx) => {
        expect(await repo.recordClient(realm, created.id, client, tx)).toBe(
          true
        );
        revocation = repo.revoke(realm, created.id, 'sign_out');
        // The revocation's UPDATE queues behind the share lock this
        // transaction holds.
        await waitForLockWait();
      });
      const revoked = await revocation;
      expect(revoked?.session.id).toBe(created.id);
      // The client the mint served is in the list back-channel logout reads.
      expect(revoked?.clients).toEqual([
        {
          sessionId: created.id,
          oauthClientId: client,
          firstSeenAt: expect.any(Number),
          clientId: expect.stringMatching(/^client-/),
          clientName: 'app',
        },
      ]);

      expect(await registry(created.id)).toEqual([]);
    });

    it('a code mint that waits on a revocation records nothing', async () => {
      const realm = await seedRealm();
      const created = await repo.create(session(realm, await seedUser(realm)));
      const client = await seedClient(realm);
      let mint: Promise<boolean> | undefined;

      await db().transaction(async (tx) => {
        expect(
          (await repo.revoke(realm, created.id, 'sign_out', {}, tx))?.session.id
        ).toBe(created.id);
        mint = record(realm, created.id, client);
        await waitForLockWait();
      });

      expect(await mint).toBe(false);
      expect(await registry(created.id)).toEqual([]);
    });

    /** Resolve once some backend is waiting on a row lock. */
    async function waitForLockWait(): Promise<void> {
      const deadline = Date.now() + 10_000;
      while (Date.now() < deadline) {
        const { rows } = await pool().query(
          `SELECT count(*)::int AS n FROM pg_stat_activity WHERE wait_event_type = 'Lock'`
        );
        if ((rows[0].n as number) > 0) return;
        await new Promise((resolve) => setTimeout(resolve, 20));
      }
      throw new Error('no backend waited on a lock');
    }

    it('looks the registry up by session, by user and by client, within the realm', async () => {
      const realm = await seedRealm();
      const other = await seedRealm();
      const alice = await seedUser(realm);
      const bob = await seedUser(realm);
      const app = await seedClient(realm);
      const tool = await seedClient(realm);
      const aliceFirst = await repo.create(session(realm, alice));
      const aliceSecond = await repo.create(session(realm, alice));
      const bobs = await repo.create(session(realm, bob));
      const elsewhere = await repo.create(
        session(other, await seedUser(other))
      );
      const foreignClient = await seedClient(other);
      // Explicit times, so the order is the registry's and not the clock's.
      await pool().query(
        `INSERT INTO session_clients (session_id, oauth_client_id, first_seen_at)
         VALUES ($1, $4, 1000), ($1, $5, 2000), ($2, $4, 3000), ($3, $4, 4000), ($6, $7, 500)`,
        [
          aliceFirst.id,
          aliceSecond.id,
          bobs.id,
          app,
          tool,
          elsewhere.id,
          foreignClient,
        ]
      );
      const row = (
        sessionId: string,
        oauthClientId: string,
        firstSeenAt: number
      ) => ({
        sessionId,
        oauthClientId,
        firstSeenAt,
      });

      expect(await repo.listClientsForSession(realm, aliceFirst.id)).toEqual([
        row(aliceFirst.id, app, 1000),
        row(aliceFirst.id, tool, 2000),
      ]);
      expect(await repo.listClientsForUser(realm, alice)).toEqual([
        row(aliceFirst.id, app, 1000),
        row(aliceFirst.id, tool, 2000),
        row(aliceSecond.id, app, 3000),
      ]);
      expect(await repo.listSessionsForClient(realm, app)).toEqual([
        row(aliceFirst.id, app, 1000),
        row(aliceSecond.id, app, 3000),
        row(bobs.id, app, 4000),
      ]);

      // A session past its end, or revoked by a release that left its rows
      // (the previous one, during a rolling upgrade), is not listed.
      const expired = await repo.create(
        session(realm, alice, { expiresAt: Date.now() + HOUR })
      );
      const leftOver = await repo.create(session(realm, alice));
      await pool().query(
        `INSERT INTO session_clients (session_id, oauth_client_id, first_seen_at)
         VALUES ($1, $3, 5000), ($2, $3, 6000)`,
        [expired.id, leftOver.id, app]
      );
      await pool().query(`UPDATE sessions SET expires_at = $2 WHERE id = $1`, [
        expired.id,
        Date.now() - 1,
      ]);
      await pool().query(
        `UPDATE sessions SET revoked_at = $2, revoked_reason = 'sign_out' WHERE id = $1`,
        [leftOver.id, Date.now()]
      );
      expect(await repo.listClientsForSession(realm, expired.id)).toEqual([]);
      expect(await repo.listClientsForSession(realm, leftOver.id)).toEqual([]);
      expect(
        (await repo.listClientsForUser(realm, alice)).map((r) => r.firstSeenAt)
      ).toEqual([1000, 2000, 3000]);
      expect(
        (await repo.listSessionsForClient(realm, app)).map((r) => r.firstSeenAt)
      ).toEqual([1000, 3000, 4000]);

      // Another realm's session and client are never found from this realm.
      expect(await repo.listClientsForSession(realm, elsewhere.id)).toEqual([]);
      expect(await repo.listSessionsForClient(realm, foreignClient)).toEqual(
        []
      );
      expect(await repo.listClientsForSession(other, aliceFirst.id)).toEqual(
        []
      );
      expect(await repo.listClientsForUser(other, alice)).toEqual([]);
    });

    it('deleting a session clears the session of its codes and keeps the codes', async () => {
      const realm = await seedRealm();
      const user = await seedUser(realm);
      const client = await seedClient(realm);
      const created = await repo.create(session(realm, user));
      const code = await one(
        `INSERT INTO authorization_codes
           (code, oauth_client_id, user_id, redirect_uri, code_challenge, session_id, expires_at)
         VALUES ('code-1', $1, $2, 'https://app.example.com/cb', 'c', $3, $4) RETURNING id`,
        [client, user, created.id, Date.now() + 60_000]
      );

      await pool().query(`DELETE FROM sessions WHERE id = $1`, [created.id]);

      const { rows } = await pool().query(
        `SELECT id, session_id FROM authorization_codes WHERE id = $1`,
        [code]
      );
      expect(rows).toEqual([{ id: code, session_id: null }]);
    });
  });

  describe('lists, bulk revocations and the purge (#550)', () => {
    async function seedCode(
      clientId: string,
      userId: string,
      sessionId: string
    ): Promise<string> {
      return one(
        `INSERT INTO authorization_codes
           (code, oauth_client_id, user_id, redirect_uri, code_challenge, session_id, expires_at)
         VALUES ($1, $2, $3, 'https://app.example.com/cb', 'c', $4, $5) RETURNING id`,
        [
          `code-${Math.random().toString(36).slice(2)}`,
          clientId,
          userId,
          sessionId,
          Date.now() + 60_000,
        ]
      );
    }

    async function used(codeId: string): Promise<boolean> {
      const { rows } = await pool().query(
        `SELECT used FROM authorization_codes WHERE id = $1`,
        [codeId]
      );
      return rows[0].used as boolean;
    }

    async function recordAt(
      sessionId: string,
      clientId: string,
      at: number
    ): Promise<void> {
      await pool().query(
        `INSERT INTO session_clients (session_id, oauth_client_id, first_seen_at) VALUES ($1, $2, $3)`,
        [sessionId, clientId, at]
      );
    }

    it('lists a user’s sessions newest first across pages, ties broken by id, with their clients, and never another realm’s', async () => {
      const realm = await seedRealm();
      const other = await seedRealm();
      const user = await seedUser(realm);
      const app = await seedClient(realm);
      const now = Date.now();
      // Two sessions created in the same millisecond, an older one, and a
      // revoked one.
      const a = await repo.create(
        session(realm, user, { createdAt: now, lastSeenAt: now })
      );
      const b = await repo.create(
        session(realm, user, { createdAt: now, lastSeenAt: now })
      );
      const older = await repo.create(
        session(realm, user, { createdAt: now - HOUR, lastSeenAt: now - HOUR })
      );
      const revoked = await repo.create(
        session(realm, user, {
          createdAt: now - 2 * HOUR,
          lastSeenAt: now - 2 * HOUR,
        })
      );
      await repo.revoke(realm, revoked.id, 'sign_out');
      await recordAt(older.id, app, now - 30_000);

      const [newest, second] = [a, b].sort((x, y) => (x.id < y.id ? 1 : -1));
      assert.isDefined(newest);
      assert.isDefined(second);
      const first = await repo.listForUser(realm, user, { limit: 2 });
      expect(first.map((row) => row.session.id)).toEqual([
        newest.id,
        second.id,
      ]);
      const last = defined(first[first.length - 1]).session;
      const rest = await repo.listForUser(realm, user, {
        limit: 10,
        after: { createdAt: last.createdAt, id: last.id },
      });
      expect(rest.map((row) => row.session.id)).toEqual([older.id, revoked.id]);
      expect(rest[0]?.clients).toEqual([
        expect.objectContaining({ oauthClientId: app, clientName: 'app' }),
      ]);
      expect(rest[1]?.session.revokedReason).toBe('sign_out');
      expect(rest[1]?.clients).toEqual([]);

      expect(await repo.listForUser(other, user, { limit: 10 })).toEqual([]);
      expect(
        (await repo.listForClient(realm, app, { limit: 10 })).map(
          (r) => r.session.id
        )
      ).toEqual([older.id]);
      expect(await repo.listForClient(other, app, { limit: 10 })).toEqual([]);
    });

    it('lists a user’s live sessions most recently used first across pages, ties broken by id, with their clients, and never an ended one or another realm’s (#1110)', async () => {
      const now = Date.now();
      // A realm with a two-hour maximum lifespan and a ten-minute idle limit.
      const realm = await one(
        `INSERT INTO realms (name, sso_max_lifespan, sso_idle_timeout) VALUES ($1, 7200, 600) RETURNING id`,
        [`realm-${Math.random().toString(36).slice(2)}`]
      );
      const other = await seedRealm();
      const user = await seedUser(realm);
      const app = await seedClient(realm);
      // Two sessions used in the same millisecond, the newer one used least
      // recently, and four that are not live.
      const a = await repo.create(
        session(realm, user, {
          createdAt: now - HOUR,
          lastSeenAt: now - 60_000,
        })
      );
      const b = await repo.create(
        session(realm, user, {
          createdAt: now - HOUR,
          lastSeenAt: now - 60_000,
        })
      );
      const newest = await repo.create(
        session(realm, user, {
          createdAt: now - 10 * 60_000,
          lastSeenAt: now - 5 * 60_000,
        })
      );
      const revoked = await repo.create(
        session(realm, user, { createdAt: now, lastSeenAt: now })
      );
      await repo.revoke(realm, revoked.id, 'sign_out');
      await repo.create(
        session(realm, user, {
          createdAt: now - HOUR,
          lastSeenAt: now - 11 * 60_000,
        })
      );
      await repo.create(
        session(realm, user, {
          createdAt: now - 3 * HOUR,
          lastSeenAt: now,
          expiresAt: now + HOUR,
        })
      );
      await repo.create(
        session(realm, user, {
          createdAt: now - HOUR,
          lastSeenAt: now,
          expiresAt: now - 1,
        })
      );
      await recordAt(newest.id, app, now - 6 * 60_000);
      const live = { now, defaultMaxLifespanMs: 4 * HOUR };

      const [first, second] = [a, b].sort((x, y) => (x.id < y.id ? 1 : -1));
      assert.isDefined(first);
      assert.isDefined(second);
      const page = await repo.listLiveForUser(realm, user, {
        ...live,
        limit: 2,
      });
      expect(page.map((row) => row.session.id)).toEqual([first.id, second.id]);
      const last = defined(page[page.length - 1]).session;
      const rest = await repo.listLiveForUser(realm, user, {
        ...live,
        limit: 10,
        after: { lastSeenAt: last.lastSeenAt, id: last.id },
      });
      expect(rest.map((row) => row.session.id)).toEqual([newest.id]);
      expect(rest[0]?.clients).toEqual([
        expect.objectContaining({ oauthClientId: app, clientName: 'app' }),
      ]);
      // A session past SESSION_COOKIE_TTL, in a realm with no maximum.
      const lax = await seedRealm();
      const laxUser = await seedUser(lax);
      await repo.create(
        session(lax, laxUser, { createdAt: now - 5 * HOUR, lastSeenAt: now })
      );
      expect(
        await repo.listLiveForUser(lax, laxUser, { ...live, limit: 10 })
      ).toEqual([]);
      expect(
        await repo.listLiveForUser(other, user, { ...live, limit: 10 })
      ).toEqual([]);
      // The count is the list's, over every page (#692).
      expect(await repo.countLiveForUser(realm, user, live)).toBe(3);
      expect(await repo.countLiveForUser(lax, laxUser, live)).toBe(0);
      expect(await repo.countLiveForUser(other, user, live)).toBe(0);
    });

    it('ends a user’s sessions but the one excepted and those created since the cut-off, returning their clients and spending their codes', async () => {
      const realm = await seedRealm();
      const user = await seedUser(realm);
      const bystander = await seedUser(realm);
      const app = await seedClient(realm);
      const now = Date.now();
      const old = await repo.create(
        session(realm, user, { createdAt: now - HOUR })
      );
      const kept = await repo.create(
        session(realm, user, { createdAt: now - HOUR })
      );
      const fresh = await repo.create(session(realm, user, { createdAt: now }));
      const theirs = await repo.create(
        session(realm, bystander, { createdAt: now - HOUR })
      );
      await recordAt(old.id, app, now - 1_000);
      const code = await seedCode(app, user, old.id);

      const ended = await repo.revokeForUser(realm, user, 'reset', {
        exceptId: kept.id,
        createdBefore: now - 1,
      });

      expect(ended.map((row) => row.session.id)).toEqual([old.id]);
      expect(ended[0]?.session.revokedReason).toBe('reset');
      expect(ended[0]?.clients.map((client) => client.oauthClientId)).toEqual([
        app,
      ]);
      expect(await used(code)).toBe(true);
      for (const live of [kept, fresh, theirs]) {
        expect((await repo.findById(realm, live.id))?.revokedAt).toBeNull();
      }
      // A second call has nothing left to end.
      expect(
        await repo.revokeForUser(realm, user, 'reset', {
          exceptId: kept.id,
          createdBefore: now - 1,
        })
      ).toEqual([]);
    });

    it('ends a realm’s sessions batch after batch in id order, leaving sign-ins after the start and other realms', async () => {
      const realm = await seedRealm();
      const other = await seedRealm();
      const user = await seedUser(realm);
      const otherUser = await seedUser(other);
      const now = Date.now();
      const ids: string[] = [];
      for (let i = 0; i < 5; i++) {
        ids.push(
          (await repo.create(session(realm, user, { createdAt: now - HOUR })))
            .id
        );
      }
      const idle = await repo.create(
        session(realm, user, {
          createdAt: now - 3 * HOUR,
          lastSeenAt: now - 3 * HOUR,
        })
      );
      const later = await repo.create(
        session(realm, user, { createdAt: now + 1_000 })
      );
      const elsewhere = await repo.create(
        session(other, otherUser, { createdAt: now - HOUR })
      );

      const seen: string[] = [];
      let after: string | undefined;
      for (;;) {
        const batch = await repo.revokeRealmBatch(realm, 'key_retired', {
          ...(after === undefined ? {} : { after }),
          createdThrough: now,
          activeSince: now - 2 * HOUR,
          limit: 2,
        });
        seen.push(...batch.ended.map((row) => row.session.id));
        if (batch.selected < 2 || batch.last === null) break;
        after = batch.last;
      }

      expect(seen).toEqual([...ids].sort());
      for (const survivor of [idle, later]) {
        expect((await repo.findById(realm, survivor.id))?.revokedAt).toBeNull();
      }
      expect((await repo.findById(other, elsewhere.id))?.revokedAt).toBeNull();
    });

    it('marks sessions past an end as idle or expired, and leaves live ones', async () => {
      const now = Date.now();
      const strict = await one(
        `INSERT INTO realms (name, sso_max_lifespan, sso_idle_timeout) VALUES ($1, 7200, 600) RETURNING id`,
        [`realm-${Math.random().toString(36).slice(2)}`]
      );
      const lax = await seedRealm();
      const user = await seedUser(strict);
      const laxUser = await seedUser(lax);
      const app = await seedClient(strict);
      // Idle: last seen 11 minutes ago, against a 10-minute limit.
      const idle = await repo.create(
        session(strict, user, {
          createdAt: now - HOUR,
          lastSeenAt: now - 11 * 60_000,
        })
      );
      // Past the realm's 2-hour maximum lifespan, though `expires_at` is later.
      const tooOld = await repo.create(
        session(strict, user, {
          createdAt: now - 3 * HOUR,
          lastSeenAt: now - 60_000,
          expiresAt: now + HOUR,
        })
      );
      // Past `expires_at`, in a realm with no limits.
      const expired = await repo.create(
        session(lax, laxUser, {
          createdAt: now - 2 * HOUR,
          expiresAt: now - HOUR,
        })
      );
      // Past SESSION_COOKIE_TTL (here 4 hours), in a realm with no limits.
      const pastTtl = await repo.create(
        session(lax, laxUser, {
          createdAt: now - 5 * HOUR,
          expiresAt: now + HOUR,
        })
      );
      const live = await repo.create(
        session(strict, user, {
          createdAt: now - 60_000,
          lastSeenAt: now - 60_000,
        })
      );
      await recordAt(idle.id, app, now - HOUR);
      const code = await seedCode(app, user, idle.id);

      const batch = await repo.revokeLapsedBatch({
        now,
        defaultMaxLifespanMs: 4 * HOUR,
        limit: 100,
      });

      // Marked at the batch's time, whenever each one ended: retention counts
      // from the mark.
      const byId = new Map(batch.ended.map((row) => [row.session.id, row]));
      expect(byId.get(idle.id)?.session).toMatchObject({
        revokedReason: 'idle',
        revokedAt: now,
      });
      expect(
        byId.get(idle.id)?.clients.map((client) => client.oauthClientId)
      ).toEqual([app]);
      expect(await used(code)).toBe(true);
      expect(byId.get(tooOld.id)?.session).toMatchObject({
        revokedReason: 'expired',
        revokedAt: now,
      });
      expect(byId.get(expired.id)?.session).toMatchObject({
        revokedReason: 'expired',
        revokedAt: now,
      });
      expect(byId.get(pastTtl.id)?.session).toMatchObject({
        revokedReason: 'expired',
        revokedAt: now,
      });
      expect(byId.has(live.id)).toBe(false);
      expect((await repo.findById(strict, live.id))?.revokedAt).toBeNull();
      // Marked once: a second batch finds nothing.
      expect(
        (
          await repo.revokeLapsedBatch({
            now,
            defaultMaxLifespanMs: 4 * HOUR,
            limit: 100,
          })
        ).ended
      ).toEqual([]);
    });

    it('ends a logout-only session at its absolute end alone: the idle limit does not reach it (#1144)', async () => {
      const now = Date.now();
      const strict = await one(
        `INSERT INTO realms (name, sso_max_lifespan, sso_idle_timeout) VALUES ($1, 7200, 600) RETURNING id`,
        [`realm-${Math.random().toString(36).slice(2)}`]
      );
      const user = await seedUser(strict);
      // Last seen an hour ago against a 10-minute limit, which nothing can
      // reset for a session no browser holds.
      const signUp = await repo.create(
        session(strict, user, {
          kind: 'registration',
          amr: [],
          createdAt: now - HOUR,
          lastSeenAt: now - HOUR,
        })
      );
      // The same, a browser's: it is idle.
      const browser = await repo.create(
        session(strict, user, { createdAt: now - HOUR, lastSeenAt: now - HOUR })
      );
      // A reset's, past the realm's 2-hour maximum lifespan.
      const oldReset = await repo.create(
        session(strict, user, {
          kind: 'reset',
          amr: [],
          createdAt: now - 3 * HOUR,
          lastSeenAt: now - 3 * HOUR,
          expiresAt: now + HOUR,
        })
      );

      const live = await repo.listLiveForUser(strict, user, {
        limit: 10,
        now,
        defaultMaxLifespanMs: 4 * HOUR,
      });
      expect(live.map((row) => row.session.id)).toEqual([signUp.id]);

      const batch = await repo.revokeLapsedBatch({
        now,
        defaultMaxLifespanMs: 4 * HOUR,
        limit: 100,
      });
      const byId = new Map(
        batch.ended.map((row) => [row.session.id, row.session.revokedReason])
      );
      expect(byId.get(browser.id)).toBe('idle');
      expect(byId.get(oldReset.id)).toBe('expired');
      expect(byId.has(signUp.id)).toBe(false);
      expect((await repo.findById(strict, signUp.id))?.revokedAt).toBeNull();
    });

    it('marks a session exactly at each end, not a millisecond before, and names the end that came first', async () => {
      // The session service's rules (lifetimes.ts): absolute end =
      // least(expires_at, created_at + (sso_max_lifespan ?? SESSION_COOKIE_TTL)
      // seconds); idle end = last_seen_at + sso_idle_timeout seconds; a
      // session is no longer live AT an end; the absolute end wins a tie.
      const now = Date.now();
      const ttlMs = 4 * HOUR;
      const strict = await one(
        `INSERT INTO realms (name, sso_max_lifespan, sso_idle_timeout) VALUES ($1, 7200, 600) RETURNING id`,
        [`realm-${Math.random().toString(36).slice(2)}`]
      );
      const open = await seedRealm();
      const strictUser = await seedUser(strict);
      const openUser = await seedUser(open);
      const cases: Array<
        [
          name: string,
          row: Partial<NewSession>,
          realm: string,
          expected: string | null,
        ]
      > = [
        // Idle end (last seen + 600 s) at now - 1, now, now + 1.
        [
          'idle end passed',
          {
            createdAt: now - HOUR,
            lastSeenAt: now - 600_001,
            expiresAt: now + HOUR,
          },
          strict,
          'idle',
        ],
        [
          'idle end now',
          {
            createdAt: now - HOUR,
            lastSeenAt: now - 600_000,
            expiresAt: now + HOUR,
          },
          strict,
          'idle',
        ],
        [
          'idle end ahead',
          {
            createdAt: now - HOUR,
            lastSeenAt: now - 599_999,
            expiresAt: now + HOUR,
          },
          strict,
          null,
        ],
        // The realm's maximum lifespan (7200 s from creation) at the same three points.
        [
          'lifespan passed',
          {
            createdAt: now - 7_200_001,
            lastSeenAt: now - 1_000,
            expiresAt: now + HOUR,
          },
          strict,
          'expired',
        ],
        [
          'lifespan now',
          {
            createdAt: now - 7_200_000,
            lastSeenAt: now - 1_000,
            expiresAt: now + HOUR,
          },
          strict,
          'expired',
        ],
        [
          'lifespan ahead',
          {
            createdAt: now - 7_199_999,
            lastSeenAt: now - 1_000,
            expiresAt: now + HOUR,
          },
          strict,
          null,
        ],
        // expires_at, earlier than the lifespan.
        [
          'expires_at now',
          { createdAt: now - HOUR, lastSeenAt: now - 1_000, expiresAt: now },
          strict,
          'expired',
        ],
        [
          'expires_at ahead',
          {
            createdAt: now - HOUR,
            lastSeenAt: now - 1_000,
            expiresAt: now + 1,
          },
          strict,
          null,
        ],
        // Both ends at the same moment: the absolute end names it.
        [
          'tie',
          { createdAt: now - HOUR, lastSeenAt: now - 600_000, expiresAt: now },
          strict,
          'expired',
        ],
        // Idle first, then past the absolute end too.
        [
          'idle before expiry',
          {
            createdAt: now - HOUR,
            lastSeenAt: now - 700_000,
            expiresAt: now - 1,
          },
          strict,
          'idle',
        ],
        // A realm with no lifetimes: SESSION_COOKIE_TTL from creation, no idle limit.
        [
          'ttl now',
          {
            createdAt: now - ttlMs,
            lastSeenAt: now - ttlMs,
            expiresAt: now + HOUR,
          },
          open,
          'expired',
        ],
        [
          'ttl ahead',
          {
            createdAt: now - ttlMs + 1,
            lastSeenAt: now - ttlMs,
            expiresAt: now + HOUR,
          },
          open,
          null,
        ],
        // A longer lifespan never extends a session past its expires_at.
        [
          'no idle limit, expires_at now',
          { createdAt: now - HOUR, lastSeenAt: now - 3 * HOUR, expiresAt: now },
          open,
          'expired',
        ],
      ];
      const ids = new Map<string, string>();
      for (const [name, row, realm] of cases) {
        const created = await repo.create(
          session(realm, realm === strict ? strictUser : openUser, row)
        );
        ids.set(name, created.id);
      }

      const batch = await repo.revokeLapsedBatch({
        now,
        defaultMaxLifespanMs: ttlMs,
        limit: 100,
      });

      const marked = new Map(
        batch.ended.map((row) => [row.session.id, row.session.revokedReason])
      );
      expect(
        Object.fromEntries(
          cases.map(([name]) => [name, marked.get(ids.get(name) ?? '') ?? null])
        )
      ).toEqual(
        Object.fromEntries(
          cases.map(([name, , , expected]) => [name, expected])
        )
      );
    });

    it('a code mint holding its share lock delays a bulk revocation and the sweep, which then return its client', async () => {
      if (!ctx) throw new Error('no ctx');
      const db = ctx.database.db;
      const realm = await one(
        `INSERT INTO realms (name, sso_idle_timeout) VALUES ($1, 600) RETURNING id`,
        [`realm-${Math.random().toString(36).slice(2)}`]
      );
      const user = await seedUser(realm);
      const client = await seedClient(realm);
      const now = Date.now();
      const forRealm = await repo.create(
        session(realm, user, { createdAt: now - 1_000 })
      );
      // Idle in a minute: the sweep below judges it at now + 11 minutes.
      const forSweep = await repo.create(
        session(realm, user, {
          createdAt: now - 1_000,
          lastSeenAt: now - 1_000,
        })
      );

      async function lockWait(): Promise<void> {
        const deadline = Date.now() + 10_000;
        while (Date.now() < deadline) {
          const { rows } = await pool().query(
            `SELECT count(*)::int AS n FROM pg_stat_activity WHERE wait_event_type = 'Lock'`
          );
          if ((rows[0].n as number) > 0) return;
          await new Promise((resolve) => setTimeout(resolve, 20));
        }
        throw new Error('no backend waited on a lock');
      }

      let realmBatch:
        | ReturnType<SessionsRepository['revokeRealmBatch']>
        | undefined;
      await db.transaction(async (tx) => {
        expect(await repo.recordClient(realm, forRealm.id, client, tx)).toBe(
          true
        );
        realmBatch = repo.revokeRealmBatch(realm, 'key_retired', {
          createdThrough: now,
          limit: 1,
        });
        await lockWait();
      });
      const ended = await realmBatch;
      expect(
        ended?.ended.map((row) => [
          row.session.id,
          row.clients.map((c) => c.oauthClientId),
        ])
      ).toEqual([[forRealm.id, [client]]]);

      let sweep:
        | ReturnType<SessionsRepository['revokeLapsedBatch']>
        | undefined;
      await db.transaction(async (tx) => {
        expect(await repo.recordClient(realm, forSweep.id, client, tx)).toBe(
          true
        );
        sweep = repo.revokeLapsedBatch({
          now: now + 11 * 60_000,
          defaultMaxLifespanMs: 24 * HOUR,
          limit: 100,
        });
        await lockWait();
      });
      const swept = (await sweep)?.ended.find(
        (row) => row.session.id === forSweep.id
      );
      expect(swept?.session.revokedReason).toBe('idle');
      expect(swept?.clients.map((c) => c.oauthClientId)).toEqual([client]);
      expect(
        await count('session_clients', 'session_id = ANY($1::uuid[])', [
          [forRealm.id, forSweep.id],
        ])
      ).toBe(0);
    });

    it('lists no client of a revoked session that kept registry rows, and leaves it out of the client’s list', async () => {
      const realm = await seedRealm();
      const user = await seedUser(realm);
      const app = await seedClient(realm);
      const created = await repo.create(session(realm, user));
      await recordAt(created.id, app, Date.now() - 1_000);
      // As a previous release revokes during a rolling upgrade: the row only.
      await pool().query(
        `UPDATE sessions SET revoked_at = $2, revoked_reason = 'sign_out' WHERE id = $1`,
        [created.id, Date.now()]
      );

      const [listed] = await repo.listForUser(realm, user, { limit: 10 });
      assert.isDefined(listed);
      expect(listed.session.id).toBe(created.id);
      expect(listed.clients).toEqual([]);
      expect(await repo.listForClient(realm, app, { limit: 10 })).toEqual([]);
    });

    it('signs out a user with more sessions than a statement has parameters', async () => {
      const realm = await seedRealm();
      const user = await seedUser(realm);
      const now = Date.now();
      await pool().query(
        `INSERT INTO sessions (realm_id, user_id, auth_time, expires_at, created_at, last_seen_at)
         SELECT $1, $2, $3, $4, $3, $3 FROM generate_series(1, 70000)`,
        [realm, user, now - 1_000, now + HOUR]
      );

      const ended = await repo.revokeForUser(
        realm,
        user,
        'sign_out_everywhere'
      );

      expect(ended).toHaveLength(70_000);
      expect(
        await count('sessions', 'user_id = $1 AND revoked_at IS NULL', [user])
      ).toBe(0);
    }, 120_000);

    it('deletes rows revoked before the cut-off and keeps the rest, an expired row never marked too', async () => {
      const realm = await seedRealm();
      const user = await seedUser(realm);
      const now = Date.now();
      const day = 24 * HOUR;
      const longRevoked = await repo.create(
        session(realm, user, { expiresAt: now + day })
      );
      await pool().query(
        `UPDATE sessions SET revoked_at = $2, revoked_reason = 'sign_out' WHERE id = $1`,
        [longRevoked.id, now - 31 * day]
      );
      const longExpired = await repo.create(
        session(realm, user, {
          createdAt: now - 32 * day,
          expiresAt: now - 31 * day,
        })
      );
      const recentlyRevoked = await repo.create(session(realm, user));
      await repo.revoke(realm, recentlyRevoked.id, 'sign_out');
      const recentlyExpired = await repo.create(
        session(realm, user, { createdAt: now - 2 * day, expiresAt: now - day })
      );
      const live = await repo.create(session(realm, user));

      let deleted = 0;
      let after: string | undefined;
      for (;;) {
        const batch = await repo.deleteEnded({
          before: now - 30 * day,
          ...(after === undefined ? {} : { after }),
          limit: 1,
        });
        deleted += batch.deleted;
        if (batch.selected < 1 || batch.last === null) break;
        after = batch.last;
      }

      expect(deleted).toBe(1);
      expect(await repo.findById(realm, longRevoked.id)).toBeUndefined();
      // Past its end for longer than the retention, but never marked ended:
      // the lapsed-ending step tells the listeners before the row goes.
      for (const kept of [
        longExpired,
        recentlyRevoked,
        recentlyExpired,
        live,
      ]) {
        expect(await repo.findById(realm, kept.id)).toBeDefined();
      }
    });
  });
});
