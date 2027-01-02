/**
 * The pool's time limits against a real Postgres (issue #1548): a statement
 * that runs or waits too long ends and its connection serves the next caller,
 * and a transaction left idle loses its connection, not the process.
 *
 * Requires Docker; self-skips without it, same as the sibling suites.
 */
import {
  requireDockerOrSkip,
  type StartedPostgres,
  startPostgresContainer,
} from '@qauth-labs/shared-testing';
import { sql } from 'drizzle-orm';
import {
  afterAll,
  afterEach,
  beforeAll,
  describe,
  expect,
  it,
  vi,
} from 'vitest';

import type { DatabaseInstance, DatabasePoolConfig, Logger } from '../types';
import { createDatabase } from './db';
import {
  allowLongStatement,
  LONG_STATEMENT_TIMEOUT_MS,
  withLongStatement,
} from './repositories/long-statement';

describe('createDatabase time limits (real Postgres)', () => {
  let postgres: StartedPostgres | undefined;
  let dockerUp = false;
  const databases: DatabaseInstance[] = [];

  beforeAll(async () => {
    dockerUp = await requireDockerOrSkip();
    if (!dockerUp) return;
    postgres = await startPostgresContainer();
  }, 180_000);

  afterEach(async () => {
    for (const database of databases.splice(0)) await database.close();
  });

  afterAll(async () => {
    await postgres?.stop();
  });

  /** A pool of one connection, so the next query proves that it came back. */
  function open(
    ctx: { skip: () => void },
    pool: DatabasePoolConfig
  ): DatabaseInstance & { errors: string[] } {
    if (!dockerUp || !postgres) {
      ctx.skip();
      throw new Error('unreachable');
    }
    const errors: string[] = [];
    const logger: Logger = {
      info: vi.fn(),
      warn: vi.fn(),
      debug: vi.fn(),
      error: (message) => errors.push(String(message)),
    };
    const database = createDatabase({
      connectionString: postgres.connectionString,
      pool: { max: 1, min: 0, connectionTimeoutMillis: 5_000, ...pool },
      logger,
    });
    databases.push(database);
    return { ...database, errors };
  }

  async function backend(database: DatabaseInstance): Promise<number> {
    const { rows } = await database.pool.query<{ pid: number }>(
      'SELECT pg_backend_pid() AS pid'
    );
    return rows[0]?.pid ?? 0;
  }

  async function limits(database: DatabaseInstance): Promise<unknown> {
    const { rows } = await database.pool.query(
      `SELECT current_setting('statement_timeout') AS statement,
              current_setting('lock_timeout') AS lock`
    );
    return rows[0];
  }

  it('ends a slow query and gives its connection back to the pool', async (ctx) => {
    const database = open(ctx, { statementTimeoutMillis: 200 });
    const pid = await backend(database);

    const started = Date.now();
    await expect(
      database.db.transaction((tx) => tx.execute(sql`select pg_sleep(30)`))
    ).rejects.toMatchObject({ cause: { code: '57014' } });
    expect(Date.now() - started).toBeLessThan(10_000);

    expect(database.pool.idleCount).toBe(1);
    // The same connection, usable: the query ended, not the session.
    expect(await backend(database)).toBe(pid);
    expect(database.errors).toEqual([]);
  });

  it('serves the next query after a slow one outside a transaction', async (ctx) => {
    const database = open(ctx, { statementTimeoutMillis: 200 });

    await expect(
      database.pool.query('SELECT pg_sleep(30)')
    ).rejects.toMatchObject({
      code: '57014',
    });

    // pg-pool closes the connection of a failed `pool.query`, which frees its
    // place: the pool's one connection is there for the next query.
    expect(await backend(database)).toBeGreaterThan(0);
    expect(database.pool.totalCount).toBe(1);
  });

  it('ends a wait for a lock, and the transaction gives its connection back', async (ctx) => {
    const holder = open(ctx, {});
    const waiter = open(ctx, { lockTimeoutMillis: 200 });
    const client = await holder.pool.connect();
    try {
      await client.query('SELECT pg_advisory_lock(1548)');
      const waiting = waiter.db.transaction((tx) =>
        tx.execute(sql`select pg_advisory_xact_lock(1548)`)
      );
      await expect(waiting).rejects.toMatchObject({ cause: { code: '55P03' } });
      expect(waiter.pool.idleCount).toBe(1);
      expect(await backend(waiter)).toBeGreaterThan(0);
    } finally {
      client.release(true);
    }
  });

  it('ends a transaction left idle, and the pool replaces its connection', async (ctx) => {
    const database = open(ctx, { idleInTransactionSessionTimeoutMillis: 200 });
    const pid = await backend(database);

    await expect(
      database.db.transaction(async (tx) => {
        await tx.execute(sql`select 1`);
        await vi.waitFor(() => expect(database.errors).not.toEqual([]), 10_000);
        await tx.execute(sql`select 2`);
      })
    ).rejects.toThrow();

    expect(database.errors[0]).toBe(
      'PostgreSQL: connection lost while in use: ' +
        'terminating connection due to idle-in-transaction timeout'
    );
    expect(await backend(database)).not.toBe(pid);
  });

  it('names its connections in pg_stat_activity', async (ctx) => {
    const database = open(ctx, { applicationName: 'qauth-limits' });
    const { rows } = await database.pool.query(
      'SELECT application_name FROM pg_stat_activity WHERE pid = pg_backend_pid()'
    );
    expect(rows).toEqual([{ application_name: 'qauth-limits' }]);
  });

  it('works in READ COMMITTED whatever the database says (#1711)', async (ctx) => {
    const { pool } = open(ctx, {});
    const { rows } = await pool.query<{ name: string }>(
      'SELECT quote_ident(current_database()) AS name'
    );
    const setting = `ALTER DATABASE ${rows[0]?.name}`;
    await pool.query(
      `${setting} SET default_transaction_isolation = 'repeatable read'`
    );
    try {
      const shown = await open(ctx, {}).pool.query(
        'SHOW transaction_isolation'
      );
      expect(shown.rows).toEqual([{ transaction_isolation: 'read committed' }]);
    } finally {
      await pool.query(`${setting} RESET default_transaction_isolation`);
    }
  });

  it('raises the limits for bulk work, in its transaction only', async (ctx) => {
    const database = open(ctx, {
      statementTimeoutMillis: 200,
      lockTimeoutMillis: 100,
    });
    // Longer than the pool's limit.
    await withLongStatement(database.db, undefined, (tx) =>
      tx.execute(sql`select pg_sleep(0.6)`)
    );
    expect(await limits(database)).toEqual({
      statement: '200ms',
      lock: '100ms',
    });
  });

  it('lets bulk work outwait a lock that a request gives up on', async (ctx) => {
    const holder = open(ctx, {});
    const database = open(ctx, { lockTimeoutMillis: 100 });
    const client = await holder.pool.connect();
    try {
      await client.query('SELECT pg_advisory_lock(15480)');
      const waiting = withLongStatement(database.db, undefined, (tx) =>
        tx.execute(sql`select pg_advisory_xact_lock(15480)`)
      );
      await new Promise((resolve) => setTimeout(resolve, 500));
      await client.query('SELECT pg_advisory_unlock(15480)');
      await expect(waiting).resolves.toBeDefined();
    } finally {
      client.release(true);
    }
  });

  it.for([
    ['a longer limit', LONG_STATEMENT_TIMEOUT_MS * 2, '2h'],
    ['no limit', 0, '0'],
  ] as const)('leaves %s as it is for a bulk statement', async (row, ctx) => {
    const [, statementTimeoutMillis, shown] = row;
    const database = open(ctx, { statementTimeoutMillis });
    const inside = await database.db.transaction(async (tx) => {
      await allowLongStatement(tx);
      const { rows } = await tx.execute<{ limit: string }>(
        sql`select current_setting('statement_timeout') as "limit"`
      );
      return rows[0]?.limit;
    });
    expect(inside).toBe(shown);
  });
});
