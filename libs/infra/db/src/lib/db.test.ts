import { execFileSync } from 'node:child_process';
import { EventEmitter } from 'node:events';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { createServer, type Server, type Socket } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { TLSSocket } from 'node:tls';

import { afterEach, describe, expect, it, vi } from 'vitest';

import type { DatabaseInstance, DatabasePoolConfig, Logger } from '../types';
import { createDatabase } from './db';

function createSpyLogger(): Logger {
  return {
    info: vi.fn(),
    warn: vi.fn(),
    error: vi.fn(),
    debug: vi.fn(),
  };
}

describe('createDatabase logger injection (F-13)', () => {
  let database: DatabaseInstance | undefined;

  afterEach(async () => {
    await database?.close().catch(() => undefined);
    database = undefined;
  });

  it('routes connection-failure diagnostics through the injected logger', async () => {
    const logger = createSpyLogger();
    // Point at a closed port with a tiny connect timeout so testConnection
    // fails fast without needing a real database.
    database = createDatabase({
      connectionString: 'postgresql://user:pass@127.0.0.1:1/db',
      pool: { connectionTimeoutMillis: 200, min: 0 },
      logger,
    });

    await expect(database.testConnection()).resolves.toBe(false);
    expect(logger.error).toHaveBeenCalledWith(
      'Database connection test failed:',
      expect.anything()
    );
  });

  it('logs an idle client error on the pool instead of letting it throw', () => {
    const logger = createSpyLogger();
    database = createDatabase({
      connectionString: 'postgresql://user:pass@127.0.0.1:1/db',
      pool: { min: 0 },
      logger,
    });

    // This is what pg-pool does when PostgreSQL closes an idle connection
    // (restart, failover, pg_terminate_backend). Unhandled, it ends the process.
    expect(() =>
      database?.pool.emit(
        'error',
        new Error('terminating connection due to administrator command')
      )
    ).not.toThrow();
    expect(logger.error).toHaveBeenCalledWith(
      expect.stringContaining(
        'terminating connection due to administrator command'
      )
    );
  });
});

/** Accept the startup message on `socket`, and then each simple query, which goes to `queries`. */
function acceptStartup(socket: Socket, queries: string[] = []): void {
  // ReadyForQuery (idle).
  const ready = Buffer.from([0x5a, 0, 0, 0, 5, 0x49]);
  socket.on('data', (message: Buffer) => {
    if (message[0] !== 0x51) return;
    queries.push(message.subarray(5, -1).toString('utf8'));
    // CommandComplete, `SET`.
    socket.write(Buffer.from([0x43, 0, 0, 0, 8, 0x53, 0x45, 0x54, 0]));
    socket.write(ready);
  });
  // AuthenticationOk.
  socket.write(Buffer.from([0x52, 0, 0, 0, 8, 0, 0, 0, 0]));
  socket.write(ready);
}

/**
 * A PostgreSQL server that speaks only as far as a pool needs to connect over
 * TLS: it answers the SSL request, runs the handshake with the groups
 * `ecdhCurve` names, and accepts the startup message as it is.
 */
async function startTlsPostgres(
  ecdhCurve: string
): Promise<{ port: number; close(): Promise<void> }> {
  const dir = mkdtempSync(join(tmpdir(), 'qauth-db-tls-'));
  try {
    execFileSync(
      'openssl',
      [
        'req',
        '-x509',
        '-newkey',
        'ec',
        '-pkeyopt',
        'ec_paramgen_curve:P-256',
        '-nodes',
        '-keyout',
        join(dir, 'key.pem'),
        '-out',
        join(dir, 'cert.pem'),
        '-days',
        '1',
        '-subj',
        '/CN=localhost',
      ],
      { stdio: 'ignore' }
    );
    const key = readFileSync(join(dir, 'key.pem'));
    const cert = readFileSync(join(dir, 'cert.pem'));
    const server: Server = createServer((socket) => {
      socket.on('error', () => undefined);
      // The SSL request: length 8, code 80877103.
      socket.once('data', () => {
        socket.write('S');
        const secure = new TLSSocket(socket, {
          isServer: true,
          key,
          cert,
          ecdhCurve,
        });
        secure.on('error', () => undefined);
        secure.once('data', () => {
          acceptStartup(secure);
        });
      });
    });
    await new Promise<void>((resolve) =>
      server.listen(0, '127.0.0.1', resolve)
    );
    const address = server.address();
    if (address === null || typeof address === 'string')
      throw new Error('no port');
    return {
      port: address.port,
      close: () =>
        new Promise<void>((resolve) => {
          server.close(() => resolve());
        }),
    };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

/** A PostgreSQL server that keeps the parameters of each startup message and accepts it, and each query after it. */
async function startStartupRecorder(): Promise<{
  port: number;
  startups: Record<string, string>[];
  queries: string[];
  close(): Promise<void>;
}> {
  const startups: Record<string, string>[] = [];
  const queries: string[] = [];
  const server: Server = createServer((socket) => {
    socket.on('error', () => undefined);
    socket.once('data', (message: Buffer) => {
      // Length and protocol version, then name and value, each NUL-terminated.
      const parts = message.subarray(8).toString('utf8').split('\0');
      const parameters: Record<string, string> = {};
      for (let i = 0; parts[i]; i += 2)
        parameters[parts[i] as string] = parts[i + 1] ?? '';
      startups.push(parameters);
      acceptStartup(socket, queries);
    });
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const address = server.address();
  if (address === null || typeof address === 'string')
    throw new Error('no port');
  return {
    port: address.port,
    startups,
    queries,
    close: () => new Promise<void>((resolve) => server.close(() => resolve())),
  };
}

describe('createDatabase time limits (#1548)', () => {
  /** The startup parameters of one connection a pool with these settings opens. */
  async function startupOf(
    pool: DatabasePoolConfig,
    query = ''
  ): Promise<Record<string, string> | undefined> {
    const server = await startStartupRecorder();
    const database = createDatabase({
      connectionString: `postgresql://user@127.0.0.1:${server.port}/db${query}`,
      pool: { min: 0, ...pool },
      logger: createSpyLogger(),
    });
    try {
      const client = await database.pool.connect();
      client.release();
      return server.startups[0];
    } finally {
      await database.close();
      await server.close();
    }
  }

  const LIMITS = {
    statementTimeoutMillis: 30_000,
    lockTimeoutMillis: 10_000,
    idleInTransactionSessionTimeoutMillis: 60_000,
    applicationName: 'qauth-test',
  };

  it('starts each connection with the limits and the name', async () => {
    expect(await startupOf(LIMITS)).toMatchObject({
      statement_timeout: '30000',
      lock_timeout: '10000',
      idle_in_transaction_session_timeout: '60000',
      application_name: 'qauth-test',
    });
  });

  it("sends no limit that is 0 or not given, so the database's own applies", async () => {
    for (const pool of [
      {},
      {
        statementTimeoutMillis: 0,
        lockTimeoutMillis: 0,
        idleInTransactionSessionTimeoutMillis: 0,
      },
    ]) {
      const startup = await startupOf(pool);
      expect(
        Object.keys(startup ?? {}).filter((name) => name.endsWith('_timeout'))
      ).toEqual([]);
      expect(startup?.['application_name']).toBe('qauth');
    }
  });

  it('lets the connection string set a limit itself', async () => {
    expect(await startupOf(LIMITS, '?lock_timeout=1234')).toMatchObject({
      statement_timeout: '30000',
      lock_timeout: '1234',
    });
  });

  it('reads what is committed in each connection, whatever the server’s default, before it is used (#1711)', async () => {
    const server = await startStartupRecorder();
    const database = createDatabase({
      connectionString: `postgresql://user@127.0.0.1:${server.port}/db`,
      pool: { min: 0 },
      logger: createSpyLogger(),
    });
    try {
      (await database.pool.connect()).release();
      expect(server.queries).toEqual([
        "SET default_transaction_isolation TO 'read committed'",
      ]);
    } finally {
      await database.close();
      await server.close();
    }
  });

  it('logs the loss of a connection in use instead of letting it throw', () => {
    const logger = createSpyLogger();
    const database = createDatabase({
      connectionString: 'postgresql://user:pass@127.0.0.1:1/db',
      pool: { min: 0 },
      logger,
    });
    const client = new EventEmitter();

    // What pg does when Postgres ends a transaction that sat idle. Unhandled,
    // it ends the process.
    database.pool.emit('acquire', client);
    expect(() =>
      client.emit(
        'error',
        new Error('terminating connection due to idle-in-transaction timeout')
      )
    ).not.toThrow();
    expect(logger.error).toHaveBeenCalledWith(
      'PostgreSQL: connection lost while in use: ' +
        'terminating connection due to idle-in-transaction timeout'
    );

    // Back in the pool, whose own listener takes over.
    database.pool.emit('release', undefined, client);
    expect(client.listenerCount('error')).toBe(0);
  });
});

describe('createDatabase TLS key exchange (#1188)', () => {
  let database: DatabaseInstance | undefined;

  afterEach(async () => {
    await database?.close().catch(() => undefined);
    database = undefined;
  });

  it.each([
    [
      'X25519MLKEM768:X25519',
      'info',
      'PostgreSQL: TLS key exchange X25519MLKEM768, hybrid post-quantum',
    ],
    ['X25519', 'warn', 'PostgreSQL: TLS key exchange X25519, classical only'],
  ] as const)(
    'logs the group of a connection to a server that offers %s',
    async (groups, level, line) => {
      const server = await startTlsPostgres(groups);
      try {
        const logger = createSpyLogger();
        database = createDatabase({
          connectionString: `postgresql://user@127.0.0.1:${server.port}/db?sslmode=no-verify`,
          pool: { min: 0, connectionTimeoutMillis: 5_000 },
          logger,
        });

        const client = await database.pool.connect();
        client.release();

        expect(
          vi
            .mocked(logger[level])
            .mock.calls.map(([message]) => String(message))
        ).toContainEqual(expect.stringMatching(new RegExp(`^${line}`)));
        await database.close();
        database = undefined;
      } finally {
        await server.close();
      }
    }
  );

  it('logs nothing about a connection without TLS', () => {
    const logger = createSpyLogger();
    database = createDatabase({
      connectionString: 'postgresql://user:pass@127.0.0.1:1/db',
      pool: { min: 0 },
      logger,
    });

    database.pool.emit('connect', { connection: { stream: {} } });

    expect(logger.info).not.toHaveBeenCalled();
    expect(logger.warn).not.toHaveBeenCalled();
  });
});
