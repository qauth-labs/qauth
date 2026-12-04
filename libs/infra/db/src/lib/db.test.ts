import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { createServer, type Server } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { TLSSocket } from 'node:tls';

import { afterEach, describe, expect, it, vi } from 'vitest';

import type { DatabaseInstance, Logger } from '../types';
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
      database?.pool.emit('error', new Error('terminating connection due to administrator command'))
    ).not.toThrow();
    expect(logger.error).toHaveBeenCalledWith(
      expect.stringContaining('terminating connection due to administrator command')
    );
  });
});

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
        const secure = new TLSSocket(socket, { isServer: true, key, cert, ecdhCurve });
        secure.on('error', () => undefined);
        secure.once('data', () => {
          // AuthenticationOk, then ReadyForQuery (idle).
          secure.write(Buffer.from([0x52, 0, 0, 0, 8, 0, 0, 0, 0]));
          secure.write(Buffer.from([0x5a, 0, 0, 0, 5, 0x49]));
        });
      });
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const address = server.address();
    if (address === null || typeof address === 'string') throw new Error('no port');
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
          vi.mocked(logger[level]).mock.calls.map(([message]) => String(message))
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
