import { createTlsKeyExchangeRecorder } from '@qauth-labs/core-crypto';
import { drizzle } from 'drizzle-orm/node-postgres';
import { Pool } from 'pg';

import type {
  DatabaseConfig,
  DatabaseInstance,
  DatabasePool,
  DatabasePoolConfig,
  DbClient,
  Logger,
} from '../types';

export type {
  DatabaseConfig,
  DatabaseInstance,
  DatabasePool,
  DatabasePoolConfig,
  DbClient,
  Logger,
};

/**
 * Default pool configuration values. No time limit is set unless the caller
 * gives one: the auth server passes its configuration's, and a host command,
 * which an operator watches, runs as long as its work takes.
 */
export const DEFAULT_POOL_CONFIG: Required<DatabasePoolConfig> = {
  max: 20,
  min: 2,
  idleTimeoutMillis: 10000,
  connectionTimeoutMillis: 2000,
  statementTimeoutMillis: 0,
  lockTimeoutMillis: 0,
  idleInTransactionSessionTimeoutMillis: 0,
  applicationName: 'qauth',
};

/**
 * Create a database instance with the given configuration
 *
 * @param config - Database configuration with connection string and optional pool settings
 * @returns Database instance with db, pool, close, and testConnection methods
 *
 * @example
 * ```typescript
 * const database = createDatabase({
 *   connectionString: 'postgresql://user:pass@localhost:5432/db',
 *   pool: {
 *     max: 20,
 *     min: 2,
 *   },
 * });
 *
 * // Use the database
 * const users = await database.db.select().from(usersTable);
 *
 * // Close when done
 * await database.close();
 * ```
 */
export function createDatabase(config: DatabaseConfig): DatabaseInstance {
  // Logger defaults to `console` so existing callers keep working unchanged.
  const logger: Logger = config.logger ?? console;

  // Merge pool config with defaults
  const poolConfig = {
    ...DEFAULT_POOL_CONFIG,
    ...config.pool,
  };

  // Create PostgreSQL connection pool
  const pool = new Pool({
    connectionString: config.connectionString,
    max: poolConfig.max,
    min: poolConfig.min,
    idleTimeoutMillis: poolConfig.idleTimeoutMillis,
    connectionTimeoutMillis: poolConfig.connectionTimeoutMillis,
    // Sent as each connection starts, so they hold for its whole session; pg
    // sends no limit of 0. One set in the connection string wins.
    statement_timeout: poolConfig.statementTimeoutMillis,
    lock_timeout: poolConfig.lockTimeoutMillis,
    idle_in_transaction_session_timeout:
      poolConfig.idleInTransactionSessionTimeoutMillis,
    application_name: poolConfig.applicationName,
    // Every lock of a repository counts on READ COMMITTED: what waited for one
    // reads what was committed meanwhile. And the end of an Authority Tree is
    // refused under a stricter level, so that a revocation would not commit
    // (#1711). A stricter default of the server or the role would reach each
    // transaction and statement that names no level.
    onConnect: (client) =>
      client.query("SET default_transaction_isolation TO 'read committed'"),
  });

  // pg-pool re-emits the connection error of an idle client here after it has
  // already dropped that client. Without a listener Node throws the 'error'
  // event and the process exits; with one, the pool simply opens a fresh
  // connection on the next query. The message is interpolated because pino
  // ignores a trailing error argument and `error.client` is the whole Client.
  pool.on('error', (error) => {
    logger.error(`PostgreSQL: idle client error: ${error.message}`);
  });

  // pg-pool listens only while a client is idle. Postgres ends a transaction
  // left idle too long by closing its connection, between two statements, when
  // no query is there to take the error: unheard, it would end the process.
  // The transaction's next statement fails, and the pool drops the client.
  const onErrorInUse = (error: Error): void => {
    logger.error(`PostgreSQL: connection lost while in use: ${error.message}`);
  };
  pool.on('acquire', (client) => client.on('error', onErrorInUse));
  pool.on('release', (_error, client) =>
    client.removeListener('error', onErrorInUse)
  );

  // Over TLS (an `sslmode` in the connection string), the group each new
  // connection's key exchange negotiated (#1188): logged once, and again only
  // when the server's answer changes; a classical one is a warning. pg takes
  // its TLS settings from the connection string, so the group list is the
  // process default the server sets at boot.
  const recordKeyExchange = createTlsKeyExchangeRecorder('PostgreSQL', {
    info: (message) => logger.info(message),
    warn: (message) => logger.warn(message),
  });
  pool.on('connect', (client) => recordKeyExchange(client.connection.stream));

  // Create Drizzle database instance
  const db = drizzle(pool);

  return {
    db,
    pool,

    async close(): Promise<void> {
      await pool.end();
    },

    async testConnection(): Promise<boolean> {
      try {
        const client = await pool.connect();
        await client.query('SELECT 1');
        client.release();
        return true;
      } catch (error) {
        logger.error('Database connection test failed:', error);
        return false;
      }
    },
  };
}
