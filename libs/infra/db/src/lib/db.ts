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
 * Default pool configuration values
 */
export const DEFAULT_POOL_CONFIG: Required<DatabasePoolConfig> = {
  max: 20,
  min: 2,
  idleTimeoutMillis: 10000,
  connectionTimeoutMillis: 2000,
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
  });

  // pg-pool re-emits the connection error of an idle client here after it has
  // already dropped that client. Without a listener Node throws the 'error'
  // event and the process exits; with one, the pool simply opens a fresh
  // connection on the next query. The message is interpolated because pino
  // ignores a trailing error argument and `error.client` is the whole Client.
  pool.on('error', (error) => {
    logger.error(`PostgreSQL: idle client error: ${error.message}`);
  });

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
