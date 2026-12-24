import type { ExtractTablesWithRelations } from 'drizzle-orm';
import type { drizzle, NodePgQueryResultHKT } from 'drizzle-orm/node-postgres';
import type { PgTransaction } from 'drizzle-orm/pg-core';
import type { Pool } from 'pg';

/**
 * Database pool type - abstracted from implementation
 * Currently uses pg Pool, but provides abstraction for potential future changes
 */
export type DatabasePool = Pool;

/**
 * Pool configuration options
 */
export interface DatabasePoolConfig {
  /** Maximum number of connections in the pool @default 20 */
  max?: number;
  /** Minimum number of connections in the pool @default 2 */
  min?: number;
  /** Idle connection timeout in milliseconds @default 10000 */
  idleTimeoutMillis?: number;
  /** Connection timeout in milliseconds @default 2000 */
  connectionTimeoutMillis?: number;
  /**
   * How long one statement may run, in milliseconds, before Postgres cancels
   * it (`statement_timeout`). `0` sets no limit here, so whatever the database
   * or its role sets applies. @default 0
   */
  statementTimeoutMillis?: number;
  /**
   * How long one statement may wait for a lock, in milliseconds, before
   * Postgres cancels it (`lock_timeout`); an advisory lock counts too. `0` as
   * above. @default 0
   */
  lockTimeoutMillis?: number;
  /**
   * How long an open transaction may sit with no statement running, in
   * milliseconds, before Postgres ends its connection
   * (`idle_in_transaction_session_timeout`). `0` as above. @default 0
   */
  idleInTransactionSessionTimeoutMillis?: number;
  /** The name each connection shows in `pg_stat_activity` @default 'qauth' */
  applicationName?: string;
}

/**
 * Minimal logger interface (pino-compatible).
 *
 * Lets callers inject a structured logger (e.g. `fastify.log`) so infra
 * messages flow through proper log levels and request-id correlation instead
 * of `console`. The global `console` object satisfies this shape, so it is the
 * default when no logger is provided.
 */
export interface Logger {
  info(...args: unknown[]): void;
  warn(...args: unknown[]): void;
  error(...args: unknown[]): void;
  debug(...args: unknown[]): void;
}

/**
 * Database configuration interface
 */
export interface DatabaseConfig {
  /** PostgreSQL connection URL (required) */
  connectionString: string;
  /** Pool configuration options (optional) */
  pool?: DatabasePoolConfig;
  /**
   * Optional logger for diagnostic messages. Defaults to `console`.
   * Inject `fastify.log` (or any pino-compatible logger) for structured,
   * level-aware, request-correlated logging.
   */
  logger?: Logger;
}

/**
 * The top-level drizzle database instance. Has `$client` + `.transaction(...)`.
 * Use this when you specifically need the root connection (e.g. to open a
 * transaction from a Fastify decorator).
 */
export type Database = ReturnType<typeof drizzle<Record<string, never>>>;

/**
 * Drizzle transaction handle as yielded to `db.transaction(async (tx) => ...)`.
 */
export type DbTransaction = PgTransaction<
  NodePgQueryResultHKT,
  Record<string, never>,
  ExtractTablesWithRelations<Record<string, never>>
>;

/**
 * DbClient accepts either the top-level database or an in-flight
 * transaction. Repository methods take this so the same call can
 * participate in an outer transaction or stand alone.
 */
export type DbClient = Database | DbTransaction;

/**
 * Database instance returned by the factory
 */
export interface DatabaseInstance {
  /** Drizzle database client for queries */
  db: Database;
  /** PostgreSQL connection pool for direct access */
  pool: DatabasePool;
  /** Close the database connection pool */
  close(): Promise<void>;
  /** Test the database connection @returns true if connection is successful, false otherwise */
  testConnection(): Promise<boolean>;
}
