import { z } from 'zod';

/** The largest time limit Postgres takes, in milliseconds: a 32-bit integer. */
const POSTGRES_MAX_TIMEOUT_MS = 2_147_483_647;

/** The longest name `pg_stat_activity` shows whole, in bytes. */
const POSTGRES_MAX_NAME_LENGTH = 63;

/** A blank value is unset: for a time limit it must not read as 0, which turns the limit off. */
function blankAsUnset<T extends z.ZodType>(schema: T) {
  return z.preprocess(
    (value) =>
      typeof value === 'string' && value.trim() === '' ? undefined : value,
    schema
  );
}

/** A time limit on the database's work, in milliseconds. `0` sets none. */
function timeLimit(defaultMs: number) {
  return blankAsUnset(
    z.coerce
      .number()
      .int()
      .min(0)
      .max(POSTGRES_MAX_TIMEOUT_MS)
      .default(defaultMs)
  );
}

/**
 * Database environment configuration schema
 * PostgreSQL connection and pool settings
 */
export const databaseEnvSchema = z.object({
  /**
   * PostgreSQL connection URL (required)
   */
  DATABASE_URL: z.url(),

  /**
   * Maximum number of connections in the pool
   */
  DB_POOL_MAX: z.coerce.number().int().min(1).default(20),

  /**
   * Minimum number of connections in the pool
   */
  DB_POOL_MIN: z.coerce.number().int().min(1).default(2),

  /**
   * Idle connection timeout in milliseconds
   */
  DB_POOL_IDLE_TIMEOUT: z.coerce.number().int().min(1).default(10000),

  /**
   * Connection timeout in milliseconds
   */
  DB_POOL_CONNECTION_TIMEOUT: z.coerce.number().int().min(1).default(2000),

  /**
   * How long one statement may run, in milliseconds (Postgres
   * `statement_timeout`, #1548). `0` sets none.
   */
  DB_STATEMENT_TIMEOUT: timeLimit(30_000),

  /**
   * How long one statement may wait for a lock, in milliseconds (Postgres
   * `lock_timeout`). `0` sets none.
   */
  DB_LOCK_TIMEOUT: timeLimit(10_000),

  /**
   * How long an open transaction may sit with no statement running, in
   * milliseconds (Postgres `idle_in_transaction_session_timeout`). `0` sets
   * none.
   */
  DB_IDLE_IN_TRANSACTION_SESSION_TIMEOUT: timeLimit(60_000),

  /**
   * The name the server's connections show in `pg_stat_activity`: printable
   * ASCII, the characters Postgres keeps as they are.
   */
  DB_APPLICATION_NAME: blankAsUnset(
    z
      .string()
      .trim()
      .regex(/^[\x20-\x7e]+$/, 'DB_APPLICATION_NAME must be printable ASCII')
      .max(POSTGRES_MAX_NAME_LENGTH)
      .default('qauth-auth-server')
  ),

  /**
   * How long, in milliseconds, the auth server waits at boot for the
   * database to have every migration of its release (#474). It then exits,
   * naming the missing ones. `0` checks once; at most an hour.
   */
  DB_MIGRATION_WAIT_MS: z.coerce
    .number()
    .int()
    .min(0)
    .max(3_600_000)
    .default(60_000),
});

/**
 * Database environment configuration type
 */
export type DatabaseEnv = z.infer<typeof databaseEnvSchema>;
