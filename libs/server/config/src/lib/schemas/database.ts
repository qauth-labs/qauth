import { z } from 'zod';

import type { BaseEnv } from './base';

/**
 * The database passwords QAuth's example files published (#1864): the default
 * of `docker-compose.yml` up to 0.3, which `.env.docker.example` had too, and
 * the one in `.env.example`. A deployment that kept its old `.env` may still
 * run with one.
 */
export const PUBLISHED_DATABASE_PASSWORDS: readonly string[] = Object.freeze([
  'qauth_dev_password',
  'password',
]);

/** Where the steps to change the database password are read. */
const DATABASE_PASSWORD_URL =
  'https://docs.qauth.dev/operate/docker/#postgresql';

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

/** A warning the boot logs about the database settings, naming its variable. */
export interface DatabaseWarning {
  readonly variable: 'DATABASE_URL';
  readonly message: string;
}

/**
 * The password `pg` signs in with for `databaseUrl`: a `password` parameter
 * wins over the one before the host, and both are percent-decoded. `undefined`
 * for a URL that does not decode. No error leaves this function, since the
 * runtime's own would hold the URL.
 */
function databasePasswordOf(databaseUrl: string): string | undefined {
  try {
    const url = new URL(databaseUrl);
    return (
      url.searchParams.getAll('password').at(-1) ||
      decodeURIComponent(url.password)
    );
  } catch {
    return undefined;
  }
}

/**
 * What the boot warns about in the database settings (#1864): in production, a
 * password in `DATABASE_URL` that QAuth's example files published
 * ({@link PUBLISHED_DATABASE_PASSWORDS}). A warning and not a refusal, unlike
 * the published session cookie secrets, since a deployment that runs with one
 * must still start. The message never holds the password or the URL.
 */
export function databasePasswordWarnings(
  env: Pick<DatabaseEnv, 'DATABASE_URL'> & Pick<BaseEnv, 'NODE_ENV'>
): DatabaseWarning[] {
  if (env.NODE_ENV !== 'production') return [];
  const password = databasePasswordOf(env.DATABASE_URL);
  if (
    password === undefined ||
    !PUBLISHED_DATABASE_PASSWORDS.includes(password)
  ) {
    return [];
  }
  return [
    {
      variable: 'DATABASE_URL',
      message: `DATABASE_URL holds a database password that QAuth's example files published: anyone who reaches the database can sign in to it. Change the password in PostgreSQL and in the setting; the steps are at ${DATABASE_PASSWORD_URL}`,
    },
  ];
}
