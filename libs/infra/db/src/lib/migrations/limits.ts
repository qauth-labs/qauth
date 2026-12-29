/**
 * The time limits of a migration session (#1548), apart from the server's
 * pool: a migration may rewrite or index a whole table, which takes longer
 * than any request may.
 */

/** The limits, in milliseconds. `0` sets none: the database's own applies. */
export interface MigrationLimits {
  /** One statement (`statement_timeout`). */
  readonly statementTimeoutMs: number;
  /** One wait for a lock (`lock_timeout`). */
  readonly lockTimeoutMs: number;
  /** A transaction with no statement running (`idle_in_transaction_session_timeout`). */
  readonly idleInTransactionSessionTimeoutMs: number;
}

/**
 * An hour for a statement, two minutes for a lock and ten for an idle
 * transaction. The lock limit is above the server's default for an idle
 * transaction, one minute, so a stuck one gives way before the migration does,
 * and no higher, because every query on a table queues behind a migration that
 * waits to lock it. The server's bulk work, such as a purge, may hold a table
 * longer; the run then rolls back and is run again.
 */
export const DEFAULT_MIGRATION_LIMITS: MigrationLimits = Object.freeze({
  statementTimeoutMs: 3_600_000,
  lockTimeoutMs: 120_000,
  idleInTransactionSessionTimeoutMs: 600_000,
});

/** The environment variable of each limit, as the migration runner reads it. */
export const MIGRATION_LIMIT_ENV: Readonly<
  Record<keyof MigrationLimits, string>
> = Object.freeze({
  statementTimeoutMs: 'DB_MIGRATION_STATEMENT_TIMEOUT',
  lockTimeoutMs: 'DB_MIGRATION_LOCK_TIMEOUT',
  idleInTransactionSessionTimeoutMs:
    'DB_MIGRATION_IDLE_IN_TRANSACTION_SESSION_TIMEOUT',
});

/** The largest time limit Postgres takes, in milliseconds: a 32-bit integer. */
const MAX_LIMIT_MS = 2_147_483_647;

/** What {@link migrationLimitsFromEnv} read. */
export type MigrationLimitsConfig =
  | { readonly valid: true; readonly limits: MigrationLimits }
  | { readonly valid: false; readonly problems: readonly string[] };

/** Read the limits from the environment. An unset or blank one keeps its default. */
export function migrationLimitsFromEnv(
  env: Readonly<Record<string, string | undefined>>
): MigrationLimitsConfig {
  const problems: string[] = [];
  const read = (limit: keyof MigrationLimits): number => {
    const name = MIGRATION_LIMIT_ENV[limit];
    const value = env[name]?.trim() ?? '';
    if (value === '') return DEFAULT_MIGRATION_LIMITS[limit];
    if (!/^\d+$/.test(value) || Number(value) > MAX_LIMIT_MS) {
      problems.push(
        `${name} must be a whole number of milliseconds from 0 to ${MAX_LIMIT_MS}.`
      );
    }
    return Number(value);
  };
  const limits: MigrationLimits = {
    statementTimeoutMs: read('statementTimeoutMs'),
    lockTimeoutMs: read('lockTimeoutMs'),
    idleInTransactionSessionTimeoutMs: read(
      'idleInTransactionSessionTimeoutMs'
    ),
  };
  return problems.length > 0
    ? { valid: false, problems }
    : { valid: true, limits };
}
