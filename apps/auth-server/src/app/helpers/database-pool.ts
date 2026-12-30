import type { DatabasePluginOptions } from '@qauth-labs/fastify-plugin-db';
import type { DatabaseEnv } from '@qauth-labs/server-config';

/** The settings of the server's Postgres pool, from its configuration. */
export type DatabasePoolSettings = NonNullable<
  DatabasePluginOptions['config']['pool']
>;

/**
 * The pool settings of the environment (#1548), for the app's pool and for
 * the boot check that runs before it, so one set of variables decides both.
 */
export function databasePoolSettings(env: DatabaseEnv): DatabasePoolSettings {
  return {
    max: env.DB_POOL_MAX,
    min: env.DB_POOL_MIN,
    idleTimeoutMillis: env.DB_POOL_IDLE_TIMEOUT,
    connectionTimeoutMillis: env.DB_POOL_CONNECTION_TIMEOUT,
    statementTimeoutMillis: env.DB_STATEMENT_TIMEOUT,
    lockTimeoutMillis: env.DB_LOCK_TIMEOUT,
    idleInTransactionSessionTimeoutMillis:
      env.DB_IDLE_IN_TRANSACTION_SESSION_TIMEOUT,
    applicationName: env.DB_APPLICATION_NAME,
  };
}
