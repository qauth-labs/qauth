import { databaseEnvSchema } from '@qauth-labs/server-config';
import { describe, expect, it } from 'vitest';

import { databasePoolSettings } from './database-pool';

describe('databasePoolSettings (#1548)', () => {
  it('hands every pool setting of the configuration to the pool', () => {
    const env = databaseEnvSchema.parse({
      DATABASE_URL: 'postgresql://qauth:pw@localhost:5432/qauth',
      DB_POOL_MAX: '11',
      DB_POOL_MIN: '3',
      DB_POOL_IDLE_TIMEOUT: '4',
      DB_POOL_CONNECTION_TIMEOUT: '5',
      DB_STATEMENT_TIMEOUT: '6',
      DB_LOCK_TIMEOUT: '7',
      DB_IDLE_IN_TRANSACTION_SESSION_TIMEOUT: '8',
      DB_APPLICATION_NAME: 'nine',
    });

    expect(databasePoolSettings(env)).toEqual({
      max: 11,
      min: 3,
      idleTimeoutMillis: 4,
      connectionTimeoutMillis: 5,
      statementTimeoutMillis: 6,
      lockTimeoutMillis: 7,
      idleInTransactionSessionTimeoutMillis: 8,
      applicationName: 'nine',
    });
  });
});
