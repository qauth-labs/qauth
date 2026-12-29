import { describe, expect, it } from 'vitest';

import { databaseEnvSchema } from './database';

const URL = 'postgresql://qauth:pw@localhost:5432/qauth';

/**
 * DB_MIGRATION_WAIT_MS (#474): how long the auth server waits at boot for
 * the migration runner before it exits naming the missing migrations.
 */
describe('databaseEnvSchema DB_MIGRATION_WAIT_MS', () => {
  const wait = (raw?: string) =>
    databaseEnvSchema.parse(
      raw === undefined
        ? { DATABASE_URL: URL }
        : { DATABASE_URL: URL, DB_MIGRATION_WAIT_MS: raw }
    ).DB_MIGRATION_WAIT_MS;

  it('defaults to 60 seconds', () => {
    expect(wait()).toBe(60_000);
  });

  it('accepts 0, which checks once, and up to an hour', () => {
    expect(wait('0')).toBe(0);
    expect(wait('5000')).toBe(5_000);
    expect(wait('3600000')).toBe(3_600_000);
  });

  it('refuses a negative, fractional or longer wait', () => {
    for (const raw of ['-1', '1.5', '3600001', 'forever']) {
      expect(() => wait(raw), raw).toThrow();
    }
  });
});

/**
 * The time limits on the database's work (#1548). A blank value must not read
 * as 0, which would turn a limit off without a word.
 */
describe('databaseEnvSchema time limits', () => {
  const parse = (env: Record<string, string> = {}) =>
    databaseEnvSchema.parse({ DATABASE_URL: URL, ...env });

  it('limits a statement to 30 s, a lock wait to 10 s and an idle transaction to 60 s', () => {
    expect(parse()).toMatchObject({
      DB_STATEMENT_TIMEOUT: 30_000,
      DB_LOCK_TIMEOUT: 10_000,
      DB_IDLE_IN_TRANSACTION_SESSION_TIMEOUT: 60_000,
      DB_APPLICATION_NAME: 'qauth-auth-server',
    });
  });

  it.each([
    ['DB_STATEMENT_TIMEOUT', 30_000],
    ['DB_LOCK_TIMEOUT', 10_000],
    ['DB_IDLE_IN_TRANSACTION_SESSION_TIMEOUT', 60_000],
  ] as const)(
    '%s takes 0 and what Postgres takes, and reads blank as unset',
    (name, unset) => {
      expect(parse({ [name]: '0' })[name]).toBe(0);
      expect(parse({ [name]: '2147483647' })[name]).toBe(2_147_483_647);
      expect(parse({ [name]: ' ' })[name]).toBe(unset);
      for (const raw of ['-1', '1.5', '2147483648', '30s']) {
        expect(() => parse({ [name]: raw }), raw).toThrow();
      }
    }
  );

  it('takes a name Postgres shows as it is', () => {
    expect(
      parse({ DB_APPLICATION_NAME: 'qauth web 1' }).DB_APPLICATION_NAME
    ).toBe('qauth web 1');
    expect(parse({ DB_APPLICATION_NAME: '' }).DB_APPLICATION_NAME).toBe(
      'qauth-auth-server'
    );
    for (const raw of ['a'.repeat(64), 'qäuth', 'a\nb']) {
      expect(() => parse({ DB_APPLICATION_NAME: raw }), raw).toThrow();
    }
  });
});
