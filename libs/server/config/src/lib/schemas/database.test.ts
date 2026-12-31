import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';

import { describe, expect, it } from 'vitest';

import {
  databaseEnvSchema,
  databasePasswordWarnings,
  PUBLISHED_DATABASE_PASSWORDS,
} from './database';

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

/**
 * A database password QAuth's example files published (#1864): a deployment
 * that kept its `.env` from before 0.4.0 may still run with one.
 */
describe('databasePasswordWarnings', () => {
  const warningsFor = (
    databaseUrl: string,
    NODE_ENV: 'development' | 'production' | 'test' = 'production'
  ) =>
    databasePasswordWarnings({
      NODE_ENV,
      DATABASE_URL: databaseEnvSchema.parse({ DATABASE_URL: databaseUrl })
        .DATABASE_URL,
    });

  it('gives one warning for each published password in production, and none elsewhere', () => {
    expect(PUBLISHED_DATABASE_PASSWORDS).toEqual([
      'qauth_dev_password',
      'password',
    ]);
    for (const password of PUBLISHED_DATABASE_PASSWORDS) {
      const url = `postgresql://qauth:${password}@postgres:5432/qauth`;
      expect(warningsFor(url), password).toHaveLength(1);
      expect(warningsFor(url, 'development'), password).toEqual([]);
      expect(warningsFor(url, 'test'), password).toEqual([]);
    }
  });

  it('finds it percent-encoded, and in the `password` parameter, which pg reads first', () => {
    for (const url of [
      'postgresql://qauth:qauth%5Fdev%5Fpassword@postgres:5432/qauth',
      'postgresql://qauth:%70%61%73%73%77%6F%72%64@postgres:5432/qauth',
      'postgresql://qauth@postgres:5432/qauth?password=qauth_dev_password',
      'postgresql://qauth:its-own@postgres:5432/qauth?password=qauth%5Fdev_password',
      'postgresql://qauth:password@postgres:5432/qauth?password=',
    ]) {
      expect(warningsFor(url), url).toHaveLength(1);
    }
  });

  it('says nothing about another password, no password, or one that does not decode', () => {
    for (const url of [
      'postgresql://qauth:4f1c0a9e2b7d@postgres:5432/qauth',
      'postgresql://qauth:Password@postgres:5432/qauth',
      'postgresql://qauth:password1@postgres:5432/qauth',
      'postgresql://password:its-own@postgres:5432/password',
      'postgresql://qauth:password@postgres:5432/qauth?password=its-own',
      'postgresql://qauth@postgres:5432/qauth',
      'postgresql://qauth:password%@postgres:5432/qauth',
      'postgresql://qauth:%E0%A4@postgres:5432/qauth',
    ]) {
      expect(warningsFor(url), url).toEqual([]);
    }
  });

  it('names the variable and the steps, and holds neither the password nor the URL', () => {
    const [warning, ...others] = warningsFor(
      'postgresql://qauth-owner:qauth_dev_password@db.internal:5432/identities'
    );

    expect(others).toEqual([]);
    expect(warning).toEqual({
      variable: 'DATABASE_URL',
      message:
        "DATABASE_URL holds a database password that QAuth's example files published: anyone who reaches the database can sign in to it. Change the password in PostgreSQL and in the setting; the steps are at https://docs.qauth.dev/operate/docker/#postgresql",
    });
  });

  it('knows the password the example file of this release has', () => {
    const example = readFileSync(
      resolve(__dirname, '../../../../../../.env.example'),
      'utf8'
    );
    const url = /^DATABASE_URL=(\S+)$/m.exec(example)?.[1] ?? '';

    expect(warningsFor(url)).toHaveLength(1);
  });
});
