/**
 * Unit tests for {@link truncateDomainTables}: the statement it sends and when
 * it tries again. A fake runner stands in for the pool; the integration
 * suites run the statement against Postgres itself.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import {
  truncateDomainTables,
  truncateDomainTablesStatement,
} from './drizzle-migrations';

/** A Postgres error as `pg` throws it. */
function postgresError(code: string, message: string): Error {
  return Object.assign(new Error(message), { code });
}

/** A runner that throws `errors` in turn, then succeeds. */
function runner(...errors: Error[]) {
  const query = vi.fn<(statement: string) => Promise<unknown>>(async () => {
    const error = errors.shift();
    if (error) throw error;
    return { rows: [] };
  });
  return { query };
}

describe('truncateDomainTables', () => {
  beforeEach(() => {
    vi.useFakeTimers();
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  it('empties the tables in one statement, with a lock timeout for its own transaction', async () => {
    const db = runner();

    await truncateDomainTables(db, {
      tables: ['users', 'realms'],
      lockTimeoutMs: 250,
    });

    expect(db.query).toHaveBeenCalledTimes(1);
    const statement = db.query.mock.calls[0]?.[0];
    expect(statement).toBe(
      "DO $truncate$ BEGIN PERFORM set_config('lock_timeout', '250ms', true); " +
        `${truncateDomainTablesStatement(['users', 'realms'])}; END $truncate$`
    );
  });

  it.each([
    ['a deadlock', '40P01'],
    ['a lock it could not get in time', '55P03'],
  ])('tries again after %s', async (_name, code) => {
    const db = runner(
      postgresError(code, 'lock conflict'),
      postgresError(code, 'lock conflict')
    );

    const done = truncateDomainTables(db);
    await vi.runAllTimersAsync();
    await done;

    expect(db.query).toHaveBeenCalledTimes(3);
  });

  it('throws the last lock conflict once every attempt met one', async () => {
    const db = runner(
      postgresError('40P01', 'deadlock detected'),
      postgresError('55P03', 'canceling statement due to lock timeout')
    );

    const done = truncateDomainTables(db, { attempts: 2 });
    const settled = expect(done).rejects.toMatchObject({ code: '55P03' });
    await vi.runAllTimersAsync();
    await settled;

    expect(db.query).toHaveBeenCalledTimes(2);
  });

  it('throws any other error at once', async () => {
    const db = runner(
      postgresError('42P01', 'relation "users" does not exist')
    );

    await expect(truncateDomainTables(db)).rejects.toMatchObject({
      code: '42P01',
    });
    expect(db.query).toHaveBeenCalledTimes(1);
  });

  it.each([
    [{ lockTimeoutMs: 0 }],
    [{ lockTimeoutMs: 1.5 }],
    [{ attempts: 0 }],
    [{ attempts: Number.NaN }],
  ])('refuses %j before it runs anything', async (options) => {
    const db = runner();

    await expect(truncateDomainTables(db, options)).rejects.toBeInstanceOf(
      RangeError
    );
    expect(db.query).not.toHaveBeenCalled();
  });
});
