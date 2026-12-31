import { describe, expect, it } from 'vitest';

import { describeCommandError } from './command-error';

/** An unexpected error as every operator command prints it (#1852). */

/** drizzle-orm's error of a failed query: its message quotes the SQL and the values. */
class DrizzleQueryError extends Error {
  readonly query: string;
  readonly params: unknown[];

  constructor(query: string, params: unknown[], cause?: Error) {
    super(`Failed query: ${query}\nparams: ${params.map(String).join(',')}`, {
      cause,
    });
    this.query = query;
    this.params = params;
  }
}

const SQL = 'insert into "realm_keys" ("kid", "wrapped_dek") values ($1, $2)';
const SEALED = Buffer.alloc(40, 0x5a).toString('hex');

describe('describeCommandError', () => {
  it("says what the database refused, without the query's SQL or a value of it", () => {
    const error = new DrizzleQueryError(
      SQL,
      ['kid-1', SEALED],
      new Error('permission denied for table realm_keys')
    );

    expect(describeCommandError(error)).toBe(
      'the database refused a query: Error: permission denied for table realm_keys'
    );
  });

  it('takes out a value the database quotes in its own message', () => {
    const error = new DrizzleQueryError(
      SQL,
      [7, null, SEALED],
      new Error(`invalid input syntax for type uuid: "${SEALED}"`)
    );

    expect(describeCommandError(error)).toBe(
      'the database refused a query: Error: invalid input syntax for type uuid: "…"'
    );
  });

  it('knows a failed query by its members, as a bundle may rename the class', () => {
    const renamed = Object.assign(new Error(`Failed query: ${SQL}`), {
      params: [SEALED],
    });

    expect(describeCommandError(renamed)).toBe('the database refused a query');
  });

  it('names the first failure of a connection tried at several addresses', () => {
    const refused = new AggregateError([
      new Error('connect ECONNREFUSED ::1:5432'),
      new Error('connect ECONNREFUSED 127.0.0.1:5432'),
    ]);

    expect(describeCommandError(refused)).toBe(
      'Error: connect ECONNREFUSED ::1:5432'
    );
    expect(describeCommandError(new DrizzleQueryError(SQL, [], refused))).toBe(
      'the database refused a query: Error: connect ECONNREFUSED ::1:5432'
    );
  });

  it('prints any other error by its name and message, and never its stack', () => {
    expect(describeCommandError(new TypeError('bad'))).toBe('TypeError: bad');
    expect(describeCommandError('thrown text')).toBe('thrown text');
  });
});
