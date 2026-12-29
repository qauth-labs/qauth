import { drizzle } from 'drizzle-orm/node-postgres';
import type { Pool } from 'pg';
import { describe, expect, it } from 'vitest';

import type { DbClient } from '../db';
import { LONG_STATEMENT_TIMEOUT_MS, withLongStatement } from './long-statement';

/** A `pg` client that records each statement's text and values. */
function createRecordingDb() {
  const queries: { text: string; values: readonly unknown[] }[] = [];
  const client = {
    query: (config: { text: string } | string, values: unknown[] = []) => {
      queries.push({
        text: typeof config === 'string' ? config : config.text,
        values,
      });
      return Promise.resolve({
        rows: [],
        rowCount: 0,
        fields: [],
        command: '',
        oid: 0,
      });
    },
  };
  return {
    db: drizzle(client as unknown as Pool) as unknown as DbClient,
    queries,
  };
}

/**
 * The statement limit of a bulk statement (#1548). That it only raises, and
 * only for its transaction, is Postgres's to show: `db.integration.test.ts`.
 */
describe('withLongStatement', () => {
  it('raises the limit first, in a transaction of its own, and returns the result', async () => {
    const { db, queries } = createRecordingDb();
    const work = async (tx: DbClient) => {
      await tx.execute('delete from "t"');
      return 'done';
    };

    await expect(withLongStatement(db, undefined, work)).resolves.toBe('done');

    expect(queries.map(({ text }) => text)).toEqual([
      'begin',
      expect.stringContaining('set_config(name, $1, true)'),
      'delete from "t"',
      'commit',
    ]);
    expect(queries[1]?.values).toEqual([
      String(LONG_STATEMENT_TIMEOUT_MS),
      LONG_STATEMENT_TIMEOUT_MS - 1,
    ]);
  });

  it("runs in the caller's transaction when it has one", async () => {
    const { db, queries } = createRecordingDb();
    await withLongStatement(db, db, async (tx) =>
      tx.execute('delete from "t"')
    );
    expect(queries.map(({ text }) => text)).toEqual([
      expect.stringContaining('set_config('),
      'delete from "t"',
    ]);
  });
});
