import { sql } from 'drizzle-orm';

import type { DbClient } from '../../types';

/**
 * How long a statement that may touch every row of a table, a realm or a
 * client may run or wait for a lock, in milliseconds: an hour. Long enough
 * that a purge or a revocation finishes whatever the size of the database, and
 * still an end for one that is stuck.
 */
export const LONG_STATEMENT_TIMEOUT_MS = 3_600_000;

/**
 * Give the rest of a transaction at least {@link LONG_STATEMENT_TIMEOUT_MS}
 * per statement and per wait for a lock (#1548). The pool's own limits are
 * meant for a request. Bulk work on a large database can need longer, and cut
 * off it would roll back and start over forever; and a write that must not be
 * given up, such as a revocation, has to outwait bulk work on the same rows.
 *
 * It only raises: a longer limit, or none, stays as the operator set it. The
 * settings are transaction-local, so the pooled connection keeps its own.
 */
export async function allowLongStatement(tx: DbClient): Promise<void> {
  await tx.execute(
    sql`select set_config(name, ${String(LONG_STATEMENT_TIMEOUT_MS)}, true)
          from pg_settings
         where name in ('statement_timeout', 'lock_timeout')
           and setting::bigint between 1 and ${LONG_STATEMENT_TIMEOUT_MS - 1}`
  );
}

/** Run `work` after {@link allowLongStatement}, in `tx` or in a transaction of its own. */
export function withLongStatement<T>(
  defaultDb: DbClient,
  tx: DbClient | undefined,
  work: (invoker: DbClient) => Promise<T>
): Promise<T> {
  const run = async (invoker: DbClient): Promise<T> => {
    await allowLongStatement(invoker);
    return work(invoker);
  };
  return tx ? run(tx) : defaultDb.transaction((innerTx) => run(innerTx));
}
