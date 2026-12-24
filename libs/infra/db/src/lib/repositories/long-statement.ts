import { sql } from 'drizzle-orm';

import type { DbClient } from '../../types';

/**
 * How long a statement that may touch every row of a realm, a client or a
 * table may run, in milliseconds: five minutes, the time limit of the
 * background jobs that send most of them.
 */
export const LONG_STATEMENT_TIMEOUT_MS = 300_000;

/**
 * Give the rest of a transaction at least {@link LONG_STATEMENT_TIMEOUT_MS}
 * per statement (#1548). The pool's own limit is meant for a request; a purge,
 * a realm's deletion or a realm-wide revocation on a large database can need
 * longer, and cut off it would roll back and never finish.
 *
 * It only raises: a longer limit, or none, stays as the operator set it. The
 * setting is transaction-local, so the pooled connection keeps its own.
 */
export async function allowLongStatement(tx: DbClient): Promise<void> {
  await tx.execute(
    sql`select set_config('statement_timeout', ${String(LONG_STATEMENT_TIMEOUT_MS)}, true)
          from pg_settings
         where name = 'statement_timeout'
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
