import { and, asc, eq, inArray, type SQL } from 'drizzle-orm';

import type { DbClient } from '../../types';
import { oauthClients } from '../schema/core';
import { authorizationCodes } from '../schema/tokens';
import { allowLongStatement } from './long-statement';
import { lockClientTokens, lockUserTokens } from './refresh-tokens.repository';

/**
 * Lock `clients` until `tx` ends, before their rows are deleted or a write takes
 * from their agents (#1725): the triggers of migration 0157 then end nodes of
 * Authority Trees, and take no token lock themselves. In the lock order of the auth
 * server's `agent-token-ledger.ts`:
 *
 * 1. the clients' rows, in id order and `FOR NO KEY UPDATE`, which the foreign key
 *    of a token under way does not wait for, and their unredeemed codes, each of
 *    which a redemption holds while it waits for 3. The row of `person` is the
 *    caller's to lock, before this;
 * 2. the token lock of `person`, whose account goes with the clients;
 * 3. each client's token lock.
 *
 * So each rotation under way commits first, and the next one waits. Lock every
 * client of a transaction in one call: the walk for one client may hold the tree
 * that a rotation under way for another one waits for.
 *
 * The rest of `tx` has the time bulk work has, since such an end must not be given
 * up. Without `person`, clients that do not exist lock nothing.
 */
export async function lockClientsForEnd(
  tx: DbClient,
  clients: SQL | undefined,
  person?: string
): Promise<void> {
  await allowLongStatement(tx);
  const rows = await tx
    .select({ id: oauthClients.id })
    .from(oauthClients)
    .where(clients)
    .orderBy(asc(oauthClients.id))
    .for('no key update');
  const ids = rows.map(({ id }) => id);
  if (ids.length > 0) {
    await tx
      .select({ id: authorizationCodes.id })
      .from(authorizationCodes)
      .where(
        and(
          inArray(authorizationCodes.oauthClientId, ids),
          eq(authorizationCodes.used, false)
        )
      )
      .orderBy(asc(authorizationCodes.id))
      .for('update');
  }
  if (person !== undefined) await lockUserTokens(tx, 'revoke', person);
  for (const id of ids) await lockClientTokens(tx, 'revoke', id);
}
