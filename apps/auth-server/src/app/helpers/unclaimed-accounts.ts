import {
  createRepositoryUnclaimedAccounts,
  type UnclaimedAccounts,
} from '@qauth-labs/fastify-plugin-sign-in-engine';
import type { FastifyInstance, FastifyRequest } from 'fastify';

import {
  type AccountRemovalRead,
  endAccountForRemoval,
  recordRemovedClients,
  tidyRemovedAccount,
} from './account-removal';
import { eventClientIdOfEngineClient } from './interaction-record';
import { emitUserEvent, type EventTransaction } from './user-events';

/**
 * THE END OF AN UNCLAIMED ACCOUNT AT THE FIRST MAILBOX PROOF (#641; ADR-017
 * Decision 8, PRO-17), as the sign-in engine's registration and reset run it
 * on the hosted pages (the web role) and at the authorization challenge
 * endpoint (the api role, #665), in one transaction. The steps around the
 * deletion are the shared removal's (`account-removal.ts`), which a person's
 * deletion of their own account runs too (#692):
 *
 * 1. The account and its password credential are locked while the account
 *    is unclaimed (`users_lock_unclaimed`, migration 0104): its password
 *    created it, nobody proved its address, and no operator verified it.
 * 2. Every session of the account ends through the sessions repository's
 *    `revokeForUser`, the path every revocation takes (#624): one
 *    `user.client_session_ended` notice is written per session and client
 *    with a back-channel logout URI, so the delivery role sends each client
 *    a logout token for the old `sub`. The clients the account owns as a
 *    developer are read.
 * 3. The account is deleted (`users_end_unclaimed`), with those clients and
 *    the API keys it owns, and through the schema's cascades its credentials
 *    of every kind, recovery codes, consents, refresh tokens, codes, sessions
 *    and session epoch. Audit rows and events keep its id. The function
 *    allots the successor's id, as the database allots every account's
 *    but an imported one's that kept its own (#1341).
 * 4. One `client.deleted` per client deleted, then `user.unclaimed_ended`,
 *    which names the ended account and `successor`, the id the owner's new
 *    account takes: the one record of both, which are never linked.
 *
 * After the commit the sessions' side records are dropped, every live
 * `auth_session` transaction of the ended account ends but the round's own
 * (#647), and the address's password failures are cleared, so the new
 * account starts with none. A session
 * still cached is ended at its next use: its account is gone
 * (`keepUsableSession`).
 *
 * The actor of the events is the person who proved the mailbox, named by
 * the successor's id: not the ended account's holder.
 */

/** What the server's end needs beside the process. */
export interface ServerUnclaimedAccountOptions {
  /** The request of the round that ends the account: its events' request member. */
  readonly requestOf: () => FastifyRequest | undefined;
  /** Clear the password failures of the address in the realm (the failure ladder's). */
  readonly clearPasswordFailures: (
    realmId: string,
    identifier: string
  ) => Promise<void>;
  /**
   * The `auth_session` transaction the ending round runs on, if any: it goes
   * on as the new address's registration, so the end spares it (#647).
   */
  readonly roundAuthSession?: () => string | undefined;
}

/** The engine's {@link UnclaimedAccounts} over the process's repositories. */
export function createServerUnclaimedAccounts(
  fastify: FastifyInstance,
  options: ServerUnclaimedAccountOptions
): UnclaimedAccounts {
  return createRepositoryUnclaimedAccounts<
    EventTransaction,
    AccountRemovalRead
  >(
    { users: fastify.repositories.users },
    (work) => fastify.db.transaction(work),
    {
      ending: ({ realmId, userId }, tx) =>
        endAccountForRemoval(fastify, { realmId, userId }, tx),
      recorded: async (
        { realmId, clientId, userId, successor, flow },
        read,
        tx
      ) => {
        const request = options.requestOf();
        if (request === undefined) {
          throw new Error(
            'an unclaimed account ended outside the request that proved its mailbox'
          );
        }
        const actor = { type: 'user' as const, id: successor };
        await recordRemovedClients(request, read, actor, tx);
        await emitUserEvent(
          request,
          'urn:qauth:event:user.unclaimed_ended:v1-rc.0',
          { successor, flow },
          {
            tx,
            realmId,
            userId,
            clientId: eventClientIdOfEngineClient(clientId),
            actor,
          }
        );
      },
      committed: ({ realmId, userId, identifier }, read) =>
        tidyRemovedAccount(fastify, { realmId, userId }, read, {
          keepAuthSession: options.roundAuthSession?.(),
          clearPasswordFailures: () =>
            options.clearPasswordFailures(realmId, identifier),
        }),
    }
  );
}
