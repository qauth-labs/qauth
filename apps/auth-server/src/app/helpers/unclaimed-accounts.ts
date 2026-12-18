import {
  createRepositoryUnclaimedAccounts,
  type UnclaimedAccounts,
} from '@qauth-labs/fastify-plugin-sign-in-engine';
import type { FastifyInstance, FastifyRequest } from 'fastify';

import { endUserAuthSessions } from './auth-session';
import { EVENT_CLIENT_ID_MAX_LENGTH } from './interaction-record';
import { deleteSessionSideRecord } from './session-side-record';
import { emitUserEvent, type EventTransaction } from './user-events';

/**
 * THE END OF AN UNCLAIMED ACCOUNT AT THE FIRST MAILBOX PROOF (#641; ADR-017
 * Decision 8, PRO-17), as the sign-in engine's registration and reset run it
 * on the hosted pages (the web role) and at the authorization challenge
 * endpoint (the api role, #665), in one transaction:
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
 *    allots the successor's id, as the database allots every account's.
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

/** Why the end's sessions are revoked: their account is deleted. Their back-channel notices carry it. */
export const UNCLAIMED_END_SESSION_REASON = 'account_disabled';

/** What the end reads under its lock, which its events name. */
interface UnclaimedEndRead {
  /** The ids of the sessions it ended. */
  readonly sessions: readonly string[];
  /** The clients the account owns as a developer in the realm, which the deletion removes. */
  readonly clients: readonly { readonly clientId: string; readonly realmId: string }[];
}

/** What the server's end needs beside the process. */
export interface ServerUnclaimedAccountOptions {
  /** The request of the round that ends the account: its events' request member. */
  readonly requestOf: () => FastifyRequest | undefined;
  /** Clear the password failures of the address in the realm (the failure ladder's). */
  readonly clearPasswordFailures: (realmId: string, identifier: string) => Promise<void>;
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
  return createRepositoryUnclaimedAccounts<EventTransaction, UnclaimedEndRead>(
    { users: fastify.repositories.users },
    (work) => fastify.db.transaction(work),
    {
      ending: async ({ realmId, userId }, tx) => {
        const ended = await fastify.repositories.sessions.revokeForUser(
          realmId,
          userId,
          UNCLAIMED_END_SESSION_REASON,
          {},
          tx
        );
        const clients = await fastify.repositories.oauthClients.listByDeveloper(
          realmId,
          userId,
          tx
        );
        return {
          sessions: ended.map(({ session }) => session.id),
          clients: clients.map((client) => ({
            clientId: client.clientId,
            realmId: client.realmId,
          })),
        };
      },
      recorded: async ({ realmId, clientId, userId, successor, flow }, read, tx) => {
        const request = options.requestOf();
        if (request === undefined) {
          throw new Error('an unclaimed account ended outside the request that proved its mailbox');
        }
        const actor = { type: 'user' as const, id: successor };
        for (const client of read.clients) {
          await emitUserEvent(
            request,
            'urn:qauth:event:client.deleted:v1-rc.0',
            {},
            {
              tx,
              realmId: client.realmId,
              subject: { type: 'client', id: client.clientId },
              clientId: client.clientId,
              actor,
            }
          );
        }
        await emitUserEvent(
          request,
          'urn:qauth:event:user.unclaimed_ended:v1-rc.0',
          { successor, flow },
          {
            tx,
            realmId,
            userId,
            clientId: clientId.length <= EVENT_CLIENT_ID_MAX_LENGTH ? clientId : null,
            actor,
          }
        );
      },
      // Neither can undo the end, and neither may fail it: each failure is
      // logged. A side record expires with its session.
      committed: async ({ realmId, userId, identifier }, read) => {
        const after = async (step: string, work: () => Promise<unknown>) => {
          try {
            await work();
          } catch (error) {
            fastify.log.error(
              { err: error, realmId, step },
              'an unclaimed account was ended, but a step after it failed'
            );
          }
        };
        for (const sid of read.sessions) {
          await after('side_record', () => deleteSessionSideRecord(fastify, realmId, sid));
        }
        await after('auth_sessions', () =>
          endUserAuthSessions(fastify.redis, realmId, userId, {
            except: options.roundAuthSession?.(),
          })
        );
        await after('failure_ladder', () => options.clearPasswordFailures(realmId, identifier));
      },
    }
  );
}
