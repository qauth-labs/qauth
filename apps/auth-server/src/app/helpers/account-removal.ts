import type { FastifyInstance, FastifyRequest } from 'fastify';

import type { AgentRecord } from './account-agents';
import { endUserAuthSessions } from './auth-session';
import { deleteSessionSideRecord } from './session-side-record';
import {
  emitUserEvent,
  type EventTransaction,
  type UserEventOptions,
} from './user-events';

/**
 * THE REMOVAL OF AN ACCOUNT OUTSIDE THE ADMIN API: what the end of an
 * unclaimed account (#641, `unclaimed-accounts.ts`) and a person's deletion of
 * their own (#692, `account-deletion.ts`) do around the deletion itself, which
 * each makes through a database function of its own, with its own conditions.
 *
 * In the deletion's transaction, once the account is locked:
 *
 * 1. {@link endAccountForRemoval}: every session of the account ends through
 *    the sessions repository's `revokeForUser`, the path every revocation
 *    takes (#624): its unredeemed codes are spent, and one
 *    `user.client_session_ended` notice is written per session and client with
 *    a back-channel logout URI, so the delivery role sends each client a logout
 *    token for the account's `sub`. The cascade removes the session rows, and
 *    with them what a later revocation would notify, so this comes first. The
 *    clients the account owns as a developer are read, which the deletion
 *    removes.
 * 2. The caller's database function deletes the account, with those clients
 *    and the API keys it owns and, through the schema's cascades, everything
 *    keyed to it. Audit rows and events keep its id.
 * 3. {@link recordRemovedClients}: one `client.deleted` per client. The caller
 *    records its own event after it. A person's deletion, and an admin's, also
 *    record each agent that went with the account ({@link recordRemovedAgents},
 *    #1715); an unclaimed account owns none, since nobody verified it.
 *
 * After the commit, {@link tidyRemovedAccount} drops what the account held in
 * Redis. A session still cached is ended at its next use: its account is gone
 * (`keepUsableSession`).
 *
 * An admin's deletion (`admin/users/deletion.ts`) is not this one: it runs in
 * the admin pipeline's transaction, under an approval, takes active agents too
 * and leaves the clients the account owned to the realm.
 */

/** Why a removed account's sessions are revoked. Their back-channel notices carry it. */
export const REMOVED_ACCOUNT_SESSION_REASON = 'account_disabled';

/** The account a removal is of. */
export interface RemovedAccount {
  readonly realmId: string;
  readonly userId: string;
}

/** What a removal reads under the account's lock, which its events and its tidying name. */
export interface AccountRemovalRead {
  /** The ids of the sessions it ended. */
  readonly sessions: readonly string[];
  /** The clients the account owns as a developer in the realm, which the deletion removes. */
  readonly clients: readonly {
    readonly clientId: string;
    readonly realmId: string;
  }[];
}

/** Step 1: end every session of the locked account, and read the clients it owns. */
export async function endAccountForRemoval(
  fastify: FastifyInstance,
  { realmId, userId }: RemovedAccount,
  tx: EventTransaction
): Promise<AccountRemovalRead> {
  const ended = await fastify.repositories.sessions.revokeForUser(
    realmId,
    userId,
    REMOVED_ACCOUNT_SESSION_REASON,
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
}

/** Step 3: one `client.deleted` per client the deletion removed, by `actor`. */
export async function recordRemovedClients(
  request: FastifyRequest,
  { clients }: Pick<AccountRemovalRead, 'clients'>,
  actor: Exclude<UserEventOptions['actor'], string | undefined>,
  tx: EventTransaction
): Promise<void> {
  for (const client of clients) {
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
}

/** An agent a deletion removes with its owner's account, as its event names it. */
export type RemovedAgent = Pick<AgentRecord, 'id' | 'handle'>;

/**
 * One `user.agent_deleted` per agent that went with its owner's account (#1715), by
 * whoever deleted the account: `options` are those of the `user.deleted` it goes with.
 */
export async function recordRemovedAgents(
  request: FastifyRequest,
  agents: readonly RemovedAgent[],
  options: UserEventOptions & { readonly tx: EventTransaction }
): Promise<void> {
  for (const { id, handle } of agents) {
    await emitUserEvent(
      request,
      'urn:qauth:event:user.agent_deleted:v1-rc.0',
      { agentId: id, handle },
      options
    );
  }
}

/** What {@link tidyRemovedAccount} drops beside the sessions' side records. */
export interface RemovedAccountTidying {
  /** The `auth_session` transaction that goes on without the account, if any (#647). */
  readonly keepAuthSession?: string | undefined;
  /** Clear the password failures of the address the account signed in with, if it had one. */
  readonly clearPasswordFailures?: () => Promise<unknown>;
}

/**
 * After the commit: drop the ended sessions' side records, end every live
 * `auth_session` transaction of the account (#647) and clear its address's
 * password failures, so a new account of the address starts with none.
 *
 * None of it can undo the removal, and none may fail it: each failure is
 * logged, and what is left lapses by itself.
 */
export async function tidyRemovedAccount(
  fastify: FastifyInstance,
  { realmId, userId }: RemovedAccount,
  { sessions }: Pick<AccountRemovalRead, 'sessions'>,
  tidying: RemovedAccountTidying = {}
): Promise<void> {
  const after = async (step: string, work: () => Promise<unknown>) => {
    try {
      await work();
    } catch (error) {
      fastify.log.error(
        { err: error, realmId, step },
        'an account was removed, but a step after it failed'
      );
    }
  };
  for (const sid of sessions) {
    await after('side_record', () =>
      deleteSessionSideRecord(fastify, realmId, sid)
    );
  }
  await after('auth_sessions', () =>
    endUserAuthSessions(fastify.redis, realmId, userId, {
      except: tidying.keepAuthSession,
    })
  );
  const { clearPasswordFailures } = tidying;
  if (clearPasswordFailures !== undefined)
    await after('failure_ladder', clearPasswordFailures);
}
