import { PreconditionFailedError } from '@qauth-labs/shared-errors';
import type { FastifyRequest } from 'fastify';

import { recordRemovedAgents } from '../../helpers/account-removal';
import {
  type AgentAuthorityActor,
  endAgentAuthority,
} from '../../helpers/agent-authority-end';
import { emitUserEvent } from '../../helpers/user-events';
import type { AdminTransaction } from '../pipeline';
import { accountStateVersion, contactAddressOf, readAccount } from './accounts';
import {
  type AccountDeletionState,
  accountDeletionStateVersion,
  type DeletableAccount,
  readAccountDeletionState,
  USER_OPERATION_IDS,
} from './operations';

/**
 * AN ADMIN DELETES AN ACCOUNT (`users.delete`, ADR-020 §3, issues #681 and
 * #1090), in the admin handler's transaction, which the call's audit row and
 * its approval's consumption commit in too. In this order:
 *
 * 1. **The lock.** The account row as a change of it locks it, then the rows of the
 *    agents it owns (#1715), so that none is changed or created and no tree roots in
 *    one, then the token locks of the person and of the clients they own (#1725), so
 *    that a refresh under way commits; then the row `FOR UPDATE` (`users_lock_for_deletion`, migration 0080).
 *    That is the one lock a
 *    foreign key's key-share check waits for, so from here to the commit
 *    nothing adds a session, a code, a token, a credential or an admin grant
 *    of the account: a sign-in that completes meanwhile waits, and fails once
 *    the account is gone. Every session the cascade removes in step 5 is then
 *    one step 4 ended. An id the realm does not hold (unknown, deleted
 *    already, or another realm's account) locks nothing, and the call ends
 *    here: nothing is changed and no event is written, and the route answers
 *    as for a deletion; or 412 to a call that named the account's `ETag`
 *    (#1835), since the account it names is gone.
 * 2. **The account again**, as the approval and the classification were made
 *    against: read under the lock, refused once more when it has become a
 *    service account's or an admin's (409), and 412 when its version moved.
 *    A call that named the account's `ETag` is held to that version too: 412
 *    when anything of the account moved, what the approval does not bind
 *    included, such as its name.
 * 3. **What its active agents may do ends** (#1715), by the function that an owner's
 *    and an admin's end of one agent run (`endAgentAuthority`, #1704): every live
 *    Authority Tree that roots in the agent, for the reason `account_deleted`, and
 *    every code for it. Ending an agent's sessions needs an approval of its own
 *    elsewhere; here the approver was shown how many agents go. An inactive agent
 *    lost all of it as it was deactivated. The jobs put the ended tokens on the
 *    denylist and tell of the trees: each of them is refused at once all the same,
 *    since its `sub` names no account.
 * 4. **Every session ends**, browser and logout-only alike, through the
 *    sessions repository's `revokeForUser`, the path every revocation takes
 *    (#624, #893): the rows are locked in id order and revoked, their
 *    unredeemed codes spent, their registry rows deleted, and one
 *    `user.client_session_ended` notice is written per session and client
 *    that has a back-channel logout URI. The notices are the delivery role's
 *    outbox: they commit with the deletion or not at all, and the delivery
 *    role sends each client its logout token from them, signed for the
 *    session's `sub` and `sid` as they were, so it needs no row of the
 *    account.
 * 5. **The account is deleted** (`users_delete_account`, migrations 0080 and 0163):
 *    its agents first, active or not, with their avatars and bindings, each handle
 *    kept from every later agent of the realm, and then the account and, through
 *    the schema's cascades, its credentials, recovery codes,
 *    consents, attributes, upstream identities, refresh tokens, codes,
 *    sessions with their registry and family links, required actions and
 *    session epoch. Its live Authority Trees that root in no agent of its own end
 *    before, by a trigger (#1725). Its access tokens no longer introspect, and
 *    `/oauth/userinfo` refuses them: their `sub` names no account. A browser
 *    that still holds a session cookie finds no session behind it, so the
 *    next authorization request signs in again.
 * 6. **The events**: one `user.agent_deleted` per agent, and last the admin events,
 *    since each takes the realm's chain lock after the rows it changed: one
 *    `user.session_revoked` per session ended (CAEP `session-revoked`), then
 *    `user.deleted` (RISC `account-purged`), the actor the admin or the service
 *    account that filed the call.
 *
 * The outcome holds the contact address the account had, read under the lock:
 * the caller mails it the last notice about the account once the deletion
 * committed (#693). No audit row, event or answer carries it.
 *
 * A deadlock with a request of the same account in flight (a code exchange
 * that holds a row of the account and waits for its key-share lock) aborts one of the two; the call then fails and changes
 * nothing, and its retry deletes the account.
 */

/** What a deletion did. */
export type AccountDeletionOutcome<
  Account extends DeletableAccount = DeletableAccount,
> =
  /** The realm holds no account with that id: nothing changed. */
  | { readonly kind: 'absent' }
  | {
      readonly kind: 'deleted';
      readonly userId: string;
      /** The account as it stood under the lock, before the deletion. */
      readonly account: Account;
      /** The ids of the sessions it ended, in id order. */
      readonly endedSessions: readonly string[];
      /** The contact address the account had; `null` for none. For its last notice alone. */
      readonly contactAddress: string | null;
    };

/**
 * How a deletion reads the account under its lock (step 2): `users.delete`'s
 * own reading, or `admins.delete`'s (#1320), which deletes an admin account
 * once its grants are revoked. Each refuses what it does not delete.
 */
export interface AccountDeletionReader<Account extends DeletableAccount> {
  /** The operation a 412 names. */
  readonly operation: string;
  readonly read: (
    server: FastifyRequest['server'],
    realmId: string,
    userId: string,
    tx: AdminTransaction
  ) => Promise<{ readonly userId: string; readonly account: Account | null }>;
  readonly version: (state: {
    readonly userId: string;
    readonly account: Account | null;
  }) => string;
}

/** `users.delete`'s reading. */
const USER_DELETION_READER: AccountDeletionReader<DeletableAccount> = {
  operation: USER_OPERATION_IDS.delete,
  read: readAccountDeletionState,
  version: (state) =>
    accountDeletionStateVersion(state as AccountDeletionState),
};

/** What {@link deleteAccountOfRealm} acts on and records. */
export interface AccountDeletionInput {
  readonly realmId: string;
  readonly userId: string;
  /** The version of the state the call was classified, and approved, against. */
  readonly stateVersion: string | null;
  /**
   * The account's `ETag` when the call's `If-Match` named it
   * (`OperationClassification.entityVersion`), which the deletion holds the
   * whole account to; `null` when it named none.
   */
  readonly entityVersion: string | null;
  /** The admin handler's transaction (`adminTransaction`). */
  readonly tx: AdminTransaction;
  /** The events' actor (`adminEventActor`): the admin, or the service account. */
  readonly actor: { readonly type: 'user' | 'client'; readonly id: string };
  /** The same, as the agent token ledger names who ended the trees of an agent. */
  readonly endedBy: AgentAuthorityActor['endedBy'];
}

/**
 * The reason the deletion's sessions are revoked with: an admin's action, as
 * the operator tool's disablement ends them (#893). Their back-channel logout
 * notices carry it.
 */
export const DELETION_SESSION_REASON = 'admin';

/** Delete the account, as the module comment says. */
export async function deleteAccountOfRealm<
  Account extends DeletableAccount = DeletableAccount,
>(
  request: FastifyRequest,
  input: AccountDeletionInput,
  reader: AccountDeletionReader<Account> = USER_DELETION_READER as unknown as AccountDeletionReader<Account>
): Promise<AccountDeletionOutcome<Account>> {
  const { repositories } = request.server;
  const { realmId, entityVersion, tx, actor, endedBy } = input;
  const { operation } = reader;

  /** No account: nothing changes, and a call that named its `ETag` is refused. */
  const absent = (): { readonly kind: 'absent' } => {
    if (entityVersion !== null) {
      throw new PreconditionFailedError({ operation });
    }
    return { kind: 'absent' };
  };

  // 1. The lock, or no account: nothing changes.
  if (!(await repositories.users.lockForDeletion(realmId, input.userId, tx))) {
    return absent();
  }

  // 2. The account under the lock, as it was classified and approved.
  const state = await reader.read(request.server, realmId, input.userId, tx);
  const { userId, account } = state;
  if (account === null) return absent();
  if (reader.version(state) !== input.stateVersion) {
    throw new PreconditionFailedError({ operation });
  }
  // And whole, as the call named it.
  const whole = (await readAccount(request.server, realmId, userId, tx)).state;
  if (entityVersion !== null && accountStateVersion(whole) !== entityVersion) {
    throw new PreconditionFailedError({ operation });
  }

  // Where the person is told, read while there still is an account.
  const contactAddress = contactAddressOf(whole);

  // 3. What its active agents may do ends, one agent after the other.
  const agents = await repositories.agents.listByOwner(realmId, userId, tx);
  for (const agent of agents.filter(({ active }) => active)) {
    await endAgentAuthority(
      request,
      agent,
      'account_deleted',
      { endedBy, actor },
      tx
    );
  }

  // 4. Every session ends, each queuing its back-channel logout notices.
  const ended = await repositories.sessions.revokeForUser(
    realmId,
    userId,
    DELETION_SESSION_REASON,
    {},
    tx
  );

  // 5. The account goes, and its agents and what hangs off it with it. Its function's own
  // guard refuses a service account's account and an admin's, which the
  // lock and the read above rule out; should it refuse, nothing commits.
  if (!(await repositories.users.deleteAccount(realmId, userId, tx))) {
    throw new PreconditionFailedError({ operation });
  }

  // 6. The events, after the rows they record, those of the admin chain last.
  const events = { tx, realmId, userId, actor };
  await recordRemovedAgents(request, agents, events);
  const endedSessions = ended.map(({ session }) => session.id);
  for (const sid of endedSessions) {
    await emitUserEvent(
      request,
      'urn:qauth:event:user.session_revoked:v1-rc.0',
      { sid, reason: 'account_deleted' },
      events
    );
  }
  await emitUserEvent(
    request,
    'urn:qauth:event:user.deleted:v1-rc.0',
    {},
    events
  );
  return { kind: 'deleted', userId, account, endedSessions, contactAddress };
}
