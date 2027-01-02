import { tombstoneEndedSessions } from '@qauth-labs/fastify-plugin-sessions';
import type { FastifyRequest } from 'fastify';

import type { BackgroundTasks } from '../../helpers/background-tasks';
import { endSignInsInProgress } from '../../helpers/password-change-cutoff';
import { deleteSessionSideRecord } from '../../helpers/session-side-record';
import { emitUserEvent } from '../../helpers/user-events';
import { type adminEventActor, afterAdminCommit } from '../pipeline';
import type { ChangeContext } from './account-changes';
import { DELETION_SESSION_REASON } from './deletion';

/**
 * WHAT ENDS WITH A CREDENTIAL AN ADMIN REMOVES, the same for a user's account
 * (`credential-routes.ts`) and an admin's (`../administration/admins-routes.ts`):
 * its sessions, codes and refresh tokens in the change's transaction, and after
 * the commit its sign-ins in progress and what they opened meanwhile.
 */

/** The account whose access ends, and the transaction it ends in. */
export type EndedAccount = Pick<ChangeContext, 'realmId' | 'userId' | 'tx'>;

/** Why a removal revokes the account's refresh tokens. */
const REMOVAL_REVOKE_REASON = 'credentials_removed';

/**
 * End what the account holds signed in, in the change's transaction: its
 * unredeemed codes are spent, its refresh tokens revoked and every session
 * ended, each with a `user.session_revoked`, as a disablement does: a
 * credential an admin removes is one nobody trusts any longer, and a token a
 * sign-in with it obtained should not outlive it. Each session's clients are
 * queued a back-channel logout by its revocation.
 */
export async function endEverySession(
  request: FastifyRequest,
  context: EndedAccount,
  actor: ReturnType<typeof adminEventActor>
): Promise<string[]> {
  // Codes first, so none redeemed meanwhile opens a family after the revoke.
  await endCodesAndFamilies(request, context);
  return endSessions(request, context, actor);
}

/** Spend the account's unredeemed codes, then revoke its refresh tokens. */
async function endCodesAndFamilies(
  request: FastifyRequest,
  { userId, tx }: Pick<EndedAccount, 'userId' | 'tx'>
): Promise<void> {
  const server = request.server;
  await server.repositories.authorizationCodes.invalidateForUser(userId, tx);
  await server.repositories.refreshTokens.revokeAllForUser(
    userId,
    REMOVAL_REVOKE_REASON,
    { trees: 'end' },
    tx
  );
}

/** End the account's live sessions, one event each. */
async function endSessions(
  request: FastifyRequest,
  { realmId, userId, tx }: EndedAccount,
  actor: ReturnType<typeof adminEventActor>
): Promise<string[]> {
  const ended = await request.server.repositories.sessions.revokeForUser(
    realmId,
    userId,
    DELETION_SESSION_REASON,
    {},
    tx
  );
  for (const { session } of ended) {
    await emitUserEvent(
      request,
      'urn:qauth:event:user.session_revoked:v1-rc.0',
      { sid: session.id, reason: 'credentials_removed' },
      { tx, realmId, userId, actor }
    );
  }
  return ended.map(({ session }) => session.id);
}

/**
 * Stop every sign-in in progress of the account at its next round (#844's
 * cutoff): now, in the change's transaction and under its lock of the account,
 * so a round that waits for the lock to store a factor or recovery codes finds
 * the cutoff, and again once the change committed. With `ends`, for a change that ends every
 * session, end after the cutoff what a sign-in or a session opened while the
 * change ran, then tell the session cache of every session ended. None of
 * these can undo the change; a failure is logged.
 */
export async function cutSignIns(
  request: FastifyRequest,
  tasks: BackgroundTasks,
  account: { readonly realmId: string; readonly userId: string },
  ends?: {
    readonly actor: ReturnType<typeof adminEventActor>;
    /** The sessions the change itself ended. */
    readonly ended: readonly string[];
  }
): Promise<void> {
  const server = request.server;
  const { realmId, userId } = account;
  await endSignInsInProgress(server, realmId, userId);
  afterAdminCommit(request, () => {
    tasks.run(async () => {
      let cutoff: unknown;
      try {
        await endSignInsInProgress(server, realmId, userId);
      } catch (error) {
        // Thrown again below: the sessions end whatever the cutoff did.
        if (ends === undefined) throw error;
        cutoff = error;
      }
      if (ends === undefined) return;
      const late = await server.db.transaction(async (tx) => {
        const sids = await endSessions(
          request,
          { realmId, userId, tx },
          ends.actor
        );
        await endCodesAndFamilies(request, { userId, tx });
        return sids;
      });
      const sids = [...ends.ended, ...late];
      const failed = await tombstoneEndedSessions(
        server.redis,
        sids.map((sid) => ({ realmId, sid }))
      );
      await Promise.all(
        sids.map((sid) => deleteSessionSideRecord(server, realmId, sid))
      );
      if (cutoff !== undefined) throw cutoff;
      if (failed > 0)
        throw new Error(`${String(failed)} tombstones were not written`);
    }, 'the sign-ins in progress of a changed account were not ended');
  });
}
