import type { FastifyInstance } from 'fastify';

import { endSignInsInProgress } from './password-change-cutoff';
import { deleteSessionSideRecord } from './session-side-record';
import type { EventTransaction } from './user-events';

/**
 * WHAT ENDS WITH A LINKED ACCOUNT ITS OWNER REMOVES (#670, #1507): what the
 * sign-ins through it opened, the same shape as a password change's endings
 * (`password-change-endings.ts`).
 *
 * - **An upstream identity.** Sessions, codes and refresh tokens name the
 *   provider they were opened through (`upstream`, #1176), and an account
 *   holds one identity per provider, so exactly those end.
 * - **A wallet.** Nothing names the wallet it was opened with, so every other
 *   session, code and refresh token of the account ends, as after a password
 *   change.
 *
 * The session the removal was made in stays, whichever it is. Kept free of the
 * server's configuration, as `password-change-cutoff.ts` is: the admin routes
 * load the credentials' removal, and their tests load no configuration.
 */

/** The account, and the linked account that was removed from it. */
export interface RemovedLinkedAccount {
  readonly realmId: string;
  readonly userId: string;
  /** The provider's type of an upstream identity; `null` for a wallet. */
  readonly upstream: string | null;
}

/** Why the refresh tokens are revoked. */
const REVOKE_REASON = 'linked_account_removed';

/**
 * Spend the unredeemed codes, then revoke the refresh tokens: codes first, so
 * none redeemed meanwhile opens a family after the revoke. In the removal's
 * transaction, and once more after its sessions ended.
 */
export async function endLinkedCodesAndFamilies(
  fastify: Pick<FastifyInstance, 'repositories'>,
  { userId, upstream }: RemovedLinkedAccount,
  tx?: EventTransaction
): Promise<void> {
  if (upstream === null) {
    await fastify.repositories.authorizationCodes.invalidateForUser(userId, tx);
    await fastify.repositories.refreshTokens.revokeAllForUser(
      userId,
      REVOKE_REASON,
      { trees: 'end' },
      tx
    );
    return;
  }
  await fastify.repositories.authorizationCodes.invalidateForUserAndUpstream(
    userId,
    upstream,
    tx
  );
  await fastify.repositories.refreshTokens.revokeAllForUserAndUpstream(
    userId,
    upstream,
    REVOKE_REASON,
    tx
  );
}

/**
 * After the removal committed: every sign-in in progress of the account ends
 * at its next round, the sessions end but `exceptSid`, and what they opened
 * meanwhile is swept. None of these can undo the removal and none may fail
 * it: each failure is logged.
 */
export async function endAfterLinkedAccountRemoval(
  fastify: FastifyInstance,
  removed: RemovedLinkedAccount,
  exceptSid?: string
): Promise<void> {
  const { realmId, userId } = removed;
  const attempt = async (
    work: () => Promise<unknown>,
    failure: string
  ): Promise<void> => {
    try {
      await work();
    } catch (error) {
      fastify.log.error({ err: error, realmId }, failure);
    }
  };
  // The cutoff first: a sign-in that finishes after it gets no session, and
  // one that finished before is ended below.
  await attempt(
    () => endSignInsInProgress(fastify, realmId, userId),
    'a linked account was removed, but the sign-ins in progress could not be ended'
  );
  await attempt(
    () => endSessions(fastify, removed, exceptSid),
    'a linked account was removed, but the sessions it opened could not be ended'
  );
  await attempt(
    () => endLinkedCodesAndFamilies(fastify, removed),
    'a linked account was removed, but what its sessions opened meanwhile could not be ended'
  );
}

/** End the sessions but `exceptSid`: a `reset`, as for any credential's removal. */
async function endSessions(
  fastify: FastifyInstance,
  { realmId, userId, upstream }: RemovedLinkedAccount,
  exceptSid: string | undefined
): Promise<void> {
  const ending = {
    realmId,
    userId,
    reason: 'reset',
    actor: { type: 'user', id: userId },
  } as const;
  if (upstream === null) {
    const { sessions } = await fastify.sessionService.revokeAllForUser({
      ...ending,
      ...(exceptSid === undefined ? {} : { exceptSid }),
    });
    await dropSideRecords(
      fastify,
      realmId,
      sessions.map(({ session }) => session.id)
    );
    return;
  }
  const live = await fastify.repositories.sessions.listActiveForUser(
    realmId,
    userId
  );
  const opened = live
    .filter(
      (session) => session.upstream === upstream && session.id !== exceptSid
    )
    .map(({ id }) => id);
  const ended = await Promise.allSettled(
    opened.map((sid) => fastify.sessionService.revoke({ ...ending, sid }))
  );
  await dropSideRecords(fastify, realmId, opened);
  const failed = ended.find((result) => result.status === 'rejected');
  if (failed !== undefined) throw failed.reason;
}

/** Drop what is kept beside the ended sessions; what stays expires with them. */
async function dropSideRecords(
  fastify: FastifyInstance,
  realmId: string,
  sids: readonly string[]
): Promise<void> {
  const dropped = await Promise.allSettled(
    sids.map(async (sid) => deleteSessionSideRecord(fastify, realmId, sid))
  );
  const failed = dropped.find((result) => result.status === 'rejected');
  if (failed !== undefined) {
    fastify.log.warn(
      { err: failed.reason, realmId },
      'The sessions are ended, but some of their side records could not be dropped; they expire with the sessions'
    );
  }
}
