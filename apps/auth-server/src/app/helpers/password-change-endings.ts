import type { FastifyInstance } from 'fastify';

import { endBrowserSessions } from './browser-session';
import { sweepAfterSessionsEnded } from './ended-sessions-sweep';
import { endSignInsInProgress } from './password-change-cutoff';
import type { EventTransaction } from './user-events';

/**
 * WHAT ENDS WITH A PASSWORD CHANGE BY ITS OWNER, the same for the account
 * API's change (#844) and a sign-in's forced update (#635).
 */

/**
 * In the change's transaction: spend the account's unredeemed codes, then
 * revoke its refresh tokens. A refresh family names no session, so none is the
 * changing session's to keep.
 */
export async function endCodesAndFamiliesOf(
  fastify: Pick<FastifyInstance, 'repositories'>,
  userId: string,
  tx: EventTransaction
): Promise<void> {
  await fastify.repositories.authorizationCodes.invalidateForUser(userId, tx);
  await fastify.repositories.refreshTokens.revokeAllForUser(
    userId,
    'password_changed',
    { trees: 'end' },
    tx
  );
}

/**
 * After it committed: every sign-in in progress that began before ends at its
 * next round, every browser session ends but `exceptSid`, and what those
 * sessions opened meanwhile is swept. None of these can undo the change, and
 * none may fail it: each failure is logged.
 *
 * @returns the cutoff written for the sign-ins in progress, and the one it
 *   took the place of; `undefined` when it could not be written
 */
export async function endAfterPasswordChange(
  fastify: FastifyInstance,
  account: { readonly realmId: string; readonly userId: string },
  exceptSid?: string
): Promise<
  { readonly at: number; readonly previous: number | null } | undefined
> {
  const { realmId, userId } = account;
  // The cutoff first: a sign-in that proved the old password and finishes
  // after it gets no session, and one that finished before is ended below.
  let cutoff:
    | { readonly at: number; readonly previous: number | null }
    | undefined;
  try {
    cutoff = await endSignInsInProgress(fastify, realmId, userId);
  } catch (error) {
    fastify.log.error(
      { err: error, realmId },
      'a password changed, but the sign-ins in progress could not be ended'
    );
  }
  try {
    await endBrowserSessions(fastify, realmId, userId, {
      reason: 'reset',
      ...(exceptSid === undefined ? {} : { exceptSid }),
    });
  } catch (error) {
    fastify.log.error(
      { err: error, realmId },
      'a password changed, but the other sessions could not be ended'
    );
  }
  try {
    await sweepAfterSessionsEnded(fastify, userId, 'password_changed');
  } catch (error) {
    fastify.log.error(
      { err: error, realmId },
      'a password changed, but what the other sessions opened meanwhile could not be ended'
    );
  }
  return cutoff;
}
