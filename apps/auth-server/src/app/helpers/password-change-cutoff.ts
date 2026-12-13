import {
  SIGN_IN_TRANSACTION_CLOCK_SKEW_MS,
  SIGN_IN_TRANSACTION_MAX_AGE_MS,
} from '@qauth-labs/fastify-plugin-sign-in-engine';
import type { FastifyInstance } from 'fastify';

import { REDIS_KEYS } from '../constants/redis-keys';

/**
 * THE PASSWORD CHANGE'S CUTOFF (#844): when a sign-in in progress of the
 * account stops counting, written by a password change, a reset and a
 * removal of a new credential (#1064), the admin API's included (#1323).
 * Kept free of the server's configuration, which the admin routes' tests do
 * not load.
 */

/**
 * How long a password change's cutoff is kept, in milliseconds: the longest a
 * sign-in transaction lives, and the skew the engine allows its start. After
 * it, no transaction that began before the change is left.
 */
export const PASSWORD_CHANGE_CUTOFF_TTL_MS =
  SIGN_IN_TRANSACTION_MAX_AGE_MS + SIGN_IN_TRANSACTION_CLOCK_SKEW_MS;

/**
 * Record that the account page changed the user's password at `at` (epoch
 * ms, #844): a sign-in in progress that began no later than it belongs to
 * the old password, and its next round ends it.
 */
export async function recordPasswordChange(
  fastify: Pick<FastifyInstance, 'redis'>,
  realmId: string,
  userId: string,
  at: number
): Promise<void> {
  if (!Number.isSafeInteger(at) || at <= 0) throw new Error('not a password change time');
  await fastify.redis.set(
    REDIS_KEYS.PASSWORD_CHANGED(realmId, userId),
    String(at),
    'PX',
    PASSWORD_CHANGE_CUTOFF_TTL_MS
  );
}
