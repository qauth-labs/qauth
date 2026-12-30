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
 * Record that the user's password changed at `at` (epoch ms, #844): a sign-in in progress that began no later than it belongs to
 * the old password, and its next round ends it.
 *
 * @returns the time this one took the place of, or `null` for none: one
 *   atomic exchange, so no change between two reads is missed
 */
export async function recordPasswordChange(
  fastify: Pick<FastifyInstance, 'redis'>,
  realmId: string,
  userId: string,
  at: number
): Promise<number | null> {
  if (!Number.isSafeInteger(at) || at <= 0)
    throw new Error('not a password change time');
  const previous = await fastify.redis.set(
    REDIS_KEYS.PASSWORD_CHANGED(realmId, userId),
    String(at),
    'PX',
    PASSWORD_CHANGE_CUTOFF_TTL_MS,
    'GET'
  );
  return previous === null ? null : Number(previous);
}

/**
 * The time by Redis's clock, in epoch milliseconds. The cutoff and the start
 * of the round it may overtake (`sign-in-round-start.ts`) are both read from
 * it, so no difference between two nodes' clocks decides which came first.
 */
export async function redisNow(
  fastify: Pick<FastifyInstance, 'redis'>
): Promise<number> {
  const [seconds, microseconds] = await fastify.redis.time();
  const now = Number(seconds) * 1000 + Math.floor(Number(microseconds) / 1000);
  if (!Number.isSafeInteger(now) || now <= 0)
    throw new Error('not a Redis time');
  return now;
}

/**
 * End the account's sign-ins in progress as of now, by Redis's clock
 * ({@link recordPasswordChange}).
 *
 * A change that another round of the account must not miss calls it twice: in
 * its transaction, last, so a round that waits for the change's lock, or reads
 * what it wrote, finds the cutoff already; and after the commit, for a round
 * that came in between the two. A change rolled back after the first call has
 * ended the sign-ins in progress for nothing, and nothing else.
 *
 * No two changes of an account keep one time: a call that finds its own time,
 * or a later one, there already writes the next, so `at` names this call's
 * cutoff alone.
 *
 * @returns the time written, and the one of another call it took the place of
 */
export async function endSignInsInProgress(
  fastify: Pick<FastifyInstance, 'redis'>,
  realmId: string,
  userId: string
): Promise<{ readonly at: number; readonly previous: number | null }> {
  let at = await redisNow(fastify);
  let replaced = await recordPasswordChange(fastify, realmId, userId, at);
  let previous = replaced;
  while (replaced !== null && replaced >= at) {
    const own = at;
    at = replaced + 1;
    replaced = await recordPasswordChange(fastify, realmId, userId, at);
    // Another call wrote between the two of this one: that is what this replaced.
    if (replaced !== own) previous = replaced;
  }
  return { at, previous };
}
