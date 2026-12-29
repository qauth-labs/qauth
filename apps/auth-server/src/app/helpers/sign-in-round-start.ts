import type { FastifyRequest } from 'fastify';

import { redisNow } from './password-change-cutoff';
import { signInOvertaken } from './password-reset';

/**
 * WHEN A SIGN-IN ROUND BEGAN, by Redis's clock, which also dates the cutoff
 * that a password change, a reset or a credential's removal leaves
 * (`password-change-cutoff.ts`). The engine compares a sign-in with the cutoff
 * as a round begins; what a round stores, a session or a factor, is compared
 * with it again, for a change that committed while the round ran.
 */

/** What is kept of a request's round. */
interface RoundStart {
  readonly began: number;
  /** The cutoff of the password change the round made itself, which is not for it. */
  ownChange?: number;
}

const rounds = new WeakMap<FastifyRequest, RoundStart>();

/** Note that the request's round begins now. The first note of a request stays. */
export async function noteRoundStart(request: FastifyRequest): Promise<void> {
  if (rounds.has(request)) return;
  const began = await redisNow(request.server);
  if (!rounds.has(request)) rounds.set(request, { began });
}

/** When the request's round began; `undefined` for a request that noted none. */
export function roundStartOf(request: FastifyRequest): number | undefined {
  return rounds.get(request)?.began;
}

/** Note the cutoff of the password change the request's round made itself (#635). */
export function noteOwnChange(request: FastifyRequest, cutoff: number): void {
  const round = rounds.get(request);
  if (round !== undefined) round.ownChange = cutoff;
}

/**
 * Whether a change overtook the request's round, asked before the round binds
 * a factor to the account or gives it recovery codes. Asked under the lock of
 * the account's row, which a removal of its credentials holds until it
 * commits, with its cutoff written: either the removal sees what the round
 * stored, or the round sees the cutoff. `false` for a request that runs no
 * sign-in round.
 */
export async function roundOvertaken(
  request: FastifyRequest,
  realmId: string,
  userId: string
): Promise<boolean> {
  const round = rounds.get(request);
  if (round === undefined) return false;
  return signInOvertaken(request.server, realmId, userId, {
    began: round.began,
    ...(round.ownChange === undefined ? {} : { ownChange: round.ownChange }),
  });
}
