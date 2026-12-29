import type { FastifyInstance } from 'fastify';

import { REDIS_KEYS } from '../constants/redis-keys';
import { NOT_VALID_BEFORE_MARGIN_MS } from './account-validity';
import { isClientUsable } from './client-status';

/**
 * THE OWNER'S PASSWORD RESET (#642; ADR-017 Decision 8): who may start one,
 * and the session epoch it advances.
 *
 * Reset needs no flag of the client (`hosted-flows.ts`): the hosted pages
 * offer it to every usable client.
 *
 * A reset advances the user's session epoch (`user_session_epochs`, through
 * `fastify.sessionEpochs`): every browser session, and every sign-in in
 * progress, created no later than it belongs to the old password and is
 * treated as absent. The epoch is the app's clock, as a session's
 * `createdAt` is; {@link NOT_VALID_BEFORE_MARGIN_MS} covers the skew between
 * two nodes, as for a disablement (`account-validity.ts`).
 *
 * A password change by its owner (#844) ends the sign-ins in progress
 * too, but not the browser session that made it: it advances no epoch, which
 * would end that session as well. It leaves a cutoff in Redis
 * ({@link recordPasswordChange}) for as long as a sign-in transaction lives,
 * and the engine's `sessionEpochs` port reads the later of the two
 * ({@link signInNotBefore}). The change ends the other sessions itself. The
 * removal of a new factor (#1064) leaves the same cutoff, so no sign-in that
 * proved it, or took a recovery code shown with it, binds a factor after it.
 */

/** What the reset's gate reads of a client: its status. */
export interface ResettingClient {
  readonly enabled: boolean;
  readonly suspended?: boolean | null;
}

/**
 * Whether `client` may start a password reset: the client is usable (enabled
 * and not suspended, `isClientUsable`). Fail-closed: no client allows
 * nothing. The start a mailed pass carries (#637; ADR-017 Decision 5) is for
 * no client, so no client's status applies to it.
 */
export function resetAllowed(
  client: ResettingClient | null | undefined
): boolean {
  return client !== null && client !== undefined && isClientUsable(client);
}

/**
 * Whether something issued at `issuedAtMs` (epoch ms) predates the user's
 * last reset, `lastReset` (`fastify.sessionEpochs.lastReset`): issued no
 * later than it, with the margin.
 */
export function predatesReset(
  lastReset: number | null,
  issuedAtMs: number
): boolean {
  if (lastReset === null) return false;
  if (!Number.isFinite(issuedAtMs)) return true;
  return issuedAtMs <= lastReset + NOT_VALID_BEFORE_MARGIN_MS;
}

/**
 * The time at or before which a sign-in of the user belongs to the old
 * password, for the sign-in engine's `sessionEpochs` port: the last reset
 * with the margin, or `null` for a user never reset.
 */
export async function resetNotBefore(
  fastify: FastifyInstance,
  realmId: string,
  userId: string
): Promise<number | null> {
  const lastReset = await fastify.sessionEpochs.lastReset({ realmId, userId });
  return lastReset === null ? null : lastReset + NOT_VALID_BEFORE_MARGIN_MS;
}

// The cutoff's writer lives apart, with no configuration import, so the
// admin API's removals (#1323) can write it: `password-change-cutoff.ts`.
export {
  endSignInsInProgress,
  PASSWORD_CHANGE_CUTOFF_TTL_MS,
  recordPasswordChange,
} from './password-change-cutoff';

/**
 * When the user's password was last changed, while its cutoff
 * is kept; `null` when it did not. A value that is no time throws, so the
 * round that reads it is refused.
 */
export async function passwordChangeNotBefore(
  fastify: Pick<FastifyInstance, 'redis'>,
  realmId: string,
  userId: string
): Promise<number | null> {
  const raw = await fastify.redis.get(
    REDIS_KEYS.PASSWORD_CHANGED(realmId, userId)
  );
  if (raw === null) return null;
  const at = Number(raw);
  if (!/^[1-9][0-9]{0,15}$/.test(raw) || !Number.isSafeInteger(at)) {
    throw new Error('not a password change time');
  }
  return at;
}

/**
 * The time at or before which a sign-in in progress of the user belongs to
 * an old password, for the sign-in engine's `sessionEpochs` port: the later
 * of its last reset and its last password change, each with the margin for the
 * skew between two clocks; `null` for neither. `ownChange` is the cutoff of
 * the password change the sign-in made itself, which is not for it ({@link othersChange}).
 */
export async function signInNotBefore(
  fastify: FastifyInstance,
  realmId: string,
  userId: string,
  ownChange?: number
): Promise<number | null> {
  const [reset, change] = await Promise.all([
    resetNotBefore(fastify, realmId, userId),
    passwordChangeNotBefore(fastify, realmId, userId),
  ]);
  const others = othersChange(change, ownChange);
  const changed = others === null ? null : others + NOT_VALID_BEFORE_MARGIN_MS;
  if (reset === null) return changed;
  if (changed === null) return reset;
  return Math.max(reset, changed);
}

/**
 * The last password change, unless it is the one the sign-in made itself (its
 * forced update, #635): one made after it wrote another time.
 */
function othersChange(
  changed: number | null,
  ownChange: number | undefined
): number | null {
  return changed === ownChange ? null : changed;
}

/**
 * Whether a password change, a reset or a credential's removal overtook a
 * sign-in whose last round is `round`: that round was judged by
 * what the account held before. Asked once the sign-in's session is stored,
 * so no order of the two leaves it live: a change that writes its cutoff
 * after this read finds the session among those it ends. The reset counts
 * without its margin: a sign-in with the new password right after it stands.
 */
export async function signInOvertaken(
  fastify: FastifyInstance,
  realmId: string,
  userId: string,
  round: SignInRound
): Promise<boolean> {
  const { receivedAt, began = receivedAt } = round;
  const [reset, change] = await Promise.all([
    receivedAt === undefined
      ? null
      : fastify.sessionEpochs.lastReset({ realmId, userId }),
    passwordChangeNotBefore(fastify, realmId, userId),
  ]);
  const changed = othersChange(change, round.ownChange);
  return (
    (reset !== null && receivedAt !== undefined && reset >= receivedAt) ||
    (changed !== null && began !== undefined && changed >= began)
  );
}

/** The last round of a sign-in, as {@link signInOvertaken} compares it. */
export interface SignInRound {
  /**
   * When it came in, by this node's clock, which the reset's epoch is
   * compared with. A reset leaves the cutoff too, so a caller may leave it out.
   */
  readonly receivedAt?: number;
  /** When it began, by Redis's clock, as the cutoff is; `receivedAt` when absent. */
  readonly began?: number;
  /** The cutoff of the change the sign-in made itself, which is not for it. */
  readonly ownChange?: number;
}
