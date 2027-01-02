import type { FastifyInstance } from 'fastify';

import { env } from '../../config/env';
import { denylistRevoked } from './agent-denylist';
import type { EventTransaction } from './user-events';

/**
 * THE REPEAT OF A REFRESH WHOSE ANSWER WAS LOST (ADR-015 Decision 2, #1729).
 *
 * A client that gets no answer can only send the same refresh token again. For the
 * root of an Authority Tree that is not theft while nothing has come of the first
 * answer: the repeat replaces the pair nobody used. Every other second use of a
 * refresh token is a replay (rfc9700@rfc9700 §4.14.2) and ends the tree.
 *
 * It gives a thief nothing. The repeat needs the DPoP key of the first request
 * beside what the client authenticates with, and whoever has both can refresh.
 */

/** How long after the first rotation of a refresh token its repeat is taken, in ms. */
export const REPEAT_WINDOW_MS = 60_000;

/** A refresh token as it is stored. */
export type StoredRefreshToken = NonNullable<
  Awaited<
    ReturnType<
      FastifyInstance['repositories']['refreshTokens']['findByTokenHashIncludingRevoked']
    >
  >
>;

/** A refresh request that may be a repeat. */
export interface RefreshAttempt {
  readonly realmId: string;
  /** The refresh token it presents, as it was read. */
  readonly presented: StoredRefreshToken;
  /** The thumbprint of the DPoP key it proves. */
  readonly proofKey: string | undefined;
  /**
   * When it came, in epoch ms. The window is judged by this and by no later time:
   * a request that came within the minute is not theft because its answer took long.
   */
  readonly receivedAt: number;
}

/** What the repeat of a refresh goes on with. */
export interface RefreshRepeat {
  /** The live refresh token of the lost answer. The repeat is a refresh of this one. */
  readonly live: StoredRefreshToken;
  /** The `jti` of the access token of that answer. */
  readonly unusedJti: string;
  /** How long ago the presented token was rotated, in whole seconds. */
  readonly secondsSinceRotation: number;
}

/**
 * What the request repeats, or `undefined` when it is no repeat and the rotated
 * token it presents is a replay. It is a repeat when all of these hold:
 *
 * - the Authority Tree is on, and the token is of one;
 * - it was rotated at most {@link REPEAT_WINDOW_MS} ago, however often it was
 *   repeated since, and the tree's live token names it as the one it replaced;
 * - the request proves the key that the rotation's request proved. A request
 *   without a proof never repeats one;
 * - no token was made from the access token of the rotation.
 *
 * The rows it reads of the family are locked: until `tx` ends, or without one for
 * as long as it reads. Judge a repeat once more in the transaction that answers it.
 */
export async function findRefreshRepeat(
  fastify: Pick<FastifyInstance, 'db' | 'repositories'>,
  attempt: RefreshAttempt,
  tx?: EventTransaction
): Promise<RefreshRepeat | undefined> {
  const { presented, proofKey } = attempt;
  // For any other token nothing is read: its second use is a replay, as ever.
  if (
    !env.AUTHORITY_TREE_ENABLED ||
    typeof presented.treeId !== 'string' ||
    proofKey === undefined
  )
    return undefined;
  return tx === undefined
    ? fastify.db.transaction((own) => judge(fastify, attempt, own))
    : judge(fastify, attempt, tx);
}

async function judge(
  { repositories }: Pick<FastifyInstance, 'repositories'>,
  { realmId, presented, proofKey, receivedAt }: RefreshAttempt,
  tx: EventTransaction
): Promise<RefreshRepeat | undefined> {
  const rotation = await repositories.refreshTokens.lockRotation(presented, tx);
  if (rotation === undefined) return undefined;
  const { rotatedAt, successor } = rotation;
  // Negative where the token was rotated after this request came, or by a node
  // whose clock is ahead.
  const age = receivedAt - rotatedAt;
  if (age > REPEAT_WINDOW_MS || successor.accessTokenJti === null)
    return undefined;
  const unused = await repositories.agentTokenLedger.findUnusedRefresh(
    realmId,
    successor.accessTokenJti,
    tx
  );
  if (unused === undefined || unused.instanceJkt !== proofKey) return undefined;
  return {
    live: successor,
    unusedJti: unused.jti,
    secondsSinceRotation: Math.floor(Math.max(0, age) / 1000),
  };
}

/** Whether two refresh tokens of one family grant the same. A refresh narrows nothing but these two lists. */
export function grantsTheSame(
  one: Pick<StoredRefreshToken, 'scopes' | 'resource'>,
  other: Pick<StoredRefreshToken, 'scopes' | 'resource'>
): boolean {
  return (
    sameMembers(one.scopes, other.scopes) &&
    sameMembers(one.resource, other.resource)
  );
}

function sameMembers(
  one: readonly string[],
  other: readonly string[]
): boolean {
  const members = new Set(one);
  const others = new Set(other);
  return (
    members.size === others.size &&
    [...members].every((member) => others.has(member))
  );
}

/**
 * Put the access token that a repeat replaced on the denylist, once the repeat has
 * committed. Where that fails the repeat is answered all the same: the ledger has
 * the token revoked, and the `agent-denylist-repair` job writes the denylist from it.
 */
export async function denylistReplaced(
  fastify: FastifyInstance,
  tree: { readonly realmId: string; readonly treeId: string }
): Promise<void> {
  try {
    await denylistRevoked(fastify, { now: Date.now(), tree });
  } catch (err) {
    fastify.log.warn(
      { err, ...tree },
      'Could not put the access token that the repeat of a refresh replaced on the denylist; the agent-denylist-repair job does it.'
    );
  }
}
