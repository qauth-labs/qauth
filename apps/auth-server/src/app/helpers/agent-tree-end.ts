import { TemporarilyUnavailableError } from '@qauth-labs/shared-errors';
import type { FastifyInstance } from 'fastify';

import { revokeJtis } from './token-revocation';
import type { EventTransaction } from './user-events';

/**
 * THE END OF AUTHORITY IN AN AUTHORITY TREE (ADR-014 §6, #1702): a node with
 * everything below it, or a whole tree with its refresh tokens. What starts from
 * the ledger ends it in two steps: {@link endTree} in a transaction, and after the
 * commit {@link denylistTree}.
 *
 * The ledger is the source of truth. From the commit on, introspection has every
 * ended token inactive and no mint goes on from one. The denylist follows, for
 * what checks a token without the ledger. Where it cannot be written, the
 * `agent-denylist-repair` job writes it.
 */

type Ledger = FastifyInstance['repositories']['agentTokenLedger'];

/** What ends in a tree, by whose hand and why. */
type Ending = Parameters<Ledger['endTree']>[0];

/**
 * The transaction to end a tree in: READ COMMITTED whatever the server's default,
 * since the walk must find a child that committed while it waited for the tree.
 */
export const TREE_END_TRANSACTION = {
  isolationLevel: 'read committed',
} as const;

/** `Retry-After`, in seconds, while the denylist cannot be written. */
const DENYLIST_RETRY_AFTER_SECONDS = 5;

/** The most tokens one pipeline puts on the denylist. */
export const DENYLIST_PAGE_SIZE = 1000;

/**
 * End what `ending` names, in a {@link TREE_END_TRANSACTION}, under the token lock
 * of the person whose tree it is. The lock comes first (the lock order in
 * `agent-token-ledger.ts`): a refresh under way commits before the walk, so the walk
 * finds its new token.
 *
 * @returns how many tokens it marked; 0 when all of it had ended before
 */
export async function endTree(
  { repositories }: Pick<FastifyInstance, 'repositories'>,
  { userId, ...ending }: Ending & { readonly userId: string },
  tx: EventTransaction
): Promise<number> {
  await repositories.refreshTokens.lockForRevocation(userId, tx);
  return repositories.agentTokenLedger.endTree(ending, tx);
}

/** What {@link denylistRevoked} reads and writes, and for when. */
interface DenylistRun {
  /** The time to judge by what has expired, in epoch ms. */
  readonly now: number;
  /** One tree; every tree without it. */
  readonly tree?: { readonly realmId: string; readonly treeId: string };
  /** Stops it between two pages. */
  readonly signal?: AbortSignal;
}

/**
 * Put every token the ledger has revoked and that has not expired on the denylist
 * for the rest of its life, also one that is there already.
 *
 * @returns how many it wrote
 * @throws Error when the ledger cannot be read or the denylist not be written
 */
export async function denylistRevoked(
  fastify: Pick<FastifyInstance, 'redis' | 'repositories'>,
  { now, tree, signal }: DenylistRun
): Promise<number> {
  const ledger = fastify.repositories.agentTokenLedger;
  let written = 0;
  let after: Awaited<ReturnType<Ledger['listRevoked']>>[number] | undefined;
  for (;;) {
    signal?.throwIfAborted();
    const tokens = await ledger.listRevoked({
      now,
      tree,
      after,
      limit: DENYLIST_PAGE_SIZE,
    });
    await revokeJtis(
      fastify,
      tokens.map(({ jti, expiresAt, realmId, clientId }) => ({
        jti,
        ttlSeconds: (expiresAt - now) / 1000,
        owner: { realmId, clientId },
      }))
    );
    written += tokens.length;
    if (tokens.length < DENYLIST_PAGE_SIZE) return written;
    after = tokens.at(-1);
  }
}

/**
 * {@link denylistRevoked} for one tree, for the request that ended something in it.
 * Call it after the commit, and on a retry that found everything ended too: the
 * request before may have failed here.
 *
 * @throws {TemporarilyUnavailableError} when the denylist could not be written
 *   (RFC 7009 §2.2.1)
 */
export async function denylistTree(
  fastify: FastifyInstance,
  tree: { readonly realmId: string; readonly treeId: string }
): Promise<void> {
  try {
    await denylistRevoked(fastify, { now: Date.now(), tree });
  } catch (err) {
    fastify.log.error(
      { err, ...tree },
      'Could not put the ended tokens of an Authority Tree on the denylist; the agent-denylist-repair job does it.'
    );
    throw new TemporarilyUnavailableError(DENYLIST_RETRY_AFTER_SECONDS, {
      reason: 'token_denylist_unavailable',
    });
  }
}
