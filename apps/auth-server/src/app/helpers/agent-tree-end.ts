import { TemporarilyUnavailableError } from '@qauth-labs/shared-errors';
import type { FastifyInstance } from 'fastify';

import { denylistRevoked } from './agent-denylist';
import type { EventTransaction } from './user-events';

/**
 * THE END OF AUTHORITY IN AN AUTHORITY TREE (ADR-014 §6, #1702): a node with
 * everything below it, or a whole tree with its refresh tokens. What starts from
 * the ledger ends it in two steps: {@link endTree} in a transaction, and after the
 * commit {@link denylistTree}.
 *
 * What starts from the root's grant needs no call (ADR-015 Decision 1, #1711):
 * whoever revokes the last live refresh token of a tree ends the tree as that
 * commits, by a trigger of the database. Only a client's revocation and a withdrawn
 * consent then call {@link denylistTree}. Every other path has an answer of its own,
 * and the repair job writes the denylist for it.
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

/** What one call ended. */
export interface EndedNodes {
  readonly nodes: number;
  /** When the last of their tokens expires, in epoch ms; `null` when nothing ended. */
  readonly lastExpiresAt: number | null;
}

/** {@link endTree}, for a caller that tells how many nodes ended, and until when their tokens last. */
export async function endTreeCounted(
  { repositories }: Pick<FastifyInstance, 'repositories'>,
  { userId, ...ending }: Omit<Ending, 'at'> & { readonly userId: string },
  tx: EventTransaction
): Promise<EndedNodes> {
  await repositories.refreshTokens.lockForRevocation(userId, tx);
  // Under the lock, so that no two ends of a tree have the same time, by which its nodes are counted.
  const at = Date.now();
  const marked = await repositories.agentTokenLedger.endTree(
    { ...ending, at },
    tx
  );
  return marked === 0
    ? { nodes: 0, lastExpiresAt: null }
    : repositories.agentTokenLedger.describeEnd({ ...ending, at }, tx);
}

/**
 * {@link denylistRevoked} for one tree, for the request that ended something in it.
 * Call it after the commit, and on a retry that found everything ended too: the
 * request before may have failed here.
 *
 * @throws {TemporarilyUnavailableError} when the denylist could not be written
 *   (RFC 7009 §2.2.1)
 */
export const denylistTree = (
  fastify: FastifyInstance,
  tree: { readonly realmId: string; readonly treeId: string }
): Promise<void> => denylistOf(fastify, { tree });

/** {@link denylistTree} for every tree of one agent, after `endAgentAuthority` (#1704). */
export const denylistAgent = (
  fastify: FastifyInstance,
  agent: { readonly realmId: string; readonly agentId: string }
): Promise<void> => denylistOf(fastify, { agent });

async function denylistOf(
  fastify: FastifyInstance,
  whose: Pick<Parameters<typeof denylistRevoked>[1], 'tree' | 'agent'>
): Promise<void> {
  try {
    await denylistRevoked(fastify, { now: Date.now(), ...whose });
  } catch (err) {
    fastify.log.error(
      { err, ...whose.tree, ...whose.agent },
      'Could not put the ended tokens of an Authority Tree on the denylist; the agent-denylist-repair job does it.'
    );
    throw new TemporarilyUnavailableError(DENYLIST_RETRY_AFTER_SECONDS, {
      reason: 'token_denylist_unavailable',
    });
  }
}
