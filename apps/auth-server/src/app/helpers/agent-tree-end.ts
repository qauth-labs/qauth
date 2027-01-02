import { TemporarilyUnavailableError } from '@qauth-labs/shared-errors';
import type { FastifyInstance } from 'fastify';

import { denylistRevoked } from './agent-denylist';
import { announceOwnEnds } from './agent-end-announcement';
import type { EventTransaction } from './user-events';

/**
 * THE END OF AUTHORITY IN AN AUTHORITY TREE (ADR-014 §6, #1702): a node with
 * everything below it, or a whole tree with its refresh tokens. What starts from
 * the ledger ends it in two steps: {@link endTree} in a transaction, and after the
 * commit {@link settleTree}.
 *
 * What starts from the root's grant needs no call (ADR-015 Decision 1, #1711):
 * whoever revokes the last live refresh token of a tree ends the tree as that
 * commits, by a trigger of the database. Nor does what is taken from a client or an
 * account (#1725): their triggers run as the row is written. Only a client's revocation and a withdrawn
 * consent then call {@link settleTree}. Every other path has an answer of its own, and
 * two jobs do for it what that does.
 *
 * The ledger is the source of truth. From the commit on, introspection has every
 * ended token inactive and no mint goes on from one. The denylist follows, for
 * what checks a token without the ledger. Where it cannot be written, the
 * `agent-denylist-repair` job writes it. Whoever listens for such ends is told last
 * (`agent-end-announcement.ts`).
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
    : repositories.agentTokenLedger.describeEnd(
        {
          realmId: ending.realmId,
          treeIds: [ending.treeId],
          endedBy: ending.endedBy,
          at,
        },
        tx
      );
}

/** What the end of everything a person's agents hold ended. */
export interface EndedAgents extends EndedNodes {
  readonly trees: number;
  /** The refresh families of agents that were in no tree. */
  readonly families: number;
}

/**
 * End everything a person's agents hold (ADR-014 §6, ADR-015 Decision 1, #1727), in a
 * {@link TREE_END_TRANSACTION}: every live tree, and every refresh family of an agent
 * in none. Its time is kept with the account, and what an agent was given before that
 * starts no tree any more (`agentSessionsEndedSince`, `account-validity.ts`).
 *
 * The locks, in the order of `agent-token-ledger.ts`: the account's row; the person's
 * token lock, which a grant that starts a tree holds shared, so either its tree is
 * found here or it finds the time; each client's; then the rows of the tokens, tree by
 * tree. The time is read under the person's lock, so that no token issued before the
 * lock is newer than it.
 */
export async function endEveryTree(
  { repositories }: Pick<FastifyInstance, 'repositories'>,
  {
    realmId,
    userId,
    endedBy,
    reason,
  }: Pick<Ending, 'realmId' | 'endedBy' | 'reason'> & {
    readonly userId: string;
  },
  tx: EventTransaction
): Promise<EndedAgents> {
  await repositories.users.lockForAgentSessionsRevoked(realmId, userId, tx);
  await repositories.refreshTokens.lockForRevocation(userId, tx);
  const at = Date.now();
  await repositories.users.recordAgentSessionsRevoked(realmId, userId, at, tx);
  await repositories.refreshTokens.lockClientsForRevocation(userId, tx);
  const families =
    await repositories.refreshTokens.revokeAgentFamiliesOutsideTrees(
      userId,
      reason,
      tx
    );
  const ended = await repositories.agentTokenLedger.endTreesOf(
    { realmId, userId, endedBy, reason, at },
    tx
  );
  return { ...ended, families };
}

/** Whose ended tokens go on the denylist. */
type Denylisted = Pick<
  Parameters<typeof denylistRevoked>[1],
  'tree' | 'person' | 'agent'
>;

/** Whose ends are told of. */
type Told = Parameters<typeof announceOwnEnds>[1];

/**
 * What the request that ended something in a tree still owes, after its commit: the
 * ended tokens go on the denylist ({@link denylistRevoked}), and the receivers of the
 * security events are told ({@link announceOwnEnds}, #1736), also where the denylist
 * fails. Call it on a retry that found everything ended too: the request before may
 * have failed here.
 *
 * @throws {TemporarilyUnavailableError} when the denylist could not be written
 *   (RFC 7009 §2.2.1)
 */
export const settleTree = (
  fastify: FastifyInstance,
  tree: { readonly realmId: string; readonly treeId: string }
): Promise<void> => settle(fastify, [{ tree }], [{ tree }]);

/** {@link settleTree} for each of some trees: nobody is told before all are on the denylist. */
export const settleTrees = (
  fastify: FastifyInstance,
  realmId: string,
  treeIds: readonly string[]
): Promise<void> => {
  const trees = treeIds.map((treeId) => ({ tree: { realmId, treeId } }));
  return settle(fastify, trees, trees);
};

/** {@link settleTree} for every tree of one person, for {@link endEveryTree}. */
export const settlePerson = (
  fastify: FastifyInstance,
  person: { readonly realmId: string; readonly userId: string }
): Promise<void> => settle(fastify, [{ person }], [{ person }]);

/**
 * {@link settleTree} for every tree of one agent, after `endAgentAuthority` (#1704). The
 * record of an end names no agent, so every end of its owner that nobody was told of yet
 * is told of, this agent's among them.
 */
export const settleAgent = (
  fastify: FastifyInstance,
  {
    realmId,
    agentId,
    ownerUserId,
  }: {
    readonly realmId: string;
    readonly agentId: string;
    readonly ownerUserId: string;
  }
): Promise<void> =>
  settle(
    fastify,
    [{ agent: { realmId, agentId } }],
    [{ person: { realmId, userId: ownerUserId } }]
  );

async function settle(
  fastify: FastifyInstance,
  denylisted: readonly Denylisted[],
  told: Told
): Promise<void> {
  try {
    for (const whose of denylisted) await denylistOf(fastify, whose);
  } finally {
    await announceOwnEnds(fastify, told);
  }
}

async function denylistOf(
  fastify: FastifyInstance,
  whose: Denylisted
): Promise<void> {
  try {
    await denylistRevoked(fastify, { now: Date.now(), ...whose });
  } catch (err) {
    fastify.log.error(
      { err, ...whose.tree, ...whose.person, ...whose.agent },
      'Could not put the ended tokens of an Authority Tree on the denylist; the agent-denylist-repair job does it.'
    );
    throw new TemporarilyUnavailableError(DENYLIST_RETRY_AFTER_SECONDS, {
      reason: 'token_denylist_unavailable',
    });
  }
}
