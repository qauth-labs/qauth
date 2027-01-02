import type { FastifyInstance } from 'fastify';

import type { EventTransaction } from './user-events';

/**
 * How many live Authority Trees root in each of `agents` (#1704), by the agent's id, for
 * the owner's list of them and for an admin's. They are agents of `realm`, whose
 * `ssoMaxLifespan` bounds a tree as it does in the owner's list of agent sessions.
 */
export const liveSessionsOf = (
  { repositories }: Pick<FastifyInstance, 'repositories'>,
  realm: { readonly id: string; readonly ssoMaxLifespan: number | null },
  agents: readonly { readonly id: string }[],
  tx?: EventTransaction
): Promise<ReadonlyMap<string, number>> =>
  repositories.agentTokenLedger.countLiveTreesOfAgents(
    {
      realmId: realm.id,
      now: Date.now(),
      ssoMaxLifespan: realm.ssoMaxLifespan,
    },
    agents.map(({ id }) => id),
    tx
  );
