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

/**
 * How many live Authority Trees root in the agent of `realm`, and how many live nodes
 * they have together (#1730), for its page in the admin console and the approver of
 * their end. Read in one statement, so the two agree. Only the admin API may call it.
 */
export const liveTotalsOf = (
  { repositories }: Pick<FastifyInstance, 'repositories'>,
  realm: { readonly id: string; readonly ssoMaxLifespan: number | null },
  agentId: string,
  tx?: EventTransaction
): Promise<{ readonly trees: number; readonly nodes: number }> =>
  repositories.agentTokenLedger.countLiveOfAgent(
    {
      realmId: realm.id,
      agentId,
      now: Date.now(),
      ssoMaxLifespan: realm.ssoMaxLifespan,
    },
    tx
  );
